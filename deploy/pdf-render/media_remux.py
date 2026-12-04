"""A video made sendable without re-encoding it: `POST /media/remux` (see app.py).

Screen and browser recorders save MP4 files in fragments: a `moov` box whose sample tables list no
samples (plus an `mvex` box), then `moof` + `mdat` pairs that carry every frame. Players read those
fine, but WhatsApp (Meta) reads only the `moov` sample tables, finds no samples and fails the
message with 131053 "No video stream found". Copying the streams into a new MP4 (`ffmpeg -c copy
-movflags +faststart`) writes one `moov` that lists every sample, in front of one `mdat`: the same
picture and sound, bit for bit, in the form every reader takes.

`transcode=True` (optional) makes the file safe for phones, not only for Meta's upload: Meta accepts
many H.264 files that the WhatsApp app then cannot play ("something is wrong with the video file").
The picture is re-encoded to H.264 Main, 8 bit 4:2:0, at most 1920x1080, when it is anything else
(another codec, High 10 or 4:2:2 / 4:4:4, a level above 4.2, a larger frame); the sound is
re-encoded to AAC stereo at most 48 kHz when it is anything else. Extra tracks (a second sound,
timecode, data) are dropped and the moov goes in front. A file that needs none of that comes back
as it was, without running ffmpeg. Re-encoding costs real CPU time, so it is only done when the
caller asks for it; a plain remux never re-encodes.
"""

import json
import os
import struct
import subprocess
import tempfile

FFMPEG = os.environ.get("FFMPEG", "ffmpeg")
FFPROBE = os.environ.get("FFPROBE", "ffprobe")
WHATSAPP_VIDEO = {"h264"}
WHATSAPP_AUDIO = {"aac"}
# what every phone's player decodes: 8 bit 4:2:0, the three common profiles, level 4.2 (1080p60)
PHONE_PIX_FMTS = {"yuv420p", "yuvj420p"}
PHONE_PROFILES = {"baseline", "constrained baseline", "main", "high"}
PHONE_MAX_LEVEL = 42
PHONE_MAX_LONG, PHONE_MAX_SHORT = 1920, 1080
PHONE_MAX_AUDIO_RATE = 48000
# a re-encoded file stays under WhatsApp's 16 MB video limit
TARGET_BYTES = 15 * 1024 * 1024
AUDIO_BITRATE = 128_000


class BadMedia(Exception):
    """The input is not a video ffmpeg can read, or has no video stream."""


class Busy(Exception):
    """ffmpeg did not finish in time."""


def boxes(data, start=0, end=None):
    """The ISO BMFF boxes from `start` to `end`: (type, offset of the payload, end of the box)."""
    end = len(data) if end is None else end
    i = start
    while i + 8 <= end:
        size, kind = struct.unpack(">I4s", data[i:i + 8])
        head = 8
        if size == 1:
            if i + 16 > end:
                return
            size = struct.unpack(">Q", data[i + 8:i + 16])[0]
            head = 16
        elif size == 0:
            size = end - i
        if size < head or i + size > end:
            return
        yield kind.decode("latin-1"), i + head, i + size
        i += size


def is_mp4(data):
    return len(data) >= 8 and data[4:8] == b"ftyp"


def is_fragmented(data):
    """True for a fragmented MP4: a `moof` box at the top, or an `mvex` box in the `moov`."""
    if not is_mp4(data):
        return False
    for kind, body, end in boxes(data):
        if kind == "moof":
            return True
        if kind == "moov" and any(k == "mvex" for k, _, _ in boxes(data, body, end)):
            return True
    return False


def _run(args, timeout):
    try:
        return subprocess.run(args, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise Busy(f"{os.path.basename(args[0])} took longer than {timeout:.0f} s") from None


def probe(path, timeout=30):
    """ffprobe's streams and format of `path`."""
    r = _run([FFPROBE, "-v", "error", "-print_format", "json", "-show_streams", "-show_format", path], timeout)
    if r.returncode:
        why = r.stderr.decode(errors="replace").replace(path + ": ", "").strip()
        raise BadMedia("not a video file ffprobe can read: " + why[:200])
    return json.loads(r.stdout or b"{}")


def _first(streams, kind):
    return next((s for s in streams if s.get("codec_type") == kind), None)


def moov_first(data):
    """True when the `moov` box comes before the first `mdat` (a player can start before the end)."""
    for kind, _, _ in boxes(data):
        if kind == "moov":
            return True
        if kind == "mdat":
            return False
    return False


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def video_problems(video):
    """Why a phone may not play the video stream `video` (ffprobe's); empty when it will."""
    codec = video.get("codec_name")
    if codec not in WHATSAPP_VIDEO:
        return [f"video codec {codec}"]
    why = []
    pix_fmt = video.get("pix_fmt")
    if pix_fmt not in PHONE_PIX_FMTS:
        why.append(f"pixel format {pix_fmt}")
    profile = str(video.get("profile") or "").lower()
    if profile not in PHONE_PROFILES:
        why.append(f"profile {video.get('profile')}")
    if _int(video.get("level")) > PHONE_MAX_LEVEL:
        why.append(f"level {video.get('level')}")
    w, h = _int(video.get("width")), _int(video.get("height"))
    if max(w, h) > PHONE_MAX_LONG or min(w, h) > PHONE_MAX_SHORT:
        why.append(f"size {w}x{h}")
    return why


def audio_problems(audio):
    """Why a phone may not play the sound stream `audio` (ffprobe's); empty when it will."""
    if audio is None:
        return []
    codec = audio.get("codec_name")
    if codec not in WHATSAPP_AUDIO:
        return [f"audio codec {codec}"]
    why = []
    if _int(audio.get("channels")) > 2:
        why.append(f"{audio.get('channels')} audio channels")
    if _int(audio.get("sample_rate")) > PHONE_MAX_AUDIO_RATE:
        why.append(f"audio rate {audio.get('sample_rate')}")
    return why


def _duration(info, video):
    for value in ((info.get("format") or {}).get("duration"), video.get("duration")):
        try:
            if float(value) > 0:
                return float(value)
        except (TypeError, ValueError):
            pass
    return 0.0


# fits the picture in 1920x1080 (either way round, after rotation), even sides, never larger
_FIT = f"min(1,min({PHONE_MAX_LONG}/max(iw,ih),{PHONE_MAX_SHORT}/min(iw,ih)))"
SCALE = f"scale='trunc({_FIT}*iw/2)*2':'trunc({_FIT}*ih/2)*2'"


def _video_args(duration):
    args = ["-c:v", "libx264", "-preset", "veryfast", "-crf", "23", "-pix_fmt", "yuv420p", "-profile:v", "main", "-vf", SCALE]
    if duration > 0:
        rate = max(300_000, min(4_000_000, int(TARGET_BYTES * 8 / duration) - AUDIO_BITRATE))
        args += ["-maxrate", str(rate), "-bufsize", str(rate * 2)]
    return args


def _audio_args(audio):
    args = ["-c:a", "aac", "-b:a", str(AUDIO_BITRATE)]
    if _int(audio.get("channels")) > 2:
        args += ["-ac", "2"]
    if _int(audio.get("sample_rate")) > PHONE_MAX_AUDIO_RATE:
        args += ["-ar", str(PHONE_MAX_AUDIO_RATE)]
    return args


def remux(data, transcode=False, timeout=120.0):
    """`data` (a video file) rewritten as a plain MP4 with its streams copied: `(bytes, result)`.
    `result` says what was done: {fragmented, changed, video, audio, transcoded, reasons, frames,
    bytesIn, bytesOut}. A plain MP4 that needs nothing (see the module text) comes back as it was."""
    if not data:
        raise BadMedia("empty body")
    fragmented = is_fragmented(data)
    with tempfile.TemporaryDirectory(prefix="remux-") as tmp:
        src, out = os.path.join(tmp, "in"), os.path.join(tmp, "out.mp4")
        with open(src, "wb") as f:
            f.write(data)
        info = probe(src)
        streams = info.get("streams") or []
        video, audio = _first(streams, "video"), _first(streams, "audio")
        if video is None:
            raise BadMedia("no video stream in the file")
        vcodec, acodec = video.get("codec_name"), (audio or {}).get("codec_name")
        video_why = video_problems(video) if transcode else []
        audio_why = audio_problems(audio) if transcode else []
        recode_video, recode_audio = bool(video_why), bool(audio_why)
        extra = len(streams) - 1 - (audio is not None)
        reasons = video_why + audio_why
        if fragmented:
            reasons.append("fragmented")
        if extra > 0:
            reasons.append(f"{extra} extra track(s)")
        if not moov_first(data):
            reasons.append("moov after the media")
        if not reasons and is_mp4(data):
            return data, {"fragmented": False, "changed": False, "video": vcodec, "audio": acodec, "transcoded": False,
                          "reasons": [], "frames": _int(video.get("nb_frames")), "bytesIn": len(data), "bytesOut": len(data)}
        args = [FFMPEG, "-nostdin", "-v", "error", "-y", "-i", src, "-map", "0:v:0", "-map", "0:a:0?", "-dn", "-sn"]
        args += _video_args(_duration(info, video)) if recode_video else ["-c:v", "copy"]
        args += _audio_args(audio) if recode_audio else ["-c:a", "copy"]
        args += ["-movflags", "+faststart", "-f", "mp4", out]
        r = _run(args, timeout)
        if r.returncode or not os.path.exists(out):
            raise BadMedia("ffmpeg could not rewrite the file: " + r.stderr.decode(errors="replace").strip()[:300])
        with open(out, "rb") as f:
            result_bytes = f.read()
        # what a reader of the moov alone (WhatsApp) sees: the frames its sample tables list
        check = _first(probe(out).get("streams") or [], "video") or {}
        frames = int(check.get("nb_frames") or 0)
        if is_fragmented(result_bytes) or frames <= 0:
            raise BadMedia("the rewritten file still lists no video samples")
    return result_bytes, {
        "fragmented": fragmented,
        "changed": True,
        "video": "h264" if recode_video else vcodec,
        "audio": ("aac" if recode_audio else acodec) if audio is not None else None,
        "transcoded": bool(recode_video or recode_audio),
        "reasons": reasons,
        "frames": frames,
        "bytesIn": len(data),
        "bytesOut": len(result_bytes),
    }
