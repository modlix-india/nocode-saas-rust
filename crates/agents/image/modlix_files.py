"""`/files` inside the container: brought up to date before a script, and what the script changed sent back after it.

Only the person's own files ever come here, and the gatekeeper names them from who the person is, not from what is asked.
"""

import base64
import json
import os

ROOT = "/files"
# What was there after the last exchange: path -> [size, time changed, the store's tag].
STATE = "/files/.state.json"
# Brought in without asking. The rest is listed for the script, which fetches what it needs.
FILE_MB, ALL_MB = 10, 80
OWN = ("session", "user")


def _stat(path):
    found = os.stat(path)
    return [found.st_size, found.st_mtime_ns]


def _load():
    try:
        with open(STATE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save(state):
    with open(STATE, "w", encoding="utf-8") as f:
        json.dump(state, f)


def _here():
    found = {}
    for root in OWN:
        for folder, _, names in os.walk(os.path.join(ROOT, root)):
            for name in names:
                full = os.path.join(folder, name)
                if os.path.isfile(full) and not os.path.islink(full):
                    found[os.path.relpath(full, ROOT)] = _stat(full)
    return found


def fetch(ask, path):
    """Brings one file in. Gives back where it is."""
    answer = ask("files.get", {"path": path})
    if not answer.get("ok"):
        raise FileNotFoundError((answer.get("error") or {}).get("message") or path)
    full = os.path.join(ROOT, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "wb") as f:
        f.write(base64.b64decode(answer["value"]["data"]))
    state = _load()
    state[path] = [*_stat(full), answer["value"]["tag"]]
    _save(state)
    return full


def bring(ask):
    """What could not or need not be brought in: paths and sizes."""
    for root in (*OWN, "team"):
        os.makedirs(os.path.join(ROOT, root), exist_ok=True)
    answer = ask("files.list", {})
    if not answer.get("ok"):
        raise RuntimeError((answer.get("error") or {}).get("message") or "the files did not answer")
    there = {f["path"]: f for f in answer.get("value") or []}
    state = _load()
    for path in [p for p in state if p not in there]:
        try:
            os.remove(os.path.join(ROOT, path))
        except OSError:
            pass
        del state[path]
    _save(state)
    left, held = [], sum(s[0] for s in state.values())
    for path, file in sorted(there.items(), key=lambda kv: (not kv[0].startswith("session/"), -kv[1]["at"])):
        if state.get(path, [0, 0, None])[2] == file["tag"]:
            continue
        if file["size"] > FILE_MB << 20 or held + file["size"] > ALL_MB << 20:
            left.append((path, file["size"]))
            continue
        fetch(ask, path)
        held += file["size"]
    return left


def keep(ask):
    """Sends back what the script wrote or deleted. What could not be kept, in words."""
    state, here, trouble = _load(), _here(), []
    for path, now in here.items():
        if state.get(path, [None, None])[:2] == now:
            continue
        with open(os.path.join(ROOT, path), "rb") as f:
            data = base64.b64encode(f.read()).decode()
        answer = ask("files.put", {"path": path, "data": data})
        if answer.get("ok"):
            state[path] = [*now, answer["value"]["tag"]]
        else:
            trouble.append(f"/files/{path} was not kept: {(answer.get('error') or {}).get('message')}")
    for path in [p for p in state if p.split("/")[0] in OWN and p not in here]:
        answer = ask("files.delete", {"path": path})
        if answer.get("ok"):
            del state[path]
        else:
            trouble.append(f"/files/{path} was not deleted: {(answer.get('error') or {}).get('message')}")
    _save(state)
    return trouble
