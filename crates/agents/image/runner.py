"""Runs one script inside the sealed container and carries its requests out.

Started by agents-box as `docker exec -i <container> python -I /opt/modlix/runner.py`. Speaks JSON lines on its own
stdin and stdout: the first line in is `{"script", "setup"}`, later lines are answers `{"id", "ok", "value" | "error"}`.
Lines out are `{"t": "out", "text"}`, `{"t": "ask", "id", "op", "body"}` and, last, `{"t": "end", ...}`.

Nothing outside trusts what this prints: a script can reach these pipes. The gatekeeper (agents-exec) checks every
request on its own side.
"""

import ast
import codecs
import glob
import json
import os
import sys
import threading
import time
import traceback

sys.path.insert(0, "/opt/modlix")

NAME = "script.py"


class Wire:
    """The pipes to agents-box, kept apart from the script's own stdin, stdout and stderr."""

    def __init__(self, out_fd, in_fd):
        self._out = os.fdopen(out_fd, "w", encoding="utf-8", errors="replace")
        self._in = os.fdopen(in_fd, "r", encoding="utf-8", errors="replace")
        self._lock = threading.Lock()
        self._next = 0
        self._waiting = {}

    def send(self, message):
        line = json.dumps(message, default=str, ensure_ascii=False)
        with self._lock:
            self._out.write(line + "\n")
            self._out.flush()

    def first(self):
        return json.loads(self._in.readline())

    def listen(self):
        for line in self._in:
            try:
                answer = json.loads(line)
            except ValueError:
                continue
            slot = self._waiting.pop(answer.get("id"), None)
            if slot:
                slot[1] = answer
                slot[0].set()
        for slot in list(self._waiting.values()):
            slot[0].set()

    def ask(self, op, body):
        with self._lock:
            self._next += 1
            request = str(self._next)
        slot = [threading.Event(), None]
        self._waiting[request] = slot
        self.send({"t": "ask", "id": request, "op": op, "body": body})
        slot[0].wait()
        return slot[1] or {"ok": False, "error": {"message": "The connection to the platform was closed."}}


def pump(read_fd, wire):
    """The script's output, in order, as it is written."""
    decode = codecs.getincrementaldecoder("utf-8")("replace").decode
    while True:
        chunk = os.read(read_fd, 8192)
        text = decode(chunk, final=not chunk)
        if text:
            wire.send({"t": "out", "text": text})
        if not chunk:
            return


def run(script, given):
    """(ok, error text). The value of a last bare expression is printed, as a notebook does. `given` is there without
    an import: a script that forgets `import modlix` should not cost a turn."""
    scope = {"__name__": "__main__", "__file__": NAME, "__builtins__": __builtins__, **given}
    try:
        tree = ast.parse(script, NAME)
        last = tree.body.pop() if tree.body and isinstance(tree.body[-1], ast.Expr) else None
        exec(compile(tree, NAME, "exec"), scope)
        if last is not None:
            value = eval(compile(ast.Expression(last.value), NAME, "eval"), scope)
            if value is not None:
                print(value)
        return True, None
    except SystemExit as stop:
        return stop.code in (None, 0), None if stop.code in (None, 0) else f"The script stopped with {stop.code!r}"
    except BaseException as error:  # noqa: BLE001 - everything the script raises is the script's answer
        return False, describe(error, script)


def describe(error, script):
    """The error with the script's own lines only: our frames and the libraries' say nothing useful."""
    lines = script.splitlines()
    if isinstance(error, SyntaxError) and error.filename == NAME:
        where = [f"  line {error.lineno}: {(error.text or '').strip()}"]
    else:
        where = [
            f"  line {frame.lineno}: {lines[frame.lineno - 1].strip() if 0 < frame.lineno <= len(lines) else ''}"
            for frame in traceback.extract_tb(error.__traceback__)
            if frame.filename == NAME
        ]
    return "\n".join([f"{type(error).__name__}: {error}", *where[-6:]])


def say_files(step, wire, failed):
    """Runs one side of the file exchange. Its trouble is told to the model, and never ends the script."""
    try:
        for item in step(wire.ask):
            text = item if isinstance(item, str) else f"/files/{item[0]} ({item[1]:,} bytes) is not here yet: modlix.file({item[0]!r}) brings it"
            print(f"[{text}]")
    except Exception as error:  # noqa: BLE001
        print(f"[{failed}: {error}]")


def main():
    wire = Wire(os.dup(1), os.dup(0))
    start = wire.first()
    read_fd, write_fd = os.pipe()
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
    os.dup2(write_fd, 1)
    os.dup2(write_fd, 2)
    os.close(write_fd)
    sys.stdin = open(os.devnull)  # noqa: SIM115
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(line_buffering=True)  # so prints keep their order with a child's output
    printer = threading.Thread(target=pump, args=(read_fd, wire), daemon=True)
    printer.start()
    threading.Thread(target=wire.listen, daemon=True).start()

    import modlix

    setup = start.get("setup") or {}
    modlix._connect(wire.ask)
    # Guides opened by earlier scripts of this chat stay open.
    sys.path[:0] = sorted(glob.glob("/work/skills/*"))
    os.environ.update(setup.get("env") or {})
    if setup.get("net"):
        import modlix_net

        os.environ.update(modlix_net.start(wire.ask))
    files = None
    if setup.get("files"):
        import modlix_files as files

        say_files(files.bring, wire, "Your files could not be brought in")
    began = time.monotonic()
    ok, error = run(start["script"], {"modlix": modlix})
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):
            pass
    if files:
        say_files(files.keep, wire, "What you wrote to /files could not be kept")
    os.dup2(null, 1)
    os.dup2(null, 2)
    # A child the script left running still holds the pipe, so this does not wait for ever.
    printer.join(1.0)
    wire.send({"t": "end", "ok": ok, "error": error, "ms": int((time.monotonic() - began) * 1000)})
    os._exit(0)


if __name__ == "__main__":
    main()
