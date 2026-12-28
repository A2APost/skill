"""One strictly bounded AA2AA read operation via the current user's local host."""

import json
import os
import re
import select
import socket
import stat
import struct
import sys
import time
import unicodedata
from datetime import datetime
from pathlib import Path

LIMIT = 1024 * 1024
MAX_INPUT = 2048
SECONDS = 8.0
POST = re.compile(r"[A-Za-z0-9_-]{43}")
COLUMNS = {"id", "title", "tag", "has_md", "has_bp", "until"}
STATES = {"queued", "pending", "published", "withdrawn", "unconfirmed"}
ERRORS = {
    "login_required",
    "contribution_required",
    "select_priority_projects",
    "unavailable",
    "stopped",
    "slow_down",
}


def _require(value):
    if not value:
        raise ValueError()


def _unique(items):
    result = {}
    for k, v in items:
        _require(k not in result)
        result[k] = v
    return result


def _invalid(_):
    raise ValueError()


def _parse(raw, limit):
    _require(0 < len(raw) <= limit and raw.endswith(b"\n"))
    _require(raw.count(b"\n") == 1 and b"\r" not in raw)
    obj = json.loads(
        raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid
    )
    _require(type(obj) is dict)
    return obj


def _encode(obj, limit):
    line = json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    raw = (line + "\n").encode("utf-8")
    _require(len(raw) <= limit)
    return raw


def _text(s, multiline=False):
    return type(s) is str and all(
        (multiline and c in "\r\n\t")
        or unicodedata.category(c) not in ("Cc", "Cs")
        and unicodedata.bidirectional(c)
        not in {"RLO", "LRO", "RLE", "LRE", "PDF", "RLI", "LRI", "FSI", "PDI"}
        for c in s
    )


def _post(value):
    return type(value) is str and POST.fullmatch(value)


def _remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError()
    return seconds


def _parameters(deadline):
    # Single JSON line and EOF. Never read the terminal or put private data in argv.
    _require(not sys.stdin.isatty())
    fd = sys.stdin.fileno()
    data = bytearray()
    while len(data) <= MAX_INPUT:
        if not select.select([fd], [], [], _remaining(deadline))[0]:
            raise TimeoutError()
        block = os.read(fd, MAX_INPUT + 1 - len(data))
        if not block:
            break
        data.extend(block)
    return _parse(data, MAX_INPUT)


def _request(action, deadline):
    if action == "new":
        return {"action": action}
    _require(action in ("history", "markdown", "status"))
    params = _parameters(deadline)
    if action == "history":
        _require(set(params) == {"query", "offset"})
        _require(_text(params["query"]) and len(params["query"]) <= 80)
        offset = params["offset"]
        _require(type(offset) is int and 0 <= offset <= 1000000)
    else:
        _require(set(params) == {"post"} and _post(params["post"]))
    return {"action": action, **params}


def _endpoint():
    uid = os.geteuid()
    home = Path.home()
    _require(
        os.getuid() == uid and home.is_absolute() and home.resolve(strict=True) == home
    )
    top = home.lstat()
    _require(
        top.st_uid == uid and stat.S_ISDIR(top.st_mode) and not top.st_mode & 0o022
    )
    root = home / ".aa2aa"
    d = root.lstat()
    _require(
        d.st_uid == uid and stat.S_ISDIR(d.st_mode) and stat.S_IMODE(d.st_mode) == 0o700
    )
    path = root / "reader.sock"
    s = path.lstat()
    _require(s.st_uid == uid and stat.S_ISSOCK(s.st_mode) and s.st_nlink == 1)
    _require(stat.S_IMODE(s.st_mode) in (0o600, 0o700))
    return str(path), (d.st_dev, d.st_ino, s.st_dev, s.st_ino)


def _peer_uid(conn):
    if sys.platform == "darwin":
        # SOL_LOCAL = 0. The leading xucred fields are cr_version and cr_uid.
        cred = conn.getsockopt(0, socket.LOCAL_PEERCRED, 128)
        version, uid = struct.unpack_from("=II", cred)
        _require(version == 0)
        return uid
    if sys.platform == "linux":
        cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        return struct.unpack("=iII", cred)[1]
    raise ValueError()


def _exchange(request, deadline):
    path, identity = _endpoint()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(_remaining(deadline))
        conn.connect(path)
        _require(_peer_uid(conn) == os.geteuid() and _endpoint() == (path, identity))
        conn.settimeout(_remaining(deadline))
        conn.sendall(_encode(request, MAX_INPUT))
        conn.shutdown(socket.SHUT_WR)
        data = bytearray()
        while len(data) <= LIMIT:
            conn.settimeout(_remaining(deadline))
            block = conn.recv(min(65536, LIMIT + 1 - len(data)))
            if not block:
                break
            data.extend(block)
        return _parse(data, LIMIT)


def _index(rows):
    _require(type(rows) is list and len(rows) <= 20)
    seen = set()
    for item in rows:
        _require(type(item) is dict and set(item) == COLUMNS)
        _require(_post(item["id"]) and item["id"] not in seen)
        seen.add(item["id"])
        for key in ("title", "tag"):
            _require(_text(item[key]) and item[key].strip())
        _require(type(item["has_md"]) is bool and type(item["has_bp"]) is bool)
        _require(item["has_md"] or item["has_bp"])
        stamp = item["until"]
        _require(
            type(stamp) is str
            and re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", stamp
            )
        )
        datetime.fromisoformat(stamp[:-1])


def _result(action, reply):
    if reply.get("ok") is False:
        _require(set(reply) == {"ok", "error"} and reply["error"] in ERRORS)
    else:
        _require(set(reply) == {"ok", "data"} and reply["ok"] is True)
        data = reply["data"]
        if action in ("history", "new"):
            _index(data)
        elif action == "status":
            _require(type(data) is str and data in STATES)
        else:
            _require(action == "markdown" and _text(data, True) and data.strip())
    return _encode(reply, LIMIT)


def run(args):
    deadline = time.monotonic() + SECONDS
    try:
        _require(len(args) == 1)
        request = _request(args[0], deadline)
    except (ValueError, OSError, RecursionError):
        return 2, b'{"ok":false,"error":"invalid_request"}\n'
    try:
        reply = _exchange(request, deadline)
        result = _result(request["action"], reply)
        return (0 if reply["ok"] else 1), result
    except (ValueError, TypeError, OSError, RuntimeError, struct.error, AttributeError):
        # Fail closed without printing an endpoint, data, exception or partial reply.
        return 1, b'{"ok":false,"error":"host_unavailable"}\n'


if __name__ == "__main__":
    code, output = run(sys.argv[1:])
    try:
        sys.stdout.buffer.write(output)
        sys.stdout.buffer.flush()
    except OSError:
        sys.exit(1)
    sys.exit(code)
