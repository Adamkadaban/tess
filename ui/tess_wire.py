"""Read tessd's newline-delimited replies and enrollment-only binary previews."""
import json
import time

MAX_MESSAGE = 64 * 1024
MAX_PICTURE = 64 * 1024 * 1024


def replies(sock, deadline, op):
    pending = bytearray()

    def receive(n):
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        sock.settimeout(left)
        chunk = sock.recv(n)
        if not chunk:
            raise ValueError("incomplete reply")
        pending.extend(chunk)

    while True:
        while (end := pending.find(b"\n")) == -1:
            if len(pending) >= MAX_MESSAGE:
                raise ValueError("reply too long")
            receive(min(8192, MAX_MESSAGE - len(pending)))
        if end + 1 > MAX_MESSAGE:
            raise ValueError("reply too long")
        message = json.loads(pending[:end])
        del pending[:end + 1]
        if not isinstance(message, dict) or not isinstance(message.get("result"), str):
            raise TypeError("invalid reply")
        if message["result"] != "progress":
            result = message["result"]
            if result in ("denied", "error"):
                if not isinstance(message.get("message"), str):
                    raise ValueError("missing error message")
            elif result != ("status" if op == "status" else "ok"):
                raise ValueError("unexpected reply")
            yield message, None
            return
        pixels = None
        if message.get("stage") == "picture":
            w, h, c = (message.get(key) for key in ("width", "height", "channels"))
            if (op != "face_enroll" or any(type(x) is not int for x in (w, h, c))
                    or min(w, h) <= 0 or c not in (1, 3) or w * h * c > MAX_PICTURE):
                raise ValueError("invalid preview")
            size = w * h * c
            while len(pending) < size:
                receive(min(65536, size - len(pending)))
            pixels = bytes(pending[:size])
            del pending[:size]
        elif not isinstance(message.get("stage"), str):
            raise ValueError("invalid progress")
        yield message, pixels
