import json
import socket
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ui"))
from tess_wire import MAX_MESSAGE, replies


class PreviewReplies(unittest.TestCase):
    def parse(self, data, *, enrollment=True):
        reader, writer = socket.socketpair()
        with reader, writer:
            writer.sendall(data)
            writer.shutdown(socket.SHUT_WR)
            return list(replies(reader, time.monotonic() + 2, "face_enroll" if enrollment else "status"))

    @staticmethod
    def header(**fields):
        return json.dumps(dict(result="progress", stage="picture", **fields)).encode() + b"\n"

    def test_binary_newlines_do_not_consume_the_next_message(self):
        data = self.header(width=2, height=1, channels=3) + b"\n12345" + b'{"result":"ok"}\n'
        got = self.parse(data)
        self.assertEqual(got[0][1], b"\n12345")
        self.assertEqual(got[1], ({"result": "ok"}, None))

    def test_invalid_and_truncated_previews_never_reach_the_ui(self):
        for size, body in [(2, b"x"), (-1, b""), (True, b""), (10**15, b"")]:
            with self.subTest(size=size), self.assertRaises(ValueError):
                self.parse(self.header(width=size, height=1, channels=1) + body)
        with self.assertRaises(ValueError):
            self.parse(self.header(width=1, height=1, channels=1) + b"x", enrollment=False)

    def test_unterminated_or_oversized_header_is_refused(self):
        for data in (b'{"result":"ok"}', b" " * MAX_MESSAGE + b"\n"):
            with self.assertRaises(ValueError):
                self.parse(data)

    def test_incompatible_answer_is_not_delivered_to_a_status_callback(self):
        with self.assertRaises(ValueError):
            self.parse(b'{"result":"ok"}\n', enrollment=False)
