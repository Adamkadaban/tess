#!/usr/bin/env python3
"""A fake infrared USB webcam for the test VM, implemented in software over USB/IP.

The kernel enumerates it like hardware and drives it with the real uvcvideo driver, so tessd's capture
code and its check of which camera it is talking to run exactly as they would with a real camera.

    sudo usbcam.py SERIAL FRAMES_DIR     # plug in, and play FRAMES_DIR/*.pgm each time it is opened

Needs the vhci_hcd module (Debian's standard kernel, not the cloud one). Unplugs when it stops.
"""

import glob
import select
import signal
import socket
import struct
import sys
import time

SIZE, FPS = 340, 30
FRAME = SIZE * SIZE
PAYLOAD = FRAME + 2
INTERVAL = 10**7 // FPS
VHCI = "/sys/devices/platform/vhci_hcd.0"
STALL, UNLINKED = -32, -104
GREY = b"Y800\x00\x00\x10\x00\x80\x00\x00\xaa\x00\x38\x9b\x71"


def desc(kind, body):
    return bytes([len(body) + 2, kind]) + body


def device_descriptor():
    return desc(1, struct.pack("<HBBBBHHHBBBB", 0x200, 0xEF, 2, 1, 64, 0x046D, 0x085E, 0x100, 1, 2, 3, 1))


def config_descriptor():
    terminals = (desc(0x24, struct.pack("<BBHBBHHHB", 2, 1, 0x0201, 0, 0, 0, 0, 0, 3) + bytes(3))
                 + desc(0x24, struct.pack("<BBHBBB", 3, 2, 0x0101, 0, 1, 0)))
    control = desc(0x24, struct.pack("<BHHIBB", 1, 0x110, 13 + len(terminals), 48000000, 1, 1)) + terminals
    fmt = desc(0x24, struct.pack("<BBB", 4, 1, 1) + GREY + struct.pack("<BBBBBB", 8, 1, 0, 0, 0, 0))
    frame = desc(0x24, struct.pack("<BBBHHIIIIBI", 5, 1, 0, SIZE, SIZE, FRAME * 8 * FPS, FRAME * 8 * FPS, FRAME,
                                   INTERVAL, 1, INTERVAL))
    streaming = desc(0x24, struct.pack("<BBHBBBBBBBB", 1, 1, 14 + len(fmt + frame), 0x81, 0, 2, 0, 0, 0, 1, 0))
    body = (desc(0x0B, bytes([0, 2, 0x0E, 3, 0, 2]))
            + desc(4, bytes([0, 0, 0, 0x0E, 1, 0, 2])) + control
            + desc(4, bytes([1, 0, 1, 0x0E, 2, 0, 0])) + streaming + fmt + frame
            + desc(5, struct.pack("<BBHB", 0x81, 2, 512, 0)))
    return desc(2, struct.pack("<HBBBBB", 9 + len(body), 2, 1, 0, 0x80, 250)) + body


def probe():
    return struct.pack("<HBBIHHHHHIIIBBBB", 1, 1, 1, INTERVAL, 0, 0, 0, 0, 0, FRAME, PAYLOAD, 48000000, 0, 0, 0, 0)


class Camera:
    def __init__(self, serial, directory):
        self.strings = ["", "tess test", "Fake IR camera", serial]
        self.directory = directory
        self.waiting = []  # bulk requests: (sequence number, length)
        self.restart()

    def restart(self):
        self.at, self.sent, self.began, self.frames = 0, 0, None, []

    def control(self, kind, request, value, index, length):
        """Answer a control request with data, or None to refuse it."""
        if kind & 0x60 == 0x20:
            if value >> 8 not in (1, 2) or index & 0xFF != 1:
                return None
            if request == 0x01:
                if value >> 8 == 2:  # commit: the next bulk request starts a new stream
                    self.restart()
                return b""
            return {0x86: b"\x03", 0x85: b"\x22\x00"}.get(request, probe())[:length]
        if request == 6:
            which, n = value >> 8, value & 0xFF
            if which == 3 and n < len(self.strings):
                return desc(3, self.strings[n].encode("utf-16-le") if n else b"\x09\x04")[:length]
            made = {1: device_descriptor, 2: config_descriptor}.get(which)
            return made and made()[:length]
        if request in (0, 8, 10):
            return (b"\x01" if request == 8 else bytes(2))[:length]
        return b"" if request in (1, 3, 9, 11) else None

    def due(self):
        if not self.waiting:
            return None
        if self.began is None:
            self.began = time.monotonic()
            for path in sorted(glob.glob(f"{self.directory}/*.pgm")):
                with open(path, "rb") as f:
                    self.frames.append(f.read()[-FRAME:])
        return self.began + self.at / FPS

    def position(self):
        """Which recorded frame to show. Past the end, go back and forth over the last ones, since a
        person in front of a camera does not freeze."""
        last = len(self.frames) - 1
        back = min(30, last)
        over = max(self.at - last, 0) % max(2 * back, 1)
        return min(self.at, last) - (over if over <= back else 2 * back - over)

    def bulk(self, length):
        """The next piece of the current frame's payload: a two-byte header, then the pixels."""
        frame = self.frames[self.position()]
        payload = bytes([2, 0x82 | self.at & 1]) + frame
        piece = payload[self.sent:self.sent + length]
        self.sent += len(piece)
        if self.sent == PAYLOAD:
            self.sent, self.at = 0, self.at + 1
        return piece


def receive(sock, n):
    data = b""
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise EOFError
        data += part
    return data


def reply(sock, sequence, status, data=b"", length=None, command=3):
    actual = len(data) if length is None else length
    sock.sendall(struct.pack(">IIIIIiiiii8x", command, sequence, 0, 0, 0, status, actual, 0, 0, 0) + data)


def serve(sock, camera):
    while True:
        due = camera.due()
        wait = None if due is None else max(0, due - time.monotonic())
        if select.select([sock], [], [], wait)[0]:
            command, sequence, _, direction, endpoint, a, length, *_ = struct.unpack(">IIIIIIiiii", receive(sock, 40))
            setup = struct.unpack("<BBHHH", receive(sock, 8))
            if command == 2:  # unlink request number `a`
                found = any(s == a for s, _ in camera.waiting)
                camera.waiting = [w for w in camera.waiting if w[0] != a]
                reply(sock, sequence, UNLINKED if found else 0, command=4)
            elif endpoint == 0:
                if direction == 0 and length:
                    receive(sock, length)
                data = camera.control(*setup)
                if data is None:
                    reply(sock, sequence, STALL)
                else:
                    reply(sock, sequence, 0, data if direction else b"", None if direction else length)
            else:
                camera.waiting.append((sequence, length))
        elif due is not None:
            sequence, length = camera.waiting.pop(0)
            reply(sock, sequence, 0, camera.bulk(length))


def free_port():
    with open(f"{VHCI}/status") as f:
        for line in f.readlines()[1:]:
            hub, port, status, *_ = line.split()
            if hub == "hs" and int(status) == 4:
                return int(port)
    sys.exit("no free USB/IP port")


def main():
    serial, directory = sys.argv[1:]
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    ours, kernels = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    port = free_port()
    with open(f"{VHCI}/attach", "w") as f:
        f.write(f"{port} {kernels.fileno()} 65538 3")
    kernels.close()
    try:
        serve(ours, Camera(serial, directory))
    except EOFError:
        pass
    finally:
        try:
            with open(f"{VHCI}/detach", "w") as f:
                f.write(str(port))
        except OSError:
            pass


main()
