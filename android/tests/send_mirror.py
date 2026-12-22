#!/usr/bin/env python3
"""
Mirror a test picture and sound to a real receiver, with no Apple device.

  ./send_mirror.py [options] <host> <port>

The port is in the receiver's log: "AirPlay server on port N". The picture is a
moving ball with a clock over it, encoded here by GStreamer's x264enc, with one
key frame and no more, which is how an iPhone and a Mac do it. The sound is
whatever AAC-ELD the --eld file holds: units of 480 samples, each with a
two-byte big-endian length in front.

It pairs like a phone does. The first time, the television shows a code and
this asks for it; the key is kept in --key, so that it is known the next time.

It is the sender from airplay_client.py plus a clock and a pace, so the whole
receiver is exercised: pairing, FairPlay, decryption, timing, the decoders and
the screen. The clock starts at a random point, as every device's does.

SPDX-License-Identifier: GPL-3.0-or-later
"""
import argparse
import ctypes
import glob
import os
import re
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

import airplay_client
from airplay_client import Refused, Sender

here = os.path.dirname(os.path.abspath(__file__))
SECONDS_FROM_1900_TO_1970 = 2208988800
FPS = 30


class Clock(threading.Thread):
    """The sender's own clock, and the timing port that tells the receiver."""

    def __init__(self):
        super().__init__(daemon=True)
        self.base = secrets.randbelow(10 ** 7) * 10 ** 9 - time.monotonic_ns()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", 0))
        self.port = self.sock.getsockname()[1]
        self.asked = 0
        self.start()

    def now(self):
        """Nanoseconds."""
        return time.monotonic_ns() + self.base

    @staticmethod
    def ntp(ns):
        return struct.pack(">II", (ns // 10 ** 9 + SECONDS_FROM_1900_TO_1970) & 0xffffffff,
                           (ns % 10 ** 9 << 32) // 10 ** 9)

    def run(self):
        while True:
            try:
                request, peer = self.sock.recvfrom(128)
                arrived = self.now()
                if len(request) == 32 and request[1] == 0xd2:
                    self.asked += 1
                    self.sock.sendto(b"\x80\xd3\0\7\0\0\0\0" + request[24:32] + self.ntp(arrived) +
                                     self.ntp(self.now()), peer)
            except OSError:
                return


class Picture:
    """An H.264 clip: its parameter sets, and the frames after them."""

    def __init__(self, seconds, label, width=1920, height=1080):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["gst-launch-1.0", "-q", "videotestsrc", "pattern=ball",
                            f"num-buffers={int(seconds * FPS)}", "!",
                            f"video/x-raw,format=I420,width={width},height={height},framerate={FPS}/1", "!",
                            "timeoverlay", f"text={label}", "font-desc=Sans 48", "!",
                            "x264enc", "tune=zerolatency", "speed-preset=veryfast", "bitrate=6000", "bframes=0",
                            "key-int-max=1000000", "option-string=scenecut=0", "!",
                            "video/x-h264,stream-format=byte-stream,alignment=au,profile=high", "!",
                            "multifilesink", f"location={d}/%06d"], check=True)
            self.frames = []
            self.sps = self.pps = None
            for f in sorted(glob.glob(d + "/*")):
                nals = [n for n in re.split(rb"\x00\x00\x00?\x01", open(f, "rb").read()) if n]
                for n in nals:
                    if n[0] & 31 == 7:
                        self.sps = self.sps or n
                    elif n[0] & 31 == 8:
                        self.pps = self.pps or n
                self.frames.append([n for n in nals if n[0] & 31 in (1, 5)])
        self.key_frames = sum(any(n[0] & 31 == 5 for n in f) for f in self.frames)


def eld_units(path):
    data, units, at = open(path, "rb").read(), [], 0
    while at + 2 <= len(data):
        n = struct.unpack_from(">H", data, at)[0]
        units.append(data[at + 2:at + 2 + n])
        at += 2 + n
    return units


class Phone(Sender):
    """A sender that plays in real time, `lead` seconds ahead as a phone does."""

    def __init__(self, port, host, playfair, name="Test phone", key=None, lead=0.19):
        self.clock = Clock()
        self.playfair = playfair
        self.lead = lead
        self.playing = {}
        self.dropped = threading.Event()
        self.sent = {"video": 0, "audio": 0}
        super().__init__(port, name=name, key=key, host=host,
                         device_id="02:00:00:00:00:%02x" % (sum(name.encode()) & 0xff))

    def identify(self, ask_for_code):
        """Known already, or by the code on the television."""
        self.rtsp.request("GET", "/info")
        try:
            self.pair_verify()
        except Refused:
            self.connect()
            self.pin_start()
            self.enter_pin(ask_for_code())
            self.connect()
            self.pair_verify()

    def begin(self):
        """Up to the point where streams can be added."""
        self.fp_setup()
        self.setup_keys(self.playfair, {"timingPort": self.clock.port})
        self.rtsp.request("GET", "/info")
        self.rtsp.ok("RECORD", "rtsp://127.0.0.1/1")
        self.spawn("feedback", self.feedback)
        return self

    def spawn(self, what, target, *args):
        stop = threading.Event()
        t = threading.Thread(target=target, args=(stop, *args), daemon=True)
        self.playing[what] = (stop, t)
        t.start()

    def halt(self, what):
        if what in self.playing:
            stop, t = self.playing.pop(what)
            stop.set()
            t.join()

    def feedback(self, stop):
        """Every two seconds a phone says that it is still there."""
        while not stop.wait(2):
            try:
                with self.talking:
                    if self.rtsp.request("POST", "/feedback"):
                        continue
            except OSError:
                pass
            self.dropped.set()  # another sender took over, or the receiver has gone
            return

    def play(self, picture=None, sound=None):
        if picture:
            with self.talking:
                m = self.start_mirror(secrets.randbits(63))
            self.spawn("video", self.send_video, m, picture)
        if sound:
            with self.talking:
                a = self.start_audio(redundantAudio=2)
            self.spawn("audio", self.send_audio, a, sound)

    def send_video(self, stop, mirror, picture):
        start = time.monotonic()
        for i, frame in enumerate(picture.frames):
            if stop.wait(max(0, start + i / FPS - time.monotonic())):
                break
            due = self.clock.now() + int(self.lead * 1e9)
            stamp = (due // 10 ** 9 << 32) + (due % 10 ** 9 << 32) // 10 ** 9
            try:
                if i == 0:
                    mirror.parameter_sets(picture.sps, picture.pps, stamp=stamp)
                mirror.video(*frame, stamp=stamp)
            except OSError:
                self.sent["video_error"] = i
                break
            self.sent["video"] += 1
        mirror.close()

    def send_audio(self, stop, audio, units):
        start, rate = time.monotonic(), 44100
        for i, unit in enumerate(units):
            if stop.wait(max(0, start + i * 480 / rate - time.monotonic())):
                break
            if i * 480 // rate != (i - 1) * 480 // rate:
                audio.sync(first=i == 0, lead=self.lead,
                           remote_ns=self.clock.now() + SECONDS_FROM_1900_TO_1970 * 10 ** 9)
            audio.send(unit)
            self.sent["audio"] += 1
        audio.close()

    def stop_stream(self, *types):
        """The control message first, as a phone does it, then the data stops."""
        with self.talking:
            r = self.teardown(*types)
        for t in types:
            self.halt({110: "video", 96: "audio"}[t])
        return r

    def leave(self):
        for what in ("video", "audio", "feedback"):
            self.halt(what)
        try:
            self.teardown()
        except OSError:
            pass
        self.close()
        self.clock.sock.close()


def load_key(path):
    if path and os.path.exists(path):
        return ed25519.Ed25519PrivateKey.from_private_bytes(open(path, "rb").read())
    key = ed25519.Ed25519PrivateKey.generate()
    if path:
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
    return key


def load_playfair():
    """lib/playfair as a shared library; run.sh builds the same."""
    so = os.path.join(tempfile.mkdtemp(), "libplayfair.so")
    repo = os.path.dirname(os.path.dirname(here))
    subprocess.run([os.environ.get("CC", "gcc"), "-O1", "-w", "-fPIC", "-shared", f"-I{repo}/lib/playfair", "-o", so,
                    *glob.glob(f"{repo}/lib/playfair/*.c")], check=True)
    return ctypes.CDLL(so)


def main():
    p = argparse.ArgumentParser(description="Mirror a test picture and sound to a receiver.")
    p.add_argument("host")
    p.add_argument("port", type=int)
    p.add_argument("--seconds", type=float, default=15)
    p.add_argument("--name", default="Test phone")
    p.add_argument("--key", help="file that keeps this sender's identity; made if it is not there")
    p.add_argument("--eld", help="AAC-ELD to send; without it there is only a picture")
    p.add_argument("--no-video", action="store_true")
    a = p.parse_args()

    picture = None if a.no_video else Picture(a.seconds, a.name)
    sound = eld_units(a.eld)[:int(a.seconds * 44100 / 480)] if a.eld else None
    phone = Phone(a.port, a.host, load_playfair(), name=a.name, key=load_key(a.key))
    phone.identify(lambda: input("The code on the television: ").strip())
    phone.begin()
    phone.play(picture, sound)
    if phone.dropped.wait(a.seconds + 1):
        print("the receiver ended the session")
    phone.leave()
    print(f"sent {phone.sent['video']} frames ({picture.key_frames if picture else 0} key) and "
          f"{phone.sent['audio']} audio units; the receiver asked the time {phone.clock.asked} times")
    if "video_error" in phone.sent:
        sys.exit(f"the receiver closed the picture at frame {phone.sent['video_error']}")


if __name__ == "__main__":
    main()
