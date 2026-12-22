#!/usr/bin/env python3
"""
What a device on the LAN can do to the receiver, honest or not.

Run it with run.sh, which builds receiver_host (lib/ on this PC, under
AddressSanitizer and UBSan) and points this at it. Every test starts a
receiver of its own, and every test ends the same way: the receiver is told
to stop, and must do so promptly, exit 0, and have nothing to say about
memory errors or leaks.

SPDX-License-Identifier: GPL-3.0-or-later
"""
import ctypes
import os
import plistlib
import re
import resource
import socket
import struct
import subprocess
import threading
import time
import unittest

from airplay_client import (BPLIST, Mirror, Refused, Rtsp, Sender, avcc, bplist, hvcc, raw)

HOST = os.environ["RECEIVER_HOST"]
PLAYFAIR = ctypes.CDLL(os.environ["PLAYFAIR"])
OPTIONS = b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n"


def small_stacks():
    """Android gives a thread 1 MB, where a PC gives it 8."""
    resource.setrlimit(resource.RLIMIT_STACK, (1 << 20, resource.getrlimit(resource.RLIMIT_STACK)[1]))


def handmade_bplist(objects, ref_size=1):
    """A binary plist out of encoded objects, the first of them the root. Any
    object can refer to any other by its place in the list."""
    out, offsets = bytearray(b"bplist00"), []
    for o in objects:
        offsets.append(len(out))
        out += o
    table = len(out)
    out += b"".join(o.to_bytes(4, "big") for o in offsets)
    return bytes(out + b"\0" * 6 + bytes([4, ref_size]) + struct.pack(">QQQ", len(objects), 0, table))


def array(refs, ref_size=1):
    n = len(refs)
    head = bytes([0xA0 | n]) if n < 15 else b"\xAF\x12" + struct.pack(">I", n)
    return head + b"".join(r.to_bytes(ref_size, "big") for r in refs)


class Receiver:
    def __init__(self, *args):
        env = dict(os.environ, ASAN_OPTIONS="detect_leaks=1:exitcode=99:allocator_may_return_null=1",
                   UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1:exitcode=99")
        self.proc = subprocess.Popen([HOST, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True, errors="replace", env=env,
                                     preexec_fn=small_stacks)
        self.lines, self.err = [], []
        self.changed = threading.Condition()
        self.readers = [threading.Thread(target=self._read, args=(self.proc.stdout, self.lines), daemon=True),
                        threading.Thread(target=self._read, args=(self.proc.stderr, self.err), daemon=True)]
        for t in self.readers:
            t.start()
        line = self.wait("PORT ")
        if line is None:
            raise RuntimeError("receiver_host did not start: " + "".join(self.err))
        self.port = int(line.split()[1])

    def _read(self, pipe, into):
        for line in pipe:
            with self.changed:
                into.append(line.rstrip("\n"))
                self.changed.notify_all()

    def find(self, start, since=0):
        return [l for l in self.lines[since:] if l.startswith(start)]

    def mark(self):
        return len(self.lines)

    def wait(self, start, timeout=5, count=1, since=0):
        """The count-th line beginning with `start`, or None."""
        end = time.monotonic() + timeout
        with self.changed:
            while True:
                got = self.find(start, since)
                if len(got) >= count:
                    return got[count - 1]
                left = end - time.monotonic()
                if left <= 0 or (self.proc.poll() is not None and not self.changed.wait(0.2)):
                    return None
                self.changed.wait(min(left, 0.2))

    def threads(self):
        return len(os.listdir(f"/proc/{self.proc.pid}/task"))

    def files(self):
        return len(os.listdir(f"/proc/{self.proc.pid}/fd"))

    def rss_mb(self):
        with open(f"/proc/{self.proc.pid}/statm") as f:
            return int(f.read().split()[1]) * 4096 / 1e6

    def signal(self):
        """Interrupt every thread that is waiting for something."""
        since = self.mark()
        self.proc.stdin.write("signal\n")
        self.proc.stdin.flush()
        return self.wait("SIGNALLED ", since=since)

    def stop(self, timeout=20):
        """(exit status or None if it had to be killed, stderr)"""
        try:
            self.proc.stdin.write("quit\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, ValueError):
            pass
        try:
            rc = self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            rc = None
        for t in self.readers:
            t.join(2)
        for pipe in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            try:
                pipe.close()
            except BrokenPipeError:
                pass
        return rc, "\n".join(self.err)


class Case(unittest.TestCase):
    args = ()

    def setUp(self):
        self.rx = Receiver(*self.args)
        self.open = []
        self.addCleanup(self.finish)

    def restart(self, *args):
        self.rx.stop()
        self.rx = Receiver(*args)

    def finish(self):
        for c in self.open:
            try:
                c.close()
            except OSError:
                pass
        t = time.monotonic()
        rc, err = self.rx.stop()
        self.assertIsNotNone(rc, "the receiver did not stop when told to")
        report = re.search(r"(ERROR: .*|runtime error: .*|SUMMARY: .*)", err)
        self.assertEqual(rc, 0, f"the receiver died: {err[-3500:]}" if report or err else
                         f"the receiver exited with {rc}: {self.rx.lines[-3:]}")
        self.assertLess(time.monotonic() - t, 5, "it took too long to stop")

    # -- short cuts

    def raw(self, data=b"", timeout=5):
        s = socket.create_connection(("127.0.0.1", self.rx.port), timeout=timeout)
        self.open.append(s)
        if data:
            s.sendall(data)
        return s

    def sender(self, **kw):
        s = Sender(self.rx.port, **kw)
        self.open.append(s)
        return s

    def answers(self, timeout=2):
        """A new connection gets a prompt answer."""
        try:
            s = self.raw(OPTIONS, timeout)
            return s.recv(4096).startswith(b"RTSP/1.0 200")
        except OSError:
            return False

    def alive(self):
        self.assertTrue(self.answers(), f"the receiver no longer answers: {self.rx.lines[-3:]} "
                                        + "\n".join(self.rx.err)[-1500:])

    def dropped(self, sock, timeout=3):
        """The receiver closed this connection."""
        sock.settimeout(timeout)
        try:
            while sock.recv(65536):
                pass
            return True
        except ConnectionError:
            return True
        except socket.timeout:
            return False

    def playing(self, sender, audio, n=20):
        """Packets sent now arrive as audio."""
        since = self.rx.mark()
        for i in range(n):
            audio.send(b"\x5a" * 80)
            time.sleep(0.004)
        return self.rx.wait("EV audio ", 2, count=n - 2, since=since) is not None

    def mirroring(self, mirror):
        """Frames sent now arrive as video."""
        since = self.rx.mark()
        mirror.parameter_sets()
        for _ in range(5):
            mirror.frame()
        return self.rx.wait("EV video ", 2, count=5, since=since) is not None

    def session(self, sender, audio=True):
        """An unpinned sender, all the way to a playing stream."""
        sender.pair()
        sender.fp_setup()
        sender.setup_keys(PLAYFAIR)
        if not audio:
            m = sender.start_mirror()
            self.open.append(m)
            return m
        a = sender.start_audio()
        self.open.append(a)
        a.sync(first=True)
        time.sleep(0.05)
        return a

    def pin(self, since=0):
        line = self.rx.wait("EV pin ", since=since)
        self.assertIsNotNone(line, "no code was shown")
        return line.split()[2]

    def pair_with_pin(self, sender):
        since = self.rx.mark()
        sender.pin_start()
        sender.enter_pin(self.pin(since))


class Loop(Case):
    """One thread serves every control connection, so one of them must never
    be able to hold up the others."""

    def test_one_byte_holds_nobody_up(self):
        self.raw(b"O")
        time.sleep(0.1)
        self.alive()

    def test_it_stops_with_half_a_request_open(self):
        self.raw(b"O")
        time.sleep(0.1)  # finish() does the rest

    def test_silent_connections_do_not_fill_it(self):
        a = self.session(self.sender())
        for _ in range(30):
            self.raw()
        time.sleep(0.1)
        self.alive()
        self.assertTrue(self.playing(None, a), "the session was dropped to make room")

    def test_a_client_that_never_reads(self):
        s = self.raw()
        s.setblocking(False)
        info = b"GET /info RTSP/1.0\r\nCSeq: 1\r\n\r\n" * 50
        end = time.monotonic() + 3
        while time.monotonic() < end:
            try:
                s.send(info)
            except BlockingIOError:
                time.sleep(0.01)
            except ConnectionError:
                break
        self.alive()

    def test_a_client_that_vanishes_before_its_answer(self):
        for _ in range(20):
            s = self.raw()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.sendall(b"GET /info RTSP/1.0\r\nCSeq: 1\r\n\r\n" * 8)
            s.close()
        self.alive()

    def flood(self, head, chunk, limit):
        """How much of an endless request it takes before it hangs up."""
        s = self.raw(head, timeout=5)
        sent, end = 0, time.monotonic() + 20
        try:
            while sent < limit and time.monotonic() < end:
                s.sendall(chunk)
                sent += len(chunk)
        except (ConnectionError, socket.timeout):
            pass
        if self.dropped(s, 1):
            return sent
        self.fail(f"it took {sent} bytes and wants more")

    def test_body_size_is_bounded(self):
        for length in (1_000_000_000, 40_000_000, 2 ** 31 + 5, 2 ** 40):
            self.assertLess(self.flood(b"POST /feedback RTSP/1.0\r\nCSeq: 1\r\nContent-Length: %d\r\n\r\n" % length,
                                       b"\0" * 65536, 39_000_000), 39_000_000)
            self.alive()

    def test_header_size_is_bounded(self):
        for chunk in (b"X-Padding: " + b"a" * 1000 + b"\r\n", b"a" * 1000, b"a:\r\n" * 200):
            self.assertLess(self.flood(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n", chunk, 5_000_000), 5_000_000)
            self.alive()

    def test_long_url_is_bounded(self):
        self.assertLess(self.flood(b"OPTIONS /", b"a" * 1000, 5_000_000), 5_000_000)
        self.alive()

    def test_overlong_header_is_refused(self):
        s = self.raw(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nX-Long: " + b"a" * 6000 + b"\r\n\r\n")
        self.assertIn(b" 431 ", s.recv(4096).split(b"\r\n")[0] + b" ")
        s = self.raw(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nX-Ok: " + b"a" * 4000 + b"\r\n\r\n")
        self.assertIn(b" 200 ", s.recv(4096).split(b"\r\n")[0] + b" ")

    def test_empty_header_value(self):
        s = self.raw(b"OPTIONS * RTSP/1.0\r\nX-Empty:\r\nCSeq: 7\r\nX-Last: \r\n\r\n")
        reply = s.recv(4096)
        self.assertTrue(reply.startswith(b"RTSP/1.0 200"), reply)
        self.assertIn(b"CSeq: 7\r\n", reply)

    def test_a_request_can_arrive_in_two_pieces(self):
        """TCP may split anywhere, the middle of the request line included."""
        for cut in range(1, len(OPTIONS)):
            s = self.raw()
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.sendall(OPTIONS[:cut])
            time.sleep(0.01)
            s.sendall(OPTIONS[cut:])
            self.assertTrue(s.recv(4096).startswith(b"RTSP/1.0 200"), f"split after {cut} bytes")
            s.close()

    def test_requests_back_to_back(self):
        """A sender need not wait for an answer before it asks again. All are
        answered, in order, wherever TCP happens to cut the stream."""
        import random
        rnd = random.Random(1)
        for _ in range(20):
            r = Rtsp(self.rx.port)
            self.open.append(r)
            r.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            data, n = b"", 25
            for i in range(1, n + 1):
                body = os.urandom(rnd.choice((0, 0, 1, 500, 5000)))
                data += (b"POST /feedback RTSP/1.0\r\nCSeq: %d\r\n" % i +
                         (b"Content-Length: %d\r\n" % len(body) if body else b"") + b"\r\n" + body)
            while data:
                cut = rnd.randint(1, 3000)
                r.sock.sendall(data[:cut])
                data = data[cut:]
                if rnd.random() < 0.2:
                    time.sleep(0.001)
            for i in range(1, n + 1):
                got = r.reply()
                self.assertIsNotNone(got, f"no answer to request {i} of {n}")
                self.assertEqual((got[0], got[1]["CSeq"]), (200, str(i)))
            r.close()

    def test_a_hundred_requests_in_one_packet(self):
        """One client gets one turn, however much it has sent."""
        owner = self.sender()
        self.session(owner)
        s = self.sender().pair()
        s.fp_setup()
        crowd = s.rtsp.encode("SETUP", "rtsp://127.0.0.1/1", BPLIST,
                              bplist(s.keys(PLAYFAIR, {"isRemoteControlOnly": True}))) * 25
        stop = threading.Event()

        def push():
            try:
                while not stop.is_set():
                    s.rtsp.sock.sendall(crowd)
            except OSError:
                pass

        def drain():
            try:
                while s.rtsp.sock.recv(65536):
                    pass
            except OSError:
                pass
        for f in (push, drain):
            threading.Thread(target=f, daemon=True).start()
        time.sleep(0.3)
        slowest = 0
        for _ in range(10):
            t = time.monotonic()
            self.assertEqual(owner.rtsp.request("POST", "/feedback")[0], 200)
            slowest = max(slowest, time.monotonic() - t)
        stop.set()
        self.assertLess(slowest, 0.5)

    def test_a_million_unknown_parameters(self):
        """Each is worth a warning, but not each one in the same request."""
        s = self.raw()
        body = b"a\r\n" * (4 << 20 // 3)
        t = time.monotonic()
        s.sendall(b"GET_PARAMETER /1 RTSP/1.0\r\nCSeq: 1\r\nContent-Type: text/parameters\r\n"
                  b"Content-Length: %d\r\n\r\n" % len(body) + body)
        self.assertTrue(s.recv(4096).startswith(b"RTSP/1.0 200"))
        self.assertLess(time.monotonic() - t, 1)
        self.assertLessEqual(len([l for l in self.rx.lines if "unknown parameter" in l]), 1)

    def test_it_stops_while_being_asked(self):
        """What it answers GET /info with is freed when it stops."""
        many = b"GET /info?txtAirPlay&txtRAOP RTSP/1.0\r\nCSeq: 1\r\n\r\n" * 200
        for _ in range(6):
            stop = threading.Event()

            def ask(port):
                try:
                    s = socket.create_connection(("127.0.0.1", port), timeout=2)
                    while not stop.is_set():
                        s.sendall(many)
                        s.setblocking(False)
                        try:
                            while s.recv(1 << 20):
                                pass
                        except BlockingIOError:
                            pass
                        s.settimeout(2)
                except OSError:
                    pass
            askers = [threading.Thread(target=ask, args=(self.rx.port,), daemon=True) for _ in range(4)]
            for a in askers:
                a.start()
            time.sleep(0.1)
            rc, err = self.rx.stop()
            stop.set()
            for a in askers:
                a.join(5)
            self.assertEqual(rc, 0, err[-2500:])
            self.rx = Receiver(*self.args)

    def test_url_ending_where_the_buffer_does(self):
        """The receiver reads 1024 bytes at a time."""
        for n in range(1010, 1026):
            url = b"/" + b"a" * (n - len(b"OPTIONS /"))
            s = self.raw(b"OPTIONS " + url + b" RTSP/1.0\r\nCSeq: 1\r\n\r\n")
            self.assertTrue(s.recv(4096).startswith(b"RTSP/1.0 "), n)
            s.close()

    def test_garbage_is_dropped(self):
        for junk in (b"HTTP/1.1 200 OK\r\n\r\n", b"EVENT/1.0 200 OK\r\n\r\n", b"\0" * 64, os.urandom(300),
                     b"GET\r\n\r\n", b"OPTIONS * RTSP/1.0\r\nCSeq: -5\r\n\r\n",
                     b"OPTIONS * RTSP/1.0\r\nCSeq: 99999999999999\r\n\r\n"):
            self.raw(junk)
        time.sleep(0.2)
        self.alive()

    def test_video_urls_are_refused(self):
        """RAIL 24: /play and its siblings, with a CSeq header, are 403 at once."""
        for url in ("/play", "/scrub", "/rate", "/stop", "/playback-info", "/action", "/getProperty",
                    "/setProperty", "/reverse", "/server-info", "/fp-setup2", "/play?x=1"):
            r = Rtsp(self.rx.port)
            self.open.append(r)
            self.assertEqual(r.request("POST", url, protocol="HTTP/1.1")[0], 403, url)
        self.alive()

    def test_odd_requests(self):
        """Each handler with the body it did not expect."""
        bodies = (b"", b"\0", b"bplist00", os.urandom(64), bplist({}), bplist({"streams": []}),
                  bplist({"streams": [1, "x", {}, {"type": "x"}]}), bplist([1, 2]), bplist({"streams": 5}))
        for method, url in (("POST", "/pair-setup"), ("POST", "/pair-verify"), ("POST", "/pair-setup-pin"),
                            ("POST", "/fp-setup"), ("POST", "/audioMode"), ("GET", "/info"), ("SETUP", "/1"),
                            ("ANNOUNCE", "/1"), ("TEARDOWN", "/1"), ("FLUSH", "/1"), ("RECORD", "/1"),
                            ("GET_PARAMETER", "/1"), ("SET_PARAMETER", "/1"), ("POST", "/feedback")):
            for ct in ("application/x-apple-binary-plist", "text/parameters", None):
                r = Rtsp(self.rx.port)
                self.open.append(r)
                for body in bodies:
                    if r.request(method, url, {"Content-Type": ct} if ct else {}, body) is None:
                        r = Rtsp(self.rx.port)
                        self.open.append(r)
                r.close()
        self.alive()


class Plists(Case):
    """A stranger's first request can carry one, and its size says nothing
    about what it unpacks to."""

    def info(self, body, timeout=5):
        """GET /info with this plist: the status, and how long it took."""
        r = Rtsp(self.rx.port)
        self.open.append(r)
        r.sock.settimeout(timeout)
        t = time.monotonic()
        reply = r.request("GET", "/info", BPLIST, body)
        return reply and reply[0], time.monotonic() - t

    def test_a_deep_one(self):
        for depth in (100, 1000, 10000):
            nest = [array([i + 1], 2) for i in range(depth)] + [b"\x08"]
            self.assertEqual(self.info(handmade_bplist(nest, 2))[0], 200, depth)
            self.alive()

    def test_one_that_multiplies(self):
        """Five arrays, each naming the next a hundred times: ten billion."""
        bomb = handmade_bplist([array([i + 1] * 100) for i in range(5)] + [b"\x08"])
        self.assertLess(len(bomb), 1000)
        status, took = self.info(bomb)
        self.assertEqual(status, 200)
        self.assertLess(took, 2)
        self.assertLess(self.rx.rss_mb(), 200)
        self.alive()

    def test_one_that_claims_a_lot(self):
        """The parser allows more nodes, the more objects a plist says it has."""
        body = bytearray(handmade_bplist([array([1] * 15000)] + [array([2] * 15000), b"\x08"]))
        entries = 30000
        table = struct.unpack(">Q", body[-8:])[0]
        body = body[:table] + body[table:-32] + bytes(4 * (entries - 3)) + body[-32:]
        body[-24:-16] = struct.pack(">Q", entries)
        before = self.rx.rss_mb()
        status, took = self.info(bytes(body))
        self.assertEqual(status, 200)
        self.assertLess(self.rx.rss_mb() - before, 20)
        self.alive()

    def test_one_big_object_named_many_times(self):
        """Every reference to a string or data object is a copy of it."""
        bomb = handmade_bplist([array([1] * 250), array([2] * 250), b"\x4F\x11\xea\x60" + bytes(60000)])
        before = self.rx.rss_mb()
        status, took = self.info(bomb)
        self.assertEqual(status, 200)
        self.assertLess(took, 1)
        self.assertLess(self.rx.rss_mb() - before, 30)
        self.alive()

    def test_one_big_string_named_many_times(self):
        """A UTF-16 string grows when it is converted, and is copied as often."""
        bomb = handmade_bplist([array([1] * 250), array([2] * 250), b"\x6F\x11\x75\x30" + "\u4e00".encode("utf-16-be") * 30000])
        before = self.rx.rss_mb()
        status, took = self.info(bomb)
        self.assertEqual(status, 200)
        self.assertLess(took, 1)
        self.assertLess(self.rx.rss_mb() - before, 30)
        self.alive()

    def test_deep_around_many(self):
        """Every level of nesting looks at everything below it."""
        nest = [array([i + 1], 2) for i in range(500)] + [array([501] * 900, 2)] + [array([502] * 60, 2), b"\x08"]
        for _ in range(3):
            status, took = self.info(handmade_bplist(nest, 2))
            self.assertEqual(status, 200)
            self.assertLess(took, 0.1)
        self.alive()

    def test_a_large_one(self):
        status, took = self.info(handmade_bplist([array([1] * 8_000_000), b"\x08"]))
        self.assertEqual(status, 200)
        self.assertLess(took, 2)
        self.assertLess(self.rx.rss_mb(), 500)

    def test_a_long_list_of_streams(self):
        """The same stream thousands of times over."""
        def listing(n, what):
            return handmade_bplist([b"\xD1\x01\x02", b"\x57streams", array([3] * n)] + what)
        s = self.sender().pair()
        s.fp_setup()
        s.setup_keys(PLAYFAIR)
        sound = [b"\xD3\x04\x05\x06\x07\x08\x09", b"\x54type", b"\x52ct", b"\x53spf",
                 b"\x10\x60", b"\x10\x08", b"\x11\x01\xe0"]
        threads = self.rx.threads()
        # Up to a few hundred the parser takes it and the receiver refuses it;
        # beyond that the parser gives up first, and the request is empty.
        for n, what, status in ((9, sound, 400), (300, sound, 400), (60000, [b"\x10\x01"], 200),
                                (9000, sound, 200)):
            for method in ("SETUP", "TEARDOWN"):
                t = time.monotonic()
                r = s.rtsp.request(method, "rtsp://127.0.0.1/1", BPLIST, listing(n, what))
                self.assertEqual(r and r[0], status, (n, method))
                self.assertLess(time.monotonic() - t, 1, method)
        self.assertEqual(self.rx.find("EV audio_format"), [])
        # A TEARDOWN that names nothing it can read ends the sender's session.
        self.assertLessEqual(self.rx.threads(), threads)

    def test_one_of_each_stream(self):
        """A sender has one of sound and one of picture. A type that nobody
        knows still ends the connection after the answer, as in UxPlay."""
        sound = {"type": 96, "ct": 8, "spf": 480, "controlPort": 9}
        picture = {"type": 110, "streamConnectionID": 5}
        for streams, status in (((sound, picture), 200), ((sound, {"type": 130}), 200),
                                ((sound, sound), 400), ((picture, sound, picture), 400)):
            s = self.sender().pair()
            s.fp_setup()
            s.setup_keys(PLAYFAIR)
            since = self.rx.mark()
            self.assertEqual(s.setup_streams(*streams)[0], status)
            self.assertEqual(len(self.rx.find("EV audio_format", since)), status == 200)


class Sessions(Case):
    """Whoever starts a session last has the television; nothing less than
    starting one takes it away from anybody."""

    def test_takeover(self):
        first, second = self.sender(name="First"), self.sender(name="Second")
        a = self.session(first)
        self.assertTrue(self.playing(first, a))
        # OPTIONS and GET /info come first from every real sender
        self.assertEqual(second.rtsp.request("OPTIONS")[0], 200)
        self.assertEqual(second.rtsp.request("GET", "/info")[0], 200)
        b = self.session(second)
        self.assertTrue(self.dropped(first.rtsp.sock), "both senders have a session")
        since = self.rx.mark()
        for _ in range(5):
            a.send(b"\0" * 80)
        time.sleep(0.2)
        self.assertEqual(self.rx.find("EV audio ", since), [], "the first sender is still heard")
        self.assertTrue(self.playing(second, b))

    def test_mirroring_takes_over_from_mirroring(self):
        """The old sender's picture is cleaned up before the new one starts,
        and its going away afterwards does not touch the new one."""
        first, second = self.sender(), self.sender()
        m = self.session(first, audio=False)
        self.assertTrue(self.mirroring(m))
        since = self.rx.mark()
        n = self.session(second, audio=False)
        self.assertTrue(self.mirroring(n))
        self.assertTrue(self.dropped(first.rtsp.sock))
        self.assertTrue(self.dropped(m.sock), "the first sender's picture is still being taken")
        order = [l.split()[1] for l in self.rx.lines[since:] if l.split()[1] in ("session_end", "session_start", "video")]
        self.assertEqual(order[:3], ["session_end", "session_start", "video"])
        since = self.rx.mark()
        first.close()
        m.close()
        time.sleep(0.3)
        for ev in ("EV video_reset", "EV video_flush", "EV session_end", "EV mirror_running"):
            self.assertEqual(self.rx.find(ev, since), [], "the old sender's leaving reached the renderer")
        self.assertTrue(self.mirroring(n))

    def test_the_name_goes_with_the_session(self):
        """Not with whoever last introduced itself, and not with the sender before."""
        def named():
            return [l.split()[2] for l in self.rx.find("EV session_start")]
        first = self.sender(name="Phone")
        self.session(first)
        self.assertEqual(named(), ["Phone"])
        music = self.sender()
        music.start_classic(**{"X-Apple-Client-Name": "Mac"})
        self.assertEqual(named(), ["Phone", "Mac"])
        self.sender().start_classic()
        self.assertEqual(named(), ["Phone", "Mac", "-"])
        odd = self.sender(name="\U0001f4f1 T\u00e9l\u00e9phone")
        self.session(odd)
        self.assertEqual(named()[3], "\U0001f4f1_T\u00e9l\u00e9phone")
        odd.setup_keys(PLAYFAIR, {"name": "Renamed"})
        self.assertEqual(named()[4:], ["Renamed"])

    def test_a_payload_that_never_ends(self):
        """Taking over, or hanging up, half way through a picture."""
        def trickle(mirror, stop):
            head = bytearray(128)
            struct.pack_into("<i", head, 0, 30_000_000)
            head[4] = 5
            try:
                mirror.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                mirror.sock.sendall(bytes(head))
                while not stop.is_set():
                    mirror.sock.send(b"\0")
                    time.sleep(0.002)
            except OSError:
                pass
        for how in ("another takes over", "it hangs up"):
            stop = threading.Event()
            first = self.sender()
            m = self.session(first, audio=False)
            t = threading.Thread(target=trickle, args=(m, stop), daemon=True)
            t.start()
            time.sleep(0.2)
            start = time.monotonic()
            if how == "it hangs up":
                first.close()
                self.alive()
            else:
                self.assertTrue(self.mirroring(self.session(self.sender(), audio=False)))
            self.assertLess(time.monotonic() - start, 2, how)
            stop.set()
            t.join()

    def test_a_signal_is_not_an_end(self):
        """Android sends every thread one when it dumps their stacks."""
        s = self.sender()
        m = self.session(s, audio=False)
        a = s.start_audio()
        self.open.append(a)
        a.sync(first=True)
        time.sleep(0.05)
        for _ in range(5):
            self.assertIsNotNone(self.rx.signal())
            self.assertTrue(self.mirroring(m), "the picture stopped")
            self.assertTrue(self.playing(s, a), "the sound stopped")
        self.alive()

    def test_no_wait_for_a_clock_that_does_not_answer(self):
        """The sender names a timing port and nothing is behind it."""
        s = self.sender().pair()
        s.fp_setup()
        t = time.monotonic()
        for _ in range(20):
            s.setup_keys(PLAYFAIR)
        self.assertLess(time.monotonic() - t, 1.5)
        self.assertEqual(self.rx.find("LOG 3 "), [], "stopping is not an error")

    def test_sessions_come_in_pairs(self):
        """One end for each start, whatever way a session goes."""
        a = self.sender()
        self.session(a)
        a.teardown()                    # politely
        b = self.sender()
        self.session(b)
        b.close()                       # without a word
        time.sleep(0.2)
        c, d = self.sender(), self.sender()
        self.session(c)
        self.session(d)                 # taken over
        d.setup_keys(PLAYFAIR)          # and started over
        d.close()
        self.rx.wait("EV session_end", count=5)
        events = [l.split()[1] for l in self.rx.lines if l.startswith("EV session_")]
        self.assertEqual(events, ["session_start", "session_end"] * 5)

    def test_a_remote_control_takes_nothing(self):
        """A phone's remote-control channel sends a key SETUP too."""
        a = self.session(self.sender())
        s = self.sender().pair()
        s.fp_setup()
        s.setup_keys(PLAYFAIR, {"isRemoteControlOnly": True})
        self.assertTrue(self.playing(None, a), "a remote control ended the session")
        s.close()
        time.sleep(0.2)
        self.assertTrue(self.playing(None, a))

    def test_a_stream_without_keys(self):
        """SETUP for a stream when there is no session to put it in."""
        a = self.session(self.sender())
        since = self.rx.mark()
        for stream in ({"type": 96, "ct": 8, "spf": 480}, {"type": 110, "streamConnectionID": 5}):
            s = self.sender().pair()
            r = s.setup_streams(stream)
            self.assertTrue(r is None or r[0] != 200, r)
        self.assertEqual(self.rx.find("EV audio_format", since) + self.rx.find("EV video_reset", since), [])
        self.assertTrue(self.playing(None, a))

    def test_ending_one_stream_of_two(self):
        """A phone ends sound and picture separately, or both at once."""
        s = self.sender()
        m = self.session(s, audio=False)
        a = s.start_audio()
        self.open.append(a)
        a.sync(first=True)
        time.sleep(0.05)
        self.assertTrue(self.mirroring(m) and self.playing(s, a))
        self.assertEqual(s.teardown(110)[0], 200)
        self.assertIsNotNone(self.rx.wait("EV video_reset"))
        self.assertTrue(self.playing(s, a), "ending the picture ended the sound")
        m = s.start_mirror(7)
        self.open.append(m)
        self.assertTrue(self.mirroring(m))
        since = self.rx.mark()
        self.assertEqual(s.teardown(96, 110)[0], 200)
        self.assertIsNotNone(self.rx.wait("EV video_reset", since=since), "the picture was left running")
        self.assertTrue(self.dropped(m.sock))
        since = self.rx.mark()
        for _ in range(5):
            a.send(b"\0" * 80)
        time.sleep(0.2)
        self.assertEqual(self.rx.find("EV audio ", since), [], "the sound was left running")

    def test_a_session_survives_a_full_house(self):
        """Connections that want nothing make room for ones that do."""
        a = self.session(self.sender())
        crowd = []
        for _ in range(40):
            r = Rtsp(self.rx.port)
            self.open.append(r)
            r.request("OPTIONS")
            crowd.append(r)
        b = self.sender()
        self.assertTrue(self.playing(None, a), "the session was dropped to make room")
        g = self.session(b)
        self.assertTrue(self.playing(b, g))

    def test_looking_is_not_taking(self):
        a = self.session(self.sender())
        since = self.rx.mark()
        s = self.sender()
        s.rtsp.ok("OPTIONS")
        s.rtsp.ok("GET", "/info")
        s.rtsp.ok("GET_PARAMETER", "/1", {"Content-Type": "text/parameters"}, b"volume\r\n")
        s.pair()
        s.fp_setup()
        s.close()
        time.sleep(0.2)
        self.assertTrue(self.playing(None, a), "pairing alone ended the session")
        for ev in ("EV video_reset", "EV video_flush", "EV audio_flush"):
            self.assertEqual(self.rx.find(ev, since), [])

    def test_a_stranger_cannot_stop_the_picture(self):
        owner = self.sender()
        m = self.session(owner, audio=False)
        self.assertTrue(self.mirroring(m))
        since = self.rx.mark()
        s = self.sender()
        for types in ((110,), (96,), ()):
            s.teardown(*types)
        s.rtsp.request("FLUSH", "/1", {"RTP-Info": "seq=1"})
        s.close()
        time.sleep(0.2)
        for ev in ("EV video_reset", "EV video_flush", "EV audio_flush", "EV mirror_running"):
            self.assertEqual(self.rx.find(ev, since), [], "a stranger's request reached the renderer")
        self.assertTrue(self.mirroring(m))

    def test_keys_can_be_set_up_again(self):
        """A second key SETUP replaces the session's threads and sockets."""
        s = self.sender()
        self.session(s)
        time.sleep(0.2)
        threads, files = self.rx.threads(), self.rx.files()
        for _ in range(10):
            s.setup_keys(PLAYFAIR)
            a = s.start_audio()
            self.open.append(a)
            a.sync(first=True)
        time.sleep(0.2)
        self.assertLessEqual(self.rx.threads(), threads, "threads pile up")
        self.assertLessEqual(self.rx.files(), files, "sockets pile up")
        self.assertTrue(self.playing(s, a))

    def test_a_stream_can_be_set_up_twice(self):
        """Without a TEARDOWN between them: the second gets ports that work."""
        s = self.sender()
        self.session(s)
        a = s.start_audio()
        self.open.append(a)
        self.assertNotEqual(a.addr[1], 0, "no data port in the reply")
        a.sync(first=True)
        time.sleep(0.05)
        self.assertTrue(self.playing(s, a))
        m = s.start_mirror(1)
        self.open.append(m)
        self.assertTrue(self.mirroring(m))
        m = s.start_mirror(2)
        self.open.append(m)
        self.assertTrue(self.mirroring(m))

    def test_audio_stops_and_starts_again(self):
        """What a phone does each time its sound stops and starts."""
        s = self.sender()
        a = self.session(s)
        for _ in range(3):
            self.assertTrue(self.playing(s, a))
            self.assertEqual(s.teardown(96)[0], 200)
            a = s.start_audio()
            self.open.append(a)
            a.sync(first=True)
            time.sleep(0.05)
        self.assertTrue(self.playing(s, a))


class Classic(Case):
    """The audio-only protocol before AirPlay 2: ANNOUNCE, then a SETUP with
    its ports in a header. Apple Music on a Mac speaks it, and never pairs."""

    def classic(self, sender=None):
        s = sender or self.sender()
        a = s.start_classic()
        self.open.append(a)
        a.sync(first=True)
        time.sleep(0.05)
        return s, a

    def test_it_plays(self):
        s, a = self.classic()
        self.assertTrue(self.playing(s, a))
        self.assertEqual(self.rx.find("EV audio_format")[0].split()[2:4], ["1", "352"])
        self.assertEqual(s.rtsp.request("FLUSH", "/1", {"RTP-Info": "seq=1020;rtptime=5"})[0], 200)
        self.assertIsNotNone(self.rx.wait("EV audio_flush"))
        self.assertTrue(self.playing(s, a))
        self.assertEqual(s.teardown()[0], 200)
        self.assertIsNotNone(self.rx.wait("EV session_end"))

    def test_it_plays_without_the_code(self):
        self.restart("--pin")
        s, a = self.classic()
        self.assertTrue(self.playing(s, a))
        self.restart("--pin", "--closed-audio")
        with self.assertRaises(Refused) as r:
            self.sender().start_classic()
        self.assertEqual(r.exception.status, 470)

    def test_taking_over_either_way(self):
        first = self.sender()
        m = self.session(first, audio=False)
        self.assertTrue(self.mirroring(m))
        s, a = self.classic()
        self.assertTrue(self.playing(s, a))
        self.assertTrue(self.dropped(first.rtsp.sock), "both senders have a session")
        third = self.sender()
        b = self.session(third)
        self.assertTrue(self.playing(third, b))
        self.assertTrue(self.dropped(s.rtsp.sock), "both senders have a session")
        self.assertEqual([l.split()[1] for l in self.rx.lines if l.startswith("EV session_")],
                         ["session_start", "session_end"] * 2 + ["session_start"])

    def test_announcing_takes_nothing(self):
        a = self.session(self.sender())
        s = self.sender()
        self.assertEqual(s.announce()[0], 200)
        self.assertEqual(s.setup_classic("RTP/AVP/UDP;unicast")[0], 461)
        self.assertEqual(s.setup_classic("")[0], 461)
        self.assertTrue(self.playing(None, a), "a SETUP it cannot use ended the session")

    def test_setup_needs_an_announce(self):
        s = self.sender()
        self.assertEqual(s.setup_classic()[0], 455)
        s, a = self.classic(s)
        self.assertEqual(s.teardown()[0], 200)
        s.connect()
        self.assertEqual(s.setup_classic()[0], 455)
        # a refused ANNOUNCE leaves nothing of the good one before it
        self.assertEqual(s.announce()[0], 200)
        self.assertEqual(s.announce(rtpmap="MP4A-LATM/44100")[0], 415)
        self.assertEqual(s.setup_classic()[0], 455)

    def test_ending_a_mirror_stream_it_never_had(self):
        s, a = self.classic()
        self.assertTrue(self.playing(s, a))
        self.assertEqual(s.teardown(110)[0], 200)
        self.assertTrue(self.playing(s, a))
        self.assertEqual(s.teardown(96, 110)[0], 200)
        self.assertEqual(s.teardown(110)[0], 200)
        self.alive()

    def test_setup_again(self):
        """The second one replaces the first, threads, sockets and all."""
        s, a = self.classic()
        time.sleep(0.2)
        threads, files = self.rx.threads(), self.rx.files()
        for _ in range(5):
            s, a = self.classic(s)
        self.assertLessEqual(self.rx.threads(), threads, "threads pile up")
        self.assertLessEqual(self.rx.files(), files, "sockets pile up")
        self.assertTrue(self.playing(s, a))

    def test_odd_announcements(self):
        for body in (b"", b"a=", b"a=rtpmap:", b"a=rtpmap:96 ", b"a=rtpmap:96 L16", b"a=fpaeskey:AAAA\r\na=aesiv:AAAA\r\n",
                     b"a=rsaaeskey:" + b"A" * 344, b"a=rsaaeskey:" + b"A" * 4000 + b"\r\na=aesiv:" + b"A" * 24,
                     b"a=fpaeskey:" + b"A" * 96 + b"\r\na=aesiv:" + b"A" * 24 + b"\r\na=rtpmap:96 AppleLossless\r\n",
                     b"a=rtpmap:96 AppleLossless\r\na=fmtp:96 " + b"9" * 500,
                     b"a=rtpmap:96 AppleLossless\r\na=fmtp:96 99999999999999999999 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1",
                     b"\r\n" * 3000, os.urandom(5000)):
            r = Rtsp(self.rx.port)
            self.open.append(r)
            r.request("ANNOUNCE", "/1", {"Content-Type": "application/sdp"}, body)
            r.request("SETUP", "/1", {"Transport": "RTP/AVP/UDP;control_port=99999999999;timing_port=-5"})
            r.close()
        self.alive()


class Pairing(Case):
    args = ("--pin",)

    def key64(self, sender):
        import base64
        return base64.b64encode(raw(sender.key.public_key())).decode()

    def test_pairing_with_the_code(self):
        s = self.sender(name="Phone")
        self.assertEqual(s.verify_step1()[0], 470, "an unknown device was let in")
        self.pair_with_pin(s)
        s.pair_verify()
        s.fp_setup()
        s.setup_keys(PLAYFAIR)
        m = s.start_mirror()
        self.open.append(m)
        self.assertTrue(self.mirroring(m))
        s.close()
        # the next time, no code
        since = self.rx.mark()
        s.connect()
        s.pair_verify()
        s.fp_setup()
        s.setup_keys(PLAYFAIR)
        m = s.start_mirror()
        self.open.append(m)
        self.assertTrue(self.mirroring(m))
        self.assertEqual(self.rx.find("EV pin ", since), [])

    def test_wrong_codes(self):
        s = self.sender()
        s.pin_start()
        pin = self.pin()
        wrong = "%04d" % ((int(pin) + 1) % 10000)
        for left in (3, 2):
            with self.assertRaises(Refused):
                s.enter_pin(wrong)
            self.assertIsNotNone(self.rx.wait(f"EV pin_rejected {left}"))
        s.enter_pin(pin)
        s.pair_verify()
        t = self.sender()
        since = self.rx.mark()
        t.pin_start()
        pin = self.pin(since)
        for _ in range(4):
            with self.assertRaises(Refused):
                t.enter_pin("%04d" % ((int(pin) + 1) % 10000))
        with self.assertRaises(Refused):
            t.enter_pin(pin)  # retired

    def refused_mirroring(self, s):
        s.fp_setup()
        s.setup_keys(PLAYFAIR)
        with self.assertRaises(Refused) as r:
            self.open.append(s.start_mirror())
        self.assertEqual(r.exception.status, 470)

    def test_an_unpaired_device_cannot_mirror(self):
        self.refused_mirroring(self.sender())

    def test_a_paired_devices_key_is_not_enough(self):
        """The key a device sends in pair-verify is public: anyone on the LAN
        can read it off the wire and send it too. Only a signature by its
        private half may count, whatever order the steps come in."""
        phone = self.sender()
        self.pair_with_pin(phone)
        for finish_own in (True, False):
            thief = self.sender()
            r = thief.verify_step1(public=raw(phone.key.public_key()))
            self.assertEqual(r[0], 200)  # the phone's key is known; the proof comes next
            if finish_own:
                r = thief.verify_step1()  # the thief's own key, on the same connection
            if r[0] == 200 and len(r[2]) == 96:
                r = thief.verify_step2(r[2])
                self.assertFalse(finish_own and r is not None and r[0] == 200,
                                 "a key nobody knows completed pair-verify")
            if r is None or not finish_own:
                continue  # hung up on: fine
            self.refused_mirroring(thief)

    def test_an_all_zero_key(self):
        """X25519 with it gives an all-zero secret, which BoringSSL refuses."""
        for args in ((), ("--pin",)):
            self.restart(*args)
            s = self.sender()
            if args:
                self.pair_with_pin(s)
            else:
                s.pair_setup()
            for zero in (b"\0" * 32, b"\1" + b"\0" * 31):
                r = s.verify_step1(ecdh_public=zero)
                self.assertFalse(r and r[0] == 200 and r[2], "it answered with a key")
                if r is None:
                    s.connect()
            self.alive()
            s.connect()
            if not args:
                s.pair_setup()
            s.pair_verify()  # and it still works afterwards

    def test_steps_out_of_order(self):
        s = self.sender()
        self.pair_with_pin(s)
        body = {"Content-Type": "application/octet-stream"}

        def post(data):
            r = s.rtsp.request("POST", "/pair-verify", body, data)
            if r is None:
                s.connect()
            return r

        post(b"\0\0\0\0" + bytes(64))                      # step 2 first
        s.connect()
        good = s.verify_step1()
        self.assertEqual(good[0], 200)
        post(b"\x01\0\0\0" + bytes(63))                    # a step 1 of the wrong length
        s.verify_step2(good[2])                             # then step 2 of the good one
        s.connect()
        s.verify_step1()
        post(b"\0\0\0\0" + bytes(64))                      # a bad signature
        s.connect()
        r = s.verify_step1()
        self.assertEqual(r[0], 200)
        self.assertEqual(s.verify_step2(r[2])[0], 200)
        s.verify_step1()                                    # again, on a verified connection
        self.alive()
        s.connect()
        s.pair_verify()

    def test_the_code_cannot_be_left_out(self):
        """Step 2 is where the code is compared. Step 3 is sealed with the key
        that step 2 agrees on, and that key was all zeros until then: a device
        that skipped step 2 was remembered as paired without the code."""
        s = self.sender()
        s.pin_start()
        self.pin()
        self.assertEqual(s.pin_step1()[0], 200)
        s.srp_key = b"\0" * 40
        self.assertEqual(s.pin_step3()[0], 470, "it paired without the code")
        self.assertEqual(self.rx.find("EV register "), [])
        self.assertEqual(s.verify_step1()[0], 470)

    def test_the_pin_steps_out_of_order(self):
        s = self.sender()
        s.pin_start()
        self.pin()
        s.srp_key = b"\0" * 40
        self.assertEqual(s.pin_step3()[0], 470)
        self.assertEqual(s.pin_step2(b"\x05" * 256, b"\0" * 20)[0], 470)
        r = s.pin_step1()
        self.assertEqual(r[0], 200)
        for pk in (b"", b"\0", b"\0" * 256, b"\xff" * 256, b"\1" * 4096):
            for proof in (b"", b"\0" * 20, b"\0" * 64, b"\0" * 65):
                s.pin_step2(pk, proof)
        self.assertEqual(s.pin_step3()[0], 470)
        self.alive()

    def test_every_pairing_works(self):
        """The salt, the verifier and the public key are numbers, and one in
        a few hundred begins with a zero byte."""
        s = self.sender()
        s.pin_start()
        pin = self.pin()
        failed = []
        short = {"salt": 0, "pk": 0}
        import plistlib
        for i in range(700):
            r = s.pin_step1()
            if r[0] != 200:
                failed.append(i)
                continue
            d = plistlib.loads(r[2])
            for k, full in (("salt", 16), ("pk", 256)):
                short[k] += len(d[k]) < full or d[k][0] == 0
            if len(d["salt"]) < 16 or len(d["pk"]) < 256 or d["salt"][0] == 0 or d["pk"][0] == 0 or i % 100 == 0:
                # the interesting ones, all the way through step 2
                r = s.pin_step2(*s.pin_proof(r[2], pin))
                self.assertEqual(r[0], 200, f"the right code was refused: salt {d['salt'].hex()}, "
                                            f"pk {d['pk'][:4].hex()}... of {len(d['pk'])}")
        self.assertEqual(failed, [], f"{len(failed)} of 700 could not begin; {short}")

    def test_open_audio_can_be_turned_off(self):
        self.restart("--pin", "--closed-audio")
        s = self.sender()
        self.assertEqual(s.rtsp.request("POST", "/fp-setup", body=b"\0" * 16)[0], 470)
        self.assertEqual(s.setup_streams({"type": 96})[0], 470)
        self.assertEqual(s.rtsp.request("ANNOUNCE", "/1", body=b"v=0\r\n")[0], 470)

    def test_a_refusal_starts_nothing(self):
        """An unpaired device that asks for sound and picture in one request
        is refused both, and one that has sound already keeps it."""
        s = self.sender()
        s.fp_setup()
        s.setup_keys(PLAYFAIR)
        since = self.rx.mark()
        r = s.setup_streams({"type": 96, "ct": 8, "spf": 480, "controlPort": 9}, {"type": 110, "streamConnectionID": 5})
        self.assertEqual(r[0], 470)
        self.assertEqual(self.rx.find("EV audio_format", since), [], "the sound was started anyway")
        a = s.start_audio()
        self.open.append(a)
        a.sync(first=True)
        time.sleep(0.05)
        self.assertTrue(self.playing(s, a))
        self.assertEqual(s.setup_streams({"type": 110, "streamConnectionID": 5})[0], 470)
        self.assertTrue(self.playing(s, a), "refusing the picture stopped the sound")

    def test_an_unpaired_key_setup_takes_nothing(self):
        """It may be after the mirroring that it is about to be refused. When
        it starts sound instead, which is allowed, it takes over."""
        owner = self.sender()
        self.pair_with_pin(owner)
        owner.pair_verify()
        owner.fp_setup()
        owner.setup_keys(PLAYFAIR)
        m = owner.start_mirror()
        self.open.append(m)
        self.assertTrue(self.mirroring(m))
        guest = self.sender()
        since = self.rx.mark()
        self.refused_mirroring(guest)
        self.assertTrue(self.mirroring(m), "a refused device ended the session")
        self.assertEqual(self.rx.find("EV video_reset", since) + self.rx.find("EV video_flush", since), [])
        a = guest.start_audio()
        self.open.append(a)
        a.sync(first=True)
        time.sleep(0.05)
        self.assertTrue(self.playing(guest, a))
        self.assertTrue(self.dropped(owner.rtsp.sock), "both senders have a session")

    def test_a_stranger_takes_nothing_while_it_pairs(self):
        """With the code on, the television changes hands at SETUP, after the
        newcomer has proved itself, not when it first asks to pair."""
        self.restart("--pin", "--closed-audio")
        owner = self.sender()
        self.pair_with_pin(owner)
        owner.pair_verify()
        owner.fp_setup()
        owner.setup_keys(PLAYFAIR)
        m = owner.start_mirror()
        self.open.append(m)
        self.assertTrue(self.mirroring(m))
        guest = self.sender(name="Guest", device_id="02:00:00:00:00:98")
        self.assertEqual(guest.verify_step1()[0], 470)
        since = self.rx.mark()
        guest.pin_start()
        pin = self.pin(since)
        with self.assertRaises(Refused):
            guest.enter_pin("%04d" % ((int(pin) + 1) % 10000))
        self.assertTrue(self.mirroring(m), "asking to pair ended the session")
        guest.enter_pin(pin)
        guest.pair_verify()
        self.assertTrue(self.mirroring(m))
        guest.fp_setup()
        guest.setup_keys(PLAYFAIR)
        g = guest.start_mirror()
        self.open.append(g)
        self.assertTrue(self.mirroring(g))
        self.assertTrue(self.dropped(owner.rtsp.sock))


class Keys(Case):
    def test_fp_setup_modes(self):
        """Two bytes of these messages index tables of four."""
        for mode in range(4):
            s = self.sender().pair()
            self.assertEqual(s.fp_setup(mode)[1][0], 200)
            s.setup_keys(PLAYFAIR)
        for m3_mode in (4, 5, 0x7f, 0x80, 0xff):
            s = self.sender().pair()
            s.fp_setup(0, m3_mode=m3_mode)
            s.m3 = s.m3[:12] + b"\0" + s.m3[13:]  # so that our own side stays in bounds
            try:
                s.setup_keys(PLAYFAIR)
            except Refused:
                pass
            self.alive()
        s = self.sender()
        for n in range(0, 200, 3):
            s.rtsp.request("POST", "/fp-setup", body=os.urandom(n))
        for b in range(256):
            m = bytearray(b"FPLY\3\1\1\0\0\0\0\4\2\0\0\xbb")
            m[14] = b
            s.rtsp.request("POST", "/fp-setup", body=bytes(m))
        self.alive()

    def test_setup_before_fp_setup(self):
        s = self.sender().pair()
        s.m3 = b"FPLY\3" + bytes(159)
        try:
            s.setup_keys(PLAYFAIR)
            s.setup_streams({"type": 110, "streamConnectionID": 1})
        except Refused:
            pass
        self.alive()

    def test_odd_setups(self):
        good = {"eiv": bytes(16), "ekey": bytes(72), "deviceID": "x", "name": "n", "model": "m",
                "timingProtocol": "NTP", "timingPort": 9}
        for change in ({"deviceID": None}, {"name": None}, {"model": None}, {"timingProtocol": None},
                       {"timingPort": None}, {"timingPort": 1 << 40}, {"timingProtocol": ""},
                       {"timingProtocol": "PTP"}, {"deviceID": 5}, {"name": "n" * 100000},
                       {"eiv": bytes(15)}, {"ekey": bytes(71)}, {"eiv": "x"}, {"isRemoteControlOnly": True}):
            s = self.sender().pair()
            d = {k: v for k, v in {**good, **change}.items() if v is not None}
            try:
                s.rtsp.request("SETUP", "/1", BPLIST, bplist(d))
                s.setup_streams({"type": 96}, {"type": 96, "ct": 300, "spf": 1 << 33, "controlPort": 1 << 40})
                s.setup_streams({}, {"streamConnectionID": 5})
                s.setup_streams({"type": 7})
            except ConnectionError:
                pass  # it had hung up on one of these: fine
            s.close()
        self.alive()


class Mirroring(Case):
    def setUp(self):
        super().setUp()
        self.s = self.sender()
        self.m = self.session(self.s, audio=False)

    def again(self, stream_id):
        """The same sender starts its mirroring stream over."""
        self.m = self.s.start_mirror(stream_id)
        self.open.append(self.m)

    def test_frames(self):
        since = self.rx.mark()
        sps, pps = b"\x67\x64\x00\x28" + b"\x11" * 12, b"\x68\xee\x3c\x80"
        self.m.parameter_sets(sps, pps)
        self.m.frame(500)
        self.m.frame(33)
        ev = self.rx.wait("EV video ", since=since)
        self.assertEqual(ev.split()[2:4], [str(8 + len(sps) + len(pps) + 504), "3"], "parameter sets, then the frame")
        self.assertEqual(self.rx.wait("EV video ", count=2, since=since).split()[2:4], ["37", "1"])

    def test_short_frames(self):
        """The cipher is a stream: a frame shorter than what is left of the
        last block must use only its own share of it."""
        self.m.parameter_sets()
        self.m.frame(200)
        self.assertIsNotNone(self.rx.wait("EV video "))
        since = self.rx.mark()
        for n in (1, 2, 3, 5, 8, 9, 1, 11, 13, 1, 1, 1, 40, 7, 100):
            self.m.frame(n)
        for i, n in enumerate((1, 2, 3, 5, 8, 9, 1, 11, 13, 1, 1, 1, 40, 7, 100)):
            ev = self.rx.wait("EV video ", count=i + 1, since=since)
            self.assertIsNotNone(ev)
            # 00 00 00 01, 0x65, then 0x22s: a sum that only a good decrypt gives
            self.assertEqual(ev.split()[2:], [str(n + 4), "1", str(1 + 0x65 + 0x22 * (n - 1))], f"frame {i} of {n} bytes")

    def test_bad_sizes(self):
        for i, size in enumerate((-1, -2 ** 31, 2 ** 31 - 1, 1 << 30, 40 << 20)):
            for kind in (0, 1, 5, 9):
                self.again(100 * i + kind + 1)
                self.m.parameter_sets()
                self.m.packet(kind, b"\0" * 100, size=size)
                self.assertTrue(self.dropped(self.m.sock, 2), f"size {size} was taken seriously")
        self.assertLess(self.rx.rss_mb(), 1500)
        self.again(9999)
        self.assertTrue(self.mirroring(self.m), "mirroring does not start again")

    def test_empty_and_unknown_packets(self):
        self.m.parameter_sets()
        for kind in (0, 2, 5, 7, 0xff):
            self.m.packet(kind)
        self.m.packet(7, b"\0" * 5000)
        for n in (1, 3, 4, 5):
            self.m.video(plain=b"\0" * n)
        self.assertTrue(self.mirroring(self.m))

    def test_bad_frames(self):
        """The NAL lengths are the sender's word."""
        self.m.parameter_sets()
        for plain in (b"\0\0\0\5" + b"\x65", b"\xff\xff\xff\xff" + b"\x65" * 9, b"\x7f\xff\xff\xff" + b"\x65" * 9,
                      b"\0\0\0\2\x65\x65\0", b"\0\0\0\2\x65\x65\0\0\0", b"\0\0\0\0", b"\0\0\0\1\x65\0\0\0\0",
                      b"\0\0\0\1\xe5"):
            self.m.video(plain=plain)
        self.assertTrue(self.mirroring(self.m))

    def bad_sets(self, payloads):
        for i, p in enumerate(payloads):
            self.again(1000 + i)
            self.m.packet(1, p, option=0x16)
            self.m.frame()
            self.m.frame()
        self.again(5000)
        self.assertTrue(self.mirroring(self.m))

    def test_h265(self):
        """A frame goes out behind its three parameter sets. The record may
        end where the last of them does."""
        for i, tail in enumerate((5, 0)):
            self.again(300 + i)
            since = self.rx.mark()
            sets = hvcc(tail=tail)
            self.m.clock += 1 << 28
            self.m.packet(1, sets, option=0x1e)
            self.m.video(b"\x26\x01" + b"\x22" * 98)
            self.m.video(b"\x02\x01" + b"\x22" * 48)
            ev = self.rx.wait("EV video ", since=since)
            want = (4 + 22) + (4 + 32) + (4 + 7) + 104
            self.assertEqual(ev.split()[2:4], [str(want), "4"], "the parameter sets are missing")
            self.assertEqual(self.rx.wait("EV video ", count=2, since=since).split()[2:4], ["54", "1"])

    def test_the_codec_cannot_change(self):
        """What it is told the first time is what the decoder was set up for."""
        self.m.parameter_sets()
        self.m.packet(1, hvcc(), option=0x1e)
        self.assertTrue(self.dropped(self.m.sock))

    def test_bad_h264_parameter_sets(self):
        sps, pps = b"\x67\x64\x00\x28" + b"\x11" * 12, b"\x68\xee\x3c\x80"
        good = avcc(sps, pps)
        self.bad_sets([good[:n] for n in range(1, len(good))] +
                      [avcc(sps, pps, sps_len=n) for n in (0, 1, 17, 1000, 0x7fff, 0x8000, 0xffff)] +
                      [avcc(sps, pps, pps_len=n) for n in (0, 5, 1000, 0x7fff, 0x8000, 0xffff)] +
                      [avcc(b"\x67" * 30000, b"\x68" * 30000)])

    def test_bad_h265_parameter_sets(self):
        good = hvcc()
        self.bad_sets([good[:n] for n in range(1, len(good), 3)] +
                      [hvcc(sizes=s) for s in ((0xffff, None, None), (None, 0xffff, None), (None, None, 0xffff),
                                               (0x8000, None, None), (0, 0, 0), (21, None, None))] +
                      [hvcc(starts=(b"\0\0\0\0",) * 3)])

    def test_a_refused_parameter_set_after_a_good_one(self):
        """The good one has been dropped by then, and must not be used."""
        for bad in (hvcc(starts=(b"\0\0\0\0",) * 3), avcc(b"\x67\0\0\0", b"\x68", sps_len=5000)):
            for first in (hvcc(), avcc(b"\x67\x64\x00\x28" * 4, b"\x68\xee\x3c\x80")):
                self.again(id(first) & 0xffff)
                self.m.clock += 1 << 28
                since = self.rx.mark()
                try:
                    self.m.packet(1, first, option=0x16)
                    self.m.packet(1, bad, option=0x16)
                    self.m.frame()
                    self.m.frame()
                except ConnectionError:
                    pass  # another codec: it hangs up
                time.sleep(0.1)
                for ev in self.rx.find("EV video ", since):
                    self.assertEqual(ev.split()[3], "1", "it used a parameter set that had been replaced")
        self.again(7000)
        self.assertTrue(self.mirroring(self.m))

    def test_the_data_connection_can_come_back(self):
        self.assertTrue(self.mirroring(self.m))
        time.sleep(0.1)
        files = self.rx.files()
        for _ in range(10):
            m = Mirror(self.m.port, self.s.aes, 1234567890123)
            self.m.close()
            time.sleep(0.05)
            m.ctr = self.m.ctr
            m.clock = self.m.clock
            self.m = m
            self.open.append(m)
            self.assertTrue(self.mirroring(m))
        self.assertLessEqual(self.rx.files(), files, "closed connections keep their sockets")

    def test_it_starts_again_after_ending_itself(self):
        self.assertTrue(self.mirroring(self.m))
        self.m.packet(0, b"\0" * 10, size=5000)
        self.m.close()  # in the middle of a payload, which ends the thread
        self.assertIsNotNone(self.rx.wait("EV mirror_running 0"))
        self.assertEqual(self.s.teardown(110)[0], 200)
        self.again(42)
        self.assertTrue(self.mirroring(self.m), "mirroring cannot be started again")

    def test_a_session_can_end_while_its_thread_is_ending(self):
        for i in range(15):
            self.m.packet(0, b"\0" * 10, size=5000)
            self.m.close()
            time.sleep(i * 0.0005)
            self.s.close()
            self.s = self.sender()
            self.m = self.session(self.s, audio=False)

    def test_reports_do_not_pile_up(self):
        """Sent once a second for as long as a phone mirrors."""
        report = bplist({"txUsageAvg": 1.0, "names": ["x" * 100] * 50})
        for _ in range(50):
            self.m.packet(5, report)
        self.m.packet(5, os.urandom(2000))
        self.m.packet(5, os.urandom(25000 + 300))
        self.assertTrue(self.mirroring(self.m))

    def test_no_codec(self):
        """An empty parameter-set packet: a codec we did not offer. The
        thread ends by itself, and says so."""
        self.m.packet(1, option=0x16)
        self.assertIsNotNone(self.rx.wait("EV mirror_running 0"))
        self.assertTrue(self.dropped(self.m.sock))
        self.again(77)
        self.assertTrue(self.mirroring(self.m), "mirroring cannot be started again")


class Sound(Case):
    def setUp(self):
        super().setUp()
        self.s = self.sender()
        self.a = self.session(self.s)

    def test_packets(self):
        since = self.rx.mark()
        for n in (80, 1, 15, 16, 17, 1400):
            self.a.send(b"\x11" * n)
        ev = self.rx.wait("EV audio ", count=6, since=since)
        self.assertIsNotNone(ev)
        self.assertEqual([l.split()[2:] for l in self.rx.find("EV audio ", since)],
                         [[str(n), str(1000 + i), str(0x11 * n)] for i, n in enumerate((80, 1, 15, 16, 17, 1400))])

    def test_no_data_packets_keep_their_place(self):
        """A phone sends 00 68 34 00 while it has no sound. They are numbered
        like the rest, so dropping them leaves holes that look like loss, and
        the sound after one waits for a resend that will never come."""
        since = self.rx.mark()
        for i in range(30):
            if i % 5 == 2:
                self.a.send(b"\x00\x68\x34\x00", sealed=False)
            else:
                self.a.send(b"\x22" * 60)
        self.assertIsNotNone(self.rx.wait("EV audio ", 2, count=24, since=since),
                             f"{len(self.rx.find('EV audio ', since))} of 24 packets came out")
        self.assertEqual(self.rx.find("EV audio 4 ", since), [], "the marker was played")

    def test_no_data_packets_are_not_asked_for_again(self):
        """There is nothing missing, empty ones of either kind included."""
        since = self.rx.mark()
        for i in range(400):
            if i % 40 == 39:
                self.a.send(b"\x22" * 60)
            else:
                self.a.send(b"" if i % 2 else b"\x00\x68\x34\x00", sealed=False)
            time.sleep(0.0005)
        self.assertIsNotNone(self.rx.wait("EV audio ", 2, count=10, since=since),
                             f"{len(self.rx.find('EV audio ', since))} of 10 packets came out")
        self.assertIsNone(self.a.resend_request(0.2), "it asked for packets that had come")

    def test_lost_packets(self):
        """One is asked for, and what follows it waits for it. A lost packet
        can turn out to have had no data."""
        for lost in (b"\x33" * 60, b"\x00\x68\x34\x00", b""):
            since = self.rx.mark()
            self.a.send(b"\x22" * 60)
            seq = self.a.seq
            missing = self.a.packet(lost, sealed=len(lost) > 4)
            self.a.send(b"\x44" * 60)
            self.assertEqual(self.a.resend_request(), (seq, 1))
            self.assertIsNotNone(self.rx.wait("EV audio ", since=since))
            time.sleep(0.02)
            self.assertEqual(len(self.rx.find("EV audio ", since)), 1, "it did not wait")
            self.a.resend(missing)
            time.sleep(0.05)
            self.a.send(b"\x55" * 60)
            sizes = [60, 60, 60, 60] if len(lost) > 4 else [60, 60, 60]
            self.assertIsNotNone(self.rx.wait("EV audio ", 2, count=len(sizes), since=since))
            time.sleep(0.05)
            seqs = [int(l.split()[3]) for l in self.rx.find("EV audio ", since)]
            self.assertEqual(seqs, [seq - 1] + ([seq] if len(lost) > 4 else []) + [seq + 1, seq + 2])
            while self.a.resend_request(0.05):
                pass

    def test_stray_packets(self):
        for port in (self.a.addr, self.a.control):
            for n in (0, 1, 3, 7, 8, 11, 12, 19, 20, 60):
                self.a.sock.sendto(b"\x80" + b"\xd6" * n, port)
                self.a.sock.sendto(b"\x80\xd4" + bytes(n), port)
                self.a.sock.sendto(os.urandom(n), port)
            self.a.sock.sendto(os.urandom(40000), port)
        time.sleep(0.1)
        self.alive()

    def test_parameters(self):
        """Volume, progress, artwork and track names, at every odd length."""
        ask = self.s.rtsp.request
        for body in (b"", b"volume: ", b"volume: x\r\n", b"volume: nan\r\n"):
            self.assertEqual(ask("SET_PARAMETER", "/1", {"Content-Type": "text/parameters"}, body)[0], 200)
        time.sleep(0.05)
        self.assertEqual(self.rx.find("EV volume"), [], "it set a volume that is not a number")
        for body in (b"volume: -1e40\r\n", b"volume: inf\r\n", b"volume: -12.5\r\n",
                     b"progress: ", b"progress: 1/2/3\r\n", b"progress: 99999999999/-1/x\r\n", b"nonsense"):
            self.assertEqual(ask("SET_PARAMETER", "/1", {"Content-Type": "text/parameters"}, body)[0], 200)
        for ct in ("image/jpeg", "image/png", "image/none", "application/x-dmap-tagged"):
            for body in (b"", b"\0", os.urandom(5000)):
                ask("SET_PARAMETER", "/1", {"Content-Type": ct}, body)
        for body in (b"volume\r\n", b"volume", b"x\r\nvolume\r\n", b"\r", b"\r\n\r\n", b"unknown\r\n"):
            ask("GET_PARAMETER", "/1", {"Content-Type": "text/parameters"}, body)
        ask("FLUSH", "/1", {"RTP-Info": "seq=70000;rtptime=5"})
        self.assertIsNotNone(self.rx.wait("EV volume -12.5"))
        time.sleep(0.1)
        self.alive()


if __name__ == "__main__":
    unittest.main(verbosity=2)
