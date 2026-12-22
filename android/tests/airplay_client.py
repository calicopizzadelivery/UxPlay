"""
A small AirPlay sender for test_receiver.py: RTSP, pairing (with and without a
PIN), the fp-setup exchange, SETUP, and the mirroring data stream.

It speaks to receiver_host, which is lib/ on a PC. It is a test tool, not a
player: it knows just enough of the protocol to get a session to the state a
test needs, honestly or otherwise.

SPDX-License-Identifier: GPL-3.0-or-later
"""
import ctypes
import hashlib
import os
import plistlib
import secrets
import socket
import struct
import threading

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SRP_N = int(
    "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050A37329CBB4"
    "A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50E8083969EDB767B0CF60"
    "95179A163AB3661A05FBD5FAAAE82918A9962F0B93B855F97993EC975EEAA80D740ADBF4FF"
    "747359D041D5C33EA71D281E446B14773BCA97B43A23FB801676BD207A436C6481F1D2B907"
    "8717461A5B9D32E688F87748544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB37861"
    "60279004E57AE6AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DB"
    "FBB694B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73", 16)
SRP_G = 2


def sha1(*parts):
    return hashlib.sha1(b"".join(parts)).digest()


def sha512(*parts):
    return hashlib.sha512(b"".join(parts)).digest()


def num(n):
    """A number as srp.c hashes it: big endian, no leading zeros."""
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def raw(public_key):
    return public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)


class Refused(Exception):
    """The receiver answered with something other than 200."""

    def __init__(self, what, status):
        super().__init__(f"{what}: {status}")
        self.status = status


class Rtsp:
    """One control connection."""

    def __init__(self, port, host="127.0.0.1", timeout=5):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.cseq = 0
        self.buf = b""

    def close(self):
        self.sock.close()

    def encode(self, method, url="*", headers=None, body=b"", protocol="RTSP/1.0", cseq=True):
        self.cseq += 1
        lines = [f"{method} {url} {protocol}"]
        if cseq:
            lines.append(f"CSeq: {self.cseq}")
        for k, v in (headers or {}).items():
            lines.append(f"{k}: {v}")
        if body:
            lines.append(f"Content-Length: {len(body)}")
        return "\r\n".join(lines).encode("latin-1") + b"\r\n\r\n" + body

    def send(self, *a, **kw):
        self.sock.sendall(self.encode(*a, **kw))

    def reply(self):
        """Read one response: (status, headers, body). None if the peer closed."""
        while b"\r\n\r\n" not in self.buf:
            d = self.sock.recv(65536)
            if not d:
                return None
            self.buf += d
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        headers = dict(l.split(": ", 1) for l in lines[1:] if ": " in l)
        want = int(headers.get("Content-Length", 0))
        while len(self.buf) < want:
            d = self.sock.recv(65536)
            if not d:
                return None
            self.buf += d
        body, self.buf = self.buf[:want], self.buf[want:]
        return int(lines[0].split(" ")[1]), headers, body

    def request(self, *a, **kw):
        self.send(*a, **kw)
        return self.reply()

    def ok(self, *a, **kw):
        r = self.request(*a, **kw)
        if r is None:
            raise Refused(a[:2], "connection closed")
        if r[0] != 200:
            raise Refused(a[:2], r[0])
        return r


BPLIST = {"Content-Type": "application/x-apple-binary-plist"}


def bplist(d):
    return plistlib.dumps(d, fmt=plistlib.FMT_BINARY)


class Sender:
    """A device: its own identity key, and one control connection at a time."""

    def __init__(self, port, name="Test sender", device_id="02:00:00:00:00:99", key=None, host="127.0.0.1"):
        self.host, self.port = host, port
        self.name = name
        self.device_id = device_id
        self.key = key or ed25519.Ed25519PrivateKey.generate()
        self.shared = None
        self.m3 = None
        self.talking = threading.Lock()  # for a caller with more than one thread
        self.connect()

    def connect(self):
        self.rtsp = Rtsp(self.port, self.host)
        self.shared = None
        return self

    def close(self):
        self.rtsp.close()

    # -- pairing

    def pair_setup(self):
        """The PIN-less pairing's first half: 32 bytes out, the receiver's key back."""
        return self.rtsp.ok("POST", "/pair-setup", body=raw(self.key.public_key()))[2]

    def verify_step1(self, public=None, ecdh_public=None):
        """Returns the raw response (status, headers, body)."""
        self.ecdh = x25519.X25519PrivateKey.generate()
        self.ecdh_pub = ecdh_public or raw(self.ecdh.public_key())
        body = b"\x01\0\0\0" + self.ecdh_pub + (public or raw(self.key.public_key()))
        return self.rtsp.request("POST", "/pair-verify", body=body,
                                 headers={"Content-Type": "application/octet-stream"})

    def verify_step2(self, step1_body):
        theirs = step1_body[:32]
        self.shared = self.ecdh.exchange(x25519.X25519PublicKey.from_public_bytes(theirs))
        k = sha512(b"Pair-Verify-AES-Key", self.shared)[:16]
        iv = sha512(b"Pair-Verify-AES-IV", self.shared)[:16]
        ctr = Cipher(algorithms.AES(k), modes.CTR(iv)).encryptor()
        ctr.update(step1_body[32:96])
        sig = ctr.update(self.key.sign(self.ecdh_pub + theirs))
        return self.rtsp.request("POST", "/pair-verify", body=b"\0\0\0\0" + sig,
                                 headers={"Content-Type": "application/octet-stream"})

    def pair_verify(self):
        r = self.verify_step1()
        if r is None or r[0] != 200 or len(r[2]) != 96:
            raise Refused("pair-verify step 1", r and r[0])
        r = self.verify_step2(r[2])
        if r is None or r[0] != 200:
            raise Refused("pair-verify step 2", r and r[0])

    def pair(self):
        self.pair_setup()
        self.pair_verify()
        return self

    def pin_start(self):
        self.rtsp.ok("POST", "/pair-pin-start")

    def pin_step1(self):
        return self.rtsp.request("POST", "/pair-setup-pin", headers=BPLIST,
                                 body=bplist({"method": "pin", "user": self.device_id}))

    def pin_proof(self, step1_body, pin):
        """srp.c's variant of SRP-6a: SHA-1, 2048 bits, two-part session key."""
        d = plistlib.loads(step1_body)
        salt, big_b = d["salt"], int.from_bytes(d["pk"], "big")
        user = self.device_id.encode()
        x = int.from_bytes(sha1(salt, sha1(user, b":", pin.encode())), "big")
        a = secrets.randbits(256)
        big_a = pow(SRP_G, a, SRP_N)
        k = int.from_bytes(sha1(num(SRP_N), num(SRP_G).rjust(256, b"\0")), "big")
        u = int.from_bytes(sha1(num(big_a).rjust(256, b"\0"), num(big_b).rjust(256, b"\0")), "big")
        s = pow(big_b - k * pow(SRP_G, x, SRP_N), a + u * x, SRP_N)
        self.srp_key = sha1(num(s), b"\0\0\0\0") + sha1(num(s), b"\0\0\0\1")
        hn, hg = sha1(num(SRP_N)), sha1(num(SRP_G))
        proof = sha1(bytes(p ^ q for p, q in zip(hn, hg)), sha1(user),
                     num(int.from_bytes(salt, "big")), num(big_a), num(big_b), self.srp_key)
        return num(big_a), proof

    def pin_step2(self, big_a, proof):
        return self.rtsp.request("POST", "/pair-setup-pin", headers=BPLIST,
                                 body=bplist({"pk": big_a, "proof": proof}))

    def pin_step3(self):
        k = sha512(b"Pair-Setup-AES-Key", self.srp_key)[:16]
        iv = bytearray(sha512(b"Pair-Setup-AES-IV", self.srp_key)[:16])
        iv[15] = (iv[15] + 1) & 0xff
        sealed = AESGCM(k).encrypt(bytes(iv), raw(self.key.public_key()), None)
        return self.rtsp.request("POST", "/pair-setup-pin", headers=BPLIST,
                                 body=bplist({"epk": sealed[:32], "authTag": sealed[32:]}))

    def enter_pin(self, pin):
        """All three steps with a code that is already on screen."""
        r = self.pin_step1()
        if r is None or r[0] != 200:
            raise Refused("pair-setup-pin step 1", r and r[0])
        r = self.pin_step2(*self.pin_proof(r[2], pin))
        if r is None or r[0] != 200:
            raise Refused("pair-setup-pin step 2", r and r[0])
        r = self.pin_step3()
        if r is None or r[0] != 200:
            raise Refused("pair-setup-pin step 3", r and r[0])

    # -- session keys

    def fp_setup(self, mode=0, m3_mode=None, version=3):
        r = self.rtsp.ok("POST", "/fp-setup",
                         body=bytes.fromhex("46504c59") + bytes([version]) +
                         bytes.fromhex("01010000000004") + bytes([2, 0, mode, 0xbb]))
        self.m3 = (bytes.fromhex("46504c59") + bytes([version]) + bytes.fromhex("01030000000098") +
                   bytes([mode if m3_mode is None else m3_mode]) + os.urandom(151))
        assert len(self.m3) == 164
        return r, self.rtsp.request("POST", "/fp-setup", body=self.m3)

    def keys(self, playfair, extra=None):
        """What SETUP 1 says, with a new key."""
        self.ekey, self.eiv = os.urandom(72), os.urandom(16)
        out = ctypes.create_string_buffer(16)
        playfair.playfair_decrypt(ctypes.create_string_buffer(self.m3, 164),
                                  ctypes.create_string_buffer(self.ekey, 72), out)
        self.aes = out.raw
        if self.shared is not None:
            self.aes = sha512(self.aes, self.shared)[:16]
        d = {"deviceID": self.device_id, "name": self.name, "model": "Test1,1",
             "eiv": self.eiv, "ekey": self.ekey, "et": 32,
             "timingProtocol": "NTP", "timingPort": 9}
        d.update(extra or {})
        return d

    def setup_keys(self, playfair, extra=None):
        """SETUP 1. Returns the response plist."""
        r = self.rtsp.ok("SETUP", "rtsp://127.0.0.1/1", headers=BPLIST, body=bplist(self.keys(playfair, extra)))
        return plistlib.loads(r[2])

    def setup_streams(self, *streams):
        """SETUP 2: the raw response."""
        return self.rtsp.request("SETUP", "rtsp://127.0.0.1/1", headers=BPLIST,
                                 body=bplist({"streams": list(streams)}))

    def start_mirror(self, stream_id=1234567890123):
        r = self.setup_streams({"type": 110, "streamConnectionID": stream_id})
        if r is None or r[0] != 200:
            raise Refused("SETUP mirroring", r and r[0])
        port = plistlib.loads(r[2])["streams"][0]["dataPort"]
        if not port:
            raise Refused("SETUP mirroring", "no data port")
        return Mirror(port, self.aes, stream_id, self.host)

    def start_audio(self, **stream):
        d = {"type": 96, "ct": 8, "spf": 480, "audioFormat": 0x1000000, "sr": 44100,
             "controlPort": 9, "usingScreen": True}
        d.update(stream)
        r = self.setup_streams(d)
        if r is None or r[0] != 200:
            raise Refused("SETUP audio", r and r[0])
        s = plistlib.loads(r[2])["streams"][0]
        return Audio(s["dataPort"], s["controlPort"], self.aes, self.eiv, self.host)

    # -- classic RAOP, as Apple Music on a Mac speaks it, but in clear

    def announce(self, rtpmap="L16/44100/2", extra="", **headers):
        """Uncompressed and unencrypted: raopsend sends the same."""
        sdp = ("v=0\r\no=iTunes 1 0 IN IP4 127.0.0.1\r\ns=iTunes\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"
               f"m=audio 0 RTP/AVP 96\r\na=rtpmap:96 {rtpmap}\r\n{extra}").encode()
        return self.rtsp.request("ANNOUNCE", "rtsp://127.0.0.1/1",
                                 {"Content-Type": "application/sdp", **headers}, sdp)

    def setup_classic(self, transport="RTP/AVP/UDP;unicast;mode=record;control_port=9;timing_port=9"):
        """The raw response."""
        return self.rtsp.request("SETUP", "rtsp://127.0.0.1/1", {"Transport": transport})

    def start_classic(self, **headers):
        r = self.announce(**headers)
        if r is None or r[0] != 200:
            raise Refused("ANNOUNCE", r and r[0])
        r = self.setup_classic()
        if r is None or r[0] != 200:
            raise Refused("SETUP classic", r and r[0])
        ports = dict(f.split("=") for f in r[1]["Transport"].split(";") if "=" in f)
        self.rtsp.ok("RECORD", "rtsp://127.0.0.1/1", {"RTP-Info": "seq=1000;rtptime=100000"})
        return Audio(int(ports["server_port"]), int(ports["control_port"]), None, None, self.host)

    def teardown(self, *types):
        body = bplist({"streams": [{"type": t} for t in types]}) if types else bplist({})
        return self.rtsp.request("TEARDOWN", "rtsp://127.0.0.1/1", headers=BPLIST, body=body)


class Mirror:
    """The mirroring data connection: a 128-byte header before each payload."""

    def __init__(self, port, aes, stream_id, host="127.0.0.1"):
        self.port = port
        self.sock = socket.create_connection((host, port), timeout=5)
        k = sha512(b"AirPlayStreamKey%d" % stream_id, aes)[:16]
        iv = sha512(b"AirPlayStreamIV%d" % stream_id, aes)[:16]
        self.ctr = Cipher(algorithms.AES(k), modes.CTR(iv)).encryptor()
        self.clock = 0x100000000

    def close(self):
        self.sock.close()

    def packet(self, kind, payload=b"", size=None, option=0, flags=0, stamp=None, header=b""):
        h = bytearray(128)
        struct.pack_into("<i", h, 0, len(payload) if size is None else size)
        h[4], h[5], h[6], h[7] = kind, flags, option, 1
        struct.pack_into("<Q", h, 8, self.clock if stamp is None else stamp)
        for off in (16, 40, 56):
            struct.pack_into("<ff", h, off, 1920.0, 1080.0)
        h[16:16 + len(header)] = header
        self.sock.sendall(bytes(h) + payload)

    def parameter_sets(self, sps=b"\x67\x64\x00\x28" + b"\x11" * 12, pps=b"\x68\xee\x3c\x80", **kw):
        self.clock += 1 << 28
        self.packet(1, avcc(sps, pps), option=0x16, **kw)

    def video(self, *nals, plain=None, **kw):
        data = plain if plain is not None else b"".join(struct.pack(">I", len(n)) + n for n in nals)
        self.packet(0, self.ctr.update(data), **kw)

    def frame(self, n=200, **kw):
        self.video(b"\x65" + b"\x22" * (n - 1), **kw)


def avcc(sps, pps, sps_len=None, pps_len=None):
    """The avcC record the unencrypted parameter-set packet carries."""
    return (b"\x01" + sps[1:4] + b"\xff\xe1" +
            struct.pack(">H", len(sps) if sps_len is None else sps_len) + sps + b"\x01" +
            struct.pack(">H", len(pps) if pps_len is None else pps_len) + pps)


def hvcc(vps=b"\x40\x01" + b"\x0c" * 20, sps=b"\x42\x01" + b"\x01" * 30, pps=b"\x44\x01" + b"\xc1" * 5,
         sizes=(None, None, None), starts=(b"\xa0\0\1\0", b"\xa1\0\1\0", b"\xa2\0\1\0"), tail=5):
    """An hvc1 sample entry as the receiver expects it: the sets start at 0x75."""
    out = bytearray(0x75)
    out[4:8] = b"hvc1"
    for data, size, start in zip((vps, sps, pps), sizes, starts):
        out += start[:3] + struct.pack(">H", len(data) if size is None else size) + data
    return bytes(out) + b"\0" * tail


class Audio:
    """RTP audio: AES-CBC over the whole 16-byte blocks of each packet."""

    def __init__(self, port, control_port, aes, iv, host="127.0.0.1"):
        self.addr = (host, port)
        self.control = (host, control_port)
        self.aes, self.iv = aes, iv
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.seq, self.ts = 1000, 100000

    def close(self):
        self.sock.close()

    def seal(self, payload):
        if self.aes is None:
            return payload  # a session in clear
        whole = len(payload) // 16 * 16
        enc = Cipher(algorithms.AES(self.aes), modes.CBC(self.iv)).encryptor()
        return enc.update(payload[:whole]) + payload[whole:]

    def send(self, payload, samples=480, sealed=True, marker=False):
        h = struct.pack(">BBHII", 0x80, 0x60 | (0x80 if marker else 0), self.seq & 0xffff,
                        self.ts & 0xffffffff, 0x12345678)
        self.sock.sendto(h + (self.seal(payload) if sealed else payload), self.addr)
        self.seq += 1
        self.ts += samples

    def packet(self, payload, samples=480, sealed=True):
        """The next packet of the sequence, not sent."""
        h = struct.pack(">BBHII", 0x80, 0x60, self.seq & 0xffff, self.ts & 0xffffffff, 0x12345678)
        self.seq += 1
        self.ts += samples
        return h + (self.seal(payload) if sealed else payload)

    def resend(self, packet):
        """What answers a resend request: the packet again, on the control port."""
        self.sock.sendto(struct.pack(">BBH", 0x80, 0xd6, 1) + packet, self.control)

    def resend_request(self, timeout=1):
        """(first, count) of what the receiver says it is missing, or None."""
        self.sock.settimeout(timeout)
        try:
            d = self.sock.recv(2048)
        except socket.timeout:
            return None
        return struct.unpack(">HH", d[4:8]) if d[1] == 0xd5 else None

    def sync(self, first=False, remote_ns=0, lead=0.25):
        """The control channel's once-a-second time mapping: what is sent now is
        to be heard `lead` seconds from remote_ns."""
        sec, frac = divmod(remote_ns, 10 ** 9)
        self.sock.sendto(struct.pack(">BBHIIII", 0x90 if first else 0x80, 0xd4, 7,
                                     (self.ts - int(lead * 44100)) & 0xffffffff, sec & 0xffffffff,
                                     (frac << 32) // 10 ** 9, self.ts & 0xffffffff), self.control)
