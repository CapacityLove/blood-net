"""QPACK of the package against ls-qpack (through pylsqpack), dynamic table included, and against damaged input."""
import random
import subprocess
import sys

import pylsqpack

drive = subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE)


def do(line):
    drive.stdin.write(line.encode() + b"\n")
    drive.stdin.flush()
    out = []
    while (s := drive.stdout.readline()) != b".\n":
        if not s:
            sys.exit(f"the drive stopped at {line[:200]!r}")
        out.append(s.decode().rstrip("\n"))
    return out


def hx(b):
    return b.hex() or "-"


def unhx(s):
    return b"" if s == "-" else bytes.fromhex(s)


def pack(fields):
    return ",".join(hx(n) + "=" + hx(v) for n, v in fields)


def unpack(s):
    if s == "-":
        return []
    return [tuple(unhx(x) for x in f.removeprefix("!").split("=")) for f in s.split(",")]


rnd = random.Random(1)
NAMES = [b"user-agent", b"accept", b"x-trace", b"x-app", b"cookie", b"cache-control", b"content-type", b"server"]


def fields(high=False):
    out = [(b":method", rnd.choice([b"GET", b"POST", b"PATCH"])), (b":scheme", b"https"), (b":authority", b"host%d.example" % rnd.randrange(5)), (b":path", b"/%d" % rnd.randrange(10**6))]
    for _ in range(rnd.randrange(12)):
        value = bytes(rnd.randrange(32, 127) for _ in range(rnd.randrange(60))) if rnd.random() < 0.3 else b"value %d" % rnd.randrange(8)
        if high and rnd.random() < 0.3:
            value = bytes(rnd.randrange(160, 256) for _ in range(rnd.randrange(1, 40)))
        out.append((rnd.choice(NAMES), value))
    return out


ROUNDS = 400


def seen(v):
    """How the package shows a value: bytes that are not UTF-8 become Latin-1."""
    try:
        v.decode()
        return v
    except UnicodeDecodeError:
        return v.decode("latin-1").encode()


dynamic = 0

# Our encoder, their decoder. Encoder stream bytes and acknowledgements arrive late, within what may block.
for table, blocked in [(0, 0), (220, 0), (4096, 0), (4096, 16), (65536, 100)]:
    do(f"qnew {table} {blocked} 4096")
    dec = pylsqpack.Decoder(table, blocked)
    late, acks, waiting = b"", b"", {}
    total = 0
    for i in range(ROUNDS):
        f = fields()
        enc, section = map(unhx, do(f"qencode {4 * i} {pack(f)}")[0].split())
        total += len(section) + len(enc)
        late += enc
        try:
            ack, got = dec.feed_header(4 * i, section)
            acks += ack
            assert got == f, (got, f)
        except pylsqpack.StreamBlocked:
            waiting[4 * i] = f
            assert len(waiting) <= blocked
        if blocked == 0 or rnd.random() < 0.3:
            n = len(late) if blocked == 0 else rnd.randrange(len(late) + 1)
            for s in dec.feed_encoder(late[:n]):
                ack, got = dec.resume_header(s)
                acks += ack
                assert got == waiting.pop(s)
            late = late[n:]
        if rnd.random() < 0.5:
            assert do(f"qfeed {hx(acks)}") == []
            acks = b""
    for s in dec.feed_encoder(late):
        ack, got = dec.resume_header(s)
        acks += ack
        assert got == waiting.pop(s)
    assert not waiting
    assert do(f"qfeed {hx(acks)}") == []
    print(f"ok   our encoder, ls-qpack decoder: table {table}, blocked {blocked}, {total // ROUNDS} bytes a section")

# Their encoder, our decoder.
for table, blocked in [(0, 0), (220, 0), (4096, 0), (4096, 16), (65536, 100)]:
    do(f"dnew {table}")
    enc = pylsqpack.Encoder()
    assert do(f"dfeed {hx(enc.apply_settings(table, blocked))}") == []
    late, waiting = b"", {}

    def section(i, b, f):
        r = do(f"dsection {i} {hx(b)}")[0]
        if r == "blocked":
            return False
        assert r.startswith("fields "), r
        assert unpack(r[7:]) == [(n, seen(v)) for n, v in f], (r, f)
        return True

    def retry():
        for s in list(waiting):
            if section(s, *waiting[s]):
                del waiting[s]

    for i in range(ROUNDS):
        f = fields(high=True)
        e, b = enc.encode(4 * i, f)
        late += e
        dynamic += len(e) > 0
        if blocked == 0 or rnd.random() < 0.3:
            n = len(late) if blocked == 0 else rnd.randrange(len(late) + 1)
            assert do(f"dfeed {hx(late[:n])}") == []
            late = late[n:]
            retry()
        if not section(4 * i, b, f):
            assert blocked > 0
            waiting[4 * i] = (b, f)
        if rnd.random() < 0.5:
            enc.feed_decoder(unhx(do("dtake")[0]))
    assert do(f"dfeed {hx(late)}") == []
    retry()
    assert not waiting
    enc.feed_decoder(unhx(do("dtake")[0]))
    print(f"ok   ls-qpack encoder, our decoder: table {table}, blocked {blocked}")
assert dynamic > 100, "the dynamic table was not used"

# Damaged sections: we may differ from ls-qpack only in what a value may contain, so the verdicts have to agree.
accepted = empty = lenient = 0
for i in range(6000):
    f = fields()
    _, b = pylsqpack.Encoder().encode(0, f)
    b = bytearray(b)
    for _ in range(rnd.randrange(1, 4)):
        k = rnd.randrange(3)
        at = rnd.randrange(len(b)) if b else 0
        if k == 0 and b:
            b[at] = rnd.randrange(256)
        elif k == 1:
            del b[at:]
        else:
            b.insert(at, rnd.randrange(256))
    do("dnew 0")
    ours = do(f"dsection 0 {hx(b)}")[0]
    try:
        _, theirs = pylsqpack.Decoder(0, 0).feed_header(0, bytes(b))
    except (pylsqpack.DecompressionFailed, pylsqpack.StreamBlocked):
        theirs = None
    if len(b) > 1 and b[0] == 0 and b[1] & 0x80:
        # A negative base is invalid (RFC 9204, 4.5.1.2), but ls-qpack lets it pass.
        assert not ours.startswith("fields ")
        lenient += 1
    elif ours == "fields -":
        # A section without fields is valid (RFC 9204, 4.5), but ls-qpack refuses it.
        empty += 1
        assert theirs is None
    elif ours.startswith("fields "):
        assert theirs is not None, (bytes(b).hex(), ours)
        accepted += 1
        # Values that are not UTF-8 are handed over as Latin-1.
        for (n, v), (tn, tv) in zip(unpack(ours[7:]), theirs, strict=True):
            for x, y in ((n, tn), (v, tv)):
                try:
                    y.decode()
                except UnicodeDecodeError:
                    x = x.decode().encode("latin-1")
                assert x == y, (x, y)
    else:
        assert theirs is None, (bytes(b).hex(), ours, theirs)
print(f"ok   {6000 - empty - lenient} damaged sections: same verdict as ls-qpack, {accepted} still valid; {empty + lenient} where the standard differs from it")

# Damaged table streams must not stop the program.
for i in range(1500):
    do("dnew 4096")
    enc = pylsqpack.Encoder()
    b = bytearray(enc.apply_settings(4096, 16))
    sections = []
    for k in range(4):
        e, s = enc.encode(4 * k, fields())
        b += e
        sections.append(s)
    for _ in range(rnd.randrange(1, 4)):
        b[rnd.randrange(len(b))] = rnd.randrange(256)
    if do(f"dfeed {hx(b)}"):
        continue
    for k, s in enumerate(sections):
        do(f"dsection {4 * k} {hx(s)}")
print("ok   1500 damaged encoder streams")
drive.stdin.close()
assert drive.wait() == 0
