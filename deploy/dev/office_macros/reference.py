"""A second opinion on Office macro signatures, separate from Brigalow's own code. See docs/decisions/0006-office-macros.md.

    uv run --with olefile python3 reference.py <folder of files signed by Office>

Works out each file's V3 hash and compares it with the one Office signed. Only ever reads the files."""
import hashlib
import io
import itertools
import pathlib
import struct
import sys
import zipfile

import olefile


def decompress(data):
    """[MS-OVBA] 2.4.1"""
    assert data[0] == 1, "not a compressed container"
    out, i = bytearray(), 1
    while i < len(data):
        head = struct.unpack_from("<H", data, i)[0]
        end, i = min(len(data), i + (head & 0xFFF) + 3), i + 2
        if not head & 0x8000:
            out += data[i:i + 4096]
            i += 4096
            continue
        start = len(out)
        while i < end:
            flags, i = data[i], i + 1
            for bit in range(8):
                if i >= end:
                    break
                if not flags >> bit & 1:
                    out.append(data[i])
                    i += 1
                    continue
                token, i = struct.unpack_from("<H", data, i)[0], i + 2
                size = max((len(out) - start - 1).bit_length(), 4)
                length, back = (token & (0xFFFF >> size)) + 3, (token >> 16 - size) + 1
                for _ in range(length):
                    out.append(out[-back])
    return bytes(out)


class Reader:
    def __init__(self, data):
        self.d, self.i = data, 0

    def take(self, n):
        assert self.i + n <= len(self.d), "short"
        self.i += n
        return self.d[self.i - n:self.i]

    def peek(self):
        return struct.unpack_from("<H", self.d, self.i)[0] if self.i + 2 <= len(self.d) else None

    def sized(self):
        size = self.take(4)
        return size, self.take(struct.unpack("<I", size)[0])


CODEPAGE = "cp1252"
DEFAULTS = [b'Attribute VB_Base = "0{00020820-0000-0000-C000-000000000046}"', b"Attribute VB_GlobalNameSpace = False", b"Attribute VB_Creatable = False",
            b"Attribute VB_PredeclaredId = True", b"Attribute VB_Exposed = True", b"Attribute VB_TemplateDerived = False", b"Attribute VB_Customizable = True"]


def content(ole, nested=False):
    r, out = Reader(decompress(ole.openstream("VBA/dir").read())), bytearray()

    def expect(kind):
        got = r.take(2)
        assert struct.unpack("<H", got)[0] == kind, f"wanted {kind:#x}, got {got.hex()} at {r.i}"
        return got

    def simple(kind, keep_value):
        a = expect(kind)
        size, value = r.sized()
        out.extend(a + size + (value if keep_value else b""))

    simple(0x01, False)
    if r.peek() == 0x4A:
        r.take(2), r.sized()
    simple(0x02, True), simple(0x14, True), simple(0x03, False), simple(0x04, True)
    for kind, other, values in ((0x05, 0x40, False), (0x06, 0x3D, False)):
        a = expect(kind)
        s1, v1 = r.sized()
        b = expect(other)
        s2, v2 = r.sized()
        out.extend(a + s1 + b + s2)
    simple(0x07, False), simple(0x08, True)
    out.extend(expect(0x09) + r.take(4) + r.take(4) + r.take(2))
    if r.peek() == 0x0C:
        a = expect(0x0C)
        s1, v1 = r.sized()
        b = expect(0x3C)
        s2, v2 = r.sized()
        out.extend(a + s1 + v1 + b + s2 + v2)

    def name():
        if r.peek() == 0x16:
            a = r.take(2)
            s, v = r.sized()
            out.extend(a + s + v)
        if r.peek() == 0x3E:
            a = r.take(2)
            s, v = r.sized()
            out.extend(a + s + v)

    def control(keep=True):
        mark = len(out)
        a = expect(0x2F)
        r.take(4)
        s, v = r.sized()
        out.extend(a + s + v + r.take(4) + r.take(2))
        name()
        b = expect(0x30)
        r.take(4)
        s, v = r.sized()
        out.extend(b + s + v + r.take(4) + r.take(2) + r.take(16) + r.take(4))
        if not keep:
            del out[mark:]

    while r.peek() != 0x0F:
        name()
        kind = r.peek()
        if kind == 0x2F:
            control()
        elif kind == 0x33:
            a = r.take(2)
            s, v = r.sized()
            out.extend(a + s + v)
            if r.peek() == 0x2F:
                control(nested)
        elif kind == 0x0D:
            a = r.take(2)
            r.take(4)
            s, v = r.sized()
            out.extend(a + s + v.decode(CODEPAGE).encode("utf-16-le") + r.take(4) + r.take(2))
        elif kind == 0x0E:
            a = r.take(2)
            r.take(4)
            s1, v1 = r.sized()
            s2, v2 = r.sized()
            out.extend(a + s1 + v1 + s2 + v2 + r.take(4) + r.take(2))
        else:
            raise AssertionError(f"unknown reference {kind:#x}")
    a = expect(0x0F)
    s, v = r.sized()
    out.extend(a + s)
    a = expect(0x13)
    s, _ = r.sized()
    out.extend(a + s)
    count = struct.unpack("<H", v)[0]
    for _ in range(count):
        m = {}
        while True:
            kind = r.peek()
            raw = r.take(2)
            if kind == 0x2B:
                r.take(4)
                break
            size, value = r.sized()
            m[kind] = (raw + size, value)
        if 0x21 in m:
            out.extend(m[0x21][0])
        for k in (0x25, 0x28):
            if k in m:
                out.extend(m[k][0])
        stream = m[0x32][1].decode("utf-16-le")
        text = decompress(ole.openstream("VBA/" + stream).read()[struct.unpack("<I", m[0x31][1])[0]:])
        lines, line, last = [], bytearray(), None
        for c in text:
            if c == 13 or c == 10 and last != 13:
                lines.append(bytes(line))
                line = bytearray()
            elif not (c == 10 and last == 13):
                line.append(c)
            last = c
        named = False
        for l in lines:
            if not l.lower().startswith(b"attribute"):
                named = True
                out.extend(l + b"\n")
            elif l.lower().startswith(b"attribute vb_name = "):
                continue
            elif l not in DEFAULTS:
                named = True
                out.extend(l + b"\n")
        if named:
            out.extend((m[0x47][1] if 0x47 in m else m[0x19][1]) + b"\n")
    out.extend(r.take(2) + r.take(4))
    return bytes(out)


def storage(ole, name, order, block):
    """A form's own storage. The order and padding are what we're finding out."""
    out = bytearray()

    def walk(node):
        kids = list(node.kids)
        if order == "dir":
            kids.sort(key=lambda k: k.sid)
        for k in kids:
            if k.entry_type == olefile.STGTY_STORAGE:
                walk(k)
            else:
                data = ole._open(k.isectStart, k.size).read()
                if block:
                    for i in range(0, len(data), block):
                        out.extend(data[i:i + block].ljust(block, b"\0"))
                else:
                    out.extend(data)
    walk(next(k for k in ole.root.kids if k.name.lower() == name.lower()))
    return bytes(out)


def project(ole, quotes, order, block, host):
    text, out, section = ole.openstream("PROJECT").read(), bytearray(), None
    for line in text.replace(b"\r\n", b"\n").split(b"\n"):
        if line.startswith(b"["):
            section = line
            if line == b"[Host Extender Info]":
                out.extend(b"Host Extender Info")
            continue
        if section == b"[Host Extender Info]":
            out.extend(line)
            continue
        if section or b"=" not in line:
            continue
        key, value = line.split(b"=", 1)
        if key == b"BaseClass":
            out.extend(storage(ole, value.strip(b'"').decode("latin1"), order, block))
        if key in (b"ID", b"Document", b"CMG", b"DPB", b"GC"):
            continue
        out.extend(key + (value if quotes else value.strip(b'"')))
    return bytes(out)


if __name__ == "__main__":
    for f in sorted(pathlib.Path(sys.argv[1]).iterdir()):
        z = zipfile.ZipFile(f)
        where = next((n for n in z.namelist() if n.endswith("vbaProjectSignatureV3.bin")), None)
        if not where:
            continue
        blob = z.read(where)
        size, offset = struct.unpack_from("<II", blob, 0)
        raw = blob[offset - 8:offset - 8 + size]
        name, algorithm = next((n, a) for n, a in ((b"2.16.840.1.101.3.4.2.1\0", "sha256"), (b"1.3.14.3.2.26\0", "sha1")) if n in raw)
        at = raw.index(name) - 24
        _, _, s, _, _, so = struct.unpack_from("<6I", raw, at)
        want = raw[at + so:at + so + s]
        ole = olefile.OleFileIO(io.BytesIO(z.read(where.replace("SignatureV3", ""))))
        hits = []
        for quotes, order, block, nested in itertools.product((False, True), ("dir", "name"), (0, 1023), (False, True)):
            if hashlib.new(algorithm, content(ole, nested) + project(ole, quotes, order, block, True)).digest() == want:
                hits.append(("quotes" if quotes else "no quotes", order, block, "nested" if nested else "flat"))
        print(f.name, algorithm, "Office says", want.hex()[:24], "| MATCH" if hits else "| no match", hits[:4])
