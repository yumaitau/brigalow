"""Makes the test files: harmless macros, signed with a throwaway certificate, in the ways we need Office's opinion on.

    uv run --with pyopenvba --with olefile --with asn1crypto --with cryptography python3 make_samples.py <empty folder>

The key is never saved, so nobody can sign anything else with the certificate."""
import datetime
import hashlib
import io
import pathlib
import shutil
import struct
import sys
import tempfile
import zipfile

import olefile
import pyopenvba
from asn1crypto import algos, cms, core
from asn1crypto import x509 as ax509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from reference import content, decompress, project  # noqa: E402

OUT = pathlib.Path(sys.argv[1])
shutil.rmtree(OUT, ignore_errors=True)
OUT.mkdir(parents=True)

def records(ole):
    d, i = decompress(ole.openstream("VBA/dir").read()), 0
    while i < len(d):
        k, n = struct.unpack_from("<HI", d, i)
        n = 6 if k == 9 else n
        yield k, d[i:i + 2], d[i + 2:i + 6], d[i + 6:i + 6 + n]
        i += 6 + n


key = rsa.generate_private_key(65537, 3072)
now = datetime.datetime.now(datetime.timezone.utc)
subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Brigalow macro test (delete me)")])
cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(False, None), True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), False).sign(key, hashes.SHA256()))
der = cert.public_bytes(serialization.Encoding.DER)

oid = lambda s: core.ObjectIdentifier(s).dump()
seq = lambda *parts: core.Sequence.load(b"\x30" + size(sum(map(len, parts))) + b"".join(parts)).dump()


def size(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, body):
    return bytes([tag]) + size(len(body)) + body


def signature(vba):
    ole = olefile.OleFileIO(io.BytesIO(vba))
    digest = hashlib.sha256(content(ole, True) + project(ole, False, "dir", 1023, True)).digest()
    name = b"2.16.840.1.101.3.4.2.1\0"
    data = struct.pack("<6I", len(name), 0, 32, 24, 24 + len(name), 24 + len(name)) + name + digest
    sha256 = tlv(0x30, oid("2.16.840.1.101.3.4.2.1") + b"\x05\x00")
    spc = tlv(0x30, tlv(0x30, oid("1.3.6.1.4.1.311.2.1.31") + tlv(0x04, struct.pack("<3I", 12, 1, 1))) + tlv(0x30, sha256 + tlv(0x04, data)))
    inner = core.Sequence.load(spc).contents
    attribute = lambda kind, value: tlv(0x30, oid(kind) + tlv(0x31, value))
    attributes = sorted([attribute("1.2.840.113549.1.9.3", oid("1.3.6.1.4.1.311.2.1.4")), attribute("1.2.840.113549.1.9.4", tlv(0x04, hashlib.sha256(inner).digest())),
                         attribute("1.3.6.1.4.1.311.2.1.11", tlv(0x30, oid("1.3.6.1.4.1.311.2.1.21"))), attribute("1.3.6.1.4.1.311.2.1.12", tlv(0x30, b""))])
    signed = key.sign(tlv(0x31, b"".join(attributes)), padding.PKCS1v15(), hashes.SHA256())
    issuer = ax509.Certificate.load(der)
    signer = tlv(0x30, core.Integer(1).dump() + tlv(0x30, issuer.issuer.dump() + core.Integer(issuer.serial_number).dump()) + sha256 + tlv(0xA0, b"".join(attributes))
                 + tlv(0x30, oid("1.2.840.113549.1.1.1") + b"\x05\x00") + tlv(0x04, signed))
    body = tlv(0x30, core.Integer(1).dump() + tlv(0x31, sha256) + tlv(0x30, oid("1.3.6.1.4.1.311.2.1.4") + tlv(0xA0, spc)) + tlv(0xA0, der) + tlv(0x31, signer))
    cmsblob = tlv(0x30, oid("1.2.840.113549.1.7.2") + tlv(0xA0, body))
    # Another library has to agree it's well formed and correctly signed.
    seen = cms.ContentInfo.load(cmsblob)["content"]
    key.public_key().verify(seen["signer_infos"][0]["signature"].native, b"\x31" + seen["signer_infos"][0]["signed_attrs"].dump()[1:], padding.PKCS1v15(), hashes.SHA256())
    store = struct.pack("<I", 0) + b"CERT" + struct.pack("<3I", 0x20, 1, len(der)) + der + struct.pack("<3I", 0, 0, 0)
    at = 44
    head = struct.pack("<9I", len(cmsblob), at, len(store), at + len(cmsblob), 0, at + len(cmsblob) + len(store), 0, 0, at + len(cmsblob) + len(store) + 2)
    return head + cmsblob + store + b"\0\0\0\0"


def attach(path, out):
    z = zipfile.ZipFile(path)
    vba = next(n for n in z.namelist() if n.endswith("vbaProject.bin"))
    folder = vba.rsplit("/", 1)[0]
    blob = signature(z.read(vba))
    rels = (b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" Type="http://schemas.microsoft.com/office/2020/07/relationships/vbaProjectSignatureV3" Target="vbaProjectSignatureV3.bin"/></Relationships>')
    assert f"{folder}/_rels/vbaProject.bin.rels" not in z.namelist() or folder == "word", z.namelist()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as w:
        for item in z.infolist():
            data = z.read(item)
            if item.filename == "[Content_Types].xml":
                mark = b'<Override PartName="/' + folder.encode() + b'/vbaProjectSignatureV3.bin" ContentType="application/vnd.ms-office.vbaProjectSignatureV3"/>'
                data = data.replace(b"</Types>", mark + b"</Types>")
            if item.filename.endswith("vbaProject.bin.rels"):
                data = data.replace(b"</Relationships>", rels[rels.index(b"<Relationship Id"):]).replace(b'Id="rId1" Type="http://schemas.microsoft.com/office/2020', b'Id="rIdBrigalow" Type="http://schemas.microsoft.com/office/2020')
            w.writestr(item.filename, data)
        if f"{folder}/_rels/vbaProject.bin.rels" not in z.namelist():
            w.writestr(f"{folder}/_rels/vbaProject.bin.rels", rels)
        w.writestr(f"{folder}/vbaProjectSignatureV3.bin", blob)


def strip(vba):
    """Takes out everything Office compiled earlier, so it has to start again from the source that was read."""
    from pyopenvba.cfb import CFB
    from pyopenvba.vba import compress
    ole, box = olefile.OleFileIO(io.BytesIO(vba)), CFB.from_bytes(vba)
    old, new, i, name = decompress(ole.openstream("VBA/dir").read()), bytearray(), 0, None
    while i < len(old):
        kind, n = struct.unpack_from("<HI", old, i)
        n = 6 if kind == 0x09 else n
        head, value = old[i:i + 6], old[i + 6:i + 6 + n]
        i += 6 + n
        if kind == 0x32:
            name = value.decode("utf-16-le")
        if kind == 0x31:
            box.write_stream_in_storage("VBA", name, ole.openstream("VBA/" + name).read()[struct.unpack("<I", value)[0]:])
            value = b"\0\0\0\0"
        new += head + value
    box.write_stream_in_storage("VBA", "dir", compress(bytes(new)))
    box.write_stream_in_storage("VBA", "_VBA_PROJECT", b"\xcc\x61\xff\xff\0\0\0")
    for stream in ole.listdir():
        if stream[-1].startswith("__SRP_"):
            box.remove_stream_in_storage("VBA", stream[-1])
    return box.to_bytes()


def stripped(path, out):
    z = zipfile.ZipFile(path)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as w:
        for item in z.infolist():
            data = z.read(item)
            w.writestr(item.filename, strip(data) if item.filename.endswith("vbaProject.bin") else data)


EXCEL = 'Private Sub Workbook_Open()\r\n    Worksheets(1).Range("A1").Value = "THE MACRO RAN: {}"\r\nEnd Sub\r\n'
WORD = 'Private Sub Document_Open()\r\n    ActiveDocument.Range.Text = "THE MACRO RAN: {}"\r\nEnd Sub\r\n'


def make(kind, code, path):
    with kind.create_new(str(path)) as f:
        module = "ThisWorkbook" if kind is pyopenvba.ExcelFile else "ThisDocument"
        f.set_module(module, code)
        f.save()


work = pathlib.Path(tempfile.mkdtemp())
for label, kind, code, ext in (("Excel", pyopenvba.ExcelFile, EXCEL, "xlsm"), ("Word", pyopenvba.WordFile, WORD, "docm")):
    plain = work / f"plain.{ext}"
    make(kind, code.format("signed by Brigalow"), plain)
    clean = work / f"clean.{ext}"
    stripped(plain, clean)
    attach(clean, OUT / f"1 {label} - signed.{ext}")
    attach(plain, OUT / f"4 {label} - spare, only if file 1 fails.{ext}")
    # The signature from the file above, on a file whose macro is different.
    other = work / f"other.{ext}"
    make(kind, code.format("CHANGED after signing. This should not have run"), other)
    a, b = zipfile.ZipFile(OUT / f"1 {label} - signed.{ext}"), zipfile.ZipFile(other)
    with zipfile.ZipFile(OUT / f"2 {label} - changed after signing.{ext}", "w", zipfile.ZIP_DEFLATED) as w:
        for n in a.namelist():
            w.writestr(n, b.read(n) if n.endswith("vbaProject.bin") else a.read(n))
    make(kind, code.format("not signed. This should not have run"), OUT / f"3 {label} - not signed.{ext}")
(OUT / "Brigalow macro test certificate.cer").write_bytes(der)
for f in sorted(OUT.iterdir()):
    if f.suffix == ".cer":
        continue
    z = zipfile.ZipFile(f)
    assert z.testzip() is None
    vba = z.read(next(n for n in z.namelist() if n.endswith("vbaProject.bin")))
    ole = olefile.OleFileIO(io.BytesIO(vba))
    names = ["/".join(s) for s in ole.listdir()]
    digest = hashlib.sha256(content(ole, True) + project(ole, False, "dir", 1023, True)).digest()
    v3 = [n for n in z.namelist() if n.endswith("SignatureV3.bin")]
    starts = [struct.unpack("<I", v)[0] for k, a, s, v in records(ole) if k == 0x31]
    print(f"{f.name}: signature", ("matches the code" if digest in z.read(v3[0]) else "DOES NOT match the code") if v3 else "none", "| compiled copy:", len(ole.openstream("VBA/_VBA_PROJECT").read()), "byte header,", sum("__SRP" in n for n in names), "cache streams, code starts at", starts)
