#!/usr/bin/env python3
"""Regenerate the sparse tar archives in this directory: python3 -I make_sparse.py

Each archive holds sparse members of 1 MiB, in one of GNU tar's sparse formats:
<set>_gnu.tar (old GNU, type 'S'), <set>_pax00.tar, <set>_pax01.tar and <set>_pax10.tar
(pax 0.0, 0.1 and 1.0). In the set "sparse", a.bin holds data at its start and in its
middle and ends in a hole, which GNU tar marks with an empty last block; b.bin starts with
a hole and ends with data. In the set "sparse_end", every member ends in a hole: end64k.bin
and end128k.bin hold data that ends at 64 KiB and at 128 KiB, and allhole.bin holds no data
at all, as GNU tar writes a file of zeros. In the set "sparse_empty", data.bin declares a
real size of 0 but maps 512 bytes of data to its start, which GNU tar rejects as an invalid
sparse member. Every data block but a member's last fills whole 512-byte records, as GNU tar
writes them. The byte at offset i of a data block is
i % 251 + 1, so it is never zero, and the holes read as zeros.
"""
import os

SIZE = 1 << 20
# Each set: the real size of its members and their names and data blocks.
SETS = {
    "sparse": (SIZE, [
        ("a.bin", [(0, 1024), (524288, 512), (SIZE, 0)]),
        ("b.bin", [(SIZE - 700, 700)]),
    ]),
    "sparse_end": (SIZE, [
        ("end64k.bin", [(65024, 512), (SIZE, 0)]),
        ("end128k.bin", [(0, 512), (130560, 512), (SIZE, 0)]),
        ("allhole.bin", [(SIZE, 0)]),
    ]),
    "sparse_empty": (0, [
        ("data.bin", [(0, 512)]),
    ]),
}


def data_of(blocks):
    return b"".join(bytes(i % 251 + 1 for i in range(offset, offset + size)) for offset, size in blocks)


def padded(data):
    return data + bytes(-len(data) % 512)


def octal(value, width):
    return b"%0*o\0" % (width - 1, value)


def header(name, size, typeflag, gnu=False, extra=None):
    h = bytearray(512)

    def put(at, field):
        h[at:at + len(field)] = field

    put(0, name.encode())
    put(100, octal(0o644, 8))
    put(108, octal(0, 8))
    put(116, octal(0, 8))
    put(124, octal(size, 12))
    put(136, octal(0, 12))
    h[156] = ord(typeflag)
    put(257, b"ustar  \0" if gnu else b"ustar\x0000")
    for at, field in (extra or {}).items():
        put(at, field)
    put(148, b" " * 8)
    put(148, b"%06o\0 " % sum(h))
    return bytes(h)


def pax_records(pairs):
    out = b""
    for key, value in pairs:
        body = b" %s=%s\n" % (key.encode(), str(value).encode())
        length = len(body) + 1
        while len(b"%d" % length) + len(body) != length:
            length += 1
        out += b"%d" % length + body
    return out


def pax_member(name, records, path, data):
    return (header("PaxHeaders/" + name, len(records), "x") + padded(records) +
            header(path, len(data), "0") + padded(data))


def gnu(name, size, blocks):
    data = data_of(blocks)
    extra = {483: octal(size, 12)}
    for i, (offset, length) in enumerate(blocks):
        extra[386 + 24 * i] = octal(offset, 12)
        extra[398 + 24 * i] = octal(length, 12)
    return header(name, len(data), "S", gnu=True, extra=extra) + padded(data)


def pax00(name, size, blocks):
    pairs = [("GNU.sparse.size", size), ("GNU.sparse.numblocks", len(blocks))]
    for offset, length in blocks:
        pairs += [("GNU.sparse.offset", offset), ("GNU.sparse.numbytes", length)]
    return pax_member(name, pax_records(pairs), name, data_of(blocks))


def pax01(name, size, blocks):
    pairs = [("GNU.sparse.size", size), ("GNU.sparse.numblocks", len(blocks)),
             ("GNU.sparse.map", ",".join("%d,%d" % block for block in blocks))]
    return pax_member(name, pax_records(pairs), name, data_of(blocks))


def pax10(name, size, blocks):
    pairs = [("GNU.sparse.major", 1), ("GNU.sparse.minor", 0), ("GNU.sparse.name", name),
             ("GNU.sparse.realsize", size)]
    sparse_map = b"%d\n" % len(blocks) + b"".join(b"%d\n%d\n" % block for block in blocks)
    return pax_member(name, pax_records(pairs), "GNUSparseFile.0/" + name, padded(sparse_map) + data_of(blocks))


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    for prefix, (size, members) in SETS.items():
        for suffix, member in (("gnu", gnu), ("pax00", pax00), ("pax01", pax01), ("pax10", pax10)):
            archive = b"".join(member(name, size, blocks) for name, blocks in members) + bytes(1024)
            with open(os.path.join(here, "%s_%s.tar" % (prefix, suffix)), "wb") as f:
                f.write(archive)


if __name__ == "__main__":
    main()
