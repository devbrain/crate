#!/usr/bin/env python3
"""Regenerate directories.iso in this directory: python3 -I make_directories.py

A plain ISO 9660 image (no Rock Ridge or Joliet) of 2048-byte sectors: the system area,
the primary volume descriptor in sector 16, the terminator in 17, the L and M path tables
in 18 and 19, then the root directory, which lists BIG and DIR. DIR takes one sector and
holds A.TXT; BIG takes two, the second empty, and holds B.TXT. A directory's recorded size
is its extent, 2048 and 4096 bytes, though it holds no file data.
"""
import os

SECTOR = 2048
DATE = bytes([124, 1, 1, 0, 0, 0, 0])  # 2024-01-01 00:00:00 UTC


def both16(value):
    return value.to_bytes(2, "little") + value.to_bytes(2, "big")


def both32(value):
    return value.to_bytes(4, "little") + value.to_bytes(4, "big")


def record(identifier, extent, size, directory):
    body = (bytes([0]) + both32(extent) + both32(size) + DATE + bytes([2 if directory else 0, 0, 0]) +
            both16(1) + bytes([len(identifier)]) + identifier)
    body += bytes(len(body) % 2 == 0)  # Pad the record to an even length
    return bytes([len(body) + 1]) + body


def directory(own, parent, children):
    data = record(b"\0", *own, True) + record(b"\1", *parent, True)
    for child in children:
        data += record(*child)
    return data


def path_table(entries, order):
    out = b""
    for identifier, extent, parent in entries:
        out += bytes([len(identifier), 0]) + extent.to_bytes(4, order) + parent.to_bytes(2, order) + identifier
        out += bytes(len(identifier) % 2)
    return out


def text(value, width):
    return value.encode().ljust(width, b" ")


def main():
    root, dir_, big, a_txt, b_txt, end = 20, 21, 22, 24, 25, 26
    a_data, b_data = b"alpha\n", b"bravo\n"
    paths = [(b"\0", root, 1), (b"BIG", big, 1), (b"DIR", dir_, 1)]
    l_table, m_table = path_table(paths, "little"), path_table(paths, "big")

    pvd = bytearray(SECTOR)
    pvd[0:7] = b"\x01CD001\x01"
    pvd[8:40] = text("", 32)
    pvd[40:72] = text("CRATE", 32)
    pvd[80:88] = both32(end)
    pvd[120:124] = both16(1)
    pvd[124:128] = both16(1)
    pvd[128:132] = both16(SECTOR)
    pvd[132:140] = both32(len(l_table))
    pvd[140:144] = (18).to_bytes(4, "little")
    pvd[148:152] = (19).to_bytes(4, "big")
    pvd[156:190] = record(b"\0", root, SECTOR, True)
    for at, width in ((190, 128), (318, 128), (446, 128), (574, 128), (702, 37), (739, 37), (776, 37)):
        pvd[at:at + width] = text("", width)
    for at in (813, 830, 847, 864):
        pvd[at:at + 17] = b"0" * 16 + b"\0"
    pvd[881] = 1

    sectors = {
        16: bytes(pvd),
        17: b"\xffCD001\x01",
        18: l_table,
        19: m_table,
        root: directory((root, SECTOR), (root, SECTOR),
                        [(b"BIG", big, 2 * SECTOR, True), (b"DIR", dir_, SECTOR, True)]),
        dir_: directory((dir_, SECTOR), (root, SECTOR), [(b"A.TXT;1", a_txt, len(a_data), False)]),
        big: directory((big, 2 * SECTOR), (root, SECTOR), [(b"B.TXT;1", b_txt, len(b_data), False)]),
        a_txt: a_data,
        b_txt: b_data,
    }
    image = bytearray(end * SECTOR)
    for number, data in sectors.items():
        image[number * SECTOR:number * SECTOR + len(data)] = data
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "directories.iso"), "wb") as f:
        f.write(image)


if __name__ == "__main__":
    main()
