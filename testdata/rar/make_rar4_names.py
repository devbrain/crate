#!/usr/bin/env python3
"""Regenerate rar4_names.rar in this directory: python3 -I make_rar4_names.py

A RAR 2.9 archive of stored members whose names are stored in RAR's Unicode encoding: an
OEM name, a zero byte, then a high byte and groups of a flags byte (four 2-bit selectors,
the highest first) and their data. Selector 0 is a byte below 256, 1 a byte with the high
byte above it, 2 a 16-bit unit, 3 a run copied from the OEM name, with a correction added
to each byte when its length has bit 7 set. The names are UTF-16, as on Windows. Every
member's content is its name in UTF-8 (the lone surrogate as the bytes ED A0 80).

  a<U+1F600>.txt   a surrogate pair, as two 16-bit units
  Grö<U+00DF>e-<U+65E5><U+672C><U+8A9E>.txt
                   every selector, several groups
  <U+00C0><U+00C1><U+00C2>.txt
                   a run copied from the OEM name with a correction
  x<U+D800>y.txt   a high surrogate without its pair

7-Zip 23.01 lists the first three names in UTF-8 and the last with ED A0 80. unrar 7.00
on Linux lists the second and third; it shows each surrogate as "?" and extracts the first
and last members as "a" and "x". `unrar t` tests all four: All OK.
"""
import os
import struct
import zlib

MARKER = b"Rar!\x1a\x07\x00"
unicode_name_flag = 0x0200
payload_size_flag = 0x8000


def block(kind, flags, body):
    head = struct.pack("<BHH", kind, flags, 7 + len(body)) + body
    return struct.pack("<H", zlib.crc32(head) & 0xFFFF) + head


def encoded(high, groups):
    """The encoded part: the high byte, then per group of up to four (selector, data)."""
    out = bytes([high])
    for group in groups:
        flags = 0
        for i, (selector, _) in enumerate(group):
            flags |= selector << (6 - 2 * i)
        out += bytes([flags]) + b"".join(data for _, data in group)
    return out


def u16(unit):
    return struct.pack("<H", unit)


NAMES = [
    ("a\U0001F600.txt", b"a??.txt",
     encoded(0, [[(0, b"a"), (2, u16(0xD83D)), (2, u16(0xDE00)), (3, bytes([4 - 2]))]])),
    ("Gr\u00f6\u00dfe-\u65e5\u672c\u8a9e.txt", b"Grose-___.txt",
     encoded(0x65, [[(3, bytes([2 - 2])), (0, b"\xf6"), (0, b"\xdf"), (3, bytes([2 - 2]))],
                    [(1, b"\xe5"), (2, u16(0x672C)), (2, u16(0x8A9E)), (3, bytes([4 - 2]))]])),
    ("\u00c0\u00c1\u00c2.txt", b"@AB.txt",
     encoded(0, [[(3, bytes([0x80 | (3 - 2), 0x80])), (3, bytes([4 - 2]))]])),
    ("x\ud800y.txt", b"x?y.txt",
     encoded(0, [[(0, b"x"), (2, u16(0xD800)), (3, bytes([5 - 2]))]])),
]


def member(name, oem, enc):
    content = name.encode("utf-8", "surrogatepass")
    stored = oem + b"\0" + enc
    # Packed and unpacked size, host OS 2 (Windows), CRC, DOS time, version 2.9, method
    # 0x30 (stored), name size, attributes.
    body = struct.pack("<IIBIIBBHI", len(content), len(content), 2, zlib.crc32(content), 0x5A210000, 29,
                       0x30, len(stored), 0x20) + stored
    return block(0x74, payload_size_flag | unicode_name_flag, body) + content


def main():
    data = MARKER + block(0x73, 0, bytes(6))
    for name, oem, enc in NAMES:
        data += member(name, oem, enc)
    data += block(0x7B, 0x4000, b"")
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "rar4_names.rar"), "wb") as f:
        f.write(data)


if __name__ == "__main__":
    main()
