#!/usr/bin/env python3
"""Regenerate the RAR 4 archives rar4_*.rar in this directory: python3 -I make_rar4_members.py

Each archive holds one member written on a Unix host, so the member's mode is its attributes
as stored; header CRCs are right.
- rar4_untyped.rar, rar4_untyped_bad_crc.rar, rar4_chardev_bad_crc.rar: ppm_test.rar's member
  (testfile.txt, 12 bytes compressed with PPMd) moved to a Unix host, with the mode 0644 (no
  file type) or 020644 (a character device). The *_bad_crc archives store the file CRC-32 with
  its lowest bit flipped.
- rar4_short.rar: a stored member, f.bin, a regular file (mode 0100644) that declares 70000
  bytes and stores 16, the bytes 1 to 16, with their CRC-32.
unrar treats every member as a regular file: it extracts rar4_untyped.rar and the 16 bytes of
rar4_short.rar, and reports a checksum error for the two *_bad_crc archives.
"""
import os
import struct
import zlib

MARKER = b"Rar!\x1a\x07\x00"
FILE_HEADER = 0x74


def block(kind, flags, body):
    head = struct.pack("<BHH", kind, flags, 7 + len(body)) + body
    return struct.pack("<H", zlib.crc32(head) & 0xFFFF) + head


def moved_to_unix(source, mode, crc_flip=0):
    """`source` with its first member's host OS Unix, attributes `mode`, file CRC ^ crc_flip."""
    data = bytearray(source)
    at = data.find(MARKER) + len(MARKER)
    while data[at + 2] != FILE_HEADER:
        flags, size = struct.unpack_from("<HH", data, at + 3)
        at += size + (struct.unpack_from("<I", data, at + 7)[0] if flags & 0x8000 else 0)
    size = struct.unpack_from("<H", data, at + 5)[0]
    data[at + 15] = 3
    struct.pack_into("<I", data, at + 16, struct.unpack_from("<I", data, at + 16)[0] ^ crc_flip)
    struct.pack_into("<I", data, at + 28, mode)
    struct.pack_into("<H", data, at, zlib.crc32(bytes(data[at + 2:at + size])) & 0xFFFF)
    return bytes(data)


def stored(data, declared, mode):
    name = b"f.bin"
    # Packed and unpacked size, host OS 3 (Unix), file CRC, DOS time, version 2.9, method
    # 0x30 (stored), name length, attributes.
    body = struct.pack("<IIBIIBBHI", len(data), declared, 3, zlib.crc32(data), 0x5A000000, 29, 0x30,
                       len(name), mode)
    return (MARKER + block(0x73, 0, bytes(6)) + block(FILE_HEADER, 0x8000, body + name) + data +
            block(0x7B, 0x4000, b""))


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "ppm_test.rar"), "rb") as f:
        ppm = f.read()
    archives = {
        "rar4_untyped.rar": moved_to_unix(ppm, 0o644),
        "rar4_untyped_bad_crc.rar": moved_to_unix(ppm, 0o644, 1),
        "rar4_chardev_bad_crc.rar": moved_to_unix(ppm, 0o020644, 1),
        "rar4_short.rar": stored(bytes(range(1, 17)), 70000, 0o100644),
    }
    for name, data in archives.items():
        with open(os.path.join(here, name), "wb") as f:
            f.write(data)


if __name__ == "__main__":
    main()
