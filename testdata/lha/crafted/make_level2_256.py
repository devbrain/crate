#!/usr/bin/env python3
"""Writes LHA archives of stored (-lh0-) members with level 2 headers, one of them
padded by a comment extension to exactly 256 bytes, so that its first byte is 0.

  first256.lzh   two members; the first header is 256 bytes
  second256.lzh  three members; the second header is 256 bytes

Run from this directory: python3 make_level2_256.py
"""
import struct


def crc16(data, crc=0):
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def extension(kind, data):
    # Type, data, then the size of the next extension, filled in by header().
    return bytes([kind]) + data


def header(name, data, size=None):
    """A level 2 header for a stored member, `size` bytes long if given."""
    exts = [extension(0x00, b"\0\0"), extension(0x01, name)]
    base = 26  # fields, OS ID and the first extension's size
    length = base + sum(len(e) + 2 for e in exts)
    if size is not None:
        pad = size - length - 3  # a comment extension: type, data, next size
        assert pad >= 0
        exts.append(extension(0x3F, b"x" * pad))
        length = size
    fields = b"-lh0-" + struct.pack("<IIIBB", len(data), len(data), 1700000000, 0x20, 2)
    fields += struct.pack("<H", crc16(data)) + b"U"
    out = bytearray(struct.pack("<H", length) + fields)
    sizes = [len(e) + 2 for e in exts] + [0]
    out += struct.pack("<H", sizes[0])
    for e, next_size in zip(exts, sizes[1:]):
        out += e + struct.pack("<H", next_size)
    assert len(out) == length, (len(out), length)
    # The common extension holds the CRC-16 of the whole header, computed with it zeroed.
    at = base + 1
    out[at:at + 2] = struct.pack("<H", crc16(bytes(out)))
    return bytes(out) + data


def archive(members):
    return b"".join(header(*m) for m in members) + b"\0"


A = (b"a.txt", b"The first member.\n")
B = (b"b.txt", b"The second member, after a header of its own.\n")
C = (b"c.txt", b"The third.\n")

with open("first256.lzh", "wb") as f:
    f.write(archive([A + (256,), B]))
with open("second256.lzh", "wb") as f:
    f.write(archive([A, B + (256,), C]))
