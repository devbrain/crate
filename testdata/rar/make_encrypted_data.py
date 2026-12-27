#!/usr/bin/env python3
"""Regenerate v5_encrypted_data.rar: python3 -I make_encrypted_data.py

A RAR5 archive whose first member, a.txt, has an encryption record, a modification
time and 16 bytes of placeholder data (headers in clear, as `rar a -p`), followed by two
stored members, b.txt and c.txt ("hello\\n"), and the end of archive header.
"""
import os
import struct
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
SIG5 = b"Rar!\x1a\x07\x01\x00"
CONTENT = b"hello\n"


def vint(value):
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


# CRC-32 of the size field and the header, the size, then the header.
def header(body):
    size = vint(len(body))
    return struct.pack("<I", zlib.crc32(size + body)) + size + body


def file_fields(name, unpacked, crc):
    return vint(0x4) + vint(unpacked) + vint(0) + struct.pack("<I", crc) + vint(0) + vint(0) + vint(len(name)) + name


def stored(name):
    return header(vint(2) + vint(2) + vint(len(CONTENT)) + file_fields(name, len(CONTENT), zlib.crc32(CONTENT))) + CONTENT


def encrypted(name):
    crypt = vint(1) + vint(0) + vint(0) + bytes([15]) + bytes(32)  # type, version, flags, KDF count, salt, IV
    # libarchive accepts an extra area only when it parses one of its records, as the
    # modification time `rar` writes after the encryption record.
    mtime = vint(3) + vint(0x3) + struct.pack("<I", 0)  # type, Unix time with mtime, mtime
    area = vint(len(crypt)) + crypt + vint(len(mtime)) + mtime
    data = bytes(16)
    body = vint(2) + vint(3) + vint(len(area)) + vint(len(data)) + file_fields(name, len(CONTENT), 0) + area
    return header(body) + data


def archive():
    main = header(vint(1) + vint(0) + vint(0))
    end = header(vint(5) + vint(0) + vint(0))
    return SIG5 + main + encrypted(b"a.txt") + stored(b"b.txt") + stored(b"c.txt") + end


if __name__ == "__main__":
    with open(os.path.join(HERE, "v5_encrypted_data.rar"), "wb") as f:
        f.write(archive())
