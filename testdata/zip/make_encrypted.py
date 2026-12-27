#!/usr/bin/env python3
"""Regenerate the encrypted ZIP archives in this directory: python3 -I make_encrypted.py

Each holds a.txt, stored and encrypted, then b.txt, stored in clear ("hello\\n" both):

  zipcrypto.zip  a.txt with traditional PKWARE encryption: a 12-byte encryption header
                 before the data
  aes.zip        a.txt with WinZip AES-256 (method 99, extra field 0x9901): salt and
                 password check before the data, an authentication code after it

The encrypted bytes are placeholders; nothing here decrypts.
"""
import os
import struct
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
CONTENT = b"hello\n"
DOS_DATE = (2020 - 1980) << 9 | 1 << 5 | 1


def member(name, flags, method, crc, data, extra=b""):
    fields = struct.pack("<HHHHHIII", 20, flags, method, 0, DOS_DATE, crc, len(data), len(CONTENT))
    local = b"PK\x03\x04" + fields + struct.pack("<HH", len(name), len(extra)) + name + extra
    central = (b"PK\x01\x02" + struct.pack("<H", 20) + fields + struct.pack("<HHHHHII", len(name), len(extra), 0, 0, 0, 0, 0) +
               name + extra)
    return local + data, central


def archive(first):
    plain = member(b"b.txt", 0, 0, zlib.crc32(CONTENT), CONTENT)
    out, directory = b"", b""
    for local, central in (first, plain):
        directory += central[:42] + struct.pack("<I", len(out)) + central[46:]
        out += local
    end = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 2, 2, len(directory), len(out), 0)
    return out + directory + end


def zipcrypto():
    return archive(member(b"a.txt", 0x1, 0, zlib.crc32(CONTENT), bytes(12) + CONTENT))


def aes():
    extra = struct.pack("<HHH", 0x9901, 7, 2) + b"AE" + struct.pack("<BH", 3, 0)
    return archive(member(b"a.txt", 0x1, 99, 0, bytes(16) + bytes(2) + CONTENT + bytes(10), extra))


if __name__ == "__main__":
    for name, make in (("zipcrypto.zip", zipcrypto), ("aes.zip", aes)):
        with open(os.path.join(HERE, name), "wb") as f:
            f.write(make())
