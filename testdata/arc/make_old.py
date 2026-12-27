#!/usr/bin/env python3
"""Regenerate old.arc in this directory: python3 -I make_old.py

old.arc holds two members stored with ARC method 1, the original stored method, whose
header is 25 bytes: marker 0x1A, method, a 13-byte name, the packed size, DOS date and time
and the CRC-16, without the original-size field that methods 2 and up add. unar extracts
A.TXT ("first file\\n") and B.TXT ("second\\n"); lsar lists both, 2025-11-14 12:00:00.
"""
import os, struct

DATE, TIME = 0x5B6E, 0x6000  # 2025-11-14 12:00:00


def crc16(data, crc=0):
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def member(name, content):
    return (b"\x1a\x01" + name.ljust(13, b"\0") +
            struct.pack("<IHHH", len(content), DATE, TIME, crc16(content)) + content)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "old.arc"), "wb") as f:
        f.write(member(b"A.TXT", b"first file\n") + member(b"B.TXT", b"second\n") + b"\x1a\x00")


if __name__ == "__main__":
    main()
