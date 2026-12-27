#!/usr/bin/env python3
"""Regenerate dirs.ace in this directory: python3 -I make_dirs.py

dirs.ace holds two stored members written to the ACE 2.0 header layout: the directory D
(attribute 0x10, no data) and D\\f.txt ("hello\\n", attribute 0x20), whose name keeps the DOS
path separator as ACE stores it. Stamps are zero. Block CRCs are the low 16 bits of ACE's
CRC-32, which is the standard CRC-32 without the final inversion.
"""
import os, struct, zlib


def ace_crc32(data):
    return zlib.crc32(data) ^ 0xFFFFFFFF


def block(body):
    return struct.pack("<HH", ace_crc32(body) & 0xFFFF, len(body)) + body


def file_block(name, attributes, data):
    # type 1, flags, packed and original sizes, time, date, attributes, CRC, stored
    # method and quality, parameters, reserved, name length, name
    body = bytes([1]) + struct.pack("<HIIHHIIBBHHH", 0, len(data), len(data), 0, 0, attributes,
                                    ace_crc32(data), 0, 0, 0, 0, len(name)) + name
    return block(body) + data


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    # type 0, flags, signature, versions 2.0, host Win32, volume 0, creation time 0
    main_header = bytes([0]) + struct.pack("<H", 0) + b"**ACE**" + bytes([20, 20, 2, 0]) + struct.pack("<I", 0)
    with open(os.path.join(here, "dirs.ace"), "wb") as f:
        f.write(block(main_header) + file_block(b"D", 0x10, b"") + file_block(b"D\\f.txt", 0x20, b"hello\n"))


if __name__ == "__main__":
    main()
