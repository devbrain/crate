#!/usr/bin/env python3
"""Regenerate test_m5.sit in this directory: python3 -I make_m5.py

A classic StuffIt archive (SIT!) with one member, GPL-2, whose data fork uses method 5.
The fork holds the compressed bytes of the level-0 -lh1- member of
../lha/lha_os2_208/lh1.lzh unchanged, and declares that member's size and CRC-16
(IBM, initial value 0, as both formats use). The member header carries its own CRC-16
and the archive header its size, so `lsar -t` passes the file, and unar extracts the
same text from it as from lh1.lzh: The Unarchiver reads method 5 with its -lh1-
decoder.
"""
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))


def crc16(data):
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0xA001 if crc & 1 else 0)
    return crc


def main():
    with open(os.path.join(HERE, "..", "lha", "lha_os2_208", "lh1.lzh"), "rb") as f:
        lzh = f.read()
    # Level-0 header: its size at 0, method at 2, packed and original sizes at 7 and
    # 11, the level at 20, the name length at 21, then the name and the CRC-16.
    header_size = lzh[0]
    assert lzh[2:7] == b"-lh1-" and lzh[20] == 0
    packed_size, size = struct.unpack("<II", lzh[7:15])
    name_length = lzh[21]
    name = lzh[22:22 + name_length]
    (crc,) = struct.unpack("<H", lzh[22 + name_length:24 + name_length])
    packed = lzh[2 + header_size:2 + header_size + packed_size]
    assert len(packed) == packed_size

    member = bytearray(112)
    member[0] = 0                      # resource fork: none
    member[1] = 5                      # data fork: method 5
    member[2] = len(name)
    member[3:3 + len(name)] = name
    member[66:70] = b"TEXT"
    member[70:74] = b"ttxt"
    struct.pack_into(">IIIIHH", member, 84, 0, size, 0, len(packed), 0, crc)
    struct.pack_into(">H", member, 110, crc16(member[:110]))
    body = bytes(member) + packed

    head = bytearray(22)
    head[0:4] = b"SIT!"
    struct.pack_into(">HI", head, 4, 1, 22 + len(body))
    head[10:14] = b"rLau"
    head[14] = 1
    with open(os.path.join(HERE, "test_m5.sit"), "wb") as f:
        f.write(bytes(head) + body)


if __name__ == "__main__":
    main()
