#!/usr/bin/env python3
"""Regenerate lzh_overrun.arj in this directory: python3 -I make_lzh_overrun.py

lzh_overrun.arj holds one method 1 member, f.txt, that declares 100 bytes while its
stream decodes to 1 MiB. The stream is one LH6 block of 4096 codes whose trees each hold
a single symbol, so a code takes no bits: the literal tree's symbol 509 is a 256-byte
match and the offset tree's symbol 0 copies the byte before, which starts as the
window's space. The member's CRC-32 is that of the whole 1 MiB of spaces, so only the
declared size tells that the stream runs on past the member. The headers follow
make_pad4.py's.
"""
import os, struct, zlib

CODES = 4096
DECLARED = 100


def lh6_block(codes):
    bits = []

    def put(value, count):
        bits.extend((value >> i) & 1 for i in range(count - 1, -1, -1))

    put(codes, 16)          # codes in the block
    put(0, 5); put(0, 5)    # code length tree: one symbol, 0
    put(0, 9); put(509, 9)  # literal tree: one symbol, a 256-byte match
    put(0, 5); put(0, 5)    # offset tree: one symbol, distance 1
    bits.extend([0] * (-len(bits) % 8))
    return bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8))


def basic_header(fixed, extra, name, comment=b""):
    """One ARJ basic header: id, size, fields, name, comment, CRC, no extensions."""
    body = bytes([1 + len(fixed) + len(extra)]) + fixed + extra + name + b"\0" + comment + b"\0"
    return (b"\x60\xea" + struct.pack("<H", len(body)) + body +
            struct.pack("<I", zlib.crc32(body)) + struct.pack("<H", 0))


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    payload = lh6_block(CODES)
    decoded = b" " * (CODES * 256)
    created = 0x6646C689
    main_header = basic_header(
        # version 11, needs 1, host 2, flags 0x10, security 0, type 2, garble modifier
        bytes([11, 1, 2, 0x10, 0, 2, 0x9C]) +
        struct.pack("<IIIIHHBB", created, created, 0, 0, 0, 0, 0, 0),
        bytes(4), b"lzh_overrun.arj")
    member = basic_header(
        # method 1, type 0 (binary); time, sizes, CRC-32, name offset, mode, chapters
        bytes([11, 1, 2, 0x10, 1, 0, 0x89]) +
        struct.pack("<IIIIHHBB", 0x66460118, len(payload), DECLARED,
                    zlib.crc32(decoded), 0, 0x11B4, 0, 0),
        # extended position, access and creation times, volume size
        struct.pack("<IIII", 0, 0x6646012B, 0x66460118, 0), b"f.txt")
    with open(os.path.join(here, "lzh_overrun.arj"), "wb") as f:
        f.write(main_header + member + payload + b"\x60\xea\x00\x00")


if __name__ == "__main__":
    main()
