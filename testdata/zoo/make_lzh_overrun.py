#!/usr/bin/env python3
"""Regenerate lzh_overrun.zoo in this directory: python3 -I make_lzh_overrun.py

lzh_overrun.zoo holds one -lh5- member, f.txt, that declares 100 bytes while its stream
decodes to 1 MiB. The stream is one LH5 block of 4096 codes whose trees each hold a
single symbol, so a code takes no bits: the literal tree's symbol 509 is a 256-byte match
and the offset tree's symbol 0 copies the byte before, which starts as the window's
space. The member's CRC-16 is that of the whole 1 MiB of spaces, so only the declared
size tells that the stream runs on past the member. As zoo does, the directory ends with
an empty type 2 entry whose next pointer is 0, after the member's data.
"""
import os, struct

CODES = 4096
DECLARED = 100


def lh5_block(codes):
    bits = []

    def put(value, count):
        bits.extend((value >> i) & 1 for i in range(count - 1, -1, -1))

    put(codes, 16)          # codes in the block
    put(0, 5); put(0, 5)    # code length tree: one symbol, 0
    put(0, 9); put(509, 9)  # literal tree: one symbol, a 256-byte match
    put(0, 4); put(0, 4)    # offset tree: one symbol, distance 1
    bits.extend([0] * (-len(bits) % 8))
    return bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8))


def crc16_ibm(data):
    table = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ 0xA001 if c & 1 else c >> 1
        table.append(c)
    crc = 0
    for b in data:
        crc = table[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    stream = lh5_block(CODES)
    decoded = b" " * (CODES * 256)
    tag = 0xFDC4A7DC
    header = b"ZOO 2.10 Archive.\x1a\x00\x00" + struct.pack("<II", tag, 0x2E)
    header += bytes(0x2E - len(header))
    data_offset = 0x2E + 59
    closing_offset = data_offset + len(stream)
    # Directory entry: tag, type 1, method 2 (-lh5-), the closing entry next, data offset,
    # date, time, CRC-16, original and compressed sizes, version, live, structure and
    # comment fields, name.
    entry = struct.pack("<IBBIIHHHII", tag, 1, 2, closing_offset, data_offset, 0, 0,
                        crc16_ibm(decoded), DECLARED, len(stream))
    entry += bytes(2) + b"\x00" + bytes(7) + b"f.txt".ljust(13, b"\x00")
    entry += bytes(data_offset - len(header) - len(entry))
    # The closing entry: tag, type 2, zeros, no variable part, its CRC-16 over itself with
    # the CRC field zeroed.
    closing = struct.pack("<IB", tag, 2) + bytes(46) + struct.pack("<hB", 0, 0)
    closing += struct.pack("<H", crc16_ibm(closing + b"\x00\x00"))
    with open(os.path.join(here, "lzh_overrun.zoo"), "wb") as f:
        f.write(header + entry + stream + closing)


if __name__ == "__main__":
    main()
