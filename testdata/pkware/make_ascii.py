#!/usr/bin/env python3
"""Writes all-bytes.imploded.ascii and all-bytes.decomp beside this script.

A PKWARE DCL stream whose literals use the ASCII tree (first byte 1) and a
1 KiB dictionary (second byte 4). It holds every byte value as a literal, twice
and in two orders, so that every literal code of the tree is decoded, and
matches of the short, 2-byte, extra-bit and longest lengths at the nearest and
farthest distances.

The code lengths are the compact tables of Mark Adler's blast.c (zlib's
contrib/blast), after Ben Rudiak-Gould's description of the format: each byte
gives a length in its low four bits and a repeat count less one in its high four.
Codes are canonical, shortest first and by symbol within a length, and are
stored inverted, first bit first. Other fields go in the lowest bits first.

    python3 make_ascii.py
"""

import os

LITLEN = [
    11, 124, 8, 7, 28, 7, 188, 13, 76, 4, 10, 8, 12, 10, 12, 10, 8, 23, 8,
    9, 7, 6, 7, 8, 7, 6, 55, 8, 23, 24, 12, 11, 7, 9, 11, 12, 6, 7, 22, 5,
    7, 24, 6, 11, 9, 6, 7, 22, 7, 11, 38, 7, 9, 8, 25, 11, 8, 11, 9, 12,
    8, 12, 5, 38, 5, 38, 5, 11, 7, 5, 6, 21, 6, 10, 53, 8, 7, 24, 10, 27,
    44, 253, 253, 253, 252, 252, 252, 13, 12, 45, 12, 45, 12, 61, 12, 45,
    44, 173]
LENLEN = [2, 35, 36, 53, 38, 23]
DISTLEN = [2, 20, 53, 230, 247, 151, 248]
LEN_BASE = [3, 2, 4, 5, 6, 7, 8, 9, 10, 12, 16, 24, 40, 72, 136, 264]
LEN_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]
DICT_BITS = 4


def lengths(compact):
    out = []
    for b in compact:
        out += [b & 15] * ((b >> 4) + 1)
    return out


def canonical(compact):
    """Maps each symbol to (code, length)."""
    order = sorted((n, s) for s, n in enumerate(lengths(compact)) if n)
    codes = {}
    code = 0
    previous = order[0][0]
    for n, s in order:
        code <<= n - previous
        previous = n
        codes[s] = (code, n)
        code += 1
    return codes


LIT = canonical(LITLEN)
LEN = canonical(LENLEN)
DIST = canonical(DISTLEN)
assert len(LIT) == 256 and len(LEN) == 16 and len(DIST) == 64


class Writer:
    def __init__(self):
        self.data = bytearray([1, DICT_BITS])
        self.used = 0
        self.out = bytearray()

    def bits(self, value, count):
        for i in range(count):
            if self.used % 8 == 0:
                self.data.append(0)
            if (value >> i) & 1:
                self.data[-1] |= 1 << (self.used % 8)
            self.used += 1

    def code(self, table, symbol):
        code, n = table[symbol]
        for i in reversed(range(n)):
            self.bits(((code >> i) & 1) ^ 1, 1)

    def length(self, n):
        symbol = max(s for s in range(16) if LEN_BASE[s] <= n and n - LEN_BASE[s] < (1 << LEN_EXTRA[s]))
        self.code(LEN, symbol)
        self.bits(n - LEN_BASE[symbol], LEN_EXTRA[symbol])

    def literal(self, value):
        self.bits(0, 1)
        self.code(LIT, value)
        self.out.append(value)

    def match(self, n, distance):
        assert 2 <= n <= 518 and 1 <= distance <= len(self.out)
        low = 2 if n == 2 else DICT_BITS
        assert (distance - 1) >> low < 64
        self.bits(1, 1)
        self.length(n)
        self.code(DIST, (distance - 1) >> low)
        self.bits((distance - 1) & ((1 << low) - 1), low)
        for _ in range(n):
            self.out.append(self.out[-distance])

    def end(self):
        self.bits(1, 1)
        self.length(519)


def build():
    w = Writer()
    for i in range(256):
        w.literal((i * 167 + 13) & 0xFF)
    w.match(2, 1)
    w.match(2, 256)
    w.match(3, 7)
    w.match(11, 100)
    for i in reversed(range(256)):
        w.literal(i)
    w.match(518, 512)
    w.match(40, 1 << (DICT_BITS + 6))
    for value in (0x00, 0xFF, 0x80, 0x7F, 0x20):
        w.literal(value)
    w.end()
    return bytes(w.data), bytes(w.out)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    data, out = build()
    with open(os.path.join(here, 'all-bytes.imploded.ascii'), 'wb') as f:
        f.write(data)
    with open(os.path.join(here, 'all-bytes.decomp'), 'wb') as f:
        f.write(out)


if __name__ == '__main__':
    main()
