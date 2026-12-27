#!/usr/bin/env python3
"""Regenerate the LZX cabinets in this directory: python3 -I make_lzx.py

match-before-start.cab holds one LZX folder (15-bit window, one CFDATA block) with
one member, before-start.bin, of 257 bytes. Its single verbatim block decodes the
literal 'A', a match of 8 bytes at distance 1000 and 31 matches of 8 bytes that repeat
that distance: each copies from the 1000 bytes before the folder's first byte, which
the stream never wrote. libmspack refuses such a match (cabextract: "decompression
error"); libarchive copies whatever its newly allocated window holds, so its output
changes from one extraction to the next; Crate's cab_archive reads a window that starts
as zeros, giving 'A' and 256 zero bytes.

The pretree of each tree gives 1-bit codes to symbol 0 (length 0 after 0) and to
symbol 17 - L (length L after 0), as test/lzx_stream.hh does. The main tree gives
2-bit codes to 'A', 'B', 262 (repeated offset R0, length 8) and 414 (slot 19, length
8); the length tree gives 1-bit codes to its first two symbols, which nothing uses.
The CFDATA checksum is 0, which readers take as none.
"""
import os, struct

WINDOW_BITS = 15
MAIN_SYMBOLS = 256 + 8 * 30   # 30 position slots for a 15-bit window
LENGTH_SYMBOLS = 249


class Bits:
    """LZX bits, most significant first, in little-endian 16-bit words."""

    def __init__(self):
        self.data, self.word, self.count = bytearray(), 0, 0

    def put(self, value, width):
        for i in reversed(range(width)):
            self.word = (self.word << 1) | ((value >> i) & 1)
            self.count += 1
            if self.count == 16:
                self.data += struct.pack('<H', self.word)
                self.word = self.count = 0

    def align(self):
        if self.count:
            self.put(0, 16 - self.count)


def tree(bits, count, used, length):
    # pretree: 1-bit codes for symbol 0 (code 0) and 17 - length (code 1)
    for i in range(20):
        bits.put(1 if i in (0, 17 - length) else 0, 4)
    for i in range(count):
        bits.put(1 if i in used else 0, 1)


def match_before_start():
    main = [ord('A'), ord('B'), 262, 414]   # 2-bit codes 00, 01, 10, 11
    code = {s: i for i, s in enumerate(main)}
    bits, out = Bits(), bytearray()
    bits.put(0, 1)                           # no E8 translation
    total = 1 + 32 * 8
    bits.put(1, 3)                           # verbatim block
    bits.put(total, 24)
    tree(bits, 256, [s for s in main if s < 256], 2)
    tree(bits, MAIN_SYMBOLS - 256, [s - 256 for s in main if s >= 256], 2)
    tree(bits, LENGTH_SYMBOLS, [0, 1], 1)
    bits.put(code[ord('A')], 2)
    # slot 19: base 768, 8 extra bits; distance = 768 + 234 - 2 = 1000
    bits.put(code[414], 2)
    bits.put(234, 8)
    for _ in range(31):
        bits.put(code[262], 2)
    bits.align()
    out = b'A' + bytes(256)                  # as from a window of zeros
    return bytes(bits.data), out


def cabinet(name, stream, size):
    header_size, folder_size = 36, 8
    entry = struct.pack('<IIHHHH', size, 0, 0, 0x5A21, 0x6000, 0x20) + name + b'\0'
    files_at = header_size + folder_size
    data_at = files_at + len(entry)
    block = struct.pack('<IHH', 0, len(stream), size) + stream
    total = data_at + len(block)
    head = b'MSCF' + struct.pack('<IIIIIBBHHHHH', 0, total, 0, files_at, 0, 3, 1, 1, 1, 0, 0x1234, 0)
    folder = struct.pack('<IHH', data_at, 1, 3 | (WINDOW_BITS << 8))
    return head + folder + entry + block


if __name__ == '__main__':
    here = os.path.dirname(os.path.abspath(__file__))
    stream, out = match_before_start()
    with open(os.path.join(here, 'match-before-start.cab'), 'wb') as f:
        f.write(cabinet(b'before-start.bin', stream, len(out)))
