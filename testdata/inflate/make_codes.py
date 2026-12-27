#!/usr/bin/env python3
"""Regenerate the DEFLATE fixtures whose data uses codes or distances zlib rejects:
python3 -I make_codes.py

Each file is raw DEFLATE written bit by bit. main() checks that Python's zlib module gives
the verdict listed in VERDICTS before writing anything.

  code-eob2-nonfinal.raw     a non-final dynamic block whose only literal/length code is a
                             two-bit end-of-block, then a fixed block holding "hello"
  code-dist2-nonfinal.raw    a non-final dynamic block whose only distance code is two bits
                             long and whose data uses a pattern it does not define, then a
                             fixed block holding "hello"
  code-dist-empty.raw        a final dynamic block without distance codes whose data has a
                             match
  code-dist1-unused.raw      a final dynamic block whose only distance code is one bit long
                             and whose data uses the other bit
  code-dist1-used.raw        the same block using the defined bit: zlib decodes "AAAA"
  code-fixed-length-286.raw  a fixed block using literal/length symbol 286
  code-fixed-distance-30.raw a fixed block using distance symbol 30
  code-too-far.raw           a fixed block whose second byte is followed by a match five
                             bytes back
"""
import os
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
END = 256
ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]


class Bits:
    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.count = 0

    def put(self, value, count):
        """Append count bits of value, least significant first."""
        self.acc |= (value & ((1 << count) - 1)) << self.count
        self.count += count
        while self.count >= 8:
            self.out.append(self.acc & 0xFF)
            self.acc >>= 8
            self.count -= 8

    def code(self, codes, symbol):
        """Append a Huffman code, most significant bit first."""
        value, length = codes[symbol]
        for bit in reversed(range(length)):
            self.put((value >> bit) & 1, 1)

    def finish(self):
        if self.count:
            self.out.append(self.acc & 0xFF)
        return bytes(self.out)


def canonical(lengths):
    """RFC 1951 canonical codes for a list of code lengths, indexed by symbol."""
    count = [0] * 16
    for length in lengths:
        if length:
            count[length] += 1
    code, first = 0, [0] * 16
    for length in range(1, 16):
        code = (code + count[length - 1]) << 1
        first[length] = code
    codes = {}
    for symbol, length in enumerate(lengths):
        if length:
            codes[symbol] = (first[length], length)
            first[length] += 1
    return codes


def table(size, lengths):
    out = [0] * size
    for symbol, length in lengths.items():
        out[symbol] = length
    return out


def items(bits, literal_codes, distance_codes, data):
    """data lists ("lit", symbol), ("dist", symbol) or ("bits", value, count) items."""
    for item in data:
        if item[0] == "lit":
            bits.code(literal_codes, item[1])
        elif item[0] == "dist":
            bits.code(distance_codes, item[1])
        else:
            bits.put(item[1], item[2])


def dynamic(bits, final, literal, distance, data):
    """A dynamic block whose code lengths are written one by one with a complete
    code-length code: every used length symbol gets 5 bits, or fewer to fill the code."""
    lengths = literal + distance
    used = sorted(set(lengths))
    width = max(1, (len(used) - 1).bit_length())
    spare = (1 << width) - len(used)
    cl = {}
    for symbol in used:
        cl[symbol] = width - 1 if spare and width > 1 else width
        if spare and width > 1:
            spare -= 1
    if len(used) == 1:
        cl = {used[0]: 1, (used[0] + 1) % 16: 1}
    bits.put(1 if final else 0, 1)
    bits.put(2, 2)
    bits.put(len(literal) - 257, 5)
    bits.put(len(distance) - 1, 5)
    ordered = [cl.get(symbol, 0) for symbol in ORDER]
    count = max([4] + [i + 1 for i, length in enumerate(ordered) if length])
    bits.put(count - 4, 4)
    for length in ordered[:count]:
        bits.put(length, 3)
    cl_codes = canonical(table(19, cl))
    for length in lengths:
        bits.code(cl_codes, length)
    items(bits, canonical(literal), canonical(distance), data)


FIXED_LITERALS = canonical([8] * 144 + [9] * 112 + [7] * 24 + [8] * 8)
FIXED_DISTANCES = canonical([5] * 32)


def fixed(bits, final, data):
    bits.put(1 if final else 0, 1)
    bits.put(1, 2)
    items(bits, FIXED_LITERALS, FIXED_DISTANCES, data)


def text(data):
    return [("lit", c) for c in data]


A = ord("A")
# 'A', a length symbol (257, length 3) and end-of-block.
MATCH_LITERALS = table(258, {A: 2, 257: 2, END: 1})


def build(blocks):
    bits = Bits()
    for block in blocks:
        block(bits)
    return bits.finish()


def files():
    hello = lambda bits: fixed(bits, True, text(b"hello") + [("lit", END)])
    return {
        "code-eob2-nonfinal.raw": build([
            lambda bits: dynamic(bits, False, table(257, {END: 2}), [0], [("lit", END)]), hello]),
        "code-dist2-nonfinal.raw": build([
            lambda bits: dynamic(bits, False, MATCH_LITERALS, [2],
                                 [("lit", A), ("lit", 257), ("bits", 3, 2), ("lit", END)]), hello]),
        "code-dist-empty.raw": build([
            lambda bits: dynamic(bits, True, MATCH_LITERALS, [0], [("lit", A), ("lit", 257), ("lit", END)])]),
        "code-dist1-unused.raw": build([
            lambda bits: dynamic(bits, True, MATCH_LITERALS, [1],
                                 [("lit", A), ("lit", 257), ("bits", 1, 1), ("lit", END)])]),
        "code-dist1-used.raw": build([
            lambda bits: dynamic(bits, True, MATCH_LITERALS, [1],
                                 [("lit", A), ("lit", 257), ("bits", 0, 1), ("lit", END)])]),
        "code-fixed-length-286.raw": build([
            lambda bits: fixed(bits, True, text(b"abc") + [("lit", 286), ("dist", 0), ("lit", END)])]),
        "code-fixed-distance-30.raw": build([
            lambda bits: fixed(bits, True, text(b"abcdef") + [("lit", 257), ("dist", 30), ("bits", 0, 13),
                                                              ("lit", END)])]),
        # Distance symbol 4 with extra bit 0 is distance 5.
        "code-too-far.raw": build([
            lambda bits: fixed(bits, True, text(b"ab") + [("lit", 257), ("dist", 4), ("bits", 0, 1),
                                                          ("lit", END)])]),
    }


VERDICTS = {
    "code-eob2-nonfinal.raw": "invalid literal/lengths set",
    "code-dist2-nonfinal.raw": "invalid distances set",
    "code-dist-empty.raw": "invalid distance code",
    "code-dist1-unused.raw": "invalid distance code",
    "code-dist1-used.raw": b"AAAA",
    "code-fixed-length-286.raw": "invalid literal/length code",
    "code-fixed-distance-30.raw": "invalid distance code",
    "code-too-far.raw": "invalid distance too far back",
}


def main():
    made = files()
    for name, data in made.items():
        try:
            result = zlib.decompress(data, -15)
        except zlib.error as e:
            result = str(e).split(": ", 1)[-1]
        assert result == VERDICTS[name], (name, result)
    for name, data in made.items():
        with open(os.path.join(HERE, name), "wb") as f:
            f.write(data)


if __name__ == "__main__":
    main()
