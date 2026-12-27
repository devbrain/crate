#!/usr/bin/env python3
"""Regenerate the dynamic-table DEFLATE fixtures in this directory: python3 -I make_tables.py

Each file is raw DEFLATE holding one final dynamic block, written bit by bit so that its
code tables can be ones a compressor never writes. zlib decides what each should do, and
main() checks that Python's zlib module agrees before writing anything.

  table-empty.raw          every code-length code length is zero, so every table is
                           empty: 1f8b0800000000000003 followed by this file is the gzip
                           input that made the decoder emit zeros forever. zlib reads
                           each code length as zero from one bit, and the file ends
                           before the last of them
  table-no-eob.raw         a complete literal/length table without end-of-block
  table-eob-only.raw       end-of-block is the only, one-bit, literal/length code and
                           there are no distance codes: an empty block zlib accepts
  table-eob-missing.raw    the same tables, but the data uses the unassigned one-bit code
  table-eob-long.raw       end-of-block is the only literal/length code but two bits long
  table-one-distance.raw   a single one-bit distance code, which zlib accepts
  table-long-distance.raw  the same data with a single two-bit distance code
  table-no-distance.raw    literals only and no distance codes, which zlib accepts
  table-incomplete-lengths.raw   a code-length code of three two-bit codes and a
                           three-bit one
  table-incomplete.raw     three two-bit literal/length codes
  table-oversubscribed.raw literal/length codes of 1, 1, 2 and 2 bits
  table-incomplete-distance.raw  two two-bit distance codes
  table-length-286.raw     HLIT 287, and literal/length symbol 286 has a code
  table-length-287.raw     HLIT 288, and literal/length symbol 287 has a code
  table-distance-30.raw    HDIST 31, and distance symbol 30 has a code
  table-distance-31.raw    HDIST 32, and distance symbol 31 has a code
  table-unused-288.raw     HLIT 288 and HDIST 32, but 286, 287, 30 and 31 have no code

Valid files decode to the text listed in VALID; zlib rejects the others. zlib rejects
every table declaring more than 286 literal/length or 30 distance codes; Crate accepts
those whose extra symbols have no code (old PKZIP versions wrote such tables), so
table-unused-288.raw decodes to the text listed in BEYOND_ZLIB.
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
        self.acc |= value << self.count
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

    def finish(self, pad=b""):
        if self.count:
            self.out.append(self.acc & 0xFF)
        return bytes(self.out) + pad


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


def run_lengths(lengths):
    """Code-length symbols and their extra bits: zero runs use 17 and 18."""
    out, i = [], 0
    while i < len(lengths):
        run = 1
        while i + run < len(lengths) and lengths[i + run] == lengths[i]:
            run += 1
        if lengths[i] == 0 and run >= 3:
            run = min(run, 138)
            out.append((18, run - 11, 7) if run >= 11 else (17, run - 3, 3))
        else:
            run = 1
            out.append((lengths[i], 0, 0))
        i += run
    return out


def header(bits, literal, distance, code_lengths):
    """BFINAL, BTYPE 2 and the code-length code, whose lengths are given per symbol."""
    bits.put(1, 1)
    bits.put(2, 2)
    bits.put(len(literal) - 257, 5)
    bits.put(len(distance) - 1, 5)
    ordered = [code_lengths.get(symbol, 0) for symbol in ORDER]
    used = max([4] + [i + 1 for i, length in enumerate(ordered) if length])
    bits.put(used - 4, 4)
    for length in ordered[:used]:
        bits.put(length, 3)


def block(literal, distance, data, pad=b"", code_lengths=None):
    """One final dynamic block. data lists ("lit", symbol), ("dist", symbol) or
    ("bits", value, count) items. Code lengths are written with a complete code unless
    code_lengths gives the code-length code's lengths."""
    sequence = run_lengths(literal + distance)
    if code_lengths is None:
        used = sorted({symbol for symbol, _, _ in sequence})
        # Lengths 1, 2, ..., n-1, n-1 form a complete code for n >= 2 symbols.
        code_lengths = {symbol: min(i + 1, len(used) - 1) for i, symbol in enumerate(used)}
    bits = Bits()
    header(bits, literal, distance, code_lengths)
    cl_codes = canonical(table(19, code_lengths))
    for symbol, extra, extra_bits in sequence:
        bits.code(cl_codes, symbol)
        bits.put(extra, extra_bits)
    lit_codes, dist_codes = canonical(literal), canonical(distance)
    for item in data:
        if item[0] == "lit":
            bits.code(lit_codes, item[1])
        elif item[0] == "dist":
            bits.code(dist_codes, item[1])
        else:
            bits.put(item[1], item[2])
    return bits.finish(pad)


def literals(text):
    return [("lit", c) for c in text] + [("lit", END)]


def empty_tables():
    """HLIT 278, HDIST 4 and four zero code-length code lengths, then zero bytes."""
    bits = Bits()
    bits.put(1, 1)
    bits.put(2, 2)
    bits.put(278 - 257, 5)
    bits.put(4 - 1, 5)
    bits.put(0, 4)
    bits.put(0, 12)
    return bits.finish(bytes(8))


A, B, C = ord("a"), ord("b"), ord("c")

VALID = {
    "table-eob-only.raw": b"",
    "table-one-distance.raw": b"abcabcabcabc",
    "table-no-distance.raw": b"abba",
}

BEYOND_ZLIB = {
    "table-unused-288.raw": b"abba",
}

# Files zlib rejects for declaring too many literal/length or distance codes.
TOO_MANY = {"table-length-286.raw", "table-length-287.raw", "table-distance-30.raw", "table-distance-31.raw",
            "table-unused-288.raw"}


def files():
    eob_only = table(257, {END: 1})
    # a, b and c, then a 9-byte match (symbol 263) at distance 3 (symbol 2).
    repeat_literals = table(264, {A: 2, B: 2, C: 2, END: 3, 263: 3})
    repeat = [("lit", A), ("lit", B), ("lit", C), ("lit", 263), ("dist", 2), ("lit", END)]
    return {
        "table-empty.raw": empty_tables(),
        "table-no-eob.raw": block([8] * 256 + [0], [0], literals(b"abc")[:-1]),
        "table-eob-only.raw": block(eob_only, [0], [("lit", END)]),
        "table-eob-missing.raw": block(eob_only, [0], [("bits", 1, 1)], b"\xff" * 8),
        "table-eob-long.raw": block(table(257, {END: 2}), [0], [("lit", END)]),
        "table-one-distance.raw": block(repeat_literals, table(3, {2: 1}), repeat),
        "table-long-distance.raw": block(repeat_literals, table(3, {2: 2}), repeat),
        "table-no-distance.raw": block(table(257, {A: 1, B: 2, END: 2}), [0], literals(b"abba")),
        "table-incomplete-lengths.raw": block(table(257, {A: 1, B: 2, END: 2}), [0], literals(b"ab"), bytes(4),
                                              {0: 2, 1: 2, 2: 2, 18: 3}),
        "table-incomplete.raw": block(table(257, {A: 2, B: 2, END: 2}), [0], literals(b"ab"), bytes(4)),
        "table-oversubscribed.raw": block(table(257, {A: 1, B: 1, C: 2, END: 2}), [0], literals(b"ab"),
                                          bytes(4)),
        "table-incomplete-distance.raw": block(table(258, {A: 1, END: 2, 257: 2}), table(2, {0: 2, 1: 2}),
                                               literals(b"a"), bytes(4)),
        "table-length-286.raw": block(table(287, {A: 1, END: 2, 286: 2}), [0], literals(b"a")),
        "table-length-287.raw": block(table(288, {A: 1, END: 2, 287: 2}), [0], literals(b"a")),
        "table-distance-30.raw": block(table(258, {A: 1, END: 2, 257: 2}), table(31, {0: 1, 30: 1}),
                                       literals(b"a")),
        "table-distance-31.raw": block(table(258, {A: 1, END: 2, 257: 2}), table(32, {0: 1, 31: 1}),
                                       literals(b"a")),
        "table-unused-288.raw": block(table(288, {A: 1, B: 2, END: 2}), [0] * 32, literals(b"abba")),
    }


def main():
    made = files()
    assert made["table-empty.raw"] == bytes.fromhex("ad03") + bytes(10)
    for name, data in made.items():
        try:
            result = zlib.decompress(data, -15)
        except zlib.error as e:
            result = None
            assert ("too many length or distance symbols" in str(e)) == (name in TOO_MANY), (name, e)
        assert result == VALID.get(name), (name, result)
    for name, data in made.items():
        with open(os.path.join(HERE, name), "wb") as f:
            f.write(data)


if __name__ == "__main__":
    main()
