#!/usr/bin/env python3
"""Regenerate the Quantum cabinets in this directory: python3 -I make_quantum.py

multi-block.cab holds two Quantum folders whose CFDATA blocks are 32768 bytes, so the
models carry over from block to block and only the coder restarts:

  folder 0, 64 KiB window: text(30000, 1), 700 '=' bytes, text(36336, 2), in three
      blocks; a.txt is bytes 0-39999 and b.txt is the remaining 27036, so b.txt starts
      inside block two and its matches reach back into block one
  folder 1, 1 KiB window: text(33468, 3) as w10.txt, in two blocks; every match source
      lies within the last 1024 bytes, so the window wraps many times in a block

text() is a deterministic word stream that also has bytes for all four literal models.
The encoder is the arithmetic coder libmspack's qtmd.c decodes, with its adaptive
models, a greedy matcher and selectors 4, 5 and 6. Each block's code is flushed with
two bits and padded with zero bits to the 16 the decoder reads past the last symbol.
wide-window.cab plans its tokens instead of matching: one folder with a 2 MiB window
whose matches use every length slot and every slot of the three offset models, up to
offsets above 1.5 MiB, with enough selectors for the selector model's second sort.
cross-block.cab ends its first 32768-byte block inside a match, which libmspack rejects:
cabextract fails second.bin and still extracts first.bin, which ends before the match.
short-tail.cab ends with a short block whose last match runs 10 bytes past the block but
not past 32768 bytes, which cabextract accepts. short-cross.cab has one block of 32765
bytes whose last match starts at 32760 and runs past 32768, the end of its frame, which
cabextract rejects.

cabextract extracts all three members of multi-block.cab and w21.bin unchanged.
"""
import os, struct

WORDS = [b"quantum", b"arithmetic", b"model", b"frame", b"window", b"cabinet", b"selector",
         b"literal", b"match", b"offset"]
FRAME = 32768

POSITION_BASE = [0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768,
                 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152,
                 65536, 98304, 131072, 196608, 262144, 393216, 524288, 786432, 1048576, 1572864]
POSITION_EXTRA = [0, 0] + [(i - 2) >> 1 for i in range(2, 42)]
LENGTH_BASE = [0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 14, 18, 22, 26, 30, 38, 46, 54, 62, 78, 94, 110, 126,
               158, 190, 222, 254]
LENGTH_EXTRA = [0] * 6 + [1] * 4 + [2] * 4 + [3] * 4 + [4] * 4 + [5] * 4 + [0]


def text(size, seed):
    x, out = seed, bytearray()
    while len(out) < size:
        x = (x * 1103515245 + 12345) % 2 ** 31
        out += WORDS[(x >> 16) % len(WORDS)]
        if (x >> 4) % 16 == 0:
            out.append((x >> 8) & 0xFF)
        out.append(10 if (x >> 12) % 8 == 0 else 32)
    return bytes(out[:size])


class Model:
    """Entry i holds a symbol and the total frequency of entries i and later."""

    def __init__(self, start, entries):
        self.entries, self.shifts = entries, 4
        self.symbols = [start + i for i in range(entries + 1)]
        self.cumfreq = [entries - i for i in range(entries + 1)]

    def update(self, index):
        for j in range(index + 1):
            self.cumfreq[j] += 8
        if self.cumfreq[0] <= 3800:
            return
        self.shifts -= 1
        if self.shifts:
            for j in reversed(range(self.entries)):
                self.cumfreq[j] >>= 1
                if self.cumfreq[j] <= self.cumfreq[j + 1]:
                    self.cumfreq[j] = self.cumfreq[j + 1] + 1
            return
        self.shifts = 50
        for j in range(self.entries):
            self.cumfreq[j] = (self.cumfreq[j] - self.cumfreq[j + 1] + 1) >> 1
        for a in range(self.entries - 1):
            for b in range(a + 1, self.entries):
                if self.cumfreq[a] < self.cumfreq[b]:
                    self.cumfreq[a], self.cumfreq[b] = self.cumfreq[b], self.cumfreq[a]
                    self.symbols[a], self.symbols[b] = self.symbols[b], self.symbols[a]
        for j in reversed(range(self.entries)):
            self.cumfreq[j] += self.cumfreq[j + 1]


class Block:
    """One CFDATA block: an arithmetic code with raw bits placed where the decoder reads them."""

    def __init__(self):
        self.low, self.high, self.follow, self.shifts = 0, 0xFFFF, 0, 0
        self.code, self.raw = [], []  # raw: (code bits read before it, value, bit count)

    def _emit(self, bit):
        self.code += [bit] + [1 - bit] * self.follow
        self.follow = 0

    def symbol(self, model, symbol):
        i = model.symbols.index(symbol, 0, model.entries) + 1
        span, total = self.high - self.low + 1, model.cumfreq[0]
        self.high = self.low + model.cumfreq[i - 1] * span // total - 1
        self.low = self.low + model.cumfreq[i] * span // total
        model.update(i - 1)
        while True:
            if (self.low ^ self.high) & 0x8000 == 0:
                self._emit(self.high >> 15)
            elif self.low & 0x4000 and not self.high & 0x4000:
                self.follow += 1
                self.low &= 0x3FFF
                self.high |= 0x4000
            else:
                break
            self.low = (self.low << 1) & 0xFFFF
            self.high = ((self.high << 1) | 1) & 0xFFFF
            self.shifts += 1

    def bits(self, value, count):
        if count:
            self.raw.append((16 + self.shifts, value, count))

    def finish(self):
        self.follow += 1
        self._emit(0 if self.low < 0x4000 else 1)
        code = self.code + [0] * max(0, 16 + self.shifts - len(self.code))
        stream, raw = [], iter(self.raw + [(len(code) + 1, 0, 0)])
        at, value, count = next(raw)
        for j in range(len(code) + 1):
            while at == j:
                stream += [(value >> k) & 1 for k in reversed(range(count))]
                at, value, count = next(raw)
            if j < len(code):
                stream.append(code[j])
        stream += [0] * (-len(stream) % 8)
        return bytes(int("".join(map(str, stream[k:k + 8])), 2) for k in range(0, len(stream), 8))


def slot(table, value):
    return max(i for i, base in enumerate(table) if base <= value)


class Encoder:
    """The adaptive models of one folder, which carry over from block to block."""

    def __init__(self, window_bits):
        self.literals = [Model(64 * k, 64) for k in range(4)]
        self.offsets = {3: Model(0, min(2 * window_bits, 24)), 4: Model(0, min(2 * window_bits, 36))}
        self.long_offsets = Model(0, 2 * window_bits)
        self.lengths, self.selectors = Model(0, 27), Model(0, 7)

    def encodable(self, length, offset):
        model = self.offsets.get(length, self.long_offsets)
        return 3 <= length <= 259 and slot(POSITION_BASE, offset - 1) < model.entries

    def literal(self, block, byte):
        block.symbol(self.selectors, byte >> 6)
        block.symbol(self.literals[byte >> 6], byte)

    def match(self, block, length, offset):
        if length >= 5:
            block.symbol(self.selectors, 6)
            l = slot(LENGTH_BASE, length - 5)
            block.symbol(self.lengths, l)
            block.bits(length - 5 - LENGTH_BASE[l], LENGTH_EXTRA[l])
        else:
            block.symbol(self.selectors, length + 1)
        v = offset - 1
        s = slot(POSITION_BASE, v)
        block.symbol(self.offsets.get(length, self.long_offsets), s)
        block.bits(v - POSITION_BASE[s], POSITION_EXTRA[s])


def compress(data, window_bits):
    window, encoder = 1 << window_bits, Encoder(window_bits)
    chains, blocks = {}, []
    for start in range(0, len(data), FRAME):
        end, block, p = min(start + FRAME, len(data)), Block(), start
        while p < end:
            length = offset = 0
            for c in reversed(chains.get(data[p:p + 3], [])[-48:]):
                if p - c > window:
                    break
                n = 0
                while n < min(259, end - p) and data[c + n] == data[p + n]:
                    n += 1
                if n > length:
                    length, offset = n, p - c
            if length < 3 or not encoder.encodable(length, offset):
                length = 1
                encoder.literal(block, data[p])
            else:
                encoder.match(block, length, offset)
            for q in range(p, p + length):
                chains.setdefault(data[q:q + 3], []).append(q)
            p += length
        blocks.append((data[start:end], block.finish()))
    return blocks


def encode(tokens, window_bits):
    """Codes planned tokens, (1, byte) for a literal and (length, offset) for a match.
    A block ends after the token that completes its 32768 bytes; returns the data too."""
    encoder, data, blocks, block, start = Encoder(window_bits), bytearray(), [], Block(), 0
    for length, value in tokens:
        if length == 1:
            encoder.literal(block, value)
            data.append(value)
        else:
            assert encoder.encodable(length, value) and value <= len(data)
            encoder.match(block, length, value)
            for _ in range(length):
                data.append(data[-value])
        if len(data) - start >= FRAME:
            blocks.append((bytes(data[start:start + FRAME]), block.finish()))
            start, block = start + FRAME, Block()
    if len(data) > start:
        blocks.append((bytes(data[start:]), block.finish()))
    return bytes(data), blocks


class Planner:
    """Deterministic tokens for a 2 MiB window; no match crosses a block end."""

    def __init__(self, seed):
        self.x, self.tokens, self.size = seed, [], 0
        self.check = Encoder(21)

    def rand(self, n):
        self.x = (self.x * 1103515245 + 12345) % 2 ** 31
        return (self.x >> 8) % n

    def literal(self):
        self.tokens.append((1, self.rand(256)))
        self.size += 1

    def match(self, length, offset):
        room = FRAME - self.size % FRAME
        if length > room:
            length = room
            if length < 3 or not self.check.encodable(length, offset):
                for _ in range(length):
                    self.literal()
                return
        self.tokens.append((length, offset))
        self.size += length

    def offset(self, s):
        """A random offset in position slot s that the data written so far can supply."""
        return min(POSITION_BASE[s] + 1 + self.rand(1 << POSITION_EXTRA[s]), self.size)


def wide_tokens(size):
    plan = Planner(7)
    for _ in range(6000):
        plan.literal()
    k = 0
    while plan.size < size:
        reach = [s for s in range(42) if POSITION_BASE[s] + 1 <= plan.size]
        # Every length slot in turn; offsets alternate between cycling through the
        # reachable slots and the farthest one.
        l = k % 27
        far = reach[k % len(reach)] if k % 2 == 0 else reach[-1]
        plan.match(LENGTH_BASE[l] + 5 + plan.rand(1 << LENGTH_EXTRA[l]), plan.offset(far))
        short = [s for s in reach if s < 24]
        plan.match(3, plan.offset(short[k % len(short)]))
        medium = [s for s in reach if s < 36]
        plan.match(4, plan.offset(medium[k % len(medium)]))
        for _ in range(5):
            plan.match(259, 1 + plan.rand(4))
        plan.literal()
        k += 1
    return plan.tokens


def cross_tokens():
    """32760 bytes, then a 20-byte match across the first block's end, then 7220 more."""
    plan = Planner(11)
    for _ in range(200):
        plan.literal()
    while plan.size + 259 <= 32760:
        plan.match(259, 1 + plan.rand(4))
    while plan.size < 32760:
        plan.literal()
    plan.tokens.append((20, 100))
    plan.size += 20
    while plan.size < 40000:
        plan.match(min(259, 40000 - plan.size), 1 + plan.rand(4))
    return plan.tokens


def short_cross_tokens():
    """cross_tokens() up to and including its match across 32768."""
    tokens = cross_tokens()
    return tokens[:tokens.index((20, 100)) + 1]


def tail_tokens():
    """A full block, then 480 bytes ending in a 20-byte match."""
    plan = Planner(13)
    for _ in range(200):
        plan.literal()
    while plan.size < FRAME + 480:
        plan.match(min(259, FRAME + 480 - plan.size), 1 + plan.rand(4))
    plan.tokens.append((20, 100))
    return plan.tokens


def cabinet(folders, files):
    """folders: (window bits, blocks); files: (name, folder, offset, size)."""
    header_len, folders_len = 36, 8 * len(folders)
    entries = [struct.pack("<IIHHHH", size, offset, folder, 0x5A21, 0x6000, 0x20) + name.encode() + b"\0"
               for name, folder, offset, size in files]
    data_start = header_len + folders_len + sum(len(e) for e in entries)
    folder_records, cfdata = b"", b""
    for window_bits, blocks in folders:
        folder_records += struct.pack("<IHH", data_start + len(cfdata), len(blocks), 2 | window_bits << 8)
        cfdata += b"".join(struct.pack("<IHH", 0, len(packed), len(raw)) + packed for raw, packed in blocks)
    total = data_start + len(cfdata)
    header = b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, total, 0, header_len + folders_len, 0, 3, 1,
                                   len(folders), len(files), 0, 0, 0)
    return header + folder_records + b"".join(entries) + cfdata


def main():
    here = os.path.dirname(os.path.abspath(__file__))

    def write(name, cab):
        with open(os.path.join(here, name), "wb") as f:
            f.write(cab)

    first = text(30000, 1) + b"=" * 700 + text(36336, 2)
    second = text(33468, 3)
    write("multi-block.cab", cabinet([(16, compress(first, 16)), (10, compress(second, 10))],
                                     [("a.txt", 0, 0, 40000), ("b.txt", 0, 40000, len(first) - 40000),
                                      ("w10.txt", 1, 0, len(second))]))
    wide, blocks = encode(wide_tokens(1750000), 21)
    write("wide-window.cab", cabinet([(21, blocks)], [("w21.bin", 0, 0, len(wide))]))
    crossed, blocks = encode(cross_tokens(), 16)
    write("cross-block.cab", cabinet([(16, blocks)], [("first.bin", 0, 0, 32000),
                                                       ("second.bin", 0, 32000, len(crossed) - 32000)]))
    # The last block declares 490 bytes, so its final match runs 10 bytes past its end.
    tail, blocks = encode(tail_tokens(), 16)
    blocks[-1] = (blocks[-1][0][:-10], blocks[-1][1])
    write("short-tail.cab", cabinet([(16, blocks)], [("tail.bin", 0, 0, len(tail) - 10)]))
    # One block declaring 32765 bytes, whose last match runs from 32760 to 32780.
    short, blocks = encode(short_cross_tokens(), 16)
    write("short-cross.cab", cabinet([(16, [(short[:32765], blocks[0][1])])], [("short.bin", 0, 0, 32765)]))


if __name__ == "__main__":
    main()
