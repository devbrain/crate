#!/usr/bin/env python3
"""Writes the RAR 2.9 fixtures of this folder: RAR 4 archives whose members hold RAR 2.9 LZ
data and RAR 3.x filters, made by this script's own encoder from the clean-room
specifications rar29-lz.md and rar29-filters.md. The expected bytes of every member come
from this script's model of the format; v29c.lst lists them with the result Crate must give.

The filter programs are forged: bytes of this script's own choosing whose length, CRC-32 and
check byte are those of a standard filter (rar29-filters.md §3), so a decoder runs the
standard filter for them. No program written by RarLab is in these files.

held0.rar resets the pending filters at exactly 4 MiB minus 4 KiB of held output.
held1.rar exceeds that limit by one byte and fails before the reset.

Run with python3 -B -I; the output is the same on every run. unrar 7.00 agreed with every
member whose result does not depend on a rule where Crate departs from it (see v29c.lst).
"""

import random
import struct
import sys
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent

# ---------------------------------------------------------------------------------------
# Bits, prefix codes

class BitWriter:
    """MSB-first bits (common.md §1)."""

    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.n = 0

    def put(self, value, bits):
        assert 0 <= value < (1 << bits) or bits == 0, (value, bits)
        for i in range(bits - 1, -1, -1):
            self.acc = (self.acc << 1) | ((value >> i) & 1)
            self.n += 1
            if self.n == 8:
                self.out.append(self.acc)
                self.acc = 0
                self.n = 0

    def align(self):
        if self.n:
            self.put(0, 8 - self.n)

    def data(self):
        tail = bytearray(self.out)
        if self.n:
            tail.append(self.acc << (8 - self.n))
        return bytes(tail)


def huffman_lengths(freqs, limit=15):
    """Code lengths of at most `limit` bits with the least total coded size for the symbol
    counts `freqs`; a symbol with count 0 gets length 0.

    Package-merge: a symbol of length L contributes 2**-l to the Kraft sum for each l from
    1 to L, and a set of lengths makes a complete prefix code when those parts add up to
    n - 1 over the n symbols (Kraft sum 1). Each part is a coin of the symbol's weight. The
    coins of the deepest level (2**-limit) are paired, lightest first, into packages worth
    one coin of the level above; those packages join that level's own coins, and so on up to
    level 1, whose 2n - 2 lightest items are taken. A symbol's length is the number of its
    coins in them. One used symbol gets length 1."""
    lengths = [0] * len(freqs)
    leaves = sorted(((f, (i,)) for i, f in enumerate(freqs) if f), key=lambda item: item[0])
    if len(leaves) < 2:
        for _, (i,) in leaves:
            lengths[i] = 1
        return lengths
    assert len(leaves) <= 1 << limit
    row = list(leaves)
    for _ in range(limit - 1):
        packages = [(row[k][0] + row[k + 1][0], row[k][1] + row[k + 1][1])
                    for k in range(0, len(row) - 1, 2)]
        # Python's sort is stable: on equal weight a level's own coins come first.
        row = sorted(leaves + packages, key=lambda item: item[0])
    for _, symbols in row[:2 * len(leaves) - 2]:
        for i in symbols:
            lengths[i] += 1
    return lengths


def canonical(lengths):
    """Symbol -> (code, length) for the canonical code of `lengths` (common.md §2)."""
    codes = {}
    code = 0
    for length in range(1, 16):
        for sym, l in enumerate(lengths):
            if l == length:
                codes[sym] = (code, length)
                code += 1
        code <<= 1
    return codes


# ---------------------------------------------------------------------------------------
# RAR 2.9 LZ tables (rar29-lz.md §5)

LENGTH_BITS = [0] * 8 + [1] * 4 + [2] * 4 + [3] * 4 + [4] * 4 + [5] * 4
LENGTH_BASE = []
_b = 0
for _k in range(28):
    LENGTH_BASE.append(_b)
    _b += 1 << LENGTH_BITS[_k]


def distance_bits(d):
    if d < 4:
        return 0
    if d < 34:
        return (d - 2) // 2
    return 16 if d < 48 else 18


DISTANCE_BASE = []
_b = 0
for _d in range(60):
    DISTANCE_BASE.append(_b)
    _b += 1 << distance_bits(_d)
DISTANCE_LIMIT = _b

SHORT_BASE = [0, 4, 8, 16, 32, 64, 128, 192]
SHORT_BITS = [2, 2, 3, 4, 5, 6, 6, 6]

MAIN, DIST, LOW, REP = 299, 60, 17, 28
LIST_SIZE = MAIN + DIST + LOW + REP


def length_slot(value):
    for k in range(27, -1, -1):
        if LENGTH_BASE[k] <= value:
            assert value < LENGTH_BASE[k] + (1 << LENGTH_BITS[k]), value
            return k, value - LENGTH_BASE[k]
    raise ValueError(value)


def distance_slot(value):
    for d in range(59, -1, -1):
        if DISTANCE_BASE[d] <= value:
            return d, value - DISTANCE_BASE[d]
    raise ValueError(value)


# ---------------------------------------------------------------------------------------
# Standard filters (rar29-filters.md §3, §4), for the expected output

PROGRAMS = {  # kind: (P, CRC-32)
    'e8': (53, 0xAD576887),
    'e8e9': (57, 0x3CD7E57E),
    'itanium': (120, 0x3769893F),
    'delta': (29, 0x0E06077D),
    'rgb': (149, 0x1C2C5DC8),
    'audio': (216, 0xBC85E701),
}


def forge_program(kind):
    """P bytes with the standard filter's CRC-32 and a right check byte: byte 0 is the XOR of
    the others. Four bytes are solved for the CRC-32 as a linear system over GF(2)."""
    size, crc = PROGRAMS[kind]
    text = ('Crate test program for the ' + kind + ' filter, not a RarLab program. ').encode()
    filler = bytearray((text * (size // len(text) + 1))[:size])
    free = [1, 2, 3, 4]  # the four solved bytes
    for salt in range(256):
        filler[5] = salt
        for check in range(256):
            filler[0] = check
            for i in free:
                filler[i] = 0
            base = zlib.crc32(bytes(filler))
            columns = []
            for bit in range(32):
                trial = bytearray(filler)
                trial[free[bit // 8]] ^= 1 << (bit % 8)
                columns.append(zlib.crc32(bytes(trial)) ^ base)
            target = crc ^ base
            # Solve sum(x_bit * columns[bit]) = target.
            rows = list(columns)
            basis = {}
            solution = None
            for bit, col in enumerate(rows):
                v, combo = col, 1 << bit
                for pivot in sorted(basis, reverse=True):
                    if v >> pivot & 1:
                        v ^= basis[pivot][0]
                        combo ^= basis[pivot][1]
                if v:
                    basis[v.bit_length() - 1] = (v, combo)
            v, combo = target, 0
            for pivot in sorted(basis, reverse=True):
                if v >> pivot & 1:
                    v ^= basis[pivot][0]
                    combo ^= basis[pivot][1]
            if v:
                continue
            solution = combo
            trial = bytearray(filler)
            for bit in range(32):
                if solution >> bit & 1:
                    trial[free[bit // 8]] ^= 1 << (bit % 8)
            x = 0
            for b in trial[1:]:
                x ^= b
            if x == trial[0] and zlib.crc32(bytes(trial)) == crc:
                return bytes(trial)
    raise RuntimeError('no forged program for ' + kind)


def s32(v):
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v & 0x80000000 else v


def filter_e8(block, offset, e9):
    out = bytearray(block)
    size = len(out)
    if size < 4:
        return out
    p = 0
    while p < size - 4:
        b = out[p]
        if b == 0xE8 or (e9 and b == 0xE9):
            a = s32(struct.unpack_from('<I', out, p + 1)[0])
            c = p + 1 + offset
            if -c <= a < 0:
                a += 0x1000000
            elif 0 <= a < 0x1000000:
                a -= c
            struct.pack_into('<I', out, p + 1, a & 0xFFFFFFFF)
            p += 5
        else:
            p += 1
    return out


ITANIUM_MASKS = [4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0]


def filter_itanium(block, offset):
    out = bytearray(block)
    size = len(out)
    if size < 21:
        return out
    p = 0
    while p < size - 21:
        t = out[p] & 0x1F
        if t >= 16:
            mask = ITANIUM_MASKS[t - 16]
            f = offset // 16 + p // 16
            bits = int.from_bytes(out[p:p + 19], 'little')
            for slot in range(3):
                if not mask >> slot & 1:
                    continue
                b = 5 + 41 * slot
                if (bits >> (b + 37)) & 0xF == 5:
                    field = (bits >> (b + 13)) & 0xFFFFF
                    field = (field - f) & 0xFFFFF
                    bits &= ~(0xFFFFF << (b + 13))
                    bits |= field << (b + 13)
            out[p:p + 19] = bits.to_bytes(19, 'little')
        p += 16
    return out


def filter_delta(block, channels):
    size = len(block)
    if size > 0x20000 or channels == 0 or channels > 1024:
        return bytearray(block)
    out = bytearray(size)
    src = 0
    for c in range(channels):
        v = 0
        for i in range(c, size, channels):
            v = (v - block[src]) & 0xFF
            src += 1
            out[i] = v
    return out


def filter_rgb(block, stride, red):
    size = len(block)
    if not (3 <= size <= 0x20000 and red <= 2 and 3 <= stride <= size + 3):
        return bytearray(block)
    assert stride >= size or (stride >= 6 and stride % 3 == 0)
    out = bytearray(size)
    src = 0
    for c in range(3):
        v = 0
        for i in range(c, size, 3):
            pred = v
            if i >= stride:
                a = out[i - stride + 3]
                b = out[i - stride]
                p = v + a - b
                pa, pb, pc = abs(p - v), abs(p - a), abs(p - b)
                pred = v if pa <= pb and pa <= pc else (a if pb <= pc else b)
            out[i] = (pred - block[src]) & 0xFF
            src += 1
            v = out[i]
    i = red
    while i < size - 2:
        out[i] = (out[i] + out[i + 1]) & 0xFF
        out[i + 2] = (out[i + 2] + out[i + 1]) & 0xFF
        i += 3
    return out


def filter_audio(block, channels):
    size = len(block)
    if size > 0x20000 or channels == 0 or channels > 128:
        return bytearray(block)
    out = bytearray(size)
    src = 0
    for c in range(channels):
        p = e = d1 = d2 = d3 = k1 = k2 = k3 = 0
        sums = [0] * 7
        t = 0
        for i in range(c, size, channels):
            d3, d2, d1 = d2, e - d1, e
            q = ((8 * p + k1 * d1 + k2 * d2 + k3 * d3) >> 3) & 0xFF
            x = block[src]
            src += 1
            y = (q - x) & 0xFF
            out[i] = y
            e = (y - p) & 0xFF
            if e >= 128:
                e -= 256
            p = y
            xs = x - 256 if x >= 128 else x
            dd = 8 * xs
            for j, v in enumerate((dd, dd - d1, dd + d1, dd - d2, dd + d2, dd - d3, dd + d3)):
                sums[j] += abs(v)
            if t % 32 == 0:
                j = min(range(7), key=lambda n: (sums[n], n))
                sums = [0] * 7
                if j == 1 and k1 >= -16:
                    k1 -= 1
                elif j == 2 and k1 < 16:
                    k1 += 1
                elif j == 3 and k2 >= -16:
                    k2 -= 1
                elif j == 4 and k2 < 16:
                    k2 += 1
                elif j == 5 and k3 >= -16:
                    k3 -= 1
                elif j == 6 and k3 < 16:
                    k3 += 1
            t += 1
    return out


def run_filter(kind, block, offset, regs):
    if kind == 'e8':
        return filter_e8(block, offset, False)
    if kind == 'e8e9':
        return filter_e8(block, offset, True)
    if kind == 'itanium':
        return filter_itanium(block, offset)
    if kind == 'delta':
        return filter_delta(block, regs[0])
    if kind == 'rgb':
        return filter_rgb(block, regs[0], regs[1])
    if kind == 'audio':
        return filter_audio(block, regs[0])
    raise ValueError(kind)


# ---------------------------------------------------------------------------------------
# Filter records (rar29-filters.md §2)

def put_number(w, v):
    v &= 0xFFFFFFFF
    if v < 16:
        w.put(0, 2); w.put(v, 4)
    elif v < 256:
        w.put(1, 2); w.put(v, 8)
    elif v >= 0xFFFFFF00:
        w.put(1, 2); w.put(0, 4); w.put(v & 0xFF, 8)
    elif v < 65536:
        w.put(2, 2); w.put(v, 16)
    else:
        w.put(3, 2); w.put(v, 32)


def filter_record(k=None, start=0, length=None, regs=None, program=None, plus258=False,
                  user_data=False, long_form=None):
    """The bytes of a record after symbol 257: F, the length bytes, the body."""
    flags = 0
    body = BitWriter()
    if k is not None:
        flags |= 0x80
        put_number(body, k)
    if plus258:
        flags |= 0x40
    put_number(body, start)
    if length is not None:
        flags |= 0x20
        put_number(body, length)
    if regs:
        flags |= 0x10
        mask = 0
        for i in regs:
            mask |= 1 << i
        body.put(mask, 7)
        for i in sorted(regs):
            put_number(body, regs[i])
    if program is not None:
        put_number(body, len(program))
        for b in program:
            body.put(b, 8)
    if user_data:
        flags |= 0x08
    data = body.data()
    if long_form == 7 or len(data) > 262:
        head = [flags | 7, len(data) >> 8, len(data) & 0xFF]
    elif long_form == 6 or len(data) > 6:
        head = [flags | 6, len(data) - 7]
    else:
        head = [flags | (len(data) - 1)]
    return bytes(head) + data


# ---------------------------------------------------------------------------------------
# The stream model: what a decoder does with the items this script writes

class Block:
    """An LZ block: its header and its items, which may run on into later solid members."""

    def __init__(self, keep, precode_style):
        self.keep = keep
        self.precode_style = precode_style
        self.freqs = {'main': [0] * MAIN, 'dist': [0] * DIST, 'low': [0] * LOW, 'rep': [0] * REP}
        self.codes = None

    def count(self, kind, symbol):
        if kind in self.freqs:
            self.freqs[kind][symbol] += 1


class Stream:
    """The encoder's model of one solid stream, which is what a decoder does with the items
    this script writes: the window, recent distances, last length, low-bits state, filter
    definitions; and the events written, in stream order."""

    def __init__(self):
        self.window = bytearray()
        self.recent = [0, 0, 0, 0]
        self.last_length = 0
        self.low_count = 0
        self.low_value = 0
        self.definitions = []  # [kind, remembered length]
        self.last_used = 0
        self.records = 0
        self.block = None
        self.needs_header = True
        self.events = []  # (member, block, event)

    def pack(self):
        """Writes every member's packed data, the blocks' codes made from all their items."""
        previous = [0] * LIST_SIZE
        writers = {}
        for member, block, event in self.events:
            w = writers.setdefault(id(member), BitWriter())
            member.writer = w
            kind = event[0]
            if kind == 'header':
                lengths = []
                for name in ('main', 'dist', 'low', 'rep'):
                    lengths += huffman_lengths(block.freqs[name])
                base = previous if block.keep else [0] * LIST_SIZE
                w.align()
                w.put(0, 1)
                w.put(1 if block.keep else 0, 1)
                write_lengths(w, lengths, base, block.precode_style)
                previous = lengths
                block.codes = {}
                at = 0
                for name, n in (('main', MAIN), ('dist', DIST), ('low', LOW), ('rep', REP)):
                    block.codes[name] = canonical(lengths[at:at + n])
                    at += n
            elif kind == 'bits':
                w.put(event[1], event[2])
            elif kind == 'mark':
                member.marks.append(len(w.out) * 8 + w.n)
            else:
                code, length = block.codes[kind][event[1]]
                w.put(code, length)


class Member:
    """One member: items are written into the stream; the packed data comes from pack()."""

    def __init__(self, stream, size=None):
        self.s = stream
        self.start = len(stream.window)
        self.filters = []  # the member's filters in record order (rar29-filters.md §5.1)
        self.size = size
        self.marks = []
        self.cut_mark = None
        self.ended = False
        self.forced_output = None

    def _event(self, *event):
        block = self.s.block
        if event[0] not in ('header', 'bits', 'mark'):
            block.count(event[0], event[1])
        self.s.events.append((self, block, event))

    # -- blocks
    def lz_block(self, keep=True, precode_style=0):
        """A block header (§3); "256 1" ends the block before it unless a header is due."""
        s = self.s
        if not s.needs_header:
            self._event('main', 256)
            self._event('bits', 1, 1)
        s.block = Block(keep, precode_style)
        s.needs_header = False
        # §3: an LZ block header resets the low-bits state.
        s.low_count = 0
        s.low_value = 0
        self._event('header')

    def _push(self, distance):
        self.s.recent = [distance] + self.s.recent[:3]

    def _copy(self, distance, length):
        w = self.s.window
        assert 1 <= distance <= len(w), (distance, len(w))
        for _ in range(length):
            w.append(w[-distance])

    # -- items
    def literal(self, data):
        for b in data:
            self._event('main', b)
            self.s.window.append(b)

    def short(self, distance):
        j = max(i for i in range(8) if SHORT_BASE[i] <= distance - 1)
        extra = distance - 1 - SHORT_BASE[j]
        assert extra < 1 << SHORT_BITS[j]
        self._event('main', 263 + j)
        self._event('bits', extra, SHORT_BITS[j])
        self._push(distance)
        self.s.last_length = 2
        self._copy(distance, 2)

    def _distance_fields(self, distance, length, run):
        bonus = (distance >= 0x2000) + (distance >= 0x40000)
        k, lextra = length_slot(length - 3 - bonus)
        d, x = distance_slot(distance - 1)
        bits = distance_bits(d)
        self._event('main', 271 + k)
        self._event('bits', lextra, LENGTH_BITS[k])
        self._event('dist', d)
        if bits < 4:
            self._event('bits', x, bits)
            return
        high, q = x >> 4, x & 15
        self._event('bits', high, bits - 4)
        s = self.s
        if s.low_count > 0:
            assert q == s.low_value, 'a low-bits run needs the remembered value'
            s.low_count -= 1
        elif run:
            assert q == s.low_value
            self._event('low', 16)
            s.low_count = 15
        else:
            self._event('low', q)
            s.low_value = q

    def match(self, distance, length, run=False):
        """Symbols 271-298 (§6.1-6.3). `run` codes the low bits with symbol 16."""
        self._distance_fields(distance, length, run)
        self._push(distance)
        self.s.last_length = length
        self._copy(distance, length)

    def bad_match(self, distance, length):
        """A match the decoder refuses (§6.7): zero bytes in the window, the member fails."""
        self._distance_fields(distance, length, False)
        self._push(distance)
        self.s.last_length = length
        self.s.window.extend(bytes(length))

    def cut_match(self, distance, length):
        """A match whose bits the data does not hold to the end: the packed data stops at
        the first byte boundary after the match's first bit. The match has no effect."""
        saved = (self.s.low_count, self.s.low_value)
        self._event('mark')
        self.cut_mark = len(self.marks)
        self._distance_fields(distance, length, False)
        self.s.low_count, self.s.low_value = saved

    def recent(self, index, length):
        """Symbols 259-262 (§6.4)."""
        r, extra = length_slot(length - 2)
        self._event('main', 259 + index)
        self._event('rep', r)
        self._event('bits', extra, LENGTH_BITS[r])
        distance = self.s.recent[index]
        self.s.recent = [distance] + self.s.recent[:index] + self.s.recent[index + 1:]
        self.s.last_length = length
        self._copy(distance, length)

    def repeat(self):
        """Symbol 258 (§6.6)."""
        self._event('main', 258)
        if self.s.last_length:
            self._copy(self.s.recent[0], self.s.last_length)

    def filter(self, kind=None, k='auto', start=0, length=None, regs=None, plus258=False,
               user_data=False, long_form=None, program=None):
        """A filter record (symbol 257). `kind` names the standard filter of a definition
        the record creates; k='auto' writes the definition number only when needed."""
        s = self.s
        if program is None and kind is not None:
            program = forge_program(kind)
        if k == 'auto':
            number = len(s.definitions) if program is not None else s.last_used
            k = None if number == s.last_used and program is None else number + 1
        number = s.last_used if k is None else (0 if k == 0 else k - 1)
        if k == 0:
            # §5.4: the definitions go, and so do the member's incomplete filters.
            s.definitions = []
            position = len(s.window)
            self.filters = [f for f in self.filters if f[0] + f[1] <= position]
        creates = number == len(s.definitions)
        assert number <= len(s.definitions)
        if creates:
            assert program is not None
            s.definitions.append([kind or 'unknown', 0])
        else:
            assert program is None
        if length is not None:
            s.definitions[number][1] = length
        block_length = s.definitions[number][1]
        s.last_used = number
        registers = [0] * 7
        registers[4] = block_length
        for i, v in (regs or {}).items():
            registers[i] = v
        position = len(s.window)
        block_start = position + start + (258 if plus258 else 0)
        record = filter_record(k, start, length, regs, program if creates else None, plus258,
                               user_data, long_form)
        self.raw_record(record)
        kind_used = s.definitions[number][0]
        # A record the filter layer refuses adds no filter (rar29-filters.md §7).
        if kind_used != 'unknown':
            self.filters.append((block_start, block_length, kind_used, registers, s.records))
        s.records += 1

    def raw_record(self, record):
        self._event('main', 257)
        for b in record:
            self._event('bits', b, 8)

    def end(self, next_header):
        """Symbol 256, "0" and the flag: the member's data ends (§7)."""
        self._event('main', 256)
        self._event('bits', 0, 1)
        self._event('bits', 1 if next_header else 0, 1)
        self.s.needs_header = next_header
        self.ended = True

    # -- output
    def output(self):
        """The member's bytes with applied filters' results (rar29-filters.md §5.1)."""
        if self.forced_output is not None:
            return self.forced_output
        data = bytearray(self.s.window[self.start:self.end_position])
        size = self.size if self.size is not None else len(data)
        decoded_end = self.end_position
        out = bytearray(data)
        applied_end = self.start
        i = 0
        filters = self.filters
        while i < len(filters):
            start, length, kind, regs, record = filters[i]
            if start < applied_end or start + length > decoded_end:
                i += 1
                continue
            j = i
            result = bytearray(self.s.window[start:start + length])
            offset = start - self.start
            while True:
                result = run_filter(kind, result, offset, regs)
                if (j + 1 < len(filters) and filters[j + 1][4] == filters[j][4] + 1
                        and filters[j + 1][0] == start and filters[j + 1][1] == length):
                    j += 1
                    kind, regs = filters[j][2], filters[j][3]
                    continue
                break
            if length:
                out[start - self.start:start - self.start + length] = result
            applied_end = start + length
            i = j + 1
        return bytes(out[:size])

    def packed(self):
        data = self.writer.data()
        if self.cut_mark is not None:
            data = data[:(self.marks[self.cut_mark - 1] + 7) // 8]
        return data


def write_lengths(w, lengths, previous, precode_style=0):
    """The pre-code and the 404 lengths (rar29-lz.md §4). Style 1 gives every used pre-code
    symbol length 5 and the rarest one length 15, so that the length-15 form occurs."""
    ops = []
    i = 0
    while i < LIST_SIZE:
        zeros = 0
        while i + zeros < LIST_SIZE and lengths[i + zeros] == 0 and zeros < 138:
            zeros += 1
        if zeros >= 11:
            ops.append((19, zeros - 11, 7)); i += zeros; continue
        if zeros >= 3:
            ops.append((18, zeros - 3, 3)); i += zeros; continue
        if i > 0:
            same = 0
            while i + same < LIST_SIZE and lengths[i + same] == lengths[i - 1] and same < 138:
                same += 1
            if same >= 11:
                ops.append((17, same - 11, 7)); i += same; continue
            if same >= 3:
                ops.append((16, same - 3, 3)); i += same; continue
        ops.append(((lengths[i] - previous[i]) & 15, None, 0))
        i += 1
    freqs = [0] * 20
    for sym, _, _ in ops:
        freqs[sym] += 1
    pre = huffman_lengths(freqs)
    if precode_style == 1:
        used = [i for i in range(20) if freqs[i]]
        pre = [5 if freqs[i] else 0 for i in range(20)]
        pre[min(used, key=lambda i: (freqs[i], i))] = 15
    j = 0
    while j < 20:
        l = pre[j]
        if l == 0:
            run = 0
            while j + run < 20 and pre[j + run] == 0:
                run += 1
            if run >= 3:
                run = min(run, 17)
                w.put(15, 4); w.put(run - 2, 4); j += run; continue
            w.put(0, 4); j += 1; continue
        if l == 15:
            w.put(15, 4); w.put(0, 4)
        else:
            w.put(l, 4)
        j += 1
    codes = canonical(pre)
    for sym, extra, bits in ops:
        code, length = codes[sym]
        w.put(code, length)
        if bits:
            w.put(extra, bits)


# ---------------------------------------------------------------------------------------
# RAR 4 archives (rar-archive.md)

def block(htype, flags, body, add_size=None):
    head = struct.pack('<BHH', htype, flags, 7 + len(body) + (4 if add_size is not None else 0))
    if add_size is not None:
        head += struct.pack('<I', add_size)
    head += body
    return struct.pack('<H', zlib.crc32(head) & 0xFFFF) + head


def archive(members, solid):
    """members: (name, packed, unpacked, crc, dict_bits, solid_flag, method)."""
    out = bytearray(b'Rar!\x1a\x07\x00')
    out += block(0x73, 0x0008 if solid else 0, bytes(6))
    for name, packed, size, crc, dict_bits, solid_flag, method in members:
        flags = 0x8000 | (dict_bits << 5) | (0x10 if solid_flag else 0)
        name_bytes = name.encode()
        body = struct.pack('<IIBIIBBHI', len(packed), size, 2, crc, 0x5A210000, 29, method,
                           len(name_bytes), 0x20) + name_bytes
        head = struct.pack('<BHH', 0x74, flags, 7 + len(body)) + body
        out += struct.pack('<H', zlib.crc32(head) & 0xFFFF) + head + packed
    out += block(0x7B, 0x4000, b'')
    return bytes(out)


class Builder:
    def __init__(self, name, solid=False):
        self.name = name
        self.solid = solid
        self.members = []
        self.listing = []
        self.stream = Stream()

    def _close(self):
        for m in self.members:
            if getattr(m, 'end_position', None) is None and hasattr(m, 's'):
                m.end_position = len(m.s.window)

    def member(self, name, size=None, dict_bits=6, fresh=False):
        self._close()
        if fresh or not self.solid:
            self.stream = Stream()
        m = Member(self.stream, size)
        m.end_position = None
        m.name = name
        m.dict_bits = dict_bits
        m.solid_flag = self.solid and not fresh and any(hasattr(x, 's') for x in self.members)
        m.expect = 'OK'
        self.members.append(m)
        return m

    def stored(self, name, data):
        self._close()
        self.members.append(('stored', name, data))

    def write(self):
        self._close()
        packed_streams = set()
        for m in self.members:
            if not isinstance(m, tuple) and id(m.s) not in packed_streams:
                packed_streams.add(id(m.s))
                m.s.pack()
        entries = []
        for m in self.members:
            if isinstance(m, tuple):
                _, name, data = m
                entries.append((name, data, len(data), zlib.crc32(data), 0, self.solid and bool(entries), 0x30))
                self.listing.append((name, len(data), zlib.crc32(data), 'OK', 'stored', 0, int(self.solid)))
                continue
            packed = m.packed()
            data = m.output()
            size = len(data) if m.size is None else m.size
            crc = zlib.crc32(data)
            entries.append((m.name, packed, size, crc, m.dict_bits, m.solid_flag, 0x33))
            self.listing.append((m.name, size, crc, m.expect, 'lz', m.dict_bits, int(m.solid_flag)))
        (HERE / self.name).write_bytes(archive(entries, self.solid))
        return [(self.name,) + row for row in self.listing]


def random_bytes(rng, n):
    return bytes(rng.randrange(256) for _ in range(n))


def text_bytes(rng, n):
    words = [b'crate', b'filter', b'window', b'match', b'literal', b'solid', b'block', b'code',
             b'table', b'length', b'distance', b'header']
    out = bytearray()
    while len(out) < n:
        out += rng.choice(words) + b' '
    return bytes(out[:n])


# ---------------------------------------------------------------------------------------
# The fixtures

def lz_kinds():
    """Every kind of LZ item: literals, short matches of every slot, matches of every length
    and distance slot with both length bonuses, recent distances with every repeat-length
    slot, repeats of the last match, low-bits runs; matches up to 4 MiB back."""
    rng = random.Random(2901)
    b = Builder('lz_kinds.rar')
    m = b.member('kinds.bin', dict_bits=6)
    m.lz_block(keep=False)
    m.literal(random_bytes(rng, 300))
    m.repeat()  # nothing before any match
    for j in range(8):
        m.short(SHORT_BASE[j] + 1)
        m.short(SHORT_BASE[j] + (1 << SHORT_BITS[j]))
        m.literal(random_bytes(rng, 3))
    for k in range(28):
        m.match(1 + rng.randrange(200), LENGTH_BASE[k] + 3)
        m.match(1 + rng.randrange(200), LENGTH_BASE[k] + 2 + (1 << LENGTH_BITS[k]))
    for r in range(28):
        m.recent(r % 4, LENGTH_BASE[r] + 2 + rng.randrange(1 << LENGTH_BITS[r]))
    m.repeat()
    m.literal(random_bytes(rng, 0x10000))
    # Fill to a little over 4 MiB with long matches, then reach back across it.
    while len(m.s.window) - m.start < (1 << 22) + 0x1000:
        m.match(0x10000 + rng.randrange(0x1000), 258 + 1)
    m.lz_block(keep=True)
    pos = len(m.s.window) - m.start
    for d in range(60):
        low = DISTANCE_BASE[d] + 1
        high = DISTANCE_BASE[d] + (1 << distance_bits(d))
        for distance in (low, high):
            if distance > pos or distance > (1 << 22):
                continue
            if distance_bits(d) >= 4 and m.s.low_count:
                distance = (distance - 1) - ((distance - 1) & 15) + m.s.low_value + 1
                if distance < low or distance > high:
                    continue
            bonus = (distance >= 0x2000) + (distance >= 0x40000)
            m.match(distance, 3 + bonus)
            m.match(distance, 258 + bonus)
    # A low-bits run: symbol 16, then 15 distances with the remembered low value, then more.
    v = m.s.low_value
    m.match(0x5000 + 16 * 3 + v + 1, 10, run=True)
    for i in range(15):
        m.match(0x6000 + 16 * i + v + 1, 7)
    m.match(0x7003, 9)
    m.literal(text_bytes(rng, 500))
    m.end(next_header=False)
    return b.write()


def tables():
    """Code-length lists that use every pre-code form: deltas against the previous lengths,
    keep flags 0 and 1, copy and zero runs, pre-code lengths of 15, incomplete codes, empty
    distance codes; many blocks in one member."""
    rng = random.Random(2902)
    b = Builder('tables.rar')
    m = b.member('tables.bin', dict_bits=2)
    for block_no in range(12):
        m.lz_block(keep=block_no % 3 != 1, precode_style=block_no % 2)
        if block_no % 4 == 0:
            m.literal(bytes([65 + block_no]) * 3)  # one literal symbol: an incomplete code
        elif block_no % 4 == 1:
            m.literal(text_bytes(rng, 2000))
        elif block_no % 4 == 2:
            # Skewed frequencies give long codes, up to the 15-bit limit.
            data = bytearray()
            for i in range(17):
                data += bytes([i]) * (1 << (16 - i) >> 4 or 1)
            m.literal(bytes(data))
        else:
            m.literal(random_bytes(rng, 700))
            for _ in range(40):
                m.match(1 + rng.randrange(600), 3 + rng.randrange(40))
                m.short(1 + rng.randrange(256))
                m.recent(rng.randrange(4), 2 + rng.randrange(20))
    m.end(next_header=True)
    return b.write()


def filters():
    """The six standard filters with forged programs, their parameters and record forms."""
    rng = random.Random(2903)
    rows = []

    b = Builder('filters_x86.rar')
    m = b.member('e8.bin')
    m.lz_block(keep=False)
    code = bytearray()
    for i in range(400):
        code += bytes([0xE8]) + struct.pack('<i', rng.randrange(-5000, 0x1000000 + 5000)) + random_bytes(rng, 3)
    m.literal(random_bytes(rng, 37))
    m.filter('e8', k=0, start=0, length=len(code))
    m.literal(code)
    m.literal(random_bytes(rng, 50))
    # The same definition again, its remembered length and no definition number.
    m.filter(k=None, start=5)
    m.literal(random_bytes(rng, 5) + code)
    # E8E9, with its block 258 further on and a long body form.
    m.filter('e8e9', start=0, length=len(code), plus258=True, long_form=7)
    m.literal(random_bytes(rng, 258))
    m.literal(code.replace(b'\xe8', b'\xe9', 200))
    # Refused: shorter than 4 bytes (the block stays as it is).
    m.filter(k=1, start=0, length=3)
    m.literal(b'\xe8\x01\x02')
    m.end(next_header=False)
    m2 = b.member('itanium.bin')
    m2.lz_block(keep=False)
    bundles = bytearray()
    for i in range(300):
        bundle = bytearray(random_bytes(rng, 16))
        bundle[0] = (bundle[0] & 0xE0) | rng.choice([16, 17, 18, 22, 24, 28, 3])
        bits = int.from_bytes(bundle, 'little')
        for slot in range(3):
            if rng.random() < 0.7:
                bpos = 5 + 41 * slot + 37
                bits = (bits & ~(0xF << bpos)) | (5 << bpos)
        bundles += (bits & ((1 << 128) - 1)).to_bytes(16, 'little')
    m2.literal(random_bytes(rng, 7))
    m2.filter('itanium', k=0, start=3, length=len(bundles))
    m2.literal(random_bytes(rng, 3) + bundles + random_bytes(rng, 30))
    m2.end(next_header=False)
    rows += b.write()

    b = Builder('filters_data.rar')
    m = b.member('delta.bin')
    m.lz_block(keep=False)
    samples = bytearray()
    for i in range(3000):
        samples.append((i * 7 + rng.randrange(3)) & 0xFF)
    m.filter('delta', k=0, start=0, length=len(samples), regs={0: 3})
    m.literal(samples)
    m.filter(k=None, start=0, length=1000, regs={0: 1024}, user_data=True)
    m.literal(random_bytes(rng, 1000))
    m.filter(k=None, start=0, length=100, regs={0: 0})  # refused: no channels
    m.literal(random_bytes(rng, 100))
    m.end(next_header=False)
    m = b.member('rgb.bin')
    m.lz_block(keep=False)
    width = 40
    image = bytearray()
    for y in range(30):
        for x in range(width):
            image += bytes([(x * 3 + y) & 0xFF, (x + y * 5) & 0xFF, (x * y) & 0xFF])
    m.literal(random_bytes(rng, 11))
    m.filter('rgb', k=0, start=0, length=len(image), regs={0: 3 * width + 3, 1: 1})
    m.literal(image)
    m.filter(k=None, start=0, length=len(image), regs={0: 3 * width + 3, 1: 2})
    m.literal(image)
    m.filter(k=None, start=0, length=30, regs={0: 33, 1: 0})  # s >= L: no row above
    m.literal(image[:30])
    m.end(next_header=False)
    m = b.member('audio.bin')
    m.lz_block(keep=False)
    wave = bytearray()
    for i in range(4000):
        wave.append(int(100 * __import__('math').sin(i / 9.0) + rng.randrange(5)) & 0xFF)
    m.filter('audio', k=0, start=0, length=len(wave), regs={0: 2})
    m.literal(wave)
    m.filter(k=None, start=0, length=300, regs={0: 1})
    m.literal(wave[:300])
    m.end(next_header=False)
    rows += b.write()

    b = Builder('filters_order.rar')
    # Chains, a record between them, out of order blocks, overlaps, an empty block, a block
    # past the member's size and one that crosses it.
    m = b.member('chain.bin')
    m.lz_block(keep=False)
    data = random_bytes(rng, 400)
    m.filter('delta', k=0, start=10, length=300, regs={0: 2})
    m.filter('e8', start=10, length=300)
    m.filter(k=1, start=10, length=300, regs={0: 5})
    m.literal(data)
    m.filter(k=1, start=150, length=50, regs={0: 1})  # read first, block later
    m.filter(k=1, start=20, length=50, regs={0: 1})   # starts before it: dropped
    m.literal(data)
    m.filter(k=1, start=0, length=0)                  # empty block
    m.literal(data[:50])
    m.end(next_header=False)
    m = b.member('over.bin', size=500)
    m.lz_block(keep=False)
    m.literal(random_bytes(rng, 400))
    m.filter('delta', k=0, start=0, length=200, regs={0: 1})  # crosses the size
    m.literal(random_bytes(rng, 250))
    m.filter(k=1, start=0, length=10, regs={0: 1})  # starts after the size
    m.end(next_header=False)
    rows += b.write()
    return rows


def solid_groups():
    """A solid group: end codes with and without a following header, filter definitions
    used by later members, a stored member between them, a larger dictionary later."""
    rng = random.Random(2904)
    b = Builder('solid.rar', solid=True)
    m = b.member('a.txt', dict_bits=0)
    m.lz_block(keep=False)
    m.literal(text_bytes(rng, 3000))
    for _ in range(50):
        m.match(1 + rng.randrange(2500), 3 + rng.randrange(30))
    m.filter('delta', k=0, start=0, length=64, regs={0: 4})
    m.literal(random_bytes(rng, 64))
    m.end(next_header=False)
    m = b.member('b.txt', dict_bits=0)  # continues the codes, no header
    m.literal(text_bytes(rng, 500))
    m.match(2000, 100)
    m.filter(k=None, start=0, regs={0: 2})  # member a's definition and remembered length
    m.literal(random_bytes(rng, 64))
    m.end(next_header=True)
    b.stored('s.txt', text_bytes(rng, 77))
    m = b.member('c.txt', dict_bits=0)
    m.lz_block(keep=True)
    m.match(3500, 200)
    m.recent(1, 30)
    m.literal(text_bytes(rng, 100))
    m.end(next_header=False)
    m = b.member('empty.txt', dict_bits=0)
    m.end(next_header=False)
    m = b.member('d.txt', dict_bits=0)
    m.match(3000, 50)
    m.end(next_header=True)
    return b.write()


def failures():
    """Solid pairs whose first member fails; the second shows where decoding went on."""
    rng = random.Random(2905)
    rows = []

    # A match before the start of the stream: decoding goes on (§6.7, §11.3).
    b = Builder('fail_distance.rar', solid=True)
    m = b.member('a.bin')
    m.lz_block(keep=False)
    m.literal(random_bytes(rng, 30))
    m.bad_match(1000, 20)
    m.literal(random_bytes(rng, 30))
    m.expect = 'InvalidMatchDistance'
    m.end(next_header=False)
    m = b.member('b.bin')
    m.match(60, 40)
    m.end(next_header=False)
    rows += b.write()

    # An unknown program: the record is refused, decoding goes on (rar29-filters.md §3).
    b = Builder('fail_unknown.rar', solid=True)
    m = b.member('a.bin')
    m.lz_block(keep=False)
    m.literal(random_bytes(rng, 20))
    m.filter(k=0, start=0, length=20, program=b'\x00' + b'not a filter program')
    m.literal(random_bytes(rng, 40))
    m.expect = 'UnsupportedCompression'
    m.end(next_header=False)
    m = b.member('b.bin')
    m.match(30, 25)
    m.end(next_header=False)
    rows += b.write()

    # A record with a definition number above the definitions: decoding stops at the record;
    # the next member continues without a header (§9.1).
    b = Builder('fail_record.rar', solid=True)
    m = b.member('a.bin', size=100)
    m.lz_block(keep=False)
    m.literal(random_bytes(rng, 55))
    m.raw_record(bytes([0x80, 0x18]))  # k = 6 with no definitions
    m.expect = 'CorruptData'
    m2 = b.member('b.bin')
    m2.literal(random_bytes(rng, 5))
    m2.match(40, 20)
    m2.end(next_header=False)
    m.forced_output = bytes(m.s.window[m.start:m.start + 55])
    rows += b.write()

    # A filter whose block is not complete when the data ends (rar29-filters.md §5.2).
    b = Builder('fail_pending.rar', solid=True)
    m = b.member('a.bin', size=60)
    m.lz_block(keep=False)
    m.literal(random_bytes(rng, 20))
    m.filter('delta', k=0, start=0, length=50, regs={0: 1})
    m.literal(random_bytes(rng, 40))
    m.expect = 'CorruptData'
    m.end(next_header=False)
    m.forced_output = bytes(m.s.window[m.start:m.start + 60])
    m2 = b.member('b.bin')
    m2.literal(random_bytes(rng, 5))
    m2.match(50, 30)
    m2.end(next_header=False)
    rows += b.write()

    # Data that runs out inside an item before the output is complete: the item has no
    # effect, and the next member continues without a header (§9.1).
    b = Builder('fail_short.rar', solid=True)
    m = b.member('a.bin', size=200)
    m.lz_block(keep=False)
    m.literal(random_bytes(rng, 120))
    m.cut_match(100, 60)
    m.expect = 'InputBufferUnderflow'
    m.forced_output = bytes(m.s.window[m.start:m.start + 120])
    m2 = b.member('b.bin')
    m2.match(100, 60)
    m2.end(next_header=False)
    rows += b.write()

    # Data that goes on more than 65,536 bytes past the member's size (§11.1).
    b = Builder('fail_past.rar')
    m = b.member('a.bin', size=1000)
    m.lz_block(keep=False)
    m.literal(random_bytes(rng, 1000))
    for _ in range(300):
        m.match(1000, 258)
    m.end(next_header=False)
    m.expect = 'CorruptData'
    rows += b.write()
    return rows


def held_output():
    # An incomplete first block holds back a second one at position zero.
    # The reset releases both without consuming another byte of output.
    rows = []
    for extra in (0, 1):
        length = 2**22 - 4096 + extra
        b = Builder('held%d.rar' % extra)
        m = b.member('data.bin')
        m.lz_block(keep=False)
        m.filter('delta', k=0, start=length + 100, length=8, regs={0: 1})
        m.filter(k=None, start=0, length=8, regs={0: 1})
        m.literal(b'x')
        q, r = divmod(length - 1, 258)
        for _ in range(q):
            m.match(1, 258)
        m.literal(b'x' * r)
        m.filter('delta', k=0, start=0, length=5, regs={0: 1})
        m.literal(b'abcde')
        m.end(next_header=True)
        if extra:
            m.expect = 'AllocationLimitExceeded'
        rows += b.write()
    return rows


def main():
    rows = []
    rows += lz_kinds()
    rows += tables()
    rows += filters()
    rows += solid_groups()
    rows += failures()
    rows += held_output()
    with open(HERE / 'v29c.lst', 'w') as f:
        f.write('# archive, member, size, CRC-32, expected result (OK or the error code), method,\n'
                '# dictionary bits (64 KiB << n), solid (1: continues the member before it)\n')
        for row in rows:
            f.write('%s\t%s\t%d\t%08X\t%s\t%s\t%d\t%d\n' % row)


if __name__ == '__main__':
    main()
