#!/usr/bin/env python3
"""Write Crate's RAR 2.9 (unpack version 29) test archives (testdata/rar/v29).

Usage: python3 -I v29_fixtures.py [output directory]

The output directory defaults to the directory of this script. Python 3's standard library is
all it needs, and every byte is fixed: the contents come from random.Random with fixed seeds, so
a rerun writes the same archives.

  solid_lz.rar       a solid group of four members: three LZ members that share one set of
                     codes (end codes 0 0 and 0 1), then a PPM member
  ppm_lz.rar         one member that switches between PPM and LZ blocks five times: PPM
                     blocks with and without a model reset, LZ blocks with keep flag 0 and 1
  ppm_switch.rar     the same kind of switching with short blocks
  ppm_escapes.rar    PPM escape handling: escape byte 2 and escape byte 0xAB, every escape
                     code (literal escape, matches, runs, codes 6, 7 and 255)
  ppm_end.rar        five members that end in a PPM model failure (at a plain symbol, after
                     the escape byte, inside a match, a run and a filter record), each followed
                     by a solid member that continues on the recovery model
  filter_unknown.rar a filter whose program matches no standard filter
  filters.rar        all six standard filters, in LZ and PPM blocks: definitions reused, a
                     chain, a definition used by the next solid member
  filter_reset.rar   definition number 0 in the middle of a member, with the earlier filter
                     waiting for its block, complete after 100 bytes, and after 40000 bytes
  filter_many.rar    8300 filter records in one member, complete or waiting, and 100,000
                     filters with empty blocks in a PPM block
  x86_far.rar        E8 and E8E9 blocks more than 16 MiB into a member
  rar4_solid.rar     WinRAR's solid LZ stream from libarchive's
                     ../crypt/test_read_format_rar4_solid_encrypted.rar, decrypted and stored
                     without encryption

The archives that use standard filters carry stand-in programs, not RarLab's: each has the
standard program's length, a valid check byte and the standard CRC-32, which is all a reader
compares (rar29-filters.md section 3), so they run as the standard filter.

Section numbers refer to the RAR specification set: rar29-lz.md, rar29-ppmd.md,
rar29-filters.md, rar-archive.md, rar-crypto.md and common.md.

The PPM model below is a port, with names of its own, of libarchive's archive_ppmd7.c: the
2010 copy of Ppmd7.c (the PPMd var.H model) from 7-Zip's C code by Igor Pavlov, which is in the
public domain, based on PPMd var.H by Dmitry Shkarin, also public domain (rar29-ppmd.md section
1.1). The range encoder was written from rar29-ppmd.md section 4, the decoder of RAR's
carryless range coder (Dmitry Subbotin's design, public domain), run in the other direction.
"""

import sys

# The script imports ../crypt/crypt_fixtures.py: keep Python from writing __pycache__ there.
sys.dont_write_bytecode = True

import heapq  # noqa: E402
import importlib.util  # noqa: E402
import os  # noqa: E402
import random  # noqa: E402
import string  # noqa: E402
import struct  # noqa: E402
import zlib  # noqa: E402


# =============================================================================================
# Contents. Every member is built from these generators, each driven by its own seed.

def words(seed, size):
    """Text: words of 2-8 lowercase letters from a 400-word vocabulary, frequent words more
    likely, separated by spaces and now and then a newline."""
    rng = random.Random(seed)
    vocabulary = [''.join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(2, 8)))
                  for _ in range(400)]
    pieces = []
    length = 0
    while length < size:
        word = vocabulary[min(rng.randrange(400), rng.randrange(400))]
        separator = '\n' if rng.randrange(96) < 8 else ' '
        pieces.append(word + separator)
        length += len(word) + 1
    return ''.join(pieces)[:size].encode()


def x86_code(seed, size, jumps=False):
    """Machine-code-like bytes for the E8 and E8E9 filters (rar29-filters.md 4.1): runs of
    random bytes, each followed by a call opcode 0xE8 (or, with jumps, a jump 0xE9 one time in
    three) and a 32-bit operand that is near, far or backwards."""
    rng = random.Random(seed)
    out = bytearray()
    while len(out) < size:
        out += bytes(rng.randrange(256) for _ in range(rng.randint(1, 11)))
        opcode = 0xE8
        if jumps:
            opcode = 0xE9 if rng.randrange(3) == 0 else 0xE8
        near = rng.randrange(0x40000)
        far = rng.randrange(0x1000000)
        back = -rng.randint(1, 0x7FFF)
        operand = (near, far, back)[rng.randrange(3)]
        out += bytes([opcode]) + operand.to_bytes(4, 'little', signed=True)
    return bytes(out[:size])


def drift(seed, size, channels):
    """Interleaved channels of slowly changing byte values, for the delta and audio filters
    (rar29-filters.md 4.3, 4.5)."""
    rng = random.Random(seed)
    values = [rng.randrange(256) for _ in range(channels)]
    out = bytearray()
    for i in range(size):
        channel = i % channels
        out.append(values[channel])
        values[channel] = (values[channel] + rng.randint(-3, 3)) & 0xFF
    return bytes(out)


def ia64_code(seed, size):
    """16-byte bundles of random bytes whose template (low 5 bits of byte 0) is 16 and whose
    last slot's top bits are set, so the Itanium filter (rar29-filters.md 4.2) changes them."""
    rng = random.Random(seed)
    out = bytearray()
    while len(out) < size:
        bundle = bytearray(rng.randrange(256) for _ in range(16))
        bundle[0] = (bundle[0] & 0xE0) | 0x10
        bundle[15] = (bundle[15] & 0x0F) | 0x50
        out += bundle
    return bytes(out[:size])


def picture(seed, size, row):
    """Rows of `row` bytes, each row a small random change of the one above, for the RGB filter
    (rar29-filters.md 4.4)."""
    rng = random.Random(seed)
    line = [rng.randrange(256) for _ in range(row)]
    out = bytearray(line)
    while len(out) < size:
        line = [(b + rng.randint(-3, 3)) & 0xFF for b in line]
        out += bytes(line)
    return bytes(out[:size])


def noise(seed, size):
    rng = random.Random(seed)
    return bytes(rng.randrange(256) for _ in range(size))


# =============================================================================================
# Filter programs and records (rar29-filters.md sections 2 and 3).

# (program length P, CRC-32 of the program) of the standard filters, rar29-filters.md 3.
STANDARD_PROGRAMS = {
    'e8': (53, 0xAD576887),
    'e8e9': (57, 0x3CD7E57E),
    'itanium': (120, 0x3769893F),
    'delta': (29, 0x0E06077D),
    'rgb': (149, 0x1C2C5DC8),
    'audio': (216, 0xBC85E701),
}


def _stand_in_layout(filler, free, length):
    """filler, four free bytes, a balance byte, then filler up to `length` bytes. The balance
    byte makes byte 0 (the filler) equal to the XOR of bytes 1 to P-1: the check byte."""
    xor = filler if (length - 6) % 2 else 0
    for b in free:
        xor ^= b
    return bytes([filler]) + free + bytes([filler ^ xor]) + bytes([filler]) * (length - 6)


def stand_in_program(kind, filler):
    """A program that a reader takes for the standard filter `kind`: the standard length, a
    valid check byte and the standard CRC-32 (rar29-filters.md 3), but not RarLab's code.

    The CRC-32 of the layout is an affine function of the 32 bits of the four free bytes over
    GF(2) (the balance byte is linear in them too), so the free bytes that give the wanted
    CRC-32 are the solution of a 32 x 32 linear system."""
    length, wanted = STANDARD_PROGRAMS[kind]
    base = zlib.crc32(_stand_in_layout(filler, bytes(4), length))
    # Gaussian elimination: pivots maps a leading bit to (column, the free bits that make it).
    pivots = {}
    for bit in range(32):
        free = (1 << bit).to_bytes(4, 'little')
        column = zlib.crc32(_stand_in_layout(filler, free, length)) ^ base
        chosen = 1 << bit
        for top in sorted(pivots, reverse=True):
            if column >> top & 1:
                column ^= pivots[top][0]
                chosen ^= pivots[top][1]
        if column:
            pivots[column.bit_length() - 1] = (column, chosen)
    assert len(pivots) == 32, 'no unique stand-in for this filler'
    rest = wanted ^ base
    free = 0
    for top in sorted(pivots, reverse=True):
        if rest >> top & 1:
            rest ^= pivots[top][0]
            free ^= pivots[top][1]
    program = _stand_in_layout(filler, free.to_bytes(4, 'little'), length)
    assert zlib.crc32(program) == wanted and program_kind(program) == kind
    return program


def program_kind(program):
    """The standard filter a program stands for, or None (rar29-filters.md 3)."""
    check = 0
    for b in program[1:]:
        check ^= b
    if not program or check != program[0]:
        return None
    for kind, (length, crc) in STANDARD_PROGRAMS.items():
        if (length, crc) == (len(program), zlib.crc32(program)):
            return kind
    return None


# The fillers are arbitrary; these are the ones the fixtures have always used, so that the
# archives stay as they were. The E8E9 and delta stand-ins are new.
E8_PROGRAM = stand_in_program('e8', ord('n'))
E8E9_PROGRAM = stand_in_program('e8e9', ord('J'))
ITANIUM_PROGRAM = stand_in_program('itanium', ord('~'))
DELTA_PROGRAM = stand_in_program('delta', ord('D'))
RGB_PROGRAM = stand_in_program('rgb', ord('$'))
AUDIO_PROGRAM = stand_in_program('audio', ord('j'))
# Four bytes with a valid check byte that match no table entry: an unknown filter.
UNKNOWN_PROGRAM = bytes.fromhex('695a1122')


class BitWriter:
    """Bits, most significant bit of each byte first (common.md section 1)."""

    def __init__(self):
        self.out = bytearray()
        self.value = 0
        self.count = 0

    def put(self, value, nbits):
        self.value = (self.value << nbits) | value
        self.count += nbits
        while self.count >= 8:
            self.count -= 8
            self.out.append((self.value >> self.count) & 0xFF)
        self.value &= (1 << self.count) - 1

    def align(self):
        """Zero bits up to the next byte boundary."""
        if self.count:
            self.put(0, 8 - self.count)

    def take(self):
        """The whole bytes written so far (the writer must be aligned); they are removed."""
        assert self.count == 0
        data = bytes(self.out)
        self.out.clear()
        return data


def put_number(bits, value):
    """A number in a record body (rar29-filters.md 2.2), in its shortest form."""
    if value < 16:
        bits.put(0, 2)
        bits.put(value, 4)
    elif value < 256:
        bits.put(1, 2)
        bits.put(value, 8)
    elif value < 0x10000:
        bits.put(2, 2)
        bits.put(value, 16)
    else:
        bits.put(3, 2)
        bits.put(value, 32)


def filter_record(start, length=None, number=None, registers=None, program=None):
    """The bytes of a filter record (rar29-filters.md 2.1-2.3).

    number is the k field: None leaves it out (the last used definition), 0 resets, k > 0
    names definition k - 1. A record that creates a definition passes its program."""
    flags = 0
    body = BitWriter()
    if number is not None:
        flags |= 0x80
        put_number(body, number)
    if start >= 258:
        flags |= 0x40
        start -= 258
    put_number(body, start)
    if length is not None:
        flags |= 0x20
        put_number(body, length)
    if registers:
        flags |= 0x10
        mask = sum(1 << i for i in registers)
        body.put(mask, 7)
        for i in sorted(registers):
            put_number(body, registers[i])
    if program is not None:
        put_number(body, len(program))
        for b in program:
            body.put(b, 8)
    body.align()
    body = body.take()
    if len(body) <= 6:
        return bytes([flags | (len(body) - 1)]) + body
    if len(body) <= 255 + 7:
        return bytes([flags | 6, len(body) - 7]) + body
    return bytes([flags | 7]) + struct.pack('>H', len(body)) + body


# =============================================================================================
# The standard filters as a reader runs them (rar29-filters.md section 4). The generator needs
# them for the members' CRC-32s, which cover the filtered output.

def run_e8(block, offset, jumps):
    out = bytearray(block)
    if len(out) < 4:
        return bytes(out)
    p = 0
    while p < len(out) - 4:
        if out[p] == 0xE8 or (jumps and out[p] == 0xE9):
            operand = int.from_bytes(out[p + 1:p + 5], 'little', signed=True)
            here = p + 1 + offset
            if -here <= operand < 0:
                operand += 0x1000000
            elif 0 <= operand < 0x1000000:
                operand -= here
            out[p + 1:p + 5] = (operand & 0xFFFFFFFF).to_bytes(4, 'little')
            p += 5
        else:
            p += 1
    return bytes(out)


def run_itanium(block, offset):
    out = bytearray(block)
    if len(out) < 21:
        return bytes(out)
    slot_masks = [4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0]
    for p in range(0, len(out) - 21, 16):
        template = out[p] & 0x1F
        if template < 16:
            continue
        bundle = int.from_bytes(out[p:p + 19], 'little')
        for slot in range(3):
            if slot_masks[template - 16] & (1 << slot):
                position = 5 + 41 * slot
                if (bundle >> (position + 37)) & 0xF == 5:
                    field = (bundle >> (position + 13)) & 0xFFFFF
                    field = (field - (offset + p) // 16) & 0xFFFFF
                    bundle &= ~(0xFFFFF << (position + 13))
                    bundle |= field << (position + 13)
        out[p:p + 19] = bundle.to_bytes(19, 'little')
    return bytes(out)


def run_delta(block, channels):
    if len(block) > 0x20000 or not 0 < channels <= 1024:
        return block
    out = bytearray(len(block))
    source = iter(block)
    for channel in range(channels):
        value = 0
        for i in range(channel, len(block), channels):
            value = (value - next(source)) & 0xFF
            out[i] = value
    return bytes(out)


def run_rgb(block, stride, first):
    size = len(block)
    if not (3 <= size <= 0x20000 and first <= 2 and 3 <= stride <= size + 3):
        return block
    out = bytearray(size)
    source = iter(block)
    for colour in range(3):
        value = 0
        for i in range(colour, size, 3):
            if i >= stride:
                above = out[i - stride + 3]
                above_left = out[i - stride]
                guess = value + above - above_left
                da, db, dc = abs(guess - value), abs(guess - above), abs(guess - above_left)
                if da <= db and da <= dc:
                    predicted = value
                elif db <= dc:
                    predicted = above
                else:
                    predicted = above_left
            else:
                predicted = value
            value = out[i] = (predicted - next(source)) & 0xFF
    for i in range(first, size - 2, 3):
        out[i] = (out[i] + out[i + 1]) & 0xFF
        out[i + 2] = (out[i + 2] + out[i + 1]) & 0xFF
    return bytes(out)


def _signed8(value):
    return value - 256 if value >= 128 else value


def run_audio(block, channels):
    if len(block) > 0x20000 or not 0 < channels <= 128:
        return block
    out = bytearray(len(block))
    source = iter(block)
    for channel in range(channels):
        previous = error = d1 = d2 = d3 = k1 = k2 = k3 = 0
        sums = [0] * 7
        for count, i in enumerate(range(channel, len(block), channels)):
            d3, d2, d1 = d2, error - d1, error
            predicted = ((8 * previous + k1 * d1 + k2 * d2 + k3 * d3) >> 3) & 0xFF
            delta = next(source)
            value = (predicted - delta) & 0xFF
            error = _signed8((value - previous) & 0xFF)
            previous = value
            scaled = 8 * _signed8(delta)
            for j, guess in enumerate((scaled, scaled - d1, scaled + d1, scaled - d2,
                                       scaled + d2, scaled - d3, scaled + d3)):
                sums[j] += abs(guess)
            if count % 32 == 0:
                best = sums.index(min(sums))
                sums = [0] * 7
                if best == 1 and k1 >= -16:
                    k1 -= 1
                elif best == 2 and k1 < 16:
                    k1 += 1
                elif best == 3 and k2 >= -16:
                    k2 -= 1
                elif best == 4 and k2 < 16:
                    k2 += 1
                elif best == 5 and k3 >= -16:
                    k3 -= 1
                elif best == 6 and k3 < 16:
                    k3 += 1
            out[i] = value
    return bytes(out)


def run_filter(kind, block, offset, registers):
    if kind == 'e8':
        return run_e8(block, offset, False)
    if kind == 'e8e9':
        return run_e8(block, offset, True)
    if kind == 'itanium':
        return run_itanium(block, offset)
    if kind == 'delta':
        return run_delta(block, registers.get(0, 0))
    if kind == 'rgb':
        return run_rgb(block, registers.get(0, 0), registers.get(1, 0))
    if kind == 'audio':
        return run_audio(block, registers.get(0, 0))
    return block


def filtered_output(decoded, filters):
    """The member's output (rar29-filters.md 5.1): filters in record order, each applied if its
    block starts at or after the end of the last applied block; a record directly after with
    the same block continues the chain."""
    out = bytearray(decoded)
    applied_end = 0
    i = 0
    while i < len(filters):
        start, length, kind, registers = filters[i]
        if start < applied_end:
            i += 1
            continue
        result = run_filter(kind, decoded[start:start + length], start, registers)
        while i + 1 < len(filters) and filters[i + 1][:2] == (start, length):
            i += 1
            result = run_filter(filters[i][2], result, start, filters[i][3])
        out[start:start + length] = result
        applied_end = start + length
        i += 1
    return bytes(out[:len(decoded)])


# =============================================================================================
# PPMd var.H (rar29-ppmd.md section 5), encoder side, ported from libarchive's
# archive_ppmd7.c (see the top of this file). The model lives in a byte array laid out as that
# code lays out its memory, so that it runs out of memory and restarts at the same symbols as
# a reader's model does.

PPM_UNIT_BYTES = 12
PPM_FREQ_LIMIT = 124
PPM_ROUND_BITS = 7
PPM_ADAPT_BITS = 7
PPM_PROB_SCALE = 1 << (PPM_ROUND_BITS + PPM_ADAPT_BITS)
PPM_SIZE_CLASSES = 38
PPM_BINARY_START = [0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051]
PPM_ESCAPE_STEPS = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2]


def _ppm_size_classes():
    """The allocator's 38 block sizes (1-4, 6, 8, ... 24, 28, ... 128 units of 12 bytes), and the
    row of escape estimators used for a given number of symbols left to code."""
    class_of_units = [0] * 128
    units_of_class = [0] * PPM_SIZE_CLASSES
    k = 0
    for i in range(PPM_SIZE_CLASSES):
        for _ in range(4 if i >= 12 else (i >> 2) + 1):
            class_of_units[k] = i
            k += 1
        units_of_class[i] = k
    estimator_row = [0, 1, 2] + [0] * 253
    m, k = 3, 1
    for i in range(3, 256):
        estimator_row[i] = m
        k -= 1
        if k == 0:
            m += 1
            k = m - 2
    return class_of_units, units_of_class, estimator_row


PPM_CLASS_OF_UNITS, PPM_UNITS_OF_CLASS, PPM_ESTIMATOR_ROW = _ppm_size_classes()
PPM_BINARY_COLUMN = [0, 2] + [4] * 9 + [6] * (256 - 11)
PPM_HIGH_SYMBOL = [0] * 0x40 + [8] * 0xC0


def _size_class(units):
    return PPM_CLASS_OF_UNITS[units - 1]


class EscapeEstimator:
    __slots__ = ('total', 'shift', 'countdown')

    def __init__(self):
        self.total = self.shift = self.countdown = 0

    def update(self):
        if self.shift < PPM_ADAPT_BITS:
            self.countdown = (self.countdown - 1) & 0xFF
            if self.countdown == 0:
                self.total = (self.total << 1) & 0xFFFF
                self.countdown = (3 << self.shift) & 0xFF
                self.shift += 1


class PpmModel:
    """Contexts: symbol count @0 (16 bits), frequency sum @2 (16), states @4 (32), parent
    (the context one symbol shorter) @8 (32); a context with one symbol keeps that state at
    context + 2. States: symbol @0, frequency @1, successor @2 (32)."""

    def __init__(self, memory, order):
        self.size = memory
        self.base = 4 - (memory & 3)
        self.mem = bytearray(self.base + memory + PPM_UNIT_BYTES)
        self.binary_probs = [[0] * 64 for _ in range(128)]
        self.estimators = [[EscapeEstimator() for _ in range(16)] for _ in range(25)]
        self.fixed_estimator = EscapeEstimator()
        self.order_limit = order
        self.new_escape = 0
        self.high_symbol = 0
        self.start_over()
        self.fixed_estimator.shift = PPM_ADAPT_BITS
        self.fixed_estimator.total = 0
        self.fixed_estimator.countdown = 64

    def u16(self, o):
        return self.mem[o] | (self.mem[o + 1] << 8)

    def set16(self, o, v):
        self.mem[o] = v & 0xFF
        self.mem[o + 1] = (v >> 8) & 0xFF

    def u32(self, o):
        m = self.mem
        return m[o] | (m[o + 1] << 8) | (m[o + 2] << 16) | (m[o + 3] << 24)

    def set32(self, o, v):
        self.mem[o:o + 4] = (v & 0xFFFFFFFF).to_bytes(4, 'little')

    def symbols_in(self, c):
        return self.u16(c)

    def total_of(self, c):
        return self.u16(c + 2)

    def states_at(self, c):
        return self.u32(c + 4)

    def parent_of(self, c):
        return self.u32(c + 8)

    def symbol_of(self, s):
        return self.mem[s]

    def freq_of(self, s):
        return self.mem[s + 1]

    def successor_of(self, s):
        return self.u32(s + 2)

    def swap_states(self, a, b):
        m = self.mem
        m[a:a + 6], m[b:b + 6] = m[b:b + 6], m[a:a + 6]

    # Allocator: free lists of blocks of 1-128 units, units from the low end for states, from
    # the high end for contexts, and the text area growing up from the start.
    def push_free(self, node, index):
        self.set32(node, self.free[index])
        self.free[index] = node

    def pop_free(self, index):
        node = self.free[index]
        self.free[index] = self.u32(node)
        return node

    def split_free(self, ptr, old_index, new_index):
        units = PPM_UNITS_OF_CLASS[old_index] - PPM_UNITS_OF_CLASS[new_index]
        ptr += PPM_UNITS_OF_CLASS[new_index] * PPM_UNIT_BYTES
        i = _size_class(units)
        if PPM_UNITS_OF_CLASS[i] != units:
            i -= 1
            k = PPM_UNITS_OF_CLASS[i]
            self.push_free(ptr + k * PPM_UNIT_BYTES, units - k - 1)
        self.push_free(ptr, i)

    def merge_free_blocks(self):
        head = self.base + self.size
        n = head
        self.merge_countdown = 255
        for i in range(PPM_SIZE_CLASSES):
            units = PPM_UNITS_OF_CLASS[i]
            following = self.free[i]
            self.free[i] = 0
            while following != 0:
                node = following
                self.set32(node + 4, n)
                self.set32(n + 8, following)
                n = following
                following = self.u32(node)
                self.set16(node, 0)
                self.set16(node + 2, units)
        self.set16(head, 1)
        self.set32(head + 4, n)
        self.set32(n + 8, head)
        if self.low_free != self.high_free:
            self.set16(self.low_free, 1)
        while n != head:
            node = n
            units = self.u16(node + 2)
            while True:
                neighbour = node + units * PPM_UNIT_BYTES
                units += self.u16(neighbour + 2)
                if self.u16(neighbour) != 0 or units >= 0x10000:
                    break
                before = self.u32(neighbour + 8)
                after = self.u32(neighbour + 4)
                self.set32(before + 4, after)
                self.set32(after + 8, before)
                self.set16(node + 2, units)
            n = self.u32(node + 4)
        n = self.u32(head + 4)
        while n != head:
            node = n
            following = self.u32(node + 4)
            units = self.u16(node + 2)
            while units > 128:
                self.push_free(node, PPM_SIZE_CLASSES - 1)
                units -= 128
                node += 128 * PPM_UNIT_BYTES
            i = _size_class(units)
            if PPM_UNITS_OF_CLASS[i] != units:
                i -= 1
                k = PPM_UNITS_OF_CLASS[i]
                self.push_free(node + k * PPM_UNIT_BYTES, units - k - 1)
            self.push_free(node, i)
            n = following

    def allocate_slowly(self, index):
        if self.merge_countdown == 0:
            self.merge_free_blocks()
            if self.free[index] != 0:
                return self.pop_free(index)
        i = index
        while True:
            i += 1
            if i == PPM_SIZE_CLASSES:
                size = PPM_UNITS_OF_CLASS[index] * PPM_UNIT_BYTES
                self.merge_countdown = (self.merge_countdown - 1) & 0xFF
                if self.units_floor - self.text > size:
                    self.units_floor -= size
                    return self.units_floor
                return 0
            if self.free[i] != 0:
                break
        block = self.pop_free(i)
        self.split_free(block, i, index)
        return block

    def allocate(self, index):
        if self.free[index] != 0:
            return self.pop_free(index)
        size = PPM_UNITS_OF_CLASS[index] * PPM_UNIT_BYTES
        if size <= self.high_free - self.low_free:
            block = self.low_free
            self.low_free += size
            return block
        return self.allocate_slowly(index)

    def shrink_block(self, old, old_units, new_units):
        i0 = _size_class(old_units)
        i1 = _size_class(new_units)
        if i0 == i1:
            return old
        if self.free[i1] != 0:
            block = self.pop_free(i1)
            n = new_units * PPM_UNIT_BYTES
            self.mem[block:block + n] = self.mem[old:old + n]
            self.push_free(old, i0)
            return block
        self.split_free(old, i0, i1)
        return old

    def start_over(self):
        self.free = [0] * PPM_SIZE_CLASSES
        self.text = self.base
        self.high_free = self.text + self.size
        # The units take 7/8 of the memory at the top, the text the rest.
        units = self.size // 8 // PPM_UNIT_BYTES * 7 * PPM_UNIT_BYTES
        self.low_free = self.units_floor = self.high_free - units
        self.merge_countdown = 0
        self.order_drop = self.order_limit
        self.hit_run = self.hit_run_start = -min(self.order_limit, 12) - 1
        self.last_hit = 0
        self.high_free -= PPM_UNIT_BYTES
        root = self.high_free
        self.context = self.top_context = root
        self.set32(root + 8, 0)
        self.set16(root, 256)
        self.set16(root + 2, 257)
        states = self.low_free
        self.state = states
        self.low_free += 128 * PPM_UNIT_BYTES
        self.set32(root + 4, states)
        for i in range(256):
            s = states + 6 * i
            self.mem[s] = i
            self.mem[s + 1] = 1
            self.set32(s + 2, 0)
        for i in range(128):
            for k in range(8):
                value = PPM_PROB_SCALE - PPM_BINARY_START[k] // (i + 2)
                for m in range(0, 64, 8):
                    self.binary_probs[i][k + m] = value
        for i in range(25):
            for estimator in self.estimators[i]:
                estimator.shift = PPM_ADAPT_BITS - 4
                estimator.total = (5 * i + 10) << estimator.shift
                estimator.countdown = 4

    def make_successors(self, skip):
        c = self.context
        found = self.state
        up_branch = self.successor_of(found)
        pending = [] if skip else [found]
        symbol = self.symbol_of(found)
        while self.parent_of(c):
            c = self.parent_of(c)
            if self.symbols_in(c) != 1:
                s = self.states_at(c)
                while self.symbol_of(s) != symbol:
                    s += 6
            else:
                s = c + 2
            successor = self.successor_of(s)
            if successor != up_branch:
                c = successor
                if not pending:
                    return c
                break
            pending.append(s)
        up_symbol = self.mem[up_branch]
        up_successor = up_branch + 1
        if self.symbols_in(c) == 1:
            up_freq = self.freq_of(c + 2)
        else:
            s = self.states_at(c)
            while self.symbol_of(s) != up_symbol:
                s += 6
            cf = self.freq_of(s) - 1
            s0 = self.total_of(c) - self.symbols_in(c) - cf
            if 2 * cf <= s0:
                add = 1 if 5 * cf > s0 else 0
            else:
                add = (2 * cf + 3 * s0 - 1) // (2 * s0)
            up_freq = (1 + add) & 0xFF
        while pending:
            if self.high_free != self.low_free:
                self.high_free -= PPM_UNIT_BYTES
                child = self.high_free
            elif self.free[0] != 0:
                child = self.pop_free(0)
            else:
                child = self.allocate_slowly(0)
                if not child:
                    return 0
            self.set16(child, 1)
            self.mem[child + 2] = up_symbol
            self.mem[child + 3] = up_freq
            self.set32(child + 4, up_successor)
            self.set32(child + 8, c)
            self.set32(pending.pop() + 2, child)
            c = child
        return c

    def extend_contexts(self):
        found = self.state
        symbol = self.symbol_of(found)
        freq = self.freq_of(found)
        successor_of_found = self.successor_of(found)
        if freq < PPM_FREQ_LIMIT // 4 and self.parent_of(self.context) != 0:
            c = self.parent_of(self.context)
            if self.symbols_in(c) == 1:
                s = c + 2
                if self.freq_of(s) < 32:
                    self.mem[s + 1] += 1
            else:
                s = self.states_at(c)
                if self.symbol_of(s) != symbol:
                    while True:
                        s += 6
                        if self.symbol_of(s) == symbol:
                            break
                    if self.freq_of(s) >= self.freq_of(s - 6):
                        self.swap_states(s, s - 6)
                        s -= 6
                if self.freq_of(s) < PPM_FREQ_LIMIT - 9:
                    self.mem[s + 1] += 2
                    self.set16(c + 2, self.total_of(c) + 2)
        if self.order_drop == 0:
            self.context = self.top_context = self.make_successors(True)
            if self.context == 0:
                self.start_over()
                return
            self.set32(self.state + 2, self.context)
            return
        self.mem[self.text] = symbol
        self.text += 1
        successor = self.text
        if self.text >= self.units_floor:
            self.start_over()
            return
        if successor_of_found:
            if successor_of_found <= successor:
                created = self.make_successors(False)
                if created == 0:
                    self.start_over()
                    return
                successor_of_found = created
            self.order_drop -= 1
            if self.order_drop == 0:
                successor = successor_of_found
                if self.top_context != self.context:
                    self.text -= 1
        else:
            self.set32(self.state + 2, successor)
            successor_of_found = self.context
        found = self.state
        symbols = self.symbols_in(self.context)
        s0 = self.total_of(self.context) - symbols - (self.freq_of(found) - 1)
        c = self.top_context
        while c != self.context:
            count1 = self.symbols_in(c)
            if count1 != 1:
                if (count1 & 1) == 0:
                    old_units = count1 >> 1
                    i = _size_class(old_units)
                    if i != _size_class(old_units + 1):
                        block = self.allocate(i + 1)
                        if not block:
                            self.start_over()
                            return
                        old = self.states_at(c)
                        n = old_units * PPM_UNIT_BYTES
                        self.mem[block:block + n] = self.mem[old:old + n]
                        self.push_free(old, i)
                        self.set32(c + 4, block)
                total = self.total_of(c)
                total += ((1 if 2 * count1 < symbols else 0)
                         + 2 * (1 if 4 * count1 <= symbols and total <= 8 * count1 else 0))
                self.set16(c + 2, total)
            else:
                s = self.allocate(0)
                if not s:
                    self.start_over()
                    return
                self.mem[s:s + 6] = self.mem[c + 2:c + 8]
                self.set32(c + 4, s)
                f = self.freq_of(s)
                f = f << 1 if f < PPM_FREQ_LIMIT // 4 - 1 else PPM_FREQ_LIMIT - 4
                self.mem[s + 1] = f
                self.set16(c + 2, f + self.new_escape + (1 if symbols > 3 else 0))
            cf = 2 * self.freq_of(found) * (self.total_of(c) + 6)
            sf = s0 + self.total_of(c)
            if cf < 6 * sf:
                cf = 1 + (1 if cf > sf else 0) + (1 if cf >= 4 * sf else 0)
                self.set16(c + 2, self.total_of(c) + 3)
            else:
                cf = (4 + (1 if cf >= 9 * sf else 0) + (1 if cf >= 12 * sf else 0)
                      + (1 if cf >= 15 * sf else 0))
                self.set16(c + 2, self.total_of(c) + cf)
            s = self.states_at(c) + count1 * 6
            self.set32(s + 2, successor)
            self.mem[s] = symbol
            self.mem[s + 1] = cf
            self.set16(c, count1 + 1)
            c = self.parent_of(c)
        self.top_context = self.context = successor_of_found

    def halve_frequencies(self):
        mc = self.context
        states = self.states_at(mc)
        s = self.state
        moved = self.mem[s:s + 6]
        while s != states:
            self.mem[s:s + 6] = self.mem[s - 6:s]
            s -= 6
        self.mem[s:s + 6] = moved
        esc_freq = self.total_of(mc) - self.freq_of(s)
        adder = 1 if self.order_drop != 0 else 0
        f = (self.freq_of(s) + 4 + adder) >> 1
        self.mem[s + 1] = f
        total = f
        i = self.symbols_in(mc) - 1
        while True:
            s += 6
            esc_freq -= self.freq_of(s)
            f = (self.freq_of(s) + adder) >> 1
            self.mem[s + 1] = f
            total += f
            if f > self.freq_of(s - 6):
                s1 = s
                moved = self.mem[s1:s1 + 6]
                while True:
                    self.mem[s1:s1 + 6] = self.mem[s1 - 6:s1]
                    s1 -= 6
                    if s1 == states or moved[1] <= self.freq_of(s1 - 6):
                        break
                self.mem[s1:s1 + 6] = moved
            i -= 1
            if i == 0:
                break
        if self.freq_of(s) == 0:
            symbols = self.symbols_in(mc)
            i = 0
            while True:
                i += 1
                s -= 6
                if self.freq_of(s) != 0:
                    break
            esc_freq += i
            self.set16(mc, symbols - i)
            if self.symbols_in(mc) == 1:
                kept = bytearray(self.mem[states:states + 6])
                while True:
                    kept[1] -= kept[1] >> 1
                    esc_freq >>= 1
                    if esc_freq <= 1:
                        break
                self.push_free(states, _size_class((symbols + 1) >> 1))
                self.state = mc + 2
                self.mem[mc + 2:mc + 8] = kept
                return
            n0 = (symbols + 1) >> 1
            n1 = (self.symbols_in(mc) + 1) >> 1
            if n0 != n1:
                self.set32(mc + 4, self.shrink_block(states, n0, n1))
        self.set16(mc + 2, (total + esc_freq - (esc_freq >> 1)) & 0xFFFF)
        self.state = self.states_at(mc)

    def escape_estimate(self, excluded_count):
        mc = self.context
        symbols = self.symbols_in(mc)
        open_count = symbols - excluded_count
        if symbols == 256:
            return self.fixed_estimator, 1
        row = self.estimators[PPM_ESTIMATOR_ROW[open_count - 1]]
        estimator = row[(1 if open_count < self.symbols_in(self.parent_of(mc)) - symbols else 0)
                        + 2 * (1 if self.total_of(mc) < 11 * symbols else 0)
                        + 4 * (1 if excluded_count > open_count else 0)
                        + self.high_symbol]
        r = estimator.total >> estimator.shift
        estimator.total = (estimator.total - r) & 0xFFFF
        return estimator, r + (1 if r == 0 else 0)

    def advance(self):
        c = self.successor_of(self.state)
        if self.order_drop == 0 and c > self.text:
            self.context = self.top_context = c
        else:
            self.extend_contexts()

    def after_first_hit(self):
        mc = self.context
        self.last_hit = 1 if 2 * self.freq_of(self.state) > self.total_of(mc) else 0
        self.hit_run += self.last_hit
        self.set16(mc + 2, self.total_of(mc) + 4)
        f = self.freq_of(self.state) + 4
        self.mem[self.state + 1] = f & 0xFF
        if f > PPM_FREQ_LIMIT:
            self.halve_frequencies()
        self.advance()

    def after_later_hit(self):
        s = self.state
        self.mem[s + 1] += 4
        mc = self.context
        self.set16(mc + 2, self.total_of(mc) + 4)
        if self.freq_of(s) > self.freq_of(s - 6):
            self.swap_states(s, s - 6)
            s -= 6
            self.state = s
            if self.freq_of(s) > PPM_FREQ_LIMIT:
                self.halve_frequencies()
        self.advance()

    def after_escaped_hit(self):
        mc = self.context
        self.set16(mc + 2, self.total_of(mc) + 4)
        f = self.freq_of(self.state) + 4
        self.mem[self.state + 1] = f & 0xFF
        if f > PPM_FREQ_LIMIT:
            self.halve_frequencies()
        self.hit_run = self.hit_run_start
        self.extend_contexts()

    def encode(self, coder, symbol):
        """Encode a byte, or -1: the end marker, an escape out of the root context, which a
        reader takes for a model failure (rar29-ppmd.md section 9)."""
        mc = self.context
        excluded = set()
        if self.symbols_in(mc) != 1:
            s = self.states_at(mc)
            total = self.total_of(mc)
            if self.symbol_of(s) == symbol:
                coder.encode(0, self.freq_of(s), total)
                self.state = s
                self.after_first_hit()
                return
            self.last_hit = 0
            low = self.freq_of(s)
            for _ in range(self.symbols_in(mc) - 1):
                s += 6
                if self.symbol_of(s) == symbol:
                    coder.encode(low, self.freq_of(s), total)
                    self.state = s
                    self.after_later_hit()
                    return
                low += self.freq_of(s)
            self.high_symbol = PPM_HIGH_SYMBOL[self.symbol_of(self.state)]
            coder.encode(low, total - low, total)
            states = self.states_at(mc)
            for k in range(self.symbols_in(mc)):
                excluded.add(self.symbol_of(states + 6 * k))
        else:
            one = mc + 2
            self.high_symbol = PPM_HIGH_SYMBOL[self.symbol_of(self.state)]
            i = self.freq_of(one) - 1
            j = (self.last_hit + PPM_BINARY_COLUMN[self.symbols_in(self.parent_of(mc)) - 1]
                 + self.high_symbol + 2 * PPM_HIGH_SYMBOL[self.symbol_of(one)]
                 + ((self.hit_run >> 26) & 0x20))
            prob = self.binary_probs[i][j]
            if self.symbol_of(one) == symbol:
                coder.encode(0, prob, PPM_PROB_SCALE)
                step = (prob + (1 << (PPM_ADAPT_BITS - 2))) >> PPM_ADAPT_BITS
                self.binary_probs[i][j] = (prob + (1 << PPM_ROUND_BITS) - step) & 0xFFFF
                self.state = one
                f = self.freq_of(one)
                self.mem[one + 1] = f + (1 if f < 128 else 0)
                self.last_hit = 1
                self.hit_run += 1
                self.advance()
                return
            coder.encode(prob, PPM_PROB_SCALE - prob, PPM_PROB_SCALE)
            prob = (prob - ((prob + (1 << (PPM_ADAPT_BITS - 2))) >> PPM_ADAPT_BITS)) & 0xFFFF
            self.binary_probs[i][j] = prob
            self.new_escape = PPM_ESCAPE_STEPS[prob >> 10]
            excluded.add(self.symbol_of(one))
            self.last_hit = 0
        while True:
            excluded_count = self.symbols_in(self.context)
            while True:
                self.order_drop += 1
                if not self.parent_of(self.context):
                    assert symbol == -1, 'symbol not in the root context'
                    return
                self.context = self.parent_of(self.context)
                if self.symbols_in(self.context) != excluded_count:
                    break
            mc = self.context
            estimator, esc_freq = self.escape_estimate(excluded_count)
            states = self.states_at(mc)
            candidates = [states + 6 * k for k in range(self.symbols_in(mc))
                          if self.symbol_of(states + 6 * k) not in excluded]
            open_total = sum(self.freq_of(s) for s in candidates)
            total = open_total + esc_freq
            low = 0
            for s in candidates:
                if self.symbol_of(s) == symbol:
                    coder.encode(low, self.freq_of(s), total)
                    estimator.update()
                    self.state = s
                    self.after_escaped_hit()
                    return
                low += self.freq_of(s)
            coder.encode(open_total, esc_freq, total)
            estimator.total = (estimator.total + total) & 0xFFFF
            excluded.update(self.symbol_of(s) for s in candidates)


class RangeEncoder:
    """The encoder of RAR's carryless range coder, written from the decoder of rar29-ppmd.md
    section 4: it keeps low and range as the decoder does and sends the top byte of low at
    every shift."""

    SHIFT_LIMIT = 1 << 24
    RANGE_FLOOR = 1 << 15

    def __init__(self):
        self.low = 0
        self.range = 0xFFFFFFFF
        self.out = bytearray()

    def encode(self, start, size, total):
        self.range //= total
        self.low = (self.low + start * self.range) & 0xFFFFFFFF
        self.range = (self.range * size) & 0xFFFFFFFF
        while True:
            if (self.low ^ ((self.low + self.range) & 0xFFFFFFFF)) >= self.SHIFT_LIMIT:
                if self.range >= self.RANGE_FLOOR:
                    break
                self.range = (-self.low) & (self.RANGE_FLOOR - 1)
            self.out.append(self.low >> 24)
            self.range = (self.range << 8) & 0xFFFFFFFF
            self.low = (self.low << 8) & 0xFFFFFFFF

    def finish(self):
        """The four bytes of low, so that the decoder's last reads lie inside the data."""
        for _ in range(4):
            self.out.append(self.low >> 24)
            self.low = (self.low << 8) & 0xFFFFFFFF
        return bytes(self.out)


# =============================================================================================
# LZ blocks (rar29-lz.md sections 3-7).

LENGTH_BASES = [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80,
                96, 112, 128, 160, 192, 224]
LENGTH_BITS = [0] * 8 + [1] * 4 + [2] * 4 + [3] * 4 + [4] * 4 + [5] * 4


def _distance_slots():
    bases, bits = [], []
    base = 0
    for slot in range(60):
        if slot < 4:
            n = 0
        elif slot < 36:
            n = (slot - 2) // 2
        else:
            n = 16 if slot < 48 else 18
        bases.append(base)
        bits.append(n)
        base += 1 << n
    return bases, bits


DISTANCE_BASES, DISTANCE_BITS = _distance_slots()
MAIN_SYMBOLS, DISTANCE_SYMBOLS, LOW_SYMBOLS, LENGTH_SYMBOLS = 299, 60, 17, 28


def _slot(bases, value):
    slot = 0
    while slot + 1 < len(bases) and bases[slot + 1] <= value:
        slot += 1
    return slot


def huffman_lengths(counts, size):
    """Code lengths from symbol counts: the two least frequent nodes are merged until one is
    left. Ties are taken in symbol order, merged nodes after every symbol of the same count, in
    the order they were made."""
    heap = [(count, symbol, [symbol]) for symbol, count in counts.items() if count]
    if len(heap) == 1:
        lengths = [0] * size
        lengths[heap[0][1]] = 1
        return lengths
    heapq.heapify(heap)
    depth = [0] * size
    made = size
    while len(heap) > 1:
        count1, _, symbols1 = heapq.heappop(heap)
        count2, _, symbols2 = heapq.heappop(heap)
        for symbol in symbols1 + symbols2:
            depth[symbol] += 1
        heapq.heappush(heap, (count1 + count2, made, symbols1 + symbols2))
        made += 1
    assert max(depth) <= 15
    return depth


def canonical_codes(lengths):
    """Canonical prefix code (common.md section 2): shorter codes first, then symbol order."""
    codes = {}
    code = 0
    previous = 0
    for length, symbol in sorted((l, s) for s, l in enumerate(lengths) if l):
        code <<= length - previous
        previous = length
        codes[symbol] = (code, length)
        code += 1
    return codes


def lz_symbols(item):
    """The coded fields of one LZ item, as (code, symbol) and ('bits', value, n) entries."""
    kind = item[0]
    if kind == 'literal':
        return [('main', item[1])]
    if kind == 'repeat':
        return [('main', 258)]
    if kind == 'filter':
        return [('main', 257)] + [('bits', b, 8) for b in item[1]]
    if kind == 'end':
        return [('main', 256)] + [('bits', b, 1) for b in item[1]]
    distance, length = item[1], item[2]
    # Long distances add one or two to the length (rar29-lz.md 6.3).
    length -= (distance >= 0x2000) + (distance >= 0x40000)
    slot = _slot(LENGTH_BASES, length - 3)
    fields = [('main', 271 + slot)]
    if LENGTH_BITS[slot]:
        fields.append(('bits', length - 3 - LENGTH_BASES[slot], LENGTH_BITS[slot]))
    slot = _slot(DISTANCE_BASES, distance - 1)
    extra = distance - 1 - DISTANCE_BASES[slot]
    fields.append(('distance', slot))
    n = DISTANCE_BITS[slot]
    if n >= 4:
        if n > 4:
            fields.append(('bits', extra >> 4, n - 4))
        fields.append(('low', extra & 15))
    elif n:
        fields.append(('bits', extra, n))
    return fields


def write_lz_header(bits, lengths, previous, keep):
    """Block header and code lengths (rar29-lz.md 3, 4): the pre-code gives length 4 to the
    16 difference symbols, so each of the 404 lengths is one 4-bit difference."""
    bits.align()
    bits.put(0, 1)
    bits.put(1 if keep else 0, 1)
    for symbol in range(20):
        bits.put(4 if symbol < 16 else 0, 4)
    base = previous if keep else [0] * 404
    for new, old in zip(lengths, base):
        bits.put((new - old) & 15, 4)


# =============================================================================================
# A compressed stream: the members of one solid group (or one non-solid member).

class Rar29Stream:
    """Collects the items of a stream and keeps the decoded window and the members' filters,
    then writes the packed data (finish). Blocks: lz() and ppm(); items: literals(), match(),
    repeat_last(), run(), escaped(), filter(); members: end() and fail()."""

    def __init__(self):
        self.items = []
        self.window = bytearray()
        self.member_start = 0
        self.block = None
        self.escape = 2
        self.last_match = None
        self.definitions = []     # kind and remembered length of each definition
        self.last_definition = 0
        self.filters = []         # this member's (start, length, kind, registers)
        self.members = []         # (name, output) in order

    # --- blocks ------------------------------------------------------------------------
    def lz(self, keep=False):
        self.items.append(('lz', keep))
        self.block = 'lz'

    def ppm(self, order=None, memory_mib=1, escape=None):
        """A PPM block header (rar29-ppmd.md 3). With an order, the model is reset; without,
        the block continues the model already held."""
        flags = 0x80
        header = bytearray()
        if order is not None:
            flags |= 0x20 | (order - 1 if order <= 16 else 15 + (order - 16) // 3)
            header.append(memory_mib - 1)
        if escape is not None:
            flags |= 0x40
            header.append(escape)
            self.escape = escape
        self.items.append(('ppm', bytes([flags]) + header, order, memory_mib))
        self.block = 'ppm'

    # --- items -------------------------------------------------------------------------
    def _copy(self, distance, length):
        assert 0 < distance <= len(self.window)
        if distance >= length:
            self.window += self.window[-distance:len(self.window) - distance + length]
        else:
            pattern = self.window[-distance:]
            self.window += (pattern * (length // distance + 1))[:length]

    def literals(self, data):
        if self.block == 'lz':
            self.items.extend(('literal', b) for b in data)
        else:
            # The escape byte itself is sent as escape code 1 (rar29-ppmd.md 6).
            symbols = []
            for b in data:
                symbols += [self.escape, 1] if b == self.escape else [b]
            self.items.append(('symbols', symbols))
        self.window += data

    def match(self, distance, length):
        if self.block == 'lz':
            self.items.append(('match', distance, length))
            self.last_match = (distance, length)
        else:
            assert 32 <= length <= 287 and distance >= 2
            d = distance - 2
            self.items.append(('symbols', [self.escape, 4, d >> 16, (d >> 8) & 0xFF, d & 0xFF,
                                           length - 32]))
        self._copy(distance, length)

    def repeat_last(self):
        """LZ symbol 258: the last match again (rar29-lz.md 6.6)."""
        assert self.block == 'lz'
        self.items.append(('repeat',))
        self._copy(*self.last_match)

    def run(self, length):
        """PPM escape code 5: distance 1."""
        assert self.block == 'ppm' and 4 <= length <= 259
        self.items.append(('symbols', [self.escape, 5, length - 4]))
        self._copy(1, length)

    def escaped(self, code):
        """The escape byte, sent with escape code `code` (1, or 6-255)."""
        self.items.append(('symbols', [self.escape, code]))
        self.window.append(self.escape)

    def filter(self, start=0, length=None, number=None, registers=None, program=None):
        """A filter record (rar29-filters.md 2) whose block starts `start` bytes after it."""
        record = filter_record(start, length, number, registers, program)
        if number == 0:
            # Definition 0 after a reset; filters still waiting for their blocks are dropped
            # (rar29-filters.md 5.4).
            self.definitions = []
            self.filters = [f for f in self.filters if f[0] + f[1] <= len(self.window)]
        definition = self.last_definition if number is None else max(number - 1, 0)
        if definition == len(self.definitions):
            self.definitions.append([program_kind(program), 0])
        else:
            assert program is None
        self.last_definition = definition
        if length is not None:
            self.definitions[definition][1] = length
        kind, length = self.definitions[definition]
        values = {4: length}
        values.update(registers or {})
        self.filters.append((len(self.window) + start, length, kind, values))
        if self.block == 'lz':
            self.items.append(('filter', record))
        else:
            self.items.append(('symbols', [self.escape, 3] + list(record)))

    # --- members -----------------------------------------------------------------------
    def _member_done(self, name):
        start = self.member_start
        decoded = bytes(self.window[start:])
        filters = [(s - start, length, kind, regs) for s, length, kind, regs in self.filters]
        self.members.append((name, filtered_output(decoded, filters)))
        self.member_start = len(self.window)
        self.filters = []

    def end(self, name, new_header=None):
        """End of a member: LZ end code 0 0 or 0 1 (rar29-lz.md 7), PPM escape code 2.

        new_header says whether the next member starts with a block header; by default that
        follows from what the next member does."""
        if self.block == 'lz':
            self.items.append(('lz_end', name, new_header))
        else:
            self.items.append(('symbols', [self.escape, 2]))
            self.items.append(('member', name))
        self._member_done(name)

    def fail(self, name, symbols=()):
        """End a PPM member with a model failure: `symbols`, then the end marker. A reader
        then starts the recovery model, order 2 in 1 MiB (rar29-ppmd.md 9)."""
        assert self.block == 'ppm'
        self.items.append(('symbols', list(symbols) + [-1]))
        self.items.append(('failed', name))
        self._member_done(name)

    # --- writing -----------------------------------------------------------------------
    def finish(self):
        """The packed data of each member: [(name, packed, output)]."""
        outputs = dict(self.members)
        packed = []
        bits = BitWriter()
        lengths = [0] * 404
        codes = None
        model = coder = None
        escape = 2
        open_block = None
        items = self.items
        for index, item in enumerate(items):
            kind = item[0]
            if kind in ('lz', 'ppm'):
                if open_block == 'lz':
                    self._write_lz(bits, codes, ('end', [1]))
                elif open_block == 'ppm':
                    self._write_symbols(model, coder, [escape, 0])
                    bits.out += coder.finish()
                bits.align()
                if kind == 'lz':
                    keep = item[1]
                    new_lengths = self._block_lengths(items, index)
                    write_lz_header(bits, new_lengths, lengths, keep)
                    lengths = new_lengths
                    codes = [canonical_codes(lengths[a:b]) for a, b in
                             ((0, 299), (299, 359), (359, 376), (376, 404))]
                else:
                    bits.out += item[1]
                    if item[1][0] & 0x40:
                        escape = item[1][-1]
                    if item[2] is not None:
                        model = PpmModel(item[3] << 20, item[2])
                    coder = RangeEncoder()
                open_block = kind
            elif kind == 'symbols':
                self._write_symbols(model, coder, item[1])
            elif kind == 'lz_end':
                follows = self._header_follows(items, index)
                self._write_lz(bits, codes, ('end', [0, 1 if follows else 0]))
                bits.align()
                packed.append((item[1], bits.take()))
                open_block = 'lz' if not follows else None
            elif kind in ('member', 'failed'):
                bits.out += coder.finish()
                packed.append((item[1], bits.take()))
                open_block = None
                if kind == 'failed':
                    model = PpmModel(1 << 20, 2)
            else:
                self._write_lz(bits, codes, item)
        return [(name, data, outputs[name]) for name, data in packed]

    @staticmethod
    def _header_follows(items, index):
        """For the LZ member end at items[index]: does the next member start with a header?"""
        follows = items[index][2]
        if follows is None:
            follows = index + 1 < len(items) and items[index + 1][0] in ('lz', 'ppm')
        return follows

    @staticmethod
    def _write_symbols(model, coder, symbols):
        for symbol in symbols:
            model.encode(coder, symbol)

    @staticmethod
    def _write_lz(bits, codes, item):
        tables = {'main': codes[0], 'distance': codes[1], 'low': codes[2]}
        for field in lz_symbols(item):
            if field[0] == 'bits':
                bits.put(field[1], field[2])
            else:
                code, length = tables[field[0]][field[1]]
                bits.put(code, length)

    @staticmethod
    def _block_lengths(items, index):
        """Code lengths for the LZ block that starts at items[index], from the counts of the
        symbols it sends up to the next block header, including its end codes."""
        counts = {'main': {}, 'distance': {}, 'low': {}}
        for i in range(index + 1, len(items)):
            item = items[i]
            ends = item[0] in ('lz', 'ppm', 'lz_end')
            for field in [('main', 256)] if ends else lz_symbols(item):
                if field[0] != 'bits':
                    table = counts[field[0]]
                    table[field[1]] = table.get(field[1], 0) + 1
            if item[0] in ('lz', 'ppm'):
                break
            if item[0] == 'lz_end' and Rar29Stream._header_follows(items, i):
                break
        return (huffman_lengths(counts['main'], MAIN_SYMBOLS)
                + huffman_lengths(counts['distance'], DISTANCE_SYMBOLS)
                + huffman_lengths(counts['low'], LOW_SYMBOLS)
                + [0] * LENGTH_SYMBOLS)


# =============================================================================================
# RAR 1.5-4.x archive blocks (rar-archive.md section 4).

SIGNATURE = b'Rar!\x1a\x07\x00'
MAIN_SOLID = 0x0008
FILE_SOLID = 0x0010
FILE_DICTIONARY_4M = 0x00C0
FILE_LONG_BLOCK = 0x8000
UNIX_HOST = 3
DOS_TIME = 0x5A000000          # year 2025, month and day 0, as the fixtures have always had
UNIX_FILE_MODE = 0o100644


def block(block_type, flags, fields):
    """A header: CRC-16 (low half of the CRC-32 of everything after it), type, flags, size."""
    body = struct.pack('<BHH', block_type, flags, 7 + len(fields)) + fields
    return struct.pack('<H', zlib.crc32(body) & 0xFFFF) + body


def file_header(name, packed, output, solid):
    """File header and packed data: sizes, host, CRC-32 of the output, time, unpack version 29,
    method 0x35 (best), name length, attributes (Unix mode 0644), name."""
    flags = FILE_LONG_BLOCK | FILE_DICTIONARY_4M | (FILE_SOLID if solid else 0)
    fields = struct.pack('<IIBIIBBHI', len(packed), len(output), UNIX_HOST, zlib.crc32(output),
                         DOS_TIME, 29, 0x35, len(name), UNIX_FILE_MODE) + name.encode()
    return block(0x74, flags, fields) + packed


def archive(streams, solid=False):
    """An archive of the members of the given streams. A solid archive has one stream, whose
    members after the first carry the solid flag."""
    out = SIGNATURE + block(0x73, MAIN_SOLID if solid else 0, bytes(6))
    for stream in streams:
        for i, (name, packed, output) in enumerate(stream.finish()):
            out += file_header(name, packed, output, solid and i > 0)
    return out + block(0x7B, 0x4000, b'')      # end of archive


# =============================================================================================
# The archives.

def solid_lz():
    s = Rar29Stream()
    s.lz()
    s.literals(words(20, 3000))
    s.match(2000, 100)
    s.literals(words(21, 500))
    s.match(1, 3)
    s.end('a.txt')                       # 0 0: b.txt goes on with the same codes
    s.literals(words(22, 400))
    s.match(3500, 20)
    s.match(1, 3)
    s.end('b.txt')
    s.literals(words(23, 300))
    s.match(4000, 50)
    s.end('c.txt')                       # 0 1: d.txt starts with a block header
    s.ppm(order=5)
    s.literals(words(24, 1500))
    s.match(5000, 64)
    s.end('d.txt')
    return archive([s], solid=True)


def ppm_lz():
    s = Rar29Stream()
    s.ppm(order=8, memory_mib=2)
    s.literals(words(10, 10000))
    s.match(4000, 60)
    s.lz()
    s.literals(words(11, 900))
    s.match(5500, 80)
    s.match(1, 3)
    s.literals(words(12, 300))
    s.match(8448, 258)
    s.ppm(order=4)                       # a new model
    s.literals(words(13, 4000))
    s.match(4100, 150)
    s.ppm()                              # the same model, a new range coder
    s.literals(words(16, 1200))
    s.lz(keep=True)                      # lengths coded against the first LZ block's
    s.literals(words(14, 700))
    s.match(3000, 40)
    s.literals(b'end of d\n')
    s.ppm()
    s.literals(words(15, 2500))
    s.match(9000, 90)
    s.end('ppm_lz.txt')
    return archive([s])


def ppm_switch():
    s = Rar29Stream()
    s.ppm(order=6)
    s.literals(words(90, 2600))
    s.match(1500, 40)
    s.lz()
    s.literals(words(91, 150))
    s.match(2000, 50)
    s.ppm(order=4)
    s.literals(words(92, 2600))
    s.ppm()
    s.literals(words(93, 100))
    s.lz(keep=True)
    s.literals(words(94, 100))
    s.match(2500, 30)
    s.ppm()
    s.literals(words(95, 200))
    s.end('ppm_switch.txt')
    return archive([s])


def ppm_escapes():
    streams = []
    for name, escape, seed in (('esc2.txt', None, 1), ('escab.txt', 0xAB, 4)):
        s = Rar29Stream()
        s.ppm(order=6, escape=escape)
        e = bytes([s.escape])
        s.literals(words(seed, 70000))
        # The escape byte twice, bytes 0-5 (2 is the default escape byte), 0xAB (the other
        # one), text, the escape byte: each escape byte goes out as escape code 1.
        s.literals(e * 2 + bytes(range(6)) + b'\xab' + words(seed + 1, 500) + e)
        s.match(2500, 287)                 # the longest PPM match
        s.match(2, 32)                     # the shortest distance and length
        s.match(65797, 100)                # all three distance bytes in use
        s.run(4)
        s.literals(b'xyz')
        s.run(259)
        for code in (6, 7, 255):           # codes past 5 also mean the escape byte
            s.escaped(code)
        s.literals(words(seed + 2, 1500))
        s.end(name)
        streams.append(s)
    return archive(streams)


def ppm_end():
    s = Rar29Stream()
    # Where each member's model fails: the symbols sent before the end marker.
    endings = (('escape', [2]),              # after the escape byte
               ('match', [2, 4, 0, 16]),     # after two of the three distance bytes
               ('run', [2, 5]),              # before the run length
               ('filter', [2, 3, 0x85, 0]),  # inside a filter record
               ('symbol', []))               # at a plain symbol
    for i, (where, symbols) in enumerate(endings):
        s.ppm(order=6 + i)
        s.literals(words(40 + i, 1500 + 300 * i))
        s.match(700, 40)
        s.fail('end_%s.txt' % where, symbols)
        s.ppm()                              # continues the recovery model
        s.literals(words(50 + i, 900))
        s.match(1000, 64)
        s.end('after_%s.txt' % where)
    return archive([s], solid=True)


def filter_unknown():
    s = Rar29Stream()
    s.lz()
    s.filter(0, 100, number=0, program=UNKNOWN_PROGRAM)
    s.literals(words(80, 400))
    s.end('unknown_filter.txt')
    return archive([s])


def filters():
    s = Rar29Stream()
    s.lz()
    s.filter(0, 300, number=0, program=E8_PROGRAM)                # definition 0
    s.literals(x86_code(60, 300) + words(61, 100))
    s.filter(300, 200, number=2, program=E8E9_PROGRAM)            # 1; start past 258
    s.literals(words(62, 300) + x86_code(63, 200, jumps=True))
    s.filter(0, 150, number=3, registers={0: 3}, program=DELTA_PROGRAM)   # 2
    s.literals(drift(64, 150, 3))
    s.filter(0, number=1)                                         # E8 again, length 300
    s.literals(x86_code(65, 300))
    s.filter(0, 128, number=3, registers={0: 2})                  # a chain: delta, then
    s.filter(0, 128, number=2)                                    # E8E9 on its result
    s.literals(x86_code(66, 128, jumps=True) + words(67, 100))
    s.ppm(order=6)                                                # filters in a PPM block
    s.filter(0, 256, number=4, program=ITANIUM_PROGRAM)           # 3
    s.literals(ia64_code(68, 256))
    s.filter(0, 120, number=5, registers={0: 15, 1: 1}, program=RGB_PROGRAM)  # 4
    s.literals(picture(69, 120, 12))
    s.filter(0, 300, number=6, registers={0: 2}, program=AUDIO_PROGRAM)       # 5
    s.literals(drift(70, 300, 2) + words(71, 100))
    s.lz(keep=True)
    s.filter(0, registers={0: 1})                                 # the last used: audio
    s.literals(drift(72, 300, 1))
    s.filter(0, 36864, number=2)                                  # E8E9 over 36 KiB
    s.literals(x86_code(73, 512, jumps=True))
    for _ in range(140):
        s.match(512, 258)
    s.literals(x86_code(74, 232, jumps=True) + words(75, 100))
    s.end('filters1.bin')
    s.lz()
    s.literals(words(76, 100))
    s.filter(0, 500, number=1)                                    # E8 from filters1.bin
    s.literals(x86_code(77, 500) + words(78, 100))
    s.end('filters2.bin', new_header=True)    # as the earlier generator wrote it
    return archive([s], solid=True)


def filter_reset():
    streams = []
    for name, middle in (('waiting.bin', None), ('complete_100.bin', 100),
                         ('complete_40000.bin', 40000)):
        s = Rar29Stream()
        s.lz()
        s.literals(words(90, 50))
        s.filter(0, 300, number=0, program=E8_PROGRAM)
        if middle is None:
            # Definition 0 again 100 bytes into the E8 block: the E8 filter is dropped.
            s.literals(x86_code(91, 100))
            s.filter(0, 10, number=0, registers={0: 1}, program=DELTA_PROGRAM)
            s.literals(noise(92, 10) + x86_code(93, 200) + words(94, 50))
        else:
            # The E8 block is complete; `middle` bytes later comes definition 0.
            s.literals(x86_code(91, 300) + b'x')
            if middle == 100:
                s.match(1, 99)
            else:
                s.match(1, 258)
                for _ in range((middle - 268) // 258):
                    s.repeat_last()
                s.match(1, (middle - 1) % 258)
            s.filter(0, 10, number=0, registers={0: 1}, program=DELTA_PROGRAM)
            s.literals(noise(92, 10) + words(94, 50))
        s.end(name)
        streams.append(s)
    return archive(streams)


def filter_many():
    complete = Rar29Stream()
    complete.lz()
    complete.filter(0, 1, number=0, program=E8_PROGRAM)
    for _ in range(8299):
        complete.literals(b'a')
        complete.filter(0)                  # each block is complete before the next record
    complete.literals(b'a' + words(95, 100))
    complete.end('many_complete.bin')

    waiting = Rar29Stream()
    waiting.lz()
    waiting.filter(5, 1, number=0, program=E8_PROGRAM)
    for _ in range(8299):
        waiting.filter(5)                   # every block starts after the records
    waiting.literals(words(95, 100))
    waiting.end('many_waiting.bin')

    empty = Rar29Stream()
    empty.ppm(order=6)
    empty.filter(0, 300, number=0, program=E8_PROGRAM)
    empty.literals(x86_code(100, 300))
    empty.filter(0, 0, number=2, program=E8_PROGRAM)   # a definition with empty blocks
    for _ in range(99999):
        empty.filter(0)
    empty.end('empty_blocks.bin')
    return archive([complete, waiting, empty])


def x86_far():
    s = Rar29Stream()
    s.lz()
    # 16,781,876 bytes of 0x90 first, so that the filters' offsets pass 2^24.
    s.literals(b'\x90')
    s.match(1, 258)
    for _ in range(65045):
        s.repeat_last()
    s.match(1, 7)
    s.filter(0, 2048, number=0, program=E8_PROGRAM)
    s.literals(x86_code(96, 2048))
    s.filter(16, 2048, number=2, program=E8E9_PROGRAM)
    s.literals(words(97, 16) + x86_code(98, 2048, jumps=True) + words(99, 100))
    s.end('far.bin')
    return archive([s])


def rar4_solid(here):
    """libarchive's WinRAR archive with the encryption taken off: each member's data is
    decrypted (password "password", rar-crypto.md section 2), and its header loses the
    encryption flag 0x0004 and the salt (flag 0x0400)."""
    path = os.path.join(here, '..', 'crypt', 'crypt_fixtures.py')
    spec = importlib.util.spec_from_file_location('crypt_fixtures', path)
    crypt = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(crypt)
    encrypted = os.path.join(here, '..', 'crypt', 'test_read_format_rar4_solid_encrypted.rar')
    with open(encrypted, 'rb') as f:
        source = f.read()
    out = bytearray(source[:20])         # signature and main header, unchanged
    pos = 20
    while pos < len(source):
        flags, size = struct.unpack_from('<HH', source, pos + 3)
        if source[pos + 2] != 0x74:
            out += source[pos:pos + size]
            pos += size
            continue
        header = bytearray(source[pos:pos + size])
        packed_size = struct.unpack_from('<I', header, 7)[0]
        name_end = 32 + struct.unpack_from('<H', header, 26)[0]
        salt = bytes(header[name_end:name_end + 8])
        key, iv = crypt.rar3_key_iv('password', salt)
        data = crypt.aes_cbc_decrypt(key, iv, source[pos + size:pos + size + packed_size])
        del header[name_end:name_end + 8]
        struct.pack_into('<HH', header, 3, flags & ~0x0404, len(header))
        struct.pack_into('<H', header, 0, zlib.crc32(header[2:]) & 0xFFFF)
        out += header + data
        pos += size + packed_size
    return bytes(out)


ARCHIVES = {
    'solid_lz.rar': solid_lz,
    'ppm_lz.rar': ppm_lz,
    'ppm_switch.rar': ppm_switch,
    'ppm_escapes.rar': ppm_escapes,
    'ppm_end.rar': ppm_end,
    'filter_unknown.rar': filter_unknown,
    'filters.rar': filters,
    'filter_reset.rar': filter_reset,
    'filter_many.rar': filter_many,
    'x86_far.rar': x86_far,
}


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out_dir = sys.argv[1] if len(sys.argv) > 1 else here
    files = {name: make() for name, make in ARCHIVES.items()}
    files['rar4_solid.rar'] = rar4_solid(here)
    for name in sorted(files):
        with open(os.path.join(out_dir, name), 'wb') as f:
            f.write(files[name])
    print('wrote %d archives to %s' % (len(files), out_dir))


if __name__ == '__main__':
    main()
