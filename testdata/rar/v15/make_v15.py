#!/usr/bin/env python3
"""Regenerate the RAR 1.5 fixtures in this directory: python3 -I make_v15.py [directory]

They hold compressed data of unpack versions 13 to 15, in archives of the RAR 1.5-4.x
layout (unpack version 15, method 0x33) and of the RAR 1.4 layout (signature RE~^,
version code 2, method 3). No archiver that writes this format was available, so this
script carries its own encoder, written from the format's description (the clean-room
specification rar15.md): it keeps the decoder's adaptive state (the four ranked lists,
the weights, the running averages, the history and run mode) and, for each item, writes
the bits that make a decoder in that state produce it. Flag bytes are written where the
decoder reads them, before the items whose kinds they hold, so the encoder leaves room
for each one and fills it in once its eight flag bits are known.

A model decoder in this script decodes every stream again and checks that it gives the
data and the encoder's final state. It also gives the bytes the specification lets a
decoder produce from damaged data: zero bytes for a match whose distance is 0, larger
than the bytes decoded, or unset, eight zero flag bits for flag-byte rank 256, and zero
bits past the end of truncated data, read while the next unread bit lies in the data or
in the byte after it. Members built with such damage store the checksum of those bytes,
which are unrar's, so that `unrar t` passes them, while Crate reports the error.

Archives (README lists each member and the result unrar 7.00 and Crate give):

  text15.rar      English-like text: literals, run mode, short, history and long matches
  kinds15.rar     one 77 KiB member that uses every item kind: index 14 and variant
                  flips, repeats by index 9 and by the repeat bit, all four history
                  entries, symbol 256 as rank 0, both forms of the shortest long-match
                  lengths, all three length codings, all five literal rank codes, both
                  far thresholds, both short-match tables, all eight bands of each
                  counted list, and the count limit of all three
  solid15.rar     solid: a directory, compressed members, a stored one between them, an
                  empty compressed one, later members that copy from earlier ones, and a
                  member that ends on a flag-byte boundary followed by stray bits that
                  would change the flag byte the next member reads first
  solid14.rar     RAR 1.4 layout, solid: stored members and compressed ones that copy
                  across them
  damaged15.rar   one member per kind of damage: a distance past the decoded bytes,
                  distance 0, an unset history entry, a repeat before any match,
                  flag-byte rank 256, and a last match that runs past the member's size
  failed15.rar    solid: the second member uses distances past the decoded bytes, and the
                  third copies the zero bytes that left in the window
  failed14.rar    the same in the RAR 1.4 layout, where a failed member fails the later
                  ones
  cut15.rar       solid: the first member's data is cut short where two items start in
                  the byte after it, and the second copies the bytes decoded from what
                  is left of it and from zero bits after it
  overshoot15.rar solid: the first member's last match runs 40 bytes past its size, and
                  the second copies those bytes
  streak15.rar    solid: the first member ends with 40 literals, and the second starts
                  run mode with the literal streak carried over
  unset15.rar     solid: the first member's match from an unset history entry (2 bytes
                  longer than its length code), and the second copies across it
  badflag15.rar   solid: flag-byte rank 256 while slot 0 of the flag list holds another
                  value, and a second member that copies after it and reads many flag
                  bytes
  zeros15.rar     solid: a match of distance 0 after 70,000 bytes, which is zero bytes
                  though the 64 KiB window holds others there, and a member copying them
  cross15.rar     solid: a match that starts 40 bytes before the group's first byte and
                  runs past it, zero bytes for its whole length, and a member copying them
"""
import collections
import copy
import os
import random
import struct
import sys
import zlib

UNSET = None  # a history entry or last-match distance no match has set


def decay(value, k):
    return value - value // k


# ---------------------------------------------------------------------------
# Fixed codes (rar15.md section 2)

def canonical(groups):
    """Codes (value, bits) by symbol for (code length, number of symbols) groups."""
    codes = []
    code = length = 0
    for bits, count in groups:
        code <<= bits - length
        length = bits
        for _ in range(count):
            codes.append((code, bits))
            code += 1
    assert code << (12 - length) == 1 << 12, "incomplete code"
    return codes


LENGTH_A = canonical([(2, 2), (3, 1), (4, 2), (5, 2), (6, 4), (7, 5), (8, 4), (9, 4), (10, 8), (12, 224)])
LENGTH_B = canonical([(3, 5), (4, 2), (5, 2), (6, 4), (7, 5), (8, 4), (9, 4), (10, 8), (11, 2), (12, 220)])
RANK = [
    canonical([(4, 8), (5, 8), (6, 8), (7, 9), (12, 224)]),
    canonical([(5, 4), (6, 40), (7, 16), (8, 16), (9, 4), (11, 47), (12, 130)]),
    canonical([(5, 2), (6, 5), (7, 46), (8, 64), (9, 116), (10, 24)]),
    canonical([(6, 2), (7, 14), (8, 202), (9, 33), (10, 6)]),
    canonical([(8, 255), (9, 2)]),
]
assert LENGTH_A[32] == (0b111100100000, 12)


def short_codes(second, variant):
    """The short-match index codes of section 2.1, by index, None where there is none."""
    if second:
        codes = [(0b00, 2), (0b010, 3), (0b011, 3), (0b101, 3), (0b1101, 4), (0b1110, 4), (0b11110, 5),
                 (0b111110, 6), (0b111111, 6)]
    else:
        codes = [(0b0, 1), (0b101, 3), (0b1101, 4), (0b1110, 4), (0b11110, 5), (0b111110, 6), (0b1111110, 7),
                 (0b11111110, 8), (0b11111111, 8)]
    codes += [(0b1100, 4), (0b1000, 4), (0b10010, 5), (0b100110, 6), (0b100111, 6), None]
    if variant:
        codes[3 if second else 1] = (0b1010, 4)
        codes[14] = (0b1011, 4)
    return codes


SHORT = [[short_codes(table, variant) for variant in (0, 1)] for table in (0, 1)]


def lookup_table(codes, width):
    """(symbol, bits) for every value of the next `width` bits."""
    table = [None] * (1 << width)
    for symbol, entry in enumerate(codes):
        if entry is None:
            continue
        code, bits = entry
        for k in range(code << (width - bits), (code + 1) << (width - bits)):
            assert table[k] is None, "overlapping code"
            table[k] = (symbol, bits)
    assert None not in table, "incomplete code"
    return table


LENGTH_A_TABLE = lookup_table(LENGTH_A, 12)
LENGTH_B_TABLE = lookup_table(LENGTH_B, 12)
RANK_TABLES = [lookup_table(codes, 12) for codes in RANK]
SHORT_TABLES = [[lookup_table(codes, 8) for codes in variants] for variants in SHORT]


def literal_code(average):
    if average > 30207:
        return 4
    if average >= 24064:
        return 3
    if average >= 13824:
        return 2
    if average >= 3584:
        return 1
    return 0


def distance_code(average):
    if average > 10495:
        return 2
    if average >= 1792:
        return 1
    return 0


# ---------------------------------------------------------------------------
# Ranked lists (section 3) and the decoder state (section 4)

BANDS = [7 - slot // 32 for slot in range(256)]


class CountedList:
    def __init__(self, name, values, counts, limit):
        self.name = name
        self.values = list(values)
        self.counts = list(counts)
        self.limit = limit

    def use(self, slot, stats=None):
        slot &= 0xFF
        count = self.counts[slot]
        if count == self.limit:
            self.counts = list(BANDS)
            count = self.counts[slot]
            if stats is not None:
                stats["count limit, " + self.name + " list"] += 1
        target = slot
        while target > 0 and self.counts[target - 1] == count:
            target -= 1
        value = self.values[slot]
        self.values[slot] = self.values[target]
        self.values[target] = value
        self.counts[target] = count + 1
        if stats is not None:
            stats["%s list band %d" % (self.name, slot // 32)] += 1
        return value

    def slot_of(self, value):
        return self.values.index(value)

    def __eq__(self, other):
        return (self.values, self.counts) == (other.values, other.counts)


class State:
    def __init__(self):
        self.literals = CountedList("literal", range(256), [0] * 256, 161)
        self.distances = CountedList("distance", range(256), BANDS, 255)
        self.flags = CountedList("flag", [0] + [256 - i for i in range(1, 256)], [0] * 256, 255)
        self.short = list(range(256))
        self.literal_weight = 128
        self.long_weight = 128
        self.streak = 0
        self.literal_average = 13568
        self.long_average = 0
        self.distance_average = 0
        self.near = 0
        self.far = 8193
        self.short_average = 0
        self.variant = 0
        self.history = [UNSET] * 4
        self.last = (0, UNSET)
        self.window = bytearray()  # every byte the solid group decoded
        self.start_member()

    def start_member(self):
        self.flag_byte = 0
        self.flag_left = 0
        self.run = False
        self.repeat = 0

    def key(self):
        return (self.literals.values, self.literals.counts, self.distances.values, self.distances.counts,
                self.flags.values, self.flags.counts, self.short, self.literal_weight, self.long_weight,
                min(self.streak, 16), self.literal_average, self.long_average, self.distance_average, self.near,
                self.far, self.short_average, self.variant, self.history, self.last, bytes(self.window))


def gain(state, literal):
    """The weights after a literal or a long match (section 5)."""
    if literal:
        state.literal_weight += 16
        if state.literal_weight > 255:
            state.literal_weight = 144
            state.long_weight //= 2
    else:
        state.long_weight += 16
        if state.long_weight > 255:
            state.long_weight = 144
            state.literal_weight //= 2


def valid(state, distance):
    return distance is not UNSET and 0 < distance <= len(state.window)


def copy_into(state, out, length, distance):
    """Copies a match, or zero bytes for a distance that is 0, unset or too large."""
    window = state.window
    if valid(state, distance):
        for _ in range(length):
            window.append(window[-distance])
            out.append(window[-1])
        return True
    window.extend(bytes(length))
    out.extend(bytes(length))
    return False


# ---------------------------------------------------------------------------
# The encoder

class BitWriter:
    def __init__(self):
        self.items = []

    def put(self, value, bits):
        assert 0 <= value < 1 << bits
        self.items.append([value, bits])

    def code(self, entry):
        self.put(*entry)

    def hole(self):
        entry = [0, 0]
        self.items.append(entry)
        return entry

    def bits(self):
        return sum(bits for _, bits in self.items)

    def data(self):
        out = bytearray()
        acc = n = 0
        for value, bits in self.items:
            acc = acc << bits | value
            n += bits
            while n >= 8:
                n -= 8
                out.append(acc >> n & 0xFF)
            acc &= (1 << n) - 1
        if n:
            out.append(acc << (8 - n) & 0xFF)
        return bytes(out)


class Encoder:
    """Writes items for a decoder in `state`, which it updates as the decoder would."""

    def __init__(self, state):
        self.s = state
        self.w = BitWriter()
        self.hole = None
        self.flag_bits = []
        self.bad_flag_byte = False
        self.flag_slots = []  # the flag-list slot of each flag byte, in order
        self.out = bytearray()  # the member's bytes, including any past its size

    # flag bits (section 5)
    def flag_bit(self, bit):
        s = self.s
        if s.flag_left == 0:
            self.hole = self.w.hole()
            self.flag_bits = []
            self.bad_flag_byte = False
            s.flag_left = 8
        s.flag_left -= 1
        self.flag_bits.append(bit)
        if self.bad_flag_byte:
            assert bit == 0, "flag-byte rank 256 gives only 0 flag bits"
        if s.flag_left == 0:
            self.close_flag_byte()

    def close_flag_byte(self):
        if self.hole is None:
            return
        if not self.bad_flag_byte:
            bits = self.flag_bits + [0] * (8 - len(self.flag_bits))
            value = int("".join(map(str, bits)), 2)
            slot = self.s.flags.slot_of(value)
            self.s.flags.use(slot)
            self.flag_slots.append(slot)
            self.hole[:] = RANK[2][slot]
        self.hole = None

    def invalid_flag_byte(self):
        """Damage: a flag byte of rank 256, read as eight 0 flag bits."""
        s = self.s
        assert s.flag_left == 0 and not s.run
        self.hole = self.w.hole()
        self.hole[:] = RANK[2][256]
        self.flag_bits = []
        self.bad_flag_byte = True
        s.flag_left = 8

    def kinds(self, kind):
        s = self.s
        assert not s.run
        long_first = s.long_weight > s.literal_weight
        if kind == "short":
            bits = (0, 0)
        elif (kind == "long") == long_first:
            bits = (1,)
        else:
            bits = (0, 1)
        for bit in bits:
            self.flag_bit(bit)

    def finish(self):
        self.close_flag_byte()
        return self.w.data()

    def put_byte(self, value):
        self.s.window.append(value)
        self.out.append(value)

    def record(self, length, distance):
        s = self.s
        s.history = [distance] + s.history[:3]
        s.last = (length, distance)

    # items (sections 6 to 9)
    def literal(self, value, alt=False):
        s = self.s
        long_streak = s.streak >= 16
        self.kinds("literal")
        slot = s.literals.slot_of(value)
        self.w.code(RANK[literal_code(s.literal_average)][256 if alt and slot == 0 else slot])
        s.literals.use(slot)
        s.literal_average = decay(s.literal_average + slot, 256)
        gain(s, True)
        s.streak += 1
        if long_streak and s.flag_left == 0:
            s.run = True
        self.put_byte(value)

    def run_literal(self, value):
        s = self.s
        assert s.run
        slot = s.literals.slot_of(value)
        self.w.code(RANK[literal_code(s.literal_average)][slot + 1])
        s.literals.use(slot)
        s.literal_average = decay(s.literal_average + slot, 256)
        gain(s, True)
        self.put_byte(value)

    def run_end(self):
        s = self.s
        assert s.run
        self.w.code(RANK[literal_code(s.literal_average)][0])
        self.w.put(1, 1)
        s.run = False
        s.streak = 0

    def run_match(self, length, distance):
        s = self.s
        assert s.run and length in (3, 4) and 0 <= distance <= 8223
        high, low = (distance >> 5, distance & 31) if distance < 8192 else (256, distance - 8192)
        self.w.code(RANK[literal_code(s.literal_average)][0])
        self.w.put(0, 1)
        self.w.put(length - 3, 1)
        self.w.code(RANK[2][high])
        self.w.put(low, 5)
        copy_into(s, self.out, length, distance)

    def long(self, length, distance, alt=False, long_form=False):
        s = self.s
        assert 0 <= distance <= 32767
        far = s.far
        value = length - 3 - (distance >= far) - 8 * (distance <= 256)
        assert 0 <= value <= 255, (length, distance)
        self.kinds("long")
        if s.long_average >= 122:
            self.w.code(LENGTH_B[value])
        elif s.long_average >= 64:
            self.w.code(LENGTH_A[value])
        elif value < 8 and not long_form:
            self.w.put(1, value + 1)
        else:
            self.w.put(0, 8)
            self.w.put(value, 8)
        slot = s.distances.slot_of(distance >> 7)
        symbol = 256 if alt and slot == 0 else slot
        self.w.code(RANK[distance_code(s.distance_average)][symbol])
        self.w.put(distance & 127, 7)
        s.distances.use(slot)
        before = (s.long_average, s.near, s.literal_average)
        s.long_average = decay(s.long_average + value, 32)
        s.distance_average = decay(s.distance_average + symbol, 256)
        if value not in (1, 4):
            if value == 0 and distance <= far:
                s.near = decay(s.near + 1, 256)
            elif s.near > 0:
                s.near -= 1
        long_average, near, literal_average = before
        s.far = 32512 if near > 176 or (literal_average >= 10752 and long_average < 64) else 8193
        gain(s, False)
        s.streak = 0
        self.record(length, distance)
        copy_into(s, self.out, length, distance)

    def short_head(self, repeat_bit):
        s = self.s
        self.kinds("short")
        s.streak = 0
        if s.repeat == 2:
            self.w.put(1 if repeat_bit else 0, 1)
            if repeat_bit:
                return True
            s.repeat = 0
        else:
            assert not repeat_bit
        return False

    def index(self, n):
        s = self.s
        entry = SHORT[0 if s.short_average < 37 else 1][s.variant][n]
        assert entry is not None
        self.w.code(entry)

    def repeat(self, by_bit=False):
        s = self.s
        length, distance = s.last
        if not self.short_head(by_bit and s.repeat == 2):
            self.index(9)
            s.repeat += 1
        copy_into(s, self.out, length, distance)

    def short(self, length, distance, alt=False):
        s = self.s
        n = length - 2
        assert 0 <= n <= 8 and 1 <= distance <= 256
        self.short_head(False)
        self.index(n)
        slot = s.short.index(distance - 1)
        self.w.code(RANK[2][256 if alt and slot == 0 else slot])
        if slot:
            s.short[slot], s.short[slot - 1] = s.short[slot - 1], s.short[slot]
        s.short_average = decay(s.short_average + n, 16)
        self.record(length, distance)
        s.repeat = 0
        copy_into(s, self.out, length, distance)

    def history_extra(self, distance):
        if distance is UNSET:
            return 2
        return (distance > 256) + (distance >= self.s.far)

    def history(self, k, length):
        s = self.s
        distance = s.history[k]
        value = length - 2 - self.history_extra(distance)
        assert 0 <= value <= 255 and not (k == 0 and value == 255)
        self.short_head(False)
        self.index(10 + k)
        self.w.code(LENGTH_A[value])
        self.record(length, distance)
        s.repeat = 0
        copy_into(s, self.out, length, distance)

    def flip(self):
        s = self.s
        self.short_head(False)
        self.index(10)
        self.w.code(LENGTH_A[255])
        s.variant ^= 1
        s.repeat = 0

    def far_match(self, length, distance):
        s = self.s
        assert s.variant == 1 and 32768 <= distance <= 65535 and 5 <= length <= 260
        self.short_head(False)
        self.index(14)
        self.w.code(LENGTH_B[length - 5])
        self.w.put(distance - 32768, 15)
        s.last = (length, distance)
        s.repeat = 0
        copy_into(s, self.out, length, distance)


# ---------------------------------------------------------------------------
# The model decoder

class BitReader:
    def __init__(self, data):
        self.data = data
        self.pos = 0
        self.size = 8 * len(data)

    def peek(self, n):
        i = self.pos >> 3
        word = int.from_bytes(self.data[i:i + 4].ljust(4, b"\0"), "big")
        return word >> (32 - (self.pos & 7) - n) & ((1 << n) - 1)

    def read(self, n):
        value = self.peek(n)
        self.pos += n
        return value

    def symbol(self, table, width=12):
        symbol, bits = table[self.peek(width)]
        self.pos += bits
        return symbol

    def past_end(self):
        return max(0, self.pos - self.size)


def decode(state, data, size, stats=None):
    """Decodes one member as rar15.md and its section 12.1 say; returns its bytes (with any
    past `size`) and its first error, or None."""
    if stats is None:
        stats = collections.Counter()
    s = state
    s.start_member()
    bits = BitReader(data)
    out = bytearray()
    errors = []

    def fail(code):
        if not errors:
            errors.append(code)

    def flag_bit():
        if s.flag_left == 0:
            rank = bits.symbol(RANK_TABLES[2])
            if bits.past_end():
                fail("InputBufferUnderflow")
            if rank == 256:
                fail("CorruptData")
                s.flag_byte = 0
            else:
                s.flag_byte = s.flags.use(rank, stats)
            s.flag_left = 8
        s.flag_left -= 1
        return s.flag_byte >> s.flag_left & 1

    def record(length, distance):
        s.history = [distance] + s.history[:3]
        s.last = (length, distance)

    def literal(rank):
        value = s.literals.use(rank, stats)
        s.literal_average = decay(s.literal_average + rank, 256)
        gain(s, True)
        return ("literal", value)

    def item():
        if s.run:
            code = literal_code(s.literal_average)
            symbol = bits.symbol(RANK_TABLES[code])
            stats["run-mode symbol, rank code %d" % code] += 1
            if symbol:
                stats["run-mode literal"] += 1
                return literal(symbol - 1)
            if bits.read(1):
                stats["run-mode end"] += 1
                s.run = False
                s.streak = 0
                return None
            stats["run match"] += 1
            length = 3 + bits.read(1)
            high = bits.symbol(RANK_TABLES[2])
            return ("match", length, 32 * high + bits.read(5))
        long_first = s.long_weight > s.literal_weight
        if flag_bit():
            kind = "long" if long_first else "literal"
        elif flag_bit():
            kind = "literal" if long_first else "long"
        else:
            kind = "short"
        if kind == "literal":
            long_streak = s.streak >= 16
            code = literal_code(s.literal_average)
            symbol = bits.symbol(RANK_TABLES[code])
            stats["literal, rank code %d" % code] += 1
            if symbol == 256:
                stats["literal, symbol 256"] += 1
            action = literal(symbol & 0xFF)
            s.streak += 1
            if long_streak and s.flag_left == 0:
                stats["run mode starts"] += 1
                s.run = True
            return action
        if kind == "long":
            if s.long_average >= 122:
                stats["long length, code B"] += 1
                value = bits.symbol(LENGTH_B_TABLE)
            elif s.long_average >= 64:
                stats["long length, code A"] += 1
                value = bits.symbol(LENGTH_A_TABLE)
            elif bits.peek(8) == 0:
                stats["long length, 16 bits"] += 1
                bits.read(8)
                value = bits.read(8)
            else:
                stats["long length, unary"] += 1
                value = 0
                while not bits.read(1):
                    value += 1
            code = distance_code(s.distance_average)
            rank = bits.symbol(RANK_TABLES[code])
            stats["long distance, rank code %d" % code] += 1
            if rank == 256:
                stats["long distance, symbol 256"] += 1
            distance = 128 * s.distances.use(rank, stats) + bits.read(7)
            far = s.far
            stats["far threshold %d" % far] += 1
            length = value + 3 + (distance >= far) + 8 * (distance <= 256)
            long_average, near, literal_average = s.long_average, s.near, s.literal_average
            s.long_average = decay(s.long_average + value, 32)
            s.distance_average = decay(s.distance_average + rank, 256)
            if value not in (1, 4):
                if value == 0 and distance <= far:
                    s.near = decay(s.near + 1, 256)
                elif s.near > 0:
                    s.near -= 1
            s.far = 32512 if near > 176 or (literal_average >= 10752 and long_average < 64) else 8193
            gain(s, False)
            s.streak = 0
            record(length, distance)
            return ("match", length, distance)
        s.streak = 0
        if s.repeat == 2:
            if bits.read(1):
                stats["repeat bit"] += 1
                return ("match",) + s.last
            stats["repeat bit 0"] += 1
            s.repeat = 0
        table = 0 if s.short_average < 37 else 1
        n = bits.symbol(SHORT_TABLES[table][s.variant], 8)
        stats["short index %d, table %d, variant %d" % (n, table + 1, s.variant)] += 1
        if n <= 8:
            rank = bits.symbol(RANK_TABLES[2])
            if rank == 256:
                stats["short distance, symbol 256"] += 1
            rank &= 0xFF
            distance = 1 + s.short[rank]
            if rank:
                s.short[rank], s.short[rank - 1] = s.short[rank - 1], s.short[rank]
            s.short_average = decay(s.short_average + n, 16)
            record(n + 2, distance)
            s.repeat = 0
            return ("match", n + 2, distance)
        if n == 9:
            s.repeat += 1
            return ("match",) + s.last
        if n <= 13:
            value = bits.symbol(LENGTH_A_TABLE)
            s.repeat = 0
            if n == 10 and value == 255:
                stats["variant flip"] += 1
                s.variant ^= 1
                return None
            distance = s.history[n - 10]
            if distance is UNSET:
                length = value + 4
            else:
                length = value + 2 + (distance > 256) + (distance >= s.far)
            record(length, distance)
            return ("match", length, distance)
        value = bits.symbol(LENGTH_B_TABLE)
        distance = 32768 + bits.read(15)
        s.last = (value + 5, distance)
        s.repeat = 0
        return ("match", value + 5, distance)

    while len(out) < size:
        if bits.past_end() >= 8:
            break
        if bits.pos >= bits.size:
            stats["item that starts after the data"] += 1
        action = item()
        if bits.past_end():
            fail("InputBufferUnderflow")
        if action is None:
            continue
        if action[0] == "literal":
            s.window.append(action[1])
            out.append(action[1])
        elif not copy_into(s, out, action[1], action[2]):
            fail("InvalidMatchDistance")
    return bytes(out), (errors[0] if errors else None)


# ---------------------------------------------------------------------------
# Choosing items for given data

class Parser:
    """Encodes data with items chosen by a policy, against the group's window."""

    def __init__(self, encoder, rng):
        self.e = encoder
        self.s = encoder.s
        self.rng = rng

    def match_length(self, text, pos, distance, limit):
        if distance is UNSET or distance <= 0 or distance > pos:
            return 0
        n = 0
        while n < limit and text[pos + n] == text[pos + n - distance]:
            n += 1
        return n

    def encode(self, data, policy="best", chain=48):
        """Appends `data` to the group's output."""
        s, e, rng = self.s, self.e, self.rng
        text = bytes(s.window) + bytes(data)
        start = len(s.window)
        heads = collections.defaultdict(list)
        for p in range(max(0, start - 65535), start):
            if p + 3 <= len(text):
                heads[text[p:p + 3]].append(p)
        pos = start
        mixed = policy == "mixed"
        while pos < len(text):
            assert len(s.window) == pos
            remaining = len(text) - pos
            limit = min(remaining, 266)
            found = {}
            if remaining >= 3:
                for p in reversed(heads[text[pos:pos + 3]][-chain:]):
                    distance = pos - p
                    if distance > 65535:
                        break
                    if distance not in found:
                        found[distance] = self.match_length(text, pos, distance, limit)
            for distance in list(s.history) + [s.last[1]] + list(range(1, 9)):
                if distance is not UNSET and distance not in found:
                    found[distance] = self.match_length(text, pos, distance, limit)
            before = pos
            pos += self.step(found, remaining, text[pos], mixed, policy)
            for p in range(max(before, pos - 300), pos):
                if p + 3 <= len(text):
                    heads[text[p:p + 3]].append(p)
            # Positions inside a long copy are rarely worth indexing one by one.
            for p in range(before, max(before, pos - 300)):
                if p % 16 == 0 and p + 3 <= len(text):
                    heads[text[p:p + 3]].append(p)

    def options(self, found, remaining):
        """Every item that can produce the next bytes: (kind, length, distance or k)."""
        s = self.s
        options = []
        last_length, last_distance = s.last
        if last_distance is not UNSET and 0 < last_length <= found.get(last_distance, 0):
            options.append(("repeat", last_length, last_distance))
        for k, distance in enumerate(s.history):
            if distance is UNSET:
                continue
            extra = (distance > 256) + (distance >= s.far)
            top = min(found.get(distance, 0), 2 + extra + (254 if k == 0 else 255))
            if top >= 2 + extra:
                options.append(("history", top, k))
        for distance, length in found.items():
            if distance <= 256 and length >= 2:
                options.append(("short", min(length, 10), distance))
            if distance <= 32767:
                extra = (distance >= s.far) + 8 * (distance <= 256)
                top = min(length, 258 + extra)
                if top >= 3 + extra:
                    options.append(("long", top, distance))
            elif length >= 5:
                options.append(("far", min(length, 260), distance))
        return options

    def step(self, found, remaining, next_byte, mixed, policy):
        s, e, rng = self.s, self.e, self.rng
        if s.run:
            runs = [(min(n, 4), d) for d, n in found.items() if d <= 8223 and n >= 3]
            best = max(found.values(), default=0)
            if best >= 12 or (mixed and rng.random() < 0.05):
                e.run_end()
                return 0
            if runs and (not mixed or rng.random() < 0.7):
                length, distance = max(runs)
                if mixed and length == 4 and rng.random() < 0.3:
                    length = 3
                e.run_match(length, distance)
                return length
            e.run_literal(next_byte)
            return 1
        if mixed and rng.random() < 0.01:
            e.flip()
            return 0
        options = self.options(found, remaining)
        if policy == "literals" or not options:
            e.literal(next_byte, alt=mixed and rng.random() < 0.5)
            return 1
        if mixed and rng.random() < 0.35:
            kind, top, x = rng.choice(options)
        else:
            # The longest; among equals the cheapest kind.
            rank = {"repeat": 0, "history": 1, "short": 2, "far": 3, "long": 4}
            kind, top, x = max(options, key=lambda o: (o[1], -rank[o[0]]))
            if top < 3 and kind not in ("repeat", "history", "short"):
                e.literal(next_byte)
                return 1
        if kind == "far" and s.variant == 0:
            e.flip()
            return 0
        length = top
        if mixed and kind in ("short", "long", "far", "history") and rng.random() < 0.3:
            low = {"short": 2, "far": 5}.get(kind)
            if kind == "long":
                low = 3 + (x >= s.far) + 8 * (x <= 256)
            if kind == "history":
                low = 2 + (s.history[x] > 256) + (s.history[x] >= s.far)
            length = rng.randint(low, top)
        if kind == "repeat":
            e.repeat(by_bit=s.repeat == 2 and (not mixed or rng.random() < 0.8))
        elif kind == "history":
            e.history(x, length)
        elif kind == "short":
            e.short(length, x, alt=mixed and rng.random() < 0.5)
        elif kind == "far":
            e.far_match(length, x)
        else:
            e.long(length, x, alt=mixed and rng.random() < 0.5, long_form=mixed and rng.random() < 0.3)
        return length


# ---------------------------------------------------------------------------
# Members and archives

class Member:
    def __init__(self, name, data=b"", packed=None, directory=False, size=None, crc_of=None):
        self.name = name
        self.data = bytes(data)  # the unpacked bytes the member's checksum covers
        self.packed = packed  # None: stored
        self.directory = directory
        self.size = len(self.data) if size is None else size
        self.crc_of = self.data if crc_of is None else bytes(crc_of)


class Group:
    """The members of one archive; compressed members share one state when solid."""

    def __init__(self, solid, seed):
        self.solid = solid
        self.state = State()
        self.rng = random.Random(seed)
        self.members = []
        self.stats = collections.Counter()

    def fresh(self):
        if not self.solid:
            self.state = State()

    def stored(self, name, data):
        self.members.append(Member(name, data))

    def directory(self, name):
        self.members.append(Member(name, directory=True))

    def compressed(self, name, segments, check=True, size=None):
        """Encodes segments: (data, policy) pairs, or callables that write items."""
        self.fresh()
        before = copy.deepcopy(self.state)
        self.state.start_member()
        encoder = Encoder(self.state)
        parser = Parser(encoder, self.rng)
        for segment in segments:
            if callable(segment):
                segment(encoder)
            else:
                parser.encode(*segment)
        packed = encoder.finish()
        out = bytes(encoder.out)
        size = len(out) if size is None else size
        model = copy.deepcopy(before)
        decoded, error = decode(model, packed, size, self.stats)
        assert decoded == out, name
        assert model.key() == self.state.key(), name
        member = Member(name, out[:size], packed, crc_of=out[:size])
        member.decoded = decoded
        member.error = error
        member.bits = encoder.w.bits()
        member.flag_slots = encoder.flag_slots
        member.before = before
        self.members.append(member)
        return member

    def damaged(self, member, packed):
        """Replaces a member's packed data; the state continues from the damaged data."""
        model = copy.deepcopy(member.before)
        decoded, error = decode(model, packed, member.size, self.stats)
        member.packed = packed
        member.decoded = decoded
        member.error = error
        self.state = model
        return member


def dos_time(year, month, day, hour, minute, second):
    return (year - 1980) << 25 | month << 21 | day << 16 | hour << 11 | minute << 5 | second // 2


TIME = dos_time(1996, 3, 14, 15, 9, 26)


def checksum14(data):
    total = 0
    for b in data:
        total = (total + b) & 0xFFFF
        total = (total << 1 | total >> 15) & 0xFFFF
    return total


def rar15_archive(group):
    """The RAR 1.5-4.x layout: marker, main header, file headers (no end block, as RAR 1.5)."""
    out = bytearray(b"Rar!\x1a\x07\x00")
    main = struct.pack("<BHH", 0x73, 0x08 if group.solid else 0, 13) + bytes(6)
    out += struct.pack("<H", zlib.crc32(main) & 0xFFFF) + main
    for m in group.members:
        name = m.name.encode("ascii")
        packed = m.data if m.packed is None else m.packed
        method = 0x30 if m.packed is None else 0x33
        flags = 0x8000 | (0xE0 if m.directory else 0)
        attributes = 0x10 if m.directory else 0x20
        fields = struct.pack("<BHHIIBIIBBHI", 0x74, flags, 32 + len(name), len(packed), m.size, 0,
                             zlib.crc32(m.crc_of), TIME, 15, method, len(name), attributes) + name
        out += struct.pack("<H", zlib.crc32(fields) & 0xFFFF) + fields + packed
    return bytes(out)


def rar14_archive(group):
    """The RAR 1.4 layout of rar-archive.md section 1."""
    out = bytearray(b"RE~^") + struct.pack("<HB", 7, 0x08 if group.solid else 0)
    for m in group.members:
        name = m.name.encode("ascii")
        packed = m.data if m.packed is None else m.packed
        method = 0 if m.packed is None else 3
        attributes = 0x10 if m.directory else 0x20
        out += struct.pack("<IIHHIBBBBB", len(packed), m.size, checksum14(m.crc_of), 21 + len(name), TIME,
                           attributes, 0, 2, len(name), method) + name + packed
    return bytes(out)


# ---------------------------------------------------------------------------
# Data

WORDS = ("solid archive member window literal match distance flag byte rank list count weight average "
         "history repeat variant threshold stream decoder encoder header checksum volume unpack version "
         "the of and to in is it that for on with as by at from").split()


def text(n, seed):
    rng = random.Random(seed)
    out = bytearray()
    line = 0
    while len(out) < n:
        word = rng.choice(WORDS)
        if rng.random() < 0.1:
            word = word.capitalize()
        out += word.encode()
        line += len(word) + 1
        if rng.random() < 0.08:
            out += b"."
        if line > 70:
            out += b"\r\n"
            line = 0
        else:
            out += b" "
    return bytes(out[:n])


def noise(n, seed, alphabet=256):
    rng = random.Random(seed)
    return bytes(rng.randrange(alphabet) for _ in range(n))


def records(n, seed):
    """Fixed-size records with a counter and a few changing fields."""
    rng = random.Random(seed)
    out = bytearray()
    i = 0
    while len(out) < n:
        out += struct.pack("<IHH", i, rng.randrange(4), 0xBEEF) + b"NAME%04d" % (i % 37) + bytes(8)
        i += 1
    return bytes(out[:n])


# ---------------------------------------------------------------------------
# The fixtures

def literal_run(data):
    """Items that write data as literals."""
    def write(e):
        for b in data:
            if e.s.run:
                e.run_literal(b)
            else:
                e.literal(b)
    return write


def end_run(e):
    if e.s.run:
        e.run_end()


def build_text15():
    g = Group(False, 15)
    g.compressed("TEXT.TXT", [(text(9000, 1), "best")])
    return g


def build_kinds15():
    g = Group(False, 16)
    rng = random.Random(17)
    block = noise(1200, 18)
    tail = noise(700, 19)

    def flag_limit(e):
        # 300 long matches with the same flag bits and distance part 0 fill the flag
        # list's and the distance list's counts to their limits.
        for _ in range(300):
            end_run(e)
            e.long(11 + rng.randrange(2), 64 + rng.randrange(64))

    def far(e):
        end_run(e)
        if e.s.variant == 0:
            e.flip()
        size = len(e.s.window)
        # Long matches from 24,576 bytes back and more use distance parts 192 to 255.
        for distance in (24600, 28000, 30001, 32767):
            e.long(10 + rng.randrange(50), distance)
        for distance in (size - 100, 33000, 40000, 65535):
            if 32768 <= distance <= min(65535, size):
                e.far_match(5 + rng.randrange(200), distance)
        e.repeat()
        e.repeat()
        e.repeat(by_bit=True)
        e.repeat(by_bit=False)
        e.flip()

    def history(e):
        end_run(e)
        for k in (0, 1, 2, 3, 3, 2, 1, 0):
            if valid(e.s, e.s.history[k]):
                e.history(k, 2 + e.history_extra(e.s.history[k]) + rng.randrange(20))

    g.compressed("KINDS.BIN", [
        (block, "literals"),
        (text(6000, 2), "best"),
        flag_limit,
        (records(5000, 3), "mixed"),
        (noise(3000, 4, 16), "mixed"),
        (text(3000, 5) + block + text(2000, 6), "mixed"),
        (bytes(30000), "best"),
        history,
        (tail, "literals"),
        far,
        (block + tail + text(4000, 7), "mixed"),
        history,
        (noise(2000, 8), "mixed"),
        (records(6000, 9) + text(5000, 10), "mixed"),
        (noise(1500, 11) + text(1500, 12), "literals"),
    ])
    return g


def build_solid15():
    g = Group(True, 20)
    g.directory("DIR")
    a = text(3000, 21)
    g.compressed("DIR\\A.TXT", [(a, "best")])
    g.stored("DIR\\B.TXT", text(700, 22))
    g.compressed("C.BIN", [(records(1500, 23) + a[100:1600], "mixed")])
    g.compressed("EMPTY.BIN", [])
    # D.TXT ends where its last item uses the last bit of a flag byte, and stray bits
    # follow: a decoder that read on would take a flag byte from them (section 11).
    source = text(2000, 24)
    member = None
    for n in range(300, 2000):
        trial = copy.deepcopy(g)
        member = trial.compressed("D.TXT", [(source[:n], "best")])
        if trial.state.flag_left == 0 and not trial.state.run:
            g = trial
            break
    else:
        raise AssertionError("no flag-byte boundary")
    e = g.compressed("E.TXT", [(a[500:2500] + source[:300] + text(800, 25), "best")])
    # The stray bits are the rank of a flag byte whose use would change the value in the
    # slot E.TXT's first flag byte comes from.
    first = e.flag_slots[0]
    for stray in [first] + list(range(256)):
        moved = copy.deepcopy(e.before.flags)
        moved.use(stray)
        if moved.values[first] != e.before.flags.values[first]:
            break
    else:
        raise AssertionError("no stray flag byte that E.TXT would see")
    member.packed = with_stray_bits(member.packed, member.bits, RANK[2][stray])
    return g


def with_stray_bits(packed, bits, entry):
    """Packed data of `bits` bits followed by the code `entry` (value, length)."""
    w = BitWriter()
    for byte in packed[:bits // 8]:
        w.put(byte, 8)
    if bits % 8:
        w.put(packed[bits // 8] >> (8 - bits % 8), bits % 8)
    w.code(entry)
    return w.data()


def build_solid14():
    g = Group(True, 30)
    g.stored("S0.TXT", text(210, 31))
    one = text(4000, 32)
    g.compressed("M1.TXT", [(one, "best")])
    g.stored("S2.TXT", text(700, 33))
    g.compressed("M3.TXT", [(one[1000:2500] + text(500, 36), "best")])
    return g


def build_damaged15():
    g = Group(False, 40)
    words = text(300, 41)

    def far_distance(e):
        e.long(20, 5000)  # 300 bytes decoded

    def distance_zero(e):
        e.long(11, 0)

    def unset(e):
        e.history(2, 12)  # 12 zero bytes

    def repeat_first(e):
        e.repeat()

    def bad_flag(e):
        while e.s.flag_left:
            e.literal(0x41)
        e.invalid_flag_byte()
        for _ in range(4):
            e.short(3, 1)

    # First: unrar copies the byte its window holds for distance 0, which is 0 only before
    # any member has been decoded.
    g.compressed("DIST0.BIN", [(words[:3], "literals"), distance_zero, (words[:50], "best")])
    g.compressed("DISTFAR.BIN", [(words, "best"), far_distance, (words, "best")])
    g.compressed("UNSET.BIN", [(b"PQRS", "literals"), unset, (words, "best")])
    g.compressed("REPEAT.BIN", [repeat_first, (words[:60], "best")])
    g.compressed("FLAG256.BIN", [(words[:6], "literals"), bad_flag, (words, "best")])
    # The last match passes the member's size by 10 bytes: not an error. The checksum is
    # that of the member's 330 bytes.
    over = g.compressed("OVER.BIN", [(words, "best"), lambda e: e.long(40, 250)], size=330)
    assert over.error is None and len(over.decoded) == 340
    return g


def build_failed(layout14):
    g = Group(True, 50 + layout14)
    m0 = text(500, 51)
    g.compressed("M0.TXT", [(m0, "best")])

    def bad(e):
        e.long(30, 5000)
        e.history(0, 25)

    g.compressed("M1.BIN", [(text(200, 52), "best"), bad, (text(300, 53), "best")])
    # M2 copies M1's zero bytes (at 700 to 754 of the group's 1055) and then M0's bytes.
    g.compressed("M2.BIN", [lambda e: e.long(60, 360), lambda e: e.long(40, 1015), (text(300, 54), "best")])
    return g


def build_cut15():
    # M0's data is cut where, after the item that runs past the end, at least two more
    # items start in the byte after the data (section 12.1, rule 3).
    base = Group(True, 60)
    first = base.compressed("M0.TXT", [(text(2200, 61), "best")])
    full = first.packed
    for cut in range(len(full) * 2 // 3, len(full)):
        g = copy.deepcopy(base)
        m0 = g.members[-1]
        g.stats = collections.Counter()
        g.damaged(m0, full[:cut])
        if g.stats["item that starts after the data"] >= 2:
            break
    else:
        raise AssertionError("no cut with items after the data")
    assert m0.error == "InputBufferUnderflow"
    # M1 copies the last 40 bytes M0 decoded, which end with those of the items after its
    # data, then the last 120, and then bytes from M0's middle.
    g.compressed("M1.TXT", [lambda e: e.long(40, 40), lambda e: e.long(100, 160), (text(600, 62), "best"),
                            lambda e: e.long(30, 1200)])
    return g


def build_overshoot15():
    g = Group(True, 70)
    words = text(800, 71)
    g.compressed("M0.TXT", [(words, "best"), lambda e: e.long(60, 300)], size=820)
    g.compressed("M1.TXT", [lambda e: e.long(50, 45), (text(300, 72), "best")])
    return g


def build_streak15():
    # M0 ends with more than 16 literals; the literal streak carries over to M1 (section
    # 11), whose first flag byte then starts run mode as soon as it is used up.
    g = Group(True, 80)
    g.compressed("M0.TXT", [(text(600, 81), "best"), literal_run(noise(40, 82))])
    assert g.state.streak >= 16
    g.compressed("M1.TXT", [literal_run(noise(24, 83)), end_run, (text(800, 84), "best")])
    return g


def build_unset15():
    # M0 uses a history entry no match has set: 12 zero bytes, its length 2 more than its
    # length code says (section 9). M1 copies across them.
    g = Group(True, 90)
    g.compressed("M0.BIN", [(b"HISTORYUNSET", "literals"), lambda e: e.history(2, 12), (text(300, 91), "best")])
    g.compressed("M1.TXT", [lambda e: e.long(60, 320), (text(400, 92), "best")])
    return g


def build_badflag15():
    # M0's flag byte of rank 256 is eight 0 flag bits and leaves the flag list as it was
    # (section 12.1, rule 2), when slot 0 of the list no longer holds 0. M1 copies from
    # M0's bytes after it and then uses many flag bytes.
    g = Group(True, 100)

    def bad_flag(e):
        end_run(e)
        while e.s.flag_left:
            e.literal(0x41)
        assert e.s.flags.values[0] != 0
        e.invalid_flag_byte()
        for _ in range(4):
            e.short(3, 1)

    g.compressed("M0.BIN", [(text(1500, 101), "best"), bad_flag, (text(400, 102), "best")])
    g.compressed("M1.TXT", [lambda e: e.long(80, len(e.s.window) - 1495),
                            (text(1500, 103) + records(800, 104), "mixed")])
    return g


def build_zeros15():
    # After more than 64 KiB, M1's match of distance 0 is 11 zero bytes (section 12.1,
    # rule 1), though the window's ring holds other bytes there; M2 copies across them.
    g = Group(True, 110)
    block = text(9000, 111)
    big = bytearray()
    k = 0
    while len(big) < 70000:
        big += block[k * 37 % 4000:] + text(300, 200 + k)
        k += 1
    g.compressed("M0.TXT", [(bytes(big[:70000]), "best")])
    start = len(g.state.window)
    g.compressed("M1.BIN", [(b"ZEROS:", "literals"), lambda e: e.long(11, 0), (text(300, 112), "best")])
    g.compressed("M2.TXT", [lambda e: e.long(60, len(e.s.window) - start - 2), (text(300, 113), "best")])
    return g


def build_cross15():
    # M1's match starts 40 bytes before the group's first byte and runs 120 bytes, so its
    # source passes the first byte during the copy: still zeros for its whole length
    # (section 12.1, rule 1). M2 copies the zeros and the bytes around them.
    g = Group(True, 120)
    g.compressed("M0.TXT", [(text(500, 121), "best")])
    start = len(g.state.window) + 20

    def cross(e):
        end_run(e)
        reachable = len(e.s.window)
        e.long(120, reachable + 40)

    m1 = g.compressed("M1.BIN", [(b"CROSSING THE START: ", "literals"), cross, (text(300, 122), "best")])
    assert m1.decoded[20:140] == bytes(120)
    g.compressed("M2.TXT", [lambda e: e.long(160, len(e.s.window) - start + 10), (text(300, 123), "best")])
    return g


FIXTURES = [
    ("text15.rar", build_text15, rar15_archive),
    ("kinds15.rar", build_kinds15, rar15_archive),
    ("solid15.rar", build_solid15, rar15_archive),
    ("solid14.rar", build_solid14, rar14_archive),
    ("damaged15.rar", build_damaged15, rar15_archive),
    ("failed15.rar", lambda: build_failed(False), rar15_archive),
    ("failed14.rar", lambda: build_failed(True), rar14_archive),
    ("cut15.rar", build_cut15, rar15_archive),
    ("overshoot15.rar", build_overshoot15, rar15_archive),
    ("streak15.rar", build_streak15, rar15_archive),
    ("unset15.rar", build_unset15, rar15_archive),
    ("badflag15.rar", build_badflag15, rar15_archive),
    ("zeros15.rar", build_zeros15, rar15_archive),
    ("cross15.rar", build_cross15, rar15_archive),
]


def main():
    directory = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
    for name, build, layout in FIXTURES:
        group = build()
        data = layout(group)
        with open(os.path.join(directory, name), "wb") as f:
            f.write(data)
        print("%s: %d bytes" % (name, len(data)))
        for m in group.members:
            if m.directory:
                print("  %-12s directory" % m.name)
            elif m.packed is None:
                print("  %-12s stored %d" % (m.name, m.size))
            else:
                print("  %-12s %6d -> %5d  %s" % (m.name, m.size, len(m.packed), m.error or "ok"))
        if "-v" in sys.argv:
            for key in sorted(group.stats):
                print("    %s: %d" % (key, group.stats[key]))


if __name__ == "__main__":
    main()
