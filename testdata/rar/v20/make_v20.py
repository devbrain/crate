#!/usr/bin/env python3
"""Regenerate the RAR 2.0 fixtures in this directory: python3 -I make_v20.py [directory]

They hold compressed data of unpack versions 20 and 26 (RAR 2.0 with its audio mode) in
archives of the RAR 1.5-4.x layout, method 0x33. rar 7.00 cannot write this format, so the
script carries its own encoder, written from the format's description (the clean-room
specification rar20.md). The encoder keeps the decoder's state as the members go by: the
window, the distance history and the last match, the audio predictor of each channel, the
previous code lengths and the mode. Each member is first turned into symbols, block by
block (a block is the stretch that one table header's codes cover, which in a solid group
may run on into the next member); then every block gets codes from its symbol counts and
the members' bits are written, each member's packed data starting at a byte boundary.

A model decoder in this script decodes every member again, from the state the members
before it left, and checks that it gives the encoder's output and state. It follows
Crate's rules for damaged data (rar20.md section 10): zero bytes for a match whose
distance is unset, beyond the bytes decoded or beyond the window; zero bits past the end
of cut data, read while the next unread bit lies in the data or in the byte after it;
table headers whose errors change only the mode and the channel count. Damaged members
store the CRC32 that their README entry says, mostly that of unrar's bytes, so that
`unrar t` passes them while Crate reports the error.

Archives (README lists each member and the results of unrar 7.00 and Crate):

  lz20.rar        LZ members: text with table changes, binary records, every symbol kind
                  with every length and distance slot up to distance 1 MiB, a one-symbol
                  code, an empty member, and a member of unpack version 26
  audio20.rar     audio members of 1, 2, 3 and 4 channels, and one that switches between
                  LZ and audio with kept and zeroed lengths and changing channel counts
  solid20.rar     solid: a directory, stored members, members that continue the codes in
                  force, one that starts with a table change, trailing table headers
                  (one of them in an empty member), a member that starts a new group and
                  matches that reach into earlier members across stored ones
  damaged20.rar   one member per kind of damage: distances beyond the bytes decoded or
                  beyond the window, an unset history entry, a repeat before any match,
                  a copy code at table position 0, an undefined bit string, an
                  over-subscribed table, a last match past the member's size, cut data
  failed20.rar    solid: members after cut data, after zero bytes from bad distances and
                  after a failed table header continue from the state those left
  trailing20.rar  solid: trailing table headers cut by the end of the data, with a copy
                  code at position 0, and with exactly 4 and 5 bytes of data left
  weights20.rar   audio members of 1 to 4 channels whose bytes drive predictor weights to
                  16 and to -17 and hold them there
  rules20.rar     solid, in groups of two: the window of the group's largest dictionary,
                  the length of a match on an unset history entry, the bytes of a last
                  match past the size, a failed first table header that does not count
"""
import heapq
import os
import random
import struct
import sys
import zlib

UNSET = None  # a history entry or last-match distance no match has set

# ---------------------------------------------------------------------------
# Tables (rar20.md section 4)

LENGTH_SLOTS = [(0, 0), (1, 0), (2, 0), (3, 0), (4, 0), (5, 0), (6, 0), (7, 0),
                (8, 1), (10, 1), (12, 1), (14, 1), (16, 2), (20, 2), (24, 2), (28, 2),
                (32, 3), (40, 3), (48, 3), (56, 3), (64, 4), (80, 4), (96, 4), (112, 4),
                (128, 5), (160, 5), (192, 5), (224, 5)]


def distance_slots():
    """Section 4.2: slots 0-3 one distance each, then pairs whose extra bits grow by one,
    from slot 34 on 16 extra bits each."""
    slots = []
    base = 0
    for d in range(48):
        bits = 0 if d < 4 else min(d // 2 - 1, 16)
        slots.append((base, bits))
        base += 1 << bits
    return slots


DISTANCE_SLOTS = distance_slots()
assert DISTANCE_SLOTS[16] == (256, 7) and DISTANCE_SLOTS[33] == (98304, 15)
assert DISTANCE_SLOTS[34] == (131072, 16) and DISTANCE_SLOTS[47] == (983040, 16)
SHORT_SLOTS = [(0, 2), (4, 2), (8, 3), (16, 4), (32, 5), (64, 6), (128, 6), (192, 6)]

MAIN, DIST, LEN = "main", "dist", "len"
ALPHABET = {MAIN: 298, DIST: 48, LEN: 28, 0: 257, 1: 257, 2: 257, 3: 257}
LZ_CHANGE = 269
AUDIO_CHANGE = 256
SMALLEST_WINDOW = 1 << 18
LARGEST_WINDOW = 1 << 20


def slot_of(slots, value):
    """The slot whose range holds value (a length value or distance - 1)."""
    for i in range(len(slots) - 1, -1, -1):
        if value >= slots[i][0]:
            base, bits = slots[i]
            assert value - base < 1 << bits
            return i, value - base, bits
    raise ValueError(value)


def history_bonus(distance):
    """Section 4.4: what a match of a remembered distance adds to its coded length."""
    if distance is UNSET:
        return 3
    return (distance >= 257) + (distance >= 8192) + (distance >= 262144)


def long_bonus(distance):
    return (distance >= 8192) + (distance >= 262144)


def window_for(dictionary):
    return max(SMALLEST_WINDOW, min(LARGEST_WINDOW, dictionary))


# ---------------------------------------------------------------------------
# Bits, most significant first (common.md section 1)

class BitWriter:
    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.n = 0
        self.count = 0

    def put(self, value, bits):
        assert 0 <= value < 1 << bits or bits == 0
        self.acc = self.acc << bits | value
        self.n += bits
        self.count += bits
        while self.n >= 8:
            self.n -= 8
            self.out.append(self.acc >> self.n & 0xFF)
        self.acc &= (1 << self.n) - 1

    def data(self):
        """The bytes, the last one padded with zero bits."""
        if self.n:
            return bytes(self.out) + bytes([self.acc << (8 - self.n) & 0xFF])
        return bytes(self.out)


# ---------------------------------------------------------------------------
# Prefix codes from lengths (common.md section 2)

def huffman_lengths(freqs, limit=15):
    """Code lengths for symbol counts, none longer than limit. One coded symbol gets
    length 1; counts are halved until the longest code fits."""
    lengths = [0] * len(freqs)
    used = [s for s, f in enumerate(freqs) if f]
    if not used:
        return lengths
    if len(used) == 1:
        lengths[used[0]] = 1
        return lengths
    counts = list(freqs)
    while True:
        heap = [(counts[s], s, (s,)) for s in used]
        heapq.heapify(heap)
        depth = dict.fromkeys(used, 0)
        order = len(freqs)
        while len(heap) > 1:
            fa, _, a = heapq.heappop(heap)
            fb, _, b = heapq.heappop(heap)
            for s in a + b:
                depth[s] += 1
            heapq.heappush(heap, (fa + fb, order, a + b))
            order += 1
        if max(depth.values()) <= limit:
            for s in used:
                lengths[s] = depth[s]
            return lengths
        counts = [max(1, c // 2) if c else 0 for c in counts]


def canonical_codes(lengths):
    """(code, length) by symbol, None where a symbol has no code."""
    codes = [None] * len(lengths)
    code = 0
    for length in range(1, 16):
        for s, l in enumerate(lengths):
            if l == length:
                codes[s] = (code, length)
                code += 1
        code <<= 1
    return codes


def kraft(lengths):
    return sum(1 << (15 - l) for l in lengths if l)


def lookup_table(lengths):
    """(symbol, length) for every 15-bit value; None where the bits begin no code."""
    table = [None] * (1 << 15)
    if kraft(lengths) > 1 << 15:
        raise ValueError("over-subscribed")
    for s, entry in enumerate(canonical_codes(lengths)):
        if entry is None:
            continue
        code, length = entry
        start = code << (15 - length)
        table[start:start + (1 << (15 - length))] = [(s, length)] * (1 << (15 - length))
    return table


# ---------------------------------------------------------------------------
# Decoder state, shared by the encoder and the model decoder (rar20.md sections 2, 6, 9)

class Channel:
    def __init__(self):
        self.w = [0] * 5
        self.d = [0] * 4
        self.p = 0
        self.e = [0] * 11
        self.count = 0

    def key(self):
        return (tuple(self.w), tuple(self.d), self.p, tuple(self.e), self.count % 32)


def signed8(v):
    v &= 0xFF
    return v - 256 if v >= 128 else v


def prediction(c, cross):
    """Section 6.2: the predicted byte of channel c before its next byte."""
    t = (c.d[0], c.d[0] - c.d[1], c.d[1] - c.d[2], c.d[2] - c.d[3], cross)
    total = 8 * c.p + sum(w * x for w, x in zip(c.w, t))
    return (total >> 3) & 0xFF, t  # >> rounds toward minus infinity


def audio_update(state, c, t, symbol, value):
    """The channel's state after the byte `value` that `symbol` coded (section 6.2)."""
    error = 8 * signed8(symbol)
    c.e[0] += abs(error)
    for k in range(5):
        c.e[2 * k + 1] += abs(error - t[k])
        c.e[2 * k + 2] += abs(error + t[k])
    delta = signed8(value - c.p)
    c.d = [delta] + c.d[:3]
    state.cross = delta
    c.p = value
    c.count += 1
    if c.count % 32 == 0:
        best = min(range(11), key=lambda i: (c.e[i], i))
        if best:
            k = (best - 1) // 2
            if best % 2 == 1:
                if c.w[k] > -17:
                    c.w[k] -= 1
            elif c.w[k] < 16:
                c.w[k] += 1
        c.e = [0] * 11
    state.cur = (state.cur + 1) % state.channels


class State:
    def __init__(self):
        self.window = bytearray()  # every byte the solid group has decoded
        self.reachable_from = 0
        self.limit = SMALLEST_WINDOW
        self.history = [UNSET] * 4
        self.last = (0, UNSET)
        self.prev = [0] * 1028
        self.tables_read = False
        self.audio = False
        self.channels = 1
        self.cur = 0
        self.ch = [Channel() for _ in range(4)]
        self.cross = 0

    def key(self):
        return (bytes(self.window[-300000:]), len(self.window), self.reachable_from, self.limit,
                tuple(self.history), self.last, tuple(self.prev), self.tables_read, self.audio,
                self.channels, self.cur, tuple(c.key() for c in self.ch), self.cross)

    def valid(self, distance):
        return (distance is not UNSET and distance <= self.limit and
                distance <= len(self.window) - self.reachable_from)

    def match(self, length, distance):
        """Section 4.5 and 10.1 rule 1: the match's bytes enter the window (zeros for a
        distance that is not valid), and it becomes the last match and the newest
        history entry. Returns whether the distance was valid."""
        ok = self.valid(distance)
        w = self.window
        if ok:
            start = len(w) - distance
            if distance >= length:
                w += w[start:start + length]
            else:
                for i in range(length):
                    w.append(w[start + i])
        else:
            w += bytes(length)
        self.history = [distance] + self.history[:3]
        self.last = (length, distance)
        return ok


# ---------------------------------------------------------------------------
# Table headers (rar20.md section 3)

def run_symbols(new, base, runs=True, overrun=False):
    """The pre-code symbols (symbol, extra, extra bits) that give the lengths `new` against
    the previous lengths `base`: 0-15 a difference modulo 16, 16 copies of the length
    before, 17 and 18 runs of zeros. With overrun a run at the end of the list reaches
    past it, which the decoder cuts at the end."""
    out = []
    i = 0
    n = len(new)
    while i < n:
        if runs and new[i] == 0:
            j = i
            while j < n and new[j] == 0:
                j += 1
            run = j - i
            if run >= 11:
                r = min(run, 138)
                out.append((18, r - 11, 7))
                i += r
                continue
            if run >= 3:
                out.append((17, run - 3, 3))
                i += run
                continue
        if runs and i > 0 and new[i] == new[i - 1]:
            j = i
            while j < n and new[j] == new[i - 1] and j - i < 6:
                j += 1
            if j - i >= 3:
                out.append((16, j - i - 3, 2))
                i = j
                continue
        out.append(((new[i] - base[i]) % 16, 0, 0))
        i += 1
    if overrun and out and out[-1][0] >= 16:
        symbol, _, bits = out[-1]
        out[-1] = (symbol, (1 << bits) - 1, bits)
    return out


class Block:
    """The codes of one table header and the symbols coded with them."""

    def __init__(self, audio, channels, keep, runs=True, overrun=False, lengths=None, fail=None):
        self.audio = audio
        self.channels = channels if audio else 1
        self.keep = keep
        self.runs = runs
        self.overrun = overrun
        self.fixed = lengths  # lengths given, not counted
        self.fail = fail  # None, or how the header goes wrong (Encoder.bad_header)
        self.alphabets = list(range(self.channels)) if audio else [MAIN, DIST, LEN]
        self.freq = {a: [0] * ALPHABET[a] for a in self.alphabets}
        self.lengths = None
        self.reserved = []

    def size(self):
        return sum(ALPHABET[a] for a in self.alphabets)

    def seal(self):
        if self.lengths is not None:
            return
        if self.fixed is not None:
            self.lengths = list(self.fixed)
            return
        for a, s in self.reserved:
            self.freq[a][s] += 1
        self.lengths = []
        for a in self.alphabets:
            self.lengths += huffman_lengths(self.freq[a])

    def part(self, alphabet):
        at = 0
        for a in self.alphabets:
            if a == alphabet:
                return self.lengths[at:at + ALPHABET[a]]
            at += ALPHABET[a]
        raise KeyError(alphabet)


def write_header(w, block, prev):
    """Writes block's header against the previous lengths `prev`, which it updates as a
    decoder would. A header with block.fail is written as far as its fault."""
    w.put(int(block.audio), 1)
    w.put(int(block.keep), 1)
    if block.audio:
        w.put(block.channels - 1, 2)
    fail = block.fail or {}
    if not block.keep and not fail.get("unread"):
        prev[:] = [0] * 1028
    if "precode" in fail:
        for length in fail["precode"]:
            w.put(length, 4)
        symbols = fail.get("symbols", [])
        codes = canonical_codes(fail["precode"]) if kraft(fail["precode"]) <= 1 << 15 else None
        for symbol, extra, bits in symbols:
            code, length = codes[symbol]
            w.put(code, length)
            w.put(extra, bits)
        for value, bits in fail.get("raw", []):
            w.put(value, bits)
        return
    new = block.lengths
    symbols = run_symbols(new, prev, block.runs, block.overrun)
    if fail.get("repeat_first"):
        symbols = [(16, 1, 2)] + symbols
    counts = [0] * 19
    for symbol, _, _ in symbols:
        counts[symbol] += 1
    precode = huffman_lengths(counts)
    codes = canonical_codes(precode)
    for length in precode:
        w.put(length, 4)
    for symbol, extra, bits in symbols:
        code, length = codes[symbol]
        w.put(code, length)
        w.put(extra, bits)
        if fail.get("repeat_first"):
            return
    if not fail:
        prev[:len(new)] = new


# ---------------------------------------------------------------------------
# The encoder: members become items of a group-wide stream, block by block

class Member:
    def __init__(self, name, data=b"", directory=False, stored=False):
        self.name = name
        self.data = bytes(data)
        self.directory = directory
        self.stored = stored
        self.packed = bytes(data) if stored else None
        self.size = len(self.data)
        self.crc_of = self.data
        self.version = 20
        self.dictionary = 2  # 64 KiB << field: 256 KiB
        self.solid = False
        self.expect = None  # the model decoder's result: (bytes, error)


class Group:
    """The members of one archive. Compressed members share one state when the archive
    is solid and the member's solid flag is set."""

    def __init__(self, solid, seed):
        self.solid = solid
        self.rng = random.Random(seed)
        self.state = State()
        self.members = []
        self.stream = []  # (member, item)
        self.in_force = {}  # alphabet -> the block whose code is in force
        self.blocks = []
        self.written = 0  # stream items written so far
        self.writers = {}
        self.prev = [0] * 1028
        self.codes = {}
        self.writing = None  # the member whose items flush wrote last

    def stored(self, name, data):
        m = Member(name, data, stored=True)
        m.solid = self.solid and any(not x.directory for x in self.members)
        self.members.append(m)
        return m

    def directory(self, name):
        m = Member(name, directory=True)
        self.members.append(m)
        return m

    def compressed(self, name, solid=None, dictionary=2, version=20):
        m = Member(name)
        m.dictionary = dictionary
        m.version = version
        if solid is None:
            solid = self.solid and any(not x.directory and not x.stored for x in self.members)
        m.solid = solid
        if not (self.solid and solid):
            self.state = State()
            self.in_force = {}
        s = self.state
        s.limit = max(s.limit, window_for(0x10000 << dictionary))
        m.before = clone_state(s)
        m.start = len(s.window)
        self.members.append(m)
        self.writers[id(m)] = BitWriter()
        return Encoder(self, m)

    def emit(self, member, item):
        self.stream.append((member, item))
        if item[0] == "sym":
            _, alphabet, symbol = item
            self.in_force[alphabet].freq[alphabet][symbol] += 1

    def flush(self):
        """Writes the stream items so far. Every block they use must be sealed."""
        for member, item in self.stream[self.written:]:
            if member is not self.writing:
                # A member that starts a group starts with zero previous lengths.
                self.writing = member
                if not (self.solid and member.solid):
                    self.prev[:] = [0] * 1028
            w = self.writers[id(member)]
            kind = item[0]
            if kind == "header":
                block = item[1]
                block.seal()
                write_header(w, block, self.prev)
                if not block.fail:
                    for a in block.alphabets:
                        self.codes[a] = canonical_codes(block.part(a))
            elif kind == "sym":
                _, alphabet, symbol = item
                entry = self.codes[alphabet][symbol]
                assert entry is not None, (member.name, alphabet, symbol)
                w.put(*entry)
            elif kind == "cut":
                # The member's data ends `bits` bits after this point, rounded up to a byte.
                member.cut = (w.count + item[1] + 7) // 8
            elif kind == "cut_bytes":
                # The member's data ends `bytes` bytes after the byte that holds the next bit.
                member.cut = w.count // 8 + item[1]
            else:
                w.put(item[1], item[2])
        self.written = len(self.stream)
        for m in self.members:
            if id(m) in self.writers and not getattr(m, "modified", False):
                m.packed = self.writers[id(m)].data()
                if getattr(m, "cut", None) is not None:
                    m.packed = m.packed[:m.cut]

    def finish(self):
        for b in self.blocks:
            b.seal()
        self.flush()
        check_group(self)
        return self


def clone_state(s):
    c = State()
    c.window = bytearray(s.window)
    c.reachable_from = s.reachable_from
    c.limit = s.limit
    c.history = list(s.history)
    c.last = s.last
    c.prev = list(s.prev)
    c.tables_read = s.tables_read
    c.audio = s.audio
    c.channels = s.channels
    c.cur = s.cur
    c.cross = s.cross
    for a, b in zip(c.ch, s.ch):
        a.w, a.d, a.p, a.e, a.count = list(b.w), list(b.d), b.p, list(b.e), b.count
    return c


class Encoder:
    def __init__(self, group, member):
        self.g = group
        self.m = member
        self.s = group.state
        self.first = True  # nothing written yet in this member

    # --- stream items
    def sym(self, alphabet, symbol):
        self.g.emit(self.m, ("sym", alphabet, symbol))
        self.first = False

    def bits(self, value, n):
        if n:
            self.g.emit(self.m, ("bits", value, n))

    def raw(self, value, n):
        self.g.emit(self.m, ("raw", value, n))
        self.first = False

    def change_symbol(self):
        s = self.s
        if s.audio:
            self.sym(s.cur, AUDIO_CHANGE)
        else:
            self.sym(MAIN, LZ_CHANGE)

    # --- table headers
    def block(self, audio=False, channels=1, keep=True, cut_bits=None, cut_bytes=None, **options):
        """A table header: at the start of a member that is due one, else after the
        table-change symbol of the mode in force. cut_bytes ends the member's data that
        many bytes from the byte that holds the table-change symbol's first bit, cut_bits
        that many bits into the header."""
        s = self.s
        if cut_bytes is not None:
            self.cut_bytes(cut_bytes)
        if not (self.first and not s.tables_read):
            self.change_symbol()
        if cut_bits is not None:
            self.cut(cut_bits)
        b = Block(audio, channels, keep, **options)
        self.g.blocks.append(b)
        self.g.emit(self.m, ("header", b))
        self.first = False
        s.audio = audio
        if audio:
            s.channels = channels
            if s.cur >= channels:
                s.cur = 0
        if b.fail:
            return b
        s.tables_read = True
        for a in b.alphabets:
            self.g.in_force[a] = b
        return b

    def cut(self, bits):
        """The member's data ends `bits` bits from here (rounded up to a whole byte)."""
        self.g.emit(self.m, ("cut", bits))

    def cut_bytes(self, count):
        """The member's data ends `count` bytes from the byte that holds the next bit."""
        self.g.emit(self.m, ("cut_bytes", count))

    def unread_trailing(self, audio=False, channels=1, keep=True):
        """A table-change symbol and header after the last item that the decoder does not
        read, because the data ends fewer than 5 bytes after the last item."""
        s = self.s
        self.cut_bytes(4)
        if s.audio:
            self.g.emit(self.m, ("sym", s.cur, AUDIO_CHANGE))
        else:
            self.g.emit(self.m, ("sym", MAIN, LZ_CHANGE))
        b = Block(audio, channels, keep, fail={"unread": True})
        self.g.blocks.append(b)
        self.g.emit(self.m, ("header", b))

    def bad_header(self, audio=False, channels=1, keep=True, lengths=None, cut_bits=None, cut_bytes=None, **fail):
        """A header that fails: only its mode, channel count and zeroing take effect."""
        return self.block(audio, channels, keep, cut_bits=cut_bits, cut_bytes=cut_bytes, lengths=lengths,
                          fail=fail or {"bad": True})

    # --- LZ items (rar20.md section 4)
    def literal(self, value):
        assert not self.s.audio
        self.sym(MAIN, value)
        self.s.window.append(value)

    def literals(self, data):
        for b in data:
            self.literal(b)

    def kind_for(self, length, distance):
        s = self.s
        if (length, distance) == s.last:
            return "rep"
        if distance in s.history:
            if 0 <= length - 2 - history_bonus(distance) <= 255:
                return "hist"
        if length == 2 and distance is not UNSET and distance <= 256:
            return "short"
        if distance is not UNSET and 0 <= length - 3 - long_bonus(distance) <= 255:
            return "new"
        return None

    def copy(self, length, distance, kind=None, index=None):
        s = self.s
        assert not s.audio
        if kind is None:
            kind = self.kind_for(length, distance)
        if kind == "rep":
            assert (length, distance) == s.last
            self.sym(MAIN, 256)
        elif kind == "hist":
            if index is None:
                index = s.history.index(distance)
            assert s.history[index] == distance
            coded = length - 2 - history_bonus(distance)
            slot, extra, bits = slot_of(LENGTH_SLOTS, coded)
            self.sym(MAIN, 257 + index)
            self.sym(LEN, slot)
            self.bits(extra, bits)
        elif kind == "short":
            assert length == 2 and 1 <= distance <= 256
            k, extra, bits = slot_of(SHORT_SLOTS, distance - 1)
            self.sym(MAIN, 261 + k)
            self.bits(extra, bits)
        elif kind == "new":
            coded = length - 3 - long_bonus(distance)
            slot, extra, bits = slot_of(LENGTH_SLOTS, coded)
            dslot, dextra, dbits = slot_of(DISTANCE_SLOTS, distance - 1)
            self.sym(MAIN, 270 + slot)
            self.bits(extra, bits)
            self.sym(DIST, dslot)
            self.bits(dextra, dbits)
        else:
            raise ValueError("no kind for length %d distance %s" % (length, distance))
        return s.match(length, distance)

    def unset_copy(self, index, coded):
        """Symbol 257 + index on an entry no match has set: length coded + 5 (section 4.4)."""
        assert self.s.history[index] is UNSET
        slot, extra, bits = slot_of(LENGTH_SLOTS, coded)
        self.sym(MAIN, 257 + index)
        self.sym(LEN, slot)
        self.bits(extra, bits)
        self.s.match(coded + 5, UNSET)

    def text(self, data, chain=24, reach=1 << 16):
        """Greedy LZ parse of data: the longest match among the remembered distances and
        the last `chain` places with the same three bytes, up to `reach` back."""
        s = self.s
        start = len(s.window)
        buf = bytes(s.window) + bytes(data)
        end = len(buf)
        low = s.reachable_from
        window = s.limit
        index = {}

        def add(i):
            if i + 3 <= end:
                index.setdefault(buf[i:i + 3], []).append(i)

        for i in range(max(low, start - min(window, reach)), start):
            add(i)
        i = start
        while i < end:
            limit = min(260, end - i)
            best_length, best_distance = 0, 0
            for d in [s.last[1]] + s.history:
                if d is UNSET or d > i - low or d > window:
                    continue
                n = match_length(buf, i - d, i, limit)
                if n > best_length:
                    best_length, best_distance = n, d
            if limit >= 3:
                for j in reversed(index.get(buf[i:i + 3], [])[-chain:]):
                    d = i - j
                    if d > window or d > reach or j < low:
                        break
                    n = match_length(buf, j, i, limit)
                    if n > best_length + 1:
                        best_length, best_distance = n, d
            n, d = best_length, best_distance
            while n >= 2 and self.kind_for(n, d) is None:
                n -= 1
            if n >= 3 or (n == 2 and self.kind_for(n, d) in ("rep", "hist", "short")):
                self.copy(n, d)
                for k in range(i, i + n):
                    add(k)
                i += n
            else:
                self.literal(buf[i])
                add(i)
                i += 1
        assert bytes(s.window[start:]) == bytes(data)

    # --- audio items (rar20.md section 6)
    def samples(self, data):
        s = self.s
        assert s.audio
        for value in data:
            c = s.ch[s.cur]
            predicted, terms = prediction(c, s.cross)
            symbol = (predicted - value) & 0xFF
            self.sym(s.cur, symbol)
            audio_update(s, c, terms, symbol, value)
            s.window.append(value)

    # --- the end of a member
    def trailing_block(self, audio=False, channels=1, keep=True, **options):
        """Table-change symbol and header after the last item: the next member's codes."""
        return self.block(audio, channels, keep, **options)

    def end(self, size=None, seal=False):
        """Ends the member. seal writes it now, and reserves a table-change symbol in the
        codes in force for the next member, which must start with a new block."""
        m = self.m
        out = bytes(self.s.window[m.start:])
        m.size = len(out) if size is None else size
        m.data = out[:m.size]
        m.crc_of = m.data
        m.intended = out
        if seal:
            for a, b in self.g.in_force.items():
                if a == MAIN:
                    b.reserved.append((MAIN, LZ_CHANGE))
                elif isinstance(a, int):
                    b.reserved.append((a, AUDIO_CHANGE))
            for b in self.g.blocks:
                b.seal()
            self.g.flush()
        return m


def match_length(buf, j, i, limit):
    n = 0
    while n + 16 <= limit and buf[j + n:j + n + 16] == buf[i + n:i + n + 16]:
        n += 16
    while n < limit and buf[j + n] == buf[i + n]:
        n += 1
    return n


# ---------------------------------------------------------------------------
# The model decoder: rar20.md with Crate's rules (sections 8 to 10)

class BitReader:
    def __init__(self, data):
        self.data = bytes(data)
        self.pos = 0
        self.total = 8 * len(self.data)

    def peek(self, n):
        at = self.pos >> 3
        chunk = self.data[at:at + 4]
        value = int.from_bytes(chunk + bytes(4 - len(chunk)), "big")
        return value >> (32 - (self.pos & 7) - n) & ((1 << n) - 1)

    def skip(self, n):
        self.pos += n

    def read(self, n):
        value = self.peek(n) if n else 0
        self.pos += n
        return value

    def past_end(self):
        return max(0, self.pos - self.total)

    def bytes_left(self):
        """Bytes of the data from the one that holds the next unread bit."""
        return max(0, len(self.data) - (self.pos >> 3))


class Model:
    """Decodes the members of one solid group in turn (rar20.md sections 3 to 10)."""

    def __init__(self, state=None, tables=None):
        self.s = state or State()
        self.tables = dict(tables or {})  # alphabet -> lookup table of the code in force
        self.lengths_in_force = {}

    def symbol(self, alphabet):
        table = self.tables.get(alphabet)
        entry = table[self.r.peek(15)] if table else None
        if entry is None:
            return None
        self.r.skip(entry[1])
        return entry[0]

    def fail(self, code):
        if self.error is None:
            self.error = code

    def input_end(self):
        if self.r.past_end():
            self.fail("InputBufferUnderflow")

    def member(self, packed, size, solid, dictionary):
        if not solid:
            self.s = State()
            self.tables = {}
            self.lengths_in_force = {}
        s = self.s
        s.limit = max(s.limit, window_for(0x10000 << dictionary))
        self.r = BitReader(packed)
        self.size = size
        self.start = len(s.window)
        self.error = None
        step = "header" if not s.tables_read else "items"
        origin = "first"
        while step != "end":
            if step == "header":
                step = self.header(origin)
            elif step == "trailing":
                step = self.trailing()
                origin = "trailing"
            else:
                step = self.items()
                origin = "inside"
        return bytes(s.window[self.start:]), self.error

    def produced(self):
        return len(self.s.window) - self.start

    def items(self):
        s = self.s
        while True:
            if self.produced() >= self.size:
                return "trailing"
            if self.r.past_end() >= 8:
                return "end"
            if s.audio:
                symbol = self.symbol(s.cur)
                if symbol is None:
                    self.input_end()
                    self.fail("CorruptData")
                    return "end"
                self.input_end()
                if symbol == AUDIO_CHANGE:
                    return "header"
                c = s.ch[s.cur]
                predicted, terms = prediction(c, s.cross)
                value = (predicted - symbol) & 0xFF
                audio_update(s, c, terms, symbol, value)
                s.window.append(value)
                continue
            symbol = self.symbol(MAIN)
            if symbol is None:
                self.input_end()
                self.fail("CorruptData")
                return "end"
            if symbol < 256:
                self.input_end()
                s.window.append(symbol)
                continue
            if symbol == LZ_CHANGE:
                self.input_end()
                return "header"
            if symbol == 256:
                length, distance = s.last
            elif symbol < 261:
                distance = s.history[symbol - 257]
                slot = self.symbol(LEN)
                if slot is None:
                    self.input_end()
                    self.fail("CorruptData")
                    return "end"
                base, bits = LENGTH_SLOTS[slot]
                length = base + self.r.read(bits) + 2 + history_bonus(distance)
            elif symbol < 269:
                base, bits = SHORT_SLOTS[symbol - 261]
                distance = base + self.r.read(bits) + 1
                length = 2
            else:
                base, bits = LENGTH_SLOTS[symbol - 270]
                length = base + self.r.read(bits) + 3
                slot = self.symbol(DIST)
                if slot is None:
                    self.input_end()
                    self.fail("CorruptData")
                    return "end"
                base, bits = DISTANCE_SLOTS[slot]
                distance = base + self.r.read(bits) + 1
                length += long_bonus(distance)
            self.input_end()
            if not s.match(length, distance):
                self.fail("InvalidMatchDistance")

    def header(self, origin):
        """Section 3, with the errors of sections 8 and 10.1 rule 3."""
        s, r = self.s, self.r
        if r.past_end() >= 8:
            return "end"
        audio = r.read(1)
        keep = r.read(1)
        channels = r.read(2) + 1 if audio else s.channels
        if not keep:
            s.prev = [0] * 1028
        n = 257 * channels if audio else 374
        precode = [r.read(4) for _ in range(19)]

        def fault():
            return "InputBufferUnderflow" if r.past_end() else "CorruptData"

        error = None
        new = []
        if kraft(precode) > 1 << 15:
            error = fault()
        else:
            table = lookup_table(precode)
            while len(new) < n:
                entry = table[r.peek(15)]
                if entry is None:
                    error = fault()
                    break
                symbol, length = entry
                r.skip(length)
                if symbol < 16:
                    new.append((s.prev[len(new)] + symbol) & 15)
                elif symbol == 16:
                    if not new:
                        error = fault()
                        r.read(2)
                        break
                    new += [new[-1]] * (r.read(2) + 3)
                elif symbol == 17:
                    new += [0] * (r.read(3) + 3)
                else:
                    new += [0] * (r.read(7) + 11)
                new = new[:n]
        if error is None and r.past_end():
            error = "InputBufferUnderflow"
        if error is None:
            parts = []
            alphabets = list(range(channels)) if audio else [MAIN, DIST, LEN]
            at = 0
            for a in alphabets:
                part = new[at:at + ALPHABET[a]]
                at += ALPHABET[a]
                if kraft(part) > 1 << 15:
                    error = "CorruptData"
                parts.append((a, part))
        s.audio = bool(audio)
        if audio:
            s.channels = channels
            if s.cur >= channels:
                s.cur = 0
        if error is None:
            s.prev[:n] = new
            for a, part in parts:
                self.tables[a] = lookup_table(part)
                self.lengths_in_force[a] = part
            s.tables_read = True
            if origin == "trailing":
                return "end"
            return "trailing" if self.produced() >= self.size else "items"
        if origin != "trailing" and self.produced() < self.size:
            self.fail(error)
        return "trailing" if origin == "inside" else "end"

    def trailing(self):
        """Section 8: with 5 or more bytes left, one symbol; a table-change symbol brings
        the header after it into force."""
        s, r = self.s, self.r
        if r.past_end() or r.bytes_left() < 5:
            return "end"
        symbol = self.symbol(s.cur if s.audio else MAIN)
        if symbol == (AUDIO_CHANGE if s.audio else LZ_CHANGE):
            return "header"
        return "end"


def replay(group, upto=None):
    """The model over the group's compressed members, up to `upto`; their results."""
    model = Model()
    results = {}
    for m in group.members:
        if m.directory or m.stored:
            continue
        out, error = model.member(m.packed, m.size, group.solid and m.solid, m.dictionary)
        results[id(m)] = (out, error)
        if m is upto:
            break
    return model, results


def damage(group, member, packed):
    """Replaces a sealed member's packed data; the encoder goes on from the state the
    model decoder reaches with it."""
    member.packed = bytes(packed)
    member.modified = True
    model, _ = replay(group, member)
    for alphabet, lengths in model.lengths_in_force.items():
        assert group.in_force[alphabet].part(alphabet) == lengths, (member.name, alphabet)
    assert model.s.prev == group.prev, member.name
    group.state = model.s
    return member


def check_group(group):
    model, results = replay(group)
    for m in group.members:
        if m.directory or m.stored:
            continue
        out, error = results[id(m)]
        m.decoded = out
        m.error = error
        if not getattr(m, "modified", False):
            assert out == m.intended, (m.name, len(out), len(m.intended))
        assert error == getattr(m, "expect_error", None), (m.name, error)
    mine, theirs = group.state.key(), model.s.key()
    for i, (a, b) in enumerate(zip(mine, theirs)):
        assert i == 6 or a == b, ("final state", i)
    assert model.s.prev == group.prev, "final previous lengths"


# ---------------------------------------------------------------------------
# Archives (RAR 1.5-4.x layout, no end block, as RAR 2.x wrote them)

def dos_time(year, month, day, hour, minute, second):
    return (year - 1980) << 25 | month << 21 | day << 16 | hour << 11 | minute << 5 | second // 2


TIME = dos_time(1997, 6, 1, 12, 30, 0)


def rar_archive(group):
    out = bytearray(b"Rar!\x1a\x07\x00")
    main = struct.pack("<BHH", 0x73, 0x08 if group.solid else 0, 13) + bytes(6)
    out += struct.pack("<H", zlib.crc32(main) & 0xFFFF) + main
    for m in group.members:
        name = m.name.replace("/", "\\").encode("ascii")
        if m.directory:
            packed, method, flags, attributes, size, crc = b"", 0x30, 0x8000 | 0xE0, 0x10, 0, 0
        else:
            packed = m.packed
            method = 0x30 if m.stored else 0x33
            flags = 0x8000 | m.dictionary << 5 | (0x10 if group.solid and m.solid else 0)
            attributes, size, crc = 0x20, m.size, zlib.crc32(m.crc_of)
        fields = struct.pack("<BHHIIBIIBBHI", 0x74, flags, 32 + len(name), len(packed), size, 0, crc, TIME,
                             m.version, method, len(name), attributes) + name
        out += struct.pack("<H", zlib.crc32(fields) & 0xFFFF) + fields + packed
    return bytes(out)


# ---------------------------------------------------------------------------
# Data

WORDS = ("table header audio channel delta weight predictor window match distance history "
         "repeat length slot code prefix solid member stream decoder encoder archive volume "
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


def noise(n, seed):
    rng = random.Random(seed)
    return bytes(rng.randrange(256) for _ in range(n))


def records(n, seed):
    rng = random.Random(seed)
    out = bytearray()
    i = 0
    while len(out) < n:
        out += struct.pack("<IHH", i, rng.randrange(4), 0xBEEF) + b"NAME%04d" % (i % 37) + bytes(8)
        i += 1
    return bytes(out[:n])


def sound(n, channels, seed):
    """Interleaved 8-bit samples: per channel a triangle wave with its own period, a slow
    random walk and noise; later channels follow the first in part."""
    rng = random.Random(seed)
    phase = [rng.randrange(512) for _ in range(channels)]
    step = [rng.randrange(3, 11) for _ in range(channels)]
    level = [128] * channels
    out = bytearray()
    while len(out) < n:
        first = 0
        for c in range(channels):
            phase[c] = (phase[c] + step[c]) % 512
            tri = phase[c] if phase[c] < 256 else 511 - phase[c]
            level[c] = max(0, min(255, level[c] + rng.randrange(-3, 4)))
            v = (tri * 3 + level[c]) // 4 + rng.randrange(-4, 5)
            if c == 0:
                first = v
            else:
                v = (v + first) // 2
            out.append(max(0, min(255, v)))
    return bytes(out[:n])


# ---------------------------------------------------------------------------
# The fixtures

def build_lz20():
    g = Group(False, 20)
    e = g.compressed("TEXT.TXT", dictionary=0)
    data = text(20000, 1)
    e.block(keep=False)
    e.text(data[:9000])
    e.block(keep=True)  # a table change coded against the first header's lengths
    e.text(data[9000:])
    e.end()

    e = g.compressed("RECORDS.BIN", dictionary=2)
    e.block(keep=False)
    e.text(records(12000, 2))
    e.end()

    e = g.compressed("KINDS.BIN", dictionary=4)
    build_kinds(e)
    e.end()

    e = g.compressed("ONE.BIN")
    e.block(keep=False)
    e.literals(b"A" * 50)  # one coded main symbol, of length 1; empty distance and length codes
    e.end()

    e = g.compressed("INCOMPLETE.BIN")
    lengths = [0] * 374
    for symbol in b"abcd":
        lengths[symbol] = 3  # half of the code space; the other half begins no code
    lengths[ord(" ")] = 2
    e.block(keep=False, lengths=lengths)
    e.literals(b"abc dab cad bad cab ")
    e.end()

    e = g.compressed("EMPTY.BIN")
    e.block(keep=False)
    e.end()

    e = g.compressed("V26.BIN", version=26)
    e.block(keep=False)
    e.text(text(5000, 3))
    e.end()
    return g.finish()


def build_kinds(e):
    """Every main symbol kind, every length value of symbols 257-260 and 270-297, every
    distance slot (distances up to 1 MiB), every short-match slot, all four history
    entries and the length thresholds of section 4.4, over three table headers."""
    rng = random.Random(4)
    e.block(keep=False, runs=False)
    values = list(range(256))
    rng.shuffle(values)
    e.literals(bytes(values))
    e.literals(noise(2000, 5))
    for base, bits in SHORT_SLOTS:
        e.copy(2, base + 1, "short")
        e.copy(2, base + (1 << bits), "short")
    # Every length value of a new-distance match, at distances of every slot that the
    # bytes so far reach.
    for coded in range(256):
        distance = 1 + rng.randrange(len(e.s.window) - 1)
        e.copy(coded + 3 + long_bonus(distance), distance, "new")
    e.block(keep=True, overrun=True)
    for coded in range(256):
        index = coded % 4
        distance = e.s.history[index]
        e.copy(coded + 2 + history_bonus(distance), distance, "hist", index)
    e.copy(*e.s.last, "rep")
    # Filler up to past 1 MiB: long repeats of one distance.
    e.literals(noise(300, 6))
    e.copy(258, 300, "new")
    while len(e.s.window) < (1 << 20) + 70000:
        e.copy(*e.s.last, "rep")
        if rng.random() < 0.05:
            e.literals(noise(rng.randrange(1, 40), rng.randrange(1 << 30)))
            e.copy(rng.randrange(100, 259), rng.randrange(1000, 60000))
    e.block(keep=True)
    for slot, (base, bits) in enumerate(DISTANCE_SLOTS):
        for distance in (base + 1, base + (1 << bits)):
            e.copy(3 + long_bonus(distance) + slot % 7, distance, "new")
            e.literal(rng.randrange(256))
    # The length thresholds of section 4.4 for new and remembered distances.
    for distance in (256, 257, 8191, 8192, 262143, 262144):
        e.copy(3 + long_bonus(distance), distance, "new")
        e.copy(2 + history_bonus(distance), distance, "hist", 0)
        e.copy(*e.s.last, "rep")
        e.literal(0x55)
    e.text(text(3000, 7))


def build_audio20():
    g = Group(False, 21)
    for name, channels, n in (("MONO.RAW", 1, 6000), ("STEREO.RAW", 2, 8000), ("THREE.RAW", 3, 9000),
                              ("QUAD.RAW", 4, 16000)):
        e = g.compressed(name)
        data = sound(n, channels, channels)
        e.block(audio=True, channels=channels, keep=False)
        half = (n // 2) - (n // 2) % channels + 1
        e.samples(data[:half])
        e.block(audio=True, channels=channels, keep=True)  # the current channel is kept
        e.samples(data[half:])
        e.end()

    e = g.compressed("MIXED.BIN", dictionary=1)
    e.block(keep=False)
    e.text(text(1000, 8))
    e.block(audio=True, channels=2, keep=True)
    voice = sound(1001, 2, 9)
    e.samples(voice)  # ends with the current channel at 1
    e.block(audio=True, channels=4, keep=True)  # 1 is below 4: kept
    e.samples(sound(1002, 4, 10))  # ends at channel 3
    e.block(audio=True, channels=2, keep=True)  # 3 is not below 2: channel 0
    e.samples(sound(600, 2, 11))
    e.block(keep=False)
    # LZ copies audio output: the voice again, and text.
    e.text(voice[100:400] + text(500, 12) + voice[500:700])
    e.block(audio=True, channels=3, keep=False)
    e.samples(sound(900, 3, 13))
    e.block(audio=True, channels=1, keep=True)
    e.samples(sound(300, 1, 14))
    e.end()
    return g.finish()


def build_solid20():
    g = Group(True, 22)
    g.directory("DIR")
    first = text(4000, 15)
    g.stored("DIR/S0.TXT", first[:200])
    e = g.compressed("DIR/A1.TXT")
    e.block(keep=False)
    e.text(first[200:3200])
    e.end()
    g.stored("DIR/S1.TXT", text(300, 16))
    e = g.compressed("A2.TXT")  # continues A1's codes; copies A1 across S1
    e.text(first[1000:2000] + text(1000, 17))
    e.end()
    e = g.compressed("A3.RAW")  # starts with a table change to audio
    e.block(audio=True, channels=2, keep=True)
    e.samples(sound(1500, 2, 18))
    e.trailing_block(keep=True)  # A4's LZ codes, after A3's last symbol
    e.end()
    e = g.compressed("A4.TXT")
    e.text(text(1500, 19) + first[2500:2900])
    e.end()
    e = g.compressed("E5.BIN")  # empty: only a trailing header
    e.trailing_block(audio=True, channels=3, keep=False)
    e.end()
    e = g.compressed("A6.RAW")
    e.samples(sound(2000, 3, 20))
    e.end()
    e = g.compressed("A7.TXT", solid=False)  # a new group
    second = text(2000, 21)
    e.block(keep=False)
    e.text(second[:1000])
    e.end()
    g.stored("S2.TXT", text(100, 22))
    e = g.compressed("A8.TXT")
    e.text(second[1000:] + second[200:500])
    e.end()
    return g.finish()


def build_damaged20():
    g = Group(False, 23)

    e = g.compressed("FAR.BIN")
    e.block(keep=False)
    e.text(text(300, 24))
    e.copy(10, 5000, "new")  # beyond the 300 bytes decoded: zero bytes
    e.text(text(100, 25))
    e.end().expect_error = "InvalidMatchDistance"

    e = g.compressed("WINDOW.BIN", dictionary=0)  # 64 KiB: the window is 256 KiB
    e.block(keep=False)
    e.literals(noise(1000, 26))
    e.copy(258, 1000, "new")
    while len(e.s.window) < 270000:
        e.copy(*e.s.last, "rep")
    e.copy(12, 262144, "new")  # within the window: copied
    e.copy(12, 262145, "new")  # beyond it: zero bytes
    e.literals(b"end")
    e.end().expect_error = "InvalidMatchDistance"

    e = g.compressed("UNSET.BIN")
    e.block(keep=False)
    e.literals(b"ABC")
    e.unset_copy(1, 0)  # 5 zero bytes
    e.literals(b"hello")
    e.end().expect_error = "InvalidMatchDistance"

    e = g.compressed("REPEAT.BIN")
    e.block(keep=False)
    e.copy(0, UNSET, "rep")  # before any match: length 0, the unset distance enters the history
    e.literals(b"xyz")
    e.unset_copy(0, 3)  # 8 zero bytes
    e.literals(b"after")
    e.end().expect_error = "InvalidMatchDistance"

    e = g.compressed("REP16.BIN")
    e.bad_header(keep=False, repeat_first=True)  # copy code at position 0 of the first header
    m = e.end(size=100)
    m.expect_error = "CorruptData"

    e = g.compressed("REP16MID.BIN")
    e.block(keep=False)
    e.text(text(50, 27))
    e.bad_header(keep=False, repeat_first=True)
    m = e.end(size=80)
    m.expect_error = "CorruptData"

    e = g.compressed("UNDEF.BIN")
    lengths = [0] * 374
    lengths[ord("A")] = lengths[ord("B")] = 2  # codes 00 and 01; 1 begins no code
    e.block(keep=False, lengths=lengths)
    e.literals(b"ABA")
    e.raw(0b11, 2)
    m = e.end(size=6)
    m.expect_error = "CorruptData"

    e = g.compressed("OVERSUB.BIN")
    lengths = [0] * 374
    lengths[ord("A")] = lengths[ord("B")] = lengths[ord("C")] = 1  # three codes of one bit
    e.bad_header(keep=False, lengths=lengths, oversubscribed=True)
    e.raw(0b0101, 4)
    m = e.end(size=4)
    m.crc_of = b"ABAB"
    m.expect_error = "CorruptData"

    e = g.compressed("PRECODE.BIN")
    e.bad_header(keep=False, precode=[1] * 19)  # an over-subscribed pre-code
    m = e.end(size=10)
    m.expect_error = "CorruptData"

    e = g.compressed("OVER.BIN")
    e.block(keep=False)
    e.text(text(300, 28))
    e.copy(30, 100, "new")
    e.end(size=320)  # the last match runs 10 bytes past the size

    e = g.compressed("CUT.BIN")
    e.block(keep=False)
    e.text(text(3000, 29))
    m = e.end(seal=True)
    damage(g, m, m.packed[:len(m.packed) // 2])
    m.expect_error = "InputBufferUnderflow"
    return g.finish()


def build_failed20():
    # unrar reads on past the end of cut data into its input buffer, which holds zero
    # bytes there only when no earlier member's data was longer: so M1 comes first and M7
    # is the longest.
    g = Group(True, 24)
    base = text(3000, 30)
    e = g.compressed("M1.TXT")  # cut: the rest decodes from zero bits in the byte after it
    e.block(keep=False)
    e.text(base[:1400])
    m = e.end(seal=True)
    damage(g, m, m.packed[:len(m.packed) * 2 // 5])
    m.expect_error = "InputBufferUnderflow"

    e = g.compressed("M2.TXT")  # repeats M1's last match, copies what M1 decoded
    e.block(keep=True)
    s = e.s
    if s.valid(s.last[1]):
        e.copy(*s.last, "rep")
    e.copy(40, len(s.window) - 100, "new")
    e.text(text(200, 31))
    e.end()

    e = g.compressed("M3.BIN")
    e.text(text(200, 32))
    e.copy(20, 5000, "new")  # beyond the bytes decoded: zeros
    e.copy(10, len(e.s.window) + 3, "new")  # starts 3 bytes before the group's first byte
    e.text(text(100, 33))
    e.end().expect_error = "InvalidMatchDistance"

    e = g.compressed("M4.BIN")  # copies those zero bytes
    e.copy(25, 150, "new")
    e.text(base[1500:1700])
    e.end()

    e = g.compressed("M5.TXT")
    e.text(base[1700:1840])
    e.bad_header(keep=False, repeat_first=True)
    e.trailing_block(keep=True)  # read by the look after the failed header, against zeroed lengths
    m = e.end(size=200)
    m.expect_error = "CorruptData"

    e = g.compressed("M6.TXT")  # uses the codes of M5's last header
    e.text(base[1840:2200] + base[1700:1800])
    e.end()

    e = g.compressed("M7.RAW")
    e.block(audio=True, channels=2, keep=True)
    e.samples(sound(1200, 2, 34))
    m = e.end(seal=True)
    damage(g, m, m.packed[:len(m.packed) - 40])
    m.expect_error = "InputBufferUnderflow"

    e = g.compressed("M8.RAW")  # continues the predictor state M7 reached
    e.block(audio=True, channels=2, keep=True)
    e.samples(sound(300, 2, 35))
    e.end()
    return g.finish()


def build_trailing20():
    g = Group(True, 25)
    e = g.compressed("T1.BIN")
    e.block(audio=True, channels=3, keep=False)
    e.samples(sound(300, 3, 36))
    e.block(keep=True)
    e.text(text(200, 37))
    # An audio header cut after its 19 pre-code lengths: its mode, 2 channels and the
    # zeroing take effect; its codes do not.
    e.bad_header(audio=True, channels=2, keep=False, cut_bits=4 + 76, cut=True)
    e.end()

    e = g.compressed("T2.BIN")  # audio, 2 channels, the codes of T1's first header
    e.samples(sound(200, 2, 38))
    e.block(keep=True)  # coded against the zeroed lengths
    e.text(text(100, 39))
    e.end()

    e = g.compressed("T3.BIN")
    e.text(text(150, 40))
    e.bad_header(keep=False, repeat_first=True)  # trailing: no error, the zeroing stays
    e.end()

    e = g.compressed("T4.BIN")  # T2's codes, then a header against zeroed lengths
    e.text(text(100, 41))
    e.block(keep=True)
    e.text(text(100, 42))
    e.end()

    e = g.compressed("T5.BIN")
    e.text(text(150, 43))
    e.unread_trailing(audio=True, channels=2)  # 4 bytes left: not read
    e.end()

    e = g.compressed("T6.BIN")  # still LZ: T5's header was not read
    e.text(text(80, 44))
    e.bad_header(audio=True, channels=2, keep=True, cut_bytes=5, cut=True)  # 5 bytes left: read
    e.end()

    e = g.compressed("T7.RAW")  # audio, 2 channels, T1's first audio codes
    e.samples(sound(48, 2, 45))
    e.end()
    return g.finish()


def steer(e, plans, hold=3):
    """Audio bytes chosen one at a time to move weights to their bounds (section 6.2).
    plans[c] lists channel c's goals, (weight index k, up): each byte of the channel is the
    one that best makes the error sum that moves weight k that way the smallest of its 32
    bytes (|E + t_k| up, |E - t_k| down), preferring large changes, which keep the terms
    apart. A goal is met when the weight has stood at its bound (16 up, -17 down) at `hold`
    more adaptations, each of which would have moved it past the bound."""
    s = e.s
    goal = [0] * s.channels
    held = [0] * s.channels
    reached = []
    while any(goal[c] < len(plans[c]) for c in range(s.channels)):
        c = s.cur
        ch = s.ch[c]
        predicted, t = prediction(ch, s.cross)
        target = None
        if goal[c] < len(plans[c]):
            k, up = plans[c][goal[c]]
            target = 2 * k + 2 if up else 2 * k + 1
        best = best_value = None
        for value in range(256):
            error = 8 * signed8(predicted - value)
            change = abs(signed8(value - ch.p))
            if target is None:
                score = -change
            else:
                sums = [ch.e[0] + abs(error)]
                for j in range(5):
                    sums.append(ch.e[2 * j + 1] + abs(error - t[j]))
                    sums.append(ch.e[2 * j + 2] + abs(error + t[j]))
                # The lowest index wins a tie: a lower one must stay above the target's.
                others = min(sums[i] + (i < target) for i in range(11) if i != target)
                score = others - sums[target] + 2 * change
            if best is None or score > best:
                best, best_value = score, value
        e.samples([best_value])
        if target is not None and ch.count % 32 == 0:
            if ch.w[k] == (16 if up else -17):
                held[c] += 1
                if held[c] > hold:
                    reached.append((c, k, ch.w[k]))
                    held[c] = 0
                    goal[c] += 1
    return reached


def build_weights20():
    # Each channel drives one weight to 16 and to -17 and holds it there: k = 1 down and
    # up for one channel; for n channels, channel c drives weight (c + n) mod 5, so the
    # cross-delta weight (4) and the weights of every delta term are covered.
    g = Group(False, 33)
    for n in (1, 2, 3, 4):
        e = g.compressed("W%d.RAW" % n)
        e.block(audio=True, channels=n)
        if n == 1:
            plans = [[(1, False), (1, True)]]
        else:
            plans = [[((c + n) % 5, True), ((c + n) % 5, False)] for c in range(n)]
        reached = steer(e, plans)
        assert len(reached) == sum(len(p) for p in plans), reached
        e.end()
    return g.finish()


def build_rules20():
    # Solid; each pair of members is a group of its own (the first one's solid flag is
    # clear).
    g = Group(True, 34)

    # The window of a solid group comes from the largest dictionary declared in it so far,
    # not from the member's own (section 5): D2 declares 64 KiB after D1's 1 MiB and copies
    # from 290,000 back.
    e = g.compressed("D1.BIN", solid=False, dictionary=4)
    e.block(keep=False)
    e.text(text(2000, 40))
    while len(e.s.window) + 255 <= 300000:
        e.copy(255, 2000)
    e.literals(text(300000 - len(e.s.window), 41))
    e.end()
    e = g.compressed("D2.BIN", dictionary=0)
    e.literals(b"D2:")
    e.copy(12, 290000, "new")
    e.literals(b"!")
    e.end()

    # A history entry no match has set passes every length threshold (section 4.4): U1's
    # symbol 258 with length slot 0 gives 5 zero bytes, and U2 copies all 13 of U1's
    # bytes, where "hello" starts after those 5.
    e = g.compressed("U1.BIN", solid=False)
    e.block(keep=False)
    e.literals(b"ABC")
    e.unset_copy(1, 0)
    e.literals(b"hello")
    e.end().expect_error = "InvalidMatchDistance"
    e = g.compressed("U2.BIN")
    e.copy(13, 13, "new")
    e.literals(b"!")
    e.end()

    # The bytes of a last match past the member's size stay in the window (section 8):
    # O1 declares 40 bytes, its last match ends at 48, and O2 copies bytes 38-45.
    e = g.compressed("O1.BIN", solid=False)
    e.block(keep=False)
    e.literals(text(30, 42))
    e.copy(18, 20, "new")
    e.end(size=40)
    e = g.compressed("O2.BIN")
    e.copy(8, 10, "new")
    e.literals(b"!")
    e.end()

    # A first table header that fails does not count as read (section 9): F2, the next
    # member of the group, starts with a table header of its own.
    e = g.compressed("F1.BIN", solid=False)
    e.bad_header(keep=False, repeat_first=True)
    e.end(size=50).expect_error = "CorruptData"
    e = g.compressed("F2.BIN")
    e.block(keep=False)
    e.text(text(300, 43))
    e.end()
    return g.finish()


FIXTURES = [
    ("lz20.rar", build_lz20),
    ("audio20.rar", build_audio20),
    ("solid20.rar", build_solid20),
    ("damaged20.rar", build_damaged20),
    ("failed20.rar", build_failed20),
    ("trailing20.rar", build_trailing20),
    ("weights20.rar", build_weights20),
    ("rules20.rar", build_rules20),
]


def md5(data):
    import hashlib
    return hashlib.md5(data).hexdigest()


def main():
    """Arguments: an output directory, fixture names to write only those, and
    --table FILE to write each member's expected result for Crate, one tab-separated row
    per member: archive, member, size, MD5, kind, note, result ("ok" or the error)."""
    directory = os.path.dirname(os.path.abspath(__file__))
    names = []
    table = None
    args = iter(sys.argv[1:])
    for arg in args:
        if arg == "--table":
            table = open(next(args), "w")
        elif arg.endswith(".rar"):
            names.append(arg)
        else:
            directory = arg
    for name, build in FIXTURES:
        if names and name not in names:
            continue
        group = build()
        data = rar_archive(group)
        with open(os.path.join(directory, name), "wb") as f:
            f.write(data)
        print("%s: %d bytes" % (name, len(data)))
        for m in group.members:
            if m.directory:
                print("  %-14s directory" % m.name)
            elif m.stored:
                print("  %-14s stored %d" % (m.name, m.size))
            else:
                print("  %-14s %7d -> %6d  %s" % (m.name, m.size, len(m.packed), m.error or "ok"))
            if table and not m.directory:
                out = m.data if m.stored else m.decoded[:m.size]
                kind = "stored" if m.stored else "compressed"
                table.write("%s\t%s\t%d\t%s\t%s\t-\t%s\n" % (name[:-4], m.name, len(out), md5(out), kind,
                                                           "ok" if m.stored else m.error or "ok"))


if __name__ == "__main__":
    main()
