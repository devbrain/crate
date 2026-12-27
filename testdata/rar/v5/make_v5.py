#!/usr/bin/env python3
"""Regenerate the crafted RAR5 fixtures in this directory: python3 -I make_v5.py [directory]

rar 7.00 writes only well-formed RAR 5.0 data with power-of-two dictionaries, so the
cases below need their own encoder. This one is written from the format's description
(the clean-room specification rar5.md): a bit writer (most significant bit first),
canonical prefix codes from length-limited Huffman lengths, the code-table layout of
version 50 (430 lengths) and version 70 (446 lengths), the three kinds of match, filter
definitions, and block headers with their check byte. A model of the decoder's state
(window, four history distances, previous length, reach) runs along with the encoder,
so the script knows which bytes each stream decodes to. Where the data is damaged on
purpose, the stored CRC32 is that of the bytes the specification lets a decoder produce
(zero bytes for a refused match, unfiltered bytes for a refused filter, the bytes
decoded before a stop), and README says what unrar 7.00 and Crate give.

Archives (README lists each member and the results):

  v70.rar       version 70: a 264 KiB dictionary (exponent 1, fraction 1), so the reach
                and the window are not powers of two, and matches of that exact
                distance across several wraps; 446 code lengths with codes for distance
                slots 64-79 that the data never uses, so a decoder that reads 430 lengths
                misparses; and a version 70 header with bit 20, which keeps the version
                50 layout
  window5.rar   version 50 with a 128 KiB dictionary (reach 256 KiB): matches of distance
                0x40000 across wraps, the length bonus at each threshold
  filters5.rar  delta with 1, 3 and 32 channels, x86 with E8 and with E8/E9, ARM, at
                file offsets that are not 0; number fields of 1-4 bytes; filters whose
                blocks span block headers, three pending at once, one that ends at the
                end of the file
  solid5.rar    solid: tables, history and previous length carried over, a stored and an
                empty member between compressed ones, a compressed member of size 0 whose
                data sends the tables the next one uses, file offsets that restart at 0
                for each file, a smaller dictionary, data decoded past a member's size
                that the next member copies
  failed5.rar   solid: members that fail in each way the specification describes, each
                followed by one that depends on the state it left
  damaged5.rar  one member per error of rar5.md section 9 (non-solid)
  limits5.rar   members that declare a 1 GiB dictionary and 2^30 - 1 bytes, or an unknown
                size, with a few hundred bytes of data; versions that are not supported
  bigger5.rar   solid: a member that declares a larger dictionary than the first
  refused5.rar  solid: attempts to reuse history across two refused members
  pending5.rar  9,000 filters in a file, each block decoded right after its definition:
                in one block, 30 bytes apart, in blocks of 100, and after 64 KiB
"""

import os
import struct
import sys
import zlib

# --- bits and codes ---------------------------------------------------------------------


class BitWriter:
    """Bits, most significant first (common.md section 1)."""

    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.count = 0

    def put(self, value, bits):
        assert 0 <= value < (1 << bits) or bits == 0, (value, bits)
        self.acc = (self.acc << bits) | value
        self.count += bits
        while self.count >= 8:
            self.count -= 8
            self.out.append((self.acc >> self.count) & 0xFF)
        self.acc &= (1 << self.count) - 1

    def bit_length(self):
        return len(self.out) * 8 + self.count

    def data(self):
        tail = bytearray(self.out)
        if self.count:
            tail.append((self.acc << (8 - self.count)) & 0xFF)
        return bytes(tail)


def limited_lengths(freqs, limit=15):
    """Huffman code lengths of at most `limit` bits (package-merge)."""
    lengths = [0] * len(freqs)
    used = sorted((f, s) for s, f in enumerate(freqs) if f > 0)
    if not used:
        return lengths
    if len(used) == 1:
        lengths[used[0][1]] = 1
        return lengths
    leaves = [(f, (s,)) for f, s in used]
    current = list(leaves)
    for _ in range(limit - 1):
        packages = [(current[i][0] + current[i + 1][0], current[i][1] + current[i + 1][1])
                    for i in range(0, len(current) - 1, 2)]
        current = sorted(leaves + packages, key=lambda item: item[0])
    for _, symbols in current[:2 * len(used) - 2]:
        for s in symbols:
            lengths[s] += 1
    return lengths


def canonical(lengths):
    """Symbol -> (code, length) by the canonical assignment of common.md section 2."""
    codes = {}
    code = 0
    for length in range(1, 16):
        for symbol, l in enumerate(lengths):
            if l == length:
                codes[symbol] = (code, length)
                code += 1
        code <<= 1
    return codes


def put_symbol(bits, codes, symbol):
    code, length = codes[symbol]
    bits.put(code, length)


# --- code tables (rar5.md section 4) ----------------------------------------------------

MAIN, ALIGN, LENGTHS = 306, 16, 44


def table_items(lengths):
    """Pre-code items for a list of code lengths: (symbol, extra value, extra bits)."""
    items = []
    i = 0
    n = len(lengths)
    while i < n:
        value = lengths[i]
        run = 1
        while i + run < n and lengths[i + run] == value:
            run += 1
        if value == 0 and run >= 3:
            take = min(run, 138)
            items.append((18, take - 3, 3) if take <= 10 else (19, take - 11, 7))
            i += take
        elif i > 0 and value == lengths[i - 1] and run >= 3:
            take = min(run, 138)
            items.append((16, take - 3, 3) if take <= 10 else (17, take - 11, 7))
            i += take
        else:
            items.append((value, 0, 0))
            i += 1
    return items


def put_tables(bits, lengths, precode_lengths=None, items=None):
    """Write a table set: 20 pre-code lengths, then the code lengths."""
    if items is None:
        items = table_items(lengths)
    if precode_lengths is None:
        freqs = [0] * 20
        for symbol, _, _ in items:
            freqs[symbol] += 1
        precode_lengths = limited_lengths(freqs)
    i = 0
    while i < 20:
        value = precode_lengths[i]
        if value == 0:
            run = 1
            while i + run < 20 and precode_lengths[i + run] == 0:
                run += 1
            if run >= 3:
                take = min(run, 17)
                bits.put(15, 4)
                bits.put(take - 2, 4)
                i += take
                continue
        if value == 15:
            bits.put(15, 4)
            bits.put(0, 4)
        else:
            bits.put(value, 4)
        i += 1
    codes = canonical(precode_lengths)
    for symbol, extra, extra_bits in items:
        put_symbol(bits, codes, symbol)
        if extra_bits:
            bits.put(extra, extra_bits)


# --- matches (rar5.md section 6) --------------------------------------------------------


def length_slot(length):
    """(slot, extra value, extra bits) for a coded length 2-4097."""
    for s in range(44):
        if s < 8:
            if length == s + 2:
                return s, 0, 0
            continue
        e = s // 4 - 1
        base = 2 + ((4 + (s % 4)) << e)
        if base <= length < base + (1 << e):
            return s, length - base, e
    raise ValueError(length)


def distance_slot(distance, slots):
    """(slot, extra value, extra bits) for a distance."""
    for d in range(slots):
        if d < 4:
            if distance == d + 1:
                return d, 0, 0
            continue
        e = d // 2 - 1
        base = 1 + ((2 + (d % 2)) << e)
        if base <= distance < base + (1 << e):
            return d, distance - base, e
    raise ValueError(distance)


def bonus(distance):
    return (distance > 0x100) + (distance > 0x2000) + (distance > 0x40000)


# --- the decoder model and the encoder ---------------------------------------------------


class Sequence:
    """The state a solid sequence carries: window, history, previous length, reach."""

    def __init__(self, reach):
        self.window = bytearray()
        self.history = [0, 0, 0, 0]
        self.previous = 0
        self.reach = reach
        self.errors = []

    def copy(self, distance, length):
        p = len(self.window)
        if distance == 0 or distance > p or distance > self.reach:
            self.errors.append("InvalidMatchDistance")
            self.window += bytes(length)
            return
        for _ in range(length):
            self.window.append(self.window[-distance])


class Member:
    """One file of an archive and what its data decodes to."""

    def __init__(self, name, size=None, packed=b"", cinfo=0, crc=None, flags=0x0004, data_size=None):
        self.name = name
        self.size = size          # None: unknown size (file flag 0x0008)
        self.packed = packed
        self.cinfo = cinfo
        self.crc = crc
        self.flags = flags
        self.data_size = data_size  # packed size in the header, when it differs


def cinfo(version=0, solid=False, method=3, exponent=0, fraction=0, v50_layout=False):
    return version | (solid << 6) | (method << 7) | (exponent << 10) | (fraction << 15) | (v50_layout << 20)


def dictionary_of(info):
    version = info & 0x3F
    exponent = (info >> 10) & (0x1F if version == 1 else 0x0F)
    size = 0x20000 << exponent
    if version == 1:
        size += size // 32 * ((info >> 15) & 0x1F)
    return size


class Encoder:
    """Writes one file's packed data from items and updates the sequence model.

    Items: ("lit", byte), ("match", length, distance), ("hist", k, length), ("rep",),
    ("filter", start, length, type, channels, start_bytes, length_bytes), ("bits", value,
    count) for crafted damage, and ("symbol", main symbol) for a bare main symbol.
    """

    def __init__(self, seq, slots=64):
        self.seq = seq
        self.slots = slots
        self.file_start = len(seq.window)
        self.filters = []
        self.out = bytearray()
        self.items = []
        self.codes = None

    def model(self, item):
        seq = self.seq
        kind = item[0]
        if kind == "lit":
            seq.window.append(item[1])
        elif kind == "match":
            length, distance = item[1], item[2]
            seq.history = [distance] + seq.history[:3]
            seq.previous = length
            seq.copy(distance, length)
        elif kind == "hist":
            k, length = item[1], item[2]
            distance = seq.history[k]
            seq.history = [distance] + seq.history[:k] + seq.history[k + 1:]
            seq.previous = length
            seq.copy(distance, length)
        elif kind == "rep":
            if seq.previous == 0:
                seq.errors.append("InvalidMatchDistance")
            else:
                seq.copy(seq.history[0], seq.previous)
        elif kind == "filter":
            start = len(seq.window) - self.file_start + item[1]
            self.filters.append((start, item[2], item[3], item[4]))

    def symbols(self, item):
        """The main symbol and the length/distance/alignment symbols an item uses."""
        kind = item[0]
        if kind == "lit":
            return [("main", item[1])]
        if kind == "symbol":
            return [("main", item[1])]
        if kind == "rep":
            return [("main", 257)]
        if kind == "filter":
            return [("main", 256)]
        if kind == "hist":
            return [("main", 258 + item[1]), ("length", length_slot(item[2])[0])]
        if kind == "match":
            slot = length_slot(item[1] - bonus(item[2]))[0]
            d, _, e = distance_slot(item[2], self.slots)
            out = [("main", 262 + slot), ("dist", d)]
            if e >= 4:
                out.append(("align", (item[2] - (1 + ((2 + (d % 2)) << e))) & 15))
            return out
        return []

    def write(self, bits, item, codes):
        kind = item[0]
        if kind == "bits":
            bits.put(item[1], item[2])
            return
        if kind in ("lit", "symbol", "rep"):
            put_symbol(bits, codes["main"], self.symbols(item)[0][1])
            return
        if kind == "filter":
            _, start, length, ftype, channels, start_bytes, length_bytes = item
            put_symbol(bits, codes["main"], 256)
            for value, width in ((start, start_bytes), (length, length_bytes)):
                bits.put(width - 1, 2)
                for i in range(width):
                    bits.put((value >> (8 * i)) & 0xFF, 8)
            bits.put(ftype, 3)
            if ftype == 0:
                bits.put(channels - 1, 5)
            return
        if kind == "hist":
            put_symbol(bits, codes["main"], 258 + item[1])
            slot, extra, e = length_slot(item[2])
            put_symbol(bits, codes["length"], slot)
            bits.put(extra, e)
            return
        if kind == "match":
            length, distance = item[1], item[2]
            slot, extra, e = length_slot(length - bonus(distance))
            put_symbol(bits, codes["main"], 262 + slot)
            bits.put(extra, e)
            d, extra, e = distance_slot(distance, self.slots)
            put_symbol(bits, codes["dist"], d)
            if e < 4:
                bits.put(extra, e)
            else:
                bits.put(extra >> 4, e - 4)
                put_symbol(bits, codes["align"], extra & 15)
            return
        raise ValueError(kind)

    def lengths_for(self, items, extra=()):
        freqs = {"main": [0] * MAIN, "dist": [0] * self.slots, "align": [0] * ALIGN, "length": [0] * LENGTHS}
        for item in items:
            for table, symbol in self.symbols(item):
                freqs[table][symbol] += 1
        for table, symbol in extra:
            freqs[table][symbol] += 1
        return {name: limited_lengths(f) for name, f in freqs.items()}

    def block(self, items, tables="auto", last=False, extra_codes=(), codes=None, size_bytes=None,
              flags_extra=0, check_delta=0, size_delta=0, table_writer=None, model=True):
        """Append one block. tables: "auto" (codes from this block's items), None (keep
        the codes in force: pass them as `codes`), or a dict of lengths."""
        bits = BitWriter()
        if tables is not None:
            lengths = self.lengths_for(items, extra_codes) if tables == "auto" else tables
            flat = lengths["main"] + lengths["dist"] + lengths["align"] + lengths["length"]
            if table_writer:
                table_writer(bits, flat)
            else:
                put_tables(bits, flat)
            codes = {name: canonical(l) for name, l in lengths.items()}
        for item in items:
            self.write(bits, item, codes)
            if model:
                self.model(item)
        self.items += items
        self.codes = codes
        body = bits.data()
        count = bits.bit_length()
        size = len(body) + size_delta
        valid = count - (len(body) - 1) * 8 if body else 8
        if size_bytes is None:
            size_bytes = 1 if size < 0x100 else 2 if size < 0x10000 else 3
        flags = (valid - 1) | ((size_bytes - 1) << 3) | (0x40 if last else 0) | (0x80 if tables is not None else 0)
        flags |= flags_extra
        field = size.to_bytes(4, "little")[:size_bytes]
        check = 0x5A ^ flags ^ (size & 0xFF) ^ ((size >> 8) & 0xFF) ^ ((size >> 16) & 0xFF) ^ check_delta
        self.out += bytes([flags, check & 0xFF]) + field + body
        return codes

    def output(self, size):
        """The file's bytes as output: its window bytes with its filters applied."""
        data = bytearray(self.seq.window[self.file_start:self.file_start + size])
        for start, length, ftype, channels in self.filters:
            if start + length > size or length == 0 or ftype > 3:
                continue
            data[start:start + length] = decode_filter_block(data[start:start + length], start, ftype, channels)
        return bytes(data)


def decode_filter_block(block, offset, ftype, channels):
    """rar5.md sections 7.3-7.5, applied to a block's decoded bytes."""
    n = len(block)
    if ftype == 0:
        out = bytearray(n)
        k = 0
        for c in range(channels):
            r = 0
            for j in range(c, n, channels):
                r = (r - block[k]) & 0xFF
                out[j] = r
                k += 1
        return bytes(out)
    data = bytearray(block)
    if ftype in (1, 2):
        i = 0
        while i + 4 < n:
            if data[i] == 0xE8 or (ftype == 2 and data[i] == 0xE9):
                a = int.from_bytes(data[i + 1:i + 5], "little")
                o = (offset + i + 1) % (1 << 24)
                if a >= 1 << 31 and (a + o) % (1 << 32) < 1 << 31:
                    a = (a + (1 << 24)) % (1 << 32)
                elif a < 1 << 24:
                    a = (a - o) % (1 << 32)
                data[i + 1:i + 5] = a.to_bytes(4, "little")
                i += 5
            else:
                i += 1
        return bytes(data)
    if ftype == 3:
        i = 0
        while i + 3 < n:
            if data[i + 3] == 0xEB:
                v = int.from_bytes(data[i:i + 3], "little")
                v = (v - (offset + i) // 4) % (1 << 24)
                data[i:i + 3] = v.to_bytes(3, "little")
            i += 4
        return bytes(data)
    raise ValueError(ftype)


# --- a small LZ parser --------------------------------------------------------------------


def lz_items(seq, data, max_chain=24, use_history=True):
    """Items that make `data` follow the sequence's window: literals, new matches and
    history matches, chosen greedily. Distances stay within the reach."""
    items = []
    base = bytearray(seq.window)
    start = len(base)
    buffer = base + data
    table = {}
    for i in range(max(0, start - seq.reach), start - 3):
        table.setdefault(bytes(buffer[i:i + 4]), []).append(i)
    history = list(seq.history)
    previous = seq.previous
    p = start
    end = len(buffer)

    def match_length(i, distance, cap):
        # The bytes are all known, so slices compare as a byte-by-byte copy would.
        n = 0
        while n + 64 <= cap and buffer[i + n:i + n + 64] == buffer[i + n - distance:i + n - distance + 64]:
            n += 64
        while n < cap and buffer[i + n] == buffer[i + n - distance]:
            n += 1
        return n

    while p < end:
        cap = min(4097, end - p)
        best = (0, 0, None)
        if use_history and cap >= 2:
            for k, distance in enumerate(history):
                if 0 < distance <= min(p, seq.reach):
                    n = match_length(p, distance, cap)
                    if k == 0 and previous and n >= previous and best[0] < previous:
                        best = (previous, distance, "rep")
                    if n >= 2 and n > best[0] + (1 if best[2] == "rep" else 0):
                        best = (n, distance, ("hist", k))
        if cap >= 4:
            chain = table.get(bytes(buffer[p:p + 4]), [])
            for j in reversed(chain[-max_chain:]):
                distance = p - j
                if distance > seq.reach:
                    continue
                n = match_length(p, distance, cap)
                if n >= 2 + bonus(distance) + 2 and n > best[0] + 1:
                    best = (n, distance, "match")
        n, distance, kind = best
        if kind is None or n < 2:
            items.append(("lit", buffer[p]))
            step = 1
        elif kind == "rep":
            items.append(("rep",))
            step = previous
        elif kind == "match":
            items.append(("match", n, distance))
            history = [distance] + history[:3]
            previous = n
            step = n
        else:
            k = kind[1]
            history = [distance] + history[:k] + history[k + 1:]
            items.append(("hist", k, n))
            previous = n
            step = n
        for i in range(p, p + step):
            if i + 4 <= end:
                table.setdefault(bytes(buffer[i:i + 4]), []).append(i)
        p += step
    return items


def chunks(items, count):
    return [items[i:i + count] for i in range(0, len(items), count)]


def encode(seq, data, slots=64, per_block=3000, extra_codes=()):
    """Packed data that decodes to `data` after the sequence's window, with fresh tables
    in every block."""
    enc = Encoder(seq, slots)
    blocks = chunks(lz_items(seq, data), per_block) or [[]]
    for i, items in enumerate(blocks):
        enc.block(items, last=i == len(blocks) - 1, extra_codes=extra_codes)
    assert bytes(seq.window[enc.file_start:]) == bytes(data)
    return enc


# --- archives (rar-archive.md section 7) --------------------------------------------------


def vint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def header(kind, fields, data_size=None):
    flags = 0x0002 if data_size is not None else 0
    body = vint(kind) + vint(flags) + (vint(data_size) if data_size is not None else b"") + fields
    sized = vint(len(body)) + body
    return struct.pack("<I", zlib.crc32(sized)) + sized


def archive(members, solid=False):
    out = bytearray(b"Rar!\x1a\x07\x01\x00")
    out += header(1, vint(0x0004 if solid else 0))
    for m in members:
        name = m.name.encode()
        flags = m.flags | (0x0008 if m.size is None else 0)
        fields = vint(flags) + vint(m.size or 0) + vint(0x20)
        if flags & 0x0004:
            fields += struct.pack("<I", m.crc & 0xFFFFFFFF)
        fields += vint(m.cinfo) + vint(0) + vint(len(name)) + name
        size = len(m.packed) if m.data_size is None else m.data_size
        out += header(2, fields, size) + m.packed
    out += header(5, vint(0))
    return bytes(out)


# --- data ------------------------------------------------------------------------------------


class Random:
    """A fixed linear congruential generator, so that the fixtures never change."""

    def __init__(self, seed):
        self.state = seed & 0xFFFFFFFF

    def next(self):
        self.state = (self.state * 1103515245 + 12345) & 0xFFFFFFFF
        return self.state >> 16

    def bytes(self, n):
        return bytes(self.next() & 0xFF for _ in range(n))


WORDS = ("archive window history match length distance filter block table code symbol "
         "solid member offset reach delta stream literal header check size value").split()


def phrases(n, seed, units=12, unit=200):
    """n bytes of a few phrases repeated in a seeded order: long matches at many
    distances, little packed data."""
    rng = Random(seed)
    pool = []
    for _ in range(units):
        words = []
        while sum(len(w) + 1 for w in words) < unit:
            words.append(WORDS[rng.next() % len(WORDS)])
        pool.append((" ".join(words) + "\n").encode())
    out = bytearray()
    while len(out) < n:
        out += pool[rng.next() % units]
    return bytes(out[:n])


def member(name, enc, size, info, crc_of=None, **kw):
    data = enc.output(size) if crc_of is None else crc_of
    return Member(name, size, bytes(enc.out), info, zlib.crc32(data), **kw), data


# --- the archives ------------------------------------------------------------------------------


def with_marks(data, reach, seed, count=3, mark=24):
    """Copies of a seeded mark exactly `reach` bytes after it, `count` times."""
    rng = Random(seed)
    out = bytearray(data)
    at = 1000
    for _ in range(count):
        piece = rng.bytes(mark)
        if at + reach + mark > len(out):
            break
        for k in range(2):
            out[at + k * reach:at + k * reach + mark] = piece
        at += reach + 5000
    return bytes(out)


def build_v70():
    members = []
    # A 264 KiB dictionary: reach and window of 270,336 bytes.
    info = cinfo(version=1, exponent=1, fraction=1)
    reach = dictionary_of(info)
    assert reach == 270336
    data = with_marks(phrases(700000, 70), reach, 71)
    seq = Sequence(reach)
    # Codes for distance slots 64-79 that the data never uses: read as 430 lengths,
    # the table would end early and the rest would misparse.
    extra = [("dist", s) for s in range(64, 80)]
    enc = encode(seq, data, slots=80, extra_codes=extra)
    assert sum(item[0] == "match" and item[2] == reach for item in enc.items) >= 2
    members.append(member("frac.txt", enc, len(data), info)[0])
    # Bit 20: the version 70 dictionary fields with the version 50 layout.
    info = cinfo(version=1, exponent=1, fraction=3, v50_layout=True)
    data = phrases(20000, 72)
    seq = Sequence(dictionary_of(info))
    enc = encode(seq, data, slots=64)
    members.append(member("compat.txt", enc, len(data), info)[0])
    # Version 70 with a power-of-two dictionary and short text.
    info = cinfo(version=1, exponent=0)
    data = b"RAR 7.0 data with version 70 tables, " * 40
    seq = Sequence(max(dictionary_of(info), 0x40000))
    enc = encode(seq, data, slots=80)
    members.append(member("short70.txt", enc, len(data), info)[0])
    return archive(members)


def build_window5():
    info = cinfo(exponent=0)
    reach = 0x40000
    seq = Sequence(reach)
    data = with_marks(phrases(600000, 50), reach, 51, count=2)
    enc = Encoder(seq)
    items = lz_items(seq, data)
    # Matches at each bonus threshold: 0x100, 0x101, 0x2000, 0x2001, 0x40000.
    tail = []
    for distance, length in ((0x100, 6), (0x101, 7), (0x2000, 8), (0x2001, 9), (0x40000, 12), (0x3FFFF, 300)):
        tail.append(("match", length, distance))
    blocks = chunks(items + tail, 2500)
    for i, block in enumerate(blocks):
        enc.block(block, last=i == len(blocks) - 1)
    size = len(seq.window)
    return archive([member("wrap.txt", enc, size, info)[0]])


def build_filters5():
    info = cinfo(exponent=0)
    seq = Sequence(0x40000)
    rng = Random(5)
    enc = Encoder(seq)
    head = phrases(3001, 6)
    code = bytearray(rng.bytes(4000))
    # Opcodes with operands in each case of section 7.4, also in the last bytes.
    for at, operand in ((10, 0x00001000), (40, 0xFFFFF000), (80, 0x7FFFFFFF), (120, 0x00FFFFFF),
                        (160, 0x80000000), (200, 0x01000000), (3996, 0x12345678)):
        code[at] = 0xE8 if at % 80 else 0xE9
        code[at + 1:at + 5] = operand.to_bytes(4, "little")[:max(0, min(4, len(code) - at - 1))]
    arm = bytearray(rng.bytes(2000))
    for at in range(0, 2000, 12):
        arm[at + 3] = 0xEB
    channels3 = rng.bytes(999)
    channels32 = rng.bytes(4096)
    tail = phrases(500, 7)
    pieces = [head, bytes(code), bytes(code), bytes(arm), channels3, channels32, tail, b"\x01\x02\x03" * 7]
    data = b"".join(pieces)
    offsets = []
    at = 0
    for piece in pieces:
        offsets.append(at)
        at += len(piece)
    literals = [("lit", b) for b in data]
    # Three filters pending at once, defined before their blocks begin, with start
    # and length fields of different widths.
    # Each definition's start is relative to the position where it is decoded: all
    # three are decoded at position 0 here.
    items = [
        ("filter", offsets[1], len(code), 1, 0, 2, 2),
        ("filter", offsets[2], len(code), 2, 0, 3, 4),
        ("filter", offsets[3], len(arm), 3, 0, 4, 2),
    ] + literals[:offsets[4]]
    # Delta filters defined just before their blocks, the 32-channel one spanning blocks.
    items += [("filter", 0, len(channels3), 0, 3, 1, 2)] + literals[offsets[4]:offsets[5]]
    items += [("filter", 0, len(channels32), 0, 32, 1, 2)] + literals[offsets[5]:offsets[7]]
    # One channel, a block that ends at the end of the file.
    items += [("filter", 0, len(data) - offsets[7], 0, 1, 1, 1)] + literals[offsets[7]:]
    blocks = chunks(items, 1500)
    for i, block in enumerate(blocks):
        enc.block(block, last=i == len(blocks) - 1)
    m, out = member("filters.bin", enc, len(data), info)
    assert out != data
    return archive([m])


def build_solid5():
    members = []
    first_info = cinfo(exponent=1)
    seq = Sequence(dictionary_of(first_info))
    # b.txt's first block has no tables: it uses the previous length (257), the history
    # carried over, and a match into a.txt, so a.txt's codes must hold those symbols.
    opening = [("rep",), ("hist", 1, 20), ("match", 30, 4000)]
    needed = [symbol for item in opening for symbol in Encoder(seq).symbols(item)]
    data1 = phrases(5000, 11)
    enc = encode(seq, data1, extra_codes=needed)
    members.append(member("a.txt", enc, len(data1), first_info)[0])
    codes = enc.codes
    enc = Encoder(seq)
    enc.block(opening, tables=None, codes=codes)
    enc.block(lz_items(seq, phrases(1500, 12)), last=True)
    size = len(seq.window) - enc.file_start
    members.append(member("b.txt", enc, size, cinfo(solid=True, exponent=1))[0])
    # A stored member between compressed ones: it does not touch the sequence.
    stored = b"stored member, method 0\n" * 4
    members.append(Member("stored.txt", len(stored), stored, cinfo(method=0), zlib.crc32(stored)))
    # An empty member with no packed data.
    members.append(Member("empty.txt", 0, b"", cinfo(solid=True, exponent=1), 0))
    # A compressed member of size 0 whose data sends tables and no symbols; the next
    # member's first block uses them.
    enc = Encoder(seq)
    next_items = [("lit", c) for c in b"tables from the empty member\n"] + [("match", 40, len(seq.window) - 100)]
    zero_codes = enc.block([], tables=enc.lengths_for(next_items), last=True)
    members.append(Member("zero.bin", 0, bytes(enc.out), cinfo(solid=True, exponent=1), 0))
    enc = Encoder(seq)
    enc.block(next_items, tables=None, codes=zero_codes, last=True)
    size = len(seq.window) - enc.file_start
    members.append(member("c.txt", enc, size, cinfo(solid=True, exponent=1))[0])
    # File offsets restart at 0: an x86 filter at the start of this file, which also
    # declares a smaller dictionary than the first file.
    enc = Encoder(seq)
    code = bytearray(Random(13).bytes(600))
    for at in range(0, 590, 37):
        code[at] = 0xE8
        code[at + 1:at + 5] = (at * 3).to_bytes(4, "little")
    items = [("filter", 0, len(code), 1, 0, 1, 2)] + [("lit", b) for b in code]
    enc.block(items, last=True)
    members.append(member("d.bin", enc, len(code), cinfo(solid=True, exponent=0))[0])
    # Data decoded past the member's size: e.txt declares 5 bytes and decodes 9; f.txt
    # copies the 4 bytes past the size.
    enc = Encoder(seq)
    enc.block([("lit", c) for c in b"ABCDE"])
    enc.block([("lit", c) for c in b"wxyz"], last=True)
    members.append(member("e.txt", enc, 5, cinfo(solid=True, exponent=1))[0])
    enc = Encoder(seq)
    enc.block([("match", 4, 4), ("lit", 0x0A)], last=True)
    members.append(member("f.txt", enc, 5, cinfo(solid=True, exponent=1))[0])
    return archive(members, solid=True)


def build_failed5():
    members = []
    info = cinfo(exponent=0)
    sinfo = cinfo(solid=True, exponent=0)
    seq = Sequence(0x40000)
    # f0 stops at a check byte mismatch after 5 of its 10 bytes; f1's match of distance
    # 5 copies f0's first bytes (no gap fill), then a history match uses f0's history.
    enc = Encoder(seq)
    enc.block([("lit", c) for c in b"ABCDE"])
    lost = Encoder(Sequence(seq.reach))
    lost.block([("lit", c) for c in b"FGHIJ"], last=True, check_delta=1)
    enc.out += lost.out
    members.append(Member("gap0.txt", 10, bytes(enc.out), info, zlib.crc32(b"ABCDEFGHIJ")))
    enc = Encoder(seq)
    enc.block([("match", 3, 5)], last=True)
    members.append(member("gap1.txt", enc, 3, sinfo)[0])
    # A failed table read does not replace the codes in force: tables0's second block
    # sends a length list that starts with a repeat; tables1's block without tables
    # uses the codes of tables0's first block (literals only, so that it does not depend
    # on where unrar's decoding of the damaged block left the stream position).
    enc = Encoder(seq)
    later = [("lit", 0x79), ("lit", 0x78), ("lit", 0x79)]
    first_codes = enc.block([("lit", 0x78), ("lit", 0x79)])
    enc.block([("lit", 0x7A), ("lit", 0x7A)], last=True, table_writer=first_repeat_tables, model=False)
    members.append(Member("tables0.txt", 4, bytes(enc.out), sinfo, zlib.crc32(b"xyzz")))
    enc = Encoder(seq)
    enc.block(later, tables=None, codes=first_codes, last=True)
    members.append(member("tables1.txt", enc, 3, sinfo)[0])
    # A match before the first byte goes on decoding (zero bytes, history updated): the
    # member fails, and the next copies its later bytes.
    enc = Encoder(seq)
    window_before = len(seq.window)
    enc.block([("lit", c) for c in b"abc"] + [("match", 4, window_before + 100)] + [("lit", c) for c in b"defg"],
              last=True)
    members.append(member("baddist0.txt", enc, 11, sinfo)[0])
    enc = Encoder(seq)
    enc.block([("match", 4, 4)], last=True)
    members.append(member("baddist1.txt", enc, 4, sinfo)[0])
    # Data cut inside its last block: the member fails short; the next reaches back
    # only into bytes that were decoded.
    enc = Encoder(seq)
    enc.block([("lit", c) for c in b"truncated data here"], last=True)
    cut = bytes(enc.out[:-6])
    decoded = len(seq.window) - enc.file_start
    del seq.window[len(seq.window) - (decoded - 0):]
    # The model: Crate stops at the first item whose bits run past the data.
    whole = b"truncated data here"
    kept = 0
    probe = Encoder(Sequence(1))
    probe.block([("lit", c) for c in whole], last=True)
    header_bytes = 3
    avail_bits = (len(cut) - header_bytes) * 8
    bits = BitWriter()
    flat_items = [("lit", c) for c in whole]
    lengths = probe.lengths_for(flat_items)
    flat = lengths["main"] + lengths["dist"] + lengths["align"] + lengths["length"]
    put_tables(bits, flat)
    codes = {n: canonical(l) for n, l in lengths.items()}
    for c in whole:
        before = bits.bit_length()
        put_symbol(bits, codes["main"], c)
        if bits.bit_length() > avail_bits:
            break
        kept += 1
    seq.window += whole[:kept]
    members.append(Member("cut0.txt", len(whole), cut, sinfo, zlib.crc32(whole)))
    enc = Encoder(seq)
    enc.block([("match", 3, kept)], last=True)
    members.append(member("cut1.txt", enc, 3, sinfo)[0])
    # A bad block after the member's last byte is not an error.
    enc = Encoder(seq)
    enc.block([("lit", c) for c in b"complete"])
    junk = Encoder(Sequence(1))
    junk.block([("lit", 0x21)], last=True, check_delta=0x10, model=False)
    enc.out += junk.out
    members.append(member("after0.txt", enc, 8, sinfo)[0])
    enc = Encoder(seq)
    enc.block([("match", 8, 8)], last=True)
    members.append(member("after1.txt", enc, 8, sinfo)[0])
    return archive(members, solid=True), seq


def first_repeat_tables(bits, flat):
    """A length list whose first pre-code symbol repeats the previous length."""
    put_tables(bits, flat, items=[(16, 0, 3)] + table_items(flat))


def simple(text, info=cinfo(), reach=0x40000, **kw):
    seq = Sequence(reach)
    enc = Encoder(seq)
    enc.block([("lit", c) for c in text], last=True, **kw)
    return seq, enc


def build_damaged5():
    members = []
    info = cinfo()

    def add(name, enc, size, crc_of=None, **kw):
        members.append(member(name, enc, size, info, crc_of=crc_of, **kw)[0])

    # Matches: before the first byte, an unset history entry, a repeat before any
    # match, beyond the reach. Decoding goes on: the CRC is of the bytes with zeros.
    seq = Sequence(0x40000)
    enc = Encoder(seq)
    enc.block([("lit", c) for c in b"abc"] + [("match", 4, 10)] + [("lit", c) for c in b"xyz"], last=True)
    add("far.bin", enc, 10)
    seq = Sequence(0x40000)
    enc = Encoder(seq)
    enc.block([("lit", c) for c in b"abc"] + [("hist", 2, 3)] + [("lit", 0x7A)], last=True)
    add("unset.bin", enc, 7)
    seq = Sequence(0x40000)
    enc = Encoder(seq)
    enc.block([("lit", 0x71), ("rep",), ("lit", 0x72)], last=True)
    add("repeat.bin", enc, 2)
    seq = Sequence(0x40000)
    enc = Encoder(seq)
    items = [("lit", c) for c in b"0123456789"] + [("match", 4000, 10)] * 66
    items += [("match", 8, 0x40001), ("match", 8, 0x40000)]
    enc.block(items, last=True)
    add("reach.bin", enc, len(seq.window))
    # Blocks.
    seq, enc = simple(b"check byte", check_delta=0x20)
    add("check.bin", enc, 10)
    seq, enc = simple(b"four-byte size", size_bytes=4)
    add("size4.bin", enc, 14)
    seq = Sequence(0x40000)
    enc = Encoder(seq)
    enc.block([], last=True)
    enc.out = bytearray([0x80 | 0x40 | 7, 0x5A ^ (0xC7), 0x00])
    add("zerotables.bin", enc, 1, crc_of=b"x")
    seq = Sequence(0x40000)
    enc = Encoder(seq)
    codes = Encoder(Sequence(1)).block([("lit", 0x6E)])
    enc.block([("lit", 0x6E)] * 3, tables=None, codes=codes, last=True)
    add("notables.bin", enc, 3)
    # A first block of size 0 without tables, then a block with tables: the first block
    # still had to send them (section 4).
    seq = Sequence(0x40000)
    enc = Encoder(seq)
    enc.block([], tables=None)
    enc.block([("lit", c) for c in b"hello"], last=True)
    add("zerofirst.bin", enc, 5)
    seq, enc = simple(b"short")
    members.append(Member("short.bin", 9, bytes(enc.out), info, zlib.crc32(b"short")))
    # A symbol that runs past the body: the body says one bit fewer than it holds.
    seq = Sequence(0x40000)
    enc = Encoder(seq)
    enc.block([("lit", c) for c in b"overrun"], last=True)
    flags = enc.out[0]
    valid = (flags & 7) + 1
    if valid > 1:
        flags = (flags & ~7) | (valid - 2)
        enc.out[0] = flags
        enc.out[1] = 0x5A ^ flags ^ enc.out[2]
    else:
        raise AssertionError("pick another text")
    add("overrun.bin", enc, 7)
    # Past the unpacked size: 65,536 more bytes are allowed, 65,537 are not.
    for name, extra in (("past64k.bin", 65536), ("past64k1.bin", 65537)):
        seq = Sequence(0x40000)
        enc = Encoder(seq)
        enc.block([("lit", 0x50), ("lit", 0x51)] + [("match", 4096, 1)] * (extra // 4096) +
                  ([("match", extra % 4096, 1)] if extra % 4096 >= 2 else []) +
                  ([("lit", 0x51)] if extra % 4096 == 1 else []), last=True)
        assert len(seq.window) == 2 + extra
        add(name, enc, 2)
    # Tables.
    seq = Sequence(0x40000)
    enc = Encoder(seq)
    enc.block([("lit", c) for c in b"rep"], last=True, table_writer=first_repeat_tables)
    add("firstrepeat.bin", enc, 3)
    seq = Sequence(0x40000)
    enc = Encoder(seq)

    def oversubscribed(bits, flat):
        flat = list(flat)
        flat[0x2A] = 1  # one more one-bit code than the space holds
        flat[0x2B] = 1
        put_tables(bits, flat)
    lengths = {"main": [0] * MAIN, "dist": [0] * 64, "align": [0] * 16, "length": [0] * 44}
    lengths["main"][0x41] = 1
    lengths["main"][0x42] = 1
    enc.block([("lit", 0x41), ("lit", 0x42)], tables=lengths, last=True, table_writer=oversubscribed)
    add("oversubscribed.bin", enc, 2)
    # An incomplete code (one symbol, length 2): the bit strings 01, 10, 11 are no code.
    seq = Sequence(0x40000)
    enc = Encoder(seq)
    lengths = {"main": [0] * MAIN, "dist": [0] * 64, "align": [0] * 16, "length": [0] * 44}
    lengths["main"][0x55] = 2
    enc.block([("lit", 0x55), ("lit", 0x55), ("bits", 3, 2)], tables=lengths, last=True)
    add("undefined.bin", enc, 3, crc_of=b"UUU")
    # Filters.
    for name, item, size in (
            ("type5.bin", ("filter", 0, 4, 5, 0, 1, 1), 8),
            ("len0.bin", ("filter", 0, 0, 0, 1, 1, 1), 8),
            ("len4m.bin", ("filter", 0, 0x400001, 0, 1, 1, 3), 8),
            ("pastend.bin", ("filter", 4, 8, 0, 1, 1, 1), 8),
            ("reachfilter.bin", ("filter", 0, 0x40001, 0, 1, 1, 3), 8)):
        seq = Sequence(0x40000)
        enc = Encoder(seq)
        enc.block([item] + [("lit", c) for c in b"ABCDEFGH"], last=True)
        add(name, enc, size, crc_of=b"ABCDEFGH" if name != "pastend.bin" else None)
    seq = Sequence(0x40000)
    enc = Encoder(seq)
    enc.block([("filter", 0, 6, 0, 1, 1, 1), ("filter", 4, 4, 0, 1, 1, 1)] + [("lit", c) for c in b"ABCDEFGHIJ"],
              last=True)
    enc.filters = enc.filters[:1]
    add("overlap.bin", enc, 10)
    # Data cut inside its block (the input ends early).
    seq, enc = simple(b"truncated data here")
    members.append(Member("cut.bin", 19, bytes(enc.out[:-6]), info, zlib.crc32(b"truncated data here")))
    return archive(members)


def build_limits5():
    members = []
    # 1 GiB dictionary (exponent 13), 2^30 - 1 bytes declared, a few hundred decoded.
    info = cinfo(exponent=13)
    seq, enc = simple(phrases(300, 3))
    members.append(Member("huge.bin", (1 << 30) - 1, bytes(enc.out), info, 0))
    # Unknown size: the data decides, here 2 MiB of a repeated phrase.
    seq = Sequence(1 << 30)
    enc = Encoder(seq)
    text = b"unknown size, 1 GiB dictionary\n"
    count = (2 << 20) // len(text)
    items = [("lit", c) for c in text] + [("match", 4097, len(text))] * ((count - 1) * len(text) // 4097)
    enc.block(items, last=True)
    data = bytes(seq.window)
    members.append(Member("nosize.bin", (1 << 30) + 1, bytes(enc.out), info, zlib.crc32(data), flags=12))
    # Unsupported: algorithm version 2, a version 70 dictionary above 64 GiB.
    seq, enc = simple(b"version 2")
    members.append(Member("version2.bin", 9, bytes(enc.out), cinfo(version=2), zlib.crc32(b"version 2")))
    seq, enc = simple(b"66 GiB")
    members.append(Member("dict66g.bin", 6, bytes(enc.out), cinfo(version=1, exponent=19, fraction=1),
                          zlib.crc32(b"66 GiB")))
    # Methods 6 and 7 decode like 1-5.
    seq, enc = simple(b"method 6")
    members.append(Member("method6.bin", 8, bytes(enc.out), cinfo(method=6), zlib.crc32(b"method 6")))
    return archive(members)


def build_bigger5():
    """A solid member that declares a larger dictionary than its sequence's first one."""
    seq, enc = simple(b"abc")
    first = Member("small.txt", 3, bytes(enc.out), cinfo(exponent=0), zlib.crc32(b"abc"))
    enc = Encoder(seq)
    enc.block([("match", 3, 3)], last=True)
    second = Member("bigger.txt", 3, bytes(enc.out), cinfo(solid=True, exponent=2), zlib.crc32(b"abc"))
    return archive([first, second], solid=True)


def build_refused5():
    """A refusal cuts off earlier history even for files without checksums (§10)."""
    seq, enc = simple(b"abc")
    members = [Member("first.txt", 3, bytes(enc.out), cinfo(), zlib.crc32(b"abc"))]
    _, other = simple(b"zz")
    members.append(Member("refused.bin", 2, bytes(other.out), cinfo(version=2, solid=True), flags=0))

    def solid(name, items, size):
        enc = Encoder(seq)
        enc.block(items, last=True)
        members.append(Member(name, size, bytes(enc.out), cinfo(solid=True), flags=0))

    solid("third.txt", [("match", 3, 3)], 3)
    solid("after.txt", [("lit", 65), ("lit", 66)], 2)
    solid("copy.txt", [("match", 2, 2)], 2)
    members.append(Member("large.bin", (1 << 30) + 1, bytes(other.out), cinfo(solid=True), flags=0))
    solid("fresh.txt", [("lit", 67), ("lit", 68)], 2)
    solid("near.txt", [("match", 2, 2)], 2)
    solid("far.txt", [("match", 3, 7)], 3)
    solid("zeros.bin", [("match", 3, 3)], 3)
    return archive(members, solid=True)


def build_pending5():
    """More than 8,192 filters in a file, with only a few of them pending at once: each
    filter's block is decoded right after its definition (rar5.md section 7.2). Decoded
    blocks wait only for the output, whose pieces never change the result (section 8)."""
    members = []
    info = cinfo()
    letters = b"pending"

    def one_byte(i):
        # A delta block of one byte: the output byte is 0 minus the decoded byte.
        return [("filter", 0, 1, 0, 1, 1, 1), ("lit", letters[i % len(letters)])]

    def blocks(enc, items, per_block):
        """Items in blocks of `per_block`; only the first block sends tables."""
        parts = chunks(items, per_block)
        codes = enc.block(parts[0], tables=enc.lengths_for(items), last=len(parts) == 1)
        for i, part in enumerate(parts[1:], 1):
            enc.block(part, tables=None, codes=codes, last=i == len(parts) - 1)

    def add(name, enc):
        members.append(member(name, enc, len(enc.seq.window) - enc.file_start, info)[0])

    # 9,000 one-byte filter blocks in one block.
    enc = Encoder(Sequence(0x40000))
    enc.block([item for i in range(9000) for item in one_byte(i)], last=True)
    add("one_block_9000.bin", enc)
    # 9,000 of them 30 bytes apart, in one block.
    enc = Encoder(Sequence(0x40000))
    items = [("lit", c) for c in phrases(30, 7)]
    for i in range(9000):
        items += one_byte(i) + [("match", 29, 30)]
    enc.block(items, last=True)
    add("sparse_9000.bin", enc)
    # 9,000 in 90 blocks of 100.
    enc = Encoder(Sequence(0x40000))
    blocks(enc, [item for i in range(9000) for item in one_byte(i)], 200)
    add("blocks_90x100.bin", enc)
    # The same after 65,553 bytes without filters, more than a first output piece of 64 KiB.
    enc = Encoder(Sequence(0x40000))
    blocks(enc, [("lit", 0x78)] + [("match", 4097, 1)] * 16 + [item for i in range(9000) for item in one_byte(i)],
           200)
    add("late_9000.bin", enc)
    return archive(members)


def main():
    directory = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
    outputs = {
        "v70.rar": build_v70(),
        "window5.rar": build_window5(),
        "filters5.rar": build_filters5(),
        "solid5.rar": build_solid5(),
        "failed5.rar": build_failed5()[0],
        "damaged5.rar": build_damaged5(),
        "limits5.rar": build_limits5(),
        "bigger5.rar": build_bigger5(),
        "refused5.rar": build_refused5(),
        "pending5.rar": build_pending5(),
    }
    for name, data in outputs.items():
        with open(os.path.join(directory, name), "wb") as f:
            f.write(data)
        print(f"{name}: {len(data)} bytes")


if __name__ == "__main__":
    main()
