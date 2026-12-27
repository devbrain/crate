#!/usr/bin/env python3
"""Regenerate the StuffIt method 14 archives in this directory: python3 -I make_method14.py

Classic StuffIt archives ('SIT!') whose forks use method 14, the Installer coder: a 16-bit
block count, then blocks of a packed-size field, an output size, a literal/length table
(308 symbols), a distance table (75 symbols) and Huffman-coded literals and matches. A
table is a header byte (zero flag, value width 2-5, length offset 1-8, meta form) and
code lengths given as width-bit values, or as symbols of a meta table that is itself a
table of this kind. Codes go to the symbols in the order the Sedgewick-Wayne quicksort
leaves them sorted by length. Fields are read low bit first, codes high bit first; each
table and each block ends at a byte boundary. Distances reach 2^20 - 1.

m14_valid.sit (lsar -t passes every member; unar extracts each as written here):
  text.txt      word text, greedy LZ77, default tables; its resource fork is method 14
                too: other text in two blocks
  blocks.txt    word text in 8 blocks (one of a single byte) with matches into earlier
                blocks, tables per block: header bit 7 set, direct without repeats, meta
                form, a block of N = 0, single-code tables, meta of meta, every symbol
                coded with the zero flag off, a repeat that runs past the end of its
                table; a packed-size field of 0xDEADBEEF and padding bits of 1 at the end
                of a block, which no reader interprets
  lengths.bin   matches before the first byte (zeros), then every length symbol 256-307
                at both ends of its range, overlapping copies, the longest match 16387
  distances.bin varied text built by random copies until it exceeds 262144 bytes, then
                every distance symbol 0-66 at both ends of its range and 262144
  tables.bin    a block for each table header (zero flag, width, offset) in direct form
                where a table of 308 or 75 symbols fits it and as a meta table otherwise;
                meta tables nested 3 and 300 levels; 32-bit codes; equal lengths whose
                code order only the quicksort gives, for both main tables
m14_far.sit:
  near.bin      1.2 MB through the window: random copies up to 262144 back; lsar -t
                passes it
  far.bin       every distance symbol 67-74 at both ends of its range, up to 1048575. The
                Unarchiver keeps 256 KiB and reads those distances modulo 2^18, so unar
                reports a checksum error; what it extracts is the output of a 2^18-byte
                ring, which this script also computes and which unar -o - was checked to
                give
m14_three.sit (lsar -t passes every member; unar extracts each as written here):
  one.txt       short word text in a single block
  two.txt       word text in 2 blocks, matches reaching into the first
  three.txt     word text in 3 blocks, matches reaching into earlier ones
m14_v5.sit (a StuffIt 5 archive; lsar -t passes every member; unar extracts each as
written here):
  notes.txt     word text in 4 blocks, matches reaching into earlier ones, the second
                block's tables in meta form
  mixed.bin     random literals and copies in 3 blocks, the last with the zero flag off
m14_errors.sit (each member fails; the header CRC is that of the intended content):
  cut.bin           the stream cut in the middle of its symbols
  repeat_first.bin  a table that starts with a repeat
  long_code.bin     a code length of 33, not used
  oversubscribed.bin  three codes of length 1
  no_code.bin       a bit pattern that is no code of an incomplete table
  empty_table.bin   a match whose distance table has no codes (unar hangs on it)
  block_end.bin     a match longer than its block still owes, in the first block
  fork_end.bin      a match past the fork's declared size
  short.bin         the last block ends before the declared size
"""
import hashlib
import os
import random
import struct

HERE = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------------------- bits


class Bits:
    """Fields low bit first, codes high bit first, bytes filled from bit 0."""

    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.n = 0

    def bit(self, b):
        self.acc |= (b & 1) << self.n
        self.n += 1
        if self.n == 8:
            self.out.append(self.acc)
            self.acc = 0
            self.n = 0

    def field(self, value, width):
        assert 0 <= value < 1 << width or width == 0, (value, width)
        for i in range(width):
            self.bit(value >> i)

    def code(self, code):
        value, length = code
        for i in range(length - 1, -1, -1):
            self.bit(value >> i)

    def align(self, pad=None):
        k = (8 - self.n) % 8
        for i in range(k):
            self.bit(pad[i % len(pad)] if pad else 0)

    def data(self):
        assert self.n == 0
        return bytes(self.out)


# ------------------------------------------------------------------- code order


def code_order(lengths):
    """Sedgewick and Wayne's quicksort (Algorithms, 4th ed., 2.3) as published, without
    the shuffle, of the symbol numbers by code length."""
    a = list(range(len(lengths)))

    def partition(lo, hi):
        i, j = lo, hi + 1
        v = lengths[a[lo]]
        while True:
            while True:
                i += 1
                if not lengths[a[i]] < v:
                    break
                if i == hi:
                    break
            while True:
                j -= 1
                if not v < lengths[a[j]]:
                    break
                if j == lo:
                    break
            if i >= j:
                break
            a[i], a[j] = a[j], a[i]
        a[lo], a[j] = a[j], a[lo]
        return j

    def sort(lo, hi):
        if hi <= lo:
            return
        j = partition(lo, hi)
        sort(lo, j - 1)
        sort(j + 1, hi)

    sort(0, len(a) - 1)
    return a


def assign_codes(lengths):
    """{symbol: (code, length)} along the code order; None if over-subscribed."""
    codes = {}
    code, previous = None, 0
    for s in code_order(lengths):
        length = lengths[s]
        if length == 0:
            continue
        code = 0 if code is None else (code + 1) << (length - previous)
        if code >= 1 << length:
            return None
        codes[s] = (code, length)
        previous = length
    return codes


def check_code_order():
    """The rows of the specification's code-order table."""
    rows = [
        ([2, 2, 2, 2], [3, 2, 0, 1]),
        ([1, 1], [1, 0]),
        ([3] * 8, [5, 6, 4, 7, 0, 1, 3, 2]),
        ([4] * 16, [11, 10, 12, 9, 8, 15, 13, 14, 0, 2, 3, 1, 7, 6, 4, 5]),
        ([0, 2, 1, 3, 0, 3], [4, 0, 2, 1, 5, 3]),
        ([3, 0, 2, 3, 2, 3, 0, 3, 0], [8, 6, 1, 4, 2, 7, 0, 3, 5]),
        ([2, 3, 3, 2, 3, 3, 0, 0], [7, 6, 3, 0, 1, 2, 4, 5]),
        ([0, 4, 4, 3, 0, 2, 4, 4, 0, 3, 2, 0], [8, 4, 11, 0, 5, 10, 9, 3, 1, 6, 2, 7]),
        ([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2], [6, 7, 5, 8, 9, 1, 2, 4, 3, 0, 11, 10]),
    ]
    for lengths, order in rows:
        assert code_order(lengths) == order, (lengths, code_order(lengths))
    c = assign_codes([0, 4, 4, 3, 0, 2, 4, 4, 0, 3, 2, 0])
    assert [c[s] for s in (5, 10, 9, 3, 1, 6, 2, 7)] == [
        (0, 2), (1, 2), (4, 3), (5, 3), (12, 4), (13, 4), (14, 4), (15, 4)]
    two = [0] * 308
    two[65] = two[66] = 1
    assert [s for s in code_order(two) if two[s]] == [66, 65]
    four = [0] * 308
    for s in range(65, 69):
        four[s] = 2
    assert [s for s in code_order(four) if four[s]] == [68, 67, 65, 66]
    assert code_order(LONG_ROW) == [
        43, 42, 44, 41, 40, 51, 46, 50, 52, 34, 35, 33, 39, 38, 36, 37, 32, 67, 70, 65, 64, 74,
        71, 73, 53, 55, 57, 54, 63, 61, 58, 59, 0, 13, 14, 11, 19, 17, 20, 2, 3, 8, 6, 5, 31,
        25, 27, 29, 23, 28, 26, 21, 30, 7, 66, 62, 1, 72, 68, 69, 4, 45, 18, 49, 22, 16, 47, 48,
        9, 10, 12, 60, 15, 24, 56]


# 75 distance lengths: 53 of 6 bits and 22 of 7, a complete code.
LONG_ROW = [6, 7, 6, 6, 7, 6, 6, 7, 6, 7, 7, 6, 7, 6, 6, 7, 7, 6, 7, 6, 6, 6, 7, 6, 7, 6, 6, 6,
            6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 7, 6, 7, 7, 7, 6, 6, 6, 6, 6, 6,
            7, 6, 6, 6, 7, 6, 7, 6, 6, 6, 7, 6, 7, 7, 6, 6, 7, 6, 6]

# --------------------------------------------------------------- symbol tables


def make_ranges(count, first, extra_of):
    table, base = [], first
    for i in range(count):
        extra = extra_of(i)
        table.append((base, extra))
        base += 1 << extra
    return table


LENGTHS = make_ranges(52, 4, lambda i: 0 if i < 8 else i // 4 - 1)       # symbols 256-307
DISTANCES = make_ranges(75, 1, lambda i: 0 if i < 3 else (i - 3) // 4)   # symbols 0-74
assert LENGTHS[-1][0] + (1 << LENGTHS[-1][1]) - 1 == 16387
assert DISTANCES[-1][0] + (1 << DISTANCES[-1][1]) - 1 == (1 << 20) - 1


def find_range(table, value):
    for s, (base, extra) in enumerate(table):
        if base <= value < base + (1 << extra):
            return s, value - base
    raise ValueError(value)


# --------------------------------------------------------------- code lengths


def huffman_lengths(freqs, limit):
    """Length-limited Huffman lengths (package-merge) for the symbols with a count."""
    syms = sorted(s for s, f in freqs.items() if f > 0)
    if not syms:
        return {}
    if len(syms) == 1:
        return {syms[0]: 1}
    assert len(syms) <= 1 << limit
    leaves = [(freqs[s], (s,)) for s in syms]
    leaves.sort(key=lambda t: (t[0], t[1]))
    current = list(leaves)
    for _ in range(limit - 1):
        packages = [(current[i][0] + current[i + 1][0], current[i][1] + current[i + 1][1])
                    for i in range(0, len(current) - 1, 2)]
        current = sorted(leaves + packages, key=lambda t: t[0])
    lengths = dict.fromkeys(syms, 0)
    for _, members in current[:2 * len(syms) - 2]:
        for s in members:
            lengths[s] += 1
    return lengths


class Form:
    """How a table is written. None picks a value; meta is the Form of the meta table."""

    def __init__(self, zero=None, width=None, offset=None, meta=None, bit7=0, repeats=True,
                 pad=None, overrun=0, every=False, lengths=None, limit=15, equal=False,
                 complete=False):
        self.zero, self.width, self.offset, self.meta = zero, width, offset, meta
        self.bit7, self.repeats, self.pad, self.overrun = bit7, repeats, pad, overrun
        self.every, self.lengths, self.limit, self.equal = every, lengths, limit, equal
        self.complete = complete


def length_range(zero, width, offset):
    """The lengths a header can give, besides 0 with the zero flag."""
    return offset, offset + (1 << width) - 2 - zero


def choose_lengths(alphabet, freqs, form):
    """Code lengths for the alphabet that fit the form's header, from symbol counts."""
    if form.lengths is not None:
        return list(form.lengths)
    every = form.every or form.zero == 0
    counts = {s: freqs.get(s, 0) + (1 if every else 0) for s in range(alphabet)}
    hi = 32
    if form.width is not None and form.offset is not None and form.zero is not None:
        lo, hi = length_range(form.zero, form.width, form.offset)
    elif form.offset is not None:
        lo = form.offset
    else:
        lo = 1
    limit = min(form.limit, hi)
    used = [s for s in counts if counts[s] > 0]
    lengths = [0] * alphabet
    if form.equal:
        # One length for 2^n symbols, the used ones first: a complete code that a header
        # of any width can give.
        n = max(lo, 1, (len(used) - 1).bit_length())
        coded = used + [s for s in range(alphabet) if s not in used]
        for s in coded[:1 << n]:
            lengths[s] = n
        return lengths
    if form.complete:
        return complete_lengths(alphabet, counts, lo, min(hi, 32), every)
    while len(used) > 1 << limit:
        limit += 1
    for s, n in huffman_lengths(counts, limit).items():
        lengths[s] = max(n, lo)
    assert assign_codes(lengths) is not None
    return lengths


def complete_lengths(alphabet, counts, lo, hi, every):
    """A complete code of lengths lo..hi: every symbol coded, or the used ones and as many
    others as a complete code with no length below lo needs; the most used get the
    shortest codes."""
    used = sorted((s for s in counts if counts[s] > 0), key=lambda s: (-counts[s], s))
    n = alphabet if every else max(len(used), 1 << lo)
    assert (1 << lo) <= n <= min(alphabet, 1 << hi), (alphabet, lo, hi, n)
    depths = [lo] * (1 << lo)
    while len(depths) < n:
        d = depths.pop(0)
        depths += [d + 1, d + 1]
    depths.sort()
    coded = used + [s for s in range(alphabet) if counts.get(s, 0) == 0]
    lengths = [0] * alphabet
    for s, d in zip(coded, depths):
        lengths[s] = d
    return lengths


def pick_header(lengths, form):
    """(zero, width, offset) for the lengths: the form's, or the smallest that fits."""
    nonzero = [n for n in lengths if n]
    zero = form.zero if form.zero is not None else int(len(nonzero) < len(lengths))
    offset = form.offset if form.offset is not None else min(min(nonzero, default=1), 8)
    if form.width is not None:
        width = form.width
    else:
        top = max(nonzero, default=offset)
        width = next(w for w in range(2, 6) if length_range(zero, w, offset)[1] >= top)
    lo, hi = length_range(zero, width, offset)
    assert all(lo <= n <= hi for n in nonzero), (zero, width, offset, nonzero)
    assert zero or len(nonzero) == len(lengths)
    return zero, width, offset


def length_values(lengths, zero, width, offset, repeats, overrun):
    """The table's values: lengths, zeros and repeats of the length before."""
    repeat = (1 << width) - 1
    values, i = [], 0

    def single(n):
        return repeat - 1 if n == 0 else n - offset

    while i < len(lengths):
        n = lengths[i]
        values.append(single(n))
        i += 1
        if not repeats:
            continue
        run = 0
        while i + run < len(lengths) and lengths[i + run] == n:
            run += 1
        last = overrun and i + run == len(lengths)
        while run >= 3:
            cap = repeat + 3 - (overrun if last else 0)
            k = min(run, cap)
            if last and cap < run < cap + 3:
                k = run - 3  # leaves a last repeat that can run past the end
            values += [repeat, k - 3]
            i += k
            run -= k
    if overrun:
        # A last repeat that runs past the end of the table.
        assert repeats and values[-2] == repeat and values[-1] + overrun <= repeat, values[-4:]
        values[-1] += overrun
    return values


def write_table(bits, lengths, form):
    """Header byte, meta table if any, values, align."""
    zero, width, offset = pick_header(lengths, form)
    meta = form.meta is not None
    bits.field(zero | (width - 2) << 1 | (offset - 1) << 3 | meta << 6 | form.bit7 << 7, 8)
    values = length_values(lengths, zero, width, offset, form.repeats, form.overrun)
    if meta:
        freqs = {}
        for v in values:
            freqs[v] = freqs.get(v, 0) + 1
        meta_lengths = choose_lengths(1 << width, freqs, form.meta)
        write_table(bits, meta_lengths, form.meta)
        codes = assign_codes(meta_lengths)
        for v in values:
            bits.code(codes[v])
    else:
        for v in values:
            bits.field(v, width)
    bits.align(form.pad)


def nested(depth):
    """A main table whose meta tables nest `depth` levels: the first codes the main
    table's values with equal lengths and has width 2, so the levels below it code 4
    values each, every one of them coded."""
    form = Form(zero=0, width=2, offset=2, every=True, repeats=False, complete=True)
    for _ in range(depth - 2):
        form = Form(zero=0, width=2, offset=1, every=True, meta=form, repeats=False)
    first = Form(zero=1, width=2, equal=True, meta=form if depth > 1 else None)
    return Form(meta=first)


# --------------------------------------------------------------------- blocks


class Block:
    def __init__(self, tokens, lit=None, dist=None, size=None, packed=None, pad=None):
        self.tokens = tokens
        self.lit = lit or Form()
        self.dist = dist or Form()
        self.size, self.packed, self.pad = size, packed, pad


def produced(tokens):
    return sum(1 if t[0] == 'lit' else t[1] for t in tokens)


def write_block(bits, block):
    lit_freqs, dist_freqs, symbols = {}, {}, []
    for t in block.tokens:
        if t[0] == 'lit':
            symbols.append((t[1], None))
            lit_freqs[t[1]] = lit_freqs.get(t[1], 0) + 1
        else:
            ls, lx = find_range(LENGTHS, t[1])
            ds, dx = find_range(DISTANCES, t[2])
            symbols.append((256 + ls, (lx, ds, dx)))
            lit_freqs[256 + ls] = lit_freqs.get(256 + ls, 0) + 1
            dist_freqs[ds] = dist_freqs.get(ds, 0) + 1
    lit_lengths = choose_lengths(308, lit_freqs, block.lit)
    dist_lengths = choose_lengths(75, dist_freqs, block.dist)
    start = len(bits.out)
    bits.field(0, 32)  # patched below
    bits.field(produced(block.tokens) if block.size is None else block.size, 32)
    write_table(bits, lit_lengths, block.lit)
    write_table(bits, dist_lengths, block.dist)
    lit_codes, dist_codes = assign_codes(lit_lengths), assign_codes(dist_lengths)
    for symbol, match in symbols:
        bits.code(lit_codes[symbol])
        if match:
            lx, ds, dx = match
            bits.field(lx, LENGTHS[symbol - 256][1])
            bits.code(dist_codes[ds])
            bits.field(dx, DISTANCES[ds][1])
    bits.align(block.pad)
    # Presumably the block's packed size; The Unarchiver ignores it.
    packed = len(bits.out) - start if block.packed is None else block.packed
    bits.out[start:start + 4] = struct.pack('<I', packed)


def stream(blocks, count=None):
    bits = Bits()
    bits.field(len(blocks) if count is None else count, 16)
    for b in blocks:
        write_block(bits, b)
    return bits.data()


def expand(tokens, ring=None):
    """The output of the tokens; with ring, what a reader with a ring of that many
    bytes gives, which reads (position - distance) modulo its size."""
    out = bytearray()
    window = bytearray(ring) if ring else None
    for t in tokens:
        if t[0] == 'lit':
            if ring:
                window[len(out) % ring] = t[1]
            out.append(t[1])
            continue
        n, d = t[1], t[2]
        pos = len(out)
        if not ring and d <= pos and d >= n:
            out += out[pos - d:pos - d + n]
            continue
        for _ in range(n):
            pos = len(out)
            if ring:
                v = window[(pos - d) % ring]
                window[pos % ring] = v
            else:
                v = out[pos - d] if pos >= d else 0
            out.append(v)
    return bytes(out)


# ---------------------------------------------------------------------- data

WORDS = [b"stuffit", b"installer", b"block", b"window", b"literal", b"match", b"distance",
         b"table", b"meta", b"code", b"length", b"fork"]


def text(size, seed):
    x, out = seed, bytearray()
    while len(out) < size:
        x = (x * 1103515245 + 12345) % 2 ** 31
        out += WORDS[(x >> 16) % len(WORDS)]
        if (x >> 4) % 16 == 0:
            out.append((x >> 8) & 0xFF)
        out.append(10 if (x >> 12) % 8 == 0 else 32)
    return bytes(out[:size])


def lz77(data, start=0, history=b"", max_distance=262144):
    """Greedy matches (4 to 16387 bytes) over data, which follows history."""
    whole = history + data
    heads, tokens = {}, []
    i = len(history)
    for p in range(max(0, len(history) - max_distance), len(history) - 3):
        heads.setdefault(whole[p:p + 4], []).append(p)
    while i < len(whole):
        best, best_d = 0, 0
        key = whole[i:i + 4]
        if len(key) == 4:
            for p in reversed(heads.get(key, [])[-48:]):
                d = i - p
                if d > max_distance:
                    break
                n = 0
                while i + n < len(whole) and n < 16387 and whole[p + n] == whole[i + n]:
                    n += 1
                if n > best:
                    best, best_d = n, d
        if best >= 4:
            tokens.append(('match', best, best_d))
            step = best
        else:
            tokens.append(('lit', whole[i]))
            step = 1
        for p in range(i, min(i + step, len(whole) - 3)):
            heads.setdefault(whole[p:p + 4], []).append(p)
        i += step
    return tokens


def remix(size, rng, longest=3000, max_distance=262144, start=b""):
    """Random literals and random copies of earlier output until it exceeds size."""
    tokens = [('lit', b) for b in start]
    total = len(start)
    while total <= size:
        if total < 64 or rng.random() < 0.15:
            tokens.append(('lit', rng.randrange(256)))
            total += 1
            continue
        n = rng.randint(4, longest)
        d = rng.randint(1, min(total, max_distance))
        tokens.append(('match', n, d))
        total += n
    return tokens


def split_tokens(tokens, sizes):
    """Tokens in blocks that end after the given output sizes (at token boundaries)."""
    blocks, current, made, ends = [], [], 0, list(sizes)
    for t in tokens:
        current.append(t)
        made += 1 if t[0] == 'lit' else t[1]
        if ends and made >= ends[0]:
            blocks.append(current)
            current = []
            ends.pop(0)
    blocks.append(current)
    return blocks


# -------------------------------------------------------------------- members


def member_text():
    data = text(6000, 11)
    rsrc = text(1500, 12)
    rsrc_tokens = lz77(rsrc)
    half = len(rsrc_tokens) // 2
    return dict(data=(stream([Block(lz77(data))]), data),
                rsrc=(stream([Block(rsrc_tokens[:half]), Block(rsrc_tokens[half:])]), rsrc))


def member_blocks():
    data = text(24000, 21)
    tokens = lz77(data)
    parts = split_tokens(tokens, [4000, 4001, 9000, 14000, 19000])
    assert len(parts) == 6
    # Distance codes for every symbol, so the zero flag can be off in that block.
    every = Form(zero=0, repeats=False)
    blocks = [
        Block(parts[0], lit=Form(bit7=1), dist=Form(bit7=1, meta=Form(bit7=1))),
        Block(parts[1], lit=Form(width=5, repeats=False), dist=Form(width=4, repeats=False)),
        Block(parts[2], lit=Form(meta=Form()), dist=Form(meta=Form()), packed=0xDEADBEEF),
        Block([], lit=Form(), dist=Form()),
        Block(parts[3], lit=Form(meta=Form(meta=Form())), dist=Form(meta=Form(zero=0)),
              pad=[1, 0]),
        Block(parts[4], lit=every, dist=every),
        Block(parts[5], lit=Form(zero=1, width=4, offset=1, overrun=2),
              dist=Form(zero=1, width=3, offset=4)),
    ]
    # One block whose tables have a single code each: a run of 'A' and a match at 1.
    blocks.insert(4, Block([('lit', 65)] * 3 + [('match', 30, 1)]))
    tokens_all = [t for b in blocks for t in b.tokens]
    content = expand(tokens_all)
    return dict(data=(stream(blocks), content))


def member_split(size, seed, count):
    """Word text in count blocks of about equal output, matches across them."""
    data = text(size, seed)
    tokens = lz77(data)
    parts = split_tokens(tokens, [size * k // count for k in range(1, count)])
    assert len(parts) == count and all(parts)
    assert expand([t for part in parts for t in part]) == data
    return dict(data=(stream([Block(part) for part in parts]), data))


def member_v5_notes():
    data = text(5000, 51)
    parts = split_tokens(lz77(data), [1250, 2500, 3750])
    assert len(parts) == 4
    blocks = [Block(parts[0]), Block(parts[1], lit=Form(meta=Form()), dist=Form(meta=Form())),
              Block(parts[2]), Block(parts[3])]
    assert expand([t for b in blocks for t in b.tokens]) == data
    return dict(data=(stream(blocks), data))


def member_v5_mixed():
    tokens = remix(20000, random.Random(52), longest=600)
    parts = split_tokens(tokens, [7000, 14000])
    assert len(parts) == 3
    every = Form(zero=0, repeats=False)
    blocks = [Block(parts[0]), Block(parts[1]), Block(parts[2], lit=every, dist=every)]
    return dict(data=(stream(blocks), expand(tokens)))


def member_lengths():
    tokens = [('match', 50, 100), ('lit', ord('A')), ('match', 20, 10), ('lit', ord('B'))]
    tokens += [('lit', c) for c in b"0123456789abcdefghij"]
    i = 0
    for s, (base, extra) in enumerate(LENGTHS):
        for n in (base, base + (1 << extra) - 1):
            tokens.append(('match', n, 1 + i % 20))
            tokens.append(('lit', ord('A') + i % 26))
            i += 1
    tokens += [('match', 16387, 1), ('lit', 1), ('lit', 2), ('match', 999, 2), ('lit', 7),
               ('match', 5000, 3), ('lit', 9)]
    return dict(data=(stream([Block(tokens)]), expand(tokens)))


def member_distances():
    rng = random.Random(31)
    tokens = remix(266240, rng)
    i = 0
    for s, (base, extra) in enumerate(DISTANCES):
        top = base + (1 << extra) - 1
        for d in (base, min(top, 262144)):
            if d > 262144:
                continue
            tokens.append(('match', 4 + i % 9, d))
            tokens.append(('lit', rng.randrange(256)))
            i += 1
        if base >= 262144:
            break
    return dict(data=(stream([Block(tokens)]), expand(tokens)))


def header_sweep_blocks():
    rng = random.Random(41)
    blocks = []
    for meta in (False, True):
        for zero in (0, 1):
            for width in range(2, 6):
                for offset in range(1, 9):
                    tokens = []
                    for _ in range(12):
                        if rng.random() < 0.6:
                            tokens.append(('lit', ord('a') + rng.randrange(6)))
                        else:
                            ls = rng.choice((256, 263, 290))
                            ds = rng.choice((0, 5, 30))
                            n = LENGTHS[ls - 256][0] + rng.randrange(1 << LENGTHS[ls - 256][1])
                            d = DISTANCES[ds][0] + rng.randrange(1 << DISTANCES[ds][1])
                            tokens.append(('match', n, d))
                    blocks.append(Block(tokens, *sweep_forms(zero, width, offset, meta)))
    return blocks


def fits(alphabet, need, zero, width, offset):
    """Whether a table of the alphabet can take the header with a complete code: every
    symbol coded without the zero flag; with it, the `need` symbols used and others."""
    lo, hi = length_range(zero, width, offset)
    hi = min(32, hi)
    if not zero:
        return (1 << lo) <= alphabet <= (1 << hi)
    return (1 << lo) <= alphabet and need <= (1 << hi)


def sweep_forms(zero, width, offset, meta):
    """Forms that put header (zero, width, offset) on both main tables in direct form,
    then on a meta table (of 2^w symbols for the largest w it fits), or on a main table
    in meta form when no meta table fits it. Codes are complete: The Unarchiver
    misreads some incomplete codes with long lengths."""
    here = Form(zero=zero, width=width, offset=offset, every=not zero, complete=True)
    forms = []
    for alphabet, need in ((308, 9), (75, 3)):
        direct = fits(alphabet, need, zero, width, offset)
        if not meta:
            forms.append(here if direct else Form())
            continue
        ws = [w for w in (5, 4, 3, 2) if fits(1 << w, 1 << w, zero, width, offset)]
        if ws and (alphabet == 75 or not direct):
            forms.append(Form(width=ws[0], equal=True, meta=here))
        elif direct:
            forms.append(Form(zero=zero, width=width, offset=offset, every=not zero,
                              complete=True, meta=Form()))
        else:
            forms.append(Form())
    return forms


def member_tables():
    blocks = header_sweep_blocks()
    data = text(3000, 51)
    tokens = lz77(data)
    third = len(tokens) // 3
    blocks.append(Block(tokens[:third], lit=nested(3), dist=nested(3)))
    blocks.append(Block(tokens[third:2 * third], lit=nested(300)))
    # 32-bit codes: lengths 4 (x15), 5..31, 32, 32 for symbols 0-43; complete.
    long_lengths = [4] * 15 + list(range(5, 32)) + [32, 32] + [0] * (308 - 44)
    assert assign_codes(long_lengths) is not None
    blocks.append(Block([('lit', s) for s in (0, 42, 1, 43, 41, 2, 42, 43)],
                        lit=Form(lengths=long_lengths, zero=1, width=5, offset=4)))
    # Equal lengths: 'A'-'D' and the long distance row, every distance code used.
    equal = [0] * 308
    for s in b"ABCDE":
        equal[s] = 3
    for s in (256, 257):
        equal[s] = 3
    rng = random.Random(52)
    order_tokens = [('lit', c) for c in b"ABCDDCBAABCDEEAB"]
    for ds in rng.sample(range(75), 75):
        base, extra = DISTANCES[ds]
        # Past 262144 the top of the range, which reads zeros here as in The Unarchiver.
        d = base + (1 << extra) - 1 if ds >= 67 else base + rng.randrange(1 << extra)
        order_tokens.append(('match', 4 + rng.randrange(2), d))
        order_tokens.append(('lit', ord('A') + rng.randrange(4)))
    # First, so that those distances past 262144 reach before the first byte.
    blocks.insert(0, Block(order_tokens, lit=Form(lengths=equal), dist=Form(lengths=LONG_ROW)))
    blocks.append(Block(tokens[2 * third:], lit=Form(meta=Form(zero=1)),
                        dist=Form(meta=Form(zero=0, repeats=False))))
    content = expand([t for b in blocks for t in b.tokens])
    return dict(data=(stream(blocks), content))


def member_near():
    rng = random.Random(61)
    tokens = remix(1200000, rng, longest=16387)
    blocks = [Block(p) for p in split_tokens(tokens, [400000, 800000])]
    return dict(data=(stream(blocks), expand(tokens)))


def far_tokens():
    rng = random.Random(71)
    tokens = remix(1056768, rng, longest=16387, max_distance=1 << 20)
    i = 0
    for ds in range(67, 75):
        base, extra = DISTANCES[ds]
        for d in (base, base + (1 << extra) - 1):
            tokens.append(('match', 4 + i % 9, d))
            tokens.append(('lit', rng.randrange(256)))
            i += 1
    return tokens


def member_far():
    tokens = far_tokens()
    return dict(data=(stream([Block(tokens)]), expand(tokens)))


# ---------------------------------------------------------------------- errors


def error_members():
    words = text(300, 81)
    tokens = lz77(words)
    good = stream([Block(tokens)])
    members = [("cut.bin", good[:len(good) // 2], words)]

    bits = Bits()
    bits.field(1, 16)
    bits.field(0, 32)
    bits.field(16, 32)
    # Literal table: width 2, offset 1, zero flag; a repeat comes first.
    bits.field(0b00000001, 8)
    for v in [3, 0] + [2] * 62 + [0, 0] + [2] * 241:
        bits.field(v, 2)
    bits.align()
    write_table(bits, [0] * 75, Form())
    members.append(("repeat_first.bin", bits.data(), b"ABBA" * 4))

    # Length 33 on a symbol that is never used.
    lengths = [4] * 15 + list(range(5, 33)) + [33, 33] + [0] * (308 - 45)
    data = [0, 1, 2, 3, 2, 1]
    members.append(("long_code.bin", raw_block([('lit', s) for s in data],
                                               Form(lengths=lengths, zero=1, width=5, offset=4)),
                    bytes(data)))

    over = [0] * 308
    over[65] = over[66] = over[67] = 1
    members.append(("oversubscribed.bin", raw_block([('lit', 66)] * 5, Form(lengths=over)), b"BBBBB"))

    # Codes A=0, B=10; the bits 1 1 start no code.
    incomplete = [0] * 308
    incomplete[65], incomplete[66] = 1, 2
    members.append(("no_code.bin", raw_block([('lit', 65), ('lit', 66)], Form(lengths=incomplete),
                                             size=4, tail=[(1, 1), (1, 1), (0, 1)]), b"ABAB"))

    # A match whose distance table has no codes.
    lit = [0] * 308
    lit[65] = lit[256] = 1
    bits = Bits()
    bits.field(1, 16)
    bits.field(0, 32)
    bits.field(6, 32)
    write_table(bits, lit, Form())
    write_table(bits, [0] * 75, Form())
    codes = assign_codes(lit)
    bits.code(codes[65])
    bits.code(codes[256])
    bits.field(0b0101101001011010, 16)
    bits.align()
    members.append(("empty_table.bin", bits.data(), b"A" + b"\0" * 4 + b"A"))

    first, second = text(200, 82) + b"F", text(200, 83) + b"G"
    t1 = lz77(first) + [('match', 9, 3)]
    t2 = lz77(second) + [('match', 9, 3)]
    content = expand(t1 + t2)
    members.append(("block_end.bin", stream([Block(t1, size=produced(t1) - 2), Block(t2)]), content))
    members.append(("fork_end.bin", stream([Block(t1), Block(t2)]), content[:-2]))
    members.append(("short.bin", stream([Block(t1), Block(t2)]), content + b"\0" * 10))
    return members


def raw_block(tokens, lit, size=None, tail=()):
    """One block with the given literal table form and an empty distance table, then
    extra (value, width) bit fields after the symbols."""
    bits = Bits()
    bits.field(1, 16)
    bits.field(0, 32)
    bits.field(produced(tokens) if size is None else size, 32)
    lit_freqs = {}
    for t in tokens:
        lit_freqs[t[1]] = lit_freqs.get(t[1], 0) + 1
    lengths = choose_lengths(308, lit_freqs, lit)
    write_table(bits, lengths, lit)
    write_table(bits, [0] * 75, Form())
    codes = assign_codes(lengths) or naive_codes(lengths)
    for t in tokens:
        bits.code(codes[t[1]])
    for value, width in tail:
        bits.field(value, width)
    bits.align()
    return bits.data()


def naive_codes(lengths):
    """Codes along the code order even when they clash, as an encoder that does not check
    them would write."""
    codes, code, previous = {}, None, 0
    for s in code_order(lengths):
        n = lengths[s]
        if n == 0:
            continue
        code = 0 if code is None else (code + 1) << (n - previous)
        codes[s] = (code & ((1 << n) - 1), n)
        previous = n
    return codes


# --------------------------------------------------------------------- archive


def crc16(data):
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


STAMP = 0xE58D0E66


def member_header(name, rsrc, data):
    """rsrc and data: (method, packed bytes, content) or None for an empty fork."""
    def fork(f):
        return (0, b"", b"") if f is None else f
    rm, rp, rc = fork(rsrc)
    dm, dp, dc = fork(data)
    h = bytearray(112)
    h[0], h[1] = rm, dm
    h[2] = len(name)
    h[3:3 + len(name)] = name
    h[66:74] = b"TEXTttxt"
    struct.pack_into(">IIIIIIHH", h, 76, STAMP, STAMP, len(rc), len(dc), len(rp), len(dp),
                     crc16(rc), crc16(dc))
    struct.pack_into(">H", h, 110, crc16(h[:110]))
    return bytes(h) + rp + dp


def archive(members):
    body = b"".join(members)
    head = b"SIT!" + struct.pack(">HI", len(members), 22 + len(body)) + b"rLau" + bytes([1]) + bytes(7)
    return head + body


V5_TEXT = b"StuffIt (c)1997-2002 Aladdin Systems, Inc., http://www.aladdinsys.com/StuffIt/\r\n\x1a"


def v5_archive(files):
    """A StuffIt 5 archive of files at its root, data forks only: (name, method, packed,
    content). The archive header (100 bytes) holds the version 5 at 82, flags 0x10 at 83,
    the archive size at 84, the root entry count at 92, the first entry at 94 and its
    CRC-16 at 98, over the bytes before the first entry with that field zero. Each entry
    is a 48-byte header and the name (magic, version 1, header size, flags, times, the
    previous and next entry, the folder, name length, the header's CRC-16 at 32 over the
    header with that field zero, data size, packed size, CRC-16, method), then 2 bytes
    of fork flags and 34 of Finder information, then the data fork."""
    out = bytearray(100)
    out[:len(V5_TEXT)] = V5_TEXT
    out[82], out[83] = 5, 0x10
    entries = []
    for name, method, packed, content in files:
        at = len(out)
        h = bytearray(48) + name
        h[0:4] = b"\xa5" * 4
        h[4] = 1
        struct.pack_into(">H", h, 6, len(h))
        struct.pack_into(">II", h, 10, STAMP, STAMP)
        struct.pack_into(">IIIH", h, 18, entries[-1] if entries else 0, 0, 0, len(name))
        struct.pack_into(">IIHH", h, 34, len(content), len(packed), crc16(content), 0)
        h[46], h[47] = method, 0
        finder = bytearray(36)
        finder[4:12] = b"TEXTttxt"
        out += h + finder + packed
        if entries:
            struct.pack_into(">I", out, entries[-1] + 22, at)
        entries.append(at)
    for at in entries:
        size = struct.unpack_from(">H", out, at + 6)[0]
        struct.pack_into(">H", out, at + 32, crc16(out[at:at + size]))
    struct.pack_into(">IIHI", out, 84, len(out), 0, len(files), 100)
    struct.pack_into(">H", out, 98, crc16(out[:100]))
    return bytes(out)


def write(name, data):
    with open(os.path.join(HERE, name), "wb") as f:
        f.write(data)
    print("%-16s %6d bytes  md5 %s" % (name, len(data), hashlib.md5(data).hexdigest()))


def main():
    check_code_order()
    valid = []
    listing = []
    for name, build in ((b"text.txt", member_text), (b"blocks.txt", member_blocks),
                        (b"lengths.bin", member_lengths), (b"distances.bin", member_distances),
                        (b"tables.bin", member_tables)):
        m = build()
        packed, content = m["data"]
        rsrc = m.get("rsrc")
        valid.append(member_header(name, rsrc and (14, rsrc[0], rsrc[1]), (14, packed, content)))
        listing.append((name, packed, content, rsrc))
    write("m14_valid.sit", archive(valid))
    far = []
    for name, build in ((b"near.bin", member_near), (b"far.bin", member_far)):
        packed, content = build()["data"]
        far.append(member_header(name, None, (14, packed, content)))
        listing.append((name, packed, content, None))
    write("m14_far.sit", archive(far))
    errors = []
    for name, packed, content in error_members():
        errors.append(member_header(name.encode(), None, (14, packed, content)))
        listing.append((name.encode(), packed, content, None))
    write("m14_errors.sit", archive(errors))
    three = []
    for name, size, seed, count in ((b"one.txt", 60, 41, 1), (b"two.txt", 400, 42, 2),
                                    (b"three.txt", 1200, 43, 3)):
        packed, content = member_split(size, seed, count)["data"]
        three.append(member_header(name, None, (14, packed, content)))
        listing.append((name, packed, content, None))
    write("m14_three.sit", archive(three))
    v5 = []
    for name, build in ((b"notes.txt", member_v5_notes), (b"mixed.bin", member_v5_mixed)):
        packed, content = build()["data"]
        v5.append((name, 14, packed, content))
        listing.append((name, packed, content, None))
    write("m14_v5.sit", v5_archive(v5))
    for name, packed, content, rsrc in listing:
        print("  %-20s packed %6d  size %8d  md5 %s" % (name.decode(), len(packed), len(content),
                                                         hashlib.md5(content).hexdigest()))
        if rsrc:
            print("  %-20s packed %6d  size %8d  md5 %s" % ("  (resource fork)", len(rsrc[0]), len(rsrc[1]),
                                                             hashlib.md5(rsrc[1]).hexdigest()))
    unar_far = expand(far_tokens(), ring=1 << 18)
    print("  far.bin through a 2^18-byte ring: md5 %s" % hashlib.md5(unar_far).hexdigest())


if __name__ == "__main__":
    main()
