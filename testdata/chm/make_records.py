#!/usr/bin/env python3
"""Writes records.chm and three copies that each lack one of the section-0 records
that section 1 (the LZX-compressed section) needs:

  records.chm             ControlData, ResetTable and Content all present
  records-no-content.chm  ::DataSpace/Storage/MSCompressed/Content renamed ...Contemt
  records-no-control.chm  ::DataSpace/Storage/MSCompressed/ControlData renamed ...ControlDatb
  records-no-reset.chm    .../InstanceData/ResetTable renamed .../InstanceData/ResetTablf
  records-cs0.chm         the records of records.chm, with section 0 placed first

Each lists /packed.txt in section 1 and /stored.txt in section 0. Section 1 is one
LZX frame (window 32 KiB, one reset interval) held in one verbatim block: the text, then
zeros up to 32 KiB as matches at the repeated offset 1, since CHM readers such as
libmspack decode every frame whole. Each tree gives its symbols one length, so the
codes are complete without Huffman construction. libmspack's chmd extracts both members
of records.chm and fails /packed.txt in each copy. A renamed record keeps its length and
its place in the sorted directory. The layout is an ITSF version 3 header, header
section 0, an ITSP header and one PMGL chunk of 512 bytes, then section 0.

records-cs0.chm is laid out as 7-zip.chm is: its version 3 header gives section 0 the
offset 0, so section 0 holds the headers, and its records follow them and come before
the directory, which ends the file. libmspack takes that offset from the header (readers
that place section 0 after the directory find no records there) and extracts both members.
"""
import os
import struct

CHUNK_SIZE = 512
STORED = b'Stored in section 0 of records.chm.\n'
PACKED = b'Packed in section 1 by one LZX verbatim block.\n'
FRAME = 0x8000
MAIN_SIZE = 256 + 8 * 30  # 30 position slots for a 32 KiB window
LENGTH_SIZE = 249

CONTENT = '::DataSpace/Storage/MSCompressed/Content'
CONTROL = '::DataSpace/Storage/MSCompressed/ControlData'
RESET = ('::DataSpace/Storage/MSCompressed/Transform/'
         '{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable')


def encint(value):
    out = bytes([value & 0x7F])
    value >>= 7
    while value:
        out = bytes([0x80 | (value & 0x7F)]) + out
        value >>= 7
    return out


def entry(name, section, offset, length):
    name = name.encode()
    return encint(len(name)) + name + encint(section) + encint(offset) + encint(length)


def chunk(entries):
    # One quick-reference group: with density 2 it holds up to five entries, and the
    # first group needs no offset, so the free space ends in the entry count alone.
    assert len(entries) <= 5
    data = b''.join(entries)
    free = CHUNK_SIZE - len(data) - 0x14
    assert free >= 2
    header = b'PMGL' + struct.pack('<IIii', free, 0, -1, -1)
    return header + data + bytes(free - 2) + struct.pack('<H', len(entries))


def guid(text):
    parts = text.split('-')
    return struct.pack('<IHH', int(parts[0], 16), int(parts[1], 16), int(parts[2], 16)) + \
        bytes.fromhex(parts[3] + parts[4])


class BitWriter:
    # LZX packs bits most significant first into 16-bit little-endian words.
    def __init__(self):
        self.words = []
        self.value = 0
        self.count = 0

    def put(self, value, count):
        for i in reversed(range(count)):
            self.value = (self.value << 1) | ((value >> i) & 1)
            self.count += 1
            if self.count == 16:
                self.words.append(self.value)
                self.value = self.count = 0

    def data(self):
        words = self.words + ([self.value << (16 - self.count)] if self.count else [])
        return b''.join(struct.pack('<H', w) for w in words)


def fixed_lengths(symbols, size, fillers):
    # A complete code: 2**n symbols of length n, padded with symbols that never occur.
    symbols = set(symbols)
    bits = max(1, (len(symbols) - 1).bit_length())
    for s in fillers:
        if len(symbols) == 1 << bits:
            break
        symbols.add(s)
    assert len(symbols) == 1 << bits
    lengths = [0] * size
    for s in symbols:
        lengths[s] = bits
    return lengths


def codes(lengths):
    # Canonical codes: by length, then by symbol.
    out, code = {}, 0
    for length in range(1, 17):
        for symbol, l in enumerate(lengths):
            if l == length:
                out[symbol] = (code, length)
                code += 1
        code <<= 1
    return out


def put_lengths(bits, lengths):
    # Every length follows a zero length (the trees start empty), so a pretree symbol s
    # gives (0 - s) mod 17; 17 and 18 code runs of 4-19 and 20-51 zeros.
    steps, i = [], 0
    while i < len(lengths):
        run = 0
        while i + run < len(lengths) and lengths[i + run] == 0:
            run += 1
        if run >= 20:
            run = min(run, 51)
            steps.append((18, run - 20, 5))
        elif run >= 4:
            steps.append((17, run - 4, 4))
        else:
            run = 1
            steps.append(((-lengths[i]) % 17, 0, 0))
        i += run
    pre = codes(fixed_lengths([s for s, _, _ in steps], 20, range(20)))
    pre_lengths = [pre[s][1] if s in pre else 0 for s in range(20)]
    for length in pre_lengths:
        bits.put(length, 4)
    for symbol, extra, extra_bits in steps:
        bits.put(*pre[symbol])
        bits.put(extra, extra_bits)


def lzx_frame(text):
    # The text as literals, one zero literal, then matches at the repeated offset R0,
    # which starts at 1, copy zeros to the end of the frame: main symbol 256 + 7 says
    # slot 0 with a length from the length tree, whose symbol n means n + 9 bytes.
    matches, left = [], FRAME - len(text) - 1
    while left:
        matches.append(min(left, 257))
        left -= matches[-1]
    assert matches[-1] >= 9
    main = codes(fixed_lengths(set(text) | {0, 256 + 7}, MAIN_SIZE, range(1, 256)))
    length = codes(fixed_lengths({m - 9 for m in matches}, LENGTH_SIZE, range(LENGTH_SIZE)))
    main_lengths = [main[s][1] if s in main else 0 for s in range(MAIN_SIZE)]
    length_lengths = [length[s][1] if s in length else 0 for s in range(LENGTH_SIZE)]
    assert 0xE8 not in main  # an E8 literal would start call translation
    bits = BitWriter()
    bits.put(0, 1)          # no E8 call translation
    bits.put(1, 3)          # verbatim block
    bits.put(FRAME, 24)     # its uncompressed size
    put_lengths(bits, main_lengths[:256])
    put_lengths(bits, main_lengths[256:])
    put_lengths(bits, length_lengths)
    for byte in text + b'\0':
        bits.put(*main[byte])
    for m in matches:
        bits.put(*main[256 + 7])
        bits.put(*length[m - 9])
    return bits.data()


def control_data():
    # Version 2 counts the reset interval and the window in 32 KiB frames.
    return struct.pack('<I4sIIIII', 6, b'LZXC', 2, 1, 1, 1, 0)


def reset_table(uncompressed, compressed):
    return struct.pack('<IIIIQQQQ', 2, 1, 8, 0x28, uncompressed, compressed, 0x8000, 0)


def chm(rename=None, section0_first=False):
    stream = lzx_frame(PACKED)
    control = control_data()
    reset = reset_table(len(PACKED), len(stream))
    section0 = control + reset + STORED + stream
    at_reset = len(control)
    at_stored = at_reset + len(reset)
    at_stream = at_stored + len(STORED)
    names = {CONTENT: CONTENT, CONTROL: CONTROL, RESET: RESET}
    if rename:
        old, new = rename
        assert len(old) == len(new)
        names[old] = new
    itsf_size, hs0_size, itsp_size = 0x60, 0x18, 0x54
    directory = itsp_size + CHUNK_SIZE
    # Section 0 offsets count from where section 0 starts: after the directory, or at
    # the start of the file when it comes first.
    base = itsf_size + hs0_size if section0_first else 0
    entries = [
        entry('/packed.txt', 1, 0, len(PACKED)),
        entry('/stored.txt', 0, base + at_stored, len(STORED)),
        entry(names[CONTENT], 0, base + at_stream, len(stream)),
        entry(names[CONTROL], 0, base, len(control)),
        entry(names[RESET], 0, base + at_reset, len(reset)),
    ]
    total = itsf_size + hs0_size + directory + len(section0)
    if section0_first:
        directory_offset, content_offset = itsf_size + hs0_size + len(section0), 0
    else:
        directory_offset = itsf_size + hs0_size
        content_offset = directory_offset + directory
    itsf = b'ITSF' + struct.pack('<IIIII', 3, itsf_size, 1, 0, 0x409) + \
        guid('7C01FD10-7BAA-11D0-9E0C-00A0C922E6EC') + guid('7C01FD11-7BAA-11D0-9E0C-00A0C922E6EC') + \
        struct.pack('<QQQQQ', itsf_size, hs0_size, directory_offset, directory, content_offset)
    hs0 = struct.pack('<IIQII', 0x1FE, 0, total, 0, 0)
    itsp = b'ITSP' + struct.pack('<IIIIIIiIIiII', 1, itsp_size, 0x0A, CHUNK_SIZE, 2, 1, -1, 0, 0, -1, 1, 0x409) + \
        guid('5D02926A-212E-11D0-9DF9-00A0C922E6EC') + struct.pack('<Iiii', itsp_size, -1, -1, -1)
    assert len(itsf) == itsf_size and len(hs0) == hs0_size and len(itsp) == itsp_size
    if section0_first:
        out = itsf + hs0 + section0 + itsp + chunk(entries)
    else:
        out = itsf + hs0 + itsp + chunk(entries) + section0
    assert len(out) == total
    return out


def rename(name, new_tail):
    return name, name[:-len(new_tail)] + new_tail


FILES = {
    'records.chm': {},
    'records-no-content.chm': {'rename': rename(CONTENT, 'Contemt')},
    'records-no-control.chm': {'rename': rename(CONTROL, 'ControlDatb')},
    'records-no-reset.chm': {'rename': rename(RESET, 'ResetTablf')},
    'records-cs0.chm': {'section0_first': True},
}


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    for name, options in FILES.items():
        with open(os.path.join(here, name), 'wb') as f:
            f.write(chm(**options))


if __name__ == '__main__':
    main()
