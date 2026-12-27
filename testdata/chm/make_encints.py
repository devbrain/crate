#!/usr/bin/env python3
"""Writes encints-widths.chm: a CHM whose directory holds ENCINTs of every width
from 1 to 10 bytes, up to 2**64 - 1, followed by 256 bytes of section 0 content.

The layout is generate.pl's (libmspack's test generator): an ITSF version 2
header whose directory length counts only the ITSP header, one PMGL chunk of
4096 bytes, then section 0. Unlike generate.pl's encints-*.chm files, every
name starts with '/', so readers that list only such names list them.

Run with --check to rebuild generate.pl's encints-*.chm files and compare them
with the ones beside this script.
"""
import os
import struct
import sys

CHUNK_SIZE = 4096
CONTENT = bytes((i * 7 + 3) & 0xFF for i in range(256))


def encint(value):
    out = bytes([value & 0x7F])
    value >>= 7
    while value:
        out = bytes([0x80 | (value & 0x7F)]) + out
        value >>= 7
    return out


def entry(name, section, offset, length):
    if isinstance(name, str):
        name = name.encode()
    fields = [f if isinstance(f, bytes) else encint(f) for f in (section, offset, length)]
    return encint(len(name)) + name + b''.join(fields)


def chunk(entries):
    data = b''.join(entries)
    header_size = 0x14
    free = CHUNK_SIZE - len(data) - header_size
    assert len(data) <= CHUNK_SIZE - 22
    header = b'PMGL' + struct.pack('<IIii', free, 0, -1, -1)
    return header + data + bytes(free - 2) + struct.pack('<H', len(entries))


def guid(text):
    parts = text.split('-')
    return struct.pack('<IHH', int(parts[0], 16), int(parts[1], 16), int(parts[2], 16)) + \
        bytes.fromhex(parts[3] + parts[4])


def chm(chunks, content=b''):
    itsf_size, hs0_size, itsp_size = 0x58, 0x18, 0x54
    total = itsf_size + hs0_size + itsp_size + CHUNK_SIZE * len(chunks)
    itsf = b'ITSF' + struct.pack('<IIIII', 2, itsf_size, 1, 0, 0x409) + \
        guid('7C01FD10-7BAA-11D0-9E0C-00A0C922E6EC') + guid('7C01FD11-7BAA-11D0-9E0C-00A0C922E6EC') + \
        struct.pack('<QQQQ', itsf_size, hs0_size, itsf_size + hs0_size, itsp_size)
    hs0 = struct.pack('<IIQII', 0x1FE, 0, total + len(content), 0, 0)
    itsp = b'ITSP' + struct.pack('<IIIIIIiIIiII', 1, itsp_size, 0x0A, CHUNK_SIZE, 2, 1, -1, 0,
                                 len(chunks) - 1, -1, 1, 0x904) + \
        guid('5D02926A-212E-11D0-9DF9-00A0C922E6EC') + struct.pack('<Iiii', itsp_size, -1, -1, -1)
    assert len(itsf) == itsf_size and len(hs0) == hs0_size and len(itsp) == itsp_size
    return itsf + hs0 + itsp + b''.join(chunks) + content


def generate_pl_encints(max_good, offsets, lengths):
    values = [127, 128, 16383, 16384, 2097151, 2097152, 268435455, 268435456,
              2147483647, 2147483648, 34359738367, 34359738368, 4398046511103, 4398046511104,
              562949953421311, 562949953421312, 72057594037927935, 72057594037927936,
              9223372036854775807, 9223372036854775808,
              147573952589676412927, 147573952589676412928,
              1180591620717411303423, 1180591620717411303424,
              151115727451828646838271, 151115727451828646838272,
              19342813113834066795298815, 19342813113834066795298816]
    entries = []
    for i, value in enumerate(values):
        name = '%s%02d' % ('good' if value <= max_good else 'bad', i)
        entries.append(entry(name, 0, value if offsets else 1, value if lengths else 1))
    return chm([chunk(entries)])


def widths():
    """(name, section, offset, length) rows; ENCINTs of 1 to 10 bytes, 10 bytes last."""
    rows = []
    for width in range(1, 11):
        low = 1 << (7 * (width - 1)) if width > 1 else 0
        high = min((1 << (7 * width)) - 1, (1 << 64) - 1)
        rows.append(('/offset-%02d-low' % width, 0, low, 1))
        rows.append(('/offset-%02d-high' % width, 0, high, 1))
        rows.append(('/length-%02d-low' % width, 0, 0, max(low, 1)))
        rows.append(('/length-%02d-high' % width, 0, 0, high))
        if width == 1:
            # A name of 130 bytes has a 2-byte length; leading zero groups are allowed.
            rows.append(('/' + 'n' * 129, 0, 2, 3))
            rows.append(('/padded', b'\x80\x00', b'\x80\x80\x05', b'\x80\x03'))
    return rows


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    if sys.argv[1:] == ['--check']:
        ok = True
        for bits, max_good in ((32, 2147483647), (64, 9223372036854775807)):
            for kind, offsets, lengths in (('offsets', 1, 0), ('lengths', 0, 1), ('both', 1, 1)):
                name = 'encints-%dbit-%s.chm' % (bits, kind)
                with open(os.path.join(here, name), 'rb') as f:
                    same = f.read() == generate_pl_encints(max_good, offsets, lengths)
                print(name, 'same' if same else 'DIFFERENT')
                ok &= same
        sys.exit(0 if ok else 1)
    rows = widths()
    data = chm([chunk([entry(*row) for row in rows])], CONTENT)
    with open(os.path.join(here, 'encints-widths.chm'), 'wb') as f:
        f.write(data)


if __name__ == '__main__':
    main()
