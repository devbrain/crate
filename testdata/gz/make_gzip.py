#!/usr/bin/env python3
"""Regenerate the small gzip fixtures in this directory: python3 -I make_gzip.py

Each member holds one line of text and is written by Python's gzip module with mtime 0;
the second member also stores a file name, so its header has an optional field.

  one.gz         one member
  badcrc.gz      one member whose CRC-32 has its lowest bit flipped
  badsize.gz     one member whose ISIZE is one too large
  notrailer.gz   one member without its 8-byte trailer
  two.gz         two members, as `cat a.gz b.gz` writes
  two-zeros.gz   two.gz followed by 5 zero bytes
  two-junk.gz    two.gz followed by the 8 bytes JUNKJUNK

gunzip reports a CRC error for badcrc.gz, a length error for badsize.gz and an
unexpected end of file for notrailer.gz. It decodes both members of the two*.gz
files and warns about the trailing bytes of two-junk.gz.
"""
import gzip, io, os

FIRST = b"first member\n"
SECOND = b"second member\n"
HERE = os.path.dirname(os.path.abspath(__file__))


def member(data, name=None):
    if name is None:
        return gzip.compress(data, compresslevel=9, mtime=0)
    out = io.BytesIO()
    with gzip.GzipFile(filename=name, mode="wb", compresslevel=9, fileobj=out, mtime=0) as f:
        f.write(data)
    return out.getvalue()


def flip(data, offset, mask):
    data = bytearray(data)
    data[offset] ^= mask
    return bytes(data)


def main():
    one = member(FIRST)
    files = {
        "one.gz": one,
        "badcrc.gz": flip(one, len(one) - 8, 1),
        "badsize.gz": one[:-4] + (len(FIRST) + 1).to_bytes(4, "little"),
        "notrailer.gz": one[:-8],
        "two.gz": one + member(SECOND, "second.txt"),
    }
    files["two-zeros.gz"] = files["two.gz"] + bytes(5)
    files["two-junk.gz"] = files["two.gz"] + b"JUNKJUNK"
    for name, data in files.items():
        with open(os.path.join(HERE, name), "wb") as f:
            f.write(data)


if __name__ == "__main__":
    main()
