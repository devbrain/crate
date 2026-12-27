#!/usr/bin/env python3
"""Regenerate the small xz fixtures in this directory: python3 -I make_xz.py

Each stream holds one line of text and is written by Python's lzma module with a
CRC64 check.

  two.xz         two streams, as `cat a.xz b.xz` writes
  two-zeros.xz   two.xz followed by 8 zero bytes of stream padding
  two-junk.xz    two.xz followed by the 8 bytes JUNKJUNK
  one.lzma       "first member\n" in an .lzma (LZMA-Alone) file of unknown size,
                 which ends with an end marker

xz decodes both streams of each file and reports an unexpected end of input for the
trailing bytes of two-junk.xz.
"""
import lzma, os

HERE = os.path.dirname(os.path.abspath(__file__))


def stream(data):
    return lzma.compress(data, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64)


def main():
    two = stream(b"first member\n") + stream(b"second member\n")
    files = {"two.xz": two, "two-zeros.xz": two + bytes(8), "two-junk.xz": two + b"JUNKJUNK",
             "one.lzma": lzma.compress(b"first member\n", format=lzma.FORMAT_ALONE)}
    for name, data in files.items():
        with open(os.path.join(HERE, name), "wb") as f:
            f.write(data)


if __name__ == "__main__":
    main()
