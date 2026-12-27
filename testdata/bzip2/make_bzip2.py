#!/usr/bin/env python3
"""Regenerate the small bzip2 fixtures in this directory: python3 -I make_bzip2.py

Each stream holds one line of text and is written by Python's bz2 module.

  two.bz2         two streams, as `cat a.bz2 b.bz2` or pbzip2 writes
  two-zeros.bz2   two.bz2 followed by 5 zero bytes
  two-junk.bz2    two.bz2 followed by the 8 bytes JUNKJUNK

bunzip2 decodes both streams of each file and warns about the trailing bytes of
two-zeros.bz2 and two-junk.bz2.
"""
import bz2, os

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    two = bz2.compress(b"first member\n", 9) + bz2.compress(b"second member\n", 9)
    files = {"two.bz2": two, "two-zeros.bz2": two + bytes(5), "two-junk.bz2": two + b"JUNKJUNK"}
    for name, data in files.items():
        with open(os.path.join(HERE, name), "wb") as f:
            f.write(data)


if __name__ == "__main__":
    main()
