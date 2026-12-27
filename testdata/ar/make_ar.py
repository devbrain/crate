#!/usr/bin/env python3
"""Regenerate three.ar: python3 -I make_ar.py

A System V (GNU) ar archive, which Crate reads through libarchive, with three members:
a.txt (300 bytes), b.txt (101 bytes, then one byte of padding) and c.txt ("hello\\n").
"""
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def member(name, data):
    header = b"%-16s%-12d%-6d%-6d%-8s%-10d`\n" % (name + b"/", 0, 0, 0, b"100644", len(data))
    assert len(header) == 60
    return header + data + (b"\n" if len(data) % 2 else b"")


def archive():
    return (b"!<arch>\n" + member(b"a.txt", bytes(range(100)) * 3) + member(b"b.txt", b"b" * 101) +
            member(b"c.txt", b"hello\n"))


if __name__ == "__main__":
    with open(os.path.join(HERE, "three.ar"), "wb") as f:
        f.write(archive())
