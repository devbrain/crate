#!/usr/bin/env python3
"""Regenerate links.tar in this directory: python3 -I make_links.py

A tar archive in GNU tar's default format (GNU tar 1.35, --format=gnu) holding the directory
dir/, the file dir/a.txt, the symbolic link link to dir/a.txt and the hard link hard to
dir/a.txt. Links and directories store no data.
"""
import os


def octal(value, width):
    return b"%0*o\0" % (width - 1, value)


def member(name, typeflag, mode, data=b"", linkname=""):
    h = bytearray(512)

    def put(at, field):
        h[at:at + len(field)] = field

    put(0, name.encode())
    put(100, octal(mode, 8))
    put(108, octal(0, 8))
    put(116, octal(0, 8))
    put(124, octal(len(data), 12))
    put(136, octal(0x5A000000, 12))
    h[156] = ord(typeflag)
    put(157, linkname.encode())
    put(257, b"ustar  \0")
    put(148, b" " * 8)
    put(148, b"%06o\0 " % sum(h))
    return bytes(h) + data + bytes(-len(data) % 512)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    archive = (member("dir/", "5", 0o755) + member("dir/a.txt", "0", 0o644, b"alpha\n") +
               member("link", "2", 0o777, linkname="dir/a.txt") +
               member("hard", "1", 0o644, linkname="dir/a.txt"))
    archive += bytes(1024)
    archive += bytes(-len(archive) % 10240)
    with open(os.path.join(here, "links.tar"), "wb") as f:
        f.write(archive)


if __name__ == "__main__":
    main()
