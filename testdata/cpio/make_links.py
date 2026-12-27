#!/usr/bin/env python3
"""Regenerate the cpio archives in this directory: python3 -I make_links.py

Each archive holds the same members, laid out as GNU cpio 2.15 writes them, in one of four
formats: links_newc.cpio (-H newc), links_crc.cpio (-H crc), links_odc.cpio (-H odc) and
links_bin.cpio (-H bin, little-endian). The members are the directory dir, the file
dir/a.txt, the symbolic link link to dir/a.txt, whose target is the member's data, and the
file h1 with its hard link h2. newc and crc store a multiply linked file's data with its
last link only, so h1 holds no data there; odc and bin store it with every link.
"""
import os

MTIME = 0x5A000000
MEMBERS = [
    # name, inode, mode, links, data
    ("dir", 1, 0o040755, 2, b""),
    ("dir/a.txt", 2, 0o100644, 1, b"alpha\n"),
    ("link", 3, 0o120777, 1, b"dir/a.txt"),
    ("h1", 4, 0o100644, 2, b"linked\n"),
    ("h2", 4, 0o100644, 2, b"linked\n"),
]


def pad(data, unit, before=0):
    return data + bytes(-(before + len(data)) % unit)


def newc(name, ino, mode, nlink, data, crc=False):
    name = name.encode() + b"\0"
    fields = [ino, mode, 0, 0, nlink, MTIME, len(data), 0, 0, 0, 0, len(name),
              sum(data) & 0xFFFFFFFF if crc else 0]
    header = (b"070702" if crc else b"070701") + b"".join(b"%08X" % field for field in fields)
    return header + pad(name, 4, len(header)) + pad(data, 4)


def odc(name, ino, mode, nlink, data):
    name = name.encode() + b"\0"
    return (b"070707" + b"%06o" % 0 + b"%06o" % ino + b"%06o" % mode + b"%06o" % 0 + b"%06o" % 0 +
            b"%06o" % nlink + b"%06o" % 0 + b"%011o" % MTIME + b"%06o" % len(name) +
            b"%011o" % len(data) + name + data)


def binary(name, ino, mode, nlink, data):
    name = name.encode() + b"\0"
    words = [0o070707, 0, ino, mode, 0, 0, nlink, 0, MTIME >> 16, MTIME & 0xFFFF, len(name),
             len(data) >> 16, len(data) & 0xFFFF]
    return b"".join(word.to_bytes(2, "little") for word in words) + pad(name, 2) + pad(data, 2)


def archive(member, last_link_only):
    out = b""
    remaining = {}
    for _, ino, _, nlink, _ in MEMBERS:
        remaining[ino] = remaining.get(ino, 0) + 1
    for name, ino, mode, nlink, data in MEMBERS:
        remaining[ino] -= 1
        if last_link_only and remaining[ino]:
            data = b""
        out += member(name, ino, mode, nlink, data)
    out += member("TRAILER!!!", 0, 0, 1, b"")
    return pad(out, 512)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    for suffix, member, last_link_only in (("newc", newc, True),
                                           ("crc", lambda *a: newc(*a, crc=True), True),
                                           ("odc", odc, False), ("bin", binary, False)):
        with open(os.path.join(here, "links_%s.cpio" % suffix), "wb") as f:
            f.write(archive(member, last_link_only))


if __name__ == "__main__":
    main()
