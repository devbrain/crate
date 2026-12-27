#!/usr/bin/env python3
"""Regenerate test_folders.sit in this directory: python3 -I make_folders.py

A classic StuffIt archive (SIT!) with nested folders, laid out as StuffIt writes them:

  Docs/            folder
  Docs/a.txt       stored data fork
  Docs/Old/        folder inside Docs
  Docs/Old/b.txt   stored data fork
  c.txt            stored data fork, after the folder

A folder is a member header with method 32 for both forks; its own members follow its
header, and a header with method 33 closes it. As in StuffIt's archives, a folder header
and its closing header carry the totals of what the folder holds: the uncompressed size
of every fork, and as the data fork's compressed length the bytes from the end of the
folder header to the end of its closing header. A reader that skips a folder's
"compressed data" therefore skips everything in it.

Each member has its own modification time (a Mac time, which counts local wall-clock
seconds from 1904-01-01), each fork's CRC-16 (IBM, initial value 0) is that of its
content, and each member header carries its own CRC-16, so `lsar -t` passes every file.
"""
import os

TYPE, CREATOR = b"TEXT", b"ttxt"


def crc16(data):
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0xA001 if crc & 1 else 0)
    return crc


def header(name, method, date, data_size=0, data_packed=0, data_crc=0):
    h = bytearray(112)
    h[0] = h[1] = method
    h[2] = len(name)
    h[3:3 + len(name)] = name
    if method == 0:
        h[0] = 0
        h[66:70], h[70:74] = TYPE, CREATOR
    h[76:80] = h[80:84] = date.to_bytes(4, "big")
    h[88:92] = data_size.to_bytes(4, "big")
    h[96:100] = data_packed.to_bytes(4, "big")
    h[102:104] = data_crc.to_bytes(2, "big")
    h[110:112] = crc16(h[:110]).to_bytes(2, "big")
    return bytes(h)


def stored(name, content, date):
    return header(name, 0, date, len(content), len(content), crc16(content)) + content


def folder(name, date, members):
    """The folder's header, its members (a list of (bytes, uncompressed size)), and its
    closing header; returns the bytes and the uncompressed total."""
    body = b"".join(m for m, _ in members)
    total = sum(n for _, n in members)
    closing = header(name, 33, date, total, len(body))
    return header(name, 32, date, total, len(body) + len(closing)) + body + closing, total


def main():
    # Mac times: 2015-10-28 16:07:54, 1990-09-28 16:56:28, 2001-02-03 04:05:06,
    # 2023-12-31 23:59:59 and 1999-12-31 12:00:00 (wall clock).
    a = b"Docs/a.txt: in the first folder\n"
    b = b"Docs/Old/b.txt: one folder deeper\n"
    c = b"c.txt: back at the root\n"
    old, old_size = folder(b"Old", 3064017906, [(stored(b"b.txt", b, 3786911999), len(b))])
    docs, _ = folder(b"Docs", 3528893274, [(stored(b"a.txt", a, 2737385788), len(a)),
                                           (old, old_size)])
    body = docs + stored(b"c.txt", c, 3029486400)
    head = bytearray(22)
    head[0:4] = b"SIT!"
    head[4:6] = (2).to_bytes(2, "big")
    head[6:10] = (22 + len(body)).to_bytes(4, "big")
    head[10:14] = b"rLau"
    head[14] = 1
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_folders.sit")
    with open(path, "wb") as f:
        f.write(bytes(head) + body)


if __name__ == "__main__":
    main()
