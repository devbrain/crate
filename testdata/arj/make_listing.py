#!/usr/bin/env python3
"""Regenerate dirs.arj, hosts.arj and garbled.arj in this directory: python3 -I make_listing.py

dirs.arj is what `arj a -r -a1` wrote on Linux for src/sub/a.txt ("hello"), src/b.txt
("top") and the directory src/sub (file type 3), byte for byte: host 2 (Unix), so every
time field holds the Unix time 0x6B26CEDE (2026-12-19 18:37:18 UTC) and the mode field
holds Unix permissions.

hosts.arj holds stored members from other hosts, with the same header layout:
  DOS.TXT     host 0 (MS-DOS), DOS stamp 2024-05-16 23:08:26, attributes read-only, archive
  DIR         host 0, file type 3, attribute directory
  DIR\\F.TXT  host 0, DOS stamp, attribute archive, a DOS path separator
  WIN.TXT     host 11 (Win32), DOS stamp, attributes hidden, system
  next.txt    host 8 (NeXT), Unix time 0x66460118 (2024-05-16 12:50:32 UTC), mode 0644
arj v lists DOS.TXT, DIR, DIR\\F.TXT and WIN.TXT at 24-05-16 23:08:26 in any time zone, and
next.txt at the local time of the Unix stamp.

garbled.arj (host 0) holds PLAIN.TXT and SECRET.TXT, stored and garbled with the password
"pw" in ARJ's original scheme (encryption version 1): each byte is XORed with the next
password byte plus the member's garble modifier. `arj t -gpw garbled.arj` tests both OK.
"""
import os, struct, zlib

UNIX_TIME = 0x6B26CEDE
DOS_STAMP = (0x58B0 << 16) | 0xB90D  # date in the high word, time in the low word


def basic_header(fixed, extra, name, comment=b""):
    """One ARJ basic header: id, size, fields, name, comment, CRC, no extensions."""
    body = bytes([1 + len(fixed) + len(extra)]) + fixed + extra + name + b"\0" + comment + b"\0"
    return (b"\x60\xea" + struct.pack("<H", len(body)) + body +
            struct.pack("<I", zlib.crc32(body)) + struct.pack("<H", 0))


def main_header(name, created, host=2, flags=0x10, encryption=0):
    # version 11, needs 1, host, flags (0x10: path separators are '/'), security 0,
    # type 2, garble modifier; creation and modification times, then zero fields up to
    # the encryption version
    return basic_header(bytes([11, 1, host, flags, 0, 2, 0xA9]) +
                        struct.pack("<IIIIHHBB", created, created, 0, 0, 0, 0, encryption, 0),
                        bytes(4), name)


def member(name, content, stamp, mode, host, file_type=0, flags=0, password=b""):
    """A stored member and its data; directories need version 3."""
    modifier = 0xDE
    fixed = bytes([11, 3 if file_type == 3 else 1, host, flags, 0, file_type, modifier])
    fixed += struct.pack("<IIIIHHBB", stamp, len(content), len(content), zlib.crc32(content),
                         name.rfind(b"/") + 1 if b"/" in name else 0, mode, 0, 0)
    # extended position, access and creation times, volume size
    extra = struct.pack("<IIII", 0, stamp, stamp, 0)
    if password:
        content = bytes(b ^ ((password[i % len(password)] + modifier) & 0xFF) for i, b in enumerate(content))
    return basic_header(fixed, extra, name) + content


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    end = b"\x60\xea\x00\x00"
    write(os.path.join(here, "dirs.arj"),
          main_header(b"t.arj", UNIX_TIME) +
          member(b"src/sub/a.txt", b"hello\n", UNIX_TIME, 0o10664, 2) +
          member(b"src/b.txt", b"top\n", UNIX_TIME, 0o10664, 2) +
          member(b"src/sub", b"", UNIX_TIME, 0o20775, 2, file_type=3) + end)
    write(os.path.join(here, "hosts.arj"),
          main_header(b"hosts.arj", DOS_STAMP, host=0) +
          member(b"DOS.TXT", b"dos\r\n", DOS_STAMP, 0x21, 0) +
          member(b"DIR", b"", DOS_STAMP, 0x10, 0, file_type=3) +
          member(b"DIR\\F.TXT", b"f\r\n", DOS_STAMP, 0x20, 0) +
          member(b"WIN.TXT", b"win\r\n", DOS_STAMP, 0x06, 11) +
          member(b"next.txt", b"next\n", 0x66460118, 0o100644, 8) + end)
    write(os.path.join(here, "garbled.arj"),
          main_header(b"garbled.arj", DOS_STAMP, host=0, flags=0x01, encryption=1) +
          member(b"PLAIN.TXT", b"plain\r\n", DOS_STAMP, 0x20, 0) +
          member(b"SECRET.TXT", b"secret\r\n", DOS_STAMP, 0x20, 0, flags=0x01, password=b"pw") + end)


if __name__ == "__main__":
    main()
