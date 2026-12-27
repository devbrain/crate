#!/usr/bin/env python3
"""Regenerate names.zoo and sub.zoo in this directory: python3 -I make_names.py

Type 2 directory entries end with a variable part: name length, directory length, the long
name and the directory name (each counted with its NUL), then system, attributes and
version fields.

names.zoo holds stored members whose content is the name Crate should list:
  short.txt                     no variable part
  sub/dir/a long file name.txt  long name and directory
  up.txt                        directory "../.."
  tmp/abs.txt                   long name "abs.txt", absolute directory "/tmp"
  evil.txt                      long name "../../evil.txt", no directory
  dos/DRIVE.TXT                 directory "C:\\dos"
sub.zoo is high_per.zoo with its directory ".." renamed "sb", which lsar lists as sb/license.
Directory entry CRCs are recomputed: CRC-16 over the entry with the CRC field zeroed.
"""
import os, struct

TAG = 0xFDC4A7DC
DATE, TIME = 0x58B0, 0xB90D  # 2024-05-16 23:08:26


def crc16(data, crc=0):
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def entry(short, long_name, directory, offset, next_entry, content):
    """A type 2 directory entry for a stored member."""
    var = b""
    if long_name is not None or directory is not None:
        long_field = long_name + b"\0" if long_name else b""
        dir_field = directory + b"\0" if directory else b""
        # name and directory lengths, names, system 0, attributes 0, version flag 0, version 0
        var = bytes([len(long_field), len(dir_field)]) + long_field + dir_field + bytes(8)
    fixed = struct.pack("<IBBIIHHHII", TAG, 2, 0, next_entry, offset, DATE, TIME, crc16(content),
                        len(content), len(content))
    # versions 2.1, not deleted, no structure, no comment, short name, variable length, no zone
    fixed += bytes([2, 1, 0, 0]) + struct.pack("<IH", 0, 0) + short.ljust(13, b"\0")
    fixed += struct.pack("<hB", len(var), 0x7F)
    body = fixed + b"\0\0" + var
    return fixed + struct.pack("<H", crc16(body)) + var


def archive(members):
    header = b"ZOO 2.10 Archive.\x1a\0\0" + struct.pack("<IIiBBBIHB", TAG, 42, -42, 2, 0, 1, 0, 0, 3)
    out = bytearray(header)
    for short, long_name, directory, content in members:
        size = len(entry(short, long_name, directory, 0, 0, content))
        offset = len(out) + size
        out += entry(short, long_name, directory, offset, offset + len(content), content) + content
    # The chain ends with an empty entry.
    end = struct.pack("<IB", TAG, 2) + bytes(46) + struct.pack("<hB", 0, 0)
    return bytes(out + end + struct.pack("<H", crc16(end + b"\0\0")))


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "names.zoo"), "wb") as f:
        f.write(archive([
            (b"short.txt", None, None, b"short.txt"),
            (b"LONGFI~1.TXT", b"a long file name.txt", b"sub/dir", b"sub/dir/a long file name.txt"),
            (b"up.txt", None, b"../..", b"up.txt"),
            (b"ABS.TXT", b"abs.txt", b"/tmp", b"tmp/abs.txt"),
            (b"EVIL.TXT", b"../../evil.txt", None, b"evil.txt"),
            (b"DRIVE.TXT", None, b"C:\\dos", b"dos/DRIVE.TXT"),
        ]))
    data = bytearray(open(os.path.join(here, "high_per.zoo"), "rb").read())
    start = struct.unpack_from("<I", data, 24)[0]
    var_length = struct.unpack_from("<h", data, start + 51)[0]
    assert data[start + 58:start + 61] == b"..\0"
    data[start + 58:start + 60] = b"sb"
    struct.pack_into("<H", data, start + 54, 0)
    struct.pack_into("<H", data, start + 54, crc16(data[start:start + 56 + var_length]))
    with open(os.path.join(here, "sub.zoo"), "wb") as f:
        f.write(data)


if __name__ == "__main__":
    main()
