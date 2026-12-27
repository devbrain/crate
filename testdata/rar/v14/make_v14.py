#!/usr/bin/env python3
"""Regenerate the RAR 1.4 archives here: python3 -I make_v14.py

Archivers before RAR 1.50 wrote a layout of their own, which unrar still lists as "RAR 1.4":

  mark         'RE~^'
  main header  size (2 bytes, counting the mark), flags (1: 0x02 comment, 0x08 solid); a
               comment follows as its length (2) and text
  file header  packed size (4), unpacked size (4), checksum (2), size (2, counting from the
               packed size to the data), DOS time (4), attributes (1, 0x10 directory),
               flags (1: 0x01/0x02 continued from/to another volume, 0x04 encrypted),
               version (1: 2 marks data that unrar unpacks as version 13, other values
               version 10), name size (1), method (1, 0 stored), then the name
  data         the packed size in bytes, right after the file header

The checksum adds each unpacked byte to a 16-bit sum and rotates the sum left by one bit.
Names use DOS backslashes. The contents are fixed, so the archives are too.

  stored.rar     an archive comment, then HELLO.TXT, the directory DOCS and DOCS\\README.TXT,
                 all stored; README.TXT's header has two bytes after the name, before its
                 data, and version byte 0.
  packed.rar     PACKED.BIN, four packed bytes that unrar unpacks to 02 02 02 02 with the
                 RAR 1.5 algorithm; OLD.BIN, the same with version byte 0, which unrar does
                 not unpack; then AFTER.TXT, stored.
  encrypted.rar  SECRET.TXT, stored and marked encrypted, OLDSECRET.TXT, the same with
                 version byte 0, then PLAIN.TXT, stored.

unrar 7 tests stored.rar OK and, in packed.rar, PACKED.BIN and AFTER.TXT OK; it reports an
unknown method for OLD.BIN and wants a password for the encrypted members.
"""
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent


def checksum(data):
    total = 0
    for byte in data:
        total = (total + byte) & 0xFFFF
        total = ((total << 1) | (total >> 15)) & 0xFFFF
    return total


def dos_time(year, month, day, hour, minute, second):
    date = (year - 1980) << 9 | month << 5 | day
    time = hour << 11 | minute << 5 | second // 2
    return date << 16 | time


def main_header(flags=0, comment=b''):
    body = struct.pack('<H', len(comment)) + comment if flags & 0x02 else b''
    return b'RE~^' + struct.pack('<HB', 7 + len(body), flags) + body


def member(name, data, unpacked=None, attributes=0x20, flags=0, version=2, method=0,
           when=dos_time(1993, 6, 15, 12, 34, 56), extra=b''):
    unpacked = data if unpacked is None else unpacked
    size = 21 + len(name) + len(extra)
    header = struct.pack('<IIHHIBBBBB', len(data), len(unpacked), checksum(unpacked), size, when,
                         attributes, flags, version, len(name), method)
    return header + name + extra + data


def write(name, *parts):
    (HERE / name).write_bytes(b''.join(parts))


write('stored.rar',
      main_header(0x02, b'Crate RAR 1.4 test archive\r\n'),
      member(b'HELLO.TXT', b'Hello, old RAR 1.4 archive!\r\n'),
      member(b'DOCS', b'', attributes=0x10, when=dos_time(1993, 6, 14, 8, 0, 0)),
      member(b'DOCS\\README.TXT', b'Stored before RAR 1.50.\r\n', attributes=0x21, version=0,
             when=dos_time(1993, 6, 14, 8, 0, 2), extra=b'\0\0'))

# Flags 0,0,1,0: two literals and a match of two bytes at distance two.
write('packed.rar',
      main_header(),
      member(b'PACKED.BIN', bytes([0x20, 0x40, 0, 0]), unpacked=bytes([2, 2, 2, 2]), method=3),
      member(b'OLD.BIN', bytes([0x20, 0x40, 0, 0]), unpacked=bytes([2, 2, 2, 2]), version=0, method=3),
      member(b'AFTER.TXT', b'After the packed members.\r\n'))

write('encrypted.rar',
      main_header(),
      member(b'SECRET.TXT', b'Not really encrypted.\r\n', flags=0x04),
      member(b'OLDSECRET.TXT', b'Not really encrypted.\r\n', flags=0x04, version=0),
      member(b'PLAIN.TXT', b'Plain text.\r\n'))
