#!/usr/bin/env python3
"""Regenerate the 7z archives in this directory: python3 -I make_7z.py

Crate reads 7z only through libarchive, which Crate builds without zlib, bzip2, liblzma
and zstd. Each archive holds one member, a.txt ("hello\\n"), stored with the Copy coder:

  plain.7z           a plain header at the end of the file
  header-lzma.7z     the same header behind an encoded header whose coder is LZMA
  header-bzip2.7z    ... BZip2
  header-deflate.7z  ... Deflate
  header-zstd.7z     ... Zstandard
  header-aes.7z      ... 7zAES, an encrypted header

The encoded headers' packed bytes are placeholders: libarchive fails on the coder before
it decodes them.
"""
import os
import struct
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
SIGNATURE = b"7z\xbc\xaf\x27\x1c\x00\x04"
CONTENT = b"hello\n"

K_END, K_HEADER, K_MAIN_STREAMS, K_FILES, K_PACK, K_UNPACK = 0x00, 0x01, 0x04, 0x05, 0x06, 0x07
K_SUBSTREAMS, K_SIZE, K_FOLDER, K_UNPACK_SIZE, K_NAME, K_ENCODED_HEADER = 0x08, 0x09, 0x0B, 0x0C, 0x11, 0x17


def number(value):
    # 7z numbers below 0x80 are one byte.
    assert value < 0x80
    return bytes([value])


def streams(pack_size, coder, unpack_size):
    """StreamsInfo for one packed stream at offset 0 in one folder of one coder."""
    return (bytes([K_PACK]) + number(0) + number(1) + bytes([K_SIZE]) + number(pack_size) + bytes([K_END]) +
            bytes([K_UNPACK, K_FOLDER]) + number(1) + bytes([0]) + number(1) + coder +
            bytes([K_UNPACK_SIZE]) + number(unpack_size) + bytes([K_END]))


def coder(codec_id, properties=b""):
    flags = len(codec_id) | (0x20 if properties else 0)
    return bytes([flags]) + codec_id + (number(len(properties)) + properties if properties else b"")


def archive(packed, next_header):
    tail = struct.pack("<QQI", len(packed), len(next_header), zlib.crc32(next_header))
    return SIGNATURE + struct.pack("<I", zlib.crc32(tail)) + tail + packed + next_header


def plain():
    name = "a.txt".encode("utf-16-le") + b"\0\0"
    files = (bytes([K_FILES]) + number(1) + bytes([K_NAME]) + number(1 + len(name)) + bytes([0]) + name +
             bytes([K_END]))
    header = (bytes([K_HEADER, K_MAIN_STREAMS]) + streams(len(CONTENT), coder(b"\x00"), len(CONTENT)) +
              bytes([K_SUBSTREAMS, K_END, K_END]) + files + bytes([K_END]))
    return archive(CONTENT, header)


def encoded(codec_id, properties):
    packed = bytes(16)
    header = bytes([K_ENCODED_HEADER]) + streams(len(packed), coder(codec_id, properties), 40) + bytes([K_END])
    return archive(packed, header)


ARCHIVES = {
    "plain.7z": plain(),
    "header-lzma.7z": encoded(b"\x03\x01\x01", b"\x5d\x00\x00\x01\x00"),
    "header-bzip2.7z": encoded(b"\x04\x02\x02", b""),
    "header-deflate.7z": encoded(b"\x04\x01\x08", b""),
    "header-zstd.7z": encoded(b"\x04\xf7\x11\x01", b"\x01\x05\x03"),
    "header-aes.7z": encoded(b"\x06\xf1\x07\x01", b"\x13\x00" + bytes(16)),
}

if __name__ == "__main__":
    for name, data in ARCHIVES.items():
        with open(os.path.join(HERE, name), "wb") as f:
            f.write(data)
