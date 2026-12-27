#!/usr/bin/env python3
"""Regenerate pad4.arj in this directory: python3 -I make_pad4.py

pad4.arj holds one method 4 member, LICENSE, whose content is the single byte 'A'.
Its two payload bytes 0x20 0x80 are a literal's 0 prefix, the 8 bits of 'A' and seven
zero bits that pad the last byte, as ARJ's encoder flushes them. The headers copy
method4.arj's (archiver version 11, host 2) apart from the sizes and the CRC-32, so the
basic header CRCs are recomputed. arj t pad4.arj reports OK, and arj x writes 'A'.
"""
import os, struct, zlib


def basic_header(fixed, extra, name, comment=b""):
    """One ARJ basic header: id, size, fields, name, comment, CRC, no extensions."""
    body = bytes([1 + len(fixed) + len(extra)]) + fixed + extra + name + b"\0" + comment + b"\0"
    return (b"\x60\xea" + struct.pack("<H", len(body)) + body +
            struct.pack("<I", zlib.crc32(body)) + struct.pack("<H", 0))


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    payload = bytes([0x20, 0x80])
    content = b"A"
    created = 0x6646C689
    main_header = basic_header(
        # version 11, needs 1, host 2, flags 0x10, security 0, type 2, garble modifier
        bytes([11, 1, 2, 0x10, 0, 2, 0x9C]) +
        struct.pack("<IIIIHHBB", created, created, 0, 0, 0, 0, 0, 0),
        bytes(4), b"method4.arj")
    member = basic_header(
        # method 4, type 0 (binary); time, sizes, CRC-32, name offset, mode, chapters
        bytes([11, 1, 2, 0x10, 4, 0, 0x89]) +
        struct.pack("<IIIIHHBB", 0x66460118, len(payload), len(content),
                    zlib.crc32(content), 0, 0x11B4, 0, 0),
        # extended position, access and creation times, volume size
        struct.pack("<IIII", 0, 0x6646012B, 0x66460118, 0), b"LICENSE")
    with open(os.path.join(here, "pad4.arj"), "wb") as f:
        f.write(main_header + member + payload + b"\x60\xea\x00\x00")


if __name__ == "__main__":
    main()
