#!/usr/bin/env python3
"""Regenerate the small zstd fixtures in this directory: python3 -I make_zstd.py

The frames are written by hand from RFC 8878 with raw and RLE blocks, a one-byte
frame content size and no checksum; each holds one line of text.

  two.zst         two frames, as `cat a.zst b.zst` writes; the second has a raw and
                  an RLE block
  two-zeros.zst   two.zst followed by 5 zero bytes
  two-junk.zst    two.zst followed by the 8 bytes JUNKJUNK
  pzstd.zst       three frames, each after a skippable frame whose 4-byte payload is
                  the size of the frame that follows, as pzstd writes

zstd decodes two.zst and pzstd.zst completely and rejects the trailing bytes of
two-zeros.zst and two-junk.zst after decoding both frames.
"""
import os, struct

HERE = os.path.dirname(os.path.abspath(__file__))
MAGIC = struct.pack("<I", 0xFD2FB528)
SKIPPABLE = struct.pack("<I", 0x184D2A50)


def block(kind, size, payload, last):
    header = int(last) | kind << 1 | size << 3
    return header.to_bytes(3, "little") + payload


def frame(*parts):
    """parts: ("raw", bytes) or ("rle", byte, count)."""
    content = b"".join(p[1] if p[0] == "raw" else p[1] * p[2] for p in parts)
    assert len(content) < 256
    out = MAGIC + bytes([0x20, len(content)])  # single segment, 1-byte content size
    for i, p in enumerate(parts):
        last = i == len(parts) - 1
        if p[0] == "raw":
            out += block(0, len(p[1]), p[1], last)
        else:
            out += block(1, p[2], p[1], last)
    return out


def skippable_before(data):
    return SKIPPABLE + struct.pack("<II", 4, len(data)) + data


def main():
    first = frame(("raw", b"first member\n"))
    second = frame(("raw", b"second member"), ("rle", b"\n", 1))
    third = frame(("raw", b"third member\n"))
    two = first + second
    files = {
        "two.zst": two,
        "two-zeros.zst": two + bytes(5),
        "two-junk.zst": two + b"JUNKJUNK",
        "pzstd.zst": b"".join(skippable_before(f) for f in (first, second, third)),
    }
    for name, data in files.items():
        with open(os.path.join(HERE, name), "wb") as f:
            f.write(data)


if __name__ == "__main__":
    main()
