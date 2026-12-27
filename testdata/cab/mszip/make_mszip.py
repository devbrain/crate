#!/usr/bin/env python3
"""Regenerate the MSZIP cabinets in this directory: python3 -I make_mszip.py

Every CFDATA block is "CK" followed by a complete raw DEFLATE stream (final block set).
A folder's first block is 2048 copies of a 16-character line (32768 bytes); its second
block repeats the final 400 bytes of the first.

  one-block.cab              block one only, file.txt is 32768 bytes
  two-block-independent.cab  block two compressed on its own, file.txt is 33168 bytes
  two-block-dependent.cab    block two compressed with block one as the preset dictionary,
                             so its matches reach back into the previous CFDATA block
  two-members.cab            dependent blocks; a.txt crosses the block boundary and
                             b.txt lies wholly in block two
  five-folders.cab           five dependent folders, each with its own line and one member,
                             one more than Crate caches
  folder-history.cab         three folders of 1000 bytes of their line, then a fixed-Huffman
                             frame copying 50 bytes from 1050 back, before the folder start:
                             each 1050-byte member fails rather than read another folder
"""
import os, struct, zlib

LINE = b"0123456789ABCDEF"


def deflate(data, zdict=None):
    options = {"zdict": zdict} if zdict else {}
    c = zlib.compressobj(9, zlib.DEFLATED, -15, 9, zlib.Z_DEFAULT_STRATEGY, **options)
    return c.compress(data) + c.flush(zlib.Z_FINISH)


def blocks(line, count, dependent=True):
    first = line * 2048
    result = [(first, b"CK" + deflate(first))]
    if count == 2:
        second = first[-400:]
        result.append((second, b"CK" + deflate(second, first if dependent else None)))
    return result


def match_frame(length, distance):
    """A fixed-Huffman final block holding one match, then end of block."""
    bits, count, out = 0, 0, bytearray(b"CK")

    def put(value, n):
        nonlocal bits, count
        for i in range(n):
            bits |= ((value >> i) & 1) << count
            count += 1
            if count == 8:
                out.append(bits)
                bits = count = 0

    def code(value, n):  # Huffman codes are sent most significant bit first
        for i in reversed(range(n)):
            put((value >> i) & 1, 1)

    put(1, 1)  # final block
    put(1, 2)  # fixed codes
    length_base = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99,
                   115, 131, 163, 195, 227, 258]
    length_extra = [0] * 8 + [1] * 4 + [2] * 4 + [3] * 4 + [4] * 4 + [5] * 4 + [0]
    distance_base = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769,
                     1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577]
    distance_extra = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11,
                      12, 12, 13, 13]
    l = max(i for i, b in enumerate(length_base) if b <= length)
    symbol = 257 + l
    code(symbol - 256, 7) if symbol < 280 else code(0xC0 + symbol - 280, 8)
    put(length - length_base[l], length_extra[l])
    d = max(i for i, b in enumerate(distance_base) if b <= distance)
    code(d, 5)
    put(distance - distance_base[d], distance_extra[d])
    code(0, 7)  # end of block
    if count:
        out.append(bits)
    return bytes(out)


def history_folder(line):
    first = (line * 63)[:1000]
    return [(first, b"CK" + deflate(first)), (b"\0" * 50, match_frame(50, 1050))]


def cabinet(folders, files):
    """folders: lists of (raw, packed) blocks; files: (name, folder, offset, size)."""
    header_len = 36
    folders_len = 8 * len(folders)
    entries = [struct.pack("<IIHHHH", size, offset, folder, 0x5A21, 0x6000, 0x20) + name.encode() + b"\0"
               for name, folder, offset, size in files]
    data_start = header_len + folders_len + sum(len(e) for e in entries)
    folder_records, cfdata = b"", b""
    for folder in folders:
        folder_records += struct.pack("<IHH", data_start + len(cfdata), len(folder), 1)  # 1 = MSZIP
        cfdata += b"".join(struct.pack("<IHH", 0, len(packed), len(raw)) + packed for raw, packed in folder)
    total = data_start + len(cfdata)
    header = b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, total, 0, header_len + folders_len, 0, 3, 1,
                                   len(folders), len(files), 0, 0, 0)
    return header + folder_records + b"".join(entries) + cfdata


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    cabs = {
        "one-block.cab": cabinet([blocks(LINE, 1)], [("file.txt", 0, 0, 32768)]),
        "two-block-independent.cab": cabinet([blocks(LINE, 2, dependent=False)], [("file.txt", 0, 0, 33168)]),
        "two-block-dependent.cab": cabinet([blocks(LINE, 2)], [("file.txt", 0, 0, 33168)]),
        "two-members.cab": cabinet([blocks(LINE, 2)], [("a.txt", 0, 0, 32868), ("b.txt", 0, 32868, 300)]),
        "five-folders.cab": cabinet([blocks(LINE[k:] + LINE[:k], 2) for k in range(5)],
                                    [(f"folder{k}.txt", k, 0, 33168) for k in range(5)]),
        "folder-history.cab": cabinet([history_folder(LINE[k:] + LINE[:k]) for k in range(3)],
                                      [(f"history{k}.txt", k, 0, 1050) for k in range(3)]),
    }
    for name, data in cabs.items():
        with open(os.path.join(here, name), "wb") as f:
            f.write(data)


if __name__ == "__main__":
    main()
