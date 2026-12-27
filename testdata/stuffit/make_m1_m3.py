#!/usr/bin/env python3
"""Regenerate test_m1_m3.sit in this directory: python3 -I make_m1_m3.py

A classic StuffIt archive (SIT!) with two files and no resource forks:

  rle.txt      data fork in method 1 (RLE90): runs shorter and longer than 255 bytes,
               a literal 0x90, a run of 0x90 bytes, and a 0x90 as the last byte, so the
               fork ends with the escape pair 0x90 0x00
  huffman.txt  data fork in method 3 (Huffman): a static Huffman code built from the
               text's byte counts

RLE90: 0x90 0x00 is a literal 0x90; 0x90 N (N > 0) repeats the byte before it until N
copies stand. Method 3: the tree in preorder, high bit first: 1 and 8 bits for a leaf, 0
for a node followed by its zero child and then its one child; then each byte's code,
high bit first, the last byte padded with zero bits.

Each fork's header CRC-16 (IBM, initial value 0) is that of its content, and each member
header carries its own CRC-16, so `lsar -t` passes both files.
"""
import heapq, os

TYPE, CREATOR, DATE = b"TEXT", b"ttxt", 0xE58D0E66


def crc16(data):
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0xA001 if crc & 1 else 0)
    return crc


def rle_text():
    return (b"RLE90 fork: " + b"A" * 40 + b" one escape \x90 here, a run of them " +
            b"\x90" * 7 + b" and a long run " + b"-" * 300 + b" pairs zz yy " +
            b"0123456789" * 3 + b" ends with an escape \x90")


def rle_encode(data):
    out, i = bytearray(), 0
    while i < len(data):
        b = data[i]
        run = 1
        while i + run < len(data) and data[i + run] == b and run < 255:
            run += 1
        out += b"\x90\x00" if b == 0x90 else bytes([b])
        if run >= 3:
            out += bytes([0x90, run])
        else:
            run = 1
        i += run
    return bytes(out)


def huffman_text():
    words = [b"Huffman", b"tree", b"leaf", b"node", b"StuffIt", b"method", b"three", b"code"]
    out, state = bytearray(b"Method 3 fork. "), 12345
    while len(out) < 600:
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        out += words[(state >> 16) % len(words)] + (b".\n" if state % 7 == 0 else b" ")
    return bytes(out[:600])


def huffman_encode(data):
    counts = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    heap = [(n, b, b) for b, n in sorted(counts.items())]
    heapq.heapify(heap)
    order = 256
    while len(heap) > 1:
        n1, k1, t1 = heapq.heappop(heap)
        n2, k2, t2 = heapq.heappop(heap)
        heapq.heappush(heap, (n1 + n2, order, (t1, t2)))
        order += 1
    tree = heap[0][2]
    bits, codes = [], {}

    def walk(t, prefix):
        if isinstance(t, int):
            bits.append(1)
            bits.extend((t >> (7 - k)) & 1 for k in range(8))
            codes[t] = prefix
        else:
            bits.append(0)
            walk(t[0], prefix + [0])
            walk(t[1], prefix + [1])

    walk(tree, [])
    for b in data:
        bits.extend(codes[b])
    bits.extend([0] * (-len(bits) % 8))
    return bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8))


def member(name, method, content, packed):
    h = bytearray(112)
    h[1] = method
    h[2] = len(name)
    h[3:3 + len(name)] = name
    h[66:70], h[70:74] = TYPE, CREATOR
    h[76:80] = h[80:84] = DATE.to_bytes(4, "big")
    h[88:92] = len(content).to_bytes(4, "big")
    h[96:100] = len(packed).to_bytes(4, "big")
    h[102:104] = crc16(content).to_bytes(2, "big")
    h[110:112] = crc16(h[:110]).to_bytes(2, "big")
    return bytes(h) + packed


def main():
    rle, huff = rle_text(), huffman_text()
    body = (member(b"rle.txt", 1, rle, rle_encode(rle)) +
            member(b"huffman.txt", 3, huff, huffman_encode(huff)))
    head = bytearray(22)
    head[0:4] = b"SIT!"
    head[4:6] = (2).to_bytes(2, "big")
    head[6:10] = (22 + len(body)).to_bytes(4, "big")
    head[10:14] = b"rLau"
    head[14] = 1
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_m1_m3.sit")
    with open(path, "wb") as f:
        f.write(bytes(head) + body)


if __name__ == "__main__":
    main()
