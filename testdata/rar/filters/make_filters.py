#!/usr/bin/env python3
"""Regenerate the RAR5 filter and window archives here with RAR 7.00: python3 -I make_filters.py

Inputs are deterministic. RAR chooses the filters, so the archives depend on the RAR
version that wrote them; unrar must test them cleanly.

  x86-solid.rar  solid, -mcE+ forces the x86 filter: code1.bin (80000 bytes) and
                 code2.bin (70000 bytes) of calls and jumps to a few targets before and
                 after each instruction. Filter blocks are 64 KiB, so the second block of
                 each file starts at file offset 65536, and code2.bin's offsets restart at 0.
  delta.rar      audio.raw, 120000 bytes of two 16-bit channels, which RAR delta-filters
                 in 64 KiB blocks
  window.rar     -md2m: far.bin, 64 KiB of random bytes, 1.1 MiB of zeros and the random
                 bytes again, a match 1.2 MiB back
"""
import math, os, random, struct, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def x86(size, seed):
    rng = random.Random(seed)
    targets = [rng.randrange(size) for _ in range(6)]
    code = bytearray()
    while len(code) < size:
        if rng.random() < 0.15:
            opcode = 0xE8 if rng.random() < 0.8 else 0xE9
            relative = rng.choice(targets) - (len(code) + 5)
            code += bytes([opcode]) + struct.pack("<i", relative)
        else:
            code.append(rng.choice([0x55, 0x89, 0xE5, 0x83, 0xEC, 0x8B, 0x45, 0x08, 0xC3, 0x90]))
    return bytes(code[:size])


def audio(size):
    rng = random.Random(3)
    samples = bytearray()
    i = 0
    while len(samples) < size:
        v = int(9000 * math.sin(i / 23.0) + rng.randrange(-20, 20))
        samples += struct.pack("<hh", v, -v // 2)
        i += 1
    return bytes(samples[:size])


def far():
    rng = random.Random(4)
    block = bytes(rng.getrandbits(8) for _ in range(65536))
    return block + bytes(0x119999) + block


def rar(archive, options, files):
    path = os.path.join(HERE, archive)
    if os.path.exists(path):
        os.remove(path)
    with tempfile.TemporaryDirectory() as work:
        for name, data in files.items():
            with open(os.path.join(work, name), "wb") as f:
                f.write(data)
        subprocess.run(["rar", "a", "-ma5", "-idq", "-tsm-", "-tsc-", "-tsa-", *options, path, *files],
                       cwd=work, check=True)
    subprocess.run(["unrar", "t", "-idq", path], check=True)


def main():
    rar("x86-solid.rar", ["-m3", "-s", "-mcE+"], {"code1.bin": x86(80000, 1), "code2.bin": x86(70000, 2)})
    rar("delta.rar", ["-m3"], {"audio.raw": audio(120000)})
    rar("window.rar", ["-m3", "-md2m"], {"far.bin": far()})


if __name__ == "__main__":
    main()
