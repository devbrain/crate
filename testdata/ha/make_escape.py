#!/usr/bin/env python3
"""Regenerate escape.ha with HA 0.999: python3 -I make_escape.py <path to ha>

escape.ha is made by HA 0.999 itself (Debian ha 0.999p+dfsg, built from its sources),
with `ha a1q`, so every member is an ASC stream from the reference encoder:

  mix   1,600 random bytes, which hold all 256 byte values, then the first 2,048 bytes
        of ../LICENSE. Once every byte value has been seen the literal escape table is
        empty and its weight is 0; HA then lowers that weight to 1 the next time a
        byte's frequency reaches three steps.
  lens  a 2,048-byte random block over 64 letters, then 150 copies of pieces of it,
        alternately 3-17 bytes and 18-801 bytes long with the long ones stepping through
        every length code, so the length escape table empties and its weight is lowered
        to 1 in the same way. Its 64 letters never empty the literal escape table.
  halve a 128-byte random block over 64 letters, then 754 copies of pieces of it, each
        followed by one letter: four 6-byte copies, 746 4-byte copies, one 6-byte copy,
        one 5-byte copy and two 4-byte copies. An offset is redrawn until the byte before
        the copy and its first three bytes are new to the output, and a letter until the
        copy and its letter are, so HA codes every copy as one match of exactly its length.
        The length escape weight starts at one step (8), rises a step with each new
        length code and falls a step when a code's frequency reaches three steps, so after
        the 6- and 4-byte codes it is one step again. The 750th length brings the length
        table to its limit (750 steps) and halves it, leaving the 6-byte code at two steps;
        the next 6-byte copy takes it to three steps a second time, and HA lowers the
        weight from one step to 1 (with unseen length codes left, so not from 0). The
        5-byte copy is then a new length code, escaped with that weight of 1.
        A copy of HA's encoder that prints each length code, the weight and the halvings
        from codepair() in asc.c shows exactly this sequence for this input.

The random bytes come from minstd (x = x * 48271 mod 2^31 - 1). The inputs get a fixed
time and mode, and HA runs under TZ=UTC, so the archive is the same on every run.
`ha t escape.ha` passes every member.
"""
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


class minstd:
    def __init__(self, seed):
        self.x = seed

    def __call__(self):
        self.x = self.x * 48271 % 2147483647
        return self.x


def mix():
    rng = minstd(1)
    noise = bytes(rng() & 0xFF for _ in range(1600))
    assert len(set(noise)) == 256
    with open(os.path.join(HERE, '..', 'LICENSE'), 'rb') as f:
        return noise + f.read()[:2048]


def lens():
    rng = minstd(2)
    letter = lambda: 0x30 + rng() % 64
    block = bytes(letter() for _ in range(2048))
    out = bytearray(block)
    for i in range(150):
        n = 3 + rng() % 15 if i % 2 else 18 + 16 * (i // 2 % 49) + rng() % 16
        o = rng() % (len(block) - n)
        out += block[o:o + n] + bytes([letter()])
    return bytes(out)


def halve():
    rng = minstd(3)
    letter = lambda: 0x30 + rng() % 64
    block = bytes(letter() for _ in range(128))
    out = bytearray(block)
    for n in [6] * 4 + [4] * 746 + [6, 5, 4, 4]:
        while True:
            o = rng() % (len(block) - n)
            if out[-1:] + block[o:o + 3] not in out:
                break
        while True:
            copy = block[o:o + n] + bytes([letter()])
            if copy not in out:
                break
        out += copy
    return bytes(out)


def main():
    ha = os.path.abspath(sys.argv[1])
    work = tempfile.mkdtemp()
    try:
        members = (('mix', mix()), ('lens', lens()), ('halve', halve()))
        for name, data in members:
            path = os.path.join(work, name)
            with open(path, 'wb') as f:
                f.write(data)
            os.chmod(path, 0o644)
            os.utime(path, (946684800, 946684800))
        subprocess.run([ha, 'a1q', 'escape.ha'] + [name for name, _ in members], cwd=work, env={'TZ': 'UTC'},
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, check=True)
        shutil.copyfile(os.path.join(work, 'escape.ha'), os.path.join(HERE, 'escape.ha'))
    finally:
        shutil.rmtree(work)


if __name__ == '__main__':
    main()
