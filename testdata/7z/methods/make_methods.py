#!/usr/bin/env python3
"""Regenerate the 7z archives in this directory: python3 -I make_methods.py

Needs 7-Zip's 7z (the archives here come from 7-Zip 23.01). The members are written here
from fixed seeds, and the archives hold them without timestamps, with fixed modes and with
a plain (uncompressed) header, so they are the same on every run with that 7-Zip:

  a.txt        "hello\\n"
  words.txt    3,000 bytes of words
  noise.bin    1,500 random bytes, which hold the E8/E9 and branch bytes the BCJ and ARM
               filters convert
  empty.txt    no bytes: 7z stores it without a stream
  dir/         a directory
  dir/in.txt   "inner\\n" 50 times

Archives libarchive reads in Crate's build (Copy and PPMd, with its own BCJ, ARM and ARM64
filters), each with every member unless noted:

  copy.7z                     Copy, one folder per member (7z never makes Copy solid)
  ppmd.7z, ppmd-solid.7z      PPMd, one folder per member / one folder for all
  bcj-ppmd-solid.7z           BCJ x86 filter over PPMd, solid
  arm-ppmd.7z                 ARM filter over PPMd: words.txt and noise.bin only
  arm64-copy.7z               ARM64 filter over Copy: words.txt and noise.bin only

libarchive fails some small ARM-filtered members, from its own memory reader too: a.txt
under ARM64 over Copy ("Damaged 7-Zip archive") and a.txt and dir/in.txt under ARM over
PPMd ("Failed to decode PPMd"); the ARM archives leave them out.

Archives whose methods Crate builds libarchive without (it lists them but cannot extract
a member): lzma.7z, lzma2.7z, bzip2.7z, deflate.7z, delta-copy.7z (Delta over Copy).
Method chains libarchive's own decoder does not take: delta.7z (Delta as the only coder)
and bcj-delta-ppmd.7z (three coders, BCJ over Delta over PPMd).

The script checks that 7z tests every archive and extracts every member as written, and
prints each member's size and CRC-32 for the test.
"""
import os
import random
import subprocess
import sys
import tempfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))

ALL = ["a.txt", "words.txt", "noise.bin", "empty.txt", "dir"]
LARGER = ["words.txt", "noise.bin"]

# name: (7z method options, members)
ARCHIVES = {
    "copy.7z": (["-m0=Copy", "-ms=off"], ALL),
    "ppmd.7z": (["-m0=PPMd", "-ms=off"], ALL),
    "ppmd-solid.7z": (["-m0=PPMd", "-ms=on"], ALL),
    "bcj-ppmd-solid.7z": (["-m0=BCJ", "-m1=PPMd", "-ms=on"], ALL),
    "arm-ppmd.7z": (["-m0=ARM", "-m1=PPMd", "-ms=off"], LARGER),
    "arm64-copy.7z": (["-m0=ARM64", "-m1=Copy", "-ms=off"], LARGER),
    "lzma.7z": (["-m0=LZMA", "-ms=off"], ALL),
    "lzma2.7z": (["-m0=LZMA2", "-ms=off"], ALL),
    "bzip2.7z": (["-m0=BZip2", "-ms=off"], ALL),
    "deflate.7z": (["-m0=Deflate", "-ms=off"], ALL),
    "delta-copy.7z": (["-m0=Delta:4", "-m1=Copy", "-ms=off"], ALL),
    "delta.7z": (["-m0=Delta:4", "-ms=off"], ALL),
    "bcj-delta-ppmd.7z": (["-m0=BCJ", "-m1=Delta:4", "-m2=PPMd", "-ms=off"], ALL),
}

COMMON = ["-t7z", "-mhc=off", "-mtm=off", "-mtc=off", "-mta=off", "-mmt=off", "-bd", "-bso0", "-bsp0"]


def words(size, seed):
    rng = random.Random(seed)
    vocabulary = ["archive", "member", "header", "stream", "folder", "packed", "coder", "seek",
                  "the", "of", "and", "a", "to", "in", "is", "7-Zip", "libarchive", "Crate"]
    text = ""
    while len(text) < size:
        text += rng.choice(vocabulary) + (".\n" if rng.random() < 0.1 else " ")
    return text[:size].encode()


def noise(size, seed):
    rng = random.Random(seed)
    return bytes(rng.randrange(256) for _ in range(size))


MEMBERS = {
    "a.txt": b"hello\n",
    "words.txt": words(3000, 1),
    "noise.bin": noise(1500, 2),
    "empty.txt": b"",
    "dir/in.txt": b"inner\n" * 50,
}


def write_members(root):
    os.mkdir(os.path.join(root, "dir"))
    for name, data in MEMBERS.items():
        path = os.path.join(root, name)
        with open(path, "wb") as f:
            f.write(data)
        os.chmod(path, 0o644)
    os.chmod(os.path.join(root, "dir"), 0o755)


def check_extraction(archive, names, work):
    out = tempfile.mkdtemp(dir=work)
    subprocess.run(["7z", "t", "-bso0", "-bsp0", archive], check=True, stdin=subprocess.DEVNULL)
    subprocess.run(["7z", "x", "-bso0", "-bsp0", "-o" + out, archive], check=True, stdin=subprocess.DEVNULL)
    for name, data in MEMBERS.items():
        if name.split("/")[0] not in names:
            continue
        with open(os.path.join(out, name), "rb") as f:
            if f.read() != data:
                sys.exit(f"{archive}: 7z extracts {name} differently")


def main():
    with tempfile.TemporaryDirectory() as work:
        src = os.path.join(work, "in")
        os.mkdir(src)
        write_members(src)
        for archive, (options, names) in ARCHIVES.items():
            path = os.path.join(HERE, archive)
            if os.path.exists(path):
                os.remove(path)
            subprocess.run(["7z", "a", *COMMON, *options, path, *names], cwd=src, check=True,
                           stdin=subprocess.DEVNULL)
            check_extraction(path, names, work)
    for name, data in MEMBERS.items():
        print(f"{name} {len(data)} 0x{zlib.crc32(data):08X}")


if __name__ == "__main__":
    main()
