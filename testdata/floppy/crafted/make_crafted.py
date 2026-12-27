#!/usr/bin/env python3
"""Regenerate the crafted FAT images in this directory: python3 -I make_crafted.py

Each image is a small, deliberately broken (or, for valid.img, deliberately awkward) FAT12 or
FAT16 volume. Images are cut after the last cluster they use; the boot sector still declares the
full volume, as trimmed floppy images do.

Cluster numbers past the volume, and offsets that do not fit in 32 bits:
  oob.img         FAT12, 4096-byte sectors, 128 sectors per cluster (512 KiB clusters) and only
                  16 sectors, so there are no data clusters. The root file A starts at cluster
                  8193, whose offset is about 4 GiB; in 32 bits it wrapped back into the image.
                  Byte for byte the image review tooling first used (16 KiB).
  oob-file.img    The same geometry with 131 sectors, so there is one data cluster and a chain
                  bound alone does not stop cluster 8193; the root file is "beyond the end.bin".
  oob-dir.img     The volume of oob-file.img; the root holds the subdirectory "Sub directory"
                  at cluster 8193 instead of a file, and the empty file KEEP.TXT.
  oob16.img       FAT16 with the same 512 KiB clusters and 8200 of them, so cluster 8193 is a
                  valid number whose data lies about 4 GiB in, past the end of the image. The
                  root file is "long name.bin".
  oob16-dir.img   The same volume with the subdirectory "Sub directory" at cluster 8193 and
                  the empty file KEEP.TXT.
  wrap16.img      FAT16, 1024-byte sectors, 128 sectors per cluster (128 KiB clusters), 32800
                  clusters. The root file "wrapped cluster.bin" starts at cluster 32770, exactly
                  4 GiB after cluster 2, which the image holds; in 32 bits the two coincide.

Directory loops and cluster chains that never end:
  loop2.img       FAT12; the root holds two subdirectories D0 and D1 at cluster 2, and cluster 2
                  holds the same two entries, so each directory contains itself twice.
  loop-deep.img   FAT12; "First level" (cluster 2) holds "Second level" (cluster 3), which holds
                  BACK, pointing at cluster 2 again.
  cycle8.img      FAT12 with 4 KiB clusters; the root subdirectory SUB starts at cluster 2 and
                  the FAT links 2 -> 3 -> 3.
  cycle16.img     FAT16; the root subdirectory "Cycling directory" starts at cluster 2 and the FAT
                  links 2 -> 3 -> 4 -> 3, a loop that does not return to the first cluster.
  cycle-file.img  FAT12 with four clusters; the root file "looping file.bin" (2048 bytes, four
                  clusters) starts at cluster 2 and the FAT links 2 -> 3 -> 4 -> 3. Clusters
                  hold their own number.
  shared-cycle.img  FAT12 with 70 clusters, each holding its own number; the image ends after
                  cluster 70. The FAT links a 64-cluster cycle 2 -> 3 -> ... -> 65 -> 2, a tail
                  66 -> 67 -> 68 -> 2 into it, 69 alone, and 70 -> 71, past the end. The root
                  holds 256 files C000.BIN to C255.BIN of 65 clusters starting around the cycle
                  (C<i> at cluster 2 + i % 64), then TAILLONG.BIN (66, 68 clusters), EXACT.BIN
                  (10, 64 clusters), SHORT.BIN (40, 1000 bytes), TAIL.BIN (66, 67 clusters),
                  TAILMID.BIN (67, 67 clusters), ONE.BIN (69, 300 bytes), ENDS.BIN (69, 1024
                  bytes), CUT.BIN (70, 1024 bytes), CUTLATE.BIN (70, 512 bytes), CUT2.BIN (as
                  CUT.BIN) and HUGE.BIN (2, 4 GiB - 1).
  mid-link.img    FAT12; Sub (clusters 2, 3, 4) holds A.TXT, LINK (a directory at cluster 3, a
                  later cluster of Sub) and Child (cluster 5) in cluster 2, B.TXT in cluster 3 and
                  C.TXT in cluster 4; Child holds UP (cluster 4) and D.TXT. LINK and UP only
                  list clusters again, they do not loop.
  mid-loop.img    FAT12; Sub (clusters 2, 3) holds A.TXT, then B.TXT and SELF at cluster 3, the
                  cluster holding SELF.
  dag.img         FAT12; D (cluster 2) holds F1.TXT and two subdirectories A and B at cluster 3,
                  which holds F2.TXT and A and B at cluster 4, and so on to F16.TXT: 16 files
                  reachable along 2^15 paths.

Damage a listing should survive:
  tail-loop.img   FAT12; "tail loop.bin" (1000 bytes, clusters 2 and 3) whose last cluster links
                  back to the first instead of ending the chain.
  damaged-flip.img   valid.img with bit 15 set in the cluster of "Sub Dir" (2 -> 32770).
  damaged-f6.img     valid.img with DEEP's cluster filled with 0xF6, as never-written sectors
                     read: sixteen subdirectory entries at cluster 0xF6F6.
  damaged-trunc.img  valid.img cut 100 bytes into the second cluster of "Sub Dir".
  crosslink.img      valid.img with a second root entry, ALIAS, for the cluster of "Sub Dir".

Long names and paths:
  lfn.img         FAT12; root files whose long names are damaged or at the limit: 21 parts
                  (TOOMANY.TXT), 20 parts holding 259 characters (OVERLONG.TXT), 20 parts holding
                  255 'c' (LONGEST.TXT), 100 unterminated first parts (MANY.TXT), 21 parts whose
                  first ends the name "short" (SHORTRUN.TXT), and runs that are broken: a wrong
                  checksum (BADSUM.TXT), parts 3 and 1 without 2 (GAP.TXT), parts 2 and 1
                  without the start flag (NOSTART.TXT), parts 3, 1, 2 (SWAPPED.TXT), parts 3
                  and 2 without 1 (PARTIAL.TXT), and part 1 with another checksum than part 2
                  (MIXSUM.TXT).
  deep-path.img   FAT12; 16 nested directories each named with 255 'p', the last holding X, so
                  the path of X is 4097 bytes.
  wide-path.img   FAT12; 15 such directories, the last holding 128 files F0000000 to F0000127
                  over five clusters: 3848-byte paths, about 0.5 MB of them from 20 KiB.

A valid volume with nested subdirectories:
  valid.img       FAT12 with a volume label, "Sub Dir" (two clusters, the second holding
                  LAST.TXT), "Sub Dir/hello world.txt" (600 bytes over two clusters),
                  "Sub Dir/DEEP/X.TXT" and the empty ROOT.TXT. fsck.fat -n accepts it and
                  mtools lists and copies the same files.
"""
import os, struct

HERE = os.path.dirname(os.path.abspath(__file__))


class Volume:
    def __init__(self, bps, spc, nfats, root_entries, spf, total, sectors, media=0xF0,
                 fat16=False, oem=b'', label=None):
        self.bps, self.spc, self.nfats, self.spf, self.fat16 = bps, spc, nfats, spf, fat16
        self.img = bytearray(sectors * bps)
        bs = bytearray(512)
        bs[0:3] = b'\xEB\x3C\x90'
        bs[3:3 + len(oem)] = oem
        total16, total32 = (total, 0) if total < 0x10000 else (0, total)
        # bytes/sector, sectors/cluster, reserved, FATs, root entries, total16, media,
        # sectors/FAT, sectors/track, heads, hidden sectors, total32
        struct.pack_into('<HBHBHHBHHHII', bs, 11, bps, spc, 1, nfats, root_entries, total16,
                         media, spf, 18, 2, 0, total32)
        if label:
            # Extended boot record: signature, serial number, label and type, then the marker.
            struct.pack_into('<BI11s8s', bs, 38, 0x29, 0x20251220, label, b'FAT12   ')
            bs[510:512] = b'\x55\xAA'
        self.img[0:512] = bs
        self.root = bps * (1 + nfats * spf)
        self.data = self.root + root_entries * 32
        self.link(0, (0xFF00 if fat16 else 0xF00) | media)
        self.link(1, 0xFFFF if fat16 else 0xFFF)

    def link(self, n, v):
        for f in range(self.nfats):
            base = self.bps * (1 + f * self.spf)
            if self.fat16:
                struct.pack_into('<H', self.img, base + 2 * n, v)
                continue
            off = base + (n // 2) * 3
            if n % 2 == 0:
                self.img[off] = v & 0xFF
                self.img[off + 1] = (self.img[off + 1] & 0xF0) | ((v >> 8) & 0x0F)
            else:
                self.img[off + 1] = (self.img[off + 1] & 0x0F) | ((v & 0x0F) << 4)
                self.img[off + 2] = (v >> 4) & 0xFF

    def end(self, n):
        self.link(n, 0xFFFF if self.fat16 else 0xFFF)

    def cluster(self, n):
        return self.data + (n - 2) * self.bps * self.spc

    def put(self, offset, entries):
        blob = b''.join(entries)
        self.img[offset:offset + len(blob)] = blob

    def write(self, name):
        with open(os.path.join(HERE, name), 'wb') as f:
            f.write(self.img)


def dirent(name83, attr, cluster, size=0, time=0x5000, date=0x5A21):
    e = bytearray(32)
    e[0:11] = name83
    e[11] = attr
    struct.pack_into('<HHHI', e, 22, time, date, cluster, size)
    return bytes(e)


def lfn(name, name83):
    """Long-name entries for name, in on-disk order (last part first)."""
    s = 0
    for c in name83:
        s = (((s & 1) << 7) + (s >> 1) + c) & 0xFF
    chars = [ord(c) for c in name] + [0]
    chars += [0xFFFF] * (-len(chars) % 13)
    parts = [chars[i:i + 13] for i in range(0, len(chars), 13)]
    out = []
    for seq, part in enumerate(parts, 1):
        e = bytearray(32)
        e[0] = seq | (0x40 if seq == len(parts) else 0)
        struct.pack_into('<5H', e, 1, *part[0:5])
        e[11] = 0x0F
        e[13] = s
        struct.pack_into('<6H', e, 14, *part[5:11])
        struct.pack_into('<2H', e, 28, *part[11:13])
        out.append(bytes(e))
    return out[::-1]


FILE, DIR, LABEL = 0x20, 0x10, 0x08


def named(name, name83, attr, cluster, size=0):
    return lfn(name, name83) + [dirent(name83, attr, cluster, size)]


def oob():
    # Must stay identical to the original reproducer, so it is written field by field.
    img = bytearray(16384)
    struct.pack_into('<3s', img, 0, b'\xEB\x3C\x90')
    struct.pack_into('<HBHBHHBHHHI', img, 11, 4096, 128, 1, 1, 128, 16, 0xF8, 1, 18, 2, 0)
    e = bytearray(32)
    e[0:11] = b'A          '
    e[11] = FILE
    struct.pack_into('<HI', e, 26, 8193, 16)
    img[8192:8224] = e
    with open(os.path.join(HERE, 'oob.img'), 'wb') as f:
        f.write(img)


def oob12(name, entries):
    v = Volume(4096, 128, 1, 128, 1, 3 + 128, 3, media=0xF8)
    v.put(v.root, entries)
    v.write(name)


def oob16(name, entries):
    # 8200 clusters of 512 KiB; the FAT needs 8202 * 2 bytes, five 4096-byte sectors.
    v = Volume(4096, 128, 1, 128, 5, 1 + 5 + 1 + 8200 * 128, 7, media=0xF8, fat16=True)
    v.put(v.root, entries)
    v.write(name)


def loop2():
    v = Volume(512, 1, 2, 16, 1, 5, 5)
    v.end(2)
    entries = [dirent(b'D%d         ' % i, DIR, 2) for i in range(2)]
    v.put(v.root, entries)
    v.put(v.cluster(2), entries)
    v.write('loop2.img')


def dot_entries(own, parent):
    return [dirent(b'.          ', DIR, own), dirent(b'..         ', DIR, parent)]


def loop_deep():
    v = Volume(512, 1, 2, 16, 1, 6, 6)
    v.end(2)
    v.end(3)
    v.put(v.root, named('First level', b'FIRSTL~1   ', DIR, 2))
    v.put(v.cluster(2), dot_entries(2, 0) + named('Second level', b'SECOND~1   ', DIR, 3)
          + [dirent(b'A       TXT', FILE, 0)])
    v.put(v.cluster(3), dot_entries(3, 2) + [dirent(b'BACK       ', DIR, 2)])
    v.write('loop-deep.img')


def cycle8():
    v = Volume(512, 8, 2, 16, 1, 1 + 2 + 1 + 2 * 8, 20)
    v.link(2, 3)
    v.link(3, 3)
    v.put(v.root, [dirent(b'SUB        ', DIR, 2)])
    v.write('cycle8.img')


def cycle16():
    # 4085 clusters is the smallest FAT16 volume; its FAT needs 16 sectors.
    v = Volume(512, 1, 1, 16, 16, 1 + 16 + 1 + 4085, 1 + 16 + 1 + 3, media=0xF8, fat16=True)
    v.link(2, 3)
    v.link(3, 4)
    v.link(4, 3)
    v.put(v.root, named('Cycling directory', b'CYCLIN~1   ', DIR, 2))
    v.write('cycle16.img')


def cycle_file():
    # Cluster 5 is unused, so the volume holds as many clusters as the file needs.
    v = Volume(512, 1, 2, 16, 1, 8, 8)
    v.link(2, 3)
    v.link(3, 4)
    v.link(4, 3)
    for n in (2, 3, 4):
        v.img[v.cluster(n):v.cluster(n) + 512] = bytes([n]) * 512
    v.put(v.root, named('looping file.bin', b'LOOPIN~1BIN', FILE, 2, 2048))
    v.write('cycle-file.img')


def shared_cycle():
    # One FAT sector and 272 root entries (17 sectors) put cluster 2 at sector 19; the volume
    # declares clusters 2 to 71 and the image ends after cluster 70.
    v = Volume(512, 1, 1, 272, 1, 19 + 70, 19 + 69)
    for n in range(2, 65):
        v.link(n, n + 1)
    v.link(65, 2)
    v.link(66, 67)
    v.link(67, 68)
    v.link(68, 2)
    v.end(69)
    v.link(70, 71)
    v.end(71)
    for n in range(2, 71):
        v.img[v.cluster(n):v.cluster(n) + 512] = bytes([n]) * 512
    entries = [dirent(b'C%03d    BIN' % i, FILE, 2 + i % 64, 65 * 512) for i in range(256)]
    for name, cluster, size in ((b'TAILLONG', 66, 68 * 512), (b'EXACT', 10, 64 * 512),
                                (b'SHORT', 40, 1000), (b'TAIL', 66, 67 * 512),
                                (b'TAILMID', 67, 67 * 512), (b'ONE', 69, 300),
                                (b'ENDS', 69, 1024), (b'CUT', 70, 1024), (b'CUTLATE', 70, 512),
                                (b'CUT2', 70, 1024), (b'HUGE', 2, 0xFFFFFFFF)):
        entries.append(dirent(name.ljust(8) + b'BIN', FILE, cluster, size))
    v.put(v.root, entries)
    v.write('shared-cycle.img')


def wrap16():
    # The FAT needs 32802 * 2 bytes, 65 sectors; the image ends after cluster 2.
    v = Volume(1024, 128, 1, 32, 65, 1 + 65 + 1 + 32800 * 128, 1 + 65 + 1 + 128, media=0xF8,
               fat16=True)
    v.end(2)
    v.end(32770)
    v.put(v.root, named('wrapped cluster.bin', b'WRAPPE~1BIN', FILE, 32770, 16))
    v.img[v.cluster(2):v.cluster(2) + 16] = b'CLUSTER-2-DATA!!'
    v.write('wrap16.img')


def dag():
    levels = 16
    v = Volume(512, 1, 2, 16, 1, 1 + 2 + 1 + levels, 1 + 2 + 1 + levels)
    v.put(v.root, [dirent(b'D          ', DIR, 2)])
    for i in range(1, levels + 1):
        c = i + 1
        v.end(c)
        entries = [dirent(b'F%-7dTXT' % i, FILE, 0)]
        if i < levels:
            entries += [dirent(b'A          ', DIR, c + 1), dirent(b'B          ', DIR, c + 1)]
        v.put(v.cluster(c), entries)
    v.write('dag.img')


def mid_link():
    v = Volume(512, 1, 2, 16, 1, 1 + 2 + 1 + 4, 1 + 2 + 1 + 4)
    v.link(2, 3)
    v.link(3, 4)
    v.end(4)
    v.end(5)
    v.put(v.root, [dirent(b'SUB        ', DIR, 2)])
    v.put(v.cluster(2), dot_entries(2, 0) + [dirent(b'A       TXT', FILE, 0),
          dirent(b'LINK       ', DIR, 3), dirent(b'CHILD      ', DIR, 5)]
          + [b'\xE5' + bytes(31)] * 11)
    v.put(v.cluster(3), [dirent(b'B       TXT', FILE, 0)] + [b'\xE5' + bytes(31)] * 15)
    v.put(v.cluster(4), [dirent(b'C       TXT', FILE, 0)])
    v.put(v.cluster(5), dot_entries(5, 2) + [dirent(b'UP         ', DIR, 4),
          dirent(b'D       TXT', FILE, 0)])
    v.write('mid-link.img')

    v = Volume(512, 1, 2, 16, 1, 1 + 2 + 1 + 2, 1 + 2 + 1 + 2)
    v.link(2, 3)
    v.end(3)
    v.put(v.root, [dirent(b'SUB        ', DIR, 2)])
    v.put(v.cluster(2), dot_entries(2, 0) + [dirent(b'A       TXT', FILE, 0)]
          + [b'\xE5' + bytes(31)] * 13)
    v.put(v.cluster(3), [dirent(b'B       TXT', FILE, 0), dirent(b'SELF       ', DIR, 3)])
    v.write('mid-loop.img')


def tail_loop():
    v = Volume(512, 1, 2, 16, 1, 6, 6)
    v.link(2, 3)
    v.link(3, 2)
    v.img[v.cluster(2):v.cluster(2) + 1000] = bytes((i * 13 + 5) & 0xFF for i in range(1000))
    v.put(v.root, named('tail loop.bin', b'TAILLO~1BIN', FILE, 2, 1000))
    v.write('tail-loop.img')


def lfn_images():
    v = Volume(512, 1, 2, 208, 1, 1 + 2 + 13 + 1, 1 + 2 + 13 + 1)
    unterminated = bytearray(32)
    unterminated[0] = 1
    unterminated[11] = 0x0F
    for off, count in ((1, 5), (14, 6), (28, 2)):
        struct.pack_into('<%dH' % count, unterminated, off, *[ord('m')] * count)
    v.put(v.root, named('t' * 272, b'TOOMANY TXT', FILE, 0)
          + named('o' * 259, b'OVERLONGTXT', FILE, 0)
          + named('c' * 255, b'LONGEST TXT', FILE, 0)
          + [bytes(unterminated)] * 100 + [dirent(b'MANY    TXT', FILE, 0)]
          + lfn('x' * 13 * 20, b'SHORTRUNTXT')[:20] + [b'\x01' + lfn('short', b'SHORTRUNTXT')[0][1:]]
          + [dirent(b'SHORTRUNTXT', FILE, 0)]
          + [e[:13] + bytes([e[13] ^ 0x55]) + e[14:] for e in lfn('b' * 20, b'BADSUM  TXT')]
          + [dirent(b'BADSUM  TXT', FILE, 0)]
          + lfn('g' * 30, b'GAP     TXT')[0::2] + [dirent(b'GAP     TXT', FILE, 0)]
          + [bytes([e[0] & 0x3F]) + e[1:] for e in lfn('n' * 20, b'NOSTART TXT')]
          + [dirent(b'NOSTART TXT', FILE, 0)]
          + [lfn('s' * 30, b'SWAPPED TXT')[i] for i in (0, 2, 1)] + [dirent(b'SWAPPED TXT', FILE, 0)]
          + lfn('p' * 30, b'PARTIAL TXT')[:2] + [dirent(b'PARTIAL TXT', FILE, 0)]
          + [e if e[0] & 0x40 else e[:13] + bytes([e[13] ^ 0x55]) + e[14:]
             for e in lfn('m' * 20, b'MIXSUM  TXT')]
          + [dirent(b'MIXSUM  TXT', FILE, 0)])
    v.write('lfn.img')


def deep(name, levels, files):
    # Two-sector clusters hold the 20 long-name parts, the short entry and the dot entries. The
    # last directory continues into consecutive clusters when its files need them.
    extra = (2 + len(files) + 31) // 32 - 1
    clusters = levels + extra
    v = Volume(512, 2, 2, 32, 1, 1 + 2 + 2 + 2 * clusters, 1 + 2 + 2 + 2 * clusters)
    parent = 0
    for i in range(levels):
        c = i + 2
        v.end(c)
        entry = named('p' * 255, b'P%-7d   ' % i, DIR, c)
        v.put(v.root if i == 0 else v.cluster(c - 1) + 64, entry)
        v.put(v.cluster(c), dot_entries(c, parent))
        parent = c
    for c in range(levels + 1, levels + 1 + extra):
        v.link(c, c + 1)
    v.end(levels + 1 + extra)
    v.put(v.cluster(levels + 1) + 64, [dirent(f, FILE, 0) for f in files])
    v.write(name)


def valid():
    # Clusters: 2-3 "Sub Dir", 4-5 hello world.txt, 6 DEEP, 7 LAST.TXT, 8 X.TXT; 16 in all.
    v = Volume(512, 1, 2, 16, 1, 1 + 2 + 1 + 16, 20, oem=b'MSWIN4.1', label=b'CRAFTED    ')
    for n, nxt in ((2, 3), (4, 5)):
        v.link(n, nxt)
    for n in (3, 5, 6, 7, 8):
        v.end(n)
    v.put(v.root, [dirent(b'CRAFTED    ', LABEL, 0)] + named('Sub Dir', b'SUBDIR     ', DIR, 2)
          + [dirent(b'ROOT    TXT', FILE, 0)])
    hello = bytes((i * 7 + 3) & 0xFF for i in range(600))
    v.put(v.cluster(2), dot_entries(2, 0) + named('hello world.txt', b'HELLOW~1TXT', FILE, 4, 600)
          + [dirent(b'DEEP       ', DIR, 6)] + [b'\xE5' + bytes(31)] * 10)
    v.put(v.cluster(3), [dirent(b'LAST    TXT', FILE, 7, 5)])
    v.img[v.cluster(4):v.cluster(4) + 600] = hello
    v.put(v.cluster(6), dot_entries(6, 2) + [dirent(b'X       TXT', FILE, 8, 3)])
    v.img[v.cluster(7):v.cluster(7) + 5] = b'last\n'
    v.img[v.cluster(8):v.cluster(8) + 3] = b'xyz'
    v.write('valid.img')
    base = bytes(v.img)
    subdir = v.root + 2 * 32  # label, long name, then the short entry of "Sub Dir"

    struct.pack_into('<H', v.img, subdir + 26, 2 | 0x8000)
    v.write('damaged-flip.img')

    v.img[:] = base
    v.img[v.cluster(6):v.cluster(7)] = b'\xF6' * 512
    v.write('damaged-f6.img')

    v.img = bytearray(base[:v.cluster(3) + 100])
    v.write('damaged-trunc.img')

    v.img = bytearray(base)
    v.put(v.root + 4 * 32, [dirent(b'ALIAS      ', DIR, 2)])
    v.write('crosslink.img')


oob()
oob12('oob-file.img', named('beyond the end.bin', b'BEYOND~1BIN', FILE, 8193, 16))
oob12('oob-dir.img', named('Sub directory', b'SUBDIR~1   ', DIR, 8193)
      + [dirent(b'KEEP    TXT', FILE, 0)])
oob16('oob16.img', named('long name.bin', b'LONGNA~1BIN', FILE, 8193, 16))
oob16('oob16-dir.img', named('Sub directory', b'SUBDIR~1   ', DIR, 8193)
      + [dirent(b'KEEP    TXT', FILE, 0)])
wrap16()
loop2()
loop_deep()
cycle8()
cycle16()
cycle_file()
shared_cycle()
dag()
mid_link()
tail_loop()
lfn_images()
deep('deep-path.img', 16, [b'X          '])
deep('wide-path.img', 15, [b'F%07d   ' % i for i in range(128)])
valid()
