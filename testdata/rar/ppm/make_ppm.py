#!/usr/bin/env python3
"""Regenerate the raw RAR 2.9 PPM streams here: python3 -I make_ppm.py <libarchive source dir>

The encoder is libarchive's PPMd var.H model (libarchive/archive_ppmd7.c, the model unrar
decodes) with its 7-Zip range encoder replaced by the carryless one RAR uses. A C compiler
(cc) builds it in a temporary directory. The texts are deterministic, so the streams are too.

Each block starts with the PPM flags byte (0x20 resets the model and is followed by the
model size in MiB minus one), then the range-coded symbols and four flush bytes. One model
runs through all the blocks, as in a RAR 2.9 file:

  a.ppm  reset, order 64, 1 MiB: 60,000 bytes of words. The model fills its memory, so the
         decoder glues and splits free blocks, takes units from the text area and restarts
         when an allocation fails (the text area never fills).
  b.ppm  continues the model of a.ppm: 20,000 more bytes of words
  c.ppm  reset, order 4, 1 MiB again (the decoder keeps its memory): 20,000 bytes of small
         binary values
  d.ppm  continues the order-2, 1 MiB model a decoder starts after an error (cleanup):
         10,000 bytes of words
  e.ppm  reset, order 64, 1 MiB: 45,000 random symbols 0 to 2. Units taken from the text
         area meet the text at symbol 43,756, and the model restarts there. No allocation
         fails in that step, so a decoder without the text test writes on into its units
         and decodes the rest from a different model.
  f.ppm  reset, order 64, 1 MiB: 12 symbols, then an escape out of the order-0 context,
         PPMd's end marker, which RAR never writes; a corrupt stream decodes into it the
         same way. unrar's model stops after the 12 symbols. Read as a context, the start
         of the text area (the 12 symbols) has 256 symbols and a suffix 4 GiB away.

The script prints each block's size and the CRC-32 of its text for the test.
"""
import os
import random
import shutil
import subprocess
import sys
import tempfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))

# RAR 2.9 uses Subbotin's carryless range coding for PPM blocks.
RAR_ENCODER = r'''
static void Ppmd7z_RangeEnc_Init(CPpmd7z_RangeEnc *p)
{
  p->Low = 0;
  p->Range = 0xFFFFFFFF;
}

static void RarEnc_Normalize(CPpmd7z_RangeEnc *p)
{
  UInt32 low = (UInt32)p->Low, range = p->Range;
  while ((low ^ (low + range)) < (1u << 24) ||
         (range < (1u << 15) && ((range = (0u - low) & ((1u << 15) - 1)), 1)))
  {
    p->Stream->Write(p->Stream, (Byte)(low >> 24));
    range <<= 8;
    low <<= 8;
  }
  p->Low = low;
  p->Range = range;
}

static void RangeEnc_Encode(CPpmd7z_RangeEnc *p, UInt32 start, UInt32 size, UInt32 total)
{
  UInt32 low = (UInt32)p->Low;
  low += start * (p->Range /= total);
  p->Low = low;
  p->Range *= size;
  RarEnc_Normalize(p);
}

static void RangeEnc_EncodeBit_0(CPpmd7z_RangeEnc *p, UInt32 size0)
{
  RangeEnc_Encode(p, 0, size0, PPMD_BIN_SCALE);
}

static void RangeEnc_EncodeBit_1(CPpmd7z_RangeEnc *p, UInt32 size0)
{
  RangeEnc_Encode(p, size0, PPMD_BIN_SCALE - size0, PPMD_BIN_SCALE);
}

static void Ppmd7z_RangeEnc_FlushData(CPpmd7z_RangeEnc *p)
{
  unsigned i;
  UInt32 low = (UInt32)p->Low;
  for (i = 0; i < 4; i++)
  {
    p->Stream->Write(p->Stream, (Byte)(low >> 24));
    low <<= 8;
  }
}

'''

# encode <mode> <order code> <mb> <text> <out> <end> ...; mode is reset, continue or cleanup;
# end 1 appends an end marker.
DRIVER = r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "archive_ppmd7_private.h"

typedef struct { IByteOut p; FILE *f; } Out;
static void out_write(void *pp, Byte b) { fputc(b, ((Out *)pp)->f); }

static unsigned order_of(unsigned code)
{
  unsigned order = (code & 0x1f) + 1;
  return order > 16 ? 16 + (order - 16) * 3 : order;
}

int main(int argc, char **argv)
{
  CPpmd7 model;
  UInt32 size = 0;
  int i;
  __archive_ppmd7_functions.Ppmd7_Construct(&model);
  for (i = 1; i + 5 < argc; i += 6)
  {
    const char *mode = argv[i];
    unsigned code = (unsigned)atoi(argv[i + 1]), mb = (unsigned)atoi(argv[i + 2]);
    FILE *text = fopen(argv[i + 3], "rb");
    Out out;
    CPpmd7z_RangeEnc rc;
    int c;
    out.p.a = 0;
    out.p.Write = out_write;
    out.f = fopen(argv[i + 4], "wb");
    if (!text || !out.f) return 1;
    if (strcmp(mode, "continue") != 0)
    {
      UInt32 want = strcmp(mode, "cleanup") == 0 ? 1u << 20 : (mb + 1) << 20;
      if (want != size)
      {
        __archive_ppmd7_functions.Ppmd7_Free(&model);
        if (!__archive_ppmd7_functions.Ppmd7_Alloc(&model, want)) return 1;
        size = want;
      }
      __archive_ppmd7_functions.Ppmd7_Init(&model, strcmp(mode, "cleanup") == 0 ? 2 : order_of(code));
    }
    if (strcmp(mode, "reset") == 0)
    {
      fputc((int)(0x20 | code), out.f);
      fputc((int)mb, out.f);
    }
    else
      fputc((int)code, out.f);
    rc.Stream = &out.p;
    __archive_ppmd7_functions.Ppmd7z_RangeEnc_Init(&rc);
    while ((c = fgetc(text)) != EOF)
      __archive_ppmd7_functions.Ppmd7_EncodeSymbol(&model, &rc, c);
    if (atoi(argv[i + 5]))
      __archive_ppmd7_functions.Ppmd7_EncodeSymbol(&model, &rc, -1);
    __archive_ppmd7_functions.Ppmd7z_RangeEnc_FlushData(&rc);
    fclose(text);
    fclose(out.f);
  }
  __archive_ppmd7_functions.Ppmd7_Free(&model);
  return 0;
}
'''


def words(seed, size):
    rng = random.Random(seed)
    vocabulary = [''.join(chr(97 + rng.randrange(26)) for _ in range(rng.randrange(2, 11)))
                  for _ in range(3000)]
    out = bytearray()
    while len(out) < size:
        out += vocabulary[min(rng.randrange(3000), rng.randrange(3000))].encode()
        out += b'\n' if rng.randrange(12) == 0 else b' '
    return bytes(out[:size])


def small_values(seed, size):
    rng = random.Random(seed)
    return bytes(rng.randrange(32) if rng.randrange(4) else rng.randrange(256) for _ in range(size))


def symbols(seed, size, count):
    rng = random.Random(seed)
    return bytes(rng.randrange(count) for _ in range(size))


# num_stats 256 in the first two bytes, the suffix in bytes 8 to 11
ROOT_ESCAPE_TEXT = b'\x00\x01' + bytes(6) + b'\xf0\xff\xff\xff'

# name, mode, order code, model MiB - 1, text, end marker
BLOCKS = [
    ('a', 'reset', 31, 0, words(1, 60000), False),
    ('b', 'continue', 31, 0, words(2, 20000), False),
    ('c', 'reset', 3, 0, small_values(3, 20000), False),
    ('d', 'cleanup', 1, 0, words(4, 10000), False),
    ('e', 'reset', 31, 0, symbols(30, 45000, 3), False),
    ('f', 'reset', 31, 0, ROOT_ESCAPE_TEXT, True),
]


def build_encoder(libarchive, work):
    source = os.path.join(libarchive, 'libarchive')
    for name in ('archive_ppmd7.c', 'archive_ppmd7_private.h', 'archive_ppmd_private.h'):
        shutil.copy(os.path.join(source, name), work)
    model = os.path.join(work, 'archive_ppmd7.c')
    text = open(model).read()
    start = text.index('static void Ppmd7z_RangeEnc_Init(CPpmd7z_RangeEnc *p)')
    end = text.index('#define MASK(sym)', start)
    text = text[:start] + RAR_ENCODER + text[end:]
    text = text.replace('#include "archive_platform.h"', '#include <stdint.h>\n#include <string.h>')
    open(model, 'w').write(text)
    common = os.path.join(work, 'archive_ppmd_private.h')
    text = open(common).read().replace('#include "archive_read_private.h"', '#include <stdint.h>')
    open(common, 'w').write(text)
    open(os.path.join(work, 'encode.c'), 'w').write(DRIVER)
    encoder = os.path.join(work, 'encode')
    subprocess.run(['cc', '-O2', '-w', '-D__LIBARCHIVE_BUILD', '-I', work, model,
                    os.path.join(work, 'encode.c'), '-o', encoder], check=True)
    return encoder


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with tempfile.TemporaryDirectory() as work:
        encoder = build_encoder(sys.argv[1], work)
        args = [encoder]
        for name, mode, code, mb, text, end in BLOCKS:
            path = os.path.join(work, name + '.txt')
            open(path, 'wb').write(text)
            args += [mode, str(code), str(mb), path, os.path.join(HERE, name + '.ppm'), str(int(end))]
        subprocess.run(args, check=True)
    for name, mode, code, mb, text, end in BLOCKS:
        marker = ', end marker' if end else ''
        print(f'{name}.ppm {mode:8} {len(text):6} symbols{marker}, CRC-32 {zlib.crc32(text):08X}')


if __name__ == '__main__':
    main()
