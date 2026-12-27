# Binary I/O in Crate

[Neutrino CMake](#neutrino-cmake-integration) supplies `neutrino::bstream` to
Crate's implementation. Keep the public headers independent of the reader library.

## Choosing a reader

Use `bstream::span_reader` on the smallest known record. Check offsets and
lengths before making a subspan. A view borrows its storage, so keep the owner
alive through extraction. For example, StuffIt owns bytes copied from a stream.
Crate's `read_stream` uses `stream_copier` and preserves the stream error check.

This example reads the little-endian cabinet size after the caller has checked
the signature. CAB maps a short header to `TruncatedArchive`. Other formats
may map the same exception to a different Crate error at the record boundary.

```cpp
#include <bstream/span_reader.hh>
#include <crate/core/error.hh>
#include <crate/core/types.hh>

crate::result_t<crate::u32> cabinet_size(crate::byte_span header) try {
    bstream::span_reader in(header, bstream::endian::little);
    in.skip(8);
    return in.read<crate::u32>();
} catch (const bstream::eof_error&) {
    return crate::make_unexpected(crate::error{crate::error_code::TruncatedArchive});
}
```

Use `incremental_bit_reader` as a decoder member for input that arrives in
chunks. Byte order assembles each word. Bit order selects the first bit within
that word. LZX consumes the high bit of each little-endian 16-bit word first.
For example, the bytes `34 12` form `0x1234`, so a four-bit read returns 1.

```cpp
#include <bstream/incremental_bit_reader.hh>
#include <cstdint>

using lzx_bits = bstream::incremental_bit_reader<
    16, bstream::endian::little, bstream::bit_order::msb_first>;

bool read_tag(lzx_bits& bits, const std::uint8_t*& p, const std::uint8_t* end,
              std::uint32_t& tag) {
    return bits.try_read_bits(p, end, 4, tag);
}
```

Always count bytes copied from the chunk, even on a short peek. A failed read
preserves the field and its output value. Retry `need_input` with the next
chunk and the same reader. The codec decides how to handle final input.
Widths above 32 return `invalid_width`. For compound fields, peek the entire
field or save the next state before requesting more input. Crate owns Huffman
tables, dictionary updates, termination rules and errors.

## Reader inventory

ACE, ARC, CAB, ZIP and ZIP64, CHM, ARJ, ZOO, HA, HYP, LHA and the KWAJ header
use little-endian record readers. ARC bounds each header by its method, since
method 1 leaves out the original size, and reads a squeezed member's node table
before its codes. ACE bounds each block before reading optional
strings and uses the low half of its unfinalized CRC for file headers. LHA
level 1 counts extensions in the packed size. Levels 2 and 3 use two-byte
and four-byte extension lengths respectively. Both use 0xff as a directory
separator. StuffIt uses big-endian records. A ZIP signature search still
scans backwards. CHM bounds directory entries to a page and ARJ bounds
extensions to a member.

| Shared bit input | Refill and restart policy | Test under `test/` |
| --- | --- | --- |
| LZX | Little-endian 16-bit words, MSB first. Align before raw blocks, read three 32-bit offsets separately and copy literal bytes in wire order. | `test_lzx_quantum_streaming.cc`, `test_cab.cc` |
| ACE | Little-endian 32-bit words, MSB first. Preserve partial words and resume tree runs and delta fields. | `test_ace.cc` |
| ARJ method 4, LZH, LHA including LH1 (also StuffIt method 5), LZS and LHark, StuffIt Huffman | MSB-first bytes. Resume incomplete fields or tree nodes. Huffman lookahead can use a complete short code already buffered. | `test_arj.cc`, `test_lha.cc`, `test_stuffit.cc`, `test_huffman.cc` |
| RAR 2.9 and RAR 5 | MSB-first bytes. The private RAR adapter tracks logical consumption and permits zero-extended lookahead at final input or a declared block boundary. | `test_rar_streaming.cc`, `test_rar_corpus.cc` |
| StuffIt method 13 | LSB-first bytes. Decoder state handles block alignment, end markers and run counts. | `test_stuffit.cc` |
| StuffIt method 14 | LSB-first bytes; codes arrive high bit first. A 10-bit lookup when the bits are there, else bit by bit, resuming a partial code; table values, pending meta-table headers and block alignment live in decoder state. | `test_stuffit.cc` |
| ARC and ZOO LZW | LSB-first bytes. Read complete codes and keep residual bits across width changes and dictionary resets. | `test_lzw_streaming.cc` |
| KWAJ LZSS | LSB-first bytes. Resume each flag, literal, length and offset separately. | `test_lzss.cc` |
| Quantum | MSB-first bytes. The codec supplies final zeros and saves a pending renormalization bit. | `test_lzx_quantum_streaming.cc` |

The shared reader supplies real input bits. ARC crunched data uses a 12-bit
dictionary and passes the expanded bytes through RLE90, including escapes and
runs that cross calls. Squashed ARC uses 13 bits. ZOO reserves code 257 for
the end marker and starts the dictionary at 258. ARC starts at 257.

RAR needs real bytes for the 2.9 mode selection and the RAR 5 block header.
During payload decoding an intermediate short chunk suspends the read. The
RAR 5 decoder checks the valid bit count in the last byte and limits refill
to the current block. RAR 2.9 PPM still requires the complete input and uses
the original buffer at the logical bit position.

### Remaining format-specific input

| Codec | Why the local reader remains | Test under `test/` |
| --- | --- | --- |
| RNC 1 | LSB-first little-endian 16-bit words with a second, speculative word. Missing bytes read as zero. Interleaved literals replace the speculative word. | `test_rnc.cc` |
| RNC 2 | MSB-first bytes without synthetic padding. Nested branches and raw literals share a cursor and need explicit restart points before changing refill behavior. | `test_rnc.cc` |
| HA | MSB-first bytes with final zero padding. A short arithmetic operation restores the input position and range state together. | `test_ha.cc` |
| HYP HP | LSB-first bytes from an owned buffer. Short fields roll back the byte and bit positions together without padding. | `test_hyp.cc` |
| StuffIt LZW | LSB-first groups of as many bytes as the code width. Clear and width changes discard the rest of the group. Only complete codes count. | `test_stuffit.cc` |
| StuffIt Arsenic | MSB-first bytes prefetched to 24 bits. Arithmetic decoding uses zero extension and saves partial model and field state. | `test_stuffit.cc` |
| DIET | LSB-first little-endian 16-bit words. Discard the initial synthetic bit. The last bit and the next full word must advance together around raw literals. | `test_diet.cc` |
| Explode | LSB-first rolling byte lookahead begins in the third header byte. Table steps require the next real byte before discarding bits. | `test_explode.cc` |
| SZDD LZSS | LSB-first flag bytes interleaved with literal or match bytes. The flag index advances per item and unused final flags need no refill. | `test_szdd.cc` |
| RAR 1.5 | MSB-first bytes in a 64-bit buffer. An item, with the flag byte it may need, takes at most 47 bits, so the decoder starts one only when that many are buffered or the input is final, and never resumes inside an item. Past the end it counts the zero bits it reads, which decide where a damaged member stops. | `test_rar_streaming.cc`, `test_rar_corpus.cc` |
| RAR 2.0 | MSB-first bytes in a 64-bit buffer. An LZ item takes at most 51 bits and an audio item 15, so the decoder starts one only when that many are buffered or the input is final; a table header is read field by field and resumes between them. Past the end it counts the zero bits it reads, which decide where a damaged member stops and whether a member's last bytes hold a trailing table header. | `test_rar_streaming.cc`, `test_rar_corpus.cc` |

External codec libraries keep their own readers. DEFLATE, zlib, gzip, MSZIP
and KWAJ method 4 share Crate's own inflater (`compression/inflate.cc`,
behind the private `detail::deflate_stream`), which keeps its own LSB-first
bit buffer so a code can continue across input splits. MSZIP frames continue
one 32 KiB history across frames, and the inflater checks every distance
against the output since the last reset. XZ and LZMA-Alone share a private
liblzma driver with separate initializers. RAR5 headers use a private
variable-integer reader that advances over up to ten available bytes and
returns zero on incomplete input. That cursor and error convention belongs
to the RAR parser. Quick Open records are skipped by their declared size.
Test bit writers continue to encode records independently.

The public constexpr conversions in `include/crate/core/types.hh` remain available.
The following files under `src/crate/` still call them directly.

| Files | Reason |
| --- | --- |
| `compression/rar_filters.cc` | x86 filter operands inside a decoded block |
| `compression/szdd.cc` | Fixed probe in a buffered header |
| `formats/rar.cc` | Fixed fields in several generations of variable-length headers |
| `formats/zip.cc` | Backwards end-of-directory signature probe |
| `fs/fat_bpb.cc`, `fs/fat_directory.cc`, `fs/fat_table.cc` | Fixed disk offsets and packed FAT entries |

## Input ownership and decoder completion

Path opens use a sized Crate input and reject premature EOF with
`ReadError`. Stream opens use `bstream::stream_copier` from the current
position through EOF. Seekable inputs can reserve storage in advance. The
archive takes ownership before parsing, so callers may close the stream.
Span opens copy the input once. Two formats have different lifetime rules.

* Keep the source of a StuffIt span alive while reading the archive. Its
  stream overload stores the bytes and rebinds its view after moving them.
* Keep a libarchive input stream open and seekable for callback reads.
  The path and span overloads own the data.

RAR owns the first volume and each provider response. Public compressed sizes
include all available contiguous parts. The first part determines the offset.
RAR5 Unix timestamps still have no conversion to the public local DOS date.
Hard links and file copies resolve to the first member with the matching raw
name. Only referenced targets are cached, by index. Solid extraction commits
decoder history after the size and applicable checksum checks succeed. A
failed replay discards the partial history.

CAB borrows a cached folder just long enough to copy the member. A callback
can then request another file and evict the folder. CHM indexes normalized
names and uses section, offset and size to distinguish colliding entries.

One-shot decompression succeeds on `decode_status::done`. Input consumption
can precede output, and buffered output may require another call at EOF.
Stream drivers retain unread bytes on refill. A step must make progress,
finish or be able to obtain more input. Bounded convenience calls release
the expected output size on exit. Reset the decoder before reusing it.
HA and HYP require the declared output size. LHA checks the CRC of the
actual decoded bytes. StuffIt can terminate before padding in a fork.

Raw DEFLATE, zlib and gzip keep an inflate window across calls. Drain pending
output even when all input has been consumed. The gzip header parser can
suspend in optional fields. HA ASC retains the arithmetic phase so that a
resumed escape updates its model exactly once.

LH4–LH7 share the LZH code-length and dictionary state machine with ARJ and
ZOO. Keep the window size and alphabet limits specific to each caller. A
leading zero block count means 65,536 codes in ARJ and ZOO and zero in LHA.
Filling the output exactly at a block boundary can leave another block to
read. LHark uses a separate decoder.

LZX translates E8 call addresses as libmspack does: in the first 32,768 frames,
at the call's output position, scanning to 10 bytes before each frame's end.
CHM content is padded to whole frames, so the last CHM frame is scanned in full
and an operand that crosses the content's end is decoded from the padding.
Full reset, CHM interval reset and CAB continuation have distinct history and
header rules. RNC validates the unpacked CRC and skips the
packed CRC. LHA consumes the timestamp field without exposing a date.

See [the cleanup verification notes](QUALITY.md) for fixture comparisons,
builds and measurements against Crate revision `983bc79`.

## Neutrino CMake integration

Crate calls `neutrino_fetch_bstream()` after fetching failsafe. The recipe
in `${NEUTRINO_CMAKE_DIR}/deps/bstream.cmake` takes precedence. Older
copies of Neutrino CMake use the matching [bundled recipe](../cmake/bstream.cmake).
The default `NEUTRINO_BSTREAM_VERSION` is
`21e1926687b26732b1a39d4d865d5d4e761177e7`. FetchContent can check out
this commit even after the upstream branch advances.

The build uses this dependency privately. Only tests that need the private
headers link the reader target directly. Applications link `neutrino::crate`.

```cmake
target_link_libraries(crate PRIVATE "$<BUILD_INTERFACE:neutrino::bstream>")
```

A parent that already provides `neutrino::bstream` controls its revision and
options. FetchContent honors the first declaration. Update an older parent pin
such as `e741fca` before adding Crate. The recipe leaves a parent's explicit
`BSTREAM_WITH_BOOST_PFR` setting intact and otherwise disables reflection
for this fetch. For local development, configure the top-level build with an
absolute source override before any project creates the target.

```bash
cmake -S . -B build-local \
  -DNEUTRINO_CMAKE_DIR="$PWD/../neutrino-cmake/cmake" \
  -DFETCHCONTENT_SOURCE_DIR_BSTREAM="$PWD/../lib_bstream" \
  -DNEUTRINO_CRATE_BUILD_TESTS=ON
cmake --build build-local --target crate_tests
ctest --test-dir build-local --output-on-failure
```

### Parent and installed consumers

The [consumer check](../test/consumer/CMakeLists.txt) exercises the public
headers and opens a small CAB. In parent mode it uses Boost 1.83 or newer
to turn on PFR and checks that the setting stays private. The following
commands use Bash and a single-configuration generator.

```bash
minimal=(-DNEUTRINO_CRATE_BUILD_TESTS=OFF -DNEUTRINO_CRATE_BUILD_EXAMPLES=OFF
         -DNEUTRINO_CRATE_BUILD_SHARED=OFF
         -DNEUTRINO_CRATE_WITH_{ZSTD,XZ,LIBARCHIVE,BZIP2,BROTLI}=OFF)
cmake -S test/consumer -B build-parent "${minimal[@]}" \
  -DNEUTRINO_CMAKE_DIR="$PWD/../neutrino-cmake/cmake" \
  -DCRATE_SOURCE="$PWD" -DBSTREAM_SOURCE="$PWD/../lib_bstream"
cmake --build build-parent --target check_consumer
build-parent/check_consumer
```

An install includes the failsafe package that Crate fetched, because
Crate's public headers include failsafe's, so an installed consumer needs only
Crate's prefix. With the optional codecs on, the default, a shared Crate
holds them, and a static install also includes their static libraries under
Crate's names (see the README's Installation section); the consumer
commands are the same. The check below
builds against a separate, installed failsafe
package instead, which Crate's install then leaves out. Set `FAILSAFE_PREFIX` to
the installation prefix of failsafe and its dependencies. The hook imports the
package before Crate's dependency recipe runs.

```bash
mkdir -p build-static
printf '%s\n' 'if(PROJECT_NAME STREQUAL "crate")' \
  '  find_package(failsafe CONFIG REQUIRED)' 'endif()' > build-static/import.cmake
cmake -S . -B build-static "${minimal[@]}" -DNEUTRINO_CRATE_INSTALL=ON \
  -DCMAKE_PROJECT_crate_INCLUDE="$PWD/build-static/import.cmake" \
  -DCMAKE_PREFIX_PATH="$FAILSAFE_PREFIX" -DCMAKE_INSTALL_PREFIX="$PWD/build-static/prefix" \
  -DFETCHCONTENT_SOURCE_DIR_BSTREAM="$PWD/../lib_bstream"
cmake --build build-static
cmake --install build-static
cmake -S test/consumer -B build-installed \
  -DCMAKE_PREFIX_PATH="$PWD/build-static/prefix;$FAILSAFE_PREFIX"
cmake --build build-installed
build-installed/check_consumer
```

The installed Crate CMake files should contain no bstream paths, options or
targets.

## Regression results

The comparison used Crate `9461167` as the source baseline, Linux x86-64,
CMake 3.28.3, Ninja, GCC 13.3 and Clang 18.1. Crate fetched
[lib_bstream 21e1926](https://github.com/devbrain/lib_bstream/commit/21e1926687b26732b1a39d4d865d5d4e761177e7)
from Git. The shared recipe was tested against Neutrino CMake `969f690` plus
the bstream recipe changes and failsafe `41f4de4`. The sanitizer build used
Neutrino CMake `c9cbe39` to exercise the bundled recipe.

| Build | Result |
| --- | --- |
| Crate Release, all optional codecs, GCC with warnings as errors | Baseline 560 cases and 7,040 assertions. After migration 589 cases and 557,831 assertions. All passed. |
| Crate GCC ASan and UBSan, optional codecs off | All 572 cases and 557,749 assertions passed after fixing the RAR 1.5 frequency counter index range. |
| lib_bstream GCC, failsafe and PFR on | 4/4 CTests passed, including 108 unit cases |
| lib_bstream Clang, both off | 4/4 CTests passed, including 100 unit cases |
| lib_bstream Clang, both on with strict warnings | 4/4 CTests passed, including 108 unit cases |
| Neutrino CMake and consumers | Four recipe tests passed. Both parent and installed static consumers built and ran. No bstream references in the installed Crate CMake files. |

The [upstream compiler matrix](https://github.com/devbrain/lib_bstream/actions/runs/50348476820)
also passed on Linux and Windows. The incremental reader tests include 600
seeded comparisons against a separately normalized bit sequence. Automated
review used Clang static analysis and clang-tidy on changed parsers and codecs,
followed by targeted regression tests.

A separate comparison covered 557 entries across 48 ACE, ARC, ARJ, CAB, CHM,
ZIP, ZOO and StuffIt archives. Names, sizes, folder positions, DOS timestamps,
directory and encryption flags and error codes agreed. Three extracted CRC32
values changed.

- In `normal_2files_2folders.cab`, the raw bytes of `lzx1.txt` and `lzx2.txt`
  now match `cabextract`. Their CRC32 values are 3215135123 and 1190797508.
- In `testfile.stuffit45_dlx.mac9.sit`, correcting method 13's dynamic run
  count makes `testfile.PICT` match the stored CRC16 of `0x32a9`. The decoder
  consumes 570 of 573 bytes, leaving three padding bytes after the end marker.

Split tests check bytes consumed and written, output equality and forward
progress. They cover all 113 interior splits of the LZX block and all 3,951
splits of each ACE payload, plus small fixed and seeded irregular chunks.
The earlier LZX failed on one-byte input and ACE could stall on two-byte input.

### Repeating the builds

Run these Bash commands in Crate. The builds can reuse existing checkouts of
unrelated dependencies via the usual `FETCHCONTENT_SOURCE_DIR_<NAME>` overrides.

```bash
cmake -S . -B build-full -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DNEUTRINO_CMAKE_DIR="$PWD/../neutrino-cmake/cmake" \
  -DNEUTRINO_WARNINGS_AS_ERRORS=ON -DNEUTRINO_CRATE_BUILD_TESTS=ON \
  -DNEUTRINO_CRATE_BUILD_EXAMPLES=OFF
cmake --build build-full --target crate_tests
ctest --test-dir build-full -V

cmake -S . -B build-sanitize -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DNEUTRINO_CRATE_BUILD_TESTS=ON -DNEUTRINO_CRATE_BUILD_EXAMPLES=OFF \
  -DNEUTRINO_CRATE_INSTALL=OFF -DNEUTRINO_WARNINGS_AS_ERRORS=OFF \
  -DNEUTRINO_CRATE_WITH_{ZSTD,XZ,LIBARCHIVE,BZIP2,BROTLI}=OFF \
  -DCMAKE_CXX_FLAGS_RELEASE="-O1 -g0 -DNDEBUG -fsanitize=address,undefined -fno-omit-frame-pointer"
cmake --build build-sanitize --target crate_tests
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
  ctest --test-dir build-sanitize -V

cmake -S ../neutrino-cmake -B build-recipes -DNEUTRINO_CMAKE_BUILD_TESTS=ON
ctest --test-dir build-recipes -R '^bstream_' --output-on-failure

for config in gcc clang strict; do
  opts=ON
  compiler=g++
  flags=''
  if [[ $config != gcc ]]; then compiler=clang++; fi
  if [[ $config == clang ]]; then opts=OFF; fi
  if [[ $config == strict ]]; then
    flags='-Weverything -Werror -Wno-c++98-compat -Wno-c++98-compat-pedantic -Wno-padded -Wno-weak-vtables -Wno-unsafe-buffer-usage'
  fi
  cmake -S ../lib_bstream -B "build-lib-$config" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DNEUTRINO_CMAKE_DIR="$PWD/../neutrino-cmake/cmake" \
    -DNEUTRINO_BSTREAM_BUILD_TESTS=ON -DNEUTRINO_WARNINGS_AS_ERRORS=ON \
    -DCMAKE_CXX_COMPILER="$compiler" -DCMAKE_CXX_FLAGS="$flags" \
    -DBSTREAM_WITH_FAILSAFE="$opts" -DBSTREAM_WITH_BOOST_PFR="$opts"
  cmake --build "build-lib-$config"
  ctest --test-dir "build-lib-$config" --output-on-failure
done
```

The local Clang runs selected GCC 13's standard library with
`--gcc-install-dir=/usr/lib/gcc/x86_64-linux-gnu/13`. The sanitizer run
disabled leak detection. See the [CMake guide](#parent-and-installed-consumers)
for the static package and parent checks.

### Size and decoding cost

Compared with the baseline, `src/` gained 844 lines and lost 3,402, a net
reduction of 2,558 lines. This includes private headers and the source list.
The deletion includes unused ACE and StuffIt implementations. The separate
upstream change added 151 production header lines for the generic reader and
its umbrella include. Crate's `test/` gained 945 lines and lost 84, including
the consumer and standalone benchmark.

The table shows median microseconds per decode with the minimum and maximum
in parentheses. Nine runs alternated the order of the two executables.
Each iteration created a fresh decoder and reused the output allocation.
The benchmark verifies the output against known text or `testdata/LICENSE`.
A 64-byte input chunk allows both revisions to finish. The small payloads and
decoder setup cost limit how well these results predict large archive throughput.

| Payload and input mode | Baseline | With shared reader |
| --- | ---: | ---: |
| LZX, one shot | 19.60 (18.97–19.97) | 18.74 (18.26–22.72) |
| LZX, 64 bytes | 19.53 (18.80–24.06) | 18.41 (18.05–19.58) |
| ACE license1, one shot | 138.95 (135.83–156.72) | 125.97 (125.08–128.45) |
| ACE license1, 64 bytes | 142.26 (138.34–151.84) | 127.96 (126.48–150.12) |
| ACE license2, one shot | 139.13 (136.14–150.52) | 127.51 (124.98–139.54) |
| ACE license2, 64 bytes | 142.00 (138.96–160.27) | 127.70 (125.96–139.79) |

[The benchmark](../test/bench_bit_readers.cc) decodes the 114-byte LZX block
in `mszip_lzx_qtm.cab` to 187 bytes 2,000 times per run. Each ACE payload
expands from 3,952 to 11,357 bytes 1,000 times. Run it from the current
Crate tree after building `build-full`. Set `FAILSAFE_PREFIX` as for the static
consumer. Each output row gives the fixture, input chunk size (0 for one shot)
and microseconds per decode.

```bash
bench=$(mktemp -d)
mkdir "$bench/source"
git archive 9461167 include src | tar -x -C "$bench/source"
for version in base current; do
  root=$PWD
  if [[ $version == base ]]; then root=$bench/source; fi
  g++ -std=c++20 -O2 -UNDEBUG -Wall -Wextra -Werror \
    -I"$root/src/crate/include" -I"$root/include" -Ibuild-full/include \
    -Ibuild-full/_deps/bstream-src/include -I"$FAILSAFE_PREFIX/include" \
    -I"$FAILSAFE_PREFIX/include/utf8cpp" test/bench_bit_readers.cc \
    "$root"/src/crate/compression/{decompressor,lzx,ace_lz}.cc -o "$bench/$version"
done
for i in {1..9}; do
  order=(base current)
  if ((i % 2 == 0)); then order=(current base); fi
  for version in "${order[@]}"; do
    echo "$version"
    "$bench/$version"
  done
done
```
