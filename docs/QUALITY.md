# Crate cleanup verification

## Second review

`crate-quality2` started with the completed first pass in the working tree.
The numbers below exclude the earlier savings. The [reader inventory and
decoder contracts](BSTREAM.md#reader-inventory) describe the current code.

| Tree | Before | After | Change |
| --- | ---: | ---: | ---: |
| Production in `src` | 26,782 | 24,047 | −2,735 |
| Public headers in `include` | 2,192 | 2,192 | 0 |
| Tests and support in `test` | 12,524 | 10,358 | −2,166 |
| Total | 41,498 | 36,597 | −4,901 |

Production shrank by 9.4%. Counts include untracked source files, build
lists, comments, blank lines and final unterminated lines. Fixtures, notes,
generated files and Beads records are excluded.

### Current verification

The [build commands](#test-matrix) and dependency revisions below still
apply. GCC 13.3 on Linux x86-64 built both Release configurations with
warnings as errors. The sanitizer run used the optional codecs off, the
existing conversion warnings enabled without promotion to errors, and leak
detection disabled. No other platform was tested. All runs had zero skips.

| Configuration | Passed cases | Assertions |
| --- | ---: | ---: |
| Release with all optional codecs | 452 | 750,029 |
| Release with optional codecs off | 444 | 749,821 |
| AddressSanitizer and UndefinedBehaviorSanitizer | 444 | 749,821 |

The full and minimal suites started with 613 and 594 cases. Grouping
fixtures reduced case counts. The tests now check 52 RAR archive listings,
36 valid and 15 invalid KWAJ cases, 14 CAB reserve and encoding combinations,
seven CHM reference payloads and 25 LHA directories with 73 reference
comparisons. Progress checks verify member identity and byte totals.
Missing input, extraction failure and wrong output each failed a separate
isolated CHM check with the archive and member in the diagnostic.

The original 48 archives matched all 605 records. The 225 HA, HYP and LHA
inputs matched all 489 records under UTC and Asia/Jerusalem. Another 61 RAR
inputs matched 196 records. The new CAB cache and duplicate ZIP fixtures
matched ten additional records. These comparisons cover the listing fields,
extraction results and checksums in [archive comparisons](#archive-comparisons).

### Regression checks

* Raw DEFLATE, zlib and gzip produced the expected 1,536 and 144,000 bytes
  for whole, 8,192-byte and 128-byte chunks. Tests cover split optional gzip
  headers, truncated raw input, zlib checksum failure, reset and buffered
  output after input exhaustion. An independent Python zlib comparison
  exercised 1,440 combinations of data, wrapper and chunk sizes, including
  empty streams and lengths around the 32 KiB dictionary boundary.
* LZH now resumes when a block ends exactly at the output boundary. Tests
  check 65,535, 65,536 and 65,537 bytes. LH4–LH7 now use that state machine.
  Across 2 LH4, 37 LH5, 12 LH6 and 8 LH7 single-member fixtures, all 177
  comparisons of whole, seven-byte and one-byte input and output agreed on
  bytes, consumption and status. LHark stays separate.
* HA ASC now resumes a suspended escape without repeating the model update.
  A one-byte output buffer had produced more than the expected 11,357 bytes.
  RNC tests check both methods, exact header splits and unpacked CRC failures.
  LZX tests distinguish full reset, CAB continuation and CHM interval reset.
* CHM extraction resolves normalized names and disambiguates collisions by
  member location. The independent lookup returned the same 684 bytes for
  the original and normalized fixture. All 104,976 path comparison results
  matched after simplifying the common separator loop.
* RAR tests cover compressed 1.5 literals and matches, 2.9 and 5 LZ splits,
  complete PPM input, table reuse, filters, solid replay after a failed
  checksum, link chains, duplicate targets and cycles. The libarchive
  changes are confined to Crate's adapter and tests. Upstream sources and
  Neutrino dependency revisions stayed unchanged.

### Review and duplication

Each change group had separate automated checks with Clang 18 and focused
tests or before-and-after probes. Fixes were retested. Examples included a
conversion in LZX reset, widening in StuffIt Arsenic, unreadable fixture
diagnostics and a borrowed input lifetime in a new StuffIt progress test
caught by AddressSanitizer. The final [Clang checks](#review-and-remaining-duplication)
reported no project diagnostics across 52 production translation units.

Distinct repeated eight-line sequences fell from 223 to 75, with excess
instances falling from 331 to 129. A second scan ignored comments, skipped
overlaps, required at least six source lines and limited results to three
per starting position. Exact matches of at least 43 tokens fell from 504
to 234 in production and 635 to 346 in tests. After normalizing identifiers
and literals, similar non-identical matches of at least 60 tokens fell from
10,230 to 9,949 and from 1,305 to 773 respectively. These are heuristic
counts. Repeated SHA blocks, version-specific RAR table setup and bounded
decoder termination rules remain separate.

Fifteen decoder entry points use a call-local cursor. Of 16 previous
`bytes_written` lambdas only the Arsenic buffered refill path retains one.
The HYP counter used a different name. The shared short-input helper
handles 43 exits. Final padding, graceful completion and expected sizes
remain codec decisions.

### Memory, compatibility and timings

On a cache hit for `welcome.c` in `normal_2files_1folder.cab`, the allocation
trace changed from 151 and 74 bytes to just the 74-byte result. Reentrant
extraction was tested across five folders with four cache slots. For the
first 15-byte member of `solid_test.rar`, two 1 MiB window allocations fell
to one. Each subsequent member allocated only five input and 15 output
bytes. The trace counts individual allocations during extraction.

The full Release shared object shrank from 1,308,272 to 1,277,672 bytes.
The dynamic symbol count changed from 1,157 to 1,132. The 57 removed names
were private implementations or template and library helpers. There were
32 additions. Public headers were byte-identical. Consumers using private
headers or implementation symbols must rebuild. Both [static consumer
checks](BSTREAM.md#parent-and-installed-consumers) passed without exposing
a public bstream dependency.

Median microseconds per operation below come from 25 alternating runs on a
single CPU. Use the [benchmark procedure](#timings) with the first-pass
tree as the baseline. For LH5 and LH7, open `explzh_723/h0_lh5.lzh` and
`h0_lh7.lzh` once and extract the first entry 300 times per run, checking
18,092 bytes each time. ARC and ZOO use 1,000 extractions per run.

| Sample | Before | After |
| --- | ---: | ---: |
| LZX whole / 64-byte chunks | 19.4 / 19.0 | 19.1 / 18.9 |
| ACE license1 whole / 64-byte chunks | 128.7 / 130.5 | 129.6 / 130.7 |
| ACE license2 whole / 64-byte chunks | 129.3 / 130.1 | 130.3 / 131.4 |
| LH5 / LH7 | 475.6 / 468.1 | 393.8 / 394.2 |
| ARC crunch / crunch2 / squashed | 128.7 / 125.9 / 121.1 | 129.4 / 126.0 / 122.2 |
| ZOO default | 121.9 | 122.7 |
| Raw DEFLATE / zlib / gzip, single buffer | 44.7 / 83.8 / 90.5 | 52.3 / 91.3 / 51.2 |

The two LHA samples took 16–17% less time. LZX, ACE, ARC and ZOO medians
stayed within 2%. Local results varied and apply only to these samples.

For each `testdata/inflate/6000.*` file, construct a decoder and call
`decompress_some` with final input and a 144,010-byte output buffer 250
times per run. Check for 144,000 decoded bytes. The initial shared
`mz_inflate` wrapper doubled raw decode time by computing an unnecessary
Adler-32. Using `tinfl_decompress` directly keeps that check specific to
zlib. Gzip took about 43% less time. Raw DEFLATE and zlib still took
17% and 9% longer with one large buffer. Both now retain a separate 32 KiB
window so callers can reuse or replace small output buffers safely.

## First review

The `crate-quality` work compares the working tree with Crate `983bc79`.
The remaining sections record that earlier pass and its reproduction steps.

### Source and build impact

| Tree | Baseline lines | Final lines | Change |
| --- | ---: | ---: | ---: |
| Production sources and private headers in `src` | 30,699 | 26,782 | −3,917 |
| Public headers in `include` | 2,244 | 2,192 | −52 |
| Tests and test support | 11,938 | 12,524 | +586 |
| Total | 44,881 | 41,498 | −3,383 |

Counts include comments, blank lines, build lists and a final unterminated
line. They exclude generated files, fixtures, project notes and Beads data.
Production shrank by 3,969 lines, about 12%. The dependency revisions and
Neutrino CMake recipe stayed fixed.

The shared object grew from 1,297,184 to 1,308,272 bytes on Linux x86-64.
After deleting 11 empty translation units the original 1,148 dynamic symbols
still matched exactly. After all changes `nm -D --defined-only` reported
1,157 symbols. Of the 38 removed names, 31 belonged to private parsers,
the retired ARC and ZOO decoder classes and the private RLE helper. The
other seven were standard-library instantiations. The 47 additions include
the new LZW decoder, out-of-line definitions and compiler-generated helpers.
No installed public function was removed. Programs that used private headers
or those internal symbols need to rebuild. The installed package exports no
bstream target or include requirement.

Ninja's dependency log showed three object files including `quantum.hh` and
six including `rar_ppm.hh`. Moving non-template bodies into their existing
sources reduced the headers from 430 to 123 and 970 to 322 lines respectively.
Changing those bodies now recompiles just the implementing source. The crypto
headers each had one production consumer. Their inline definitions stayed
in place, as did the Huffman templates and public header-only interfaces.

### Test matrix

The runs used GCC 13.3, CMake 3.28.3, Ninja and Linux x86-64. Neutrino CMake
was at `03ded90`, failsafe at `41f4de4` and lib_bstream at `21e1926`. The
full build used the pinned FetchContent checkout. Other builds reused local
sources at the same revision. Other operating systems were not tested.

| Configuration | Passed cases | Assertions |
| --- | ---: | ---: |
| Baseline Release, all optional codecs | 589 | 557,831 |
| Release, all optional codecs, warnings as errors | 613 | 563,324 |
| Release, optional codecs off, warnings as errors | 594 | 563,187 |
| AddressSanitizer and UndefinedBehaviorSanitizer, optional codecs off | 594 | 563,187 |

All complete suite runs had zero skipped tests. Older bitstream tests now
exercise the active readers. The suite covers output-only draining, stalled
decoders, short input, read and write errors, reset, exact output, and header
processing with small buffers. Each 3,952-byte ACE stream ran at all 3,951
split points. The LZX test constructs a block with short and extended matches,
new offsets and repeat offsets. The tests also check XZ and LZMA-Alone
callbacks, CRC-16-IBM at every split of `123456789` and all 256 RNC table
entries. ACE retains the unfinalized CRC-32 convention. RAR and HYP keep
their own checksum rules.

To repeat the builds, use the commands below from the source root with the
dependencies available. Test builds enable the shared library. Both separate
[static consumer checks](BSTREAM.md#parent-and-installed-consumers) passed,
including the installed failsafe setup. The sanitizer build uses the original
warning policy for that configuration. It emits conversion warnings in the
dependency and some existing codecs. Leak detection was disabled.

```bash
common=(-G Ninja -DNEUTRINO_CMAKE_DIR="$PWD/../neutrino-cmake/cmake"
        -DNEUTRINO_CRATE_BUILD_TESTS=ON -DNEUTRINO_CRATE_BUILD_EXAMPLES=OFF
        -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXPORT_COMPILE_COMMANDS=ON)
off=(-DNEUTRINO_CRATE_WITH_{ZSTD,XZ,LIBARCHIVE,BZIP2,BROTLI}=OFF)
cmake -S . -B build-full "${common[@]}" -DNEUTRINO_WARNINGS_AS_ERRORS=ON
cmake -S . -B build-min "${common[@]}" "${off[@]}" -DNEUTRINO_WARNINGS_AS_ERRORS=ON
cmake -S . -B build-san "${common[@]}" "${off[@]}" -DNEUTRINO_WARNINGS_AS_ERRORS=OFF \
  -DCMAKE_CXX_FLAGS_RELEASE="-O1 -g0 -DNDEBUG -fsanitize=address,undefined -fno-omit-frame-pointer"
for build in build-full build-min build-san; do
  cmake --build "$build" --target crate_tests
  ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 ctest --test-dir "$build" -V
done
```

### Archive comparisons

The original 48-archive comparison matched all 605 rows, including 557 entry
records. For each archive, compare open status and count, then the names,
sizes, folder indices and offsets, date and time, directory and encryption
flags, extracted lengths and CRC-32 values or returned errors. The input
set under `testdata` used these Bash globs.

```bash
files=(ace/license*.ace arc/*.arc arj/*.arj cab/mspack/{normal*,reserve*,mszip_lzx_qtm}.cab
       chm/{main,second,putty}.chm zip/{deflated,multiple,stored,test,with_empty}.zip
       zoo/*.zoo stuffit/*.sit)
```

A second pass over 225 HA, HYP and LHA archives produced 489 records, up
from 485. Four OS/2 level 3 fixtures now expose one file each because the
parser reads four-byte extension lengths. Fifteen earlier names now have
normal path separators in place of 0xff. The existing path cleanup also
drops leading separators. The remaining records and all previously extracted
payloads matched. The corrected names affect paths on disk.

RAR corpus tests independently check directory and encryption flags, DOS
attributes, link targets and extracted bytes. Fixture 17 now reports one
member with 140,912 compressed bytes across six volumes, starting at offset
67. Its 143,984 extracted bytes have CRC-32 2783234156. Fixtures 57 and 58
lack part 2, so the first parts remain incomplete. RAR 5 timestamps still
lack a local time zone policy. RAR 2.9 padding, PPM transitions and the RAR 5
last-byte limit remain format-specific. The two old RAR integer readers
agreed on value and final cursor for 3,328 inputs of length 0 through 12
with varying final bytes.

The ownership matrix compares path, stream and span opens, closes owned
sources, and overwrites source spans before extraction. For the allocation
probe, create a ZIP containing an 8 MiB stored zero-filled file. Also extend
`cab/simple.cab` and `rar/unrar_test_01.rar` with trailing zeros to 8 MiB.
Prepare the input file, seekable stream and span before counting. Count calls
to replacement global `operator new` of at least 8 MiB only during each open.
For all three archives, path and stream opens fell from two such allocations
to one. Span opens stayed at one. The probe did not measure peak process memory.

### Review and remaining duplication

Independent automated checks used Clang 18.1.3, fixture comparisons and
focused retests. The final pass over all 53 production translation units
had no project diagnostics for the checks below. Separate Clang analyzer
passes included core and C++ checks on changed implementations. They led
to replacing the legacy LHA shifts and restricting PPM symbol traversal to
the entries actually populated. The FAT test reproduced a deleted entry
carrying a pending long name to the next short name. An injected read error
on the second ZIP entry made the comparison fail as intended.

```bash
checks='-*,clang-analyzer-deadcode.DeadStores,bugprone-branch-clone,readability-redundant-control-flow,performance-unnecessary-copy-initialization,performance-inefficient-vector-operation'
find src/crate -name '*.cc' -exec clang-tidy -p build-full -quiet \
  --extra-arg=-Wunused-private-field --extra-arg=-Wunreachable-code \
  --extra-arg=-Wunused-member-function --extra-arg=-Wno-unknown-warning-option \
  --extra-arg=-Wno-error -checks="$checks" -header-filter='.*/crate/(include|src/crate)/.*' {} \;
```

For a duplication estimate, strip line comments, whitespace and lowercase
namespace qualifiers from `.cc` and `.hh` files in both production trees.
Ignore includes and lines of three or fewer characters. Count distinct
sequences of eight consecutive remaining lines that appear more than once.
The count fell from 759 to 223. This heuristic also counts similar branches
and declarations. Remaining groups include RAR 2.9 and RAR 5 padded reads,
RAR 1.5 model branches, LZX reset paths, SHA block processing and the LZX
and Quantum cursor setup. These paths have different state or termination
rules. The shared bounded decoder now handles output limits and accounting.

### Timings

Values are median microseconds per decode with the observed minimum and
maximum in parentheses. These are local wall-clock samples on one CPU.
The measurements compare each row with its own baseline.

| Payload | Input chunks | Baseline | Final |
| --- | --- | ---: | ---: |
| LZX, 114 bytes | Whole | 18.7 (18.2–25.4) | 18.7 (18.2–25.9) |
| LZX | 64 bytes | 18.5 (18.1–25.3) | 18.5 (18.0–25.5) |
| ACE license1, 3,952 bytes | Whole | 130.5 (126.3–200.3) | 130.0 (126.9–199.3) |
| ACE license1 | 64 bytes | 130.6 (126.8–201.5) | 131.2 (128.4–201.2) |
| ACE license2, 3,952 bytes | Whole | 129.9 (126.2–199.9) | 129.2 (126.0–198.1) |
| ACE license2 | 64 bytes | 131.0 (127.9–201.0) | 129.6 (127.2–201.6) |
| ARC crunch, 5,309 bytes | Archive extraction | 163.5 (152.7–165.4) | 128.8 (127.5–169.7) |
| ARC crunch2, 5,258 bytes | Archive extraction | 153.9 (150.4–167.2) | 125.8 (122.0–134.2) |
| ARC squashed, 5,279 bytes | Archive extraction | 138.1 (136.0–196.2) | 118.9 (117.5–127.8) |
| ZOO default, 5,282 bytes | Archive extraction | 141.3 (134.3–192.5) | 118.6 (117.7–121.6) |

Use the [bit-reader benchmark](BSTREAM.md#regression-results) with baseline
`983bc79` and 25 alternating runs, compiling both with GCC `-O2`. An initial
nine-run sample showed more variation on chunked ACE, so the table reports
the longer repeat. LZX and ACE medians moved by at most 1.1%. For ARC and
ZOO, open each archive once and time 1,000 calls to `extract(files().front())`
per run, checking for 11,357 output bytes each time. Repeat five times with
the baseline and final Release shared libraries. The shared dictionary and
incremental RLE90 stage avoided the intermediate crunched buffer. Median
extraction time fell by 14–21% across these four files.
