# Crate cleanup verification

## Fourth review

`crate-quality4` tracks the fourth review's findings. Decisions taken
before the work started:

* Crate's RAR implementation is covered by the project's MIT license
  (`crate-quality4.3.26`). The archive reader, RAR 1.5, 2.0 (including
  audio), 2.9 and 5.0/7.0 decoders, filters and encryption support were
  developed from clean-room format descriptions and checked against the
  unrar 7.00 executable. RAR 1.4 archives use the early decoder for
  compressed members. The PPM model and range decoder use Igor Pavlov's
  public-domain 7-Zip PPMd7 code, based on Dmitry Shkarin's PPMd.
  See the [RAR release notes](RAR_RELEASE_NOTES.md) for public constant
  changes.
* Each error condition has one code in every reader and decoder
  (`crate-quality4.6.1`): `FileNotInArchive` for a member index out of
  range; `PasswordRequired` when a needed password is missing,
  `InvalidPassword` when the format can tell that it is wrong and
  `EncryptionError` for encryption Crate cannot decrypt; `InvalidSignature`
  for input of another format; `TruncatedArchive` for archive headers or
  payload past the end of the input; `UnsupportedVersion` for unsupported
  format versions, FAT32 included; and `InputBufferUnderflow`, with a
  message naming the codec, for a compressed stream that ends early.
* The decoder progress callback receives the bytes produced by each call,
  and callers add them up (`crate-quality4.6.7`). Every decoder reports
  through `decompressor::note_output`, once for each call that produced
  output, with the declared total or 0. This includes all four RAR decoders.
* `rnc_decompressor` becomes public in `include/crate/compression`, like
  DIET and Explode (`crate-quality4.11.9`).
* The gzip, bzip2 and zstd decoders decode every member of a concatenated
  stream, as the xz decoder does, skipping zstd skippable frames. Zero bytes
  after the last member are accepted; other bytes after it fail with
  `InvalidSignature` (`crate-quality4.4.7`).

Decisions taken during the work:

* From unpack version 20 on, and in RAR5, a member's own solid flag decides
  whether it continues the state of the members before it, whatever the
  archive's solid flag, as unrar 7.00 extracts it: a member with the flag
  continues its group in an archive whose flag is clear, and one without it
  starts afresh in an archive whose flag is set. RAR 1.4 and unpack versions
  below 20 keep following the archive's flag. In a RAR 2.0 group a member of
  another unpack version is skipped as a refused one, whichever member was
  extracted before (`crate-quality4.3.8`).
* The libarchive reader stops accepting mtree input: an mtree file is a
  manifest of local files, not an archive, and libarchive's mtree reader
  can open the files it names. Such input now opens as raw data
  (`crate-quality4.6.13`).
* The libarchive reader stops reading CAB; `cab_archive` reads it
  (`crate-quality4.2.34`). libarchive's LZX decoder copies a match that
  reaches before its folder's first byte from window memory it never wrote,
  so a crafted cabinet extracted with success to different bytes on every
  call, and CAB checksums only the compressed data, so no check on the
  output can refuse a bad decode. A cabinet, or an MS-DOS executable
  holding one where libarchive's CAB reader would find it, that no other
  format libarchive reads takes now fails to open with `InvalidSignature`,
  naming `cab_archive` (and the cabinet's offset in an executable): when
  libarchive finds no format, a probe with its CAB reader added reads the
  first header, never member data, to tell. Under
  MemorySanitizer, 55 of 9,171 distinct CAB inputs (Crate's fixtures,
  their cut and flipped variants and the review's crafted cabinets) made
  libarchive read memory it never wrote: 13 the LZX window, 42 the decoding
  table of a code whose lengths are all zero, which it accepts without
  filling. Its other formats read none in Crate's fixtures, 11,250 cut and
  flipped variants of those it reads, and 4,104 review inputs.
* DEFLATE, zlib, gzip, MSZIP and KWAJ method 4 decode with Crate's own
  inflater instead of miniz's `tinfl`. It applies zlib's checks to every
  code table, symbol and distance before decoding with them, so its
  verdict does not depend on how the input is split; `tinfl` accepted
  incomplete codes, length symbols 286 and 287 and distance symbols 30
  and 31, and checked some distances only when a call held the whole
  match. Old PKZIP streams that declare symbols 286, 287, 30 or 31 without
  codes stay accepted. As in zlib, a dynamic block whose code-length code
  is empty reads each length as zero from one bit, so a stream that ends
  inside those lengths is truncated rather than corrupt
  (`crate-quality4.4.13`).
* MSZIP frames in CAB folders and KWAJ files may copy from earlier frames
  of the same folder or file, but a distance that reaches before its first
  byte fails with `CorruptData`, as in zlib. libmspack reads its window
  there (zeros in a fresh one), and Crate did the same, so a crafted first
  frame decoded to zeros that nothing downstream could detect
  (`crate-quality4.4.13`).
* The libarchive reader keeps listing after a member libarchive warns about
  and fails the archive when a header cannot be read, where it used to stop
  silently. libarchive converts member names to the character set of the
  locale, and in the C locale that Crate leaves programs in it dropped a
  UTF-8 name it could not convert, with every member after it. Crate now
  lets libarchive read under a UTF-8 character type for the calling thread,
  so names come out as UTF-8 whatever the process locale; a name that is
  still lost, such as one with invalid UTF-8 in a CAB that declares UTF-8
  names, fails the archive (`crate-quality4.2.22`).
* A libarchive listing fails where libarchive stops reading the members,
  never ending short silently where libarchive reports the failure: a
  failed skip over member data fails it as a failed header does (WARC's
  skip succeeds over a cut record but leaves its message, which counts).
  The code comes from the call that failed, in this order. First
  libarchive's message, when it starts with one of a table of its texts,
  each pinned by a test: its encryption texts give `EncryptionError`; a
  codec this build leaves out ("LZMA codec is unsupported" and the like,
  which 7z headers coded with LZMA give) and "RAR solid archive support
  unavailable." give `UnsupportedCompression`; "Truncated ..." gives
  `TruncatedArchive`. Then `EncryptionError` when libarchive gives no
  message but set its encryption flag in the call that failed, as for the
  header of an encrypted RAR5 member whose only extra record is its
  encryption record (`rar5_crypt.rar`), or had it set before any member,
  as for a RAR5 archive with encrypted headers. Then `TruncatedArchive`
  when libarchive asked for more than the input holds and the same walk
  over the input followed by 64 KiB of CR LF, or of zeros, goes further or
  stops otherwise; a walk that fails a RAR5 block the input holds whole,
  by the block's size field, fails inside the input and counts only if it
  lists more members. Otherwise `InvalidHeader`. An end libarchive reports
  with input left unread gets the CR LF walk too, which catches RAR5 and
  ar headers cut short, unless libarchive ended at what the input holds:
  tar at a zero block after a member, cpio at its `TRAILER!!!` entry, 7z
  and CAB after the members their headers count, LHA at its 0 end byte,
  ZIP at a central directory signature, and RAR5 at a whole end-of-archive
  block whose CRC holds. libarchive's RAR5 reader reads 8 bytes ahead for
  a block's size, so it ends every RAR5 walk just before that block; the
  walk replays where the block is damaged or followed by more bytes, and
  in a solid archive the replay decodes the data again. ar, RAR 4, WARC,
  ISO 9660 and xar have no such check and replay whenever their walk ends
  with input left after libarchive read to the input's end, as does an
  empty tar. Of the review's 356 valid testdata archives, 284 replayed and
  one still does (`unrar_test_17.part1.rar`, a RAR5 volume with zeros
  after its end block); a 31 MB solid RAR5 archive opens in 324 ms rather
  than 634. Encryption in an earlier member does not make a later failure
  an encryption error, and a header that fails its check where the input
  ends (a 7z header's CRC, a RAR 4 end block) stays `InvalidHeader`. A
  RAR5 archive whose end-of-archive block fails its check lists every
  member, as libarchive's walk ends before that block. The listing stays
  strict where that loses members the native readers list: the first
  volume of a RAR5 set (`unrar_test_58.part1.rar`) fails with
  `TruncatedArchive`, since its member continues in a volume the input
  does not hold, and `dirwalk-vulns.cab`, whose later names are overlong
  UTF-8, fails with `InvalidHeader` after 14 members. The native RAR and
  CAB readers handle both (`crate-quality4.2.22`).

  Over the review's corpus (every cut and every byte flipped with 0xFF
  and with 0x01 of 33 archives in 12 formats), cuts that list fewer
  members without an error fell from 80,927 to 13,252, encryption errors
  for cuts from 3,826 to none and for flips from 965 to 3, and cuts that
  fail with `InvalidHeader` from 2,646 to 2,353. What remains needs
  knowledge of each format, which this reader does not have:

  * An ISO 9660 image cut before its root directory lists nothing (13,155
    cuts): the zeros of its system area read as an empty tar archive.
  * A cut where a member ends, or (RAR5) just after a header or inside
    the next header's CRC, lists the members before it (67 cuts in tar,
    ar, RAR, LHA and WARC); so does a cut to an empty input (30).
  * A cut that libarchive fails with no message, or with the same one
    whatever follows the end, stays `InvalidHeader`: cpio headers and the
    `TRAILER!!!` entry (1,758 cuts), the header of a WARC record after the
    first (418), a ZIP member's data descriptor or the signature after it
    (80, all in the ZipCrypto members of an Info-ZIP archive) and a ZIP
    local header or central directory cut inside its signature (28) and
    the first CAB header (52). A 7z header whose CRC failed as it does for
    a corrupt one (17) is now `TruncatedArchive` (`crate-quality4.2.26`,
    below).
  * libarchive checks the RAR 4 encryption and solid flags before the
    header CRC, so a flip that sets one gives `EncryptionError` or
    `UnsupportedCompression` (15 flips). A flip that makes a size or a
    header reach past the end gives `TruncatedArchive` (382 of 577,210
    flips; among them the size of a RAR5 end-of-archive block flipped to
    reach 764 bytes).
  * Crate gave libarchive no seek callback, which its 7z reader needs: a
    7z archive over 64 KiB failed with `InvalidHeader` ("Current client
    reader does not support seeking a device"), and no 7z member
    extracted. It has one now (`crate-quality4.2.26`, below).
* The build no longer fetches or compiles miniz, which nothing used once
  Crate's own inflater replaced `tinfl`; the library exports none of its
  symbols (`crate-quality4.11.15`).
* The libarchive reader gives libarchive seek and skip callbacks over
  memory input and over a stream that can seek to its end, so 7z archives
  of any size open and their members extract: Copy and PPMd, with the
  BCJ, ARM and ARM64 filters libarchive applies itself. Members of the
  codecs Crate builds libarchive without (LZMA, LZMA2, BZip2, Deflate), of
  the filters libarchive applies only through liblzma (Delta, PowerPC,
  IA-64, SPARC, ARM Thumb), of a filter as the only coder, of an unknown
  coder and of more than two coders without BCJ2 list and fail with
  `UnsupportedCompression`, encrypted members with `EncryptionError`, each
  with libarchive's message. A 7z archive whose start header places the
  header past the input's end is `TruncatedArchive` however far before the
  header it is cut. A stream that cannot seek to its
  end gets no callbacks, and 7z data that needs a seek fails with
  `SeekError`. The skip callback stops at the input's end, so a skip past
  it fails as reading there did, and ZIP keeps libarchive's streaming
  reader, which the seek callback would otherwise replace with its
  central-directory reader. Every testdata file lists and extracts as
  before but the 7z members. The corpus cuts and flips above keep their
  codes but for the cuts of its three 7z archives that failed with
  `InvalidHeader` (91 of 5,811), now `TruncatedArchive`; every cut of those
  archives past their start header fails with "it runs past the end of the
  input" (`crate-quality4.2.26`).
* Every configuration installs the Crate package, the default one with
  every optional codec on included. The codec libraries Crate links
  (libarchive, zstd, liblzma, brotli; bzip2 is compiled into Crate) are
  installed privately in `<libdir>/crate`, never where they would shadow
  another copy, with none of their headers, CMake or pkg-config packages,
  tools, scripts, manual pages or documents (zstd's and xz's own install
  rules do not run). A shared Crate loads them through its run path
  `$ORIGIN/crate` and links its shared codecs by file, so its package names
  none of them and a program linking it gets no run path to them; a static
  Crate exports them as `neutrino::crate_<library>`. Their licences go to
  `<datadir>/doc/crate/licenses/<codec>`. The headers of codecs a build
  leaves out are not installed. A process still holds one library per
  SONAME, so a program that also links the system's libarchive runs Crate
  on that copy (`crate-quality4.15.6`).
* The shared library's SONAME carries the minor version while Crate is
  0.x (`libcrate.so.0.1`), since any minor release may change the ABI, and
  the package's version file accepts only the same minor version; a
  program built against 0.1 no longer loads a later, incompatible library
  named `libcrate.so` (`crate-quality4.15.7`).
* The bundled codecs are static libraries in every configuration, and a
  shared Crate holds them. libarchive, zstd, liblzma and brotli build
  position-independent with hidden visibility and their export macros left
  empty (libarchive's `__LIBARCHIVE_ENABLE_VISIBILITY` undefined, zstd's
  `ZSTDLIB_VISIBLE` and friends empty and its ELF tracing hooks off), as do
  bzip2's sources inside Crate, and the linker keeps every symbol of a
  static library out of `libcrate.so`'s dynamic table (`--exclude-libs,ALL`;
  `-load_hidden` with Apple's linker and CMake 3.24 or newer; not built
  here). No codec shared library is built or installed, `<libdir>/crate`
  and the `$ORIGIN/crate` run path are gone, and `libcrate.so` needs only
  the C and C++ runtimes. It exports 1,214 symbols, all C++ and the strong
  ones all in namespace crate (1,249 before, with bzip2's 35 `BZ2_`
  functions), and looks up no codec symbol elsewhere. A program that links
  the system's libarchive 3.7.2 calls that copy, and Crate's reader keeps
  its own 3.7.7: an LZMA 7z member the system copy extracts fails in Crate
  with `UnsupportedCompression`, as Crate's libarchive has no LZMA; before,
  both ran on the system copy. The shared library grows from 1.94 MB to
  2.87 MB, against 4.20 MB with the five codec libraries it loaded. A
  static install puts the codecs' archives in `<libdir>` as
  `libcrate_<codec>.a`, linked through the package; a static link still
  holds one copy of each codec, so a program with codec libraries of its own
  should link the shared Crate. The headers of tl::expected, utf8cpp and
  termcolor, which failsafe's headers include, go to
  `<includedir>/crate/third_party`; utf8cpp's own headers and CMake package
  are no longer installed. A test checks that the static codec libraries'
  objects define no symbol of default visibility (`crate-quality4.15.8`).
* `byte_vector_istream` could not be move-constructed, and its implicit
  move assignment, like the implicit copy and move of
  `byte_vector_istreambuf`, left the moved-from object reading the data
  the other one now owned, freed with it. The buffer is now move-only, as
  `std::stringbuf`, and the stream has both moves: the moved-to object reads
  on from the same position, the moved-from buffer is empty and the
  moved-from stream has no buffer (badbit), as for `idecompressing_stream`
  (`crate-quality4.12.16`).
* An ARJ archive whose member header, member data or end-of-archive marker
  runs past the end of the input fails to open with `TruncatedArchive`, as
  arj refuses it, instead of listing the members before the cut; before,
  a flipped header size could also end the listing there, before the
  header CRC-32 was checked. A ZOO archive whose directory, up to the entry
  whose next pointer is 0, runs past the end of the input or points past
  it fails the same way, and so does one with a member whose data runs
  past it. Here Crate departs from lsar, which lists and extracts the
  complete members of a cut ZOO archive: a listing never ends short
  without an error (`crate-quality4.4.17`). The entry whose next pointer
  is 0, which zoo writes after the last member, ends the directory and is
  never a member, whatever bytes follow it (XMODEM padding, for one); a
  first or next pointer that reaches no entry tag, or an entry already
  read, fails the open with `InvalidHeader`, as lsar reports such an
  archive as corrupt.
* Explode fails input that ends before its end code with
  `InputBufferUnderflow`, as pklib's `explode()` (`CMP_ABORT`) and zlib's
  blast do; the one stream of that kind in testdata comes from
  implode-decoder, which takes the bytes so far. A caller that knows the
  output's size may set it with `set_expected_output_size`: reaching it
  ends the stream with or without the end code, and the end of the input
  or an end code before it fails. Explode never requires a size
  (`crate-quality4.4.22`).
* An LHA header whose common extension holds a CRC-16 (levels 2 and 3, and
  level 1 headers that carry it) must match it, or the open fails with
  `InvalidChecksum`, as lhasa lists nothing there; an extension size that
  runs past a level 2 or 3 header, which would hide that CRC-16, fails
  with `InvalidHeader` (`crate-quality4.4.24`), as does a header whose
  level byte reads 3 but whose first word is not the word size 4, which
  ended the listing before.
* DIET output must end at the size its header declares: a stream that
  would write more fails with `CorruptData` before writing it, and one
  whose end code comes before that size with `InputBufferUnderflow`
  ("Unexpected end of DIET data") (`crate-quality4.4.25`).

* CHM section 0 starts where a version 3 header's offset at 0x58 places
  it, as in libmspack, and before version 3 after the directory chunks
  (`7-zip.chm`, whose directory follows its content, now extracts its 79
  members as libmspack does). libmspack also refuses at open a section 0
  that starts past the file length header section 0 declares; Crate does
  not read header section 0, so such members fail with `TruncatedArchive`
  (`crate-quality4.2.31`).
* Crate took the entry count off a CHM directory chunk's end, which dropped
  the last entries of a nearly full chunk: `putty.chm` now lists the eight
  pages it omitted, such as `faq-win31.html`, and so all 466 members
  libmspack lists but the empty `#ITBITS`, as Crate lists no empty entry
  (`crate-quality4.2.32`).
* The CHM directory is read as libmspack's `chmd_read_headers` reads it: the
  chunks from the first PMGL chunk to the last in file order, right after
  the 84 bytes of the ITSP header, skipping PMGI chunks; in each, as many
  entries as its count says, up to its last two bytes, so that they may run
  into its free space; ENCINTs of at most 9 bytes (63 bits), leading zero
  groups included. Crate followed the chunks' next links and stopped without
  an error at a link that went back, to -1 or past the last chunk, at the
  directory length the header declares and at a name that ran past the
  free space; it placed the chunks after the declared ITSP header length,
  read entries up to the free space whatever the count, and took ENCINTs of
  up to 64 bits. Crate now also refuses, with `InvalidHeader`, the
  directories libmspack refuses before reading a chunk: chunks too small for
  a PMGL header, no chunks, a PMGL range outside the chunks or that ends
  before it starts; a PMGL chunk past the input fails with
  `TruncatedArchive`, as libmspack's read of it fails. Over 200 CHMs on the
  machine and the review's 1,878 fixtures, cuts, flips and variants, and 207
  directory variants of the fixtures (link orders, chunk ranges, counts,
  free space, wide and overlong ENCINTs), every member of a file both open
  is listed by both or by neither, with the same bytes where both extract
  it. Where libmspack would end a listing short, Crate fails the open with
  `InvalidHeader`, as it cannot report a listing in part
  (`crate-quality4.5.18`):

  * libmspack ends a chunk at an entry it cannot read, an ENCINT of more
    than 9 bytes or one or a name that runs past the chunk, goes on with
    the next chunk, lists what it read and warns that the contents are
    corrupt. 19 of the 200 CHMs fail so, against 12 before: 6 of them are
    `generate.pl`'s encints files, whose names Crate does not list anyway,
    and in the others libmspack lists 53 members that Crate would list and
    extracts 18 (6 before). New among them are `encints-widths.chm`, whose
    last four entries have 10-byte ENCINTs, other 10-byte ENCINTs and the
    CVE fixtures `cve-2015-4469` and `cve-2015-4472`, which Crate used to
    list in part; `runoff-zeros.chm`, whose last length runs into the free
    space, now lists as in libmspack.
  * libmspack skips a chunk in the PMGL range that is neither PMGL nor PMGI,
    and lists only the entries a chunk counts. Crate fails the first, and a
    chunk whose counted entries end before its free space with bytes other
    than zero between them, as those may be entries the count lost; a free
    space too small for the entries, which libmspack only warns about,
    fails the same way. A PMGI chunk in the PMGL range is skipped, as
    libmspack skips it: an index chunk there is valid when the range is
    overstated, so a PMGL chunk whose signature is damaged to PMGI drops
    its entries without an error, exactly as in libmspack.
  * libmspack keeps the low 32 bits of a name length, so a length of 2^32
    or more can give a short name; Crate fails the entry.
  * libmspack also refuses a directory whose index root lies outside its
    chunks, whose density is over 10, that has more than 1,000 chunks or
    chunks over 8,192 bytes, or whose chunks exceed the file length header
    section 0 declares. Crate reads such a directory: these fields do not
    change the chunks and entries it reads.
  * libmspack's search for a compression record can reach, through the
    index, a PMGL chunk outside the first-to-last range; Crate takes records
    only from the chunks it reads (as before).
* The LZX decoder refuses the matches libmspack's lzxd refuses, in 0.11
  (which cabextract 1.11 uses) and in git master: a match from before the
  first byte the decoder produced, one that runs past its block or its
  32 KiB frame (which covers a reset interval's end), one whose length needs
  an empty length tree, and one at a repeated offset that only an
  uncompressed block can store when it reaches past the window or, once the
  window has wrapped, past the start of the match's frame. Crate guessed the
  bytes of such matches. An uncompressed block may store R0-R2 outside the
  window: master refuses the block, but 0.11 and Crate decode it, as an
  offset no match uses changes no byte (cabextract 1.11 extracts such a
  cabinet with its checksums). A block left unfinished at a reset interval
  stays accepted, as lzxd only warns there. In CAB this changed only members
  cabextract also refuses. A CAB frame is a CFDATA block's output, where
  libmspack counts 32 KiB of folder output; the two differ only for a
  cabinet with a short CFDATA block before its last, which Crate already
  read differently, as it realigns the bit stream at each block
  (`crate-quality4.2.32`).
* LZX copies a match in blocks, where it put each byte through the output
  path: the bytes the window's ring holds in one piece at once, and a match
  that overlaps its own output in repeats of the bytes it has already
  written, which double; the copy stops before an E8 that translation may
  take, which goes through the byte path as before, and reads an R0 that an
  uncompressed block stored modulo the window, 0 being a whole window back.
  A match at a stored R0 of 0 before the window has wrapped fails with
  `CorruptData`, as one at R0 of the window's size does: Crate copied zeros
  from its fresh window there, libmspack its uninitialised window.
  `last.bin`, the 100 bytes at the end of `bigri.chm`'s 512 MiB reset
  interval, now decodes in 0.63 s instead of 3.6 s (libmspack master and
  0.11: 0.60 s). Generated 256 MiB streams of verbatim blocks decode in
  0.52-0.56 s instead of 2.1 s (libmspack 0.31-0.39 s), and ones where one
  byte in ten is an E8 in 1.0-1.4 s instead of 2.2-2.4 s (0.51-0.56 s), as
  each E8 and its operand still take the byte path. On real content the
  gap is wider: the whole LZX section of `putty.chm` (1.35 MB) decodes in
  5.6 ms instead of 13.0 ms and that of `bass.chm` (240 KB), read in place
  from the machine, in 1.0 ms instead of 2.3 ms, against 3.2 ms and 0.54 ms
  for libmspack 0.11's lzxd (1.8x and 1.9x), as there matches are short and
  the time goes to decoding symbols and reading bits: `decode_some`, whose
  Huffman lookups are inlined, takes 56% of the profile and the bit reader
  14%, and a separate task covers them. No LZX cabinet of executables was
  on the machine outside game folders, which were not read, so none was
  timed. The output is the same
  as before for every member of 2,315 CHMs and 7,188 CABs (the fixtures,
  the machine's CHMs, the review's corpus, cuts and crafted cabinets),
  opened whole or as a stream, and for the generated streams given in
  pieces down to a byte. Quantum also copies byte by byte, but blocks
  gained nothing on its largest fixture; MSZIP's inflate already copies in
  blocks (`crate-quality4.8.10`).
* CHM section 1 decodes as libmspack decodes a member it extracts with a
  fresh decompressor. The reference is libmspack's git master (after
  0.11alpha), whose chmd and lzxd the tests and sweeps were checked with
  (the lane's notes first called it 0.10). A member decodes from the reset
  table entry of its reset interval, with the table's length padded as
  libmspack pads it, `length + interval - 1 & -interval`, which gives whole
  intervals only for an interval that is a power of two, or, without a
  usable entry, from the content's start with the SpanInfo record's length.
  The input runs to the end of the file whatever the Content and ResetTable
  records declare. Only the frames libmspack decodes for the member count:
  through the frame holding its first byte and, unless those already hold
  it, the frame holding the byte after its last, so a damaged frame fails
  only the members that need it, where Crate used to decode the whole
  section and fail every member. Each start has one decode, which goes on
  only as far as the members asked for need, so a member's outcome does not
  depend on the others; a member may need at most 1 GiB of it. Section 1
  holds at most 1 GiB of decoded bytes, the copy of the member being
  extracted included, and its decoders' windows at most 64 MiB: the decodes
  used least recently are dropped and decoded again when needed, and a
  member whose decode and copy would not fit together is decoded alone into
  its copy, as libmspack decodes it, with 64 KiB more for the frames around
  it. Extracting all of `putty.chm` takes 20 ms (15 ms on w3l, which listed
  457 members and decoded its section whole), a 100-byte member at the start
  of a 512 MiB reset interval 6 ms and 23 MB instead of about 5 s and
  550 MB, and all members of a 1.22 GiB section with two 900 MiB members
  peak at 1.0 GB of memory, input included, where a decode and its copy took
  1.96 GB. The records are the last directory entry with libmspack's exact
  name in section 0 or 1, or else the first whose name is the same but for
  case in any section, which libmspack's directory search finds; entries
  past section 1 are not listed. ControlData must be 28 bytes with an
  interval that fits libmspack's `int`, ResetTable 40 bytes to 1 MB with
  32 KiB frames, 4- or 8-byte entries and a length and entry that are not
  negative as signed 64-bit numbers, SpanInfo 8 bytes with a positive
  length; a ResetTable of a valid length that cannot be read fails
  section 1. Reading section 1 by its SpanInfo record where the ResetTable's
  length or entry is negative is master's behaviour, kept by choice: 0.11
  takes the negative values as they are and fails every section 1 member.
  Over 200 CHMs on the machine, 459 members libmspack refuses no longer
  extract, none it extracts fails, and the eight it lists that Crate now
  lists too extract as in libmspack. Differences that remain
  (`crate-quality4.2.32`):

  * A ResetTable that gives section 1 a length of zero fails with
    `InvalidHeader`; libmspack writes one byte of the member and succeeds.
  * libmspack's chmlist reuses one decompressor for members in ascending
    order, so its results can depend on what it extracted before: E8
    translation counts positions from where that decompressor started,
    and after a ResetTable it cannot read, later members still extract
    with the decompressor left over. Crate gives each member the result
    of a fresh extraction. On the 200 CHMs both orders agree.
  * libmspack finds a record whose name differs in case with its
    directory search, which relies on the quick reference area and the
    sorted order of names; Crate takes the first such entry in directory
    order, which differs only in directories whose order is broken. That
    search also resets libmspack's error, so a SpanInfo record found only
    by it lets section 1 decode after a ResetTable that cannot be read,
    and a damaged directory chunk it meets fails section 1; Crate treats
    a record found by case as one found by its exact name.

Codec streams that end early at final input fail with
`InputBufferUnderflow` and a message naming the codec ("Unexpected end of
RNC data", "Unexpected end of xz input"; `crate-quality4.6.3`), except
where the format's own decoder ends there by design:

* HA's arithmetic decoder reads up to two zero bytes past the end, which a
  valid stream may need, and fails only after them.
* SZDD's LZSS and the LZW decoders end where the input ends, inside a token
  too. LHA reads LArc's -lz5- with the same LZSS decoder but fails a member
  it leaves short of the declared size ("Unexpected end of LArc LZ5 data").
* LZH (LHA, ARJ methods 1-3 and ZOO) ends at the end of a block, or where
  a literal or length symbol cannot be completed from the input that is
  left; other fields cut short fail.

### RAR archive and decoder verification

The archive reader borrows contiguous, unencrypted member data from its
owned input. Split members still gather their parts and encrypted members
use a separate buffer. During solid replay one scratch buffer serves
successive predecessors. From RAR 1.5 on, a damaged predecessor
can leave usable history and later members are checked individually. In
RAR 1.4 a failed predecessor stops the group.

An independent comparison changed one bit per trial in 13,490 solid
archive inputs. Fresh and sequential extraction agreed on all 47,125
member results. All 19,589 successful outputs matched the original bytes.
The two PPM scans and the split RAR5 scan matched unrar 7.00. Crate
rejects over-subscribed code tables at offset 155 in
`rar7_solid_first.rar` and offsets 218 through 253 in steps of seven in
`solid_lz.rar`. RAR 1.5 and 2.0 retain their documented differences on
malformed input. The regression cases include actual decode failures at
RAR5 offset 309, LZ offset 582 and PPM offset 66. Reinstating an early
return on a predecessor error failed all five recovery tests.

The following measurements cover opening the first volume by path and
extracting all files once in order. Each row compares the same Release
shared library build immediately before and after the archive changes,
with the new decoders in both. Calls count C++ allocations. Peak is the
maximum sum of live allocation sizes in bytes as reported by glibc
`malloc_usable_size`. Output is released between files.

| Archive | Calls before | Calls after | Peak before | Peak after |
| --- | ---: | ---: | ---: | ---: |
| Recreated `t.rar` | 32 | 30 | 1,004,264 | 878,960 |
| `filters/x86-solid.rar` | 28 | 26 | 681,440 | 648,712 |
| `v29/solid_lz.rar` | 28 | 24 | 5,314,520 | 5,313,728 |
| `solid_test.rar` | 32 | 32 | 106,056 | 106,048 |

The earlier local `t.rar` was unavailable. The replacement has the same
member count, total size and dictionary. For each file in order, take the
next 125,000 bytes from a Python `random.Random(31)` instance using
`randbytes`, then repeat that block once. Pack with RAR 7.00 using
`rar a -ma5 -md512k t.rar a b`. The earlier timings used different data.

The shared match copy matched a byte-at-a-time model in 7,604,513 cases,
including offsets larger than the LHA ring. Across 953 sample paths all
1,611 member hashes and 548 errors agreed with the previous code.
Alternating the two Release builds on a pinned CPU gave a median change
of −36.5% on `bigri.chm`, −1.3% on `putty.chm`, +0.4% on `lz64.rar`
and +2.5% on `lz_kinds.rar`. A short run of RAR 2.0 `acid-70a.rar`
was 5.1% slower. Two longer comparisons of 12 pairs with 22 repetitions
per sample gave median paired changes of +0.65% and +3.53% on different
CPUs. Callgrind counted 248,750,596 instructions before and 248,756,004
after. A small wall-time regression on this input remains possible.

The installed-package consumer opens a signature-only RAR and checks
`TruncatedArchive`. A comparison of dynamic symbols from the Release
libraries with `nm -D -C --defined-only` retained all public
`rar_archive` operations. The private parsing functions moved out of the
installed header and no `rar_archive::impl` functions are exported.

## Third review

`crate-quality3` started from commit `c87d0eb`, the end of the second
review. The numbers below exclude the earlier savings and follow the same
counting rules: untracked source files, build lists, comments, blank lines
and final unterminated lines count; fixtures, their generators under
`testdata`, notes and Beads records do not.

| Tree | Before | After | Change |
| --- | ---: | ---: | ---: |
| Production in `src` | 24,047 | 23,452 | −595 |
| Public headers in `include` | 2,192 | 2,183 | −9 |
| Tests and support in `test` | 10,358 | 13,311 | +2,953 |
| Total | 36,597 | 38,946 | +2,349 |

Production shrank by 2.5% while gaining the corrections below. The MSZIP
decoder and inflater fell from 736 to 371 lines on a shared miniz adapter,
KWAJ from 547 to 397 and the 16 RAR source files from 5,337 to 5,259 lines.
The tests grew with characterization and regression cases for each
correction.

### Current verification

The [build commands](#test-matrix), toolchain and dependency revisions of
the first review still apply: GCC 13.3, CMake 3.28.3, Neutrino CMake
`03ded90`, failsafe `41f4de4` and lib_bstream `21e1926`. Both Release builds
started from empty directories with warnings as errors, produced no
warnings, and a second build had no work to do. The minimal configuration
ran with `-DNEUTRINO_CRATE_INSTALL=OFF`, which it needed then because the
install export set lacked failsafe (`c87d0eb` failed the same way). It now
installs with the default options, failsafe's package included. The sanitizer
configuration also turns installation off. All runs had zero skips.

| Configuration | Passed cases | Assertions |
| --- | ---: | ---: |
| Release with all optional codecs | 471 | 564,127 |
| Release with optional codecs off | 463 | 563,897 |
| AddressSanitizer and UndefinedBehaviorSanitizer | 463 | 563,897 |

The suites started with 452 and 444 cases. 53 case names are new: 43 new
cases, seven table-driven cases and three renamed cases. 34 left: 18
per-method and per-sample ARC, ZOO, HA, ARJ and ACE cases and ten per-part
split CAB cases became table-driven cases, three CHM listing cases became
one, and three were renamed. Assertions fell from 750,029 and 749,821
because the shared split checker asserted on every decoder call and now
asserts once per input schedule; a log of all 360,092 decoder calls in 45
streaming cases was identical before and after. Clang 18 `-fsyntax-only
-Werror` passed all 52 production and 35 test translation units. The
clang-tidy checks of the second review plus
`readability-redundant-inline-specifier`, `readability-redundant-casting`
and `readability-redundant-member-init` reported 10 project diagnostics at
`c87d0eb` and none now. The sanitizer run reported nothing.

### Corrections

Each correction has a regression test that fails when the fix is reverted.
For the static libarchive link, the check is a static parent consumer with
every optional codec on, kept outside the repository, which fails to link at
`c87d0eb`; the documented consumer turns libarchive off.

* **MSZIP.** Cabinets with several data blocks per folder extract again:
  each CFDATA block restarts the frame and keeps the folder's history, and
  must produce its declared length. Frames read the 32 KiB window by
  position, as in libmspack. All 13 members of six generated cabinets in
  `testdata/cab/mszip` match cabextract; `c87d0eb` extracted only the
  one-block control.
* **KWAJ.** Method 4 reads libmspack's length-prefixed CK frames, ending at
  a zero length or a block boundary; an empty payload or a data offset past
  the end gives an empty file. Header parsing and live decoding share one
  validation path, so the eight files with a one- to eight-character name
  and a four-character extension, `f14.kwj` through `f84.kwj`, now fail in
  both. Against libmspack 0.11 every method 4 file among 495 generated KWAJ
  files agrees.
* **Quantum.** Quantum data in CAB folders decodes to libmspack's output.
  `qtm.txt` and the CVE-2010-2801 sample now have cabextract's CRC-32 values
  (3838805597 and 1492725858). Matches may run past a short last block but
  not past its 32 KiB frame, so both max-size-block cabinets fail. Window
  sizes outside 10–21 bits are rejected.
* **RAR5.** Filters apply at their stream position across output calls and
  stay with the file that queued them in solid mode. The x86 filter is
  reversed on the decoded bytes. The history window grows with the data.
  A match requiring more than 1 GiB of available history fails with
  `AllocationLimitExceeded`. Archives written by RAR with DELTA filters and
  with matches 1.2 MiB back extract, and a solid archive written with
  `-mcE+` extracts in either member order.
* **Legacy readers.** ARC members cut short fail with `TruncatedArchive` and
  ZOO bounds member data without a 32-bit sum. ACE and ARC results grow with
  the decoded bytes instead of the declared size, and ACE takes its
  dictionary size from the low four parameter bits as unace does.
* **Streams and others.** Stream reads honor a decoder that needs output
  before fetching input. ZIP validates empty DEFLATE members. SZDD selects
  its header length from the signature. RNC method 1 keeps its packed data,
  and method 2 resumes between the bits of one code. A static Crate build
  with libarchive links `archive_static`.

### Archive comparisons and compatibility

The listing, extraction and checksum records of the [archive
comparisons](#archive-comparisons) were replayed: 605 rows for the 48
original archives, 488 HA, HYP and LHA rows in each time zone, 242 RAR rows
from 63 inputs and 932 rows for the 129 CAB, ZIP, CHM, ACE, ARC, ARJ, ZOO,
StuffIt and floppy fixtures present at `c87d0eb` plus six libarchive inputs.
The earlier 489 HA, HYP and LHA records counted one name containing a
newline as two lines. The 16 fixtures added here are covered by their own
tests, whose CAB and RAR expectations come from cabextract and unrar. Only
intended differences remain: the Quantum rows above, the CVE-2015-4470 error
message and six `acid-70a.rar` messages that now end with "of table". Error
codes, other bytes, checksums and metadata are unchanged.

The set of installed files is unchanged. Seven public headers changed:
private declarations were removed from `kwaj.hh` and `rar.hh`, commented-out
accessors from `arc.hh` and `arj.hh` and redundant `inline` from `types.hh`.
`decompressor.hh` shares its refill check with `decompressing_stream`, which
gained a member, so its users must rebuild. The shared library exports 1,134
instead of 1,132 names. The 17 removed names are five private members of
exported classes, eight retired MSZIP and Huffman internals and four library
instantiations. The 19 added names are private decoder internals and one
library instantiation. The parent, static install and installed-package
consumers passed, without bstream in the installed CMake files.

### Memory and timings

| Measurement | Before | After |
| --- | ---: | ---: |
| ACE `license1.ace` extraction allocations / bytes | 35 / 188,018 | 33 / 56,946 |
| ARC `crunch.arc` extraction allocations / bytes | 4 / 146,525 | 2 / 15,453 |
| CHM open allocations, `main.chm` / `putty.chm` | 63 / 2,503 | 27 / 1,266 |
| Peak memory, 47-byte ARC declaring 3.75 GiB | 4.9 MiB | 4.8 MiB |
| Peak memory, RAR5 `tE5.rar` | 34.5 MiB, fails | 50.5 MiB |

Peak memory is the maximum resident set size reported by `/usr/bin/time`. An
intermediate version that sized ARC results from the declared size used 3.75
GiB, the declared size, on that archive; results now grow with the decoded
bytes. The RAR5 window grows to the declared dictionary, bounded by the
history the file can reach, which is what extracts that archive correctly.

Median microseconds per operation, with minimum and maximum, come from 25
alternating runs pinned to one CPU against the `c87d0eb` Release shared
library. CAB and RAR samples open the archive and extract every member per
operation; ACE, ARC and ZOO open once and extract the first member; DEFLATE
decodes `testdata/inflate/6000.*` with one call. The RAR samples are local
archives outside the repository, written by RAR 7.00: `t.rar` holds 500,000
bytes in two members with a 512 KiB dictionary, and `tE5.rar` holds those
members and a 9.5 MB member with a 16 MiB dictionary.

| Sample | Before | After |
| --- | ---: | ---: |
| MSZIP `one-block.cab` | 121.6 (121.0–125.9) | 26.6 (25.6–32.7) |
| Quantum `multi-block.cab` | 3,191 (3,143–3,387) | 1,773 (1,764–1,895) |
| ACE `license1.ace` | 141.7 (140.2–156.1) | 118.3 (117.5–128.8) |
| ARC crunch / crunch2 / squashed | 125.0 / 120.2 / 114.2 | 109.8 / 105.5 / 99.8 |
| ZOO `default.zoo` | 114.3 (113.0–124.8) | 114.4 (113.3–132.6) |
| Raw DEFLATE / zlib / gzip | 50.4 / 89.6 / 50.2 | 51.3 / 90.5 / 51.2 |
| RAR `t.rar` | 7,757 (7,621–8,406) | 7,565 (7,493–8,159) |

MSZIP took 78% less time, Quantum 44%, ACE 17% and ARC 12–13%. The DEFLATE
wrappers took 1–2% longer on the shared adapter. `c87d0eb` produced wrong
Quantum output and could not extract the larger RAR5 samples; `tE5.rar` now
takes 141 ms. Results vary locally and apply only to these samples.

### Review and duplication

Every change group had an independent review and focused retests, followed
by a re-review of the fixes. Three reviews then compared MSZIP and KWAJ with
cabextract and libmspack 0.11, RAR with archives written and checked by RAR
7.00, and the legacy readers with `c87d0eb` over 16,000 mutated and
truncated files. A final review covered the fixes they led to. Each fix was
checked by reverting it in a separate copy and confirming that a test
failed.

Distinct repeated eight-line sequences fell from 75 to 45 and excess
instances from 129 to 90. A token scan with the second review's rules,
reimplemented and applied to both trees, found exact matches of at least 43
tokens falling from 217 to 197 in production and from 248 to 180 in tests;
normalized matches of at least 60 tokens fell from 286 to 269 and from 708
to 587 respectively. Its baseline differs from the second review's figures,
so only its own before and after counts compare.

### Known differences and follow-ups

* MSZIP in CAB and KWAJ method 4 now decodes DEFLATE length symbols 286 and
  287 as zero-length matches, as miniz and Crate's other DEFLATE paths
  already did. `c87d0eb` and libmspack reject them. Rejecting them again on
  the shared inflater needs a change to miniz. (Since then every DEFLATE
  path rejects them, on Crate's own inflater; see the fourth review.)
* A CFDATA block whose decoded length differs from its declared length
  fails, as the MSZIP correction requires. libmspack ignores the declared
  length of MSZIP blocks, so cabextract extracted the tested blocks whose
  length was off by one. The CAB reader still accepts CFDATA blocks
  declaring more than 32,768 bytes; only MSZIP rejects such frames. LZX
  window sizes are clamped. Decoding a folder as a whole also fails members
  that end before an error, as in `cross-block.cab`, whose first member
  cabextract extracts.
* KWAJ differs from libmspack 0.11 in cases that predate this review: method
  2 starts its window at 4096−16 where libmspack uses 4096−18; header flags
  0x02 and 0x04 are read as four-byte fields; methods 0–3 reject an empty
  payload or a data offset past the end; method 3 fails at input that ends
  inside a token, where libmspack succeeds, and decodes some token streams
  that libmspack rejects; Crate accepts the variant signature byte 0x33,
  which libmspack rejects, and rejects a filename cut off by the end of the
  file, which libmspack accepts. Header parsing now rejects that file too,
  as live decoding already did.
* The fourth review added RAR 7 distance codes and corrected early
  RAR 2.9 PPM completion with small output buffers.
* ACE LZ77 moves its whole dictionary for each output byte once the window
  is full, so members larger than the dictionary take time proportional to
  the dictionary size per byte.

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
six including `rar_ppm.hh` (since replaced by `ppmd7.hh` and `rar_29_ppm.hh`). Moving non-template bodies into their existing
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
lack part 2, so the first parts remain incomplete. RAR 5 timestamps now
use local time for conversion to DOS stamps. RAR 2.9 padding, PPM transitions and the RAR 5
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
