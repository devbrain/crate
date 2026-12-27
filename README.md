# crate

A neutrino ecosystem compiled library

## Requirements

- CMake 3.20+
- C++20 compiler

## Building

```bash
cmake -B build
cmake --build build
```

Crate fetches the header-only [lib_bstream](https://github.com/devbrain/lib_bstream)
through Neutrino CMake. It stays private to the build. See the
[CMake guide](docs/BSTREAM.md#neutrino-cmake-integration) for parent projects and local checkouts,
and [Binary I/O in Crate](docs/BSTREAM.md) for parser and decoder examples.

## Testing

```bash
cmake -B build -DNEUTRINO_CRATE_BUILD_TESTS=ON
cmake --build build
ctest --test-dir build
```

## Installation

Every configuration installs the Crate package, with the failsafe package
Crate fetched, which the installed headers use.

```bash
cmake -B build -DCMAKE_INSTALL_PREFIX=/usr/local -DNEUTRINO_CRATE_BUILD_TESTS=OFF
cmake --build build
cmake --install build
```

A top-level build also builds the tests unless
`-DNEUTRINO_CRATE_BUILD_TESTS=OFF`, and the tests need a shared Crate; without
them Crate is a static library unless `-DNEUTRINO_CRATE_BUILD_SHARED=ON`. Add
`-DNEUTRINO_CRATE_WITH_{ZSTD,XZ,LIBARCHIVE,BZIP2,BROTLI}=OFF` for a Crate
without the optional codecs.

The optional codecs Crate is built with (libarchive, zstd, liblzma, brotli
and bzip2) are Crate's own copies, static libraries whose symbols are
hidden. A shared Crate holds them: it loads no codec library and exports
none of their symbols, only Crate's own, so a program that also links the
system's libarchive, zstd, liblzma or brotli calls that copy while Crate
keeps calling its own. A static Crate's install puts their static libraries
in `<libdir>` under names of Crate's own (`libcrate_libarchive.a`,
`libcrate_zstd.a`, `libcrate_liblzma.a`, `libcrate_brotlidec.a`,
`libcrate_brotlicommon.a`; bzip2 is inside `libcrate.a`), and the package
links them into the program. None of their headers, packages, tools or
documents is installed, and the archives' names are Crate's own, so an
install overwrites or shadows no file of another copy in the prefix. Their
licences are installed in `<datadir>/doc/crate/licenses`. Headers of codecs
that are off are not installed.

That keeps files apart, not symbols: a static link holds one copy of each
codec. A program that links a static Crate and its own zstd, liblzma,
libarchive, brotli or bzip2 shares one copy of that codec with Crate, and
the link order picks which one (CMake puts the program's own libraries
first), without a warning. Hidden visibility does not prevent this. Such a
program should link the shared Crate, which keeps its own copies, or use the
codec versions Crate is built with.

The codecs' symbols are hidden at compile time (`-fvisibility=hidden`, with
their export macros left empty), and a shared Crate's linker keeps every
symbol of the static libraries it links out of the dynamic symbol table:
`--exclude-libs,ALL` with GNU ld, gold, lld and MinGW's ld, `-load_hidden`
with Apple's linker (CMake 3.24 or newer; with older CMake the compile-time
hiding alone applies). A Windows DLL exports only what is marked
`dllexport`, which the static codecs are not. Only Linux builds are tested.

The failsafe package Crate installs has failsafe's headers and the three
header-only libraries they include: tl::expected and utf8cpp, which
`failsafe/expected.hh` (and so Crate's headers) includes, and termcolor,
which failsafe's logger (and so `failsafe/failsafe.hh`) includes. They are
installed in `<includedir>/crate/third_party`, which only the packages'
targets name, so they shadow no copy in the prefix either.

### Versions

Before 1.0, any minor release may change the ABI. The shared library's
SONAME therefore carries the minor version (`libcrate.so.0.1`, installed as
`libcrate.so.0.1.0` with the `libcrate.so.0.1` and `libcrate.so` links), so
a program built against one minor release does not load another, and
`find_package(crate 0.1)` accepts only 0.1.x (`SameMinorVersion`). From 1.0
the SONAME carries the major version alone and the package accepts the same
major version. Windows DLL names and static libraries do not change.

## Usage

### FetchContent

```cmake
include(FetchContent)
FetchContent_Declare(crate
    GIT_REPOSITORY https://github.com/devbrain/crate.git
    GIT_TAG main
)
FetchContent_MakeAvailable(crate)

target_link_libraries(your_target PRIVATE neutrino::crate)
```

### find_package

```cmake
find_package(crate REQUIRED CONFIG)
target_link_libraries(your_target PRIVATE neutrino::crate)
```

## License

MIT License - see LICENSE file for details.

The PPMd model and range decoder of RAR 2.9 PPM blocks
(`src/crate/compression/ppmd7.cc` and `ppmd7.hh`) are a C++ adaptation of 7-Zip's
`Ppmd7.c` and `Ppmd7aDec.c` by Igor Pavlov, which are in the public domain. That code is
based on PPMd var.H (2001) by Dmitry Shkarin and on the carryless range coder (1999) by
Dmitry Subbotin, both in the public domain. The adaptation is in the public domain too.
