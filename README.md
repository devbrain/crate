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

```bash
cmake -B build -DCMAKE_INSTALL_PREFIX=/usr/local
cmake --build build
cmake --install build
```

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
