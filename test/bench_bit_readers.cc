// Standalone comparison against earlier Crate revisions. See docs/BSTREAM.md.
#include <crate/compression/ace_lz.hh>
#include <crate/compression/lzx.hh>
#include <algorithm>
#include <chrono>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>

using namespace crate;

namespace {
    byte_vector load(const char* path, size_t size) {
        std::ifstream input(path, std::ios::binary);
        byte_vector data(std::istreambuf_iterator<char>(input), {});
        if (data.size() != size) throw std::runtime_error(path);
        return data;
    }

    template<class Factory>
    void measure(const char* name, Factory make, byte_span input,
                 const byte_vector& expected, unsigned iterations) {
        using clock = std::chrono::steady_clock;
        byte_vector output(expected.size());
        // Use aligned chunks here so that both revisions can finish the run.
        for (size_t chunk : {0u, 64u}) {
            const auto start = clock::now();
            for (unsigned i = 0; i < iterations; ++i) {
                auto decoder = make();
                if (!chunk) {
                    auto bytes = decoder.decompress(input, output);
                    if (!bytes || *bytes != output.size()) throw std::runtime_error(name);
                    continue;
                }
                decoder.set_expected_output_size(expected.size());
                auto src = input;
                auto dst = mutable_byte_span(output);
                for (;;) {
                    auto part = src.first(std::min(src.size(), chunk));
                    auto r = decoder.decompress_some(part, dst, part.size() == src.size());
                    if (!r || r->bytes_read > part.size() || r->bytes_written > dst.size())
                        throw std::runtime_error(name);
                    src = src.subspan(r->bytes_read);
                    dst = dst.subspan(r->bytes_written);
                    if (r->finished()) break;
                    if (!r->bytes_read && !r->bytes_written) throw std::runtime_error(name);
                }
                if (!src.empty() || !dst.empty()) throw std::runtime_error(name);
            }
            const std::chrono::duration<double, std::micro> elapsed = clock::now() - start;
            if (output != expected) throw std::runtime_error(name);
            std::cout << name << ' ' << chunk << ' ' << elapsed.count() / iterations << '\n';
        }
    }
}

int main() {
    const auto cab = load("testdata/cab/mspack/mszip_lzx_qtm.cab", 379);
    const auto line = std::string(65, '-') + "\n";
    const auto text = line + "If you can read this, the LZX decompressor is working!\n" + line;
    measure("LZX", [] { return lzx_decompressor(18); },
            byte_span(cab).subspan(209, 114), byte_vector(text.begin(), text.end()), 2000);

    const auto license = load("testdata/LICENSE", 11357);
    for (auto path : {"testdata/ace/license1.ace", "testdata/ace/license2.ace"}) {
        const auto ace = load(path, 4047);
        measure(path, [] {
            ace_lz_decompressor decoder;
            decoder.set_dictionary_size(1u << 20);
            return decoder;
        }, byte_span(ace).subspan(95), license, 1000);
    }
}
