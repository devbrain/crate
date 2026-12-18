#include "test_streaming.hh"
#include <crate/compression/arc_lzw.hh>
#include <crate/compression/zoo_lzw.hh>

using namespace crate;

TEST_CASE("ARC and ZOO LZW preserve bit position across code growth and clear") {
    auto verify = [](decompressor& decoder, unsigned initial_literals) {
        crate::test::lsb_bit_writer writer;
        byte_vector expected;
        for (unsigned i = 0; i < initial_literals; ++i) {
            writer.push_bits(i & 255, 9);
            expected.push_back(static_cast<byte>(i));
        }
        writer.push_bits('x', 10);
        writer.push_bits(256, 10); // Reset dictionary at a non-byte boundary
        writer.push_bits('y', 9);
        writer.push_bits('z', 9);
        expected.insert(expected.end(), {'x','y','z'});
        crate::test::check_splits(decoder, writer.finish(), expected);
    };
    SUBCASE("ARC squashed") {
        arc_lzw_decompressor arc(true);
        verify(arc, 256);
    }
    SUBCASE("ZOO") {
        zoo_lzw_decompressor zoo;
        verify(zoo, 255);
    }
}
