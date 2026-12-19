#pragma once

#include <crate/core/types.hh>

namespace crate::arc {

// RLE90 applies to both packed data and the bytes emitted by crunched LZW.
// A count includes the preceding literal. An initial run repeats zero.
class rle90 {
public:
    unsigned accept(byte value) {
        constexpr byte dle = 0x90;
        if (escaped_) {
            escaped_ = false;
            if (value) {
                const unsigned count = value - static_cast<unsigned>(have_value_);
                have_value_ = true;
                return count;
            }
            value = dle;
        } else if (value == dle) {
            escaped_ = true;
            return 0;
        }
        value_ = value;
        have_value_ = true;
        return 1;
    }

    [[nodiscard]] byte value() const { return value_; }

private:
    bool escaped_ = false;
    bool have_value_ = false;
    byte value_ = 0;
};

inline byte_vector unpack_rle(byte_span input) {
    byte_vector output;
    output.reserve(input.size() * 2);
    rle90 decoder;
    for (byte value : input) {
        const auto count = decoder.accept(value);
        output.insert(output.end(), count, decoder.value());
    }
    return output;
}

} // namespace crate::arc
