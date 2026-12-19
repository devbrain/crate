#pragma once

#include <crate/core/system.hh>

namespace crate::detail {
    template<class Checksum>
    struct crc_output_stream final : output_stream {
        explicit crc_output_stream(output_stream& target) : dest(target) {}

        void_result_t write(byte_span data) override {
            crc.update(data);
            return dest.write(data);
        }

        output_stream& dest;
        Checksum crc;
    };
}
