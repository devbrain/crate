#pragma once

#include <crate/core/types.hh>
#include <vector>
#include <cstring>

namespace crate {
    // RAR5 filter types
    enum class rar_filter_type : u8 {
        DELTA = 0, // Delta encoding (for audio/image data)
        E8 = 1, // x86 E8 (CALL) instruction filter
        E8E9 = 2, // x86 E8/E9 (CALL/JMP) instruction filter
        ARM = 3, // ARM BL instruction filter
    };

    // A single filter to be applied to decompressed data
    struct CRATE_EXPORT rar_filter {
        rar_filter_type type = rar_filter_type::DELTA;
        u64 block_start = 0; // Start position in output
        u64 block_length = 0; // Length of data to filter
        u8 channels = 0; // Number of channels (for DELTA filter)
    };

    // RAR5 filter processor
    class CRATE_EXPORT rar5_filter_processor {
        public:
            // Add a filter to be applied
            void add_filter(const rar_filter& filter);

            // Clear all filters
            void clear();

            // Apply all filters to data at given file position
            // Returns true if any filters were applied
            bool apply_filters(u8* data, size_t size, u64 file_pos) const;

        private:
            // DELTA filter: reverse delta encoding
            // Data is encoded as differences between adjacent values per channel
            static void apply_delta_filter(u8* data, size_t size, u8 channels);

            static void apply_x86_filter(u8* data, size_t size, u64 file_pos, bool include_jumps);

            // ARM filter: reverse ARM BL (Branch with Link) instruction transformation
            // ARM BL instructions are 4 bytes: EB xx xx xx (condition "always")
            // The offset is a 24-bit signed value shifted left by 2
            static void apply_arm_filter(u8* data, size_t size, u64 file_pos);

            std::vector <rar_filter> filters_;
    };
} // namespace crate
