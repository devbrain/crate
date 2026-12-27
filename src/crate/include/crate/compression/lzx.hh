#pragma once
#include <crate/core/bit_reader.hh>
#include <crate/core/decompressor.hh>
#include <crate/core/huffman.hh>
#include <crate/core/lz_window.hh>
#include <array>
#include <cstring>
#include <memory>

namespace crate {

namespace detail {
    struct decode_cursor;
}

// LZX mode variants. Both start with the E8 translation header. CHM content is padded
// to whole 32 KiB frames, which E8 translation scans in full, as in libmspack.
enum class lzx_mode {
    cab,  // CAB format
    chm   // CHM format
};

// LZX constants
namespace lzx {
    // Valid window size range (in bits)
    constexpr unsigned MIN_WINDOW_BITS = 15;  // 32KB minimum
    constexpr unsigned MAX_WINDOW_BITS = 21;  // 2MB maximum

    constexpr unsigned MIN_MATCH = 2;
    constexpr unsigned MAX_MATCH = 257;
    constexpr unsigned NUM_CHARS = 256;
    constexpr unsigned NUM_PRIMARY_LENGTHS = 7;
    constexpr unsigned NUM_SECONDARY_LENGTHS = 249;

    constexpr unsigned BLOCKTYPE_INVALID = 0;
    constexpr unsigned BLOCKTYPE_VERBATIM = 1;
    constexpr unsigned BLOCKTYPE_ALIGNED = 2;
    constexpr unsigned BLOCKTYPE_UNCOMPRESSED = 3;

    constexpr unsigned NUM_ALIGNED_SYMBOLS = 8;

    // Position slot base values and extra bits
    constexpr std::array<u32, 51> position_base = {
        0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192,
        256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144,
        8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304,
        131072, 196608, 262144, 393216, 524288, 655360, 786432,
        917504, 1048576, 1179648, 1310720, 1441792, 1572864,
        1703936, 1835008, 1966080, 2097152
    };

    constexpr std::array<u8, 51> extra_bits = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
        14, 14, 15, 15, 16, 16, 17, 17, 17, 17, 17, 17,
        17, 17, 17, 17, 17, 17, 17, 17, 17
    };
}

class CRATE_EXPORT lzx_decompressor : public bounded_decompressor {
public:
    /// Create an LZX decompressor with validation
    /// @param window_bits Window size in bits (15-21)
    /// @param mode LXZ variant (cab or chm)
    /// @return Decompressor or error if window_bits is invalid
    static result_t<std::unique_ptr<lzx_decompressor>> create(
        unsigned window_bits,
        lzx_mode mode = lzx_mode::cab);

    /// Constructor (prefer using create() for validation)
    /// @param window_bits Window size in bits (15-21, unchecked)
    /// @param mode LZX variant (cab or chm); in chm the last frame is a padded 32 KiB frame
    explicit lzx_decompressor(unsigned window_bits, lzx_mode mode = lzx_mode::cab);

    /// Reset decoder state at a CHM reset interval
    /// Clears decoder state but preserves window contents
    void reset_at_interval();

    /// Decode CHM content as libmspack does from a reset table entry or the content's
    /// start: one stream that resets itself every `frames` frames, whose last frame ends
    /// with the output instead of being padded. Kept until reset().
    void set_reset_interval(unsigned frames);

    /// Frames decoded in full since the last reset(). After an error their bytes are in
    /// the output, as libmspack writes each frame once it is decoded.
    [[nodiscard]] u32 frames_finished() const { return e8_frames_; }

    result_t<stream_result> decompress_some(
        byte_span input,
        mutable_byte_span output,
        bool input_finished = false
    ) override;

    void reset() override;

    // Start the next 32 KiB frame, a CAB data block: restarts the bit stream but keeps
    // the current LZX block, the window and R0-R2
    void set_expected_output_size(size_t size) override;

private:
    // The decoding step; decompress_some notes its output.
    result_t<stream_result> decode_some(byte_span input, mutable_byte_span output, bool input_finished);

    // Lets tests start E8 translation near its 1 GiB limit.
    friend struct lzx_test_access;

    enum class state : u8 {
        READ_CAB_HEADER,       // CAB-specific: read E8 translation flag
        READ_CAB_FILESIZE,     // CAB-specific: read file size for E8 translation
        READ_BLOCK_TYPE,
        READ_BLOCK_SIZE_HI,
        READ_BLOCK_SIZE_LO,
        READ_ALIGNED_TREE,
        READ_MAIN_TREE_0,
        READ_MAIN_TREE_1,
        READ_LENGTH_TREE,
        DECODE_MAIN_SYMBOL,
        READ_LENGTH_SYMBOL,
        READ_OFFSET_VERBATIM,
        READ_OFFSET_ALIGNED,
        COPY_MATCH,
        UNCOMPRESSED_ALIGN,
        UNCOMPRESSED_R0,
        UNCOMPRESSED_R1,
        UNCOMPRESSED_R2,
        UNCOMPRESSED_COPY,
        UNCOMPRESSED_PAD
    };

    enum class tree_state : u8 {
        READ_PRETREE_LENGTHS,
        BUILD_PRETREE,
        DECODE_LENGTHS,
        DONE
    };

    enum class run_state : u8 {
        NONE,
        READ_RUN_BITS,
        READ_REPEAT_SYMBOL,
        FILL_RUN
    };

    enum class e8_phase : u8 {
        SCAN,     // bytes go straight to the output
        COLLECT,  // holding the four bytes after an E8
        FLUSH     // writing the translated bytes
    };

    void init_state();
    void reset_block_state();
    void start_frame();
    void end_frame();
    u32 next_frame_size() const;

    // Every decoded byte goes through put(), which needs can_put() first. These four are
    // inline, defined in lzx.cc, the only place that calls them, so that the calls for
    // each byte need not go through the shared library's PLT.
    inline bool can_put(detail::decode_cursor& io);
    inline void put(detail::decode_cursor& io, u8 value);
    // The match at R0 in blocks, while bytes go straight to the output.
    inline void put_match(detail::decode_cursor& io);
    inline bool flush(detail::decode_cursor& io);
    void translate(u32 at);
    static unsigned calculate_position_slots(unsigned window_bits);

    template<size_t N, unsigned TableBits = HUFFMAN_TABLE_BITS>
    result_t <bool> try_decode(huffman_decoder<N, TableBits>& decoder, u16& out, const byte*& ptr, const byte* end);

    void start_tree_reader(u8* lengths, size_t start, size_t end);
    result_t <bool> advance_tree_reader(const byte*& ptr, const byte* end);

    detail::lz_window<> window_;
    unsigned num_position_slots_ = 0;
    // CHM: the last frame is padded to 32 KiB, and decoded past the output's end as far
    // as an E8 operand reaches.
    bool padded_frames_ = false;
    // CHM content without a usable reset table: frames per reset interval, and whether
    // the frame that just ended closes one.
    unsigned reset_frames_ = 0;
    bool reset_due_ = false;

    u32 R0_ = 1, R1_ = 1, R2_ = 1;

    // Room for a run past the end of the largest trees (see advance_tree_reader).
    std::array<u8, 720> main_lengths_{};
    std::array<u8, lzx::NUM_SECONDARY_LENGTHS + 64> length_lengths_{};

    lzx_main_decoder main_decoder_;
    lzx_length_decoder length_decoder_;
    lzx_aligned_decoder aligned_decoder_;

    state state_ = state::READ_CAB_HEADER;

    bstream::incremental_bit_reader<16, bstream::endian::little, bstream::bit_order::msb_first> reader_;

    u8 block_type_ = 0;
    size_t block_size_ = 0;
    size_t block_remaining_ = 0;
    bool use_aligned_ = false;

    std::array<u8, lzx::NUM_ALIGNED_SYMBOLS> aligned_lengths_{};
    unsigned aligned_len_idx_ = 0;

    tree_state tree_state_ = tree_state::READ_PRETREE_LENGTHS;
    run_state run_state_ = run_state::NONE;
    std::array<u8, 20> pretree_lengths_{};
    unsigned pretree_len_idx_ = 0;
    huffman_decoder<20, 6> pretree_decoder_;  // LZX pretree uses 6-bit tables
    u8* lengths_ptr_ = nullptr;
    size_t lengths_idx_ = 0;
    size_t lengths_end_ = 0;
    u8 run_symbol_ = 0;
    unsigned run_bits_ = 0;
    unsigned run_base_ = 0;
    unsigned run_remaining_ = 0;
    u8 run_value_ = 0;

    unsigned position_slot_ = 0;
    unsigned match_length_ = 0;
    unsigned match_remaining_ = 0;  // copied from R0_
    unsigned extra_bits_ = 0;
    unsigned verbatim_bits_needed_ = 0;
    u32 verbatim_bits_ = 0;

    bstream::incremental_bit_reader<32> offsets_;

    // Output comes in frames of 32 KiB, the last one shorter unless padded. The bit
    // stream realigns to 16 bits after each frame.
    static constexpr u32 LZX_FRAME_SIZE = 32768;
    u32 frame_output_ = 0;  // bytes decoded in the current frame
    u32 frame_size_ = 0;    // size of the current frame
    size_t decoded_ = 0;    // bytes decoded since the expected output size was set
    bool realign_ = false;  // a frame ended since the last bit read

    // x86 call translation, as libmspack applies it to each frame once the frame is
    // decoded. Here the four bytes after an E8 are held until all are known.
    static constexpr u32 E8_FRAMES = 32768;  // frames 0 to 32767, the first GiB, are translated
    u32 e8_file_size_ = 0;     // from the stream header; zero turns translation off
    bool e8_started_ = false;  // an E8 literal or a raw block has appeared
    u32 e8_frames_ = 0;        // frames finished since a full reset
    u32 e8_frame_pos_ = 0;     // output position of the current frame's start
    e8_phase e8_phase_ = e8_phase::SCAN;
    u8 e8_count_ = 0;          // bytes held, or translated bytes written
    std::array<u8, 4> e8_bytes_{};
};

} // namespace crate
