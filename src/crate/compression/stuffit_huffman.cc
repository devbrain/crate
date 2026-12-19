#include <crate/compression/stuffit_huffman.hh>
#include <crate/core/decode_cursor.hh>

namespace crate {

void stuffit_huffman_decompressor::reset() {
    state_ = state::BUILD_TREE;
    reader_.reset();
    tree_.clear();
    build_stack_.clear();
    decode_node_ = 0;
}

result_t<bool> stuffit_huffman_decompressor::try_parse_node(const byte*& ptr, const byte* end) {
    // Initialize stack if empty
    if (build_stack_.empty()) {
        tree_.push_back({});  // Root node
        build_stack_.push_back({0, 0});
    }

    while (!build_stack_.empty()) {
        auto& frame = build_stack_.back();

        if (frame.phase == 0) {
            // Read bit to determine if leaf or internal
            u32 bit = 0;
            if (!reader_.try_peek_bits(ptr, end, 1, bit)) {
                return false;  // Need more input
            }
            if (bit == 1) {
                // Leaf node - read 8-bit value
                u32 value = 0;
                if (!reader_.try_read_bits(ptr, end, 9, value)) {
                    return false;
                }


                tree_[frame.node_idx].is_leaf = true;
                tree_[frame.node_idx].value = static_cast<int>(value & 0xff);
                build_stack_.pop_back();
            } else {
                reader_.remove_bits(1);
                // Internal node - need to parse children
                frame.phase = 1;  // Next: zero child
            }
        } else if (frame.phase == 1) {
            // Create and parse zero (left) child
            size_t child_idx = tree_.size();
            tree_.push_back({});
            tree_[frame.node_idx].zero_child = child_idx;
            frame.phase = 2;  // After this returns: one child
            build_stack_.push_back({child_idx, 0});
        } else {
            // Create and parse one (right) child
            size_t child_idx = tree_.size();
            tree_.push_back({});
            tree_[frame.node_idx].one_child = child_idx;
            build_stack_.pop_back();  // Done with this node after child completes
            build_stack_.push_back({child_idx, 0});
        }
    }

    return true;  // Tree complete
}

result_t<stream_result> stuffit_huffman_decompressor::decompress_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    detail::decode_cursor io(input, output);

    // Build tree if not done
    if (state_ == state::BUILD_TREE) {
        auto result = try_parse_node(io.in, io.in_end);
        if (!result) {
            return crate::make_unexpected(result.error());
        }
        if (!*result) {
            if (input_finished) {
                return crate::make_unexpected(error{error_code::CorruptData, "Incomplete Huffman tree"});
            }
            return io.need_input();
        }
        state_ = state::DECODE_DATA;
        decode_node_ = 0;
    }

    // Decode data
    while (state_ == state::DECODE_DATA) {
        // Traverse tree until we hit a leaf
        while (decode_node_ < tree_.size() && !tree_[decode_node_].is_leaf) {
            u32 bit = 0;
            if (!reader_.try_read_bits(io.in, io.in_end, 1, bit)) {
                if (input_finished) {
                    // End of input during decode - done
                    return io.done();
                }
                return io.need_input();
            }

            if (bit == 0) {
                decode_node_ = tree_[decode_node_].zero_child;
            } else {
                decode_node_ = tree_[decode_node_].one_child;
            }

            if (decode_node_ >= tree_.size()) {
                return crate::make_unexpected(error{error_code::CorruptData, "Invalid Huffman tree reference"});
            }
        }

        if (decode_node_ >= tree_.size()) {
            return crate::make_unexpected(error{error_code::CorruptData, "Invalid tree node"});
        }

        // Output the leaf value
        if (io.out >= io.out_end) {
            return io.need_output();
        }

        *io.out++ = static_cast<byte>(tree_[decode_node_].value);

        // Reset to root for next symbol
        decode_node_ = 0;
    }

    return io.done();
}

}  // namespace crate
