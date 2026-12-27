#pragma once

#include <crate/core/bit_reader.hh>
#include <crate/core/decode_cursor.hh>
#include <crate/core/error.hh>
#include <crate/core/types.hh>
#include <array>
#include <cstddef>

// LHA's -lh1- decoder, which StuffIt's method 5 (LZAH) also uses, and the bit reader of
// LHA's legacy decoders.
namespace crate::lha {
    // The legacy decoders signal an incomplete field with -1.
    class bit_reader {
    public:
        explicit bit_reader(byte_span data) : ptr_(data.data()), end_(ptr_ + data.size()) {}

        int read_bits(unsigned n) {
            u32 value = 0;
            if (reader_.try_read_bits(ptr_, end_, n, value)) return static_cast<int>(value);
            exhausted_ = true;
            return -1;
        }

        int read_bit() { return read_bits(1); }

        int peek_bits(unsigned n) {
            u32 value = 0;
            return reader_.try_peek_bits(ptr_, end_, n, value) ? static_cast<int>(value) : -1;
        }

        // Whether a read failed because the input ran out; a peek past the end does not
        // count, since a shorter code may still follow.
        [[nodiscard]] bool exhausted() const { return exhausted_; }

    private:
        const byte* ptr_;
        const byte* end_;
        msb_reader reader_;
        bool exhausted_ = false;
    };

    // LH1 decoder (old-style LHA with adaptive Huffman)
    // Uses 4KB sliding window and dynamic Huffman tree
    // Based on lhasa's lh1_decoder.c implementation
    class lh1_decoder {
    public:
        static constexpr size_t RING_SIZE = 4096;        // 4KB window
        static constexpr size_t NUM_CODES = 314;         // 256 literals + 58 copy lengths
        static constexpr size_t NUM_TREE_NODES = NUM_CODES * 2 - 1;
        static constexpr size_t NUM_OFFSETS = 64;        // Offset table size
        static constexpr size_t COPY_THRESHOLD = 3;      // Minimum copy length
        static constexpr u16 TREE_REORDER_LIMIT = 32 * 1024;  // Tree rebuild threshold
        static constexpr unsigned int MIN_OFFSET_LENGTH = 3;

        // The window starts with spaces and the first byte at its start, as in lhasa.
        lh1_decoder() = default;
        // The window starts as `preset`, with the first byte going to `start`.
        lh1_decoder(const std::array<u8, RING_SIZE>& preset, size_t start) : preset_(&preset), start_(start) {}

        result_t<byte_vector> decompress(byte_span input, size_t output_size) {
            bit_reader reader(input);
            byte_vector output;

            // Initialize
            init_groups();
            init_tree();
            init_offset_table();
            if (preset_) {
                ringbuf_ = *preset_;
            } else {
                ringbuf_.fill(' ');
            }
            ringbuf_pos_ = start_ % RING_SIZE;

            while (output.size() < output_size) {
                int code = read_code(reader);
                // Any bits decode, so a code or offset fails only when the input runs out.
                if (code < 0) {
                    if (output.size() >= output_size) break;
                    return crate::make_unexpected(detail::unexpected_end("LH1"));
                }

                if (code < 256) {
                    // Literal byte
                    output_byte(output, static_cast<u8>(code));
                } else {
                    // Copy from history
                    int offset = read_offset(reader);
                    if (offset < 0) return crate::make_unexpected(detail::unexpected_end("LH1"));

                    unsigned count = static_cast <unsigned>(code - 256);
                    size_t count_size = static_cast <size_t>(count) + COPY_THRESHOLD;
                    size_t start = (ringbuf_pos_ + RING_SIZE - static_cast<size_t>(offset) - 1) % RING_SIZE;

                    for (size_t i = 0; i < count_size && output.size() < output_size; i++) {
                        output_byte(output, ringbuf_[(start + i) % RING_SIZE]);
                    }
                }
            }

            return output;
        }

    private:
        struct Node {
            unsigned int is_leaf : 1 = 0;
            unsigned int child_index : 15 = 0;  // Code value for leaves, right child for internal
            u16 parent = 0;
            u16 freq = 0;
            u16 group = 0;
        };

        std::array<Node, NUM_TREE_NODES> nodes_;
        std::array<u16, NUM_CODES> leaf_nodes_;
        std::array<u16, NUM_TREE_NODES> groups_;  // Free group pool
        std::array<u16, NUM_TREE_NODES> group_leader_;
        unsigned int num_groups_ = 0;
        std::array<u8, 256> offset_lookup_;
        std::array<u8, NUM_OFFSETS> offset_lengths_;
        std::array<u8, RING_SIZE> ringbuf_;
        size_t ringbuf_pos_ = 0;
        const std::array<u8, RING_SIZE>* preset_ = nullptr;
        size_t start_ = 0;

        void output_byte(byte_vector& output, u8 value) {
            output.push_back(value);
            ringbuf_[ringbuf_pos_] = value;
            ringbuf_pos_ = (ringbuf_pos_ + 1) % RING_SIZE;
        }

        u16 alloc_group() {
            return groups_[num_groups_++];
        }

        void free_group(u16 group) {
            groups_[--num_groups_] = group;
        }

        void init_groups() {
            for (size_t i = 0; i < NUM_TREE_NODES; i++) {
                groups_[i] = static_cast<u16>(i);
            }
            num_groups_ = 0;
        }

        void init_tree() {
            // Leaf nodes at the end of the table
            int node_index = static_cast <int>(NUM_TREE_NODES) - 1;
            u16 leaf_group = alloc_group();

            for (size_t i = 0; i < NUM_CODES; i++) {
                Node& node = nodes_[static_cast <size_t>(node_index)];
                node.is_leaf = 1;
                node.child_index = static_cast <u16>(i & 0x7FFFu);
                node.freq = 1;
                node.group = leaf_group;
                group_leader_[leaf_group] = static_cast <u16>(node_index);
                leaf_nodes_[i] = static_cast <u16>(node_index);
                node_index--;
            }

            // Build intermediate nodes
            unsigned int child = NUM_TREE_NODES - 1;

            while (node_index >= 0) {
                Node& node = nodes_[static_cast <size_t>(node_index)];
                node.is_leaf = 0;
                node.child_index = static_cast <u16>(child & 0x7FFFu);
                nodes_[child].parent = static_cast <u16>(node_index);
                nodes_[child - 1].parent = static_cast <u16>(node_index);
                node.freq = static_cast <u16>(nodes_[child].freq + nodes_[child - 1].freq);

                // Same freq as next node? Same group. Otherwise allocate new.
                if (node_index < static_cast <int>(NUM_TREE_NODES) - 1 &&
                    node.freq == nodes_[static_cast<size_t>(node_index) + 1].freq) {
                    node.group = nodes_[static_cast<size_t>(node_index) + 1].group;
                } else {
                    node.group = alloc_group();
                }
                group_leader_[node.group] = static_cast <u16>(node_index);

                node_index--;
                child -= 2;
            }
        }

        void init_offset_table() {
            // Offset frequency distribution: number of codes at each bit length
            static constexpr unsigned int offset_fdist[] = {
                1,   // 3 bits
                3,   // 4 bits
                8,   // 5 bits
                12,  // 6 bits
                24,  // 7 bits
                16,  // 8 bits
            };

            u8 code = 0;
            u8 offset = 0;

            for (size_t i = 0; i < sizeof(offset_fdist) / sizeof(offset_fdist[0]); i++) {
                unsigned int len = static_cast <unsigned int>(i) + MIN_OFFSET_LENGTH;
                u8 iterbit = static_cast<u8>(1 << (8 - len));

                for (unsigned int j = 0; j < offset_fdist[i]; j++) {
                    // Fill lookup table entries for this offset
                    u8 mask = static_cast<u8>(iterbit - 1);
                    for (unsigned int k = 0; (k & ~static_cast<unsigned int>(mask)) == 0; k++) {
                        offset_lookup_[code | k] = offset;
                    }
                    offset_lengths_[offset] = static_cast<u8>(len);

                    code = static_cast<u8>(code + iterbit);
                    offset++;
                }
            }
        }

        int read_code(bit_reader& reader) {
            size_t node_index = 0;

            while (node_index < nodes_.size() && !nodes_[node_index].is_leaf) {
                int bit = reader.read_bit();
                if (bit < 0) return -1;
                u16 child_index = nodes_[node_index].child_index;
                if (child_index >= NUM_TREE_NODES) return -1;
                node_index = static_cast<size_t>(child_index) - static_cast<size_t>(bit);
            }
            if (node_index >= nodes_.size()) return -1;

            u16 code = static_cast<u16>(nodes_[node_index].child_index);
            increment_for_code(code);
            return static_cast<int>(code);
        }

        u16 make_group_leader(u16 node_index) {
            u16 group = nodes_[node_index].group;
            u16 leader_index = group_leader_[group];

            if (leader_index == node_index) return node_index;

            Node& node = nodes_[node_index];
            Node& leader = nodes_[leader_index];

            // Swap leaf and child_index (can't use std::swap with bit-fields)
            unsigned int tmp_leaf = node.is_leaf;
            node.is_leaf = leader.is_leaf;
            leader.is_leaf = tmp_leaf ? 1u : 0u;

            unsigned int tmp_child = node.child_index;
            node.child_index = leader.child_index;
            leader.child_index = tmp_child & 0x7FFFu;

            // Update back-references
            if (node.is_leaf) {
                if (node.child_index < NUM_CODES) {
                    leaf_nodes_[node.child_index] = node_index;
                } else {
                    return node_index;
                }
            } else {
                if (node.child_index >= NUM_TREE_NODES || node.child_index == 0) {
                    return node_index;
                }
                nodes_[node.child_index].parent = node_index;
                nodes_[node.child_index - 1].parent = node_index;
            }

            if (leader.is_leaf) {
                if (leader.child_index < NUM_CODES) {
                    leaf_nodes_[leader.child_index] = leader_index;
                } else {
                    return node_index;
                }
            } else {
                if (leader.child_index >= NUM_TREE_NODES || leader.child_index == 0) {
                    return node_index;
                }
                nodes_[leader.child_index].parent = leader_index;
                nodes_[leader.child_index - 1].parent = leader_index;
            }

            return leader_index;
        }

        void increment_node_freq(u16 node_index) {
            Node& node = nodes_[node_index];
            Node& other = nodes_[node_index - 1];

            node.freq++;

            // If node is part of a group with other nodes
            if (node_index < NUM_TREE_NODES - 1 &&
                node.group == nodes_[node_index + 1].group) {
                // Next node becomes the leader
                group_leader_[node.group]++;

                // Join left group or start new group
                if (node.freq == other.freq) {
                    node.group = other.group;
                } else {
                    node.group = alloc_group();
                    group_leader_[node.group] = node_index;
                }
            } else {
                // Single-node group - might need to join left group
                if (node.freq == other.freq) {
                    free_group(node.group);
                    node.group = other.group;
                }
            }
        }

        void reconstruct_tree() {
            // Gather leaf nodes at start, halving frequencies
            Node* leaf = &nodes_[0];
            for (size_t i = 0; i < NUM_TREE_NODES; i++) {
                if (nodes_[i].is_leaf) {
                    leaf->is_leaf = 1;
                    leaf->child_index = nodes_[i].child_index;
                    leaf->freq = static_cast<u16>((nodes_[i].freq + 1) / 2);
                    leaf++;
                }
            }

            // Rebuild tree
            Node* leaf_ptr = &nodes_[NUM_CODES - 1];
            unsigned int child = NUM_TREE_NODES - 1;
            int i = NUM_TREE_NODES - 1;

            while (i >= 0) {
                // Need at least 2 children
                while (static_cast<int>(child) - i < 2) {
                    size_t i_index = static_cast <size_t>(i);
                    nodes_[i_index] = *leaf_ptr;
                    if (leaf_ptr->child_index < NUM_CODES) {
                        leaf_nodes_[leaf_ptr->child_index] = static_cast <u16>(i);
                    }
                    i--;
                    leaf_ptr--;
                }

                u16 freq = static_cast<u16>(nodes_[child].freq + nodes_[child - 1].freq);

                // Copy more leaves while their freq >= branch freq
                while (leaf_ptr >= &nodes_[0] && freq >= leaf_ptr->freq) {
                    size_t i_index = static_cast <size_t>(i);
                    nodes_[i_index] = *leaf_ptr;
                    if (leaf_ptr->child_index < NUM_CODES) {
                        leaf_nodes_[leaf_ptr->child_index] = static_cast <u16>(i);
                    }
                    i--;
                    leaf_ptr--;
                }

                // Insert branch node
                size_t i_index = static_cast <size_t>(i);
                nodes_[i_index].is_leaf = 0;
                nodes_[i_index].freq = freq;
                nodes_[i_index].child_index = static_cast <u16>(child & 0x7FFFu);
                nodes_[child].parent = static_cast <u16>(i);
                nodes_[child - 1].parent = static_cast <u16>(i);
                i--;
                child -= 2;
            }

            // Rebuild groups
            init_groups();
            u16 group = alloc_group();
            nodes_[0].group = group;
            group_leader_[group] = 0;

            for (size_t j = 1; j < NUM_TREE_NODES; j++) {
                if (nodes_[j].freq == nodes_[j - 1].freq) {
                    nodes_[j].group = nodes_[j - 1].group;
                } else {
                    group = alloc_group();
                    nodes_[j].group = group;
                    group_leader_[group] = static_cast<u16>(j);
                }
            }
        }

        void increment_for_code(u16 code) {
            // Check for tree reorder
            if (nodes_[0].freq >= TREE_REORDER_LIMIT) {
                reconstruct_tree();
            }

            nodes_[0].freq++;

            if (code >= NUM_CODES) return;
            u16 node_index = leaf_nodes_[code];
            while (node_index != 0) {
                node_index = make_group_leader(node_index);
                increment_node_freq(node_index);
                node_index = nodes_[node_index].parent;
            }
        }

        int read_offset(bit_reader& reader) {
            int peek = reader.peek_bits(8);
            if (peek < 0) return -1;

            if (peek >= static_cast<int>(offset_lookup_.size())) return -1;
            u8 offset = offset_lookup_[static_cast <size_t>(peek)];
            reader.read_bits(offset_lengths_[offset]);

            int offset2 = reader.read_bits(6);
            if (offset2 < 0) return -1;

            return (static_cast<int>(offset) << 6) | offset2;
        }
    };
}
