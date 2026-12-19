#include <crate/formats/lha.hh>
#include <bstream/span_reader.hh>
#include <crate/core/archive_input.hh>
#include <crate/formats/decode_member.hh>
#include <crate/compression/lha_new.hh>
#include <crate/core/crc.hh>
#include <crate/core/bit_reader.hh>
#include <crate/core/path.hh>
#include <algorithm>
#include <array>
#include <cassert>
#include <cstring>
#include <tuple>
#include <utility>
#include <vector>

namespace crate {

namespace {
    // Maximum size for a single member
    // 1GB is a reasonable limit for in-memory extraction
    constexpr size_t MAX_EXTRACTION_SIZE = 1ULL * 1024 * 1024 * 1024;
}

namespace lha {
    // Compression method identifiers
    constexpr char METHOD_LH0[] = "-lh0-";  // Stored (no compression)
    constexpr char METHOD_LH1[] = "-lh1-";  // LZ77 + Huffman (4KB window)
    constexpr char METHOD_LH4[] = "-lh4-";  // LZ77 + Huffman (4KB window, newer)
    constexpr char METHOD_LH5[] = "-lh5-";  // LZ77 + Huffman (8KB window)
    constexpr char METHOD_LH6[] = "-lh6-";  // LZ77 + Huffman (32KB window)
    constexpr char METHOD_LH7[] = "-lh7-";  // LZ77 + Huffman (64KB window)
    constexpr char METHOD_LHD[] = "-lhd-";  // Directory
    constexpr char METHOD_LZS[] = "-lzs-";  // LArc (2KB window)
    constexpr char METHOD_LZ4[] = "-lz4-";  // LArc stored
    constexpr char METHOD_LZ5[] = "-lz5-";  // LArc (4KB window)
    constexpr char METHOD_PM0[] = "-pm0-";  // PMarc stored

    struct CRATE_EXPORT file_header {
        u8 header_level = 0;
        char method[6] = {0};
        u64 compressed_size = 0;
        u64 original_size = 0;
        u16 crc = 0;
        u8 os_type = 0;
        std::string path;
        std::string filename;

        [[nodiscard]] std::string full_path() const {
            if (path.empty()) return filename;
            return path + filename;
        }

        [[nodiscard]] bool is_directory() const {
            return std::memcmp(method, METHOD_LHD, 5) == 0;
        }
    };

    // The legacy decoders signal an incomplete field with -1.
    class bit_reader {
    public:
        explicit bit_reader(byte_span data) : ptr_(data.data()), end_(ptr_ + data.size()) {}

        int read_bits(unsigned n) {
            u32 value = 0;
            return reader_.try_read_bits(ptr_, end_, n, value) ? static_cast<int>(value) : -1;
        }

        int read_bit() { return read_bits(1); }

        int peek_bits(unsigned n) {
            u32 value = 0;
            return reader_.try_peek_bits(ptr_, end_, n, value) ? static_cast<int>(value) : -1;
        }

    private:
        const byte* ptr_;
        const byte* end_;
        msb_reader reader_;
    };

    // Huffman tree for LHA decompression
    template<size_t MaxCodes>
    class CRATE_EXPORT huffman_tree {
    public:
        static constexpr u16 LEAF = 0x8000;

        void init() {
            std::fill(tree_.begin(), tree_.end(), LEAF);
        }

        void set_single(u16 code) {
            tree_[0] = code | LEAF;
        }

        bool build(const u8* lengths, size_t num_codes) {
            if (num_codes > MaxCodes) return false;

            init();

            // Find max length
            u8 max_len = 0;
            for (size_t i = 0; i < num_codes; i++) {
                if (lengths[i] > max_len) max_len = lengths[i];
            }

            if (max_len == 0) return true;

            // Build tree level by level
            size_t next_entry = 0;
            size_t allocated = 1;

            for (u8 len = 1; len <= max_len; len++) {
                // Expand queue - allocate children for pending nodes
                size_t end_offset = allocated;
                while (next_entry < end_offset) {
                    if (allocated + 2 > tree_.size()) return false;
                    tree_[next_entry] = static_cast<u16>(allocated);
                    allocated += 2;
                    next_entry++;
                }

                // Add codes with this length
                for (size_t i = 0; i < num_codes; i++) {
                    if (lengths[i] == len) {
                        if (next_entry >= allocated) return false;
                        tree_[next_entry++] = static_cast<u16>(i) | LEAF;
                    }
                }
            }

            return true;
        }

        int read(bit_reader& reader) const {
            u16 code = tree_[0];

            while ((code & LEAF) == 0) {
                int bit = reader.read_bit();
                if (bit < 0) return -1;
                code = tree_[static_cast <size_t>(code) + static_cast <size_t>(bit)];
            }

            return code & ~LEAF;
        }

    private:
        std::array<u16, MaxCodes * 2> tree_;
    };

    // LZS decoder (LArc, 2KB window)
    class CRATE_EXPORT lzs_decoder {
    public:
        static constexpr size_t RING_SIZE = 2048;
        static constexpr size_t OFFSET_MASK = RING_SIZE - 1;
        static constexpr size_t START_OFFSET = 17;
        static constexpr size_t THRESHOLD = 2;

        static result_t<byte_vector> decompress(byte_span input, size_t output_size) {
            bit_reader reader(input);
            byte_vector output;
            output.reserve(output_size);

            std::array<u8, RING_SIZE> ringbuf{};
            std::fill(ringbuf.begin(), ringbuf.end(), ' ');
            size_t ringbuf_pos = RING_SIZE - START_OFFSET;

            while (output.size() < output_size) {
                int bit = reader.read_bit();
                if (bit < 0) break;

                if (bit == 1) {
                    // Literal byte
                    int value = reader.read_bits(8);
                    if (value < 0) break;

                    output.push_back(static_cast<u8>(value));
                    ringbuf[ringbuf_pos] = static_cast<u8>(value);
                    ringbuf_pos = (ringbuf_pos + 1) & OFFSET_MASK;
                } else {
                    // Copy from history - pos is absolute position
                    int pos = reader.read_bits(11);
                    if (pos < 0) break;

                    int length = reader.read_bits(4);
                    if (length < 0) break;
                    size_t length_value = static_cast <size_t>(length) + THRESHOLD;

                    size_t pos_value = static_cast <size_t>(pos);
                    for (size_t i = 0; i < length_value && output.size() < output_size; i++) {
                        u8 value = ringbuf[(pos_value + i) & OFFSET_MASK];
                        output.push_back(value);
                        ringbuf[ringbuf_pos] = value;
                        ringbuf_pos = (ringbuf_pos + 1) & OFFSET_MASK;
                    }
                }
            }

            return output;
        }
    };

    // LZ5 decoder (LArc, 4KB window)
    class CRATE_EXPORT lz5_decoder {
    public:
        static constexpr size_t RING_SIZE = 4096;
        static constexpr size_t OFFSET_MASK = RING_SIZE - 1;
        static constexpr size_t START_OFFSET = 18;
        static constexpr size_t THRESHOLD = 3;

        static result_t<byte_vector> decompress(byte_span input, size_t output_size) {
            byte_vector output;
            output.reserve(output_size);

            std::array<u8, RING_SIZE> ringbuf{};
            init_ringbuf(ringbuf);
            size_t ringbuf_pos = RING_SIZE - START_OFFSET;

            size_t pos = 0;

            while (output.size() < output_size && pos < input.size()) {
                u8 flags = input[pos++];

                for (int bit = 0; bit < 8 && output.size() < output_size; bit++) {
                    if (flags & (1 << bit)) {
                        // Literal byte
                        if (pos >= input.size()) break;
                        u8 value = input[pos++];

                        output.push_back(value);
                        ringbuf[ringbuf_pos] = value;
                        ringbuf_pos = (ringbuf_pos + 1) & OFFSET_MASK;
                    } else {
                        // Copy from history
                        if (pos + 2 > input.size()) break;

                        u8 b1 = input[pos++];
                        u8 b2 = input[pos++];

                        // seqstart = ((cmd[1] & 0xf0) << 4) | cmd[0]
                        size_t seqstart = ((static_cast<size_t>(b2) & 0xF0) << 4) | b1;
                        size_t seqlen = (b2 & 0x0F) + THRESHOLD;

                        for (size_t i = 0; i < seqlen && output.size() < output_size; i++) {
                            u8 value = ringbuf[(seqstart + i) & OFFSET_MASK];
                            output.push_back(value);
                            ringbuf[ringbuf_pos] = value;
                            ringbuf_pos = (ringbuf_pos + 1) & OFFSET_MASK;
                        }
                    }
                }
            }

            return output;
        }

    private:
        static void init_ringbuf(std::array<u8, RING_SIZE>& ringbuf) {
            u8* p = ringbuf.data();

            // For each byte value, include a run of 13 bytes with that value
            // Total: 256 * 13 = 3328 bytes
            for (int i = 0; i < 256; i++) {
                for (int j = 0; j < 13; j++) {
                    *p++ = static_cast<u8>(i);
                }
            }

            // All byte values ascending: 256 bytes
            for (int i = 0; i < 256; i++) {
                *p++ = static_cast<u8>(i);
            }

            // All byte values descending: 256 bytes
            for (int i = 0; i < 256; i++) {
                *p++ = static_cast<u8>(255 - i);
            }

            // 128 zeros
            for (int i = 0; i < 128; i++) {
                *p++ = 0;
            }

            // 110 spaces
            for (int i = 0; i < 110; i++) {
                *p++ = ' ';
            }

            // Final 18 zeros (START_OFFSET)
            for (int i = 0; i < 18; i++) {
                *p++ = 0;
            }

            // Safety check: verify we wrote exactly RING_SIZE bytes
            // 3328 + 256 + 256 + 128 + 110 + 18 = 4096 = RING_SIZE
            assert(p == ringbuf.data() + RING_SIZE);
        }
    };

    // LH1 decoder (old-style LHA with adaptive Huffman)
    // Uses 4KB sliding window and dynamic Huffman tree
    // Based on lhasa's lh1_decoder.c implementation
    class CRATE_EXPORT lh1_decoder {
    public:
        static constexpr size_t RING_SIZE = 4096;        // 4KB window
        static constexpr size_t NUM_CODES = 314;         // 256 literals + 58 copy lengths
        static constexpr size_t NUM_TREE_NODES = NUM_CODES * 2 - 1;
        static constexpr size_t NUM_OFFSETS = 64;        // Offset table size
        static constexpr size_t COPY_THRESHOLD = 3;      // Minimum copy length
        static constexpr u16 TREE_REORDER_LIMIT = 32 * 1024;  // Tree rebuild threshold
        static constexpr unsigned int MIN_OFFSET_LENGTH = 3;

        result_t<byte_vector> decompress(byte_span input, size_t output_size) {
            bit_reader reader(input);
            byte_vector output;
            output.reserve(output_size);

            // Initialize
            init_groups();
            init_tree();
            init_offset_table();
            ringbuf_.fill(' ');
            ringbuf_pos_ = 0;

            while (output.size() < output_size) {
                int code = read_code(reader);
                if (code < 0) {
                    if (output.size() >= output_size) break;
                    return crate::make_unexpected(error{error_code::CorruptData, "Failed to read LH1 code"});
                }

                if (code < 256) {
                    // Literal byte
                    output_byte(output, static_cast<u8>(code));
                } else {
                    // Copy from history
                    int offset = read_offset(reader);
                    if (offset < 0) {
                        return crate::make_unexpected(error{error_code::CorruptData, "Failed to read LH1 offset"});
                    }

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
        struct CRATE_EXPORT Node {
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

    // LK7 decoder (LHark's -lh7- variant)
    // Uses different offset encoding and copy count decoding
    class CRATE_EXPORT lk7_decoder {
    public:
        static constexpr size_t RING_SIZE = 1 << 16;  // 64KB
        static constexpr size_t NUM_CODES = 289;
        static constexpr size_t MAX_TEMP_CODES = 31;
        static constexpr size_t MAX_OFFSET_CODES = 63;  // 6 bits
        static constexpr size_t COPY_THRESHOLD = 3;

        lk7_decoder() { reset(); }

        void reset() {
            std::fill(ringbuf_.begin(), ringbuf_.end(), ' ');
            ringbuf_pos_ = 0;
            block_remaining_ = 0;
        }

        result_t<byte_vector> decompress(byte_span input, size_t output_size) {
            bit_reader reader(input);
            byte_vector output;
            output.reserve(output_size);

            while (output.size() < output_size) {
                // Start new block if needed
                while (block_remaining_ == 0) {
                    if (!start_new_block(reader)) {
                        if (output.size() >= output_size) break;
                        return crate::make_unexpected(error{error_code::CorruptData, "Failed to read LK7 block"});
                    }
                }

                if (block_remaining_ == 0) break;
                block_remaining_--;

                // Read code
                int code = code_tree_.read(reader);
                if (code < 0) {
                    return crate::make_unexpected(error{error_code::CorruptData, "Failed to read LK7 code"});
                }

                if (code < 256) {
                    // Literal byte
                    output_byte(output, static_cast<u8>(code));
                } else {
                    // Copy from history - LHark uses different copy count encoding
                    int copy_count = decode_copy_count(reader, code);
                    if (copy_count < 0) {
                        return crate::make_unexpected(error{error_code::CorruptData, "Failed to decode LK7 copy count"});
                    }

                    int offset = read_offset(reader);
                    if (offset < 0) {
                        return crate::make_unexpected(error{error_code::CorruptData, "Failed to read LK7 offset"});
                    }

                    // Validate offset is within ring buffer bounds
                    if (static_cast<size_t>(offset) >= RING_SIZE) {
                        return crate::make_unexpected(error{error_code::CorruptData, "LK7 offset exceeds ring buffer size"});
                    }

                    size_t start = (ringbuf_pos_ + RING_SIZE - static_cast <size_t>(offset) - 1) % RING_SIZE;
                    for (size_t i = 0; i < static_cast <size_t>(copy_count) &&
                                       output.size() < output_size; i++) {
                        output_byte(output, ringbuf_[(start + i) % RING_SIZE]);
                    }
                }
            }

            return output;
        }

    private:
        void output_byte(byte_vector& output, u8 value) {
            output.push_back(value);
            ringbuf_[ringbuf_pos_] = value;
            ringbuf_pos_ = (ringbuf_pos_ + 1) % RING_SIZE;
        }

        // LHark-specific copy count decoding
        static int decode_copy_count(bit_reader& reader, int code) {
            if (code < 264) {
                return code - 256 + static_cast <int>(COPY_THRESHOLD);
            } else if (code < 288) {
                int num_low_bits = (code - 260) / 4;
                int low_bits = reader.read_bits(static_cast <unsigned>(num_low_bits));
                if (low_bits < 0) return -1;
                return ((4 + (code % 4)) << num_low_bits) + low_bits + 3;
            } else {
                return 514;
            }
        }

        bool start_new_block(bit_reader& reader) {
            int len = reader.read_bits(16);
            if (len < 0) return false;

            block_remaining_ = static_cast<size_t>(len);

            if (!read_temp_table(reader)) return false;
            if (!read_code_table(reader)) return false;
            if (!read_offset_table(reader)) return false;

            return true;
        }

        static int read_length_value(bit_reader& reader) {
            int len = reader.read_bits(3);
            if (len < 0) return -1;

            if (len == 7) {
                for (;;) {
                    int bit = reader.read_bit();
                    if (bit < 0) return -1;
                    if (bit == 0) break;
                    len++;
                }
            }
            return len;
        }

        bool read_temp_table(bit_reader& reader) {
            int n = reader.read_bits(5);
            if (n < 0) return false;

            if (n == 0) {
                int code = reader.read_bits(5);
                if (code < 0) return false;
                temp_tree_.set_single(static_cast<u16>(code));
                return true;
            }

            if (static_cast<size_t>(n) > MAX_TEMP_CODES) n = MAX_TEMP_CODES;

            u8 lengths[MAX_TEMP_CODES] = {0};
            for (int i = 0; i < n; i++) {
                int len = read_length_value(reader);
                if (len < 0) return false;
                lengths[i] = static_cast<u8>(len);

                if (i == 2) {
                    int skip = reader.read_bits(2);
                    if (skip < 0) return false;
                    for (int j = 0; j < skip && i + 1 < n; j++) {
                        i++;
                        lengths[i] = 0;
                    }
                }
            }

            return temp_tree_.build(lengths, static_cast <size_t>(n));
        }

        bool read_code_table(bit_reader& reader) {
            int n = reader.read_bits(9);
            if (n < 0) return false;

            if (n == 0) {
                int code = reader.read_bits(9);
                if (code < 0) return false;
                code_tree_.set_single(static_cast<u16>(code));
                return true;
            }

            if (static_cast<size_t>(n) > NUM_CODES) n = NUM_CODES;

            u8 lengths[NUM_CODES] = {0};
            int i = 0;

            while (i < n) {
                int code = temp_tree_.read(reader);
                if (code < 0) return false;

                if (code <= 2) {
                    int skip_count;
                    if (code == 0) {
                        skip_count = 1;
                    } else if (code == 1) {
                        int extra = reader.read_bits(4);
                        if (extra < 0) return false;
                        skip_count = extra + 3;
                    } else {
                        int extra = reader.read_bits(9);
                        if (extra < 0) return false;
                        skip_count = extra + 20;
                    }

                    for (int j = 0; j < skip_count && i < n; j++) {
                        lengths[i++] = 0;
                    }
                } else {
                    lengths[i++] = static_cast<u8>(code - 2);
                }
            }

            return code_tree_.build(lengths, static_cast <size_t>(n));
        }

        bool read_offset_table(bit_reader& reader) {
            int n = reader.read_bits(6);  // 6 bits for LK7
            if (n < 0) return false;

            if (n == 0) {
                int code = reader.read_bits(6);
                if (code < 0) return false;
                offset_tree_.set_single(static_cast<u16>(code));
                return true;
            }

            if (static_cast<size_t>(n) > MAX_OFFSET_CODES) n = MAX_OFFSET_CODES;

            u8 lengths[MAX_OFFSET_CODES] = {0};
            for (int i = 0; i < n; i++) {
                int len = read_length_value(reader);
                if (len < 0) return false;
                lengths[i] = static_cast<u8>(len);
            }

            return offset_tree_.build(lengths, static_cast <size_t>(n));
        }

        // LHark-specific offset decoding
        int read_offset(bit_reader& reader) const {
            int bits = offset_tree_.read(reader);
            if (bits < 0) return -1;

            if (bits < 4) return bits;

            // LHark offset expansion
            int num_low_bits = (bits - 2) / 2;
            int low_bits = reader.read_bits(static_cast <unsigned>(num_low_bits));
            if (low_bits < 0) return -1;

            return ((2 + (bits % 2)) << num_low_bits) + low_bits;
        }

        std::array<u8, RING_SIZE> ringbuf_{};
        size_t ringbuf_pos_ = 0;
        size_t block_remaining_ = 0;

        huffman_tree<MAX_TEMP_CODES> temp_tree_;
        huffman_tree<NUM_CODES> code_tree_;
        huffman_tree<MAX_OFFSET_CODES> offset_tree_;
    };

}  // namespace lha

struct lha_archive::impl {
    byte_vector data_;
    std::vector<lha::file_header> members_;
    std::vector<file_entry> files_;

    result_t<std::tuple<lha::file_header, size_t, size_t>> parse_header(size_t pos);
};

lha_archive::lha_archive()
    : pimpl_(std::make_unique <impl>()) {}

lha_archive::~lha_archive() = default;

result_t<std::unique_ptr<lha_archive>> lha_archive::open(byte_span data) {
    return archive_loader::open<lha_archive>(byte_vector(data.begin(), data.end()));
}

result_t<std::unique_ptr<lha_archive>> lha_archive::open(const std::filesystem::path& path) {
    return archive_loader::open<lha_archive>(detail::read_file(path));
}

result_t<std::unique_ptr<lha_archive>> lha_archive::open(std::istream& stream) {
    return archive_loader::open<lha_archive>(read_stream(stream));
}

const std::vector<file_entry>& lha_archive::files() const { return pimpl_->files_; }

result_t<byte_vector> lha_archive::extract(const file_entry& entry) {
    if (entry.folder_index >= pimpl_->members_.size()) {
        return crate::make_unexpected(error{error_code::FileNotInArchive});
    }

    const auto& member = pimpl_->members_[entry.folder_index];

    if (member.is_directory()) {
        return byte_vector{};
    }

    // Guard against zip bombs - reject unreasonably large allocations
    if (member.original_size > MAX_EXTRACTION_SIZE) {
        return crate::make_unexpected(error{error_code::AllocationLimitExceeded,
            "Uncompressed size exceeds maximum allowed (" + std::to_string(member.original_size) + " bytes)"});
    }

    if (entry.folder_offset + member.compressed_size > pimpl_->data_.size()) {
        return crate::make_unexpected(error{error_code::TruncatedArchive});
    }

    byte_span compressed(pimpl_->data_.data() + entry.folder_offset, member.compressed_size);

    // Decompress based on method
    result_t<byte_vector> output;

    if (std::memcmp(member.method, lha::METHOD_LH0, 5) == 0 ||
        std::memcmp(member.method, lha::METHOD_LZ4, 5) == 0 ||
        std::memcmp(member.method, lha::METHOD_PM0, 5) == 0) {
        // Stored
        output = byte_vector(compressed.begin(), compressed.end());
    }
    else if (std::memcmp(member.method, lha::METHOD_LH5, 5) == 0 ||
             std::memcmp(member.method, lha::METHOD_LH4, 5) == 0) {
        // LH5/LH4: 14-bit window (16KB), 4 offset bits
        output = detail::decode_member(lha_new_decompressor(14, 4), compressed,
                                        member.original_size, detail::member_size::allow_short);
    }
    else if (std::memcmp(member.method, lha::METHOD_LH6, 5) == 0) {
        // LH6: 16-bit window (64KB), 5 offset bits
        output = detail::decode_member(lha_new_decompressor(16, 5), compressed,
                                        member.original_size, detail::member_size::allow_short);
    }
    else if (std::memcmp(member.method, lha::METHOD_LH7, 5) == 0) {
        // Detect LHark format: level 1, OS type = ' ' (0x20)
        if (member.header_level == 1 && member.os_type == ' ') {
            lha::lk7_decoder decoder;
            output = decoder.decompress(compressed, member.original_size);
        } else {
            // LH7: 17-bit window (128KB), 5 offset bits
            output = detail::decode_member(lha_new_decompressor(17, 5), compressed,
                                        member.original_size, detail::member_size::allow_short);
        }
    }
    else if (std::memcmp(member.method, lha::METHOD_LZS, 5) == 0) {
        output = lha::lzs_decoder::decompress(compressed, member.original_size);
    }
    else if (std::memcmp(member.method, lha::METHOD_LZ5, 5) == 0) {
        output = lha::lz5_decoder::decompress(compressed, member.original_size);
    }
    else if (std::memcmp(member.method, lha::METHOD_LH1, 5) == 0) {
        lha::lh1_decoder decoder;
        output = decoder.decompress(compressed, member.original_size);
    }
    else {
        return crate::make_unexpected(error{error_code::UnsupportedCompression,
            std::string("Unsupported LHA method: ") + member.method});
    }

    if (!output) return output;

    // Verify CRC-16
    u16 calc_crc = eval_crc16_ibm(*output);
    if (calc_crc != member.crc) {
        return crate::make_unexpected(error{error_code::InvalidChecksum, "LHA CRC-16 mismatch"});
    }

    // Report byte-level progress
    if (byte_progress_cb_) {
        byte_progress_cb_(entry, output->size(), output->size());
    }

    return output;
}

void_result_t lha_archive::parse() {
    size_t pos = 0;

    while (pos < pimpl_->data_.size()) {
        auto header_result = pimpl_->parse_header(pos);
        if (!header_result) {
            // Could be end of archive or invalid header
            if (header_result.error().code() == error_code::InvalidSignature) {
                break;  // End of archive
            }
            return crate::make_unexpected(header_result.error());
        }

        const auto& [header, data_offset, next_pos] = *header_result;

        if (!header.is_directory()) {
            auto safe_name = sanitize_path(header.full_path());
            if (!safe_name.empty()) {
                file_entry entry;
                entry.name = std::move(safe_name);
                entry.uncompressed_size = header.original_size;
                entry.compressed_size = header.compressed_size;
                entry.folder_index = static_cast<u32>(pimpl_->members_.size());
                entry.folder_offset = data_offset;

                pimpl_->files_.push_back(entry);
            }
        }

        pimpl_->members_.push_back(header);
        pos = next_pos;
    }

    return {};
}

namespace {
    template<class Size>
    void read_extensions(bstream::span_reader& fields, lha::file_header& header) {
        while (fields.remaining() >= sizeof(Size)) {
            const auto length = fields.read<Size>();
            if (length <= sizeof(Size) || length - sizeof(Size) > fields.remaining()) break;
            bstream::span_reader field = fields.subreader(length - sizeof(Size));
            const auto type = field.read<u8>();
            if (!field.remaining()) continue;
            if (type == 1) {
                header.filename = field.read_fixed_string(field.remaining(), false);
            } else if (type == 2) {
                header.path = field.read_fixed_string(field.remaining(), false);
                std::replace(header.path.begin(), header.path.end(), static_cast<char>(0xff), '/');
                if (header.path.back() != '/') header.path += '/';
            }
        }
    }
}

result_t<std::tuple<lha::file_header, size_t, size_t>> lha_archive::impl::parse_header(size_t pos) try {
    const auto bytes = byte_span(data_).subspan(pos);
    if (bytes.size() < 22 || !bytes.front() || bytes[20] > 3) {
        return make_unexpected(error{error_code::InvalidSignature});
    }

    bstream::span_reader input(bytes, bstream::endian::little);
    const auto level = bytes[20];
    size_t length = 0;
    if (level < 2) {
        length = static_cast<size_t>(input.read<u8>()) + 2;
        const auto checksum = input.read<u8>();
        if (length > bytes.size()) return make_unexpected(error{error_code::TruncatedArchive});
        u8 sum = 0;
        for (byte value : bytes.subspan(2, length - 2)) sum += value;
        if (sum != checksum) {
            return make_unexpected(error{error_code::InvalidChecksum, "LHA header checksum mismatch"});
        }
    } else if (level == 2) {
        length = input.read<u16>();
        if (length < 26 || length > bytes.size()) return make_unexpected(error{error_code::TruncatedArchive});
        // OS-9/68k excludes the length word from the reported length.
        if (bytes[23] == 'K') length += 2;
    } else {
        if (bytes.size() < 32) return make_unexpected(error{error_code::TruncatedArchive});
        if (input.read<u16>() != 4) return make_unexpected(error{error_code::InvalidSignature});
        bstream::span_reader size_field(bytes.subspan(24), bstream::endian::little);
        length = size_field.read<u32>();
        if (length < 32) return make_unexpected(error{error_code::TruncatedArchive});
    }

    auto fields = input.subreader(length - 2);
    lha::file_header header;
    auto method = fields.read_span(5);
    std::copy(method.begin(), method.end(), header.method);
    header.compressed_size = fields.read<u32>();
    header.original_size = fields.read<u32>();
    fields.skip(4); // DOS or Unix timestamp, currently omitted from the listing.
    fields.skip(1); // Attributes
    header.header_level = fields.read<u8>();
    if (level < 2) {
        header.filename = fields.read_pascal_string();
        std::replace(header.filename.begin(), header.filename.end(), '\\', '/');
        header.crc = fields.read<u16>();
        if (level == 1) {
            // These extensions count towards the packed length. Each ends
            // with the size of the following extension.
            if (fields.remaining() >= 3) header.os_type = fields.read<u8>();
            if (fields.remaining() < 2) return make_unexpected(error{error_code::TruncatedArchive});
            fields.skip(fields.remaining() - 2);
            auto size = fields.read<u16>();
            while (size) {
                if (size < 3 || size > header.compressed_size) {
                    return make_unexpected(error{error_code::TruncatedArchive});
                }
                header.compressed_size -= size;
                input.skip(size - 2u);
                size = input.read<u16>();
            }
        }
    } else {
        header.crc = fields.read<u16>();
        header.os_type = fields.read<u8>();
        if (level == 2) {
            read_extensions<u16>(fields, header);
        } else {
            fields.skip(4); // Header length
            read_extensions<u32>(fields, header);
        }
    }

    const auto offset = pos + input.tell();
    const auto next_pos = offset + header.compressed_size;
    return std::make_tuple(std::move(header), offset, next_pos);
} catch (const bstream::eof_error&) {
    return make_unexpected(error{error_code::TruncatedArchive});
}

}  // namespace crate
