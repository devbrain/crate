#pragma once

#include <crate/core/types.hh>
#include <crate/core/error.hh>
#include <fstream>
#include <istream>
#include <filesystem>
#include <memory>
#include <concepts>
#include <algorithm>

namespace crate {
    // Input stream concept
    template<typename T>
    concept InputStream = requires(T stream, mutable_byte_span buffer)
    {
        { stream.read(buffer) } -> std::same_as <result_t <size_t>>;
        { stream.seek(size_t{}) } -> std::same_as <void_result_t>;
        { stream.tell() } -> std::same_as <result_t <size_t>>;
        { stream.size() } -> std::same_as <result_t <size_t>>;
    };

    // Output stream concept
    template<typename T>
    concept OutputStream = requires(T stream, byte_span data)
    {
        { stream.write(data) } -> std::same_as <void_result_t>;
    };

    // Output stream base interface for streaming extraction
    class CRATE_EXPORT output_stream {
        public:
            virtual ~output_stream() = default;
            virtual void_result_t write(byte_span data) = 0;
    };

    // Memory input stream - wraps a span of bytes
    class CRATE_EXPORT memory_input_stream {
        public:
            explicit memory_input_stream(byte_span data)
                : data_(data), pos_(0) {
            }

            result_t <size_t> read(mutable_byte_span buffer) {
                size_t available = data_.size() - pos_;
                size_t to_read = std::min(buffer.size(), available);
                std::copy_n(data_.data() + pos_, to_read, buffer.data());
                pos_ += to_read;
                return to_read;
            }

            void_result_t seek(size_t pos) {
                if (pos > data_.size()) {
                    return crate::make_unexpected(error{error_code::SeekError, "Seek past end of buffer"});
                }
                pos_ = pos;
                return {};
            }

            [[nodiscard]] result_t <size_t> tell() const { return pos_; }
            [[nodiscard]] result_t <size_t> size() const { return data_.size(); }

            [[nodiscard]] byte_span remaining() const { return data_.subspan(pos_); }

        private:
            byte_span data_;
            size_t pos_;
    };

    // File input stream
    class CRATE_EXPORT file_input_stream {
        public:
            // Opens a regular file or a link to one. Anything else (a directory, FIFO,
            // socket or device), a missing file and a dangling link fail with FileNotFound.
            // On POSIX the open never waits on a FIFO or device, even one swapped in under the
            // name; like any open it waits while another process's lease on the file breaks.
            static result_t <file_input_stream> open(const std::filesystem::path& path);

            file_input_stream(file_input_stream&& other) noexcept;
            file_input_stream& operator=(file_input_stream&& other) noexcept;
            ~file_input_stream();

            result_t <size_t> read(mutable_byte_span buffer);
            void_result_t seek(size_t pos);
            [[nodiscard]] result_t<size_t> tell() const;
            [[nodiscard]] result_t<size_t> size() const;

        private:
            struct impl;
            explicit file_input_stream(std::unique_ptr<impl> file);

            std::unique_ptr<impl> impl_;
    };

    // Vector output stream
    class CRATE_EXPORT vector_output_stream : public output_stream {
        public:
            vector_output_stream() = default;
            explicit vector_output_stream(size_t reserve) { data_.reserve(reserve); }

            void_result_t write(byte_span data) override {
                data_.insert(data_.end(), data.begin(), data.end());
                return {};
            }

            [[nodiscard]] const byte_vector& data() const { return data_; }
            [[nodiscard]] byte_vector&& take() { return std::move(data_); }

        private:
            byte_vector data_;
    };

    // File output stream
    class CRATE_EXPORT file_output_stream : public output_stream {
        public:
            // Creates or truncates a regular file, making its parent directories. An existing
            // destination that is not a regular file (a directory, FIFO, socket or device)
            // fails with WriteError and is not opened. On POSIX the open never waits on a FIFO
            // or device; like any open it waits while another process's lease on the file breaks.
            static result_t <file_output_stream> create(const std::filesystem::path& path);

            file_output_stream(file_output_stream&& other) noexcept;
            file_output_stream& operator=(file_output_stream&& other) noexcept;
            ~file_output_stream() override;

            void_result_t write(byte_span data) override;

        private:
            struct impl;
            explicit file_output_stream(std::unique_ptr<impl> file);

            std::unique_ptr<impl> impl_;
    };

    // Read an entire std::istream into a byte_vector
    CRATE_EXPORT result_t<byte_vector> read_stream(std::istream& is);

    // std::streambuf backed by a byte_vector (owns the data). Movable, not copyable, as
    // std::stringbuf: the moved-to buffer reads on from the same position and the
    // moved-from one is empty.
    class CRATE_EXPORT byte_vector_istreambuf : public std::streambuf {
    public:
        explicit byte_vector_istreambuf(byte_vector data)
            : data_(std::move(data)) {
            auto* p = reinterpret_cast<char*>(data_.data());
            setg(p, p, p + data_.size());
        }

        byte_vector_istreambuf(const byte_vector_istreambuf&) = delete;
        byte_vector_istreambuf& operator=(const byte_vector_istreambuf&) = delete;

        byte_vector_istreambuf(byte_vector_istreambuf&& other) noexcept
            : std::streambuf(other) {
            take(other);
        }

        byte_vector_istreambuf& operator=(byte_vector_istreambuf&& other) noexcept {
            if (this != &other) {
                std::streambuf::operator=(other);
                take(other);
            }
            return *this;
        }

    protected:
        pos_type seekoff(off_type off, std::ios_base::seekdir dir,
                         std::ios_base::openmode /*which*/) override {
            // Positions are checked as integers: a pointer outside the data, even one
            // never dereferenced, is undefined.
            const auto size = static_cast<off_type>(data_.size());
            off_type base = 0;
            switch (dir) {
                case std::ios_base::beg: base = 0; break;
                case std::ios_base::cur: base = gptr() - eback(); break;
                case std::ios_base::end: base = size; break;
                default: return pos_type(off_type(-1));
            }
            if (off < -base || off > size - base) return pos_type(off_type(-1));
            auto* begin = reinterpret_cast<char*>(data_.data());
            setg(begin, begin + (base + off), begin + size);
            return pos_type(base + off);
        }

        pos_type seekpos(pos_type pos, std::ios_base::openmode mode) override {
            return seekoff(off_type(pos), std::ios_base::beg, mode);
        }

    private:
        // The base class copy brought the locale and other's get-area pointers, which
        // would read the data this buffer now owns; point them at it here instead.
        void take(byte_vector_istreambuf& other) noexcept {
            const auto offset = other.gptr() - other.eback();
            data_ = std::move(other.data_);
            other.data_.clear();
            other.setg(nullptr, nullptr, nullptr);
            auto* p = reinterpret_cast<char*>(data_.data());
            setg(p, p + offset, p + data_.size());
        }

        byte_vector data_;
    };

    // std::istream that owns a byte_vector. Movable: the moved-to stream reads on with
    // the state and position the moved-from one had, and the moved-from stream has no
    // buffer, so it reads nothing (badbit) and throws for none of its exception mask.
    class CRATE_EXPORT byte_vector_istream : public std::istream {
    public:
        explicit byte_vector_istream(byte_vector data)
            : std::istream(nullptr)
            , buf_(std::move(data)) {
            rdbuf(&buf_);
        }

        byte_vector_istream(byte_vector_istream&& other) noexcept
            : std::istream(std::move(other))
            , buf_(std::move(other.buf_)) {
            set_rdbuf(&buf_);
            detach(other);
        }

        byte_vector_istream& operator=(byte_vector_istream&& other) noexcept {
            if (this != &other) {
                std::istream::operator=(std::move(other));
                buf_ = std::move(other.buf_);
                set_rdbuf(&buf_);
                detach(other);
            }
            return *this;
        }

    private:
        static void detach(byte_vector_istream& moved) noexcept {
            moved.exceptions(std::ios_base::goodbit);
            moved.rdbuf(nullptr);
        }

        byte_vector_istreambuf buf_;
    };

} // namespace crate
