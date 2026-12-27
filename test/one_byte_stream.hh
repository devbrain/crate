#pragma once

#include <crate/core/types.hh>
#include <streambuf>

namespace test {
    // Hands a reader its input one byte per read.
    class one_byte_streambuf : public std::streambuf {
    public:
        explicit one_byte_streambuf(crate::byte_span data) : data_(data) {}

    protected:
        int_type underflow() override {
            if (pos_ == data_.size()) return traits_type::eof();
            current_ = static_cast<char>(data_[pos_++]);
            setg(&current_, &current_, &current_ + 1);
            return traits_type::to_int_type(current_);
        }

    private:
        crate::byte_span data_;
        size_t pos_ = 0;
        char current_ = 0;
    };
}
