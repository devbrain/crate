#pragma once

#include <crate/core/error.hh>
#include <doctest/doctest.h>
#include <cstdio>
#include <string>

namespace test {
    template<class T>
    void check_error(const crate::result_t<T>& result, crate::error_code code) {
        REQUIRE_FALSE(result.has_value());
        CHECK_MESSAGE(result.error().code() == code, result.error().message());
    }

    // The error's code and its whole message.
    template<class T>
    void check_error(const crate::result_t<T>& result, crate::error_code code, const std::string& message) {
        check_error(result, code);
        CHECK(std::string(result.error().message()) == message);
    }

    // The message of a member that fails its checksum, `what` naming the format and the
    // check, both values shown with `digits` hex digits.
    inline std::string checksum_mismatch(const char* what, unsigned long long stored, unsigned long long computed,
                                         int digits) {
        char message[128];
        std::snprintf(message, sizeof message, "%s mismatch (stored 0x%0*llX, computed 0x%0*llX)", what, digits,
                      stored, digits, computed);
        return message;
    }
} // namespace test
