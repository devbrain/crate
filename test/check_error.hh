#pragma once

#include <crate/core/error.hh>
#include <doctest/doctest.h>

namespace test {
    template<class T>
    void check_error(const crate::result_t<T>& result, crate::error_code code) {
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error().code() == code);
    }
} // namespace test
