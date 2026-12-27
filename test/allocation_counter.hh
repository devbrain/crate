#pragma once

#include <cstddef>

namespace test {
    // While an allocation_watch is in scope, counts the process's allocation requests: the
    // largest single request and the sum of all requests. allocation_counter.cc replaces
    // operator new and delete in the test binary, or under a sanitizer with its own
    // allocator hooks the sanitizer's. Whether the count includes Crate's library depends on the
    // platform: a library that brings its own operator new, as a Windows DLL does, goes
    // uncounted, so users check that the watch sees a request the library is known to make
    // before they rely on it. Watches do not nest.
    class allocation_watch {
    public:
        allocation_watch();
        ~allocation_watch();

        [[nodiscard]] std::size_t largest() const;
        [[nodiscard]] std::size_t total() const;

        allocation_watch(const allocation_watch&) = delete;
        allocation_watch& operator=(const allocation_watch&) = delete;
    };
} // namespace test
