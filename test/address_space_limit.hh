#pragma once

#include <cstddef>
#include <new>
#if defined(__linux__)
#include <fstream>
#include <sys/resource.h>
#include <unistd.h>
#endif

namespace test {
    // While in scope the process may map only `headroom` more bytes, so a buffer sized
    // by a member's declared size fails at once instead of quietly taking the memory.
    // Elsewhere than Linux it does nothing.
    class address_space_limit {
    public:
        explicit address_space_limit(std::size_t headroom) {
#if defined(__linux__)
            std::size_t pages = 0;
            std::ifstream("/proc/self/statm") >> pages;
            if (!pages || getrlimit(RLIMIT_AS, &saved_) != 0) return;
            rlimit limit = saved_;
            limit.rlim_cur = pages * static_cast<std::size_t>(sysconf(_SC_PAGESIZE)) + headroom;
            if (limit.rlim_cur > saved_.rlim_cur || limit.rlim_cur > saved_.rlim_max) return;
            active_ = setrlimit(RLIMIT_AS, &limit) == 0;
#endif
        }

        ~address_space_limit() {
#if defined(__linux__)
            if (active_) setrlimit(RLIMIT_AS, &saved_);
#endif
        }

        // False where the limit could not be set, so nothing fails for want of room.
        [[nodiscard]] bool active() const { return active_; }

        address_space_limit(const address_space_limit&) = delete;
        address_space_limit& operator=(const address_space_limit&) = delete;

    private:
#if defined(__linux__)
        rlimit saved_{};
#endif
        bool active_ = false;
    };

    // Takes every block of `size` bytes the allocator can still give and gives them back
    // when it goes out of scope, so that the next request of that size fails. Allocators
    // differ in what they keep mapped after a free (glibc unmaps large blocks; jemalloc and
    // tcmalloc keep the address space) and serve a request from that within any address
    // space limit; this takes it first. Use it only under an active address_space_limit,
    // which bounds what it takes. `size` holds a pointer, so a block costs one page.
    class free_blocks_taken {
    public:
        explicit free_blocks_taken(std::size_t size) {
            if (size < sizeof(void*)) return;
            try {
                for (;;) {
                    void* block = ::operator new(size);
                    *static_cast<void**>(block) = head_;
                    head_ = block;
                    ++count_;
                }
            } catch (const std::bad_alloc&) {
            }
        }

        ~free_blocks_taken() {
            while (head_) {
                void* next = *static_cast<void**>(head_);
                ::operator delete(head_);
                head_ = next;
            }
        }

        [[nodiscard]] std::size_t count() const { return count_; }

        free_blocks_taken(const free_blocks_taken&) = delete;
        free_blocks_taken& operator=(const free_blocks_taken&) = delete;

    private:
        void* head_ = nullptr;
        std::size_t count_ = 0;
    };

    // AddressSanitizer ends the process when an allocation fails rather than throw
    // std::bad_alloc, so tests that run out of room on purpose cannot run under it.
#if defined(__SANITIZE_ADDRESS__)
    constexpr bool allocation_failure_throws = false;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
    constexpr bool allocation_failure_throws = false;
#else
    constexpr bool allocation_failure_throws = true;
#endif
#else
    constexpr bool allocation_failure_throws = true;
#endif

    // Room for decoder state and a member's real output, far below 1 GiB.
    constexpr std::size_t member_headroom = std::size_t{256} << 20;
} // namespace test
