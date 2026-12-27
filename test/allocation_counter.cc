// Counts allocation requests for allocation_watch. Normally the test binary replaces the
// global operator new and delete, which otherwise behave as the standard library's:
// malloc, the new handler, std::bad_alloc; over-aligned requests keep the library's own
// functions. The address, thread, memory and leak sanitizers bring their own allocator,
// operator new and delete included: linked statically, as Clang links them, a replacement
// here clashes with theirs; linked dynamically, as GCC links them, it takes their place
// and hides their reports of mismatched new/delete/free. Under those sanitizers the count
// comes from the sanitizers' allocation hook instead, which sees every request, malloc's
// included.
#include "allocation_counter.hh"

#include <atomic>
#include <cstdlib>
#include <new>

// GCC predefines no macro for the leak sanitizer; test/CMakeLists.txt defines
// CRATE_TEST_LEAK_SANITIZER when the build flags ask for it.
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__) || defined(__SANITIZE_HWADDRESS__) || \
    defined(CRATE_TEST_LEAK_SANITIZER)
#define CRATE_TEST_SANITIZER_ALLOCATOR 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || __has_feature(memory_sanitizer) || \
    __has_feature(leak_sanitizer) || __has_feature(hwaddress_sanitizer)
#define CRATE_TEST_SANITIZER_ALLOCATOR 1
#endif
#endif

// The hook belongs to the sanitizers' common interface, which GCC's and Clang's runtimes
// export; GCC does not always install <sanitizer/allocator_interface.h>, so it is declared
// here as that header declares it.
#if defined(CRATE_TEST_SANITIZER_ALLOCATOR) && !defined(_MSC_VER)
#define CRATE_TEST_SANITIZER_HOOKS 1
extern "C" int __sanitizer_install_malloc_and_free_hooks(void (*malloc_hook)(const volatile void*, std::size_t),
                                                          void (*free_hook)(const volatile void*));
#endif

namespace {
    std::atomic<bool> watching{false};
    std::atomic<std::size_t> largest_request{0};
    std::atomic<std::size_t> total_requested{0};

    void note(std::size_t size) {
        if (!watching.load(std::memory_order_relaxed)) return;
        total_requested.fetch_add(size, std::memory_order_relaxed);
        auto seen = largest_request.load(std::memory_order_relaxed);
        while (size > seen && !largest_request.compare_exchange_weak(seen, size, std::memory_order_relaxed)) {
        }
    }

#if defined(CRATE_TEST_SANITIZER_HOOKS)
    // Called for every allocation, operator new's included, with the requested size.
    void on_allocate(const volatile void*, std::size_t size) { note(size); }
    void on_free(const volatile void*) {}

    // The sanitizer takes both hooks or neither, and wants them installed before other
    // threads start, so during static initialization. A failed install leaves the count
    // at 0, which the watch's users take as a counter that cannot see the library.
    [[maybe_unused]] const int hooks_installed = __sanitizer_install_malloc_and_free_hooks(&on_allocate, &on_free);
#elif !defined(CRATE_TEST_SANITIZER_ALLOCATOR)
    void* allocate(std::size_t size) {
        note(size);
        for (;;) {
            if (void* block = std::malloc(size ? size : 1)) return block;
            const auto handler = std::get_new_handler();
            if (!handler) throw std::bad_alloc();
            handler();
        }
    }

    void* allocate(std::size_t size, const std::nothrow_t&) noexcept {
        try {
            return allocate(size);
        } catch (const std::bad_alloc&) {
            return nullptr;
        }
    }
#endif
} // namespace

namespace test {
    allocation_watch::allocation_watch() {
        largest_request = 0;
        total_requested = 0;
        watching = true;
    }

    allocation_watch::~allocation_watch() { watching = false; }

    std::size_t allocation_watch::largest() const { return largest_request; }

    std::size_t allocation_watch::total() const { return total_requested; }
} // namespace test

#if !defined(CRATE_TEST_SANITIZER_ALLOCATOR)
void* operator new(std::size_t size) { return allocate(size); }
void* operator new[](std::size_t size) { return allocate(size); }
void* operator new(std::size_t size, const std::nothrow_t& tag) noexcept { return allocate(size, tag); }
void* operator new[](std::size_t size, const std::nothrow_t& tag) noexcept { return allocate(size, tag); }
void operator delete(void* block) noexcept { std::free(block); }
void operator delete[](void* block) noexcept { std::free(block); }
void operator delete(void* block, std::size_t) noexcept { std::free(block); }
void operator delete[](void* block, std::size_t) noexcept { std::free(block); }
void operator delete(void* block, const std::nothrow_t&) noexcept { std::free(block); }
void operator delete[](void* block, const std::nothrow_t&) noexcept { std::free(block); }
#endif
