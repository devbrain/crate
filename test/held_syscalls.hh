#pragma once

// Linux only: checks that run in a child process, and system calls of a thread held for a
// supervisor, so that a test can change the file system at an exact point of a call sequence.

#if defined(__linux__)
#include <doctest/doctest.h>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <exception>
#include <functional>
#include <string>
#include <thread>
#include <utility>
#include <vector>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#if __has_include(<linux/seccomp.h>) && __has_include(<linux/filter.h>)
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif

namespace test {
    // What a check run in a child process reported, or that it did not finish in time.
    struct child_report {
        bool finished = false;
        int status = 0;
        std::string text;
    };

    // Runs check in a forked child, which writes check's text to a pipe and exits with the
    // status check returns. A child that has not finished after 30 seconds is killed.
    inline child_report run_in_child(const std::function<int(std::string&)>& check) {
        child_report result;
        int report[2];
        REQUIRE(::pipe(report) == 0);
        const pid_t child = ::fork();
        REQUIRE(child >= 0);
        if (child == 0) {
            ::close(report[0]);
            std::string text;
            int status = 1;
            try {
                status = check(text);
            } catch (const std::exception& e) {
                text += std::string("threw: ") + e.what() + "\n";
            } catch (...) {
                // Whatever was thrown, the child reports and exits, never running on.
                text += "threw something other than a std::exception\n";
            }
            (void)!::write(report[1], text.data(), text.size());
            ::_exit(status);
        }
        ::close(report[1]);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            pollfd ready{report[0], POLLIN, 0};
            if (::poll(&ready, 1, static_cast<int>(left.count()) + 1) <= 0) continue;
            std::array<char, 4096> chunk{};
            const ssize_t got = ::read(report[0], chunk.data(), chunk.size());
            if (got <= 0) {
                result.finished = true;
                break;
            }
            result.text.append(chunk.data(), static_cast<size_t>(got));
        }
        ::close(report[0]);
        if (!result.finished) ::kill(child, SIGKILL);
        ::waitpid(child, &result.status, 0);
        return result;
    }

#if defined(SECCOMP_USER_NOTIF_FLAG_CONTINUE) && defined(__NR_seccomp)
#define CRATE_TEST_HAS_HELD_SYSCALLS 1
    // Holds every call the constructing thread makes to the given system calls: each waits
    // until on_call has run, on a supervisor thread, with the call's number and arguments
    // (pointers in them are valid: the caller is the same process, waiting in the call), and
    // then goes on. The filter cannot be removed from the thread, so use it in a child process.
    class held_syscalls {
        public:
            held_syscalls(const std::vector<int>& numbers, std::function<void(const seccomp_data&)> on_call)
                : on_call_(std::move(on_call)) {
                // Started before the filter, so that its own calls are not held.
                supervisor_ = std::thread([this] { supervise(); });
                std::vector<sock_filter> code;
                code.push_back({BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(seccomp_data, nr)});
                const auto count = numbers.size();
                for (size_t i = 0; i < count; ++i) {
                    // A match jumps over the remaining tests and the ALLOW to the USER_NOTIF.
                    code.push_back({BPF_JMP | BPF_JEQ | BPF_K, static_cast<unsigned char>(count - i), 0,
                                    static_cast<unsigned>(numbers[i])});
                }
                code.push_back({BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW});
                code.push_back({BPF_RET | BPF_K, 0, 0, SECCOMP_RET_USER_NOTIF});
                sock_fprog program{static_cast<unsigned short>(code.size()), code.data()};
                long installed = -1;
                if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0) {
                    installed = ::syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &program);
                }
                if (installed < 0) {
                    why_not_ = std::string("seccomp: ") + std::strerror(errno);
                    listener_ = -2;
                    return;
                }
                listener_ = static_cast<int>(installed);
            }

            held_syscalls(const held_syscalls&) = delete;
            held_syscalls& operator=(const held_syscalls&) = delete;

            ~held_syscalls() {
                stop_ = true;
                supervisor_.join();
            }

            [[nodiscard]] bool installed() const { return listener_ >= 0; }
            [[nodiscard]] const std::string& why_not() const { return why_not_; }
            // False if the kernel could not let a held call go on as made.
            [[nodiscard]] bool continued() const { return !unsupported_; }
            [[nodiscard]] long held() const { return held_; }

        private:
            void supervise() {
                while (listener_ == -1) std::this_thread::yield();
                if (listener_ < 0) return;
                while (!stop_) {
                    pollfd waiting{listener_, POLLIN, 0};
                    if (::poll(&waiting, 1, 20) <= 0) continue;
                    seccomp_notif request{};
                    if (::ioctl(listener_, SECCOMP_IOCTL_NOTIF_RECV, &request) != 0) {
                        if (errno == EINTR) continue;
                        return;
                    }
                    on_call_(request.data);
                    ++held_;
                    seccomp_notif_resp response{};
                    response.id = request.id;
                    response.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                    if (::ioctl(listener_, SECCOMP_IOCTL_NOTIF_SEND, &response) != 0) {
                        unsupported_ = true;
                        response.flags = 0;
                        response.error = -ENOSYS;
                        (void)::ioctl(listener_, SECCOMP_IOCTL_NOTIF_SEND, &response);
                    }
                }
            }

            std::function<void(const seccomp_data&)> on_call_;
            std::atomic<int> listener_{-1};
            std::atomic<bool> stop_{false};
            std::atomic<bool> unsupported_{false};
            std::atomic<long> held_{0};
            std::string why_not_;
            std::thread supervisor_;
    };
#endif
} // namespace test
#endif
