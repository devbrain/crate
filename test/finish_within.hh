#pragma once

#include <chrono>
#include <future>
#include <memory>
#include <optional>
#include <thread>
#include <type_traits>
#include <utility>

namespace test {
    // Runs `work` on a thread of its own and waits at most `limit` for its result, so a
    // decoder that loops forever fails the test instead of hanging the suite. The thread
    // is then abandoned; it owns everything it uses.
    template<class Work>
    auto finish_within(std::chrono::seconds limit, Work work) -> std::optional<std::invoke_result_t<Work&>> {
        using result = std::invoke_result_t<Work&>;
        auto task = std::make_shared<std::packaged_task<result()>>(std::move(work));
        auto future = task->get_future();
        std::thread([task] { (*task)(); }).detach();
        if (future.wait_for(limit) != std::future_status::ready) return std::nullopt;
        return future.get();
    }
}
