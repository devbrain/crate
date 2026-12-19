#pragma once

#include <crate/crate_export.h>
#include <list>
#include <unordered_map>
#include <utility>
#include <cstddef>

namespace crate {
    /// Simple LRU (Least Recently Used) cache
    /// @tparam Key The key type (must be hashable)
    /// @tparam Value The value type
    template<typename Key, typename Value>
    class CRATE_EXPORT lru_cache {
        public:
            /// Create an LRU cache with the specified capacity
            /// @param capacity Maximum number of entries (0 = unlimited)
            explicit lru_cache(size_t capacity = 0)
                : capacity_(capacity) {
            }

            /// Get a value from the cache
            /// @param key The key to look up
            /// @return The value if found, or nullptr
            Value* get(const Key& key) {
                auto it = map_.find(key);
                if (it == map_.end()) {
                    return nullptr;
                }
                // Move to front (most recently used)
                list_.splice(list_.begin(), list_, it->second);
                return &it->second->second;
            }

            /// Insert or update a value in the cache
            /// @param key The key
            /// @param value The value to store
            Value& put(const Key& key, Value value) {
                auto it = map_.find(key);
                if (it != map_.end()) {
                    // Update existing entry and move to front
                    it->second->second = std::move(value);
                    list_.splice(list_.begin(), list_, it->second);
                    return it->second->second;
                }

                // Evict oldest entry if at capacity
                if (capacity_ > 0 && map_.size() >= capacity_) {
                    auto& oldest = list_.back();
                    map_.erase(oldest.first);
                    list_.pop_back();
                }

                // Insert new entry at front
                list_.emplace_front(key, std::move(value));
                map_[key] = list_.begin();
                return list_.front().second;
            }

        private:
            using ListType = std::list <std::pair <Key, Value>>;
            using MapType = std::unordered_map <Key, typename ListType::iterator>;

            size_t capacity_;
            ListType list_; // Front = most recently used
            MapType map_;
    };
} // namespace crate
