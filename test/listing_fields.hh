#pragma once

#include <crate/core/types.hh>
#include <crate/formats/archive.hh>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <optional>
#include <string>

namespace test {
    // Sets the process time zone for one scope, so local-time conversions give the same
    // stamps on every machine. Zones are POSIX strings such as "UTC0" or "JST-9", which
    // need no time zone database.
    class scoped_time_zone {
        public:
            explicit scoped_time_zone(const char* zone) {
                if (const char* old = std::getenv("TZ")) previous_ = old;
                set(zone);
            }

            scoped_time_zone(const scoped_time_zone&) = delete;
            scoped_time_zone& operator=(const scoped_time_zone&) = delete;

            ~scoped_time_zone() { set(previous_ ? previous_->c_str() : nullptr); }

        private:
            static void set(const char* zone) {
#ifdef _WIN32
                _putenv_s("TZ", zone ? zone : "");
                _tzset();
#else
                if (zone) setenv("TZ", zone, 1);
                else unsetenv("TZ");
                tzset();
#endif
            }

            std::optional<std::string> previous_;
    };

    // Changes TZ the way a program might, without telling the C library: no tzset().
    // Restore it with a scoped_time_zone around the change.
    inline void set_time_zone_variable(const char* zone) {
#ifdef _WIN32
        _putenv_s("TZ", zone);
#else
        setenv("TZ", zone, 1);
#endif
    }

    // The attributes that are set, space separated.
    inline std::string attribute_string(const crate::file_attributes& attributes) {
        std::string text;
        const auto add = [&](bool set, const char* name) {
            if (!set) return;
            if (!text.empty()) text += ' ';
            text += name;
        };
        add(attributes.readonly, "readonly");
        add(attributes.hidden, "hidden");
        add(attributes.system, "system");
        add(attributes.archive, "archive");
        add(attributes.exec, "exec");
        add(attributes.name_is_utf8, "utf8");
        return text;
    }

    // A DOS stamp as "YYYY-MM-DD hh:mm:ss".
    inline std::string dos_string(const crate::dos_date_time& stamp) {
        char text[32];
        std::snprintf(text, sizeof text, "%04d-%02d-%02d %02d:%02d:%02d", stamp.year(), stamp.month(),
                      stamp.day(), stamp.hour(), stamp.minute(), stamp.second());
        return text;
    }

    // One "name: attributes" line per listed member, a slash marking directories.
    inline std::string listed_attributes(const crate::archive& archive) {
        std::string text;
        for (const auto& file : archive.files()) {
            text += file.name + (file.is_directory ? "/" : "") + ": " + attribute_string(file.attribs) + "\n";
        }
        return text;
    }
}
