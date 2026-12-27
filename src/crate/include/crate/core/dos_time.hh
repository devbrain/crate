#pragma once

#include <crate/core/types.hh>
#include <ctime>
#include <time.h>

namespace crate::detail {
    /// Seconds from 1904-01-01, where Mac clocks start, to 1970-01-01.
    inline constexpr u32 MAC_EPOCH_OFFSET = 2082844800;

    /// 1980-01-01 00:00:00, the first stamp DOS can hold.
    inline constexpr dos_date_time DOS_EPOCH{(1 << 5) | 1, 0};

    /// 2107-12-31 23:59:58, the last stamp DOS can hold.
    inline constexpr dos_date_time DOS_LAST{(127 << 9) | (12 << 5) | 31, (23 << 11) | (59 << 5) | 29};

    /// Packs a calendar time into a DOS date and time, in two-second steps. Times before
    /// 1980 give the first DOS stamp and times after 2107 the last, so that they still sort
    /// before and after every other stamp.
    inline dos_date_time to_dos_datetime(int year, int month, int day, int hour, int minute, int second) {
        if (year < 1980) return DOS_EPOCH;
        if (year > 2107) return DOS_LAST;
        return {
            static_cast<u16>(((year - 1980) << 9) | (month << 5) | day),
            static_cast<u16>((hour << 11) | (minute << 5) | (second / 2))
        };
    }

    /// The DOS date and time of a Unix time in the local time zone, as the archivers that
    /// store Unix times list them. Times before 1980 there give 1980-01-01 00:00:00, and
    /// times after 2107, or past what a 32-bit time_t holds, the last DOS stamp.
    inline dos_date_time unix_to_dos_datetime(i64 unix_time) {
        // Local time is never two days away from UTC, so times outside these bounds are
        // outside the DOS range in every zone. Clamping them here also keeps localtime's
        // year far from the int limit.
        constexpr i64 FIRST = 315532800 - 2 * 86400; // 1979-12-30 00:00:00 UTC
        constexpr i64 LAST = 4354819200 + 2 * 86400; // 2108-01-03 00:00:00 UTC
        if (unix_time < FIRST) return DOS_EPOCH;
        if (unix_time > LAST) return DOS_LAST;
        const auto t = static_cast<std::time_t>(unix_time);
        if (static_cast<i64>(t) != unix_time) return DOS_LAST; // A 32-bit time_t ends in 2038.
        // std::localtime returns a buffer shared by all threads. The reentrant versions
        // need not read TZ again, so read it first, as std::localtime would.
        std::tm local{};
#ifdef _WIN32
        _tzset();
        if (localtime_s(&local, &t) != 0) return DOS_EPOCH;
#else
        tzset();
        if (!localtime_r(&t, &local)) return DOS_EPOCH;
#endif
        return to_dos_datetime(local.tm_year + 1900, local.tm_mon + 1, local.tm_mday,
                               local.tm_hour, local.tm_min, local.tm_sec);
    }

    /// The DOS date and time of a Mac time. Mac clocks count local time, so the stamp is
    /// already the wall-clock time and no time zone applies.
    inline dos_date_time mac_to_dos_datetime(u32 mac_time) {
        // Days since 1970-01-01 to a civil date (Howard Hinnant's days_to_civil). Mac
        // times start in 1904, so days may be negative but z never is.
        const i64 seconds = static_cast<i64>(mac_time) - MAC_EPOCH_OFFSET;
        const i64 days = (seconds >= 0 ? seconds : seconds - 86399) / 86400;
        const i64 time = seconds - days * 86400;
        const i64 z = days + 719468;
        const i64 era = z / 146097;
        const i64 doe = z - era * 146097;
        const i64 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        const i64 doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        const i64 mp = (5 * doy + 2) / 153;
        const i64 day = doy - (153 * mp + 2) / 5 + 1;
        const i64 month = mp < 10 ? mp + 3 : mp - 9;
        const i64 year = yoe + era * 400 + (month <= 2 ? 1 : 0);
        return to_dos_datetime(static_cast<int>(year), static_cast<int>(month), static_cast<int>(day),
                               static_cast<int>(time / 3600), static_cast<int>(time / 60 % 60),
                               static_cast<int>(time % 60));
    }
}
