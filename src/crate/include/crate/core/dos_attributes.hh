#pragma once

#include <crate/core/types.hh>

namespace crate::detail {
    /// File attribute bits as DOS, FAT and Windows store them.
    namespace dos_attr {
        inline constexpr u32 READ_ONLY = 0x01;
        inline constexpr u32 HIDDEN = 0x02;
        inline constexpr u32 SYSTEM = 0x04;
        inline constexpr u32 VOLUME_ID = 0x08;
        inline constexpr u32 DIRECTORY = 0x10;
        inline constexpr u32 ARCHIVE = 0x20;
    }

    /// The read-only, hidden, system and archive bits of a DOS attribute word.
    [[nodiscard]] inline file_attributes dos_attributes(u32 value) {
        file_attributes attributes;
        attributes.readonly = (value & dos_attr::READ_ONLY) != 0;
        attributes.hidden = (value & dos_attr::HIDDEN) != 0;
        attributes.system = (value & dos_attr::SYSTEM) != 0;
        attributes.archive = (value & dos_attr::ARCHIVE) != 0;
        return attributes;
    }
}
