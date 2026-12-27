#pragma once

#include <string>
#include <string_view>

namespace crate::detail {
    struct utf8_char {
        char32_t code;
        size_t length;
    };

    /// The character that starts at text[pos] (pos < size): its code point and its length in
    /// bytes. Only well-formed UTF-8 counts (RFC 3629: no overlong forms, no surrogates,
    /// nothing past U+10FFFF); any other byte comes back alone, as its own value with length 1.
    inline utf8_char next_utf8_char(const unsigned char* text, size_t size, size_t pos) {
        const unsigned lead = text[pos];
        if (lead < 0x80) return {lead, 1};
        size_t length;
        char32_t code;
        char32_t lowest;
        if (lead >= 0xC2 && lead <= 0xDF) {
            length = 2;
            code = lead & 0x1F;
            lowest = 0x80;
        } else if (lead >= 0xE0 && lead <= 0xEF) {
            length = 3;
            code = lead & 0x0F;
            lowest = 0x800;
        } else if (lead >= 0xF0 && lead <= 0xF4) {
            length = 4;
            code = lead & 0x07;
            lowest = 0x10000;
        } else {
            return {lead, 1};
        }
        if (size - pos < length) return {lead, 1};
        for (size_t i = 1; i < length; ++i) {
            const unsigned next = text[pos + i];
            if ((next & 0xC0) != 0x80) return {lead, 1};
            code = code << 6 | (next & 0x3F);
        }
        if (code < lowest || code > 0x10FFFF || (code >= 0xD800 && code <= 0xDFFF)) return {lead, 1};
        return {code, length};
    }

    /// Appends a Unicode scalar value (not a surrogate, at most U+10FFFF) as UTF-8.
    inline void append_utf8(std::string& out, char32_t c) {
        auto put = [&](char32_t byte) { out.push_back(static_cast<char>(byte)); };
        if (c < 0x80) {
            put(c);
        } else if (c < 0x800) {
            put(0xC0 | (c >> 6));
            put(0x80 | (c & 0x3F));
        } else if (c < 0x10000) {
            put(0xE0 | (c >> 12));
            put(0x80 | ((c >> 6) & 0x3F));
            put(0x80 | (c & 0x3F));
        } else {
            put(0xF0 | (c >> 18));
            put(0x80 | ((c >> 12) & 0x3F));
            put(0x80 | ((c >> 6) & 0x3F));
            put(0x80 | (c & 0x3F));
        }
    }

    /// UTF-16 to UTF-8. A surrogate pair is one character past U+FFFF. Windows names may
    /// hold a surrogate without its partner, which UTF-8 cannot; it becomes U+FFFD.
    inline std::string utf16_to_utf8(std::u16string_view units) {
        std::string out;
        out.reserve(units.size() * 3);
        for (size_t i = 0; i < units.size(); ++i) {
            char32_t c = units[i];
            if (c >= 0xD800 && c <= 0xDBFF && i + 1 < units.size() && units[i + 1] >= 0xDC00 &&
                units[i + 1] <= 0xDFFF) {
                c = 0x10000 + ((c - 0xD800) << 10) + (units[++i] - 0xDC00);
            } else if (c >= 0xD800 && c <= 0xDFFF) {
                c = 0xFFFD;
            }
            append_utf8(out, c);
        }
        return out;
    }
} // namespace crate::detail
