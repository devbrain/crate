#pragma once

// ACE Archive Format
// Compression methods: Stored, LZ77 (proprietary)
// Based on acefile (https://github.com/droe/acefile)

#include <memory>
#include <crate/formats/archive.hh>

namespace crate {
    class CRATE_EXPORT ace_archive : public archive {
        public:
            ~ace_archive() override;

            using archive::extract;
            static result_t<std::unique_ptr<ace_archive>> open(byte_span data);

            static result_t<std::unique_ptr<ace_archive>>
            open(const std::filesystem::path& path);

            static result_t<std::unique_ptr<ace_archive>> open(std::istream& stream);

            [[nodiscard]] const std::vector <file_entry>& files() const override;

            result_t <byte_vector> extract(const file_entry& entry) override;

        private:
            ace_archive();

            void_result_t parse();

            size_t find_signature() const;

            void_result_t parse_main_header(size_t& pos);

            friend struct archive_loader;
            struct impl;
            std::unique_ptr<impl> pimpl_;

    };
} // namespace crate
