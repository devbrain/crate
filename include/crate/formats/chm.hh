#pragma once

#include <memory>
#include <crate/formats/archive.hh>

namespace crate {
    class CRATE_EXPORT chm_archive : public archive {
        public:
            using archive::extract;

            ~chm_archive() override;

            static result_t<std::unique_ptr<chm_archive>> open(byte_span data);

            static result_t<std::unique_ptr<chm_archive>> open(const std::filesystem::path& path);

            static result_t<std::unique_ptr<chm_archive>> open(std::istream& stream);

            [[nodiscard]] const std::vector <file_entry>& files() const override;

            result_t <byte_vector> extract(const file_entry& entry) override;

        private:
            chm_archive();

            void_result_t parse();

            void_result_t parse_itsf_header();

            static result_t <u64> read_encint(byte_span data, size_t& pos);

            void_result_t parse_directory();

            void_result_t read_compression_records();

            friend struct archive_loader;
            struct impl;
            std::unique_ptr<impl> pimpl_;
    };
} // namespace crate
