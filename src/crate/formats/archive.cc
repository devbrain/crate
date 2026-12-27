#include <crate/formats/archive.hh>
#include <crate/core/file_io.hh>
#include <crate/core/path.hh>
#include <memory>
#include <string_view>

namespace crate {
    namespace {
        // Creates its file, and the directories above it, at the first bytes written or
        // when the member is complete, so a member that fails first leaves no file and
        // an existing file as it was.
        class lazy_file_output final : public output_stream {
            public:
                // The file at path, which the caller named.
                explicit lazy_file_output(const std::filesystem::path& path)
                    : path_(path) {
                }

                // The file at name below dir, where the archive chose the name.
                lazy_file_output(const std::filesystem::path& dir, std::string_view name)
                    : path_(dir), name_(name), below_(true) {
                }

                void_result_t write(byte_span data) override {
                    if (data.empty()) return {};
                    if (auto opened = open(); !opened) return opened;
                    return file_->write(data);
                }

                void_result_t open() {
                    if (file_) return {};
                    auto file = below_ ? detail::create_file_below(path_, name_) : detail::create_file(path_);
                    if (!file) return crate::make_unexpected(file.error());
                    file_ = std::move(*file);
                    return {};
                }

            private:
                const std::filesystem::path& path_;
                std::string_view name_;
                bool below_ = false;
                std::unique_ptr<output_stream> file_;
        };
    }

    bool file_entry::directory() const { return is_directory; }

    bool file_entry::encrypted() const { return is_encrypted; }

    double file_entry::compression_ratio() const {
        if (uncompressed_size == 0) return 0.0;
        return 1.0 - (static_cast <double>(compressed_size) / static_cast <double>(uncompressed_size));
    }

    int file_entry::compression_percent() const {
        return static_cast <int>(compression_ratio() * 100.0);
    }

    result_t <size_t> archive::extract_to(const file_entry& entry, output_stream& dest) {
        auto data = extract(entry);
        if (!data) return crate::make_unexpected(data.error());

        auto write = dest.write(*data);
        if (!write) return crate::make_unexpected(write.error());

        return data->size();
    }

    result_t<std::unique_ptr<std::istream>>
    archive::extract_stream(const file_entry& entry) {
        auto data = extract(entry);
        if (!data) return crate::make_unexpected(data.error());
        return std::make_unique<byte_vector_istream>(std::move(*data));
    }

    void_result_t archive::extract(const file_entry& entry, const std::filesystem::path& dest) {
        if (entry.is_directory) {
            std::error_code ec;
            std::filesystem::create_directories(dest, ec);
            if (ec) return crate::make_unexpected(error{error_code::WriteError, ec.message()});
            return {};
        }

        lazy_file_output output(dest);
        auto result = extract_to(entry, output);
        if (!result) return crate::make_unexpected(result.error());

        // A member without bytes still makes its file.
        return output.open();
    }

    void_result_t archive::extract_all(const std::filesystem::path& dest_dir) {
        const auto& file_list = files();
        for (size_t i = 0; i < file_list.size(); i++) {
            const auto& entry = file_list[i];

            if (progress_cb_) {
                progress_cb_(entry, i + 1, file_list.size());
            }

            // Readers may list names as stored. An absolute name would replace dest_dir
            // and ".." would climb out of it, so only the sanitized name is joined.
            const auto name = sanitize_path(entry.name);
            if (name.empty() && !entry.is_directory) {
                return crate::make_unexpected(error{
                    error_code::InvalidHeader, "Member name has no component that is safe to extract"
                });
            }
            // A directory named only by unsafe components stands for dest_dir itself.
            if (entry.is_directory) {
                auto made = detail::create_directory_below(dest_dir, name);
                if (!made) return made;
                continue;
            }
            lazy_file_output output(dest_dir, name);
            auto result = extract_to(entry, output);
            if (!result) return crate::make_unexpected(result.error());
            // A member without bytes still makes its file.
            if (auto opened = output.open(); !opened) return opened;
        }
        return {};
    }

    void archive::set_progress_callback(progress_callback_t cb) { progress_cb_ = std::move(cb); }

    void archive::set_byte_progress_callback(byte_progress_callback_t cb) { byte_progress_cb_ = std::move(cb); }
} // namespace crate
