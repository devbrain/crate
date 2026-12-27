# RAR release notes

Crate’s RAR reader now uses descriptive names for the following public
constants in `crate::rar`. Update code that refers to them directly. The
numeric values and the public archive operations are unchanged.

| Previous name | Replacement |
| --- | --- |
| `MHD_COMMENT` | `v4_archive_comment` |
| `MHD_SOLID` | `v4_archive_solid` |
| `MHD_NEWNUMBERING` | `v4_numbered_volumes` |
| `MHD_AV` | `v4_signed_archive` |
| `MHD_PASSWORD` | `v4_encrypted_headers` |
| `LHD_SPLIT_BEFORE` | `v4_file_from_previous` |
| `LHD_SPLIT_AFTER` | `v4_file_continues` |
| `LHD_PASSWORD` | `v4_file_encrypted` |
| `LHD_SOLID` | `v4_file_solid` |
| `LHD_LARGE` | `v4_file_high_sizes` |
| `LHD_UNICODE` | `v4_file_unicode` |
| `LHD_SALT` | `v4_file_salt` |
| `LHD_EXTTIME` | `v4_file_extended_times` |
| `AFL_VOLNUMBER` | `v5_volume_number` |
| `AFL_SOLID` | `v5_archive_solid` |
| `HFL_EXTRA` | `v5_header_extra` |
| `HFL_DATA` | `v5_header_data` |
| `HFL_SPLITBEFORE` | `v5_header_from_previous` |
| `HFL_SPLITAFTER` | `v5_header_continues` |
| `FFL_DIRECTORY` | `v5_file_directory` |
| `FFL_UTIME` | `v5_file_mtime` |
| `FFL_CRC32` | `v5_file_crc32` |
| `FFL_UNPUNKNOWN` | `v5_file_size_unknown` |
| `REDIR_NONE` | `link_none` |
| `REDIR_UNIX_SYMLINK` | `link_unix_symlink` |
| `REDIR_WIN_SYMLINK` | `link_windows_symlink` |
| `REDIR_WIN_JUNCTION` | `link_windows_junction` |
| `REDIR_HARDLINK` | `link_hard` |
| `REDIR_FILECOPY` | `link_file_copy` |

The reader ignores these flags. Their unused declarations were removed.

| Previous name | Wire value |
| --- | --- |
| `MHD_VOLUME` | `0x0001` |
| `MHD_LOCK` | `0x0004` |
| `MHD_PROTECT` | `0x0040` |
| `MHD_FIRSTVOLUME` | `0x0100` |
| `AFL_VOLUME` | `0x0001` |
| `HFL_SKIPUNKNOWN` | `0x0004` |
| `HFL_DEPENDENT` | `0x0020` |
| `HFL_KEEPOLD` | `0x0040` |
