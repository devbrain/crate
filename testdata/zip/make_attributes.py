#!/usr/bin/env python3
"""Regenerate attributes.zip in this directory: python3 -I make_attributes.py

attributes.zip holds stored members whose central directory entries name different hosts
(the high byte of "version made by") and external attributes, written with zipfile:
  READONLY.TXT  host 0 (MS-DOS), attributes read-only, archive
  HIDDEN.SYS    host 0, attributes hidden, system
  DIR/          host 0, attribute directory
  ntfs.txt      host 11 (NTFS in Info-ZIP's list), attribute archive
  pkware.txt    host 10 (TOPS-20 for Info-ZIP and 7-Zip), attribute bits read-only
  unix.txt      host 3 (Unix), mode 0644 and a stray read-only bit in the low byte
  "\u00fcn\u00efcode.txt"  host 3, a UTF-8 name, which sets general purpose flag 0x0800
zipinfo and 7z list the DOS attributes of the MS-DOS and NTFS members only.
"""
import os, zipfile

STAMP = (2024, 5, 16, 23, 8, 26)
MEMBERS = [
    ("READONLY.TXT", 0, 0x21),
    ("HIDDEN.SYS", 0, 0x06),
    ("DIR/", 0, 0x10),
    ("ntfs.txt", 11, 0x20),
    ("pkware.txt", 10, 0x01),
    ("unix.txt", 3, (0o100644 << 16) | 0x01),
    ("\u00fcn\u00efcode.txt", 3, 0o100644 << 16),
]


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    with zipfile.ZipFile(os.path.join(here, "attributes.zip"), "w", zipfile.ZIP_STORED) as archive:
        for name, host, attributes in MEMBERS:
            info = zipfile.ZipInfo(name, STAMP)
            info.create_system = host
            info.external_attr = attributes
            archive.writestr(info, b"" if name.endswith("/") else name.encode())


if __name__ == "__main__":
    main()
