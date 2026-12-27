#!/usr/bin/env python3
"""Regenerate times.tar in this directory: python3 -I make_times.py

A pax tar (Python's tarfile, PAX_FORMAT) whose members hold their own names and carry
modification times at and past the ends of the DOS range; the ones outside ustar's octal
field go in pax "mtime" records:
  y1979.txt  315532799            1979-12-31 23:59:59 UTC
  y2107.txt  4354819199           2107-12-31 23:59:59 UTC, the last DOS second
  y2200.txt  7258118400           2200-01-01 00:00:00 UTC
  huge.txt   100000000000000000   past what localtime can convert
(A pax mtime of -100000000000000000 makes libarchive return ARCHIVE_WARN, which ends the
listing in Crate's libarchive reader, so no member goes that far back.)
"""
import io, os, tarfile

MEMBERS = [("y1979.txt", 315532799), ("y2107.txt", 4354819199), ("y2200.txt", 7258118400),
           ("huge.txt", 10**17)]


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    with tarfile.open(os.path.join(here, "times.tar"), "w", format=tarfile.PAX_FORMAT) as archive:
        for name, mtime in MEMBERS:
            info = tarfile.TarInfo(name)
            data = name.encode()
            info.size = len(data)
            info.mtime = mtime
            archive.addfile(info, io.BytesIO(data))


if __name__ == "__main__":
    main()
