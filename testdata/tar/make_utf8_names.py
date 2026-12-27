#!/usr/bin/env python3
"""Regenerate utf8-names-pax.tar in this directory: python3 -I make_utf8_names.py

A POSIX pax tar archive holding a.txt, \u00fc.txt and b.txt, each the name's first letter and
a newline. The middle name is in a pax extended header's path record, which is UTF-8 and
which a reader in a locale without that character cannot convert.
"""
import io
import os
import tarfile

here = os.path.dirname(os.path.abspath(__file__))
with tarfile.open(os.path.join(here, "utf8-names-pax.tar"), "w", format=tarfile.PAX_FORMAT) as t:
    for name in ("a.txt", "\u00fc.txt", "b.txt"):
        data = name[0].encode() + b"\n"
        info = tarfile.TarInfo(name)
        info.size = len(data)
        info.mtime = 1577836800
        info.mode = 0o644
        t.addfile(info, io.BytesIO(data))
