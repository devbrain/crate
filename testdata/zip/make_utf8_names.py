#!/usr/bin/env python3
"""Regenerate utf8-names.zip in this directory: python3 -I make_utf8_names.py

A stored ZIP archive holding a.txt, \u00fc.txt and b.txt, each the name's first letter and a
newline. The middle name is UTF-8 with general purpose flag bit 11 set, which a reader in a
locale without that character cannot convert.
"""
import os
import zipfile

here = os.path.dirname(os.path.abspath(__file__))
with zipfile.ZipFile(os.path.join(here, "utf8-names.zip"), "w", zipfile.ZIP_STORED) as z:
    for name in ("a.txt", "\u00fc.txt", "b.txt"):
        info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        z.writestr(info, name[0].encode() + b"\n")
