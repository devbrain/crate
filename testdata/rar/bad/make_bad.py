#!/usr/bin/env python3
"""Regenerate the malformed RAR headers in this directory: python3 -I make_bad.py

These fixtures exercise header and record bounds. A truncated payload yields TruncatedArchive.
Crate rejects incomplete member fields with InvalidHeader. If a service header has incomplete
fields but its data fits, the next member remains readable. An oversized record ends the extra walk.

The first seven make an unchecked header walker loop, throw or read past the input:

  wrap_v5_main.rar   RAR5 archive header whose data size wraps the position back to the
                     end of the signature
  loop_v5_extra.rar  RAR5 file header whose extra record size (2^64 - 10) wraps back to
                     the start of the record
  huge_redir.rar     RAR5 redirection record whose target length is 2^64 - 1
  huge_cmt.rar       compressed RAR5 comment that declares 1 TiB unpacked in 4 bytes
  wrap_cmt_end.rar   compressed RAR5 comment whose data size wraps its end to offset 4
  wrap_v4_file.rar   RAR4 file header whose 64-bit packed size wraps back to the
                     signature end
  v4_salt_eof.rar    RAR4 file header with a salt; the input ends inside the salt

The others start with a complete stored member, ok.txt, followed by one bad header.
Where the walk can go on past the bad header, a second member, ok2.txt, follows it:

  v4_newsub_wrap.rar        RAR4 service (NEWSUB) header whose packed size wraps back
                            to its own start
  v4_header_past_end.rar    RAR4 file header that ends past the input; its name fits
  v4_name_past_header.rar   RAR4 file name longer than its header, with 6 bytes of data
  v4_block_past_end.rar     RAR4 recovery block whose data ends past the input
  v4_short_block.rar        RAR4 block whose header size is below 7, which ends the walk
  v5_file_data_wrap.rar     RAR5 file whose data size wraps back to its own header
  v5_service_data_wrap.rar  RAR5 Quick Open record whose data size wraps likewise
  v5_unknown_data_wrap.rar  RAR5 header of unknown type 6 whose data size wraps likewise
  v5_crypt_data_wrap.rar    RAR5 encryption header whose data size wraps likewise
  v5_name_past_header.rar   RAR5 file name longer than its header
  v5_fields_past_header.rar RAR5 file header that ends before its CRC field
  v5_extra_past_header.rar  RAR5 extra area larger than the rest of its header
  v5_crypt_record_short.rar RAR5 encryption record that ends inside the salt
  v5_redir_past_record.rar  RAR5 redirection target longer than its record
  v4_salt_short.rar         RAR4 file header with the salt flag that ends before the salt
  v4_long_short.rar         RAR4 long block whose header ends before its data size
  v5_split_data_past_end.rar RAR5 file continued in a next volume, with data past the input
  v5_extra_gap.rar          RAR5 encryption record at the end of its header, 2 bytes after
                            the name: b is encrypted
  v5_extra_zero_record.rar  RAR5 empty extra record before an encryption record: the area
                            ends there, so b is not encrypted
  v5_extra_type_past_record.rar RAR5 extra record whose type runs past it, before an
                            encryption record: the area ends there too

Split parts join the oldest member of their name still waiting for one:

  v5_split_queue.rar        six RAR5 headers named a: two start waiting members, the next
                            three continue them (6 + 3, then 9 + 2 + 4), the last starts
                            anew (5)

Comments:

  v5_cmt_twice.rar          two stored RAR5 comments, "first" and "second", before ok.txt
  v5_cmt_past_header.rar    RAR5 comment header whose name runs past it, before ok.txt
"""
import os
import struct
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
M64 = (1 << 64) - 1
SIG4 = b'Rar!\x1a\x07\x00'
SIG5 = b'Rar!\x1a\x07\x01\x00'
OK_DATA = b'hello\n'


def vint(value, minlen=1):
    out = bytearray()
    while True:
        byte = value & 0x7f
        value >>= 7
        if value or len(out) + 1 < minlen:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


# RAR5: CRC-32 of the size field and the header, the size, then the header.
def v5_header(body):
    size = vint(len(body))
    return struct.pack('<I', zlib.crc32(size + body)) + size + body


def v5_main():
    return v5_header(vint(1) + vint(0) + vint(0))


def v5_file_fields(name, unpacked, crc=None, method=0):
    flags = 0x4 if crc is not None else 0
    fields = vint(flags) + vint(unpacked) + vint(0)
    if crc is not None:
        fields += struct.pack('<I', crc)
    return fields + vint(method << 7) + vint(0) + vint(len(name)) + name


def v5_ok(name=b'ok.txt'):
    body = vint(2) + vint(2) + vint(len(OK_DATA)) + v5_file_fields(name, len(OK_DATA), zlib.crc32(OK_DATA))
    return v5_header(body) + OK_DATA


# A RAR5 header of the given type with a data size that moves the position to target.
def v5_wrap(prefix, type_, fields, target):
    def build(size):
        return v5_header(vint(type_) + vint(2) + vint(size, 10) + fields)
    header_end = len(prefix) + len(build(0))
    return build((target - header_end) & M64)


# RAR4: low 16 bits of the CRC-32 of the header after the CRC field.
def v4_block(type_, flags, body, size=None):
    head = struct.pack('<BHH', type_, flags, size if size is not None else 7 + len(body)) + body
    return struct.pack('<H', zlib.crc32(head) & 0xffff) + head


def v4_main():
    return v4_block(0x73, 0, struct.pack('<HI', 0, 0))


def v4_file_body(name, packed, unpacked, crc=0, flags=0, high=None, name_size=None):
    body = struct.pack('<IIBIIBBHI', packed, unpacked, 0, crc, 0, 29, 0x30,
                       len(name) if name_size is None else name_size, 0)
    if high is not None:
        body += struct.pack('<II', high, 0)
    return body + name


def v4_ok(name=b'ok.txt'):
    return v4_block(0x74, 0x8000, v4_file_body(name, len(OK_DATA), len(OK_DATA), zlib.crc32(OK_DATA))) + OK_DATA


def v4_end():
    return v4_block(0x7b, 0x4000, b'')


def wrap_v5_main():
    return SIG5 + v5_wrap(SIG5, 1, vint(0), 8)


def loop_v5_extra():
    record = vint((M64 + 1 - 10) & M64, 10) + vint(0x7f)
    body = vint(2) + vint(1) + vint(len(record)) + v5_file_fields(b'a', 1) + record
    return SIG5 + v5_header(body)


def redir_record(target_len, target=b''):
    body = vint(5) + vint(1) + vint(0) + target_len + target
    return vint(len(body)) + body


def huge_redir():
    record = redir_record(vint(M64, 10))
    body = vint(2) + vint(1) + vint(len(record)) + v5_file_fields(b'a', 1) + record
    return SIG5 + v5_header(body)


def huge_cmt():
    data = b'x' * 4
    body = vint(3) + vint(2) + vint(len(data)) + v5_file_fields(b'CMT', 1 << 40, method=1)
    return SIG5 + v5_header(body) + data


def wrap_cmt_end():
    return SIG5 + v5_wrap(SIG5, 3, v5_file_fields(b'CMT', 64, method=1), 4)


def wrap_v4_file():
    def build(packed):
        body = v4_file_body(b'a', packed & 0xffffffff, 1, high=packed >> 32)
        return v4_block(0x74, 0x8000 | 0x0100, body)
    packed = (7 - (len(SIG4) + len(build(0)))) & M64
    return SIG4 + build(packed) + b'\0' * 16


# This malformed file header omits the packed size field and ends before the declared salt.
def v4_salt_eof():
    body = struct.pack('<IBIIBBHI', 1, 0, 0, 0, 29, 0x30, 1, 0) + b'a'
    return SIG4 + v4_block(0x74, 0x0400, body, size=7 + 25 + 1 + 8) + b'\0' * 3


def v4_prefix():
    return SIG4 + v4_main() + v4_ok()


def v4_newsub_wrap():
    prefix = v4_prefix()
    def build(packed):
        body = v4_file_body(b'RR', packed & 0xffffffff, 0, high=packed >> 32)
        return v4_block(0x7a, 0x8000 | 0x0100, body)
    return prefix + build((-len(build(0))) & M64) + v4_end()


def v4_header_past_end():
    body = v4_file_body(b'b', 0, 0) + b'\0' * 8
    return v4_prefix() + v4_block(0x74, 0x8000, body, size=7 + len(body) + 64)


def v4_name_past_header():
    body = v4_file_body(b'b', 6, 0, name_size=40)
    return v4_prefix() + v4_block(0x74, 0x8000, body) + b'zzzzzz' + v4_ok(b'ok2.txt') + v4_end() + b'\0' * 40


def v4_block_past_end():
    return v4_prefix() + v4_block(0x78, 0x8000, struct.pack('<I', 0xfffffff0) + b'\0' * 7)


def v4_short_block():
    return v4_prefix() + struct.pack('<HBHH', 0, 0x7a, 0, 5) + v4_end()


def v5_prefix():
    return SIG5 + v5_main() + v5_ok()


def v5_end():
    return v5_header(vint(5) + vint(0) + vint(0))


def v5_file_data_wrap():
    prefix = v5_prefix()
    return prefix + v5_wrap(prefix, 2, v5_file_fields(b'b', 0), len(prefix))


def v5_service_data_wrap():
    prefix = v5_prefix()
    return prefix + v5_wrap(prefix, 3, v5_file_fields(b'QO', 0), len(prefix))


def v5_unknown_data_wrap():
    prefix = v5_prefix()
    return prefix + v5_wrap(prefix, 6, b'', len(prefix))


def v5_crypt_data_wrap():
    prefix = v5_prefix()
    return prefix + v5_wrap(prefix, 4, vint(0) + vint(0) + bytes([15]) + b'\0' * 16, len(prefix))


def v5_name_past_header():
    fields = v5_file_fields(b'b', 0)
    fields = fields[:-2] + vint(40) + b'b'
    return v5_prefix() + v5_header(vint(2) + vint(0) + fields) + v5_ok(b'ok2.txt') + v5_end() + b'\0' * 40


def v5_fields_past_header():
    fields = vint(0x4) + vint(0) + vint(0x20)
    return v5_prefix() + v5_header(vint(2) + vint(0) + fields) + v5_ok(b'ok2.txt') + v5_end()


def v5_extra_past_header():
    record = redir_record(vint(1), b't')
    body = vint(2) + vint(1) + vint(len(record) + 32) + v5_file_fields(b'b', 0) + record
    return v5_prefix() + v5_header(body) + v5_ok(b'ok2.txt') + v5_end() + b'\0' * 32


def v5_crypt_record_short():
    body = vint(1) + vint(0) + vint(1) + bytes([15]) + b'\0' * 8
    record = vint(len(body)) + body
    header = vint(2) + vint(1) + vint(len(record)) + v5_file_fields(b'b', 0) + record
    return v5_prefix() + v5_header(header) + v5_ok(b'ok2.txt') + v5_end()


def v5_redir_past_record():
    record = redir_record(vint(8), b't')
    body = vint(2) + vint(1) + vint(len(record)) + v5_file_fields(b'b', 0) + record
    return v5_prefix() + v5_header(body) + v5_ok(b'ok2.txt') + v5_end() + b'target!!'


def v4_salt_short():
    bad = v4_block(0x74, 0x8000 | 0x0400, v4_file_body(b'b', 0, 0))
    return v4_prefix() + bad + v4_ok(b'ok2.txt') + v4_end()


def v4_long_short():
    return v4_prefix() + v4_block(0x7a, 0x8000, b'\0\0') + v4_ok(b'ok2.txt') + v4_end()


def v5_split_data_past_end():
    return v5_prefix() + v5_header(vint(2) + vint(2 | 0x10) + vint(1 << 62) + v5_file_fields(b'b', 0))


def crypt_record():
    body = vint(1) + vint(0) + vint(0) + bytes([15]) + b'\0' * 32
    return vint(len(body)) + body


def v5_with_extra(area, gap=b''):
    fields = v5_file_fields(b'b', 0) + gap
    return v5_prefix() + v5_header(vint(2) + vint(1) + vint(len(area)) + fields + area) + v5_ok(b'ok2.txt') + v5_end()


def v5_extra_gap():
    return v5_with_extra(crypt_record(), gap=b'\0\0')


def v5_extra_zero_record():
    return v5_with_extra(vint(0) + crypt_record())


def v5_extra_type_past_record():
    return v5_with_extra(vint(1) + bytes([0x81]) + crypt_record())


def v5_split_queue():
    def part(flags, data):
        return v5_header(vint(2) + vint(2 | flags) + vint(len(data)) + v5_file_fields(b'a', 0)) + data
    before, after = 0x08, 0x10
    return (SIG5 + v5_main() + part(after, b'1' * 6) + part(after, b'2' * 9) + part(before, b'3' * 3) +
            part(before | after, b'4' * 2) + part(before, b'5' * 4) + part(before, b'6' * 5) + v5_end())


def v5_stored_cmt(text):
    return v5_header(vint(3) + vint(2) + vint(len(text)) + v5_file_fields(b'CMT', len(text))) + text


def v5_cmt_twice():
    return SIG5 + v5_main() + v5_stored_cmt(b'first') + v5_stored_cmt(b'second') + v5_ok() + v5_end()


def v5_cmt_past_header():
    fields = v5_file_fields(b'CMT', 4)
    fields = fields[:-4] + vint(40) + b'CMT'
    return SIG5 + v5_main() + v5_header(vint(3) + vint(2) + vint(4) + fields) + b'zzzz' + v5_ok() + v5_end()


ARCHIVES = [wrap_v5_main, loop_v5_extra, huge_redir, huge_cmt, wrap_cmt_end, wrap_v4_file, v4_salt_eof,
            v4_newsub_wrap, v4_header_past_end, v4_name_past_header, v4_block_past_end, v4_short_block,
            v5_file_data_wrap, v5_service_data_wrap, v5_unknown_data_wrap, v5_crypt_data_wrap,
            v5_name_past_header, v5_fields_past_header, v5_extra_past_header, v5_crypt_record_short,
            v5_redir_past_record, v4_salt_short, v4_long_short, v5_split_data_past_end, v5_cmt_twice,
            v5_cmt_past_header, v5_extra_gap, v5_extra_zero_record, v5_extra_type_past_record,
            v5_split_queue]

if __name__ == '__main__':
    for make in ARCHIVES:
        with open(os.path.join(HERE, make.__name__ + '.rar'), 'wb') as f:
            f.write(make())
