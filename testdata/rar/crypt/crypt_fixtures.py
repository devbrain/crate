#!/usr/bin/env python3
"""Write Crate's encrypted RAR test archives (testdata/rar/crypt).

Usage: python3 -I crypt_fixtures.py [output directory]

The output directory defaults to the directory of this script. Everything is deterministic:
salts and IVs are fixed byte patterns, the times are fixed and the padding bytes are zero, so a
rerun writes the same bytes.

Archives written from scratch (stored members only):

  rar3_crypt.rar         RAR 3.x: plain.txt (not encrypted), pad01.bin and pad00.bin (32
                         bytes, last byte 0x01 and 0x00: no padding block), nosalt.txt (no
                         salt), tail.txt (17 bytes: one byte in the last cipher block);
                         password "password"
  rar3_long.rar          long.txt with a 39-character password, which reaches the SHA-1
                         variant of the RAR 3.x key derivation
  rar3_200.rar           long.txt with a 200-character password, of which only the first 127
                         characters count
  rar3_pair_cut.rar      pair.txt with the password 126 "p", U+1F600, "tail": the 127-unit cut
                         falls between the two halves of the surrogate pair
  rar3_old_crypt.rar     old.txt: an encrypted member that claims unpack version 20 (RAR 2.0
                         encryption); its data is AES under "password" without a salt
  rar3_headers_flagged.rar
                         main header flag "headers encrypted", followed by plain headers
  rar3_split.rar/.r00/.r01, rar3_split_crypt.rar/.r00/.r01
                         split.bin (1999 bytes) stored in three volumes, plain and encrypted
  rar5_crypt.rar         RAR5: plain.txt, pad01.bin (check value and tweaked CRC),
                         nocheck.txt (tweaked CRC only), nomac.txt (check value, plain CRC),
                         badsum.txt (check value with a damaged checksum)
  rar5_bad_crypt.rar     v1.txt (encryption version 1) and kdf25.txt (KDF count 25); both are
                         encrypted with the values of count 15
  rar5_headers_flagged.rar, rar5_headers_late.rar
                         an archive encryption header followed by plain headers (first in the
                         archive, and after plain.txt)
  rar5_nocrc.rar         a member stored without a CRC

Archives written by changing rar-written sets that must already be in the output directory
(or beside this script); the originals are only read:

  rar7_split_nocheck.part1-4.rar             from rar7_split.part1-4.rar
  rar7_split_first_crypt_nocheck.part1-5.rar from rar7_split_first_crypt.part1-5.rar
      the checksum of every password check value is broken (first byte inverted), so that a
      reader must ignore the check value (rar-crypto.md section 3.4)
  rar7_plain_split_nocrc.part1-3.rar         from rar7_plain_split.part1-3.rar
      the last part's file header loses its CRC field

Section numbers refer to the specification set: rar-archive.md, rar-crypto.md, common.md.
"""

import sys

# ../v29/v29_fixtures.py imports this script: keep Python from writing __pycache__ here.
sys.dont_write_bytecode = True

import hashlib  # noqa: E402
import hmac  # noqa: E402
import os  # noqa: E402
import struct  # noqa: E402
import zlib  # noqa: E402

PASSWORD = 'password'
LONG_PASSWORD = 'correct horse battery staple, 39 chars!'
PASSWORD_200 = ''.join(chr(97 + i % 26) for i in range(200))   # abc...z, repeated
PAIR_PASSWORD = 'p' * 126 + chr(0x1F600) + 'tail'

# 2025-01-01 00:00:00 as a DOS date and time (date in the high 16 bits).
DOS_TIME_2025 = ((2025 - 1980) << 25) | (1 << 21) | (1 << 16)
WINDOWS_ARCHIVE_ATTR = 0x20


def fixed_bytes(k, n):
    """A fixed salt or IV: n bytes counting up in steps of 11 from 37 * k (mod 256).

    Each salt and IV of these archives uses its own k, so no two members share key material
    by accident, and the bytes stay recognisable in a hex dump."""
    return bytes((37 * k + 11 * i) & 0xFF for i in range(n))


# ---------------------------------------------------------------------------------------------
# AES (FIPS 197). Decryption is used only by ../v29/v29_fixtures.py, which decrypts a
# WinRAR archive (rar4_solid.rar).

def _xtime(a):
    a <<= 1
    return a ^ 0x11B if a & 0x100 else a


def _gf_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _make_sbox():
    # The S-box is the multiplicative inverse in GF(2^8) followed by the affine map of
    # FIPS 197 section 5.1.1; computing it avoids a table that could carry a typing error.
    inverse = [0] * 256
    for x in range(1, 256):
        for y in range(1, 256):
            if _gf_mul(x, y) == 1:
                inverse[x] = y
                break
    sbox = []
    for x in range(256):
        b = inverse[x]
        s = b
        for _ in range(4):
            b = ((b << 1) | (b >> 7)) & 0xFF
            s ^= b
        sbox.append(s ^ 0x63)
    return sbox


AES_SBOX = _make_sbox()
# MixColumns as table lookups: multiplication by 2 and by 3.
_MUL2 = [_gf_mul(x, 2) for x in range(256)]
_MUL3 = [_gf_mul(x, 3) for x in range(256)]
AES_INV_SBOX = [AES_SBOX.index(x) for x in range(256)]
# InvMixColumns multiplies by 9, 11, 13 and 14.
_MUL9, _MUL11, _MUL13, _MUL14 = ([_gf_mul(x, m) for x in range(256)] for m in (9, 11, 13, 14))


def aes_round_keys(key):
    """Key expansion (FIPS 197 section 5.2) for 16- and 32-byte keys: one 16-byte list per
    round, bytes in column order like the state."""
    nk = len(key) // 4
    rounds = nk + 6
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (rounds + 1)):
        t = list(words[i - 1])
        if i % nk == 0:
            t = [AES_SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon) & 0xFF
        elif nk > 6 and i % nk == 4:
            t = [AES_SBOX[b] for b in t]
        words.append([a ^ b for a, b in zip(words[i - nk], t)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(rounds + 1)]


def aes_encrypt_block(round_keys, block):
    """One block, FIPS 197 section 5.1. The state is kept as 16 bytes in column order."""
    s = [a ^ b for a, b in zip(block, round_keys[0])]
    last = len(round_keys) - 1
    for r in range(1, last + 1):
        s = [AES_SBOX[b] for b in s]
        # ShiftRows: row i of column c comes from column c + i.
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]
        if r != last:
            mixed = []
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c:c + 4]
                mixed += [_MUL2[a0] ^ _MUL3[a1] ^ a2 ^ a3,
                          a0 ^ _MUL2[a1] ^ _MUL3[a2] ^ a3,
                          a0 ^ a1 ^ _MUL2[a2] ^ _MUL3[a3],
                          _MUL3[a0] ^ a1 ^ a2 ^ _MUL2[a3]]
            s = mixed
        s = [a ^ b for a, b in zip(s, round_keys[r])]
    return bytes(s)


def aes_cbc_encrypt(key, iv, data):
    """CBC over whole blocks; the caller pads (RAR pads with arbitrary bytes, here zeros)."""
    assert len(data) % 16 == 0
    keys = aes_round_keys(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        prev = aes_encrypt_block(keys, bytes(a ^ b for a, b in zip(data[i:i + 16], prev)))
        out += prev
    return bytes(out)


def aes_decrypt_block(round_keys, block):
    """The inverse cipher, FIPS 197 section 5.3: the rounds of aes_encrypt_block undone in
    reverse order."""
    last = len(round_keys) - 1
    s = [a ^ b for a, b in zip(block, round_keys[last])]
    for r in range(last - 1, -1, -1):
        # InvShiftRows: row i of column c comes from column c - i.
        s = [s[(i - 4 * (i % 4)) % 16] for i in range(16)]
        s = [AES_INV_SBOX[b] for b in s]
        s = [a ^ b for a, b in zip(s, round_keys[r])]
        if r:
            mixed = []
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c:c + 4]
                mixed += [_MUL14[a0] ^ _MUL11[a1] ^ _MUL13[a2] ^ _MUL9[a3],
                          _MUL9[a0] ^ _MUL14[a1] ^ _MUL11[a2] ^ _MUL13[a3],
                          _MUL13[a0] ^ _MUL9[a1] ^ _MUL14[a2] ^ _MUL11[a3],
                          _MUL11[a0] ^ _MUL13[a1] ^ _MUL9[a2] ^ _MUL14[a3]]
            s = mixed
    return bytes(s)


def aes_cbc_decrypt(key, iv, data):
    assert len(data) % 16 == 0
    keys = aes_round_keys(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(aes_decrypt_block(keys, block), prev))
        prev = block
    return bytes(out)


def pad16(data):
    """Zero padding to a multiple of 16 (rar-crypto.md 2.5 and 3.5: the bytes are arbitrary)."""
    return data + bytes(-len(data) % 16)


# ---------------------------------------------------------------------------------------------
# RAR 3.x key derivation (rar-crypto.md section 2).

def _schedule_words_64_to_79(block):
    """Words 64-79 of the SHA-1 message schedule of a 64-byte block, as 64 little-endian bytes
    (rar-crypto.md 2.3). For t >= 32 the schedule also satisfies
    w[t] = rol2(w[t-6] ^ w[t-16] ^ w[t-28] ^ w[t-32]), which needs fewer steps."""
    w = list(struct.unpack('>16I', block))
    append = w.append
    for t in range(16, 32):
        x = w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]
        append(((x << 1) | (x >> 31)) & 0xFFFFFFFF)
    for t in range(32, 80):
        x = w[t - 6] ^ w[t - 16] ^ w[t - 28] ^ w[t - 32]
        append(((x << 2) | (x >> 30)) & 0xFFFFFFFF)
    return struct.pack('<16I', *w[64:80])


def rar3_password_bytes(password):
    """UTF-16LE code units cut to the first 127 (rar-crypto.md 2.1). A character above U+FFFF
    is a surrogate pair, and the cut may keep only its first half (the WinRAR convention)."""
    return password.encode('utf-16-le')[:254]


def rar3_key_iv(password, salt):
    """AES-128 key and IV for a RAR 3.x member or header (rar-crypto.md 2.3 and 2.4).

    hashlib does the SHA-1 itself. The variant only changes the buffer after a block of it has
    been hashed normally, so after each round the blocks that lay wholly inside the buffer are
    replaced by their schedule words, ready for the next round."""
    buf = bytearray(rar3_password_bytes(password) + (salt or b''))
    size = len(buf)
    sha = hashlib.sha1()
    fed = 0
    iv = bytearray(16)
    for r in range(0x40000):
        sha.update(buf)
        # The first 64 - j bytes of the buffer complete the block that was already open
        # (j bytes fed before it, modulo 64); every full block after them is replaced.
        offset = 64 - fed % 64
        while offset + 64 <= size:
            buf[offset:offset + 64] = _schedule_words_64_to_79(bytes(buf[offset:offset + 64]))
            offset += 64
        sha.update(bytes((r & 0xFF, (r >> 8) & 0xFF, (r >> 16) & 0xFF)))
        fed += size + 3
        if r % 0x4000 == 0:
            iv[r // 0x4000] = sha.copy().digest()[19]
    digest = sha.digest()
    key = b''.join(digest[i:i + 4][::-1] for i in range(0, 16, 4))
    return key, bytes(iv)


_rar3_cache = {}


def rar3_encrypt(password, salt, data):
    """Encrypt a stored member's data (rar-crypto.md 2.5). Keys are cached: some archives use
    the same password and salt (or no salt) twice, and each derivation runs 262144 rounds."""
    if (password, salt) not in _rar3_cache:
        _rar3_cache[(password, salt)] = rar3_key_iv(password, salt)
    key, iv = _rar3_cache[(password, salt)]
    return aes_cbc_encrypt(key, iv, pad16(data))


# ---------------------------------------------------------------------------------------------
# RAR5 derived values (rar-crypto.md section 3).

def rar5_keys(password, salt, kdf_count):
    """Key, hash key, check value and its checksum (rar-crypto.md 3.2-3.4)."""
    secret = password.encode('utf-8')
    rounds = 1 << kdf_count
    key = hashlib.pbkdf2_hmac('sha256', secret, salt, rounds)
    hash_key = hashlib.pbkdf2_hmac('sha256', secret, salt, rounds + 16)
    source = hashlib.pbkdf2_hmac('sha256', secret, salt, rounds + 32)
    check = bytes(source[i] ^ source[i + 8] ^ source[i + 16] ^ source[i + 24] for i in range(8))
    return key, hash_key, check, hashlib.sha256(check).digest()[:4]


def rar5_tweak_crc(hash_key, crc):
    """The stored CRC of a member whose record asks for tweaked checksums (rar-crypto.md 3.6)."""
    mac = hmac.new(hash_key, crc.to_bytes(4, 'little'), hashlib.sha256).digest()
    value = 0
    for i, b in enumerate(mac):
        value ^= b << (8 * (i % 4))
    return value


# ---------------------------------------------------------------------------------------------
# RAR 1.5-4.x blocks (rar-archive.md section 4).

RAR4_SIGNATURE = b'Rar!\x1a\x07\x00'
RAR4_MAIN = 0x73
RAR4_FILE = 0x74
RAR4_END = 0x7B

# Main header flags.
MAIN_IS_VOLUME = 0x0001
MAIN_HEADERS_ENCRYPTED = 0x0080
MAIN_FIRST_VOLUME = 0x0100
# File header flags.
FILE_CONTINUED = 0x0001        # the member started in the previous volume
FILE_CONTINUES = 0x0002        # the member goes on in the next volume
FILE_ENCRYPTED = 0x0004
FILE_HAS_SALT = 0x0400
BLOCK_HAS_DATA = 0x8000        # a 4-byte data size follows the header size
# End-of-archive flags.
END_NEXT_VOLUME = 0x0001
END_USUAL = 0x4000             # set on every end-of-archive block of these archives

HOST_WINDOWS = 2
METHOD_STORED = 0x30


def rar4_block(block_type, flags, body):
    """A block: checksum, type, flags, size, then the body. The checksum is the low 16 bits of
    the CRC32 of everything after it (rar-archive.md section 4, common.md)."""
    rest = struct.pack('<BHH', block_type, flags, 7 + len(body)) + body
    return struct.pack('<H', zlib.crc32(rest) & 0xFFFF) + rest


def rar4_main_header(flags=0):
    return rar4_block(RAR4_MAIN, flags, bytes(6))


def rar4_end(flags=END_USUAL):
    return rar4_block(RAR4_END, flags, b'')


def rar4_stored_member(name, unpacked, stored, crc, flags=0, salt=None, version=29):
    """File header and data of a stored member. stored is the data as written (encrypted and
    padded, or plain); crc is the value for the CRC field (rar-archive.md section 3 for parts
    of split members)."""
    flags |= BLOCK_HAS_DATA
    if salt is not None:
        flags |= FILE_HAS_SALT
    body = struct.pack('<IIBIIBBHI', len(stored), unpacked, HOST_WINDOWS, crc, DOS_TIME_2025,
                       version, METHOD_STORED, len(name), WINDOWS_ARCHIVE_ATTR)
    body += name.encode('ascii') + (salt or b'')
    # The data size field is the first field of the body, so the block helper sees it as body.
    return rar4_block(RAR4_FILE, flags, body) + stored


def rar4_member(name, data, password=None, salt=None, version=29):
    """A whole member in one volume, plain or encrypted (rar-crypto.md 2.5)."""
    crc = zlib.crc32(data)
    if password is None:
        return rar4_stored_member(name, len(data), data, crc, version=version)
    return rar4_stored_member(name, len(data), rar3_encrypt(password, salt, data), crc,
                              FILE_ENCRYPTED, salt, version)


def rar4_archive(*members, main_flags=0):
    return RAR4_SIGNATURE + rar4_main_header(main_flags) + b''.join(members) + rar4_end()


def rar4_volumes(name, data, part_sizes, password=None, salt=None):
    """A member split over volumes named .rar, .r00, .r01 ... (rar-archive.md 6.2).

    An encrypted member is one CBC stream over all parts (rar-crypto.md 2.5); the parts are cut
    from the stored stream, so they need not be multiples of 16. Each earlier part's CRC field
    holds the CRC32 of its own stored bytes, the last part's that of the whole member
    (rar-archive.md section 3)."""
    stored = data if password is None else rar3_encrypt(password, salt, data)
    assert sum(part_sizes) == len(stored)
    volumes = []
    pos = 0
    for i, size in enumerate(part_sizes):
        part = stored[pos:pos + size]
        pos += size
        last = i == len(part_sizes) - 1
        flags = (FILE_CONTINUED if i else 0) | (0 if last else FILE_CONTINUES)
        if password is not None:
            flags |= FILE_ENCRYPTED
        crc = zlib.crc32(data) if last else zlib.crc32(part)
        main_flags = MAIN_IS_VOLUME | (MAIN_FIRST_VOLUME if i == 0 else 0)
        volume = (RAR4_SIGNATURE + rar4_main_header(main_flags)
                  + rar4_stored_member(name, len(data), part, crc, flags, salt)
                  + rar4_end(END_USUAL | (0 if last else END_NEXT_VOLUME)))
        volumes.append(volume)
    return volumes


# ---------------------------------------------------------------------------------------------
# RAR5 headers (rar-archive.md section 7).

RAR5_SIGNATURE = b'Rar!\x1a\x07\x01\x00'
RAR5_MAIN = 1
RAR5_FILE = 2
RAR5_ARCHIVE_ENCRYPTION = 4
RAR5_END = 5
HEADER_HAS_EXTRA = 0x0001
HEADER_HAS_DATA = 0x0002
FILE_HAS_CRC = 0x0004
EXTRA_ENCRYPTION = 0x01
ENCRYPTION_HAS_CHECK = 0x0001
ENCRYPTION_TWEAKED = 0x0002
RAR5_KDF_COUNT = 15             # what rar 7.00 writes


def vint(value):
    """Variable-length integer: 7 bits per byte, least significant group first."""
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def rar5_header(header_type, fields, flags=0, extra=b'', data_size=None):
    """CRC32, size, then type, flags, optional extra-area size and data size, the fields and
    the extra area. The CRC covers everything after itself."""
    if extra:
        flags |= HEADER_HAS_EXTRA
    if data_size is not None:
        flags |= HEADER_HAS_DATA
    body = vint(header_type) + vint(flags)
    if extra:
        body += vint(len(extra))
    if data_size is not None:
        body += vint(data_size)
    body += fields + extra
    rest = vint(len(body)) + body
    return struct.pack('<I', zlib.crc32(rest)) + rest


def rar5_main_header():
    return rar5_header(RAR5_MAIN, vint(0))


def rar5_end():
    return rar5_header(RAR5_END, vint(0))


def rar5_encryption_record(version, flags, kdf_count, salt, iv, check=None, checksum=None):
    """File encryption record (rar-crypto.md 3.1), with its record size and type."""
    data = vint(EXTRA_ENCRYPTION) + vint(version) + vint(flags) + bytes([kdf_count]) + salt + iv
    if flags & ENCRYPTION_HAS_CHECK:
        data += check + checksum
    return vint(len(data)) + data


def rar5_stored_member(name, data, crc=True, encryption=None):
    """File header and data of a stored member. encryption, if given, is a dict with the
    record's fields; the data is then AES-256-CBC under the key of the given derivation
    values (rar-crypto.md 3.5) and the CRC tweaked when the record says so (3.6)."""
    stored = data
    extra = b''
    crc_value = zlib.crc32(data)
    if encryption is not None:
        e = encryption
        key, hash_key, check, checksum = rar5_keys(PASSWORD, e['salt'], e.get('derive_kdf', e['kdf']))
        if e['flags'] & ENCRYPTION_TWEAKED:
            crc_value = rar5_tweak_crc(hash_key, crc_value)
        if 'bad_checksum' in e:
            checksum = e['bad_checksum']
        extra = rar5_encryption_record(e.get('version', 0), e['flags'], e['kdf'], e['salt'],
                                       e['iv'], check, checksum)
        stored = aes_cbc_encrypt(key, e['iv'], pad16(data))
    fields = vint(FILE_HAS_CRC if crc else 0) + vint(len(data)) + vint(WINDOWS_ARCHIVE_ATTR)
    if crc:
        fields += struct.pack('<I', crc_value)
    # Compression information 0 (stored, algorithm 0), host OS 0 (Windows), then the name.
    fields += vint(0) + vint(0) + vint(len(name)) + name.encode('ascii')
    return rar5_header(RAR5_FILE, fields, extra=extra, data_size=len(stored)) + stored


def rar5_archive_encryption_header(salt):
    """Archive encryption header (rar-crypto.md 3.1) with a check value for "password". The
    archives that use it keep the following headers plain on purpose."""
    _, _, check, checksum = rar5_keys(PASSWORD, salt, RAR5_KDF_COUNT)
    fields = vint(0) + vint(ENCRYPTION_HAS_CHECK) + bytes([RAR5_KDF_COUNT]) + salt + check + checksum
    return rar5_header(RAR5_ARCHIVE_ENCRYPTION, fields)


def rar5_archive(*parts):
    return RAR5_SIGNATURE + b''.join(parts) + rar5_end()


def rar5_crypt_member(name, data, k, flags, **more):
    """An encrypted RAR5 member whose salt and IV are fixed_bytes(k) and fixed_bytes(k + 1)."""
    e = dict(flags=flags, kdf=RAR5_KDF_COUNT, salt=fixed_bytes(k, 16), iv=fixed_bytes(k + 1, 16))
    e.update(more)
    return rar5_stored_member(name, data, encryption=e)


# ---------------------------------------------------------------------------------------------
# Changes to rar-written RAR5 volume sets.

def _read_vint(data, pos):
    value = shift = 0
    while True:
        b = data[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return value, pos


def rar5_walk(data):
    """Yield (start, end, type, header flags, position after the flags, extra size, data size)
    for every header of a RAR5 volume, stopping after the end-of-archive header."""
    pos = len(RAR5_SIGNATURE)
    while pos < len(data):
        start = pos
        size, q = _read_vint(data, pos + 4)
        end = q + size
        header_type, q = _read_vint(data, q)
        flags, q = _read_vint(data, q)
        extra_size = data_size = 0
        if flags & HEADER_HAS_EXTRA:
            extra_size, q = _read_vint(data, q)
        if flags & HEADER_HAS_DATA:
            data_size, q = _read_vint(data, q)
        yield start, end, header_type, flags, q, extra_size, data_size
        pos = end + data_size
        if header_type == RAR5_END:
            return


def _with_crc(header):
    """Recompute the CRC32 of a header whose bytes after the CRC field changed."""
    return struct.pack('<I', zlib.crc32(header[4:])) + header[4:]


def break_check_value_checksums(volume):
    """Invert the first byte of the checksum of every file header's password check value, so
    that the checksum no longer matches and the check value counts as absent (rar-crypto.md
    3.4). The header CRCs are recomputed, so only the checksum is damaged."""
    out = bytearray(volume)
    for start, end, header_type, _, _, extra_size, _ in rar5_walk(volume):
        if header_type != RAR5_FILE or not extra_size:
            continue
        pos = end - extra_size
        while pos < end:
            record_size, q = _read_vint(volume, pos)
            record_end = q + record_size
            record_type, q = _read_vint(volume, q)
            if record_type == EXTRA_ENCRYPTION:
                _, q = _read_vint(volume, q)                 # version
                flags, q = _read_vint(volume, q)
                if flags & ENCRYPTION_HAS_CHECK:
                    checksum_at = q + 1 + 16 + 16 + 8        # count, salt, IV, check value
                    out[checksum_at] ^= 0xFF
            pos = record_end
        out[start:end] = _with_crc(bytes(out[start:end]))
    return bytes(out)


def drop_file_crc(volume):
    """Remove the CRC field from every file header of a volume (file flag 0x0004 cleared, header
    size 4 less, rar-archive.md section 7)."""
    out = bytearray()
    copied = 0
    for start, end, header_type, _, fields_at, _, _ in rar5_walk(volume):
        if header_type != RAR5_FILE:
            continue
        file_flags, p = _read_vint(volume, fields_at)
        if not file_flags & FILE_HAS_CRC:
            continue
        flags_end = p
        _, p = _read_vint(volume, p)                         # unpacked size
        _, p = _read_vint(volume, p)                         # attributes
        if file_flags & 0x0002:
            p += 4                                           # modification time
        # Everything from the header type to the end, with new file flags and without the CRC.
        body_start = _read_vint(volume, start + 4)[1]
        new_flags = vint(file_flags & ~FILE_HAS_CRC)
        assert len(new_flags) == flags_end - fields_at
        body = volume[body_start:fields_at] + new_flags + volume[flags_end:p] + volume[p + 4:end]
        rest = vint(len(body)) + body
        out += volume[copied:start] + struct.pack('<I', zlib.crc32(rest)) + rest
        copied = end
    out += volume[copied:]
    return bytes(out)


# ---------------------------------------------------------------------------------------------
# The archives.

def split_bin():
    """split.bin: 1999 bytes that step by 7, and by 8 at every 32nd byte, so that no two of its
    parts look alike."""
    return bytes((7 * i + i // 32) & 0xFF for i in range(1999))


def counting(n, last):
    return bytes(range(n - 1)) + bytes([last])


def build_rar3_archives():
    files = {}
    files['rar3_crypt.rar'] = rar4_archive(
        rar4_member('plain.txt', b'not encrypted\n'),
        rar4_member('pad01.bin', counting(32, 1), PASSWORD, fixed_bytes(1, 8)),
        rar4_member('pad00.bin', counting(32, 0), PASSWORD, fixed_bytes(2, 8)),
        rar4_member('nosalt.txt', b'encrypted without a salt\n', PASSWORD),
        rar4_member('tail.txt', b'sixteen bytes + 1', PASSWORD, fixed_bytes(3, 8)))
    files['rar3_long.rar'] = rar4_archive(
        rar4_member('long.txt', b'long password\n', LONG_PASSWORD, fixed_bytes(4, 8)))
    files['rar3_200.rar'] = rar4_archive(
        rar4_member('long.txt', b'200 characters\n', PASSWORD_200, fixed_bytes(18, 8)))
    files['rar3_pair_cut.rar'] = rar4_archive(
        rar4_member('pair.txt', b'cut inside a surrogate pair\n', PAIR_PASSWORD, fixed_bytes(20, 8)))
    # Unpack version 20 asks for the RAR 2.0 cipher, which Crate reports as an encryption error
    # (rar-crypto.md sections 1 and 4); the data itself is AES under "password" without a salt.
    files['rar3_old_crypt.rar'] = rar4_archive(
        rar4_member('old.txt', b'RAR 2.0 encryption\n', PASSWORD, version=20))
    files['rar3_headers_flagged.rar'] = rar4_archive(
        rar4_member('plain.txt', b'not encrypted\n'), main_flags=MAIN_HEADERS_ENCRYPTED)
    for base, sizes, password, salt in (('rar3_split', (700, 650, 649), None, None),
                                        ('rar3_split_crypt', (700, 650, 650), PASSWORD, fixed_bytes(19, 8))):
        for ext, volume in zip(('.rar', '.r00', '.r01'), rar4_volumes('split.bin', split_bin(), sizes, password, salt)):
            files[base + ext] = volume
    return files


def build_rar5_archives():
    files = {}
    tweaked_with_check = ENCRYPTION_HAS_CHECK | ENCRYPTION_TWEAKED
    files['rar5_crypt.rar'] = rar5_archive(
        rar5_main_header(),
        rar5_stored_member('plain.txt', b'not encrypted\n'),
        rar5_crypt_member('pad01.bin', counting(32, 1), 5, tweaked_with_check),
        rar5_crypt_member('nocheck.txt', b'no password check\n', 7, ENCRYPTION_TWEAKED),
        rar5_crypt_member('nomac.txt', b'plain CRC\n', 9, ENCRYPTION_HAS_CHECK),
        rar5_crypt_member('badsum.txt', b'check value ignored\n', 11, tweaked_with_check,
                          bad_checksum=bytes(4)))
    # Both members are encrypted with the values of KDF count 15; only the record says
    # otherwise, so that a reader must refuse them on the record alone.
    files['rar5_bad_crypt.rar'] = rar5_archive(
        rar5_main_header(),
        rar5_crypt_member('v1.txt', b'version 1\n', 13, tweaked_with_check, version=1),
        rar5_crypt_member('kdf25.txt', b'kdf count 25\n', 15, tweaked_with_check, kdf=25,
                          derive_kdf=RAR5_KDF_COUNT))
    flag = rar5_archive_encryption_header(fixed_bytes(17, 16))
    files['rar5_headers_flagged.rar'] = rar5_archive(
        flag, rar5_main_header(), rar5_stored_member('plain.txt', b'not encrypted\n'))
    files['rar5_headers_late.rar'] = rar5_archive(
        rar5_main_header(), rar5_stored_member('plain.txt', b'not encrypted\n'), flag,
        rar5_stored_member('hidden.txt', b'after the flag\n'))
    files['rar5_nocrc.rar'] = rar5_archive(
        rar5_main_header(), rar5_stored_member('nocrc.txt', b'stored without a CRC-32\n', crc=False))
    return files


def build_changed_rar7_sets(source_dirs):
    """The *_nocheck and *_nocrc sets, from the rar-written sets found in source_dirs."""
    def read(name):
        for d in source_dirs:
            path = os.path.join(d, name)
            if os.path.exists(path):
                with open(path, 'rb') as f:
                    return f.read()
        raise SystemExit('missing %s (a rar-written volume this script changes)' % name)

    files = {}
    for base, count in (('rar7_split', 4), ('rar7_split_first_crypt', 5)):
        for i in range(1, count + 1):
            files['%s_nocheck.part%d.rar' % (base, i)] = break_check_value_checksums(
                read('%s.part%d.rar' % (base, i)))
    for i in range(1, 4):
        volume = read('rar7_plain_split.part%d.rar' % i)
        files['rar7_plain_split_nocrc.part%d.rar' % i] = drop_file_crc(volume) if i == 3 else volume
    return files


# ---------------------------------------------------------------------------------------------
# Known-answer self-test (FIPS 197 appendix C, rar-crypto.md section 6).

def self_test():
    plain = bytes.fromhex('00112233445566778899aabbccddeeff')
    assert aes_encrypt_block(aes_round_keys(bytes(range(16))), plain).hex() == '69c4e0d86a7b0430d8cdb78070b4c55a'
    assert aes_encrypt_block(aes_round_keys(bytes(range(32))), plain).hex() == '8ea2b7ca516745bfeafc49904b496089'
    assert aes_decrypt_block(aes_round_keys(bytes(range(16))), bytes.fromhex('69c4e0d86a7b0430d8cdb78070b4c55a')) == plain
    salt = bytes(range(1, 9))
    abc39 = 'abcdefghijklmnopqrstuvwxyzabcdefghijklm'
    for password, s, key, iv in (
            ('password', salt, '413960312dec09cdfb250251fe1be37c', 'e32ca60bca0ab1c28908804ee237a3a8'),
            ('password', None, '9bde0a0b8000e732fe25f1ba7e77012c', '353b447f82c586792fc594e64c4e67f9'),
            ('a' * 28, salt, 'f8009887429ff1ceceee83ca9d6c1c00', '1af237b407626c97556878de3c0617fe'),
            ('a' * 28, None, '41aabc193059fd8a88fc58e97e2b913e', '7bbd04f7c9d04c3ce9e39ec535991f45'),
            ('a' * 29, salt, '2ebba12916b1f3bd54f4c64c7116f789', '98ef610a3629b7ea454f6e1d280cc5bb'),
            ('a' * 29, None, '3ba8fe4c52657e07a9cb7356bcab9a1a', 'e1dee3cde4a010a12e199048a46b628e'),
            (abc39, salt, '5fab72207b9e40be7d4ceb93beadc1d4', 'e05bb3785290e8b4cb2304ad1b8c8c11'),
            (abc39, None, 'e2866ccd06405540e9c08ce72e56069d', '96194fd1f11e7db6060ec9c365dd384a')):
        got = rar3_key_iv(password, s)
        assert (got[0].hex(), got[1].hex()) == (key, iv), (password, s)
    salt5 = bytes(range(16))
    for password, count, key, hash_key, check, checksum, tweaked in (
            ('password', 15, '345bf51b5fe7f1716cfac8af9de4f57d7ceba914be4ebc8a6afbfe88678a10e8',
             'c9399711eeb4f7ca765fe95e8dfdb3cd89deb389b62cd0bc0bdb338c21da853a', '04442c9e2f50b54b', '68c7ecc1', 0xc7fdaa1c),
            ('password', 0, 'e1b08f92be8174d9f442d95d89aa4ccdc311231a4d70d0b854d1548de8fabdfd',
             '2235a82d737d569fa9fdaa1be7f40f0d67a5c96f50bc304b6ff32f29e893b528', 'e687d44db814b12a', '2b8a3077', 0xd56e45ab),
            ('\u043f\u0430\u0440\u043e\u043b\u044c', 15, '8314470d078b63aba937e511b3f2e7cb11a8b30ab8b37913d35fed0200d6394a',
             'a5ee6a60d60252573fff8f879eb2eddbdd3d5603b3cd758e3c1bce1b92cd0d7e', '342d5237e58f3a5b', '8b8b75dd', 0x87ff8e55)):
        k, h, c, cs = rar5_keys(password, salt5, count)
        assert (k.hex(), h.hex(), c.hex(), cs.hex()) == (key, hash_key, check, checksum), password
        assert rar5_tweak_crc(h, 0x12345678) == tweaked


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out_dir = sys.argv[1] if len(sys.argv) > 1 else here
    self_test()
    files = {}
    files.update(build_rar3_archives())
    files.update(build_rar5_archives())
    files.update(build_changed_rar7_sets([out_dir, here]))
    for name in sorted(files):
        with open(os.path.join(out_dir, name), 'wb') as f:
            f.write(files[name])
    print('wrote %d archives to %s' % (len(files), out_dir))


if __name__ == '__main__':
    main()
