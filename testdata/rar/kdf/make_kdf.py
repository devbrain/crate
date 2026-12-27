"""Regenerate the crafted RAR 2.9 archives of this directory: python3 -I make_kdf.py

Each archive holds stored members encrypted with AES-128-CBC under keys derived as the RAR
encryption specification describes (rar-crypto.md section 2), so that unrar can confirm the
derivation for passwords that rar 7.00, which writes only RAR5, cannot produce in RAR 3.x
form. Salts and padding are fixed, so the output is deterministic.
"""
import hashlib
import os
import struct
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))

# --- AES-128 encryption (FIPS 197), CBC mode -------------------------------------------

def _xtime(a):
    a <<= 1
    return (a ^ 0x11B) if a & 0x100 else a

def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r

def _sbox():
    box = []
    for x in range(256):
        inv = 0 if x == 0 else next(y for y in range(1, 256) if _gmul(x, y) == 1)
        s = inv
        for shift in range(1, 5):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        box.append(s ^ 0x63)
    return box

SBOX = _sbox()

def _expand(key):
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        t = list(words[i - 1])
        if i % 4 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        words.append([a ^ b for a, b in zip(words[i - 4], t)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(11)]

def _encrypt_block(rounds, block):
    s = [a ^ b for a, b in zip(block, rounds[0])]
    for r in range(1, 11):
        s = [SBOX[b] for b in s]
        # The state is column-major: byte 4 * c + row.
        s = [s[4 * ((c + row) % 4) + row] for c in range(4) for row in range(4)]
        if r != 10:
            mixed = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                mixed += [_gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3],
                          a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3],
                          a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3),
                          _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2)]
            s = mixed
        s = [a ^ b for a, b in zip(s, rounds[r])]
    return bytes(s)

def aes128_cbc_encrypt(key, iv, data):
    assert len(data) % 16 == 0
    rounds = _expand(key)
    out, prev = b'', iv
    for i in range(0, len(data), 16):
        prev = _encrypt_block(rounds, bytes(a ^ b for a, b in zip(data[i:i + 16], prev)))
        out += prev
    return out

assert _encrypt_block(_expand(bytes(range(16))), bytes.fromhex('00112233445566778899aabbccddeeff')).hex() == \
    '69c4e0d86a7b0430d8cdb78070b4c55a'  # FIPS 197 appendix C.1

# --- RAR 3.x key derivation (rar-crypto.md 2.1-2.4) -------------------------------------

def units_surrogates(password):
    """16-bit little-endian units, surrogate pairs above U+FFFF, cut after 127 units."""
    return password.encode('utf-16-le')[:254]

def units_low16(password):
    """One unit per character, the low 16 bits of its code point (RAR and unrar for Unix)."""
    return b''.join(struct.pack('<H', ord(c) & 0xFFFF) for c in password[:127])

def _rol(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

def _schedule_tail(block):
    w = list(struct.unpack('>16I', block))
    for t in range(16, 80):
        w.append(_rol(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1))
    return struct.pack('<16I', *w[64:])

def rar3_keys(units, salt, variant=True):
    """Key and IV of section 2.3/2.4. The running hash is plain SHA-1 of the bytes fed; the
    variant only rewrites the buffer for the next round, from each whole block's schedule."""
    buf = bytearray(units + (salt or b''))
    sha = hashlib.sha1()
    fed = 0
    iv = bytearray(16)
    for r in range(0x40000):
        j = fed % 64
        head = min(len(buf), 64 - j)
        sha.update(bytes(buf[:head]))
        at = head
        while variant and len(buf) - at >= 64:
            block = bytes(buf[at:at + 64])
            sha.update(block)
            buf[at:at + 64] = _schedule_tail(block)
            at += 64
        sha.update(bytes(buf[at:]))
        sha.update(bytes([r & 0xFF, (r >> 8) & 0xFF, (r >> 16) & 0xFF]))
        fed += len(buf) + 3
        if r % 0x4000 == 0:
            iv[r // 0x4000] = sha.copy().digest()[19]
    d = sha.digest()
    key = b''.join(d[i:i + 4][::-1] for i in range(0, 16, 4))
    return key, bytes(iv)

# --- RAR 2.9 archive layout -----------------------------------------------------------

def block(kind, flags, body):
    """A RAR 1.5-4.x block: CRC16, type, flags, size, then the body."""
    size = 7 + len(body)
    head = struct.pack('<BHH', kind, flags, size) + body
    return struct.pack('<H', zlib.crc32(head) & 0xFFFF) + head

MARKER = b'Rar!\x1a\x07\x00'
MAIN = block(0x73, 0x0000, b'\x00' * 6)
END = block(0x7B, 0x4000, b'')
DOS_TIME = (45 << 25) | (1 << 21) | (1 << 16)  # 2025-01-01 00:00:00

def member(name, data, units, salt, variant=True):
    key, iv = rar3_keys(units, salt, variant)
    padded = data + bytes(range(16))[:(-len(data)) % 16]
    packed = aes128_cbc_encrypt(key, iv, padded) if data else b''
    flags = 0x8000 | 0x0004 | (0x0400 if salt else 0)
    fields = struct.pack('<IIBIIBBHI', len(packed), len(data), 2, zlib.crc32(data), DOS_TIME, 29, 0x30,
                         len(name), 0x20) + name.encode('ascii') + (salt or b'')
    return block(0x74, flags, fields) + packed

def archive(path, members):
    with open(path, 'wb') as f:
        f.write(MARKER + MAIN + b''.join(members) + END)

SALT = bytes(range(0x40, 0x48))
TEXT = b'key derivation check, stored RAR 2.9 member\n'
PASSWORDS = {
    'ascii': 'Tr0ub4dor&3 x',
    'latin1': 'M\u00f6tley Cr\u00fce \u00f1 \u00df \u00e9',
    'cjk': '\u5bc6\u7801\u30d1\u30b9\u30ef\u30fc\u30c9\ube44\ubc00\ubc88\ud638',
    'astral': 'a\U0001F600b\U0001D11Ec',
    'long': ''.join('abcd\u00e9fghij'[i % 10] for i in range(300)),
}

def main():
    for label, password in PASSWORDS.items():
        archive(os.path.join(HERE, 'r3_%s.rar' % label),
                [member('salted.txt', TEXT, units_surrogates(password), SALT),
                 member('unsalted.txt', TEXT[::-1], units_surrogates(password), None)])
    # unrar for Linux hashes a character above U+FFFF as one unit (rar-crypto.md 2.1).
    archive(os.path.join(HERE, 'r3_astral_low16.rar'),
            [member('salted.txt', TEXT, units_low16(PASSWORDS['astral']), SALT)])


main()
