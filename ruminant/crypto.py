import os
import hashlib
import math
import hmac
import struct
from dataclasses import dataclass
from . import constants, module
from typing import Any, Callable, TYPE_CHECKING, cast

native_mode = "RUMINANT_NATIVE_MODE" in os.environ

if TYPE_CHECKING:

    class AES:
        def __init__(self, key: bytes):
            pass

        def encrypt(self, block: bytes) -> bytes:
            pass

        def decrypt(self, block: bytes) -> bytes:
            pass

else:
    try:
        if native_mode:
            raise Exception()

        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

            class AES:
                def __init__(self, key: bytes):
                    assert len(key) in (16, 24, 32), "Unknown AES key length"
                    self.cipher = Cipher(algorithms.AES(key), modes.ECB())

                def encrypt(self, block: bytes) -> bytes:
                    encryptor = self.cipher.encryptor()
                    return encryptor.update(block) + encryptor.finalize()

                def decrypt(self, block: bytes) -> bytes:
                    decryptor = self.cipher.decryptor()
                    return decryptor.update(block) + decryptor.finalize()

        except ModuleNotFoundError:
            # fallback
            from Crypto.Cipher import AES as _AES

            class AES:
                def __init__(self, key: bytes):
                    assert len(key) in (16, 24, 32), "Unknown AES key length"
                    self.cipher = _AES.new(key, _AES.MODE_ECB)

                def encrypt(self, block: bytes) -> bytes:
                    return self.cipher.encrypt(block)

                def decrypt(self, block: bytes) -> bytes:
                    return self.cipher.decrypt(block)

    except Exception:

        class AES:
            SBOX = list(
                bytes.fromhex(
                    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
                    + "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
                    + "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
                    + "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
                    + "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
                    + "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
                    + "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
                    + "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"
                )
            )

            iSBOX = list(
                bytes.fromhex(
                    "52096ad53036a538bf40a39e81f3d7fb7ce339829b2fff87348e4344c4dee9cb"
                    + "547b9432a6c2233dee4c950b42fac34e082ea16628d924b2765ba2496d8bd125"
                    + "72f8f66486689816d4a45ccc5d65b6926c704850fdedb9da5e154657a78d9d84"
                    + "90d8ab008cbcd30af7e45805b8b34506d02c1e8fca3f0f02c1afbd0301138a6b"
                    + "3a9111414f67dcea97f2cfcef0b4e67396ac7422e7ad3585e2f937e81c75df6e"
                    + "47f11a711d29c5896fb7620eaa18be1bfc563e4bc6d279209adbc0fe78cd5af4"
                    + "1fdda8338807c731b11210592780ec5f60517fa919b54a0d2de57a9f93c99cef"
                    + "a0e03b4dae2af5b0c8ebbb3c83539961172b047eba77d626e169146355210c7d"
                )
            )

            RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]

            def xtime(a: int) -> int:
                return (((a << 1) ^ 0x1b) & 0xff) if (a & 0x80) else (a << 1)

            def gmul(a: int, b: int) -> int:
                p = 0
                for _ in range(8):
                    if b & 1:
                        p ^= a
                    a = (((a << 1) ^ 0x1b) & 0xff) if (a & 0x80) else (a << 1)
                    b >>= 1
                return p

            T0 = []
            for i in range(256):
                s = SBOX[i]
                t = (xtime(s) << 24) | (s << 16) | (s << 8) | (xtime(s) ^ s)
                T0.append(t & 0xffffffff)

            T1 = [((x << 24) | (x >> 8)) & 0xffffffff for x in T0]
            T2 = [((x << 16) | (x >> 16)) & 0xffffffff for x in T0]
            T3 = [((x << 8) | (x >> 24)) & 0xffffffff for x in T0]

            iT0 = []
            for i in range(256):
                s = iSBOX[i]
                t = (gmul(s, 0x0e) << 24) | (gmul(s, 0x09) << 16) | (gmul(s, 0x0d) << 8) | gmul(s, 0x0b)
                iT0.append(t & 0xffffffff)

            iT1 = [((x << 24) | (x >> 8)) & 0xffffffff for x in iT0]
            iT2 = [((x << 16) | (x >> 16)) & 0xffffffff for x in iT0]
            iT3 = [((x << 8) | (x >> 24)) & 0xffffffff for x in iT0]

            def __init__(self, key: bytes):
                self.key_size = len(key)
                assert self.key_size in (16, 24, 32), "Unknown AES key length"

                self.rounds = {16: 10, 24: 12, 32: 14}[self.key_size]
                self.round_keys = self._expand_key(key)

            def _expand_key(self, key: bytes) -> list[int]:
                w = [int.from_bytes(key[i : i + 4], "big") for i in range(0, self.key_size, 4)]
                n = self.key_size // 4

                for i in range(n, 4 * (self.rounds + 1)):
                    temp = w[i - 1]

                    if i % n == 0:
                        temp = (
                            (self.SBOX[(temp >> 16) & 0xff] << 24)
                            ^ (self.SBOX[(temp >> 8) & 0xff] << 16)
                            ^ (self.SBOX[temp & 0xff] << 8)
                            ^ (self.SBOX[(temp >> 24) & 0xff])
                        ) ^ (self.RCON[i // n] << 24)
                    elif n > 6 and i % n == 4:
                        temp = (
                            (self.SBOX[(temp >> 24) & 0xff] << 24)
                            ^ (self.SBOX[(temp >> 16) & 0xff] << 16)
                            ^ (self.SBOX[(temp >> 8) & 0xff] << 8)
                            ^ (self.SBOX[temp & 0xff])
                        )

                    w.append(w[i - n] ^ temp)

                return w

            def encrypt(self, block):
                s = [int.from_bytes(block[i : i + 4], "big") for i in range(0, 16, 4)]

                for i in range(4):
                    s[i] ^= self.round_keys[i]

                for r in range(1, self.rounds):
                    rk = self.round_keys[r * 4 : (r + 1) * 4]
                    t0 = (
                        self.T0[s[0] >> 24]
                        ^ self.T1[(s[1] >> 16) & 0xff]
                        ^ self.T2[(s[2] >> 8) & 0xff]
                        ^ self.T3[s[3] & 0xff]
                        ^ rk[0]
                    )
                    t1 = (
                        self.T0[s[1] >> 24]
                        ^ self.T1[(s[2] >> 16) & 0xff]
                        ^ self.T2[(s[3] >> 8) & 0xff]
                        ^ self.T3[s[0] & 0xff]
                        ^ rk[1]
                    )
                    t2 = (
                        self.T0[s[2] >> 24]
                        ^ self.T1[(s[3] >> 16) & 0xff]
                        ^ self.T2[(s[0] >> 8) & 0xff]
                        ^ self.T3[s[1] & 0xff]
                        ^ rk[2]
                    )
                    t3 = (
                        self.T0[s[3] >> 24]
                        ^ self.T1[(s[0] >> 16) & 0xff]
                        ^ self.T2[(s[1] >> 8) & 0xff]
                        ^ self.T3[s[2] & 0xff]
                        ^ rk[3]
                    )
                    s = [t0, t1, t2, t3]

                res = bytearray()
                rk = self.round_keys[self.rounds * 4 :]

                indices = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]

                flat_state = b"".join([x.to_bytes(4, "big") for x in s])
                for i in range(16):
                    res.append(self.SBOX[flat_state[indices[i]]] ^ (rk[i // 4] >> (24 - 8 * (i % 4)) & 0xff))

                return bytes(res)

            def decrypt(self, block):
                s = [int.from_bytes(block[i : i + 4], "big") for i in range(0, 16, 4)]

                rk_start = self.rounds * 4
                for i in range(4):
                    s[i] ^= self.round_keys[rk_start + i]

                for r in range(self.rounds - 1, 0, -1):
                    rk = self.round_keys[r * 4 : (r + 1) * 4]

                    transformed_rk = []
                    for k in rk:
                        tk = (
                            self.iT0[self.SBOX[(k >> 24) & 0xff]]
                            ^ self.iT1[self.SBOX[(k >> 16) & 0xff]]
                            ^ self.iT2[self.SBOX[(k >> 8) & 0xff]]
                            ^ self.iT3[self.SBOX[k & 0xff]]
                        )
                        transformed_rk.append(tk)

                    t0 = (
                        self.iT0[s[0] >> 24]
                        ^ self.iT1[(s[3] >> 16) & 0xff]
                        ^ self.iT2[(s[2] >> 8) & 0xff]
                        ^ self.iT3[s[1] & 0xff]
                        ^ transformed_rk[0]
                    )
                    t1 = (
                        self.iT0[s[1] >> 24]
                        ^ self.iT1[(s[0] >> 16) & 0xff]
                        ^ self.iT2[(s[3] >> 8) & 0xff]
                        ^ self.iT3[s[2] & 0xff]
                        ^ transformed_rk[1]
                    )
                    t2 = (
                        self.iT0[s[2] >> 24]
                        ^ self.iT1[(s[1] >> 16) & 0xff]
                        ^ self.iT2[(s[0] >> 8) & 0xff]
                        ^ self.iT3[s[3] & 0xff]
                        ^ transformed_rk[2]
                    )
                    t3 = (
                        self.iT0[s[3] >> 24]
                        ^ self.iT1[(s[2] >> 16) & 0xff]
                        ^ self.iT2[(s[1] >> 8) & 0xff]
                        ^ self.iT3[s[0] & 0xff]
                        ^ transformed_rk[3]
                    )
                    s = [t0, t1, t2, t3]

                res = bytearray()
                rk = self.round_keys[0:4]

                indices = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3]

                flat_state = b"".join([x.to_bytes(4, "big") for x in s])
                for i in range(16):
                    res.append(self.iSBOX[flat_state[indices[i]]] ^ (rk[i // 4] >> (24 - 8 * (i % 4)) & 0xff))

                return bytes(res)


class CryptoBuf(object):
    _buf_magic = True

    def __init__(self, file: Any, decrypt_function: Callable[[int, bytes], bytes]):
        self._file = file
        self._decrypt_function = decrypt_function

        file.seek(0, 2)
        self._size: int = file.tell()
        file.seek(0)

        self._cache: dict[int, bytes] = {}
        self._page_size: int = 65536

    def read(self, size: int = -1) -> bytes:
        pos = self._file.tell()
        remaining = max(self._size - pos, 0)
        if size == -1 or size > remaining:
            size = remaining

        data = b""
        for page in range(
            (pos // self._page_size) * self._page_size,
            ((pos + size + self._page_size - 1) // self._page_size) * self._page_size,
            self._page_size,
        ):
            self._decrypt(page)
            data += self._cache[page]

        self._file.seek(pos + size)

        return data[pos % self._page_size : (pos % self._page_size) + size]

    def _decrypt(self, page: int) -> None:
        if page not in self._cache:
            self._file.seek(page)
            self._cache[page] = self._decrypt_function(page, self._file.read(self._page_size))

    def write(self, data: bytes) -> None:
        raise NotImplementedError()

    def __getattr__(self, name):
        return getattr(self._file, name)


has_native_argon2 = True
try:
    import argon2 as _argon2
except ImportError:
    has_native_argon2 = False


if TYPE_CHECKING:

    class Twofish:
        def __init__(self, key: bytes):
            pass

        def encrypt(self, block: bytes) -> bytes:
            pass

        def decrypt(self, block: bytes) -> bytes:
            pass

else:
    try:
        if native_mode:
            raise Exception()

        from Crypto.Cipher import Twofish as _Twofish

        class Twofish:
            def __init__(self, key: bytes):
                assert len(key) in (16, 24, 32), "Unknown Twofish key length"
                self.cipher = _Twofish.new(key, _Twofish.MODE_ECB)

            def encrypt(self, block: bytes) -> bytes:
                return self.cipher.encrypt(block)

            def decrypt(self, block: bytes) -> bytes:
                return self.cipher.decrypt(block)

    except Exception:

        class Twofish:
            def __init__(self, key: bytes):
                assert len(key) in (16, 24, 32), "Unknown Twofish key length"

                k = len(key) // 8
                words = struct.unpack(f"<{2 * k}I", key)
                me, mo = words[0::2], words[1::2]

                s = []
                for i in range(k - 1, -1, -1):
                    chunk = key[8 * i : 8 * i + 8]
                    word = 0
                    for r in range(0, 4):
                        acc = 0
                        for c in range(0, 8):
                            acc ^= self._gf_mul(constants.TWOFISH_RS[r][c], chunk[c], 0x014d)
                        word |= acc << (8 * r)
                    s.append(word)

                self._k = []
                rho = 0x01010101
                for i in range(0, 20):
                    a = self._h(2 * i * rho, me)
                    b = self._rol(self._h((2 * i + 1) * rho, mo), 8)
                    self._k.append((a + b) & 0xffffffff)
                    self._k.append(self._rol((a + 2 * b) & 0xffffffff, 9))

                self._sbox = tuple(tuple(TWOFISH_MDS_COL[j][self._h_byte(j, x, s)] for x in range(0, 256)) for j in range(0, 4))

            @staticmethod
            def _rol(x: int, n: int) -> int:
                return ((x << n) | (x >> (32 - n))) & 0xffffffff

            @staticmethod
            def _ror(x: int, n: int) -> int:
                return ((x >> n) | (x << (32 - n))) & 0xffffffff

            @staticmethod
            def _gf_mul(a: int, b: int, poly: int) -> int:
                res = 0
                for _ in range(0, 8):
                    if b & 1:
                        res ^= a

                    hi = a & 0x80
                    a = (a << 1) & 0xff

                    if hi:
                        a ^= poly & 0xff

                    b >>= 1
                return res

            @staticmethod
            def _build_q(t0, t1, t2, t3) -> tuple[int, ...]:
                table = []
                for x in range(0, 256):
                    a0, b0 = x >> 4, x & 0x0f
                    a1 = a0 ^ b0
                    b1 = a0 ^ ((b0 >> 1) | ((b0 << 3) & 0x0f)) ^ ((8 * a0) & 0x0f)
                    a2, b2 = t0[a1], t1[b1]
                    a3 = a2 ^ b2
                    b3 = a2 ^ ((b2 >> 1) | ((b2 << 3) & 0x0f)) ^ ((8 * a2) & 0x0f)
                    table.append((t3[b3] << 4) | t2[a3])

                return tuple(table)

            @staticmethod
            def _h_byte(j: int, y: int, li: list[int] | tuple[int, ...]) -> int:
                k = len(li)
                if k == 4:
                    y = TWOFISH_Q_STAGES[0][j][y] ^ ((li[3] >> (8 * j)) & 0xff)

                if k >= 3:
                    y = TWOFISH_Q_STAGES[1][j][y] ^ ((li[2] >> (8 * j)) & 0xff)

                y = TWOFISH_Q_STAGES[2][j][y] ^ ((li[1] >> (8 * j)) & 0xff)
                y = TWOFISH_Q_STAGES[3][j][y] ^ ((li[0] >> (8 * j)) & 0xff)

                return TWOFISH_Q_STAGES[4][j][y]

            @classmethod
            def _h(cls, x: int, li: tuple[int, ...]) -> int:
                res = 0
                for j in range(0, 4):
                    res ^= TWOFISH_MDS_COL[j][cls._h_byte(j, (x >> (8 * j)) & 0xff, li)]

                return res

            def _g(self, x: int) -> int:
                s0, s1, s2, s3 = self._sbox
                return s0[x & 0xff] ^ s1[(x >> 8) & 0xff] ^ s2[(x >> 16) & 0xff] ^ s3[x >> 24]

            def encrypt(self, data: bytes) -> bytes:
                if len(data) != 16:
                    raise ValueError("Block length must be 16 bytes")

                k = self._k
                r0, r1, r2, r3 = struct.unpack("<4I", data)
                r0 ^= k[0]
                r1 ^= k[1]
                r2 ^= k[2]
                r3 ^= k[3]
                for i in range(0, 16):
                    t0 = self._g(r0)
                    t1 = self._g(self._rol(r1, 8))
                    r2 = self._ror(r2 ^ ((t0 + t1 + k[2 * i + 8]) & 0xffffffff), 1)
                    r3 = self._rol(r3, 1) ^ ((t0 + 2 * t1 + k[2 * i + 9]) & 0xffffffff)
                    r0, r1, r2, r3 = r2, r3, r0, r1

                return struct.pack("<4I", r2 ^ k[4], r3 ^ k[5], r0 ^ k[6], r1 ^ k[7])

            def decrypt(self, data: bytes) -> bytes:
                if len(data) != 16:
                    raise ValueError("Block length must be 16 bytes")

                k = self._k
                r0, r1, r2, r3 = struct.unpack("<4I", data)
                r0 ^= k[4]
                r1 ^= k[5]
                r2 ^= k[6]
                r3 ^= k[7]
                for i in range(15, -1, -1):
                    t0 = self._g(r0)
                    t1 = self._g(self._rol(r1, 8))
                    r2 = self._rol(r2, 1) ^ ((t0 + t1 + k[2 * i + 8]) & 0xffffffff)
                    r3 = self._ror(r3 ^ ((t0 + 2 * t1 + k[2 * i + 9]) & 0xffffffff), 1)
                    r0, r1, r2, r3 = r2, r3, r0, r1

                return struct.pack("<4I", r2 ^ k[0], r3 ^ k[1], r0 ^ k[2], r1 ^ k[3])

        TWOFISH_Q0 = Twofish._build_q(
            (0x8, 0x1, 0x7, 0xd, 0x6, 0xf, 0x3, 0x2, 0x0, 0xb, 0x5, 0x9, 0xe, 0xc, 0xa, 0x4),
            (0xe, 0xc, 0xb, 0x8, 0x1, 0x2, 0x3, 0x5, 0xf, 0x4, 0xa, 0x6, 0x7, 0x0, 0x9, 0xd),
            (0xb, 0xa, 0x5, 0xe, 0x6, 0xd, 0x9, 0x0, 0xc, 0x8, 0xf, 0x3, 0x2, 0x4, 0x7, 0x1),
            (0xd, 0x7, 0xf, 0x4, 0x1, 0x2, 0x6, 0xe, 0x9, 0xb, 0x3, 0x0, 0x8, 0x5, 0xc, 0xa),
        )

        TWOFISH_Q1 = Twofish._build_q(
            (0x2, 0x8, 0xb, 0xd, 0xf, 0x7, 0x6, 0xe, 0x3, 0x1, 0x9, 0x4, 0x0, 0xa, 0xc, 0x5),
            (0x1, 0xe, 0x2, 0xb, 0x4, 0xc, 0x3, 0x7, 0x6, 0xd, 0xa, 0x5, 0xf, 0x9, 0x0, 0x8),
            (0x4, 0xc, 0x7, 0x5, 0x1, 0x6, 0x9, 0xa, 0x0, 0xe, 0xd, 0x8, 0x2, 0xb, 0x3, 0xf),
            (0xb, 0x9, 0x5, 0x1, 0xc, 0x3, 0xd, 0xe, 0x6, 0x4, 0x7, 0xf, 0x2, 0x0, 0x8, 0xa),
        )

        TWOFISH_MDS_COL = tuple(
            tuple(
                sum(Twofish._gf_mul(constants.TWOFISH_MDS[row][col], b, 0x169) << (8 * row) for row in range(4))
                for b in range(256)
            )
            for col in range(4)
        )

        TWOFISH_Q_STAGES = (
            (TWOFISH_Q1, TWOFISH_Q0, TWOFISH_Q0, TWOFISH_Q1),
            (TWOFISH_Q1, TWOFISH_Q1, TWOFISH_Q0, TWOFISH_Q0),
            (TWOFISH_Q0, TWOFISH_Q1, TWOFISH_Q0, TWOFISH_Q1),
            (TWOFISH_Q0, TWOFISH_Q0, TWOFISH_Q1, TWOFISH_Q1),
            (TWOFISH_Q1, TWOFISH_Q0, TWOFISH_Q1, TWOFISH_Q0),
        )

Point = tuple[int, int] | None


# more fancy shit I found by actually looking at other's code for once
@dataclass(frozen=True)
class Weierstrass:
    a: int
    b: int
    p: int
    G: Point = None
    n: int | None = None
    name: str = "Weierstrass"

    def __post_init__(self) -> None:
        if self.p <= 3:
            raise ValueError("Field modulus p must be greater than 3.")
        discriminant = (4 * pow(self.a, 3, self.p) + 27 * pow(self.b, 2, self.p)) % self.p
        if discriminant == 0:
            raise ValueError("Singular curve")

    def is_on_curve(self, point: Point) -> bool:
        if point is None:
            return True
        x = point[0] % self.p
        y = point[1] % self.p
        lhs = (y * y) % self.p
        rhs = (pow(x, 3, self.p) + self.a * x + self.b) % self.p
        return lhs == rhs

    def negate(self, point: Point) -> Point:
        if point is None:
            return None
        return (point[0] % self.p, (-point[1]) % self.p)

    def add(self, P: Point, Q: Point) -> Point:
        if not self.is_on_curve(P) or not self.is_on_curve(Q):
            raise ValueError(f"Point is not on curve {self.name}.")

        if P is None:
            return Q
        if Q is None:
            return P

        x1, y1 = P[0] % self.p, P[1] % self.p
        x2, y2 = Q[0] % self.p, Q[1] % self.p

        if x1 == x2:
            if (y1 + y2) % self.p == 0:
                return None
            inv = pow((2 * y1) % self.p, -1, self.p)
            slope = ((3 * x1 * x1 + self.a) * inv) % self.p
        else:
            inv = pow((x2 - x1) % self.p, -1, self.p)
            slope = ((y2 - y1) * inv) % self.p

        x3 = (slope * slope - x1 - x2) % self.p
        y3 = (slope * (x1 - x3) - y1) % self.p
        return (x3, y3)

    def multiply(self, scalar: int, point: Point = None) -> Point:
        base = self.G if point is None else point
        if base is None and point is None and self.G is None:
            raise ValueError("No point provided and curve has no default generator G.")
        if not self.is_on_curve(base):
            raise ValueError(f"Point is not on curve {self.name}.")

        if scalar == 0 or base is None:
            return None

        if scalar < 0:
            base = self.negate(base)
            scalar = -scalar

        result: Point = None
        addend: Point = base
        k = scalar

        while k > 0:
            # timing sidechannels? never heard of her
            if k & 1:
                result = self.add(result, addend)
            addend = self.add(addend, addend)
            k >>= 1

        return result

    def __call__(self, scalar: int, point: Point = None) -> Point:
        return self.multiply(scalar, point)


# will add bitcoin signature validation later
SECP256K1 = Weierstrass(
    name="secp256k1",
    a=0,
    b=7,
    p=0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f,
    G=(
        0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
        0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8,
    ),
    n=0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141,
)


# this currently decrypts at ... 36kb/s
class Serpent:
    SBOXES = (
        (3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12),
        (15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4),
        (8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2),
        (0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14),
        (1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13),
        (15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1),
        (7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0),
        (1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6),
    )

    INV_SBOXES = tuple(tuple(box.index(i) for i in range(16)) for box in SBOXES)

    def __init__(self, key: bytes) -> None:
        assert len(key) in (16, 24, 32), "Unknown Serpent key length"

        self.round_keys = self.expand_key(key)

    @staticmethod
    def rotl(x: int, n: int) -> int:
        return ((x << n) | (x >> (32 - n))) & 0xffffffff

    @staticmethod
    def rotr(x: int, n: int) -> int:
        return ((x >> n) | (x << (32 - n))) & 0xffffffff

    @staticmethod
    def sbox(box: tuple[int, ...], x0: int, x1: int, x2: int, x3: int) -> tuple[int, int, int, int]:
        y0 = y1 = y2 = y3 = 0
        for i in range(32):
            nibble = ((x0 >> i) & 1) | (((x1 >> i) & 1) << 1) | (((x2 >> i) & 1) << 2) | (((x3 >> i) & 1) << 3)
            s = box[nibble]
            y0 |= (s & 1) << i
            y1 |= ((s >> 1) & 1) << i
            y2 |= ((s >> 2) & 1) << i
            y3 |= ((s >> 3) & 1) << i

        return y0, y1, y2, y3

    @classmethod
    def lt(cls, x0: int, x1: int, x2: int, x3: int) -> tuple[int, int, int, int]:
        x0 = cls.rotl(x0, 13)
        x2 = cls.rotl(x2, 3)
        x1 = x1 ^ x0 ^ x2
        x3 = x3 ^ x2 ^ ((x0 << 3) & 0xffffffff)
        x1 = cls.rotl(x1, 1)
        x3 = cls.rotl(x3, 7)
        x0 = x0 ^ x1 ^ x3
        x2 = x2 ^ x3 ^ ((x1 << 7) & 0xffffffff)
        x0 = cls.rotl(x0, 5)
        x2 = cls.rotl(x2, 22)

        return x0, x1, x2, x3

    @classmethod
    def inv_lt(cls, x0: int, x1: int, x2: int, x3: int) -> tuple[int, int, int, int]:
        x2 = cls.rotr(x2, 22)
        x0 = cls.rotr(x0, 5)
        x2 = x2 ^ x3 ^ ((x1 << 7) & 0xffffffff)
        x0 = x0 ^ x1 ^ x3
        x3 = cls.rotr(x3, 7)
        x1 = cls.rotr(x1, 1)
        x3 = x3 ^ x2 ^ ((x0 << 3) & 0xffffffff)
        x1 = x1 ^ x0 ^ x2
        x2 = cls.rotr(x2, 3)
        x0 = cls.rotr(x0, 13)

        return x0, x1, x2, x3

    @classmethod
    def expand_key(cls, key: bytes) -> list[tuple[int, int, int, int]]:
        if len(key) < 32:
            key = key + b"\x01" + b"\x00" * (31 - len(key))

        w = list(struct.unpack("<8I", key))
        for i in range(8, 140):
            w.append(cls.rotl(w[i - 8] ^ w[i - 5] ^ w[i - 3] ^ w[i - 1] ^ 0x9e3779b9 ^ (i - 8), 11))

        w = w[8:]

        return [cls.sbox(cls.SBOXES[(3 - r) % 8], w[4 * r], w[4 * r + 1], w[4 * r + 2], w[4 * r + 3]) for r in range(33)]

    def encrypt(self, block: bytes) -> bytes:
        assert len(block) == 16

        x0, x1, x2, x3 = struct.unpack("<4I", block)
        keys = self.round_keys

        for r in range(32):
            k0, k1, k2, k3 = keys[r]
            x0, x1, x2, x3 = self.sbox(self.SBOXES[r % 8], x0 ^ k0, x1 ^ k1, x2 ^ k2, x3 ^ k3)

            if r < 31:
                x0, x1, x2, x3 = self.lt(x0, x1, x2, x3)

        k0, k1, k2, k3 = keys[32]
        return struct.pack("<4I", x0 ^ k0, x1 ^ k1, x2 ^ k2, x3 ^ k3)

    def decrypt(self, block: bytes) -> bytes:
        assert len(block) == 16

        x0, x1, x2, x3 = struct.unpack("<4I", block)
        keys = self.round_keys

        k0, k1, k2, k3 = keys[32]
        x0, x1, x2, x3 = x0 ^ k0, x1 ^ k1, x2 ^ k2, x3 ^ k3

        for r in range(31, -1, -1):
            if r < 31:
                x0, x1, x2, x3 = self.inv_lt(x0, x1, x2, x3)

            x0, x1, x2, x3 = self.sbox(self.INV_SBOXES[r % 8], x0, x1, x2, x3)
            k0, k1, k2, k3 = keys[r]
            x0, x1, x2, x3 = x0 ^ k0, x1 ^ k1, x2 ^ k2, x3 ^ k3

        return struct.pack("<4I", x0, x1, x2, x3)


class PGPussy:
    # do you use serpent-cbc-plain64be with 192 bit keys that are derived with argon2i? we got you covered!
    @staticmethod
    def dmcrypt(cipher: str, key: bytes, sector_size: int, base: int = 0) -> Callable[[int, bytes], bytes]:
        cp = cipher.split("-")

        while len(cp) < 3:
            cp.append("none")

        iv: Callable[[int], bytes]
        decrypt: Callable[[int, bytes], bytes]

        match cp[2]:
            case "plain64":

                def iv(i: int) -> bytes:
                    return (i // 512).to_bytes(16, "little")

            case "plain64be":

                def iv(i: int) -> bytes:
                    return (i // 512).to_bytes(16, "big")

            case "essiv:sha1":
                salter = AES(hashlib.sha1(key).digest()[:16]).encrypt

                def iv(i: int) -> bytes:
                    return salter((i // 512).to_bytes(16, "little"))

            case "essiv:sha256":
                salter = AES(hashlib.sha256(key).digest()).encrypt

                def iv(i: int) -> bytes:
                    return salter((i // 512).to_bytes(16, "little"))

            case "none":

                def iv(i: int) -> bytes:
                    return bytes(16)

            case _:
                raise ValueError(f"Invalid IV in {cipher}")

        match cp[:2]:
            case "aes", "xts":

                def gma(tweak: bytes) -> bytes:
                    itweak = int.from_bytes(tweak, "little")
                    carry = itweak >> 127
                    itweak <<= 1
                    if carry:
                        itweak ^= 0x87
                    itweak &= (2**128) - 1
                    return itweak.to_bytes(16, "little")

                def decrypt(offset: int, ciphertext: bytes) -> bytes:
                    assert offset % 16 == 0, "unaligned"
                    offset += base

                    try:
                        assert offset % sector_size == 0

                        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

                        plaintext = b""
                        for i in range(0, len(ciphertext), sector_size):
                            dec = Cipher(
                                algorithms.AES(key),
                                modes.XTS(iv((i + offset))),
                            ).decryptor()
                            plaintext += dec.update(ciphertext[i : i + sector_size]) + dec.finalize()

                        return plaintext
                    except Exception:
                        C1 = AES(key[: len(key) >> 1])
                        C2 = AES(key[len(key) >> 1 :])

                        plaintext = b""

                        sector = -1
                        T = b""
                        for i in range(offset, offset + len(ciphertext), 16):
                            c = ciphertext[i - offset : i - offset + 16]

                            if i // sector_size != sector:
                                sector = i // sector_size
                                T = C2.encrypt(iv(i))

                                for j in range(0, (i % sector_size) // 16):
                                    T = gma(T)

                            c = bytes([x ^ y for x, y in zip(c, T)])
                            c = C1.decrypt(c)
                            c = bytes([x ^ y for x, y in zip(c, T)])
                            T = gma(T)

                            plaintext += c

                        return plaintext

            case "aes", "cbc":

                def decrypt(offset: int, ciphertext: bytes) -> bytes:
                    assert offset % sector_size == 0, "unaligned"
                    offset += base

                    try:
                        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

                        plaintext = b""

                        for i in range(0, len(ciphertext), sector_size):
                            plaintext += (
                                Cipher(
                                    algorithms.AES(key),
                                    modes.CBC(iv((offset + i))),
                                )
                                .decryptor()
                                .update(ciphertext[i : i + sector_size])
                            )

                        return plaintext
                    except Exception:
                        plaintext = b""

                        for i in range(0, len(ciphertext), sector_size):
                            plaintext += PGPussy.aes_cbc(key, iv(offset + i), ciphertext[i : i + sector_size])

                        return plaintext

            case "aes", "ecb":

                def decrypt(offset: int, ciphertext: bytes) -> bytes:
                    assert offset % 16 == 0, "unaligned"
                    offset += base

                    try:
                        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

                        return (
                            Cipher(
                                algorithms.AES(key),
                                modes.ECB(),
                            )
                            .decryptor()
                            .update(ciphertext)
                        )
                    except Exception:
                        plaintext = b""
                        cipher = AES(key)

                        for i in range(0, len(ciphertext), 16):
                            plaintext += cipher.decrypt(ciphertext[i : i + 16])

                        return plaintext

            case "twofish", "xts":

                def gma(tweak: bytes) -> bytes:
                    itweak = int.from_bytes(tweak, "little")
                    carry = itweak >> 127
                    itweak <<= 1
                    if carry:
                        itweak ^= 0x87
                    itweak &= (2**128) - 1
                    return itweak.to_bytes(16, "little")

                def decrypt(offset: int, ciphertext: bytes) -> bytes:
                    C1 = Twofish(key[: len(key) >> 1])
                    C2 = Twofish(key[len(key) >> 1 :])

                    plaintext = b""

                    sector = -1
                    T = b""
                    for i in range(offset, offset + len(ciphertext), 16):
                        c = ciphertext[i - offset : i - offset + 16]

                        if i // sector_size != sector:
                            sector = i // sector_size
                            T = C2.encrypt(iv(i))

                            for j in range(0, (i % sector_size) // 16):
                                T = gma(T)

                        c = bytes([x ^ y for x, y in zip(c, T)])
                        c = C1.decrypt(c)
                        c = bytes([x ^ y for x, y in zip(c, T)])
                        T = gma(T)

                        plaintext += c

                    return plaintext

            case "twofish", "cbc":

                def decrypt(offset: int, ciphertext: bytes) -> bytes:
                    assert offset % sector_size == 0, "unaligned"
                    offset += base

                    plaintext = b""

                    for i in range(0, len(ciphertext), sector_size):
                        plaintext += PGPussy.twofish_cbc(key, iv(offset + i), ciphertext[i : i + sector_size])

                    return plaintext

            case "twofish", "ecb":

                def decrypt(offset: int, ciphertext: bytes) -> bytes:
                    assert offset % 16 == 0, "unaligned"
                    offset += base

                    plaintext = b""
                    cipher = Twofish(key)

                    for i in range(0, len(ciphertext), 16):
                        plaintext += cipher.decrypt(ciphertext[i : i + 16])

                    return plaintext

            case "serpent", "xts":

                def gma(tweak: bytes) -> bytes:
                    itweak = int.from_bytes(tweak, "little")
                    carry = itweak >> 127
                    itweak <<= 1
                    if carry:
                        itweak ^= 0x87
                    itweak &= (2**128) - 1
                    return itweak.to_bytes(16, "little")

                def decrypt(offset: int, ciphertext: bytes) -> bytes:
                    C1 = Serpent(key[: len(key) >> 1])
                    C2 = Serpent(key[len(key) >> 1 :])

                    plaintext = b""

                    sector = -1
                    T = b""
                    for i in range(offset, offset + len(ciphertext), 16):
                        c = ciphertext[i - offset : i - offset + 16]

                        if i // sector_size != sector:
                            sector = i // sector_size
                            T = C2.encrypt(iv(i))

                            for j in range(0, (i % sector_size) // 16):
                                T = gma(T)

                        c = bytes([x ^ y for x, y in zip(c, T)])
                        c = C1.decrypt(c)
                        c = bytes([x ^ y for x, y in zip(c, T)])
                        T = gma(T)

                        plaintext += c

                    return plaintext

            case "serpent", "cbc":

                def decrypt(offset: int, ciphertext: bytes) -> bytes:
                    assert offset % sector_size == 0, "unaligned"
                    offset += base

                    plaintext = b""

                    for i in range(0, len(ciphertext), sector_size):
                        plaintext += PGPussy.serpent_cbc(key, iv(offset + i), ciphertext[i : i + sector_size])

                    return plaintext

            case "serpent", "ecb":

                def decrypt(offset: int, ciphertext: bytes) -> bytes:
                    assert offset % 16 == 0, "unaligned"
                    offset += base

                    plaintext = b""
                    cipher = Serpent(key)

                    for i in range(0, len(ciphertext), 16):
                        plaintext += cipher.decrypt(ciphertext[i : i + 16])

                    return plaintext

            case _:
                raise ValueError(f"Invalid cipher in {cipher}")

        return decrypt

    @staticmethod
    def dmcrypt_supported(cipher: str, key_size: int) -> bool:
        try:
            PGPussy.dmcrypt(cipher, bytes(key_size), 512)(0, bytes(4096))
        except Exception as e:
            if module.debug:
                raise e

            return False

        return True

    @staticmethod
    def poly1305(msg: bytes, key: bytes) -> bytes:
        P = (1 << 130) - 5

        assert len(key) == 32, "invalid key length"

        r_bytes = bytearray(key[0:16])
        s_bytes = key[16:32]

        r_bytes[3] &= 15
        r_bytes[7] &= 15
        r_bytes[11] &= 15
        r_bytes[15] &= 15
        r_bytes[4] &= 252
        r_bytes[8] &= 252
        r_bytes[12] &= 252

        r = int.from_bytes(r_bytes, "little")
        s = int.from_bytes(s_bytes, "little")

        a = 0

        for i in range(0, len(msg), 16):
            block = msg[i : i + 16]
            a = ((a + int.from_bytes(block, "little") + (1 << (8 * len(block)))) * r) % P

        a += s
        a %= 1 << 128

        return a.to_bytes(16, "little")

    @staticmethod
    def rotl(a: int, b: int) -> int:
        return ((a << b) & 0xffffffff) | (a >> (32 - b))

    @staticmethod
    def chacha_qr(x: list[int], a: int, b: int, c: int, d: int) -> None:
        x[a] = (x[a] + x[b]) & 0xffffffff
        x[d] ^= x[a]
        x[d] = PGPussy.rotl(x[d], 16)
        x[c] = (x[c] + x[d]) & 0xffffffff
        x[b] ^= x[c]
        x[b] = PGPussy.rotl(x[b], 12)
        x[a] = (x[a] + x[b]) & 0xffffffff
        x[d] ^= x[a]
        x[d] = PGPussy.rotl(x[d], 8)
        x[c] = (x[c] + x[d]) & 0xffffffff
        x[b] ^= x[c]
        x[b] = PGPussy.rotl(x[b], 7)

    @staticmethod
    def chacha_block(input_state: bytes) -> bytes:
        x = []
        for i in range(0, 64, 4):
            x.append(int.from_bytes(input_state[i : i + 4], "little"))
        y = list(x)

        for _ in range(0, 20, 2):
            PGPussy.chacha_qr(x, 0, 4, 8, 12)
            PGPussy.chacha_qr(x, 1, 5, 9, 13)
            PGPussy.chacha_qr(x, 2, 6, 10, 14)
            PGPussy.chacha_qr(x, 3, 7, 11, 15)
            PGPussy.chacha_qr(x, 0, 5, 10, 15)
            PGPussy.chacha_qr(x, 1, 6, 11, 12)
            PGPussy.chacha_qr(x, 2, 7, 8, 13)
            PGPussy.chacha_qr(x, 3, 4, 9, 14)

        x = [(x[i] + y[i]) & 0xffffffff for i in range(16)]
        out = b""
        for i in x:
            out += i.to_bytes(4, "little")

        return out

    @staticmethod
    def chacha20(msg: bytes, key: bytes, nonce: bytes, counter: int = 1) -> bytes:
        assert len(key) == 32, "invalid key length"
        assert len(nonce) in (8, 12), "invalid nonce length"

        ks = b""

        if len(nonce) == 8:
            for i in range(counter, (len(msg) + 63) // 64 + counter):
                ks += PGPussy.chacha_block(b"expand 32-byte k" + key + i.to_bytes(8, "little") + nonce)
        else:
            for i in range(counter, (len(msg) + 63) // 64 + counter):
                ks += PGPussy.chacha_block(b"expand 32-byte k" + key + i.to_bytes(4, "little") + nonce)

        return bytes([x ^ k for x, k in zip(msg, ks[: len(msg)])])

    @staticmethod
    def chacha20_poly1305(msg: bytes, key: bytes, nonce: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        assert len(tag) == 16, "invalid tag length"

        try:
            if native_mode:
                raise NotImplementedError()

            from Crypto.Cipher import ChaCha20_Poly1305

            cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
            cipher.update(aad)
            return cipher.decrypt_and_verify(msg, tag)
        except (NotImplementedError, ModuleNotFoundError):
            # lower throws asserts already
            poly1305_key = PGPussy.chacha20(bytes(32), key, nonce, counter=0)

            mac_data = b""
            mac_data += aad
            if len(mac_data) % 16 != 0:
                mac_data += bytes(16 - len(mac_data) % 16)
            mac_data += msg
            if len(mac_data) % 16 != 0:
                mac_data += bytes(16 - len(mac_data) % 16)
            mac_data += len(aad).to_bytes(8, "little")
            mac_data += len(msg).to_bytes(8, "little")

            assert PGPussy.poly1305(mac_data, poly1305_key) == tag, "tag mismatch"

            return PGPussy.chacha20(msg, key, nonce)

    @staticmethod
    def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
        if salt is None or len(salt) == 0:
            salt = bytes([0] * hashlib.sha256().digest_size)
        return hmac.new(salt, ikm, hashlib.sha256).digest()

    @staticmethod
    def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
        hash_len = hashlib.sha256().digest_size
        assert length <= 255 * hash_len, "invalid length"

        t = b""
        okm = b""
        n = math.ceil(length / hash_len)

        for i in range(1, n + 1):
            t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
            okm += t

        return okm[:length]

    @staticmethod
    def hkdf_sha256(ikm: bytes, length: int, salt: bytes = b"", info: bytes = b"") -> bytes:
        prk = PGPussy.hkdf_extract(salt, ikm)
        return PGPussy.hkdf_expand(prk, info, length)

    @staticmethod
    def bech32_polymod(values: list[int]) -> int:
        GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
        chk = 1
        for v in values:
            b = chk >> 25
            chk = (chk & 0x1ffffff) << 5 ^ v
            for i in range(5):
                chk ^= GEN[i] if ((b >> i) & 1) else 0
        return chk

    @staticmethod
    def bech32_hrp_expand(s: str) -> list[int]:
        return [ord(x) >> 5 for x in s] + [0] + [ord(x) & 31 for x in s]

    @staticmethod
    def bech32_verify_checksum(data: str) -> bool:
        data = data.lower()
        hrp = "1".join(data.split("1")[:-1])
        charset = {
            "q": 0,
            "p": 1,
            "z": 2,
            "r": 3,
            "y": 4,
            "9": 5,
            "x": 6,
            "8": 7,
            "g": 8,
            "f": 9,
            "2": 10,
            "t": 11,
            "v": 12,
            "d": 13,
            "w": 14,
            "0": 15,
            "s": 16,
            "3": 17,
            "j": 18,
            "n": 19,
            "5": 20,
            "4": 21,
            "k": 22,
            "h": 23,
            "c": 24,
            "e": 25,
            "6": 26,
            "m": 27,
            "u": 28,
            "a": 29,
            "7": 30,
            "l": 31,
        }
        data_list = []
        for x in data.split("1")[-1]:
            if x not in charset:
                return False
            data_list.append(charset[x])

        return PGPussy.bech32_polymod(PGPussy.bech32_hrp_expand(hrp) + data_list) == 1

    @staticmethod
    def bech32_create_checksum(hrp: str, data: list[int], xor: int = 1) -> list[int]:
        values = PGPussy.bech32_hrp_expand(hrp) + data
        polymod = PGPussy.bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ xor
        return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]

    @staticmethod
    def bech32_convertbits(data: list[int] | bytes, frombits: int, tobits: int, pad: bool = True) -> list[int]:
        acc = 0
        bits = 0
        ret = []
        maxv = (1 << tobits) - 1
        for value in data:
            acc = (acc << frombits) | value
            bits += frombits
            while bits >= tobits:
                bits -= tobits
                ret.append((acc >> bits) & maxv)
        if pad:
            if bits:
                ret.append((acc << (tobits - bits)) & maxv)
        return ret

    @staticmethod
    def encode_segwit_address(hrp: str, witness_version: int, witness_program: bytes, xor: int) -> str:
        prog_words = PGPussy.bech32_convertbits(witness_program, 8, 5)
        data_words = [witness_version] + prog_words
        combined = data_words + PGPussy.bech32_create_checksum(hrp, data_words, xor)
        charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
        return hrp + "1" + "".join([charset[d] for d in combined])

    @staticmethod
    def cashaddr_encode(hash_bytes: bytes, addr_type: int, prefix: str) -> str:
        charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
        hash_size_codes = {
            20: 0,
            24: 1,
            28: 2,
            32: 3,
            40: 4,
            48: 5,
            56: 6,
            64: 7,
        }

        if not isinstance(hash_bytes, (bytes, bytearray)):
            raise TypeError("hash_bytes must be bytes")
        if addr_type not in (0, 1):
            raise ValueError("addr_type must be 0 (P2PKH) or 1 (P2SH)")
        if len(hash_bytes) not in hash_size_codes:
            raise ValueError(f"Unsupported hash length {len(hash_bytes)}; expected one of {sorted(hash_size_codes)}")
        if not prefix or prefix.lower() != prefix:
            raise ValueError("prefix must be a non-empty lowercase string")

        version_byte = (addr_type << 3) | hash_size_codes[len(hash_bytes)]
        payload_5bit = PGPussy.bech32_convertbits(bytes([version_byte]) + bytes(hash_bytes), 8, 5, pad=True)

        checksum_input = [ord(ch) & 0x1F for ch in prefix] + [0] + payload_5bit + [0] * 8
        c = 1
        for d in checksum_input:
            c0 = c >> 35
            c = ((c & 0x07ffffffff) << 5) ^ d
            if c0 & 0x01:
                c ^= 0x98f2bc8e61
            if c0 & 0x02:
                c ^= 0x79b76d99e2
            if c0 & 0x04:
                c ^= 0xf33e5fb3c4
            if c0 & 0x08:
                c ^= 0xae2eabe2a8
            if c0 & 0x10:
                c ^= 0x1e4f43e470
        polymod = c ^ 1

        checksum_5bit = [(polymod >> (5 * (7 - i))) & 0x1f for i in range(8)]
        encoded = "".join(charset[v] for v in (payload_5bit + checksum_5bit))
        return f"{prefix}:{encoded}"

    @staticmethod
    def curve25519(base: bytes, scalar: bytes) -> bytes:
        P = 2**255 - 19

        assert len(base) == 32, "invalid base point length"
        assert len(scalar) == 32, "invalid scalar length"

        def point_add(point_n: tuple[int, int], point_m: tuple[int, int], point_diff: tuple[int, int]):
            (xn, zn) = point_n
            (xm, zm) = point_m
            (x_diff, z_diff) = point_diff
            x = (z_diff << 2) * (xm * xn - zm * zn) ** 2
            z = (x_diff << 2) * (xm * zn - zm * xn) ** 2
            return x % P, z % P

        def point_double(point_n: tuple[int, int]) -> tuple[int, int]:
            (xn, zn) = point_n
            xn2 = xn**2
            zn2 = zn**2
            x = (xn2 - zn2) ** 2
            xzn = xn * zn
            z = 4 * xzn * (xn2 + 486662 * xzn + zn2)
            return x % P, z % P

        def const_time_swap(a: Any, b: Any, swap: bool) -> Any:
            """Swap two values in constant time"""
            index = int(swap) * 2
            temp = (a, b, b, a)
            return temp[index : index + 2]

        def _curve25519(base: int, n: int) -> int:
            """Raise the point base to the power n"""
            zero = (1, 0)
            one = (base, 1)
            mP, m1P = zero, one

            for i in reversed(range(256)):
                bit = bool(n & (1 << i))
                mP, m1P = const_time_swap(mP, m1P, bit)
                mP, m1P = point_double(mP), point_add(mP, m1P, one)
                mP, m1P = const_time_swap(mP, m1P, bit)

            x, z = mP
            inv_z = pow(z, P - 2, P)
            return (x * inv_z) % P

        return _curve25519(
            int.from_bytes(base, "little") & ((1 << 255) - 1),
            int.from_bytes(scalar, "little") & ~7 & ~(128 << 8 * 31) | (64 << 8 * 31),
        ).to_bytes(32, "little")

    @staticmethod
    def argon2_compress(X, Y):
        R = bytes([x ^ y for x, y in zip(X, Y)])
        Q = []
        Z = [None] * 64
        for i in range(0, 64, 8):
            Q.extend(
                PGPussy.argon2_p((
                    R[i * 16 : (i + 1) * 16],
                    R[(i + 1) * 16 : (i + 2) * 16],
                    R[(i + 2) * 16 : (i + 3) * 16],
                    R[(i + 3) * 16 : (i + 4) * 16],
                    R[(i + 4) * 16 : (i + 5) * 16],
                    R[(i + 5) * 16 : (i + 6) * 16],
                    R[(i + 6) * 16 : (i + 7) * 16],
                    R[(i + 7) * 16 : (i + 8) * 16],
                ))
            )
        for i in range(0, 8):
            out = PGPussy.argon2_p((
                Q[i],
                Q[i + 8],
                Q[i + 16],
                Q[i + 24],
                Q[i + 32],
                Q[i + 40],
                Q[i + 48],
                Q[i + 56],
            ))
            for j in range(0, 8):
                Z[i + j * 8] = out[j]
        return bytes([x ^ y for x, y in zip(b"".join(Z), R)])

    @staticmethod
    def argon2_p(S):
        v = [None] * 16
        for i in range(0, 8):
            v[2 * i] = int.from_bytes(S[i][:8], "little")
            v[2 * i + 1] = int.from_bytes(S[i][8:16], "little")
        PGPussy.argon2_g(v, 0, 4, 8, 12)
        PGPussy.argon2_g(v, 1, 5, 9, 13)
        PGPussy.argon2_g(v, 2, 6, 10, 14)
        PGPussy.argon2_g(v, 3, 7, 11, 15)
        PGPussy.argon2_g(v, 0, 5, 10, 15)
        PGPussy.argon2_g(v, 1, 6, 11, 12)
        PGPussy.argon2_g(v, 2, 7, 8, 13)
        PGPussy.argon2_g(v, 3, 4, 9, 14)
        return [v[2 * i].to_bytes(8, "little") + v[2 * i + 1].to_bytes(8, "little") for i in range(0, 8)]

    @staticmethod
    def argon2_g(s, a, b, c, d):
        sa, sb, sc, sd = s[a], s[b], s[c], s[d]
        sa = (sa + sb + 2 * (sa & 0xffffffff) * (sb & 0xffffffff)) & 0xffffffffffffffff
        tmp = sd ^ sa
        sd = (tmp >> 32) | ((tmp & 0xffffffff) << 32)
        sc = (sc + sd + 2 * (sc & 0xffffffff) * (sd & 0xffffffff)) & 0xffffffffffffffff
        tmp = sb ^ sc
        sb = (tmp >> 24) | ((tmp & 0xffffFF) << 40)
        sa = (sa + sb + 2 * (sa & 0xffffffff) * (sb & 0xffffffff)) & 0xffffffffffffffff
        tmp = sd ^ sa
        sd = (tmp >> 16) | ((tmp & 0xffff) << 48)
        sc = (sc + sd + 2 * (sc & 0xffffffff) * (sd & 0xffffffff)) & 0xffffffffffffffff
        tmp = sb ^ sc
        sb = (tmp >> 63) | ((tmp << 1) & 0xffffffffffffffff)
        s[a], s[b], s[c], s[d] = sa, sb, sc, sd

    @staticmethod
    def argon2_hp(X, hash_len):
        tag_bytes = hash_len.to_bytes(4, "little")
        if hash_len <= 64:
            return hashlib.blake2b(tag_bytes + X, digest_size=hash_len).digest()
        buf = b""
        V = hashlib.blake2b(tag_bytes + X).digest()
        buf += V[:32]
        i = hash_len - 32
        while i > 64:
            V = hashlib.blake2b(V).digest()
            buf += V[:32]
            i -= 32
        buf += hashlib.blake2b(V, digest_size=i).digest()
        return buf

    @staticmethod
    def argon2_fill(
        B,
        t,
        segment,
        i,
        typ,
        segment_length,
        H0,
        q,
        parallelism,
        mp,
        iterations,
        version,
    ):
        ct = (typ == 1) or (typ == 2 and t == 0 and segment <= 1)
        if ct:
            pr = []
            counter = 0
            while len(pr) < segment_length:
                counter += 1
                input_block = (
                    t.to_bytes(8, "little")
                    + i.to_bytes(8, "little")
                    + segment.to_bytes(8, "little")
                    + mp.to_bytes(8, "little")
                    + iterations.to_bytes(8, "little")
                    + typ.to_bytes(8, "little")
                    + counter.to_bytes(8, "little")
                    + bytes(968)
                )
                address_block = PGPussy.argon2_compress(
                    bytes(1024),
                    PGPussy.argon2_compress(bytes(1024), input_block),
                )
                for addr_i in range(0, 1024, 8):
                    pr.append((
                        int.from_bytes(address_block[addr_i : addr_i + 4], "little"),
                        int.from_bytes(address_block[addr_i + 4 : addr_i + 8], "little"),
                    ))

        for index in range(0, segment_length):
            j = segment * segment_length + index
            if t == 0 and j < 2:
                B[i][j] = PGPussy.argon2_hp(H0 + j.to_bytes(4, "little") + i.to_bytes(4, "little"), 1024)
                continue

            if ct:
                J1, J2 = pr[index]
            else:
                prev_block = B[i][(j - 1) % q]
                J1 = int.from_bytes(prev_block[:4], "little")
                J2 = int.from_bytes(prev_block[4:8], "little")

            i_prime = i if t == 0 and segment == 0 else J2 % parallelism

            if t == 0:
                if segment == 0 or i == i_prime:
                    ref_area_size = j - 1
                elif index == 0:
                    ref_area_size = segment * segment_length - 1
                else:
                    ref_area_size = segment * segment_length
            elif i == i_prime:
                ref_area_size = q - segment_length + index - 1
            elif index == 0:
                ref_area_size = q - segment_length - 1
            else:
                ref_area_size = q - segment_length

            rel_pos = (J1**2) >> 32
            rel_pos = ref_area_size - 1 - ((ref_area_size * rel_pos) >> 32)
            start_pos = 0

            if t != 0 and segment != 3:
                start_pos = (segment + 1) * segment_length
            j_prime = (start_pos + rel_pos) % q

            new_block = PGPussy.argon2_compress(B[i][(j - 1) % q], B[i_prime][j_prime])
            if t != 0 and version == 0x13:
                new_block = bytes([x ^ y for x, y in zip(B[i][j], new_block)])
            B[i][j] = new_block

        return B[i][segment * segment_length : (segment + 1) * segment_length]

    @staticmethod
    def argon2(
        secret: bytes, salt: bytes, iterations: int, memory: int, parallelism: int, hash_len: int, typ: str, version: int = 0x13
    ) -> bytes:
        if not has_native_argon2 or native_mode:
            ityp = {
                "d": 0,
                "i": 1,
                "id": 2,
            }.get(typ, 0)

            H0 = hashlib.blake2b(
                parallelism.to_bytes(4, "little")
                + hash_len.to_bytes(4, "little")
                + memory.to_bytes(4, "little")
                + iterations.to_bytes(4, "little")
                + version.to_bytes(4, "little")
                + ityp.to_bytes(4, "little")
                + len(secret).to_bytes(4, "little")
                + secret
                + len(salt).to_bytes(4, "little")
                + salt
                + bytes(4)
                + bytes(4)
            ).digest()

            mp = (memory // (4 * parallelism)) * (4 * parallelism)
            q = mp // parallelism
            segment_length = q // 4

            B = [[None] * q for _ in range(0, parallelism)]

            for t in range(0, iterations):
                for segment in range(0, 4):
                    for i in range(0, parallelism):
                        PGPussy.argon2_fill(
                            B,
                            t,
                            segment,
                            i,
                            ityp,
                            segment_length,
                            H0,
                            q,
                            parallelism,
                            mp,
                            iterations,
                            version,
                        )

            BSUM = bytes(1024)
            for i in range(0, parallelism):
                BSUM = bytes([x ^ y for x, y in zip(BSUM, cast(bytes, B[i][q - 1]))])

            return PGPussy.argon2_hp(BSUM, hash_len)

        return _argon2.low_level.hash_secret_raw(
            secret,
            salt,
            iterations,
            memory,
            parallelism,
            hash_len,
            {
                "i": _argon2.low_level.Type.I,
                "d": _argon2.low_level.Type.D,
                "id": _argon2.low_level.Type.ID,
            }.get(typ, _argon2.low_level.Type.I),
            version,
        )

    @staticmethod
    def aes_cbc(key: bytes, iv: bytes, input_text: bytes, decrypt: bool = True) -> bytes:
        assert len(iv) == 16, "invalid IV length"

        f = AES(key).decrypt if decrypt else AES(key).encrypt

        output_text = b""

        if decrypt:
            input_text = iv + input_text
            for i in range(16, len(input_text), 16):
                output_text += bytes([x ^ y for x, y in zip(input_text[i - 16 : i], f(input_text[i : i + 16]))])
        else:
            prev = iv
            for i in range(0, len(input_text), 16):
                prev = f(bytes([x ^ y for x, y in zip(prev, input_text[i : i + 16])]))
                output_text += prev

        return output_text

    @staticmethod
    def aes_cbc_pkcs7(key: bytes, iv: bytes, input_text: bytes, decrypt: bool = True) -> bytes:
        if not decrypt:
            padding = 16 - (len(input_text) % 16)
            input_text = input_text + bytes([padding]) * padding
            return PGPussy.aes_cbc(key, iv, input_text, False)

        output_text = PGPussy.aes_cbc(key, iv, input_text, decrypt)

        padding = output_text[-1]
        assert padding > 0 and padding <= 16, "invalid padding"

        for i in range(0, padding):
            assert output_text[-1 - i] == padding

        return output_text[:-padding]

    @staticmethod
    def ripemd160_rotl(value: int, bits: int) -> int:
        return ((value << bits) | (value >> (32 - bits))) & 0xffffffff

    @staticmethod
    def ripemd160_mix(round_idx: int, x: int, y: int, z: int) -> int:
        if round_idx == 0:
            return x ^ y ^ z
        if round_idx == 1:
            return (x & y) | (~x & z)
        if round_idx == 2:
            return (x | ~y) ^ z
        if round_idx == 3:
            return (x & z) | (y & ~z)
        return x ^ (y | ~z)

    @staticmethod
    def ripemd160(data: bytes) -> bytes:
        state = (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0)
        padded = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + (len(data) * 8).to_bytes(8, "little")

        for offset in range(0, len(padded), 64):
            block = padded[offset : offset + 64]
            words = [int.from_bytes(block[i : i + 4], "little") for i in range(0, 64, 4)]
            la, lb, lc, ld, le = state
            ra, rb, rc, rd, re = state

            for step in range(80):
                round_idx = step // 16
                lt = (
                    PGPussy.ripemd160_rotl(
                        (
                            la
                            + PGPussy.ripemd160_mix(round_idx, lb, lc, ld)
                            + words[constants.RIPEMD160_LEFT_IDX[step]]
                            + constants.RIPEMD160_LEFT_K[round_idx]
                        )
                        & 0xffffffff,
                        constants.RIPEMD160_LEFT_SHIFT[step],
                    )
                    + le
                ) & 0xffffffff
                la, lb, lc, ld, le = le, lt, lb, PGPussy.ripemd160_rotl(lc, 10), ld

                rt = (
                    PGPussy.ripemd160_rotl(
                        (
                            ra
                            + PGPussy.ripemd160_mix(4 - round_idx, rb, rc, rd)
                            + words[constants.RIPEMD160_RIGHT_IDX[step]]
                            + constants.RIPEMD160_RIGHT_K[round_idx]
                        )
                        & 0xffffffff,
                        constants.RIPEMD160_RIGHT_SHIFT[step],
                    )
                    + re
                ) & 0xffffffff
                ra, rb, rc, rd, re = re, rt, rb, PGPussy.ripemd160_rotl(rc, 10), rd

            state = (
                (state[1] + lc + rd) & 0xffffffff,
                (state[2] + ld + re) & 0xffffffff,
                (state[3] + le + ra) & 0xffffffff,
                (state[4] + la + rb) & 0xffffffff,
                (state[0] + lb + rc) & 0xffffffff,
            )

        return b"".join(word.to_bytes(4, "little") for word in state)

    @staticmethod
    def twofish_cbc(key: bytes, iv: bytes, input_text: bytes, decrypt: bool = True) -> bytes:
        assert len(iv) == 16, "invalid IV length"

        f = Twofish(key).decrypt if decrypt else Twofish(key).encrypt

        output_text = b""

        if decrypt:
            input_text = iv + input_text
            for i in range(16, len(input_text), 16):
                output_text += bytes([x ^ y for x, y in zip(input_text[i - 16 : i], f(input_text[i : i + 16]))])
        else:
            prev = iv
            for i in range(0, len(input_text), 16):
                prev = f(bytes([x ^ y for x, y in zip(prev, input_text[i : i + 16])]))
                output_text += prev

        return output_text

    @staticmethod
    def twofish_cbc_pkcs7(key: bytes, iv: bytes, input_text: bytes, decrypt: bool = True) -> bytes:
        if not decrypt:
            padding = 16 - (len(input_text) % 16)
            input_text = input_text + bytes([padding]) * padding
            return PGPussy.twofish_cbc(key, iv, input_text, False)

        output_text = PGPussy.twofish_cbc(key, iv, input_text, decrypt)

        padding = output_text[-1]
        assert padding > 0 and padding <= 16, "invalid padding"

        for i in range(0, padding):
            assert output_text[-1 - i] == padding

        return output_text[:-padding]

    @staticmethod
    def serpent_cbc(key: bytes, iv: bytes, input_text: bytes, decrypt: bool = True) -> bytes:
        assert len(iv) == 16, "invalid IV length"

        f = Serpent(key).decrypt if decrypt else Serpent(key).encrypt

        output_text = b""

        if decrypt:
            input_text = iv + input_text
            for i in range(16, len(input_text), 16):
                output_text += bytes([x ^ y for x, y in zip(input_text[i - 16 : i], f(input_text[i : i + 16]))])
        else:
            prev = iv
            for i in range(0, len(input_text), 16):
                prev = f(bytes([x ^ y for x, y in zip(prev, input_text[i : i + 16])]))
                output_text += prev

        return output_text

    @staticmethod
    def serpent_cbc_pkcs7(key: bytes, iv: bytes, input_text: bytes, decrypt: bool = True) -> bytes:
        if not decrypt:
            padding = 16 - (len(input_text) % 16)
            input_text = input_text + bytes([padding]) * padding
            return PGPussy.serpent_cbc(key, iv, input_text, False)

        output_text = PGPussy.serpent_cbc(key, iv, input_text, decrypt)

        padding = output_text[-1]
        assert padding > 0 and padding <= 16, "invalid padding"

        for i in range(0, padding):
            assert output_text[-1 - i] == padding

        return output_text[:-padding]

    @staticmethod
    def af_merge(split_key: bytes, stripes: int, key_size: int, hash_name: str) -> bytes:
        # found out about this fancy thing today
        view = memoryview(split_key).cast("B")
        expected_len = key_size * stripes
        if len(view) != expected_len:
            raise ValueError(f"split_key length must be {expected_len}, got {len(view)}")

        digest_size = hashlib.new(hash_name).digest_size
        if digest_size <= 0:
            raise ValueError(f"hash algorithm {hash_name!r} has no fixed digest size")

        buf = bytes(key_size)
        for s in range(stripes - 1):
            stripe = view[s * key_size : (s + 1) * key_size]
            xored = (int.from_bytes(stripe, "big") ^ int.from_bytes(buf, "big")).to_bytes(key_size, "big")
            buf = b"".join(
                hashlib.new(hash_name, (i // digest_size).to_bytes(4, "big") + xored[i : i + digest_size]).digest()[
                    : key_size - i
                ]
                for i in range(0, key_size, digest_size)
            )

        last = view[(stripes - 1) * key_size : expected_len]
        return (int.from_bytes(last, "big") ^ int.from_bytes(buf, "big")).to_bytes(key_size, "big")
