#!/usr/bin/env python3
import hashlib
import sys


def le(n: int, size: int) -> bytes:
    return n.to_bytes(size, "little", signed=size == 4 and n < 0)


def varint(n: int) -> bytes:
    if n < 0xfd:
        return le(n, 1)
    if n <= 0xffff:
        return b"\xfd" + le(n, 2)
    if n <= 0xffffffff:
        return b"\xfe" + le(n, 4)
    return b"\xff" + le(n, 8)


def dsha256(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


if len(sys.argv) < 2:
    sys.argv += sys.stdin.read().strip().split("\n")

txs = [
    bytes.fromhex(
        "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff00ffffffff0100000000000000000000000000"
    )
] + [bytes.fromhex(a.strip()) for a in sys.argv[1:]]
level = [dsha256(tx) for tx in txs]
while len(level) > 1:
    if len(level) % 2:
        level.append(level[-1])
    level = [dsha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]

header = (
    (0x20000000).to_bytes(4, "little", signed=True)
    + b"\x00" * 32
    + level[0]
    + (1700000000).to_bytes(4, "little")
    + (0x207fffff).to_bytes(4, "little")
    + (0).to_bytes(4, "little")
)
block = header + varint(len(txs)) + b"".join(txs)
sys.stdout.buffer.write(b"\xf9\xbe\xb4\xd9" + len(block).to_bytes(4, "little") + block)
