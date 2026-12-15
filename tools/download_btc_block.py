import os
import sys
import time
import socket
import hashlib

hashes = sys.argv[1:]
if len(hashes) == 0:
    exit(0)

match os.environ.get("MODE", "btc"):
    case "btc":
        host, port, magic, prefix, version, block_type = (
            "seed.bitcoin.sipa.be",
            8333,
            b"\xf9\xbe\xb4\xd9",
            b"\xf9\xbe\xb4\xd9",
            70015,
            (1 << 30) | 2,
        )
    case "ltc":
        host, port, magic, prefix, version, block_type = (
            "seed-a.litecoin.loshan.co.uk",
            9333,
            b"\xfb\xc0\xb6\xdb",
            b"\xfb\xc0\xb6\xdb",
            70015,
            (1 << 30) | 2,
        )
    case "bch":
        host, port, magic, prefix, version, block_type = (
            "seed.flowee.cash",
            8333,
            b"\xe3\xe1\xf3\xe8",
            b"\xe3\xe1\xf3\xe8",
            70000,
            2,
        )
    case "doge":
        host, port, magic, prefix, version, block_type = (
            "seed.multidoge.org",
            22556,
            b"\xc0\xc0\xc0\xc0",
            b"\xc0\xc0\xc0\xc0",
            70015,
            2,
        )
    case "bsv":
        host, port, magic, prefix, version, block_type = (
            "seed.bitcoinsv.io",
            8333,
            b"\xe3\xe1\xf3\xe8",
            b"\xa1\xa2\xa0\xbe",
            70016,
            2,
        )
    case "name":
        host, port, magic, prefix, version, block_type = (
            "212.51.144.42",
            8334,
            b"\xf9\xbe\xb4\xfe",
            b"\xf9\xbe\xb4\xfe",
            70015,
            (1 << 30) | 2,
        )
    case "testnet3":
        host, port, magic, prefix, version, block_type = (
            "203.132.94.196",
            18333,
            b"\x0b\x11\x09\x07",
            b"\x0b\x11\x09\x07",
            70015,
            (1 << 30) | 2,
        )
    case "testnet4":
        host, port, magic, prefix, version, block_type = (
            "seed.testnet4.wiz.biz",
            48333,
            b"\x1c\x16\x3f\x28",
            b"\x1c\x16\x3f\x28",
            70016,
            (1 << 30) | 2,
        )
    case "testnet5":
        host, port, magic, prefix, version, block_type = (
            "lapis.erisian.com.au",
            18353,
            b"\x46\x49\x56\x45",
            b"\x46\x49\x56\x45",
            70016,
            (1 << 30) | 2,
        )
    case "signet":
        host, port, magic, prefix, version, block_type = (
            "seed.signet.bitcoin.sprovoost.nl",
            38333,
            b"\x0a\x03\xcf\x40",
            b"\x0a\x03\xcf\x40",
            70016,
            (1 << 30) | 2,
        )
    case _:
        print(f"Unknown mode {os.environ.get('MODE', 'btc')}", file=sys.stderr)
        exit(1)

if "ADDR" in os.environ:
    addr = os.environ["ADDR"]
else:
    addr = socket.gethostbyname(host)

print(f"[*] Connecting to {addr}:{port}", file=sys.stderr)

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(3.0)
sock.connect((addr, port))

print("[*] Connected", file=sys.stderr)


def send_msg(cmd, payload):
    sock.send(
        magic
        + cmd.encode("ascii")
        + bytes(12 - len(cmd))
        + len(payload).to_bytes(4, "little")
        + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
        + payload
    )


def recv_msg():
    header = b""
    while len(header) < 24:
        header += sock.recv(24 - len(header))

    assert header[:4] == magic, header
    cmd = header[4:16].decode("ascii").rstrip("\x00")
    length = int.from_bytes(header[16:20], "little")
    checksum = header[20:24]

    if cmd == "extmsg" and length == 0xffffffff:
        header = b""
        while len(header) < 20:
            header += sock.recv(20 - len(header))

        cmd = header[:12].decode("ascii").rstrip("\x00")
        length = int.from_bytes(header[12:20], "little")

    payload = b""
    while len(payload) < length:
        payload += sock.recv(length - len(payload))

    if checksum != bytes(4):
        assert hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] == checksum

    return cmd, payload


def encode_varint(i):
    if i < 0xfd:
        return i.to_bytes(1, "little")
    elif i <= 0xffff:
        return b"\xfd" + i.to_bytes(2, "little")
    elif i <= 0xffffffff:
        return b"\xfe" + i.to_bytes(4, "little")
    elif i <= 0xffffffffffffffff:
        return b"\xff" + i.to_bytes(8, "little")

    raise ValueError()


send_msg(
    "version",
    version.to_bytes(4, "little")
    + (8).to_bytes(8, "little")
    + int(time.time()).to_bytes(8, "little")
    + (8).to_bytes(8, "little")
    + (b"\x00" * 10 + b"\xff\xff" + socket.inet_aton(addr))
    + port.to_bytes(2, "big")
    + (0).to_bytes(8, "little")
    + (b"\x00" * 10 + b"\xff\xff" + socket.inet_aton("0.0.0.0"))
    + (0).to_bytes(2, "big")
    + hashlib.sha256(str(time.time_ns()).encode()).digest()[:8]
    + b"\x00"
    + (0).to_bytes(4, "little")
    + b"\x00",
)

send_msg("verack", b"")

payload = encode_varint(len(hashes))
for h in hashes:
    assert len(h) == 64
    payload += block_type.to_bytes(4, "little") + bytes.fromhex(h)[::-1]

send_msg("getdata", payload)

left = len(hashes)
while True:
    try:
        cmd, payload = recv_msg()
    except Exception:
        break

    if cmd == "block":
        sys.stdout.buffer.write(prefix + len(payload).to_bytes(4, "little") + payload)
        left -= 1
        if left == 0:
            break
    elif cmd == "ping":
        send_msg("pong", payload)
    elif cmd == "version":
        print(f"[*] Remote has version {int.from_bytes(payload[:4], 'little')}", file=sys.stderr)
    elif cmd in ("alert", "verack", "addr", "sendheaders", "sendcmpct", "feefilter"):
        pass
    else:
        print(f"[*] Unknown cmd: {cmd} {payload.hex()}", file=sys.stderr)

sock.close()
