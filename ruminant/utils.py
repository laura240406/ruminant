from .oids import OIDS
from .constants import (
    PGP_HASHES,
    PGP_PUBLIC_KEYS,
    PGP_CIPHERS,
    PGP_AEADS,
    PGP_SIGNATURE_TYPES,
    PGP_S2K_TYPES,
    CXX_OPERATORS,
    RUST_LEGACY_ESCAPES,
    CXX_BUILTIN_TYPES,
    CXX_EXT_BUILTIN_TYPES,
    CXX_STD_ABBREVS,
    RUST_V0_BASIC_TYPES,
    CTR_FIRM_MODULI,
    ZSTD_LL_DIST,
    ZSTD_ML_DIST,
    ZSTD_OF_DIST,
    ZSTD_LL_BASE,
    ZSTD_LL_BITS,
    ZSTD_ML_BASE,
    ZSTD_ML_BITS,
    XXH_PRIME1,
    XXH_PRIME2,
    XXH_PRIME3,
    XXH_PRIME4,
    XXH_PRIME5,
    XXH_MASK,
    DJVU_ZP_TABLE,
)
from .buf import Buf, _decode, UnitException
from .modules import chew
from .module import debug
from .crypto import native_mode
from . import ruminant_types, secrets
import uuid
import xml.etree.ElementTree as ET
import xml.parsers.expat
from datetime import datetime, timezone, timedelta
import zlib
import bz2
import base64
import struct
import json
import tempfile
import re
import lzma
import hashlib
import sys
from typing import Any, cast, BinaryIO, TYPE_CHECKING


# inner part of xml_to_dict
def _xml_to_dict(elem):
    res = {}

    if elem.tag:
        res["tag"] = elem.tag

    if elem.attrib:
        res["attributes"] = elem.attrib

        # attribute special handling
        for k, v in elem.attrib.items():
            match k:
                # Google HDR+ specific attributes
                case (
                    "{http://ns.google.com/photos/1.0/camera/}hdrp_makernote"
                    | "{http://ns.google.com/photos/1.0/camera/}shot_log_data"
                    | "{http://ns.adobe.com/xap/1.0/g/img/}image"
                    | "{http://ns.google.com/photos/1.0/camera/}HdrPlusMakernote"
                ):
                    res["attributes"][k] = chew(base64.b64decode(v))

    if elem.text and len(elem.text.strip()):
        res["text"] = elem.text

        # text special handling
        if elem.tag == "{http://ns.adobe.com/xap/1.0/g/img/}image":
            # adobe adds images as base64 for some reason
            res["text"] = chew(base64.b64decode(res["text"]))
        elif (
            # Android keybox XMLs embed the keys as PEM
            elem.tag in ("PrivateKey", "Certificate") and res.get("attributes", {}).get("format") == "pem"
        ):
            res["text"] = chew(res["text"].strip().encode("utf-8"))

    children = list(elem)
    # recurse
    if len(children):
        res["children"] = [_xml_to_dict(child) for child in children]

    return res


# top level for _xml_to_dict
def xml_to_dict(string, fail=False):
    while len(string):
        try:
            return _xml_to_dict(ET.fromstring(string))
        except ET.ParseError as e:
            if fail:
                raise e

            # remove trailing shit until it works
            string = string[:-1]

    # string was cut until it was empty
    return {}


# read only one XML document from a buf with other stuff trailing it
def read_xml(buf, chunk_size=4096):
    parser = xml.parsers.expat.ParserCreate()
    content = bytearray()
    bak = buf.backup()
    end_pos = None

    try:
        while end_pos is None:
            chunk = buf.read(
                min(
                    buf.unit if buf.unit is not None else 2**64,
                    buf.available(),
                    chunk_size,
                )
            )
            if not chunk:
                break

            base = len(content)
            content.extend(chunk)
            try:
                parser.Parse(chunk, False)
            except xml.parsers.expat.ExpatError as e:
                if e.code in (
                    xml.parsers.expat.errors.codes[xml.parsers.expat.errors.XML_ERROR_JUNK_AFTER_DOC_ELEMENT],
                    xml.parsers.expat.errors.codes[xml.parsers.expat.errors.XML_ERROR_INVALID_TOKEN],
                ):
                    end_pos = base + parser.CurrentByteIndex
                else:
                    raise
        else:
            pass

        if end_pos is None:
            try:
                parser.Parse(b"", True)
            except xml.parsers.expat.ExpatError:
                raise ValueError("No complete XML document found")
            end_pos = len(content)
    finally:
        # undo seeking if anything fails
        buf.restore(bak)

    try:
        # decode xml and do the seeking again
        raw = bytes(content[:end_pos])
        xml_doc = xml_to_dict(raw, True)
        buf.skip(len(raw))
        return xml_doc
    except Exception:
        raise ValueError("No complete XML document found")


# read usual uleb128
def read_varint(buf):
    i = 0
    o = 0
    c = 0x80
    while c & 0x80:
        c = buf.read(1)[0]
        i |= (c & 0x7f) << o
        o += 7

    return i


# read Google Protobufs
def read_protobuf(buf, length, escape=False, decode={}):
    buf.pushunit()
    buf.setunit(length)

    entries = {}
    while buf.unit > 0:
        entry_id = read_varint(buf)

        entry_type = entry_id & 0b111
        entry_id >>= 3

        match entry_type:
            case 0:
                value = read_varint(buf)
            case 1:
                value = buf.ru64l()
            case 2:
                value_length = read_varint(buf)
                value = buf.read(value_length)
            case 5:
                value = buf.ru32l()
            case _:
                break

        # handle the renaming and special decode logic
        if entry_id in decode:
            if isinstance(decode[entry_id], dict):
                # bytes are actually another Protobuf
                value = read_protobuf(Buf(value), len(value), escape, decode[entry_id])
            else:
                match decode[entry_id]:
                    case "utf-8":
                        # bytes are actually UTF-8 string
                        value = value.decode(decode[entry_id])
                    case "float":
                        # bytes are actually floats
                        if isinstance(value, int):
                            value = value.to_bytes(4, "little")

                        value = struct.unpack("<" + "f" * (len(value) >> 2), value)
                        if len(value) == 1:
                            value = value[0]
                    case "double":
                        # bytes are actually doubles
                        if isinstance(value, int):
                            value = value.to_bytes(8, "little")

                        value = struct.unpack("<" + "d" * (len(value) >> 3), value)
                        if len(value) == 1:
                            value = value[0]
                    case "s32":
                        # bytes are actually a signed int
                        if value >> 31:
                            value = -((value ^ 0xffffffff) + 1)
                    case "s64":
                        # bytes are actually a signed long
                        if value >> 63:
                            value = -((value ^ 0xffffffffffffffff) + 1)
                    case "u8":
                        # bytes are actually u8s
                        value = [int.from_bytes(value[i : i + 1], "little") for i in range(0, len(value))]
                    case "u16":
                        # bytes are actually u16s
                        value = [int.from_bytes(value[i : i + 2], "little") for i in range(0, len(value), 2)]
                    case "u32":
                        # bytes are actually u32s
                        value = [int.from_bytes(value[i : i + 4], "little") for i in range(0, len(value), 4)]
                    case "u64":
                        # bytes are actually u64s
                        value = [int.from_bytes(value[i : i + 8], "little") for i in range(0, len(value), 8)]
                    case "i8":
                        # bytes are actually i8s
                        value = [int.from_bytes(value[i : i + 1], "little", signed=True) for i in range(0, len(value))]
                    case "i16":
                        # bytes are actually i16s
                        value = [int.from_bytes(value[i : i + 2], "little", signed=True) for i in range(0, len(value), 2)]
                    case "i32":
                        # bytes are actually i32s
                        value = [int.from_bytes(value[i : i + 4], "little", signed=True) for i in range(0, len(value), 4)]
                    case "i64":
                        # bytes are actually i64s
                        value = [int.from_bytes(value[i : i + 8], "little", signed=True) for i in range(0, len(value), 8)]
                    case _:
                        # unknown decode type, shouldn't happen
                        if escape:
                            value = value.hex()
        elif escape and isinstance(value, bytes):
            # escape bytes so it can be in a json object
            value = value.hex()

        if entry_id in decode.get("keys", {}):
            # rename entry id to something more readable
            entry_id = decode["keys"][entry_id]

        if entry_id in entries:
            # make an entry a list if it appears more than once
            if not isinstance(entries[entry_id], list):
                entries[entry_id] = [entries[entry_id]]

            entries[entry_id].append(value)
        else:
            entries[entry_id] = value

    buf.skipunit()
    buf.popunit()

    return entries


# safely convert a blob to a UUID or as hex if it's not 16 bytes
def to_uuid(blob):
    try:
        return str(uuid.UUID(bytes=blob))
    except ValueError:
        return blob.hex()


# safely convert ISO container date to isoformat and handle overflow
def mp4_time_to_iso(mp4_time):
    mp4_epoch = datetime(1904, 1, 1, tzinfo=timezone.utc)
    try:
        dt = mp4_epoch + timedelta(seconds=mp4_time)
        return dt.isoformat()
    except OverflowError:
        # don't panic, just return fallback stringified value
        return "??? - " + str(mp4_time)


# stream deflate compressed data from src to dst
def stream_deflate(src, dst, compressed_size, chunk_size=1 << 24, revert=False, context=b""):
    remaining = compressed_size
    decompressor = zlib.decompressobj(-zlib.MAX_WBITS, zdict=context)

    while remaining > 0:
        chunk = src.read(min(chunk_size, remaining))
        if len(chunk) == 0:
            break

        dst.write(decompressor.decompress(chunk))
        remaining -= len(chunk)

    flushed = decompressor.flush()
    if flushed:
        dst.write(flushed)

    if revert:
        src.seek(src.tell() - len(decompressor.unused_data))


# stream bzip2 compressed data from src to dst
def stream_bzip2(src, dst, compressed_size, chunk_size=1 << 24):
    remaining = compressed_size
    decompressor = bz2.BZ2Decompressor()

    while remaining > 0:
        chunk = src.read(min(chunk_size, remaining))
        if len(chunk) == 0:
            break

        dst.write(decompressor.decompress(chunk))
        remaining -= len(chunk)

    src.seek(-len(decompressor.unused_data), 1)


# stream compressed data from src to dst, decoded by the passed decompressor
def stream_generic(decompressor, src, dst, compressed_size, chunk_size=1 << 24):
    remaining = compressed_size

    while remaining > 0:
        chunk = src.read(min(chunk_size, remaining))
        if len(chunk) == 0:
            break

        dst.write(decompressor.decompress(chunk))
        remaining -= len(chunk)

    src.seek(-len(decompressor.unused_data), 1)


# just copy stream
def dd(src, dst, size, chunk_size=1 << 24):
    while size > 0:
        chunk = src.read(min(chunk_size, size))
        if len(chunk) == 0:
            break

        dst.write(chunk)
        size -= len(chunk)


# stream zlib compressed data from src to dst
def stream_zlib(src, dst, compressed_size, chunk_size=1 << 24, revert=False):
    remaining = compressed_size
    decompressor = zlib.decompressobj()

    while remaining > 0:
        chunk = src.read(min(chunk_size, remaining))
        if len(chunk) == 0:
            break

        dst.write(decompressor.decompress(chunk))
        remaining -= len(chunk)

    flushed = decompressor.flush()
    if flushed:
        dst.write(flushed)

    if revert:
        src.seek(src.tell() - len(decompressor.unused_data))


# stream xz compressed data from src to dst
def stream_xz(src, dst, compressed_size, chunk_size=1 << 24):
    remaining = compressed_size
    decompressor = lzma.LZMADecompressor()

    while remaining > 0:
        chunk = src.read(min(chunk_size, remaining))
        if len(chunk) == 0:
            break

        dst.write(decompressor.decompress(chunk))
        remaining -= len(chunk)

    src.seek(-len(decompressor.unused_data), 1)


# read a DER encoded OID
def read_oid(buf, limit=-1):
    oid = []
    c = buf.ru8()
    oid.append(c // 40)
    oid.append(c % 40)

    i = 0
    while buf.unit > 0 and limit != 0:
        c = buf.ru8()
        i <<= 7
        i |= c & 0x7f

        if not c & 0x80:
            oid.append(i)
            i = 0

        limit -= 1

    return lookup_oid(oid)


# read DER encoded data
def read_der(buf):
    data = {}

    # read tag and extract flags
    tag = buf.ru8()
    constructed = bool((tag >> 5) & 0x01)

    # read long tag
    if tag & 0x1f == 0x1f:
        c = 0x80
        while c & 0x80:
            c = buf.ru8()
            tag <<= 7
            tag |= c & 0x7f

    # read length
    length = buf.ru8()
    if length & 0x80:
        # read long length
        length = int.from_bytes(buf.read(length & 0x7f), "big")

    buf.pushunit()
    buf.setunit(length)

    data["type"] = None
    data["length"] = length

    # process tag type
    match tag:
        case 0x01:
            data["type"] = "BOOLEAN"
            data["value"] = bool(buf.ru8())
        case 0x02 | 0x0a:
            data["type"] = ["INTEGER", "ENUMERATED"][tag >> 3]
            data["value"] = int.from_bytes(buf.readunit(), "big", signed=True)
        case 0x03:
            data["type"] = "BIT STRING"
            skip = buf.ru8()
            bit_length = (length - 1) * 8 - skip

            if skip % 8 == 0:
                # guess whether a BIT STRING that has a 8 bit aligned length actually contains nested DER
                nested = True
                with buf:
                    try:
                        # read the tag
                        if buf.ru8() & 0x1f == 0x1f:
                            c = 0x80
                            while c & 0x80:
                                c = buf.ru8()

                        # read the length
                        length = buf.ru8()
                        if length & 0x80:
                            length = int.from_bytes(buf.read(length & 0x7f), "big")

                        # check the length
                        assert buf.unit == length
                    except Exception:
                        # no nested DER :(
                        nested = False

                if nested:
                    # read nested DER
                    with buf.subunit():
                        data["value"] = read_der(buf)
                else:
                    # nah, just hex
                    data["value"] = hex(int.from_bytes(buf.readunit(), "big"))[2:].zfill((bit_length + 3) // 4)
            else:
                # unaligned, save as bits
                data["value"] = hex(int.from_bytes(buf.readunit(), "big") >> skip)[2:].zfill((bit_length + 3) // 4)
        case 0x04:
            data["type"] = "OCTET STRING"

            nested = True
            with buf:
                try:
                    # once again try to detect nested DER
                    if buf.ru8() & 0x1f == 0x1f:
                        c = 0x80
                        while c & 0x80:
                            c = buf.ru8()

                    length = buf.ru8()
                    if length & 0x80:
                        length = int.from_bytes(buf.read(length & 0x7f), "big")

                    assert buf.unit == length
                except Exception:
                    nested = False

            if nested:
                # you know the drill
                with buf.subunit():
                    data["value"] = read_der(buf)
            else:
                data["value"] = buf.readunit().hex()
        case 0x05:
            data["type"] = "NULL"
            data["value"] = None
        case 0x06:
            data["type"] = "OBJECT IDENTIFIER"
            data["value"] = read_oid(buf)
        case 0x0c:
            data["type"] = "UTF8String"
            data["value"] = buf.readunit().decode("utf-8")
        case 0x10 | 0x11 | 0x30 | 0x31:
            data["type"] = ["SEQUENCE", "SET"][tag & 0x01]
        case 0x13 | 0x14 | 0x16:
            # many funny names for ASCII for some reason
            data["type"] = {
                0x13: "PrintableString",
                0x14: "T61String",
                0x16: "IA5String",
            }[tag]

            data["value"] = buf.readunit().decode("ascii")
        case 0x17:
            data["type"] = "UTCTime"

            dt = datetime.strptime(buf.readunit().decode("ascii")[:-1], "%y%m%d%H%M%S")

            # years are sometimes broken for some fucking reason
            if dt.year < 1950:
                dt = dt.replace(year=dt.year + 100)

            data["value"] = dt.isoformat()
        case 0x18:
            data["type"] = "GeneralizedTime"

            time_string = buf.readunit().decode("ascii")[:-1]
            if "." in time_string:
                # time can be more precise
                main_time, fraction = time_string.split(".", 1)
                fraction = (fraction + "000000")[:6]
                data["value"] = (
                    datetime
                    .strptime(main_time, "%Y%m%d%H%M%S")
                    .replace(microsecond=int(fraction))
                    .isoformat(timespec="microseconds")
                    + "Z"
                )
            else:
                data["value"] = datetime.strptime(time_string, "%Y%m%d%H%M%S").isoformat()
        case 0x1e:
            data["type"] = "BMPString"
            data["value"] = buf.readunit().decode("utf-16be")
        case _:
            data["type"] = f"UNKNOWN ({hex(tag)})"

    if tag >= 0x80 and tag <= 0xbe:
        # X509 specific tags
        data["type"] = f"X509 [{tag & 0x0f}]"

        if not constructed:
            # read content of the tag
            content = buf.readunit()

            if tag & 0x0f in (0x02, 0x06):
                # some are text
                data["value"] = content.decode("latin-1")
            else:
                # some aren't
                data["value"] = content.hex()

    if constructed:
        # read nested DER entries if the tag is constructed
        data["value"] = []
        while buf.unit > 0:
            data["value"].append(read_der(buf))

    if (
        data["type"] == "SEQUENCE"
        and "value" in data
        and len(data["value"]) == 2
        and data["value"][0]["type"] == "OBJECT IDENTIFIER"
        and data["value"][1]["type"] == "OCTET STRING"
        and data["value"][0]["value"]["raw"] == "1.3.6.1.4.1.11129.2.1.30"
    ):
        # Android Google specific attestation field, which contains information about the device
        data["value"][1]["parsed"] = read_cbor(Buf(bytes.fromhex(data["value"][1]["value"])))

    buf.skipunit()
    buf.popunit()

    return data


# lookup OID in the database
def lookup_oid(oid):
    data = {}
    data["raw"] = ".".join([str(x) for x in oid])

    tree = []
    # start at root
    root = OIDS
    # walk OID database to collect names
    for i in oid:
        if i in root:
            tree.append(root[i]["name"])
            root = root[i]["children"]
        else:
            # no more leaves
            tree.append("?")
            root = {}

    data["tree"] = tree
    if tree[-1] != "?":
        # if the OID path ends in a known name, add it
        data["name"] = tree[-1]

    return data


# do zlib decompression for PDF files since Adobe is fucking insane
def zlib_decompress(content):
    try:
        # please just work
        return zlib.decompress(content)
    except Exception:
        try:
            # okay maybe now?
            return zlib.decompressobj().decompress(content)
        except Exception:
            decomp = zlib.decompressobj(zlib.MAX_WBITS | 32)

            # a fuck it
            data = b""
            for c in content:
                # WHAT THE FUCK ADOBE
                try:
                    data += decomp.decompress(bytes([c]))
                except Exception:
                    pass

            return data


# stuff that actually belongs to Buf but is here to prevent circular import stuff
def decode(*args, **kwargs):
    return _decode(*args, **kwargs)


# lookup name in a dict or present a fallback string
def unraw(i, width, choices, short=False):
    if short:
        # short form, just a string
        return choices.get(i, f"Unknown (0x{hex(i)[2:].zfill(width * 2)})")
    else:
        # long form that includes raw value
        return {"raw": i, "name": choices.get(i, "Unknown")}


# read big integer for PGP
def read_pgp_mpi(buf):
    bit_length = buf.ru16()
    return int.from_bytes(buf.read((bit_length + 7) // 8), "big") & ((1 << bit_length) - 1)


# read PGP hashed/unhashed subpacket
def read_pgp_subpacket(buf):
    packet = {}

    length = buf.ru8()
    if length >= 192 and length < 255:
        length = ((length - 192) << 8) + buf.ru8() + 192
    elif length == 255:
        length = buf.ru32()

    buf.pushunit()
    buf.setunit(length)

    packet["length"] = length

    typ = buf.ru8()
    packet["type"] = None

    data = {}
    packet["data"] = data

    match typ & 0x7f:
        case 0x02:
            packet["type"] = "Signature Creation Time"
            data["time"] = datetime.fromtimestamp(buf.ru32(), timezone.utc).isoformat()
        case 0x03:
            packet["type"] = "Signature Expiration Time"
            data["expiration-offset"] = buf.ru32()
        case 0x04:
            packet["type"] = "Expiration Time"
            data["expiration-offset"] = buf.ru32()
        case 0x05:
            packet["type"] = "Trust Signature"
            data["depth"] = buf.ru8()
            data["trust"] = buf.ru8()
        case 0x09:
            packet["type"] = "Key Expiration Time"
            data["expiration-offset"] = buf.ru32()
        case 0x0b:
            packet["type"] = "Preferred Symmetric Algorithms"

            data["algorithms"] = []
            while buf.unit > 0:
                data["algorithms"].append(unraw(buf.ru8(), 1, PGP_CIPHERS, True))
        case 0x10:
            packet["type"] = "Issuer"
            data["key-id"] = buf.rh(8)
        case 0x14:
            packet["type"] = "Notation Data"
            data["flags"] = {
                "raw": buf.ph(4),
                "human-readable": bool(buf.ru32l() & 0x80),
            }

            name_length = buf.ru16()
            value_length = buf.ru16()

            data["name"] = buf.rs(name_length)

            if data["flags"]["human-readable"]:
                data["value"] = buf.rs(value_length)
            else:
                data["value"] = buf.rh(value_length)
        case 0x15:
            packet["type"] = "Preferred Hash Algorithms"

            data["algorithms"] = []
            while buf.unit > 0:
                data["algorithms"].append(unraw(buf.ru8(), 1, PGP_HASHES, True))
        case 0x16:
            packet["type"] = "Preferred Compression Algorithms"

            data["algorithms"] = []
            while buf.unit > 0:
                data["algorithms"].append(unraw(buf.ru8(), 1, {0: "Uncompressed", 1: "ZIP", 2: "ZLIB", 3: "BZip2"}, True))
        case 0x17:
            packet["type"] = "Key Server Preferences"
            flags = buf.read(buf.unit)
            data["flags"] = {"raw": flags.hex(), "no-modify": bool(flags[0] & 0x80)}
        case 0x18:
            packet["type"] = "Preferred Key Server"
            data["uri"] = buf.readunit().decode("utf-8")
        case 0x19:
            packet["type"] = "Primary User ID"
            data["is-primary-user-id"] = bool(buf.ru8())
        case 0x1a:
            packet["type"] = "Policy URI"
            data["uri"] = buf.readunit().decode("utf-8")
        case 0x1b:
            packet["type"] = "Key Flags"
            data["flags"] = unpack_flags(
                buf.ru8(),
                (
                    (0, "can-certify-user-id"),
                    (1, "can-sign-data"),
                    (2, "can-encrypt-communication"),
                    (3, "can-encrypt-storage"),
                    (4, "key-is-split"),
                    (5, "can-authenticate"),
                    (6, "key-is-shared"),
                ),
            )
        case 0x1c:
            packet["type"] = "Signer's User ID"
            data["fingerprint"] = buf.rs(buf.unit)
        case 0x1d:
            packet["type"] = "Reason for Revocation"
            data["reason"] = unraw(
                buf.ru8(),
                1,
                {
                    0: "No reason specified",
                    1: "Key is superseded",
                    2: "Key material has been compromised",
                    3: "Key is retired and no longer used",
                    32: "User ID information is no longer valid",
                },
                True,
            )
            data["reason-message"] = buf.readunit().decode("utf-8")
        case 0x1e:
            packet["type"] = "Features"

            data["flags"] = unpack_flags(int.from_bytes(buf.read(buf.unit), "little"), ((0, "seipd-v1"), (3, "seipd-v2")))
        case 0x20:
            packet["type"] = "Embedded Signature"
            data["embedded-packet"] = _read_pgp(buf, fake=(2, buf.unit))
        case 0x21:
            packet["type"] = "Issuer Fingerprint"

            data["version"] = buf.ru8()
            match data["version"]:
                case 4 | 6:
                    data["fingerprint"] = buf.rh(buf.unit)
                case _:
                    packet["unknown"] = True
        case 0x22:
            packet["type"] = "Preferred AEAD Algorithms"

            data["algorithms"] = []
            while buf.unit > 0:
                data["algorithms"].append(unraw(buf.ru8(), 1, PGP_AEADS, True))
        case _:
            if typ & 0x7f >= 100:
                packet["type"] = f"Private (0x{hex(typ)[2:].zfill(2)})"
                packet["content"] = buf.readunit().hex()
            else:
                packet["type"] = f"Unknown (0x{hex(typ)[2:].zfill(2)})"
                packet["unknown"] = True

    buf.skipunit()
    buf.popunit()

    return packet


def _read_pgp(buf, fake=None):
    packet = {}

    if fake is None:
        tag = buf.ru8()
        if tag & 0b01000000:
            tag = tag & 0b00111111

            length = buf.ru8()
            if length >= 192 and length < 255:
                length = ((length - 192) << 8) + buf.ru8() + 192
            elif length == 255:
                length = buf.ru32()
        else:
            packet["old"] = True
            length_type = tag & 0b00000011
            tag = (tag & 0b00111100) >> 2

            match length_type:
                case 0:
                    length = buf.ru8()
                case 1:
                    length = buf.ru16()
                case 2:
                    length = buf.ru32()
                case 3:
                    length = buf.unit
    else:
        tag, length = fake

    buf.pushunit()
    buf.setunit(length)

    packet["length"] = length

    data = {}
    packet["tag"] = None
    packet["data"] = data
    match tag:
        case 0x01:
            packet["tag"] = "Public Key Encrypted Session Key"
            data["version"] = buf.ru8()

            algorithm = None
            match data["version"]:
                case 3:
                    data["key-id"] = buf.rh(8)

                    algorithm = buf.ru8()
                    data["public-key-algorithm"] = unraw(algorithm, 1, PGP_PUBLIC_KEYS, True)
                case 6:
                    buf.pasunit(buf.ru8())

                    data["key-version"] = buf.ru8()
                    data["key-id"] = buf.rh({4: 20, 6: 32}.get(data["key-version"], buf.unit))

                    buf.sapunit()

                    algorithm = buf.ru8()
                    data["public-key-algorithm"] = unraw(algorithm, 1, PGP_PUBLIC_KEYS, True)
                case _:
                    packet["unknown"] = True

            match algorithm:
                case 0x01 | 0x02:
                    data["session-key"] = {"c": read_pgp_mpi(buf)}
                case 0x12:
                    data["session-key"] = {"point": read_pgp_mpi(buf), "key": buf.rh(buf.ru8())}
                case 0x19 | 0x1a:
                    data["session-key"] = {}
                    data["session-key"]["public-key"] = buf.rh(32 if algorithm == 0x19 else 56)

                    buf.pasunit(buf.ru8())

                    if data["version"] == 3:
                        data["session-key"]["algorithm"] = unraw(buf.ru8(), 1, PGP_CIPHERS, True)

                    data["session-key"]["key"] = buf.rh(buf.unit)

                    buf.sapunit()
                case _:
                    data["session-key"] = {"raw": buf.rh(buf.unit), "unknown": True}
        case 0x02:
            packet["tag"] = "Signature"
            data["version"] = buf.ru8()

            algorithm = None
            match data["version"]:
                case 3:
                    buf.skip(1)
                    data["type"] = unraw(buf.ru8(), 1, PGP_SIGNATURE_TYPES, True)
                    data["created-at"] = datetime.fromtimestamp(buf.ru32(), timezone.utc).isoformat()

                    data["key-id"] = buf.rh(8)

                    algorithm = buf.ru8()
                    data["public-key-algorithm"] = unraw(algorithm, 1, PGP_PUBLIC_KEYS, True)

                    data["hash-algorithm"] = unraw(buf.ru8(), 1, PGP_HASHES, True)
                    data["hash-prefix"] = buf.rh(2)
                case 4 | 6:
                    data["type"] = unraw(buf.ru8(), 1, PGP_SIGNATURE_TYPES, True)

                    algorithm = buf.ru8()
                    data["public-key-algorithm"] = unraw(algorithm, 1, PGP_PUBLIC_KEYS, True)

                    data["hash-algorithm"] = unraw(buf.ru8(), 1, PGP_HASHES, True)

                    buf.pushunit()
                    buf.setunit(buf.ru16())

                    data["hashed-subpackets"] = []
                    while buf.unit > 0:
                        data["hashed-subpackets"].append(read_pgp_subpacket(buf))

                    buf.skipunit()
                    buf.popunit()

                    buf.pushunit()
                    buf.setunit(buf.ru16())

                    data["unhashed-subpackets"] = []
                    while buf.unit > 0:
                        data["unhashed-subpackets"].append(read_pgp_subpacket(buf))

                    buf.skipunit()
                    buf.popunit()

                    data["hash-prefix"] = buf.rh(2)

                    if data["version"] == 6:
                        data["salt"] = buf.rh(buf.ru8())
                case _:
                    packet["unknown"] = True
            match algorithm:
                case 0x01 | 0x02 | 0x03:
                    data["signature"] = {"c": read_pgp_mpi(buf)}
                case 0x11 | 0x13 | 0x16:
                    data["signature"] = {"r": read_pgp_mpi(buf), "s": read_pgp_mpi(buf)}
                case 0x1b:
                    data["signature"] = {"rs": buf.rh(64)}
                case 0x1c:
                    data["signature"] = {"rs": buf.rh(117)}
                case _:
                    data["signature"] = {"unknown": True}
        case 0x03:
            packet["tag"] = "Symmetric Key Encrypted Session Key"
            data["version"] = buf.ru8()

            match data["version"]:
                case 4:
                    data["algorithm"] = unraw(buf.ru8(), 1, PGP_S2K_TYPES, True)

                    match data["algorithm"]["raw"]:
                        case 0:
                            data["hash-algorithm"] = unraw(buf.ru8(), 1, PGP_HASHES, True)
                        case 1:
                            data["hash-algorithm"] = unraw(buf.ru8(), 1, PGP_HASHES, True)
                            data["salt"] = buf.rh(8)
                        case 3:
                            data["hash-algorithm"] = unraw(buf.ru8(), 1, PGP_HASHES, True)
                            data["salt"] = buf.rh(8)
                            c = buf.ru8()
                            data["count"] = (16 + (c & 0x0f)) << ((c >> 4) + 6)
                        case 4:
                            data["salt"] = buf.rh(16)
                            data["t"] = buf.ru8()
                            data["p"] = buf.ru8()
                            c = buf.ru8()
                            data["memory"] = ((16 + (c & 0x0f)) << ((c >> 4) + 6)) * 1024
                        case _:
                            packet["unknown"] = True
                case _:
                    packet["unknown"] = True
        case 0x04:
            packet["tag"] = "One-pass Signature"
            data["version"] = buf.ru8()

            match data["version"]:
                case 3:
                    data["type"] = unraw(buf.ru8(), 1, PGP_SIGNATURE_TYPES, True)
                    data["hash-algorithm"] = unraw(buf.ru8(), 1, PGP_HASHES, True)
                    data["public-key-algorithm"] = unraw(buf.ru8(), 1, PGP_PUBLIC_KEYS, True)
                    data["key-id"] = buf.rh(8)
                    data["nested"] = buf.ru8() == 0
                case _:
                    packet["unknown"] = True
        case 0x05 | 0x06 | 0x07 | 0x0e:
            packet["tag"] = {
                0x05: "Secret Key",
                0x06: "Public Key",
                0x07: "Secret Subkey",
                0x0e: "Public Subkey",
            }[tag]
            data["version"] = buf.ru8()

            secret = {0x05: True, 0x06: False, 0x07: True, 0x0e: False}[tag]

            algorithm = None
            match data["version"]:
                case 3:
                    data["created-at"] = datetime.fromtimestamp(buf.ru32(), timezone.utc).isoformat()
                    data["expiry-days"] = buf.ru16()
                    algorithm = buf.ru8()

                    data["algorithm"] = unraw(algorithm, 1, PGP_PUBLIC_KEYS, True)
                case 4:
                    data["created-at"] = datetime.fromtimestamp(buf.ru32(), timezone.utc).isoformat()
                    algorithm = buf.ru8()

                    data["algorithm"] = unraw(algorithm, 1, PGP_PUBLIC_KEYS, True)
                case 5:
                    # https://datatracker.ietf.org/doc/draft-ietf-openpgp-rfc4880bis/
                    data["created-at"] = datetime.fromtimestamp(buf.ru32(), timezone.utc).isoformat()
                    algorithm = buf.ru8()

                    data["algorithm"] = unraw(algorithm, 1, PGP_PUBLIC_KEYS, True)
                    data["key-length"] = buf.ru32()
                case 6:
                    data["created-at"] = datetime.fromtimestamp(buf.ru32(), timezone.utc).isoformat()
                    algorithm = buf.ru8()

                    data["algorithm"] = unraw(algorithm, 1, PGP_PUBLIC_KEYS, True)
                    data["key-length"] = buf.ru32()
                case _:
                    packet["unknown"] = True

            match algorithm:
                case 0x01 | 0x02 | 0x03:
                    data["key"] = {"n": read_pgp_mpi(buf), "e": read_pgp_mpi(buf)}
                case 0x08:
                    data["key"] = {"oid": read_oid(buf, buf.ru8() - 1), "point": read_pgp_mpi(buf), "kyber-length": buf.ru32()}
                    data["key"]["kyber"] = buf.rh(data["key"]["kyber-length"])
                case 0x10:
                    data["key"] = {
                        "p": read_pgp_mpi(buf),
                        "g": read_pgp_mpi(buf),
                        "y": read_pgp_mpi(buf),
                    }
                case 0x11:
                    data["key"] = {
                        "p": read_pgp_mpi(buf),
                        "q": read_pgp_mpi(buf),
                        "g": read_pgp_mpi(buf),
                        "y": read_pgp_mpi(buf),
                    }
                case 0x12:
                    data["key"] = {
                        "oid": read_oid(buf, buf.ru8() - 1),
                        "point": read_pgp_mpi(buf),
                    }

                    length = buf.ru8()
                    buf.skip(1)
                    data["key"]["kdf-hash-function"] = unraw(buf.ru8(), 1, PGP_HASHES, True)
                    data["key"]["kdf-cipher"] = unraw(buf.ru8(), 1, PGP_CIPHERS, True)

                    if length > 3:
                        data["key"]["sender"] = buf.rs(32)
                        data["key"]["fingerprint"] = buf.rh(length - 35)
                case 0x13 | 0x16:
                    data["key"] = {
                        "oid": read_oid(buf, buf.ru8() - 1),
                        "point": read_pgp_mpi(buf),
                    }
                case 0x19:
                    data["key"] = {"point": buf.rh(32)}
                case 0x1a:
                    data["key"] = {"point": buf.rh(56)}
                case 0x1b:
                    data["key"] = {"point": buf.rh(32)}
                case 0x1c:
                    data["key"] = {"point": buf.rh(57)}
                case _:
                    packet["unknown"] = True

            if secret:
                s2k_usage = buf.ru8()
                data["s2k-usage"] = unraw(s2k_usage, 1, {0: "Unencrypted", 253: "AEAD", 254: "CFB", 255: "MalleableCFB"}, True)
        case 0x08:
            packet["tag"] = "Compressed Data"

            method = buf.ru8()
            data["method"] = unraw(method, 1, {0: "Uncompressed", 1: "ZIP", 2: "ZLIB", 3: "BZip2"}, True)

            content = buf.readunit()
            match method:
                case 0:
                    pass
                case 1:
                    decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                    content = decompressor.decompress(content) + decompressor.flush()
                case 2:
                    content = zlib.decompress(content)
                case 3:
                    content = bz2.decompress(content)
                case _:
                    content = None

            if content is not None:
                cbuf = Buf(content)

                data["content"] = []
                while cbuf.available() > 0:
                    data["content"].append(read_pgp(cbuf))
            else:
                data["unknown"] = True
        case 0x09:
            packet["tag"] = "Symmetrically Encrypted Data"
        case 0x0a:
            packet["tag"] = "Marker"
            data["valid"] = buf.unit == 3 and buf.peek(3) == b"PGP"

            if not data["valid"]:
                with buf.subunit():
                    data["blob"] = chew(buf, blob_mode=True)
        case 0x0b:
            packet["tag"] = "Literal Data"
            data["format"] = buf.read(1).decode("latin-1")
            data["date"] = datetime.fromtimestamp(buf.ru32(), timezone.utc).isoformat()

            match data["format"]:
                case "t" | "b":
                    try:
                        bak = buf.backup()
                        data["filename"] = buf.rs(buf.ru8())
                        data["content"] = buf.rs(buf.unit)
                    except UnitException:
                        buf.restore(bak)
                        data["content"] = buf.rh(buf.unit)
                case "\x00":
                    content = buf.read(min(buf.unit, buf.available()))

                    if content.startswith(b'{"body"'):
                        i = 0
                        while content[i] != 0x0a:
                            i += 1

                        data["content"] = {}
                        data["content"]["json"] = json.loads(content[:i].replace(b"\x1f", b"").decode("utf-8"))
                        data["content"]["signature"] = read_pgp(Buf(content[i + 1 :]))
                    else:
                        data["content"] = content.hex()
                case _:
                    packet["unknown"] = True
        case 0x0d:
            packet["tag"] = "User ID"
            data["user-id"] = buf.rs(buf.unit)
        case 0x12:
            packet["tag"] = "Symmetrically Encrypted and Integrity Protected Data"
            data["version"] = buf.ru8()

            match data["version"]:
                case 0x01:
                    data["encrypted-length"] = buf.unit
                    buf.skipunit()
                case 0x02:
                    data["algorithm"] = unraw(buf.ru8(), 1, PGP_CIPHERS, True)
                    data["aead"] = unraw(buf.ru8(), 1, PGP_AEADS, True)
                    data["chunk-size"] = 1 << (buf.ru8() + 6)
                    data["salt"] = buf.rh(32)

                    data["encrypted-length"] = buf.unit
                    buf.skipunit()
                case _:
                    packet["unknown"] = True
        case 0x14:
            # https://datatracker.ietf.org/doc/html/draft-ietf-openpgp-rfc4880bis-05#page-62
            packet["tag"] = "AEAD Encrypted Data Packet"

            data["cipher"] = unraw(buf.ru8(), 1, PGP_CIPHERS, True)
            data["aead"] = unraw(buf.ru8(), 1, PGP_AEADS, True)
            data["chunk-size"] = 1 << (buf.ru8() + 6)

            data["encrypted-length"] = buf.unit
            buf.skipunit()
        case _:
            packet["tag"] = f"Unknown (0x{hex(tag)[2:].zfill(2)})"
            packet["unknown"] = True

    buf.skipunit()
    buf.popunit()

    return packet


def read_pgp(buf):
    buf.pushunit()
    buf.setunit(buf.available() if buf.unit is None else buf.unit)

    data = _read_pgp(buf)

    buf.popunit()

    return data


def read_cbor(buf):
    cmd = buf.ru8()
    major, minor = cmd >> 5, cmd & 0x1f

    if minor == 24:
        minor = buf.ru8()
    elif minor == 25:
        if major == 7:
            minor = buf.rf16()
        else:
            minor = buf.ru16()
    elif minor == 26:
        if major == 7:
            minor = buf.rf32()
        else:
            minor = buf.ru32()
    elif minor == 27:
        if major == 7:
            minor = buf.rf64()
        else:
            minor = buf.ru64()
    elif minor == 31:
        if major == 7:
            raise ValueError("CBOR indefinite length end outside of indefinite length context")
        else:
            minor = None
    elif minor > 27:
        raise ValueError(f"Malformed CBOR: {(major, minor)}")

    match major:
        case 0:
            value = minor
        case 1:
            value = -1 - minor
        case 2:
            if minor is None:
                chunks = b""

                while True:
                    if buf.pu8() == 0xff:
                        buf.skip(1)
                        break

                    chunk = read_cbor(buf)
                    chunks += bytes.fromhex(chunk)

                value = chunks.hex()
            else:
                value = buf.rh(minor)

            try:
                buf2 = Buf(bytes.fromhex(value))
                data = read_cbor(buf2)
                assert buf2.available() == 0
                value = data
            except Exception:
                data = chew(bytes.fromhex(value))
                if data["type"] not in ("unknown", "empty", "error"):
                    value = data
        case 3:
            if minor is None:
                value = ""

                while True:
                    if buf.pu8() == 0xff:
                        buf.skip(1)
                        break

                    value += read_cbor(buf)
            else:
                value = buf.rs(minor)
        case 4:
            value = []

            if minor is None:
                while True:
                    if buf.pu8() == 0xff:
                        buf.skip(1)
                        break

                    value.append(read_cbor(buf))
            else:
                for i in range(0, minor):
                    value.append(read_cbor(buf))
        case 5:
            value = {}

            if minor is None:
                while True:
                    if buf.pu8() == 0xff:
                        buf.skip(1)
                        break

                    k, v = read_cbor(buf), read_cbor(buf)
                    value[k] = v
            else:
                for i in range(0, minor):
                    k, v = read_cbor(buf), read_cbor(buf)
                    value[k] = v
        case 6:
            value = (minor, read_cbor(buf))
        case 7:
            value = minor
        case _:
            raise ValueError(f"Unknown CBOR major {major}")

    return value


RUST_LEGACY_RE = re.compile(r"\$u([0-9a-fA-F]+)\$|\$(?:LT|GT|LP|RP|BP|RF|C|SP)\$|\.\.")


def unescape_rust_legacy(s: str) -> str:
    if "$" not in s and ".." not in s:
        return s

    def repl(m: re.Match[str]) -> str:
        code = m.group(1)

        if code is not None:
            return chr(int(code, 16))

        return RUST_LEGACY_ESCAPES[m.group(0)]

    return RUST_LEGACY_RE.sub(repl, s)


def decode_base36(s: str) -> int:
    return int(s, 36) if s else -1


def decode_base62(s: str) -> int:
    val = 0

    for c in s:
        if "0" <= c <= "9":
            val = val * 62 + (ord(c) - 48)
        elif "a" <= c <= "z":
            val = val * 62 + (ord(c) - 87)
        elif "A" <= c <= "Z":
            val = val * 62 + (ord(c) - 29)
        else:
            raise ValueError(f"Invalid base62 digit {c!r}")

    return val


class ItaniumDemangler:
    def __init__(self, s: str):
        self.s = s
        self.n = len(s)
        self.pos = 0
        self.subs: list[str] = []
        self.tparams: list[str] = []
        self.last_name = ""

    def peek(self, count: int = 1) -> str:
        return self.s[self.pos : self.pos + count]

    def eat(self, expected: str) -> bool:
        if self.s.startswith(expected, self.pos):
            self.pos += len(expected)
            return True

        return False

    def read_uint(self) -> int:
        start = self.pos

        while self.pos < self.n and self.s[self.pos].isdigit():
            self.pos += 1

        if self.pos == start:
            raise ValueError("Expected integer")

        return int(self.s[start : self.pos])

    def read_source_name(self) -> str:
        length = self.read_uint()

        if self.pos + length > self.n:
            raise ValueError("Truncated source name")

        name = self.s[self.pos : self.pos + length]
        self.pos += length

        if name.startswith("_$"):
            name = name[1:]

        self.last_name = name
        return name

    def read_seq_id(self) -> int:
        start = self.pos

        while self.pos < self.n and self.s[self.pos].isalnum():
            self.pos += 1

        if not self.eat("_"):
            raise ValueError("Expected '_' after seq-id")

        return decode_base36(self.s[start : self.pos - 1])

    def read_qualifiers(self) -> str:
        quals = []

        while self.pos < self.n:
            c = self.s[self.pos]

            if c == "K":
                quals.append("const")
            elif c == "V":
                quals.append("volatile")
            elif c == "r":
                quals.append("restrict")
            else:
                break

            self.pos += 1

        return " ".join(quals)

    def read_abi_tags(self) -> str:
        tags = []

        while self.eat("B"):
            tags.append(self.read_source_name())

        return "".join(f"[abi:{t}]" for t in tags)

    def add_sub(self, val: str) -> str:
        self.subs.append(val)
        return val

    def read_substitution(self) -> str:
        self.pos += 1

        if self.pos >= self.n:
            raise ValueError("Truncated substitution")

        pair = self.s[self.pos - 1 : self.pos + 1]

        if pair in CXX_STD_ABBREVS:
            self.pos += 1
            return CXX_STD_ABBREVS[pair]

        idx = self.read_seq_id() + 1

        if 0 <= idx < len(self.subs):
            return self.subs[idx]

        raise ValueError(f"Bad substitution index {idx}")

    def read_template_param(self) -> str:
        self.pos += 1
        idx = self.read_seq_id() + 1

        if 0 <= idx < len(self.tparams):
            return self.tparams[idx]

        return f"T{idx}"

    def read_unqualified_name(self) -> str:
        c = self.peek()

        if c.isdigit():
            return self.read_source_name() + self.read_abi_tags()

        if self.eat("L"):
            return self.read_source_name() + self.read_abi_tags()

        two = self.peek(2)

        if two in ("C1", "C2", "C3"):
            self.pos += 2
            return self.last_name

        if two in ("D0", "D1", "D2"):
            self.pos += 2
            return "~" + self.last_name

        if two == "cv":
            self.pos += 2
            return "operator " + self.read_type()

        if two == "li":
            self.pos += 2
            return 'operator"" ' + self.read_source_name()

        if two in CXX_OPERATORS:
            self.pos += 2
            return CXX_OPERATORS[two]

        raise ValueError(f"Unknown unqualified name at {self.pos}")

    def read_template_args(self) -> str:
        if not self.eat("I"):
            raise ValueError("Expected 'I'")

        args = []

        while self.pos < self.n and self.s[self.pos] != "E":
            args.append(self.read_template_arg())

        if not self.eat("E"):
            raise ValueError("Expected 'E'")

        return "<" + ", ".join(args) + ">"

    def read_template_arg(self) -> str:
        if self.eat("X"):
            expr = self.read_expr()
            self.eat("E")
            return expr

        if self.peek() == "L":
            return self.read_expr()

        if self.eat("J"):
            pack = []

            while self.pos < self.n and self.s[self.pos] != "E":
                pack.append(self.read_template_arg())

            self.eat("E")
            return ", ".join(pack)

        return self.read_type()

    def read_expr(self) -> str:
        if self.eat("L"):
            typ = self.read_type()
            start = self.pos

            while self.pos < self.n and self.s[self.pos] != "E":
                self.pos += 1

            val = self.s[start : self.pos]
            self.eat("E")

            if typ == "bool":
                return "true" if val == "1" else "false"

            if val.startswith("n"):
                val = "-" + val[1:]

            if typ in ("unsigned int", "long", "unsigned long", "long long", "unsigned long long"):
                suffix = {
                    "unsigned int": "u",
                    "long": "l",
                    "unsigned long": "ul",
                    "long long": "ll",
                    "unsigned long long": "ull",
                }[typ]
                return val + suffix

            return val

        two = self.peek(2)

        if two in CXX_OPERATORS:
            self.pos += 2
            return CXX_OPERATORS[two]

        if self.peek() == "T":
            return self.read_template_param()

        if self.peek() == "S":
            return self.read_substitution()

        if self.peek().isdigit():
            return self.read_source_name()

        raise ValueError(f"Unsupported expr at {self.pos}")

    def read_nested_name(self) -> tuple[str, bool]:
        self.pos += 1
        quals = self.read_qualifiers()
        ref_qual = ""

        if self.eat("R"):
            ref_qual = " &"
        elif self.eat("O"):
            ref_qual = " &&"

        parts: list[str] = []
        is_template = False
        first = True

        while self.pos < self.n and self.s[self.pos] != "E":
            if first and self.peek(2) == "St":
                self.pos += 2
                parts.append("std")
                first = False
                continue

            first = False
            c = self.peek()

            if c == "S":
                parts.append(self.read_substitution())
            elif c == "T":
                parts.append(self.read_template_param())
            elif c == "M":
                self.pos += 1
                self.read_type()
            elif c == "I":
                targs = self.read_template_args()

                if parts:
                    parts[-1] += targs
                else:
                    parts.append(targs)

                is_template = True
                self.add_sub("::".join(parts))
            else:
                if c == "N":
                    nested, _ = self.read_nested_name()
                    parts.append(nested)
                else:
                    part = self.read_unqualified_name()
                    parts.append(part)
                    self.add_sub("::".join(parts))

                is_template = False

        if not self.eat("E"):
            raise ValueError("Expected 'E' closing nested name")

        res = "::".join(parts)

        if quals or ref_qual:
            suffix = (" " + quals if quals else "") + ref_qual
            res = res + suffix

        return res, is_template

    def read_type(self) -> str:
        quals = self.read_qualifiers()
        c = self.peek()

        if not c:
            raise ValueError("Unexpected end of type")

        if c == "P":
            self.pos += 1
            base = self.read_type()
            res = self.add_sub(base + "*")
        elif c == "R":
            self.pos += 1
            base = self.read_type()
            res = self.add_sub(base + "&")
        elif c == "O":
            self.pos += 1
            base = self.read_type()
            res = self.add_sub(base + "&&")
        elif c == "A":
            self.pos += 1
            dim = ""

            if self.peek() != "_":
                start = self.pos

                while self.pos < self.n and self.s[self.pos] != "_":
                    self.pos += 1

                dim = self.s[start : self.pos]

            self.eat("_")
            elem = self.read_type()
            res = self.add_sub(f"{elem}[{dim}]")
        elif c == "M":
            self.pos += 1
            cls = self.read_type()
            member = self.read_type()
            res = self.add_sub(f"{member} {cls}::*")
        elif c == "F":
            self.pos += 1
            ret = self.read_type()
            params = []

            while self.pos < self.n and self.s[self.pos] != "E":
                params.append(self.read_type())

            self.eat("E")

            if params == ["void"]:
                params = []

            res = self.add_sub(f"{ret}({', '.join(params)})")
        elif c == "D":
            two = self.peek(2)

            if two in CXX_EXT_BUILTIN_TYPES:
                self.pos += 2
                res = CXX_EXT_BUILTIN_TYPES[two]
            elif two == "DF":
                self.pos += 2
                bits = self.read_uint()
                self.eat("_")
                res = f"_Float{bits}"
            elif two == "p":
                self.pos += 2
                return self.read_type() + "..."
            else:
                raise ValueError(f"Unknown D-type {two!r}")
        elif c == "u":
            self.pos += 1
            res = self.add_sub(self.read_source_name())
        elif c in CXX_BUILTIN_TYPES:
            self.pos += 1
            res = CXX_BUILTIN_TYPES[c]
        elif c == "S":
            res = self.read_substitution()

            if self.peek() == "I":
                res = self.add_sub(res + self.read_template_args())
        elif c == "T":
            res = self.read_template_param()

            if self.peek() == "I":
                res = self.add_sub(res + self.read_template_args())
        elif c == "N":
            res, _ = self.read_nested_name()
        elif c.isdigit():
            res = self.add_sub(self.read_source_name() + self.read_abi_tags())

            if self.peek() == "I":
                res = self.add_sub(res + self.read_template_args())
        else:
            raise ValueError(f"Unknown type char {c!r} at {self.pos}")

        if quals:
            if c in "PROAMF":
                return self.add_sub(res + " " + quals)

            return self.add_sub(quals + " " + res)

        return res

    def read_encoding(self) -> str:
        two = self.peek(2)

        if two == "TV":
            self.pos += 2
            return "vtable for " + self.read_type()

        if two == "TT":
            self.pos += 2
            return "VTT for " + self.read_type()

        if two == "TI":
            self.pos += 2
            return "typeinfo for " + self.read_type()

        if two == "TS":
            self.pos += 2
            return "typeinfo name for " + self.read_type()

        if two == "GV":
            self.pos += 2
            return "guard variable for " + self.read_encoding()

        if two == "Th":
            self.pos += 2
            self.read_uint()
            self.eat("_")
            return "non-virtual thunk to " + self.read_encoding()

        if two == "Tv":
            self.pos += 2

            if self.eat("n"):
                self.read_uint()
            else:
                self.read_uint()

            self.eat("_")

            if self.eat("n"):
                self.read_uint()
            else:
                self.read_uint()

            self.eat("_")
            return "virtual thunk to " + self.read_encoding()

        if self.eat("Z"):
            func = self.read_encoding()
            self.eat("E")
            entity = self.read_encoding()
            return f"{func}::{entity}"

        has_template = False

        if self.peek() == "N":
            name, has_template = self.read_nested_name()
        else:
            if self.peek(2) == "St":
                self.pos += 2
                name = "std::" + self.read_unqualified_name()
            else:
                name = self.read_unqualified_name()

            if self.peek() == "I":
                name += self.read_template_args()
                has_template = True

        if has_template and self.pos < self.n and self.s[self.pos] not in ".E":
            self.read_type()

        if self.pos < self.n and self.s[self.pos] not in ".E":
            params = []

            while self.pos < self.n and self.s[self.pos] not in ".E":
                params.append(self.read_type())

            if params == ["void"]:
                params = []

            return f"{name}({', '.join(params)})"

        return name

    def demangle(self) -> str:
        res = self.read_encoding()
        return unescape_rust_legacy(res)


class RustV0Demangler:
    def __init__(self, s: str):
        self.s = s
        self.n = len(s)
        self.pos = 0

    def peek(self) -> str:
        return self.s[self.pos] if self.pos < self.n else ""

    def eat(self, c: str) -> bool:
        if self.pos < self.n and self.s[self.pos] == c:
            self.pos += 1
            return True

        return False

    def read_uint(self) -> int:
        if self.pos < self.n and self.s[self.pos] == "0":
            self.pos += 1
            return 0

        start = self.pos

        while self.pos < self.n and self.s[self.pos].isdigit():
            self.pos += 1

        if self.pos == start:
            raise ValueError("Expected decimal integer")

        return int(self.s[start : self.pos])

    def read_base62(self) -> int:
        start = self.pos

        while self.pos < self.n and self.s[self.pos] != "_":
            self.pos += 1

        if not self.eat("_"):
            raise ValueError("Expected '_' after base62 integer")

        if self.pos - 1 == start:
            return 0

        return decode_base62(self.s[start : self.pos - 1]) + 1

    def read_disambiguator(self) -> int:
        if self.eat("s"):
            return self.read_base62() + 1

        return 0

    def read_identifier(self) -> str:
        is_puny = self.eat("u")
        length = self.read_uint()
        self.eat("_")

        if self.pos + length > self.n:
            raise ValueError("Truncated identifier")

        ident = self.s[self.pos : self.pos + length]
        self.pos += length

        if is_puny:
            try:
                return ident.encode("ascii").decode("punycode")
            except Exception:
                return ident

        return ident

    def read_backref(self) -> int:
        return self.read_base62()

    def read_lifetime(self) -> str:
        if self.eat("L"):
            idx = self.read_base62()
            return "'_" if idx == 0 else f"'_{idx}"

        return ""

    def read_path(self) -> str:
        c = self.peek()

        if c == "C":
            self.pos += 1
            self.read_disambiguator()
            return self.read_identifier()

        if c == "M":
            self.pos += 1
            self.read_disambiguator()
            impl_path = self.read_path()
            typ = self.read_type()
            return f"<{typ}>" if not impl_path else f"<{typ}>"

        if c == "X":
            self.pos += 1
            self.read_disambiguator()
            self.read_path()
            typ = self.read_type()
            trait = self.read_path()
            return f"<{typ} as {trait}>"

        if c == "Y":
            self.pos += 1
            typ = self.read_type()
            trait = self.read_path()
            return f"<{typ} as {trait}>"

        if c == "N":
            self.pos += 1
            ns = self.s[self.pos]
            self.pos += 1
            parent = self.read_path()
            dis = self.read_disambiguator()
            name = self.read_identifier()

            if ns == "C":
                return f"{parent}::{{closure#{dis}}}" if name == "" else f"{parent}::{name}"

            if ns == "S":
                return f"{parent}::{{shim:{name}#{dis}}}"

            return f"{parent}::{name}"

        if c == "I":
            self.pos += 1
            base = self.read_path()
            args = []

            while self.pos < self.n and not self.eat("E"):
                args.append(self.read_generic_arg())

            return f"{base}::<{', '.join(args)}>"

        if c == "B":
            self.pos += 1
            ref = self.read_backref()
            saved = self.pos

            try:
                self.pos = ref
                return self.read_path()
            finally:
                self.pos = saved

        raise ValueError(f"Unknown Rust path tag {c!r} at {self.pos}")

    def read_generic_arg(self) -> str:
        if self.eat("K"):
            return self.read_const()

        if self.peek() == "L":
            return self.read_lifetime()

        return self.read_type()

    def read_const(self) -> str:
        c = self.peek()

        if c == "B":
            self.pos += 1
            ref = self.read_backref()
            saved = self.pos

            try:
                self.pos = ref
                return self.read_const()
            finally:
                self.pos = saved

        if c == "p":
            self.pos += 1
            return "_"

        typ = self.read_type()
        neg = self.eat("n")
        start = self.pos

        while self.pos < self.n and self.s[self.pos] != "_":
            self.pos += 1

        hex_val = self.s[start : self.pos]
        self.eat("_")
        val = int(hex_val, 16) if hex_val else 0

        if neg:
            val = -val

        if typ == "bool":
            return "true" if val else "false"

        if typ == "char":
            return repr(chr(val))

        return f"{val}"

    def read_type(self) -> str:
        c = self.peek()

        if c in RUST_V0_BASIC_TYPES:
            self.pos += 1
            return RUST_V0_BASIC_TYPES[c]

        if c == "A":
            self.pos += 1
            elem = self.read_type()
            length = self.read_const()
            return f"[{elem}; {length}]"

        if c == "S":
            self.pos += 1
            return f"[{self.read_type()}]"

        if c == "T":
            self.pos += 1
            elems = []

            while self.pos < self.n and not self.eat("E"):
                elems.append(self.read_type())

            if len(elems) == 1:
                return f"({elems[0]},)"

            return f"({', '.join(elems)})"

        if c == "R":
            self.pos += 1
            lt = self.read_lifetime()
            return f"&{lt + ' ' if lt else ''}{self.read_type()}"

        if c == "Q":
            self.pos += 1
            lt = self.read_lifetime()
            return f"&{lt + ' ' if lt else ''}mut {self.read_type()}"

        if c == "P":
            self.pos += 1
            return f"*const {self.read_type()}"

        if c == "O":
            self.pos += 1
            return f"*mut {self.read_type()}"

        if c == "F":
            self.pos += 1
            prefix = ""

            if self.eat("G"):
                self.read_base62()

            if self.eat("U"):
                prefix += "unsafe "

            if self.eat("K"):
                abi = "C" if self.eat("C") else self.read_identifier()
                prefix += f'extern "{abi}" '

            params = []

            while self.pos < self.n and not self.eat("E"):
                params.append(self.read_type())

            ret = self.read_type()
            ret_str = "" if ret == "()" else f" -> {ret}"
            return f"{prefix}fn({', '.join(params)}){ret_str}"

        if c == "D":
            self.pos += 1
            traits = []

            while self.pos < self.n and not self.eat("E"):
                if self.eat("G"):
                    self.read_base62()

                traits.append(self.read_path())

                while self.eat("p"):
                    self.read_identifier()
                    self.read_type()

            lt = self.read_lifetime()
            return f"dyn {' + '.join(traits)}{' + ' + lt if lt else ''}"

        if c == "B":
            self.pos += 1
            ref = self.read_backref()
            saved = self.pos

            try:
                self.pos = ref
                return self.read_type()
            finally:
                self.pos = saved

        return self.read_path()

    def demangle(self) -> str:
        return self.read_path()


def demangle(name: str) -> str:
    if name.startswith("_R"):
        try:
            return RustV0Demangler(name[2:]).demangle()
        except Exception:
            return name

    if name.startswith("__Z"):
        payload = name[3:]
    elif name.startswith("_Z"):
        payload = name[2:]
    else:
        return name

    try:
        return ItaniumDemangler(payload).demangle()
    except Exception:
        return name


def read_bencode(buf, blob_mode=False):
    c = buf.read(1)
    if not c:
        return None

    if c == b"i":
        n = b""
        while buf.peek(1) not in (b"e", b""):
            n += buf.read(1)

        buf.read(1)

        return int(n)
    elif c == b"l":
        elems = []
        while buf.peek(1) not in (b"e", b""):
            elems.append(read_bencode(buf))

        buf.read(1)
        return elems
    elif c == b"d":
        elems = {}
        while buf.peek(1) not in (b"e", b""):
            key = read_bencode(buf)

            match key:
                case "pieces":
                    elems[key] = read_bencode(buf, True)
                case "creation date":
                    elems[key] = datetime.fromtimestamp(read_bencode(buf), timezone.utc).isoformat()
                case _:
                    elems[key] = read_bencode(buf)

        buf.read(1)
        return elems
    elif c in b"0123456789":
        n = c
        while buf.peek(1) not in (b":", b""):
            n += buf.read(1)

        buf.read(1)

        value = buf.read(int(n))
        if blob_mode:
            return chew(value, blob_mode=True)
        else:
            return value.decode("utf-8")


def read_nbt(buf, has_name=True, tag=None, depth=1):
    if has_name:
        tag = buf.ru8()
        name = buf.rs(buf.ru16())

    match tag:
        case 0x01:
            value = buf.ri8()
        case 0x02:
            value = buf.ri16()
        case 0x03:
            value = buf.ri32()
        case 0x04:
            value = buf.ri64()
        case 0x05:
            value = buf.rf32()
        case 0x06:
            value = buf.rf64()
        case 0x07:
            value = [buf.ri8() for i in range(0, buf.ru32())]
        case 0x08:
            value = buf.rs(buf.ru16())
        case 0x09:
            tag2 = buf.ru8()

            value = []
            for i in range(0, buf.ru32()):
                value.append(read_nbt(buf, False, tag2, depth=depth + 1))

        case 0x0a:
            value = {}
            while buf.pu8() != 0:
                key, value2 = read_nbt(buf, depth=depth + 1)
                value[key] = value2

            buf.skip(1)
        case 0x0b:
            value = [buf.ri32() for i in range(0, buf.ru32())]
        case 0x0c:
            value = [buf.ri64() for i in range(0, buf.ru32())]
        case _:
            if has_name:
                raise ValueError(f"Unknown tag 0x{hex(tag)[2:].zfill(2)} with name '{name}'")
            else:
                raise ValueError(f"Unknown tag 0x{hex(tag)[2:].zfill(2)}")

    if has_name:
        return name, value
    else:
        return value


def filetime_to_date(ts):
    return (datetime(1601, 1, 1) + timedelta(microseconds=ts / 10)).isoformat() + "Z"


def unix_to_date(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat()


NULL = object()


def _read_marshal(buf, version, refs=None):
    if refs is None:
        refs = []

    type_byte = buf.ru8()
    flag_ref = bool(type_byte & 0x80)
    typ = chr(type_byte & 0x7f)

    ref_idx = None
    if flag_ref:
        ref_idx = len(refs)
        refs.append(None)

    def set_ref(val):
        if ref_idx is not None:
            refs[ref_idx] = val
        return val

    match typ:
        case "\x00" | "0":
            return NULL
        case "N":
            return set_ref(None)
        case "F":
            return set_ref(False)
        case "T":
            return set_ref(True)
        case "S":
            return set_ref(StopIteration)
        case ".":
            return set_ref(...)
        case "i":
            return set_ref(buf.ri32l())
        case "I":
            return set_ref(buf.ri64l())
        case "f":
            length = buf.ru8()
            s = buf.rs(length)
            return set_ref(float(s))
        case "g":
            return set_ref(buf.rf64l())
        case "x":
            len_r = buf.ru8()
            r_s = buf.rs(len_r)
            len_i = buf.ru8()
            i_s = buf.rs(len_i)
            return set_ref(complex(float(r_s), float(i_s)))
        case "y":
            r = buf.rf64l()
            i = buf.rf64l()
            return set_ref(complex(r, i))
        case "l":
            n = buf.ri32l()
            val = 0
            for i in range(abs(n)):
                digit = buf.ru16l()
                val += digit << (15 * i)
            if n < 0:
                val = -val
            return set_ref(val)
        case "s" | "t":
            return set_ref(buf.read(buf.ru32l()))
        case "u" | "a" | "A":
            return set_ref(buf.rs(buf.ru32l()))
        case "z" | "Z":
            return set_ref(buf.rs(buf.ru8()))
        case "(":
            items = []
            set_ref(items)
            for _ in range(buf.ru32l()):
                items.append(_read_marshal(buf, version, refs))
            res = tuple(items)
            set_ref(res)
            return res
        case ")":
            items = []
            set_ref(items)
            for _ in range(buf.ru8()):
                items.append(_read_marshal(buf, version, refs))
            res = tuple(items)
            set_ref(res)
            return res
        case "[":
            items = []
            set_ref(items)
            for _ in range(buf.ru32l()):
                items.append(_read_marshal(buf, version, refs))
            return items
        case "{":
            obj = {}
            set_ref(obj)
            while True:
                key = _read_marshal(buf, version, refs)
                if key is NULL:
                    break
                val = _read_marshal(buf, version, refs)
                obj[key] = val
            return obj
        case "<":
            items = set()
            set_ref(items)
            for _ in range(buf.ru32l()):
                items.add(_read_marshal(buf, version, refs))
            return items
        case ">":
            items = []
            set_ref(items)
            for _ in range(buf.ru32l()):
                items.append(_read_marshal(buf, version, refs))
            res = frozenset(items)
            set_ref(res)
            return res
        case "r":
            idx = buf.ru32l()
            return refs[idx]
        case "c":
            obj = {}
            set_ref(obj)

            if version >= 50000:  # Python 2.x
                obj["co_argcount"] = buf.ru32l()
                obj["co_nlocals"] = buf.ru32l()
                obj["co_stacksize"] = buf.ru32l()
                obj["co_flags"] = buf.ru32l()
                obj["co_code"] = _read_marshal(buf, version, refs)
                obj["co_consts"] = _read_marshal(buf, version, refs)
                obj["co_names"] = _read_marshal(buf, version, refs)
                obj["co_varnames"] = _read_marshal(buf, version, refs)
                obj["co_freevars"] = _read_marshal(buf, version, refs)
                obj["co_cellvars"] = _read_marshal(buf, version, refs)
                obj["co_filename"] = _read_marshal(buf, version, refs)
                obj["co_name"] = _read_marshal(buf, version, refs)
                obj["co_firstlineno"] = buf.ru32l()
                obj["co_lnotab"] = _read_marshal(buf, version, refs)
            elif version < 3400:  # Python 3.0 - 3.7
                obj["co_argcount"] = buf.ru32l()
                obj["co_kwonlyargcount"] = buf.ru32l()
                obj["co_nlocals"] = buf.ru32l()
                obj["co_stacksize"] = buf.ru32l()
                obj["co_flags"] = buf.ru32l()
                obj["co_code"] = _read_marshal(buf, version, refs)
                obj["co_consts"] = _read_marshal(buf, version, refs)
                obj["co_names"] = _read_marshal(buf, version, refs)
                obj["co_varnames"] = _read_marshal(buf, version, refs)
                obj["co_freevars"] = _read_marshal(buf, version, refs)
                obj["co_cellvars"] = _read_marshal(buf, version, refs)
                obj["co_filename"] = _read_marshal(buf, version, refs)
                obj["co_name"] = _read_marshal(buf, version, refs)
                obj["co_firstlineno"] = buf.ru32l()
                obj["co_lnotab"] = _read_marshal(buf, version, refs)
            elif version < 3450:  # Python 3.8 - 3.10
                obj["co_argcount"] = buf.ru32l()
                obj["co_posonlyargcount"] = buf.ru32l()
                obj["co_kwonlyargcount"] = buf.ru32l()
                obj["co_nlocals"] = buf.ru32l()
                obj["co_stacksize"] = buf.ru32l()
                obj["co_flags"] = buf.ru32l()
                obj["co_code"] = _read_marshal(buf, version, refs)
                obj["co_consts"] = _read_marshal(buf, version, refs)
                obj["co_names"] = _read_marshal(buf, version, refs)
                obj["co_varnames"] = _read_marshal(buf, version, refs)
                obj["co_freevars"] = _read_marshal(buf, version, refs)
                obj["co_cellvars"] = _read_marshal(buf, version, refs)
                obj["co_filename"] = _read_marshal(buf, version, refs)
                obj["co_name"] = _read_marshal(buf, version, refs)
                obj["co_firstlineno"] = buf.ru32l()
                obj["co_linetable" if version >= 3430 else "co_lnotab"] = _read_marshal(buf, version, refs)
            else:  # Python 3.11 - 3.14+
                obj["co_argcount"] = buf.ru32l()
                obj["co_posonlyargcount"] = buf.ru32l()
                obj["co_kwonlyargcount"] = buf.ru32l()
                obj["co_stacksize"] = buf.ru32l()
                obj["co_flags"] = buf.ru32l()
                obj["co_code"] = _read_marshal(buf, version, refs)
                obj["co_consts"] = _read_marshal(buf, version, refs)
                obj["co_names"] = _read_marshal(buf, version, refs)
                obj["co_localsplusnames"] = _read_marshal(buf, version, refs)
                obj["co_localspluskinds"] = _read_marshal(buf, version, refs)
                obj["co_filename"] = _read_marshal(buf, version, refs)
                obj["co_name"] = _read_marshal(buf, version, refs)
                obj["co_qualname"] = _read_marshal(buf, version, refs)
                obj["co_firstlineno"] = buf.ru32l()
                obj["co_linetable"] = _read_marshal(buf, version, refs)
                obj["co_exceptiontable"] = _read_marshal(buf, version, refs)

            return obj

        case _:
            raise ValueError(f"Unknown marshal type character '{typ}' (0x{ord(typ):02x})")


def _clean_marshal(o):
    if isinstance(o, list):
        return [_clean_marshal(x) for x in o]
    elif isinstance(o, tuple):
        return [_clean_marshal(x) for x in o]
    elif isinstance(o, dict):
        return {x: _clean_marshal(y) for x, y in o.items()}
    elif isinstance(o, set):
        return [_clean_marshal(x) for x in o]
    elif isinstance(o, frozenset):
        return [_clean_marshal(x) for x in o]
    elif isinstance(o, bytes):
        return o.hex()
    else:
        return o


def read_marshal(*args, **kwargs):
    return _clean_marshal(_read_marshal(*args, **kwargs))


def tempfd():
    return tempfile.TemporaryFile()


def strip_url(url):
    if match := re.match(r"^(/wp-content/.+?/[^/]+)-\d+x\d+(\.[A-Za-z0-9]+)$", url.path):
        url = url._replace(path="".join(match.groups()))

    if url.netloc == "static.wixstatic.com":
        url = url._replace(path="/".join(url.path.split()[:3]))

    return url


def unpack_flags(val, names):
    flags = {"raw": val, "names": []}

    for k, v in names:
        if flags["raw"] & (1 << k):
            flags["names"].append(v)

    return flags


def memcpy_snappy(data, offset, length):
    start = len(data) - offset

    if offset >= length:
        data.extend(data[start : start + length])
    else:
        for i in range(0, length):
            data.append(data[start])
            start += 1


def unpack_snappy(blob):
    buf = Buf(blob)
    buf.ruleb()

    data = bytearray()
    while buf.available() > 0:
        op = buf.ru8()
        typ = op & 0x03

        match typ:
            case 0b00:
                length = op >> 2
                if length >= 60:
                    length = int.from_bytes(buf.read(length - 59), "little")

                if debug:
                    print("lit", op, length)

                data += buf.read(length + 1)
            case 0b01:
                length = ((op >> 2) & 0x07) + 4
                offset = ((op >> 5) << 8) | buf.ru8()

                if debug:
                    print("copy-1", op, length, offset)

                memcpy_snappy(data, offset, length)
            case 0b10 | 0b11:
                length = (op >> 2) + 1
                offset = buf.ru16l() if typ == 0b10 else buf.ru32l()

                if debug:
                    print("copy-2" if typ == 0b10 else "copy-4", op, length, offset)

                memcpy_snappy(data, offset, length)

    return bytes(data)


def expand_ranges(s: Any, lower: int, upper: int | None) -> list[int] | None:
    if len(s.strip()) == 0:
        return []

    parts = cast(str, s).split(",")

    ranges: list[int] = []
    for part in parts:
        if "-" in part:
            a, b = part.split("-")
            a2, b2 = 0, 0

            if a != "":
                a2 = int(a)
            else:
                a2 = lower

            if b != "":
                b2 = int(b)
            else:
                if upper is None:
                    return None

                b2 = upper

            ranges += range(a2, b2 + 1)
        else:
            ranges.append(int(part))

    return sorted(list(set(ranges)))


has_lz4 = not native_mode
try:
    import lz4.block
except ImportError:
    has_lz4 = False

if has_lz4:

    def decompress_lz4_block(buf: Buf, fd: BinaryIO, history: bytearray, has_checksum: bool, independent: bool) -> bool:
        size = buf.ru32l()

        if size == 0:
            return False

        buf.pasunit(size & 0x7fffffff)

        if size >> 31:
            chunk = buf.readunit()
            fd.write(chunk)
            history.extend(chunk)
        else:
            compressed = buf.readunit()
            decompressed = lz4.block.decompress(compressed, uncompressed_size=2**24, dict=bytes(history))
            fd.write(decompressed)
            history.extend(decompressed)

        buf.sapunit()

        if len(history) > 65536:
            del history[:-65536]

        if independent:
            history.clear()

        if has_checksum:
            buf.skip(4)

        return True

else:

    def decompress_lz4_block(buf: Buf, fd: BinaryIO, history: bytearray, has_checksum: bool, independent: bool) -> bool:
        size = buf.ru32l()

        if size == 0:
            return False

        buf.pasunit(size & 0x7fffffff)

        if size >> 31:
            chunk = buf.readunit()
            fd.write(chunk)
            history.extend(chunk)
        else:
            out = bytearray()

            while buf.hasunit():
                token = buf.ru8()

                lit_len = token >> 4
                if lit_len == 15:
                    while True:
                        extra = buf.ru8()
                        lit_len += extra
                        if extra != 255:
                            break

                if lit_len > 0:
                    literals = buf.read(lit_len)
                    out.extend(literals)
                    history.extend(literals)

                if not buf.hasunit():
                    break

                offset = buf.ru16l()

                if offset == 0:
                    raise ValueError("Invalid offset 0 in LZ4 block")

                match_nibble = token & 0x0f
                match_len = match_nibble + 4
                if match_nibble == 15:
                    while True:
                        extra = buf.ru8()
                        match_len += extra
                        if extra != 255:
                            break

                for _ in range(match_len):
                    b = history[-offset]
                    out.append(b)
                    history.append(b)

            fd.write(out)

        buf.sapunit()

        if len(history) > 65536:
            del history[:-65536]

        if independent:
            history.clear()

        if has_checksum:
            buf.skip(4)

        return True


def decompress_lz4_frame(buf: Buf, fd: BinaryIO) -> dict:
    offset = buf.tell()
    magic = buf.ru32l()
    assert magic == 0x184d2204 or magic & 0xfffffff0 == 0x184d2a50

    if magic & 0xfffffff0 == 0x184d2a50:
        return {"id": magic & 0x0f, "content": buf.rh(buf.ru32l())}

    frame: dict = {}
    frame["version"] = buf.rb(2)
    frame["b-indep"] = buf.rb(1)
    frame["b-checksum"] = buf.rb(1)
    frame["c-size"] = buf.rb(1)
    frame["c-checksum"] = buf.rb(1)
    frame["reserved0"] = buf.rb(1)
    frame["dict-id-present"] = buf.rb(1)

    frame["reserved1"] = buf.rb(1)
    frame["block-max-size"] = buf.rb(3)
    frame["reserved2"] = buf.rb(4)

    if frame["c-size"]:
        frame["size"] = buf.ru64l()

    if frame["dict-id-present"]:
        frame["dict-id"] = buf.ru32l()

    frame["header-checksum"] = buf.ru8()

    running = True
    history: bytearray = bytearray()
    while running:
        running = decompress_lz4_block(buf, fd, history, frame["b-checksum"], frame["b-indep"])

    if frame["c-checksum"]:
        frame["footer-checksum"] = buf.ru32l()

    frame["length"] = buf.tell() - offset

    return frame


def ctr_signature_decode(sig):
    res = {}

    for name, n in CTR_FIRM_MODULI.items():
        buf = Buf(pow(sig, 65537, n).to_bytes(256, "big"))

        try:
            assert buf.ru8() == 0

            typ = buf.ru8()
            assert typ in (0x01, 0x02)

            if typ == 0x01:
                assert buf.pu8() in (0x00, 0xff)
                while buf.pu8() == 0xff:
                    buf.skip(1)

                assert buf.ru8() == 0x00

                data = read_der(buf)
                res["key"] = name
                res["sighax"] = False
                res["der"] = data
            else:
                res["key"] = name
                res["sighax"] = True
        except (AssertionError, UnitException):
            pass

    return res


BSON_END = object()


def _read_bson(buf: Buf) -> tuple[str, object]:
    typ = buf.ru8()
    if typ != 0x00:
        name = buf.rzs()

    match typ:
        case 0x00:
            return "", BSON_END
        case 0x02:
            return name, buf.rs(buf.ru32l())
        case 0x03 | 0x04:
            return name, read_bson(buf)
        case 0x05:
            length = buf.ru32l()
            return name, {
                "type": unraw(
                    buf.ru8(),
                    1,
                    {
                        0x00: "generic",
                        0x01: "function",
                        0x02: "binary",
                        0x03: "UUID",
                        0x04: "UUID",
                        0x05: "MD5",
                        0x06: "encrypted",
                        0x07: "compressed BSON column",
                        0x08: "sensitive",
                        0x09: "vector",
                    },
                    True,
                ),
                "length": length,
                "payload": chew(buf.read(length), blob_mode=True),
            }
        case 0x08:
            return name, bool(buf.ru8())
        case 0x10:
            return name, buf.ri32l()
        case 0x12:
            return name, buf.ri64l()
        case _:
            raise ValueError(f"Unknown BSON type '{typ}' with name '{name}'")


def read_bson(buf: Buf) -> ruminant_types.JSON:
    length = buf.ru32l()

    buf.pasunit(length - 4)

    objects: dict[str, ruminant_types.JSON] = {}
    while True:
        name, obj = _read_bson(buf)
        if obj == BSON_END:
            break

        objects[name] = cast(ruminant_types.JSON, obj)

    buf.sapunit()

    return objects


def b45decode(encoded_str: bytes) -> bytes:
    BASE45_CHARSET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
    CHAR_MAP: dict[int, int] = {ord(char): idx for idx, char in enumerate(BASE45_CHARSET)}

    res = bytearray()
    i = 0
    length = len(encoded_str)

    while i < length:
        if i + 3 <= length:
            c1 = CHAR_MAP[encoded_str[i]]
            c2 = CHAR_MAP[encoded_str[i + 1]]
            c3 = CHAR_MAP[encoded_str[i + 2]]

            value = c1 + (c2 * 45) + (c3 * 45 * 45)
            if value > 65535:
                raise ValueError("Base45 decoded value exceeds 16-bit integer limit")

            res.append(value // 256)
            res.append(value % 256)
            i += 3
        elif i + 2 <= length:
            c1 = CHAR_MAP[encoded_str[i]]
            c2 = CHAR_MAP[encoded_str[i + 1]]

            value = c1 + (c2 * 45)
            if value > 255:
                raise ValueError("Base45 decoded value exceeds 8-bit integer limit")

            res.append(value)
            i += 2
        else:
            raise ValueError("Malformed Base45 string: leftover trailing character")

    return bytes(res)


def b58encode(b: bytes) -> str:
    BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

    n_pad = 0
    for byte in b:
        if byte == 0:
            n_pad += 1
        else:
            break

    n = int.from_bytes(b, "big")
    res = []
    while n > 0:
        n, remainder = divmod(n, 58)
        res.append(BASE58_ALPHABET[remainder])

    return BASE58_ALPHABET[0] * n_pad + "".join(res[::-1])


def b58check_encode(payload: bytes) -> str:
    return b58encode(payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4])


def zstd_xxh64(data):
    def rotl(val, bits):
        return ((val << bits) | (val >> (64 - bits))) & XXH_MASK

    def xround(acc, val):
        return (rotl((acc + val * XXH_PRIME2) & XXH_MASK, 31) * XXH_PRIME1) & XXH_MASK

    length = len(data)
    pos = 0
    if length >= 32:
        lanes = [(XXH_PRIME1 + XXH_PRIME2) & XXH_MASK, XXH_PRIME2, 0, (-XXH_PRIME1) & XXH_MASK]
        while pos <= length - 32:
            words = struct.unpack_from("<4Q", data, pos)
            pos += 32
            lanes = [xround(lanes[i], words[i]) for i in range(4)]

        hash64 = (rotl(lanes[0], 1) + rotl(lanes[1], 7) + rotl(lanes[2], 12) + rotl(lanes[3], 18)) & XXH_MASK
        for lane in lanes:
            hash64 = ((hash64 ^ xround(0, lane)) * XXH_PRIME1 + XXH_PRIME4) & XXH_MASK
    else:
        hash64 = XXH_PRIME5

    hash64 = (hash64 + length) & XXH_MASK

    while pos + 8 <= length:
        word = struct.unpack_from("<Q", data, pos)[0]
        hash64 = (rotl(hash64 ^ xround(0, word), 27) * XXH_PRIME1 + XXH_PRIME4) & XXH_MASK
        pos += 8

    if pos + 4 <= length:
        word = struct.unpack_from("<I", data, pos)[0]
        hash64 = (rotl(hash64 ^ (word * XXH_PRIME1 & XXH_MASK), 23) * XXH_PRIME2 + XXH_PRIME3) & XXH_MASK
        pos += 4

    while pos < length:
        hash64 = (rotl(hash64 ^ (data[pos] * XXH_PRIME5 & XXH_MASK), 11) * XXH_PRIME1) & XXH_MASK
        pos += 1

    hash64 = ((hash64 ^ (hash64 >> 33)) * XXH_PRIME2) & XXH_MASK
    hash64 = ((hash64 ^ (hash64 >> 29)) * XXH_PRIME3) & XXH_MASK
    return (hash64 ^ (hash64 >> 32)) & 0xffffffff


def zstd_rev_init(data, start, end):
    if end <= start or not data[end - 1]:
        raise ValueError("Invalid reverse bitstream")

    sentinel = data[end - 1].bit_length() - 1
    return [end - 1, data[end - 1] & ((1 << sentinel) - 1), sentinel]


def zstd_rev_read(data, start, state, count):
    pos, container, bits = state
    while bits < count and pos > start:
        pos -= 1
        container = (container << 8) | data[pos]
        bits += 8

    if bits < count:
        raise ValueError("Reverse bitstream underrun")

    bits -= count
    value = (container >> bits) & ((1 << count) - 1)
    container &= (1 << bits) - 1
    state[0] = pos
    state[1] = container
    state[2] = bits
    return value


def zstd_rev_remaining(start, state):
    return (state[0] - start) * 8 + state[2]


def zstd_build_fse_table(dist, accuracy_log):
    size = 1 << accuracy_log
    mask = size - 1
    step = (size >> 1) + (size >> 3) + 3
    symbols = [0] * size
    high = size - 1
    next_state = [0] * len(dist)
    pos = 0
    for sym, prob in enumerate(dist):
        if prob == -1:
            symbols[high] = sym
            high -= 1
            next_state[sym] = 1
        elif prob > 0:
            next_state[sym] = prob
    for sym, prob in enumerate(dist):
        for _ in range(max(prob, 0)):
            symbols[pos] = sym
            pos = (pos + step) & mask
            while pos > high:
                pos = (pos + step) & mask

    if pos:
        raise ValueError("Invalid FSE table")

    num_bits = [0] * size
    base = [0] * size
    for idx, sym in enumerate(symbols):
        val = next_state[sym]
        next_state[sym] = val + 1
        nb = accuracy_log - (val.bit_length() - 1)
        num_bits[idx] = nb
        base[idx] = (val << nb) - size

    return accuracy_log, symbols, num_bits, base


def zstd_read_fse_table(data, start, end, max_log):
    pos = start
    container = 0
    bits = 0

    def peek(count):
        nonlocal pos, container, bits
        while bits < count and pos < end:
            container |= data[pos] << bits
            pos += 1
            bits += 8

        return container & ((1 << count) - 1)

    def read(count):
        nonlocal container, bits
        value = peek(count)
        container >>= count
        bits -= count

        return value

    accuracy_log = read(4) + 5
    if accuracy_log > max_log:
        raise ValueError("FSE accuracy log too large")

    remaining = (1 << accuracy_log) + 1
    threshold = 1 << accuracy_log
    num_bits = accuracy_log + 1
    dist = []
    prev_zero = False
    while remaining > 1:
        if prev_zero:
            while True:
                repeat = read(2)
                dist.extend([0] * repeat)
                if repeat != 3:
                    break

            prev_zero = False

        limit = (2 * threshold - 1) - remaining

        if peek(num_bits - 1) < limit:
            value = read(num_bits - 1)
        else:
            value = read(num_bits)
            if value >= threshold:
                value -= limit

        prob = value - 1
        remaining -= 1 if prob == -1 else prob
        if remaining < 1:
            raise ValueError("Invalid FSE distribution")

        dist.append(prob)
        prev_zero = prob == 0
        while remaining < threshold:
            num_bits -= 1
            threshold >>= 1

    consumed = ((pos - start) * 8 - bits + 7) // 8

    if remaining != 1 or start + consumed > end:
        raise ValueError("Invalid FSE distribution")

    return zstd_build_fse_table(dist, accuracy_log), consumed


ZSTD_PREDEF_LL = zstd_build_fse_table(ZSTD_LL_DIST, 6)
ZSTD_PREDEF_ML = zstd_build_fse_table(ZSTD_ML_DIST, 6)
ZSTD_PREDEF_OF = zstd_build_fse_table(ZSTD_OF_DIST, 5)


def zstd_build_huffman_table(weights):
    total = sum(1 << (weight - 1) for weight in weights if weight > 0)
    max_bits = total.bit_length()
    leftover = (1 << max_bits) - total
    if not total or max_bits > 11 or not leftover or leftover & (leftover - 1):
        raise ValueError("Invalid Huffman tree")

    full_weights = list(weights) + [leftover.bit_length()]
    rank_count = [0] * (max_bits + 2)
    rank_start = [0] * (max_bits + 2)
    cursor = 0
    size = 1 << max_bits

    for weight in full_weights:
        rank_count[weight] += 1

    for weight in range(1, max_bits + 1):
        rank_start[weight] = cursor
        cursor += rank_count[weight] << (weight - 1)

    if len(full_weights) > 256 or cursor != size:
        raise ValueError("Invalid Huffman tree")

    symbols = [0] * size
    num_bits = [0] * size
    for sym, weight in enumerate(full_weights):
        if weight:
            span = 1 << (weight - 1)
            idx = rank_start[weight]
            rank_start[weight] = idx + span
            symbols[idx : idx + span] = [sym] * span
            num_bits[idx : idx + span] = [max_bits + 1 - weight] * span

    return max_bits, symbols, num_bits


def zstd_read_huffman_table(data, start, end):
    if start >= end:
        raise ValueError("Truncated Huffman header")

    header = data[start]
    pos = start + 1
    if header >= 128:
        num_weights = header - 127
        num_bytes = (num_weights + 1) // 2
        if pos + num_bytes > end:
            raise ValueError("Truncated Huffman weights")

        weights = [(data[pos + (i >> 1)] >> (0 if i & 1 else 4)) & 0x0f for i in range(num_weights)]
        return zstd_build_huffman_table(weights), 1 + num_bytes

    fse_end = pos + header
    if fse_end > end:
        raise ValueError("Truncated Huffman FSE weights")

    (acc_log, symbols, num_bits, base), used = zstd_read_fse_table(data, pos, fse_end, 6)
    bit_start = pos + used
    state = zstd_rev_init(data, bit_start, fse_end)
    state1 = zstd_rev_read(data, bit_start, state, acc_log)
    state2 = zstd_rev_read(data, bit_start, state, acc_log)

    weights = []
    while True:
        weights.append(symbols[state1])

        if zstd_rev_remaining(bit_start, state) < num_bits[state1]:
            weights.append(symbols[state2])
            break

        state1 = base[state1] + zstd_rev_read(data, bit_start, state, num_bits[state1])
        weights.append(symbols[state2])

        if zstd_rev_remaining(bit_start, state) < num_bits[state2]:
            weights.append(symbols[state1])
            break

        state2 = base[state2] + zstd_rev_read(data, bit_start, state, num_bits[state2])

    return zstd_build_huffman_table(weights), 1 + header


def zstd_decode_huffman_stream(table, data, start, end, out_size):
    max_bits, symbols, num_bits = table
    pos, container, bits = zstd_rev_init(data, start, end)
    mask = (1 << max_bits) - 1
    out = bytearray(out_size)

    for i in range(out_size):
        while bits < max_bits and pos > start:
            pos -= 1
            container = (container << 8) | data[pos]
            bits += 8

        if bits >= max_bits:
            idx = (container >> (bits - max_bits)) & mask
        else:
            idx = (container << (max_bits - bits)) & mask

        out[i] = symbols[idx]
        bits -= num_bits[idx]
        if bits < 0:
            raise ValueError("Huffman stream underrun")

        container &= (1 << bits) - 1

    if pos != start or bits:
        raise ValueError("Huffman stream trailing bits")

    return bytes(out)


def zstd_decode_literals(data, pos, end, prev_huff):
    if pos >= end:
        raise ValueError("Truncated literals header")

    first = data[pos]
    lit_type = first & 3
    size_fmt = (first >> 2) & 3
    if lit_type < 2:
        if size_fmt in (0, 2):
            regen_size = first >> 3
            pos += 1
        elif size_fmt == 1:
            regen_size = ((first | data[pos + 1] << 8) >> 4) & 0xfff
            pos += 2
        else:
            regen_size = ((first | data[pos + 1] << 8 | data[pos + 2] << 16) >> 4) & 0xfffff
            pos += 3
        if lit_type == 0:
            if pos + regen_size > end:
                raise ValueError("Raw literals overflow")
            return bytes(data[pos : pos + regen_size]), pos + regen_size, prev_huff
        if pos >= end:
            raise ValueError("Truncated RLE literal")
        return bytes([data[pos]]) * regen_size, pos + 1, prev_huff

    if size_fmt < 2:
        val = first | data[pos + 1] << 8 | data[pos + 2] << 16
        pos += 3
        num_streams = 1 if size_fmt == 0 else 4
        regen_size = (val >> 4) & 0x3ff
        comp_size = (val >> 14) & 0x3ff
    elif size_fmt == 2:
        val = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        num_streams = 4
        regen_size = (val >> 4) & 0x3fff
        comp_size = (val >> 18) & 0x3fff
    else:
        val = struct.unpack_from("<I", data, pos)[0] | data[pos + 4] << 32
        pos += 5
        num_streams = 4
        regen_size = (val >> 4) & 0x3ffff
        comp_size = (val >> 22) & 0x3ffff

    sec_end = pos + comp_size

    if sec_end > end:
        raise ValueError("Compressed literals overflow")

    if lit_type == 2:
        huff_table, used = zstd_read_huffman_table(data, pos, sec_end)
        pos += used
    elif prev_huff is None:
        raise ValueError("Missing previous Huffman table")
    else:
        huff_table = prev_huff

    if num_streams == 1:
        return zstd_decode_huffman_stream(huff_table, data, pos, sec_end, regen_size), sec_end, huff_table

    if pos + 6 > sec_end:
        raise ValueError("Truncated Huffman jump table")

    s1, s2, s3 = struct.unpack_from("<3H", data, pos)
    pos += 6
    e1 = pos + s1
    e2 = e1 + s2
    e3 = e2 + s3
    chunk = (regen_size + 3) // 4

    if e3 > sec_end:
        raise ValueError("Invalid Huffman stream sizes")

    literals = (
        zstd_decode_huffman_stream(huff_table, data, pos, e1, chunk)
        + zstd_decode_huffman_stream(huff_table, data, e1, e2, chunk)
        + zstd_decode_huffman_stream(huff_table, data, e2, e3, chunk)
        + zstd_decode_huffman_stream(huff_table, data, e3, sec_end, regen_size - 3 * chunk)
    )

    return literals, sec_end, huff_table


def zstd_select_fse(mode, data, pos, end, max_log, predefined, previous):
    if mode == 0:
        return predefined, pos
    if mode == 1:
        return (0, [data[pos]], [0], [0]), pos + 1
    if mode == 2:
        table, used = zstd_read_fse_table(data, pos, end, max_log)
        return table, pos + used
    if previous is None:
        raise ValueError("Missing previous FSE table")
    return previous, pos


class ZstdDecompressor:
    def _decode_block(self, data):
        end = len(data)
        literals, pos, self._huff = zstd_decode_literals(data, 0, end, self._huff)
        first = data[pos]
        pos += 1

        if first == 0:
            return literals

        if first < 128:
            num_seq = first
        elif first < 255:
            num_seq = ((first - 128) << 8) + data[pos]
            pos += 1
        else:
            num_seq = data[pos] + (data[pos + 1] << 8) + 0x7f00
            pos += 2

        if pos >= end or data[pos] & 3:
            raise ValueError("Invalid sequence modes")

        modes = data[pos]
        pos += 1
        self._ll, pos = zstd_select_fse((modes >> 6) & 3, data, pos, end, 9, ZSTD_PREDEF_LL, self._ll)
        self._of, pos = zstd_select_fse((modes >> 4) & 3, data, pos, end, 8, ZSTD_PREDEF_OF, self._of)
        self._ml, pos = zstd_select_fse((modes >> 2) & 3, data, pos, end, 9, ZSTD_PREDEF_ML, self._ml)
        ll_log, ll_syms, ll_nb, ll_base = self._ll
        of_log, of_syms, of_nb, of_base = self._of
        ml_log, ml_syms, ml_nb, ml_base = self._ml
        rstate = zstd_rev_init(data, pos, end)
        ll_state = zstd_rev_read(data, pos, rstate, ll_log)
        of_state = zstd_rev_read(data, pos, rstate, of_log)
        ml_state = zstd_rev_read(data, pos, rstate, ml_log)
        rep = self._rep
        lit_pos = 0
        lit_len = len(literals)
        out = bytearray()
        history = self._window

        for seq_idx in range(num_seq):
            ll_sym = ll_syms[ll_state]
            of_sym = of_syms[of_state]
            ml_sym = ml_syms[ml_state]
            offset_val = (1 << of_sym) + zstd_rev_read(data, pos, rstate, of_sym)
            match_len = ZSTD_ML_BASE[ml_sym] + zstd_rev_read(data, pos, rstate, ZSTD_ML_BITS[ml_sym])
            lit_count = ZSTD_LL_BASE[ll_sym] + zstd_rev_read(data, pos, rstate, ZSTD_LL_BITS[ll_sym])

            if seq_idx != num_seq - 1:
                ll_state = ll_base[ll_state] + zstd_rev_read(data, pos, rstate, ll_nb[ll_state])
                ml_state = ml_base[ml_state] + zstd_rev_read(data, pos, rstate, ml_nb[ml_state])
                of_state = of_base[of_state] + zstd_rev_read(data, pos, rstate, of_nb[of_state])

            if offset_val > 3:
                offset = offset_val - 3
                rep[2] = rep[1]
                rep[1] = rep[0]
                rep[0] = offset
            else:
                idx = offset_val - 1 + (lit_count == 0)
                if idx == 0:
                    offset = rep[0]
                elif idx == 1:
                    offset = rep[1]
                    rep[1] = rep[0]
                    rep[0] = offset
                elif idx == 2:
                    offset = rep[2]
                    rep[2] = rep[1]
                    rep[1] = rep[0]
                    rep[0] = offset
                else:
                    offset = rep[0] - 1
                    rep[2] = rep[1]
                    rep[1] = rep[0]
                    rep[0] = offset

            if lit_pos + lit_count > lit_len:
                raise ValueError("Literals length overflow")

            out.extend(literals[lit_pos : lit_pos + lit_count])
            lit_pos += lit_count

            if offset <= 0 or offset > len(history) + len(out):
                raise ValueError("Invalid match offset")

            if offset <= len(out):
                match_pos = len(out) - offset
                if offset >= match_len:
                    out.extend(out[match_pos : match_pos + match_len])
                else:
                    pattern = out[match_pos:]
                    out.extend(pattern * (match_len // offset) + pattern[: match_len % offset])
            else:
                hist_off = offset - len(out)
                take = min(match_len, hist_off)
                out.extend(history[len(history) - hist_off : len(history) - hist_off + take])
                rem = match_len - take
                read_pos = 0
                while rem > 0:
                    copy_len = min(rem, len(out) - read_pos)
                    out.extend(out[read_pos : read_pos + copy_len])
                    read_pos += copy_len
                    rem -= copy_len

        if zstd_rev_remaining(pos, rstate):
            raise ValueError("Trailing sequence bits")

        out.extend(literals[lit_pos:])
        return bytes(out)

    def decompress_frame(self, buf):
        while True:
            magic = buf.ru32l()
            if (magic & 0xfffffff0) != 0x184d2a50:
                break

            buf.skip(buf.ru32l())

        if magic != 0xfd2fb528:
            raise ValueError("Invalid zstd magic")

        fhd = buf.ru8()
        if fhd & 0x18:
            raise ValueError("Reserved frame header bit set")

        fcs_flag = (fhd >> 6) & 3
        single_seg = (fhd >> 5) & 1
        has_checksum = bool((fhd >> 2) & 1)
        did_flag = fhd & 3
        did_size = (0, 1, 2, 4)[did_flag]
        fcs_size = (single_seg, 2, 4, 8)[fcs_flag]
        window_size = 0
        if not single_seg:
            win_desc = buf.ru8()
            win_base = 1 << (10 + (win_desc >> 3))
            window_size = win_base + (win_base >> 3) * (win_desc & 7)

        buf.skip(did_size)

        content_size = None
        if fcs_size == 1:
            content_size = buf.ru8()
        elif fcs_size == 2:
            content_size = buf.ru16l() + 256
        elif fcs_size == 4:
            content_size = buf.ru32l()
        elif fcs_size == 8:
            content_size = buf.ru64l()
        if single_seg:
            window_size = content_size

        self._window = bytearray()
        self._rep = [1, 4, 8]
        self._huff = None
        self._ll = None
        self._of = None
        self._ml = None
        output = bytearray()
        last_block = 0
        while not last_block:
            header = buf.ru24l()
            last_block = header & 1
            block_type = (header >> 1) & 3
            block_size = header >> 3

            if block_type == 3:
                raise ValueError("Reserved block type")

            if block_type == 0:
                block = buf.read(block_size)
            elif block_type == 1:
                block = buf.read(1) * block_size
            else:
                block = self._decode_block(buf.read(block_size))

            if len(block) > 131072:
                raise ValueError("Block exceeds max size")

            output.extend(block)
            self._window.extend(block)
            if window_size > 0 and len(self._window) > window_size:
                del self._window[: len(self._window) - window_size]

        if has_checksum:
            expected = buf.ru32l()
            if zstd_xxh64(output) != expected:
                raise ValueError("Content checksum mismatch")

        if content_size is not None and len(output) != content_size:
            raise ValueError("Content size mismatch")

        return bytes(output)


if TYPE_CHECKING:
    has_zstd = True
    import pyzstd as zstd
else:
    # try to import zstd library as python doesn't ship it for versions < 3.14
    has_zstd = True
    try:
        import pyzstd as zstd
    except ImportError:
        try:
            if sys.version_info >= (3, 14):
                from compression import zstd
            else:
                from backports import zstd
        except ImportError:
            has_zstd = False

has_zstd = has_zstd and not native_mode


# stream zstd compressed data from src to dst
def stream_zstd(src, dst, compressed_size, chunk_size=1 << 24):
    if has_zstd:
        remaining = compressed_size
        decompressor = zstd.ZstdDecompressor()

        while remaining > 0:
            chunk = src.read(min(chunk_size, remaining))
            if len(chunk) == 0:
                break

            dst.write(decompressor.decompress(chunk))
            remaining -= len(chunk)

        src.seek(-len(decompressor.unused_data), 1)
    else:
        src = Buf(src)
        src.setunit(compressed_size)

        decompressor = ZstdDecompressor()
        while src.hasunit():
            dst.write(decompressor.decompress_frame(src))


DJVU_ZP_P = tuple(row[0] for row in DJVU_ZP_TABLE)
DJVU_ZP_M = tuple(row[1] for row in DJVU_ZP_TABLE)
DJVU_ZP_UP = tuple(row[2] for row in DJVU_ZP_TABLE)
DJVU_ZP_DN = tuple(row[3] for row in DJVU_ZP_TABLE)
DJVU_ZP_FFZT = tuple(next((k for k in range(8) if not (i & (0x80 >> k))), 8) for i in range(256))


class DjvuZPDecoder:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.a = 0
        self.code = (self.read_byte() << 8) | self.read_byte()
        self.delay = 25
        self.scount = 0
        self.buffer = 0
        self.preload()
        self.fence = self.code if self.code < 0x8000 else 0x7fff

    def read_byte(self) -> int:
        if self.pos < len(self.data):
            b = self.data[self.pos]
            self.pos += 1
            return b

        return 0xff

    def preload(self) -> None:
        while self.scount <= 24:
            if self.pos < len(self.data):
                b = self.data[self.pos]
                self.pos += 1
            else:
                b = 0xff
                self.delay -= 1
                if self.delay < 1:
                    raise EOFError("End of DjVu ZP stream")

            self.buffer = ((self.buffer << 8) | b) & 0xffffffff
            self.scount += 8

    def ffz(self, x: int) -> int:
        return (DJVU_ZP_FFZT[x & 0xff] + 8) if x >= 0xff00 else DJVU_ZP_FFZT[(x >> 8) & 0xff]

    def decode_bit_simple(self) -> int:
        z = 0x8000 + (self.a >> 1)

        if z > self.code:
            z = 0x10000 - z
            self.a += z
            self.code += z
            shift = self.ffz(self.a)
            self.scount -= shift
            self.a = (self.a << shift) & 0xffff
            self.code = ((self.code << shift) & 0xffff) | ((self.buffer >> self.scount) & ((1 << shift) - 1))

            if self.scount < 16:
                self.preload()

            self.fence = self.code if self.code < 0x8000 else 0x7fff
            return 1
        else:
            self.scount -= 1
            self.a = (z << 1) & 0xffff
            self.code = ((self.code << 1) & 0xffff) | ((self.buffer >> self.scount) & 1)

            if self.scount < 16:
                self.preload()

            self.fence = self.code if self.code < 0x8000 else 0x7fff
            return 0

    def decode_raw(self, bits: int) -> int:
        n = 1
        limit = 1 << bits
        while n < limit:
            n = (n << 1) | self.decode_bit_simple()

        return n - limit

    def decode_ctx(self, ctx: list[int], idx: int) -> int:
        c = ctx[idx]
        z = self.a + DJVU_ZP_P[c]
        if z <= self.fence:
            self.a = z
            return c & 1

        bit = c & 1
        d = 0x6000 + ((z + self.a) >> 2)
        if z > d:
            z = d

        if z > self.code:
            z = 0x10000 - z
            self.a += z
            self.code += z
            ctx[idx] = DJVU_ZP_DN[c]
            shift = self.ffz(self.a)
            self.scount -= shift
            self.a = (self.a << shift) & 0xffff
            self.code = ((self.code << shift) & 0xffff) | ((self.buffer >> self.scount) & ((1 << shift) - 1))

            if self.scount < 16:
                self.preload()

            self.fence = self.code if self.code < 0x8000 else 0x7fff
            return bit ^ 1
        else:
            if self.a >= DJVU_ZP_M[c]:
                ctx[idx] = DJVU_ZP_UP[c]

            self.scount -= 1
            self.a = (z << 1) & 0xffff
            self.code = ((self.code << 1) & 0xffff) | ((self.buffer >> self.scount) & 1)

            if self.scount < 16:
                self.preload()

            self.fence = self.code if self.code < 0x8000 else 0x7fff
            return bit

    def decode_binary(self, ctx: list[int], base: int, bits: int) -> int:
        n = 1
        limit = 1 << bits
        while n < limit:
            n = (n << 1) | self.decode_ctx(ctx, base + n - 1)

        return n - limit


def djvu_bzz_decompress(data: bytes) -> bytes:
    zp = DjvuZPDecoder(data)
    ctx = [0] * 300
    out = bytearray()

    while True:
        size = zp.decode_raw(24)
        if size == 0:
            break

        if size > 4096 * 1024:
            raise ValueError(f"Invalid BZZ block size: {size}")

        fshift = 0
        if zp.decode_bit_simple():
            fshift += 1
            if zp.decode_bit_simple():
                fshift += 1

        mtf = list(range(256))
        freq = [0, 0, 0, 0]
        fadd = 4
        mtfno = 3
        markerpos = -1
        buf = bytearray(size)

        for i in range(0, size):
            ctxid = 2 if mtfno > 2 else mtfno
            if zp.decode_ctx(ctx, ctxid):
                mtfno = 0
            elif zp.decode_ctx(ctx, 3 + ctxid):
                mtfno = 1
            elif zp.decode_ctx(ctx, 6):
                mtfno = 2 + zp.decode_binary(ctx, 7, 1)
            elif zp.decode_ctx(ctx, 8):
                mtfno = 4 + zp.decode_binary(ctx, 9, 2)
            elif zp.decode_ctx(ctx, 12):
                mtfno = 8 + zp.decode_binary(ctx, 13, 3)
            elif zp.decode_ctx(ctx, 20):
                mtfno = 16 + zp.decode_binary(ctx, 21, 4)
            elif zp.decode_ctx(ctx, 36):
                mtfno = 32 + zp.decode_binary(ctx, 37, 5)
            elif zp.decode_ctx(ctx, 68):
                mtfno = 64 + zp.decode_binary(ctx, 69, 6)
            elif zp.decode_ctx(ctx, 132):
                mtfno = 128 + zp.decode_binary(ctx, 133, 7)
            else:
                mtfno = 256
                buf[i] = 0
                markerpos = i
                continue

            c = mtf[mtfno]
            buf[i] = c
            fadd += fadd >> fshift
            if fadd > 0x10000000:
                fadd >>= 24
                freq[0] >>= 24
                freq[1] >>= 24
                freq[2] >>= 24
                freq[3] >>= 24

            fc = fadd + (freq[mtfno] if mtfno < 4 else 0)
            k = mtfno
            while k >= 4:
                mtf[k] = mtf[k - 1]
                k -= 1

            while k > 0 and fc >= freq[k - 1]:
                mtf[k] = mtf[k - 1]
                freq[k] = freq[k - 1]
                k -= 1

            mtf[k] = c
            freq[k] = fc

        if markerpos < 1 or markerpos >= size:
            raise ValueError("Corrupt BZZ stream (invalid marker position)")

        posn = [0] * size
        count = [0] * 256
        for i in range(0, size):
            if i == markerpos:
                continue

            c = buf[i]
            posn[i] = (c << 24) | (count[c] & 0xffffff)
            count[c] += 1

        last = 1
        for i in range(0, 256):
            tmp = count[i]
            count[i] = last
            last += tmp

        i = 0
        last = size - 1
        while last > 0:
            n = posn[i]
            c = n >> 24
            last -= 1
            buf[last] = c
            i = count[c] + (n & 0xffffff)

        if i != markerpos:
            raise ValueError("Corrupt BZZ stream (BWT reconstruction failed)")

        out.extend(buf[: size - 1])

    return bytes(out)


class TreeOutputter(object):
    def __init__(self, target):
        self.fd = tempfd()
        self.target = target

    @classmethod
    def request(cls, dick, key="tar"):
        index = secrets.get_parameter(register_dict=dick, register_name=key)

        if index is None:
            return None

        return cls(dick[key])

    def add_file(self, name: str, buf: Buf, block_size: int = 2**24):
        name = name.replace("\x00", "_")
        bname = name.encode("utf-8")
        if len(bname) > 100:
            raise ValueError(f"Name {name} is too long")

        hdr = bytearray()
        hdr += bname + bytes(100 - len(bname))
        hdr += b"0000644\x00"
        hdr += b"0001000\x00"
        hdr += b"0001000\x00"

        blength = oct(buf.available())[2:].zfill(7).encode("utf-8") + b"\x00"

        hdr += blength + bytes(12 - len(blength))

        hdr += b"00000000000\x00"
        hdr += b"        "
        hdr += b"0"
        hdr += bytes(100)

        hdr += b"ustar\x0000"
        hdr += bytes(512 - len(hdr))

        checksum = sum(hdr)
        hdr[148:156] = f"{checksum:06o}\x00 ".encode("ascii")

        self.fd.write(hdr)

        written = 0
        while True:
            chunk = buf.read(min(buf.available(), block_size))
            if len(chunk) == 0:
                break

            written += len(chunk)

            self.fd.write(chunk)

        if written % 512:
            self.fd.write(bytes(512 - (written % 512)))

    def add_directory(self, name: str):
        bname = name.encode("utf-8")
        if len(bname) > 100:
            raise ValueError(f"Name {name} is too long")

        hdr = bytearray()
        hdr += bname + bytes(100 - len(bname))
        hdr += b"0000755\x00"
        hdr += b"0001000\x00"
        hdr += b"0001000\x00"
        hdr += b"00000000000\x00"
        hdr += b"00000000000\x00"
        hdr += b"        "
        hdr += b"5"
        hdr += bytes(100)

        hdr += b"ustar\x0000"
        hdr += bytes(512 - len(hdr))

        checksum = sum(hdr)
        hdr[148:156] = f"{checksum:06o}\x00 ".encode("ascii")

        self.fd.write(hdr)

    def finalize(self):
        self.fd.write(bytes(1024))
        self.fd.seek(0)

        self.target["blob"] = chew(self.fd, blob_mode=True)


class Span(object):
    def __init__(self) -> None:
        self.ranges: list[list[int]] = []

    def add(self, address: int, length: int) -> None:
        self.ranges.append([address, address + length])

        self._fix()

    def _fix(self) -> None:
        new_ranges: list[list[int]] = []
        ranges = sorted(self.ranges, key=lambda x: x[0])

        for r in ranges:
            new_ranges.append(r)

            if len(new_ranges) >= 2 and new_ranges[-2][1] == new_ranges[-1][0]:
                new_ranges[-2][1] = new_ranges[-1][1]
                new_ranges.pop()

        self.ranges = new_ranges
