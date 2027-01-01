from .. import module, utils, ruminant_types
from ..buf import Buf
from . import chew
import base64
import hashlib
import struct
import zlib
from xml.etree import ElementTree as ET


@module.register
class VbmetaModule(module.RuminantModule):
    desc = "vbmeta partitions from AVB."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"AVB0"

    # read a public key given the algorithm
    def read_pubkey(self, algo):
        key = {}

        match algo:
            # RSA is the only supported family right now
            case (
                "SHA256_RSA2048" | "SHA256_RSA4096" | "SHA256_RSA8192" | "SHA512_RSA2048" | "SHA512_RSA4096" | "SHA512_RSA8192"
            ):
                bits = self.buf.ru32()
                key["bits"] = bits
                key["n0inv"] = self.buf.ru32()
                key["modulus"] = int.from_bytes(self.buf.read((bits + 7) // 8)) & ((1 << bits) - 1)
                key["rrmodn"] = int.from_bytes(self.buf.read((bits + 7) // 8)) & ((1 << bits) - 1)

                n = key["modulus"]
                # check whether values are correct
                key["n0inv-correct"] = key["n0inv"] == 2**32 - pow(n, -1, 2**32)
                key["rrmodn-correct"] = key["rrmodn"] == 2 ** (key["bits"] * 2) % n

        return key

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "vbmeta"

        self.buf.skip(4)
        meta["header"] = {}
        meta["header"]["libavb-version"] = f"{self.buf.ru32()}.{self.buf.ru32()}"
        meta["header"]["authentication-data-block-size"] = self.buf.ru64()
        meta["header"]["auxiliary-data-block-size"] = self.buf.ru64()
        # signature algorithm
        meta["header"]["algorithm-type"] = utils.unraw(
            self.buf.ru32(),
            4,
            {
                0x00: "NONE",
                0x01: "SHA256_RSA2048",
                0x02: "SHA256_RSA4096",
                0x03: "SHA256_RSA8192",
                0x04: "SHA512_RSA2048",
                0x05: "SHA512_RSA4096",
                0x06: "SHA512_RSA8192",
            },
        )
        meta["header"]["hash-offset"] = self.buf.ru64()
        meta["header"]["hash-size"] = self.buf.ru64()
        meta["header"]["signature-offset"] = self.buf.ru64()
        meta["header"]["signature-size"] = self.buf.ru64()
        meta["header"]["public-key-offset"] = self.buf.ru64()
        meta["header"]["public-key-size"] = self.buf.ru64()
        meta["header"]["public-key-metadata-offset"] = self.buf.ru64()
        meta["header"]["public-key-metadata-size"] = self.buf.ru64()
        meta["header"]["descriptors-offset"] = self.buf.ru64()
        meta["header"]["descriptors-size"] = self.buf.ru64()
        temp = self.buf.ru64()
        # rollback index to prevent downgrades
        # it's supposed to be an incrementing integer
        # Google uses the unix timestamp as it increments with time and also specifies the signing date
        meta["header"]["rollback-index"] = {
            "raw": temp,
            "date": utils.unix_to_date(temp),
        }
        # flags are unused right now
        meta["header"]["flags"] = utils.unpack_flags(self.buf.ru32(), [])
        meta["header"]["rollback-index-location"] = self.buf.ru32()
        meta["header"]["release-string"] = self.buf.rs(48)
        # unused right now, room for extension
        meta["header"]["padding"] = chew(self.buf.read(128), blob_mode=True)

        meta["authentication-data-block"] = {}
        self.buf.seek(256 + meta["header"]["hash-offset"])
        meta["authentication-data-block"]["hash"] = self.buf.rh(meta["header"]["hash-size"])
        self.buf.seek(256 + meta["header"]["signature-offset"])
        meta["authentication-data-block"]["signature"] = self.buf.rh(meta["header"]["signature-size"])

        meta["auxiliary-data-block"] = {}

        self.buf.seek(256 + meta["header"]["authentication-data-block-size"] + meta["header"]["descriptors-offset"])
        self.buf.pasunit(meta["header"]["descriptors-size"])

        # these are now kind of key-value pairs
        meta["auxiliary-data-block"]["descriptors"] = []
        while self.buf.hasunit():
            tag: dict = {}
            typ = self.buf.ru64()
            tag["type"] = None
            tag["length"] = self.buf.ru64()
            tag["payload"] = {}

            self.buf.pasunit(tag["length"])
            match typ:
                # key-value pair
                case 0x00:
                    tag["type"] = "PROPERTY"
                    klen = self.buf.ru64()
                    vlen = self.buf.ru64()
                    tag["payload"]["key"] = self.buf.rs(klen)
                    self.buf.skip(1)
                    tag["payload"]["value"] = self.buf.rs(vlen)
                    self.buf.skip(1)
                # dm-verity hash tree for partition with optional forward error correction
                case 0x01:
                    tag["type"] = "HASHTREE"
                    tag["payload"]["dm-verity-version"] = self.buf.ru32()
                    tag["payload"]["image-size"] = self.buf.ru64()
                    tag["payload"]["tree-offset"] = self.buf.ru64()
                    tag["payload"]["tree-size"] = self.buf.ru64()
                    tag["payload"]["data-block-size"] = self.buf.ru32()
                    tag["payload"]["hash-block-size"] = self.buf.ru32()
                    tag["payload"]["fec-num-roots"] = self.buf.ru32()
                    tag["payload"]["fec-offset"] = self.buf.ru64()
                    tag["payload"]["fec-size"] = self.buf.ru64()
                    tag["payload"]["hash-name"] = self.buf.rs(32)
                    tag["payload"]["partition-name-length"] = self.buf.ru32()
                    tag["payload"]["salt-length"] = self.buf.ru32()
                    tag["payload"]["root-digest-length"] = self.buf.ru32()
                    tag["payload"]["flags"] = utils.unpack_flags(self.buf.ru32(), [])
                    tag["payload"]["reserved"] = chew(self.buf.read(60), blob_mode=True)
                    tag["payload"]["partition-name"] = self.buf.rs(tag["payload"]["partition-name-length"])
                    tag["payload"]["salt"] = self.buf.rh(tag["payload"]["salt-length"])
                    tag["payload"]["root-digest"] = self.buf.rh(tag["payload"]["root-digest-length"])
                # root hash for partition
                case 0x02:
                    tag["type"] = "HASH"
                    tag["payload"]["image-size"] = self.buf.ru64()
                    tag["payload"]["hash-name"] = self.buf.rs(32)
                    tag["payload"]["partition-name-length"] = self.buf.ru32()
                    tag["payload"]["salt-length"] = self.buf.ru32()
                    tag["payload"]["root-digest-length"] = self.buf.ru32()
                    tag["payload"]["reserved"] = chew(self.buf.read(64), blob_mode=True)
                    tag["payload"]["partition-name"] = self.buf.rs(tag["payload"]["partition-name-length"])
                    tag["payload"]["salt"] = self.buf.rh(tag["payload"]["salt-length"])
                    tag["payload"]["root-digest"] = self.buf.rh(tag["payload"]["root-digest-length"])
                # command line for Linux kernel, seems to be baked into the kernel nowadays so unused
                case 0x03:
                    tag["type"] = "KERNEL_CMDLINE"
                    tag["payload"]["flags"] = utils.unpack_flags(self.buf.ru32(), [])
                    tag["payload"]["cmdline"] = self.buf.rs(self.buf.ru32())
                # chain partition signed by other key
                case 0x04:
                    tag["type"] = "CHAIN_PARTITION"
                    tag["payload"]["rollback-index-location"] = self.buf.ru32()
                    tag["payload"]["partition-name-length"] = self.buf.ru32()
                    tag["payload"]["public-key-length"] = self.buf.ru32()
                    tag["payload"]["flags"] = utils.unpack_flags(self.buf.ru32(), [])
                    tag["payload"]["reserved"] = chew(self.buf.read(60), blob_mode=True)
                    tag["payload"]["partition-name"] = self.buf.rs(tag["payload"]["partition-name-length"])
                    tag["payload"]["public-key"] = self.read_pubkey(meta["header"]["algorithm-type"]["name"])
                case _:
                    tag["type"] = f"UNKNOWN (0x{hex(typ)[2:].zfill(16)})"
                    tag["payload"]["blob"] = chew(self.buf.readunit())

            self.buf.sapunit()

            # align to 8 bytes
            if tag["length"] % 8:
                self.buf.skip(8 - (tag["length"] % 8))

            meta["auxiliary-data-block"]["descriptors"].append(tag)

        self.buf.sapunit()

        # images don't have to be signed so check
        if meta["header"]["public-key-size"]:
            self.buf.seek(256 + meta["header"]["authentication-data-block-size"] + meta["header"]["public-key-offset"])
            self.buf.pasunit(meta["header"]["public-key-size"])

            meta["auxiliary-data-block"]["public-key"] = self.read_pubkey(meta["header"]["algorithm-type"]["name"])
            # again, no other algorithm is supported right now
            if "RSA" in meta["header"]["algorithm-type"]["name"]:
                sig = pow(
                    int(meta["authentication-data-block"]["signature"], 16),
                    65537,
                    meta["auxiliary-data-block"]["public-key"]["modulus"],
                ).to_bytes(len(meta["authentication-data-block"]["signature"]) // 2, "big")
                sig = sig[2:].lstrip(b"\xff")[1:]
                meta["auxiliary-data-block"]["public-key"]["signature"] = utils.read_der(Buf(sig))

            self.buf.sapunit()

        # optional public key metadata
        if meta["header"]["public-key-metadata-size"]:
            self.buf.seek(256 + meta["header"]["authentication-data-block-size"] + meta["header"]["public-key-metadata-offset"])
            self.buf.pasunit(meta["header"]["public-key-metadata-size"])

            with self.buf.subunit():
                meta["auxiliary-data-block"]["public-key-metadata"] = chew(self.buf)

            self.buf.sapunit()

        # align to next page
        if self.buf.tell() % 4096:
            self.buf.skip(4096 - (self.buf.tell() % 4096))

        return meta


@module.register
class AndroidBootImgModule(module.RuminantModule):
    dev = True
    desc = "Android boot images"

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(8) == b"ANDROID!"

    # for addresses
    def hex(self, v):
        return {"raw": v, "hex": hex(v)}

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "android-bootimg"

        meta["header"] = {}
        self.buf.skip(40)
        meta["header"]["header-version"] = self.buf.ru32l()
        self.buf.seek(8)
        match meta["header"]["header-version"]:
            case 0:
                meta["header"]["kernel-size"] = self.buf.ru32l()
                meta["header"]["kernel-address"] = self.buf.ru32l()
                meta["header"]["ramdisk-size"] = self.buf.ru32l()
                meta["header"]["ramdisk-address"] = self.buf.ru32l()
                meta["header"]["second-size"] = self.buf.ru32l()
                meta["header"]["second-address"] = self.buf.ru32l()
                meta["header"]["tags-address"] = self.buf.ru32l()
                meta["header"]["page-size"] = self.buf.ru32l()
                meta["header"]["unused"] = self.buf.ru32l()
                meta["header"]["os-version"] = self.buf.ru32l()
                meta["header"]["name"] = self.buf.rs(16)
                meta["header"]["cmdline"] = self.buf.rs(512)
                meta["header"]["id"] = self.buf.rh(32)
                meta["header"]["extra-cmdline"] = self.buf.rs(1024)

                if self.buf.tell() % meta["header"]["page-size"]:
                    self.buf.skip(meta["header"]["page-size"] - (self.buf.tell() % meta["header"]["page-size"]))

                self.buf.pasunit(meta["header"]["kernel-size"])

                with self.buf.subunit():
                    meta["kernel"] = chew(self.buf)

                self.buf.sapunit()

                if self.buf.tell() % meta["header"]["page-size"]:
                    self.buf.skip(meta["header"]["page-size"] - (self.buf.tell() % meta["header"]["page-size"]))

                self.buf.pasunit(meta["header"]["ramdisk-size"])

                with self.buf.subunit():
                    meta["ramdisk"] = chew(self.buf)

                self.buf.sapunit()

                if self.buf.tell() % meta["header"]["page-size"]:
                    self.buf.skip(meta["header"]["page-size"] - (self.buf.tell() % meta["header"]["page-size"]))

                self.buf.pasunit(meta["header"]["second-size"])

                with self.buf.subunit():
                    meta["second"] = chew(self.buf)

                self.buf.sapunit()

                if self.buf.tell() % meta["header"]["page-size"]:
                    self.buf.skip(meta["header"]["page-size"] - (self.buf.tell() % meta["header"]["page-size"]))
            case 3 | 4:
                meta["header"]["kernel-size"] = self.buf.ru32l()
                meta["header"]["ramdisk-size"] = self.buf.ru32l()
                temp = self.buf.ru32l()
                meta["header"]["os-version"] = (
                    f"{(temp >> 25) & 0x7f}.{(temp >> 18) & 0x7f}.{(temp >> 11) & 0x7f} {((temp >> 4) & 0x7f) + 2000}-{str(temp & 0x0f).zfill(2)}"
                )
                meta["header"]["header-size"] = self.buf.ru32l()
                meta["header"]["reserved"] = self.buf.rh(16)
                self.buf.skip(4)
                meta["header"]["cmdline"] = self.buf.rs(1536)

                if meta["header"]["header-version"] == 4:
                    meta["header"]["signature-size"] = self.buf.ru32l()

                self.buf.seek(4096)
                self.buf.pasunit(meta["header"]["kernel-size"])

                with self.buf.subunit():
                    meta["kernel"] = chew(self.buf)

                self.buf.sapunit()
                while self.buf.tell() % 4096:
                    self.buf.skip(1)

                self.buf.pasunit(meta["header"]["ramdisk-size"])

                with self.buf.subunit():
                    meta["ramdisk"] = chew(self.buf)

                self.buf.sapunit()

                if self.buf.tell() % 4096:
                    self.buf.skip(4096 - (self.buf.tell() % 4096))
            case _:
                meta["unknown"] = True

        return meta


@module.register
class FbPackModule(module.RuminantModule):
    desc = "Google Pixel fbpack files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"FBPK"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "fbpk"

        self.buf.skip(4)

        meta["header"] = {}
        meta["header"]["version"] = self.buf.ru32l()

        match meta["header"]["version"]:
            case 2:
                self.buf.pasunit(self.buf.ru32l() - 12)

                meta["header"]["pack-entry-length"] = self.buf.ru32l()
                meta["header"]["platform"] = self.buf.rs(16)
                meta["header"]["build-version"] = self.buf.rs(64)
                meta["header"]["slot-type"] = self.buf.ru32l()
                meta["header"]["data-align"] = self.buf.ru32l()
                meta["header"]["entry-count"] = self.buf.ru32l()
                meta["header"]["total-size"] = self.buf.ru32l()

                self.buf.sapunit()

                self.buf.pasunit(meta["header"]["total-size"] - self.buf.tell())

                meta["entries"] = []
                for i in range(0, meta["header"]["entry-count"]):
                    entry = {}
                    self.buf.pasunit(meta["header"]["pack-entry-length"])

                    entry["type"] = utils.unraw(
                        self.buf.ru32l(),
                        4,
                        {0x00000000: "PARTITION_TABLE", 0x00000001: "PARTITION_DATA", 0x00000002: "SIDELOAD_DATA"},
                        True,
                    )

                    entry["name"] = self.buf.rs(36)
                    entry["product"] = self.buf.rs(40)
                    entry["offset"] = self.buf.ru64l()
                    entry["size"] = self.buf.ru64l()
                    entry["slotted"] = self.buf.ru32l()
                    entry["crc32"] = self.buf.ru32l()

                    self.buf.sapunit()
                    meta["entries"].append(entry)

                self.buf.sapunit()

                with self.buf:
                    for entry in meta["entries"]:
                        self.buf.seek(entry["offset"])
                        self.buf.pasunit(entry["size"])

                        with self.buf.subunit():
                            entry["blob"] = chew(self.buf)

                        self.buf.sapunit()
            case _:
                meta["unknown"] = True

        return meta


@module.register
class AndroidXmlModule(module.RuminantModule):
    desc = "Android binary XML files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.pu32l() == 0x00080003 and buf.pu64l() >> 32 <= buf.available()

    def read_chunk(self):
        chunk = {}
        chunk["type"] = utils.unraw(
            self.buf.ru16l(),
            2,
            {
                0x0000: "RES_NULL_TYPE",
                0x0001: "RES_STRING_POOL_TYPE",
                0x0002: "RES_TABLE_TYPE",
                0x0003: "RES_XML_TYPE",
                0x0100: "RES_XML_START_NAMESPACE_TYPE",
                0x0101: "RES_XML_END_NAMESPACE_TYPE",
                0x0102: "RES_XML_START_ELEMENT_TYPE",
                0x0103: "RES_XML_END_ELEMENT_TYPE",
                0x0104: "RES_XML_CDATA_TYPE",
                0x017f: "RES_XML_LAST_CHUNK_TYPE",
                0x0180: "RES_XML_RESOURCE_MAP_TYPE",
                0x0200: "RES_TABLE_PACKAGE_TYPE",
                0x0201: "RES_TABLE_TYPE_TYPE",
                0x0202: "RES_TABLE_TYPE_SPEC_TYPE",
                0x0203: "RES_TABLE_LIBRARY_TYPE",
                0x0204: "RES_TABLE_OVERLAYABLE_TYPE",
                0x0205: "RES_TABLE_OVERLAYABLE_POLICY_TYPE",
                0x0206: "RES_TABLE_STAGED_ALIAS_TYPE",
            },
            True,
        )
        chunk["header-length"] = self.buf.ru16l()
        chunk["payload-length"] = self.buf.ru32l()

        self.buf.pasunit(chunk["payload-length"] - 8)

        match chunk["type"]:
            case "RES_XML_TYPE":
                chunk["subchunks"] = []
                while self.buf.unit > 0:
                    chunk["subchunks"].append(self.read_chunk())
            case "RES_STRING_POOL_TYPE":
                chunk["data"] = {}
                chunk["data"]["string-count"] = self.buf.ru32l()
                chunk["data"]["style-count"] = self.buf.ru32l()

                chunk["data"]["flags"] = {"raw": self.buf.ru32l(), "names": []}
                if chunk["data"]["flags"]["raw"] & 0x00000001:
                    chunk["data"]["flags"]["names"].append("SORTED")
                if chunk["data"]["flags"]["raw"] & 0x00000100:
                    chunk["data"]["flags"]["names"].append("UTF8")

                chunk["data"]["strings-start"] = self.buf.ru32l()
                chunk["data"]["styles-start"] = self.buf.ru32l()

                chunk["data"]["strings"] = []
                self.buf.skip(chunk["data"]["strings-start"] - 28)
                encoding = "utf8" if "UTF8" in chunk["data"]["flags"]["names"] else "utf16"
                while self.buf.unit > 0:
                    chunk["data"]["strings"].append(
                        self.buf.rs(
                            self.buf.ru16l() * (2 if encoding == "utf16" else 1),
                            encoding,
                        )
                    )
                    self.buf.skip(2)
            case "RES_XML_RESOURCE_MAP_TYPE":
                chunk["data"] = [self.buf.ru32l() for i in range(0, self.buf.unit // 4)]
            case "RES_XML_START_NAMESPACE_TYPE":
                chunk["data"] = {
                    "line-number": self.buf.ru32l(),
                    "comment-index": self.buf.ri32l(),
                    "prefix-index": self.buf.ri32l(),
                    "uri-index": self.buf.ri32l(),
                }
            case "RES_XML_END_NAMESPACE_TYPE":
                chunk["data"] = {
                    "prefix-index": self.buf.ri32l(),
                    "uri-index": self.buf.ri32l(),
                }
            case "RES_XML_START_ELEMENT_TYPE":
                data = {
                    "line-number": self.buf.ru32l(),
                    "comment-index": self.buf.ri32l(),
                    "ns-index": self.buf.ri32l(),
                    "name-index": self.buf.ri32l(),
                    "attribute-start": self.buf.ru16l(),
                    "attribute-size": self.buf.ru16l(),
                    "attribute-count": self.buf.ru16l(),
                    "id-index": self.buf.ru16l(),
                    "class-index": self.buf.ru16l(),
                    "style-index": self.buf.ru16l(),
                    "attributes": [],
                }
                for _ in range(data["attribute-count"]):
                    attr_ns = self.buf.ri32l()
                    attr_name = self.buf.ri32l()
                    raw_val = self.buf.ri32l()
                    val_size = self.buf.ru16l()
                    val_res0 = self.buf.ru8()
                    val_type = self.buf.ru8()
                    val_data = self.buf.ru32l()
                    if val_size > 8:
                        self.buf.skip(val_size - 8)
                    data["attributes"].append({
                        "ns-index": attr_ns,
                        "name-index": attr_name,
                        "raw-value-index": raw_val,
                        "typed-value": {
                            "size": val_size,
                            "res0": val_res0,
                            "type": val_type,
                            "data": val_data,
                        },
                    })
                chunk["data"] = data
            case "RES_XML_CDATA_TYPE":
                chunk["data"] = {
                    "line-number": self.buf.ru32l(),
                    "comment-index": self.buf.ri32l(),
                    "data-index": self.buf.ri32l(),
                    "typed-value": {
                        "size": self.buf.ru16l(),
                        "res0": self.buf.ru8(),
                        "type": self.buf.ru8(),
                        "data": self.buf.ru32l(),
                    },
                }
            case _:
                chunk["unknown"] = True

        self.buf.sapunit()

        return chunk

    def reconstruct(self, root_chunk: dict) -> str:
        subchunks = root_chunk["subchunks"]

        strings: list = []
        namespaces = {}
        active_ns_stack = []

        root = None
        elem_stack: list = []

        prefix: str | None

        def get_str(i: int) -> str:
            if 0 <= i < len(strings):
                return strings[i]

            return ""

        def decode_tv(tv, i: int) -> str:
            val_type = tv.get("type", 0)
            data = tv.get("data", 0)

            if val_type == 0x03:
                return get_str(data if data >= 0 else i)
            elif val_type == 0x01:
                return f"@0x{data:08x}"
            elif val_type == 0x02:
                return f"?0x{data:08x}"
            elif val_type == 0x10:
                signed = struct.unpack("<i", struct.pack("<I", data & 0xffffffff))[0]
                return str(signed)
            elif val_type == 0x11:
                return f"0x{data:x}"
            elif val_type == 0x12:
                return "true" if data != 0 else "false"
            elif val_type == 0x04:
                flt = struct.unpack("<f", struct.pack("<I", data & 0xffffffff))[0]
                return str(flt)
            elif i >= 0:
                return get_str(i)

            return f"0x{data:x}"

        for chunk in subchunks:
            ctype = chunk.get("type")
            data = chunk.get("data")

            if ctype == "RES_STRING_POOL_TYPE" and isinstance(data, dict):
                strings = [str(s) for s in data.get("strings", [])]

            elif ctype == "RES_XML_START_NAMESPACE_TYPE" and isinstance(data, dict):
                prefix = get_str(data.get("prefix-index", -1))
                uri = get_str(data.get("uri-index", -1))
                if prefix and uri:
                    namespaces[uri] = prefix
                    active_ns_stack.append((prefix, uri))

            elif ctype == "RES_XML_END_NAMESPACE_TYPE":
                if active_ns_stack:
                    active_ns_stack.pop()

            elif ctype == "RES_XML_START_ELEMENT_TYPE" and isinstance(data, dict):
                tag = get_str(data.get("name-index", -1)) or "element"
                ns_idx = data.get("ns-index", -1)
                if ns_idx >= 0:
                    uri = get_str(ns_idx)
                    prefix = namespaces.get(uri)
                    qname = f"{prefix}:{tag}" if prefix else tag
                else:
                    qname = tag

                attribs = {}
                if root is None and namespaces:
                    for uri, prefix in namespaces.items():
                        attribs[f"xmlns:{prefix}"] = uri

                for attr in data.get("attributes", []):
                    attr_name = get_str(attr.get("name-index", -1)) or "attr"
                    attr_ns_idx = attr.get("ns-index", -1)
                    if attr_ns_idx >= 0:
                        uri = get_str(attr_ns_idx)
                        prefix = namespaces.get(uri)
                        attr_qname = f"{prefix}:{attr_name}" if prefix else attr_name
                    else:
                        attr_qname = attr_name

                    raw_idx = attr.get("raw-value-index", -1)
                    tv = attr.get("typed-value", {})
                    attribs[attr_qname] = decode_tv(tv, raw_idx)

                elem = ET.Element(qname, attribs)
                if elem_stack:
                    elem_stack[-1].append(elem)
                else:
                    root = elem
                elem_stack.append(elem)

            elif ctype == "RES_XML_CDATA_TYPE" and isinstance(data, dict):
                if elem_stack:
                    text = get_str(data.get("data-index", -1))
                    if text:
                        cur = elem_stack[-1]
                        cur.text = (cur.text or "") + text

            elif ctype == "RES_XML_END_ELEMENT_TYPE":
                if elem_stack:
                    elem_stack.pop()

        if root is None:
            return ""

        ET.indent(root, space="  ")
        body = ET.tostring(root, encoding="unicode")
        return f'<?xml version="1.0" encoding="utf-8"?>\n{body}\n'

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "android-xml"

        meta["root-chunk"] = self.read_chunk()
        meta["content"] = chew(self.reconstruct(meta["root-chunk"]).encode("utf-8"))

        return meta


@module.register
class AndroidBackupModule(module.RuminantModule):
    desc = "Android Backup files produced by adb backup."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(15) == b"ANDROID BACKUP\n"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "android-backup"
        self.buf.skip(15)
        meta["version"] = int(self.buf.rl().decode("utf-8"))
        meta["compressed"] = int(self.buf.rl().decode("utf-8")) == 1
        meta["encryption"] = self.buf.rl().decode("utf-8")

        if meta["encryption"] == "AES-256":
            meta["encryption-parameters"] = {}
            meta["encryption-parameters"]["salt"] = bytes.fromhex(self.buf.rl().decode("utf-8")).hex()
            meta["encryption-parameters"]["checksum-salt"] = bytes.fromhex(self.buf.rl().decode("utf-8")).hex()
            meta["encryption-parameters"]["pbkdf2-rounds"] = int(self.buf.rl().decode("utf-8"))
            meta["encryption-parameters"]["iv"] = bytes.fromhex(self.buf.rl().decode("utf-8")).hex()
            meta["encryption-parameters"]["master-key"] = base64.b64decode(self.buf.rl()).hex()
        else:
            fd = utils.tempfd()
            d = zlib.decompressobj(wbits=15)

            offset = 0
            while True:
                try:
                    block = self.buf.read(1 << 24, free=True)
                    offset += len(block)
                    assert len(block) > 0
                except Exception:
                    break

                fd.write(d.decompress(block))

            self.buf.seek(offset - len(d.unused_data))

            fd.seek(0)
            meta["data"] = chew(fd)

        return meta


@module.register
class DexModule(module.RuminantModule):
    dev = True
    desc = "Dalvik Executable files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        if buf.peek(4) != b"dex\n":
            return False

        with buf:
            buf.skip(4)
            try:
                int(buf.rs(4))
                return True
            except Exception:
                return False

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "dex"

        self.buf.skip(4)
        meta["header"] = {}
        meta["header"]["version"] = int(self.buf.rs(4))
        meta["header"]["checksum"] = {"raw": hex(self.buf.ru32l())[2:].zfill(8)}
        meta["header"]["signature"] = {"raw": self.buf.rh(20)}
        meta["header"]["file-size"] = self.buf.ru32l()

        meta["header"]["header-size"] = self.buf.ru32l()
        self.buf.pasunit(meta["header"]["header-size"] - 40)

        assert self.buf.ru32l() == 0x12345678, "file is big-endian"
        meta["header"]["link"] = {"size": self.buf.ru32l(), "offset": self.buf.ru32l()}
        meta["header"]["map-offset"] = self.buf.ru32l()

        for prefix in [
            "string-ids",
            "type-ids",
            "proto-ids",
            "field-ids",
            "method-ids",
            "class-defs",
            "data",
        ]:
            meta["header"][prefix] = {
                "size": self.buf.ru32l(),
                "offset": self.buf.ru32l(),
            }

        if self.buf.hasunit():
            meta["header"]["container-size"] = self.buf.ru32l()
            meta["header"]["header-offset"] = self.buf.ru32l()

        self.buf.sapunit()

        # strings
        self.buf.seek(meta["header"]["string-ids"]["offset"])
        self.buf.pasunit(meta["header"]["string-ids"]["size"])

        meta["strings"] = []
        while self.buf.unit is not None and self.buf.unit >= 4:
            offset = self.buf.ru32l()
            with self.buf:
                self.buf.resetunit()
                self.buf.seek(offset)
                meta["strings"].append(self.buf.rs(self.buf.ruleb()))

        self.buf.sapunit()

        # calculate checksums
        self.buf.seek(12)
        checksum = hex(zlib.adler32(self.buf.read(meta["header"]["file-size"] - 12)))[2:].zfill(8)
        meta["header"]["checksum"]["correct"] = meta["header"]["checksum"]["raw"] == checksum
        if not meta["header"]["checksum"]["correct"]:
            meta["header"]["checksum"]["actual"] = checksum

        self.buf.seek(32)
        signature = hashlib.sha1(self.buf.read(meta["header"]["file-size"] - 32)).hexdigest()
        meta["header"]["signature"]["correct"] = meta["header"]["signature"]["raw"] == signature
        if not meta["header"]["signature"]["correct"]:
            meta["header"]["signature"]["actual"] = signature

        # seek to end
        self.buf.seek(meta["header"]["file-size"])

        return meta
