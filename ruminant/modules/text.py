from .. import module, utils, ruminant_types
from ..buf import Buf
from . import chew
import json
import base64
import binascii
import struct
from xml.etree import ElementTree as ET


@module.register
class Utf8Module(module.RuminantModule):
    priority = 1
    desc = "UTF-8 encoded text.\nThis is detected on a best-effort basis and also tries to detect base64, XML or JSON encoding."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        try:
            assert buf.available() > 0 and buf.available() < 1000000
            for i in buf.peek(buf.available()).decode("utf-8"):
                assert ord(i) >= 0x20 or ord(i) in (0x0a, 0x0d, 0x09)

            return True
        except Exception:
            return False

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "text"

        content = self.buf.rs(self.buf.available())

        try:
            assert content.startswith("data:image/")
            sdata = ";".join(content.split(";")[1:]).split(",")
            encoding, data = sdata[0], ",".join(sdata[1:])

            bdata: bytes
            match encoding:
                case "utf8":
                    bdata = data.encode("utf-8")
                case "base64":
                    bdata = base64.b64decode(data, validate=True)
                case _:
                    raise ValueError()

            content = chew(bdata)
            meta["decoder"] = "data-uri"
            meta["encoding"] = encoding
        except Exception:
            try:
                content = utils.xml_to_dict(content, fail=True)
                meta["decoder"] = "xml"
            except Exception:
                try:
                    assert content[0] == "{"
                    content = json.loads(content)
                    meta["decoder"] = "json"
                except Exception:
                    try:
                        blob = None
                        for i in range(0, 4):
                            try:
                                blob = chew(base64.b64decode(content.replace("\n", "") + "=" * i, validate=True))
                                break
                            except binascii.Error:
                                pass

                        assert blob is not None

                        content = blob
                        meta["decoder"] = "base64"
                    except Exception:
                        content = content.split("\n")
                        meta["decoder"] = "lines"

        meta["data"] = content

        return meta


@module.register
class EmptyModule(module.RuminantModule):
    desc = "Empty files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.available() == 0

    def chew(self) -> ruminant_types.JSON:
        return {"type": "empty"}


@module.register
class ZeroesModule(module.RuminantModule):
    priorty = 2
    desc = "Files containing only zero bytes."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        with buf:
            first = True
            s = 0
            while buf.available() > 0:
                s += sum(buf.read(min(buf.available(), 65536 if first else 2**24)))
                first = False
                if s != 0:
                    return False

        return True

    def chew(self) -> ruminant_types.JSON:
        self.buf.skip(self.buf.available())
        return {"type": "zeroes"}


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
