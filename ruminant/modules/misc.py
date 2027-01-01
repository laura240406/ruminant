from .. import module, utils, ruminant_types
from ..buf import Buf
from . import chew
import tempfile
import sqlite3
import zlib
import base64


@module.register
class TorrentModule(module.RuminantModule):
    desc = "BitTorrent files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        with buf:
            try:
                if buf.read(1) != b"d":
                    return False

                for i in range(0, 3):
                    c = buf.read(1)
                    if c in b"0123456789":
                        pass
                    elif c == b":":
                        return True
                    else:
                        return False

                return False
            except Exception:
                return False

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "magnet"

        meta["data"] = utils.read_bencode(self.buf)

        return meta


@module.register
class Sqlite3Module(module.RuminantModule):
    desc = "sqlite3 database files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(16) == b"SQLite format 3\x00"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "sqlite3"

        self.buf.skip(16)

        meta["header"] = {}
        meta["header"]["page-size"] = self.buf.ru16()
        if meta["header"]["page-size"] == 1:
            meta["header"]["page-size"] = 65536
        meta["header"]["write-version"] = self.buf.ru8()
        meta["header"]["read-version"] = self.buf.ru8()
        meta["header"]["reserved-per-page"] = self.buf.ru8()
        meta["header"]["max-embedded-payload-fraction"] = self.buf.ru8()
        meta["header"]["min-embedded-payload-fraction"] = self.buf.ru8()
        meta["header"]["leaf-payload-fraction"] = self.buf.ru8()
        meta["header"]["file-change-count"] = self.buf.ru32()
        meta["header"]["page-count"] = self.buf.ru32()
        meta["header"]["first-freelist"] = self.buf.ru32()
        meta["header"]["freelist-count"] = self.buf.ru32()
        meta["header"]["schema-cookie"] = self.buf.ru32()
        meta["header"]["schema-format"] = self.buf.ru32()
        meta["header"]["default-page-cache-size"] = self.buf.ru32()
        meta["header"]["largest-broot-page"] = self.buf.ru32()
        meta["header"]["encoding"] = utils.unraw(self.buf.ru32(), 4, {1: "UTF-8", 2: "UTF-16le", 3: "UTF-16be"})
        meta["header"]["user-version"] = self.buf.ru32()
        meta["header"]["incremental-vaccum-mode"] = self.buf.ru32()
        meta["header"]["application-id"] = self.buf.ru32()
        meta["header"]["reserved"] = self.buf.rh(20)
        meta["header"]["version-valid-for"] = self.buf.ru32()
        meta["header"]["sqlite-version-number"] = self.buf.ru32()

        fd = tempfile.NamedTemporaryFile()
        self.buf.seek(0)
        to_copy = meta["header"]["page-size"] * meta["header"]["page-count"]
        while to_copy > 0:
            fd.write(self.buf.read(min(to_copy, 1 << 24)))
            to_copy = max(to_copy - (1 << 24), 0)

        db = sqlite3.connect(fd.name)
        cur = db.cursor()

        meta["schema"] = [x[0] for x in cur.execute("SELECT sql FROM sqlite_master")]

        db.close()
        fd.close()

        return meta


@module.register
class GitModule(module.RuminantModule):
    desc = "Git-related files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        if buf.available() < 6:
            return False

        if buf.peek(4) not in (b"blob", b"tree", b"comm"):
            return False

        try:
            with buf:
                line = buf.rzs()
                line = line.split(" ")
                assert len(line) == 2
                assert line[0] in ("blob", "tree", "commit")
                int(line[1])
                return True
        except Exception:
            return False

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "git"

        line = self.buf.rzs().split(" ")
        meta["header"] = {}
        meta["header"]["type"] = line[0]
        meta["header"]["length"] = int(line[1])

        self.buf.pasunit(meta["header"]["length"])

        match meta["header"]["type"]:
            case "tree":
                meta["data"] = []
                while self.buf.hasunit():
                    line = self.buf.rzs().split(" ")
                    meta["data"].append({
                        "filename": line[1],
                        "mode": line[0],
                        "sha1": self.buf.rh(20),
                    })
            case "blob":
                with self.buf.subunit():
                    meta["data"] = chew(self.buf)
            case "commit":
                meta["data"] = {}
                meta["data"]["header"] = []
                while True:
                    line = utils.decode(self.buf.rl())
                    if line == "":
                        break

                    if line.startswith("gpgsig"):
                        line += "\n" + utils.decode(self.buf.rl()).strip()

                        while not line.endswith("-----"):
                            line += "\n" + utils.decode(self.buf.rl()).strip()

                    line = line.split(" ")
                    meta["data"]["header"].append({
                        "key": line[0],
                        "value": " ".join(line[1:]),
                    })

                meta["data"]["commit-message"] = self.buf.rs(self.buf.unit).strip().split("\n")

                for header in meta["data"]["header"]:
                    match header["key"]:
                        case "gpgsig":
                            header["parsed"] = chew(header["value"].encode("utf-8"))
                        case "author" | "committer":
                            header["parsed"] = {}
                            line = header["value"].split(" ")
                            header["parsed"]["name"] = " ".join(line[:-3])
                            header["parsed"]["email"] = line[-3][1:-1]
                            header["parsed"]["timestamp"] = utils.unix_to_date(int(line[-2]))
                            header["parsed"]["timezone"] = line[-1]

        self.buf.sapunit()

        return meta


@module.register
class BplistModule(module.RuminantModule):
    desc = "Apple binary property lists."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(8) == b"bplist00" and buf.available() >= 40

    def read_size(self, op):
        if op & 0x0f != 0x0f:
            return op & 0x0f

        return int.from_bytes(self.buf.read(2 ** (self.buf.ru8() & 0x0f)), "big")

    def rebuild(self, obj, objs):
        match obj["type"]:
            case "dict":
                value = {}
                for entry in obj["value"]:
                    value[self.rebuild(objs[entry["key"]], objs)] = self.rebuild(objs[entry["value"]], objs)

                return value
            case "array":
                return [self.rebuild(objs[x], objs) for x in obj["value"]]
            case _:
                return obj.get("value")

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "bplist"

        self.buf.seek(self.buf.available() - 32)
        meta["trailer"] = {}
        meta["trailer"]["reserved"] = self.buf.rh(5)
        meta["trailer"]["sort-version"] = self.buf.ru8()
        meta["trailer"]["offset-table-size"] = self.buf.ru8()
        meta["trailer"]["object-reference-size"] = self.buf.ru8()
        meta["trailer"]["object-count"] = self.buf.ru64()
        meta["trailer"]["top-object-offset"] = self.buf.ru64()
        meta["trailer"]["offset-table-offset"] = self.buf.ru64()

        objects = []
        for i in range(0, meta["trailer"]["object-count"]):
            self.buf.seek(meta["trailer"]["offset-table-offset"] + meta["trailer"]["offset-table-size"] * i)
            self.buf.seek(int.from_bytes(self.buf.read(meta["trailer"]["offset-table-size"]), "big"))

            obj: dict = {}
            obj["offset"] = self.buf.tell() - 8

            op = self.buf.ru8()
            match op >> 4:
                case 0b0000:
                    obj["type"] = {
                        0b0000: "null",
                        0b1000: "false",
                        0b1001: "true",
                        0b1111: "fill",
                    }.get(op & 0x0f, f"Unknown simple (0b{bin(op & 0x0f)[2:].zfill(4)})")
                    obj["value"] = {0b1000: False, 0b1001: True}.get(op & 0x0f)
                case 0b0001:
                    obj["type"] = "int"
                    obj["size"] = self.read_size(op)
                    obj["value"] = int.from_bytes(self.buf.read(2 ** obj["size"]), "big")
                case 0b0010:
                    obj["type"] = "real"
                    obj["size"] = self.read_size(op)

                    match obj["size"]:
                        case 2:
                            obj["value"] = self.buf.rf32()
                        case 3:
                            obj["value"] = self.buf.rf64()
                        case _:
                            obj["value"] = None
                            obj["unknown"] = True
                case 0b0011:
                    obj["type"] = "date"
                    val = self.buf.rf64()
                    obj["value"] = (
                        utils.unix_to_date(int(val) + 978307200)[:-6] + "." + str(val).split(".")[1].zfill(6)[:6] + "+00:00"
                    )
                case 0b0100:
                    obj["type"] = "data"
                    obj["size"] = self.read_size(op)
                    obj["value"] = self.buf.rh(obj["size"])
                case 0b0101:
                    obj["type"] = "ascii-string"
                    obj["size"] = self.read_size(op)
                    obj["value"] = self.buf.read(obj["size"]).decode("latin-1")
                case 0b0110:
                    obj["type"] = "unicode-string"
                    obj["size"] = self.read_size(op)
                    obj["value"] = self.buf.read(obj["size"] * 2).decode("utf-16be")
                case 0b1000:
                    obj["type"] = "uid"
                    obj["size"] = self.read_size(op)
                    obj["value"] = int.from_bytes(self.buf.read(obj["size"] + 1), "big")
                case 0b1010:
                    obj["type"] = "array"
                    obj["size"] = self.read_size(op)

                    obj["value"] = [
                        int.from_bytes(
                            self.buf.read(meta["trailer"]["object-reference-size"]),
                            "big",
                        )
                        for i in range(0, obj["size"])
                    ]
                case 0b1101:
                    obj["type"] = "dict"
                    obj["size"] = self.read_size(op)
                    keys = [
                        int.from_bytes(
                            self.buf.read(meta["trailer"]["object-reference-size"]),
                            "big",
                        )
                        for i in range(0, obj["size"])
                    ]
                    obj["value"] = [
                        {
                            "key": key,
                            "value": int.from_bytes(
                                self.buf.read(meta["trailer"]["object-reference-size"]),
                                "big",
                            ),
                        }
                        for key in keys
                    ]
                case _:
                    obj["type"] = f"Unknown (0b{bin(op >> 4)[2:].zfill(4)})"
                    obj["unknown"] = True

            objects.append(obj)

        meta["objects"] = objects
        meta["root"] = self.rebuild(objects[meta["trailer"]["top-object-offset"]], objects)

        self.buf.seek(self.buf.size())

        return meta


@module.register
class OsmPbfFormat(module.RuminantModule):
    desc = "OpenStreetMap protobuf files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        if buf.available() < 15:
            return False

        with buf:
            if buf.ru32() & 0xfffffff0 != 0:
                return False

            if buf.ru16() != 0x0a09:
                return False

            if buf.rs(9) != "OSMHeader":
                return False
        return True

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "osm-pbf"

        meta["blobs"] = []
        while self.buf.available() > 0:
            blob: dict = {}
            blob["header"] = {}
            blob["header"]["length"] = self.buf.ru32()

            self.buf.pasunit(blob["header"]["length"])

            blob["header"]["data"] = utils.read_protobuf(
                self.buf,
                self.buf.unit,
                True,
                {"keys": {1: "type", 2: "indexdata", 3: "datasize"}, 1: "utf-8"},
            )

            self.buf.sapunit()

            self.buf.pasunit(blob["header"]["data"]["datasize"])

            body = utils.read_protobuf(self.buf, self.buf.unit)
            blob["body-size"] = body[2]

            keys = list(body.keys())
            keys.remove(2)
            blob["compression"] = utils.unraw(
                keys[0],
                1,
                {
                    0x01: "raw",
                    0x03: "zlib",
                    0x04: "lzma",
                    0x05: "bzip2",
                    0x06: "lz4",
                    0x07: "zstd",
                },
                True,
            )

            content = body[keys[0]]
            match blob["compression"]:
                case "raw":
                    pass
                case "zlib":
                    content = zlib.decompress(content)
                case _:
                    blob["unknown"] = True

            if "unknown" not in blob:
                buf = Buf(content)
                # https://github.com/openstreetmap/OSM-binary/blob/master/osmpbf/osmformat.proto
                blob["data"] = utils.read_protobuf(
                    buf,
                    buf.available(),
                    True,
                    {
                        "OSMHeader": {
                            "keys": {
                                1: "bbox",
                                4: "required_features",
                                5: "optional_features",
                                16: "writingprogram",
                                17: "source",
                                32: "osmosis_replication_timestamp",
                                33: "osmosis_replication_sequence_number",
                                34: "osmosis_replication_base_url",
                            },
                            1: {
                                "keys": {1: "left", 2: "right", 3: "top", 4: "bottom"},
                                1: "s64",
                                2: "s64",
                                3: "s64",
                                4: "s64",
                            },
                            4: "utf-8",
                            5: "utf-8",
                            16: "utf-8",
                            17: "utf-8",
                            34: "utf-8",
                        },
                        "OSMData": {
                            "keys": {1: "stringtable", 2: "primitivegroup"},
                            1: {"keys": {1: "s"}, 1: "utf-8"},
                            2: {
                                "keys": {
                                    1: "nodes",
                                    2: "dense",
                                    3: "ways",
                                    4: "relations",
                                    5: "changesets",
                                },
                                1: {},
                                2: {
                                    "keys": {
                                        1: "id",
                                        5: "denseinfo",
                                        8: "lat",
                                        9: "lon",
                                        10: "keys_vals",
                                    },
                                    1: "i64",
                                    5: {
                                        "keys": {
                                            1: "version",
                                            2: "timestamp",
                                            3: "changeset",
                                            4: "uid",
                                            5: "user_sid",
                                            6: "visible",
                                        },
                                        1: "u32",
                                        2: "i64",
                                        3: "i64",
                                        4: "i32",
                                        5: "i32",
                                        6: "u8",
                                    },
                                    8: "i64",
                                    9: "i64",
                                    10: "u32",
                                },
                                3: {
                                    "keys": {
                                        1: "id",
                                        2: "keys",
                                        3: "vals",
                                        4: "info",
                                        8: "refs",
                                        9: "lat",
                                        10: "lon",
                                    },
                                    2: "u32",
                                    3: "u32",
                                    4: {
                                        "keys": {
                                            1: "version",
                                            2: "timestamp",
                                            3: "changeset",
                                            4: "uid",
                                            5: "user_sid",
                                            6: "visible",
                                        }
                                    },
                                    8: "i64",
                                    9: "i64",
                                    10: "i64",
                                },
                                4: {},
                                5: {},
                            },
                        },
                    }.get(blob["header"]["data"]["type"], {}),
                )

            self.buf.sapunit()

            meta["blobs"].append(blob)

        return meta


@module.register
class MicrosoftPrinterSettingsModule(module.RuminantModule):
    desc = "Microsoft printer settings files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        if buf.available() < 220:
            return False

        with buf:
            buf.seek(64)
            if buf.ru16l() != 0x0401:
                return False

            buf.seek(68)
            if buf.ru16l() != 220:
                return False

            return buf.size() >= buf.ru16l() + 220

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "printer-setting"

        meta["device-name"] = self.buf.rs(64, "utf-16le")
        meta["spec-version"] = self.buf.ru16l()
        meta["driver-version"] = self.buf.ru16l()
        meta["size"] = self.buf.ru16l()
        meta["driver-extra-size"] = self.buf.ru16l()
        meta["fields"] = self.buf.ru32l()
        meta["orientation"] = self.buf.ri16l()
        meta["paper-size"] = self.buf.ri16l()
        meta["paper-length"] = self.buf.ri16l()
        meta["paper-width"] = self.buf.ri16l()
        meta["scale"] = self.buf.ri16l()
        meta["copies"] = self.buf.ri16l()
        meta["default-source"] = self.buf.ri16l()
        meta["print-quality"] = self.buf.ri16l()
        meta["color"] = self.buf.ri16l()
        meta["duplex"] = self.buf.ri16l()
        meta["y-resolution"] = self.buf.ri16l()
        meta["tt-option"] = self.buf.ri16l()
        meta["collate"] = self.buf.ri16l()
        meta["form-name"] = self.buf.rs(64, "utf-16le")
        meta["log-pixels"] = self.buf.ru16l()
        meta["bits-per-pel"] = self.buf.ru32l()
        meta["pels-width"] = self.buf.ru32l()
        meta["pels-height"] = self.buf.ru32l()
        meta["display-flags"] = self.buf.ru32l()
        meta["display-frequency"] = self.buf.ru32l()
        meta["icm-method"] = self.buf.ru32l()
        meta["icm-intent"] = self.buf.ru32l()
        meta["media-type"] = self.buf.ru32l()
        meta["dither-type"] = self.buf.ru32l()
        meta["reserved1"] = self.buf.ru32l()
        meta["reserved2"] = self.buf.ru32l()
        meta["panning-width"] = self.buf.ru32l()
        meta["panning-height"] = self.buf.ru32l()

        self.buf.pasunit(meta["driver-extra-size"])

        with self.buf.subunit():
            meta["driver-extra"] = chew(self.buf, blob_mode=True)

        self.buf.sapunit()

        return meta


@module.register
class EUDCCModule(module.RuminantModule):
    desc = "EU Digital COVID Certificate contents."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"HC1:"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "eudcc"

        self.buf.skip(4)
        meta["content"] = utils.read_cbor(Buf(zlib.decompress(utils.b45decode(self.buf.readline().strip()))))

        return meta


@module.register
class CTIEModule(module.RuminantModule):
    desc = "CTIE COVID Certificate contents."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(7) == b"CTIE://"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "ctie"

        self.buf.skip(7)

        content = base64.b64decode(self.buf.rl()).decode().strip().split("\n")
        meta["msvac-id"] = content[0][5:33]

        text = content[0][33:]
        rest = ""
        while True:
            try:
                assert not ("=" in text and text[-1] != "=")

                sig = Buf(base64.b64decode(text))
                break
            except Exception:
                rest = text[-1] + rest
                text = text[:-1]

        meta["sig"] = utils.read_der(sig)
        meta["certificate-name"] = rest
        meta["claims"] = "\n".join(content[1:]).split("&&")

        return meta


@module.register
class MnovaModule(module.RuminantModule):
    desc = "Mestrelab Research mnova files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(27) == b"Mestrelab Research S.L.\xf1\xe2\xd3\xc4"

    def rqstring(self) -> str:
        return self.buf.rs(self.buf.ru32(), "utf-16be")

    def skip_extension(self, target: dict, count: int = -1):
        tree = []

        depth = 0
        while True:
            if self.buf.pu32() == 0:
                self.buf.skip(4)
                break

            self.buf.pasunit(self.buf.ru32())
            depth += 1

        for i in range(0, depth):
            tree.append(self.buf.rh(self.buf.unit))
            self.buf.sapunit()

        if depth:
            target["extension-tree" + "" if count == -1 else str(count)] = tree

    def read_canvas_item_list(self) -> dict:
        record: dict = {}

        self.skip_extension(record)

        self.buf.pasunit(self.buf.ru32())

        record["item-count"] = self.buf.ru32()
        record["item-length"] = self.buf.ru32()

        self.buf.pasunit(record["item-length"])

        record["items"] = []
        for i in range(0, record["item-count"]):
            item: dict = {}
            self.skip_extension(item)

            self.buf.pasunit(self.buf.ru32())

            item["rtti"] = utils.unraw(
                self.buf.ru32(),
                4,
                {
                    102: "Arrow",
                    103: "Ellipse",
                    104: "Rectangle",
                    105: "Polygon",
                    106: "Image",
                    107: "Text",
                    108: "Layout Template",
                    109: "NMR Spectrum",
                    110: "Molecule",
                    111: "OLE Object",
                    112: "Mass Spectrum",
                    113: "Graph",
                    114: "Compound",
                    115: "ElViS Spectrum",
                    116: "Chromatogram",
                },
                True,
            )
            u = self.buf.ruuid()
            item["plugin-id"] = {
                "04a0efb9-23d6-458f-b526-ea06b71a650f": "document",
                "5b0a2812-8ee2-406f-8030-84f5f6ac4a4b": "nmr",
                "65b47fe2-e426-4d14-87ce-eb8428e84301": "molecule",
                "5c1895eb-0054-40b1-bd42-192ef6589f83": "mass",
                "39db093f-a281-4123-962d-c1dfbc2078f5": "chrom",
                "d1956e14-b9ae-4b39-a507-a139a58688e3": "uvir",
                "bb281d8b-a70c-4dca-844f-0bc5a7e8ca55": "draw",
                "ac42064e-d2b2-4562-8bc1-eb1f0664f083": "ssnmr",
                "93b68a3a-5603-4d4a-b403-5a188771ea46": "epr",
                "85ed0dd7-a68d-444c-a09a-e7502b3f7594": "jcamp",
                "320490f8-34e1-4be3-a3c5-f63f5d3bf263": "da",
                "533b0bf3-4ce1-4f28-a8f8-e2403af97030": "db",
                "6475debf-ab41-4fed-ae06-7996a427201c": "se",
                "6f96fbd7-e418-4013-a9fa-b588f305c21e": "asv",
                "0514d764-3d21-464b-bd67-9cca55af6510": "mbinding",
                "80261f66-a825-41a8-b01a-f5ff88da6d68": "scripting",
                "e9203abf-ee6f-4618-af06-a84de1bcfe61": "pyscripting",
                "effc3cb8-fabe-4f8f-8f85-e3fbd630f5c1": "pubdatasets",
                "0b0981e9-31d2-40a8-a130-8301ad31bf88": "chemometrics",
                "c3715d24-7d35-4175-8e14-07566fdbf544": "nmrpredictor",
                "f65fd237-2dc6-48dc-a5c4-653294f80b78": "hosqachemometrics",
                "2e3874be-7ec3-4758-b71e-dd6f7cfd3d61": "advancedchemometrics",
            }.get(u, f"Unknown ({u})")

            self.buf.skip(self.buf.ru32())

            self.buf.pasunit(self.buf.ru32())

            item["base-data"] = {}
            self.skip_extension(item["base-data"])
            self.skip_extension(item["base-data"], 2)

            print(self.buf.rh(self.buf.unit))

            self.buf.sapunit()

            item["payload"] = self.buf.rh(self.buf.ru32())

            self.buf.sapunit()
            record["items"].append(item)

        self.buf.sapunit()

        self.buf.sapunit()

        return record

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "mnova"

        self.buf.skip(27)

        queue = []
        # lvl 0
        if self.buf.pu32() != 0:
            self.buf.pasunit(self.buf.ru32())
            # lvl 1
            if self.buf.pu32() != 0:
                self.buf.pasunit(self.buf.ru32())
                # lvl 2
                if self.buf.pu32() != 0:
                    self.buf.pasunit(self.buf.ru32())
                    # lvl 3
                    if self.buf.pu32() != 0:
                        self.buf.pasunit(self.buf.ru32())
                        # lvl 4
                        if self.buf.pu32() != 0:
                            self.buf.pasunit(self.buf.ru32())
                            # lvl 5
                            if self.buf.pu32() != 0:
                                self.buf.pasunit(self.buf.ru32())
                                # lvl 6
                                if self.buf.pu32() != 0:
                                    self.buf.pasunit(self.buf.ru32())
                                    # lvl 7
                                    if self.buf.pu32() != 0:
                                        self.buf.pasunit(self.buf.ru32())
                                        # lvl 8
                                        if self.buf.pu32() != 0:
                                            self.buf.pasunit(self.buf.ru32())
                                            # lvl 9
                                            if self.buf.pu32() != 0:
                                                self.buf.pasunit(self.buf.ru32())
                                                data: dict = {}
                                                self.skip_extension(data)
                                                queue.append(data)
                                                self.buf.sapunit()  # lvl 9
                                                queue.append({"header-footer-settings-payload": self.buf.rh(self.buf.unit)})
                                            self.buf.sapunit()  # lvl 8
                                            queue.append({"signature-identities-payload": self.buf.rh(self.buf.unit)})
                                        self.buf.sapunit()  # lvl 7
                                        queue.append({"doc-history-item-payload": self.buf.rh(self.buf.unit)})
                                    self.buf.sapunit()  # lvl 6
                                    queue.append({"is-template": self.buf.ru8()})
                                self.buf.sapunit()  # lvl 5
                                queue.append({"is-landscape": self.buf.ru8()})
                            self.buf.sapunit()  # lvl 4
                            queue.append({"doc-store-items-payload": self.buf.rh(self.buf.unit)})
                        self.buf.sapunit()  # lvl 3
                        data = {}
                        self.skip_extension(data)
                        # inner
                        self.buf.pasunit(self.buf.ru32())
                        data["uuid-count"] = self.buf.ru32()
                        data["uuids"] = [self.buf.ruuid() for i in range(0, data["uuid-count"])]
                        queue.append(data)
                        self.buf.sapunit()  # inner
                    self.buf.sapunit()  # lvl 2
                    queue.append({
                        "doc-format-marker": self.buf.ru32(),
                        "doc-type": self.buf.ru8(),
                        "doc-level-items": self.read_canvas_item_list(),
                    })
                self.buf.sapunit()  # lvl 1
                queue.append({"app-name": self.rqstring(), "app-version": self.rqstring()})
            self.buf.sapunit()  # lvl 0

        for entry in queue[::-1]:
            meta |= entry

        self.buf.pasunit(self.buf.ru32())
        meta["document-uuid"] = self.buf.ruuid()
        self.buf.sapunit()

        self.buf.pasunit(self.buf.ru32())
        with self.buf.subunit():
            meta["history"] = chew(self.buf)
        self.buf.sapunit()

        self.buf.pasunit(self.buf.ru32())
        self.buf.pasunit(self.buf.ru32())
        meta["page-default-rect"] = [self.buf.ru32() for i in range(0, 4)]
        meta["margins-default-rect"] = [self.buf.ru32() for i in range(0, 4)]
        self.buf.sapunit()

        with self.buf.subunit():
            meta["pages"] = chew(self.buf)
        self.buf.sapunit()

        return meta
