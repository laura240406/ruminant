from .. import module, ruminant_types
from ..buf import Buf
from . import chew
import json
import math


@module.register
class BlendModule(module.RuminantModule):
    dev = True
    desc = "Blender project files, currently kinda broken."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(7) == b"BLENDER"

    def r16(self):
        match self.mode:
            case "le32" | "le64":
                return self.buf.ru16l()
            case "be32" | "be64":
                return self.buf.ru16()

    def r32(self):
        match self.mode:
            case "le32" | "le64":
                return self.buf.ru32l()
            case "be32" | "be64":
                return self.buf.ru32()

    def rptr(self):
        match self.mode:
            case "le32":
                return self.buf.ru32l()
            case "le64":
                return self.buf.ru64l()
            case "be32":
                return self.buf.ru32()
            case "be64":
                return self.buf.ru64()

    def rptrh(self):
        return hex(self.rptr())[2:].zfill(8 if "32" in self.mode else 16)

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "blend"
        self.buf.skip(7)
        meta["mode"] = {"_v": "le32", "_V": "be32", "-v": "le64", "-V": "be64"}[self.buf.rs(2)]
        self.mode = meta["mode"]
        meta["version"] = int(self.buf.rs(3))

        meta["blocks"] = []
        while self.buf.available() > 0:
            block = {}
            block["type"] = self.buf.rs(4)
            block["size"] = self.r32()
            block["ptr"] = self.rptrh()
            block["sdna-index"] = self.r32()
            block["count"] = self.r32()

            self.buf.pasunit(block["size"])

            block["data"] = {}
            match block["type"]:
                case "DNA1":
                    self.buf.skip(4)
                    block["data"]["sections"] = []

                    with self.buf.subunit():
                        while self.buf.available() > 0:
                            section = {}
                            section["name"] = self.buf.rs(4)
                            section["data"] = {}

                            match section["name"]:
                                case "NAME" | "TYPE":
                                    section["data"]["count"] = self.r32()
                                    section["data"]["strings"] = [self.buf.rzs() for i in range(0, section["data"]["count"])]
                                case "TLEN":
                                    count = 0
                                    for s in block["data"]["sections"]:
                                        if s["name"] == "TYPE":
                                            count = len(s["data"]["strings"])
                                            break

                                    section["data"]["sizes"] = [self.r16() for i in range(0, count)]
                                case _:
                                    section["unknown"] = True
                                    self.buf.skip(self.buf.available())

                            block["data"]["sections"].append(section)
                            while self.buf.tell() % 4 != 0:
                                self.buf.skip(1)
                case _:
                    block["unknown"] = True
                    with self.buf.subunit():
                        block["data"]["blob"] = chew(self.buf)

            self.buf.sapunit()
            meta["blocks"].append(block)

        return meta


@module.register
class StlModule(module.RuminantModule):
    priority = 1
    desc = "STL 3D model files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        try:
            with buf:
                buf.skip(80)
                triangle_count = buf.ru32l()
                assert triangle_count > 0
                assert buf.available() >= triangle_count * 50

                for i in range(0, triangle_count):
                    buf.skip(12)

                    for i in range(0, 9):
                        value = buf.rf32l()
                        assert not math.isnan(value)
                        assert not math.isinf(value)
                        assert value >= -1e6
                        assert value <= 1e6

                    assert buf.ru16l() == 0

                return True

        except Exception:
            return False

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "stl"

        meta["header"] = self.buf.rs(80)
        meta["triangle-count"] = self.buf.ru32l()

        minv = [0.0, 0.0, 0.0]
        maxv = [0.0, 0.0, 0.0]
        for i in range(0, meta["triangle-count"]):
            self.buf.skip(12)

            for j in range(0, 3):
                v = (self.buf.rf32l(), self.buf.rf32l(), self.buf.rf32l())
                minv[0] = min(minv[0], v[0])
                minv[1] = min(minv[1], v[1])
                minv[2] = min(minv[2], v[2])
                maxv[0] = max(maxv[0], v[0])
                maxv[1] = max(maxv[1], v[1])
                maxv[2] = max(maxv[2], v[2])

            self.buf.skip(2)

        meta["bounding-box"] = [minv, maxv]

        return meta


@module.register
class GlTFModule(module.RuminantModule):
    desc = "glTF files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"glTF"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "gltf"

        self.buf.skip(4)
        meta["version"] = self.buf.ru32l()

        self.buf.pasunit(self.buf.ru32l() - 12)

        buffer_id = 0
        buffers: list[bytes] = []
        meta["chunks"] = []
        while self.buf.hasunit():
            chunk = {}
            chunk["offset"] = self.buf.tell()
            chunk["length"] = self.buf.ru32l()
            chunk["type"] = self.buf.rs(4)

            self.buf.pasunit(chunk["length"])

            match chunk["type"]:
                case "JSON":
                    chunk["json"] = json.loads(self.buf.rs(self.buf.unit))
                case "BIN":
                    chunk["buffer-id"] = buffer_id
                    buffers.append(self.buf.peek(self.buf.unit))
                    buffer_id += 1
                    with self.buf.subunit():
                        chunk["blob"] = chew(self.buf, blob_mode=True)
                case _:
                    with self.buf.subunit():
                        chunk["blob"] = chew(self.buf, blob_mode=True)

                    chunk["unknown"] = True

            self.buf.sapunit()

            meta["chunks"].append(chunk)

        self.buf.sapunit()

        try:
            with self.buf:
                root = None
                for chunk in meta["chunks"]:
                    if chunk["type"] == "JSON":
                        root = chunk["json"]
                        break

                assert root is not None

                buffer_views = []
                for buffer_view_config in root["bufferViews"]:
                    buffer_views.append(
                        buffers[buffer_view_config["buffer"]][
                            buffer_view_config["byteOffset"] : buffer_view_config["byteOffset"]
                            + buffer_view_config["byteLength"]
                        ]
                    )

                meta["buffer-views"] = [chew(Buf(blob), blob_mode=True) for blob in buffer_views]

                if "images" in root:
                    meta["images"] = []
                    for image_config in root["images"]:
                        meta["images"].append(chew(Buf(buffer_views[image_config["bufferView"]])))

        except Exception as e:
            if module.debug:
                raise e

            pass

        return meta
