from .. import module, utils, ruminant_types
from ..buf import Buf
from . import chew
import base64
import binascii
import datetime
import gzip
import zlib
import io


@module.register
class NbtModule(module.RuminantModule):
    desc = "Minecraft NBT files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return (not ctx["walk"]) and (buf.pu32() & 0xffffffc0 == 0x0a000000)

    def clean(self, root):
        if isinstance(root, dict):
            for k, v in list(root.items()):
                if k in ("sections", "Heightmaps"):
                    root[k] = None
                else:
                    self.clean(v)
        elif isinstance(root, list):
            for elem in root:
                self.clean(elem)

    def parse(self, root):
        if isinstance(root, dict):
            for k, v in list(root.items()):
                if k == "icon" and isinstance(v, str) and len(v) > 100:
                    try:
                        root[k] = {"raw": v, "parsed": chew(base64.b64decode(v))}
                    except binascii.Error:
                        pass
                else:
                    self.parse(v)
        elif isinstance(root, list):
            for elem in root:
                self.parse(elem)

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "nbt"

        meta["data"] = {}
        while self.buf.available() > 0:
            key, value = utils.read_nbt(self.buf)
            meta["data"][key] = value

        if self.extra_ctx.get("skip-chunk-data"):
            self.clean(meta["data"])

        self.parse(meta["data"])

        return meta


@module.register
class McaModule(module.RuminantModule):
    priority = 1
    desc = "Minecraft chunk region files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        if ctx["walk"]:
            return False

        try:
            with buf:
                if buf.available() < 0x2000:
                    return False

                found_chunk = False
                for i in range(0, 1024):
                    offset = buf.ru32()
                    length = (offset & 0xff) * 0x1000
                    offset = (offset >> 8) * 0x1000

                    if offset < 2 and length != 0:
                        return False

                    if length == 0:
                        continue

                    found_chunk = True

                    with buf:
                        buf.seek(offset)
                        length2 = buf.ru32()
                        if length2 > length:
                            return False

                        if buf.ru8() not in (0x01, 0x02, 0x03, 0x04, 0x7f):
                            return False

                    return found_chunk
        except Exception:
            return False

        return False

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "mca"

        meta["chunk-count"] = 0
        meta["chunks"] = {}
        for i in range(0, 1024):
            offset = self.buf.ru32()
            length = (offset & 0xff) * 0x1000
            offset = (offset >> 8) * 0x1000

            if length != 0:
                meta["chunk-count"] += 1
                chunk: dict = {}
                meta["chunks"][f"({i % 32}, {i // 32})"] = chunk

                chunk["offset"] = offset
                chunk["padded-length"] = length
                chunk["length"] = 0

                with self.buf:
                    self.buf.seek(0x1000 + i * 4)
                    chunk["timestamp"] = datetime.datetime.fromtimestamp(self.buf.ru32(), datetime.timezone.utc).isoformat()

                    self.buf.seek(offset)
                    chunk["length"] = self.buf.ru32()
                    self.buf.pasunit(chunk["length"])

                    chunk["compression"] = utils.unraw(
                        self.buf.ru8(),
                        1,
                        {0x01: "GZip", 0x02: "zlib", 0x03: "Uncompressed"},
                    )

                    data = None
                    content = self.buf.readunit()
                    match chunk["compression"]["raw"]:
                        case 0x01:
                            data = gzip.decompress(content)
                        case 0x02:
                            data = zlib.decompress(content)
                        case 0x03:
                            data = content
                        case _:
                            chunk["unknown"] = True

                    if data is not None:
                        chunk["data"] = chew(data, extra_ctx={"skip-chunk-data": True})

                    self.buf.sapunit()

        m = 0x2000
        for chunk in meta["chunks"].values():
            m = max(m, chunk["offset"] + chunk["padded-length"])

        self.buf.seek(m)

        return meta


@module.register
class MindustrySchematicModule(module.RuminantModule):
    desc = "Mindustry schematic files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"msch"

    def read_object(self, buf):
        typ = buf.ru8()

        match typ:
            case 0:
                return None
            case 1:
                return buf.ri32()
            case 2:
                return buf.ri64()
            case 3:
                return buf.rf32()
            case 4:
                if buf.ru8():
                    return buf.rs(buf.ru16())
            case 5:
                return (buf.ri8(), buf.ri16())
            case 6:
                return [buf.ri32() for i in range(0, buf.ru16())]
            case 7:
                return (buf.ri32(), buf.ri32())
            case 8:
                return [(buf.ri16(), buf.ri16()) for i in range(0, buf.ru8())]
            case 9:
                return (buf.ri8(), buf.ri16())
            case 10:
                return bool(buf.ru8())
            case 11:
                return buf.rf64()
            case 12:
                return buf.ri32()
            case 13:
                return buf.ri16()
            case 14:
                return buf.rh(buf.ru32())
            case 15:
                return buf.ri8()
            case 16:
                return [bool(buf.ru8()) for i in range(0, buf.ru8())]
            case 17:
                return buf.ri32()
            case 18:
                return [(buf.rf32(), buf.rf32()) for i in range(0, buf.ru16())]
            case 19:
                return (buf.rf32(), buf.rf32())
            case 20:
                return buf.ru8()
            case 21:
                return [buf.ri32() for i in range(0, buf.ru16())]
            case 22:
                return [self.read_object(buf) for i in range(0, buf.ru32())]
            case 23:
                return buf.ru16()
            case _:
                raise ValueError(f"Unknown object type {typ}")

    def read_logic(self, buf):
        logic = {}
        logic["version"] = buf.ru8()
        logic["code"] = buf.rs(buf.ru32()).split("\n")

        total = buf.ru32()
        if logic["version"] == 0:
            logic["links"] = [buf.ru32() for i in range(0, total)]
        else:
            logic["links"] = []

            for i in range(0, total):
                link = {}
                link["name"] = buf.rs(buf.ru16())
                link["x"] = buf.ri16()
                link["y"] = buf.ri16()

                logic["links"].append(link)

        return logic

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "mindustry-schematic"

        self.buf.skip(4)
        meta["version"] = self.buf.ru8()

        if meta["version"] not in (0, 1):
            meta["unknown"] = True
            return meta

        blob = io.BytesIO()
        utils.stream_zlib(self.buf, blob, self.buf.available(), revert=True)
        blob.seek(0)
        buf = Buf(blob)

        meta["width"] = buf.ru16()
        meta["height"] = buf.ru16()

        meta["tags"] = {}
        for i in range(0, buf.ru8()):
            name = buf.rs(buf.ru16())
            meta["tags"][name] = buf.rs(buf.ru16())

        meta["blocks"] = []
        for i in range(0, buf.ru8()):
            meta["blocks"].append(buf.rs(buf.ru16()))

        meta["total"] = buf.ru32()

        meta["tiles"] = []
        for i in range(0, meta["total"]):
            tile = {}
            tile["block"] = meta["blocks"][buf.ru8()]
            tile["position"] = (buf.ru16(), buf.ru16())

            if meta["version"] == 0:
                tile["config"] = self.buf.ru32()
            else:
                tile["config"] = self.read_object(buf)

                if tile["block"] == "micro-processor":
                    tile["config"] = self.read_logic(Buf(zlib.decompress(bytes.fromhex(tile["config"]))))

            tile["rotation"] = buf.ru8()

            meta["tiles"].append(tile)

        return meta


@module.register
class TptSaveModule(module.RuminantModule):
    desc = "The Powder Toy save and stamp files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"OPS1"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "tpt-save"

        self.buf.skip(4)
        meta["version"] = self.buf.ru8()
        meta["cell"] = self.buf.ru8()
        meta["width"] = self.buf.ru8()
        meta["height"] = self.buf.ru8()
        meta["to-alloc"] = self.buf.ru32l()

        fd = utils.tempfd()
        utils.stream_bzip2(self.buf, fd, self.buf.available())
        fd.seek(0)
        buf = Buf(fd)

        meta["inner"] = utils.read_bson(buf)

        return meta
