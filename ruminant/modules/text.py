from .. import module, utils, ruminant_types
from ..buf import Buf
from . import chew
import json
import base64
import binascii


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
    priority = 2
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
