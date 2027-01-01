from .. import module, ruminant_types
from ..buf import Buf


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
