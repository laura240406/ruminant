from . import chew
from .. import module, utils, constants, ruminant_types
from ..buf import Buf
from ..crypto import PGPussy
import hashlib
from typing import Any


@module.register
class NcsdModule(module.RuminantModule):
    desc = "NCSD Nintendo 3DS Game Card image files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        if buf.available() < 512:
            return False

        return buf.peek(256 + 4)[256:] == b"NCSD"

    def chew(self) -> ruminant_types.JSON:
        # https://www.3dbrew.org/wiki/NCSD
        meta: dict = {}
        meta["type"] = "ncsd"

        meta["header"] = {}
        meta["header"]["signature"] = {"raw": self.buf.rh(256)}
        meta["header"]["signature"] |= utils.ctr_signature_decode(int(meta["header"]["signature"]["raw"], 16))
        self.buf.skip(4)
        meta["header"]["size"] = self.buf.ru32l()

        self.buf.pasunit(min(meta["header"]["size"] * 0x200 - 256 - 8, self.buf.available()))

        meta["header"]["media-id"] = self.buf.ru64l()
        meta["header"]["partition-fs-type"] = utils.unraw(
            self.buf.ru64l(),
            8,
            {
                0x0000000000000000: "None",
                0x0000000000000001: "Normal",
                0x0000000000000003: "FIRM",
                0x0000000000000004: "AGB_FIRM save",
            },
            True,
        )
        meta["header"]["partition-crypt-type"] = list(self.buf.read(8))

        meta["header"]["partitions"] = []
        for i in range(0, 8):
            part = {}
            part["offset"] = self.buf.ru32l() * 0x200
            part["length"] = self.buf.ru32l() * 0x200

            with self.buf:
                self.buf.seek(part["offset"])

                with self.buf.sub(part["length"]):
                    part["blob"] = chew(self.buf)

            meta["header"]["partitions"].append(part)

        meta["header"]["exheader-sha256"] = self.buf.rh(32)
        meta["header"]["additional-header-size"] = self.buf.ru32l()
        meta["header"]["zero-sector-offset"] = self.buf.ru32l()
        meta["header"]["partition-flags"] = {
            "backup-write-wait-time": self.buf.ru8(),
            "reserved1": self.buf.ru16l(),
            "media-card-device-sdk3": utils.unraw(
                self.buf.ru8(),
                1,
                {0x00: "Undefined", 0x01: "NOR Flash", 0x02: "None", 0x03: "BT"},
                True,
            ),
            "media-platform-index": utils.unraw(self.buf.ru8(), 1, {0x01: "CTR"}, True),
            "media-type-index": utils.unraw(
                self.buf.ru8(),
                1,
                {
                    0x00: "Inner Device",
                    0x01: "Card1",
                    0x02: "Card2",
                    0x03: "Extended Device",
                },
                True,
            ),
            "media-unit-size": 0x200 * (2 ** self.buf.ru8()),
            "media-card-device-sdk2": utils.unraw(
                self.buf.ru8(),
                1,
                {0x00: "Undefined", 0x01: "NOR Flash", 0x02: "None", 0x03: "BT"},
                True,
            ),
        }
        meta["header"]["partition-ids"] = [self.buf.ru64l() for i in range(0, 8)]
        meta["header"]["reserved1"] = self.buf.rh(48)
        meta["header"]["writable-address"] = self.buf.ri32l()
        meta["header"]["card-info"] = self.buf.ru32l()
        meta["header"]["reserved2"] = self.buf.rh(248)
        meta["header"]["cardridge-filled-size"] = self.buf.ru32l()
        meta["header"]["reserved3"] = self.buf.rh(12)
        meta["header"]["title-version"] = self.buf.ru16l()
        meta["header"]["card-revision"] = self.buf.ru16l()
        meta["header"]["reserved4"] = self.buf.rh(12)
        meta["header"]["cver-title-id"] = self.buf.ru64l()
        meta["header"]["cver-revision"] = self.buf.ru16l()

        self.buf.pasunit(3286)

        with self.buf.subunit():
            meta["header"]["reserved5"] = chew(self.buf, blob_mode=True)

        self.buf.sapunit()

        meta["header"]["seed"] = self.buf.rh(16)
        meta["header"]["title-key"] = self.buf.rh(16)
        meta["header"]["aes-ccm-mac"] = self.buf.rh(16)
        meta["header"]["aes-ccm-nonce"] = self.buf.rh(12)
        meta["header"]["reserved6"] = self.buf.rh(196)
        meta["header"]["ncch-copy"] = self.buf.rh(256)

        self.buf.sapunit()

        return meta


@module.register
class NcchModule(module.RuminantModule):
    desc = "NCCH Nintendo 3DS files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        if buf.available() < 512:
            return False

        return buf.peek(256 + 4)[256:] == b"NCCH"

    def read_lz11(self):
        assert self.buf.ru8() == 0x11
        decomp_size = self.buf.ru24l()

        data = bytearray()

        while len(data) < decomp_size:
            op = self.buf.ru8()

            for i in range(7, -1, -1):
                if op & (1 << i):
                    b1 = self.buf.ru8()

                    match b1 >> 4:
                        case 0:
                            b2 = self.buf.ru8()
                            count = ((b1 & 0x0f) << 4) + (b2 >> 4) + 0x11
                            offset = ((b2 & 0x0f) << 8) + self.buf.ru8() + 1
                        case 1:
                            b2 = self.buf.ru8()
                            b3 = self.buf.ru8()
                            count = ((b1 & 0x0f) << 12) + (b2 << 4) + (b3 >> 4) + 0x111
                            offset = ((b3 & 0x0f) << 8) + self.buf.ru8() + 1
                        case _:
                            count = (b1 >> 4) + 1
                            offset = ((b1 & 0x0f) << 8) + self.buf.ru8() + 1

                    for j in range(0, count):
                        data += data[-offset : -offset + 1]
                else:
                    data += self.buf.read(1)

                if not len(data) < decomp_size:
                    break

        return bytes(data)

    def read_exefs(self):
        base = self.buf.tell()

        exefs = {}
        exefs["files"] = []
        for i in range(0, 10):
            f = {}
            f["name"] = self.buf.rs(8)
            f["offset"] = self.buf.ru32l()
            f["size"] = self.buf.ru32l()

            with self.buf:
                self.buf.seek(base + 0x200 + f["offset"])

                with self.buf.sub(f["size"]):
                    match f["name"]:
                        case "logo":
                            f["blob"] = chew(self.read_lz11())
                        case ".code":
                            f["blob"] = chew(self.buf, blob_mode=True)
                        case _:
                            f["blob"] = chew(self.buf)

            exefs["files"].append(f)

        exefs["reserved"] = self.buf.rh(0x20)

        for i in range(0, 10):
            exefs["files"][9 - i]["hash"] = self.buf.rh(32)

        return exefs

    def chew(self) -> ruminant_types.JSON:
        # https://www.3dbrew.org/wiki/NCCH#NCCH_Header
        meta: dict = {}
        meta["type"] = "ncch"

        meta["header"] = {}
        meta["header"]["signature"] = {"raw": self.buf.rh(256)}
        meta["header"]["signature"] |= utils.ctr_signature_decode(int(meta["header"]["signature"]["raw"], 16))
        self.buf.skip(4)
        meta["header"]["size"] = self.buf.ru32l()

        self.buf.pasunit(meta["header"]["size"] * 0x200 - 256 - 8)

        meta["header"]["partition-id"] = self.buf.ru64l()
        meta["header"]["maker-code"] = self.buf.rs(2)
        meta["header"]["version"] = self.buf.ru16l()
        meta["header"]["hash-prefix"] = self.buf.rh(4)
        meta["header"]["program-id"] = self.buf.ru64l()
        meta["header"]["reserved1"] = self.buf.rh(16)
        meta["header"]["logo-region-hash"] = self.buf.rh(32)
        meta["header"]["product-code"] = self.buf.rs(16)
        meta["header"]["extended-header-hash"] = self.buf.rh(32)
        meta["header"]["extended-header-size"] = self.buf.ru32l()
        meta["header"]["reserved2"] = self.buf.rh(4)
        meta["header"]["flags"] = {
            "reserved": self.buf.rh(3),
            "crypto-method": self.buf.ru8(),
            "content-platform": utils.unraw(self.buf.ru8(), 1, {0x01: "CTR", 0x02: "New 3DS/Snake"}, True),
            "content-type": utils.unraw(
                self.buf.rb(6),
                1,
                {
                    0x00: "Unspecified",
                    0x01: "System Update",
                    0x02: "Instruction Manual",
                    0x03: "Download Play Child",
                    0x04: "Trial (Demo)",
                    0x05: "Extended System Update",
                },
                True,
            ),
            "content-form-type": utils.unraw(
                self.buf.rb(2),
                1,
                {
                    0x00: "Not Assigned",
                    0x01: "Simple Content",
                    0x02: "Executable without RomFS",
                    0x03: "Executable",
                },
                True,
            ),
            "content-unit-size": 0x200 * (2 ** self.buf.ru8()),
            "bitmask": utils.unpack_flags(
                self.buf.ru8(),
                (
                    (0, "FixedCryptoKey"),
                    (1, "NoMountRomFs"),
                    (2, "NoCrypto"),
                    (5, "UseNewKeyYGenerator"),
                ),
            ),
        }
        meta["header"]["regions"] = {}
        meta["header"]["regions"]["plain"] = {
            "offset": self.buf.ru32l() * 0x200,
            "size": self.buf.ru32l() * 0x200,
        }
        meta["header"]["regions"]["logo"] = {
            "offset": self.buf.ru32l() * 0x200,
            "size": self.buf.ru32l() * 0x200,
        }
        meta["header"]["regions"]["exefs"] = {
            "offset": self.buf.ru32l() * 0x200,
            "size": self.buf.ru32l() * 0x200,
            "hash-size": self.buf.ru32l() * 0x200,
            "reserved": self.buf.ru32l(),
        }
        meta["header"]["regions"]["romfs"] = {
            "offset": self.buf.ru32l() * 0x200,
            "size": self.buf.ru32l() * 0x200,
            "hash-size": self.buf.ru32l() * 0x200,
            "reserved": self.buf.ru32l(),
        }
        meta["header"]["exefs-superblock-hash"] = self.buf.rh(32)
        meta["header"]["romfs-superblock-hash"] = self.buf.rh(32)

        decrypted = "NoCrypto" in meta["header"]["flags"]["bitmask"]["names"]
        for name, region in meta["header"]["regions"].items():
            with self.buf:
                self.buf.seek(region["offset"])
                with self.buf.sub(region["size"]):
                    region["blob"] = chew(self.buf, blob_mode=True)

                self.buf.seek(region["offset"])

                self.buf.pasunit(region["size"])

                region["parsed"] = {}
                match name:
                    case "plain":
                        region["parsed"]["strings"] = []
                        while self.buf.hasunit():
                            region["parsed"]["strings"].append(self.buf.rzs())

                        while len(region["parsed"]["strings"]) > 0 and region["parsed"]["strings"][-1] == "":
                            region["parsed"]["strings"].pop()
                    case "exefs":
                        if decrypted and self.buf.hasunit():
                            region["parsed"] = self.read_exefs()
                    case _:
                        del region["parsed"]

                self.buf.sapunit()

        self.buf.sapunit()

        return meta


@module.register
class SmdhModule(module.RuminantModule):
    desc = "Nintendo 3DS SMDH icon files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"SMDH"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "smdh"

        self.buf.skip(4)
        meta["version"] = self.buf.ru16l()
        meta["reserved1"] = self.buf.ru16l()

        meta["application-structs"] = []
        for i in range(0, 16):
            app = {}
            app["language"] = [
                "Japanese",
                "English",
                "French",  # grr French
                "German",
                "Italian",
                "Spanish",
                "Simplified Chinese",
                "Korean",
                "Dutch",
                "Portuguese",
                "Russian",
                "Traditional Chinese",
                "Unknown",
                "Unknown",
                "Unknown",
                "Unknown",
            ][i]
            app["short-description"] = self.buf.rs(0x80, "utf-16")
            app["long-description"] = self.buf.rs(0x100, "utf-16")
            app["publisher"] = self.buf.rs(0x80, "utf-16")

            meta["application-structs"].append(app)

        meta["application-settings"] = {}
        meta["application-settings"]["ratings"] = {}
        for i in range(0, 16):
            rating = self.buf.ru8()
            name = [
                "CERO (Japan)",
                "ESRB (USA)",
                "Reserved 1",
                "USK (German)",
                "PEGI GEN (Europe)",
                "Reserved 2",
                "PEGI PRT (Portugal)",
                "PEGI BBFC (England)",
                "COB (Australia)",
                "GRB (South Korea)",
                "CGSRR (Taiwan)",
                "Reserved 3",
                "Reserved 4",
                "Reserved 5",
                "Reserved 6",
                "Reserved 7",
            ][i]

            if rating == 0x00:
                continue
            elif rating & 0x80:
                meta["application-settings"]["ratings"][name] = rating - 0x80
            elif rating & 0x40:
                meta["application-settings"]["ratings"][name] = "pending"
            elif rating & 0x20:
                meta["application-settings"]["ratings"][name] = "no restriction"

        meta["application-settings"]["region-lockout"] = utils.unpack_flags(
            self.buf.ru32l(),
            (
                (0, "Japan"),
                (1, "North America"),
                (2, "Europe"),
                (3, "Australia"),
                (4, "China"),
                (5, "Korea"),
                (6, "Taiwan"),
            ),
        )
        meta["application-settings"]["match-maker-id"] = self.buf.ru32l()
        meta["application-settings"]["match-maker-bit-id"] = self.buf.ru64l()
        meta["application-settings"]["flags"] = utils.unpack_flags(
            self.buf.ru32l(),
            (
                (0, "visibility"),
                (1, "auto-boot"),
                (2, "has-3d"),
                (3, "requires-eula"),
                (4, "autosave-on-exit"),
                (5, "has-extended-banner"),
                (6, "region-game-rating-required"),
                (7, "uses-save-data"),
                (8, "record-usage"),
                (9, "disable-sdcard-save-data-backups"),
                (10, "new-3ds-exclusive"),
                (11, "restricted-by-parental-controls"),
            ),
        )
        temp = self.buf.ru8()
        meta["application-settings"]["eula-version"] = f"{self.buf.ru8()}.{temp}"
        meta["application-settings"]["reserved"] = self.buf.ru16l()
        meta["application-settings"]["optimal-animation-default-frame"] = self.buf.rf32()
        meta["application-settings"]["cec-id"] = self.buf.ru32l()
        meta["reserved2"] = self.buf.ru64l()

        self.buf.pasunit(0x1680)

        with self.buf.subunit():
            meta["icon-graphics"] = chew(self.buf, blob_mode=True)

        self.buf.sapunit()

        return meta


@module.register
class DarcModule(module.RuminantModule):
    desc = "Nintendo 3DS DARC archives."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"darc"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "darc"

        self.buf.skip(4)
        assert self.buf.ru16l() == 0xfeff

        meta["header"] = {}
        meta["header"]["length"] = self.buf.ru16l()

        self.buf.pasunit(meta["header"]["length"] - 8)

        meta["header"]["version"] = self.buf.ru32l()
        meta["header"]["file-length"] = self.buf.ru32l()
        meta["header"]["file-table-offset"] = self.buf.ru32l()
        meta["header"]["file-table-length"] = self.buf.ru32l()
        meta["header"]["file-data-offset"] = self.buf.ru32l()

        self.buf.sapunit()

        self.buf.seek(meta["header"]["file-table-offset"])
        self.buf.pasunit(meta["header"]["file-table-length"])

        meta["files"] = []
        todo = None
        while todo is None or todo > 0:
            f = {}
            f["name"] = self.buf.ru32l()
            f["folder"] = bool(f["name"] & 0x01000000)
            f["offset"] = self.buf.ru32l()
            f["length"] = self.buf.ru32l()

            if todo is None:
                todo = f["length"]

            todo -= 1

            meta["files"].append(f)

        self.buf.popunit()

        base = self.buf.tell()
        for f in meta["files"]:
            self.buf.seek(base + (f["name"] & 0x0000ffff))
            f["name"] = self.buf.rwzs()

        m: list[Any] = [[x, None] for x in meta["files"]]
        for i, pair in enumerate(m):
            if pair[0]["folder"]:
                for j in range(i + 1, pair[0]["length"]):
                    m[j][1] = i

        tar = utils.TreeOutputter.request(meta)
        max_offset = meta["header"]["file-data-offset"]
        for pair in m:
            if not pair[0]["folder"]:
                max_offset = max(max_offset, pair[0]["offset"] + pair[0]["length"])

                self.buf.seek(pair[0]["offset"])
                with self.buf.sub(pair[0]["length"]):
                    pair[0]["blob"] = chew(self.buf)

                    if tar:
                        self.buf.seek(0)
                        tar.add_file(pair[0]["name"], self.buf)
            elif tar and pair[1] is not None:
                tar.add_directory(pair[0]["name"])

            if pair[1] is None:
                continue

            if "children" not in m[pair[1]][0]:
                m[pair[1]][0]["children"] = []

            m[pair[1]][0]["children"].append(pair[0])

        meta["files"] = m[0][0]

        if tar:
            tar.finalize()

        self.buf.seek(max_offset)
        meta["hmac"] = self.buf.rh(32)

        return meta


@module.register
class CtrFirmModule(module.RuminantModule):
    desc = "3DS firmware files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"FIRM"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "3ds-firm"

        self.buf.skip(4)
        meta["priority"] = self.buf.ru32l()
        meta["arm11-entrypoint"] = "0x" + hex(self.buf.ru32l())[2:].zfill(8)
        meta["arm9-entrypoint"] = "0x" + hex(self.buf.ru32l())[2:].zfill(8)
        meta["reserved"] = self.buf.rh(0x30)

        meta["sections"] = []
        for i in range(0, 4):
            section: dict = {}
            section["offset"] = self.buf.ru32l()
            section["address"] = "0x" + hex(self.buf.ru32l())[2:].zfill(8)
            section["size"] = self.buf.ru32l()
            section["copy-method"] = utils.unraw(
                self.buf.ru32l(), 4, {0x00000000: "NDMA", 0x00000001: "XDMA", 0x00000002: "memcpy"}, True
            )
            section["sha256"] = {"value": self.buf.rh(0x20)}

            meta["sections"].append(section)

        meta["signature"] = {"raw": self.buf.rh(0x100)}

        max_offset = self.buf.tell()
        for section in meta["sections"]:
            if section["size"] == 0:
                continue

            max_offset = max(max_offset, section["offset"] + section["size"])

            self.buf.seek(section["offset"])
            self.buf.pasunit(section["size"])

            with self.buf.subunit():
                with self.buf:
                    h = hashlib.sha256(self.buf.read(self.buf.available())).hexdigest()
                    if section["sha256"]["value"] != h:
                        section["sha256"]["correct"] = False
                        section["sha256"]["actual"] = h
                    else:
                        section["sha256"]["correct"] = True

                section["blob"] = chew(self.buf)

            self.buf.sapunit()

        self.buf.seek(max_offset)

        meta["signature"] |= utils.ctr_signature_decode(int(meta["signature"]["raw"], 16))

        return meta


@module.register
class CtrOtpModule(module.RuminantModule):
    desc = "3DS OTP files."
    priority = 1

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        if buf.available() < 256:
            return False

        if buf.peek(4) == b"\x0f\xb0\xad\xde":
            return True

        block = buf.peek(16)
        for name, (key, iv) in constants.CTR_OTP_KEYS.items():
            block = PGPussy.aes_cbc(key, iv, block)

            if block[:4] == b"\x0f\xb0\xad\xde":
                return True

        return False

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "3ds-otp"

        if self.buf.peek(4) != b"\x0f\xb0\xad\xde":
            block = self.buf.peek(16)
            for name, (key, iv) in constants.CTR_OTP_KEYS.items():
                block = PGPussy.aes_cbc(key, iv, block)

                if block[:4] == b"\x0f\xb0\xad\xde":
                    meta["encryption"] = name
                    self.buf = Buf(PGPussy.aes_cbc(key, iv, self.buf.read(256)))
                    break
        else:
            meta["encryption"] = "NONE"

        h = hashlib.sha256(self.buf.peek(224)).hexdigest()

        self.buf.skip(4)
        meta["device-id"] = self.buf.ru32l()
        meta["fallback-key-y"] = self.buf.rh(16)
        meta["otp-version"] = self.buf.ru8()
        meta["is-dev"] = self.buf.ru8()
        meta["manufacturing-date"] = (
            f"{str(self.buf.ru8() + 1900).zfill(4)}-{str(self.buf.ru8()).zfill(2)}-{str(self.buf.ru8()).zfill(2)}T{str(self.buf.ru8()).zfill(2)}:{str(self.buf.ru8()).zfill(2)}:{str(self.buf.ru8()).zfill(2)}+00:00"
        )
        meta["ctcert-expiry"] = utils.unix_to_date(self.buf.ru32() if meta["otp-version"] < 5 else self.buf.ru32l())
        meta["ctcert-private-key"] = self.buf.rh(32)
        meta["ctcert-signature"] = self.buf.rh(60)
        meta["reserved"] = self.buf.rh(16)
        meta["boot9-seed"] = self.buf.rh(80)
        meta["sha256"] = {"raw": self.buf.rh(32)}

        if meta["sha256"]["raw"] != h:
            meta["sha256"]["correct"] = False
            meta["sha256"]["actual"] = h
        else:
            meta["sha256"]["correct"] = True

        return meta
