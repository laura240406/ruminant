import uuid
import struct
import datetime
from .. import module, utils, ruminant_types, secrets
from ..buf import Buf
from ..media import FFMpreg
from . import chew


def mp4_decode_language(lang_bytes):
    lang_code = int.from_bytes(lang_bytes, byteorder="big") & 0x7fff

    c1 = ((lang_code >> 10) & 0x1f) + 0x60
    c2 = ((lang_code >> 5) & 0x1f) + 0x60
    c3 = (lang_code & 0x1f) + 0x60

    return chr(c1) + chr(c2) + chr(c3)


@module.register
class IsoModule(module.RuminantModule):
    desc = "ISO Base Media files.\nThis includes may file formats like MP4, HEIC/HEIF, AVIF or JPEG2000."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(8)[4:] in (b"ftyp", b"styp", b"jP  ", b"jumb")

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}

        self.mode = None

        meta["type"] = "iso"
        meta["atoms"] = []
        while self.buf.available() >= 8:
            meta["atoms"].append(self.read_atom())

        try:
            with self.buf:
                meta["streams"] = self.parse_mdat(meta["atoms"])
        except Exception as e:
            if module.debug:
                raise e

            pass

        return meta

    def read_version(self, atom):
        version = self.buf.ru8()
        atom["data"]["version"] = version
        atom["data"]["flags"] = self.buf.ru24()
        return version

    def read_more(self, atom):
        atom["data"]["atoms"] = []

        bak = self.buf.backup()

        while self.buf.unit >= 8:
            atom["data"]["atoms"].append(self.read_atom())

        self.buf.restore(bak)
        self.buf.skipunit()

    def read_atom(self, root_context=None):
        offset = self.buf.tell()

        length = self.buf.ru32()
        if length == 0:
            pos = self.buf.tell()
            self.buf.seek(0, 2)
            length = self.buf.tell() - pos + 4
            self.buf.seek(pos)
        typ = self.buf.rs(4, "latin-1")

        if length == 1:
            length = self.buf.ru64() - 8

        atom = {"type": typ, "offset": offset, "length": length, "data": {}}

        length -= 8
        self.buf.pushunit()
        self.buf.setunit(length)

        if typ == "":
            pass
        elif typ in (
            "moov",
            "trak",
            "mdia",
            "minf",
            "dinf",
            "stbl",
            "udta",
            "mvex",
            "moof",
            "traf",
            "mfra",
            "gsst",
            "gstd",
            "sinf",
            "schi",
            "cprt",
            "trkn",
            "aART",
            "iprp",
            "ipco",
            "tapt",
            "tref",
            "gmhd",
            "jp2h",
            "asoc",
            "jumb",
            "wave",
            "book",
            "sv3d",
            "proj",
        ) or (typ[0] == "©" and self.buf.peek(8)[4:8] == b"data"):
            self.read_more(atom)
        elif typ in ("ftyp", "styp"):
            atom["data"]["major-brand"] = self.buf.rs(4, "utf-8")
            atom["data"]["minor-version"] = self.buf.ru32()
            atom["data"]["compatible-brands"] = []

            while self.buf.unit > 0:
                atom["data"]["compatible-brands"].append(self.buf.rs(4, "utf-8"))

            if atom["data"]["major-brand"] == "jp2 ":
                self.mode = "jp2"
        elif typ == "uuid":
            atom["data"]["uuid"] = str(uuid.UUID(bytes=self.buf.read(16)))
            atom["data"]["user-data"] = self.buf.rs(self.buf.unit)
            try:
                atom["data"]["user-data"] = utils.xml_to_dict(atom["data"]["user-data"])
            except Exception:
                pass
        elif typ == "mvhd":
            version = self.read_version(atom)

            if version == 0:
                creation_time = self.buf.ru32()
                modification_time = self.buf.ru32()
                timescale = self.buf.ru32()
                duration = self.buf.ru32()
            elif version == 1:
                creation_time = self.buf.ru64()
                modification_time = self.buf.ru64()
                timescale = self.buf.ru32()
                duration = self.buf.ru64()

            if version in (0, 1):
                atom["data"]["creation-time"] = utils.mp4_time_to_iso(creation_time)
                atom["data"]["modification-time"] = utils.mp4_time_to_iso(modification_time)
                atom["data"]["timescale"] = timescale
                atom["data"]["duration"] = duration

                atom["data"]["rate"] = self.buf.rfp32()
                atom["data"]["volume"] = self.buf.rfp16()
                atom["data"]["reserved"] = self.buf.rh(10)
                atom["data"]["matrix"] = self.buf.rh(36)
                atom["data"]["pre-defined"] = self.buf.rh(24)
                atom["data"]["next-track-id"] = self.buf.ru32()
        elif typ == "tkhd":
            version = self.buf.ru8()
            atom["data"]["version"] = version
            flags = self.buf.ru24()
            atom["data"]["flags"] = {
                "raw": flags,
                "enabled": bool(flags & 1),
                "movie": bool(flags & 2),
                "preview": bool(flags & 4),
            }

            if version == 0:
                creation_time = self.buf.ru32()
                modification_time = self.buf.ru32()
                track_ID = self.buf.ru32()
                reserved1 = self.buf.rh(4)
                duration = self.buf.ru32()

            if version == 1:
                creation_time = self.buf.ru64()
                modification_time = self.buf.ru64()
                track_ID = self.buf.ru32()
                reserved1 = self.buf.rh(4)
                duration = self.buf.ru64()

            if version in (0, 1):
                atom["data"]["creation-time"] = utils.mp4_time_to_iso(creation_time)
                atom["data"]["modification-time"] = utils.mp4_time_to_iso(modification_time)
                atom["data"]["track-id"] = track_ID
                atom["data"]["reserved1"] = reserved1
                atom["data"]["duration"] = duration

                atom["data"]["reserved2"] = self.buf.rh(8)
                atom["data"]["layer"] = self.buf.ru16()
                atom["data"]["alternate-group"] = self.buf.ru16()
                atom["data"]["volume"] = self.buf.rfp16()
                atom["data"]["reserved3"] = self.buf.rh(2)
                atom["data"]["matrix"] = self.buf.rh(36)
                atom["data"]["width"] = self.buf.rfp32()
                atom["data"]["height"] = self.buf.rfp32()
        elif typ == "edts":
            atom["data"] = self.read_atom()
        elif typ == "elst":
            version = self.read_version(atom)
            entry_count = self.buf.ru32()
            atom["data"]["entry-count"] = entry_count

            atom["data"]["entries"] = []
            for i in range(0, entry_count & 0x00ffffff):
                entry = {}
                if version == 0:
                    entry["segment-duration"] = self.buf.ru32()
                    entry["media-time"] = self.buf.ru32()
                elif version == 1:
                    entry["segment-duration"] = self.buf.ru64()
                    entry["media-time"] = self.buf.ru64()

                entry["media-rate-integer"] = self.buf.ru16()
                entry["media-rate-fraction"] = self.buf.ru16()
                atom["data"]["entries"].append(entry)
        elif typ == "mdhd":
            version = self.read_version(atom)

            if version == 0:
                creation_time = self.buf.ru32()
                modification_time = self.buf.ru32()
                timescale = self.buf.ru32()
                duration = self.buf.ru32()
            elif version == 1:
                creation_time = self.buf.ru64()
                modification_time = self.buf.ru64()
                timescale = self.buf.ru32()
                duration = self.buf.ru64()

            if version in (0, 1):
                atom["data"]["creation-time"] = utils.mp4_time_to_iso(creation_time)
                atom["data"]["modification-time"] = utils.mp4_time_to_iso(modification_time)
                atom["data"]["timescale"] = timescale
                atom["data"]["duration"] = duration

                atom["data"]["language"] = mp4_decode_language(self.buf.read(2))
                atom["data"]["pre-defined"] = self.buf.rh(2)
        elif typ == "hdlr":
            self.read_version(atom)
            atom["data"]["pre-defined"] = self.buf.rh(4)
            atom["data"]["handler-type"] = self.buf.rs(4)
            atom["data"]["reserved"] = self.buf.rh(12)
            atom["data"]["name"] = self.buf.readunit().decode("utf-8").rstrip("\x00")
        elif typ == "vmhd":
            self.read_version(atom)
            atom["data"]["graphicsmode"] = self.buf.ru16()
            atom["data"]["opcolor"] = [self.buf.ru16() for _ in range(0, 3)]
        elif typ in ("dref", "stsd"):
            self.read_version(atom)
            entry_count = self.buf.ru32()

            atom["data"]["atoms"] = []
            for i in range(0, entry_count):
                atom["data"]["atoms"].append(self.read_atom())
        elif typ == "url ":
            version = self.buf.ru8()
            atom["data"]["version"] = version
            flags = self.buf.ru24()
            atom["data"]["flags"] = {"raw": flags, "local": bool(flags & 1)}

            atom["data"]["location"] = self.buf.readunit()[:-1].decode("utf-8")
        elif typ == "avcC":
            atom["data"]["configuration-version"] = self.buf.ru8()
            atom["data"]["avc-profile-indication"] = self.buf.ru8()
            atom["data"]["profile-compatibility"] = self.buf.ru8()
            atom["data"]["avc-level-indication"] = self.buf.ru8()
            atom["data"]["reserved1"] = self.buf.rb(6)
            atom["data"]["length-size-minus-one"] = self.buf.rb(2)

            atom["data"]["reserved2"] = self.buf.rb(3)
            atom["data"]["sequence-parameter-set-count"] = self.buf.rb(5)
            atom["data"]["sequence-parameter-sets"] = []
            for i in range(0, atom["data"]["sequence-parameter-set-count"]):
                self.buf.pasunit(self.buf.ru16())
                atom["data"]["sequence-parameter-sets"].append(FFMpreg.read_h264_nalu(self.buf))
                self.buf.sapunit()

            atom["data"]["picture-parameter-set-count"] = self.buf.ru8()
            atom["data"]["picture-parameter-sets"] = []
            for i in range(0, atom["data"]["picture-parameter-set-count"]):
                self.buf.pasunit(self.buf.ru16())
                atom["data"]["picture-parameter-sets"].append(FFMpreg.read_h264_nalu(self.buf))
                self.buf.sapunit()

            if atom["data"]["avc-profile-indication"] not in (66, 77, 88):
                atom["data"]["reserved3"] = self.buf.rb(6)
                atom["data"]["chroma-format"] = self.buf.rb(2)
                atom["data"]["reserved4"] = self.buf.rb(5)
                atom["data"]["bit-depth-luma-minus-eight"] = self.buf.rb(3)
                atom["data"]["reserved5"] = self.buf.rb(5)
                atom["data"]["bit-depth-chroma-minus-eight"] = self.buf.rb(3)

                if self.buf.unit > 0:
                    atom["data"]["picture-parameter-set-ext-count"] = self.buf.ru8()
                    atom["data"]["picture-parameter-set-exts"] = []
                    for i in range(0, atom["data"]["picture-parameter-set-ext-count"]):
                        self.buf.pasunit(self.buf.ru16())
                        atom["data"]["picture-parameter-set-exts"].append(FFMpreg.read_h264_nalu(self.buf))
                        self.buf.sapunit()
        elif typ == "colr":
            if self.mode == "jp2":
                atom["data"]["method"] = self.buf.ru8()
                atom["data"]["precedence"] = self.buf.ru8()
                atom["data"]["approx"] = self.buf.ru8()
                atom["data"]["colour"] = self.buf.rh(self.buf.unit)
            else:
                atom["data"]["color-type"] = self.buf.rs(4)

                match atom["data"]["color-type"]:
                    case "nclc":
                        atom["data"]["color-primaries"] = self.buf.ru16()
                        atom["data"]["transfer-characteristics"] = self.buf.ru16()
                        atom["data"]["matrix-coefficients"] = self.buf.ru16()
                    case "rICC" | "prof":
                        atom["data"]["icc-profile-data"] = chew(b"ICC_PROFILE\x00\x00\x00" + self.buf.readunit())
                    case "nclx":
                        atom["data"]["color-primaries"] = self.buf.ru16()
                        atom["data"]["transfer-characteristics"] = self.buf.ru16()
                        atom["data"]["matrix-coefficients"] = self.buf.ru16()
                        atom["data"]["flags"] = utils.unpack_flags(self.buf.ru8(), ((7, "full-range"),))
        elif typ == "pasp":
            atom["data"]["h-spacing"] = self.buf.ru32()
            atom["data"]["v-spacing"] = self.buf.ru32()
        elif typ == "btrt":
            atom["data"]["buffer-size"] = self.buf.ru32()
            atom["data"]["max-bitrate"] = self.buf.ru32()
            atom["data"]["avg-bitrate"] = self.buf.ru32()
        elif typ in ("stts", "stss", "ctts", "stsc", "stco", "co64"):
            self.read_version(atom)
            atom["data"]["entry-count"] = self.buf.ru32()
        elif typ == "stsz":
            self.read_version(atom)
            atom["data"]["sample-size"] = self.buf.ru32()
            atom["data"]["sample-count"] = self.buf.ru32()
        elif typ == "sgpd":
            atom["data"]["version"] = self.buf.ru8()
            atom["data"]["flags"] = utils.unpack_flags(self.buf.ru24(), ((0, "variable-length"),))

            atom["data"]["grouping-type"] = self.buf.rs(4)

            default_length = 0
            if atom["data"]["version"] == 1 and "variable-length" not in atom["data"]["flags"]["names"]:
                default_length = self.buf.ru32()

            entry_count = self.buf.ru32()
            atom["data"]["entry-count"] = entry_count

            atom["data"]["entries"] = []
            for i in range(0, entry_count):
                length = default_length
                if length == 0:
                    length = self.buf.ru32()

                atom["data"]["entries"].append(self.buf.rh(length))
        elif typ == "sbgp":
            self.read_version(atom)
            atom["data"]["grouping-type"] = self.buf.rs(4)

            entry_count = self.buf.ru32()
            atom["data"]["entry-count"] = entry_count

            atom["data"]["entries"] = []
            for i in range(0, entry_count):
                atom["data"]["entries"].append({
                    "sample-count": self.buf.ru32(),
                    "group-description-index": self.buf.ru32(),
                })
        elif typ == "smhd":
            self.read_version(atom)
            atom["data"]["balance"] = self.buf.rfp16()
            atom["data"]["reserved"] = self.buf.ru16()
        elif typ == "esds":
            self.read_version(atom)
            atom["data"]["descriptor"] = self.read_esds()
        elif typ == "data":
            atom["data"]["type"] = self.buf.ru32()
            self.buf.skip(4)

            match atom["data"]["type"]:
                case 0x00000001:
                    atom["data"]["payload"] = self.buf.rs(self.buf.unit)
                case 0x00000002:
                    atom["data"]["payload"] = self.buf.rs(self.buf.unit, "utf-16")
                case 0x00000017:
                    atom["data"]["payload"] = self.buf.rf32()
                case _:
                    with self.buf.subunit():
                        atom["data"]["payload"] = chew(self.buf)
        elif typ in ("free", "skip"):
            atom["data"]["non-zero"] = sum(self.buf.peek(self.buf.unit)) > 0
            if atom["data"]["non-zero"]:
                if self.buf.peek(3) == b"Iso":
                    atom["data"]["gpac-string"] = self.buf.readunit().decode("utf-8").rstrip("\x00")
                else:
                    with self.buf.subunit():
                        atom["data"]["content"] = chew(self.buf)
        elif typ == "sdtp":
            self.read_version(atom)
            atom["data"]["sample-dep-type-count"] = len(self.buf.readunit())
        elif typ == "vpcC":
            atom["data"]["profile"] = self.buf.ru8()
            atom["data"]["level"] = self.buf.ru8()
            atom["data"]["bit-depth"] = self.buf.ru8()
            atom["data"]["chroma-subsampling"] = self.buf.ru8()
            atom["data"]["video-full-range-flag"] = self.buf.ru8()
            atom["data"]["reserved"] = self.buf.rh(3)
        elif typ == "trex":
            self.read_version(atom)
            atom["data"]["track-id"] = self.buf.ru32()
            atom["data"]["default-sample-description-index"] = self.buf.ru32()
            atom["data"]["default-sample-duration"] = self.buf.ru32()
            atom["data"]["default-sample-size"] = self.buf.ru32()
            atom["data"]["default-sample-flags"] = self.buf.ru32()
        elif typ == "sidx":
            version = self.read_version(atom)
            atom["data"]["reference-id"] = self.buf.ru32()
            atom["data"]["timescale"] = self.buf.ru32()
            atom["data"]["earliest-presentation-time"] = int.from_bytes(self.buf.read(4 if version == 0 else 8), "big")
            atom["data"]["first-offset"] = int.from_bytes(self.buf.read(4 if version == 0 else 8), "big")
            atom["data"]["reserved"] = self.buf.rh(2)
            atom["data"]["reference-count"] = self.buf.ru16()

            atom["data"]["references"] = []
            for i in range(0, atom["data"]["reference-count"]):
                ref = {}
                ref["reference-type"] = self.buf.rb(1)
                ref["referenced-size"] = self.buf.rb(31)
                ref["subsegment-duration"] = self.buf.ru32()
                ref["starts-with-sap"] = bool(self.buf.rb(1))
                ref["sap-type"] = self.buf.rb(3)
                ref["sap-delta-time"] = self.buf.rb(28)
                atom["data"]["references"].append(ref)
        elif typ == "tfra":
            self.read_version(atom)
            atom["data"]["track-id"] = self.buf.ru32()
            atom["data"]["reserved"] = self.buf.rb(26)
            atom["data"]["length-size-of-traf-num"] = self.buf.rb(2)
            atom["data"]["length-size-of-trun-num"] = self.buf.rb(2)
            atom["data"]["length-size-of-sample-num"] = self.buf.rb(2)
            atom["data"]["entry-count"] = self.buf.ru32()
        elif typ == "mfro":
            self.read_version(atom)
            atom["data"]["size"] = self.buf.ru32()
        elif typ == "mfhd":
            self.read_version(atom)
            atom["data"]["sequence-number"] = self.buf.ru32()
        elif typ == "tfhd":
            atom["data"]["version"] = self.buf.ru8()
            atom["data"]["flags"] = utils.unpack_flags(
                self.buf.ru24(),
                (
                    (0, "base-data-offset-present"),
                    (1, "sample-description-index-present"),
                    (3, "default-sample-duration-present"),
                    (4, "default-sample-size-present"),
                    (5, "default-sample-flags-present"),
                    (16, "no-samples"),
                    (17, "base-is-moof"),
                ),
            )
            atom["data"]["track-id"] = self.buf.ru32()

            if "base-data-offset-present" in atom["data"]["flags"]["names"]:
                atom["data"]["base-data-offset"] = self.buf.ru64()
            if "sample-description-index-present" in atom["data"]["flags"]["names"]:
                atom["data"]["sample-description-index"] = self.buf.ru32()
            if "default-sample-duration-present" in atom["data"]["flags"]["names"]:
                atom["data"]["default-sample-duration"] = self.buf.ru32()
            if "default-sample-size-present" in atom["data"]["flags"]["names"]:
                atom["data"]["default-sample-size"] = self.buf.ru32()
            if "default-sample-flags-present" in atom["data"]["flags"]["names"]:
                atom["data"]["default-sample-flags"] = self.buf.ru32()
        elif typ == "tfdt":
            version = self.read_version(atom)
            atom["data"]["base-media-decode-time"] = int.from_bytes(self.buf.read(4 if version == 0 else 8), "big")
        elif typ == "trun":
            atom["data"]["version"] = self.buf.ru8()
            atom["data"]["flags"] = utils.unpack_flags(
                self.buf.ru24(),
                (
                    (0, "data-offset-present"),
                    (2, "first-sample-flags-present"),
                    (8, "sample-duration-present"),
                    (9, "sample-size-present"),
                    (10, "sample-flags-present"),
                    (11, "sample-composition-time-offsets-present"),
                ),
            )
            atom["data"]["sample-count"] = self.buf.ru32()

            if "data-offset-present" in atom["data"]["flags"]["names"]:
                atom["data"]["data-offset"] = self.buf.ri32()
            if "first-sample-flags-present" in atom["data"]["flags"]["names"]:
                atom["data"]["first-sample-flags"] = self.buf.ru32()
        elif typ == "desc":
            atom["data"]["descriptor"] = self.buf.readunit().hex()
        elif typ == "loci":
            self.read_version(atom)
            atom["data"]["language-code"] = self.buf.ru16()
            atom["data"]["reserved"] = self.buf.rh(2)
            atom["data"]["longitude"] = self.buf.rfp32()
            atom["data"]["latitude"] = self.buf.rfp32()
            atom["data"]["altitude"] = self.buf.rfp32()
            atom["data"]["planet"] = self.buf.readunit().split(b"\x00")[0].decode("utf-8")
        elif typ == "hvcC":
            version = self.buf.ru8()
            atom["data"]["version"] = version

            atom["data"]["general-profile-space"] = self.buf.rb(2)
            atom["data"]["general-tier-flag"] = self.buf.rb(1)
            atom["data"]["general-profile-idc"] = self.buf.rb(5)

            atom["data"]["profile-compatibility-flags"] = self.buf.ru32()
            atom["data"]["constraint-indicator-flags"] = self.buf.ru48()
            atom["data"]["level-idc"] = self.buf.ru8()
            atom["data"]["min-spatial-segmentation-idc"] = self.buf.ru16()
            atom["data"]["parallelism-type"] = self.buf.ru8()
            atom["data"]["chroma-format"] = self.buf.ru8()
            atom["data"]["bit-depth-luma-minus-eight"] = self.buf.ru8()
            atom["data"]["bit-depth-chroma-minus-eight"] = self.buf.ru8()
            atom["data"]["avg-frame-rate"] = self.buf.rfp16()

            atom["data"]["constant-frame-rate"] = self.buf.rb(2)
            atom["data"]["num-temporal-layers"] = self.buf.rb(3)
            atom["data"]["temporal-id-nested"] = self.buf.rb(1)
            atom["data"]["length-size-minus-one"] = self.buf.rb(2)

            atom["data"]["array-count"] = self.buf.ru8()

            atom["data"]["arrays"] = []
            for i in range(0, atom["data"]["array-count"]):
                array = {}
                array["array-completeness"] = self.buf.rb(1)
                array["reserved"] = self.buf.rb(1)
                array["nal-unit-type"] = utils.unraw(
                    self.buf.rb(6),
                    1,
                    FFMpreg.H265_NAL_UNIT_TYPES,
                    True,
                )
                array["nalu-count"] = self.buf.ru16()
                array["nalus"] = []
                for j in range(0, array["nalu-count"]):
                    entry = {}
                    entry["nalu-length"] = self.buf.ru16()

                    self.buf.pasunit(entry["nalu-length"])

                    entry["nalu"] = FFMpreg.read_h265_nalu(self.buf)

                    self.buf.sapunit()

                    array["nalus"].append(entry)

                atom["data"]["arrays"].append(array)
        elif typ == "keys":
            self.read_version(atom)
            entry_count = self.buf.ru32()
            atom["data"]["entry-count"] = entry_count

            atom["data"]["entries"] = []
            for i in range(0, entry_count):
                length = self.buf.ru32()
                ns = self.buf.rs(4)
                value = self.buf.rs(length - 8)
                atom["data"]["entries"].append({"namespace": ns, "value": value})
        elif typ == "name":
            if self.buf.unit >= 4:
                self.read_version(atom)
            atom["data"]["name"] = self.buf.readunit().decode("utf-8")
        elif typ == "titl":
            self.read_version(atom)
            atom["data"]["reserved1"] = self.buf.rh(2)
            atom["data"]["title"] = self.buf.readunit()[:-1].decode("latin-1")
        elif typ == "cslg":
            atom["data"]["composition-to-dts-shift"] = self.buf.ru32()
            atom["data"]["least-decode-to-display-delta"] = self.buf.ru32()
            atom["data"]["greatest-decode-to-display-delta"] = self.buf.ru32()
            atom["data"]["composition-start-time"] = self.buf.ru32()
            atom["data"]["composition-end-time"] = self.buf.ru32()
        elif typ == "senc":
            atom["data"]["version"] = self.buf.ru8()
            atom["data"]["flags"] = utils.unpack_flags(self.buf.ru24(), ((1, "use-subsample-encryption"),))
            atom["data"]["sample-count"] = self.buf.ru32()
        elif typ == "frma":
            atom["data"]["original-media-type"] = self.buf.rs(4)
        elif typ == "schm":
            atom["data"]["version"] = self.buf.ru8()
            atom["data"]["flags"] = utils.unpack_flags(self.buf.ru24(), ((0, "has-uri"),))
            atom["data"]["type"] = self.buf.rs(4)
            atom["data"]["version"] = f"{self.buf.ru16()}.{self.buf.ru16()}"
            if "has-uri" in atom["data"]["flags"]["names"]:
                atom["data"]["uri"] = self.buf.readunit().decode("utf-8")
        elif typ == "tenc":
            version = self.read_version(atom)

            atom["data"]["reserved"] = self.buf.rh(1 if version != 0 else 2)

            if version >= 1:
                atom["data"]["encrypted-blocks-per-pattern"] = self.buf.ru32()
                atom["data"]["clear-blocks-per-pattern"] = self.buf.ru32()

            atom["data"]["is-encrypted"] = self.buf.ru8()
            atom["data"]["iv-size"] = self.buf.ru8()
            atom["data"]["key-id"] = self.buf.rh(16)

            if atom["data"]["is-encrypted"] == 1 and atom["data"]["iv-size"] == 0:
                constant_iv_size = self.buf.ru8()
                atom["data"]["constant-iv-size"] = constant_iv_size
                atom["data"]["constant-iv"] = self.buf.rh(constant_iv_size)
        elif typ == "mehd":
            version = self.read_version(atom)
            atom["data"]["fragment-duration"] = self.buf.ru32() if version == 0 else self.buf.ru64()
        elif typ == "pssh":
            version = self.read_version(atom)

            system_id = self.buf.ruuid()
            atom["data"]["system-id"] = system_id
            atom["data"]["system-name"] = {
                "29701fe4-3cc7-4a34-8c5b-ae90c7439a47": "Netflix FairPlay",
                "9a04f079-9840-4286-ab92-e65be0885f95": "PlayReady",
                "edef8ba9-79d6-4ace-a3c8-27dcd51d21ed": "Widevine",
                "6dd8b3c3-45f4-4a68-bf3a-64168d01a4a6": "ABV DRM (MoDRM)",
                "f239e769-efa3-4850-9c16-a903c6932efb": "Adobe Primetime DRM version 4",
                "616c7469-6361-7374-2d50-726f74656374": "Alticast",
                "94ce86fb-07ff-4f43-adb8-93d2fa968ca2": "FairPlay",
                "279fe473-512c-48fe-ade8-d176fee6b40f": "Arris Titanium",
                "3d5e6d35-9b9a-41e8-b843-dd3c6e72c42c": "ChinaDRM",
                "3ea8778f-7742-4bf9-b18b-e834b2acbd47": "Clear Key AES-128",
                "be58615b-19c4-4684-88b3-c8c57e99e957": "Clear Key SAMPLE-AES",
                "e2719d58-a985-b3c9-781a-b030af78d30e": "Clear Key DASH-IF",
                "644fe7b5-260f-4fad-949a-0762ffb054b4": "CMLA (OMA DRM)",
                "37c33258-7b99-4c7e-b15d-19af74482154": "Commscope Titanium V3",
                "45d481cb-8fe0-49c0-ada9-ab2d2455b2f2": "CoreCrypt",
                "dcf4e3e3-62f1-5818-7ba6-0a6fe33ff3dd": "DigiCAP SmartXess",
                "35bf197b-530e-42d7-8b65-1b4bf415070f": "DivX DRM Series 5",
                "80a6be7e-1448-4c37-9e70-d5aebe04c8d2": "Irdeto Content Protection",
                "5e629af5-38da-4063-8977-97ffbd9902d4": "Marlin Adaptive Streaming Simple Profile V1.0",
                "6a99532d-869f-5922-9a91-113ab7b1e2f3": "MobiTV DRM",
                "adb41c24-2dbf-4a6d-958b-4457c0d27b95": "Nagra MediaAccess PRM 3.0",
                "1f83e1e8-6ee9-4f0d-ba2f-5ec4e3ed1a66": "SecureMedia",
                "992c46e6-c437-4899-b6a0-50fa91ad0e39": "SecureMedia SteelKnot",
                "a68129d3-575b-4f1a-9cba-3223846cf7c3": "Synamedia/Cisco/NDS VideoGuard DRM",
                "aa11967f-cc01-4a4a-8e99-c5d3dddfea2d": "Unitend DRM (UDRM)",
                "9a27dd82-fde2-4725-8cbc-4234aa06ec09": "Verimatrix VCAS",
                "b4413586-c58c-ffb0-94a5-d4896c1af6c3": "Viaccess-Orca DRM (VODRM)",
                "793b7956-9f94-4946-a942-23e7ef7e44b4": "VisionCrypt",
                "1077efec-c0b2-4d02-ace3-3c1e52e2fb4b": "W3C Common PSSH box",
            }.get(system_id, "Unknown")

            if version == 1:
                key_id_count = self.buf.ru32()
                atom["data"]["key-id-count"] = key_id_count

                atom["data"]["key-ids"] = []
                for i in range(0, key_id_count):
                    atom["data"]["key-ids"].append(self.buf.ruuid())

            blob_length = self.buf.ru32()
            atom["data"]["blob-length"] = blob_length

            self.buf.pushunit()
            self.buf.setunit(blob_length)

            match system_id:
                case "9a04f079-9840-4286-ab92-e65be0885f95":
                    self.buf.skip(4)
                    record_count = self.buf.ru16l()
                    atom["data"]["record-count"] = record_count

                    atom["data"]["records"] = []
                    for i in range(0, record_count):
                        record = {}
                        record_type = self.buf.ru16l()
                        record["type"] = record_type
                        record_length = self.buf.ru16l()
                        record["length"] = record_length

                        content = self.buf.read(record_length)
                        match record_type:
                            case 1:
                                record["data"] = utils.xml_to_dict(content.decode("utf16"))
                            case _:
                                record["data"] = content.hex()

                        atom["data"]["records"].append(record)
                case "edef8ba9-79d6-4ace-a3c8-27dcd51d21ed":
                    atom["data"]["blob"] = {}

                    for i, v in utils.read_protobuf(self.buf, blob_length).items():
                        match i:
                            case 1:
                                atom["data"]["blob"]["algorithm"] = {
                                    "raw": v,
                                    "name": {0: "Unencrypted", 1: "AES-CTR"}.get(v, "Unknown"),
                                }
                            case 2:
                                if "key-ids" not in atom["data"]["blob"]:
                                    atom["data"]["blob"]["key-ids"] = []

                                if isinstance(v, list):
                                    v = [utils.to_uuid(x) for x in v]
                                else:
                                    v = [utils.to_uuid(v)]

                                atom["data"]["blob"]["key-ids"].extend(v)
                            case 3:
                                atom["data"]["blob"]["provider"] = v.decode("utf-8")
                            case 4:
                                atom["data"]["blob"]["content-id"] = utils.to_uuid(v)
                            case 6:
                                atom["data"]["blob"]["policy"] = v.decode("utf-8")
                            case 7:
                                atom["data"]["blob"]["crypto-period-index"] = v
                            case 8:
                                atom["data"]["blob"]["grouped-license"] = v.hex()
                            case 9:
                                atom["data"]["blob"]["protection-scheme"] = {
                                    "raw": v,
                                    "name": {
                                        0: "Unspecified (CENC)",
                                        1667591779: "CENC",
                                        1667392305: "CBC1",
                                        1667591795: "CENS",
                                        1667392371: "CBCS",
                                    }.get(v, "Unknown"),
                                }
                case _:
                    atom["data"]["blob"] = self.buf.rh(blob_length)

            self.buf.skipunit()
            self.buf.popunit()
        elif typ == "pitm":
            version = self.read_version(atom)
            atom["data"]["item-id"] = self.buf.ru32() if version > 0 else self.buf.ru16()
        elif typ == "iloc":
            version = self.read_version(atom)

            temp = self.buf.ru8()
            offset_size = temp >> 4
            atom["data"]["offset-size"] = offset_size
            length_size = temp & 0x0f
            atom["data"]["length-size"] = length_size
            temp = self.buf.ru8()
            base_offset_size = temp >> 4
            atom["data"]["base-offset-size"] = base_offset_size
            index_size = temp & 0x0f
            atom["data"]["index-size"] = index_size

            item_count = self.buf.ru32() if version >= 2 else self.buf.ru16()
            atom["data"]["item-count"] = item_count

            atom["data"]["items"] = []
            for i in range(0, item_count):
                item = {}
                item["id"] = self.buf.ru32() if version >= 2 else self.buf.ru16()

                if version > 0:
                    temp = self.buf.ru16()
                    item["construction-method"] = temp & 0x0f
                    item["reserved"] = temp >> 4

                item["data-reference-index"] = self.buf.ru16()
                base_offset = int.from_bytes(self.buf.read(base_offset_size), "big")
                item["base-offset"] = base_offset

                extent_count = self.buf.ru16()
                item["extent-count"] = extent_count

                item["extents"] = []
                for j in range(0, extent_count):
                    extent = {}

                    if version > 0 and index_size > 0:
                        extent["index"] = int.from_bytes(self.buf.read(index_size), "big")

                    extent["offset"] = int.from_bytes(self.buf.read(offset_size), "big")
                    extent["length"] = int.from_bytes(self.buf.read(length_size), "big")

                    item["extents"].append(extent)

                atom["data"]["items"].append(item)
        elif typ == "iinf":
            version = self.read_version(atom)
            entry_count = self.buf.ru16() if version < 1 else self.buf.ru32()
            atom["data"]["item-count"] = entry_count

            atom["data"]["items"] = []
            for i in range(0, entry_count):
                atom["data"]["items"].append(self.read_atom())

        elif typ == "infe":
            version = self.read_version(atom)
            if version < 2:
                atom["data"]["id"] = self.buf.ru16()
                atom["data"]["protection-index"] = self.buf.ru16()
                atom["data"]["name"] = self.buf.rzs()
                atom["data"]["type"] = self.buf.rzs()
                atom["data"]["encoding"] = self.buf.rzs()

            if version == 1:
                extension_type = self.buf.rs(4)
                atom["data"]["extension-type"] = extension_type
                if extension_type == "fdel":
                    atom["data"]["extension"] = {}
                    atom["data"]["extension"]["content-location"] = self.buf.rzs()
                    atom["data"]["extension"]["content-md5"] = self.buf.rzs()
                    atom["data"]["extension"]["content-length"] = self.buf.ru64()
                    atom["data"]["extension"]["transfer-length"] = self.buf.ru64()
                    count = self.buf.ru8()
                    atom["data"]["extension"]["entry-count"] = count
                    atom["data"]["extension"]["entries"] = [self.buf.ru32() for j in range(0, count)]

            if version >= 2:
                atom["data"]["id"] = self.buf.ru16() if version == 2 else self.buf.ru32()
                atom["data"]["protection-index"] = self.buf.ru16()
                item_type = self.buf.rs(4)
                atom["data"]["type"] = item_type
                atom["data"]["name"] = self.buf.rzs()

                match item_type:
                    case "mime":
                        atom["data"]["content-type"] = self.buf.rzs()
                        atom["data"]["content-encoding"] = self.buf.rzs()
                    case "uri ":
                        atom["data"]["uri-type"] = self.buf.rzs()
        elif typ == "ispe":
            version = self.read_version(atom)
            atom["data"]["width"] = self.buf.ru32()
            atom["data"]["height"] = self.buf.ru32()
        elif typ == "pixi":
            version = self.read_version(atom)
            channel_count = self.buf.ru8()
            atom["data"]["channel-count"] = channel_count
            atom["data"]["channel-bit-depths"] = [self.buf.ru8() for i in range(0, channel_count)]
        elif typ == "av1C":
            temp = self.buf.ru8()
            atom["data"]["version"] = temp & 0x7f
            temp = self.buf.ru8()
            atom["data"]["seq-profile"] = temp >> 5
            atom["data"]["seq-level-idx-0"] = temp & 0x1f
            temp = self.buf.ru8()
            atom["data"]["seq-tier-0"] = bool(temp & 0x80)
            atom["data"]["high-bitdepth"] = bool(temp & 0x40)
            atom["data"]["twelve-bit"] = bool(temp & 0x20)
            atom["data"]["monochrome"] = bool(temp & 0x10)
            atom["data"]["chroma-subsampling-x"] = bool(temp & 0x08)
            atom["data"]["chroma-subsampling-y"] = bool(temp & 0x04)
            atom["data"]["chroma-sample-position"] = temp & 0x03
            temp = self.buf.ru8()
            atom["data"]["reserved"] = temp >> 5
            atom["data"]["initial-presentation-delay-present"] = bool(temp & 0x10)
            atom["data"]["initial-presentation-delay-minus-one"] = temp & 0x0f
            atom["data"]["obus"] = []
            while self.buf.unit > 0:
                atom["data"]["obus"].append(FFMpreg.read_av1_obu(self.buf))
        elif typ == "ipma":
            version = self.read_version(atom)
            item_count = self.buf.ru32() if version > 0 else self.buf.ru16()
            atom["data"]["item-count"] = item_count

            atom["data"]["items"] = []
            for i in range(0, item_count):
                item = {}
                item["id"] = self.buf.ru32() if version > 0 else self.buf.ru16()
                association_count = self.buf.ru8()
                item["association-count"] = association_count

                item["associations"] = []
                for j in range(0, association_count):
                    association = {}
                    if atom["data"]["flags"] & 1:
                        entry = self.buf.ru16()
                        association["essential"] = bool(entry & 0x8000)
                        association["index"] = entry & 0x7fff
                    else:
                        entry = self.buf.ru8()
                        association["essential"] = bool(entry & 0x80)
                        association["index"] = entry & 0x7f

                    item["associations"].append(association)

                atom["data"]["items"].append(item)
        elif typ == "mebx":
            atom_count = self.buf.ru64()
            atom["data"]["atom-count"] = atom_count

            atom["data"]["atoms"] = []
            for i in range(0, atom_count):
                atom["data"]["atoms"].append(self.read_atom())
        elif typ == "ilst":
            atom["entries"] = []
            while self.buf.unit:
                length = self.buf.ru32()
                i = self.buf.ru32()
                atom["entries"].append({
                    "id": i,
                    "content": self.read_atom(root_context=i),
                })
        elif typ in ("clef", "prof", "enof"):
            self.read_version(atom)
            atom["data"]["width"] = self.buf.rfp32()
            atom["data"]["height"] = self.buf.rfp32()
        elif typ == "alis":
            self.read_version(atom)
            atom["data"]["name"] = self.buf.rzs()
        elif typ == "mpvd":
            with self.buf.subunit():
                atom["data"]["content"] = chew(self.buf)
        elif typ == "meta":
            if self.buf.pu32() == 0:
                self.buf.skip(4)

            self.read_more(atom)
        elif typ == "iref":
            version = self.read_version(atom)

            atom["data"]["from"] = self.buf.ru16() if version == 0 else self.buf.ru32()
            atom["data"]["reference-count"] = self.buf.ru16()
        elif typ == "idat":
            atom["data"]["length"] = self.buf.unit
        elif typ == "irot":
            atom["data"]["value"] = self.buf.ru8()
        elif typ == "smta":
            self.read_version(atom)
            self.read_more(atom)
        elif typ == "mdln":
            atom["data"]["model-name"] = self.buf.rs(self.buf.unit)
        elif typ == "sefd":
            # algorithm is from https://github.com/eilam-ashbell/seft-parser/blob/4083f85aad99e01af014d089bf0b0d42acf27ad4/lib/esm/classes/Seft.js
            with self.buf.sub(self.buf.unit):
                length = self.buf.available()

                self.buf.seek(length - 8)
                headers_block_length = self.buf.ru32l()
                headers_block_start_offset = length - (headers_block_length + 8)
                self.buf.seek(headers_block_start_offset + 4)
                atom["data"]["seft-version"] = self.buf.ru32l()
                record_count = self.buf.ru32l()
                atom["data"]["record-count"] = record_count

                atom["data"]["records"] = []
                for i in range(0, record_count):
                    record = {}
                    record["padding"] = self.buf.ru16l()
                    record["type"] = self.buf.ru16l()
                    offset = self.buf.ru32l()
                    record["offset"] = offset
                    record_length = self.buf.ru32l()
                    record["length"] = record_length
                    record["content"] = {}

                    with self.buf:
                        self.buf.seek(headers_block_start_offset - offset)
                        record["content"]["padding"] = self.buf.ru16l()
                        record["content"]["type"] = self.buf.ru16l()
                        key_length = self.buf.ru32l()
                        record["content"]["key-length"] = key_length
                        value_length = record_length - key_length - 8
                        record["content"]["value-length"] = value_length
                        record["content"]["name"] = self.buf.rs(key_length)
                        record["content"]["value"] = self.buf.rs(value_length, "latin-1")

                    atom["data"]["records"].append(record)
        elif typ == "clap":
            atom["data"]["clean-aperture-width"] = self.buf.ru32() / self.buf.ru32()
            atom["data"]["clean-aperture-height"] = self.buf.ru32() / self.buf.ru32()
            atom["data"]["horiz-off"] = self.buf.ru32() / self.buf.ru32()
            atom["data"]["vert-off"] = self.buf.ru32() / self.buf.ru32()
        elif typ == "gmin":
            self.read_version(atom)
            atom["data"]["graphicsmode"] = self.buf.ru16()
            atom["data"]["opcolor"] = [self.buf.ru16() for _ in range(0, 3)]
            atom["data"]["balance"] = self.buf.ru16()
            atom["data"]["reserved"] = self.buf.rh(2)
        elif typ == "dac3":
            value = self.buf.ru24()
            atom["data"]["fscod"] = value >> 22
            atom["data"]["bsid"] = (value >> 17) & ((1 << 5) - 1)
            atom["data"]["bsmod"] = (value >> 14) & ((1 << 3) - 1)
            atom["data"]["acmod"] = (value >> 11) & ((1 << 3) - 1)
            atom["data"]["lfeon"] = (value >> 10) & ((1 << 1) - 1)
            atom["data"]["bit-rate-code"] = (value >> 5) & ((1 << 5) - 1)
            atom["data"]["reserved"] = value & ((1 << 5) - 1)
        elif typ == "tx3g":
            atom["data"]["reserved"] = self.buf.rh(6)
            atom["data"]["data-reference-index"] = self.buf.ru16()
            atom["data"]["display-flags"] = self.buf.rh(4)
            atom["data"]["horizontal-justification"] = self.buf.ri8()
            atom["data"]["vertical-justification"] = self.buf.ri8()
            atom["data"]["background-color"] = self.buf.rh(4)
            atom["data"]["font-id"] = self.buf.ru16()
            atom["data"]["font-face"] = self.buf.ru8()
            atom["data"]["font-size"] = self.buf.ru8()
            atom["data"]["font-color"] = self.buf.rh(4)
            atom["data"]["default-text-box-top"] = self.buf.ru16()
            atom["data"]["default-text-box-left"] = self.buf.ru16()
            atom["data"]["default-text-box-bottom"] = self.buf.ru16()
            atom["data"]["default-text-box-right"] = self.buf.ru16()
            atom["data"]["start-char"] = self.buf.ru16()
            atom["data"]["end-char"] = self.buf.ru16()
            self.read_more(atom)
        elif typ == "ftab":
            font_count = self.buf.ru16()
            atom["data"]["font-count"] = font_count

            atom["data"]["fonts"] = []
            for i in range(0, font_count):
                font = {}
                font["id"] = self.buf.ru16()
                font["name"] = self.buf.rs(self.buf.ru8())

                atom["data"]["fonts"].append(font)
        elif typ == "chap":
            atom["data"]["track-id"] = self.buf.ru32()
        elif typ == "text":
            atom["data"]["reserved"] = self.buf.rh(6)
            atom["data"]["data-reference-index"] = self.buf.ru16()
            atom["data"]["display-flags"] = self.buf.rh(4)
            atom["data"]["horizontal-justification"] = self.buf.ri8()
            atom["data"]["vertical-justification"] = self.buf.ri8()
            atom["data"]["background-color"] = self.buf.rh(4)
            atom["data"]["font-id"] = self.buf.ru16()
            atom["data"]["font-face"] = self.buf.ru8()
            atom["data"]["font-size"] = self.buf.ru8()
            atom["data"]["font-color"] = self.buf.rh(4)
            atom["data"]["default-text-box-top"] = self.buf.ru16()
            atom["data"]["default-text-box-left"] = self.buf.ru16()
            atom["data"]["default-text-box-bottom"] = self.buf.ru16()
            atom["data"]["default-text-box-right"] = self.buf.ru16()
            if self.buf.unit > 4:
                atom["data"]["start-char"] = self.buf.ru16()
                atom["data"]["end-char"] = self.buf.ru16()
            self.read_more(atom)
        elif typ == "chpl":
            chapter_count = self.buf.ru8()
            atom["data"]["chapter-count"] = chapter_count

            atom["data"]["chapters"] = []
            for i in range(0, chapter_count):
                chapter = {}
                chapter["timestamp"] = self.buf.ru64()
                chapter["title"] = self.buf.rs(self.buf.ru8())

                atom["data"]["chapters"].append(chapter)
        elif typ == "dfLa":
            self.read_version(atom)
            atom["data"]["content"] = chew(b"fLaC" + self.buf.readunit())
        elif typ == "ID32":
            self.buf.skip(6)
            atom["data"]["content"] = chew(self.buf.readunit())
        elif typ == "nmhd":
            self.read_version(atom)
        elif typ == "jP  ":
            atom["data"]["signature"] = self.buf.rh(4)
        elif typ == "ihdr":
            atom["data"]["height"] = self.buf.ru32()
            atom["data"]["width"] = self.buf.ru32()
            atom["data"]["num-components"] = self.buf.ru16()
            atom["data"]["depth"] = self.buf.ru8()
            atom["data"]["compression"] = self.buf.ru8()
            atom["data"]["colour-unknown"] = self.buf.ru8()
            atom["data"]["ipr"] = self.buf.ru8()
        elif typ == "lbl ":
            atom["data"]["string"] = self.buf.rs(self.buf.unit)
        elif typ == "xml ":
            atom["data"]["xml"] = utils.xml_to_dict(self.buf.rs(self.buf.unit))
        elif typ == "jumd":
            atom["data"]["uuid"] = utils.to_uuid(self.buf.read(16))
            toggles = self.buf.ru8()
            atom["data"]["toggles"] = {
                "raw": toggles,
                "requestable": bool(toggles & (1 << 0)),
                "label": bool(toggles & (1 << 1)),
                "id": bool(toggles & (1 << 2)),
                "signature": bool(toggles & (1 << 3)),
            }

            if atom["data"]["toggles"]["label"]:
                atom["data"]["label"] = self.buf.rzs()

            if atom["data"]["toggles"]["id"]:
                atom["data"]["id"] = self.buf.ru32()

            if atom["data"]["toggles"]["signature"]:
                atom["data"]["signature-hash"] = self.buf.rh(32)
        elif typ == "cbor":
            atom["data"]["blob"] = utils.read_cbor(self.buf)
        elif typ == "bfdb":
            flags = self.buf.ru8()
            atom["data"]["flags"] = {
                "raw": flags,
                "has-filename": bool(flags & (1 << 0)),
            }

            atom["data"]["media-type"] = self.buf.rzs()

            if atom["data"]["flags"]["has-filename"]:
                atom["data"]["filename"] = self.buf.rzs()
        elif typ == "bidb":
            with self.buf.subunit():
                atom["data"]["file"] = chew(self.buf)
        elif typ == "dOps":
            atom["data"]["version"] = self.buf.ru8()
            atom["data"]["output-channel-count"] = self.buf.ru8()
            atom["data"]["pre-skip"] = self.buf.ru16()
            atom["data"]["input-sample-rate"] = self.buf.ru32()
            atom["data"]["output-gain"] = self.buf.ri16()
            atom["data"]["channel-mapping-family"] = self.buf.ru8()

            if atom["data"]["channel-mapping-family"] != 0:
                atom["data"]["stream-count"] = self.buf.ru8()
                atom["data"]["coupled-count"] = self.buf.ru8()
                atom["data"]["channel-mapping"] = [self.buf.ru8() for i in range(0, atom["data"]["output-channel-count"])]
        elif typ == "fiel":
            atom["data"]["field-count"] = self.buf.ru8()
            atom["data"]["field-order"] = self.buf.ru8()
        elif typ == "chnl":
            self.read_version(atom)
            atom["data"]["stream-structure"] = self.buf.ru8()
            atom["data"]["defined-layout"] = self.buf.ru8()
            atom["data"]["omitted-channels-map"] = self.buf.ru16()

            if atom["data"]["defined-layout"] == 0:
                atom["data"]["speaker-count"] = self.buf.ru8()
                for i in range(0, atom["data"]["speaker-count"]):
                    speaker = {}
                    speaker["position"] = self.buf.ru8()
                    speaker["azimuth"] = self.buf.ru8()
                    speaker["elevation"] = self.buf.ru8()

                    atom["data"]["speakers"].append(speaker)
        elif typ == "pcmC":
            # so they only give you a sample of ISO/IEC 23003-5 but it's such
            # a small standard that the sample is the whole thing
            # see https://cdn.standards.iteh.ai/samples/77752/a17f98e0bb664a939b031b6a969995d9/ISO-IEC-23003-5-2020.pdf
            self.read_version(atom)
            atom["data"]["flags"] = utils.unpack_flags(self.buf.ru8(), ((0, "little-endian"),))
            atom["data"]["sample-size"] = self.buf.ru8()
        elif typ == "CNCV":
            atom["data"]["version-string"] = self.buf.rs(self.buf.unit)
        elif typ == "CNDM":
            atom["data"]["values"] = [self.buf.ri16() for i in range(0, self.buf.unit, 2)]
        elif typ == "CNTH":
            self.buf.skip(8)
            with self.buf.subunit():
                atom["data"]["content"] = chew(self.buf)
        elif typ == "d263":
            atom["data"]["encoder"] = self.buf.rs(4)
            atom["data"]["decoder-version"] = self.buf.ru8()
            atom["data"]["level"] = self.buf.ru8()
            atom["data"]["profile"] = self.buf.ru8()
        elif typ == "chan":
            atom["data"]["version"] = self.buf.ru8()
            atom["data"]["flags"] = self.buf.ru24()
            atom["data"]["layout-tag"] = self.buf.ru32()
            atom["data"]["bitmap"] = self.buf.ru32()
            atom["data"]["channel-descriptor-count"] = self.buf.ru32()

            atom["data"]["channel-descriptors"] = []
            for i in range(0, atom["data"]["channel-descriptor-count"]):
                desc = {}
                desc["label"] = self.buf.ru32()
                desc["flags"] = self.buf.ru32()
                desc["coordinates"] = [self.buf.ru32l() for j in range(0, 3)]

                atom["data"]["channel-descriptors"].append(desc)
        elif typ == "saut":
            self.read_version(atom)
            atom["data"]["flag"] = self.buf.ru8()
            atom["data"]["mode"] = utils.unraw(
                self.buf.ru8(),
                1,
                {
                    0x00: "EMPTY",
                    0x01: "VR_NORMAL",
                    0x02: "INTERVIEW",
                    0x03: "MEETING",
                    0x04: "VR_STT",
                    0x05: "ATTACH",
                    0x06: "LIMIT_FOR_MMS",
                    0x07: "VR_AUTO_STT",
                    0x64: "CALL_NORMAL",
                    0x65: "CALL_STT",
                    0x96: "INTERPRETER_NORMAL",
                    0x97: "INTERPRETER_STT",
                    0x9c: "FM_RADIO_NORMAL",
                    0x9d: "FM_RADIO_STT",
                    0xaa: "VOICEMAIL_NORMAL",
                    0xab: "VOICEMAIL_STT",
                    0xc8: "NOTES_NORMAL",
                    0xc9: "NOTES_STT",
                    0xfc: "OTHER_RECORDING_STT",
                    0xff: "OTHER_RECORDING_NORMAL",
                },
                True,
            )
        elif typ in ("vrdt", "metd", "ampl"):
            # silly Samsung
            with self.buf.subunit():
                atom["data"]["value"] = chew(self.buf)
        elif typ == "bkmk":
            atom["data"]["value"] = self.buf.ru32()
            atom["data"]["title"] = self.buf.rs(100, "utf-16be")
            atom["data"]["description"] = self.buf.rs(self.buf.unit, "utf-16be")
        elif typ == "tmcd":
            if self.buf.unit > 8 and self.buf.peek(8)[4:] == b"tcmi":
                self.read_more(atom)
            else:
                atom["data"]["hex"] = self.buf.rh(self.buf.unit)
        elif typ == "tcmi":
            self.read_version(atom)
            atom["data"]["text-font"] = self.buf.ru16()
            atom["data"]["text-face"] = self.buf.ru16()
            atom["data"]["text-size"] = self.buf.ru16()
            atom["data"]["reserved"] = self.buf.ru16()
            atom["data"]["text-color"] = [self.buf.ru16() for i in range(0, 3)]
            atom["data"]["background-color"] = [self.buf.ru16() for i in range(0, 3)]
            atom["data"]["font-name"] = self.buf.rs(self.buf.ru8())
        elif typ == "st3d":
            # https://github.com/google/spatial-media/blob/master/docs/spherical-video-v2-rfc.md#stereoscopic-3d-video-box-st3d
            self.read_version(atom)
            atom["data"]["stereo-mode"] = utils.unraw(
                self.buf.ru8(),
                1,
                {
                    0x00: "Monoscopic",
                    0x01: "Stereoscopic Top-Bottom",
                    0x02: "Stereoscopic Left-Right",
                    0x03: "Stereoscopic Stereo-Custom",
                    0x04: "Stereoscopic Right-Left",
                },
                True,
            )
        elif typ == "svhd":
            self.read_version(atom)
            atom["data"]["metadata-source"] = self.buf.rs(self.buf.unit)
        elif typ == "prhd":
            self.read_version(atom)
            atom["data"]["pose-yaw-degrees"] = self.buf.ru32()
            atom["data"]["pose-pitch-degrees"] = self.buf.ru32()
            atom["data"]["pose-roll-degrees"] = self.buf.ru32()
        elif typ == "equi":
            self.read_version(atom)
            atom["data"]["projection-bounds-top"] = self.buf.ru32()
            atom["data"]["projection-bounds-bottom"] = self.buf.ru32()
            atom["data"]["projection-bounds-left"] = self.buf.ru32()
            atom["data"]["projection-bounds-right"] = self.buf.ru32()
        elif typ == "vvcC":
            self.read_version(atom)
            atom["data"]["reserved1"] = self.buf.rb(5)
            atom["data"]["length-size-minus-one"] = self.buf.rb(2)
            atom["data"]["ptl-present"] = self.buf.rb(1)

            if atom["data"]["ptl-present"]:
                atom["data"]["ols-idx"] = self.buf.rb(9)
                atom["data"]["sublayers-count"] = self.buf.rb(3)
                atom["data"]["constant-frame-rate"] = self.buf.rb(2)
                atom["data"]["chroma-format-idc"] = self.buf.rb(2)

                atom["data"]["bit-depth-minus-eight"] = self.buf.rb(3)
                atom["data"]["reserved2"] = self.buf.rb(5)

                atom["data"]["reserved-constraint"] = self.buf.rb(2)
                atom["data"]["general-constraint-info-bytes"] = self.buf.rb(6)

                atom["data"]["general-profile-idc"] = self.buf.rb(7)
                atom["data"]["general-tier-flag"] = self.buf.rb(1)
                atom["data"]["general-level-idc"] = self.buf.ru8()

                atom["data"]["ptl-frame-only-constraint-flag"] = self.buf.rb(1)
                atom["data"]["ptl-multi-layer-enabled-flag"] = self.buf.rb(1)

                num_constraint_bytes = atom["data"]["general-constraint-info-bytes"]
                if num_constraint_bytes > 0:
                    atom["data"]["general-constraint-info"] = self.buf.rb((num_constraint_bytes - 1) * 8)
                    atom["data"]["general-constraint-info-tail"] = self.buf.rb(6)
                    self.buf.align()

                if atom["data"]["sublayers-count"] > 1:
                    flags_byte = self.buf.ru8()
                    atom["data"]["ptl-sublayer-level-present-flags"] = flags_byte

                    sublayer_idcs = []
                    for i in range(atom["data"]["sublayers-count"] - 2, -1, -1):
                        if (flags_byte >> i) & 1:
                            sublayer_idcs.append(self.buf.ru8())
                    atom["data"]["sublayer-level-idc"] = sublayer_idcs

                atom["data"]["ptl-sub-profile-count"] = self.buf.ru8()
                atom["data"]["ptl-sub-profiles"] = self.buf.rh(atom["data"]["ptl-sub-profile-count"] * 4)

                atom["data"]["max-picture-width"] = self.buf.ru16()
                atom["data"]["max-picture-height"] = self.buf.ru16()
                atom["data"]["avg-frame-rate"] = self.buf.ru16()

            atom["data"]["array-count"] = self.buf.ru8()
            atom["data"]["arrays"] = []
            for i in range(0, atom["data"]["array-count"]):
                array = {}
                array["completeness"] = self.buf.rb(1)
                array["reserved"] = self.buf.rb(2)

                nal_type_raw = self.buf.rb(5)
                array["type"] = utils.unraw(nal_type_raw, 1, FFMpreg.H266_NAL_UNIT_TYPES, True)

                if nal_type_raw not in (19, 20):
                    array["nalu-count"] = self.buf.ru16()
                else:
                    array["nalu-count"] = 1

                array["nalus"] = []
                for j in range(0, array["nalu-count"]):
                    self.buf.pasunit(self.buf.ru16())
                    array["nalus"].append(FFMpreg.read_h266_nalu(self.buf))
                    self.buf.sapunit()

                atom["data"]["arrays"].append(array)
        elif typ == "ccst":
            self.read_version(atom)
            atom["data"]["all-ref-pics-intra"] = self.buf.rb(1)
            atom["data"]["intra-pred-used"] = self.buf.rb(1)
            atom["data"]["max-ref-per-pic"] = self.buf.rb(4)
            atom["data"]["reserved"] = self.buf.rb(26)
        elif typ == "kind":
            self.read_version(atom)
            atom["data"]["scheme-uri"] = self.buf.rzs()

            if self.buf.unit > 0:
                atom["data"]["value"] = self.buf.rzs()
        elif typ == "dvvC":
            atom["data"]["version"] = f"{self.buf.ru8()}.{self.buf.ru8()}"
            atom["data"]["profile"] = self.buf.rb(7)
            atom["data"]["level"] = self.buf.rb(6)
            atom["data"]["rpu-present-flag"] = self.buf.rb(1)
            atom["data"]["el-present-flag"] = self.buf.rb(1)
            atom["data"]["bl-present-flag"] = self.buf.rb(1)
            atom["data"]["bl-signal-compatability-id"] = utils.unraw(
                self.buf.rb(4), 1, {0x00: "None", 0x01: "HDR10", 0x02: "SDR / Rec.709", 0x03: "HLG"}, True
            )
            atom["data"]["reserved1"] = self.buf.rb(4)
            atom["data"]["reserved2"] = self.buf.rh(self.buf.unit)
        elif typ == "dec3":
            atom["data"]["data-rate"] = self.buf.rb(13)
            atom["data"]["num-ind-sub"] = self.buf.rb(3)

            atom["data"]["ind-subs"] = []
            for i in range(0, atom["data"]["num-ind-sub"] + 1):
                sub = {}
                sub["fscod"] = utils.unraw(self.buf.rb(2), 1, {0x00: "48 kHz", 0x01: "44.1 kHz", 0x02: "32 kHz"}, True)
                sub["bsid"] = self.buf.rb(5)
                sub["asvc"] = self.buf.rb(1)
                sub["bsmod"] = self.buf.rb(3)
                sub["acmod"] = self.buf.rb(3)
                sub["lfeon"] = self.buf.rb(1)
                sub["num-dep-sub"] = self.buf.rb(4)

                if sub["num-dep-sub"] > 0:
                    sub["chan-loc"] = self.buf.rb(9)
                else:
                    sub["reserved"] = self.buf.rb(1)

                atom["data"]["ind-subs"].append(sub)

            if self.buf.unit > 0:
                atom["data"]["reserved"] = self.buf.rb(1)
                atom["data"]["flag-ec3-extension-type-a"] = self.buf.rb(1)

                if atom["data"]["flag-ec3-extension-type-a"]:
                    atom["data"]["complexity-index-type-a"] = self.buf.rb(8)

            self.buf.align()
        elif typ == "mett":
            atom["data"]["content-encoding"] = self.buf.rzs()
            atom["data"]["mime-format"] = self.buf.rzs()
        elif typ == "wvtt":
            atom["data"]["reserved"] = self.buf.rh(6)
            atom["data"]["dref"] = self.buf.ru16()
            self.read_more(atom)
        elif typ == "vttC":
            atom["data"]["config"] = self.buf.rs(self.buf.unit).split("\n")
        elif typ == "auxC":
            self.read_version(atom)
            atom["data"]["aux-type"] = self.buf.rzs()
            atom["data"]["payload"] = self.buf.rh(self.buf.unit)
        elif typ == "jxlc":
            with self.buf.subunit():
                atom["data"]["codestream"] = chew(self.buf)
        elif typ[0] == "©" or typ in ("iods", "SDLN", "smrd"):
            if typ[:2] == "©T" and self.buf.pu16() == self.buf.unit - 4:
                length = self.buf.ru16()
                self.buf.skip(2)
                atom["data"]["payload"] = self.buf.rs(length)
            else:
                atom["data"]["payload"] = self.buf.readunit().decode("latin-1")
        elif typ in ("FIRM", "LENS"):
            atom["data"]["string"] = self.buf.rs(self.buf.unit)
        elif typ in ("hint", "cdsc", "font", "hind", "vdep", "vplx", "subt", "cdep"):
            atom["data"]["track-id"] = self.buf.ru32()
        # video sample boxes
        # BOOK New MP4 video box
        elif typ in ("avc1", "hvc1", "vp09", "encv", "av01", "hev1", "vvc1", "h263", "mp4v"):
            atom["data"]["reserved1"] = self.buf.rh(6)
            atom["data"]["data_reference_index"] = self.buf.ru16()
            atom["data"]["pre-defined1"] = self.buf.rh(2)
            atom["data"]["reserved2"] = self.buf.rh(2)
            atom["data"]["pre-defined2"] = self.buf.rh(12)
            atom["data"]["width"] = self.buf.ru16()
            atom["data"]["height"] = self.buf.ru16()
            atom["data"]["horizresolution"] = self.buf.rfp32()
            atom["data"]["vertresolution"] = self.buf.rfp32()
            atom["data"]["reserved3"] = self.buf.rh(4)
            atom["data"]["frame-count"] = self.buf.ru16()
            name_length = self.buf.ru8()
            name = self.buf.read(31)
            atom["data"]["compressorname"] = name[:name_length].decode("utf-8")
            atom["data"]["depth"] = self.buf.ru16()
            atom["data"]["pre-defined3"] = self.buf.rh(2)

            self.read_more(atom)
        # audio sample boxes
        # BOOK New MP4 audio box
        elif typ in (
            "samr",
            "sawb",
            "mp4a",
            "drms",
            "owma",
            "ac-3",
            "ec-3",
            "mlpa",
            "dtsl",
            "dtsh",
            "dtse",
            "enca",
            "fLaC",
            "Opus",
            "ipcm",
        ):
            if typ == "mp4a" and self.buf.unit == 4:
                atom["data"]["content"] = self.buf.rh(self.buf.unit)
            else:
                # see https://github.com/sannies/mp4parser for reference
                atom["data"]["reserved1"] = self.buf.rh(6)
                atom["data"]["data-reference-index"] = self.buf.ru16()
                atom["data"]["sound-version"] = self.buf.ru16()
                atom["data"]["reserved2"] = self.buf.rh(6)
                atom["data"]["channel-count"] = self.buf.ru16()
                atom["data"]["sample-size"] = self.buf.ru16()
                atom["data"]["compression-id"] = self.buf.ru16()
                atom["data"]["packet-size"] = self.buf.ru16()

                atom["data"]["sample-rate"] = self.buf.ru32()
                if typ != "mlpa":
                    atom["data"]["sample-rate"] >>= 16

                if atom["data"]["sound-version"] >= 1:
                    atom["data"]["samples-per-packet"] = self.buf.ru32()
                    atom["data"]["bytes-per-packet"] = self.buf.ru32()
                    atom["data"]["bytes-per-frame"] = self.buf.ru32()
                    atom["data"]["bytes-per-sample"] = self.buf.ru32()

                if atom["data"]["sound-version"] >= 2:
                    atom["data"]["sound-v2-data"] = self.buf.rh(20)

                if typ != "owma":
                    self.read_more(atom)
        elif typ == "jp2c":
            with self.buf.subunit():
                atom["data"]["blob"] = chew(self.buf)
        elif typ == "mdat":
            with self.buf.subunit():
                atom["data"]["blob"] = chew(self.buf, blob_mode=True)
        elif typ[0] == "\x00" or typ in ("mdat", "wide", "bnum", "lpcm", "beam"):
            pass
        else:
            atom["unknown"] = True

        self.buf.skipunit()
        self.buf.popunit()

        return atom

    def get_all(self, atoms, typ):
        if isinstance(typ, str):
            typ = [typ]

        result = []
        for atom in atoms:
            if atom["type"] in typ:
                result.append(atom)

        return result

    def parse_mdat(self, atoms):
        ftyps = self.get_all(atoms, "ftyp")
        if ftyps and ftyps[0]["data"]["major-brand"] in ("avif", "heic", "mif1", "vvic"):
            return self.process_heif_mdat(atoms)

        moovs = self.get_all(atoms, "moov")
        if not moovs:
            return []

        moov = moovs[0]["data"]["atoms"]
        traks = self.get_all(moov, "trak")

        frag_samples = self.collect_fragment_samples(atoms, moov)

        streams = []
        for trak in traks:
            mdia = self.get_all(trak["data"]["atoms"], "mdia")[0]
            minf = self.get_all(mdia["data"]["atoms"], "minf")[0]
            stbl = self.get_all(minf["data"]["atoms"], "stbl")[0]
            stsd = self.get_all(stbl["data"]["atoms"], "stsd")[0]
            stco_co64 = self.get_all(stbl["data"]["atoms"], ("stco", "co64"))[0]
            stsc = self.get_all(stbl["data"]["atoms"], "stsc")[0]
            stsz = self.get_all(stbl["data"]["atoms"], "stsz")[0]

            codec = stsd["data"]["atoms"][0]["type"]

            stream = {}
            stream["type"] = codec

            self.buf.seek(stsz["offset"])
            self.buf.pasunit(stsz["length"])

            self.buf.skip(12)
            sample_size = self.buf.ru32()
            sample_count = self.buf.ru32()

            if sample_size:
                sample_sizes = [sample_size] * sample_count
            else:
                temp = self.buf.read(4 * sample_count)
                sample_sizes = [int.from_bytes(temp[i : i + 4], "big") for i in range(0, 4 * sample_count, 4)]

            self.buf.sapunit()

            self.buf.seek(stco_co64["offset"])
            self.buf.pasunit(stco_co64["length"])

            self.buf.skip(12)
            chunk_count = self.buf.ru32()

            if stco_co64["type"] == "stco":
                temp = self.buf.read(4 * chunk_count)
                chunk_offsets = [int.from_bytes(temp[i : i + 4], "big") for i in range(0, 4 * chunk_count, 4)]
            else:
                temp = self.buf.read(8 * chunk_count)
                chunk_offsets = [int.from_bytes(temp[i : i + 8], "big") for i in range(0, 8 * chunk_count, 8)]

            self.buf.sapunit()

            self.buf.seek(stsc["offset"])
            self.buf.pasunit(stsc["length"])

            self.buf.skip(12)
            entries = [(self.buf.ru32(), self.buf.ru32(), self.buf.ru32()) for i in range(0, self.buf.ru32())]

            entries.append((chunk_count + 1, 1, 1))
            sample_to_offset = []
            for i in range(0, len(entries) - 1):
                start_chunk, sample_count, _ = entries[i]
                end_chunk, _, _ = entries[i + 1]

                for i in range(start_chunk, end_chunk):
                    chunk_offset = chunk_offsets[i - 1]
                    for j in range(0, sample_count):
                        sample_to_offset.append(chunk_offset)
                        chunk_offset += sample_sizes[len(sample_to_offset) - 1]

            self.buf.popunit()

            if not sample_to_offset:
                tkhd = self.get_all(trak["data"]["atoms"], "tkhd")
                if tkhd:
                    track_id = tkhd[0]["data"]["track-id"]
                    if track_id in frag_samples:
                        sample_to_offset, sample_sizes = frag_samples[track_id]

            stream["sample-count"] = len(sample_to_offset)
            if sample_to_offset:
                stream["data"] = self.process_stream(stsd["data"]["atoms"][0], sample_to_offset, sample_sizes, atoms)

            streams.append(stream)

        return streams

    def collect_fragment_samples(self, atoms, moov):
        trex_defaults = {}
        for mvex in self.get_all(moov, "mvex"):
            for trex in self.get_all(mvex["data"]["atoms"], "trex"):
                trex_defaults[trex["data"]["track-id"]] = trex["data"]

        frag_samples = {}
        for moof in self.get_all(atoms, "moof"):
            moof_offset = moof["offset"]
            implicit_offset = moof_offset

            for traf in self.get_all(moof["data"]["atoms"], "traf"):
                tfhds = self.get_all(traf["data"]["atoms"], "tfhd")
                if not tfhds:
                    continue

                tfhd = tfhds[0]["data"]
                track_id = tfhd["track-id"]
                tfhd_flags = tfhd["flags"]["names"]
                trex = trex_defaults.get(track_id, {})

                if "base-data-offset-present" in tfhd_flags:
                    base_data_offset = tfhd["base-data-offset"]
                elif "base-is-moof" in tfhd_flags:
                    base_data_offset = moof_offset
                else:
                    base_data_offset = implicit_offset

                if "default-sample-size-present" in tfhd_flags:
                    default_sample_size = tfhd["default-sample-size"]
                else:
                    default_sample_size = trex.get("default-sample-size", 0)

                if track_id not in frag_samples:
                    frag_samples[track_id] = ([], [])

                sample_to_offset, sample_sizes = frag_samples[track_id]

                for trun in self.get_all(traf["data"]["atoms"], "trun"):
                    trun_flags = trun["data"]["flags"]["names"]
                    sample_count = trun["data"]["sample-count"]

                    self.buf.seek(trun["offset"])
                    self.buf.pasunit(trun["length"])
                    self.buf.skip(16)

                    if "data-offset-present" in trun_flags:
                        cur_offset = base_data_offset + self.buf.ri32()
                    else:
                        cur_offset = implicit_offset

                    if "first-sample-flags-present" in trun_flags:
                        self.buf.skip(4)

                    has_duration = "sample-duration-present" in trun_flags
                    has_size = "sample-size-present" in trun_flags
                    has_flags = "sample-flags-present" in trun_flags
                    has_cto = "sample-composition-time-offsets-present" in trun_flags

                    for i in range(0, sample_count):
                        if has_duration:
                            self.buf.skip(4)

                        if has_size:
                            size = self.buf.ru32()
                        else:
                            size = default_sample_size

                        if has_flags:
                            self.buf.skip(4)

                        if has_cto:
                            self.buf.skip(4)

                        sample_to_offset.append(cur_offset)
                        sample_sizes.append(size)
                        cur_offset += size

                    implicit_offset = cur_offset
                    self.buf.sapunit()

        return frag_samples

    def process_heif_mdat(self, atoms):
        meta = self.get_all(atoms, "meta")[0]["data"]["atoms"]
        iloc = self.get_all(meta, "iloc")[0]
        iprp = self.get_all(meta, "iprp")[0]["data"]["atoms"]
        ipco = self.get_all(iprp, "ipco")[0]["data"]["atoms"]

        codec = None
        for atom in ipco:
            if atom["type"] in ("av1C", "hvcC", "avcC", "vvcC"):
                codec = atom["type"]
                break

        pictures = []
        for entry in iloc["data"]["items"]:
            picture = {}
            picture["type"] = codec
            picture["id"] = entry["id"]

            data = b""
            for extent in entry["extents"]:
                self.buf.seek(extent["offset"] + entry["base-offset"])
                data += self.buf.read(extent["length"])

            picture["buf"] = Buf(data)

            self.process_heif_picture(codec, picture)
            pictures.append(picture)

        return pictures

    def process_stream(self, codec, sample_to_offset, sample_sizes, atoms):
        data = {}

        match codec["type"]:
            case "avc1":
                avcC = self.get_all(codec["data"]["atoms"], "avcC")[0]
                nal_length_size = (avcC["data"]["length-size-minus-one"] & 0x03) + 1
                data["nal-length-size"] = nal_length_size

                ranges = utils.expand_ranges(secrets.get_parameter("0", data, "ranges"), 0, len(sample_to_offset) - 1)
                data["samples"] = {}

                state = {}

                for nal in (
                    avcC["data"]["sequence-parameter-sets"]
                    + avcC["data"]["picture-parameter-sets"]
                    + avcC["data"].get("sequence-parameter-ext-sets", [])
                ):
                    self.buf.seek(nal["offset"])
                    FFMpreg.read_h264_nalu(self.buf, slim=True, state=state)

                for index in ranges:
                    self.buf.seek(sample_to_offset[index])
                    self.buf.pasunit(sample_sizes[index])

                    data["samples"][index] = []
                    while self.buf.unit > 0:
                        nalu = {}
                        nalu["length"] = int.from_bytes(self.buf.read(nal_length_size), "big")

                        self.buf.pasunit(nalu["length"])

                        nalu["payload"] = FFMpreg.read_h264_nalu(self.buf, slim=True, state=state)

                        self.buf.sapunit()

                        data["samples"][index].append(nalu)

                    self.buf.sapunit()
            case "av01":
                if self.get_all(atoms, "ftyp")[0]["data"]["major-brand"] == "avis":
                    data["pictures"] = []
                    for i in range(0, len(sample_to_offset)):
                        picture = []
                        self.buf.seek(sample_to_offset[i])
                        self.buf.pasunit(sample_sizes[i])

                        while self.buf.unit > 0:
                            picture.append(FFMpreg.read_av1_obu(self.buf))

                        data["pictures"].append(picture)
                        self.buf.sapunit()
                else:
                    ranges = utils.expand_ranges(secrets.get_parameter("0", data, "ranges"), 0, len(sample_to_offset) - 1)
                    data["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_to_offset[index])
                        self.buf.pasunit(sample_sizes[index])

                        obus = []
                        while self.buf.unit > 0:
                            obus.append(FFMpreg.read_av1_obu(self.buf))

                        data["samples"][index] = obus

                        self.buf.sapunit()
            case "tx3g":
                ranges = utils.expand_ranges(secrets.get_parameter("0", data, "ranges"), 0, len(sample_to_offset) - 1)
                data["samples"] = {}

                for index in ranges:
                    self.buf.seek(sample_to_offset[index])
                    with self.buf.sub(sample_sizes[index]):
                        data["samples"][index] = self.buf.rs(self.buf.ru16())
            case "hev1" | "hvc1":
                hvcC = self.get_all(codec["data"]["atoms"], "hvcC")[0]
                nal_length_size = (hvcC["data"]["length-size-minus-one"] & 0x03) + 1
                data["nal-length-size"] = nal_length_size

                ranges = utils.expand_ranges(secrets.get_parameter("0", data, "ranges"), 0, len(sample_to_offset) - 1)
                data["samples"] = {}

                for index in ranges:
                    self.buf.seek(sample_to_offset[index])
                    self.buf.pasunit(sample_sizes[index])

                    data["samples"][index] = []
                    while self.buf.unit > 0:
                        nalu = {}
                        nalu["length"] = int.from_bytes(self.buf.read(nal_length_size), "big")

                        self.buf.pasunit(nalu["length"])

                        nalu["payload"] = FFMpreg.read_h265_nalu(self.buf)

                        self.buf.sapunit()

                        data["samples"][index].append(nalu)

                    self.buf.sapunit()
            case "vvc1":
                vvcC = self.get_all(codec["data"]["atoms"], "vvcC")[0]
                nal_length_size = (vvcC["data"]["length-size-minus-one"] & 0x03) + 1
                data["nal-length-size"] = nal_length_size

                ranges = utils.expand_ranges(secrets.get_parameter("0", data, "ranges"), 0, len(sample_to_offset) - 1)
                data["samples"] = {}

                for index in ranges:
                    self.buf.seek(sample_to_offset[index])
                    self.buf.pasunit(sample_sizes[index])

                    data["samples"][index] = []
                    while self.buf.unit > 0:
                        nalu = {}
                        nalu["length"] = int.from_bytes(self.buf.read(nal_length_size), "big")

                        self.buf.pasunit(nalu["length"])

                        nalu["payload"] = FFMpreg.read_h266_nalu(self.buf)

                        self.buf.sapunit()

                        data["samples"][index].append(nalu)

                    self.buf.sapunit()
            case "mett":
                ranges = utils.expand_ranges(secrets.get_parameter("0", data, "ranges"), 0, len(sample_to_offset) - 1)
                data["samples"] = {}

                for index in ranges:
                    self.buf.seek(sample_to_offset[index])
                    self.buf.pasunit(sample_sizes[index])

                    self.buf.skip(3)
                    data["samples"][index] = utils.read_protobuf(
                        self.buf,
                        self.buf.unit,
                        True,
                        {0: {14: {}}, 10: {}, 13: "float", 14: "float", 15: "float", 16: "float", 18: {}},
                    )

                    self.buf.sapunit()
            case "drac":
                ranges = utils.expand_ranges(secrets.get_parameter("0", data, "ranges"), 0, len(sample_to_offset) - 1)
                data["samples"] = {}

                for index in ranges:
                    self.buf.seek(sample_to_offset[index])
                    with self.buf.sub(sample_sizes[index]):
                        data["samples"][index] = chew(self.buf)
            case "ac-3":
                ranges = utils.expand_ranges(secrets.get_parameter("0", data, "ranges"), 0, len(sample_to_offset) - 1)
                data["samples"] = {}

                for index in ranges:
                    self.buf.seek(sample_to_offset[index])
                    self.buf.pasunit(sample_sizes[index])

                    data["samples"][index] = []
                    while self.buf.unit > 0:
                        data["samples"][index].append(FFMpreg.read_ac3_frame(self.buf))

                    self.buf.sapunit()
            case "mp4a" | "mp4v":
                ranges = utils.expand_ranges(secrets.get_parameter("0", data, "ranges"), 0, len(sample_to_offset) - 1)

                esds = self.get_all(codec["data"]["atoms"], "esds")[0]

                # BOOK New MP4 ESDS codec
                mode = None
                codec_info = {}
                for desc in esds["data"]["descriptor"]["value"]["children"]:
                    if desc["tag"] == "DecoderConfigDescriptor":
                        match desc["value"]["object-type-indictation"]:
                            case "Audio ISO/IEC 11172-3":
                                mode = "mp2/3"
                            case "Visual ISO/IEC 13818-2 Main Profile":
                                mode = "mpeg2"
                            case "Audio ISO/IEC 14496-3 g":
                                mode = "aac"
                            case "Visual ISO/IEC 14496-2 e":
                                mode = "mpeg4p2"
                            case _:
                                if desc["value"]["object-type-indictation"].startswith("DTS"):
                                    mode = "dts"

                        for child in desc["value"]["children"]:
                            if child["tag"] == "DecoderSpecificInfo":
                                codec_info = child["value"]

                match mode:
                    case "mpeg2":
                        buf = Buf(bytes.fromhex(codec_info["payload"]))
                        codec_info["parsed"] = {}
                        codec_info["parsed"]["packets"] = []

                        for offset, length in FFMpreg.find_start_codes(buf):
                            buf.seek(offset)
                            buf.pasunit(length)

                            codec_info["parsed"]["packets"].append(FFMpreg.read_mpeg2_packet(buf))

                            buf.sapunit()
                    case "mpeg4p2":
                        buf = Buf(bytes.fromhex(codec_info["payload"]))
                        codec_info["parsed"] = {}
                        codec_info["parsed"]["packets"] = []

                        for offset, length in FFMpreg.find_start_codes(buf):
                            buf.seek(offset)
                            buf.pasunit(length)

                            codec_info["parsed"]["packets"].append(FFMpreg.read_mpeg4p2_packet(buf))

                            buf.sapunit()

                data["samples"] = {}

                for index in ranges:
                    self.buf.seek(sample_to_offset[index])
                    with self.buf.sub(sample_sizes[index]):
                        match mode:
                            case "mp2/3":
                                data["samples"][index] = []

                                while self.buf.available():
                                    if (self.buf.pu16() >> 1) & 0x03 == 0b01:
                                        data["samples"][index].append(FFMpreg.read_mp3_frame(self.buf))
                                    else:
                                        data["samples"][index].append(FFMpreg.read_mp2_frame(self.buf))
                            case "mpeg2":
                                data["samples"][index] = []

                                for offset, length in FFMpreg.find_start_codes(self.buf):
                                    self.buf.seek(offset)
                                    self.buf.pasunit(length)

                                    data["samples"][index].append(FFMpreg.read_mpeg2_packet(self.buf))

                                    self.buf.sapunit()
                            case "dts":
                                data["samples"][index] = []

                                while self.buf.available():
                                    data["samples"][index].append(FFMpreg.read_dts_frame(self.buf))
                            case "mpeg4p2":
                                data["samples"][index] = []

                                for offset, length in FFMpreg.find_start_codes(self.buf):
                                    self.buf.seek(offset)
                                    self.buf.pasunit(length)

                                    data["samples"][index].append(FFMpreg.read_mpeg4p2_packet(self.buf))

                                    self.buf.sapunit()
                            case _:
                                data["samples"][index] = chew(self.buf, blob_mode=True)
            case "vp09":
                ranges = utils.expand_ranges(secrets.get_parameter("0", data, "ranges"), 0, len(sample_to_offset) - 1)
                data["samples"] = {}

                for index in ranges:
                    self.buf.seek(sample_to_offset[index])
                    self.buf.pasunit(sample_sizes[index])

                    data["samples"][index] = FFMpreg.read_vp9_packet(self.buf)

                    self.buf.sapunit()
            case "wvtt":
                ranges = utils.expand_ranges(secrets.get_parameter("0", data, "ranges"), 0, len(sample_to_offset) - 1)
                data["samples"] = {}

                for index in ranges:
                    self.buf.seek(sample_to_offset[index])
                    self.buf.pasunit(sample_sizes[index])

                    data["samples"][index] = FFMpreg.read_wvtt_packet(self.buf)

                    self.buf.sapunit()
            # BOOK New MP4 handler
            case _:
                ranges = utils.expand_ranges(secrets.get_parameter("0", data, "ranges"), 0, len(sample_to_offset) - 1)
                data["samples"] = {}

                for index in ranges:
                    self.buf.seek(sample_to_offset[index])
                    with self.buf.sub(sample_sizes[index]):
                        data["samples"][index] = chew(self.buf, blob_mode=True)

                data["unknown"] = True

        return data

    def process_heif_picture(self, codec, picture):
        # BOOK New MP4 HEIF handler
        match codec:
            case "av1C":
                picture["obus"] = []
                while picture["buf"].available():
                    picture["obus"].append(FFMpreg.read_av1_obu(picture["buf"]))
            case "hvcC":
                picture["nals"] = []
                while picture["buf"].available():
                    picture["nals"].append(FFMpreg.read_h265_nalu(picture["buf"]))
            case "avcC":
                picture["nals"] = []
                while picture["buf"].available():
                    picture["nals"].append(FFMpreg.read_h264_nalu(picture["buf"]))
            case "vvcC":
                picture["nals"] = []
                while picture["buf"].available():
                    picture["nals"].append(FFMpreg.read_h266_nalu(picture["buf"]))

        del picture["buf"]

    def read_esds(self):
        # see ISO/IEC 14496-1
        tlv = {}
        tlv["tag"] = utils.unraw(
            self.buf.ru8(),
            1,
            {
                0x03: "ES_Descriptor",
                0x04: "DecoderConfigDescriptor",
                0x05: "DecoderSpecificInfo",
                0x06: "SLConfigDescriptor",
            },
            True,
        )
        tlv["length"] = self.buf.rubeb()
        tlv["value"] = {}

        self.buf.pasunit(tlv["length"])

        match tlv["tag"]:
            case "ES_Descriptor":
                tlv["value"]["es-id"] = self.buf.ru16()
                tlv["value"]["stream-dependence-flag"] = self.buf.rb(1)
                tlv["value"]["url-flag"] = self.buf.rb(1)
                tlv["value"]["ocr-stream-flag"] = self.buf.rb(1)
                tlv["value"]["stream-priority"] = self.buf.rb(5)

                if tlv["value"]["stream-dependence-flag"]:
                    tlv["value"]["depends-on-es-id"] = self.buf.ru16()

                if tlv["value"]["url-flag"]:
                    tlv["value"]["url-length"] = self.buf.ru8()
                    tlv["value"]["url"] = self.buf.rs(tlv["value"]["url-length"])

                if tlv["value"]["ocr-stream-flag"]:
                    tlv["value"]["ocr-es-id"] = self.buf.ru16()

                tlv["value"]["children"] = []
                while self.buf.unit > 0:
                    tlv["value"]["children"].append(self.read_esds())
            case "DecoderConfigDescriptor":
                tlv["value"]["object-type-indictation"] = utils.unraw(
                    self.buf.ru8(),
                    1,
                    {
                        0x01: "Systems ISO/IEC 14496-1 a",
                        0x02: "Systems ISO/IEC 14496-1 b",
                        0x03: "Interaction Stream",
                        0x04: "Systems ISO/IEC 14496-1 Extended BIFS Configuration c",
                        0x05: "Systems ISO/IEC 14496-1 AFX d",
                        0x06: "Font Data Stream",
                        0x07: "Synthesized Texture Stream",
                        0x08: "Streaming Text Stream",
                        0x20: "Visual ISO/IEC 14496-2 e",
                        0x21: "Visual ITU-T Recommendation H.264 | ISO/IEC 14496-10 f",
                        0x22: "Parameter Sets for ITU-T Recommendation H.264 | ISO/IEC 14496-10 f",
                        0x40: "Audio ISO/IEC 14496-3 g",
                        0x60: "Visual ISO/IEC 13818-2 Simple Profile",
                        0x61: "Visual ISO/IEC 13818-2 Main Profile",
                        0x62: "Visual ISO/IEC 13818-2 SNR Profile",
                        0x63: "Visual ISO/IEC 13818-2 Spatial Profile",
                        0x64: "Visual ISO/IEC 13818-2 High Profile",
                        0x65: "Visual ISO/IEC 13818-2 422 Profile",
                        0x66: "Audio ISO/IEC 13818-7 Main Profile",
                        0x67: "Audio ISO/IEC 13818-7 LowComplexity Profile",
                        0x68: "Audio ISO/IEC 13818-7 Scaleable Sampling Rate Profile",
                        0x69: "Audio ISO/IEC 13818-3",
                        0x6a: "Visual ISO/IEC 11172-2",
                        0x6b: "Audio ISO/IEC 11172-3",
                        0x6c: "Visual ISO/IEC 10918-1",
                        0x6e: "Visual ISO/IEC 15444-1",
                        0xa9: "DTS Coherent Acoustics (DTS Core / Legacy DTS)",
                        0xaa: "DTS-HD High Resolution Audio (DTS-HD HR)",
                        0xab: "DTS-HD Master Audio (DTS-HD MA)",
                        0xac: "DTS Express (Low Bit Rate / LBR)",
                        0xad: "DTS-UHD / DTS:X Profile 2",
                    },
                    True,
                )
                tlv["value"]["stream-type"] = utils.unraw(
                    self.buf.rb(6),
                    1,
                    {
                        0x01: "ObjectDescriptorStream",
                        0x02: "ClockReferenceStream",
                        0x03: "SceneDescriptionStream",
                        0x04: "VisualStream",
                        0x05: "AudioStream",
                        0x06: "MPEG7Stream",
                        0x07: "IPMPStream",
                        0x08: "ObjectContentInfoStream",
                        0x09: "MPEGJStream",
                        0x0a: "Interaction Stream",
                        0x0b: "IPMPToolStream",
                    },
                    True,
                )
                tlv["value"]["up-stream"] = self.buf.rb(1)
                tlv["value"]["reserved"] = self.buf.rb(1)
                tlv["value"]["buffer-size-db"] = self.buf.ru24()
                tlv["value"]["max-bitrate"] = self.buf.ru32()
                tlv["value"]["avg-bitrate"] = self.buf.ru32()

                tlv["value"]["children"] = []
                while self.buf.unit > 0:
                    tlv["value"]["children"].append(self.read_esds())
            case "DecoderSpecificInfo":
                tlv["value"]["payload"] = self.buf.rh(self.buf.unit)
            case "SLConfigDescriptor":
                tlv["value"]["predefined"] = self.buf.ru8()

                if tlv["value"]["predefined"] == 0:
                    tlv["value"]["use-access-unit-start-flag"] = self.buf.rb(1)
                    tlv["value"]["use-access-unit-end-flag"] = self.buf.rb(1)
                    tlv["value"]["use-random-access-point-flag"] = self.buf.rb(1)
                    tlv["value"]["has-random-access-units-only-flag"] = self.buf.rb(1)
                    tlv["value"]["use-padding-flag"] = self.buf.rb(1)
                    tlv["value"]["use-timestamps-flag"] = self.buf.rb(1)
                    tlv["value"]["use-idle-flag"] = self.buf.rb(1)
                    tlv["value"]["duration-flag"] = self.buf.rb(1)
                    tlv["value"]["timestamp-resolution"] = self.buf.ru32()
                    tlv["value"]["ocr-resolution"] = self.buf.ru32()
                    tlv["value"]["timestamp-length"] = self.buf.ru8()
                    tlv["value"]["ocr-length"] = self.buf.ru8()
                    tlv["value"]["au-length"] = self.buf.ru8()
                    tlv["value"]["instant-bitrate-length"] = self.buf.ru8()
                    tlv["value"]["degradation-priority-length"] = self.buf.rb(4)
                    tlv["value"]["au-sequence-number"] = self.buf.rb(5)
                    tlv["value"]["packet-sequence-number-length"] = self.buf.rb(5)
                    tlv["value"]["reserved"] = self.buf.rb(2)

                    if tlv["value"]["duration-flag"]:
                        tlv["value"]["time-scale"] = self.buf.ru32()
                        tlv["value"]["access-unit-duration"] = self.buf.ru16()
                        tlv["value"]["composition-unit-duration"] = self.buf.ru16()

                    if not tlv["value"]["use-timestamps-flag"]:
                        tlv["value"]["start-decoding-timestamp"] = self.buf.rb(tlv["value"]["timestamp-length"])
                        tlv["value"]["start-comosition-timestamp"] = self.buf.rb(tlv["value"]["timestamp-length"])
            case _:
                tlv["unknown"] = True
                tlv["value"]["payload"] = self.buf.rh(self.buf.unit)

        self.buf.sapunit()

        return tlv


@module.register
class MatroskaModule(module.RuminantModule):
    desc = "Matroska files like WebM or MKV files."

    FIELDS = {
        0x00000027: ("Position", "uint"),
        0x00000067: ("Timestamp", "uint"),
        0x00000080: ("ChapterDisplay", "libmkv-workaround"),
        0x00000083: ("TrackType", "uint"),
        0x00000085: ("ChapString", "utf8"),
        0x00000086: ("CodecID", "ascii"),
        0x00000088: ("FlagDefault", "uint"),
        0x00000091: ("ChapterTimeStart", "uint"),
        0x00000092: ("ChapterTimeEnd", "uint"),
        0x00000098: ("ChapterFlagHidden", "uint"),
        0x0000009a: ("FlagInterlaced", "uint"),
        0x0000009c: ("FlagLacing", "uint"),
        0x0000009d: ("FieldOrder", "uint"),
        0x0000009f: ("Channels", "uint"),
        0x000000a0: ("BlockGroup", "master"),
        0x000000a1: ("Block", "binary"),
        0x000000a3: ("SimpleBlock", "binary"),
        0x000000aa: ("CodecDecodeAll", "uint"),
        0x000000ae: ("TrackEntry", "master"),
        0x000000b0: ("PixelWidth", "uint"),
        0x000000b2: ("CueDuration", "uint"),
        0x000000b3: ("CueTime", "uint"),
        0x000000b5: ("SamplingFrequency", "float"),
        0x000000b6: ("ChapterAtom", "master"),
        0x000000b7: ("CueTrackPositions", "master"),
        0x000000b9: ("FlagEnabled", "uint"),
        0x000000ba: ("PixelHeight", "uint"),
        0x000000bb: ("CuePoint", "master"),
        0x000000bf: ("CRC-32", "hex"),
        0x000000d7: ("TrackNumber", "uint"),
        0x000000e0: ("Video", "master"),
        0x000000e1: ("Audio", "master"),
        0x000000e7: ("Timestamp", "uint"),
        0x000000ec: ("Void", "binary"),
        0x000000f0: ("CueRelativePosition", "uint"),
        0x000000f1: ("CueClusterPosition", "uint"),
        0x000000f7: ("CueTrack", "uint"),
        0x00004282: ("DocType", "ascii"),
        0x00004285: ("DocTypeReadVersion", "uint"),
        0x00004286: ("EBMLVersion", "uint"),
        0x00004287: ("DocTypeVersion", "uint"),
        0x000042f2: ("EBMLMaxIDLength", "uint"),
        0x000042f3: ("EBMLMaxSizeLength", "uint"),
        0x000042f7: ("EBMLReadVersion", "uint"),
        0x0000437c: ("ChapLanguage", "ascii"),
        0x0000437d: ("ChapLanguageBCP47", "ascii"),
        0x00004461: ("DateUTC", "date"),
        0x0000447a: ("TagLanguage", "ascii"),
        0x0000447b: ("TagLanguageBCP47", "ascii"),
        0x00004484: ("TadDefault", "uint"),
        0x00004487: ("TagString", "utf8"),
        0x00004489: ("Duration", "float"),
        0x00004598: ("ChapterFlagEnabled", "uint"),
        0x000045a3: ("TagName", "utf8"),
        0x000045b9: ("EditionEntry", "master"),
        0x000045bc: ("EditionUID", "uint"),
        0x000045bd: ("EditionFlagHidden", "uint"),
        0x000045db: ("EditionFlagDefault", "uint"),
        0x000045dd: ("EditionFlagOrdered", "uint"),
        0x0000465c: ("FileData", "blob"),
        0x00004660: ("FileMediaType", "ascii"),
        0x0000466e: ("FileName", "utf8"),
        0x000046ae: ("FileUID", "uint"),
        0x00004d80: ("MuxingApp", "utf8"),
        0x00004dbb: ("Seek", "master"),
        0x0000536e: ("Name", "utf8"),
        0x000053ab: ("SeekID", "hex"),
        0x000053ac: ("SeekPosition", "uint"),
        0x000053b8: ("VideoStereoMode", "uint"),
        0x000054b0: ("DisplayWidth", "uint"),
        0x000054b2: ("DisplayUnit", "uint"),
        0x000054ba: ("DisplayHeight", "uint"),
        0x000055aa: ("FlagForced", "uint"),
        0x000055ab: ("FlagHearingImpaired", "uint"),
        0x000055ac: ("FlagVisualImpaired", "uint"),
        0x000055ae: ("FlagOriginal", "uint"),
        0x000055b0: ("Colour", "master"),
        0x000055b1: ("MatrixCoefficients", "uint"),
        0x000055b7: ("ChromaSitingHorz", "uint"),
        0x000055b8: ("ChromaSitingVert", "uint"),
        0x000055b9: ("Range", "uint"),
        0x000055ba: ("TransferCharacteristics", "uint"),
        0x000055bb: ("Primaries", "uint"),
        0x000055ee: ("MaxBlockAdditionID", "uint"),
        0x000056aa: ("CodecDelay", "uint"),
        0x000056bb: ("SeekPreRoll", "uint"),
        0x00005741: ("WritingApp", "utf8"),
        0x000061a7: ("AttachedFile", "master"),
        0x00006264: ("BitDepth", "uint"),
        0x000063a2: ("CodecPrivate", "binary"),
        0x000063c0: ("Targets", "master"),
        0x000063c5: ("TagTrackUID", "uint"),
        0x000063ca: ("TargetType", "ascii"),
        0x000067c8: ("SimpleTarget", "master"),
        0x000068ca: ("TargetTypeValue", "uint"),
        0x00006de7: ("MinCache", "uint"),
        0x00007373: ("Tag", "master"),
        0x000073a4: ("SegmentUUID", "uuid"),
        0x000073c4: ("ChapterUID", "uint"),
        0x000073c5: ("TrackUID", "uint"),
        0x000075a2: ("DiscardPadding", "sint"),
        0x00007670: ("Projection", "master"),
        0x00007671: ("ProjectionType", "uint"),
        0x00007672: ("ProjectionPrivate", "binary"),
        0x000078b5: ("OutputSamplingFrequency", "float"),
        0x00007ba9: ("Title", "utf8"),
        0x0022b59c: ("Language", "utf8"),
        0x0022b59d: ("LanguageBCP47", "ascii"),
        0x0023314f: ("TrackTimestampScale", "float"),
        0x0023e383: ("DefaultDuration", "uint"),
        0x002ad7b1: ("TimestampScale", "uint"),
        0x1043a770: ("Chapters", "master"),
        0x114d9b74: ("SeekHead", "master"),
        0x1254c367: ("Tags", "master"),
        0x1549a966: ("Info", "master"),
        0x1654ae6b: ("Tracks", "master"),
        0x18538067: ("Segment", "master"),
        0x1941a469: ("Attachments", "master"),
        0x1a45dfa3: ("EMBL", "master"),
        0x1c53bb6b: ("Cues", "skipped-master"),
        0x1f43b675: ("Cluster", "skipped-master"),
    }

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"\x1a\x45\xdf\xa3"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "matroska"

        meta["tags"] = []
        while self.buf.available():
            meta["tags"].append(self.read_tag())

        with self.buf:
            meta["streams"] = []
            for segment in self.get(meta, ["Segment"]):
                meta["streams"].append(self.process_segment(segment))

        return meta

    def read_vint(self, m=True, signed=False):
        val = self.buf.ru8()

        mask = 0x80
        length = 1
        while length <= 8 and not (val & mask):
            mask >>= 1
            length += 1

        if length > 8:
            raise ValueError("VINT too long")

        if m:
            val &= mask - 1
        for _ in range(length - 1):
            val <<= 8
            val |= self.buf.ru8()

        if signed:
            val -= (2 ** (7 * length - 1)) - 1

        return val

    def read_tag(self, internal=False):
        offset = self.buf.tell()
        tag_id = self.read_vint(False)
        tag_length = self.read_vint()

        tag = {}
        tag["name"], tag["type"] = self.FIELDS.get(tag_id, (f"Unknown ({hex(tag_id)})", "unknown"))

        tag["offset"] = offset
        tag["length"] = tag_length

        self.buf.pushunit()
        self.buf.setunit(tag_length)

        match tag["type"]:
            case "sint":
                tag["data"] = int.from_bytes(self.buf.readunit(), "big", signed=True)
            case "uint":
                tag["data"] = int.from_bytes(self.buf.readunit(), "big")
            case "float":
                match tag_length:
                    case 0:
                        tag["data"] = 0.0
                    case 4:
                        tag["data"] = struct.unpack(">f", self.buf.read(4))[0]
                    case 8:
                        tag["data"] = struct.unpack(">d", self.buf.read(8))[0]
                    case _:
                        raise ValueError(f"Invalid float size {tag_length}")
            case "ascii":
                tag["data"] = self.buf.rs(tag_length, "ascii")
            case "utf8":
                tag["data"] = self.buf.rs(tag_length, "utf-8")
            case "date":
                tag["data"] = (
                    datetime.datetime(2001, 1, 1, tzinfo=datetime.timezone.utc)
                    + datetime.timedelta(microseconds=int.from_bytes(self.buf.readunit(), "big", signed=True) / 1000)
                ).isoformat()
            case "master" | "skipped-master":
                if internal or tag["type"] == "master":
                    if tag_length == 0:
                        self.buf.popunit()
                        self.buf.pushunit()

                    tag["data"] = []
                    while self.buf.unit > 0:
                        tag["data"].append(self.read_tag())
            case "hex":
                tag["data"] = self.buf.rh(tag_length)
            case "uuid":
                tag["data"] = utils.to_uuid(self.buf.read(tag_length))
            case "blob":
                with self.buf.sub(tag_length):
                    tag["data"] = chew(self.buf)

                self.buf.skip(tag_length)
            case "libmkv-workaround":
                # special case for old libmkv used by old HandBrake versions
                # was fixed in f8af3e4 upstream
                with self.buf:
                    is_libmkv = False
                    try:
                        self.read_vint()
                        assert self.read_vint() < tag_length
                    except Exception:
                        is_libmkv = True

                if is_libmkv:
                    tag["name"] = "MuxingApp"
                    tag["type"] = "ascii"
                    tag["data"] = self.buf.rs(tag_length, "ascii")
                else:
                    tag["type"] = "master"

                    if tag_length == 0:
                        self.buf.popunit()
                        self.buf.pushunit()

                    tag["data"] = []
                    while self.buf.unit > 0:
                        tag["data"].append(self.read_tag())
            case "binary":
                tag["data-offset"] = self.buf.tell()

        self.buf.skipunit()
        self.buf.popunit()

        return tag

    @staticmethod
    def get(root: dict, path: list[str]) -> list[dict]:
        if len(path) == 0:
            return [root]

        tags: list[dict] = []
        for tag in root["data" if "data" in root else "tags"]:
            if tag["name"] == path[0]:
                tags += MatroskaModule.get(tag, path[1:])

        return tags

    def process_segment(self, segment: dict) -> list[dict]:
        streams: list[dict] = []
        tracks = self.get(segment, ["Tracks", "TrackEntry"])

        codec_privates = {}
        for track in tracks:
            streams.append({
                "id": self.get(track, ["TrackNumber"])[0]["data"],
                "codec": self.get(track, ["CodecID"])[0]["data"],
            })

            try:
                codec_private = self.get(track, ["CodecPrivate"])[0]
                self.buf.seek(codec_private["data-offset"])
                codec_privates[self.get(track, ["TrackNumber"])[0]["data"]] = codec_private
            except IndexError:
                pass

        blocks = []
        sample_offsets: dict[int, list[int]] = {}
        sample_sizes: dict[int, list[int]] = {}

        for stream in streams:
            sample_offsets[stream["id"]] = []
            sample_sizes[stream["id"]] = []

        for cluster in self.get(segment, ["Cluster"]):
            self.buf.seek(cluster["offset"])

            cluster = self.read_tag(True)
            blocks += self.get(cluster, ["SimpleBlock"]) + self.get(cluster, ["BlockGroup", "SimpleBlock"])

        for block in blocks:
            self.buf.seek(block["data-offset"])
            self.buf.pasunit(block["length"])

            track_id = self.read_vint()
            self.buf.skip(2)
            lacing = (self.buf.ru8() & 0x06) >> 1

            match lacing:
                case 0b00:
                    sample_offsets[track_id].append(self.buf.tell())
                    sample_sizes[track_id].append(self.buf.unit if self.buf.unit is not None else 0)
                case 0b01:
                    count = self.buf.ru8() + 1
                    size = self.buf.unit // count if self.buf.unit is not None else 0

                    for i in range(0, count):
                        sample_offsets[track_id].append(self.buf.tell())
                        sample_sizes[track_id].append(size)
                        self.buf.skip(size)
                case 0b10:
                    count = self.buf.ru8() + 1

                    for i in range(0, count - 1):
                        size = self.buf.rxu()

                        sample_offsets[track_id].append(self.buf.tell())
                        sample_sizes[track_id].append(size)
                        self.buf.skip(size)

                    sample_offsets[track_id].append(self.buf.tell())
                    sample_sizes[track_id].append(self.buf.unit if self.buf.unit is not None else 0)
                case 0b11:
                    count = self.buf.ru8() + 1

                    last_size = None
                    for i in range(0, count - 1):
                        size = self.buf.read_vint(signed=True)

                        if last_size is not None:
                            size += last_size

                        last_size = size

                        sample_offsets[track_id].append(self.buf.tell())
                        sample_sizes[track_id].append(size)
                        self.buf.skip(size)

                    sample_offsets[track_id].append(self.buf.tell())
                    sample_sizes[track_id].append(self.buf.unit if self.buf.unit is not None else 0)

            self.buf.sapunit()

        for stream in streams:
            ranges: list[int] = (
                utils.expand_ranges(secrets.get_parameter("0", stream, "ranges"), 0, len(sample_offsets[stream["id"]]) - 1)
                or []
            )

            if len(sample_offsets[stream["id"]]) == 0:
                ranges = []

            parsed: dict = {}
            nalu: dict = {}
            match stream["codec"]:
                case "V_MPEG4/ISO/AVC":
                    with self.buf:
                        self.buf.seek(codec_privates[stream["id"]]["data-offset"])
                        self.buf.pasunit(codec_privates[stream["id"]]["length"])

                        state: dict = {}

                        parsed["configuration-version"] = self.buf.ru8()
                        parsed["avc-profile-indication"] = self.buf.ru8()
                        parsed["profile-compatibility"] = self.buf.ru8()
                        parsed["avc-level-indication"] = self.buf.ru8()
                        parsed["reserved1"] = self.buf.rb(6)
                        parsed["length-size-minus-one"] = self.buf.rb(2)
                        parsed["reserved2"] = self.buf.rb(3)
                        parsed["sequence-parameter-set-count"] = self.buf.rb(5)

                        parsed["sequence-parameter-sets"] = []
                        for i in range(0, parsed["sequence-parameter-set-count"]):
                            self.buf.pasunit(self.buf.ru16())
                            parsed["sequence-parameter-sets"].append(FFMpreg.read_h264_nalu(self.buf, state=state))
                            self.buf.sapunit()

                        parsed["picture-parameter-set-count"] = self.buf.ru8()
                        parsed["picture-parameter-sets"] = []
                        for i in range(0, parsed["picture-parameter-set-count"]):
                            self.buf.pasunit(self.buf.ru16())
                            parsed["picture-parameter-sets"].append(FFMpreg.read_h264_nalu(self.buf, state=state))
                            self.buf.sapunit()

                        if (
                            parsed["avc-profile-indication"] in (100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135)
                            and self.buf.hasunit()
                        ):
                            parsed["reserved3"] = self.buf.rb(6)
                            parsed["chroma-format-idc"] = self.buf.rb(2)
                            parsed["reserved4"] = self.buf.rb(5)
                            parsed["bit-depth-luma-minus-eight"] = self.buf.rb(3)
                            parsed["reserved5"] = self.buf.rb(5)
                            parsed["bit-depth-chroma-minus-eight"] = self.buf.rb(3)
                            parsed["sequence-parameter-set-ext-count"] = self.buf.rb(5)

                            parsed["sequence-parameter-ext-sets"] = []
                            for i in range(0, parsed["sequence-parameter-set-ext-count"]):
                                self.buf.pasunit(self.buf.ru16())
                                parsed["sequence-parameter-ext-sets"].append(FFMpreg.read_h264_nalu(self.buf, state=state))
                                self.buf.sapunit()

                        codec_privates[stream["id"]]["parsed"] = parsed
                        self.buf.sapunit()

                    nal_length_size = parsed["length-size-minus-one"] + 1
                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = []
                        while self.buf.hasunit():
                            nalu = {}
                            nalu["length"] = int.from_bytes(self.buf.read(nal_length_size), "big")

                            self.buf.pasunit(nalu["length"])

                            nalu["payload"] = FFMpreg.read_h264_nalu(self.buf, slim=True, state=state)

                            self.buf.sapunit()

                            stream["samples"][index].append(nalu)

                        self.buf.sapunit()
                case "V_MPEGH/ISO/HEVC":
                    with self.buf:
                        self.buf.seek(codec_privates[stream["id"]]["data-offset"])
                        self.buf.pasunit(codec_privates[stream["id"]]["length"])

                        parsed["configuration-version"] = self.buf.ru8()

                        parsed["general-profile-space"] = self.buf.rb(2)
                        parsed["general-tier-flag"] = self.buf.rb(1)
                        parsed["general-profile-idc"] = self.buf.rb(5)

                        parsed["profile-compatibility-flags"] = self.buf.ru32()
                        parsed["constraint-indicator-flags"] = self.buf.ru48()
                        parsed["level-idc"] = self.buf.ru8()
                        parsed["min-spatial-segmentation-idc"] = self.buf.ru16()
                        parsed["parallelism-type"] = self.buf.ru8()
                        parsed["chroma-format"] = self.buf.ru8()
                        parsed["reserved1"] = self.buf.rb(5)
                        parsed["bit-depth-luma-minus-eight"] = self.buf.rb(3)
                        parsed["reserved2"] = self.buf.rb(5)
                        parsed["bit-depth-chroma-minus-eight"] = self.buf.rb(3)
                        parsed["avg-frame-rate"] = self.buf.rfp16()

                        parsed["constant-frame-rate"] = self.buf.rb(2)
                        parsed["num-temporal-layers"] = self.buf.rb(3)
                        parsed["temporal-id-nested"] = self.buf.rb(1)
                        parsed["length-size-minus-one"] = self.buf.rb(2)

                        parsed["array-count"] = self.buf.ru8()

                        parsed["arrays"] = []
                        for i in range(0, parsed["array-count"]):
                            array = {}
                            array["array-completeness"] = self.buf.rb(1)
                            array["reserved"] = self.buf.rb(1)
                            array["nal-unit-type"] = utils.unraw(
                                self.buf.rb(6),
                                1,
                                FFMpreg.H265_NAL_UNIT_TYPES,
                                True,
                            )
                            array["nalu-count"] = self.buf.ru16()
                            array["nalus"] = []
                            for j in range(0, array["nalu-count"]):
                                entry: dict = {}
                                entry["nalu-length"] = self.buf.ru16()

                                self.buf.pasunit(entry["nalu-length"])

                                entry["nalu"] = FFMpreg.read_h265_nalu(self.buf)

                                self.buf.sapunit()

                                array["nalus"].append(entry)

                            parsed["arrays"].append(array)

                        codec_privates[stream["id"]]["parsed"] = parsed
                        self.buf.sapunit()

                    nal_length_size = parsed["length-size-minus-one"] + 1
                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = []
                        while self.buf.hasunit():
                            nalu = {}
                            nalu["length"] = int.from_bytes(self.buf.read(nal_length_size), "big")

                            self.buf.pasunit(nalu["length"])

                            nalu["payload"] = FFMpreg.read_h265_nalu(self.buf)

                            self.buf.sapunit()

                            stream["samples"][index].append(nalu)

                        self.buf.sapunit()
                case "A_FLAC":
                    with self.buf:
                        self.buf.seek(codec_privates[stream["id"]]["data-offset"])
                        self.buf.pasunit(codec_privates[stream["id"]]["length"])

                        with self.buf.subunit():
                            codec_privates[stream["id"]]["parsed"] = chew(self.buf)

                        self.buf.sapunit()

                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = chew(self.buf, blob_mode=True)

                        self.buf.sapunit()
                case "V_AV1":
                    with self.buf:
                        self.buf.seek(codec_privates[stream["id"]]["data-offset"])
                        self.buf.pasunit(codec_privates[stream["id"]]["length"])

                        temp = self.buf.ru8()
                        parsed["version"] = temp & 0x7f
                        temp = self.buf.ru8()
                        parsed["seq-profile"] = temp >> 5
                        parsed["seq-level-idx-0"] = temp & 0x1f
                        temp = self.buf.ru8()
                        parsed["seq-tier-0"] = bool(temp & 0x80)
                        parsed["high-bitdepth"] = bool(temp & 0x40)
                        parsed["twelve-bit"] = bool(temp & 0x20)
                        parsed["monochrome"] = bool(temp & 0x10)
                        parsed["chroma-subsampling-x"] = bool(temp & 0x08)
                        parsed["chroma-subsampling-y"] = bool(temp & 0x04)
                        parsed["chroma-sample-position"] = temp & 0x03
                        temp = self.buf.ru8()
                        parsed["reserved"] = temp >> 5
                        parsed["initial-presentation-delay-present"] = bool(temp & 0x10)
                        parsed["initial-presentation-delay-minus-one"] = temp & 0x0f

                        parsed["obus"] = []
                        while self.buf.hasunit():
                            parsed["obus"].append(FFMpreg.read_av1_obu(self.buf))

                        codec_privates[stream["id"]]["parsed"] = parsed
                        self.buf.sapunit()

                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = []
                        while self.buf.hasunit():
                            stream["samples"][index].append(FFMpreg.read_av1_obu(self.buf))

                        self.buf.sapunit()
                case "V_AV2":
                    with self.buf:
                        self.buf.seek(codec_privates[stream["id"]]["data-offset"])
                        self.buf.pasunit(codec_privates[stream["id"]]["length"])

                        parsed["marker"] = self.buf.rb(1)
                        parsed["version"] = self.buf.rb(7)
                        parsed["seq-profile-idc"] = self.buf.rb(5)
                        parsed["seq-level-idx-0"] = self.buf.rb(5)
                        parsed["seq-tier-0"] = self.buf.rb(1)
                        parsed["bitdepth-idx"] = self.buf.rb(2)
                        parsed["monochrome"] = self.buf.rb(1)
                        parsed["chroma-subsampling-x"] = self.buf.rb(1)
                        parsed["chroma-subsampling-y"] = self.buf.rb(1)
                        parsed["chroma-sample-position"] = self.buf.rb(3)
                        parsed["initial-presentation-delay-present"] = self.buf.rb(1)

                        if parsed["initial-presentation-delay-present"]:
                            parsed["initial-presentation-delay-minus-one"] = self.buf.rb(4)
                        else:
                            parsed["reserved"] = self.buf.rb(4)

                        parsed["obus"] = []
                        while self.buf.hasunit():
                            parsed["obus"].append(FFMpreg.read_av2_obu(self.buf))

                        codec_privates[stream["id"]]["parsed"] = parsed
                        self.buf.sapunit()

                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = []
                        while self.buf.hasunit():
                            stream["samples"][index].append(FFMpreg.read_av2_obu(self.buf))

                        self.buf.sapunit()
                case "V_DIRAC":
                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        with self.buf.subunit():
                            stream["samples"][index] = chew(self.buf)

                        self.buf.sapunit()
                case "A_OPUS":
                    with self.buf:
                        self.buf.seek(codec_privates[stream["id"]]["data-offset"])
                        self.buf.pasunit(codec_privates[stream["id"]]["length"])

                        self.buf.skip(8)
                        parsed["version"] = self.buf.ru8()
                        channel_count = self.buf.ru8()
                        parsed["channel-count"] = channel_count
                        parsed["pre-skip"] = self.buf.ru16l()
                        parsed["input-sample-rate"] = self.buf.ru32l()
                        parsed["output-gain"] = self.buf.ri16() / 256
                        mapping = self.buf.ru8()
                        parsed["channel-mapping"] = mapping

                        if mapping > 0:
                            parsed["stream-count"] = self.buf.ru8()
                            parsed["coupled-count"] = self.buf.ru8()
                            parsed["channel-mapping-table"] = [self.buf.ru8() for i in range(0, channel_count)]

                        codec_privates[stream["id"]]["parsed"] = parsed
                        self.buf.sapunit()

                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        with self.buf.subunit():
                            stream["samples"][index] = chew(self.buf, blob_mode=True)

                        self.buf.sapunit()
                case "V_PRORES":
                    with self.buf:
                        self.buf.seek(codec_privates[stream["id"]]["data-offset"])
                        self.buf.pasunit(codec_privates[stream["id"]]["length"])

                        parsed["fourcc"] = self.buf.rs(4)

                        codec_privates[stream["id"]]["parsed"] = parsed
                        self.buf.sapunit()

                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = FFMpreg.read_prores_packet(self.buf)

                        self.buf.sapunit()
                case "V_MPEGI/ISO/VVC":
                    with self.buf:
                        self.buf.seek(codec_privates[stream["id"]]["data-offset"])
                        self.buf.pasunit(codec_privates[stream["id"]]["length"])

                        parsed["reserved1"] = self.buf.rb(5)
                        parsed["length-size-minus-one"] = self.buf.rb(2)
                        parsed["ptl-present"] = self.buf.rb(1)

                        if parsed["ptl-present"]:
                            parsed["ols-idx"] = self.buf.rb(9)
                            parsed["sublayers-count"] = self.buf.rb(3)
                            parsed["constant-frame-rate"] = self.buf.rb(2)
                            parsed["chroma-format-idc"] = self.buf.rb(2)
                            parsed["bit-depth-minus-eight"] = self.buf.rb(3)
                            parsed["reserved2"] = self.buf.rb(5)
                            parsed["general-profile-idc"] = self.buf.rb(7)
                            parsed["general-tier-flag"] = self.buf.rb(1)
                            parsed["general-level-idc"] = self.buf.rb(8)
                            parsed["ptl-frame-only-constraint-flag"] = self.buf.rb(1)
                            parsed["ptl-multi-layer-enabled-flag"] = self.buf.rb(1)
                            parsed["general-constraint-info-bytes"] = self.buf.rb(6)
                            parsed["general-constraint-info"] = self.buf.rh(parsed["general-constraint-info-bytes"])

                            if parsed["sublayers-count"] > 1:
                                temp = self.buf.rb(parsed["sublayers-count"] - 1)
                                self.buf.align()
                                parsed["ptl-sublayer-level-present-flag"] = temp
                                parsed["sublayer-level-idc"] = self.buf.rh(temp.bit_count())

                            parsed["ptl-sub-profile-count"] = self.buf.ru8()
                            parsed["ptl-sub-profiles"] = self.buf.rh(parsed["ptl-sub-profile-count"] * 4)

                        parsed["max-picture-width"] = self.buf.ru16()
                        parsed["max-picture-height"] = self.buf.ru16()
                        parsed["avg-frame-rate"] = self.buf.ru16() / 256

                        parsed["array-count"] = self.buf.ru8()
                        parsed["arrays"] = []
                        for i in range(0, parsed["array-count"]):
                            array = {}
                            array["completeness"] = self.buf.rb(1)
                            array["reserved"] = self.buf.rb(2)
                            array["type"] = utils.unraw(self.buf.rb(5), 1, FFMpreg.H265_NAL_UNIT_TYPES, True)

                            array["nalu-count"] = self.buf.ru16()
                            array["nalus"] = []
                            for i in range(0, array["nalu-count"]):
                                self.buf.pasunit(self.buf.ru16())

                                array["nalus"].append(FFMpreg.read_h266_nalu(self.buf))

                                self.buf.sapunit()

                            parsed["arrays"].append(array)

                        codec_privates[stream["id"]]["parsed"] = parsed
                        self.buf.sapunit()

                    nal_length_size = parsed["length-size-minus-one"] + 1
                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = []
                        while self.buf.hasunit():
                            nalu = {}
                            nalu["length"] = int.from_bytes(self.buf.read(nal_length_size), "big")

                            self.buf.pasunit(nalu["length"])

                            nalu["payload"] = FFMpreg.read_h266_nalu(self.buf)

                            self.buf.sapunit()

                            stream["samples"][index].append(nalu)

                        self.buf.sapunit()
                case "A_VORBIS" | "V_THEORA":
                    with self.buf:
                        self.buf.seek(codec_privates[stream["id"]]["data-offset"])
                        self.buf.pasunit(codec_privates[stream["id"]]["length"])

                        parsed["header-count"] = self.buf.ru8() + 1

                        parsed["headers"] = []
                        for i in range(0, parsed["header-count"] - 1):
                            header = {}

                            length = self.buf.rxu()

                            header["length"] = length

                            parsed["headers"].append(header)

                        parsed["headers"].append({
                            "length": self.buf.unit_or(0) - sum([x["length"] for x in parsed["headers"]])
                        })

                        for header in parsed["headers"]:
                            self.buf.pasunit(header["length"])

                            typ = self.buf.ru8()
                            header["type"] = utils.unraw(
                                typ,
                                1,
                                {0x01: "Id", 0x03: "Comment", 0x05: "Setup", 0x80: "Id", 0x81: "Comment", 0x82: "Setup"},
                                True,
                            )
                            self.buf.skip(6)

                            match typ:
                                case 0x01:
                                    header["version"] = self.buf.ru32l()
                                    header["channel-count"] = self.buf.ru8()
                                    header["sample-rate"] = self.buf.ru32l()
                                    header["bitrate-maximum"] = self.buf.ru32l()
                                    header["bitrate-nominal"] = self.buf.ru32l()
                                    header["bitrate-minimum"] = self.buf.ru32l()
                                    temp = self.buf.ru8()
                                    header["blocksize-small"] = 2 ** (temp & 0x03)
                                    header["blocksize-large"] = 2 ** (temp >> 4)
                                    header["framing-flag"] = self.buf.ru8()
                                case 0x03 | 0x81:
                                    header["vendor-string"] = self.buf.rs(self.buf.ru32l())

                                    header["user-strings"] = []
                                    for i in range(0, self.buf.ru32l()):
                                        header["user-strings"].append(self.buf.rs(self.buf.ru32l()))

                                    if self.buf.hasunit():
                                        header["framing-flag"] = self.buf.ru8()
                                case 0x80:
                                    header["version"] = f"{self.buf.ru8()}.{self.buf.ru8()}.{self.buf.ru8()}"
                                    header["frame-width"] = self.buf.ru16()
                                    header["frame-height"] = self.buf.ru16()
                                    header["pic-width"] = self.buf.ru24()
                                    header["pic-height"] = self.buf.ru24()
                                    header["pic-x"] = self.buf.ru8()
                                    header["pic-y"] = self.buf.ru8()
                                    header["framerate"] = self.buf.ru32() / self.buf.ru32()

                                    a = self.buf.ru24l()
                                    b = self.buf.ru24l()
                                    header["aspect"] = {
                                        "a": a,
                                        "b": b,
                                        "rational-approximation": a / b if b != 0 else None,
                                    }

                                    header["colorspace"] = self.buf.ru8()
                                    header["pixel-fmt-flags"] = self.buf.ru8()
                                    header["target-bitrate"] = self.buf.ru24l()
                                    header["quality"] = self.buf.ru8()
                                    if self.buf.hasunit():
                                        header["keyframe-granule-shift"] = self.buf.ru8()
                                        header["pixel-fmt-flags2"] = self.buf.ru8()
                                case 0x05 | 0x82:
                                    pass
                                case _:
                                    header["unknown"] = True

                            self.buf.sapunit()

                        codec_privates[stream["id"]]["parsed"] = parsed
                        self.buf.sapunit()

                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        with self.buf.subunit():
                            stream["samples"][index] = chew(self.buf, blob_mode=True)

                        self.buf.sapunit()
                case "S_DVBSUB":
                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = []
                        while self.buf.hasunit():
                            stream["samples"][index].append(FFMpreg.read_dvbsub_packet(self.buf))

                        self.buf.sapunit()
                case "A_AC3":
                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = []
                        while self.buf.hasunit():
                            stream["samples"][index].append(FFMpreg.read_ac3_frame(self.buf))

                        self.buf.sapunit()
                case "A_MPEG/L2":
                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = []
                        while self.buf.hasunit():
                            stream["samples"][index].append(FFMpreg.read_mp2_frame(self.buf))

                        self.buf.sapunit()
                case "V_MPEG2":
                    if stream["id"] in codec_privates:
                        with self.buf:
                            self.buf.seek(codec_privates[stream["id"]]["data-offset"])
                            self.buf.pasunit(codec_privates[stream["id"]]["length"])

                            parsed["packets"] = []
                            for offset, length in FFMpreg.find_start_codes(self.buf):
                                self.buf.seek(offset)
                                self.buf.pasunit(length)

                                parsed["packets"].append(FFMpreg.read_mpeg2_packet(self.buf))

                                self.buf.sapunit()

                            codec_privates[stream["id"]]["parsed"] = parsed
                            self.buf.sapunit()

                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = []
                        for offset, length in FFMpreg.find_start_codes(self.buf):
                            self.buf.seek(offset)
                            self.buf.pasunit(length)

                            stream["samples"][index].append(FFMpreg.read_mpeg2_packet(self.buf))

                            self.buf.sapunit()
                case "A_MPEG/L3":
                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = []
                        while self.buf.hasunit():
                            stream["samples"][index].append(FFMpreg.read_mp3_frame(self.buf))

                        self.buf.sapunit()
                case "S_HDMV/PGS":
                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = []
                        while self.buf.hasunit():
                            stream["samples"][index].append(FFMpreg.read_pgs_packet(self.buf))

                        self.buf.sapunit()
                case "A_DTS":
                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = []
                        while self.buf.hasunit():
                            stream["samples"][index].append(FFMpreg.read_dts_frame(self.buf))

                        self.buf.sapunit()
                case "V_VP9":
                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = FFMpreg.read_vp9_packet(self.buf)

                        self.buf.sapunit()
                case "V_VP8":
                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = FFMpreg.read_vp8_packet(self.buf)

                        self.buf.sapunit()
                case "D_WEBVTT/SUBTITLES":
                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = FFMpreg.read_wvtt_packet(self.buf)

                        self.buf.sapunit()
                case "V_MPEG4/ISO/ASP":
                    with self.buf:
                        self.buf.seek(codec_privates[stream["id"]]["data-offset"])
                        self.buf.pasunit(codec_privates[stream["id"]]["length"])

                        parsed["packets"] = []
                        for offset, length in FFMpreg.find_start_codes(self.buf):
                            self.buf.seek(offset)
                            self.buf.pasunit(length)

                            parsed["packets"].append(FFMpreg.read_mpeg4p2_packet(self.buf))

                            self.buf.sapunit()

                        codec_privates[stream["id"]]["parsed"] = parsed
                        self.buf.sapunit()

                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = []
                        for offset, length in FFMpreg.find_start_codes(self.buf):
                            self.buf.seek(offset)
                            self.buf.pasunit(length)

                            stream["samples"][index].append(FFMpreg.read_mpeg4p2_packet(self.buf))

                            self.buf.sapunit()
                # BOOK New MKV handler
                case _:
                    if stream["id"] in codec_privates:
                        with self.buf:
                            self.buf.seek(codec_privates[stream["id"]]["data-offset"])
                            self.buf.pasunit(codec_privates[stream["id"]]["length"])

                            with self.buf.subunit():
                                stream["codec-private"] = chew(self.buf, blob_mode=True)

                            self.buf.sapunit()

                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        with self.buf.subunit():
                            stream["samples"][index] = chew(self.buf, blob_mode=True)

                        self.buf.sapunit()

                    stream["unknown"] = True

        return streams


@module.register
class OggModule(module.RuminantModule):
    desc = "Ogg files like OGG or OGV files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"OggS"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "ogg"

        meta["packets"] = []

        slacks = {}
        streams = []
        while self.buf.peek(4) == b"OggS":
            self.buf.skip(4)
            assert self.buf.ru8() == 0, "broken Ogg page"

            flags = self.buf.ru8()
            self.buf.skip(8)
            stream_id = self.buf.ru32l()
            self.buf.skip(8)

            if stream_id not in streams:
                streams.append(stream_id)

            if flags & 0x04 and stream_id in streams:
                streams.remove(stream_id)

            segment_count = self.buf.ru8()

            for length in [self.buf.ru8() for i in range(0, segment_count)]:
                if stream_id not in slacks:
                    slacks[stream_id] = b""

                slacks[stream_id] += self.buf.read(length)

                if length != 255:
                    self.process_packet(Buf(slacks[stream_id]), stream_id, meta)
                    slacks[stream_id] = b""

        return meta

    def process_packet(self, buf, stream_id, meta):
        packet = {}
        packet["stream-id"] = stream_id
        packet["codec"] = None
        packet["type"] = None
        packet["data"] = {}

        if buf.peek(7) == b"\x01vorbis":
            buf.skip(7)
            packet["codec"] = "vorbis"
            packet["type"] = "id"

            packet["data"]["version"] = buf.ru32l()
            packet["data"]["channel-count"] = buf.ru8()
            packet["data"]["sample-rate"] = buf.ru32l()
            packet["data"]["bitrate-maximum"] = buf.ru32l()
            packet["data"]["bitrate-nominal"] = buf.ru32l()
            packet["data"]["bitrate-minimum"] = buf.ru32l()
            temp = buf.ru8()
            packet["data"]["blocksize-small"] = 2 ** (temp & 0x03)
            packet["data"]["blocksize-large"] = 2 ** (temp >> 4)
            packet["data"]["framing-flag"] = buf.ru8()
        elif buf.peek(7) == b"\x03vorbis":
            buf.skip(7)
            packet["codec"] = "vorbis"
            packet["type"] = "comment"

            packet["data"]["vendor-string"] = buf.rs(buf.ru32l())

            packet["data"]["user-strings"] = []
            for i in range(0, buf.ru32l()):
                packet["data"]["user-strings"].append(buf.rs(buf.ru32l()))

            packet["data"]["framing-flag"] = buf.ru8()
        elif buf.peek(7) == b"\x05vorbis":
            buf.skip(7)
            packet["codec"] = "vorbis"
            packet["type"] = "setup"
        elif buf.peek(8) == b"OpusHead":
            buf.skip(8)
            packet["codec"] = "opus"
            packet["type"] = "head"

            packet["data"]["version"] = buf.ru8()
            channel_count = buf.ru8()
            packet["data"]["channel-count"] = channel_count
            packet["data"]["pre-skip"] = buf.ru16l()
            packet["data"]["input-sample-rate"] = buf.ru32l()
            packet["data"]["output-gain"] = buf.ri16() / 256
            mapping = buf.ru8()
            packet["data"]["channel-mapping"] = mapping

            if mapping > 0:
                packet["data"]["stream-count"] = buf.ru8()
                packet["data"]["coupled-count"] = buf.ru8()
                packet["data"]["channel-mapping-table"] = [buf.ru8() for i in range(0, channel_count)]
        elif buf.peek(8) == b"OpusTags":
            buf.skip(8)
            packet["codec"] = "opus"
            packet["type"] = "tags"

            packet["data"]["vendor-string"] = buf.rs(buf.ru32l())

            packet["data"]["user-strings"] = []
            for i in range(0, buf.ru32l()):
                packet["data"]["user-strings"].append(buf.rs(buf.ru32l()))
        elif buf.peek(7) == b"\x80theora":
            buf.skip(7)
            packet["codec"] = "theora"
            packet["type"] = "id"

            packet["data"]["version"] = f"{buf.ru8()}.{buf.ru8()}.{buf.ru8()}"
            packet["data"]["frame-width"] = buf.ru16()
            packet["data"]["frame-height"] = buf.ru16()
            packet["data"]["pic-width"] = buf.ru24()
            packet["data"]["pic-height"] = buf.ru24()
            packet["data"]["pic-x"] = buf.ru8()
            packet["data"]["pic-y"] = buf.ru8()
            packet["data"]["framerate"] = buf.ru32() / buf.ru32()

            a = buf.ru24l()
            b = buf.ru24l()
            packet["data"]["aspect"] = {
                "a": a,
                "b": b,
                "rational-approximation": a / b if b != 0 else None,
            }

            packet["data"]["colorspace"] = buf.ru8()
            packet["data"]["pixel-fmt-flags"] = buf.ru8()
            packet["data"]["target-bitrate"] = buf.ru24l()
            packet["data"]["quality"] = buf.ru8()
            if buf.available() > 0:
                packet["data"]["keyframe-granule-shift"] = buf.ru8()
                packet["data"]["pixel-fmt-flags2"] = buf.ru8()
        elif buf.peek(7) == b"\x81theora":
            buf.skip(7)
            packet["codec"] = "theora"
            packet["type"] = "comment"

            packet["data"]["vendor-string"] = buf.rs(buf.ru32l())

            packet["data"]["user-strings"] = []
            for i in range(0, buf.ru32l()):
                packet["data"]["user-strings"].append(buf.rs(buf.ru32l()))
        elif buf.peek(7) == b"\x82theora":
            buf.skip(7)
            packet["codec"] = "theora"
            packet["type"] = "setup"
        else:
            return

        meta["packets"].append(packet)


@module.register
class MpegTsModule(module.RuminantModule):
    desc = "MPEG transport stream files like the ones served on the web by M3U8 playlists."
    priority = 2

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        if buf.available() > 196 and buf.peek(5)[4] == 0x47:
            return True

        if buf.available() < 188:
            return False
        if buf.available() == 188:
            return buf.peek(1) == b"\x47"
        elif buf.available() == 204:
            return buf.peek(1) == b"\x47" and buf.peek(189)[-1] != b"\x47"
        else:
            return buf.peek(1) == b"\x47" and (buf.peek(189)[-1] == 0x47 or buf.peek(205)[-1] == 0x47)

    def decode_ts(self, b: bytes) -> int:
        return (
            ((b[0] & 0x0e) << 29) | ((b[1] & 0xff) << 22) | ((b[2] & 0xfe) << 14) | ((b[3] & 0xff) << 7) | ((b[4] & 0xfe) >> 1)
        )

    def read_descriptors(self, buf):
        descs = []

        while buf.unit > 0:
            desc = {}
            desc["tag"] = buf.ru8()
            desc["type"] = "unknown"
            desc["length"] = buf.ru8()
            desc["data"] = {}

            buf.pushunit()
            buf.setunit(desc["length"])

            match desc["tag"]:
                case 0x48:
                    desc["type"] = "Service Descriptor"
                    desc["data"]["service-type"] = utils.unraw(buf.ru8(), 1, {1: "Digital TV", 2: "Radio"}, True)
                    desc["data"]["provider"] = buf.rs(buf.ru8())
                    desc["data"]["service"] = buf.rs(buf.ru8())
                case 0x0a:
                    desc["type"] = "Language"
                    desc["data"]["language"] = buf.rs(3)
                    desc["data"]["audio-type"] = utils.unraw(
                        buf.ru8(),
                        1,
                        {
                            0: "Undefined",
                            1: "Main audio",
                            2: "Commentary",
                            3: "Karaoke",
                        },
                        True,
                    )
                case 0x0e:
                    desc["type"] = "Maximum Bitrate Descriptor"
                    desc["reserved"] = buf.rb(2)
                    desc["bytes-per-second"] = buf.rb(22) * 50
                case 0x25 | 0x26:
                    if buf.peek(2) == b"\xff\xff":
                        desc["type"] = "ID3 Descriptor"
                    else:
                        desc["payload"] = buf.rh(buf.unit)
                        desc["unknown"] = True
                case 0x28:
                    desc["type"] = "AVC Video Descriptor"
                    desc["profile-idc"] = utils.unraw(
                        buf.ru8(),
                        1,
                        FFMpreg.H264_PROFILES,
                        True,
                    )
                    desc["constraints"] = [buf.rb(1) for _ in range(0, 6)]
                    desc["compatible-flags"] = buf.rb(2)
                    desc["level-idc"] = buf.ru8()
                    desc["still-present"] = buf.rb(1)
                    desc["24-hour-picture-flag"] = buf.rb(1)
                    desc["frame-packing-sei-not-present-flag"] = buf.rb(1)
                    desc["reserved"] = buf.rb(5)
                case 0x6a:
                    desc["type"] = "AC-3 Descriptor"
                    desc["data"]["component-type-flag"] = buf.rb(1)
                    desc["data"]["bsid-flag"] = buf.rb(1)
                    desc["data"]["mainid-flag"] = buf.rb(1)
                    desc["data"]["asvc-flag"] = buf.rb(1)
                    desc["data"]["reserved"] = buf.rb(4)

                    if desc["data"]["component-type-flag"]:
                        desc["data"]["component-type"] = {"audio-service-mode": buf.rb(5), "channel-configuration": buf.rb(3)}

                    if desc["data"]["bsid-flag"]:
                        desc["data"]["bsid"] = buf.ru8()

                    if desc["data"]["mainid-flag"]:
                        desc["data"]["mainid"] = buf.ru8()

                    if desc["data"]["asvc-flag"]:
                        desc["data"]["asvc"] = buf.ru8()

                    if buf.unit > 0:
                        desc["data"]["rest"] = buf.rh(buf.unit)
                case 0x59:
                    desc["type"] = "Subtiltling Descriptor"
                    desc["data"]["language"] = buf.rs(3)
                    desc["data"]["subtitling-type"] = {
                        "type": utils.unraw(
                            buf.rb(4),
                            1,
                            {0x00: "Teletext", 0x01: "Normal DVB", 0x02: "Hard of Hearing", 0x03: "Sign Language"},
                            True,
                        ),
                        "resolution": utils.unraw(
                            buf.rb(4),
                            1,
                            {0x00: "None", 0x01: "4:3", 0x02: "16:9", 0x03: "2.21:1", 0x04: "HD", 0x05: "3D"},
                            True,
                        ),
                    }
                    desc["data"]["composition-page-id"] = buf.ru16()
                    desc["data"]["ancillary-page-id"] = buf.ru16()
                case 0x05:
                    desc["type"] = "Registration Descriptor"
                    desc["data"]["type"] = buf.rs(4)

                    if buf.hasunit():
                        desc["data"]["rest"] = buf.rh(buf.unit)
                case 0x7f:
                    desc["type"] = "Extension Descriptor"

                    typ = buf.ru8()
                    match typ:
                        case _:
                            desc["data"]["type"] = f"Unknown (0x{hex(typ)[2:].zfill(2)})"
                            desc["data"]["payload"] = buf.rh(buf.unit)
                            desc["unknown"] = True
                case 0x88:
                    desc["type"] = "Copy Control Descriptor"
                    desc["data"]["reserved0"] = buf.ru16()
                    desc["data"]["reserved1"] = buf.rb(6)
                    desc["data"]["cgms"] = utils.unraw(
                        buf.rb(2), 1, {0b00: "Copy Free", 0b01: "Copy No More", 0b10: "Copy Once", 0b11: "Copy Never"}, True
                    )
                    desc["data"]["reserved2"] = buf.rb(6)
                    desc["data"]["aps"] = utils.unraw(
                        buf.rb(2), 1, {0b00: "Off", 0b01: "Type 1", 0b10: "Type 2", 0b11: "Type 3"}, True
                    )

                # BOOK New MPEG-TS descriptor
                case _:
                    desc["payload"] = buf.rh(buf.unit)
                    desc["unknown"] = True

            buf.skipunit()
            buf.popunit()

            descs.append(desc)

        return descs

    def process(self, pid, buf):
        chunk = {}
        chunk["pid"] = pid
        chunk["length"] = buf.available()
        chunk["type"] = "unknown"
        chunk["data"] = {}

        if pid in (0x0000, 0x0011) or pid in self.programs:
            chunk["type"] = {0x0011: "sdt", 0x0000: "pat"}.get(pid, "pmt")

            del chunk["data"]
            chunk["psi"] = {}
            chunk["data"] = {}
            chunk["psi"]["table-id"] = buf.ru8()
            temp = buf.ru16()
            chunk["psi"]["fixed"] = temp >> 12

            chunk["psi"]["section-length"] = temp & 0x0fff
            buf.pushunit()
            buf.setunit(chunk["psi"]["section-length"] - 4)

            chunk["psi"]["transport-stream-id"] = buf.ru16()
            temp = buf.ru8()
            chunk["psi"]["reserved1"] = temp >> 6
            chunk["psi"]["version"] = (temp >> 1) & 0x1f
            chunk["psi"]["cni"] = bool(temp & 0x01)
            chunk["psi"]["section-number"] = buf.ru8()
            chunk["psi"]["last-section-number"] = buf.ru8()
            chunk["psi"]["crc-32"] = None

            match pid:
                case 0x0011:
                    chunk["data"]["original-network-id"] = buf.ru16()
                    chunk["data"]["reserved2"] = buf.ru8()

                    chunk["data"]["programs"] = []
                    while buf.unit > 0:
                        program = {}
                        program["service-id"] = buf.ru16()
                        eit = buf.ru8()
                        program["eit"] = {
                            "reserved": eit >> 2,
                            "schedule": bool(eit & 0x02),
                            "present-or-following": bool(eit & 0x01),
                        }
                        temp = buf.ru16()
                        program["running-status"] = utils.unraw(
                            (temp >> 13) & 0x07, 1, {0: "Undefined", 1: "Not running", 4: "Running"}, True
                        )
                        program["scrambled"] = bool(temp & 0x1000)
                        program["descriptor-length"] = temp & 0x0fff

                        buf.pushunit()
                        buf.setunit(temp & 0x0fff)

                        program["descriptors"] = self.read_descriptors(buf)

                        buf.skipunit()
                        buf.popunit()

                        chunk["data"]["programs"].append(program)
                case 0x0000:
                    chunk["data"]["programs"] = []
                    while buf.unit > 0:
                        program = {}
                        program["program-number"] = buf.ru16()
                        program["pid"] = buf.ru16() & 0x1fff

                        self.programs[program["pid"]] = program["program-number"]

                        chunk["data"]["programs"].append(program)
                case _:
                    chunk["data"]["program-id"] = self.programs[pid]
                    temp = buf.ru16()
                    chunk["data"]["reserved"] = temp >> 13
                    chunk["data"]["pcr-id"] = temp & 0x1fff
                    chunk["data"]["program-length"] = buf.ru16() & 0x0fff

                    buf.pushunit()
                    buf.setunit(chunk["data"]["program-length"])

                    chunk["data"]["programs"] = self.read_descriptors(buf)

                    buf.skipunit()
                    buf.popunit()

                    chunk["data"]["elementary-streams"] = []
                    while buf.unit > 0:
                        es = {}
                        typ = buf.ru8()
                        es["type"] = utils.unraw(
                            typ,
                            1,
                            {
                                2: "MPEG-2 video",
                                3: "MPEG-1 audio",
                                4: "MPEG-2 audio",
                                6: "Private data",
                                15: "AAC audio",
                                16: "MPEG-4 Part 2 video",
                                21: "ID3 metadata",
                                27: "H.264 video",
                                36: "H.265 video",
                                51: "H.266 video",
                                129: "AC-3 audio",
                                130: "DTS audio",
                                144: "Presentation Graphics stream",
                                209: "Dirac video",
                            },
                            True,
                        )
                        es["pid"] = buf.ru16() & 0x1fff
                        self.es[es["pid"]] = (typ, es)
                        es["descriptor-length"] = buf.ru16() & 0x0fff

                        buf.pushunit()
                        buf.setunit(es["descriptor-length"])

                        es["descriptors"] = self.read_descriptors(buf)

                        buf.skipunit()
                        buf.popunit()

                        chunk["data"]["elementary-streams"].append(es)

            buf.skipunit()
            buf.popunit()

            chunk["psi"]["crc-32"] = buf.rh(4)
        else:
            chunk["unknown"] = True

        return chunk

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "mpeg-ts"
        meta["chunks"] = []

        self.programs: dict = {}
        self.es: dict = {}
        slack: dict = {}
        starts: dict = {}

        peek_width = 5 if self.buf.peek(5)[4] == 0x47 else 1

        if peek_width == 5:
            meta["type"] = "m2ts"

        index = 0
        while self.buf.available() and self.buf.peek(peek_width)[-1] == 0x47:
            self.buf.skip(peek_width)
            index += 1

            temp = self.buf.ru16()
            pusi = bool(temp & 0x4000)
            pid = temp & 0x1fff

            left = 184
            if self.buf.ru8() & 0x20:
                to_skip = self.buf.ru8()
                self.buf.skip(to_skip)
                left -= to_skip + 1

            if pid not in slack:
                slack[pid] = b""
                starts[pid] = index

            if pusi:
                if self.buf.peek(3) == b"\x00\x00\x01":
                    offset = 0
                else:
                    offset = self.buf.ru8() + 1
                    self.buf.skip(offset - 1)

                if len(slack[pid]):
                    chunk = self.process(pid, Buf(slack[pid]))
                    chunk["index"] = starts.get(pid, 0)
                    chunk["blob"] = slack[pid]
                    meta["chunks"].append(chunk)

                slack[pid] = self.buf.read(left - offset)
                starts[pid] = index
            else:
                slack[pid] += self.buf.read(left)

            if self.buf.available() and (
                self.buf.peek(peek_width)[-1] != 0x47 and self.buf.available() > 16 and self.buf.peek(17)[-1] == b"\x47"
            ):
                self.buf.skip(16)

        for key, value in slack.items():
            chunk = self.process(key, Buf(value))
            chunk["index"] = starts[key]
            chunk["blob"] = value
            meta["chunks"].append(chunk)

        meta["chunks"].sort(key=lambda x: x["index"])
        for chunk in meta["chunks"]:
            if chunk["pid"] in self.es:
                del chunk["unknown"]

                match self.es[chunk["pid"]][0]:
                    case _:
                        chunk["type"] = "es"

                        buf = Buf(chunk["blob"])

                        if buf.peek(3) == b"\x00\x00\x01":
                            buf.skip(3)
                            chunk["header"] = {}

                            chunk["header"]["steam-id"] = utils.unraw(
                                buf.ru8(),
                                1,
                                {
                                    0xbd: "Private stream 1",
                                    0xbe: "Padding stream",
                                    0xc0: "MPEG audio stream 0",
                                    0xc1: "MPEG audio stream 1",
                                    0xc2: "MPEG audio stream 2",
                                    0xc3: "MPEG audio stream 3",
                                    0xc4: "MPEG audio stream 4",
                                    0xc5: "MPEG audio stream 5",
                                    0xc6: "MPEG audio stream 6",
                                    0xc7: "MPEG audio stream 7",
                                    0xc8: "MPEG audio stream 8",
                                    0xc9: "MPEG audio stream 9",
                                    0xca: "MPEG audio stream 10",
                                    0xcb: "MPEG audio stream 11",
                                    0xcc: "MPEG audio stream 12",
                                    0xcd: "MPEG audio stream 13",
                                    0xce: "MPEG audio stream 14",
                                    0xcf: "MPEG audio stream 15",
                                    0xd0: "MPEG audio stream 16",
                                    0xd1: "MPEG audio stream 17",
                                    0xd2: "MPEG audio stream 18",
                                    0xd3: "MPEG audio stream 19",
                                    0xd4: "MPEG audio stream 20",
                                    0xd5: "MPEG audio stream 21",
                                    0xd6: "MPEG audio stream 22",
                                    0xd7: "MPEG audio stream 23",
                                    0xd8: "MPEG audio stream 24",
                                    0xd9: "MPEG audio stream 25",
                                    0xda: "MPEG audio stream 26",
                                    0xdb: "MPEG audio stream 27",
                                    0xdc: "MPEG audio stream 28",
                                    0xdd: "MPEG audio stream 29",
                                    0xde: "MPEG audio stream 30",
                                    0xdf: "MPEG audio stream 31",
                                    0xe0: "MPEG video stream 0",
                                    0xe1: "MPEG video stream 1",
                                    0xe2: "MPEG video stream 2",
                                    0xe3: "MPEG video stream 3",
                                    0xe4: "MPEG video stream 4",
                                    0xe5: "MPEG video stream 5",
                                    0xe6: "MPEG video stream 6",
                                    0xe7: "MPEG video stream 7",
                                    0xe8: "MPEG video stream 8",
                                    0xe9: "MPEG video stream 9",
                                    0xea: "MPEG video stream 10",
                                    0xeb: "MPEG video stream 11",
                                    0xec: "MPEG video stream 12",
                                    0xed: "MPEG video stream 13",
                                    0xee: "MPEG video stream 14",
                                    0xef: "MPEG video stream 15",
                                    0xfd: "Extended Stream ID",
                                },
                                True,
                            )
                            chunk["header"]["packet-length"] = buf.ru16()
                            chunk["header"]["flags"] = {}
                            chunk["header"]["flags"]["fixed"] = buf.rb(2)
                            chunk["header"]["flags"]["scrambling-control"] = buf.rb(2)
                            chunk["header"]["flags"]["priority"] = buf.rb(1)
                            chunk["header"]["flags"]["data-alignment-indicator"] = buf.rb(1)
                            chunk["header"]["flags"]["copyright"] = buf.rb(1)
                            chunk["header"]["flags"]["original"] = buf.rb(1)
                            chunk["header"]["flags"]["pts-present"] = buf.rb(1)
                            chunk["header"]["flags"]["dts-present"] = buf.rb(1)
                            chunk["header"]["flags"]["escr-present"] = buf.rb(1)
                            chunk["header"]["flags"]["es-rate-present"] = buf.rb(1)
                            chunk["header"]["flags"]["dsm-trick-mode-present"] = buf.rb(1)
                            chunk["header"]["flags"]["additional-copy-info-present"] = buf.rb(1)
                            chunk["header"]["flags"]["crc-present"] = buf.rb(1)
                            chunk["header"]["flags"]["extension-present"] = buf.rb(1)
                            chunk["header"]["optional-length"] = buf.ru8()

                            buf.pasunit(chunk["header"]["optional-length"])

                            chunk["header"]["optional"] = {}

                            if chunk["header"]["flags"]["pts-present"]:
                                chunk["header"]["optional"]["pts"] = self.decode_ts(buf.read(5))

                            if chunk["header"]["flags"]["dts-present"]:
                                chunk["header"]["optional"]["dts"] = self.decode_ts(buf.read(5))

                            if buf.unit:
                                chunk["header"]["optional"]["rest"] = buf.rh(buf.unit)

                            buf.sapunit()

                            chunk["header"]["length"] = buf.tell()

        meta["streams"] = {}
        for pid in self.es:
            meta["streams"][pid] = {}

            ess = []
            for chunk in meta["chunks"]:
                if chunk["type"] == "es" and chunk["pid"] == pid and "header" in chunk:
                    ess.append(chunk)

            ranges: list[int] = (
                utils.expand_ranges(secrets.get_parameter("0", meta["streams"][pid], "ranges"), 0, len(ess) - 1) or []
            )

            if len(ess) == 0:
                ranges = []

            meta["streams"][pid]["samples"] = {}
            for index in ranges:
                sample: dict = {}
                buf = Buf(ess[index]["blob"][ess[index]["header"]["length"] :])

                # BOOK New MPEG-TS handler
                match self.es[pid][0]:
                    case 27:
                        sample["nalus"] = []
                        for offset, length in FFMpreg.find_start_codes(buf):
                            buf.seek(offset)
                            buf.pasunit(length)

                            sample["nalus"].append(FFMpreg.read_h264_nalu(buf))

                            buf.sapunit()
                    case 3:
                        sample["frames"] = []
                        while buf.hasunit():
                            sample["frames"].append(FFMpreg.read_mp2_frame(buf))
                    case 4:
                        sample["frames"] = []
                        while buf.hasunit():
                            sample["frames"].append(FFMpreg.read_mp3_frame(buf))
                    case 36:
                        sample["nalus"] = []
                        for offset, length in FFMpreg.find_start_codes(buf):
                            buf.seek(offset)
                            buf.pasunit(length)

                            sample["nalus"].append(FFMpreg.read_h265_nalu(buf))

                            buf.sapunit()
                    case 15:
                        sample["frames"] = []
                        while buf.hasunit():
                            sample["frames"].append(FFMpreg.read_aac_frame(buf))
                    case 21:
                        sample["tag"] = chew(Buf(ess[index]["blob"][ess[index]["header"]["length"] :]))
                    case 2:
                        sample["packets"] = []
                        for offset, length in FFMpreg.find_start_codes(buf):
                            buf.seek(offset)
                            buf.pasunit(length)

                            sample["packets"].append(FFMpreg.read_mpeg2_packet(buf))

                            buf.sapunit()
                    case 209:
                        sample["packets"] = []
                        while buf.hasunit():
                            sample["packets"].append(FFMpreg.read_dirac_packet(buf))
                    case 51:
                        sample["nalus"] = []
                        for offset, length in FFMpreg.find_start_codes(buf):
                            buf.seek(offset)
                            buf.pasunit(length)

                            sample["nalus"].append(FFMpreg.read_h266_nalu(buf))

                            buf.sapunit()
                    case 144:
                        sample["packets"] = []
                        while buf.hasunit():
                            sample["packets"].append(FFMpreg.read_pgs_packet(buf))
                    case 130:
                        sample["frames"] = []
                        while buf.hasunit():
                            sample["frames"].append(FFMpreg.read_dts_frame(buf))
                    case 16:
                        sample["packets"] = []
                        for offset, length in FFMpreg.find_start_codes(buf):
                            buf.seek(offset)
                            buf.pasunit(length)

                            sample["packets"].append(FFMpreg.read_mpeg4p2_packet(buf))

                            buf.sapunit()
                    case _:
                        mode = None
                        for desc in self.es[pid][1]["descriptors"]:
                            match desc.get("type"):
                                case "Subtiltling Descriptor":
                                    mode = "sub"
                                case "AC-3 Descriptor":
                                    mode = "ac-3"
                                case "Registration Descriptor":
                                    match desc.get("data", {}).get("type"):
                                        case "AC-3":
                                            mode = "ac-3"

                        if (
                            mode is None
                            and ess[index]["header"]["steam-id"] == "Private stream 1"
                            and buf.pu24() & 0xf0ffff in (0x10022c, 0x10032c, 0x10ff2c)
                        ):
                            mode = "teletext"

                        if mode is None and self.es[pid][0] == 0x81:
                            mode = "ac-3"

                        match mode:
                            case "sub":
                                sample["data-identifier"] = buf.ru8()
                                sample["subtitle-stream-id"] = buf.ru8()

                                sample["packets"] = []
                                while buf.hasunit(4):
                                    sample["packets"].append(FFMpreg.read_dvbsub_packet(buf))
                            case "ac-3":
                                sample["frames"] = []
                                while buf.hasunit():
                                    sample["frames"].append(FFMpreg.read_ac3_frame(buf))
                            case "teletext":
                                sample["data-identifier"] = buf.ru8()

                                sample["packets"] = []
                                while buf.hasunit():
                                    sample["packets"].append(FFMpreg.read_teletext_packet(buf))
                            case _:
                                sample["blob"] = chew(buf)
                                meta["streams"][pid]["unknown"] = True

                meta["streams"][pid]["samples"][index] = sample

        for chunk in meta["chunks"]:
            del chunk["index"]
            del chunk["blob"]

        return meta


@module.register
class AsfModule(module.RuminantModule):
    desc = "Advanced Systems Format files like WMA or WMV files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.available() > 16 and buf.pguid() == "75b22630-668e-11cf-a6d9-00aa0062ce6c"

    def read_object(self):
        obj = {}

        obj["uuid"] = self.buf.rguid()
        obj["offset"] = self.buf.tell() - 16
        obj["length"] = self.buf.ru64l()

        self.buf.pushunit()
        self.buf.setunit(obj["length"] - 24)

        obj["name"] = "Unknown"
        obj["data"] = {}
        match obj["uuid"]:
            case "75b22630-668e-11cf-a6d9-00aa0062ce6c":
                obj["name"] = "Header"
                obj["data"]["subobject-count"] = self.buf.ru32l()
                obj["data"]["reserved1"] = self.buf.ru8()
                obj["data"]["reserved2"] = self.buf.ru8()

                obj["data"]["subobjects"] = []
                for i in range(0, obj["data"]["subobject-count"]):
                    obj["data"]["subobjects"].append(self.read_object())
            case "8cabdca1-a947-11cf-8ee4-00c00c205365":
                obj["name"] = "File Properties"
                obj["data"]["file-guid"] = self.buf.rguid()
                obj["data"]["file-size"] = self.buf.ru64l()
                obj["data"]["creation-date"] = utils.filetime_to_date(self.buf.ru64l())
                obj["data"]["data-packets-count"] = self.buf.ru64l()

                temp = self.buf.ru64l()
                obj["data"]["play-duration"] = {"raw": temp, "seconds": temp / 10000000}

                temp = self.buf.ru64l()
                obj["data"]["send-duration"] = {"raw": temp, "seconds": temp / 10000000}

                temp = self.buf.ru64l()
                obj["data"]["preroll"] = {"raw": temp, "seconds": temp / 1000}

                flags = self.buf.ru32l()
                obj["data"]["flags"] = {
                    "raw": flags,
                    "live": bool(flags & (1 << 0)),
                    "huge-data-units": bool(flags & (1 << 1)),
                }

                obj["data"]["min-data-packet-size"] = self.buf.ru32l()
                obj["data"]["max-data-packet-size"] = self.buf.ru32l()
                obj["data"]["max-bitrate"] = self.buf.ru32l()
            case "5fbf03b5-a92e-11cf-8ee3-00c00c205365":
                obj["name"] = "Header Extension"
                obj["data"]["reserved1"] = self.buf.rguid()
                obj["data"]["reserved2"] = self.buf.ru16l()
                obj["data"]["subobject-size"] = self.buf.ru32l()

                self.buf.pushunit()
                self.buf.setunit(obj["data"]["subobject-size"])

                obj["data"]["subobjects"] = []
                while self.buf.unit > 0:
                    obj["data"]["subobjects"].append(self.read_object())

                self.buf.popunit()
            case "7c4346a9-efe0-4bfc-b229-393ede415c85":
                obj["name"] = "Language List"
                obj["data"]["language-count"] = self.buf.ru16l()
                obj["data"]["languages"] = [
                    self.buf.rs(self.buf.ru8(), "utf16") for i in range(0, obj["data"]["language-count"])
                ]
            case "14e6a5cb-c672-4332-8399-a96952065b5a":
                obj["name"] = "Extended Stream Properties Object"
                obj["data"]["start-time-ms"] = self.buf.ru64l()
                obj["data"]["end-time-ms"] = self.buf.ru64l()
                obj["data"]["data-bitrate"] = self.buf.ru32l()
                obj["data"]["buffer-size"] = self.buf.ru32l()
                obj["data"]["initial-buffer-fullness"] = self.buf.ru32l()
                obj["data"]["alternate-data-bitrate"] = self.buf.ru32l()
                obj["data"]["alternate-buffer-size"] = self.buf.ru32l()
                obj["data"]["alternate-initial-buffer-fullness"] = self.buf.ru32l()
                obj["data"]["maximum-object-size"] = self.buf.ru32l()

                flags = self.buf.ru32l()
                obj["data"]["flags"] = {
                    "raw": flags,
                    "reliable": bool(flags & (1 << 0)),
                    "seekable": bool(flags & (1 << 1)),
                    "no-cleanpoints": bool(flags & (1 << 2)),
                    "resend-live-cleanpoints": bool(flags & (1 << 3)),
                }

                obj["data"]["stream-number"] = self.buf.ru16l()
                obj["data"]["stream-language-id-index"] = self.buf.ru16l()
                obj["data"]["avg-time-per-frame"] = self.buf.ru64l()
                obj["data"]["stream-name-count"] = self.buf.ru16l()
                obj["data"]["payload-extension-system-count"] = self.buf.ru16l()

                obj["data"]["stream-names"] = []
                for i in range(0, obj["data"]["stream-name-count"]):
                    name = {}
                    name["language-id-index"] = self.buf.ru16l()
                    name["stream-name"] = self.buf.rs(self.buf.ru16l(), "utf16")

                    obj["data"]["stream-names"].append(name)

                obj["data"]["payload-extension-systems"] = []
                for i in range(0, obj["data"]["payload-extension-system-count"]):
                    extension = {}
                    extension["system-id"] = self.buf.rguid()
                    extension["data-size"] = self.buf.ru16l()
                    extension["system-info"] = self.buf.rh(self.buf.ru32l())

                    obj["data"]["payload-extension-systems"].append(extension)

                obj["data"]["subobjects"] = []
                while self.buf.unit > 0:
                    obj["data"]["subobjects"].append(self.read_object())
            case "d2d0a440-e307-11d2-97f0-00a0c95ea850":
                obj["name"] = "Extended Content Description Object"
                obj["data"]["content-descriptor-count"] = self.buf.ru16l()

                obj["data"]["content-descriptors"] = []
                for i in range(0, obj["data"]["content-descriptor-count"]):
                    desc = {}
                    desc["name"] = self.buf.rs(self.buf.ru16l(), "utf16")

                    typ = self.buf.ru16l()
                    desc["type"] = utils.unraw(
                        typ,
                        2,
                        {
                            0: "Unicode string",
                            1: "BYTE array",
                            2: "BOOL",
                            3: "DWORD",
                            4: "QWORD",
                            5: "WORD",
                        },
                    )

                    self.buf.pushunit()
                    self.buf.setunit(self.buf.ru16l())

                    match desc["type"]["name"]:
                        case "Unicode string":
                            desc["value"] = self.buf.rs(self.buf.unit, "utf16")
                        case "BYTE array":
                            desc["value"] = self.buf.rh(self.buf.unit)
                        case "BOOL":
                            desc["value"] = bool(self.buf.ru32l())
                        case "DWORD":
                            desc["value"] = self.buf.ru32l()
                        case "QWORD":
                            desc["value"] = self.buf.ru64l()
                        case "WORD":
                            desc["value"] = self.buf.ru16l()
                        case _:
                            desc["unknown"] = True

                    self.buf.skipunit()
                    self.buf.popunit()

                    obj["data"]["content-descriptors"].append(desc)
            case "b7dc0791-a9b7-11cf-8ee6-00c00c205365":
                obj["name"] = "Stream Properties Object"

                temp = self.buf.rguid()
                obj["data"]["stream-type"] = {
                    "raw": temp,
                    "name": {
                        "bc19efc0-5b4d-11cf-a8fd-00805f5c442b": "Video Media",
                        "f8699e40-5b4d-11cf-a8fd-00805f5c442b": "Audio Media",
                    }.get(temp, "Unknown"),
                }

                temp = self.buf.rguid()
                obj["data"]["ecc-type"] = {
                    "raw": temp,
                    "name": {
                        "20fb5700-5b55-11cf-a8fd-00805f5c442b": "No Error Correction",
                        "bfc3cd50-618f-11cf-8bb2-00aa00b4e220": "Audio Spread",
                    }.get(temp, "Unknown"),
                }

                obj["data"]["time-offset"] = self.buf.ru64l()
                obj["data"]["type-specific-data-length"] = self.buf.ru32l()
                obj["data"]["ecc-data-length"] = self.buf.ru32l()

                flags = self.buf.ru16l()
                obj["data"]["flags"] = {
                    "raw": flags,
                    "stream-number": flags & 0x7f,
                    "encrypted": bool(flags & (1 << 15)),
                }

                obj["data"]["reserved"] = self.buf.ru32l()

                self.buf.pushunit()
                self.buf.setunit(obj["data"]["type-specific-data-length"])

                match obj["data"]["stream-type"]["name"]:
                    case "Video Media":
                        obj["data"]["type-specific-data"] = {}
                        obj["data"]["type-specific-data"]["image-width"] = self.buf.ru32l()
                        obj["data"]["type-specific-data"]["image-height"] = self.buf.ru32l()
                        obj["data"]["type-specific-data"]["reserved"] = self.buf.ru8()
                        obj["data"]["type-specific-data"]["format-data-length"] = self.buf.ru16l()

                        obj["data"]["type-specific-data"]["format-data"] = {}
                        obj["data"]["type-specific-data"]["format-data"]["format-data-length"] = self.buf.ru32l()
                        obj["data"]["type-specific-data"]["format-data"]["image-width"] = self.buf.ru32l()
                        obj["data"]["type-specific-data"]["format-data"]["image-height"] = self.buf.ru32l()
                        obj["data"]["type-specific-data"]["format-data"]["reserved"] = self.buf.ru16l()
                        obj["data"]["type-specific-data"]["format-data"]["bits-per-pixel"] = self.buf.ru16l()
                        obj["data"]["type-specific-data"]["format-data"]["compression-id"] = self.buf.rs(4)
                        obj["data"]["type-specific-data"]["format-data"]["image-size"] = self.buf.ru32l()
                        obj["data"]["type-specific-data"]["format-data"]["horiz-pixels-per-meter"] = self.buf.ru32l()
                        obj["data"]["type-specific-data"]["format-data"]["vert-pixels-per-meter"] = self.buf.ru32l()
                        obj["data"]["type-specific-data"]["format-data"]["colors-used"] = self.buf.ru32l()
                        obj["data"]["type-specific-data"]["format-data"]["important-colors"] = self.buf.ru32l()
                        obj["data"]["type-specific-data"]["format-data"]["codec-specific-data"] = self.buf.rh(self.buf.unit)
                    case "Audio Media":
                        obj["data"]["type-specific-data"] = {}
                        obj["data"]["type-specific-data"]["codec-id"] = self.buf.ru16l()
                        obj["data"]["type-specific-data"]["channel-count"] = self.buf.ru16l()
                        obj["data"]["type-specific-data"]["samples-per-second"] = self.buf.ru32l()
                        obj["data"]["type-specific-data"]["avg-bytes-per-second"] = self.buf.ru32l()
                        obj["data"]["type-specific-data"]["block-alignment"] = self.buf.ru16l()
                        obj["data"]["type-specific-data"]["bits-per-sample"] = self.buf.ru16l()
                        obj["data"]["type-specific-data"]["codec-specific-data"] = self.buf.rh(self.buf.ru16l())
                    case _:
                        obj["data"]["type-specific-data"] = self.buf.rh(self.buf.unit)
                        obj["unknown"] = True

                self.buf.skipunit()
                self.buf.popunit()

                self.buf.pushunit()
                self.buf.setunit(obj["data"]["ecc-data-length"])

                match obj["data"]["ecc-type"]["name"]:
                    case "Audio Spread":
                        obj["data"]["ecc-data"] = {}
                        obj["data"]["ecc-data"]["span"] = self.buf.ru8()
                        obj["data"]["ecc-data"]["virtual-packet-length"] = self.buf.ru16l()
                        obj["data"]["ecc-data"]["virtual-channel-length"] = self.buf.ru16l()
                        obj["data"]["ecc-data"]["silence-data"] = self.buf.rh(self.buf.ru16l())
                    case "No Error Correction":
                        obj["data"]["ecc-data"] = self.buf.rh(self.buf.unit)
                    case _:
                        obj["data"]["ecc-data"] = self.buf.rh(self.buf.unit)
                        obj["unknown"] = True

                self.buf.skipunit()
                self.buf.popunit()
            case "86d15240-311d-11d0-a3a4-00a0c90348f6":
                obj["name"] = "Codec List"
                obj["data"]["reserved"] = self.buf.rguid()
                obj["data"]["codec-entry-count"] = self.buf.ru32l()

                obj["data"]["codec-entries"] = []
                for i in range(0, obj["data"]["codec-entry-count"]):
                    codec = {}
                    codec["type"] = utils.unraw(self.buf.ru16l(), 2, {1: "Video", 2: "Audio"})
                    codec["name"] = self.buf.rs(self.buf.ru16l() << 1, "utf16")
                    codec["description"] = self.buf.rs(self.buf.ru16l() << 1, "utf16")
                    codec["information"] = self.buf.rh(self.buf.ru16l())

                    obj["data"]["codec-entries"].append(codec)
            case "75b22636-668e-11cf-a6d9-00aa0062ce6c":
                obj["name"] = "Data"
                obj["data"]["file-guid"] = self.buf.rguid()
                obj["data"]["total-packet-count"] = self.buf.ru64l()
                obj["data"]["reserved"] = self.buf.ru16l()
            case "33000890-e5b1-11cf-89f4-00a0c90349cb":
                obj["name"] = "Simple Index"
                obj["data"]["file-guid"] = self.buf.rguid()
                obj["data"]["index-entry-time-interval"] = self.buf.ru64l()
                obj["data"]["max-packet-count"] = self.buf.ru32l()
                obj["data"]["index-entries-count"] = self.buf.ru32l()
            case "c5f8cbea-5baf-4877-8467-aa8c44fa4cca":
                obj["name"] = "Metadata Object"
                obj["data"]["description-record-count"] = self.buf.ru16l()

                obj["data"]["description-records"] = []
                for i in range(0, obj["data"]["description-record-count"]):
                    record = {}
                    record["reserved"] = self.buf.ru16l()
                    record["stream-number"] = self.buf.ru16l()
                    record["name-length"] = self.buf.ru16l()
                    record["data-type"] = utils.unraw(
                        self.buf.ru16l(),
                        2,
                        {
                            0x0000: "Unicode string",
                            0x0001: "BYTE array",
                            0x0002: "BOOL",
                            0x0003: "DWORD",
                            0x0004: "QWORD",
                            0x0005: "WORD",
                        },
                        True,
                    )
                    record["data-length"] = self.buf.ru32l()
                    record["name"] = self.buf.rs(record["name-length"], "utf-16")

                    self.buf.pasunit(record["data-length"])

                    match record["data-type"]:
                        case "Unicode string":
                            record["data"] = self.buf.rs(self.buf.unit, "utf-16")
                        case "BYTE array":
                            record["data"] = self.buf.rh(self.buf.unit)
                        case "BOOL":
                            record["data"] = bool(self.buf.ru16l())
                        case "DWORD":
                            record["data"] = self.buf.ru32l()
                        case "QWORD":
                            record["data"] = self.buf.ru64l()
                        case "WORD":
                            record["data"] = self.buf.ru16l()
                        case _:
                            record["data"] = self.buf.rh(self.buf.unit)
                            record["unknown"] = True

                    self.buf.sapunit()

                    obj["data"]["description-records"].append(record)
            case _:
                obj["unknown"] = True

        self.buf.skipunit()
        self.buf.popunit()

        return obj

    def parse_streams(self, objects: list[dict]) -> dict:
        streams: dict = {}

        header_object = None
        data_object = None
        for obj in objects:
            match obj.get("name"):
                case "Header":
                    header_object = obj
                case "Data":
                    data_object = obj

        if header_object is None or data_object is None:
            return streams

        max_packet_size = 0
        stream_props: dict[int, dict] = {}
        for subobj in header_object["data"]["subobjects"]:
            match subobj.get("name"):
                case "File Properties":
                    max_packet_size = subobj["data"]["max-data-packet-size"]
                case "Stream Properties Object":
                    stream_props[subobj["data"]["flags"]["stream-number"]] = subobj["data"]

        def read_coded(length_type: int) -> int:
            match length_type:
                case 1:
                    return self.buf.ru8()
                case 2:
                    return self.buf.ru16l()
                case 3:
                    return self.buf.ru32l()
                case _:
                    return 0

        media_objects: dict[int, list[bytearray]] = {}
        active: dict[tuple[int, int], bytearray] = {}
        with self.buf:
            self.buf.seek(data_object["offset"] + 50)

            for _ in range(0, data_object["data"]["total-packet-count"]):
                packet_start = self.buf.tell()

                temp = self.buf.ru8()
                if temp & 0x80:
                    if ((temp >> 5) & 0x03) == 0:
                        self.buf.skip(temp & 0x0f)
                    length_type_flags = self.buf.ru8()
                else:
                    length_type_flags = temp

                property_flags = self.buf.ru8()

                multiple_payloads = bool(length_type_flags & 0x01)
                sequence_type = (length_type_flags >> 1) & 0x03
                padding_length_type = (length_type_flags >> 3) & 0x03
                packet_length_type = (length_type_flags >> 5) & 0x03

                replicated_data_length_type = property_flags & 0x03
                offset_into_media_object_length_type = (property_flags >> 2) & 0x03
                media_object_number_length_type = (property_flags >> 4) & 0x03

                packet_length = read_coded(packet_length_type) or max_packet_size
                read_coded(sequence_type)
                padding_length = read_coded(padding_length_type)
                self.buf.skip(6)

                packet_end = packet_start + packet_length
                payload_end = packet_end - padding_length

                if multiple_payloads:
                    payload_flags = self.buf.ru8()
                    payload_count = payload_flags & 0x3f
                    payload_length_type = (payload_flags >> 6) & 0x03
                else:
                    payload_count = 1
                    payload_length_type = 0

                for _ in range(0, payload_count):
                    stream_number = self.buf.ru8() & 0x7f
                    media_object_number = read_coded(media_object_number_length_type)
                    offset_into_media_object = read_coded(offset_into_media_object_length_type)
                    replicated_data_length = read_coded(replicated_data_length_type)

                    if replicated_data_length == 1:
                        self.buf.skip(1)
                        payload_length = read_coded(payload_length_type) if multiple_payloads else payload_end - self.buf.tell()
                        end = self.buf.tell() + payload_length
                        while self.buf.tell() < end:
                            sub_length = self.buf.ru8()
                            sub_data = self.buf.read(sub_length)
                            media_objects.setdefault(stream_number, []).append(bytearray(sub_data))
                            active.pop((stream_number, media_object_number), None)
                            media_object_number += 1
                    else:
                        self.buf.skip(replicated_data_length)
                        payload_length = read_coded(payload_length_type) if multiple_payloads else payload_end - self.buf.tell()
                        data = self.buf.read(payload_length)
                        key = (stream_number, media_object_number)
                        if offset_into_media_object == 0 or key not in active:
                            obj_buf = bytearray()
                            media_objects.setdefault(stream_number, []).append(obj_buf)
                            active[key] = obj_buf
                        else:
                            obj_buf = active[key]
                        if offset_into_media_object > len(obj_buf):
                            obj_buf.extend(b"\x00" * (offset_into_media_object - len(obj_buf)))
                        obj_buf[offset_into_media_object : offset_into_media_object + len(data)] = data

                self.buf.seek(packet_end)

        def read_start_code_units(data: bytes, reader) -> list[dict]:
            buf = Buf(data)
            units: list[dict] = []
            for offset, length in FFMpreg.find_start_codes(buf):
                buf.seek(offset)
                buf.pasunit(length)
                units.append(reader(buf))
                buf.sapunit()
            return units

        def read_all_units(data: bytes, reader) -> list[dict]:
            buf = Buf(data)
            units: list[dict] = []
            while buf.hasunit():
                units.append(reader(buf))
            return units

        def get_ranges(stream: dict, count: int) -> list[int]:
            return utils.expand_ranges(secrets.get_parameter("0", stream, "ranges"), 0, count - 1) or [] if count > 0 else []

        for stream_number, props in stream_props.items():
            samples = media_objects.get(stream_number, [])
            stream: dict = {
                "type": props["stream-type"]["name"],
                "sample-count": len(samples),
            }

            if stream["type"] == "Video Media":
                format_data = props["type-specific-data"]["format-data"]
                compression_id = format_data["compression-id"]
                csd = bytes.fromhex(format_data["codec-specific-data"]) if format_data["codec-specific-data"] else b""
                stream["codec"] = compression_id

                match compression_id.upper():
                    case "H264" | "AVC1" | "X264":
                        state: dict = {}
                        nal_length_size = 0

                        if csd.startswith((b"\x00\x00\x01", b"\x00\x00\x00\x01")):
                            stream["codec-data"] = {
                                "nalus": read_start_code_units(csd, lambda b: FFMpreg.read_h264_nalu(b, state=state))
                            }
                        elif csd.startswith(b"\x01"):
                            csd_buf = Buf(csd)
                            parsed: dict = {}
                            parsed["configuration-version"] = csd_buf.ru8()
                            parsed["avc-profile-indication"] = csd_buf.ru8()
                            parsed["profile-compatibility"] = csd_buf.ru8()
                            parsed["avc-level-indication"] = csd_buf.ru8()
                            parsed["reserved1"] = csd_buf.rb(6)
                            parsed["length-size-minus-one"] = csd_buf.rb(2)
                            parsed["reserved2"] = csd_buf.rb(3)
                            parsed["sequence-parameter-set-count"] = csd_buf.rb(5)

                            parsed["sequence-parameter-sets"] = []
                            for _ in range(0, parsed["sequence-parameter-set-count"]):
                                csd_buf.pasunit(csd_buf.ru16())
                                parsed["sequence-parameter-sets"].append(FFMpreg.read_h264_nalu(csd_buf, state=state))
                                csd_buf.sapunit()

                            parsed["picture-parameter-set-count"] = csd_buf.ru8()
                            parsed["picture-parameter-sets"] = []
                            for _ in range(0, parsed["picture-parameter-set-count"]):
                                csd_buf.pasunit(csd_buf.ru16())
                                parsed["picture-parameter-sets"].append(FFMpreg.read_h264_nalu(csd_buf, state=state))
                                csd_buf.sapunit()

                            if (
                                parsed["avc-profile-indication"]
                                in (100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135)
                                and csd_buf.hasunit()
                            ):
                                parsed["reserved3"] = csd_buf.rb(6)
                                parsed["chroma-format-idc"] = csd_buf.rb(2)
                                parsed["reserved4"] = csd_buf.rb(5)
                                parsed["bit-depth-luma-minus-eight"] = csd_buf.rb(3)
                                parsed["reserved5"] = csd_buf.rb(5)
                                parsed["bit-depth-chroma-minus-eight"] = csd_buf.rb(3)
                                parsed["sequence-parameter-set-ext-count"] = csd_buf.rb(5)

                                parsed["sequence-parameter-ext-sets"] = []
                                for _ in range(0, parsed["sequence-parameter-set-ext-count"]):
                                    csd_buf.pasunit(csd_buf.ru16())
                                    parsed["sequence-parameter-ext-sets"].append(FFMpreg.read_h264_nalu(csd_buf, state=state))
                                    csd_buf.sapunit()

                            stream["codec-data"] = parsed
                            nal_length_size = parsed["length-size-minus-one"] + 1

                        stream["samples"] = {}
                        for index in get_ranges(stream, len(samples)):
                            sample_data = bytes(samples[index])
                            if nal_length_size:
                                sample_buf = Buf(sample_data)
                                nalus = []
                                while sample_buf.hasunit(nal_length_size):
                                    nalu: dict = {"length": int.from_bytes(sample_buf.read(nal_length_size), "big")}
                                    sample_buf.pasunit(nalu["length"])
                                    nalu["payload"] = FFMpreg.read_h264_nalu(sample_buf, slim=True, state=state)
                                    sample_buf.sapunit()
                                    nalus.append(nalu)
                                stream["samples"][index] = {"nalus": nalus}
                            else:
                                stream["samples"][index] = {
                                    "nalus": read_start_code_units(
                                        sample_data, lambda b: FFMpreg.read_h264_nalu(b, slim=True, state=state)
                                    )
                                }
                    case "HEVC" | "H265" | "HVC1" | "HEV1":
                        nal_length_size = 0

                        if csd.startswith((b"\x00\x00\x01", b"\x00\x00\x00\x01")):
                            stream["codec-data"] = {"nalus": read_start_code_units(csd, FFMpreg.read_h265_nalu)}
                        elif csd.startswith(b"\x01"):
                            csd_buf = Buf(csd)
                            parsed = {}
                            parsed["configuration-version"] = csd_buf.ru8()
                            parsed["general-profile-space"] = csd_buf.rb(2)
                            parsed["general-tier-flag"] = csd_buf.rb(1)
                            parsed["general-profile-idc"] = csd_buf.rb(5)
                            parsed["profile-compatibility-flags"] = csd_buf.ru32()
                            parsed["constraint-indicator-flags"] = csd_buf.ru48()
                            parsed["level-idc"] = csd_buf.ru8()
                            parsed["min-spatial-segmentation-idc"] = csd_buf.ru16()
                            parsed["parallelism-type"] = csd_buf.ru8()
                            parsed["chroma-format"] = csd_buf.ru8()
                            parsed["reserved1"] = csd_buf.rb(5)
                            parsed["bit-depth-luma-minus-eight"] = csd_buf.rb(3)
                            parsed["reserved2"] = csd_buf.rb(5)
                            parsed["bit-depth-chroma-minus-eight"] = csd_buf.rb(3)
                            parsed["avg-frame-rate"] = csd_buf.rfp16()
                            parsed["constant-frame-rate"] = csd_buf.rb(2)
                            parsed["num-temporal-layers"] = csd_buf.rb(3)
                            parsed["temporal-id-nested"] = csd_buf.rb(1)
                            parsed["length-size-minus-one"] = csd_buf.rb(2)
                            parsed["array-count"] = csd_buf.ru8()
                            parsed["arrays"] = []
                            for _ in range(0, parsed["array-count"]):
                                array: dict = {}
                                array["array-completeness"] = csd_buf.rb(1)
                                array["reserved"] = csd_buf.rb(1)
                                array["nal-unit-type"] = utils.unraw(csd_buf.rb(6), 1, FFMpreg.H265_NAL_UNIT_TYPES, True)
                                array["nalu-count"] = csd_buf.ru16()
                                array["nalus"] = []
                                for _ in range(0, array["nalu-count"]):
                                    entry: dict = {"nalu-length": csd_buf.ru16()}
                                    csd_buf.pasunit(entry["nalu-length"])
                                    entry["nalu"] = FFMpreg.read_h265_nalu(csd_buf)
                                    csd_buf.sapunit()
                                    array["nalus"].append(entry)
                                parsed["arrays"].append(array)
                            stream["codec-data"] = parsed
                            nal_length_size = parsed["length-size-minus-one"] + 1

                        stream["samples"] = {}
                        for index in get_ranges(stream, len(samples)):
                            sample_data = bytes(samples[index])
                            if nal_length_size:
                                sample_buf = Buf(sample_data)
                                nalus = []
                                while sample_buf.hasunit(nal_length_size):
                                    nalu = {"length": int.from_bytes(sample_buf.read(nal_length_size), "big")}
                                    sample_buf.pasunit(nalu["length"])
                                    nalu["payload"] = FFMpreg.read_h265_nalu(sample_buf)
                                    sample_buf.sapunit()
                                    nalus.append(nalu)
                                stream["samples"][index] = {"nalus": nalus}
                            else:
                                stream["samples"][index] = {"nalus": read_start_code_units(sample_data, FFMpreg.read_h265_nalu)}
                    case "VVC1" | "H266" | "VVI1":
                        if csd:
                            stream["codec-data"] = {"nalus": read_start_code_units(csd, FFMpreg.read_h266_nalu)}
                        stream["samples"] = {
                            index: {"nalus": read_start_code_units(bytes(samples[index]), FFMpreg.read_h266_nalu)}
                            for index in get_ranges(stream, len(samples))
                        }
                    case "MPEG2" | "MPG2" | "MP2V" | "MMES":
                        if csd:
                            stream["codec-data"] = {"packets": read_start_code_units(csd, FFMpreg.read_mpeg2_packet)}
                        stream["samples"] = {
                            index: {"packets": read_start_code_units(bytes(samples[index]), FFMpreg.read_mpeg2_packet)}
                            for index in get_ranges(stream, len(samples))
                        }
                    case "MP4V" | "MP42" | "MP43" | "MP4S" | "M4S2" | "DIVX" | "DX50" | "XVID" | "FMP4":
                        if csd:
                            stream["codec-data"] = {"packets": read_start_code_units(csd, FFMpreg.read_mpeg4p2_packet)}
                        stream["samples"] = {
                            index: {"packets": read_start_code_units(bytes(samples[index]), FFMpreg.read_mpeg4p2_packet)}
                            for index in get_ranges(stream, len(samples))
                        }
                    case "VP80":
                        stream["samples"] = {
                            index: FFMpreg.read_vp8_packet(Buf(bytes(samples[index])))
                            for index in get_ranges(stream, len(samples))
                        }
                    case "VP90":
                        stream["samples"] = {
                            index: FFMpreg.read_vp9_packet(Buf(bytes(samples[index])))
                            for index in get_ranges(stream, len(samples))
                        }
                    case "AV01":
                        if csd:
                            stream["codec-data"] = {"obus": read_all_units(csd, FFMpreg.read_av1_obu)}
                        stream["samples"] = {
                            index: {"obus": read_all_units(bytes(samples[index]), FFMpreg.read_av1_obu)}
                            for index in get_ranges(stream, len(samples))
                        }
                    case "AV02":
                        if csd:
                            stream["codec-data"] = {"obus": read_all_units(csd, FFMpreg.read_av2_obu)}
                        stream["samples"] = {
                            index: {"obus": read_all_units(bytes(samples[index]), FFMpreg.read_av2_obu)}
                            for index in get_ranges(stream, len(samples))
                        }
                    case "DRAC":
                        stream["samples"] = {
                            index: {"packets": read_all_units(bytes(samples[index]), FFMpreg.read_dirac_packet)}
                            for index in get_ranges(stream, len(samples))
                        }
                    case "APCH" | "APCN" | "APCS" | "APCO" | "AP4H" | "AP4X":
                        stream["samples"] = {
                            index: FFMpreg.read_prores_packet(Buf(bytes(samples[index])))
                            for index in get_ranges(stream, len(samples))
                        }
            elif stream["type"] == "Audio Media":
                codec_id = props["type-specific-data"]["codec-id"]
                stream["codec-id"] = codec_id
                csd = (
                    bytes.fromhex(props["type-specific-data"]["codec-specific-data"])
                    if props["type-specific-data"]["codec-specific-data"]
                    else b""
                )

                match codec_id:
                    case 0x0050:  # MP2
                        stream["samples"] = {
                            index: {"frames": read_all_units(bytes(samples[index]), FFMpreg.read_mp2_frame)}
                            for index in get_ranges(stream, len(samples))
                        }
                    case 0x0055:  # MP3
                        stream["samples"] = {
                            index: {"frames": read_all_units(bytes(samples[index]), FFMpreg.read_mp3_frame)}
                            for index in get_ranges(stream, len(samples))
                        }
                    case 0x2000:  # AC-3
                        stream["samples"] = {
                            index: {"frames": read_all_units(bytes(samples[index]), FFMpreg.read_ac3_frame)}
                            for index in get_ranges(stream, len(samples))
                        }
                    case 0x2001:  # DTS
                        stream["samples"] = {
                            index: {"frames": read_all_units(bytes(samples[index]), FFMpreg.read_dts_frame)}
                            for index in get_ranges(stream, len(samples))
                        }
                    case 0xF1AC:  # FLAC
                        if csd:
                            stream["codec-data"] = chew(Buf(csd))
                        stream["samples"] = {
                            index: chew(Buf(bytes(samples[index])), blob_mode=True)
                            for index in get_ranges(stream, len(samples))
                        }
                    case 0x704F:  # Opus
                        if len(csd) >= 19:
                            csd_buf = Buf(csd)
                            csd_buf.skip(8)
                            channel_count = csd_buf.ru8()
                            parsed = {
                                "version": csd_buf.ru8(),
                                "channel-count": channel_count,
                                "pre-skip": csd_buf.ru16l(),
                                "input-sample-rate": csd_buf.ru32l(),
                                "output-gain": csd_buf.ri16() / 256,
                            }
                            mapping = csd_buf.ru8()
                            parsed["channel-mapping"] = mapping
                            if mapping > 0:
                                parsed["stream-count"] = csd_buf.ru8()
                                parsed["coupled-count"] = csd_buf.ru8()
                                parsed["channel-mapping-table"] = [csd_buf.ru8() for _ in range(0, channel_count)]
                            stream["codec-data"] = parsed
                        stream["samples"] = {
                            index: chew(Buf(bytes(samples[index])), blob_mode=True)
                            for index in get_ranges(stream, len(samples))
                        }

            streams[stream_number] = stream

        return streams

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "asf"

        meta["objects"] = []
        while self.buf.available() > 0:
            meta["objects"].append(self.read_object())

        try:
            meta["streams"] = self.parse_streams(meta["objects"])
        except Exception as e:
            if module.debug:
                raise e

        return meta


@module.register
class SwfModule(module.RuminantModule):
    dev = True
    desc = "SWF Adobe Flash files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(3) in (b"FWS", b"CWS", b"ZWS")

    def read_rect(
        self,
    ):
        res = {}
        res["nbits"] = self.buf.rb(5)
        res["x-min"] = self.buf.rb(res["nbits"])
        res["x-max"] = self.buf.rb(res["nbits"])
        res["y-min"] = self.buf.rb(res["nbits"])
        res["y-max"] = self.buf.rb(res["nbits"])
        self.buf.align()
        return res

    def read_matrix(self):
        mat = {}

        mat["has-scale"] = self.buf.rb(1)
        if mat["has-scale"]:
            mat["scale-bits"] = self.buf.rb(5)
            mat["scale-x"] = self.buf.rsb(mat["scale-bits"])
            mat["scale-y"] = self.buf.rsb(mat["scale-bits"])

        mat["has-rotate"] = self.buf.rb(1)
        if mat["has-rotate"]:
            mat["rotate-bits"] = self.buf.rb(5)
            mat["rotate-x"] = self.buf.rsb(mat["rotate-bits"])
            mat["rotate-y"] = self.buf.rsb(mat["rotate-bits"])

        mat["transform-bits"] = self.buf.rb(5)
        mat["transform-x"] = self.buf.rsb(mat["transform-bits"])
        mat["transform-y"] = self.buf.rsb(mat["transform-bits"])

        self.buf.align()
        return mat

    def read_color_transform(self, place_object_ver2=False):
        ct = {}

        ct["has-add"] = self.buf.rb(1)
        ct["has-mult"] = self.buf.rb(1)
        ct["bits"] = self.buf.rb(4)

        if ct["has-mult"]:
            ct["red-mult"] = self.buf.rsb(ct["bits"])
            ct["green-mult"] = self.buf.rsb(ct["bits"])
            ct["blue-mult"] = self.buf.rsb(ct["bits"])

            if place_object_ver2:
                ct["alpha-mult"] = self.buf.rsb(ct["bits"])

        if ct["has-add"]:
            ct["red-add"] = self.buf.rsb(ct["bits"])
            ct["green-add"] = self.buf.rsb(ct["bits"])
            ct["blue-add"] = self.buf.rsb(ct["bits"])

            if place_object_ver2:
                ct["alpha-add"] = self.buf.rsb(ct["bits"])

        self.buf.align()
        return ct

    def read_any_filter(self):
        # https://www.m2osw.com/swf_struct_any_filter

        filt = {}
        typ = self.buf.ru8()

        match typ:
            case _:
                raise ValueError(f"Unknown filter type {typ}")

        self.buf.align()
        return filt

    def read_tags(self):
        tags = []
        should_break = False

        while self.buf.available() >= 4 and not should_break:
            tag = {}
            temp = self.buf.ru16l()
            code = temp >> 6
            tag["length"] = temp & 0x3f

            if tag["length"] == 63:
                tag["length"] = self.buf.ru32l()

            self.buf.pasunit(tag["length"])

            tag["type"] = None
            tag["data"] = {}
            match code:
                case 0:
                    tag["type"] = "End"
                    should_break = True
                case 1:
                    tag["type"] = "ShowFrame"
                case 2:
                    tag["type"] = "DefineShape"
                    tag["data"]["id"] = self.buf.ru16l()
                    tag["data"]["fill-bits"] = self.buf.rb(4)
                    tag["data"]["line-bits"] = self.buf.rb(4)

                    tag["data"]["shapes"] = []
                    while True:
                        shape = {}

                        shape["type"] = self.buf.rb(1)

                        if shape["type"] == 0:
                            shape["reserved"] = self.buf.rb(0)
                            shape["has-line-style"] = self.buf.rb(1)
                            shape["has-fill-style1"] = self.buf.rb(1)
                            shape["has-fill-style0"] = self.buf.rb(1)
                            shape["has-move-to"] = self.buf.rb(1)

                            if not (
                                shape["reserved"]
                                or shape["has-line-style"]
                                or shape["has-fill-style1"]
                                or shape["has-fill-style0"]
                                or shape["has-move-to"]
                            ):
                                break

                            if shape["has-move-to"]:
                                shape["move-bits"] = self.buf.rb(5)
                                shape["move-x"] = self.buf.rsb(shape["move-bits"])
                                shape["move-y"] = self.buf.rsb(shape["move-bits"])

                            if shape["has-fill-style0"]:
                                shape["fill-style0"] = self.buf.rb(tag["data"]["fill-bits"])

                            if shape["has-fill-style1"]:
                                shape["fill-style1"] = self.buf.rb(tag["data"]["fill-bits"])

                            if shape["has-line-style"]:
                                shape["line-style"] = self.buf.rb(tag["data"]["line-bits"])
                        else:
                            shape["edge-type"] = self.buf.rb(1)
                            shape["coord-size"] = self.buf.rb(4) + 2

                            if shape["edge-type"] == 0:
                                shape["control-delta-x"] = self.buf.rsb(shape["coord-size"])
                                shape["control-delta-y"] = self.buf.rsb(shape["coord-size"])
                                shape["anchor-delta-x"] = self.buf.rsb(shape["coord-size"])
                                shape["anchor-delta-y"] = self.buf.rsb(shape["coord-size"])
                            else:
                                shape["has-x-and-y"] = self.buf.rb(1)

                                if shape["has-x-and-y"]:
                                    shape["delta-x"] = self.buf.rsb(shape["coord-size"])
                                    shape["delta-y"] = self.buf.rsb(shape["coord-size"])
                                else:
                                    shape["has-x-or-y"] = self.buf.rb(1)

                                    if shape["has-x-or-y"]:
                                        shape["delta-x"] = self.buf.rsb(shape["coord-size"])
                                    else:
                                        shape["delta-y"] = self.buf.rsb(shape["coord-size"])

                        tag["data"]["shapes"].append(shape)

                    self.buf.align()

                case 9:
                    tag["type"] = "SetBackgroundColor"
                    tag["data"]["red"] = self.buf.ru8()
                    tag["data"]["green"] = self.buf.ru8()
                    tag["data"]["blue"] = self.buf.ru8()
                case 26:
                    tag["type"] = "PlaceObject2"

                    if self.version >= 8 and code == 70:
                        tag["data"]["reserved-ver8"] = self.buf.rb(5)
                        tag["data"]["place-bitmap-caching"] = self.buf.rb(1)
                        tag["data"]["place-blend-mode"] = self.buf.rb(1)
                        tag["data"]["place-filters"] = self.buf.rb(1)

                    if self.version >= 5:
                        tag["data"]["has-actions"] = self.buf.rb(1)
                    else:
                        tag["data"]["reserved-ver5"] = self.buf.rb(1)

                    tag["data"]["has-clipping-depth"] = self.buf.rb(1)
                    tag["data"]["has-name"] = self.buf.rb(1)
                    tag["data"]["has-morph-position"] = self.buf.rb(1)
                    tag["data"]["has-color-transform"] = self.buf.rb(1)
                    tag["data"]["has-matrix"] = self.buf.rb(1)
                    tag["data"]["has-id-ref"] = self.buf.rb(1)
                    tag["data"]["has-move"] = self.buf.rb(1)
                    tag["data"]["depth"] = self.buf.ru16l()

                    if tag["data"]["has-id-ref"]:
                        tag["data"]["object-id-ref"] = self.buf.ru16l()

                    if tag["data"]["has-matrix"]:
                        tag["data"]["matrix"] = self.read_matrix()

                    if tag["data"]["has-color-transform"]:
                        tag["data"]["color-transform"] = self.read_color_transform(code == 26)

                    if tag["data"]["has-morph-position"]:
                        tag["data"]["morph-position"] = self.buf.ru16l()

                    if tag["data"]["has-name"]:
                        tag["data"]["name"] = self.buf.rzs()

                    if tag["data"]["has-clipping-depth"]:
                        tag["data"]["clipping-depth"] = self.buf.ru16l()

                    self.buf.align()
                case 39:
                    tag["type"] = "DefineSprite"
                    tag["data"]["sprite-id"] = self.buf.ru16l()
                    tag["data"]["frame-count"] = self.buf.ru16l()
                    tag["data"]["tags"] = self.read_tags()
                case 69:
                    tag["type"] = "FileAttributes"
                    tag["data"]["reserved1"] = self.buf.rb(1)
                    tag["data"]["use-direct-blit"] = self.buf.rb(1)
                    tag["data"]["use-gpu"] = self.buf.rb(1)
                    tag["data"]["has-metadata"] = self.buf.rb(1)
                    tag["data"]["actionscript-3"] = self.buf.rb(1)
                    tag["data"]["reserved2"] = self.buf.rb(2)
                    tag["data"]["use-network"] = self.buf.rb(1)
                    tag["data"]["reserved3"] = self.buf.rb(24)
                case 86:
                    tag["type"] = "DefineSceneAndFrameLabelData"

                    tag["data"]["scenes"] = []
                    for i in range(0, self.buf.ruleb()):
                        scene = {}
                        scene["frame-offset"] = self.buf.ruleb()
                        scene["name"] = self.buf.rzs()

                        tag["data"]["scenes"].append(scene)

                    tag["data"]["frame-labels"] = []
                    for i in range(0, self.buf.ruleb()):
                        label = {}
                        label["frame-number"] = self.buf.ruleb()
                        label["name"] = self.buf.rzs()

                        tag["data"]["frame-labels"].append(label)
                case _:
                    tag["type"] = f"Unknown ({code})"
                    tag["unknown"] = True

            self.buf.sapunit()
            tags.append(tag)

        return tags

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "swf"

        meta["compression"] = {"FWS": "none", "CWS": "zlib", "ZWS": "lzma"}[self.buf.rs(3)]

        meta["version"] = self.buf.ru8()
        self.version = meta["version"]

        meta["decompressed-length"] = self.buf.ru32l()

        match meta["compression"]:
            case "none":
                pass
            case "zlib":
                fd = utils.tempfd()
                utils.stream_zlib(self.buf, fd, self.buf.available(), revert=True)
                self.buf = Buf(fd)
                self.buf.seek(0)
            case "lzma":
                fd = utils.tempfd()
                utils.stream_xz(self.buf, fd, self.buf.available())
                self.buf = Buf(fd)
                self.buf.seek(0)
            case _:
                raise ValueError("Unknown compression")

        meta["frame-size"] = self.read_rect()
        meta["frame-rate"] = self.buf.rfp16l()
        meta["frame-count"] = self.buf.ru16l()

        meta["tags"] = self.read_tags()

        return meta


@module.register
class DuckIvfModule(module.RuminantModule):
    desc = "Duck IVF video files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"DKIF"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "duck-ivf"

        self.buf.skip(4)
        meta["version"] = self.buf.ru16l()
        meta["header-length"] = self.buf.ru16l()

        self.buf.pasunit(meta["header-length"] - 8)

        meta["format"] = self.buf.rs(4)
        meta["width"] = self.buf.ru16l()
        meta["height"] = self.buf.ru16l()
        d = self.buf.ru32l()
        n = self.buf.ru32l()
        meta["time-base"] = {"value": n / d, "denominator": d, "numerator": n}
        meta["frame-count"] = self.buf.ru32l()
        meta["unused"] = self.buf.ru32l()

        self.buf.sapunit()

        ranges: list[int]
        match meta["format"]:
            case "AV01":
                ranges = utils.expand_ranges(secrets.get_parameter("0", meta, "ranges"), 0, meta["frame-count"] - 1) or []

                meta["samples"] = {}
                for i in range(0, meta["frame-count"]):
                    length = self.buf.ru32l()
                    self.buf.skip(8)

                    if i in ranges:
                        self.buf.pasunit(length)

                        meta["samples"][i] = []
                        while self.buf.hasunit():
                            meta["samples"][i].append(FFMpreg.read_av1_obu(self.buf))

                        self.buf.sapunit()
                    else:
                        self.buf.skip(length)
            case "AV02":
                ranges = utils.expand_ranges(secrets.get_parameter("0", meta, "ranges"), 0, meta["frame-count"] - 1) or []

                meta["samples"] = {}
                for i in range(0, meta["frame-count"]):
                    length = self.buf.ru32l()
                    self.buf.skip(8)

                    if i in ranges:
                        self.buf.pasunit(length)

                        meta["samples"][i] = []
                        while self.buf.hasunit():
                            meta["samples"][i].append(FFMpreg.read_av2_obu(self.buf))

                        self.buf.sapunit()
                    else:
                        self.buf.skip(length)
            case "VP90":
                ranges = utils.expand_ranges(secrets.get_parameter("0", meta, "ranges"), 0, meta["frame-count"] - 1) or []

                meta["samples"] = {}
                for i in range(0, meta["frame-count"]):
                    length = self.buf.ru32l()
                    self.buf.skip(8)

                    if i in ranges:
                        self.buf.pasunit(length)

                        meta["samples"][i] = FFMpreg.read_vp9_packet(self.buf)

                        self.buf.sapunit()
                    else:
                        self.buf.skip(length)
            case "VP80":
                ranges = utils.expand_ranges(secrets.get_parameter("0", meta, "ranges"), 0, meta["frame-count"] - 1) or []

                meta["samples"] = {}
                for i in range(0, meta["frame-count"]):
                    length = self.buf.ru32l()
                    self.buf.skip(8)

                    if i in ranges:
                        self.buf.pasunit(length)

                        meta["samples"][i] = FFMpreg.read_vp8_packet(self.buf)

                        self.buf.sapunit()
                    else:
                        self.buf.skip(length)
            case _:
                meta["unknown"] = True
                for i in range(0, meta["frame-count"]):
                    self.buf.skip(self.buf.ru32l() + 8)

        return meta


@module.register
class DiracModule(module.RuminantModule):
    desc = "BBC Dirac data units."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"BBCD"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "dirac"

        meta["packets"] = []
        should_break = False
        while not should_break:
            packet = FFMpreg.read_dirac_packet(self.buf)
            should_break = packet["next-offset"] == 13

            meta["packets"].append(packet)

        return meta


@module.register
class JvtNalH264Module(module.RuminantModule):
    desc = "Files containing raw H.264 NAL units."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        if buf.available() < 5:
            return False

        with buf:
            return buf.ru32() == 1 and buf.ru8() & 0x1f in (0x01, 0x06, 0x07, 0x08, 0x09)

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "jvt-nal-h264"

        starts = FFMpreg.find_start_codes(self.buf)
        ranges: list[int] = utils.expand_ranges(secrets.get_parameter("0", meta, "ranges"), 0, len(starts) - 2) or []

        meta["nals"] = []
        for i in ranges:
            self.buf.seek(starts[i][0])
            self.buf.pasunit(starts[i][1])

            meta["nals"].append(FFMpreg.read_h264_nalu(self.buf, slim=True))

            self.buf.popunit()

        self.buf.seek(starts[-1][0])
        self.buf.pasunit(starts[-1][1])

        FFMpreg.read_h264_nalu(self.buf, slim=True)

        self.buf.popunit()

        return meta


@module.register
class DvdMpegSequenceModule(module.RuminantModule):
    desc = "DVD MPEG sequence files (the .VOB ones)."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.pu32() == 0x000001ba

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "mpeg-sequence"

        streams = {}

        meta["packs"] = []
        while self.buf.pu32() == 0x000001ba:
            pack = {}

            self.buf.pasunit(2048)
            self.buf.skip(4)

            pack["pack-header-indicator"] = self.buf.rb(2)
            pack["scr"] = self.buf.rb(46)
            pack["mux-rate"] = self.buf.rb(22)
            pack["marker1"] = self.buf.rb(1)
            pack["marker2"] = self.buf.rb(1)
            pack["reserved"] = self.buf.rb(5)
            pack["stuffing-length"] = self.buf.rb(3)
            pack["stuffing"] = self.buf.rh(pack["stuffing-length"])

            i = pack["scr"]
            pack["scr"] = (((i >> 43) & 7) << 30 | ((i >> 27) & 0x7fff) << 15 | ((i >> 11) & 0x7fff)) * 300 + (
                (i >> 1) & 0x01ff
            )

            pack["packets"] = []

            if self.buf.pu32() == 0x000001bb:
                hdr: dict = {"type": "system-header"}
                self.buf.skip(4)
                hdr["length"] = self.buf.ru16()

                self.buf.pasunit(hdr["length"])

                hdr["marker0"] = self.buf.rb(1)
                hdr["rate-bound"] = self.buf.rb(22) * 400
                hdr["marker1"] = self.buf.rb(1)
                hdr["audio-bound"] = self.buf.rb(6)
                hdr["fixed"] = self.buf.rb(1)
                hdr["csps"] = self.buf.rb(1)
                hdr["system-audio-lock"] = self.buf.rb(1)
                hdr["system-video-lock"] = self.buf.rb(1)
                hdr["marker2"] = self.buf.rb(1)
                hdr["video-bound"] = self.buf.rb(5)
                hdr["packet-rate-restriction"] = self.buf.rb(1)
                hdr["reserved"] = self.buf.rb(7)

                hdr["descriptors"] = []
                while self.buf.hasunit():
                    if self.buf.pu8() & 0x80 == 0:
                        break

                    desc = {}
                    desc["stream-id"] = self.buf.ru8()
                    desc["reserved"] = self.buf.rb(2)
                    tmp = self.buf.rb(1)
                    desc["buffer"] = self.buf.rb(13) * (1024 if tmp else 128)
                    hdr["descriptors"].append(desc)

                self.buf.sapunit()

                pack["packets"].append(hdr)

            while self.buf.hasunit(4) and (self.buf.pu32() >> 8) == 0x000001:
                pes: dict = {}
                start_code = self.buf.ru32()
                stream_id = start_code & 0xff
                pes["stream-id"] = stream_id
                pes["length"] = self.buf.ru16()

                self.buf.pasunit(pes["length"])

                if stream_id != 0xbd and stream_id not in streams:
                    streams[stream_id] = utils.tempfd()

                if stream_id in (0xbe, 0xbf):
                    streams[stream_id].write(self.buf.read(pes["length"]))
                else:
                    pes["marker"] = self.buf.rb(2)
                    pes["scrambling-control"] = self.buf.rb(2)
                    pes["priority"] = self.buf.rb(1)
                    pes["data-alignment"] = self.buf.rb(1)
                    pes["copyright"] = self.buf.rb(1)
                    pes["original"] = self.buf.rb(1)

                    pts_dts_flags = self.buf.rb(2)
                    pes["escr-flag"] = self.buf.rb(1)
                    pes["es-rate-flag"] = self.buf.rb(1)
                    pes["dsm-trick-mode-flag"] = self.buf.rb(1)
                    pes["additional-copy-info-flag"] = self.buf.rb(1)
                    pes["pes-crc-flag"] = self.buf.rb(1)
                    pes["pes-extension-flag"] = self.buf.rb(1)

                    pes_header_len = self.buf.ru8()
                    self.buf.pasunit(pes_header_len)

                    if pts_dts_flags == 0b10:
                        pts_raw = self.buf.rb(40)
                        pes["pts"] = (
                            ((pts_raw >> 33) & 0x07) << 30 | ((pts_raw >> 17) & 0x7fff) << 15 | ((pts_raw >> 1) & 0x7fff)
                        )
                    elif pts_dts_flags == 0b11:
                        pts_raw = self.buf.rb(40)
                        dts_raw = self.buf.rb(40)
                        pes["pts"] = (
                            ((pts_raw >> 33) & 0x07) << 30 | ((pts_raw >> 17) & 0x7fff) << 15 | ((pts_raw >> 1) & 0x7fff)
                        )
                        pes["dts"] = (
                            ((dts_raw >> 33) & 0x07) << 30 | ((dts_raw >> 17) & 0x7fff) << 15 | ((dts_raw >> 1) & 0x7fff)
                        )

                    self.buf.sapunit()

                    if self.buf.hasunit():
                        if stream_id == 0xbd:
                            sub_stream_id = self.buf.ru8() | 0x100
                            pes["sub-stream-id"] = sub_stream_id

                            if sub_stream_id not in streams:
                                streams[sub_stream_id] = utils.tempfd()

                            streams[sub_stream_id].write(self.buf.read(self.buf.unit))
                        else:
                            pes["payload-size"] = self.buf.unit
                            streams[stream_id].write(self.buf.read(self.buf.unit))

                self.buf.sapunit()

                pack["packets"].append(pes)

            self.buf.sapunit()
            meta["packs"].append(pack)

        meta["streams"] = {}
        for k, fd in streams.items():
            fd.seek(0)
            fd = Buf(fd)
            data: dict = {}
            meta["streams"]["0x" + hex(k)[2:].zfill(2)] = data

            match k:
                case 0xe0:
                    data["type"] = "MPEG-2 Video stream"
                    ranges = utils.expand_ranges(secrets.get_parameter("0", data, "ranges"), 0, None)

                    if ranges is None:
                        packets = FFMpreg.find_start_codes(fd)
                        ranges = list(range(len(packets)))
                    else:
                        packets = FFMpreg.find_start_codes(fd, limit=max(ranges) + 1)

                    data["packets"] = {}
                    for index in ranges:
                        fd.seek(packets[index][0])
                        fd.pasunit(packets[index][1])

                        data["packets"][index] = FFMpreg.read_mpeg2_packet(fd)

                        fd.sapunit()
                case 0xe2:
                    data["type"] = "H.264 Video stream"
                    ranges = utils.expand_ranges(secrets.get_parameter("0", data, "ranges"), 0, None)

                    if ranges is None:
                        packets = FFMpreg.find_start_codes(fd)
                        ranges = list(range(len(packets)))
                    else:
                        packets = FFMpreg.find_start_codes(fd, limit=max(ranges) + 1)

                    data["packets"] = {}
                    for index in ranges:
                        fd.seek(packets[index][0])
                        fd.pasunit(packets[index][1])

                        data["packets"][index] = FFMpreg.read_h264_nalu(fd)

                        fd.sapunit()
                case 0xbe:
                    data["type"] = "Padding"
                    data["blob"] = chew(fd, blob_mode=True)
                case 0xbf:
                    data["type"] = "Navigation stream"
                    data["blob"] = chew(fd, blob_mode=True)
                case 0x180 | 0x181 | 0x182 | 0x183 | 0x184 | 0x185 | 0x186 | 0x187:
                    data["type"] = "AC-3 stream"

                    ranges = utils.expand_ranges(secrets.get_parameter("0", data, "ranges"), 0, None)

                    data["frames"] = {}
                    if ranges is None:
                        i = 0
                        while fd.available():
                            count = fd.ru8()
                            fd.skip(fd.ru16() - 1)

                            data["frames"][i] = []
                            for j in range(0, count):
                                data["frames"][i].append(FFMpreg.read_ac3_frame(fd))

                            i += 1
                    else:
                        i = 0
                        m = max(ranges)
                        while i <= m:
                            count = fd.ru8()
                            fd.skip(fd.ru16() - 1)

                            frames = []
                            for j in range(0, count):
                                frames.append(FFMpreg.read_ac3_frame(fd))

                            if i in ranges:
                                data["frames"][i] = frames

                            i += 1
                case 0xc0:
                    data["type"] = "MP2/MP3 stream"

                    ranges = utils.expand_ranges(secrets.get_parameter("0", data, "ranges"), 0, None)

                    data["frames"] = {}
                    if ranges is None:
                        i = 0
                        while fd.available():
                            data["frames"][i] = FFMpreg.read_mp3_frame(fd)
                            i += 1
                    else:
                        i = 0
                        m = max(ranges)
                        while i <= m:
                            frame = FFMpreg.read_mp3_frame(fd)

                            if i in ranges:
                                data["frames"][i] = frame

                            i += 1
                case _:
                    data["blob"] = chew(fd)
                    data["unknown"] = True

        return meta


@module.register
class FlashVideoModule(module.RuminantModule):
    desc = "Flash Video files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(3) == b"FLV"

    def read_amf(self) -> dict:
        amf = {}
        amf["type"] = utils.unraw(
            self.buf.ru8(), 1, {0x00: "Number", 0x01: "Boolean", 0x02: "String", 0x03: "Object", 0x08: "ECMA Array"}, True
        )

        match amf["type"]:
            case "String":
                amf["value"] = self.buf.rs(self.buf.ru16())
            case "ECMA Array":
                amf["value"] = {}
                amf["value"]["approximate-count"] = self.buf.ru32()
                amf["value"]["entries"] = []

                while self.buf.hasunit():
                    entry = {}
                    if self.buf.pu24() == 9:
                        self.buf.skip(3)
                        break

                    entry["key"] = self.buf.rs(self.buf.ru16())
                    entry["value"] = self.read_amf()

                    amf["value"]["entries"].append(entry)
            case "Number":
                amf["value"] = self.buf.rf64()
            case "Boolean":
                amf["value"] = bool(self.buf.ru8())
            case "Object":
                amf["value"] = []

                while self.buf.hasunit():
                    entry = {}
                    if self.buf.pu24() == 9:
                        self.buf.skip(3)
                        break

                    entry["key"] = self.buf.rs(self.buf.ru16())
                    entry["value"] = self.read_amf()

                    amf["value"].append(entry)
            case _:
                self.buf.skip(self.buf.unit or 0)
                amf["unknown"] = True

        return amf

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "flv"

        self.buf.skip(3)
        meta["version"] = self.buf.ru8()
        meta["flags"] = utils.unpack_flags(self.buf.ru8(), ((0, "video-present"), (2, "audio-present")))
        meta["data-offset"] = self.buf.ru32()

        self.buf.seek(meta["data-offset"])
        meta["prev-tag-size0"] = self.buf.ru32()

        codecs: dict = {}

        meta["tags"] = []
        while self.buf.hasunit():
            tag = {}
            tag["type"] = utils.unraw(self.buf.ru8(), 1, {0x08: "audio", 0x09: "video", 0x12: "script"}, True)
            tag["data-size"] = self.buf.ru24()
            tag["timestamp"] = self.buf.ru24()
            tag["timestamp"] |= self.buf.ru8() << 24
            tag["stream-id"] = self.buf.ru24()

            self.buf.pasunit(tag["data-size"])

            match tag["type"]:
                case "audio":
                    key = (tag["stream-id"], tag["type"])
                    if key not in codecs:
                        codecs[key] = {}

                        tmp = self.buf.ru8()
                        codecs[key]["codec"] = utils.unraw(
                            tmp >> 4,
                            1,
                            {
                                0x00: "PCM",
                                0x01: "ADPCM",
                                0x02: "MP3",
                                0x03: "PCMLE",
                                0x04: "Nellymoser 16 kHz mono",
                                0x05: "Nellymoser 8 kHz mono",
                                0x06: "Nellymoser",
                                0x07: "G.711 A-law logarithmic PCM",
                                0x08: "G.711 mu-law logarithmic PCM",
                                0x09: "Opus",
                                0x0a: "AAC",
                                0x0b: "Speex",
                                0x0e: "MP3 8 kHz",
                            },
                            True,
                        )
                        codecs[key]["samples"] = []
                    else:
                        self.buf.skip(1)

                    codecs[key]["samples"].append((self.buf.tell(), self.buf.unit, tmp))
                case "video":
                    key = (tag["stream-id"], tag["type"])

                    tmp = self.buf.ru8()
                    if tmp & 0x80:
                        codec = self.buf.rs(4)
                    else:
                        codec = utils.unraw(
                            tmp & 0x0f,
                            1,
                            {
                                0x02: "H.263",
                                0x03: "Screen video",
                                0x04: "VP6",
                                0x05: "VP6 with alpha",
                                0x06: "Screen video v2",
                                0x07: "H.264",
                            },
                            True,
                        )

                    if tmp & 0b01110000 == 0b1010000 and tmp & 0b00001111 != 0b00000100:
                        self.buf.skip(1)

                    if key not in codecs:
                        codecs[key] = {}
                        codecs[key]["codec"] = codec
                        codecs[key]["samples"] = []

                    codecs[key]["samples"].append((self.buf.tell(), self.buf.unit, tmp))
                case "script":
                    tag["payload"] = []
                    while self.buf.hasunit():
                        tag["payload"].append(self.read_amf())
                case _:
                    with self.buf.subunit():
                        tag["blob"] = chew(self.buf, blob_mode=True)

            self.buf.sapunit()
            tag["prev-tag-size"] = self.buf.ru32()
            meta["tags"].append(tag)

        with self.buf:
            meta["streams"] = []
            for key, codec in codecs.items():
                stream = {}
                stream["codec"] = codec["codec"]
                stream["samples"] = {}

                ranges = utils.expand_ranges(secrets.get_parameter("0", stream, "ranges"), 0, len(codec["samples"]) - 1) or []

                for i in ranges:
                    self.buf.seek(codec["samples"][i][0])
                    self.buf.pasunit(codec["samples"][i][1])

                    sample: list | dict

                    match key[1]:
                        case "audio":
                            match stream["codec"]:
                                case "MP3":
                                    sample = []
                                    while self.buf.hasunit():
                                        sample.append(FFMpreg.read_mp3_frame(self.buf))
                                case _:
                                    with self.buf.subunit():
                                        sample = chew(self.buf, blob_mode=True)
                        case "video":
                            sample = {}

                            match stream["codec"]:
                                case "H.263":
                                    sample["packets"] = []
                                    while self.buf.hasunit():
                                        sample["packets"].append(FFMpreg.read_mpeg4p2_packet(self.buf))
                                case "H.264":
                                    if codec["samples"][i][2] & 0x80:
                                        packet_type = codec["samples"][i][2] & 0x0f
                                    else:
                                        packet_type = self.buf.ru8()

                                    sample["type"] = utils.unraw(
                                        packet_type, 1, {0x00: "SequenceStart", 0x01: "CodedFrames", 0x02: "EOS"}, True
                                    )
                                    if sample["type"] in ("SequenceStart", "CodedFrames"):
                                        sample["composition-time"] = self.buf.ru24()

                                    match sample["type"]:
                                        case "SequenceStart":
                                            sample["configuration-version"] = self.buf.ru8()
                                            sample["avc-profile-indication"] = self.buf.ru8()
                                            sample["profile-compatibility"] = self.buf.ru8()
                                            sample["avc-level-indication"] = self.buf.ru8()
                                            sample["reserved1"] = self.buf.rb(6)
                                            sample["length-size-minus-one"] = self.buf.rb(2)
                                            codec["prefix-length"] = sample["length-size-minus-one"] + 1

                                            sample["reserved2"] = self.buf.rb(3)
                                            sample["sequence-parameter-set-count"] = self.buf.rb(5)
                                            sample["sequence-parameter-sets"] = []
                                            for i in range(0, sample["sequence-parameter-set-count"]):
                                                self.buf.pasunit(self.buf.ru16())
                                                sample["sequence-parameter-sets"].append(FFMpreg.read_h264_nalu(self.buf))
                                                self.buf.sapunit()

                                            sample["picture-parameter-set-count"] = self.buf.ru8()
                                            sample["picture-parameter-sets"] = []
                                            for i in range(0, sample["picture-parameter-set-count"]):
                                                self.buf.pasunit(self.buf.ru16())
                                                sample["picture-parameter-sets"].append(FFMpreg.read_h264_nalu(self.buf))
                                                self.buf.sapunit()

                                            if sample["avc-profile-indication"] not in (66, 77, 88):
                                                sample["reserved3"] = self.buf.rb(6)
                                                sample["chroma-format"] = self.buf.rb(2)
                                                sample["reserved4"] = self.buf.rb(5)
                                                sample["bit-depth-luma-minus-eight"] = self.buf.rb(3)
                                                sample["reserved5"] = self.buf.rb(5)
                                                sample["bit-depth-chroma-minus-eight"] = self.buf.rb(3)

                                                if self.buf.hasunit():
                                                    sample["picture-parameter-set-ext-count"] = self.buf.ru8()
                                                    sample["picture-parameter-set-exts"] = []
                                                    for i in range(0, sample["picture-parameter-set-ext-count"]):
                                                        self.buf.pasunit(self.buf.ru16())
                                                        sample["picture-parameter-set-exts"].append(
                                                            FFMpreg.read_h264_nalu(self.buf)
                                                        )
                                                        self.buf.sapunit()
                                        case "CodedFrames":
                                            sample["nalus"] = []
                                            while self.buf.hasunit():
                                                self.buf.pasunit(
                                                    int.from_bytes(self.buf.read(codec.get("prefix-length", 4)), "big")
                                                )

                                                sample["nalus"].append(FFMpreg.read_h264_nalu(self.buf))

                                                self.buf.sapunit()
                                        case _:
                                            with self.buf.subunit():
                                                sample["blob"] = chew(self.buf, blob_mode=True)
                                case "hvc1" | "hev1":
                                    if codec["samples"][i][2] & 0x80:
                                        packet_type = codec["samples"][i][2] & 0x0f
                                    else:
                                        packet_type = self.buf.ru8()

                                    sample["type"] = utils.unraw(
                                        packet_type,
                                        1,
                                        {0x00: "SequenceStart", 0x01: "CodedFrames", 0x02: "EOS", 0x03: "CodedFramesX"},
                                        True,
                                    )

                                    if sample["type"] in ("SequenceStart", "CodedFrames"):
                                        sample["composition-time"] = self.buf.ru24()

                                    match sample["type"]:
                                        case "SequenceStart":
                                            version = self.buf.ru8()
                                            sample["version"] = version

                                            sample["general-profile-space"] = self.buf.rb(2)
                                            sample["general-tier-flag"] = self.buf.rb(1)
                                            sample["general-profile-idc"] = self.buf.rb(5)

                                            sample["profile-compatibility-flags"] = self.buf.ru32()
                                            sample["constraint-indicator-flags"] = self.buf.ru48()
                                            sample["level-idc"] = self.buf.ru8()
                                            sample["min-spatial-segmentation-idc"] = self.buf.ru16()
                                            sample["parallelism-type"] = self.buf.ru8()
                                            sample["chroma-format"] = self.buf.ru8()
                                            sample["bit-depth-luma-minus-eight"] = self.buf.ru8()
                                            sample["bit-depth-chroma-minus-eight"] = self.buf.ru8()
                                            sample["avg-frame-rate"] = self.buf.rfp16()

                                            sample["constant-frame-rate"] = self.buf.rb(2)
                                            sample["num-temporal-layers"] = self.buf.rb(3)
                                            sample["temporal-id-nested"] = self.buf.rb(1)
                                            sample["length-size-minus-one"] = self.buf.rb(2)
                                            codec["prefix-length"] = sample["length-size-minus-one"] + 1

                                            sample["array-count"] = self.buf.ru8()

                                            sample["arrays"] = []
                                            for i in range(0, sample["array-count"]):
                                                array = {}
                                                array["array-completeness"] = self.buf.rb(1)
                                                array["reserved"] = self.buf.rb(1)
                                                array["nal-unit-type"] = utils.unraw(
                                                    self.buf.rb(6),
                                                    1,
                                                    FFMpreg.H265_NAL_UNIT_TYPES,
                                                    True,
                                                )
                                                array["nalu-count"] = self.buf.ru16()
                                                array["nalus"] = []
                                                for j in range(0, array["nalu-count"]):
                                                    entry: dict = {}
                                                    entry["nalu-length"] = self.buf.ru16()

                                                    self.buf.pasunit(entry["nalu-length"])

                                                    entry["nalu"] = FFMpreg.read_h265_nalu(self.buf)

                                                    self.buf.sapunit()

                                                    array["nalus"].append(entry)

                                                sample["arrays"].append(array)
                                        case "CodedFrames" | "CodedFramesX":
                                            sample["nalus"] = []
                                            while self.buf.hasunit():
                                                self.buf.pasunit(
                                                    int.from_bytes(self.buf.read(codec.get("prefix-length", 4)), "big")
                                                )

                                                sample["nalus"].append(FFMpreg.read_h265_nalu(self.buf))

                                                self.buf.sapunit()
                                        case _:
                                            with self.buf.subunit():
                                                sample["blob"] = chew(self.buf, blob_mode=True)
                                case "av01":
                                    if codec["samples"][i][2] & 0x80:
                                        packet_type = codec["samples"][i][2] & 0x0f
                                    else:
                                        packet_type = self.buf.ru8()

                                    sample["type"] = utils.unraw(
                                        packet_type,
                                        1,
                                        {
                                            0x00: "SequenceStart",
                                            0x01: "CodedFrames",
                                            0x02: "EOS",
                                            0x03: "CodedFramesX",
                                            0x04: "Metadata",
                                        },
                                        True,
                                    )

                                    match sample["type"]:
                                        case "SequenceStart":
                                            temp = self.buf.ru8()
                                            sample["version"] = temp & 0x7f
                                            temp = self.buf.ru8()
                                            sample["seq-profile"] = temp >> 5
                                            sample["seq-level-idx-0"] = temp & 0x1f
                                            temp = self.buf.ru8()
                                            sample["seq-tier-0"] = bool(temp & 0x80)
                                            sample["high-bitdepth"] = bool(temp & 0x40)
                                            sample["twelve-bit"] = bool(temp & 0x20)
                                            sample["monochrome"] = bool(temp & 0x10)
                                            sample["chroma-subsampling-x"] = bool(temp & 0x08)
                                            sample["chroma-subsampling-y"] = bool(temp & 0x04)
                                            sample["chroma-sample-position"] = temp & 0x03
                                            temp = self.buf.ru8()
                                            sample["reserved"] = temp >> 5
                                            sample["initial-presentation-delay-present"] = bool(temp & 0x10)
                                            sample["initial-presentation-delay-minus-one"] = temp & 0x0f
                                            sample["obus"] = []
                                            while self.buf.hasunit():
                                                sample["obus"].append(FFMpreg.read_av1_obu(self.buf))
                                        case "CodedFrames" | "CodedFramesX":
                                            sample["obus"] = []
                                            while self.buf.hasunit():
                                                sample["obus"].append(FFMpreg.read_av1_obu(self.buf))
                                        case "Metadata":
                                            sample["objects"] = []
                                            while self.buf.hasunit():
                                                sample["objects"].append(self.read_amf())
                                        case _:
                                            with self.buf.subunit():
                                                sample["blob"] = chew(self.buf, blob_mode=True)
                                case "vp09":
                                    if codec["samples"][i][2] & 0x80:
                                        packet_type = codec["samples"][i][2] & 0x0f
                                    else:
                                        packet_type = self.buf.ru8()

                                    sample["type"] = utils.unraw(
                                        packet_type,
                                        1,
                                        {
                                            0x00: "SequenceStart",
                                            0x01: "CodedFrames",
                                            0x02: "EOS",
                                            0x03: "CodedFramesX",
                                            0x04: "Metadata",
                                        },
                                        True,
                                    )

                                    match sample["type"]:
                                        case "SequenceStart":
                                            sample["profile"] = self.buf.ru8()
                                            sample["level"] = self.buf.ru8()
                                            sample["bit-depth"] = self.buf.ru8()
                                            sample["chroma-subsampling"] = self.buf.ru8()
                                            sample["video-full-range-flag"] = self.buf.ru8()
                                            sample["reserved"] = self.buf.rh(3)
                                        case "CodedFrames" | "CodedFramesX":
                                            sample["packets"] = []
                                            while self.buf.hasunit():
                                                sample["packets"].append(FFMpreg.read_vp9_packet(self.buf))
                                        case _:
                                            with self.buf.subunit():
                                                sample["blob"] = chew(self.buf, blob_mode=True)
                                case _:
                                    with self.buf.subunit():
                                        sample = chew(self.buf, blob_mode=True)

                    self.buf.sapunit()
                    stream["samples"][i] = sample

                meta["streams"].append(stream)

        return meta
