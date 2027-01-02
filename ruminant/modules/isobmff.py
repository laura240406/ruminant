import uuid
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
    desc = "ISO Base Media files.\nThis includes many file formats like MP4, HEIC/HEIF, AVIF or JPEG2000."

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
            length = self.buf.ru64()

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
            atom["data"]["min-spatial-segmentation-idc"] = self.buf.ru16() & 0x0fff
            atom["data"]["parallelism-type"] = self.buf.ru8() & 0x03
            atom["data"]["chroma-format"] = self.buf.ru8() & 0x03
            atom["data"]["bit-depth-luma-minus-eight"] = self.buf.ru8() & 0x07
            atom["data"]["bit-depth-chroma-minus-eight"] = self.buf.ru8() & 0x07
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
            atom["data"]["scheme-version"] = f"{self.buf.ru16()}.{self.buf.ru16()}"
            if "has-uri" in atom["data"]["flags"]["names"]:
                atom["data"]["uri"] = self.buf.readunit().decode("utf-8")
        elif typ == "tenc":
            version = self.read_version(atom)

            atom["data"]["reserved"] = self.buf.rh(1 if version != 0 else 2)

            if version >= 1:
                atom["data"]["encrypted-blocks-per-pattern"] = self.buf.rb(4)
                atom["data"]["clear-blocks-per-pattern"] = self.buf.rb(4)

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
                atom["data"]["speakers"] = []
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
                desc["coordinates"] = [self.buf.rf32() for j in range(0, 3)]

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
            atom["data"]["bl-signal-compatibility-id"] = utils.unraw(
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
                sub["reserved0"] = self.buf.rb(1)
                sub["asvc"] = self.buf.rb(1)
                sub["bsmod"] = self.buf.rb(3)
                sub["acmod"] = self.buf.rb(3)
                sub["lfeon"] = self.buf.rb(1)
                sub["reserved1"] = self.buf.rb(3)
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
        elif typ[0] == "\x00" or typ in ("wide", "bnum", "lpcm", "beam"):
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
                    + avcC["data"].get("picture-parameter-set-exts", [])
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
                av1C_list = self.get_all(codec["data"]["atoms"], "av1C")
                state = {}
                if av1C_list:
                    for obu in av1C_list[0]["data"].get("obus", []):
                        if obu.get("type") == "SEQUENCE_HEADER":
                            state["seq"] = obu

                if self.get_all(atoms, "ftyp")[0]["data"]["major-brand"] == "avis":
                    data["pictures"] = []
                    for i in range(0, len(sample_to_offset)):
                        picture = []
                        self.buf.seek(sample_to_offset[i])
                        self.buf.pasunit(sample_sizes[i])

                        while self.buf.unit > 0:
                            picture.append(FFMpreg.read_av1_obu(self.buf, state=state))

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
                            obus.append(FFMpreg.read_av1_obu(self.buf, state=state))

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

                state = {}
                for array in hvcC["data"].get("arrays", []):
                    for entry in array.get("nalus", []):
                        nal = entry["nalu"]
                        self.buf.seek(nal["offset"])
                        self.buf.pasunit(entry["nalu-length"])
                        FFMpreg.read_h265_nalu(self.buf, state=state)
                        self.buf.sapunit()

                for index in ranges:
                    self.buf.seek(sample_to_offset[index])
                    self.buf.pasunit(sample_sizes[index])

                    data["samples"][index] = []
                    while self.buf.unit > 0:
                        nalu = {}
                        nalu["length"] = int.from_bytes(self.buf.read(nal_length_size), "big")

                        self.buf.pasunit(nalu["length"])

                        nalu["payload"] = FFMpreg.read_h265_nalu(self.buf, state=state)

                        self.buf.sapunit()

                        data["samples"][index].append(nalu)

                    self.buf.sapunit()
            case "vvc1":
                vvcC = self.get_all(codec["data"]["atoms"], "vvcC")[0]
                nal_length_size = (vvcC["data"]["length-size-minus-one"] & 0x03) + 1
                data["nal-length-size"] = nal_length_size

                ranges = utils.expand_ranges(secrets.get_parameter("0", data, "ranges"), 0, len(sample_to_offset) - 1)
                data["samples"] = {}

                state = {}
                for array in vvcC["data"].get("arrays", []):
                    for nal in array.get("nalus", []):
                        self.buf.seek(nal["offset"])
                        self.buf.pasunit(nal["length"])
                        FFMpreg.read_h266_nalu(self.buf, state=state)
                        self.buf.sapunit()

                for index in ranges:
                    self.buf.seek(sample_to_offset[index])
                    self.buf.pasunit(sample_sizes[index])

                    data["samples"][index] = []
                    while self.buf.unit > 0:
                        nalu = {}
                        nalu["length"] = int.from_bytes(self.buf.read(nal_length_size), "big")

                        self.buf.pasunit(nalu["length"])

                        nalu["payload"] = FFMpreg.read_h266_nalu(self.buf, state=state)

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
                        match desc["value"]["object-type-indication"]:
                            case "Audio ISO/IEC 11172-3":
                                mode = "mp2/3"
                            case "Visual ISO/IEC 13818-2 Main Profile":
                                mode = "mpeg2"
                            case "Audio ISO/IEC 14496-3 g":
                                mode = "aac"
                            case "Visual ISO/IEC 14496-2 e":
                                mode = "mpeg4p2"
                            case _:
                                if desc["value"]["object-type-indication"].startswith("DTS"):
                                    mode = "dts"

                        for child in desc["value"]["children"]:
                            if child["tag"] == "DecoderSpecificInfo":
                                codec_info = child["value"]

                state = {}
                match mode:
                    case "mpeg2":
                        if "payload" in codec_info:
                            buf = Buf(bytes.fromhex(codec_info["payload"]))
                            codec_info["parsed"] = {}
                            codec_info["parsed"]["packets"] = []

                            for offset, length in FFMpreg.find_start_codes(buf):
                                buf.seek(offset)
                                buf.pasunit(length)

                                codec_info["parsed"]["packets"].append(FFMpreg.read_mpeg2_packet(buf, state=state))

                                buf.sapunit()
                    case "mpeg4p2":
                        if "payload" in codec_info:
                            buf = Buf(bytes.fromhex(codec_info["payload"]))
                            codec_info["parsed"] = {}
                            codec_info["parsed"]["packets"] = []

                            for offset, length in FFMpreg.find_start_codes(buf):
                                buf.seek(offset)
                                buf.pasunit(length)

                                codec_info["parsed"]["packets"].append(FFMpreg.read_mpeg4p2_packet(buf, state=state))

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

                                    data["samples"][index].append(FFMpreg.read_mpeg2_packet(self.buf, state=state))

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

                                    data["samples"][index].append(FFMpreg.read_mpeg4p2_packet(self.buf, state=state))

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

    def process_heif_picture(self, codec, picture) -> None:
        state: dict = {}
        # BOOK New MP4 HEIF handler
        match codec:
            case "av1C":
                picture["obus"] = []
                while picture["buf"].available():
                    picture["obus"].append(FFMpreg.read_av1_obu(picture["buf"], state=state))
            case "hvcC":
                picture["nals"] = []
                while picture["buf"].available():
                    picture["nals"].append(FFMpreg.read_h265_nalu(picture["buf"], state=state))
            case "avcC":
                picture["nals"] = []
                while picture["buf"].available():
                    picture["nals"].append(FFMpreg.read_h264_nalu(picture["buf"], state=state))
            case "vvcC":
                picture["nals"] = []
                while picture["buf"].available():
                    picture["nals"].append(FFMpreg.read_h266_nalu(picture["buf"], state=state))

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
                tlv["value"]["object-type-indication"] = utils.unraw(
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
                        0x68: "Audio ISO/IEC 13818-7 Scalable Sampling Rate Profile",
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
                        tlv["value"]["start-composition-timestamp"] = self.buf.rb(tlv["value"]["timestamp-length"])
            case _:
                tlv["unknown"] = True
                tlv["value"]["payload"] = self.buf.rh(self.buf.unit)

        self.buf.sapunit()

        return tlv
