import struct
import datetime
from .. import module, utils, ruminant_types, secrets
from ..buf import Buf
from ..media import FFMpreg
from . import chew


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
            blocks += self.get(cluster, ["SimpleBlock"]) + self.get(cluster, ["BlockGroup", "Block"])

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
                        size = self.read_vint(signed=last_size is not None)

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
                        state = {}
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

                                entry["nalu"] = FFMpreg.read_h265_nalu(self.buf, state=state)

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

                            nalu["payload"] = FFMpreg.read_h265_nalu(self.buf, state=state)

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
                        state = {}
                        while self.buf.hasunit():
                            parsed["obus"].append(FFMpreg.read_av1_obu(self.buf, state=state))

                        codec_privates[stream["id"]]["parsed"] = parsed
                        self.buf.sapunit()

                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = []
                        while self.buf.hasunit():
                            stream["samples"][index].append(FFMpreg.read_av1_obu(self.buf, state=state))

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
                        state = {}
                        while self.buf.hasunit():
                            parsed["obus"].append(FFMpreg.read_av2_obu(self.buf, state=state))

                        codec_privates[stream["id"]]["parsed"] = parsed
                        self.buf.sapunit()

                    stream["samples"] = {}

                    for index in ranges:
                        self.buf.seek(sample_offsets[stream["id"]][index])
                        self.buf.pasunit(sample_sizes[stream["id"]][index])

                        stream["samples"][index] = []
                        while self.buf.hasunit():
                            stream["samples"][index].append(FFMpreg.read_av2_obu(self.buf, state=state))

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
                        parsed["output-gain"] = self.buf.ri16l() / 256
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
                        state = {}
                        for i in range(0, parsed["array-count"]):
                            array = {}
                            array["completeness"] = self.buf.rb(1)
                            array["reserved"] = self.buf.rb(2)
                            array["type"] = utils.unraw(self.buf.rb(5), 1, FFMpreg.H266_NAL_UNIT_TYPES, True)

                            array["nalu-count"] = self.buf.ru16()
                            array["nalus"] = []
                            for i in range(0, array["nalu-count"]):
                                self.buf.pasunit(self.buf.ru16())

                                array["nalus"].append(FFMpreg.read_h266_nalu(self.buf, state=state))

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

                            nalu["payload"] = FFMpreg.read_h266_nalu(self.buf, state=state)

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
                                    header["blocksize-small"] = 2 ** (temp & 0x0f)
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

                                    a = self.buf.ru24()
                                    b = self.buf.ru24()
                                    header["aspect"] = {
                                        "a": a,
                                        "b": b,
                                        "rational-approximation": a / b if b != 0 else None,
                                    }

                                    header["colorspace"] = self.buf.ru8()
                                    header["pixel-fmt-flags"] = self.buf.ru8()
                                    header["target-bitrate"] = self.buf.ru24()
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
                    state = {}
                    if stream["id"] in codec_privates:
                        with self.buf:
                            self.buf.seek(codec_privates[stream["id"]]["data-offset"])
                            self.buf.pasunit(codec_privates[stream["id"]]["length"])

                            parsed["packets"] = []
                            for offset, length in FFMpreg.find_start_codes(self.buf):
                                self.buf.seek(offset)
                                self.buf.pasunit(length)

                                parsed["packets"].append(FFMpreg.read_mpeg2_packet(self.buf, state=state))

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

                            stream["samples"][index].append(FFMpreg.read_mpeg2_packet(self.buf, state=state))

                            self.buf.sapunit()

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
                        state = {}
                        for offset, length in FFMpreg.find_start_codes(self.buf):
                            self.buf.seek(offset)
                            self.buf.pasunit(length)

                            parsed["packets"].append(FFMpreg.read_mpeg4p2_packet(self.buf, state=state))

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

                            stream["samples"][index].append(FFMpreg.read_mpeg4p2_packet(self.buf, state=state))

                            self.buf.sapunit()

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
            packet["data"]["blocksize-small"] = 2 ** (temp & 0x0f)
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
            packet["data"]["output-gain"] = buf.ri16l() / 256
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

            a = buf.ru24()
            b = buf.ru24()
            packet["data"]["aspect"] = {
                "a": a,
                "b": b,
                "rational-approximation": a / b if b != 0 else None,
            }

            packet["data"]["colorspace"] = buf.ru8()
            packet["data"]["pixel-fmt-flags"] = buf.ru8()
            packet["data"]["target-bitrate"] = buf.ru24()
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
            return buf.peek(1) == b"\x47" and buf.peek(189)[-1] != 0x47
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
                    desc["type"] = "Subtitling Descriptor"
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
                self.buf.peek(peek_width)[-1] != 0x47 and self.buf.available() > 16 and self.buf.peek(17)[-1] == 0x47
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

                            chunk["header"]["stream-id"] = utils.unraw(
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
                        state: dict = {}
                        for offset, length in FFMpreg.find_start_codes(buf):
                            buf.seek(offset)
                            buf.pasunit(length)

                            sample["nalus"].append(FFMpreg.read_h264_nalu(buf, state=state))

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
                        state = {}
                        for offset, length in FFMpreg.find_start_codes(buf):
                            buf.seek(offset)
                            buf.pasunit(length)

                            sample["nalus"].append(FFMpreg.read_h265_nalu(buf, state=state))

                            buf.sapunit()
                    case 15:
                        sample["frames"] = []
                        while buf.hasunit():
                            sample["frames"].append(FFMpreg.read_aac_frame(buf))
                    case 21:
                        sample["tag"] = chew(Buf(ess[index]["blob"][ess[index]["header"]["length"] :]))
                    case 2:
                        sample["packets"] = []
                        state = {}
                        for offset, length in FFMpreg.find_start_codes(buf):
                            buf.seek(offset)
                            buf.pasunit(length)

                            sample["packets"].append(FFMpreg.read_mpeg2_packet(buf, state=state))

                            buf.sapunit()
                    case 209:
                        sample["packets"] = []
                        while buf.hasunit():
                            sample["packets"].append(FFMpreg.read_dirac_packet(buf))
                    case 51:
                        sample["nalus"] = []
                        state = {}
                        for offset, length in FFMpreg.find_start_codes(buf):
                            buf.seek(offset)
                            buf.pasunit(length)

                            sample["nalus"].append(FFMpreg.read_h266_nalu(buf, state=state))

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
                                case "Subtitling Descriptor":
                                    mode = "sub"
                                case "AC-3 Descriptor":
                                    mode = "ac-3"
                                case "Registration Descriptor":
                                    match desc.get("data", {}).get("type"):
                                        case "AC-3":
                                            mode = "ac-3"

                        if (
                            mode is None
                            and ess[index]["header"]["stream-id"] == "Private stream 1"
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
                        state = {}

                        if csd.startswith((b"\x00\x00\x01", b"\x00\x00\x00\x01")):
                            stream["codec-data"] = {
                                "nalus": read_start_code_units(csd, lambda b: FFMpreg.read_h265_nalu(b, state=state))
                            }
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
                                    entry["nalu"] = FFMpreg.read_h265_nalu(csd_buf, state=state)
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
                                    nalu["payload"] = FFMpreg.read_h265_nalu(sample_buf, state=state)
                                    sample_buf.sapunit()
                                    nalus.append(nalu)
                                stream["samples"][index] = {"nalus": nalus}
                            else:
                                stream["samples"][index] = {
                                    "nalus": read_start_code_units(
                                        sample_data, lambda b: FFMpreg.read_h265_nalu(b, state=state)
                                    )
                                }
                    case "VVC1" | "H266" | "VVI1":
                        state = {}
                        if csd:
                            stream["codec-data"] = {
                                "nalus": read_start_code_units(csd, lambda b: FFMpreg.read_h266_nalu(b, state=state))
                            }
                        stream["samples"] = {
                            index: {
                                "nalus": read_start_code_units(
                                    bytes(samples[index]), lambda b: FFMpreg.read_h266_nalu(b, state=state)
                                )
                            }
                            for index in get_ranges(stream, len(samples))
                        }
                    case "MPEG2" | "MPG2" | "MP2V" | "MMES":
                        state = {}
                        if csd:
                            stream["codec-data"] = {
                                "packets": read_start_code_units(csd, lambda b: FFMpreg.read_mpeg2_packet(b, state=state))
                            }
                        stream["samples"] = {
                            index: {
                                "packets": read_start_code_units(
                                    bytes(samples[index]), lambda b: FFMpreg.read_mpeg2_packet(b, state=state)
                                )
                            }
                            for index in get_ranges(stream, len(samples))
                        }
                    case "MP4V" | "MP42" | "MP43" | "MP4S" | "M4S2" | "DIVX" | "DX50" | "XVID" | "FMP4":
                        state = {}
                        if csd:
                            stream["codec-data"] = {
                                "packets": read_start_code_units(csd, lambda b: FFMpreg.read_mpeg4p2_packet(b, state=state))
                            }
                        stream["samples"] = {
                            index: {
                                "packets": read_start_code_units(
                                    bytes(samples[index]), lambda b: FFMpreg.read_mpeg4p2_packet(b, state=state)
                                )
                            }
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
                        state = {}
                        if csd:
                            stream["codec-data"] = {"obus": read_all_units(csd, lambda b: FFMpreg.read_av1_obu(b, state=state))}
                        stream["samples"] = {
                            index: {
                                "obus": read_all_units(bytes(samples[index]), lambda b: FFMpreg.read_av1_obu(b, state=state))
                            }
                            for index in get_ranges(stream, len(samples))
                        }
                    case "AV02":
                        state = {}
                        if csd:
                            stream["codec-data"] = {"obus": read_all_units(csd, lambda b: FFMpreg.read_av2_obu(b, state=state))}
                        stream["samples"] = {
                            index: {
                                "obus": read_all_units(bytes(samples[index]), lambda b: FFMpreg.read_av2_obu(b, state=state))
                            }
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
                                "output-gain": csd_buf.ri16l() / 256,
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
                            shape["reserved"] = self.buf.rb(1)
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
                state: dict = {}
                for i in range(0, meta["frame-count"]):
                    if self.buf.available() < 12:
                        break
                    length = self.buf.ru32l()
                    self.buf.skip(8)

                    if i in ranges:
                        self.buf.pasunit(length)

                        meta["samples"][i] = []
                        while self.buf.hasunit():
                            meta["samples"][i].append(FFMpreg.read_av1_obu(self.buf, state=state))

                        self.buf.sapunit()
                    else:
                        self.buf.skip(length)
            case "AV02":
                ranges = utils.expand_ranges(secrets.get_parameter("0", meta, "ranges"), 0, meta["frame-count"] - 1) or []

                meta["samples"] = {}
                state = {}
                for i in range(0, meta["frame-count"]):
                    if self.buf.available() < 12:
                        break
                    length = self.buf.ru32l()
                    self.buf.skip(8)

                    if i in ranges:
                        self.buf.pasunit(length)

                        meta["samples"][i] = []
                        while self.buf.hasunit():
                            meta["samples"][i].append(FFMpreg.read_av2_obu(self.buf, state=state))

                        self.buf.sapunit()
                    else:
                        self.buf.skip(length)
            case "VP90":
                ranges = utils.expand_ranges(secrets.get_parameter("0", meta, "ranges"), 0, meta["frame-count"] - 1) or []

                meta["samples"] = {}
                for i in range(0, meta["frame-count"]):
                    if self.buf.available() < 12:
                        break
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
                    if self.buf.available() < 12:
                        break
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
                                        sample["composition-time"] = self.buf.ri24()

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
                                            for _ in range(0, sample["sequence-parameter-set-count"]):
                                                self.buf.pasunit(self.buf.ru16())
                                                sample["sequence-parameter-sets"].append(
                                                    FFMpreg.read_h264_nalu(self.buf, state=codec.setdefault("state", {}))
                                                )
                                                self.buf.sapunit()

                                            sample["picture-parameter-set-count"] = self.buf.ru8()
                                            sample["picture-parameter-sets"] = []
                                            for _ in range(0, sample["picture-parameter-set-count"]):
                                                self.buf.pasunit(self.buf.ru16())
                                                sample["picture-parameter-sets"].append(
                                                    FFMpreg.read_h264_nalu(self.buf, state=codec.setdefault("state", {}))
                                                )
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
                                                    for _ in range(0, sample["picture-parameter-set-ext-count"]):
                                                        self.buf.pasunit(self.buf.ru16())
                                                        sample["picture-parameter-set-exts"].append(
                                                            FFMpreg.read_h264_nalu(
                                                                self.buf, state=codec.setdefault("state", {})
                                                            )
                                                        )
                                                        self.buf.sapunit()
                                        case "CodedFrames":
                                            sample["nalus"] = []
                                            while self.buf.hasunit():
                                                self.buf.pasunit(
                                                    int.from_bytes(self.buf.read(codec.get("prefix-length", 4)), "big")
                                                )

                                                sample["nalus"].append(
                                                    FFMpreg.read_h264_nalu(self.buf, state=codec.setdefault("state", {}))
                                                )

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

                                    if sample["type"] == "CodedFrames":
                                        sample["composition-time"] = self.buf.ri24()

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
                                            for _ in range(0, sample["array-count"]):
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

                                                    entry["nalu"] = FFMpreg.read_h265_nalu(
                                                        self.buf, state=codec.setdefault("state", {})
                                                    )

                                                    self.buf.sapunit()

                                                    array["nalus"].append(entry)

                                                sample["arrays"].append(array)
                                        case "CodedFrames" | "CodedFramesX":
                                            sample["nalus"] = []
                                            while self.buf.hasunit():
                                                self.buf.pasunit(
                                                    int.from_bytes(self.buf.read(codec.get("prefix-length", 4)), "big")
                                                )

                                                sample["nalus"].append(
                                                    FFMpreg.read_h265_nalu(self.buf, state=codec.setdefault("state", {}))
                                                )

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
                                                sample["obus"].append(
                                                    FFMpreg.read_av1_obu(self.buf, state=codec.setdefault("state", {}))
                                                )
                                        case "CodedFrames" | "CodedFramesX":
                                            sample["obus"] = []
                                            while self.buf.hasunit():
                                                sample["obus"].append(
                                                    FFMpreg.read_av1_obu(self.buf, state=codec.setdefault("state", {}))
                                                )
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
