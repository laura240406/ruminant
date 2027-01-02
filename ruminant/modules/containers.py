from . import chew
from .. import module, utils, constants, secrets, ruminant_types
from ..buf import Buf
from ..media import FFMpreg
import tempfile
import datetime
from typing import Any, cast


@module.register
class ZipModule(module.RuminantModule):
    desc = "ZIP files.\nThis includes file formats that use ZIP files as a container like e.g. DOCX or JAR files."

    CRC_TABLE = [0] * 256
    for i in range(256):
        c = i
        for _ in range(8):
            if c & 1:
                c = (c >> 1) ^ 0xedb88320
            else:
                c >>= 1
        CRC_TABLE[i] = c

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"\x50\x4b\x03\x04"

    def to_timestamp(self, dos_date, dos_time):
        return datetime.datetime(
            ((dos_date >> 9) & 0x7f) + 1980,
            (dos_date >> 5) & 0x0f,
            dos_date & 0x1f,
            dos_time >> 11,
            (dos_time >> 5) & 0x3f,
            (dos_time & 0x1f) * 2,
        ).isoformat()

    def read_single_signature(self):
        signature = {}
        self.buf.pasunit(self.buf.ru32l())

        signature["algorithm"] = utils.unraw(
            self.buf.ru32l(),
            4,
            constants.APK_SIGNATURE_ALGORITHMS,
            True,
        )
        signature["signature"] = self.buf.rh(self.buf.ru32l())

        self.buf.sapunit()
        return signature

    def read_signature_sequence(self):
        signatures = []

        self.buf.pasunit(self.buf.ru32l())

        while self.buf.hasunit():
            signatures.append(self.read_single_signature())

        self.buf.sapunit()
        return signatures

    def read_attribute(self, small=False):
        entry = {}
        entry["length"] = self.buf.ru64l() if not small else self.buf.ru32l()
        entry["type"] = None
        entry["payload"] = {}

        self.buf.pasunit(entry["length"])

        typ = self.buf.ru32l()
        match typ:
            case 0x7109871a | 0xf05368c0:
                v3 = typ == 0xf05368c0
                entry["type"] = f"APK signature scheme {'v3' if v3 else 'v2'}"

                entry["payload"]["signers"] = []
                self.buf.pasunit(self.buf.ru32l())

                while self.buf.hasunit():
                    signer = {}
                    self.buf.pasunit(self.buf.ru32l())

                    signer["signed-data"] = {}
                    self.buf.pasunit(self.buf.ru32l())

                    signer["signed-data"]["digests"] = []
                    self.buf.pasunit(self.buf.ru32l())

                    while self.buf.hasunit():
                        digest = {}
                        self.buf.pasunit(self.buf.ru32l())

                        digest["algorithm"] = utils.unraw(
                            self.buf.ru32l(),
                            4,
                            constants.APK_SIGNATURE_ALGORITHMS,
                            True,
                        )

                        digest["digest"] = self.buf.rh(self.buf.ru32l())

                        self.buf.sapunit()
                        signer["signed-data"]["digests"].append(digest)

                    # digests
                    self.buf.sapunit()

                    signer["signed-data"]["certificates"] = []
                    self.buf.pasunit(self.buf.ru32l())
                    while self.buf.hasunit():
                        signer["signed-data"]["certificates"].append(utils.read_der(Buf(self.buf.read(self.buf.ru32l()))))

                    # certificates
                    self.buf.sapunit()

                    if v3:
                        signer["signed-data"]["min-sdk"] = self.buf.ru32l()
                        signer["signed-data"]["max-sdk"] = self.buf.ru32l()

                    signer["signed-data"]["additional-attributes"] = []
                    self.buf.pasunit(self.buf.ru32l())

                    while self.buf.hasunit():
                        attribute = {}
                        self.buf.pasunit(self.buf.ru32l())

                        key = self.buf.ru32l()
                        attribute["key"] = None
                        attribute["value"] = {}

                        match key:
                            case 0xbeeff00d:
                                attribute["key"] = "Stripping Protection"
                                attribute["value"]["signed-with-version"] = self.buf.ru32l()
                            case _:
                                attribute["key"] = f"Unknown (0x{hex(key)[2:].zfill(8)})"
                                attribute["value"]["hex"] = self.buf.rh(self.buf.unit)

                        self.buf.sapunit()
                        signer["signed-data"]["additional-attributes"].append(attribute)

                    # additional attributes
                    self.buf.sapunit()

                    # signed data
                    self.buf.sapunit()

                    if v3:
                        signer["min-sdk"] = self.buf.ru32l()
                        signer["max-sdk"] = self.buf.ru32l()

                    signer["signatures"] = self.read_signature_sequence()

                    signer["public-key"] = utils.read_der(Buf(self.buf.read(self.buf.ru32l())))

                    # signer
                    self.buf.sapunit()
                    entry["payload"]["signers"].append(signer)

                self.buf.sapunit()
            case 0x42726577:
                entry["type"] = "Padding"
                with self.buf.subunit():
                    entry["payload"]["blob"] = chew(self.buf)
            case 0x504b4453:
                entry["type"] = "Dependency Info Block"
                with self.buf.subunit():
                    entry["payload"]["blob"] = chew(self.buf, blob_mode=True)
            case 0x6dff800d:
                entry["type"] = "Source Stamp Block"
                entry["payload"]["size"] = self.buf.ru32l()
                self.buf.pasunit(entry["payload"]["size"])

                entry["payload"]["entries"] = []
                while self.buf.hasunit():
                    ntry = {}
                    ntry["size"] = self.buf.ru32l()
                    ntry["type"] = "Unknown"
                    ntry["payload"] = {}

                    self.buf.pasunit(ntry["size"])

                    match len(entry["payload"]["entries"]):
                        case 0:
                            ntry["type"] = "Certificate"
                            ntry["payload"] = utils.read_der(self.buf)
                        case 1:
                            ntry["type"] = "Multiple Signatures"
                            ntry["payload"]["signatures"] = []

                            while self.buf.hasunit():
                                sig = {}
                                sig["size"] = self.buf.ru32l()

                                self.buf.pasunit(sig["size"])

                                sig["id"] = self.buf.ru32l()
                                sig["signatures"] = self.read_signature_sequence()

                                self.buf.sapunit()
                                ntry["payload"]["signatures"].append(sig)
                        case 2:
                            ntry["type"] = "Attributes"
                            ntry["payload"]["size"] = self.buf.ru32l()

                            self.buf.pasunit(ntry["payload"]["size"])

                            ntry["payload"]["entries"] = []
                            while self.buf.hasunit():
                                ntry["payload"]["entries"].append(self.read_attribute(True))

                            self.buf.sapunit()
                        case 3:
                            ntry["type"] = "Single Signature"
                            ntry["payload"] = self.read_single_signature()
                        case _:
                            with self.buf.subunit():
                                ntry["payload"] = chew(self.buf, blob_mode=True)

                    self.buf.sapunit()
                    entry["payload"]["entries"].append(ntry)

                self.buf.sapunit()
            case 0xe43c5946:
                entry["type"] = "Build Time"
                entry["payload"]["time"] = utils.unix_to_date(self.buf.ru64l())
            case _:
                entry["type"] = f"Unknown (0x{hex(typ)[2:].zfill(8)})"

                with self.buf.subunit():
                    entry["payload"]["blob"] = chew(self.buf, blob_mode=True)

        self.buf.sapunit()
        return entry

    def crc32_update(self, crc, byte):
        return (self.CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >> 8)) & 0xffffffff

    def kdf(self, passwd):
        passwd = passwd.encode("utf-8")

        K0 = 305419896
        K1 = 591751049
        K2 = 878082192

        for b in passwd:
            K0 = self.crc32_update(K0, b)
            K1 = (K1 + (K0 & 0xff)) & 0xffffffff
            K1 = (K1 * 134775813 + 1) & 0xffffffff
            K2 = self.crc32_update(K2, (K1 >> 24) & 0xff)

        return K0, K1, K2

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "zip"

        self.buf.search(b"\x50\x4b\x05\x06")

        self.buf.skip(4)
        meta["eocd"] = {}
        meta["eocd"]["disc-count"] = self.buf.ru16l()
        meta["eocd"]["central-directory-first-disk"] = self.buf.ru16l()
        meta["eocd"]["central-directory-local-count"] = self.buf.ru16l()
        meta["eocd"]["central-directory-global-count"] = self.buf.ru16l()
        meta["eocd"]["central-directory-size"] = self.buf.ru32l()
        meta["eocd"]["central-directory-offset"] = self.buf.ru32l()
        meta["eocd"]["comment"] = self.buf.rs(self.buf.ru16l())
        eof = self.buf.tell()

        self.buf.seek(meta["eocd"]["central-directory-offset"])

        meta["key"] = None
        meta["files"] = []
        tar = utils.TreeOutputter.request(meta)
        while self.buf.pu32() == 0x504b0102:
            self.buf.skip(4)

            file: dict = {}
            file["meta"] = {}
            temp = self.buf.ru16l()
            file["meta"]["version-producer"] = {
                "platform": utils.unraw(
                    temp >> 8,
                    1,
                    {
                        0x00: "MS-DOS / FAT",
                        0x03: "Unix",
                        0x0a: "Windows NTFS",
                        0x0b: "MVS",
                        0x0f: "Mac OS",
                        0x19: "macOS (Unix)",
                    },
                    True,
                ),
                "pkzip-version": f"{(temp & 0xff) // 10}.{(temp & 0xff) % 10}",
            }
            temp = self.buf.ru16l()
            file["meta"]["version-needed"] = f"{(temp & 0xff) // 10}.{(temp & 0xff) % 10}"
            file["meta"]["general-flags"] = utils.unpack_flags(
                self.buf.ru16l(),
                (
                    (0, "encrypted"),
                    (1, "compression option 1"),
                    (2, "compression option 2"),
                    (3, "data-descriptor-present"),
                    (4, "enhanced deflation"),
                    (5, "compressed patched data"),
                    (6, "strong encryption"),
                    (8, "utf8"),
                    (9, "local header values masked"),
                ),
            )
            file["meta"]["compression-method"] = utils.unraw(self.buf.ru16l(), 2, constants.ZIP_COMPRESSION_ALGORITHMS, True)
            file["meta"]["modification-time"] = self.buf.ru16l()
            file["meta"]["modification-date"] = self.buf.ru16l()
            file["meta"]["modification-timestamp"] = self.to_timestamp(
                file["meta"]["modification-date"], file["meta"]["modification-time"]
            )
            file["meta"]["crc32"] = self.buf.rh(4)
            file["meta"]["compressed-size"] = self.buf.ru32l()
            file["uncompressed-size"] = self.buf.ru32l()
            filename_length = self.buf.ru16l()
            extra_field_length = self.buf.ru16l()
            comment_length = self.buf.ru16l()
            file["meta"]["start-disk"] = self.buf.ru16l()
            file["meta"]["internal-attributes"] = utils.unpack_flags(self.buf.ru16l(), ((0, "text file"),))
            file["meta"]["external-attributes"] = {
                "dos-attributes": self.buf.ru16l(),
            }
            match file["meta"]["version-producer"]["platform"]:
                case "Unix" | "macOS (Unix)":
                    st_mode = self.buf.ru16l()
                    file["meta"]["external-attributes"]["st-mode"] = {
                        "type": utils.unraw(
                            st_mode >> 12,
                            1,
                            {
                                0x08: "file",
                                0x04: "directory",
                                0x0a: "symlink",
                                0x02: "char device",
                                0x06: "block device",
                                0x01: "FIFO",
                                0x0c: "socket",
                            },
                            True,
                        ),
                        "flags": utils.unpack_flags(
                            st_mode & 0x0fff,
                            (
                                (0, "other-execute"),
                                (1, "other-write"),
                                (2, "other-read"),
                                (3, "group-execute"),
                                (4, "group-write"),
                                (5, "group-read"),
                                (6, "user-execute"),
                                (7, "user-write"),
                                (8, "user-read"),
                                (9, "sticky"),
                                (10, "set-gid"),
                                (11, "set-uid"),
                            ),
                        ),
                    }
                case "MS-DOS / FAT" | "Windows NTFS":
                    self.buf.skip(2)
                    file["meta"]["external-attributes"]["st-mode"] = utils.unpack_flags(
                        file["meta"]["external-attributes"]["dos-attributes"],
                        (
                            (0, "read-only"),
                            (1, "hidden"),
                            (2, "system"),
                            (3, "volume label"),
                            (4, "directory"),
                            (5, "archive"),
                            (6, "device"),
                        ),
                    )
                case _:
                    file["meta"]["external-attributes"]["platform-attributes"] = self.buf.ru16l()

            file["offset"] = self.buf.ru32l()
            file["filename"] = self.buf.rs(filename_length)

            self.buf.pasunit(extra_field_length)

            file["meta"]["extra-field"] = []
            while self.buf.hasunit():
                entry: dict = {}
                typ = self.buf.ru16l()
                entry["type"] = None
                entry["length"] = self.buf.ru16l()
                payload: dict = {}
                entry["payload"] = payload

                self.buf.pasunit(entry["length"])
                match typ:
                    case 0x000a:
                        entry["type"] = "NTFS"
                        payload["reserved"] = self.buf.ru32l()

                        payload["entries"] = []
                        while self.buf.hasunit():
                            tag: dict = {}
                            tag["type"] = utils.unraw(self.buf.ru16l(), 2, {0x0001: "File Times"}, True)
                            tag["length"] = self.buf.ru16l()
                            tag["payload"] = {}

                            self.buf.pasunit(tag["length"])

                            match tag["type"]:
                                case "File Times":
                                    tag["payload"]["modification-time"] = utils.filetime_to_date(self.buf.ru64l())
                                    tag["payload"]["access-time"] = utils.filetime_to_date(self.buf.ru64l())
                                    tag["payload"]["creation-time"] = utils.filetime_to_date(self.buf.ru64l())
                                case _:
                                    tag["unknown"] = True

                            self.buf.sapunit()
                            payload["entries"].append(tag)
                    case 0x5455:
                        entry["type"] = "Extended Timestamp"
                        flags = self.buf.ru8()
                        if flags & 0x01 and self.buf.hasunit():
                            payload["mtime"] = utils.unix_to_date(self.buf.ru32l())
                        if flags & 0x02 and self.buf.hasunit():
                            payload["ctime"] = utils.unix_to_date(self.buf.ru32l())
                        if flags & 0x04 and self.buf.hasunit():
                            payload["atime"] = utils.unix_to_date(self.buf.ru32l())
                    case 0x7875:
                        entry["type"] = "Info-ZIP New Unix"
                        payload["version"] = self.buf.ru8()
                        payload["uid"] = int.from_bytes(self.buf.read(self.buf.ru8()), "little")
                        payload["gid"] = int.from_bytes(self.buf.read(self.buf.ru8()), "little")
                    case 0x9901:
                        entry["type"] = "AES Extra Data Field"
                        payload["version"] = self.buf.ru16l()
                        payload["vendor"] = self.buf.rs(2)
                        payload["cipher"] = utils.unraw(
                            self.buf.ru8(),
                            1,
                            {
                                0x01: "AES-128",
                                0x02: "AES-192",
                                0x03: "AES-256",
                            },
                            True,
                        )
                        payload["compression-mode"] = utils.unraw(
                            self.buf.ru16l(),
                            2,
                            constants.ZIP_COMPRESSION_ALGORITHMS,
                            True,
                        )
                    case 0xcafe:
                        entry["type"] = "JAR indicator"
                    case _:
                        entry["type"] = f"Unknown (0x{hex(typ)[2:].zfill(4)})"
                        entry["payload"] = self.buf.rh(self.buf.unit)
                        entry["unknown"] = True

                self.buf.sapunit()
                file["meta"]["extra-field"].append(entry)

            self.buf.sapunit()

            file["meta"]["comment"] = self.buf.rs(comment_length)

            if file["uncompressed-size"] > 0:
                with self.buf:
                    self.buf.seek(file["offset"])
                    assert self.buf.ru32() == 0x504b0304, "broken ZIP file"
                    self.buf.skip(22)
                    self.buf.skip(self.buf.ru16l() + self.buf.ru16l())

                    if file["meta"]["general-flags"]["raw"] & 0x0041:
                        if meta["key"] is None:
                            key_data: dict[str, Any] = {}
                            meta["key"] = key_data
                            key_data["name"] = self.buf.ph(12)
                            key_data["found"] = secrets.get(key_data["name"]) is not None

                        key = secrets.get(meta["key"]["name"])
                        if isinstance(key, str):
                            key = self.kdf(key)
                            secrets.set(meta["key"]["name"], key)

                        if key is not None:
                            file["password-header"] = ""
                            tfd = tempfile.TemporaryFile()

                            ikey: list[int] = list(cast(bytes, key))
                            for i in range(0, file["meta"]["compressed-size"]):
                                c = self.buf.ru8()
                                temp = (ikey[2] & 0xffff) | 2
                                k = ((temp * (temp ^ 1)) >> 8) & 0xff
                                c ^= k

                                if i >= 12:
                                    tfd.write(bytes([c]))
                                else:
                                    file["password-header"] += hex(c)[2:].zfill(2)

                                ikey[0] = self.crc32_update(ikey[0], c)
                                ikey[1] = (ikey[1] + (ikey[0] & 0xff)) & 0xffffffff
                                ikey[1] = (ikey[1] * 134775813 + 1) & 0xffffffff
                                ikey[2] = self.crc32_update(ikey[2], (ikey[1] >> 24) & 0xff)

                            tfd.seek(0)
                            fd = Buf(tfd)

                            match file["meta"]["compression-method"]:
                                case "Uncompressed":
                                    file["data"] = chew(fd)

                                    if tar:
                                        fd.seek(0)
                                        tar.add_file(file["filename"], fd)

                                case "Deflate":
                                    fd2 = tempfile.TemporaryFile()
                                    utils.stream_deflate(fd, fd2, fd.available())
                                    fd2.seek(0)

                                    file["data"] = chew(fd2)

                                    if tar:
                                        fd2.seek(0)
                                        tar.add_file(file["filename"], Buf(fd2))
                        else:
                            with self.buf.sub(file["meta"]["compressed-size"]):
                                file["encrypted-data"] = chew(self.buf, blob_mode=True)
                    else:
                        match file["meta"]["compression-method"]:
                            case "Uncompressed":
                                with self.buf.sub(file["uncompressed-size"]):
                                    file["data"] = chew(self.buf)

                                    if tar:
                                        self.buf.seek(0)
                                        tar.add_file(file["filename"], self.buf)

                            case "Deflate":
                                with self.buf.sub(file["meta"]["compressed-size"]):
                                    tfd = tempfile.TemporaryFile()
                                    utils.stream_deflate(self.buf, tfd, self.buf.available())
                                    tfd.seek(0)

                                    file["data"] = chew(tfd)

                                    if tar:
                                        tfd.seek(0)
                                        tar.add_file(file["filename"], Buf(tfd))
            elif tar:
                if file["filename"].endswith("/"):
                    tar.add_directory(file["filename"])
                else:
                    tar.add_file(file["filename"], Buf(b""))

            meta["files"].append(file)

        if meta["eocd"]["central-directory-offset"] > 16:
            self.buf.seek(meta["eocd"]["central-directory-offset"] - 16)
            if self.buf.available() >= 16 and self.buf.read(16) == b"APK Sig Block 42":
                meta["apk-signature"] = {}

                self.buf.seek(meta["eocd"]["central-directory-offset"] - 24)
                meta["apk-signature"]["trailer-length"] = self.buf.ru64l()
                self.buf.seek(meta["eocd"]["central-directory-offset"] - 8 - meta["apk-signature"]["trailer-length"])

                self.buf.pasunit(meta["apk-signature"]["trailer-length"] - 16)

                meta["apk-signature"]["header-length"] = self.buf.ru64l()

                meta["apk-signature"]["entries"] = []
                while self.buf.hasunit():
                    meta["apk-signature"]["entries"].append(self.read_attribute())

                self.buf.sapunit()

        if tar:
            tar.finalize()

        self.buf.seek(eof)

        if meta["key"] is None:
            del meta["key"]

        return meta


@module.register
class RIFFModule(module.RuminantModule):
    desc = "RIFF files.\nThis includes file types like WebP, WAV, AVI or DjVu."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) in (b"RIFF", b"AT&T")

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = {b"RIFF": "riff", b"AT&T": "djvu"}[self.buf.peek(4)]

        if meta["type"] == "djvu":
            self.buf.skip(4)
            self.le = False
        else:
            self.le = True

        self.strh_type = None
        meta["data"] = self.read_chunk()

        if meta["type"] == "riff" and meta["data"]["data"].get("type") == "AVI ":
            with self.buf:
                try:
                    meta["streams"] = self.parse_streams(meta)
                except Exception as e:
                    if module.debug:
                        raise e

                    pass

        return meta

    def parse_streams(self, meta: dict) -> list[dict]:
        streams: list[dict] = []
        offsets: dict[int, list[tuple[int, int]]] = {}

        idx1 = None
        base = None
        hdrl = None
        ixes = []
        for chunk in meta["data"]["data"]["chunks"]:
            if chunk["type"] == "idx1":
                idx1 = chunk
            if chunk["type"] == "LIST" and chunk["data"]["type"] == "movi":
                base = chunk["offset"] + 8
            if chunk["type"] == "LIST" and chunk["data"]["type"] == "hdrl":
                hdrl = chunk
            elif chunk["type"][:2] == "ix":
                ixes.append(chunk)

        assert idx1 is not None or len(ixes)
        assert base is not None
        assert hdrl is not None

        if idx1:
            self.buf.seek(idx1["offset"])
            self.buf.pasunit(idx1["length"])

            self.buf.skip(8)

            while self.buf.hasunit(16):
                i = int(self.buf.rs(2))
                self.buf.skip(6)

                if i not in offsets:
                    offsets[i] = []

                offset = self.buf.ru32l() + base + 8
                length = self.buf.ru32l()
                offsets[i].append((offset, length))

            self.buf.sapunit()
        else:
            for chunk in ixes:
                self.buf.seek(chunk["offset"])
                self.buf.pasunit(chunk["length"])

                self.buf.skip(32)

                size = chunk["data"]["longs-per-entry"] * 2
                i = int(chunk["data"]["chunk-id"][:2])
                if i not in offsets:
                    offsets[i] = []

                lbase = chunk["data"]["base"]
                for j in range(0, chunk["data"]["entry-count"]):
                    offset = int.from_bytes(self.buf.read(size), "little") + lbase
                    length = int.from_bytes(self.buf.read(size), "little")
                    offsets[i].append((offset, length))

                self.buf.sapunit()

        index = 0
        for chunk in hdrl["data"]["chunks"]:
            if chunk["type"] != "LIST":
                continue

            stream = {}

            typ = chunk["data"]["chunks"][0]["data"]["type"]
            codec = None
            match typ:
                case "vids":
                    codec = chunk["data"]["chunks"][1]["data"]["compression-method"]
                case "auds":
                    codec = chunk["data"]["chunks"][1]["data"]["format"]

            assert codec is not None

            stream["type"] = typ
            stream["codec"] = codec

            ranges: list[int] = utils.expand_ranges(secrets.get_parameter("0", stream, "ranges"), 0, len(offsets[index])) or []

            stream["samples"] = {}
            for i in ranges:
                self.buf.seek(offsets[index][i][0])
                self.buf.pasunit(offsets[index][i][1])

                sample: Any = None
                match codec:
                    case "H264" | "X264":
                        sample = []
                        state: dict = {}

                        for offset, length in FFMpreg.find_start_codes(self.buf):
                            self.buf.seek(offset)
                            self.buf.pasunit(length)

                            sample.append(FFMpreg.read_h264_nalu(self.buf, state=state))

                            self.buf.sapunit()
                    case "MP3":
                        sample = []
                        while self.buf.hasunit():
                            sample.append(FFMpreg.read_mp3_frame(self.buf))
                    case "MPEG":
                        sample = []
                        while self.buf.hasunit():
                            sample.append(FFMpreg.read_mp2_frame(self.buf))
                    case "AV01":
                        sample = []
                        state = {}
                        while self.buf.hasunit():
                            sample.append(FFMpreg.read_av1_obu(self.buf, state=state))
                    case "AC-3":
                        sample = []
                        while self.buf.hasunit():
                            sample.append(FFMpreg.read_ac3_frame(self.buf))
                    case "AAC":
                        sample = []
                        while self.buf.hasunit():
                            sample.append(FFMpreg.read_aac_frame(self.buf))
                    case "MJPG":
                        with self.buf.subunit():
                            sample = chew(self.buf)
                    case "mpg2":
                        sample = []
                        state = {}

                        for offset, length in FFMpreg.find_start_codes(self.buf):
                            self.buf.seek(offset)
                            self.buf.pasunit(length)

                            sample.append(FFMpreg.read_mpeg2_packet(self.buf, state=state))

                            self.buf.sapunit()
                    case "H265" | "HEVC":
                        sample = []
                        state = {}

                        for offset, length in FFMpreg.find_start_codes(self.buf):
                            self.buf.seek(offset)
                            self.buf.pasunit(length)

                            sample.append(FFMpreg.read_h265_nalu(self.buf, state=state))

                            self.buf.sapunit()
                    case "drac":
                        sample = []
                        while self.buf.hasunit():
                            sample.append(FFMpreg.read_dirac_packet(self.buf))
                    case "DTS":
                        sample = []
                        while self.buf.hasunit():
                            sample.append(FFMpreg.read_dts_frame(self.buf))
                    case "avc1":
                        sample = []
                        state = {}

                        while self.buf.hasunit():
                            self.buf.pasunit(self.buf.ru32())

                            sample.append(FFMpreg.read_h264_nalu(self.buf, state=state))

                            self.buf.sapunit()
                    case "VP90":
                        sample = FFMpreg.read_vp9_packet(self.buf)
                    case "VP80":
                        sample = FFMpreg.read_vp8_packet(self.buf)
                    case "FMP4":
                        sample = []
                        state = {}

                        for offset, length in FFMpreg.find_start_codes(self.buf):
                            self.buf.seek(offset)
                            self.buf.pasunit(length)

                            sample.append(FFMpreg.read_mpeg4p2_packet(self.buf, state=state))

                            self.buf.sapunit()
                    # BOOK New AVI codec
                    case _:
                        with self.buf.subunit():
                            sample = {"blob": chew(self.buf, blob_mode=True), "unknown": True}

                stream["samples"][i] = sample
                self.buf.sapunit()

            streams.append(stream)
            index += 1

        return streams

    def read_djvu_zone(
        self,
        tbuf: Buf,
        parent_x: int,
        parent_y: int,
        parent_h: int,
        parent_start: int,
        prev: dict | None,
        is_root: bool = False,
    ) -> dict:
        zone_types = {
            1: "page",
            2: "column",
            3: "region",
            4: "paragraph",
            5: "line",
            6: "word",
            7: "character",
        }

        ztype = tbuf.ru8()
        rx = tbuf.ru16() - 0x8000
        ry = tbuf.ru16() - 0x8000
        rw = tbuf.ru16() - 0x8000
        rh = tbuf.ru16() - 0x8000
        rstart = tbuf.ru16() - 0x8000
        rlen = tbuf.ru24()
        child_count = tbuf.ru24()

        if is_root:
            zx = rx
            zy = ry
            zstart = rstart
        elif prev is None:
            zx = parent_x + rx
            zy = parent_y + parent_h - (ry + rh)
            zstart = parent_start + rstart
        else:
            if ztype in (1, 4, 5):
                zx = prev["x"] + rx
                zy = prev["y"] - (ry + rh)
            else:
                zx = prev["x"] + prev["width"] + rx
                zy = prev["y"] + ry

            zstart = prev["text-start"] + prev["text-length"] + rstart

        zone: dict = {
            "type": utils.unraw(ztype, 1, zone_types, True),
            "x": zx,
            "y": zy,
            "width": rw,
            "height": rh,
            "text-start": zstart,
            "text-length": rlen,
        }

        if child_count > 0:
            zone["children"] = []
            prev_child = None

            for _ in range(0, child_count):
                child = self.read_djvu_zone(tbuf, zx, zy, rh, zstart, prev_child)
                zone["children"].append(child)
                prev_child = child

        return zone

    def read_chunk(self) -> dict:
        chunk = {}

        typ = self.buf.rs(4)
        chunk["type"] = typ
        chunk["offset"] = self.buf.tell() - 4
        length = self.buf.ru32l() if self.le else self.buf.ru32()
        chunk["length"] = length

        self.buf.pushunit()
        self.buf.setunit(((length + 1) >> 1) << 1)

        chunk["data"] = {}
        match typ:
            case "VP8 ":
                chunk["data"]["frame"] = FFMpreg.read_vp8_packet(self.buf)
            case "VP8L":
                chunk["data"]["signature"] = self.buf.rh(1)
                tag = self.buf.ru32l()
                for fld in ("width", "height"):
                    i = 1
                    for j in range(0, 14):
                        i += (tag & 1) << j
                        tag >>= 1

                    chunk["data"][fld] = i

                chunk["data"]["has-alpha"] = bool(tag & 1)
                chunk["data"]["version"] = ((tag >> 1) & 1) | (((tag >> 2) & 1) << 1) | (((tag >> 3) & 1) << 2)
            case "ANIM":
                chunk["data"]["background-color"] = {
                    "red": self.buf.ru8(),
                    "green": self.buf.ru8(),
                    "blue": self.buf.ru8(),
                    "alpha": self.buf.ru8(),
                }
                chunk["data"]["loop-count"] = self.buf.ru16l()
            case "ANMF":
                chunk["data"]["frame-x"] = self.buf.ru24l()
                chunk["data"]["frame-y"] = self.buf.ru24l()
                chunk["data"]["frame-width"] = self.buf.ru24l() + 1
                chunk["data"]["frame-height"] = self.buf.ru24l() + 1
                chunk["data"]["frame-duration"] = self.buf.ru24l()

                tag = self.buf.ru8()
                chunk["data"]["reserved"] = tag >> 2
                chunk["data"]["alpha-blend"] = not bool(tag & 2)
                chunk["data"]["dispose"] = bool(tag & 1)
            case "ALPH":
                tag = self.buf.ru8()
                chunk["data"]["reserved"] = tag >> 6
                chunk["data"]["preprocessing"] = (tag >> 4) & 0x03
                chunk["data"]["filtering-method"] = (tag >> 2) & 0x03
                chunk["data"]["compression-method"] = tag & 0x03
            case "VP8X":
                tag = self.buf.ru32()
                chunk["data"]["reserved1"] = tag >> 30
                chunk["data"]["has-icc-profile"] = bool(tag & (1 << 29))
                chunk["data"]["has-alpha"] = bool(tag & (1 << 28))
                chunk["data"]["has-exif"] = bool(tag & (1 << 27))
                chunk["data"]["has-xmp"] = bool(tag & (1 << 26))
                chunk["data"]["has-animation"] = bool(tag & (1 << 25))
                chunk["data"]["reserved2"] = tag & 0x1ffffff
                chunk["data"]["width"] = self.buf.ru24l() + 1
                chunk["data"]["height"] = self.buf.ru24l() + 1
            case "fmt ":
                chunk["data"]["format"] = self.buf.ru16l()
                chunk["data"]["channel-count"] = self.buf.ru16l()
                chunk["data"]["sample-rate"] = self.buf.ru32l()
                chunk["data"]["byte-rate"] = self.buf.ru32l()
                chunk["data"]["block-align"] = self.buf.ru16l()
                chunk["data"]["bits-per-sample"] = self.buf.ru16l()
            case "ICCP":
                with self.buf.subunit():
                    chunk["data"]["color-profile"] = chew(self.buf)
            case "avih":
                chunk["data"]["microseconds-per-frame"] = self.buf.ru32l()
                chunk["data"]["max-bytes-per-second"] = self.buf.ru32l()
                chunk["data"]["padding-granularity"] = self.buf.ru32l()
                chunk["data"]["flags"] = self.buf.rh(4)
                chunk["data"]["frame-count"] = self.buf.ru32l()
                chunk["data"]["initial-frames"] = self.buf.ru32l()
                chunk["data"]["stream-count"] = self.buf.ru32l()
                chunk["data"]["buffer-size"] = self.buf.ru32l()
                chunk["data"]["width"] = self.buf.ru32l()
                chunk["data"]["height"] = self.buf.ru32l()
                chunk["data"]["reserved"] = self.buf.rh(16)

                chunk["data"]["derived"] = {}
                chunk["data"]["derived"]["fps"] = 1000000 / chunk["data"]["microseconds-per-frame"]
                chunk["data"]["derived"]["duration-in-seconds"] = (
                    chunk["data"]["frame-count"] * chunk["data"]["microseconds-per-frame"] / 1000000
                )
            case "strh":
                self.strh_type = self.buf.rs(4)
                chunk["data"]["type"] = self.strh_type
                chunk["data"]["handler"] = self.buf.rs(4)
                chunk["data"]["flags"] = self.buf.rh(4)
                chunk["data"]["priority"] = self.buf.ru16l()
                chunk["data"]["language"] = utils.unraw(self.buf.ru16l(), 2, constants.MICROSOFT_LCIDS, True)
                chunk["data"]["initial-frames"] = self.buf.ru32l()
                chunk["data"]["scale"] = self.buf.ru32l()
                chunk["data"]["rate"] = self.buf.ru32l()
                chunk["data"]["start"] = self.buf.ru32l()
                chunk["data"]["length"] = self.buf.ru32l()
                chunk["data"]["buffer-size"] = self.buf.ru32l()
                chunk["data"]["quality"] = self.buf.ri32l()
                chunk["data"]["sample-size"] = self.buf.ru32l()
                chunk["data"]["frame-left"] = self.buf.ru16l()
                chunk["data"]["frame-top"] = self.buf.ru16l()
                chunk["data"]["frame-right"] = self.buf.ru16l()
                chunk["data"]["frame-bottom"] = self.buf.ru16l()
            case "strf":
                match self.strh_type:
                    case "vids":
                        chunk["data"]["header-size"] = self.buf.ru32l()
                        chunk["data"]["width"] = self.buf.ru32l()
                        chunk["data"]["height"] = self.buf.ru32l()
                        chunk["data"]["plane-count"] = self.buf.ru16l()
                        chunk["data"]["bits-per-pixel"] = self.buf.ru16l()
                        chunk["data"]["compression-method"] = self.buf.rs(4)
                        chunk["data"]["image-size"] = self.buf.ru32l()
                        chunk["data"]["horizontal-resolution"] = self.buf.ru32l()
                        chunk["data"]["vertical-resolution"] = self.buf.ru32l()
                        chunk["data"]["used-color-count"] = self.buf.ru32l()
                        chunk["data"]["important-color-count"] = self.buf.ru32l()
                    case "auds":
                        chunk["data"]["format"] = utils.unraw(
                            self.buf.ru16l(),
                            2,
                            {
                                0x0001: "PCM",
                                0x0050: "MPEG",
                                0x0055: "MP3",
                                0x2000: "AC-3",
                                0x00ff: "AAC",
                                0x0161: "WMA",
                                0x2001: "DTS",
                                0x566f: "Vorbis",
                                0xf1ac: "FLAC",
                            },
                            True,
                        )

                        chunk["data"]["channel-count"] = self.buf.ru16l()
                        chunk["data"]["sample-rate"] = self.buf.ru32l()
                        chunk["data"]["average-bytes-per-second"] = self.buf.ru32l()
                        chunk["data"]["block-alignment"] = self.buf.ru16l()
                        chunk["data"]["bits-per-sample"] = self.buf.ru16l()

                        if self.buf.hasunit(2):
                            codec_data_size = self.buf.ru16l()
                            chunk["data"]["codec-data-size"] = codec_data_size
                    case _:
                        chunk["data"]["unknown-type"] = True

                self.strh_type = None
            case "vprp":
                chunk["data"]["format"] = self.buf.rs(4)

                standard = self.buf.ru32l()
                chunk["data"]["standard"] = {
                    "raw": standard,
                    "name": {0: "NTSC", 1: "PAL", 2: "SECAM"}.get(standard, "Unknown"),
                }

                chunk["data"]["vertical-refresh-rate"] = self.buf.ru32l()
                chunk["data"]["horizontal-total"] = self.buf.ru32l()
                chunk["data"]["vertical-total"] = self.buf.ru32l()

                y, x = self.buf.ru16l(), self.buf.ru16l()
                chunk["data"]["aspect-ratio"] = f"{x}:{y}"

                chunk["data"]["width"] = self.buf.ru32l()
                chunk["data"]["height"] = self.buf.ru32l()

                field_count = self.buf.ru32l()
                chunk["data"]["field-count"] = field_count

                chunk["data"]["fields"] = []
                for i in range(0, field_count):
                    field: dict = {}
                    field["compressed-width"] = self.buf.ru32l()
                    field["compressed-height"] = self.buf.ru32l()
                    field["valid-width"] = self.buf.ru32l()
                    field["valid-height"] = self.buf.ru32l()
                    field["valid-x-offset"] = self.buf.ru32l()
                    field["valid-y-offset"] = self.buf.ru32l()

                    chunk["data"]["fields"].append(field)
            case "INFO":
                chunk["data"]["width"] = self.buf.ru16()
                chunk["data"]["height"] = self.buf.ru16()
                chunk["data"]["minor-version"] = self.buf.ru8()
                chunk["data"]["major-version"] = self.buf.ru8()
                chunk["data"]["dpi"] = self.buf.ru16l()
                chunk["data"]["gamma"] = self.buf.ru8() / 10

                flags = self.buf.ru8()
                chunk["data"]["flags"] = {
                    "raw": flags,
                    "rotation": {
                        0: "0 degrees",
                        1: "0 degrees",
                        6: "90 degrees counter clockwise",
                        2: "180 degrees",
                        5: "90 degrees clockwise",
                    }.get(flags & 0x07, f"Unknown ({flags & 0x07})"),
                }
            case "DIRM":
                flags = self.buf.ru8()
                is_bundled = bool(flags & 0x80)
                chunk["data"]["bundled"] = is_bundled
                chunk["data"]["version"] = flags & 0x7f
                count = self.buf.ru16()
                chunk["data"]["file-count"] = count

                offsets = [self.buf.ru32() for _ in range(0, count)] if is_bundled else []
                bzz_buf = Buf(utils.djvu_bzz_decompress(self.buf.read(length - (self.buf.tell() - chunk["offset"] - 8))))

                sizes = [bzz_buf.ru24() for _ in range(0, count)]
                raw_flags = [bzz_buf.ru8() for _ in range(0, count)]

                chunk["data"]["files"] = []
                for i in range(0, count):
                    f: dict = {}
                    ef = raw_flags[i]
                    f["type"] = utils.unraw(
                        ef & 0x3f,
                        1,
                        {0: "include", 1: "page", 2: "thumbnails", 3: "shared-anno"},
                        True,
                    )
                    if is_bundled:
                        f["offset"] = offsets[i]
                    f["size"] = sizes[i]
                    f["id"] = bzz_buf.rzs()
                    if ef & 0x80:
                        f["name"] = bzz_buf.rzs()
                    if ef & 0x40:
                        f["title"] = bzz_buf.rzs()

                    chunk["data"]["files"].append(f)
            case "TXTz" | "TXTa":
                raw = self.buf.read(length)
                if typ == "TXTz":
                    raw = utils.djvu_bzz_decompress(raw)

                tbuf = Buf(raw)
                text_length = tbuf.ru24()
                chunk["data"]["text"] = utils.decode(tbuf.read(text_length))

                if tbuf.available() > 0:
                    chunk["data"]["version"] = tbuf.ru8()
                    chunk["data"]["zones"] = self.read_djvu_zone(tbuf, 0, 0, 0, 0, None, is_root=True)
            case "FGbz":
                hdr = self.buf.ru8()
                has_indices = bool(hdr & 0x80)
                chunk["data"]["version"] = hdr & 0x7f
                palette_size = self.buf.ru16()
                chunk["data"]["palette-size"] = palette_size
                chunk["data"]["palette"] = []
                for _ in range(0, palette_size):
                    b = self.buf.ru8()
                    g = self.buf.ru8()
                    r = self.buf.ru8()
                    chunk["data"]["palette"].append({"red": r, "green": g, "blue": b})

                if has_indices and self.buf.hasunit(3):
                    index_count = self.buf.ru24()
                    chunk["data"]["index-count"] = index_count
                    ibuf = Buf(utils.djvu_bzz_decompress(self.buf.read(length - (self.buf.tell() - chunk["offset"] - 8))))
                    chunk["data"]["indices"] = [ibuf.ru16() for _ in range(0, index_count)]
            case "BG44":
                serial = self.buf.ru8()
                chunk["data"]["serial"] = serial
                chunk["data"]["slices"] = self.buf.ru8()
                if serial == 0:
                    ver = self.buf.ru8()
                    chunk["data"]["major-version"] = ver & 0x7f
                    chunk["data"]["grayscale"] = bool(ver & 0x80)
                    chunk["data"]["minor-version"] = self.buf.ru8()
                    chunk["data"]["width"] = self.buf.ru16()
                    chunk["data"]["height"] = self.buf.ru16()
                    chunk["data"]["crcb-delay"] = self.buf.ru8() & 0x7f

                with self.buf.subunit():
                    chunk["data"]["blob"] = chew(self.buf, blob_mode=True)
            case "Sjbz":
                with self.buf.subunit():
                    chunk["data"]["blob"] = chew(self.buf, blob_mode=True)
            case "INCL":
                chunk["data"]["id"] = utils.decode(self.buf.readunit()).rstrip("\x00")
            case "fact":
                chunk["data"]["sample-count"] = self.buf.ru32l()
            case "cue ":
                chunk["data"]["cues"] = []

                for i in range(0, self.buf.ru32l()):
                    cue = {}
                    cue["id"] = self.buf.ru32l()
                    cue["position"] = self.buf.ru32l()
                    cue["data-chunk-id"] = self.buf.rs(4)
                    cue["chunk-start"] = self.buf.ru32l()
                    cue["block-start"] = self.buf.ru32l()
                    cue["sample-offset"] = self.buf.ru32l()

                    chunk["data"]["cues"].append(cue)
            case "labl":
                chunk["data"]["cue-id"] = self.buf.ru32l()
                chunk["data"]["label"] = self.buf.rzs()
            case "bext":
                chunk["data"]["description"] = self.buf.rs(256)
                chunk["data"]["originator"] = self.buf.rs(32)
                chunk["data"]["originator-ref"] = self.buf.rs(32)
                chunk["data"]["originator-date"] = self.buf.rs(10)
                chunk["data"]["originator-time"] = self.buf.rs(8)
                chunk["data"]["time-reference"] = self.buf.ru64l()
                chunk["data"]["version"] = self.buf.ru16l()

                if sum(self.buf.peek(64)):
                    chunk["data"]["umid"] = self.buf.rh(64)
                else:
                    self.buf.skip(64)

                if sum(self.buf.peek(190)):
                    chunk["data"]["reserved"] = self.buf.rh(190)
                else:
                    self.buf.skip(190)

                chunk["data"]["coding-history"] = utils.decode(self.buf.readunit()).rstrip("\x00")
            case "iXML" | "_PMX":
                chunk["data"]["xml"] = utils.xml_to_dict(self.buf.readunit())
            case "ID3 ":
                with self.buf.subunit():
                    chunk["data"]["id3-tag"] = chew(self.buf)
            case "SNDM":
                chunk["data"]["entries"] = []

                while self.buf.hasunit(12):
                    entry = {}
                    length = self.buf.ru32()
                    entry["key"] = self.buf.rs(4)
                    self.buf.skip(4)
                    entry["value"] = self.buf.rs(length - 12)

                    chunk["data"]["entries"].append(entry)
            case "PAD " | "FLLR" | "filr" | "regn":
                content = self.buf.readunit()

                chunk["data"]["non-zero"] = bool(sum(content))

                if chunk["data"]["non-zero"]:
                    chunk["data"]["data"] = chew(content)
            case "EXIF":
                with self.buf.subunit():
                    chunk["data"]["exif"] = chew(self.buf)
            case "XMP " | "XMP":
                with self.buf.subunit():
                    chunk["data"]["xmp"] = utils.xml_to_dict(self.buf.readunit())
            case "ICMT" | "ISFT" | "INAM" | "IART" | "ICRD" | "IARL" | "ILNG" | "IMED" | "ISRC" | "ISRF" | "ITCH" | "strn":
                chunk["data"]["text"] = utils.decode(self.buf.readunit()).rstrip("\x00")
            case "RIFF" | "LIST" | "FORM":
                chunk["data"]["type"] = self.buf.rs(4)

                if chunk["data"]["type"] != "movi":
                    chunk["data"]["chunks"] = []

                    while self.buf.unit:
                        chunk["data"]["chunks"].append(self.read_chunk())
            case "data" | "JUNK" | "idx1" | "indx":
                pass
            case _:
                if len(typ) == 4 and typ[:2] == "ix" and typ[2].isdigit() and typ[3].isdigit():
                    chunk["data"]["longs-per-entry"] = self.buf.ru16l()
                    chunk["data"]["index-subtype"] = self.buf.ru8l()
                    chunk["data"]["index-type"] = self.buf.ru8l()
                    chunk["data"]["entry-count"] = self.buf.ru32l()
                    chunk["data"]["chunk-id"] = self.buf.rs(4)
                    chunk["data"]["base"] = self.buf.ru64l()
                    chunk["data"]["reserved"] = self.buf.ru32l()
                else:
                    chunk["data"]["unknown"] = True

                    with self.buf.subunit():
                        chunk["data"]["blob"] = chew(self.buf, blob_mode=True)

        self.buf.skipunit()
        self.buf.popunit()

        return chunk


@module.register
class TarModule(module.RuminantModule):
    desc = "TAR files or more specifically USTAR files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(262)[257:] == b"ustar"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "tar"

        meta["name"] = self.buf.rs(100).rstrip(" ").rstrip("\x00")
        meta["mode"] = self.buf.rs(8).rstrip(" ").rstrip("\x00")
        meta["owner-uid"] = self.buf.rs(8).rstrip(" ").rstrip("\x00")
        meta["owner-gid"] = self.buf.rs(8).rstrip(" ").rstrip("\x00")

        file_length = self.buf.rs(12).rstrip(" ").rstrip("\x00")
        meta["size"] = file_length

        meta["modification-date"] = utils.unix_to_date(int(self.buf.rs(12).rstrip(" ").rstrip("\x00"), 8))
        meta["checksum"] = self.buf.rs(8).rstrip(" ").rstrip("\x00")
        meta["file-type"] = utils.unraw(
            self.buf.ru8(),
            1,
            {
                0: "Normal file",
                ord("0"): "Normal file",
                ord("1"): "Hard link",
                ord("2"): "Soft link",
                ord("3"): "Character special",
                ord("4"): "Block special",
                ord("5"): "Directory",
                ord("6"): "FIFO",
                ord("7"): "Contiguous file",
                ord("g"): "Global pax header",
                ord("x"): "Local pax header",
            },
        )

        meta["link-name"] = self.buf.rs(100).rstrip(" ").rstrip("\x00")

        self.buf.skip(6)

        meta["ustar-version"] = self.buf.rs(2).rstrip(" ").rstrip("\x00")
        meta["owner-user-name"] = self.buf.rs(32).rstrip(" ").rstrip("\x00")
        meta["owner-group-name"] = self.buf.rs(32).rstrip(" ").rstrip("\x00")
        meta["device-major"] = self.buf.rs(8).rstrip(" ").rstrip("\x00")
        meta["device-minor"] = self.buf.rs(8).rstrip(" ").rstrip("\x00")
        meta["name"] = self.buf.rs(155).rstrip(" ").rstrip("\x00") + meta["name"]

        self.buf.skip(12)

        file_length = int(file_length, 8)

        if file_length > 0:
            self.buf.pushunit()
            self.buf.setunit(file_length)

            with self.buf.subunit():
                if meta["file-type"]["raw"] == ord("x"):
                    meta["data"] = self.buf.readunit().decode("utf-8")
                else:
                    meta["data"] = chew(self.buf)

            self.buf.skipunit()
            self.buf.popunit()

            if file_length % 512:
                self.buf.skip(512 - (file_length % 512))

        return meta


@module.register
class ArModule(module.RuminantModule):
    desc = "Unix ar files like the ones produced for static libraries."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(8) == b"!<arch>\n"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "ar"

        self.buf.skip(8)
        meta["files"] = []
        tar = utils.TreeOutputter.request(meta)
        while self.buf.available() >= 58:
            file = {}
            file["name"] = self.buf.rs(16).rstrip(" ")
            file["modification-time"] = utils.unix_to_date(int("0" + self.buf.rs(12).strip()))
            file["owner-id"] = int("0" + self.buf.rs(6).strip())
            file["group-id"] = int("0" + self.buf.rs(6).strip())
            file["mode"] = self.buf.rs(8).strip()
            file["size"] = int("0" + self.buf.rs(10).strip())
            self.buf.skip(2)

            self.buf.pasunit(file["size"])
            with self.buf.subunit():
                file["content"] = chew(self.buf)

                if tar:
                    self.buf.seek(0)
                    tar.add_file(file["name"], self.buf)
            self.buf.sapunit()

            if self.buf.tell() % 2 != 0:
                self.buf.skip(1)

            meta["files"].append(file)

        if tar:
            tar.finalize()

        return meta


@module.register
class CpioModule(module.RuminantModule):
    desc = "ASCII cpio files like the ones used for the Linux initramfs."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(6) in (b"070701", b"070702")

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "cpio"

        meta["files"] = []
        tar = utils.TreeOutputter.request(meta)
        while self.buf.available() >= 110 and self.buf.peek(6) in (b"070701", b"070702"):
            file: dict = {}
            self.buf.skip(6)
            file["inode"] = int(self.buf.rs(8), 16)
            file["mode"] = self.buf.rs(8)
            file["user-id"] = int(self.buf.rs(8), 16)
            file["group-id"] = int(self.buf.rs(8), 16)
            file["link-count"] = int(self.buf.rs(8), 16)
            file["modification-time"] = utils.unix_to_date(int(self.buf.rs(8), 16))
            file["size"] = int(self.buf.rs(8), 16)
            file["device-major"] = int(self.buf.rs(8), 16)
            file["device-minor"] = int(self.buf.rs(8), 16)
            file["special-device-major"] = int(self.buf.rs(8), 16)
            file["special-device-minor"] = int(self.buf.rs(8), 16)
            file["name-size"] = int(self.buf.rs(8), 16)
            file["crc"] = self.buf.rs(8)

            file["name"] = self.buf.rs(file["name-size"])
            while self.buf.tell() % 4 != 0:
                self.buf.skip(1)

            name = file["name"].rstrip("\x00")
            if file["size"] > 0:
                self.buf.pasunit(file["size"])
                with self.buf.subunit():
                    file["content"] = chew(self.buf)

                    if tar and name != "TRAILER!!!":
                        self.buf.seek(0)
                        tar.add_file(name, self.buf)
                self.buf.sapunit()

                while self.buf.tell() % 4 != 0:
                    self.buf.skip(1)
            elif tar and name != "TRAILER!!!":
                if int(file["mode"], 16) & 0xf000 == 0x4000:
                    tar.add_directory(name)
                else:
                    tar.add_file(name, Buf(b""))

            meta["files"].append(file)

        if tar:
            tar.finalize()

        return meta


@module.register
class IwaModule(module.RuminantModule):
    desc = "IWA files."
    priority = 2

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        if ctx["walk"]:
            return False

        with buf:
            if buf.available() < 4:
                return False

            while True:
                if buf.available() == 0:
                    return True

                if buf.available() < 4:
                    return False

                if buf.ru8() not in (0x00, 0x01, 0xfe):
                    return False

                length = buf.ru24l()
                if length == 0:
                    return False

                if buf.available() < length:
                    return False

                buf.skip(length)

    def clean(self, obj):
        match obj.__class__.__name__:
            case "dict":
                for k, v in obj.items():
                    obj[k] = self.clean(v)

                return obj
            case "list":
                for i in range(0, len(obj)):
                    obj[i] = self.clean(obj[i])

                return obj
            case "bytes":
                try:
                    return self.clean(utils.read_protobuf(Buf(obj), len(obj)))
                except Exception:
                    return obj.hex()
            case _:
                return obj

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "iwa"

        data = []
        while self.buf.available() > 0:
            temp = self.buf.read(1)
            data.append(temp + self.buf.read(self.buf.ru24l()))

        bufs = []
        for blob in data:
            match blob[0]:
                case 0x00:
                    bufs.append(utils.unpack_snappy(blob[1:]))
                case 0x01:
                    bufs.append(blob[1:])
                case 0xfe:
                    pass
                case _:
                    raise NotImplementedError()

        meta["data"] = []

        for buf in bufs:
            buf = Buf(buf)
            protobuf = utils.read_protobuf(buf, buf.ruleb(), decode=constants.IWORK_PROTO)

            with buf.sub(buf.available()):
                content = chew(buf)

            meta["data"].append({"protobuf": protobuf, "content": content})

        self.clean(meta["data"])

        return meta


@module.register
class CabinetModule(module.RuminantModule):
    desc = "Microsoft cabinet files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"MSCF"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "cab"

        self.buf.skip(4)

        meta["header"] = {}
        meta["header"]["reserved1"] = self.buf.ru32l()
        meta["header"]["total-size"] = self.buf.ru32l()
        meta["header"]["reserved2"] = self.buf.ru32l()
        meta["header"]["cffile-offset"] = self.buf.ru32l()
        meta["header"]["reserved3"] = self.buf.ru32l()
        temp = self.buf.ru8()
        meta["header"]["version"] = f"{self.buf.ru8()}.{temp}"
        meta["header"]["folder-count"] = self.buf.ru16l()
        meta["header"]["file-count"] = self.buf.ru16l()
        meta["header"]["flags"] = utils.unpack_flags(
            self.buf.ru16l(),
            ((0, "PREV_CABINET"), (1, "NEXT_CABINET"), (2, "RESERVE_PRESENT")),
        )
        meta["header"]["set-id"] = self.buf.ru16l()
        meta["header"]["set-offset"] = self.buf.ru16l()

        meta["header"]["reserve-size"] = 0
        meta["header"]["folder-reserve-size"] = 0
        meta["header"]["data-reserve-size"] = 0
        if "RESERVE_PRESENT" in meta["header"]["flags"]["names"]:
            meta["header"]["reserve-size"] = self.buf.ru16l()
            meta["header"]["folder-reserve-size"] = self.buf.ru8()
            meta["header"]["data-reserve-size"] = self.buf.ru8()
            meta["header"]["reserved"] = self.buf.rh(meta["header"]["reserve-size"])

        if "PREV_CABINET" in meta["header"]["flags"]["names"]:
            meta["header"]["previous-cabinet"] = self.buf.rzs()
            meta["header"]["previous-disk"] = self.buf.rzs()

        if "NEXT_CABINET" in meta["header"]["flags"]["names"]:
            meta["header"]["next-cabinet"] = self.buf.rzs()
            meta["header"]["next-disk"] = self.buf.rzs()

        fds: list = []
        meta["folders"] = []
        for i in range(0, meta["header"]["folder-count"]):
            folder: dict = {}
            folder["data-offset"] = self.buf.ru32l()
            folder["data-count"] = self.buf.ru16l()
            folder["compression"] = utils.unraw(
                self.buf.ru16l(),
                2,
                {0x0000: "None", 0x0001: "MSZIP", 0x0002: "Quantum", 0x0003: "LZX"},
                True,
            )

            if "RESERVE_PRESENT" in meta["header"]["flags"]["names"]:
                folder["reserve"] = self.buf.rh(meta["header"]["folder-reserve-size"])

            folder["compressed-size"] = 0
            folder["uncompressed-size"] = 0
            folder["data-segments"] = []
            with self.buf:
                self.buf.seek(folder["data-offset"])

                fd = utils.tempfd()
                for j in range(folder["data-count"]):
                    segment = {}
                    segment["checksum"] = self.buf.ru32l()
                    segment["compressed-size"] = self.buf.ru16l()
                    segment["uncompressed-size"] = self.buf.ru16l()

                    folder["compressed-size"] += segment["compressed-size"]
                    folder["uncompressed-size"] += segment["uncompressed-size"]

                    if "RESERVE_PRESENT" in meta["header"]["flags"]["names"]:
                        segment["reserve"] = self.buf.rh(meta["header"]["data-reserve-size"])

                    fd.write(self.buf.read(segment["compressed-size"]))

                    folder["data-segments"].append(segment)

                fd = Buf(fd)
                try:
                    match folder["compression"]:
                        case "MSZIP":
                            fd.seek(0)
                            fd2 = utils.tempfd()

                            while fd.available() > 0:
                                assert fd.read(2) == b"CK", "invalid MSZIP chunk padding"

                                fd2.seek(max(fd2.tell() - 32768, 0))
                                context = fd2.read(32768)
                                utils.stream_deflate(fd, fd2, fd.available(), revert=True, context=context)

                            fd.close()
                            fd = Buf(fd2)
                        case _:
                            raise ValueError()
                except (AssertionError, ValueError):
                    folder["unknown"] = True
                    fd = None

                if fd:
                    fd.seek(0)
                    with fd:
                        folder["data"] = chew(fd, blob_mode=True)

                fds.append(fd)

            meta["folders"].append(folder)

        self.buf.seek(meta["header"]["cffile-offset"])
        meta["files"] = []
        tar = utils.TreeOutputter.request(meta)
        for i in range(0, meta["header"]["file-count"]):
            file: dict = {}
            file["uncompressed-size"] = self.buf.ru32l()
            file["uncompressed-folder-offset"] = self.buf.ru32l()
            file["folder-index"] = self.buf.ru16l()
            date = self.buf.ru16l()
            tme = self.buf.ru16l()
            file["date"] = datetime.datetime(
                (date >> 9) + 1980,
                (date >> 5) & 0x0f,
                date & 0x1f,
                tme >> 11,
                (tme >> 5) & 0x3f,
                (tme & 0x1f) << 1,
            ).isoformat()
            file["attribs"] = utils.unpack_flags(
                self.buf.ru16l(),
                (
                    (0, "read-only"),
                    (1, "hidden"),
                    (2, "system"),
                    (5, "archive"),
                    (6, "executable"),
                    (7, "UTF name"),
                ),
            )
            if "UTF name" in file["attribs"]["names"]:
                file["name"] = self.buf.rzs("utf-8")
            else:
                file["name"] = self.buf.rzs()

            fd = fds[file["folder-index"]]
            if fd:
                fd.seek(file["uncompressed-folder-offset"])

                with fd.sub(file["uncompressed-size"]):
                    file["data"] = chew(fd)

                    if tar:
                        fd.seek(0)
                        tar.add_file(file["name"], fd)

            meta["files"].append(file)

        if tar:
            tar.finalize()

        for fd in fds:
            if fd:
                fd.close()

        self.buf.seek(meta["header"]["total-size"])

        return meta


@module.register
class AppleDoubleModule(module.RuminantModule):
    desc = "AppleDouble files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"\x00\x05\x16\x07"

    def chew(self) -> ruminant_types.JSON:
        # https://datatracker.ietf.org/doc/html/rfc1740#appendix-B
        meta: dict = {}
        meta["type"] = "apple-double"

        self.buf.skip(4)

        meta["version"] = f"{self.buf.ru16()}.{self.buf.ru16()}"
        meta["filler"] = self.buf.rs(16)
        meta["entry-count"] = self.buf.ru16()

        meta["entries"] = []
        for i in range(0, meta["entry-count"]):
            entry: dict = {}
            entry["id"] = self.buf.ru32()
            entry["offset"] = self.buf.ru32()
            entry["length"] = self.buf.ru32()
            entry["data"] = {}

            meta["entries"].append(entry)

        max_offset = self.buf.tell()

        if self.buf.peek(38)[34:] == b"ATTR":
            self.buf.skip(38)
            meta["debug-tag"] = self.buf.ru32()
            meta["total-size"] = self.buf.ru32()
            max_offset = max(max_offset, meta["total-size"])
            meta["data-offset"] = self.buf.ru32()
            meta["data-length"] = self.buf.ru32()
            meta["reserved"] = self.buf.rh(12)
            meta["flags"] = self.buf.ru16()
            meta["attribute-count"] = self.buf.ru16()

            meta["attributes"] = []
            for i in range(0, meta["attribute-count"]):
                attr = {}
                attr["offset"] = self.buf.ru32()
                attr["length"] = self.buf.ru32()
                attr["flags"] = self.buf.ru16()
                attr["name"] = self.buf.rs(self.buf.ru8())

                with self.buf:
                    self.buf.seek(attr["offset"])
                    attr["payload"] = self.buf.rs(attr["length"])

                meta["attributes"].append(attr)

        for entry in meta["entries"]:
            self.buf.seek(entry["offset"])
            self.buf.pasunit(entry["length"])

            match entry["id"]:
                case 2:
                    entry["id"] = "Resource"
                    entry["data"]["payload"] = self.buf.rh(self.buf.unit)
                case 9:
                    entry["id"] = "Finder Info"
                    entry["data"]["type"] = self.buf.rs(4)
                    entry["data"]["creator"] = self.buf.rs(4)
                    flags = self.buf.ru16()
                    entry["data"]["flags"] = utils.unpack_flags(
                        flags,
                        (
                            (0, "on-desktop"),
                            (5, "switch-launch"),
                            (6, "shared"),
                            (7, "no-inits"),
                            (8, "been-inited"),
                            (10, "custom-icon"),
                            (11, "stationary"),
                            (12, "name-locked"),
                            (13, "has-bundle"),
                            (14, "invisible"),
                            (15, "alias"),
                        ),
                    )
                    entry["data"]["color"] = (flags >> 1) & 0b111
                    entry["data"]["position"] = [self.buf.ru16() for i in range(0, 2)]
                    entry["data"]["folder"] = self.buf.ru16()
                    entry["data"]["icon-id"] = self.buf.ru16()
                    entry["data"]["unused"] = [self.buf.ru16() for i in range(0, 3)]
                    entry["data"]["script"] = self.buf.ri8()
                    entry["data"]["xflags"] = self.buf.ri8()
                    entry["data"]["comment"] = self.buf.ru16()
                    entry["data"]["put-away"] = self.buf.ru32()
                case _:
                    entry["id"] = f"Unknown (0x{hex(entry['id'])[2:].zfill(8)})"
                    entry["unknown"] = True

            self.buf.sapunit()

        for entry in meta["entries"]:
            max_offset = max(max_offset, entry["offset"] + entry["length"])

        self.buf.seek(max_offset)

        return meta
