from .. import module, utils, ruminant_types
from ..buf import Buf
from . import chew

import bz2
import datetime
import lzma
import tempfile
import zlib
import math


@module.register
class GzipModule(module.RuminantModule):
    desc = "gzip streams."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(2) == b"\x1f\x8b"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "gzip"

        self.buf.skip(2)

        # while all gzip files use compression mode 8 (Deflate), the format allows others
        compression_method = self.buf.ru8()
        assert compression_method == 8, f"Unknown gzip compression method {compression_method}"
        meta["compression-method"] = utils.unraw(compression_method, 2, {8: "Deflate"})

        flags = self.buf.ru8()
        meta["flags"] = {
            "raw": flags,
            # unused most of the time
            "is-probably-text": bool(flags & 0x01),
            "has-crc": bool(flags & 0x02),
            "has-extra": bool(flags & 0x04),
            "has-name": bool(flags & 0x08),
            "has-comment": bool(flags & 0x10),
            "reserved": flags >> 5,
        }

        meta["time"] = datetime.datetime.utcfromtimestamp(self.buf.ru32l()).isoformat()
        meta["extra-flags"] = utils.unraw(
            self.buf.ru8(),
            2,
            {
                0: "None",
                2: "Best compression (level 9)",
                4: "Fastest compression (level 1)",
            },
        )
        meta["filesystem"] = utils.unraw(
            self.buf.ru8(),
            2,
            {
                0: "FAT",
                1: "Amiga",
                2: "OpenVMS",
                3: "Unix",
                4: "VM/CMS",
                5: "Atari TOS",
                6: "HPFS",
                7: "Macintosh",
                8: "Z-System",
                9: "CP/M",
                # some programs set this for some reason
                10: "TOPS-20",
                11: "NTFS",
                12: "QDOS",
                13: "RISCOS",
                255: "None",
            },
        )

        # has extra?
        if flags & 0x04:
            self.buf.pushunit()
            self.buf.setunit(self.buf.ru16l())

            meta["extra"] = []
            while self.buf.hasunit():
                extra = {}
                extra["type"] = self.buf.rs(2, "latin-1")
                extra["content"] = utils.decode(self.buf.read(self.buf.ru16l()))
                meta["extra"].append(extra)

            self.buf.skipunit()
            self.buf.popunit()

        # has name?
        if flags & 0x08:
            meta["name"] = self.buf.rzs("latin-1")

        # has comment?
        if flags & 0x10:
            meta["comment"] = self.buf.rzs("latin-1")

        # has front crc16?
        # not to be confused with the footer crc
        if flags & 0x02:
            meta["header-crc"] = self.buf.rh(2)

        meta["footer-crc"] = None
        meta["size-mod-2^32"] = None

        # stream to unnamed temporary file
        self.buf.unit = None
        with tempfile.TemporaryFile() as fd:
            decompressor = zlib.decompressobj(-zlib.MAX_WBITS)

            while not decompressor.eof:
                chunk = self.buf.read(min(1 << 24, self.buf.available()))
                if len(chunk) == 0:
                    break

                fd.write(decompressor.decompress(chunk))

            self.buf.seek(-len(decompressor.unused_data), 1)

            fd.write(decompressor.flush())

            # reset fd and chew it
            fd.seek(0)
            meta["data"] = chew(fd)

        # read footer crc if it exists
        if self.buf.available() >= 4:
            meta["footer-crc"] = self.buf.rh(4)
        # read the lower 32 bits of the original file length if it exists
        if self.buf.available() >= 4:
            meta["size-mod-2^32"] = self.buf.ru32l()

        return meta


@module.register
class Bzip2Module(module.RuminantModule):
    desc = "bzip2 streams."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(2) == b"BZ"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "bzip2"

        with tempfile.TemporaryFile() as fd:
            utils.stream_bzip2(self.buf, fd, self.buf.available())

            # chew decompressed data
            fd.seek(0)
            meta["data"] = chew(fd)

        return meta


@module.register
class ZstdModule(module.RuminantModule):
    desc = "Zstandard streams.\nIdeally, you should install pyzstd or backports.zstd or run Python version 3.14 or higher to allow decompression of the content."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"\x28\xb5\x2f\xfd"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "zstd"

        with self.buf:
            self.buf.skip(4)
            meta["header"] = {}
            meta["header"]["flags"] = {"raw": self.buf.ru8(), "names": []}

            fcs_idx = (meta["header"]["flags"]["raw"] >> 6) & 0x03
            single_segment = bool(meta["header"]["flags"]["raw"] & (1 << 5))
            if single_segment:
                meta["header"]["flags"]["names"].append("SINGLE_SEGMENT")
                meta["header"]["flags"]["names"].append(["FCS_1", "FCS_2", "FCS_4", "FCS_8"][fcs_idx])
            elif fcs_idx:
                meta["header"]["flags"]["names"].append([None, "FCS_2", "FCS_4", "FCS_8"][fcs_idx])
            if meta["header"]["flags"]["raw"] & (1 << 2):
                meta["header"]["flags"]["names"].append("CONTENT_CHECKSUM")
            if meta["header"]["flags"]["raw"] & 0x03:
                meta["header"]["flags"]["names"].append(
                    [None, "DID_1", "DID_2", "DID_4"][meta["header"]["flags"]["raw"] & 0x03]
                )

            if "SINGLE_SEGMENT" not in meta["header"]["flags"]["names"]:
                temp = self.buf.ru8()
                exponent = temp >> 3
                mantissa = temp & 0x07
                meta["header"]["window-size"] = math.ceil(((1 << (exponent + 10)) / 8) * mantissa + (1 << (exponent + 10)))

            if "DID_1" in meta["header"]["flags"]["names"]:
                meta["header"]["dictionary-id"] = self.buf.ru8()
            elif "DID_2" in meta["header"]["flags"]["names"]:
                meta["header"]["dictionary-id"] = self.buf.ru16l()
            elif "DID_4" in meta["header"]["flags"]["names"]:
                meta["header"]["dictionary-id"] = self.buf.ru32l()

            if "FCS_1" in meta["header"]["flags"]["names"]:
                meta["header"]["frame-content-size"] = self.buf.ru8()
            elif "FCS_2" in meta["header"]["flags"]["names"]:
                meta["header"]["frame-content-size"] = self.buf.ru16l() + 256
            elif "FCS_4" in meta["header"]["flags"]["names"]:
                meta["header"]["frame-content-size"] = self.buf.ru32l()
            elif "FCS_8" in meta["header"]["flags"]["names"]:
                meta["header"]["frame-content-size"] = self.buf.ru64l()

            base = self.buf.tell()

        self.buf.seek(base)
        while True:
            header = self.buf.ru24l()
            last = header & 0x01
            typ = (header >> 1) & 0x03
            length = header >> 3

            if typ == 0 or typ == 2:
                self.buf.skip(length)
            elif typ == 1:
                self.buf.skip(1)
            else:
                raise ValueError("reserved block type 3")

            if last:
                break

        if "CONTENT_CHECKSUM" in meta["header"]["flags"]["names"]:
            self.buf.skip(4)

        # now actually try to decompress it
        offset = self.buf.tell()

        with self.buf:
            self.buf.seek(0)

            fd = utils.tempfd()
            utils.stream_zstd(self.buf, fd, offset)

            fd.seek(0)
            meta["data"] = chew(fd)

        return meta


@module.register
class ZlibModule(module.RuminantModule):
    desc = "zlib streams."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(2) in (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda")

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "zlib"
        meta["compression-type"] = utils.unraw(
            self.buf.pu16() & 0xff,
            1,
            {0x01: "none", 0x5e: "fast", 0x9c: "default", 0xda: "best"},
            True,
        )

        fd = utils.tempfd()
        utils.stream_zlib(self.buf, fd, self.buf.available(), revert=True)
        fd.seek(0)
        meta["data"] = chew(fd)

        return meta


@module.register
class XzModule(module.RuminantModule):
    desc = "xz streams."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(6) == b"\xfd7zXZ\x00"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "xz"

        self.buf.skip(6)

        meta["stream-header"] = {}
        temp = self.buf.ru16()
        meta["stream-header"]["check-type"] = utils.unraw(
            temp & 0x0f,
            2,
            {0x00: "None", 0x01: "CRC-32", 0x04: "CRC-64", 0x0a: "SHA-256"},
            True,
        )
        meta["stream-header"]["flags"] = utils.unpack_flags(temp & 0xfff0, ())
        meta["stream-header"]["crc32"] = {}

        crc32 = self.buf.ru32l()
        meta["stream-header"]["crc32"]["value"] = hex(crc32)[2:].zfill(8)
        actual_crc32 = zlib.crc32(temp.to_bytes(2, "big"))
        meta["stream-header"]["crc32"]["correct"] = crc32 == actual_crc32
        if not meta["stream-header"]["crc32"]["correct"]:
            meta["stream-header"]["crc32"]["actual"] = hex(actual_crc32)[2:].zfill(8)

        self.buf.seek(0)
        fd = utils.tempfd()
        utils.stream_xz(self.buf, fd, self.buf.available())
        fd.seek(0)
        meta["data"] = chew(fd)

        return meta


@module.register
class Lz4Module(module.RuminantModule):
    desc = "lz4 streams."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        if buf.available() < 4:
            return False

        magic = buf.pu32l()

        return magic == 0x184d2204 or magic & 0xfffffff0 == 0x184d2a50

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "lz4"

        meta["frames"] = []
        fd = utils.tempfd()
        while self.buf.available() > 4:
            magic = self.buf.pu32l()

            if not (magic == 0x184d2204 or magic & 0xfffffff0 == 0x184d2a50):
                break

            meta["frames"].append(utils.decompress_lz4_frame(self.buf, fd))

        fd.seek(0)
        meta["blob"] = chew(fd)

        return meta


@module.register
class SevenZipModule(module.RuminantModule):
    id
    desc = "7z files."

    CODERS = {
        "00": "Copy",
        "03": "Delta",
        "030101": "LZMA",
        "03030103": "BCJ (x86)",
        "0303011b": "BCJ2",
        "03030205": "PPC",
        "03030401": "IA64",
        "03030501": "ARM",
        "03030701": "ARMT",
        "03030805": "SPARC",
        "03030a01": "ARM64",
        "03030b01": "RISCV",
        "040108": "Deflate",
        "040109": "Deflate64",
        "040202": "BZip2",
        "040301": "Rar1",
        "040302": "Rar2",
        "040303": "Rar3",
        "040305": "Rar5",
        "04f71101": "Zstd",
        "06f10701": "7zAES",
        "21": "LZMA2",
    }

    PROP_IDS = {
        0x00: "End",
        0x01: "Header",
        0x02: "ArchiveProperties",
        0x03: "AdditionalStreamsInfo",
        0x04: "MainStreamsInfo",
        0x05: "FilesInfo",
        0x06: "PackInfo",
        0x07: "UnpackInfo",
        0x08: "SubStreamsInfo",
        0x09: "Size",
        0x0a: "CRC",
        0x0b: "Folder",
        0x0c: "CodersUnpackSize",
        0x0d: "NumUnpackStream",
        0x0e: "EmptyStream",
        0x0f: "EmptyFile",
        0x10: "Anti",
        0x11: "Name",
        0x12: "CTime",
        0x13: "ATime",
        0x14: "MTime",
        0x15: "WinAttributes",
        0x16: "Comment",
        0x17: "EncodedHeader",
        0x18: "StartPos",
        0x19: "Dummy",
    }

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(6) == b"7z\xbc\xaf\x27\x1c"

    @staticmethod
    def ri(buf: Buf) -> int:
        first = buf.ru8()
        mask = 0x80
        value = 0

        for i in range(0, 8):
            if (first & mask) == 0:
                return value | ((first & (mask - 1)) << (8 * i))

            value |= buf.ru8() << (8 * i)
            mask >>= 1

        return value

    @staticmethod
    def read_bits(buf: Buf, count: int) -> list[bool]:
        num_bytes = (count + 7) // 8
        raw = buf.read(num_bytes)
        return [bool(raw[i >> 3] & (0x80 >> (i & 7))) for i in range(0, count)]

    def read_defined_bits(self, buf: Buf, count: int) -> tuple[bool, list[bool]]:
        all_defined = buf.ru8() != 0
        if all_defined:
            return True, [True] * count
        return False, self.read_bits(buf, count)

    def read_digests(self, buf: Buf, count: int) -> tuple[dict, list[bool]]:
        all_defined, defined = self.read_defined_bits(buf, count)
        crcs: list[str | None] = []
        for is_defined in defined:
            if is_defined:
                crcs.append(hex(buf.ru32l())[2:].zfill(8))
            else:
                crcs.append(None)

        return {"all-defined": all_defined, "crcs": crcs}, defined

    def read_archive_properties(self, buf: Buf) -> list[dict]:
        props = []
        while True:
            prop_type = buf.ru8()
            if prop_type == 0x00:
                break

            size = self.ri(buf)
            props.append({
                "type": utils.unraw(prop_type, 1, self.PROP_IDS, True),
                "size": size,
                "data": buf.rh(size),
            })

        return props

    def read_folder(self, buf: Buf) -> tuple[dict, int, int, list[tuple[int, int]]]:
        num_coders = self.ri(buf)
        coders = []
        total_in = 0
        total_out = 0

        for _ in range(0, num_coders):
            flags = buf.ru8()
            id_size = flags & 0x0f
            is_complex = bool(flags & 0x10)
            has_attributes = bool(flags & 0x20)

            coder_id = buf.rh(id_size)
            coder = {
                "id": coder_id,
                "name": self.CODERS.get(coder_id, "Unknown"),
                "is-complex": is_complex,
                "has-attributes": has_attributes,
            }

            if is_complex:
                num_in = self.ri(buf)
                num_out = self.ri(buf)
            else:
                num_in = 1
                num_out = 1

            coder["num-in-streams"] = num_in
            coder["num-out-streams"] = num_out
            total_in += num_in
            total_out += num_out

            if has_attributes:
                props_size = self.ri(buf)
                coder["properties"] = buf.rh(props_size)

            coders.append(coder)

        num_bind_pairs = total_out - 1
        bind_pairs = []
        bind_pairs_info = []
        for _ in range(0, num_bind_pairs):
            in_id = self.ri(buf)
            out_id = self.ri(buf)
            bind_pairs.append((in_id, out_id))
            bind_pairs_info.append({"in-index": in_id, "out-index": out_id})

        num_packed = total_in - num_bind_pairs
        packed_streams = []
        if num_packed > 1:
            packed_streams = [self.ri(buf) for _ in range(0, num_packed)]

        folder = {
            "coders": coders,
            "total-in-streams": total_in,
            "total-out-streams": total_out,
        }
        if bind_pairs_info:
            folder["bind-pairs"] = bind_pairs_info
        if packed_streams:
            folder["packed-streams"] = packed_streams

        return folder, total_in, total_out, bind_pairs

    def read_pack_info(self, buf: Buf) -> dict:
        pack_pos = self.ri(buf)
        num_pack_streams = self.ri(buf)
        info: dict = {
            "pack-pos": pack_pos,
            "num-pack-streams": num_pack_streams,
        }

        while True:
            prop_id = buf.ru8()
            if prop_id == 0x00:
                break
            elif prop_id == 0x09:
                info["pack-sizes"] = [self.ri(buf) for _ in range(0, num_pack_streams)]
            elif prop_id == 0x0a:
                digests, _ = self.read_digests(buf, num_pack_streams)
                info["crcs"] = digests
            else:
                info["payload"] = hex(prop_id)
                info["unknown"] = True
                break

        return info

    def read_unpack_info(self, buf: Buf) -> tuple[dict, list[int], list[bool]]:
        info: dict = {}
        folder_unpack_sizes = []
        folder_crc_defined: list[bool] = []
        folder_out_counts = []
        folder_bound_out = []

        while True:
            prop_id = buf.ru8()
            if prop_id == 0x00:
                break
            elif prop_id == 0x0b:
                num_folders = self.ri(buf)
                external = buf.ru8()
                info["num-folders"] = num_folders
                info["external"] = bool(external)

                if external == 0:
                    folders = []
                    for _ in range(0, num_folders):
                        folder, _, total_out, bind_pairs = self.read_folder(buf)
                        folders.append(folder)
                        folder_out_counts.append(total_out)
                        folder_bound_out.append({out_id for _, out_id in bind_pairs})
                    info["folders"] = folders
                else:
                    info["data-stream-index"] = self.ri(buf)
            elif prop_id == 0x0c:
                unpack_sizes = []
                for id, out_count in enumerate(folder_out_counts):
                    sizes = [self.ri(buf) for _ in range(0, out_count)]
                    unpack_sizes.append(sizes)

                    bound_out = folder_bound_out[id]
                    unbound = [sizes[j] for j in range(0, out_count) if j not in bound_out]
                    folder_unpack_sizes.append(unbound[0] if unbound else sizes[-1])

                info["coders-unpack-sizes"] = unpack_sizes
            elif prop_id == 0x0a:
                num_folders = info.get("num-folders", 0)
                digests, folder_crc_defined = self.read_digests(buf, num_folders)
                info["crcs"] = digests
            else:
                info["payload"] = hex(prop_id)
                info["unknown"] = True
                break

        return info, folder_unpack_sizes, folder_crc_defined

    def read_substreams_info(
        self,
        buf: Buf,
        num_folders: int,
        folder_unpack_sizes: list[int],
        folder_crc_defined: list[bool],
    ) -> dict:
        info: dict = {}
        num_unpack_streams = [1] * num_folders

        while True:
            prop_id = buf.ru8()
            if prop_id == 0x00:
                break
            elif prop_id == 0x0d:
                num_unpack_streams = [self.ri(buf) for _ in range(0, num_folders)]
                info["num-unpack-streams-per-folder"] = num_unpack_streams
            elif prop_id == 0x09:
                sizes = []
                for i in range(0, num_folders):
                    count = num_unpack_streams[i]
                    if count == 0:
                        continue

                    total = 0
                    for _ in range(0, count - 1):
                        s = self.ri(buf)
                        sizes.append(s)
                        total += s

                    if i < len(folder_unpack_sizes):
                        sizes.append(folder_unpack_sizes[i] - total)
                info["sizes"] = sizes
            elif prop_id == 0x0a:
                num_digests = 0
                for i in range(0, num_folders):
                    has_folder_crc = i < len(folder_crc_defined) and folder_crc_defined[i]
                    if num_unpack_streams[i] != 1 or not has_folder_crc:
                        num_digests += num_unpack_streams[i]

                digests, _ = self.read_digests(buf, num_digests)
                info["crcs"] = digests
            else:
                info["unknown-property"] = hex(prop_id)
                break

        return info

    def read_streams_info(self, buf: Buf) -> dict:
        info: dict = {}
        folder_unpack_sizes: list[int] = []
        folder_crc_defined: list[bool] = []
        num_folders = 0

        while True:
            prop_id = buf.ru8()
            if prop_id == 0x00:
                break
            elif prop_id == 0x06:
                info["pack-info"] = self.read_pack_info(buf)
            elif prop_id == 0x07:
                unpack_info, folder_unpack_sizes, folder_crc_defined = self.read_unpack_info(buf)
                num_folders = unpack_info.get("num-folders", 0)
                info["unpack-info"] = unpack_info
            elif prop_id == 0x08:
                info["substreams-info"] = self.read_substreams_info(buf, num_folders, folder_unpack_sizes, folder_crc_defined)
            else:
                info["unknown-property"] = hex(prop_id)
                break

        return info

    def format_filetime(self, ts: int) -> str:
        try:
            return utils.filetime_to_date(ts)
        except (OverflowError, ValueError):
            return hex(ts)

    def read_files_info(self, buf: Buf) -> dict:
        num_files = self.ri(buf)
        info: dict = {"num-files": num_files}
        num_empty_streams = 0
        properties = []

        while True:
            prop_id = buf.ru8()
            if prop_id == 0x00:
                break

            size = self.ri(buf)
            buf.pasunit(size)

            prop = {
                "type": utils.unraw(prop_id, 1, self.PROP_IDS, True),
                "size": size,
            }

            match prop_id:
                case 0x0e:  # EmptyStream
                    bits = self.read_bits(buf, num_files)
                    num_empty_streams = sum(bits)
                    prop["values"] = bits
                case 0x0f | 0x10:  # EmptyFile / Anti
                    prop["values"] = self.read_bits(buf, num_empty_streams)
                case 0x11:  # Name
                    external = buf.ru8()
                    prop["external"] = bool(external)
                    if external == 0:
                        names = []
                        while buf.hasunit():
                            names.append(buf.rwzs())
                        prop["names"] = names
                    else:
                        prop["data-index"] = self.ri(buf)
                case 0x12 | 0x13 | 0x14:  # CTime / ATime / MTime
                    all_defined, defined = self.read_defined_bits(buf, num_files)
                    external = buf.ru8()
                    prop["all-defined"] = all_defined
                    prop["external"] = bool(external)
                    if external == 0:
                        times: list[str | None] = []
                        for is_defined in defined:
                            if is_defined:
                                times.append(self.format_filetime(buf.ru64l()))
                            else:
                                times.append(None)
                        prop["times"] = times
                    else:
                        prop["data-index"] = self.ri(buf)
                case 0x15:  # WinAttributes
                    all_defined, defined = self.read_defined_bits(buf, num_files)
                    external = buf.ru8()
                    prop["all-defined"] = all_defined
                    prop["external"] = bool(external)
                    if external == 0:
                        attrs: list[str | None] = []
                        for is_defined in defined:
                            if is_defined:
                                attrs.append(hex(buf.ru32l())[2:].zfill(8))
                            else:
                                attrs.append(None)
                        prop["attributes"] = attrs
                    else:
                        prop["data-index"] = self.ri(buf)
                case 0x18:  # StartPos
                    all_defined, defined = self.read_defined_bits(buf, num_files)
                    external = buf.ru8()
                    prop["all-defined"] = all_defined
                    prop["external"] = bool(external)
                    if external == 0:
                        positions: list[int | None] = []
                        for is_defined in defined:
                            if is_defined:
                                positions.append(buf.ru64l())
                            else:
                                positions.append(None)
                        prop["positions"] = positions
                    else:
                        prop["data-index"] = self.ri(buf)
                case 0x19:  # Dummy
                    pass
                case _:
                    prop["unknown"] = True
                    prop["data"] = buf.rh(buf.unit_or(0))

            buf.sapunit()
            properties.append(prop)

        info["properties"] = properties
        return info

    def read_header(self, buf: Buf) -> dict:
        header: dict = {}

        while buf.hasunit():
            prop_id = buf.ru8()
            if prop_id == 0x00:
                break
            elif prop_id == 0x02:
                header["archive-properties"] = self.read_archive_properties(buf)
            elif prop_id == 0x03:
                header["additional-streams-info"] = self.read_streams_info(buf)
            elif prop_id == 0x04:
                header["main-streams-info"] = self.read_streams_info(buf)
            elif prop_id == 0x05:
                header["files-info"] = self.read_files_info(buf)
            else:
                header["unknown-property"] = hex(prop_id)
                break

        return header

    def decode_folder(self, streams_info: dict, folder_id: int) -> Buf | None:
        pack_info = streams_info.get("pack-info")
        unpack_info = streams_info.get("unpack-info")
        if not pack_info or not unpack_info:
            return None

        folders = unpack_info.get("folders")
        pack_sizes = pack_info.get("pack-sizes")
        if not folders or folder_id >= len(folders) or not pack_sizes:
            return None

        pack_stream_id = 0
        for i in range(0, folder_id):
            f = folders[i]
            pack_stream_id += f["total-in-streams"] - len(f.get("bind-pairs", []))

        folder = folders[folder_id]
        num_packed = folder["total-in-streams"] - len(folder.get("bind-pairs", []))
        if num_packed != 1 or pack_stream_id >= len(pack_sizes):
            return None

        coders = folder.get("coders")
        if not coders or len(coders) != 1:
            return None

        coder = coders[0]
        coder_id = coder["id"]
        props = bytes.fromhex(coder.get("properties", ""))
        pack_offset = 32 + pack_info["pack-pos"] + sum(pack_sizes[:pack_stream_id])
        pack_size = pack_sizes[pack_stream_id]
        fd = utils.tempfd()

        try:
            with self.buf:
                self.buf.resetunit()
                self.buf.seek(pack_offset)

                if coder_id == "00":
                    utils.dd(self.buf, fd, pack_size)
                elif coder_id == "030101" and len(props) == 5:
                    p = props[0]
                    lc = p % 9
                    p //= 9
                    lp = p % 5
                    pb = p // 5
                    dict_size = int.from_bytes(props[1:5], "little")
                    dec = lzma.LZMADecompressor(
                        format=lzma.FORMAT_RAW,
                        filters=[
                            {
                                "id": lzma.FILTER_LZMA1,
                                "lc": lc,
                                "lp": lp,
                                "pb": pb,
                                "dict_size": dict_size,
                            }
                        ],
                    )
                    utils.stream_generic(dec, self.buf, fd, pack_size)
                elif coder_id == "21" and len(props) == 1:
                    p = props[0]
                    if p > 40:
                        fd.close()
                        return None
                    dict_size = 0xffffffff if p == 40 else ((2 | (p & 1)) << (p // 2 + 11))
                    dec = lzma.LZMADecompressor(
                        format=lzma.FORMAT_RAW,
                        filters=[{"id": lzma.FILTER_LZMA2, "dict_size": dict_size}],
                    )
                    utils.stream_generic(dec, self.buf, fd, pack_size)
                elif coder_id == "040202":
                    utils.stream_generic(bz2.BZ2Decompressor(), self.buf, fd, pack_size)
                elif coder_id == "040108":
                    utils.stream_deflate(self.buf, fd, pack_size)
                else:
                    fd.close()
                    return None
        except Exception:
            fd.close()
            return None

        crcs = unpack_info.get("crcs", {}).get("crcs")
        if crcs and folder_id < len(crcs) and crcs[folder_id] is not None:
            fd.seek(0)
            crc = 0
            while True:
                chunk = fd.read(1 << 24)
                if not chunk:
                    break
                crc = zlib.crc32(chunk, crc)
            if hex(crc)[2:].zfill(8) != crcs[folder_id]:
                fd.close()
                return None

        fd.seek(0)
        return Buf(fd)

    def decode_encoded_header(self, streams_info: dict) -> Buf | None:
        unpack_info = streams_info.get("unpack-info")
        if not unpack_info or len(unpack_info.get("folders", [])) != 1:
            return None

        return self.decode_folder(streams_info, 0)

    def build_files_tree(self, header: dict, tar: utils.TreeOutputter | None = None) -> dict:
        files_info = header.get("files-info")
        if not files_info:
            return {}

        num_files = files_info.get("num-files", 0)
        empty_streams = [False] * num_files
        empty_files: list[bool] = []
        anti: list[bool] = []
        names: list[str] = []
        ctimes: list[str | None] = []
        atimes: list[str | None] = []
        mtimes: list[str | None] = []
        win_attrs: list[str | None] = []
        start_pos: list[int | None] = []

        for prop in files_info.get("properties", []):
            match prop.get("type"):
                case "EmptyStream":
                    empty_streams = prop.get("values", empty_streams)
                case "EmptyFile":
                    empty_files = prop.get("values", [])
                case "Anti":
                    anti = prop.get("values", [])
                case "Name":
                    names = prop.get("names", [])
                case "CTime":
                    ctimes = prop.get("times", [])
                case "ATime":
                    atimes = prop.get("times", [])
                case "MTime":
                    mtimes = prop.get("times", [])
                case "WinAttributes":
                    win_attrs = prop.get("attributes", [])
                case "StartPos":
                    start_pos = prop.get("positions", [])

        streams_info = header.get("main-streams-info", {})
        unpack_info = streams_info.get("unpack-info", {})
        substreams_info = streams_info.get("substreams-info", {})
        num_folders = unpack_info.get("num-folders", 0)
        folders = unpack_info.get("folders", [])
        coders_unpack_sizes = unpack_info.get("coders-unpack-sizes", [])
        folder_crcs = unpack_info.get("crcs", {}).get("crcs", [])
        num_unpack_streams = substreams_info.get("num-unpack-streams-per-folder", [1] * num_folders)
        sub_sizes = substreams_info.get("sizes", [])
        sub_crcs = substreams_info.get("crcs", {}).get("crcs", [])

        folder_unpack_sizes = []
        for f_id in range(0, len(coders_unpack_sizes)):
            sizes = coders_unpack_sizes[f_id]
            bound_out = set()
            if f_id < len(folders):
                bound_out = {bp["out-index"] for bp in folders[f_id].get("bind-pairs", [])}
            unbound = [sizes[j] for j in range(0, len(sizes)) if j not in bound_out]
            folder_unpack_sizes.append(unbound[0] if unbound else sizes[-1])

        stream_entries = []
        size_id = 0
        digest_id = 0
        for f_id in range(0, num_folders):
            count = num_unpack_streams[f_id] if f_id < len(num_unpack_streams) else 1
            folder_crc = folder_crcs[f_id] if f_id < len(folder_crcs) else None
            has_folder_crc = folder_crc is not None
            folder_offset = 0

            for s_id in range(0, count):
                if sub_sizes and size_id < len(sub_sizes):
                    size = sub_sizes[size_id]
                    size_id += 1
                elif count == 1 and f_id < len(folder_unpack_sizes):
                    size = folder_unpack_sizes[f_id]
                else:
                    size = 0

                if count == 1 and has_folder_crc:
                    crc = folder_crc
                elif sub_crcs and digest_id < len(sub_crcs):
                    crc = sub_crcs[digest_id]
                    digest_id += 1
                else:
                    crc = None

                stream_entries.append({
                    "folder": f_id,
                    "stream": s_id,
                    "offset": folder_offset,
                    "size": size,
                    "crc": crc,
                })
                folder_offset += size

        folder_cache: dict[int, Buf | None] = {}
        tree: dict = {}
        empty_id = 0
        stream_id = 0

        try:
            for i in range(0, num_files):
                raw_name = names[i] if i < len(names) else f"file_{i}"
                parts = [p for p in raw_name.replace("\\", "/").split("/") if p and p != "."]
                if not parts:
                    parts = [raw_name]

                entry: dict = {
                    "name": parts[-1],
                    "path": "/".join(parts),
                }

                if i < len(ctimes) and ctimes[i] is not None:
                    entry["ctime"] = ctimes[i]
                if i < len(atimes) and atimes[i] is not None:
                    entry["atime"] = atimes[i]
                if i < len(mtimes) and mtimes[i] is not None:
                    entry["mtime"] = mtimes[i]
                if i < len(win_attrs) and win_attrs[i] is not None:
                    entry["win-attributes"] = win_attrs[i]
                if i < len(start_pos) and start_pos[i] is not None:
                    entry["start-pos"] = start_pos[i]

                is_empty = empty_streams[i] if i < len(empty_streams) else False
                if is_empty:
                    is_empty_file = empty_files[empty_id] if empty_id < len(empty_files) else False
                    is_anti = anti[empty_id] if empty_id < len(anti) else False
                    empty_id += 1

                    entry["empty-stream"] = True
                    entry["empty-file"] = is_empty_file
                    entry["anti"] = is_anti

                    if is_empty_file:
                        entry["type"] = "file"
                        entry["size"] = 0
                        entry["data"] = chew(b"")

                        if tar:
                            tar.add_file(entry["path"], Buf(b""))
                    else:
                        entry["type"] = "directory"
                        entry["children"] = {}

                        if tar:
                            tar.add_directory(entry["path"])
                else:
                    entry["type"] = "file"
                    entry["empty-stream"] = False

                    if stream_id < len(stream_entries):
                        st = stream_entries[stream_id]
                        stream_id += 1
                        f_id = st["folder"]

                        entry["folder"] = f_id
                        entry["stream"] = st["stream"]
                        entry["size"] = st["size"]
                        if st["crc"] is not None:
                            entry["crc"] = st["crc"]
                        if f_id < len(folders):
                            entry["coders"] = folders[f_id].get("coders", [])

                        if f_id not in folder_cache:
                            folder_cache[f_id] = self.decode_folder(streams_info, f_id)

                        fbuf = folder_cache[f_id]
                        if fbuf is not None:
                            fbuf.seek(st["offset"])
                            fbuf.setunit(st["size"])
                            with fbuf.subunit():
                                entry["data"] = chew(fbuf)

                                if tar:
                                    fbuf.seek(0)
                                    tar.add_file(entry["path"], fbuf)

                cur = tree
                for j in range(0, len(parts) - 1):
                    part = parts[j]
                    if part not in cur:
                        cur[part] = {
                            "type": "directory",
                            "name": part,
                            "path": "/".join(parts[: j + 1]),
                            "children": {},
                        }
                    elif "children" not in cur[part]:
                        cur[part]["children"] = {}
                    cur = cur[part]["children"]

                leaf = parts[-1]
                if leaf in cur and entry["type"] == "directory":
                    existing_children = cur[leaf].get("children", {})
                    cur[leaf].update(entry)
                    cur[leaf]["children"] = existing_children
                else:
                    cur[leaf] = entry
        finally:
            for fbuf in folder_cache.values():
                if fbuf is not None:
                    fbuf._file.close()

        return tree

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "7z"

        self.buf.skip(6)
        meta["version"] = f"{self.buf.ru8()}.{self.buf.ru8()}"
        start_crc = self.buf.ru32l()
        start_header_bytes = self.buf.peek(20)
        actual_start_crc = zlib.crc32(start_header_bytes)
        meta["start-header-crc"] = {
            "value": hex(start_crc)[2:].zfill(8),
            "correct": start_crc == actual_start_crc,
        }
        if not meta["start-header-crc"]["correct"]:
            meta["start-header-crc"]["actual"] = hex(actual_start_crc)[2:].zfill(8)

        meta["nextheader-offset"] = self.buf.ru64l()
        meta["nextheader-size"] = self.buf.ru64l()
        next_crc = self.buf.ru32l()

        self.buf.seek(meta["nextheader-offset"] + 32)
        next_header_bytes = self.buf.peek(meta["nextheader-size"])
        actual_next_crc = zlib.crc32(next_header_bytes)
        meta["nextheader-crc"] = {
            "value": hex(next_crc)[2:].zfill(8),
            "correct": next_crc == actual_next_crc,
        }
        if not meta["nextheader-crc"]["correct"]:
            meta["nextheader-crc"]["actual"] = hex(actual_next_crc)[2:].zfill(8)

        self.buf.pasunit(meta["nextheader-size"])

        if self.buf.hasunit():
            prop_id = self.buf.ru8()
            if prop_id == 0x01:
                meta["header"] = self.read_header(self.buf)
            elif prop_id == 0x17:
                encoded = self.read_streams_info(self.buf)
                meta["encoded-header"] = encoded

                hbuf = self.decode_encoded_header(encoded)
                if hbuf is not None:
                    try:
                        if hbuf.hasunit() and hbuf.ru8() == 0x01:
                            meta["header"] = self.read_header(hbuf)
                    finally:
                        hbuf._file.close()
            else:
                meta["unknown-header-type"] = utils.unraw(prop_id, 1, self.PROP_IDS, True)

        self.buf.sapunit()

        tar = utils.TreeOutputter.request(meta)

        if "header" in meta:
            meta["files"] = self.build_files_tree(meta["header"], tar)

        if tar:
            tar.finalize()

        return meta
