from .. import module, utils, constants, ruminant_types
from ..buf import Buf
from . import chew


@module.register
class Uf2Module(module.RuminantModule):
    desc = "UF2 files (e.g. for RP2040)."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(8) == b"UF2\nWQ]\x9e"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "uf2"

        meta["blocks"] = []
        while self.buf.peek(4) == b"UF2\n":
            block: dict = {}
            self.buf.pasunit(512)

            block["offset"] = self.buf.tell()
            self.buf.skip(4)
            block["second-magic-correct"] = self.buf.ru32l() == 0x9e5d5157
            block["flags"] = utils.unpack_flags(
                self.buf.ru32l(),
                (
                    (0, "not-flash"),
                    (12, "file-container"),
                    (13, "family-id-present"),
                    (14, "md5-present"),
                    (15, "extension-tags-present"),
                ),
            )
            block["address"] = f"0x{hex(self.buf.ru32l())[2:].zfill(8)}"
            block["bytes-used"] = self.buf.ru32l()
            block["block-number"] = self.buf.ru32l()
            block["total-block-number"] = self.buf.ru32l()

            if "family-id-present" in block["flags"]["names"]:
                block["family-id"] = utils.unraw(self.buf.ru32l(), 4, constants.UF2_FAMILY_IDS, True)
            elif "file-container" in block["flags"]["names"]:
                block["file-size"] = self.buf.ru32l()
            else:
                block["unused"] = self.buf.ru32l()

            self.buf.pasunit(476)

            if "extension-tags-present" in block["flags"]["names"]:
                self.buf.skip(block["bytes-used"])
                if block["bytes-used"] % 4:
                    self.buf.skip(4 - (block["bytes-used"] % 4))

                block["extension-tags"] = []
                while self.buf.hasunit():
                    tag: dict = {}

                    tag["size"] = self.buf.ru8()
                    if tag["size"] == 0 and self.buf.pu24l() == 0:
                        break

                    tag["type"] = utils.unraw(
                        self.buf.ru24l(),
                        3,
                        {0x9957e3: "RP2350 Errata E10 abs block"},
                        True,
                    )

                    self.buf.pasunit(tag["size"] - 4)

                    tag["payload"] = {}
                    match tag["type"]:
                        case "RP2350 Errata E10 abs block":
                            pass
                        case _:
                            tag["payload"]["raw"] = self.buf.rh(self.buf.unit)
                            tag["unknown"] = True

                    self.buf.sapunit()
                    block["extension-tags"].append(tag)

            self.buf.sapunit()
            block["third-magic-correct"] = self.buf.ru32l() == 0x0ab16f30

            self.buf.sapunit()
            meta["blocks"].append(block)

        families = set()
        for block in meta["blocks"]:
            families.add(block.get("family-id", "Generic"))

        meta["families"] = list(families)

        spans = {}
        for block in meta["blocks"]:
            family_id = block.get("family-id", "Generic")

            if family_id not in spans:
                spans[family_id] = utils.Span()

            spans[family_id].add(int(block["address"][2:], 16), block["bytes-used"])

        with self.buf:
            data: dict = {}

            for k, v in spans.items():
                data[k] = {}
                for span in v.ranges:
                    tspan = tuple(span)

                    data[k][tspan] = bytearray(tspan[1] - tspan[0])

            for block in meta["blocks"]:
                family_id = block.get("family-id", "Generic")
                bspan: tuple | None = None
                for r in spans[family_id].ranges:
                    if int(block["address"][2:], 16) >= r[0]:
                        bspan = tuple(r)
                        break

                assert bspan is not None

                self.buf.seek(block["offset"] + 32)
                buf = data[family_id][bspan]
                base = int(block["address"][2:], 16) - bspan[0]
                for i in range(0, block["bytes-used"]):
                    buf[base + i] = self.buf.ru8()

        meta["ranges"] = {}
        for k, v in data.items():
            meta["ranges"][k] = {}

            for k2, v2 in v.items():
                meta["ranges"][k][f"0x{hex(k2[0])[2:].zfill(8)}-0x{hex(k2[1])[2:].zfill(8)}"] = chew(Buf(v2), blob_mode=True)

        return meta


@module.register
class GrubModuleModule(module.RuminantModule):
    desc = "GRUB 2 module files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"mimg"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "grub-module"

        self.buf.skip(4)
        meta["data"] = {}
        meta["data"]["padding"] = self.buf.ru32l()
        meta["data"]["offset"] = self.buf.ru64l()
        meta["data"]["size"] = self.buf.ru64l()
        meta["data"]["modules"] = []

        self.buf.pasunit(meta["data"]["size"] - 24)
        self.buf.skip(meta["data"]["offset"] - 24)

        while self.buf.hasunit():
            module = {}
            module["type"] = utils.unraw(
                self.buf.ru32l(),
                4,
                {
                    0x00000000: "ELF",
                    0x00000001: "MEMDISK",
                    0x00000002: "CONFIG",
                    0x00000003: "PREFIX",
                    0x00000004: "PUBKEY",
                    0x00000005: "DTB",
                    0x00000006: "DISABLE_SHIM_LOCK",
                },
            )
            module["length"] = self.buf.ru32l()

            self.buf.pasunit(module["length"] - 8)

            match module["type"]["raw"]:
                case 0 | 1:
                    with self.buf.subunit():
                        module["data"] = chew(self.buf)
                case 3:
                    module["data"] = self.buf.rs(self.buf.unit)
                case _:
                    module["unknown"] = True
                    with self.buf.subunit():
                        module["data"] = chew(self.buf, blob_mode=True)

            self.buf.sapunit()

            meta["data"]["modules"].append(module)

        self.buf.sapunit()

        return meta


@module.register
class EfiSignatureListModule(module.RuminantModule):
    desc = "EFI signature lists."

    GUIDS = ("a5c059a1-94e4-4aa7-87b5-ab155c2bf072",)

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        if buf.available() < 4:
            return False

        if buf.available() > 16 and buf.pguid() in EfiSignatureListModule.GUIDS:
            return True

        with buf:
            buf.skip(4)
            return buf.available() > 16 and buf.pguid() in EfiSignatureListModule.GUIDS

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "efi-signature-list"

        if self.buf.pguid() not in EfiSignatureListModule.GUIDS:
            meta["flags"] = self.buf.ru32l()

        meta["guid"] = self.buf.rguid()
        meta["signature-list-size"] = self.buf.ru32l()
        self.buf.pasunit(meta["signature-list-size"] - 20)
        meta["signature-header-size"] = self.buf.ru32l()
        meta["signature-size"] = self.buf.ru32l()
        meta["signature-header"] = self.buf.rh(meta["signature-header-size"])

        meta["signatures"] = []
        while self.buf.hasunit():
            sig: dict = {}
            sig["owner"] = self.buf.rguid()

            self.buf.pasunit(min(meta["signature-size"], self.buf.available()))

            sig["data"] = utils.read_der(self.buf)

            self.buf.sapunit()
            meta["signatures"].append(sig)

        self.buf.sapunit()

        return meta


@module.register
class AcpiModule(module.RuminantModule):
    dev = True
    desc = "ACPI tables like the ones in /sys/firmware/acpi/tables."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        if buf.available() < 8:
            return False

        with buf:
            header = buf.rs(4)

            if header not in (
                "APIC",
                "BATB",
                "BGRT",
                "CDIT",
                "CRAT",
                "DSDT",
                "ECDT",
                "FACP",
                "FACS",
                "FPDT",
                "HPET",
                "IVRS",
                "MCFG",
                "POAT",
                "SDEV",
                "SSDT",
                "TPM2",
                "UEFI",
                "VFCT",
                "WSMT",
            ):
                return False

            if buf.ru32l() > buf.available() + 8:
                return False

        return True

    def read_pkglen(self):
        first = self.buf.ru8()
        length = first & 0x3f
        s = 6

        for i in range(first >> 6):
            length |= self.buf.ru8() << s
            s += 8

        return length

    def read_list(self):
        terms = []
        while self.buf.unit > 0:
            term = self.read_aml_op()
            terms.append(term)

            if term["code"].startswith("Unknown"):
                break

        return terms

    def read_namestring(self):
        name = ""

        if self.buf.pu8() == 0x5c:
            name += "\\"
            self.buf.skip(1)

        while self.buf.pu8() == 0x5e:
            name += "^"
            self.buf.skip(1)

        if self.buf.pu8() == 0x2e:
            self.buf.skip(1)
            name += self.buf.rs(8)
        elif self.buf.pu8() == 0x2f:
            self.buf.skip(1)
            count = self.buf.ru8()
            name += self.buf.rs(4 * count)
        else:
            name += self.buf.rs(4)

        return name

    def read_field(self):
        match self.buf.pu8():
            case 0x00:
                return {"type": "ReservedField", "length": self.read_pkglen()}
            case 0x01:
                return {
                    "type": "AccessField",
                    "access": utils.unraw(
                        self.buf.rb(2),
                        1,
                        {
                            0x00: "Normal",
                            0x01: "Bytes",
                            0x02: "RawBytes",
                            0x03: "RawProcessBytes",
                        },
                        True,
                    ),
                    "reserved": self.buf.rb(2),
                    "access-type": utils.unraw(
                        self.buf.rb(4),
                        1,
                        {
                            0x00: "Any",
                            0x01: "Byte",
                            0x02: "Word",
                            0x03: "DWord",
                            0x04: "QWord",
                            0x05: "Buffer",
                            0x06: "Reserved",
                        },
                        True,
                    ),
                    "access-attrib": utils.unraw(
                        self.buf.ru8(),
                        1,
                        {
                            0x02: "Quick",
                            0x04: "SendReceive",
                            0x06: "Byte",
                            0x08: "Word",
                            0x0a: "Block",
                            0x0c: "ProcessCall",
                            0x0d: "BlockProcessCall",
                        },
                        True,
                    ),
                }
            case 0x02 | 0x03:
                raise NotImplementedError()
            case _:
                return {
                    "type": "NamedField",
                    "name": self.buf.rs(4),
                    "length": self.read_pkglen(),
                }

    def read_address(self):
        addr = {}
        addr["address-space"] = utils.unraw(
            self.buf.ru8(),
            1,
            {
                0x00: "SystemMemory",
                0x01: "SystemIO",
                0x02: "PCI_Config",
                0x03: "EmbeddedControl",
                0x04: "SMBus",
                0x05: "System CMOS",
                0x06: "PciBarTarget",
                0x07: "IPMI",
                0x08: "GeneralPurposeIO",
                0x09: "GenericSerialBus",
                0x0a: "PCC",
            },
            True,
        )
        addr["register-bit-width"] = self.buf.ru8()
        addr["register-bit-offset"] = self.buf.ru8()
        addr["reserved2"] = self.buf.ru8()
        addr["address"] = "0x" + hex(self.buf.ru64l())[2:].zfill(16)
        return addr

    def read_aml_op(self):
        op = {}
        code = self.buf.ru8()
        if code == 0x5b:
            code = (code << 8) | self.buf.ru8()

        match code:
            case 0x00:
                op["code"] = "ZeroOp"
            case 0x01:
                op["code"] = "OneOp"
            case 0x08:
                op["code"] = "NameOp"

                op["name"] = self.read_namestring()
                op["ref"] = self.read_aml_op()
            case 0x0a:
                op["code"] = "BytePrefix"

                op["value"] = self.buf.ru8()
            case 0x0b:
                op["code"] = "WordPrefix"

                op["value"] = self.buf.ru16l()
            case 0x0c:
                op["code"] = "DWordPrefix"

                op["value"] = self.buf.ru32l()
            case 0x10:
                op["code"] = "ScopeOp"
                op["length"] = self.read_pkglen()
                self.buf.pasunit(op["length"] - 1)

                op["name"] = self.read_namestring()
                op["terms"] = self.read_list()

                self.buf.sapunit()
            case 0x11:
                op["code"] = "BufferOp"
                pos = self.buf.tell()
                op["length"] = self.read_pkglen()

                op["size"] = self.read_aml_op()
                op["values"] = self.buf.rh(
                    max(
                        0,
                        min(op["size"]["value"], op["length"] - (self.buf.tell() - pos)),
                    )
                )
            case 0x14:
                op["code"] = "MethodOp"
                op["length"] = self.read_pkglen()
                self.buf.pasunit(op["length"] - 1)

                op["name"] = self.read_namestring()
                op["sync-level"] = self.buf.rb(4)
                op["serialized"] = bool(self.buf.rb(1))
                op["argument-count"] = self.buf.rb(3)
                op["terms"] = self.read_list()

                self.buf.sapunit()
            case 0x15:
                op["code"] = "ExternalOp"

                op["name"] = self.read_namestring()
                op["object-type"] = utils.unraw(
                    self.buf.ru8(),
                    1,
                    {
                        0x00: "Zero",
                        0x01: "Device",
                        0x02: "Event",
                        0x03: "Mutex",
                        0x04: "Method",
                        0x05: "Processor",
                        0x06: "Region",
                        0x07: "PowerResource",
                        0x08: "ByteData",
                        0x09: "WordData",
                        0x0a: "DWordData",
                        0x0b: "StringData",
                        0x0c: "BufferData",
                        0x0d: "PackageData",
                        0x0e: "QWordData",
                        0x0f: "ThermalZone",
                    },
                    True,
                )
                op["argument-count"] = self.buf.ru8()
            case 0x68:
                op["code"] = "Arg0Op"
            case 0x69:
                op["code"] = "Arg1Op"
            case 0x6a:
                op["code"] = "Arg2Op"
            case 0x6b:
                op["code"] = "Arg3Op"
            case 0x6c:
                op["code"] = "Arg4Op"
            case 0x6d:
                op["code"] = "Arg5Op"
            case 0x6e:
                op["code"] = "Arg6Op"
            case 0x93:
                op["code"] = "LEqualOp"

                op["left"] = self.read_aml_op()
                op["right"] = self.read_aml_op()
            case 0xa0:
                op["code"] = "IfOp"
                op["length"] = self.read_pkglen()
                self.buf.pasunit(op["length"] - 1)

                op["arg"] = self.read_aml_op()
                op["terms"] = self.read_list()

                self.buf.sapunit()
            case 0x5b01:
                op["code"] = "MutexOp"

                op["name"] = self.read_namestring()
                op["reserved"] = self.buf.rb(4)
                op["sync-level"] = self.buf.rb(4)
            case 0x5b80:
                op["code"] = "OpRegionOp"

                op["name"] = self.read_namestring()
                op["region"] = utils.unraw(
                    self.buf.ru8(),
                    1,
                    {
                        0x00: "SystemMemory",
                        0x01: "SystemIO",
                        0x02: "PCI_Config",
                        0x03: "EmbeddedControl",
                        0x04: "SMBus",
                        0x05: "System CMOS",
                        0x06: "PciBarTarget",
                        0x07: "IPMI",
                        0x08: "GeneralPurposeIO",
                        0x09: "GenericSerialBus",
                        0x0a: "PCC",
                    },
                    True,
                )
                op["offset"] = self.read_aml_op()
                op["length"] = self.read_aml_op()
            case 0x5b81:
                op["code"] = "FieldOp"
                op["length"] = self.read_pkglen()
                self.buf.pasunit(op["length"] - 1)

                op["name"] = self.read_namestring()
                op["reserved"] = self.buf.rb(1)
                op["update-rule"] = utils.unraw(
                    self.buf.rb(2),
                    1,
                    {0x00: "Preserve", 0x01: "WriteAsOnes", 0x02: "WriteAsZeros"},
                    True,
                )
                op["lock-rule"] = bool(self.buf.rb(1))
                op["access-type"] = utils.unraw(
                    self.buf.rb(4),
                    1,
                    {
                        0x00: "Any",
                        0x01: "Byte",
                        0x02: "Word",
                        0x03: "DWord",
                        0x04: "QWord",
                        0x05: "Buffer",
                        0x06: "Reserved",
                    },
                    True,
                )
                op["fields"] = []
                while self.buf.unit > 0:
                    op["fields"].append(self.read_field())

                self.buf.sapunit()
            case _:
                op["code"] = f"Unknown (0x{hex(code)[2:].zfill(2)})"

        return op

    def read_aml(self):
        tbl = {}
        tbl["opcodes"] = self.read_list()

        return tbl

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "acpi"

        meta["table-name"] = self.buf.rs(4)
        meta["length"] = self.buf.ru32l()
        self.buf.pasunit(meta["length"] - 8)

        meta["version"] = self.buf.ru8()

        csum = self.buf.ru8()
        with self.buf:
            self.buf.resetunit()
            self.buf.seek(self.buf.tell() - 10)
            actual_csum = (0x100 - (sum(self.buf.read(meta["length"]))) + csum) & 0xff
            meta["checksum"] = {"value": csum, "correct": csum == actual_csum}

            if not meta["checksum"]["correct"]:
                meta["checksum"]["actual"] = actual_csum

        meta["oem-id"] = self.buf.rs(6)
        meta["oem-table-id"] = self.buf.rs(8)
        meta["oem-revision"] = self.buf.ru32l()
        meta["creator"] = self.buf.rs(4)
        meta["creator-revision"] = self.buf.ru32l()

        meta["data"] = {}
        match meta["table-name"]:
            case "DSDT" | "SSDT" | "PSDT" | "OSDT":
                meta["data"] = self.read_aml()
            case "UEFI":
                meta["data"]["identifier"] = self.buf.rguid()
                meta["data"]["data-offset"] = self.buf.ru16l()
                self.buf.skip(meta["data"]["data-offset"] - 54)

                with self.buf.subunit():
                    meta["data"]["blob"] = chew(self.buf)
            case "HPET":
                meta["data"]["hardware-rev-id"] = self.buf.ru8()
                meta["data"]["comparator-count"] = self.buf.rb(5)
                meta["data"]["counter-size"] = self.buf.rb(1)
                meta["data"]["reserved1"] = self.buf.rb(1)
                meta["data"]["legacy-replacement"] = self.buf.rb(1)
                meta["data"]["pci-vendor-id"] = utils.unraw(self.buf.ru16l(), 2, constants.PCI_VENDORS, True)
                meta["data"]["address"] = self.read_address()
                meta["data"]["hpet-number"] = self.buf.ru8()
                meta["data"]["minimum-tick"] = self.buf.ru16l()
                meta["data"]["page-protection"] = self.buf.ru8()
            case "BGRT":
                meta["data"]["version"] = self.buf.ru16l()
                meta["data"]["reserved"] = self.buf.rb(5)
                meta["data"]["orientation-degrees"] = ["0", "90", "180", "270"][self.buf.rb(2)]
                meta["data"]["displayed"] = bool(self.buf.rb(1))
                meta["data"]["image-type"] = (utils.unraw(self.buf.ru8(), 1, {0x00: "Bitmap"}, True),)
                meta["data"]["address"] = ("0x" + hex(self.buf.ru64l())[2:].zfill(16),)
                meta["data"]["x-offset"] = self.buf.ru32l()
                meta["data"]["y-offset"] = self.buf.ru32l()
            case "ECDT":
                meta["data"]["control-port"] = self.read_address()
                meta["data"]["data-port"] = self.read_address()
                meta["data"]["uid"] = self.buf.ru32l()
                meta["data"]["gpe"] = self.buf.ru8()
                meta["data"]["id"] = self.buf.rzs()
            case "WSMT":
                meta["data"]["flags"] = utils.unpack_flags(
                    self.buf.ru32l(),
                    (
                        (0, "FIXED_COMM_BUFFERS"),
                        (1, "COMM_BUFFER_NESTED_PTR_PROTECTION"),
                        (2, "SYSTEM_RESOURCE_PROTECTION"),
                    ),
                )
            case _:
                with self.buf.subunit():
                    meta["data"]["blob"] = chew(self.buf)
                meta["unknown"] = True

        self.buf.sapunit()
        return meta


@module.register
class IntelFlashModule(module.RuminantModule):
    dev = True
    desc = "Intel-based motherboard flash dumps.\nYou can extract yours if you're on an Intel system by installing flashrom and running 'flashrom -p internal -r flash.bin'."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        if buf.available() < 32:
            return False

        return buf.peek(20)[16:20] == b"\x5a\xa5\xf0\x0f"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "intel-flash"

        meta["flash-descriptor"] = {}

        self.buf.pasunit(4096)
        meta["flash-descriptor"]["reserved-vector"] = chew(self.buf.read(16), blob_mode=True)
        meta["flash-descriptor"]["signature"] = hex(self.buf.ru32l())[2:].zfill(8)
        temp = self.buf.ru32l()
        meta["flash-descriptor"]["flmap0"] = {
            "raw": temp,
            "component-base": (temp >> 0) & ((1 << 8) - 1),
            "number-of-flash-chips": (temp >> 8) & ((1 << 2) - 1),
            "padding0": (temp >> 10) & ((1 << 6) - 1),
            "region-base": (temp >> 16) & ((1 << 8) - 1),
            "number-of-regions": (temp >> 24) & ((1 << 3) - 1),
            "padding1": (temp >> 27) & ((1 << 5) - 1),
        }
        meta["flash-descriptor"]["flmap1"] = {
            "raw": temp,
            "master-base": (temp >> 0) & ((1 << 8) - 1),
            "number-of-regions": (temp >> 8) & ((1 << 2) - 1),
            "padding0": (temp >> 10) & ((1 << 6) - 1),
            "pch-straps-base": (temp >> 16) & ((1 << 8) - 1),
            "number-of-pch-straps": (temp >> 24) & ((1 << 8) - 1),
        }
        meta["flash-descriptor"]["flmap2"] = {
            "raw": temp,
            "proc-straps-base": (temp >> 0) & ((1 << 8) - 1),
            "number-of-proc-straps": (temp >> 8) & ((1 << 8) - 1),
            "padding0": (temp >> 16) & ((1 << 16) - 1),
        }
        meta["flash-descriptor"]["flmap3"] = {
            "raw": temp,
        }

        self.buf.skip(3836 - self.buf.tell())
        meta["flash-descriptor"]["vscc-table-base"] = self.buf.ru8()
        meta["flash-descriptor"]["vscc-table-size"] = self.buf.ru8()
        meta["flash-descriptor"]["reserved9"] = self.buf.ru16()

        self.buf.sapunit()

        return meta


@module.register
class IntelMicrocodeModule(module.RuminantModule):
    desc = "Intel microcode files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        if buf.available() < 48:
            return False

        with buf:
            if buf.ru32l() != 1:
                return False

            buf.skip(4)

            if not IntelMicrocodeModule.valid_bcd(buf.ru8()):
                return False

            if buf.ru8() not in (0x19, 0x20):
                return False

            val = buf.ru8()
            if not IntelMicrocodeModule.valid_bcd(val) or val > 0x31:
                return False

            if buf.ru8() not in (
                0x01,
                0x02,
                0x03,
                0x04,
                0x05,
                0x06,
                0x07,
                0x08,
                0x09,
                0x10,
                0x11,
                0x12,
            ):
                return False

            buf.seek(32)
            length = buf.ru32l()
            if length == 0:
                length = 2048

            buf.seek(0)

            if length % 4 != 0 or length > buf.available():
                return False

            s = 0
            for i in range(0, length, 4):
                s += buf.ru32l()

            return s & 0xffffffff == 0

    @staticmethod
    def valid_bcd(val):
        return (val & 0x0f) < 10 and (val >> 4) < 10

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "intel-microcode"

        meta["header"] = {}
        meta["header"]["version"] = self.buf.ru32l()
        meta["header"]["revision"] = self.buf.ru32l()

        year = self.buf.ru16l()
        day = self.buf.ru8()
        month = self.buf.ru8()
        meta["header"]["date"] = f"{hex(year)[2:].zfill(4)}-{hex(month)[2:].zfill(2)}-{hex(day)[2:].zfill(2)}"
        meta["header"]["processor-signature"] = {"raw": self.buf.ru32l()}
        meta["header"]["processor-signature"]["hex"] = hex(meta["header"]["processor-signature"]["raw"])[2:].zfill(8)
        meta["header"]["processor-signature"]["stepping"] = (meta["header"]["processor-signature"]["raw"] >> 0) & 0x0f
        meta["header"]["processor-signature"]["model"] = (meta["header"]["processor-signature"]["raw"] >> 4) & 0x0f
        meta["header"]["processor-signature"]["family"] = (meta["header"]["processor-signature"]["raw"] >> 8) & 0x0f
        meta["header"]["processor-signature"]["processor-type"] = (meta["header"]["processor-signature"]["raw"] >> 12) & 0x03
        meta["header"]["processor-signature"]["extended-model"] = (meta["header"]["processor-signature"]["raw"] >> 16) & 0x0f
        meta["header"]["processor-signature"]["extended-family"] = (meta["header"]["processor-signature"]["raw"] >> 20) & 0xff

        family = meta["header"]["processor-signature"]["family"]
        model = meta["header"]["processor-signature"]["model"]
        if family == 0x0f:
            family += meta["header"]["processor-signature"]["extended-family"]
        if family in (0x06, 0x0f):
            model += meta["header"]["processor-signature"]["extended-model"] << 4

        meta["header"]["processor-signature"]["linux-name"] = (
            f"{hex(family)[2:].zfill(2)}-{hex(model)[2:].zfill(2)}-{hex(meta['header']['processor-signature']['stepping'])[2:].zfill(2)}"
        )
        meta["header"]["checksum"] = self.buf.rh(4)
        meta["header"]["loader-revision"] = self.buf.ru32l()
        meta["header"]["data-size"] = self.buf.ru32l()
        meta["header"]["total-size"] = self.buf.ru32l()
        meta["header"]["reserved"] = self.buf.rh(12)

        self.buf.pasunit((meta["header"]["total-size"] if meta["header"]["total-size"] != 0 else 2048) - self.buf.tell())

        with self.buf:
            has_exponent = False
            exponent_offset = 255

            with self.buf:
                self.buf.skip(255)

                while self.buf.unit is not None and self.buf.unit > 4:
                    if self.buf.pu32l() == 17:
                        has_exponent = True
                        break

                    self.buf.skip(1)
                    exponent_offset += 1

            if has_exponent:
                meta["signature"] = {}
                with self.buf:
                    self.buf.skip(exponent_offset - 256)
                    meta["signature"]["public-key-offset"] = self.buf.tell()
                    meta["signature"]["modulus"] = self.buf.rh(256)
                    meta["signature"]["exponent"] = self.buf.ru32l()

                n = int.from_bytes(bytes.fromhex(meta["signature"]["modulus"]), "little")
                e = meta["signature"]["exponent"]

                with self.buf:
                    while self.buf.unit is not None and self.buf.unit > 256:
                        c = int.from_bytes(self.buf.peek(256), "little")
                        m = pow(c, e, n)

                        if (m >> 2024) == 0x01ff:
                            meta["signature"]["signature-offset"] = self.buf.tell()
                            meta["signature"]["signature-encrypted"] = self.buf.rh(256)
                            meta["signature"]["signature-decrypted"] = hex(m)[2:].zfill(512)
                            meta["signature"]["signature-hash"] = hex(m)[2:].zfill(512)[448:]
                            break

                        self.buf.skip(1)

        with self.buf.subunit():
            meta["payload"] = chew(self.buf, blob_mode=True)

        self.buf.sapunit()

        return meta
