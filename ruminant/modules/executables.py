from .. import module, utils, constants, ruminant_types
from ..buf import Buf
from . import chew
import time


@module.register
class WasmModule(module.RuminantModule):
    desc = "WASM module files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"\x00asm"

    def read_name(self):
        return self.buf.rs(self.buf.ruleb())

    def read_element(self, short=False):
        typ = self.buf.ru8()
        value = {}

        match typ:
            case 0x2b:
                value["type"] = "name"
                value["name"] = self.read_name()

                if short:
                    value = value["name"]
            case 0x60:
                value["type"] = "func"
                value["param"] = self.read_list(short)
                value["result"] = self.read_list(short)

                if short:
                    value = "(" + ", ".join(value["param"]) + ") -> (" + ", ".join(value["result"]) + ")"
            case 0x7c | 0x7d | 0x7e | 0x7f:
                value["type"] = "type"
                value["name"] = {0x7c: "f64", 0x7d: "f32", 0x7e: "i64", 0x7f: "i32"}[typ]

                if short:
                    value = value["name"]
            case _:
                raise ValueError(f"Unknown type {typ}")

        return value

    def read_list(self, short=False):
        count = self.buf.ruleb()

        return [self.read_element(short) for i in range(0, count)]

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "wasm"

        self.buf.skip(4)
        meta["version"] = self.buf.ru32l()

        meta["sections"] = []
        while self.buf.available() > 0:
            section: dict = {}

            section_id = self.buf.ru8()
            section_length = self.buf.ruleb()

            self.buf.pushunit()
            self.buf.setunit(section_length)

            section["id"] = None
            section["length"] = section_length
            section["data"] = {}
            match section_id:
                case 0x00:
                    section["id"] = "Custom"
                    section["data"]["name"] = self.read_name()

                    match section["data"]["name"]:
                        case "target_features":
                            section["data"]["features"] = self.read_list(short=True)
                        case "producers":
                            section["data"]["fields"] = {}
                            for i in range(0, self.buf.ruleb()):
                                key = self.read_name()

                                section["data"]["fields"][key] = {}
                                for j in range(0, self.buf.ruleb()):
                                    key2 = self.read_name()
                                    section["data"]["fields"][key][key2] = self.read_name()
                        case "linking":
                            section["data"]["version"] = self.buf.ruleb()

                            match section["data"]["version"]:
                                case 2:
                                    section["data"]["subsections"] = []

                                    while self.buf.hasunit():
                                        subsection: dict = {}
                                        typ2 = self.buf.ru8()

                                        self.buf.pushunit()
                                        self.buf.setunit(self.buf.ruleb())

                                        match typ2:
                                            case 0x08:
                                                subsection["type"] = "WASM_SYMBOL_TABLE"
                                            case _:
                                                subsection["type"] = f"UNKNOWN (0x{hex(typ2)[2:].zfill(2)})"
                                                subsection["unknown"] = True

                                        self.buf.skipunit()
                                        self.buf.popunit()

                                        section["data"]["subsections"].append(subsection)

                                case _:
                                    section["unknown"] = True
                        case ".debug_str":
                            section["data"]["strings"] = []
                            while self.buf.hasunit():
                                section["data"]["strings"].append(self.buf.rzs())

                            for i in range(0, len(section["data"]["strings"])):
                                if section["data"]["strings"][i].startswith("_Z"):
                                    section["data"]["strings"][i] = {
                                        "raw": section["data"]["strings"][i],
                                        "demangled": utils.demangle(section["data"]["strings"][i]),
                                    }
                        case _:
                            with self.buf.subunit():
                                section["data"]["blob"] = chew(self.buf)
                case 0x01:
                    section["id"] = "Type"
                    section["data"]["types"] = self.read_list(True)
                case _:
                    section["id"] = f"Unknown (0x{hex(section_id)[2:].zfill(2)})"
                    section["unknown"] = True

            self.buf.skipunit()
            self.buf.popunit()

            meta["sections"].append(section)

        return meta


@module.register
class ElfModule(module.RuminantModule):
    desc = "ELF files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"\x7fELF"

    def hex(self, val):
        return {"raw": val, "hex": "0x" + hex(val)[2:].zfill(16 if self.wide else 8)}

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "elf"

        self.buf.skip(4)

        meta["header"] = {}
        meta["header"]["class"] = utils.unraw(self.buf.ru8(), 1, {1: "32-bit", 2: "64-bit"})
        self.wide = meta["header"]["class"]["raw"] != 1

        meta["header"]["data"] = utils.unraw(self.buf.ru8(), 1, {1: "little endian", 2: "big endian"})
        self.little = meta["header"]["data"]["raw"] == 1

        meta["header"]["version"] = self.buf.ru8()
        meta["header"]["abi"] = utils.unraw(
            self.buf.ru8(),
            1,
            {
                0x00: "System V",
                0x01: "HP-UX",
                0x02: "NetBSD",
                0x03: "Linux",
                0x04: "GNU Hurd",
                0x06: "Solaris",
                0x07: "AIX (Monterey)",
                0x08: "IRIX",
                0x09: "FreeBSD",
                0x0A: "Tru64",
                0x0B: "Novell Modesto",
                0x0C: "OpenBSD",
                0x0D: "OpenVMS",
                0x0E: "NonStop Kernel",
                0x0F: "AROS",
                0x10: "FenixOS",
                0x11: "Nuxi CloudABI",
                0x12: "Stratus Technologies OpenVOS",
            },
        )
        meta["header"]["abi-version"] = self.buf.ru8()
        meta["header"]["padding"] = self.buf.rh(7)
        meta["header"]["type"] = utils.unraw(
            self.buf.ru16l() if self.little else self.buf.ru16(),
            2,
            {
                0x0000: "ET_NONE",
                0x0001: "ET_REL",
                0x0002: "ET_EXEC",
                0x0003: "ET_DYN",
                0x0004: "ET_CORE",
                0xfe00: "ET_SCE_EXEC",
                0xfe04: "ET_SCE_RELEXEC",
                0xfe0c: "ET_SCE_STUBLIB",
                0xfe10: "ET_SCE_DYNEXEC",
                0xfe18: "ET_SCE_DYNAMIC",
                0xff80: "ET_SCE_IOPRELEXEC",
                0xff81: "ET_SCE_IOPRELEXEC2",
                0xff90: "ET_SCE_EERELEXEC",
                0xff91: "ET_SCE_EERELEXEC2",
                0xffa0: "ET_SCE_PSPRELEXEC",
                0xffa4: "ET_SCE_PPURELEXEC",
                0xffa5: "ET_SCE_ARMRELEXEC",
                0xffa8: "ET_SCE_PSPOVERLAY",
            },
        )
        meta["header"]["machine"] = utils.unraw(
            self.buf.ru16l() if self.little else self.buf.ru16(),
            2,
            {
                0x00: "None",
                0x01: "AT&T WE 32100",
                0x02: "SPARC",
                0x03: "x86",
                0x04: "Motorola 68000 (M68k)",
                0x05: "Motorola 88000 (M88k)",
                0x06: "Intel MCU",
                0x07: "Intel 80860",
                0x08: "MIPS",
                0x09: "IBM System/370",
                0x0a: "MIPS RS3000 Little-endian",
                0x0b: "Reserved",
                0x0c: "Reserved",
                0x0d: "Reserved",
                0x0e: "Reserved",
                0x0f: "Hewlett-Packard PA-RISC",
                0x13: "Intel 80960",
                0x14: "PowerPC",
                0x15: "PowerPC (64-bit)",
                0x16: "S390, including S390x",
                0x17: "IBM SPU/SPC",
                0x18: "Reserved",
                0x19: "Reserved",
                0x1a: "Reserved",
                0x1b: "Reserved",
                0x1c: "Reserved",
                0x1d: "Reserved",
                0x1e: "Reserved",
                0x1f: "Reserved",
                0x20: "Reserved",
                0x21: "Reserved",
                0x22: "Reserved",
                0x23: "Reserved",
                0x24: "NEC V800",
                0x25: "Fujitsu FR20",
                0x26: "TRW RH-32",
                0x27: "Motorola RCE",
                0x28: "Arm (up to Armv7/AArch32)",
                0x29: "Digital Alpha",
                0x2a: "SuperH",
                0x2b: "SPARC Version 9",
                0x2c: "Siemens TriCore embedded processor",
                0x2d: "Argonaut RISC Core",
                0x2e: "Hitachi H8/300",
                0x2f: "Hitachi H8/300H",
                0x30: "Hitachi H8S",
                0x31: "Hitachi H8/500",
                0x32: "IA-64",
                0x33: "Stanford MIPS-X",
                0x34: "Motorola ColdFire",
                0x35: "Motorola M68HC12",
                0x36: "Fujitsu MMA Multimedia Accelerator",
                0x37: "Siemens PCP",
                0x38: "Sony nCPU embedded RISC processor",
                0x39: "Denso NDR1 microprocessor",
                0x3a: "Motorola Star*Core processor",
                0x3b: "Toyota ME16 processor",
                0x3c: "STMicroelectronics ST100 processor",
                0x3d: "Advanced Logic Corp. TinyJ embedded processor family",
                0x3e: "AMD x86-64",
                0x3f: "Sony DSP Processor",
                0x40: "Digital Equipment Corp. PDP-10",
                0x41: "Digital Equipment Corp. PDP-11",
                0x42: "Siemens FX66 microcontroller",
                0x43: "STMicroelectronics ST9+ 8/16-bit microcontroller",
                0x44: "STMicroelectronics ST7 8-bit microcontroller",
                0x45: "Motorola MC68HC16 Microcontroller",
                0x46: "Motorola MC68HC11 Microcontroller",
                0x47: "Motorola MC68HC08 Microcontroller",
                0x48: "Motorola MC68HC05 Microcontroller",
                0x49: "Silicon Graphics SVx",
                0x4a: "STMicroelectronics ST19 8-bit microcontroller",
                0x4b: "Digital VAX",
                0x4c: "Axis Communications 32-bit embedded processor",
                0x4d: "Infineon Technologies 32-bit embedded processor",
                0x4e: "Element 14 64-bit DSP Processor",
                0x4f: "LSI Logic 16-bit DSP Processor",
                0x8c: "TMS320C6000 Family",
                0xaf: "MCST Elbrus e2k",
                0xb7: "Arm 64-bits (Armv8/AArch64)",
                0xdc: "Zilog Z80",
                0xf3: "RISC-V",
                0xf7: "Berkeley Packet Filter",
                0x101: "WDC 65C816",
                0x102: "LoongArch",
            },
        )

        meta["header"]["version2"] = self.buf.ru32l() if self.little else self.buf.ru32()
        meta["header"]["entry-point"] = self.hex(
            (self.buf.ru64l() if self.little else self.buf.ru64())
            if self.wide
            else (self.buf.ru32l() if self.little else self.buf.ru32())
        )
        meta["header"]["phoff"] = (
            (self.buf.ru64l() if self.little else self.buf.ru64())
            if self.wide
            else (self.buf.ru32l() if self.little else self.buf.ru32())
        )
        meta["header"]["shoff"] = (
            (self.buf.ru64l() if self.little else self.buf.ru64())
            if self.wide
            else (self.buf.ru32l() if self.little else self.buf.ru32())
        )
        meta["header"]["flags"] = self.buf.ru32l() if self.little else self.buf.ru32()
        meta["header"]["ehsize"] = self.buf.ru16l() if self.little else self.buf.ru16()
        meta["header"]["phentsize"] = self.buf.ru16l() if self.little else self.buf.ru16()
        meta["header"]["phnum"] = self.buf.ru16l() if self.little else self.buf.ru16()
        meta["header"]["shentsize"] = self.buf.ru16l() if self.little else self.buf.ru16()
        meta["header"]["shnum"] = self.buf.ru16l() if self.little else self.buf.ru16()
        meta["header"]["shstrndx"] = self.buf.ru16l() if self.little else self.buf.ru16()

        self.buf.seek(meta["header"]["phoff"])
        meta["program-headers"] = []
        for i in range(0, meta["header"]["phnum"]):
            ph = {}
            ph["type"] = utils.unraw(
                self.buf.ru32l() if self.little else self.buf.ru32(),
                2,
                {
                    0x00000000: "PT_NULL",
                    0x00000001: "PT_LOAD",
                    0x00000002: "PT_DYNAMIC",
                    0x00000003: "PT_INTERP",
                    0x00000004: "PT_NOTE",
                    0x00000005: "PT_SHLIB",
                    0x00000006: "PT_PHDR",
                    0x00000007: "PT_TLS",
                    0x60000000: "PT_SCE_RELA",
                    0x60000001: "PT_SCE_LICINFO_1",
                    0x60000002: "PT_SCE_LICINFO_2",
                    0x61000000: "PT_SCE_DYNLIBDATA",
                    0x61000001: "PT_SCE_PROCESS_PARAM",
                    0x61000002: "PT_SCE_MODULE_PARAM",
                    0x61000010: "PT_SCE_RELRO",
                    0x6474e550: "PT_GNU_EH_FRAME",
                    0x6474e551: "PT_GNU_STACK",
                    0x6474e552: "PT_GNU_RELRO",
                    0x6474e553: "PT_GNU_PROPERTY",
                    0x6fffff00: "PT_SCE_COMMENT",
                    0x6fffff01: "PT_SCE_LIBVERSION",
                    0x70000001: "PT_SCE_UNK_70000001",
                    0x70000080: "PT_SCE_IOPMOD",
                    0x70000090: "PT_SCE_EEMOD",
                    0x700000a0: "PT_SCE_PSPRELA",
                    0x700000a1: "PT_SCE_PSPRELA2",
                    0x700000a4: "PT_SCE_PPURELA",
                    0x700000a8: "PT_SCE_SEGSYM",
                },
            )

            if self.wide:
                ph["flags"] = self.buf.ru32l() if self.little else self.buf.ru32()

            ph["offset"] = (
                (self.buf.ru64l() if self.little else self.buf.ru64())
                if self.wide
                else (self.buf.ru32l() if self.little else self.buf.ru32())
            )
            ph["vaddr"] = self.hex(
                (self.buf.ru64l() if self.little else self.buf.ru64())
                if self.wide
                else (self.buf.ru32l() if self.little else self.buf.ru32())
            )
            ph["paddr"] = self.hex(
                (self.buf.ru64l() if self.little else self.buf.ru64())
                if self.wide
                else (self.buf.ru32l() if self.little else self.buf.ru32())
            )
            ph["filesz"] = (
                (self.buf.ru64l() if self.little else self.buf.ru64())
                if self.wide
                else (self.buf.ru32l() if self.little else self.buf.ru32())
            )
            ph["memsz"] = (
                (self.buf.ru64l() if self.little else self.buf.ru64())
                if self.wide
                else (self.buf.ru32l() if self.little else self.buf.ru32())
            )

            if not self.wide:
                ph["flags"] = self.buf.ru32l() if self.little else self.buf.ru32()

            ph["flags"] = utils.unpack_flags(ph["flags"], ((0, "PF_X"), (1, "PF_W"), (2, "PF_R")))

            ph["align"] = (
                (self.buf.ru64l() if self.little else self.buf.ru64())
                if self.wide
                else (self.buf.ru32l() if self.little else self.buf.ru32())
            )

            if meta["header"]["phentsize"] > (0x38 if self.wide else 0x20):
                self.buf.skip(meta["header"]["phentsize"] - (0x38 if self.wide else 0x20))

            with self.buf:
                self.buf.seek(ph["offset"])
                with self.buf.sub(ph["filesz"]):
                    ph["blob"] = chew(self.buf, blob_mode=True)

            meta["program-headers"].append(ph)

        self.buf.seek(meta["header"]["shoff"])
        meta["section-headers"] = []
        for i in range(0, meta["header"]["shnum"]):
            sh: dict = {}
            sh["name"] = {"offset": self.buf.ru32l() if self.little else self.buf.ru32()}
            sh["type"] = utils.unraw(
                self.buf.ru32l() if self.little else self.buf.ru32(),
                4,
                {
                    0x00000000: "SHT_NULL",
                    0x00000001: "SHT_PROGBITS",
                    0x00000002: "SHT_SYMTAB",
                    0x00000003: "SHT_STRTAB",
                    0x00000004: "SHT_RELA",
                    0x00000005: "SHT_HASH",
                    0x00000006: "SHT_DYNAMIC",
                    0x00000007: "SHT_NOTE",
                    0x00000008: "SHT_NOBITS",
                    0x00000009: "SHT_REL",
                    0x0000000a: "SHT_SHLIB",
                    0x0000000b: "SHT_DYNSYM",
                    0x0000000e: "SHT_INIT_ARRAY",
                    0x0000000f: "SHT_FINI_ARRAY",
                    0x00000010: "SHT_PREINIT_ARRAY",
                    0x00000011: "SHT_GROUP",
                    0x00000012: "SHT_SYMTAB_SHNDX",
                    0x00000013: "SHT_NUM",
                    0x6ffffff5: "SHT_GNU_ATTRIBUTES",
                    0x6ffffff6: "SHT_GNU_HASH",
                    0x6ffffff7: "SHT_GNU_LIBLIST",
                    0x6ffffff8: "SHT_CHECKSUM",
                    0x6ffffffd: "SHT_GNU_verdef",
                    0x6ffffffe: "SHT_GNU_verneed",
                    0x6fffffff: "SHT_GNU_versym",
                },
            )

            flags = (
                (self.buf.ru64l() if self.little else self.buf.ru64())
                if self.wide
                else (self.buf.ru32l() if self.little else self.buf.ru32())
            )
            sh["flags"] = utils.unpack_flags(
                flags,
                (
                    (0, "SHF_WRITE"),
                    (1, "SHF_ALLOC"),
                    (2, "SHF_EXECINSTR"),
                    (4, "SHF_MERGE"),
                    (5, "SHF_STRINGS"),
                    (6, "SHF_INFO_LINK"),
                    (7, "SHF_LINK_ORDER"),
                    (8, "SHF_OS_NONCONFORMING"),
                    (9, "SHF_GROUP"),
                    (10, "SHF_TLS"),
                ),
            )

            sh["addr"] = self.hex(
                (self.buf.ru64l() if self.little else self.buf.ru64())
                if self.wide
                else (self.buf.ru32l() if self.little else self.buf.ru32())
            )
            sh["offset"] = (
                (self.buf.ru64l() if self.little else self.buf.ru64())
                if self.wide
                else (self.buf.ru32l() if self.little else self.buf.ru32())
            )
            sh["size"] = (
                (self.buf.ru64l() if self.little else self.buf.ru64())
                if self.wide
                else (self.buf.ru32l() if self.little else self.buf.ru32())
            )
            sh["link"] = self.buf.ru32l() if self.little else self.buf.ru32()
            sh["info"] = self.buf.ru32l() if self.little else self.buf.ru32()
            sh["addralign"] = (
                (self.buf.ru64l() if self.little else self.buf.ru64())
                if self.wide
                else (self.buf.ru32l() if self.little else self.buf.ru32())
            )
            sh["entsize"] = (
                (self.buf.ru64l() if self.little else self.buf.ru64())
                if self.wide
                else (self.buf.ru32l() if self.little else self.buf.ru32())
            )

            if sh["type"]["name"] != "SHT_NOBITS":
                with self.buf:
                    self.buf.seek(sh["offset"])
                    with self.buf.sub(sh["size"]):
                        sh["blob"] = chew(self.buf, blob_mode=True)

            if meta["header"]["shentsize"] > (0x40 if self.wide else 0x28):
                self.buf.skip(meta["header"]["shentsize"] - (0x40 if self.wide else 0x28))

            meta["section-headers"].append(sh)

        if meta["header"]["shstrndx"] < len(meta["section-headers"]):
            section = meta["section-headers"][meta["header"]["shstrndx"]]
            if section["type"]["raw"] == 0x00000003:
                self.buf.seek(section["offset"])
                self.buf.pushunit()
                self.buf.setunit(section["size"])

                for section in meta["section-headers"]:
                    with self.buf:
                        self.buf.skip(section["name"]["offset"])
                        section["name"]["string"] = self.buf.rzs()

                self.buf.popunit()

        for sh in meta["section-headers"]:
            if sh["name"]["string"] == ".strtab":
                with self.buf:
                    self.buf.seek(sh["offset"])
                    self.namebuf = Buf(self.buf.read(sh["size"]))
        m = 0

        for ph in meta["program-headers"]:
            m = max(m, ph["offset"] + ph["filesz"])

        for sh in meta["section-headers"]:
            if sh["type"]["name"] == "SHT_NOBITS":
                continue

            m = max(m, sh["offset"] + sh["size"])

            with self.buf:
                self.buf.seek(sh["offset"])
                with self.buf.sub(sh["size"]):
                    sh["parsed"] = {}

                    if sh["name"]["string"] == ".interp":
                        sh["parsed"]["string"] = self.buf.rs(self.buf.available())
                    elif sh["name"]["string"] == ".comment":
                        sh["parsed"]["strings"] = []
                        while self.buf.available() > 0:
                            sh["parsed"]["strings"].append(self.buf.rzs())
                    elif sh["name"]["string"].startswith(".note.") and self.buf.available() > 0:
                        base = self.buf.tell()
                        sh["parsed"]["namesz"] = self.buf.ru32l() if self.little else self.buf.ru32()
                        sh["parsed"]["descsz"] = self.buf.ru32l() if self.little else self.buf.ru32()
                        sh["parsed"]["type"] = self.buf.ru32l() if self.little else self.buf.ru32()
                        sh["parsed"]["name"] = self.buf.rs(sh["parsed"]["namesz"])

                        self.buf.skip((4 - sh["parsed"]["namesz"] % 4) if (sh["parsed"]["namesz"] % 4 != 0) else 0)
                        self.buf.pushunit()
                        self.buf.setunit(sh["parsed"]["descsz"])

                        match sh["parsed"]["name"], sh["parsed"]["type"]:
                            case "GNU", 0x00000003:
                                sh["parsed"]["build-id"] = self.buf.rh(self.buf.unit)
                            case ("GNU", 0x00000004) | ("Go", 0x00000004):
                                sh["parsed"]["string"] = self.buf.rs(self.buf.unit)
                            case "GNU", 0x00000005:
                                sh["parsed"]["properties"] = []
                                while self.buf.hasunit():
                                    prop = {}
                                    prop["type"] = utils.unraw(
                                        self.buf.ru32l() if self.little else self.buf.ru32(),
                                        4,
                                        {0xc0008002: "X86_FEATURE_1_AND"},
                                    )
                                    prop["datasz"] = self.buf.ru32l() if self.little else self.buf.ru32()

                                    self.buf.pushunit()
                                    self.buf.setunit(prop["datasz"])

                                    match prop["type"]["name"]:
                                        case "X86_FEATURE_1_AND":
                                            prop["data"] = {}
                                            prop["data"]["flags"] = {
                                                "raw": self.buf.ru32l() if self.little else self.buf.ru32(),
                                                "name": [],
                                            }

                                            if prop["data"]["flags"]["raw"] & 0x00000001:
                                                prop["data"]["flags"]["name"].append("IBT")
                                            if prop["data"]["flags"]["raw"] & 0x00000002:
                                                prop["data"]["flags"]["name"].append("SHSTK")
                                        case "Unknown":
                                            prop["data"] = self.buf.rh(self.buf.unit)
                                            prop["unknown"] = True

                                    self.buf.skipunit()
                                    self.buf.popunit()

                                    self.buf.skip(
                                        (8 - (self.buf.tell() - base) % 8) if ((self.buf.tell() - base) % 8 != 0) else 0
                                    )

                                    sh["parsed"]["properties"].append(prop)
                            case "Android", 1:
                                sh["parsed"]["api"] = self.buf.ru32l()

                                if self.buf.unit is not None and self.buf.unit >= 128:
                                    sh["parsed"]["ndk-version"] = self.buf.rs(64)
                                    sh["parsed"]["ndk-build-number"] = self.buf.rs(64)
                            case _, _:
                                sh["parsed"]["desc"] = self.buf.rh(self.buf.unit)
                                sh["unknown"] = True

                        self.buf.popunit()
                    elif sh["name"]["string"] == ".symtab":
                        sh["parsed"]["symbols"] = []
                        while self.buf.available() > 0:
                            sym: dict = {}
                            sym["name"] = {"index": self.buf.ru32l() if self.little else self.buf.ru32()}
                            self.namebuf.seek(sym["name"]["index"])
                            sym["name"]["string"] = self.namebuf.rzs()

                            if sym["name"]["string"].startswith("_Z"):
                                try:
                                    sym["name"]["demangled"] = utils.demangle(sym["name"]["string"])
                                except Exception:
                                    pass

                            if self.wide:
                                sym["info"] = self.buf.ru8()
                                sym["other"] = self.buf.ru8()
                                sym["section-index"] = self.buf.ru16l() if self.little else self.buf.ru16()
                                sym["addr"] = hex(self.buf.ru64l() if self.little else self.buf.ru64())[2:].zfill(16)
                                sym["size"] = self.buf.ru64l() if self.little else self.buf.ru64()
                            else:
                                sym["addr"] = hex(self.buf.ru32l() if self.little else self.buf.ru32())[2:].zfill(8)
                                sym["size"] = self.buf.ru32l() if self.little else self.buf.ru32()
                                sym["info"] = self.buf.ru8()
                                sym["other"] = self.buf.ru8()
                                sym["section-index"] = self.buf.ru16l() if self.little else self.buf.ru16()

                            sh["parsed"]["symbols"].append(sym)
                    elif sh["name"]["string"] == ".modinfo":
                        sh["parsed"]["entries"] = []
                        while self.buf.available() > 0:
                            sh["parsed"]["entries"].append(self.buf.rzs())
                    elif sh["name"]["string"] == ".fini_array":
                        sh["parsed"]["fini-addresses"] = []

                        while self.buf.available() > 0:
                            if self.wide:
                                sh["parsed"]["fini-addresses"].append(
                                    self.hex(self.buf.ru64l() if self.little else self.buf.ru64())
                                )
                            else:
                                sh["parsed"]["fini-addresses"].append(
                                    self.hex(self.buf.ru32l() if self.little else self.buf.ru32())
                                )
                    else:
                        del sh["parsed"]

        m = max(
            m,
            meta["header"]["phoff"] + meta["header"]["phnum"] * meta["header"]["phentsize"],
        )
        m = max(
            m,
            meta["header"]["shoff"] + meta["header"]["shnum"] * meta["header"]["shentsize"],
        )

        self.buf.seek(m)

        return meta


@module.register
class PeModule(module.RuminantModule):
    desc = "PE files like EXE or EFI files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(2) == b"MZ"

    def hex(self, val):
        return {"raw": val, "hex": "0x" + hex(val)[2:].zfill(16 if self.wide else 8)}

    def seek_vaddr(self, vaddr):
        for section in self.meta["sections"]:
            if vaddr >= section["vaddr"]["raw"] and vaddr < (section["vaddr"]["raw"] + section["psize"]):
                self.buf.seek(section["paddr"])
                self.buf.pasunit(section["psize"])
                self.buf.skip(vaddr - section["vaddr"]["raw"])
                return

        raise ValueError(f"Cannot find section that maps {self.hex(vaddr)['hex']}")

    def read_resource(self):
        pos = self.buf.tell()

        rsrc = {}
        rsrc["length"] = self.buf.ru16l()
        self.buf.pasunit(((rsrc["length"] + 3) // 4) * 4 - 2)
        rsrc["value-length"] = self.buf.ru16l()
        rsrc["type"] = self.buf.ru16l()
        rsrc["key"] = self.buf.rwzs()
        rsrc["padding"] = self.buf.rh((4 - self.buf.tell() % 4) if (self.buf.tell() % 4) else 0)
        rsrc["value"] = {}

        child = False
        self.buf.pasunit(rsrc["value-length"])
        match rsrc["key"]:
            case "VS_VERSION_INFO":
                rsrc["value"]["signature"] = hex(self.buf.ru32l())
                temp = self.buf.ru32l()
                rsrc["value"]["version"] = f"{temp >> 16}.{temp & 0xffff}"
                temp = self.buf.ru32l()
                rsrc["value"]["binary-version"] = (temp << 32) | self.buf.ru32l()
                temp = self.buf.ru32l()
                rsrc["value"]["product-version"] = (temp << 32) | self.buf.ru32l()
                rsrc["value"]["file-flags-mask"] = self.buf.ru32l()
                rsrc["value"]["file-flags"] = utils.unpack_flags(
                    self.buf.ru32l(),
                    (
                        (0, "DEBUG"),
                        (1, "PRERELEASE"),
                        (2, "PATCHED"),
                        (3, "PRIVATEBUILD"),
                        (4, "INFOINFERRED"),
                        (5, "SPECIALBUILD"),
                    ),
                )
                rsrc["value"]["file-os"] = utils.unraw(
                    self.buf.ru32l(),
                    4,
                    {
                        0x00000000: "UNKNOWN",
                        0x00000001: "WINDOWS16",
                        0x00000002: "PM16",
                        0x00000003: "PM32",
                        0x00000004: "WINDOWS32",
                        0x00010000: "DOS",
                        0x00020000: "OS216",
                        0x00030000: "OS232",
                        0x00040000: "NT",
                    },
                    True,
                )
                rsrc["value"]["file-type"] = utils.unraw(
                    self.buf.ru32l(),
                    4,
                    {
                        0x00000000: "UNKNOWN",
                        0x00000001: "APP",
                        0x00000002: "DLL",
                        0x00000003: "DRV",
                        0x00000004: "FONT",
                        0x00000005: "VXD",
                        0x00000007: "STATIC_LIB",
                    },
                    True,
                )
                rsrc["value"]["file-subtype"] = utils.unraw(
                    self.buf.ru32l(),
                    4,
                    {
                        "DRV": {
                            0x00000000: "UNKNOWN",
                            0x0000000a: "COMM",
                            0x00000004: "DISPLAY",
                            0x00000008: "INSTALLABLE",
                            0x00000002: "KEYBOARD",
                            0x00000003: "LANGUAGE",
                            0x00000005: "MOUSE",
                            0x00000006: "NETWORK",
                            0x00000001: "PRINTER",
                            0x00000009: "SOUND",
                            0x00000007: "SYSTEM",
                            0x0000000c: "VERSIONED_PRINTER",
                        },
                        "FONT": {
                            0x00000000: "UNKNOWN",
                            0x00000001: "RASTER",
                            0x00000002: "VECTOR",
                            0x00000003: "TRUETYPE",
                        },
                    }.get(rsrc["value"]["file-type"], {0x00000000: "UNKNOWN"}),
                    True,
                )
                temp = self.buf.ru32l()
                rsrc["value"]["timestamp"] = utils.filetime_to_date((temp << 32) | self.buf.ru32l())

                child = True
            case "VarFileInfo" | "StringFileInfo":
                rsrc["type"] = utils.unraw(rsrc["type"], 2, {0x0000: "binary", 0x0001: "text"}, True)
                child = True
            case "Translation":
                rsrc["value"]["languages"] = []
                while self.buf.hasunit():
                    lang = {}
                    lang["language"] = utils.unraw(self.buf.ru16l(), 2, constants.MICROSOFT_LCIDS, True)
                    lang["ibm-codepage"] = utils.unraw(self.buf.ru16l(), 2, {1200: "UTF-16"}, True)

                    rsrc["value"]["languages"].append(lang)
            case (
                "Comments"
                | "CompanyName"
                | "FileDescription"
                | "FileVersion"
                | "InternalName"
                | "LegalCopyright"
                | "LegalTrademarks"
                | "OriginalFilename"
                | "PrivateBuild"
                | "ProductName"
                | "ProductVersion"
                | "SpecialBuild"
                | "Assembly Version"
            ):
                # what is the value length even for in this case???
                self.buf.pushunit()
                self.buf.setunit(rsrc["length"] - (self.buf.tell() - pos))

                if self.buf.unit >= 2:
                    rsrc["value"]["string"] = self.buf.rwzs()
                else:
                    rsrc["value"]["string"] = ""

                self.buf.popunit()
            case _:
                if len(rsrc["key"]) == 8 and sum([c in "0123456789abcdefABCDEF" for c in rsrc["key"]]) == 8:
                    child = True
                else:
                    rsrc["unknown"] = True

                    with self.buf.subunit():
                        rsrc["value"] = chew(self.buf, blob_mode=True)

        if child:
            self.buf.sapunit()
            self.buf.pushunit()

            rsrc["value"]["padding"] = self.buf.rh((4 - self.buf.tell() % 4) if (self.buf.tell() % 4) else 0)

            rsrc["value"]["children"] = []
            while self.buf.hasunit():
                rsrc["value"]["children"].append(self.read_resource())

        self.buf.sapunit()
        self.buf.sapunit()

        return rsrc

    def read_resource_directory_table(self, path=None):
        path = path if path else []

        tbl = {}
        tbl["characteristics"] = utils.unpack_flags(self.buf.ru32l(), ())
        tbl["timestamp"] = utils.unix_to_date(self.buf.ru32l())
        tbl["major-version"] = self.buf.ru16l()
        tbl["minor-version"] = self.buf.ru16l()
        tbl["name-count"] = self.buf.ru16l()
        tbl["id-count"] = self.buf.ru16l()

        tbl["entries"] = []

        for i in range(0, tbl["name-count"] + tbl["id-count"]):
            entry = {}

            offset = self.buf.ru32l()

            if i < tbl["name-count"]:
                try:
                    with self.buf:
                        self.buf.seek(self.rsrc_offset + (offset & 0x7fffffff))
                        entry["name"] = self.buf.read(self.buf.ru16l() * 2).decode("utf-16le")
                except Exception:
                    entry["offset"] = self.hex(offset)
            else:
                if len(path) == 0:
                    entry["id"] = utils.unraw(
                        offset,
                        4,
                        {
                            1: "CURSOR",
                            2: "BITMAP",
                            3: "ICON",
                            4: "MENU",
                            5: "DIALOG",
                            6: "STRING",
                            7: "FONTDIR",
                            8: "FONT",
                            9: "ACCELERATOR",
                            10: "RCDATA",
                            11: "MESSAGETABLE",
                            12: "GROUP_CURSOR",
                            14: "GROUP_ICON",
                            16: "VERSION",
                            17: "DLGINCLUDE",
                            19: "PLUGPLAY",
                            20: "VXD",
                            21: "ANICURSOR",
                            22: "ANIICON",
                            23: "HTML",
                            24: "MANIFEST",
                        },
                        True,
                    )
                else:
                    entry["id"] = offset

            offset = self.buf.ru32l()
            if offset >> 31:
                with self.buf:
                    self.buf.seek(self.rsrc_offset + (offset & 0x7fffffff))
                    entry["sub-directory"] = self.read_resource_directory_table(path + [entry.get("id", entry.get("name"))])
            else:
                with self.buf:
                    self.buf.seek(self.rsrc_offset + offset)

                    entry["data-rva"] = self.buf.ru32l()
                    entry["data-size"] = self.buf.ru32l()
                    entry["data-codepage"] = self.buf.ru32l()
                    entry["data-reserved"] = self.buf.ru32l()

                    self.seek_vaddr(entry["data-rva"])
                    with self.buf.sub(entry["data-size"]):
                        match path:
                            case ("VERSION", 1):
                                entry["data"] = self.read_resource()
                            case _:
                                entry["data"] = chew(self.buf)

            tbl["entries"].append(entry)

        return tbl

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "pe"

        self.wide = False
        self.meta = meta

        self.buf.skip(2)
        meta["msdos-header"] = {}
        meta["msdos-header"]["bytes-on-last-page"] = self.buf.ru16l()
        meta["msdos-header"]["pages"] = self.buf.ru16l()
        meta["msdos-header"]["relocations"] = self.buf.ru16l()
        meta["msdos-header"]["header-size-in-paragraphs"] = self.buf.ru16l()
        meta["msdos-header"]["min-paragraph-alloc"] = self.buf.ru16l()
        meta["msdos-header"]["max-paragraph-alloc"] = self.buf.ru16l()
        meta["msdos-header"]["initial-relative-ss"] = self.buf.ru16l()
        meta["msdos-header"]["initial-sp"] = self.buf.ru16l()
        meta["msdos-header"]["checksum"] = self.buf.ru16l()
        meta["msdos-header"]["initial-ip"] = self.buf.ru16l()
        meta["msdos-header"]["initial-cs"] = self.buf.ru16l()
        meta["msdos-header"]["reloc-table-address"] = self.buf.ru16l()
        meta["msdos-header"]["overlay-number"] = self.buf.ru16l()
        meta["msdos-header"]["reserved2"] = [self.buf.ru16l() for i in range(0, 4)]
        meta["msdos-header"]["oem-id"] = self.buf.ru16l()
        meta["msdos-header"]["oem-info"] = self.buf.ru16l()
        meta["msdos-header"]["reserved1"] = [self.buf.ru16l() for i in range(0, 10)]
        meta["msdos-header"]["pe-header-offset"] = self.buf.ru32l()

        stub = self.buf.read(meta["msdos-header"]["pe-header-offset"] - self.buf.tell())

        if stub[:4] == b"VLV\x00":
            meta["msdos-header"]["stub"] = {
                "name": "Valve",
                "version": int.from_bytes(stub[4:8], "little"),
                "full": stub.hex(),
            }
        else:
            meta["msdos-header"]["stub"] = {
                "name": utils.unraw(
                    stub[:64].rstrip(b"\x00").hex(),
                    0,
                    constants.PE_MSDOS_STUBS,
                ),
                "full": stub.hex(),
            }

        self.buf.seek(meta["msdos-header"]["pe-header-offset"])
        if self.buf.read(4) != b"PE\x00\x00":
            return meta

        meta["pe-header"] = {}
        meta["pe-header"]["machine"] = utils.unraw(
            self.buf.ru16l(),
            2,
            {
                0x0000: "Unknown",
                0x014c: "i386",
                0x8664: "x64",
                0xaa64: "ARM64 little endian",
            },
        )
        meta["pe-header"]["section-count"] = self.buf.ru16l()
        meta["pe-header"]["timestamp"] = utils.unix_to_date(self.buf.ru32l())
        meta["pe-header"]["symbol-table-offset"] = self.buf.ru32l()
        meta["pe-header"]["symbol-count"] = self.buf.ru32l()
        meta["pe-header"]["optional-header-size"] = self.buf.ru16l()

        meta["pe-header"]["characteristics"] = utils.unpack_flags(
            self.buf.ru16l(),
            (
                (0, "RELOCS_STRIPPED"),
                (1, "EXECUTABLE_IMAGE"),
                (2, "LINE_NUMS_STRIPPED"),
                (3, "LOCAL_SYMS_STRIPPED"),
                (4, "AGGRESSIVE_WS_TRIM"),
                (5, "LARGE_ADDRESS_AWARE"),
                (6, "RESERVED"),
                (7, "BYTES_REVERSED_LO"),
                (8, "32BIT_MACHINE"),
                (9, "DEBUG_STRIPPED"),
                (10, "REMOVABLE_RUN_FROM_SWAP"),
                (11, "NET_RUN_FROM_SWAP"),
                (12, "SYSTEM"),
                (13, "DLL"),
                (14, "UP_SYSTEM_ONLY"),
                (15, "BYTES_REVERSED_HI"),
            ),
        )

        if meta["pe-header"]["optional-header-size"] > 0:
            meta["optional-header"] = {}

            typ = self.buf.ru16l()
            match typ:
                case 0x010b:
                    meta["optional-header"]["type"] = "PE32"
                    self.plus = False
                case 0x020b:
                    meta["optional-header"]["type"] = "PE32+"
                    self.plus = True
                case _:
                    meta["optional-header"]["type"] = f"Unknown (0x{hex(typ)[2:].zfill(4)})"
                    meta["optional-header"]["unknown"] = True

            self.buf.pasunit(meta["pe-header"]["optional-header-size"] - 2)

            if "unknown" not in meta["optional-header"]:
                meta["optional-header"]["major-linker-version"] = self.buf.ru8()
                meta["optional-header"]["minor-linker-version"] = self.buf.ru8()
                meta["optional-header"]["size-of-code"] = self.buf.ru32l()
                meta["optional-header"]["size-of-initialized-data"] = self.buf.ru32l()
                meta["optional-header"]["size-of-uninitialized-data"] = self.buf.ru32l()
                meta["optional-header"]["address-of-entrypoint"] = self.hex(self.buf.ru32l())
                meta["optional-header"]["base-of-code"] = self.hex(self.buf.ru32l())

                if not self.plus:
                    meta["optional-header"]["base-of-data"] = self.hex(self.buf.ru32l())

                self.wide = self.plus

                if self.buf.available() > 0:
                    meta["optional-header"]["image-base"] = self.hex(self.buf.ru64l() if self.wide else self.buf.ru32l())
                    meta["optional-header"]["section-alignment"] = self.buf.ru32l()
                    meta["optional-header"]["file-alignment"] = self.buf.ru32l()
                    meta["optional-header"]["major-os-version"] = self.buf.ru16l()
                    meta["optional-header"]["minor-os-version"] = self.buf.ru16l()
                    meta["optional-header"]["major-image-version"] = self.buf.ru16l()
                    meta["optional-header"]["minor-image-version"] = self.buf.ru16l()
                    meta["optional-header"]["major-subsystem-version"] = self.buf.ru16l()
                    meta["optional-header"]["minor-subsystem-version"] = self.buf.ru16l()
                    meta["optional-header"]["win32-version"] = self.buf.ru32l()
                    meta["optional-header"]["size-of-image"] = self.buf.ru32l()
                    meta["optional-header"]["size-of-headers"] = self.buf.ru32l()
                    meta["optional-header"]["checksum"] = self.buf.ru32l()
                    meta["optional-header"]["subsystem"] = utils.unraw(
                        self.buf.ru16l(),
                        2,
                        {
                            0x0000: "UNKNOWN",
                            0x0001: "NATIVE",
                            0x0002: "WINDOWS_GUI",
                            0x0003: "WINDOWS_CUI",
                            0x0005: "OS2_CUI",
                            0x0007: "POSIX_CUI",
                            0x0008: "NATIVE_WINDOWS",
                            0x0009: "WINDOWS_CE_GUI",
                            0x000a: "EFI_APPLICATION",
                            0x000b: "EFI_BOOT_DEVICE_DRIVER",
                            0x000c: "EFI_RUNTIME_DRIVER",
                            0x000d: "EFI_ROM",
                            0x000e: "XBOX",
                            0x0010: "WINDOWS_BOOT_APPLICATION",
                        },
                    )
                    meta["optional-header"]["dll-characteristics"] = utils.unpack_flags(
                        self.buf.ru16l(),
                        (
                            (5, "HIGH_ENTROPY_VA"),
                            (6, "DYNAMIC_BASE"),
                            (7, "FORCE_INTEGRITY"),
                            (8, "NX_COMPAT"),
                            (9, "NO_ISOLATION"),
                            (10, "NO_SEH"),
                            (11, "NO_BIND"),
                            (12, "APPCONTAINER"),
                            (13, "WDM_DRIVER"),
                            (14, "GUARD_CF"),
                            (15, "TERMINAL_SERVER_AWARE"),
                        ),
                    )
                    meta["optional-header"]["size-of-stack-reserve"] = self.buf.ru64l() if self.plus else self.buf.ru32l()
                    meta["optional-header"]["size-of-stack-commit"] = self.buf.ru64l() if self.plus else self.buf.ru32l()
                    meta["optional-header"]["size-of-heap-reserve"] = self.buf.ru64l() if self.plus else self.buf.ru32l()
                    meta["optional-header"]["size-of-heap-commit"] = self.buf.ru64l() if self.plus else self.buf.ru32l()
                    meta["optional-header"]["loader-flags"] = self.buf.ru32l()

                    meta["optional-header"]["number-of-rva-and-sizes"] = self.buf.ru32l()
                    meta["optional-header"]["rvas"] = []
                    for i in range(0, meta["optional-header"]["number-of-rva-and-sizes"]):  # noqa: E131, E125
                        if self.buf.unit is not None and self.buf.unit < 8:
                            break

                        rva: dict = {}
                        rva_names = [
                            "Export Table",
                            "Import Table",
                            "Resource Table",
                            "Exception Table",
                            "Certificate Table",
                            "Base Relocation Table",
                            "Debug",
                            "Architecture",
                            "Global Ptr",
                            "TLS Table",
                            "Load Config Table",
                            "Bound Import",
                            "IAT",
                            "Delay Import Descriptor",
                            "CLR Runtime Header",
                            "Reserved",
                        ]
                        rva["name"] = rva_names[i] if i < len(rva_names) else f"Unknown ({i})"
                        rva["base"] = self.buf.ru32l()
                        rva["size"] = self.buf.ru32l()

                        meta["optional-header"]["rvas"].append(rva)

            self.buf.sapunit()

            meta["sections"] = []
            for i in range(0, meta["pe-header"]["section-count"]):
                section = {}
                section["name"] = self.buf.rs(8)
                section["vsize"] = self.buf.ru32l()
                section["vaddr"] = self.hex(self.buf.ru32l())
                section["psize"] = self.buf.ru32l()
                section["paddr"] = self.buf.ru32l()
                section["relocs-paddr"] = self.buf.ru32l()
                section["linenums-paddr"] = self.buf.ru32l()
                section["relocs-count"] = self.buf.ru16l()
                section["linenums-count"] = self.buf.ru16l()
                section["characteristics"] = utils.unpack_flags(
                    self.buf.ru32l(),
                    (
                        (3, "SCN_TYPE_NO_PAD"),
                        (5, "SCN_CNT_CODE"),
                        (6, "SCN_CNT_INITIALIZED_DATA"),
                        (7, "SCN_CNT_UNINITIALIZED_DATA"),
                        (8, "SCN_LNK_OTHER"),
                        (9, "SCN_LNK_INFO"),
                        (11, "SCN_LNK_REMOVE"),
                        (12, "SCN_LNK_COMDAT"),
                        (15, "SCN_GPREL"),
                        (17, "SCN_MEM_PURGEABLE"),
                        (18, "SCN_MEM_LOCKED"),
                        (19, "SCN_MEM_PRELOAD"),
                        (24, "SCN_LNK_NRELOC_OVFL"),
                        (25, "SCN_MEM_DISCARDABLE"),
                        (26, "SCN_MEM_NOT_CACHED"),
                        (27, "SCN_MEM_NOT_PAGED"),
                        (28, "SCN_MEM_SHARED"),
                        (29, "SCN_MEM_EXECUTE"),
                        (30, "SCN_MEM_READ"),
                        (31, "SCN_MEM_WRITE"),
                    ),
                )

                if section["psize"] != 0:
                    with self.buf:
                        self.buf.seek(section["paddr"])

                        with self.buf.sub(section["psize"]):
                            section["blob"] = chew(
                                self.buf,
                                blob_mode=not (section["name"] == "mods" and self.buf.peek(4) == b"mimg"),
                            )

                meta["sections"].append(section)

        m = self.buf.tell()

        if "optional-header" in meta:
            for rva in meta["optional-header"]["rvas"]:
                if rva["size"] == 0:
                    continue

                match rva["name"]:
                    case "Certificate Table":
                        self.buf.seek(rva["base"])
                        self.buf.pasunit(rva["size"])

                        rva["parsed"] = {}
                        rva["parsed"]["entries"] = []
                        while self.buf.hasunit():
                            entry: dict = {}
                            entry["length"] = self.buf.ru32l()
                            self.buf.pasunit(entry["length"] - 4)
                            rev = self.buf.ru16l()
                            entry["revision"] = f"{rev >> 8}.{rev & 0xff}"
                            entry["type"] = utils.unraw(
                                self.buf.ru16l(),
                                2,
                                {0x0001: "X509", 0x0002: "PKCS_SIGNED_DATA"},
                            )
                            entry["blob"] = chew(
                                self.buf.peek(self.buf.unit if self.buf.unit is not None else 0), blob_mode=True
                            )
                            entry["signature"] = utils.read_der(self.buf)

                            self.buf.sapunit()
                            if self.buf.unit is not None and self.buf.unit >= 8 and entry["length"] % 8 != 0:
                                self.buf.skip(8 - (entry["length"] % 8))

                            rva["parsed"]["entries"].append(entry)

                        self.buf.sapunit()
                    case "CLR Runtime Header":
                        self.seek_vaddr(rva["base"])
                        self.buf.setunit(min(self.buf.unit_or_max(), rva["size"]))

                        rva["parsed"] = {}
                        rva["parsed"]["size"] = self.buf.ru32l()
                        self.buf.setunit(min(self.buf.unit_or_max(), rva["size"] - 4))
                        rva["parsed"]["major-runtime-version"] = self.buf.ru16l()
                        rva["parsed"]["minor-runtime-version"] = self.buf.ru16l()
                        rva["parsed"]["metadata"] = {
                            "base": self.hex(self.buf.ru32l()),
                            "size": self.hex(self.buf.ru32l()),
                        }
                        rva["parsed"]["flags"] = self.buf.ru32l()
                        rva["parsed"]["entry"] = self.hex(self.buf.ru32l())
                        rva["parsed"]["resources"] = {
                            "base": self.hex(self.buf.ru32l()),
                            "size": self.hex(self.buf.ru32l()),
                        }
                        rva["parsed"]["strong-name-signature"] = {
                            "base": self.hex(self.buf.ru32l()),
                            "size": self.hex(self.buf.ru32l()),
                        }
                        rva["parsed"]["code-manager-table"] = {
                            "base": self.hex(self.buf.ru32l()),
                            "size": self.hex(self.buf.ru32l()),
                        }
                        rva["parsed"]["vtable-fixups"] = {
                            "base": self.hex(self.buf.ru32l()),
                            "size": self.hex(self.buf.ru32l()),
                        }
                        rva["parsed"]["export-address-table-jumps"] = {
                            "base": self.hex(self.buf.ru32l()),
                            "size": self.hex(self.buf.ru32l()),
                        }
                        rva["parsed"]["managed-native-header"] = {
                            "base": self.hex(self.buf.ru32l()),
                            "size": self.hex(self.buf.ru32l()),
                        }

                        self.buf.sapunit()

                        self.seek_vaddr(rva["parsed"]["metadata"]["base"]["raw"])
                        self.buf.setunit(rva["parsed"]["metadata"]["size"]["raw"])

                        table_base = self.buf.tell()

                        self.buf.skip(4)
                        table: dict = {}
                        table["major-version"] = self.buf.ru16l()
                        table["minor-version"] = self.buf.ru16l()
                        table["reserved"] = self.buf.ru32l()
                        table["version"] = self.buf.rs(self.buf.ru32l())
                        table["flags"] = self.buf.ru16l()
                        table["stream-count"] = self.buf.ru16l()

                        table["streams"] = []
                        for i in range(0, table["stream-count"]):
                            stream: dict = {}
                            stream["offset"] = self.buf.ru32l()
                            stream["size"] = self.buf.ru32l()
                            stream["name"] = self.buf.rzs()
                            self.buf.skip(3 - (len(stream["name"]) % 4))

                            table["streams"].append(stream)

                        rva["parsed"]["metadata"]["parsed"] = table

                        self.buf.sapunit()

                        for stream in table["streams"]:
                            self.buf.seek(table_base + stream["offset"])
                            self.buf.pasunit(stream["size"])

                            match stream["name"]:
                                case "#~":
                                    stream["reserved0"] = self.buf.ru32l()
                                    stream["major-version"] = self.buf.ru8()
                                    stream["minor-version"] = self.buf.ru8()
                                    stream["heap-index-sizes"] = self.buf.ru8()
                                    stream["reserved1"] = self.buf.ru8()
                                    stream["present"] = self.buf.ru64l()
                                    stream["sorted"] = self.buf.ru64l()

                                    stream["rows"] = {}
                                    for i in range(0, 64):
                                        if stream["present"] & (1 << i):
                                            stream["rows"][i] = self.buf.ru32l()
                                case _:
                                    with self.buf.subunit():
                                        stream["payload"] = chew(self.buf)

                                    stream["unknown"] = True

                            self.buf.sapunit()
                    case "Debug":
                        self.seek_vaddr(rva["base"])
                        self.buf.setunit(min(self.buf.unit_or_max(), rva["size"]))

                        rva["parsed"] = {}

                        rva["parsed"]["entries"] = []
                        while self.buf.unit is not None and self.buf.unit >= 28:
                            entry = {}
                            entry["characteristics"] = utils.unpack_flags(self.buf.ru32l(), ())
                            entry["timestamp"] = utils.unix_to_date(self.buf.ru32l())
                            entry["version"] = {
                                "major": self.buf.ru16l(),
                                "minor": self.buf.ru16l(),
                            }
                            entry["type"] = utils.unraw(
                                self.buf.ru32l(),
                                4,
                                {
                                    0x00000000: "None",
                                    0x00000002: "CodeView/PDB",
                                    0x00000004: "FPO",
                                    0x00000009: "Borland",
                                    0x00000010: "Reproducible build info",
                                    0x00000013: "Checksums",
                                },
                                True,
                            )
                            entry["data-size"] = self.buf.ru32l()
                            entry["data-rva"] = self.buf.ru32l()
                            entry["data-file-offset"] = self.buf.ru32l()

                            entry["data"] = {}
                            with self.buf:
                                self.buf.seek(entry["data-file-offset"])
                                self.buf.pasunit(entry["data-size"])

                                match entry["type"]:
                                    case "CodeView/PDB":
                                        # small tip:
                                        # for Microsoft files, you can download:
                                        # f"https://msdl.microsoft.com/download/symbols/{entry['data']['path']}/" +
                                        # "{entry['data']['guid'].replace('-', '').upper()}/{entry['data']['path']}"
                                        # to get the pdb
                                        entry["data"]["signature"] = self.buf.rs(4)
                                        entry["data"]["guid"] = self.buf.rguid()
                                        entry["data"]["age"] = self.buf.ru32l()
                                        entry["data"]["path"] = self.buf.rzs()
                                    case "Checksums":
                                        entry["data"]["algorithm"] = self.buf.rzs()
                                        entry["data"]["hash"] = self.buf.rh(self.buf.unit)
                                    case _:
                                        with self.buf.subunit():
                                            entry["data"]["blob"] = chew(self.buf, blob_mode=True)

                                        entry["data"]["unknown"] = True

                                self.buf.sapunit()

                            rva["parsed"]["entries"].append(entry)

                        self.buf.sapunit()
                    case "Export Table":
                        self.seek_vaddr(rva["base"])
                        self.buf.setunit(min(self.buf.unit_or_max(), rva["size"]))

                        rva["parsed"] = {}
                        rva["parsed"]["characteristics"] = utils.unpack_flags(self.buf.ru32l(), ())
                        rva["parsed"]["timestamp"] = utils.unix_to_date(self.buf.ru32l())
                        rva["parsed"]["major-version"] = self.buf.ru16l()
                        rva["parsed"]["minor-version"] = self.buf.ru16l()
                        with self.buf:
                            self.seek_vaddr(self.buf.ru32l())
                            rva["parsed"]["name"] = self.buf.rzs()
                        self.buf.skip(4)
                        rva["parsed"]["base"] = self.buf.ru32l()
                        rva["parsed"]["function-count"] = self.buf.ru32l()
                        rva["parsed"]["name-count"] = self.buf.ru32l()

                        with self.buf:
                            self.seek_vaddr(self.buf.ru32l())
                            rva["parsed"]["functions"] = [
                                self.hex(self.buf.ru32l()) for i in range(0, rva["parsed"]["function-count"])
                            ]
                        self.buf.skip(4)

                        with self.buf:
                            self.seek_vaddr(self.buf.ru32l())

                            rva["parsed"]["names"] = []
                            for i in range(0, rva["parsed"]["name-count"]):
                                with self.buf:
                                    self.seek_vaddr(self.buf.ru32l())
                                    rva["parsed"]["names"].append(self.buf.rzs())
                                self.buf.skip(4)

                        with self.buf:
                            self.seek_vaddr(self.buf.ru32l())
                            rva["parsed"]["ordinals"] = [self.buf.ru16l() for i in range(0, rva["parsed"]["name-count"])]
                    case "Import Table":
                        self.seek_vaddr(rva["base"])
                        self.buf.setunit(min(self.buf.unit_or_max(), rva["size"]))

                        rva["parsed"] = {}
                        rva["parsed"]["entries"] = []

                        while self.buf.unit is not None and self.buf.unit >= 20 and sum(self.buf.peek(20)) > 0:
                            entry = {}

                            entry["original-thunks"] = []
                            addr = self.buf.ru32l()
                            with self.buf:
                                self.seek_vaddr(addr)
                                while True:
                                    val = self.buf.ru64l() if self.plus else self.buf.ru32l()

                                    if val == 0:
                                        break

                                    if val >> (63 if self.plus else 31):
                                        entry["original-thunks"].append({
                                            "type": "ordinal",
                                            "ordinal": val & 0xffff,
                                        })
                                    else:
                                        with self.buf:
                                            self.seek_vaddr(val)
                                            entry["original-thunks"].append({
                                                "type": "name",
                                                "hint": self.buf.ru16l(),
                                                "name": self.buf.rzs(),
                                            })

                            entry["timestamp"] = utils.unix_to_date(self.buf.ru32l())
                            entry["forwarder-chain"] = self.hex(self.buf.ru32l())

                            addr = self.buf.ru32l()
                            with self.buf:
                                self.seek_vaddr(addr)
                                entry["name"] = self.buf.rzs()

                            entry["thunks"] = []
                            addr = self.buf.ru32l()
                            with self.buf:
                                self.seek_vaddr(addr)
                                while True:
                                    val = self.buf.ru64l() if self.plus else self.buf.ru32l()

                                    if val == 0:
                                        break

                                    if val >> (63 if self.plus else 31):
                                        entry["thunks"].append({
                                            "type": "ordinal",
                                            "ordinal": val & 0xffff,
                                        })
                                    else:
                                        try:
                                            with self.buf:
                                                self.seek_vaddr(val)
                                                entry["thunks"].append({
                                                    "type": "name",
                                                    "hint": self.buf.ru16l(),
                                                    "name": self.buf.rzs(),
                                                })
                                        except ValueError:
                                            entry["thunks"].append({
                                                "type": "broken-name",
                                                "address": self.hex(val),
                                            })

                            rva["parsed"]["entries"].append(entry)
                    case "TLS Table":
                        self.seek_vaddr(rva["base"])
                        self.buf.setunit(min(self.buf.unit_or_max(), rva["size"]))

                        rva["parsed"] = {}
                        rva["parsed"]["init-data-start"] = self.hex(self.buf.ru64l() if self.plus else self.buf.ru32l())
                        rva["parsed"]["init-data-end"] = self.hex(self.buf.ru64l() if self.plus else self.buf.ru32l())
                        rva["parsed"]["index-address"] = self.hex(self.buf.ru64l() if self.plus else self.buf.ru32l())
                        rva["parsed"]["callbacks"] = self.hex(self.buf.ru64l() if self.plus else self.buf.ru32l())
                        rva["parsed"]["zero-fill"] = self.buf.ru32l()
                        temp = self.buf.ru32l()
                        align_raw = (temp >> 20) & 0x0f
                        rva["parsed"]["characteristics"] = {
                            "alignment": 0 if align_raw == 0 else 2 ** (align_raw - 1),
                            "rest": temp & ~(0x0f << 20),
                        }
                    case "Resource Table":
                        self.seek_vaddr(rva["base"])
                        self.buf.resetunit()

                        self.rsrc_offset = self.buf.tell()

                        rva["parsed"] = {}
                        rva["parsed"]["root"] = self.read_resource_directory_table()

        m = self.buf.tell()
        for section in meta["sections"]:
            m = max(m, section["paddr"] + section["psize"])

        self.buf.seek(m)

        return meta


@module.register
class SpirVModule(module.RuminantModule):
    desc = "SPIR-V Vulkan shader files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) in (b"\x07\x23\x02\x03", b"\x03\x02\x23\x07")

    def read(self):
        if self.little:
            return self.buf.ru32l()
        else:
            return self.buf.ru32()

    def read_rest(self, func=None):
        if func is None:
            func = self.read

        vals = []
        while self.buf.hasunit():
            vals.append(func())

        return vals

    def read_string(self):
        s = b""
        while True:
            c = self.read()
            s += c.to_bytes(4, "little")
            if c & 0xff000000 == 0:
                break

        return utils.decode(s).rstrip("\x00")

    def read_memory_operands(self):
        val = utils.unpack_flags(
            self.read(),
            (
                (0, "Volatile"),
                (1, "Aligned"),
                (2, "Nontemporal"),
                (3, "MakePointerAvailable"),
                (4, "MakePointerVisible"),
                (5, "NonPrivatePointer"),
                (16, "AliasScopeINTELMask"),
                (17, "NoAliasINTELMask"),
            ),
        )

        return val

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "spir-v"

        meta["header"] = {}
        self.little = self.buf.ru32l() == 0x07230203
        meta["header"]["endian"] = "little" if self.little else "big"
        ver = self.read()
        meta["header"]["version"] = f"{(ver >> 16) & 0xff}.{(ver >> 8) & 0xff}"
        ver = self.read()
        meta["header"]["generator"] = utils.unraw(
            ver >> 16,
            2,
            {
                0x0000: "Khronos",
                0x0001: "LunarG",
                0x0002: "Valve",
                0x0003: "Codeplay",
                0x0004: "NVIDIA",
                0x0005: "ARM",
                0x0006: "Khronos - LLVM/SPIR-V Translator",
                0x0007: "Khronos - SPIR-V Tools Assembler",
                0x0008: "Khronos - Glslang Reference Front End",
                0x0009: "Qualcomm",
                0x000a: "AMD",
                0x000b: "Intel",
                0x000c: "Imagination",
                0x000d: "Google - Shaderc over Glslang",
                0x000e: "Google - spiregg",
                0x000f: "Google - rspirv",
                0x0010: "X-LEGEND - Mesa-IR/SPIR-V Translator",
                0x0011: "Khronos - SPIR-V Tools Linker",
                0x0012: "Wine - VKD3D Shader Compiler",
                0x0013: "Tellusim - Clay Shader Compiler",
                0x0014: "W3C WebGPU Group - WHLSL Shader Translator",
                0x0015: "Google - Clspv",
                0x0016: "LLVM - MLIR SPIR-V Serializer",
                0x0017: "Google - Tint Compiler",
                0x0018: "Google - ANGLE Shader Compiler",
                0x0019: "Netease Games - Messiah Shader Compiler",
                0x001a: "Xenia - Xenia Emulator Microcode Translator",
                0x001b: "Embark Studios - Rust GPU Compiler Backend",
                0x001c: "gfx-rs community - Naga",
                0x001d: "Mikkosoft Productions - MSP Shader Compiler",
                0x001e: "SpvGenTwo community - SpvGenTwo SPIR-V IR Tools",
                0x001f: "Google - Skia SkSL",
                0x0020: "TornadoVM - Beehive SPIRV Toolkit",
                0x0021: "DragonJoker - ShaderWriter",
                0x0022: "Rayan Hatout - SPIRVSmith",
                0x0023: "Saarland University - Shady",
                0x0024: "Taichi Graphics - Taichi",
                0x0025: "heroseh - Hero C Compiler",
                0x0026: "Meta - SparkSL",
                0x0027: "SirLynix - Nazara ShaderLang Compiler",
                0x0028: "Khronos - Slang Compiler",
                0x0029: "Zig Software Foundation - Zig Compiler",
                0x002a: "Rendong Liang - spq",
                0x002b: "LLVM - LLVM SPIR-V Backend",
                0x002c: "Robert Konrad - Kongruent",
                0x002d: "Kitsunebi Games - Nuvk SPIR-V Emitter and DLSL compiler",
                0x002e: "Nintendo",
                0x002f: "ARM",
                0x0030: "Goopax",
                0x0031: "Icyllis Milica - Arc3D Shader Compiler",
            },
        )
        meta["header"]["generator-version"] = ver & 0xffff
        meta["header"]["bound"] = self.read()
        meta["header"]["reserved"] = self.read()

        meta["stream"] = []
        while self.buf.available():
            inst = {}
            opcode = self.read()
            inst["opcode"] = utils.unraw(opcode & 0xffff, 2, constants.SPIRV_OPCODES, True)
            inst["length"] = opcode >> 16

            self.buf.pasunit((inst["length"] - 1) * 4)

            inst["arguments"] = {}
            match inst["opcode"]:
                case "Capability":
                    inst["arguments"]["capability"] = utils.unraw(self.read(), 4, constants.SPIRV_CAPABILITIES, True)
                case "ExtInstImport":
                    inst["arguments"]["result-id"] = self.read()
                    inst["arguments"]["name"] = self.read_string()
                case "MemoryModel":
                    inst["arguments"]["addressing-model"] = utils.unraw(
                        self.read(),
                        4,
                        {
                            0x00000000: "Logical",
                            0x00000001: "Physical32",
                            0x00000002: "Physical64",
                            0x000014e4: "PhysicalStorageBuffer64",
                        },
                        True,
                    )

                    inst["arguments"]["memory-model"] = utils.unraw(
                        self.read(),
                        4,
                        {
                            0x00000000: "Simple",
                            0x00000001: "GLSL450",
                            0x00000002: "OpenCL",
                            0x00000003: "Vulkan",
                        },
                        True,
                    )
                case "EntryPoint":
                    inst["arguments"]["execution-model"] = utils.unraw(
                        self.read(),
                        4,
                        {
                            0x00000000: "Vertex",
                            0x00000001: "TessellationControl",
                            0x00000002: "TessellationEvaluation",
                            0x00000003: "Geometry",
                            0x00000004: "Fragment",
                            0x00000005: "GLCompute",
                            0x00000006: "Kernel",
                            0x00001493: "TaskNV",
                            0x00001494: "MeshNV",
                            0x000014c1: "RayGenerationKHR",
                            0x000014c2: "IntersectionKHR",
                            0x000014c3: "AnyHitKHR",
                            0x000014c4: "ClosestHitKHR",
                            0x000014c5: "MissKHR",
                            0x000014c6: "CallableKHR",
                            0x000014f4: "TaskEXT",
                            0x000014f5: "MeshEXT",
                        },
                        True,
                    )
                    inst["arguments"]["entry-point-id"] = self.read()
                    inst["arguments"]["name"] = self.read_string()
                    inst["arguments"]["interface-ids"] = self.read_rest()
                case "ExecutionMode":
                    inst["arguments"]["entry-point-id"] = self.read()
                    inst["arguments"]["execution-mode"] = utils.unraw(self.read(), 4, constants.SPIRV_EXECUTION_MODES, True)
                    inst["arguments"]["operands"] = self.read_rest()
                case "Source":
                    inst["arguments"]["source-language"] = utils.unraw(
                        self.read(),
                        4,
                        {
                            0x00000000: "Unknown",
                            0x00000001: "ESSL",
                            0x00000002: "GLSL",
                            0x00000003: "OpenCL_C",
                            0x00000004: "OpenCL_CPP",
                            0x00000005: "HLSL",
                            0x00000006: "CPP_for_OpenCL",
                            0x00000007: "SYCL",
                            0x00000008: "HERO_C",
                            0x00000009: "NZSL",
                            0x0000000a: "WGSL",
                            0x0000000b: "Slang",
                            0x0000000c: "Zig",
                            0x0000000d: "Rust",
                        },
                        True,
                    )
                    inst["arguments"]["version"] = self.read()
                    if self.buf.hasunit():
                        inst["arguments"]["file-id"] = self.read()
                    if self.buf.hasunit():
                        inst["arguments"]["source"] = self.read_string()
                case "Name":
                    inst["arguments"]["target-id"] = self.read()
                    inst["arguments"]["name"] = self.read_string()
                case "Decorate":
                    inst["arguments"]["target-id"] = self.read()
                    inst["arguments"]["decoration"] = utils.unraw(self.read(), 4, constants.SPIRV_DECORATIONS, True)

                    match inst["arguments"]["decoration"]:
                        case _:
                            inst["arguments"]["operands"] = self.read_rest()
                case "TypeVoid":
                    inst["arguments"]["result-id"] = self.read()
                case "TypeFunction":
                    inst["arguments"]["result-id"] = self.read()
                    inst["arguments"]["return-type-id"] = self.read()
                    inst["arguments"]["parameter-type-ids"] = self.read_rest()
                case "TypeVector":
                    inst["arguments"]["result-id"] = self.read()
                    inst["arguments"]["component-type-id"] = self.read()
                    inst["arguments"]["component-count"] = self.read()
                case "TypePointer":
                    inst["arguments"]["result-id"] = self.read()
                    inst["arguments"]["storage-class"] = utils.unraw(self.read(), 4, constants.SPIRV_STORAGE_CLASSES, True)
                    inst["arguments"]["type-id"] = self.read()
                case "TypeFloat":
                    inst["arguments"]["result-id"] = self.read()
                    inst["arguments"]["width"] = self.read()
                case "Variable":
                    inst["arguments"]["result-type-id"] = self.read()
                    inst["arguments"]["result-id"] = self.read()
                    inst["arguments"]["storage-class"] = utils.unraw(self.read(), 4, constants.SPIRV_STORAGE_CLASSES, True)
                    if self.buf.hasunit():
                        inst["arguments"]["initializer-id"] = self.read()
                case "Function":
                    inst["arguments"]["result-type-id"] = self.read()
                    inst["arguments"]["result-id"] = self.read()
                    inst["arguments"]["function-control"] = utils.unpack_flags(
                        self.read(),
                        (
                            (0, "Inline"),
                            (1, "DontInline"),
                            (2, "Pure"),
                            (3, "Const"),
                            (16, "OptNoneExt"),
                        ),
                    )

                    inst["arguments"]["function-type-id"] = self.read()
                case "Label":
                    inst["arguments"]["result-id"] = self.read()
                case "Load":
                    inst["arguments"]["result-type-id"] = self.read()
                    inst["arguments"]["result-id"] = self.read()
                    inst["arguments"]["pointer-id"] = self.read()
                    if self.buf.hasunit():
                        inst["arguments"]["memory-operands"] = self.read_memory_operands()
                case "Store":
                    inst["arguments"]["pointer-id"] = self.read()
                    inst["arguments"]["object-id"] = self.read()
                    if self.buf.hasunit():
                        inst["arguments"]["memory-operands"] = self.read_memory_operands()
                case "Return" | "FunctionEnd":
                    pass
                case _:
                    inst["arguments"]["raw"] = self.read_rest()
                    inst["unknown"] = True

            self.buf.sapunit()

            meta["stream"].append(inst)

        return meta


@module.register
class PycModule(module.RuminantModule):
    desc = "Python compiled bytecode files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        if buf.available() < 10:
            return False

        with buf:
            if buf.read(4)[2:] != b"\x0d\x0a":
                return False

            if buf.ru16():
                return True

            return buf.ru32() < int(time.time()) + (60 * 60 * 24 * 365 * 10)

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "pyc"

        meta["header"] = {}
        meta["header"]["magic"] = utils.unraw(self.buf.ru16l(), 2, constants.CPYTHON_MAGICS)
        self.buf.skip(2)
        meta["header"]["flags"] = self.buf.ru32l()
        if meta["header"]["flags"] & 0x0001:
            meta["header"]["source-hash"] = self.buf.rh(8)
        else:
            meta["header"]["timestamp"] = utils.unix_to_date(self.buf.ru32l())
            meta["header"]["source-length"] = self.buf.ru32l()

        meta["data"] = utils.read_marshal(self.buf, meta["header"]["magic"]["raw"])

        return meta


@module.register
class AOutExecutableModule(module.RuminantModule):
    desc = "a.out executables."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.pu16l() in (0x0107, 0x0108, 0x010b)

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "a.out"

        meta["header"] = {}
        meta["header"]["mode"] = utils.unraw(
            self.buf.ru16l(),
            2,
            {
                0x0107: "Writable text",
                0x0108: "Read-only shared text",
                0x010b: "Read-only shared text, split data",
            },
            True,
        )
        meta["header"]["text-size"] = self.buf.ru16l()
        meta["header"]["data-size"] = self.buf.ru16l()
        meta["header"]["bss-size"] = self.buf.ru16l()
        meta["header"]["symbol-table-size"] = self.buf.ru16l()
        meta["header"]["entry-point"] = self.buf.ru16l()
        meta["header"]["unused"] = self.buf.ru16l()
        meta["header"]["flags"] = utils.unpack_flags(self.buf.ru16l(), ((0, "RELOC_STRIPPED"),))

        self.buf.pasunit(meta["header"]["text-size"])
        with self.buf.subunit():
            meta["text"] = chew(self.buf, blob_mode=True)
        self.buf.sapunit()

        self.buf.pasunit(meta["header"]["data-size"])
        with self.buf.subunit():
            meta["data"] = chew(self.buf, blob_mode=True)
        self.buf.sapunit()

        if "RELOC_STRIPPED" not in meta["header"]["flags"]["names"]:
            self.buf.pasunit(meta["header"]["text-size"])
            with self.buf.subunit():
                meta["text-reloc"] = chew(self.buf, blob_mode=True)
            self.buf.sapunit()

            self.buf.pasunit(meta["header"]["data-size"])
            with self.buf.subunit():
                meta["data-reloc"] = chew(self.buf, blob_mode=True)
            self.buf.sapunit()

        self.buf.pasunit(meta["header"]["symbol-table-size"])
        meta["symbols"] = []
        while self.buf.hasunit():
            symbol = {}
            symbol["name"] = self.buf.rs(8)
            symbol["type"] = utils.unraw(
                self.buf.ru16l(),
                2,
                {
                    0x00: "undefined",
                    0x01: "absolute",
                    0x02: "text",
                    0x03: "data",
                    0x04: "BSS",
                    0x24: "register assignment",
                    0x37: "file name",
                    0x40: "undefined external",
                    0x41: "absolute external",
                    0x42: "text external",
                    0x43: "data external",
                    0x44: "BSS external",
                },
                True,
            )
            symbol["value"] = self.buf.ru16l()

            meta["symbols"].append(symbol)

        self.buf.sapunit()

        return meta
