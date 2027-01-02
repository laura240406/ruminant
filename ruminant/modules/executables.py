from .. import module, utils, constants, ruminant_types
from ..buf import Buf
from . import chew
import time


@module.register
class WasmModule(module.RuminantModule):
    desc = "WASM module files including a disassembler."

    OPCODES = {
        0x00: "unreachable",
        0x01: "nop",
        0x02: "block",
        0x03: "loop",
        0x04: "if",
        0x05: "else",
        0x0b: "end",
        0x0c: "br",
        0x0d: "br_if",
        0x0e: "br_table",
        0x0f: "return",
        0x10: "call",
        0x11: "call_indirect",
        0x1a: "drop",
        0x1b: "select",
        0x1c: "select",
        0x20: "local.get",
        0x21: "local.set",
        0x22: "local.tee",
        0x23: "global.get",
        0x24: "global.set",
        0x25: "table.get",
        0x26: "table.set",
        0x28: "i32.load",
        0x29: "i64.load",
        0x2a: "f32.load",
        0x2b: "f64.load",
        0x2c: "i32.load8_s",
        0x2d: "i32.load8_u",
        0x2e: "i32.load16_s",
        0x2f: "i32.load16_u",
        0x30: "i64.load8_s",
        0x31: "i64.load8_u",
        0x32: "i64.load16_s",
        0x33: "i64.load16_u",
        0x34: "i64.load32_s",
        0x35: "i64.load32_u",
        0x36: "i32.store",
        0x37: "i64.store",
        0x38: "f32.store",
        0x39: "f64.store",
        0x3a: "i32.store8",
        0x3b: "i32.store16",
        0x3c: "i64.store8",
        0x3d: "i64.store16",
        0x3e: "i64.store32",
        0x3f: "memory.size",
        0x40: "memory.grow",
        0x41: "i32.const",
        0x42: "i64.const",
        0x43: "f32.const",
        0x44: "f64.const",
        0x45: "i32.eqz",
        0x46: "i32.eq",
        0x47: "i32.ne",
        0x48: "i32.lt_s",
        0x49: "i32.lt_u",
        0x4a: "i32.gt_s",
        0x4b: "i32.gt_u",
        0x4c: "i32.le_s",
        0x4d: "i32.le_u",
        0x4e: "i32.ge_s",
        0x4f: "i32.ge_u",
        0x50: "i64.eqz",
        0x51: "i64.eq",
        0x52: "i64.ne",
        0x53: "i64.lt_s",
        0x54: "i64.lt_u",
        0x55: "i64.gt_s",
        0x56: "i64.gt_u",
        0x57: "i64.le_s",
        0x58: "i64.le_u",
        0x59: "i64.ge_s",
        0x5a: "i64.ge_u",
        0x5b: "f32.eq",
        0x5c: "f32.ne",
        0x5d: "f32.lt",
        0x5e: "f32.gt",
        0x5f: "f32.le",
        0x60: "f32.ge",
        0x61: "f64.eq",
        0x62: "f64.ne",
        0x63: "f64.lt",
        0x64: "f64.gt",
        0x65: "f64.le",
        0x66: "f64.ge",
        0x67: "i32.clz",
        0x68: "i32.ctz",
        0x69: "i32.popcnt",
        0x6a: "i32.add",
        0x6b: "i32.sub",
        0x6c: "i32.mul",
        0x6d: "i32.div_s",
        0x6e: "i32.div_u",
        0x6f: "i32.rem_s",
        0x70: "i32.rem_u",
        0x71: "i32.and",
        0x72: "i32.or",
        0x73: "i32.xor",
        0x74: "i32.shl",
        0x75: "i32.shr_s",
        0x76: "i32.shr_u",
        0x77: "i32.rotl",
        0x78: "i32.rotr",
        0x79: "i64.clz",
        0x7a: "i64.ctz",
        0x7b: "i64.popcnt",
        0x7c: "i64.add",
        0x7d: "i64.sub",
        0x7e: "i64.mul",
        0x7f: "i64.div_s",
        0x80: "i64.div_u",
        0x81: "i64.rem_s",
        0x82: "i64.rem_u",
        0x83: "i64.and",
        0x84: "i64.or",
        0x85: "i64.xor",
        0x86: "i64.shl",
        0x87: "i64.shr_s",
        0x88: "i64.shr_u",
        0x89: "i64.rotl",
        0x8a: "i64.rotr",
        0x8b: "f32.abs",
        0x8c: "f32.neg",
        0x8d: "f32.ceil",
        0x8e: "f32.floor",
        0x8f: "f32.trunc",
        0x90: "f32.nearest",
        0x91: "f32.sqrt",
        0x92: "f32.add",
        0x93: "f32.sub",
        0x94: "f32.mul",
        0x95: "f32.div",
        0x96: "f32.min",
        0x97: "f32.max",
        0x98: "f32.copysign",
        0x99: "f64.abs",
        0x9a: "f64.neg",
        0x9b: "f64.ceil",
        0x9c: "f64.floor",
        0x9d: "f64.trunc",
        0x9e: "f64.nearest",
        0x9f: "f64.sqrt",
        0xa0: "f64.add",
        0xa1: "f64.sub",
        0xa2: "f64.mul",
        0xa3: "f64.div",
        0xa4: "f64.min",
        0xa5: "f64.max",
        0xa6: "f64.copysign",
        0xa7: "i32.wrap_i64",
        0xa8: "i32.trunc_f32_s",
        0xa9: "i32.trunc_f32_u",
        0xaa: "i32.trunc_f64_s",
        0xab: "i32.trunc_f64_u",
        0xac: "i64.extend_i32_s",
        0xad: "i64.extend_i32_u",
        0xae: "i64.trunc_f32_s",
        0xaf: "i64.trunc_f32_u",
        0xb0: "i64.trunc_f64_s",
        0xb1: "i64.trunc_f64_u",
        0xb2: "f32.convert_i32_s",
        0xb3: "f32.convert_i32_u",
        0xb4: "f32.convert_i64_s",
        0xb5: "f32.convert_i64_u",
        0xb6: "f32.demote_f64",
        0xb7: "f64.convert_i32_s",
        0xb8: "f64.convert_i32_u",
        0xb9: "f64.convert_i64_s",
        0xba: "f64.convert_i64_u",
        0xbb: "f64.promote_f32",
        0xbc: "i32.reinterpret_f32",
        0xbd: "i64.reinterpret_f64",
        0xbe: "f32.reinterpret_i32",
        0xbf: "f64.reinterpret_i64",
        0xc0: "i32.extend8_s",
        0xc1: "i32.extend16_s",
        0xc2: "i64.extend8_s",
        0xc3: "i64.extend16_s",
        0xc4: "i64.extend32_s",
        0xd0: "ref.null",
        0xd1: "ref.is_null",
        0xd2: "ref.func",
    }

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"\x00asm"

    def read_name(self) -> str:
        return self.buf.rs(self.buf.ruleb())

    def read_sleb(self) -> int:
        v = 0
        shift = 0

        while True:
            c = self.buf.ru8()
            v |= (c & 0x7f) << shift
            shift += 7

            if (c & 0x80) == 0:
                if c & 0x40:
                    v |= -(1 << shift)

                return v

    def read_valtype(self) -> str:
        return utils.unraw(
            self.buf.ru8(),
            1,
            {
                0x7f: "i32",
                0x7e: "i64",
                0x7d: "f32",
                0x7c: "f64",
                0x7b: "v128",
                0x70: "funcref",
                0x6f: "externref",
            },
            True,
        )

    def read_limits(self) -> dict:
        flags = self.buf.ru8()
        limits = {"flags": flags, "min": self.buf.ruleb()}

        if flags & 0x01:
            limits["max"] = self.buf.ruleb()

        if flags & 0x02:
            limits["shared"] = True

        if flags & 0x04:
            limits["memory64"] = True

        return limits

    def read_expr(self) -> list[dict]:
        ops = []

        while self.buf.hasunit():
            op = self.buf.ru8()

            match op:
                case 0x0b:
                    break
                case 0x41:
                    ops.append({"op": "i32.const", "value": self.read_sleb()})
                case 0x42:
                    ops.append({"op": "i64.const", "value": self.read_sleb()})
                case 0x43:
                    ops.append({"op": "f32.const", "value": self.buf.rf32l()})
                case 0x44:
                    ops.append({"op": "f64.const", "value": self.buf.rf64l()})
                case 0x23:
                    ops.append({"op": "global.get", "index": self.buf.ruleb()})
                case 0xd0:
                    ops.append({"op": "ref.null", "type": self.read_valtype()})
                case 0xd2:
                    ops.append({"op": "ref.func", "index": self.buf.ruleb()})
                case 0x6a | 0x6b | 0x6c | 0x7c | 0x7d | 0x7e:
                    ops.append({
                        "op": {
                            0x6a: "i32.add",
                            0x6b: "i32.sub",
                            0x6c: "i32.mul",
                            0x7c: "i64.add",
                            0x7d: "i64.sub",
                            0x7e: "i64.mul",
                        }[op]
                    })
                case 0xfd:
                    subop = self.buf.ruleb()
                    if subop == 0x0c:
                        ops.append({"op": "v128.const", "value": self.buf.rh(16)})
                    else:
                        ops.append({"op": f"simd (0x{hex(subop)[2:].zfill(2)})", "unknown": True})
                        break
                case _:
                    ops.append({"op": f"unknown (0x{hex(op)[2:].zfill(2)})", "unknown": True})
                    break

        return ops

    def read_name_map(self) -> dict[str, str]:
        return {str(self.buf.ruleb()): self.read_name() for _ in range(0, self.buf.ruleb())}

    def read_indirect_name_map(self) -> dict[str, dict[str, str]]:
        return {str(self.buf.ruleb()): self.read_name_map() for _ in range(0, self.buf.ruleb())}

    def read_element(self, short: bool = False) -> dict | str:
        typ = self.buf.ru8()
        value: dict = {}

        match typ:
            case 0x2b | 0x2d | 0x3d:
                prefix = {0x2b: "+", 0x2d: "-", 0x3d: "="}[typ]
                name = self.read_name()

                if short:
                    return name if typ == 0x2b else prefix + name

                value["type"] = "name"
                value["prefix"] = prefix
                value["name"] = name
            case 0x60:
                param = self.read_list(short)
                result = self.read_list(short)

                if short:
                    return "(" + ", ".join(param) + ") -> (" + ", ".join(result) + ")"

                value["type"] = "func"
                value["param"] = param
                value["result"] = result
            case 0x7b | 0x7c | 0x7d | 0x7e | 0x7f | 0x70 | 0x6f:
                name = {
                    0x7f: "i32",
                    0x7e: "i64",
                    0x7d: "f32",
                    0x7c: "f64",
                    0x7b: "v128",
                    0x70: "funcref",
                    0x6f: "externref",
                }[typ]

                if short:
                    return name

                value["type"] = "type"
                value["name"] = name
            case _:
                raise ValueError(f"Unknown type {typ}")

        return value

    def read_list(self, short: bool = False) -> list:
        return [self.read_element(short) for _ in range(0, self.buf.ruleb())]

    def disassemble(self) -> dict[int, str]:
        code = {}
        start = self.buf.tell()

        while self.buf.hasunit():
            pc = self.buf.tell() - start
            op = self.buf.ru8()

            if op == 0xfc:
                subop = self.buf.ruleb()
                name = utils.unraw(
                    subop,
                    1,
                    {
                        0: "i32.trunc_sat_f32_s",
                        1: "i32.trunc_sat_f32_u",
                        2: "i32.trunc_sat_f64_s",
                        3: "i32.trunc_sat_f64_u",
                        4: "i64.trunc_sat_f32_s",
                        5: "i64.trunc_sat_f32_u",
                        6: "i64.trunc_sat_f64_s",
                        7: "i64.trunc_sat_f64_u",
                        8: "memory.init",
                        9: "data.drop",
                        10: "memory.copy",
                        11: "memory.fill",
                        12: "table.init",
                        13: "elem.drop",
                        14: "table.copy",
                        15: "table.grow",
                        16: "table.size",
                        17: "table.fill",
                    },
                    True,
                )

                match subop:
                    case 8 | 10 | 12 | 14:
                        name += f" {self.buf.ruleb()}, {self.buf.ruleb()}"
                    case 9 | 11 | 13 | 15 | 16 | 17:
                        name += f" {self.buf.ruleb()}"
                    case 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7:
                        pass
                    case _:
                        code[pc] = name
                        break

                code[pc] = name
                continue

            if op == 0xfd:
                subop = self.buf.ruleb()

                if subop == 0x0c:
                    code[pc] = f"v128.const {self.buf.rh(16)}"
                else:
                    code[pc] = f"simd (0x{hex(subop)[2:].zfill(2)})"
                    break

                continue

            if op not in self.OPCODES:
                code[pc] = f"unknown (0x{hex(op)[2:].zfill(2)})"
                break

            mnemonic = self.OPCODES[op]
            args: list[str] = []

            match op:
                case 0x02 | 0x03 | 0x04:
                    bt = self.buf.pu8()

                    if bt == 0x40:
                        self.buf.skip(1)
                        args.append("empty")
                    elif bt in (0x7f, 0x7e, 0x7d, 0x7c, 0x7b, 0x70, 0x6f):
                        args.append(self.read_valtype())
                    else:
                        args.append(f"type {self.read_sleb()}")
                case 0x0c | 0x0d | 0x10 | 0x20 | 0x21 | 0x22 | 0x23 | 0x24 | 0x25 | 0x26 | 0x3f | 0x40 | 0xd2:
                    args.append(str(self.buf.ruleb()))
                case 0x0e:
                    labels = [self.buf.ruleb() for _ in range(0, self.buf.ruleb())]
                    args.append(str(labels))
                    args.append(str(self.buf.ruleb()))
                case 0x11:
                    args.append(str(self.buf.ruleb()))
                    args.append(str(self.buf.ruleb()))
                case 0x1c:
                    args.append(str([self.read_valtype() for _ in range(0, self.buf.ruleb())]))
                case (
                    0x28
                    | 0x29
                    | 0x2a
                    | 0x2b
                    | 0x2c
                    | 0x2d
                    | 0x2e
                    | 0x2f
                    | 0x30
                    | 0x31
                    | 0x32
                    | 0x33
                    | 0x34
                    | 0x35
                    | 0x36
                    | 0x37
                    | 0x38
                    | 0x39
                    | 0x3a
                    | 0x3b
                    | 0x3c
                    | 0x3d
                    | 0x3e
                ):
                    args.append(f"align={self.buf.ruleb()}")
                    args.append(f"offset={self.buf.ruleb()}")
                case 0x41 | 0x42:
                    args.append(str(self.read_sleb()))
                case 0x43:
                    args.append(str(self.buf.rf32l()))
                case 0x44:
                    args.append(str(self.buf.rf64l()))
                case 0xd0:
                    args.append(self.read_valtype())

            line = mnemonic + (" " + ", ".join(args) if args else "")

            if module.debug:
                print("   ", line)

            code[pc] = line

        return code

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
                        case "name":
                            section["data"]["subsections"] = []

                            while self.buf.hasunit():
                                subsection: dict = {}
                                sub_id = self.buf.ru8()

                                self.buf.pasunit(self.buf.ruleb())

                                subsection["id"] = sub_id
                                subsection["type"] = utils.unraw(
                                    sub_id,
                                    1,
                                    {
                                        0: "module",
                                        1: "function",
                                        2: "local",
                                        3: "label",
                                        4: "type",
                                        5: "table",
                                        6: "memory",
                                        7: "global",
                                        8: "element",
                                        9: "data",
                                        10: "field",
                                        11: "tag",
                                    },
                                    True,
                                )

                                match sub_id:
                                    case 0:
                                        subsection["name"] = self.read_name()
                                    case 1 | 4 | 5 | 6 | 7 | 8 | 9 | 11:
                                        subsection["names"] = self.read_name_map()
                                    case 2 | 3 | 10:
                                        subsection["names"] = self.read_indirect_name_map()
                                    case _:
                                        subsection["unknown"] = True

                                self.buf.sapunit()

                                section["data"]["subsections"].append(subsection)
                        case "linking":
                            section["data"]["version"] = self.buf.ruleb()

                            match section["data"]["version"]:
                                case 2:
                                    section["data"]["subsections"] = []

                                    while self.buf.hasunit():
                                        subsection = {}
                                        typ2 = self.buf.ru8()

                                        self.buf.pasunit(self.buf.ruleb())

                                        match typ2:
                                            case 0x05:
                                                subsection["type"] = "WASM_SEGMENT_INFO"
                                                subsection["segments"] = [
                                                    {
                                                        "name": self.read_name(),
                                                        "alignment": self.buf.ruleb(),
                                                        "flags": self.buf.ruleb(),
                                                    }
                                                    for _ in range(0, self.buf.ruleb())
                                                ]
                                            case 0x06:
                                                subsection["type"] = "WASM_INIT_FUNCS"
                                                subsection["functions"] = [
                                                    {
                                                        "priority": self.buf.ruleb(),
                                                        "symbol_index": self.buf.ruleb(),
                                                    }
                                                    for _ in range(0, self.buf.ruleb())
                                                ]
                                            case 0x07:
                                                subsection["type"] = "WASM_COMDAT_INFO"
                                                subsection["comdats"] = [
                                                    {
                                                        "name": self.read_name(),
                                                        "flags": self.buf.ruleb(),
                                                        "symbols": [
                                                            {
                                                                "kind": utils.unraw(
                                                                    self.buf.ru8(),
                                                                    1,
                                                                    {0: "DATA", 1: "FUNCTION", 2: "GLOBAL", 3: "SECTION"},
                                                                    True,
                                                                ),
                                                                "index": self.buf.ruleb(),
                                                            }
                                                            for _ in range(0, self.buf.ruleb())
                                                        ],
                                                    }
                                                    for _ in range(0, self.buf.ruleb())
                                                ]
                                            case 0x08:
                                                subsection["type"] = "WASM_SYMBOL_TABLE"
                                                subsection["symbols"] = []

                                                for _ in range(0, self.buf.ruleb()):
                                                    kind = self.buf.ru8()
                                                    flags = self.buf.ruleb()
                                                    sym = {
                                                        "kind": utils.unraw(
                                                            kind,
                                                            1,
                                                            {
                                                                0: "SYMTAB_FUNCTION",
                                                                1: "SYMTAB_DATA",
                                                                2: "SYMTAB_GLOBAL",
                                                                3: "SYMTAB_SECTION",
                                                                4: "SYMTAB_EVENT",
                                                                5: "SYMTAB_TABLE",
                                                            },
                                                            True,
                                                        ),
                                                        "flags": utils.unpack_flags(
                                                            flags,
                                                            (
                                                                (0, "WASM_SYM_BINDING_WEAK"),
                                                                (1, "WASM_SYM_BINDING_LOCAL"),
                                                                (2, "WASM_SYM_VISIBILITY_HIDDEN"),
                                                                (3, "WASM_SYM_UNDEFINED"),
                                                                (4, "WASM_SYM_EXPORTED"),
                                                                (5, "WASM_SYM_EXPLICIT_NAME"),
                                                                (6, "WASM_SYM_NO_STRIP"),
                                                                (7, "WASM_SYM_TLS"),
                                                            ),
                                                        ),
                                                    }

                                                    is_undefined = bool(flags & 0x10) is False and bool(flags & 0x08)
                                                    is_explicit = bool(flags & 0x20)

                                                    if kind in (0, 2, 4, 5):
                                                        sym["index"] = self.buf.ruleb()

                                                        if not is_undefined or is_explicit:
                                                            sym["name"] = self.read_name()
                                                    elif kind == 1:
                                                        sym["name"] = self.read_name()

                                                        if not is_undefined:
                                                            sym["index"] = self.buf.ruleb()
                                                            sym["offset"] = self.buf.ruleb()
                                                            sym["size"] = self.buf.ruleb()
                                                    elif kind == 3:
                                                        sym["section"] = self.buf.ruleb()

                                                    subsection["symbols"].append(sym)
                                            case _:
                                                subsection["type"] = f"UNKNOWN (0x{hex(typ2)[2:].zfill(2)})"
                                                subsection["unknown"] = True

                                        self.buf.sapunit()

                                        section["data"]["subsections"].append(subsection)

                                case _:
                                    section["unknown"] = True
                        case ".debug_str":
                            section["data"]["strings"] = []
                            while self.buf.hasunit():
                                section["data"]["strings"].append(self.buf.rzs())

                            for i in range(0, len(section["data"]["strings"])):
                                if section["data"]["strings"][i].startswith(("_Z", "_R", "__Z")):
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
                case 0x02:
                    section["id"] = "Import"
                    section["data"]["imports"] = []

                    for _ in range(0, self.buf.ruleb()):
                        imp: dict = {
                            "module": self.read_name(),
                            "name": self.read_name(),
                        }
                        kind = self.buf.ru8()
                        imp["kind"] = utils.unraw(
                            kind,
                            1,
                            {0: "func", 1: "table", 2: "memory", 3: "global", 4: "tag"},
                            True,
                        )

                        match kind:
                            case 0x00:
                                imp["type_index"] = self.buf.ruleb()
                            case 0x01:
                                imp["elem_type"] = self.read_valtype()
                                imp["limits"] = self.read_limits()
                            case 0x02:
                                imp["limits"] = self.read_limits()
                            case 0x03:
                                imp["val_type"] = self.read_valtype()
                                imp["mutable"] = bool(self.buf.ru8())
                            case 0x04:
                                imp["attribute"] = self.buf.ru8()
                                imp["type_index"] = self.buf.ruleb()
                            case _:
                                imp["unknown"] = True
                                section["data"]["imports"].append(imp)
                                break

                        section["data"]["imports"].append(imp)
                case 0x03:
                    section["id"] = "Function"
                    section["data"]["functions"] = [self.buf.ruleb() for _ in range(0, self.buf.ruleb())]
                case 0x04:
                    section["id"] = "Table"
                    section["data"]["tables"] = [
                        {"type": self.read_valtype(), "limits": self.read_limits()} for _ in range(0, self.buf.ruleb())
                    ]
                case 0x05:
                    section["id"] = "Memory"
                    section["data"]["memories"] = [self.read_limits() for _ in range(0, self.buf.ruleb())]
                case 0x06:
                    section["id"] = "Global"
                    section["data"]["globals"] = [
                        {
                            "type": self.read_valtype(),
                            "mutable": bool(self.buf.ru8()),
                            "init": self.read_expr(),
                        }
                        for _ in range(0, self.buf.ruleb())
                    ]
                case 0x07:
                    section["id"] = "Export"
                    section["data"]["exports"] = [
                        {
                            "name": self.read_name(),
                            "kind": utils.unraw(
                                self.buf.ru8(),
                                1,
                                {0: "func", 1: "table", 2: "memory", 3: "global", 4: "tag"},
                                True,
                            ),
                            "index": self.buf.ruleb(),
                        }
                        for _ in range(0, self.buf.ruleb())
                    ]
                case 0x08:
                    section["id"] = "Start"
                    section["data"]["function"] = self.buf.ruleb()
                case 0x09:
                    section["id"] = "Element"
                    section["data"]["elements"] = []

                    for _ in range(0, self.buf.ruleb()):
                        flags = self.buf.ruleb()
                        elem = {"flags": flags}

                        match flags:
                            case 0:
                                elem["mode"] = "active"
                                elem["table_index"] = 0
                                elem["offset"] = self.read_expr()
                                elem["funcs"] = [self.buf.ruleb() for _ in range(0, self.buf.ruleb())]
                            case 1:
                                elem["mode"] = "passive"
                                elem["kind"] = utils.unraw(self.buf.ru8(), 1, {0: "funcref"}, True)
                                elem["funcs"] = [self.buf.ruleb() for _ in range(0, self.buf.ruleb())]
                            case 2:
                                elem["mode"] = "active"
                                elem["table_index"] = self.buf.ruleb()
                                elem["offset"] = self.read_expr()
                                elem["kind"] = utils.unraw(self.buf.ru8(), 1, {0: "funcref"}, True)
                                elem["funcs"] = [self.buf.ruleb() for _ in range(0, self.buf.ruleb())]
                            case 3:
                                elem["mode"] = "declarative"
                                elem["kind"] = utils.unraw(self.buf.ru8(), 1, {0: "funcref"}, True)
                                elem["funcs"] = [self.buf.ruleb() for _ in range(0, self.buf.ruleb())]
                            case 4:
                                elem["mode"] = "active"
                                elem["table_index"] = 0
                                elem["offset"] = self.read_expr()
                                elem["init"] = [self.read_expr() for _ in range(0, self.buf.ruleb())]
                            case 5:
                                elem["mode"] = "passive"
                                elem["type"] = self.read_valtype()
                                elem["init"] = [self.read_expr() for _ in range(0, self.buf.ruleb())]
                            case 6:
                                elem["mode"] = "active"
                                elem["table_index"] = self.buf.ruleb()
                                elem["offset"] = self.read_expr()
                                elem["type"] = self.read_valtype()
                                elem["init"] = [self.read_expr() for _ in range(0, self.buf.ruleb())]
                            case 7:
                                elem["mode"] = "declarative"
                                elem["type"] = self.read_valtype()
                                elem["init"] = [self.read_expr() for _ in range(0, self.buf.ruleb())]
                            case _:
                                elem["unknown"] = True
                                section["data"]["elements"].append(elem)
                                break

                        section["data"]["elements"].append(elem)
                case 0x0a:
                    section["id"] = "Code"
                    section["data"]["bodies"] = []

                    for _ in range(0, self.buf.ruleb()):
                        body_size = self.buf.ruleb()
                        self.buf.pasunit(body_size)

                        section["data"]["bodies"].append({
                            "size": body_size,
                            "locals": [
                                {"count": self.buf.ruleb(), "type": self.read_valtype()} for _ in range(0, self.buf.ruleb())
                            ],
                            "code_length": self.buf.unit,
                            "code": self.disassemble(),
                        })

                        self.buf.sapunit()
                case 0x0b:
                    section["id"] = "Data"
                    section["data"]["segments"] = []

                    for _ in range(0, self.buf.ruleb()):
                        flags = self.buf.ruleb()
                        seg = {"flags": flags}

                        match flags:
                            case 0:
                                seg["mode"] = "active"
                                seg["memory_index"] = 0
                                seg["offset"] = self.read_expr()
                            case 1:
                                seg["mode"] = "passive"
                            case 2:
                                seg["mode"] = "active"
                                seg["memory_index"] = self.buf.ruleb()
                                seg["offset"] = self.read_expr()
                            case _:
                                seg["unknown"] = True
                                section["data"]["segments"].append(seg)
                                break

                        seg["size"] = self.buf.ruleb()
                        self.buf.skip(seg["size"])

                        section["data"]["segments"].append(seg)
                case 0x0c:
                    section["id"] = "DataCount"
                    section["data"]["count"] = self.buf.ruleb()
                case 0x0d:
                    section["id"] = "Tag"
                    section["data"]["tags"] = [
                        {"attribute": self.buf.ru8(), "type_index": self.buf.ruleb()} for _ in range(0, self.buf.ruleb())
                    ]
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

                            if sym["name"]["string"].startswith(("_Z", "_R", "__Z")):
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

    CLI_TABLE_NAMES = {
        0x00: "Module",
        0x01: "TypeRef",
        0x02: "TypeDef",
        0x03: "FieldPtr",
        0x04: "Field",
        0x05: "MethodPtr",
        0x06: "MethodDef",
        0x07: "ParamPtr",
        0x08: "Param",
        0x09: "InterfaceImpl",
        0x0a: "MemberRef",
        0x0b: "Constant",
        0x0c: "CustomAttribute",
        0x0d: "FieldMarshal",
        0x0e: "DeclSecurity",
        0x0f: "ClassLayout",
        0x10: "FieldLayout",
        0x11: "StandAloneSig",
        0x12: "EventMap",
        0x13: "EventPtr",
        0x14: "Event",
        0x15: "PropertyMap",
        0x16: "PropertyPtr",
        0x17: "Property",
        0x18: "MethodSemantics",
        0x19: "MethodImpl",
        0x1a: "ModuleRef",
        0x1b: "TypeSpec",
        0x1c: "ImplMap",
        0x1d: "FieldRVA",
        0x1e: "ENCLog",
        0x1f: "ENCMap",
        0x20: "Assembly",
        0x21: "AssemblyProcessor",
        0x22: "AssemblyOS",
        0x23: "AssemblyRef",
        0x24: "AssemblyRefProcessor",
        0x25: "AssemblyRefOS",
        0x26: "File",
        0x27: "ExportedType",
        0x28: "ManifestResource",
        0x29: "NestedClass",
        0x2a: "GenericParam",
        0x2b: "MethodSpec",
        0x2c: "GenericParamConstraint",
    }

    CIL_OPCODES = {
        0x00: ("nop", "none"),
        0x01: ("break", "none"),
        0x02: ("ldarg.0", "none"),
        0x03: ("ldarg.1", "none"),
        0x04: ("ldarg.2", "none"),
        0x05: ("ldarg.3", "none"),
        0x06: ("ldloc.0", "none"),
        0x07: ("ldloc.1", "none"),
        0x08: ("ldloc.2", "none"),
        0x09: ("ldloc.3", "none"),
        0x0a: ("stloc.0", "none"),
        0x0b: ("stloc.1", "none"),
        0x0c: ("stloc.2", "none"),
        0x0d: ("stloc.3", "none"),
        0x0e: ("ldarg.s", "u8"),
        0x0f: ("ldarga.s", "u8"),
        0x10: ("starg.s", "u8"),
        0x11: ("ldloc.s", "u8"),
        0x12: ("ldloca.s", "u8"),
        0x13: ("stloc.s", "u8"),
        0x14: ("ldnull", "none"),
        0x15: ("ldc.i4.m1", "none"),
        0x16: ("ldc.i4.0", "none"),
        0x17: ("ldc.i4.1", "none"),
        0x18: ("ldc.i4.2", "none"),
        0x19: ("ldc.i4.3", "none"),
        0x1a: ("ldc.i4.4", "none"),
        0x1b: ("ldc.i4.5", "none"),
        0x1c: ("ldc.i4.6", "none"),
        0x1d: ("ldc.i4.7", "none"),
        0x1e: ("ldc.i4.8", "none"),
        0x1f: ("ldc.i4.s", "i8"),
        0x20: ("ldc.i4", "i32"),
        0x21: ("ldc.i8", "i64"),
        0x22: ("ldc.r4", "f32"),
        0x23: ("ldc.r8", "f64"),
        0x25: ("dup", "none"),
        0x26: ("pop", "none"),
        0x27: ("jmp", "tok"),
        0x28: ("call", "tok"),
        0x29: ("calli", "tok"),
        0x2a: ("ret", "none"),
        0x2b: ("br.s", "br8"),
        0x2c: ("brfalse.s", "br8"),
        0x2d: ("brtrue.s", "br8"),
        0x2e: ("beq.s", "br8"),
        0x2f: ("bge.s", "br8"),
        0x30: ("bgt.s", "br8"),
        0x31: ("ble.s", "br8"),
        0x32: ("blt.s", "br8"),
        0x33: ("bne.un.s", "br8"),
        0x34: ("bge.un.s", "br8"),
        0x35: ("bgt.un.s", "br8"),
        0x36: ("ble.un.s", "br8"),
        0x37: ("blt.un.s", "br8"),
        0x38: ("br", "br32"),
        0x39: ("brfalse", "br32"),
        0x3a: ("brtrue", "br32"),
        0x3b: ("beq", "br32"),
        0x3c: ("bge", "br32"),
        0x3d: ("bgt", "br32"),
        0x3e: ("ble", "br32"),
        0x3f: ("blt", "br32"),
        0x40: ("bne.un", "br32"),
        0x41: ("bge.un", "br32"),
        0x42: ("bgt.un", "br32"),
        0x43: ("ble.un", "br32"),
        0x44: ("blt.un", "br32"),
        0x45: ("switch", "switch"),
        0x46: ("ldind.i1", "none"),
        0x47: ("ldind.u1", "none"),
        0x48: ("ldind.i2", "none"),
        0x49: ("ldind.u2", "none"),
        0x4a: ("ldind.i4", "none"),
        0x4b: ("ldind.u4", "none"),
        0x4c: ("ldind.i8", "none"),
        0x4d: ("ldind.i", "none"),
        0x4e: ("ldind.r4", "none"),
        0x4f: ("ldind.r8", "none"),
        0x50: ("ldind.ref", "none"),
        0x51: ("stind.ref", "none"),
        0x52: ("stind.i1", "none"),
        0x53: ("stind.i2", "none"),
        0x54: ("stind.i4", "none"),
        0x55: ("stind.i8", "none"),
        0x56: ("stind.r4", "none"),
        0x57: ("stind.r8", "none"),
        0x58: ("add", "none"),
        0x59: ("sub", "none"),
        0x5a: ("mul", "none"),
        0x5b: ("div", "none"),
        0x5c: ("div.un", "none"),
        0x5d: ("rem", "none"),
        0x5e: ("rem.un", "none"),
        0x5f: ("and", "none"),
        0x60: ("or", "none"),
        0x61: ("xor", "none"),
        0x62: ("shl", "none"),
        0x63: ("shr", "none"),
        0x64: ("shr.un", "none"),
        0x65: ("neg", "none"),
        0x66: ("not", "none"),
        0x67: ("conv.i1", "none"),
        0x68: ("conv.i2", "none"),
        0x69: ("conv.i4", "none"),
        0x6a: ("conv.i8", "none"),
        0x6b: ("conv.r4", "none"),
        0x6c: ("conv.r8", "none"),
        0x6d: ("conv.u4", "none"),
        0x6e: ("conv.u8", "none"),
        0x6f: ("callvirt", "tok"),
        0x70: ("cpobj", "tok"),
        0x71: ("ldobj", "tok"),
        0x72: ("ldstr", "tok"),
        0x73: ("newobj", "tok"),
        0x74: ("castclass", "tok"),
        0x75: ("isinst", "tok"),
        0x76: ("conv.r.un", "none"),
        0x79: ("unbox", "tok"),
        0x7a: ("throw", "none"),
        0x7b: ("ldfld", "tok"),
        0x7c: ("ldflda", "tok"),
        0x7d: ("stfld", "tok"),
        0x7e: ("ldsfld", "tok"),
        0x7f: ("ldsflda", "tok"),
        0x80: ("stsfld", "tok"),
        0x81: ("stobj", "tok"),
        0x82: ("conv.ovf.i1.un", "none"),
        0x83: ("conv.ovf.i2.un", "none"),
        0x84: ("conv.ovf.i4.un", "none"),
        0x85: ("conv.ovf.i8.un", "none"),
        0x86: ("conv.ovf.u1.un", "none"),
        0x87: ("conv.ovf.u2.un", "none"),
        0x88: ("conv.ovf.u4.un", "none"),
        0x89: ("conv.ovf.u8.un", "none"),
        0x8a: ("conv.ovf.i.un", "none"),
        0x8b: ("conv.ovf.u.un", "none"),
        0x8c: ("box", "tok"),
        0x8d: ("newarr", "tok"),
        0x8e: ("ldlen", "none"),
        0x8f: ("ldelema", "tok"),
        0x90: ("ldelem.i1", "none"),
        0x91: ("ldelem.u1", "none"),
        0x92: ("ldelem.i2", "none"),
        0x93: ("ldelem.u2", "none"),
        0x94: ("ldelem.i4", "none"),
        0x95: ("ldelem.u4", "none"),
        0x96: ("ldelem.i8", "none"),
        0x97: ("ldelem.i", "none"),
        0x98: ("ldelem.r4", "none"),
        0x99: ("ldelem.r8", "none"),
        0x9a: ("ldelem.ref", "none"),
        0x9b: ("stelem.i", "none"),
        0x9c: ("stelem.i1", "none"),
        0x9d: ("stelem.i2", "none"),
        0x9e: ("stelem.i4", "none"),
        0x9f: ("stelem.i8", "none"),
        0xa0: ("stelem.r4", "none"),
        0xa1: ("stelem.r8", "none"),
        0xa2: ("stelem.ref", "none"),
        0xa3: ("ldelem", "tok"),
        0xa4: ("stelem", "tok"),
        0xa5: ("unbox.any", "tok"),
        0xb3: ("conv.ovf.i1", "none"),
        0xb4: ("conv.ovf.u1", "none"),
        0xb5: ("conv.ovf.i2", "none"),
        0xb6: ("conv.ovf.u2", "none"),
        0xb7: ("conv.ovf.i4", "none"),
        0xb8: ("conv.ovf.u4", "none"),
        0xb9: ("conv.ovf.i8", "none"),
        0xba: ("conv.ovf.u8", "none"),
        0xc2: ("refanyval", "tok"),
        0xc3: ("ckfinite", "none"),
        0xc6: ("mkrefany", "tok"),
        0xd0: ("ldtoken", "tok"),
        0xd1: ("conv.u2", "none"),
        0xd2: ("conv.u1", "none"),
        0xd3: ("conv.i", "none"),
        0xd4: ("conv.ovf.i", "none"),
        0xd5: ("conv.ovf.u", "none"),
        0xd6: ("add.ovf", "none"),
        0xd7: ("add.ovf.un", "none"),
        0xd8: ("mul.ovf", "none"),
        0xd9: ("mul.ovf.un", "none"),
        0xda: ("sub.ovf", "none"),
        0xdb: ("sub.ovf.un", "none"),
        0xdc: ("endfinally", "none"),
        0xdd: ("leave", "br32"),
        0xde: ("leave.s", "br8"),
        0xdf: ("stind.i", "none"),
        0xe0: ("conv.u", "none"),
    }

    CIL_OPCODES_FE = {
        0x00: ("arglist", "none"),
        0x01: ("ceq", "none"),
        0x02: ("cgt", "none"),
        0x03: ("cgt.un", "none"),
        0x04: ("clt", "none"),
        0x05: ("clt.un", "none"),
        0x06: ("ldftn", "tok"),
        0x07: ("ldvirtftn", "tok"),
        0x09: ("ldarg", "u16"),
        0x0a: ("ldarga", "u16"),
        0x0b: ("starg", "u16"),
        0x0c: ("ldloc", "u16"),
        0x0d: ("ldloca", "u16"),
        0x0e: ("stloc", "u16"),
        0x0f: ("localloc", "none"),
        0x11: ("endfilter", "none"),
        0x12: ("unaligned.", "u8"),
        0x13: ("volatile.", "none"),
        0x14: ("tail.", "none"),
        0x15: ("initobj", "tok"),
        0x16: ("constrained.", "tok"),
        0x17: ("cpblk", "none"),
        0x18: ("initblk", "none"),
        0x19: ("no.", "u8"),
        0x1a: ("rethrow", "none"),
        0x1c: ("sizeof", "tok"),
        0x1d: ("refanytype", "none"),
        0x1e: ("readonly.", "none"),
    }

    @staticmethod
    def read_cli_compressed_uint(data, offset):
        if offset >= len(data):
            return 0, offset

        b0 = data[offset]

        if (b0 & 0x80) == 0:
            return b0, offset + 1

        if (b0 & 0xc0) == 0x80 and offset + 1 < len(data):
            return ((b0 & 0x3f) << 8) | data[offset + 1], offset + 2

        if (b0 & 0xe0) == 0xc0 and offset + 3 < len(data):
            return (
                ((b0 & 0x1f) << 24) | (data[offset + 1] << 16) | (data[offset + 2] << 8) | data[offset + 3],
                offset + 4,
            )

        return 0, len(data)

    @staticmethod
    def read_cli_string(strings, offset):
        if offset <= 0 or offset >= len(strings):
            return ""

        end = strings.find(b"\x00", offset)
        if end == -1:
            end = len(strings)

        return strings[offset:end].decode("utf-8", errors="replace")

    @classmethod
    def read_cli_us(cls, us, offset):
        if offset <= 0 or offset >= len(us):
            return ""

        length, start = cls.read_cli_compressed_uint(us, offset)
        if length == 0:
            return ""

        end = min(start + length, len(us))
        raw = us[start : end - 1 if (end - start) % 2 == 1 else end]

        return raw.decode("utf-16-le", errors="replace")

    @staticmethod
    def read_cli_guid(guids, index):
        if index <= 0:
            return ""

        start = (index - 1) * 16
        if start + 16 > len(guids):
            return ""

        b = guids[start : start + 16]
        p1 = int.from_bytes(b[0:4], "little")
        p2 = int.from_bytes(b[4:6], "little")
        p3 = int.from_bytes(b[6:8], "little")

        return f"{p1:08x}-{p2:04x}-{p3:04x}-{b[8:10].hex()}-{b[10:16].hex()}"

    @classmethod
    def read_cli_blob(cls, blobs, offset):
        if offset <= 0 or offset >= len(blobs):
            return b""

        length, start = cls.read_cli_compressed_uint(blobs, offset)

        return blobs[start : min(start + length, len(blobs))]

    def cli_r_str(self):
        return self.read_cli_string(self.cli_strings, self.buf.ru32l() if self.cli_str_wide else self.buf.ru16l())

    def cli_r_guid(self):
        return self.read_cli_guid(self.cli_guids, self.buf.ru32l() if self.cli_guid_wide else self.buf.ru16l())

    def cli_r_blob(self):
        return self.read_cli_blob(self.cli_blobs, self.buf.ru32l() if self.cli_blob_wide else self.buf.ru16l()).hex()

    def cli_r_idx(self, table_id):
        return self.buf.ru32l() if self.cli_rows.get(table_id, 0) >= 65536 else self.buf.ru16l()

    def cli_r_coded(self, table_ids, tag_bits):
        max_rows = max((self.cli_rows.get(tid, 0) for tid in table_ids if tid is not None), default=0)
        raw = self.buf.ru32l() if max_rows >= (1 << (16 - tag_bits)) else self.buf.ru16l()

        if raw == 0:
            return None

        tag = raw & ((1 << tag_bits) - 1)
        row = raw >> tag_bits
        tid = table_ids[tag] if tag < len(table_ids) else None

        return {
            "table": self.CLI_TABLE_NAMES.get(tid, str(tid)) if tid is not None else None,
            "row": row,
        }

    def parse_cli_tables(self, stream, heaps):
        self.cli_strings = heaps.get("#Strings", b"")
        self.cli_guids = heaps.get("#GUID", b"")
        self.cli_blobs = heaps.get("#Blob", b"")

        heap_sizes = stream["heap-index-sizes"]
        self.cli_str_wide = bool(heap_sizes & 0x01)
        self.cli_guid_wide = bool(heap_sizes & 0x02)
        self.cli_blob_wide = bool(heap_sizes & 0x04)

        self.cli_rows = stream["rows"]

        TYPE_DEF_OR_REF = (0x02, 0x01, 0x1b)
        HAS_CONSTANT = (0x04, 0x08, 0x17)
        HAS_CUSTOM_ATTR = (
            0x06,
            0x04,
            0x01,
            0x02,
            0x08,
            0x09,
            0x0a,
            0x00,
            0x0e,
            0x17,
            0x14,
            0x11,
            0x1a,
            0x1b,
            0x20,
            0x23,
            0x26,
            0x27,
            0x28,
            0x2a,
            0x2c,
            0x2b,
        )
        HAS_FIELD_MARSHAL = (0x04, 0x08)
        HAS_DECL_SECURITY = (0x02, 0x06, 0x20)
        MEMBER_REF_PARENT = (0x02, 0x01, 0x1a, 0x06, 0x1b)
        HAS_SEMANTICS = (0x14, 0x17)
        METHOD_DEF_OR_REF = (0x06, 0x0a)
        MEMBER_FORWARDED = (0x04, 0x06)
        IMPLEMENTATION = (0x26, 0x23, 0x27)
        CUSTOM_ATTR_TYPE = (None, None, 0x06, 0x0a, None)
        RESOLUTION_SCOPE = (0x00, 0x1a, 0x23, 0x01)
        TYPE_OR_METHOD_DEF = (0x02, 0x06)

        tables = {}
        for tid in range(0, 64):
            count = self.cli_rows.get(tid, 0)
            if count == 0:
                continue

            entries = []
            for _ in range(0, count):
                match tid:
                    case 0x00:
                        entries.append({
                            "generation": self.buf.ru16l(),
                            "name": self.cli_r_str(),
                            "mvid": self.cli_r_guid(),
                            "enc-id": self.cli_r_guid(),
                            "enc-base-id": self.cli_r_guid(),
                        })
                    case 0x01:
                        entries.append({
                            "resolution-scope": self.cli_r_coded(RESOLUTION_SCOPE, 2),
                            "name": self.cli_r_str(),
                            "namespace": self.cli_r_str(),
                        })
                    case 0x02:
                        entries.append({
                            "flags": self.buf.ru32l(),
                            "name": self.cli_r_str(),
                            "namespace": self.cli_r_str(),
                            "extends": self.cli_r_coded(TYPE_DEF_OR_REF, 2),
                            "field-list": self.cli_r_idx(0x04),
                            "method-list": self.cli_r_idx(0x06),
                        })
                    case 0x03:
                        entries.append({"field": self.cli_r_idx(0x04)})
                    case 0x04:
                        entries.append({
                            "flags": self.buf.ru16l(),
                            "name": self.cli_r_str(),
                            "signature": self.cli_r_blob(),
                        })
                    case 0x05:
                        entries.append({"method": self.cli_r_idx(0x06)})
                    case 0x06:
                        entries.append({
                            "rva": self.buf.ru32l(),
                            "impl-flags": self.buf.ru16l(),
                            "flags": self.buf.ru16l(),
                            "name": self.cli_r_str(),
                            "signature": self.cli_r_blob(),
                            "param-list": self.cli_r_idx(0x08),
                        })
                    case 0x07:
                        entries.append({"param": self.cli_r_idx(0x08)})
                    case 0x08:
                        entries.append({
                            "flags": self.buf.ru16l(),
                            "sequence": self.buf.ru16l(),
                            "name": self.cli_r_str(),
                        })
                    case 0x09:
                        entries.append({
                            "class": self.cli_r_idx(0x02),
                            "interface": self.cli_r_coded(TYPE_DEF_OR_REF, 2),
                        })
                    case 0x0a:
                        entries.append({
                            "class": self.cli_r_coded(MEMBER_REF_PARENT, 3),
                            "name": self.cli_r_str(),
                            "signature": self.cli_r_blob(),
                        })
                    case 0x0b:
                        typ = self.buf.ru8()
                        self.buf.skip(1)
                        entries.append({
                            "type": typ,
                            "parent": self.cli_r_coded(HAS_CONSTANT, 2),
                            "value": self.cli_r_blob(),
                        })
                    case 0x0c:
                        entries.append({
                            "parent": self.cli_r_coded(HAS_CUSTOM_ATTR, 5),
                            "type": self.cli_r_coded(CUSTOM_ATTR_TYPE, 3),
                            "value": self.cli_r_blob(),
                        })
                    case 0x0d:
                        entries.append({
                            "parent": self.cli_r_coded(HAS_FIELD_MARSHAL, 1),
                            "native-type": self.cli_r_blob(),
                        })
                    case 0x0e:
                        entries.append({
                            "action": self.buf.ru16l(),
                            "parent": self.cli_r_coded(HAS_DECL_SECURITY, 2),
                            "permission-set": self.cli_r_blob(),
                        })
                    case 0x0f:
                        entries.append({
                            "packing-size": self.buf.ru16l(),
                            "class-size": self.buf.ru32l(),
                            "parent": self.cli_r_idx(0x02),
                        })
                    case 0x10:
                        entries.append({
                            "offset": self.buf.ru32l(),
                            "field": self.cli_r_idx(0x04),
                        })
                    case 0x11:
                        entries.append({"signature": self.cli_r_blob()})
                    case 0x12:
                        entries.append({
                            "parent": self.cli_r_idx(0x02),
                            "event-list": self.cli_r_idx(0x14),
                        })
                    case 0x13:
                        entries.append({"event": self.cli_r_idx(0x14)})
                    case 0x14:
                        entries.append({
                            "flags": self.buf.ru16l(),
                            "name": self.cli_r_str(),
                            "type": self.cli_r_coded(TYPE_DEF_OR_REF, 2),
                        })
                    case 0x15:
                        entries.append({
                            "parent": self.cli_r_idx(0x02),
                            "property-list": self.cli_r_idx(0x17),
                        })
                    case 0x16:
                        entries.append({"property": self.cli_r_idx(0x17)})
                    case 0x17:
                        entries.append({
                            "flags": self.buf.ru16l(),
                            "name": self.cli_r_str(),
                            "type": self.cli_r_blob(),
                        })
                    case 0x18:
                        entries.append({
                            "semantics": self.buf.ru16l(),
                            "method": self.cli_r_idx(0x06),
                            "association": self.cli_r_coded(HAS_SEMANTICS, 1),
                        })
                    case 0x19:
                        entries.append({
                            "class": self.cli_r_idx(0x02),
                            "method-body": self.cli_r_coded(METHOD_DEF_OR_REF, 1),
                            "method-declaration": self.cli_r_coded(METHOD_DEF_OR_REF, 1),
                        })
                    case 0x1a:
                        entries.append({"name": self.cli_r_str()})
                    case 0x1b:
                        entries.append({"signature": self.cli_r_blob()})
                    case 0x1c:
                        entries.append({
                            "mapping-flags": self.buf.ru16l(),
                            "member-forwarded": self.cli_r_coded(MEMBER_FORWARDED, 1),
                            "import-name": self.cli_r_str(),
                            "import-scope": self.cli_r_idx(0x1a),
                        })
                    case 0x1d:
                        entries.append({
                            "rva": self.buf.ru32l(),
                            "field": self.cli_r_idx(0x04),
                        })
                    case 0x1e:
                        entries.append({
                            "token": self.buf.ru32l(),
                            "func-code": self.buf.ru32l(),
                        })
                    case 0x1f:
                        entries.append({"token": self.buf.ru32l()})
                    case 0x20:
                        entries.append({
                            "hash-alg-id": self.buf.ru32l(),
                            "version": (f"{self.buf.ru16l()}.{self.buf.ru16l()}.{self.buf.ru16l()}.{self.buf.ru16l()}"),
                            "flags": self.buf.ru32l(),
                            "public-key": self.cli_r_blob(),
                            "name": self.cli_r_str(),
                            "culture": self.cli_r_str(),
                        })
                    case 0x21:
                        entries.append({"processor": self.buf.ru32l()})
                    case 0x22:
                        entries.append({
                            "os-platform-id": self.buf.ru32l(),
                            "os-major-version": self.buf.ru32l(),
                            "os-minor-version": self.buf.ru32l(),
                        })
                    case 0x23:
                        entries.append({
                            "version": (f"{self.buf.ru16l()}.{self.buf.ru16l()}.{self.buf.ru16l()}.{self.buf.ru16l()}"),
                            "flags": self.buf.ru32l(),
                            "public-key-or-token": self.cli_r_blob(),
                            "name": self.cli_r_str(),
                            "culture": self.cli_r_str(),
                            "hash-value": self.cli_r_blob(),
                        })
                    case 0x24:
                        entries.append({
                            "processor": self.buf.ru32l(),
                            "assembly-ref": self.cli_r_idx(0x23),
                        })
                    case 0x25:
                        entries.append({
                            "os-platform-id": self.buf.ru32l(),
                            "os-major-version": self.buf.ru32l(),
                            "os-minor-version": self.buf.ru32l(),
                            "assembly-ref": self.cli_r_idx(0x23),
                        })
                    case 0x26:
                        entries.append({
                            "flags": self.buf.ru32l(),
                            "name": self.cli_r_str(),
                            "hash-value": self.cli_r_blob(),
                        })
                    case 0x27:
                        entries.append({
                            "flags": self.buf.ru32l(),
                            "type-def-id": self.buf.ru32l(),
                            "name": self.cli_r_str(),
                            "namespace": self.cli_r_str(),
                            "implementation": self.cli_r_coded(IMPLEMENTATION, 2),
                        })
                    case 0x28:
                        entries.append({
                            "offset": self.buf.ru32l(),
                            "flags": self.buf.ru32l(),
                            "name": self.cli_r_str(),
                            "implementation": self.cli_r_coded(IMPLEMENTATION, 2),
                        })
                    case 0x29:
                        entries.append({
                            "nested-class": self.cli_r_idx(0x02),
                            "enclosing-class": self.cli_r_idx(0x02),
                        })
                    case 0x2a:
                        entries.append({
                            "number": self.buf.ru16l(),
                            "flags": self.buf.ru16l(),
                            "owner": self.cli_r_coded(TYPE_OR_METHOD_DEF, 1),
                            "name": self.cli_r_str(),
                        })
                    case 0x2b:
                        entries.append({
                            "method": self.cli_r_coded(METHOD_DEF_OR_REF, 1),
                            "instantiation": self.cli_r_blob(),
                        })
                    case 0x2c:
                        entries.append({
                            "owner": self.cli_r_idx(0x2a),
                            "constraint": self.cli_r_coded(TYPE_DEF_OR_REF, 2),
                        })
                    case _:
                        # huh???
                        break

            tables[tid] = entries

            if tid not in self.CLI_TABLE_NAMES:
                break

        return tables

    def resolve_cli_token(self, token, tables, us_heap):
        tid = (token >> 24) & 0xff
        rid = token & 0x00ffffff

        if tid == 0x70:
            return repr(self.read_cli_us(us_heap, rid))

        table = tables.get(tid)
        if table is None or rid <= 0 or rid > len(table):
            return f"0x{token:08x}"

        row = table[rid - 1]
        match tid:
            case 0x01 | 0x02:
                ns = row.get("namespace", "")
                name = row.get("name", "")

                return f"{ns}.{name}" if ns else name

            case 0x04 | 0x06:
                name = row.get("name", "")
                type_defs = tables.get(0x02, [])
                list_key = "field-list" if tid == 0x04 else "method-list"
                owner = None

                for tdef in type_defs:
                    if tdef[list_key] <= rid:
                        owner = tdef
                    else:
                        break

                if owner is not None:
                    ns = owner.get("namespace", "")
                    tname = owner.get("name", "")
                    full = f"{ns}.{tname}" if ns else tname

                    return f"{full}::{name}"

                return name

            case 0x0a:
                name = row.get("name", "")
                parent = row.get("class")

                if parent and parent["table"] in ("TypeRef", "TypeDef"):
                    ptid = 0x01 if parent["table"] == "TypeRef" else 0x02
                    ptoken = (ptid << 24) | parent["row"]

                    return f"{self.resolve_cli_token(ptoken, tables, us_heap)}::{name}"

                return name

            case 0x2b:
                method = row.get("method")

                if method and method["table"] in ("MethodDef", "MemberRef"):
                    mtid = 0x06 if method["table"] == "MethodDef" else 0x0a
                    mtoken = (mtid << 24) | method["row"]

                    return f"{self.resolve_cli_token(mtoken, tables, us_heap)}<...>"

                return f"MethodSpec[{rid}]"

            case _:
                tname = self.CLI_TABLE_NAMES.get(tid, f"0x{tid:02x}")

                return f"{tname}[{rid}]"

    def disassemble_cil(self, size, tables, us_heap):
        code = {}
        start = self.buf.tell()
        self.buf.pasunit(size)

        while self.buf.hasunit():
            pc = self.buf.tell() - start
            op = self.buf.ru8()

            if op == 0xfe:
                if not self.buf.hasunit():
                    code[pc] = "unknown (0xfe)"
                    break

                subop = self.buf.ru8()
                entry = self.CIL_OPCODES_FE.get(subop)
                if entry is None:
                    code[pc] = f"unknown (0xfe{subop:02x})"
                    break

                mnemonic, operand = entry
            else:
                entry = self.CIL_OPCODES.get(op)
                if entry is None:
                    code[pc] = f"unknown (0x{op:02x})"
                    break

                mnemonic, operand = entry

            match operand:
                case "none":
                    code[pc] = mnemonic

                case "u8":
                    if not self.buf.hasunit(1):
                        code[pc] = mnemonic
                        break
                    code[pc] = f"{mnemonic} {self.buf.ru8()}"

                case "i8":
                    if not self.buf.hasunit(1):
                        code[pc] = mnemonic
                        break
                    code[pc] = f"{mnemonic} {self.buf.ri8l()}"

                case "u16":
                    if not self.buf.hasunit(2):
                        code[pc] = mnemonic
                        break
                    code[pc] = f"{mnemonic} {self.buf.ru16l()}"

                case "i32":
                    if not self.buf.hasunit(4):
                        code[pc] = mnemonic
                        break
                    code[pc] = f"{mnemonic} {self.buf.ri32l()}"

                case "i64":
                    if not self.buf.hasunit(8):
                        code[pc] = mnemonic
                        break
                    code[pc] = f"{mnemonic} {self.buf.ri64l()}"

                case "f32":
                    if not self.buf.hasunit(4):
                        code[pc] = mnemonic
                        break
                    code[pc] = f"{mnemonic} {self.buf.rf32l()}"

                case "f64":
                    if not self.buf.hasunit(8):
                        code[pc] = mnemonic
                        break
                    code[pc] = f"{mnemonic} {self.buf.rf64l()}"

                case "br8":
                    if not self.buf.hasunit(1):
                        code[pc] = mnemonic
                        break
                    rel = self.buf.ri8l()
                    code[pc] = f"{mnemonic} {(self.buf.tell() - start) + rel}"

                case "br32":
                    if not self.buf.hasunit(4):
                        code[pc] = mnemonic
                        break
                    rel = self.buf.ri32l()
                    code[pc] = f"{mnemonic} {(self.buf.tell() - start) + rel}"

                case "tok":
                    if not self.buf.hasunit(4):
                        code[pc] = mnemonic
                        break
                    tok = self.buf.ru32l()
                    code[pc] = f"{mnemonic} {self.resolve_cli_token(tok, tables, us_heap)}"

                case "switch":
                    if not self.buf.hasunit(4):
                        code[pc] = mnemonic
                        break
                    count = self.buf.ru32l()
                    if not self.buf.hasunit(count * 4):
                        code[pc] = f"{mnemonic} ({count} targets, truncated)"
                        break
                    rels = [self.buf.ri32l() for _ in range(0, count)]
                    base_pc = self.buf.tell() - start
                    targets = ", ".join(str(base_pc + r) for r in rels)
                    code[pc] = f"{mnemonic} [{targets}]"

        self.buf.sapunit()

        return code

    def read_cil_method_body(self, rva, tables, us_heap):
        body = {}

        with self.buf:
            self.seek_vaddr(rva)

            try:
                header = self.buf.ru8()
                fmt = header & 0x03

                if fmt == 0x02:
                    code_size = header >> 2
                    body["format"] = "tiny"
                    body["max-stack"] = 8
                    body["init-locals"] = False
                    body["code-size"] = code_size
                    body["code"] = self.disassemble_cil(code_size, tables, us_heap)

                elif fmt == 0x03:
                    header2 = self.buf.ru8()
                    flags_and_size = header | (header2 << 8)
                    flags = flags_and_size & 0x0fff
                    header_size = ((flags_and_size >> 12) & 0x0f) * 4

                    body["format"] = "fat"
                    body["flags"] = utils.unpack_flags(
                        flags,
                        (
                            (3, "MORE_SECTS"),
                            (4, "INIT_LOCALS"),
                        ),
                    )
                    body["max-stack"] = self.buf.ru16l()
                    code_size = self.buf.ru32l()
                    body["code-size"] = code_size
                    body["local-var-sig-tok"] = self.hex(self.buf.ru32l())
                    body["init-locals"] = bool(flags & 0x0010)

                    if header_size > 12:
                        self.buf.skip(header_size - 12)

                    body["code"] = self.disassemble_cil(code_size, tables, us_heap)

                    if flags & 0x0008:
                        body["exception-clauses"] = []
                        more = True

                        while more:
                            align = (4 - (self.buf.tell() % 4)) % 4
                            if align:
                                self.buf.skip(align)

                            kind = self.buf.ru8()
                            more = bool(kind & 0x80)
                            is_eh = (kind & 0x3f) == 0x01
                            is_fat = bool(kind & 0x40)

                            if is_fat:
                                data_size = self.buf.ru24l()

                                if is_eh:
                                    count = max((data_size - 4) // 24, 0)
                                    for _ in range(0, count):
                                        cflags = self.buf.ru32l()
                                        try_off = self.buf.ru32l()
                                        try_len = self.buf.ru32l()
                                        hdl_off = self.buf.ru32l()
                                        hdl_len = self.buf.ru32l()
                                        extra = self.buf.ru32l()

                                        body["exception-clauses"].append({
                                            "flags": cflags,
                                            "try-offset": try_off,
                                            "try-length": try_len,
                                            "handler-offset": hdl_off,
                                            "handler-length": hdl_len,
                                            "class-token-or-filter-offset": (
                                                self.resolve_cli_token(extra, tables, us_heap)
                                                if cflags == 0
                                                else self.hex(extra)
                                            ),
                                        })
                                else:
                                    self.buf.skip(max(data_size - 4, 0))
                            else:
                                data_size = self.buf.ru8()
                                self.buf.skip(2)

                                if is_eh:
                                    count = max((data_size - 4) // 12, 0)
                                    for _ in range(0, count):
                                        cflags = self.buf.ru16l()
                                        try_off = self.buf.ru16l()
                                        try_len = self.buf.ru8()
                                        hdl_off = self.buf.ru16l()
                                        hdl_len = self.buf.ru8()
                                        extra = self.buf.ru32l()

                                        body["exception-clauses"].append({
                                            "flags": cflags,
                                            "try-offset": try_off,
                                            "try-length": try_len,
                                            "handler-offset": hdl_off,
                                            "handler-length": hdl_len,
                                            "class-token-or-filter-offset": (
                                                self.resolve_cli_token(extra, tables, us_heap)
                                                if cflags == 0
                                                else self.hex(extra)
                                            ),
                                        })
                                else:
                                    self.buf.skip(max(data_size - 4, 0))

                else:
                    body["format"] = f"unknown ({fmt})"
                    body["unknown"] = True

            finally:
                self.buf.popunit()

        return body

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
                        rva["parsed"]["flags"] = utils.unpack_flags(
                            self.buf.ru32l(),
                            (
                                (0, "ILONLY"),
                                (1, "32BITREQUIRED"),
                                (2, "IL_LIBRARY"),
                                (3, "STRONGNAMESIGNED"),
                                (4, "NATIVE_ENTRYPOINT"),
                                (5, "TRACKDEBUGDATA"),
                                (16, "32BITPREFERRED"),
                            ),
                        )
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

                        heaps = {}
                        for stream in table["streams"]:
                            if stream["name"] in ("#Strings", "#US", "#GUID", "#Blob"):
                                self.buf.seek(table_base + stream["offset"])
                                self.buf.pasunit(stream["size"])
                                heaps[stream["name"]] = self.buf.read(stream["size"])
                                self.buf.sapunit()

                        cli_tables = {}
                        for stream in table["streams"]:
                            self.buf.seek(table_base + stream["offset"])
                            self.buf.pasunit(stream["size"])

                            match stream["name"]:
                                case "#~" | "#-":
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

                                    cli_tables = self.parse_cli_tables(stream, heaps)
                                    stream["tables"] = {
                                        self.CLI_TABLE_NAMES.get(tid, f"0x{tid:02x}"): rows for tid, rows in cli_tables.items()
                                    }

                                    us_heap = heaps.get("#US", b"")
                                    for method in cli_tables.get(0x06, []):
                                        if method["rva"] != 0:
                                            try:
                                                method["body"] = self.read_cil_method_body(method["rva"], cli_tables, us_heap)
                                            except ValueError as e:
                                                method["body"] = {"error": str(e)}

                                case "#Strings":
                                    strings_data = heaps.get("#Strings", b"")
                                    pos = 1
                                    stream["strings"] = []

                                    while pos < len(strings_data):
                                        end = strings_data.find(b"\x00", pos)
                                        if end == -1:
                                            end = len(strings_data)

                                        if end > pos:
                                            stream["strings"].append(strings_data[pos:end].decode("utf-8", errors="replace"))

                                        pos = end + 1

                                case "#US":
                                    us_data = heaps.get("#US", b"")
                                    pos = 1
                                    stream["strings"] = []

                                    while pos < len(us_data):
                                        length, start = self.read_cli_compressed_uint(us_data, pos)
                                        if length == 0:
                                            pos = start
                                            continue

                                        end = min(start + length, len(us_data))
                                        raw = us_data[start : end - 1 if (end - start) % 2 == 1 else end]
                                        stream["strings"].append(raw.decode("utf-16-le", errors="replace"))
                                        pos = end

                                case "#GUID":
                                    guid_data = heaps.get("#GUID", b"")
                                    stream["guids"] = [
                                        self.read_cli_guid(guid_data, i) for i in range(1, (len(guid_data) // 16) + 1)
                                    ]

                                case "#Blob":
                                    blob_data = heaps.get("#Blob", b"")
                                    stream["size"] = len(blob_data)

                                case _:
                                    with self.buf.subunit():
                                        stream["payload"] = chew(self.buf)

                                    stream["unknown"] = True

                            self.buf.sapunit()

                        if cli_tables and rva["parsed"]["entry"]["raw"] != 0:
                            rva["parsed"]["entry"]["resolved"] = self.resolve_cli_token(
                                rva["parsed"]["entry"]["raw"], cli_tables, heaps.get("#US", b"")
                            )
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
        names = val["names"]
        if "Aligned" in names and self.buf.hasunit():
            val["alignment"] = self.read()
        if "MakePointerAvailable" in names and self.buf.hasunit():
            val["make-pointer-available-scope-id"] = self.read()
        if "MakePointerVisible" in names and self.buf.hasunit():
            val["make-pointer-visible-scope-id"] = self.read()
        if self.buf.hasunit():
            val["extra"] = self.read_rest()

        return val

    def read_image_operands(self):
        val = utils.unpack_flags(
            self.read(),
            (
                (0, "Bias"),
                (1, "Lod"),
                (2, "Grad"),
                (3, "ConstOffset"),
                (4, "Offset"),
                (5, "ConstOffsets"),
                (6, "Sample"),
                (7, "MinLod"),
                (8, "MakeTexelAvailable"),
                (9, "MakeTexelVisible"),
                (10, "NonPrivateTexel"),
                (11, "VolatileTexel"),
                (12, "SignExtend"),
                (13, "ZeroExtend"),
            ),
        )
        names = val["names"]
        if "Bias" in names and self.buf.hasunit():
            val["bias-id"] = self.read()
        if "Lod" in names and self.buf.hasunit():
            val["lod-id"] = self.read()
        if "Grad" in names and self.buf.hasunit():
            val["dx-id"] = self.read()
            if self.buf.hasunit():
                val["dy-id"] = self.read()
        if "ConstOffset" in names and self.buf.hasunit():
            val["const-offset-id"] = self.read()
        if "Offset" in names and self.buf.hasunit():
            val["offset-id"] = self.read()
        if "ConstOffsets" in names and self.buf.hasunit():
            val["const-offsets-id"] = self.read()
        if "Sample" in names and self.buf.hasunit():
            val["sample-id"] = self.read()
        if "MinLod" in names and self.buf.hasunit():
            val["min-lod-id"] = self.read()
        if "MakeTexelAvailable" in names and self.buf.hasunit():
            val["make-texel-available-scope-id"] = self.read()
        if "MakeTexelVisible" in names and self.buf.hasunit():
            val["make-texel-visible-scope-id"] = self.read()
        if self.buf.hasunit():
            val["extra"] = self.read_rest()

        return val

    def read_storage_class(self):
        return utils.unraw(self.read(), 4, constants.SPIRV_STORAGE_CLASSES, True)

    def read_decoration(self, args: dict):
        args["decoration"] = utils.unraw(self.read(), 4, constants.SPIRV_DECORATIONS, True)
        match args["decoration"]:
            case "BuiltIn" if self.buf.hasunit():
                args["built-in"] = utils.unraw(self.read(), 4, constants.SPIRV_BUILTINS, True)
            case (
                "SpecId"
                | "ArrayStride"
                | "MatrixStride"
                | "Stream"
                | "Location"
                | "Component"
                | "Index"
                | "Binding"
                | "DescriptorSet"
                | "Offset"
                | "XfbBuffer"
                | "XfbStride"
                | "InputAttachmentIndex"
                | "Alignment"
                | "MaxByteOffset"
                | "AlignmentId"
                | "MaxByteOffsetId"
            ) if self.buf.hasunit():
                args["value"] = self.read()
            case "FPFastMathMode" if self.buf.hasunit():
                args["flags"] = utils.unpack_flags(
                    self.read(),
                    (
                        (0, "NotNaN"),
                        (1, "NotInf"),
                        (2, "NSZ"),
                        (3, "AllowRecip"),
                        (4, "Fast"),
                    ),
                )
            case "FPRoundingMode" if self.buf.hasunit():
                args["mode"] = utils.unraw(self.read(), 4, {0: "RTE", 1: "RTZ", 2: "RTP", 3: "RTN"}, True)
            case "FuncParamAttr" if self.buf.hasunit():
                args["attr"] = utils.unraw(
                    self.read(),
                    4,
                    {
                        0: "Zext",
                        1: "Sext",
                        2: "ByVal",
                        3: "Sret",
                        4: "NoAlias",
                        5: "NoCapture",
                        6: "NoWrite",
                        7: "NoReadWrite",
                    },
                    True,
                )
            case "LinkageAttributes" if self.buf.hasunit():
                args["name"] = self.read_string()
                if self.buf.hasunit():
                    args["linkage-type"] = utils.unraw(self.read(), 4, {0: "Export", 1: "Import"}, True)
            case "HlslSemanticGOOGLE" if self.buf.hasunit():
                args["semantic"] = self.read_string()
            case _:
                if self.buf.hasunit():
                    args["operands"] = self.read_rest()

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

            args: dict = {}
            inst["arguments"] = args
            match inst["opcode"]:
                case "Nop" | "NoLine" | "Unreachable" | "Kill" | "Return" | "FunctionEnd" | "EmitVertex" | "EndPrimitive":
                    pass
                case "Capability":
                    args["capability"] = utils.unraw(self.read(), 4, constants.SPIRV_CAPABILITIES, True)
                case "ExtInstImport":
                    args["result-id"] = self.read()
                    args["name"] = self.read_string()
                case "ExtInst":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["set-id"] = self.read()
                    args["instruction"] = self.read()
                    args["operand-ids"] = self.read_rest()
                case "MemoryModel":
                    args["addressing-model"] = utils.unraw(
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

                    args["memory-model"] = utils.unraw(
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
                    args["execution-model"] = utils.unraw(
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
                    args["entry-point-id"] = self.read()
                    args["name"] = self.read_string()
                    args["interface-ids"] = self.read_rest()
                case "ExecutionMode" | "ExecutionModeId":
                    args["entry-point-id"] = self.read()
                    args["execution-mode"] = utils.unraw(self.read(), 4, constants.SPIRV_EXECUTION_MODES, True)
                    args["operands"] = self.read_rest()
                case "Source":
                    args["source-language"] = utils.unraw(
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
                    args["version"] = self.read()
                    if self.buf.hasunit():
                        args["file-id"] = self.read()
                    if self.buf.hasunit():
                        args["source"] = self.read_string()
                case "SourceContinued" | "ModuleProcessed":
                    args["string"] = self.read_string()
                case "SourceExtension" | "Extension":
                    args["name"] = self.read_string()
                case "Name":
                    args["target-id"] = self.read()
                    args["name"] = self.read_string()
                case "MemberName":
                    args["type-id"] = self.read()
                    args["member"] = self.read()
                    args["name"] = self.read_string()
                case "String":
                    args["result-id"] = self.read()
                    args["string"] = self.read_string()
                case "Line":
                    args["file-id"] = self.read()
                    args["line"] = self.read()
                    args["column"] = self.read()
                case "Decorate" | "DecorateId":
                    args["target-id"] = self.read()
                    self.read_decoration(args)
                case "MemberDecorate":
                    args["struct-type-id"] = self.read()
                    args["member"] = self.read()
                    self.read_decoration(args)
                case "DecorationGroup":
                    args["result-id"] = self.read()
                case "GroupDecorate":
                    args["decoration-group-id"] = self.read()
                    args["target-ids"] = self.read_rest()
                case "GroupMemberDecorate":
                    args["decoration-group-id"] = self.read()
                    targets = []
                    while self.buf.hasunit():
                        struct_id = self.read()
                        member = self.read() if self.buf.hasunit() else None
                        targets.append({"target-id": struct_id, "member": member})
                    args["targets"] = targets
                case "DecorateStringGOOGLE":
                    args["target-id"] = self.read()
                    self.read_decoration(args)
                case "MemberDecorateStringGOOGLE":
                    args["struct-type-id"] = self.read()
                    args["member"] = self.read()
                    self.read_decoration(args)
                case (
                    "TypeVoid"
                    | "TypeBool"
                    | "TypeSampler"
                    | "TypeEvent"
                    | "TypeDeviceEvent"
                    | "TypeReserveId"
                    | "TypeQueue"
                    | "TypeNamedBarrier"
                ):
                    args["result-id"] = self.read()
                case "TypeInt":
                    args["result-id"] = self.read()
                    args["width"] = self.read()
                    args["signedness"] = self.read()
                case "TypeFloat":
                    args["result-id"] = self.read()
                    args["width"] = self.read()
                case "TypeVector":
                    args["result-id"] = self.read()
                    args["component-type-id"] = self.read()
                    args["component-count"] = self.read()
                case "TypeMatrix":
                    args["result-id"] = self.read()
                    args["column-type-id"] = self.read()
                    args["column-count"] = self.read()
                case "TypeImage":
                    args["result-id"] = self.read()
                    args["sampled-type-id"] = self.read()
                    args["dim"] = utils.unraw(self.read(), 4, constants.SPIRV_DIMS, True)
                    args["depth"] = self.read()
                    args["arrayed"] = self.read()
                    args["ms"] = self.read()
                    args["sampled"] = self.read()
                    args["image-format"] = utils.unraw(self.read(), 4, constants.SPIRV_IMAGE_FORMATS, True)
                    if self.buf.hasunit():
                        args["access-qualifier"] = utils.unraw(
                            self.read(),
                            4,
                            {0: "ReadOnly", 1: "WriteOnly", 2: "ReadWrite"},
                            True,
                        )
                case "TypeSampledImage":
                    args["result-id"] = self.read()
                    args["image-type-id"] = self.read()
                case "TypeArray":
                    args["result-id"] = self.read()
                    args["element-type-id"] = self.read()
                    args["length-id"] = self.read()
                case "TypeRuntimeArray":
                    args["result-id"] = self.read()
                    args["element-type-id"] = self.read()
                case "TypeStruct":
                    args["result-id"] = self.read()
                    args["member-type-ids"] = self.read_rest()
                case "TypeOpaque":
                    args["result-id"] = self.read()
                    args["name"] = self.read_string()
                case "TypePointer":
                    args["result-id"] = self.read()
                    args["storage-class"] = self.read_storage_class()
                    args["type-id"] = self.read()
                case "TypeForwardPointer":
                    args["pointer-type-id"] = self.read()
                    args["storage-class"] = self.read_storage_class()
                case "TypeFunction":
                    args["result-id"] = self.read()
                    args["return-type-id"] = self.read()
                    args["parameter-type-ids"] = self.read_rest()
                case "TypePipe":
                    args["result-id"] = self.read()
                    args["qualifier"] = utils.unraw(
                        self.read(),
                        4,
                        {0: "ReadOnly", 1: "WriteOnly", 2: "ReadWrite"},
                        True,
                    )
                case "Undef" | "ConstantTrue" | "ConstantFalse" | "ConstantNull" | "SpecConstantTrue" | "SpecConstantFalse":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                case "Constant" | "SpecConstant":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["value"] = self.read_rest()
                case "ConstantComposite" | "SpecConstantComposite":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["constituent-ids"] = self.read_rest()
                case "ConstantSampler":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["addressing-mode"] = utils.unraw(
                        self.read(),
                        4,
                        {0: "None", 1: "ClampToEdge", 2: "Clamp", 3: "Repeat", 4: "RepeatMirrored"},
                        True,
                    )
                    args["param"] = self.read()
                    args["filter-mode"] = utils.unraw(self.read(), 4, {0: "Nearest", 1: "Linear"}, True)
                case "SpecConstantOp":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["opcode"] = utils.unraw(self.read(), 4, constants.SPIRV_OPCODES, True)
                    args["operands"] = self.read_rest()
                case "Variable":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["storage-class"] = self.read_storage_class()
                    if self.buf.hasunit():
                        args["initializer-id"] = self.read()
                case "Function":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["function-control"] = utils.unpack_flags(
                        self.read(),
                        (
                            (0, "Inline"),
                            (1, "DontInline"),
                            (2, "Pure"),
                            (3, "Const"),
                            (16, "OptNoneExt"),
                        ),
                    )
                    args["function-type-id"] = self.read()
                case "FunctionParameter":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                case "FunctionCall":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["function-id"] = self.read()
                    args["argument-ids"] = self.read_rest()
                case "Load":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["pointer-id"] = self.read()
                    if self.buf.hasunit():
                        args["memory-operands"] = self.read_memory_operands()
                case "Store":
                    args["pointer-id"] = self.read()
                    args["object-id"] = self.read()
                    if self.buf.hasunit():
                        args["memory-operands"] = self.read_memory_operands()
                case "CopyMemory":
                    args["target-id"] = self.read()
                    args["source-id"] = self.read()
                    if self.buf.hasunit():
                        args["memory-operands"] = self.read_memory_operands()
                case "CopyMemorySized":
                    args["target-id"] = self.read()
                    args["source-id"] = self.read()
                    args["size-id"] = self.read()
                    if self.buf.hasunit():
                        args["memory-operands"] = self.read_memory_operands()
                case "AccessChain" | "InBoundsAccessChain":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["base-id"] = self.read()
                    args["index-ids"] = self.read_rest()
                case "PtrAccessChain" | "InBoundsPtrAccessChain":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["base-id"] = self.read()
                    args["element-id"] = self.read()
                    args["index-ids"] = self.read_rest()
                case "ArrayLength":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["structure-id"] = self.read()
                    args["array-member"] = self.read()
                case "ImageTexelPointer":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["image-id"] = self.read()
                    args["coordinate-id"] = self.read()
                    args["sample-id"] = self.read()
                case "LifetimeStart" | "LifetimeStop":
                    args["pointer-id"] = self.read()
                    args["size"] = self.read()
                case "VectorExtractDynamic":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["vector-id"] = self.read()
                    args["index-id"] = self.read()
                case "VectorInsertDynamic":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["vector-id"] = self.read()
                    args["component-id"] = self.read()
                    args["index-id"] = self.read()
                case "VectorShuffle":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["vector1-id"] = self.read()
                    args["vector2-id"] = self.read()
                    args["components"] = self.read_rest()
                case "CompositeConstruct":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["constituent-ids"] = self.read_rest()
                case "CompositeExtract":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["composite-id"] = self.read()
                    args["indices"] = self.read_rest()
                case "CompositeInsert":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["object-id"] = self.read()
                    args["composite-id"] = self.read()
                    args["indices"] = self.read_rest()
                case "SampledImage":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["image-id"] = self.read()
                    args["sampler-id"] = self.read()
                case (
                    "ImageSampleImplicitLod"
                    | "ImageSampleExplicitLod"
                    | "ImageSampleProjImplicitLod"
                    | "ImageSampleProjExplicitLod"
                    | "ImageFetch"
                ):
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["sampled-image-id" if inst["opcode"] != "ImageFetch" else "image-id"] = self.read()
                    args["coordinate-id"] = self.read()
                    if self.buf.hasunit():
                        args["image-operands"] = self.read_image_operands()
                case (
                    "ImageSampleDrefImplicitLod"
                    | "ImageSampleDrefExplicitLod"
                    | "ImageSampleProjDrefImplicitLod"
                    | "ImageSampleProjDrefExplicitLod"
                ):
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["sampled-image-id"] = self.read()
                    args["coordinate-id"] = self.read()
                    args["dref-id"] = self.read()
                    if self.buf.hasunit():
                        args["image-operands"] = self.read_image_operands()
                case "ImageGather":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["sampled-image-id"] = self.read()
                    args["coordinate-id"] = self.read()
                    args["component-id"] = self.read()
                    if self.buf.hasunit():
                        args["image-operands"] = self.read_image_operands()
                case "ImageDrefGather":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["sampled-image-id"] = self.read()
                    args["coordinate-id"] = self.read()
                    args["dref-id"] = self.read()
                    if self.buf.hasunit():
                        args["image-operands"] = self.read_image_operands()
                case "ImageRead":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["image-id"] = self.read()
                    args["coordinate-id"] = self.read()
                    if self.buf.hasunit():
                        args["image-operands"] = self.read_image_operands()
                case "ImageWrite":
                    args["image-id"] = self.read()
                    args["coordinate-id"] = self.read()
                    args["texel-id"] = self.read()
                    if self.buf.hasunit():
                        args["image-operands"] = self.read_image_operands()
                case (
                    "Image"
                    | "ImageQueryFormat"
                    | "ImageQueryOrder"
                    | "ImageQuerySize"
                    | "ImageQueryLevels"
                    | "ImageQuerySamples"
                    | "CopyObject"
                    | "Transpose"
                    | "ConvertFToU"
                    | "ConvertFToS"
                    | "ConvertSToF"
                    | "ConvertUToF"
                    | "UConvert"
                    | "SConvert"
                    | "FConvert"
                    | "QuantizeToF16"
                    | "ConvertPtrToU"
                    | "SatConvertSToU"
                    | "SatConvertUToS"
                    | "ConvertUToPtr"
                    | "PtrCastToGeneric"
                    | "GenericCastToPtr"
                    | "Bitcast"
                    | "SNegate"
                    | "FNegate"
                    | "Not"
                    | "LogicalNot"
                    | "Any"
                    | "All"
                    | "IsNan"
                    | "IsInf"
                    | "IsFinite"
                    | "IsNormal"
                    | "SignBitSet"
                    | "BitReverse"
                    | "BitCount"
                    | "DPdx"
                    | "DPdy"
                    | "Fwidth"
                    | "DPdxFine"
                    | "DPdyFine"
                    | "FwidthFine"
                    | "DPdxCoarse"
                    | "DPdyCoarse"
                    | "FwidthCoarse"
                ):
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["operand-id"] = self.read()
                case "ImageQuerySizeLod" | "ImageQueryLod":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["image-id"] = self.read()
                    args["operand-id"] = self.read()
                case "GenericCastToPtrExplicit":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["pointer-id"] = self.read()
                    args["storage-class"] = self.read_storage_class()
                case (
                    "IAdd"
                    | "FAdd"
                    | "ISub"
                    | "FSub"
                    | "IMul"
                    | "FMul"
                    | "UDiv"
                    | "SDiv"
                    | "FDiv"
                    | "UMod"
                    | "SRem"
                    | "SMod"
                    | "FRem"
                    | "FMod"
                    | "VectorTimesScalar"
                    | "MatrixTimesScalar"
                    | "VectorTimesMatrix"
                    | "MatrixTimesVector"
                    | "MatrixTimesMatrix"
                    | "OuterProduct"
                    | "Dot"
                    | "IAddCarry"
                    | "ISubBorrow"
                    | "UMulExtended"
                    | "SMulExtended"
                    | "LessOrGreater"
                    | "Ordered"
                    | "Unordered"
                    | "LogicalEqual"
                    | "LogicalNotEqual"
                    | "LogicalOr"
                    | "LogicalAnd"
                    | "IEqual"
                    | "INotEqual"
                    | "UGreaterThan"
                    | "SGreaterThan"
                    | "UGreaterThanEqual"
                    | "SGreaterThanEqual"
                    | "ULessThan"
                    | "SLessThan"
                    | "ULessThanEqual"
                    | "SLessThanEqual"
                    | "FOrdEqual"
                    | "FUnordEqual"
                    | "FOrdNotEqual"
                    | "FUnordNotEqual"
                    | "FOrdLessThan"
                    | "FUnordLessThan"
                    | "FOrdGreaterThan"
                    | "FUnordGreaterThan"
                    | "FOrdLessThanEqual"
                    | "FUnordLessThanEqual"
                    | "FOrdGreaterThanEqual"
                    | "FUnordGreaterThanEqual"
                    | "ShiftRightLogical"
                    | "ShiftRightArithmetic"
                    | "ShiftLeftLogical"
                    | "BitwiseOr"
                    | "BitwiseXor"
                    | "BitwiseAnd"
                ):
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["operand1-id"] = self.read()
                    args["operand2-id"] = self.read()
                case "Select" | "BitFieldSExtract" | "BitFieldUExtract":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["operand1-id"] = self.read()
                    args["operand2-id"] = self.read()
                    args["operand3-id"] = self.read()
                case "BitFieldInsert":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["base-id"] = self.read()
                    args["insert-id"] = self.read()
                    args["offset-id"] = self.read()
                    args["count-id"] = self.read()
                case "ControlBarrier":
                    args["execution-scope-id"] = self.read()
                    args["memory-scope-id"] = self.read()
                    args["semantics-id"] = self.read()
                case "MemoryBarrier":
                    args["memory-scope-id"] = self.read()
                    args["semantics-id"] = self.read()
                case "AtomicLoad" | "AtomicIIncrement" | "AtomicIDecrement":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["pointer-id"] = self.read()
                    args["scope-id"] = self.read()
                    args["semantics-id"] = self.read()
                case "AtomicStore":
                    args["pointer-id"] = self.read()
                    args["scope-id"] = self.read()
                    args["semantics-id"] = self.read()
                    args["value-id"] = self.read()
                case (
                    "AtomicExchange"
                    | "AtomicIAdd"
                    | "AtomicISub"
                    | "AtomicSMin"
                    | "AtomicUMin"
                    | "AtomicSMax"
                    | "AtomicUMax"
                    | "AtomicAnd"
                    | "AtomicOr"
                    | "AtomicXor"
                ):
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["pointer-id"] = self.read()
                    args["scope-id"] = self.read()
                    args["semantics-id"] = self.read()
                    args["value-id"] = self.read()
                case "AtomicCompareExchange" | "AtomicCompareExchangeWeak":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    args["pointer-id"] = self.read()
                    args["scope-id"] = self.read()
                    args["equal-semantics-id"] = self.read()
                    args["unequal-semantics-id"] = self.read()
                    args["value-id"] = self.read()
                    args["comparator-id"] = self.read()
                case "Phi":
                    args["result-type-id"] = self.read()
                    args["result-id"] = self.read()
                    pairs = []
                    while self.buf.hasunit():
                        var_id = self.read()
                        parent_id = self.read() if self.buf.hasunit() else None
                        pairs.append({"variable-id": var_id, "parent-id": parent_id})
                    args["incoming"] = pairs
                case "LoopMerge":
                    args["merge-block-id"] = self.read()
                    args["continue-target-id"] = self.read()
                    args["loop-control"] = utils.unpack_flags(
                        self.read(),
                        (
                            (0, "Unroll"),
                            (1, "DontUnroll"),
                            (2, "DependencyInfinite"),
                            (3, "DependencyLength"),
                        ),
                    )
                    if self.buf.hasunit():
                        args["operands"] = self.read_rest()
                case "SelectionMerge":
                    args["merge-block-id"] = self.read()
                    args["selection-control"] = utils.unpack_flags(
                        self.read(),
                        ((0, "Flatten"), (1, "DontFlatten")),
                    )
                case "Label":
                    args["result-id"] = self.read()
                case "Branch":
                    args["target-label-id"] = self.read()
                case "BranchConditional":
                    args["condition-id"] = self.read()
                    args["true-label-id"] = self.read()
                    args["false-label-id"] = self.read()
                    if self.buf.hasunit():
                        args["branch-weights"] = self.read_rest()
                case "Switch":
                    args["selector-id"] = self.read()
                    args["default-id"] = self.read()
                    targets = []
                    while self.buf.hasunit():
                        lit = self.read()
                        label_id = self.read() if self.buf.hasunit() else None
                        targets.append({"literal": lit, "label-id": label_id})
                    args["targets"] = targets
                case "ReturnValue":
                    args["value-id"] = self.read()
                case "EmitStreamVertex" | "EndStreamPrimitive":
                    args["stream-id"] = self.read()
                case _:
                    args["raw"] = self.read_rest()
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
