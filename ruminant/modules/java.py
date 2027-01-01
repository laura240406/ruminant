from .. import module, utils, ruminant_types
from ..buf import Buf
from . import chew


debug = module.debug


@module.register
class JavaClassModule(module.RuminantModule):
    desc = "Java class files including a disassembler."

    NAMES = [
        "nop",
        "aconst_null",
        "iconst_m1",
        "iconst_0",
        "iconst_1",
        "iconst_2",
        "iconst_3",
        "iconst_4",
        "iconst_5",
        "lconst_0",
        "lconst_1",
        "fconst_0",
        "fconst_1",
        "fconst_2",
        "dconst_0",
        "dconst_1",
        "bipush",
        "sipush",
        "ldc",
        "ldc_w",
        "ldc2_w",
        "iload",
        "lload",
        "fload",
        "dload",
        "aload",
        "iload_0",
        "iload_1",
        "iload_2",
        "iload_3",
        "lload_0",
        "lload_1",
        "lload_2",
        "lload_3",
        "fload_0",
        "fload_1",
        "fload_2",
        "fload_3",
        "dload_0",
        "dload_1",
        "dload_2",
        "dload_3",
        "aload_0",
        "aload_1",
        "aload_2",
        "aload_3",
        "iaload",
        "laload",
        "faload",
        "daload",
        "aaload",
        "baload",
        "caload",
        "saload",
        "istore",
        "lstore",
        "fstore",
        "dstore",
        "astore",
        "istore_0",
        "istore_1",
        "istore_2",
        "istore_3",
        "lstore_0",
        "lstore_1",
        "lstore_2",
        "lstore_3",
        "fstore_0",
        "fstore_1",
        "fstore_2",
        "fstore_3",
        "dstore_0",
        "dstore_1",
        "dstore_2",
        "dstore_3",
        "astore_0",
        "astore_1",
        "astore_2",
        "astore_3",
        "iastore",
        "lastore",
        "fastore",
        "dastore",
        "aastore",
        "bastore",
        "castore",
        "sastore",
        "pop",
        "pop2",
        "dup",
        "dup_x1",
        "dup_x2",
        "dup2",
        "dup2_x1",
        "dup2_x2",
        "swap",
        "iadd",
        "ladd",
        "fadd",
        "dadd",
        "isub",
        "lsub",
        "fsub",
        "dsub",
        "imul",
        "lmul",
        "fmul",
        "dmul",
        "idiv",
        "ldiv",
        "fdiv",
        "ddiv",
        "irem",
        "lrem",
        "frem",
        "drem",
        "ineg",
        "lneg",
        "fneg",
        "dneg",
        "ishl",
        "lshl",
        "ishr",
        "lshr",
        "iushr",
        "lushr",
        "iand",
        "land",
        "ior",
        "lor",
        "ixor",
        "lxor",
        "iinc",
        "i2l",
        "i2f",
        "i2d",
        "l2i",
        "l2f",
        "l2d",
        "f2i",
        "f2l",
        "f2d",
        "d2i",
        "d2l",
        "d2f",
        "i2b",
        "i2c",
        "i2s",
        "lcmp",
        "fcmpl",
        "fcmpg",
        "dcmpl",
        "dcmpg",
        "ifeq",
        "ifne",
        "iflt",
        "ifge",
        "ifgt",
        "ifle",
        "if_icmpeq",
        "if_icmpne",
        "if_icmplt",
        "if_icmpge",
        "if_icmpgt",
        "if_icmple",
        "if_acmpeq",
        "if_acmpne",
        "goto",
        "jsr",
        "ret",
        "tableswitch",
        "lookupswitch",
        "ireturn",
        "lreturn",
        "freturn",
        "dreturn",
        "areturn",
        "return",
        "getstatic",
        "putstatic",
        "getfield",
        "putfield",
        "invokevirtual",
        "invokespecial",
        "invokestatic",
        "invokeinterface",
        "invokedynamic",
        "new",
        "newarray",
        "anewarray",
        "arraylength",
        "athrow",
        "checkcast",
        "instanceof",
        "monitorenter",
        "monitorexit",
        "wide",
        "multianewarray",
        "ifnull",
        "ifnonnull",
        "goto_w",
        "jsr_w",
        "breakpoint",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "reserved",
        "impdep1",
        "impdep2",
    ]

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"\xca\xfe\xba\xbe"

    def resolve(self, index):
        return self.meta["constants"].get(index - 1, None)

    def sign(self, i):
        if i >= 0:
            return "+" + str(i)
        else:
            return str(i)

    def read_element(self):
        tag = self.buf.read(1)
        match tag:
            case b"B" | b"C" | b"D" | b"F" | b"I" | b"J" | b"S" | b"Z" | b"s" | b"c":
                return self.resolve(self.buf.ru16())
            case b"[":
                return [self.read_element() for i in range(0, self.buf.ru16())]
            case b"e":
                typ = self.resolve(self.buf.ru16())
                return typ + self.resolve(self.buf.ru16())
            case b"@":
                return self.read_annotation()
            case _:
                raise ValueError(f"Unknown tag type '{tag.decode('latin-1')}'")

    def read_annotation(self, val=None):
        if val is None:
            val = {}

        val["type"] = self.resolve(self.buf.ru16())

        val["values"] = []
        for i in range(0, self.buf.ru16()):
            pair = {}
            pair["key"] = self.resolve(self.buf.ru16())
            pair["value"] = self.read_element()

            val["values"].append(pair)

        return val

    def read_type_annotation(self):
        # https://docs.oracle.com/javase/specs/jvms/se25/html/jvms-4.html#jvms-4.7.20

        val = {}
        val["data"] = {}

        tag = self.buf.read(1)
        match tag:
            case b"\x10":
                val["data"]["supertype-index"] = self.buf.ru16()
            case b"\x11" | b"\x12":
                val["data"]["type-parameter-index"] = self.buf.ru8()
                val["data"]["bound-index"] = self.buf.ru8()
            case b"\x13" | b"\x14" | b"\x15":
                pass
            case b"\x16":
                val["data"]["formal-parameter-index"] = self.buf.ru8()
            case b"\x40":
                val["data"]["table"] = [
                    {
                        "start-pc": self.buf.ru16(),
                        "length": self.buf.ru16(),
                        "index": self.buf.ru16(),
                    }
                    for i in range(0, self.buf.ru16())
                ]
            case b"\x43" | b"\x44" | b"\x45" | b"\x46":
                val["data"]["offset"] = self.buf.ru16()
            case b"\x47" | b"\x48" | b"\x49" | b"\x4a" | b"\x4b":
                val["data"]["offset"] = self.buf.ru16()
                val["data"]["type-argument-index"] = self.buf.ru8()
            case _:
                raise ValueError(f"Unkown tag type '{tag.decode('latin-1')}'")

        val["type-path"] = [[self.buf.ru8(), self.buf.ru8()] for i in range(0, self.buf.ru8())]
        self.read_annotation(val)

        return val

    def read_verification_type(self):
        tag = self.buf.ru8()
        match tag:
            case 0x00:
                return "Top"
            case 0x01:
                return "Integer"
            case 0x02:
                return "Float"
            case 0x05:
                return "Null"
            case 0x06:
                return "UninitializedThis"
            case 0x07:
                return ("Object", self.resolve(self.buf.ru16()))
            case 0x08:
                return ("Uninitialized", self.buf.ru16())
            case 0x04:
                return "Long"
            case 0x03:
                return "Double"
            case _:
                raise ValueError(f"Unknown stack verification type '{tag}'")

    def read_attributes(self, target):
        target["attribute-count"] = self.buf.ru16()
        target["attributes"] = {}

        for i in range(0, target["attribute-count"]):
            key = self.resolve(self.buf.ru16())

            self.buf.pushunit()
            self.buf.setunit(self.buf.ru32())

            match key:
                case "Code":
                    val = {}
                    val["max-stack"] = self.buf.ru16()
                    val["max-locals"] = self.buf.ru16()

                    self.buf.pushunit()
                    self.buf.setunit(self.buf.ru32())

                    val["code"] = {}
                    start = self.buf.tell()
                    wide = 0
                    while self.buf.hasunit():
                        wide = max(0, wide - 1)

                        pc = self.buf.tell() - start
                        op = self.buf.ru8()
                        name = self.NAMES[op]

                        match op:
                            case 0x15 | 0x16 | 0x17 | 0x18 | 0x19 | 0x36 | 0x37 | 0x38 | 0x39 | 0x3a:
                                name = [
                                    name,
                                    self.sign(self.buf.ri16() if wide else self.buf.ri8()),
                                ]
                            case 0x10 | 0xbc:
                                name = [name, self.sign(self.buf.ri8())]
                            case (
                                0x11
                                | 0x99
                                | 0x9a
                                | 0x9b
                                | 0x9c
                                | 0x9d
                                | 0x9e
                                | 0x9f
                                | 0xa0
                                | 0xa1
                                | 0xa2
                                | 0xa3
                                | 0xa4
                                | 0xa5
                                | 0xa6
                                | 0xa7
                                | 0xa8
                                | 0xc6
                                | 0xc7
                            ):
                                name = [name, self.sign(self.buf.ri16())]
                            case 0x13 | 0x14 | 0xb2 | 0xb3 | 0xb4 | 0xb5 | 0xb6 | 0xb7 | 0xb8 | 0xbb | 0xbd | 0xc0 | 0xc1:
                                name = [name, self.buf.ru16()]
                            case 0xc8 | 0xc9:
                                name = [name, self.sign(self.buf.ri32())]
                            case 0xba:
                                name = [name, self.buf.ru16(), self.buf.ru16()]
                            case 0xb9:
                                name = [
                                    name,
                                    self.buf.ru16(),
                                    self.buf.ru8(),
                                    self.buf.ru8(),
                                ]
                            case 0xc5:
                                name = [name, self.buf.ru16(), self.buf.ru8()]
                            case 0x84:
                                name = [
                                    name,
                                    self.buf.ru16() if wide else self.buf.ru8(),
                                    self.sign(self.buf.ri16() if wide else self.buf.ri8()),
                                ]
                            case 0x12:
                                name = [name, self.buf.ru8()]
                            case 0xaa:
                                while (self.buf.tell() - start) % 4 != 0:
                                    self.buf.skip(1)

                                name = [
                                    name,
                                    self.buf.ru32(),
                                    self.buf.ru32(),
                                    self.buf.ru32(),
                                ]

                                name.append([self.buf.ru32() for i in range(0, name[3] - name[2] + 1)])
                            case 0xab:
                                while (self.buf.tell() - start) % 4 != 0:
                                    self.buf.skip(1)

                                name = [name, self.buf.ru32(), self.buf.ru32()]

                                name.append([(self.buf.ru32(), self.buf.ru32()) for i in range(0, name[2])])
                            case 0xc4:
                                wide = 2

                        match op:
                            case (
                                0x12
                                | 0x13
                                | 0x14
                                | 0xb2
                                | 0xb3
                                | 0xb4
                                | 0xb5
                                | 0xb6
                                | 0xb7
                                | 0xb8
                                | 0xb9
                                | 0xba
                                | 0xbb
                                | 0xbd
                                | 0xc0
                                | 0xc1
                            ):
                                name[1] = self.resolve(name[1])

                        if isinstance(name, list):
                            name = name[0] + " " + ", ".join([str(x) for x in name[1:]])

                        if module.debug:
                            print("   ", name)
                        val["code"][pc] = name

                    self.buf.skipunit()
                    self.buf.popunit()

                    val["exception-table-entry-count"] = self.buf.ru16()
                    val["exception-table-entries"] = []
                    for i in range(0, val["exception-table-entry-count"]):
                        ex = {}
                        ex["start-pc"] = self.buf.ru16()
                        ex["end-pc"] = self.buf.ru16()
                        ex["handler-pc"] = self.buf.ru16()
                        ex["catch-type"] = self.resolve(self.buf.ru16())

                        val["exception-table-entries"].append(ex)

                    self.read_attributes(val)
                case "LineNumberTable":
                    val = {}
                    for i in range(0, self.buf.ru16()):
                        key2 = self.buf.ru16()
                        val[key2] = self.buf.ru16()
                case "SourceFile":
                    val = self.resolve(self.buf.ru16())
                case "LocalVariableTable":
                    val = []
                    for i in range(0, self.buf.ru16()):
                        val.append({
                            "start-pc": self.buf.ru16(),
                            "length": self.buf.ru16(),
                            "name": self.resolve(self.buf.ru16()),
                            "descriptor": self.resolve(self.buf.ru16()),
                            "index": self.buf.ru16(),
                        })
                case "LocalVariableTypeTable":
                    val = []
                    for i in range(0, self.buf.ru16()):
                        val.append({
                            "start-pc": self.buf.ru16(),
                            "length": self.buf.ru16(),
                            "name": self.resolve(self.buf.ru16()),
                            "signature": self.resolve(self.buf.ru16()),
                            "index": self.buf.ru16(),
                        })
                case "MethodParameters":
                    val = []
                    for i in range(0, self.buf.ru8()):
                        param = {}
                        param["name"] = self.resolve(self.buf.ru16())
                        param["access-flags"] = utils.unpack_flags(
                            self.buf.ru16(),
                            ((4, "final"), (12, "synthetic"), (15, "mandated")),
                        )

                        val.append(param)
                case "StackMapTable":
                    val = []
                    for i in range(0, self.buf.ru16()):
                        tag = self.buf.ru8()
                        if tag <= 63:
                            val.append({"type": "same", "offset-delta": tag - 64})
                        elif tag <= 127:
                            val.append({
                                "type": "same-locals-1-stack-item",
                                "offset-delta": tag - 64,
                                "stack": self.read_verification_type(),
                            })
                        elif tag == 247:
                            val.append({
                                "type": "same-locals-1-stack-item-extended",
                                "offset-delta": self.buf.ru16(),
                                "stack": self.read_verification_type(),
                            })
                        elif tag >= 248 and tag <= 250:
                            val.append({
                                "type": "CHOP",
                                "offset-delta": self.buf.ru16(),
                            })
                        elif tag == 251:
                            val.append({
                                "type": "same-frame-extended",
                                "offset-delta": self.buf.ru16(),
                            })
                        elif tag >= 252 and tag <= 254:
                            val.append({
                                "type": "same-frame-extended",
                                "offset-delta": self.buf.ru16(),
                                "locals": [self.read_verification_type() for i in range(0, tag - 251)],
                            })
                        elif tag == 255:
                            frame = {}
                            frame["type"] = "full"
                            frame["offset-delta"] = self.buf.ru16()
                            frame["locals"] = [self.read_verification_type() for i in range(0, self.buf.ru16())]
                            frame["stack"] = [self.read_verification_type() for i in range(0, self.buf.ru16())]

                            val.append(frame)
                        else:
                            raise ValueError(f"Unknown stack frame type '{tag}'")
                case "InnerClasses":
                    val = []
                    for i in range(0, self.buf.ru16()):
                        clazz = {}
                        clazz["inner-info"] = self.resolve(self.buf.ru16())
                        clazz["outer-info"] = self.resolve(self.buf.ru16())
                        clazz["inner-name"] = self.resolve(self.buf.ru16())
                        clazz["access-flags"] = utils.unpack_flags(
                            self.buf.ru16(),
                            (
                                (0, "public"),
                                (1, "private"),
                                (2, "protected"),
                                (3, "static"),
                                (4, "final"),
                                (9, "interface"),
                                (10, "abstract"),
                                (12, "synthetic"),
                                (13, "annotation"),
                                (14, "enum"),
                            ),
                        )
                        val.append(clazz)
                case "Record":
                    val = []
                    for i in range(0, self.buf.ru16()):
                        comp = {}
                        comp["name"] = self.resolve(self.buf.ru16())
                        comp["descriptor"] = self.resolve(self.buf.ru16())
                        self.read_attributes(comp)
                        val.append(comp)
                case "BootstrapMethods":
                    val = []
                    for i in range(0, self.buf.ru16()):
                        bmth = {}
                        bmth["method"] = self.resolve(self.buf.ru16())

                        bmth["arguments"] = []
                        for i in range(0, self.buf.ru16()):
                            bmth["arguments"].append(self.resolve(self.buf.ru16()))

                        val.append(bmth)
                case "EnclosingMethod":
                    val = {
                        "class": self.resolve(self.buf.ru16()),
                        "method": self.resolve(self.buf.ru16()),
                    }
                case "Module":
                    val = {}
                    val["module-name"] = self.resolve(self.buf.ru16())
                    val["module-flags"] = utils.unpack_flags(self.buf.ru16(), ())
                    val["module-version"] = self.buf.ru16()

                    val["requires"] = []
                    for i in range(0, self.buf.ru16()):
                        entry = {}
                        entry["value"] = self.resolve(self.buf.ru16())
                        entry["flags"] = utils.unpack_flags(self.buf.ru16(), ())
                        entry["version"] = self.buf.ru16()

                        val["requires"].append(entry)

                    val["exports"] = []
                    for i in range(0, self.buf.ru16()):
                        entry = {}
                        entry["value"] = self.resolve(self.buf.ru16())
                        entry["flags"] = utils.unpack_flags(self.buf.ru16(), ())
                        entry["to"] = [self.resolve(self.buf.ru16()) for j in range(0, self.buf.ru16())]

                        val["exports"].append(entry)

                    val["opens"] = []
                    for i in range(0, self.buf.ru16()):
                        entry = {}
                        entry["value"] = self.resolve(self.buf.ru16())
                        entry["flags"] = utils.unpack_flags(self.buf.ru16(), ())
                        entry["to"] = [self.resolve(self.buf.ru16()) for j in range(0, self.buf.ru16())]

                        val["opens"].append(entry)

                    val["uses"] = [self.resolve(self.buf.ru16()) for j in range(0, self.buf.ru16())]

                    val["provides"] = []
                    for i in range(0, self.buf.ru16()):
                        entry = {}
                        entry["value"] = self.resolve(self.buf.ru16())
                        entry["with"] = [self.resolve(self.buf.ru16()) for j in range(0, self.buf.ru16())]

                        val["provides"].append(entry)
                case "ModulePackages":
                    val = [self.resolve(self.buf.ru16()) for j in range(0, self.buf.ru16())]
                case "AnnotationDefault":
                    val = self.read_element()
                case "Deprecated" | "Synthetic":
                    val = True
                case "RuntimeVisibleAnnotations" | "RuntimeInvisibleAnnotations":
                    val = []
                    for i in range(0, self.buf.ru16()):
                        val.append(self.read_annotation())
                case "RuntimeVisibleTypeAnnotations" | "RuntimeInvisibleTypeAnnotations":
                    val = []
                    for i in range(0, self.buf.ru16()):
                        val.append(self.read_type_annotation())
                case "RuntimeVisibleParameterAnnotations" | "RuntimeInvisibleParameterAnnotations":
                    val = []
                    for i in range(0, self.buf.ru8()):
                        val2 = []
                        for i in range(0, self.buf.ru16()):
                            val2.append(self.read_annotation())

                        val.append(val2)
                case "NestHost" | "ConstantValue" | "ModuleTarget":
                    val = self.resolve(self.buf.ru16())
                case "NestMembers" | "Exceptions" | "PermittedSubclasses":
                    val = []
                    for i in range(0, self.buf.ru16()):
                        val.append(self.resolve(self.buf.ru16()))
                case "SourceFile" | "Signature":
                    val = self.resolve(self.buf.ru16())
                case _:
                    val = {"payload": self.buf.rh(self.buf.unit), "unknown": True}

            self.buf.skipunit()
            self.buf.popunit()

            target["attributes"][key] = val

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        self.meta = meta

        meta["type"] = "java-class"

        self.buf.skip(4)

        meta["version"] = {}
        meta["version"]["minor"] = self.buf.ru16()
        meta["version"]["major"] = utils.unraw(
            self.buf.ru16(),
            2,
            {
                45: "JDK 1.1",
                46: "JDK 1.2",
                47: "JDK 1.3",
                48: "JDK 1.4",
                49: "Java SE 5.0",
                50: "Java SE 6.0",
                51: "Java SE 7",
                52: "Java SE 8",
                53: "Java SE 9",
                54: "Java SE 10",
                55: "Java SE 11",
                56: "Java SE 12",
                57: "Java SE 13",
                58: "Java SE 14",
                59: "Java SE 15",
                60: "Java SE 16",
                61: "Java SE 17",
                62: "Java SE 18",
                63: "Java SE 19",
                64: "Java SE 20",
                65: "Java SE 21",
                66: "Java SE 22",
                67: "Java SE 23",
                68: "Java SE 24",
                69: "Java SE 25",
                70: "Java SE 26",
                71: "Java SE 27",
                72: "Java SE 28",
            },
        )

        meta["constant-count"] = self.buf.ru16() - 1

        skip = False
        meta["constants"] = {}
        for i in range(0, meta["constant-count"]):
            if skip:
                skip = False
                continue
            const = None

            tag = self.buf.ru8()
            match tag:
                case 1:
                    const = self.buf.rs(self.buf.ru16())
                case 3:
                    const = self.buf.ri32()
                case 4:
                    const = self.buf.rf32()
                case 5:
                    const = self.buf.ri64()
                    skip = True
                case 6:
                    const = self.buf.rf64()
                    skip = True
                case 7:
                    const = ["class-ref", self.buf.ru16()]
                case 8:
                    const = ["string-ref", self.buf.ru16()]
                case 9:
                    const = ["field-ref", self.buf.ru16(), self.buf.ru16()]
                case 10:
                    const = ["method-ref", self.buf.ru16(), self.buf.ru16()]
                case 11:
                    const = ["interface-method-ref", self.buf.ru16(), self.buf.ru16()]
                case 12:
                    const = ["name-and-type", self.buf.ru16(), self.buf.ru16()]
                case 15:
                    const = ["method-handle", -self.buf.ru8(), self.buf.ru16()]
                case 16:
                    const = ["method-type", self.buf.ru16()]
                case 17:
                    const = ["name-and-type", self.buf.ru16(), self.buf.ru16()]
                case 18:
                    const = ["invokedynamic", -self.buf.ru16(), self.buf.ru16()]
                case 19:
                    const = ["module", self.buf.ru16()]
                case 20:
                    const = ["package", self.buf.ru16()]
                case _:
                    raise ValueError(f"Unknown constant type {tag}")

            meta["constants"][i if not skip else i + 1] = const

        done = False
        while not done:
            done = True
            for k, v in meta["constants"].items():
                if isinstance(v, list):
                    done = False

                    full = True
                    for i in range(1, len(v)):
                        if isinstance(v[i], int):
                            if v[0] == "method-handle" and v[i] < 0:
                                v[i] = {
                                    1: "REF_getField",
                                    2: "REF_getStatic",
                                    3: "REF_putField",
                                    4: "REF_putStatic",
                                    5: "REF_invokeVirtual",
                                    6: "REF_invokeStatic",
                                    7: "REF_invokeSpecial",
                                    8: "REF_newInvokeSpecial",
                                    9: "REF_invokeInterface",
                                }.get(-v[i])
                            elif v[0] == "invokedynamic" and v[i] < 0:
                                v[i] = f"#{-v[i]}"
                            else:
                                if isinstance(self.resolve(v[i]), str):
                                    v[i] = self.resolve(v[i])
                                elif self.resolve(v[i]) is None:
                                    v[i] = "null"
                                else:
                                    full = False

                    if full:
                        match v[0]:
                            case "class-ref":
                                meta["constants"][k] = f"L{v[1]};"
                            case "method-ref" | "field-ref":
                                meta["constants"][k] = f"{v[1]}{v[2]}"
                            case "name-and-type":
                                meta["constants"][k] = f"{v[1]}:{v[2]}"
                            case "string-ref":
                                meta["constants"][k] = repr(v[1])
                            case "method-handle" | "invokedynamic":
                                meta["constants"][k] = f"{v[1]} {v[2]}"
                            case "interface-method-ref":
                                meta["constants"][k] = f"{v[1]}.{v[2]}"
                            case "method-type" | "module" | "package":
                                meta["constants"][k] = v[1]
                            case _:
                                raise ValueError(f"Cannot render type '{v[0]}' in {v}")

        meta["access-flags"] = utils.unpack_flags(
            self.buf.ru16(),
            (
                (0, "public"),
                (4, "final"),
                (5, "super"),
                (9, "interface"),
                (10, "abstract"),
            ),
        )
        meta["this-class"] = self.resolve(self.buf.ru16())
        meta["super-class"] = self.resolve(self.buf.ru16())

        meta["interface-count"] = self.buf.ru16()
        meta["interfaces"] = []
        for i in range(0, meta["interface-count"]):
            meta["interfaces"].append(self.resolve(self.buf.ru16()))

        meta["field-count"] = self.buf.ru16()
        meta["fields"] = []
        for i in range(0, meta["field-count"]):
            field = {}

            field["flags"] = utils.unpack_flags(
                self.buf.ru16(),
                (
                    (0, "public"),
                    (1, "private"),
                    (2, "protected"),
                    (3, "static"),
                    (4, "final"),
                    (6, "volatile"),
                    (7, "transient"),
                    (12, "synthetic"),
                    (14, "enum"),
                ),
            )
            field["name"] = self.resolve(self.buf.ru16())
            field["descriptor"] = self.resolve(self.buf.ru16())

            self.read_attributes(field)

            meta["fields"].append(field)

        meta["method-count"] = self.buf.ru16()
        meta["methods"] = []
        for i in range(0, meta["method-count"]):
            method = {}

            method["flags"] = utils.unpack_flags(
                self.buf.ru16(),
                (
                    (0, "public"),
                    (1, "private"),
                    (2, "protected"),
                    (3, "static"),
                    (4, "final"),
                    (5, "synchronized"),
                    (6, "bridge"),
                    (7, "varargs"),
                    (8, "native"),
                    (10, "abstract"),
                    (11, "strict"),
                    (12, "synthetic"),
                ),
            )
            method["name"] = self.resolve(self.buf.ru16())
            method["descriptor"] = self.resolve(self.buf.ru16())

            if module.debug:
                print(method["name"])
            self.read_attributes(method)

            meta["methods"].append(method)

        self.read_attributes(meta)

        return meta


@module.register
class JmodModule(module.RuminantModule):
    desc = "Java .jmod files."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"\x4a\x4d\x01\x00"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "jmod"

        self.buf.skip(4)
        with self.buf.sub(self.buf.available()):
            meta["content"] = chew(self.buf)

        return meta


@module.register
class JavaSerializationData(module.RuminantModule):
    desc = "Java serialization data as produced by java.io.ObjectOutputStream and similar classes."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(3) == b"\xac\xed\x00"

    def handle(self, obj):
        obj["data"]["handle"] = self.index
        self.handles[self.index] = obj
        self.index += 1

    def resolve(self, obj):
        if obj["type"] == "reference":
            return self.handles[obj["data"]["handle"]]

        return obj

    def read_type(self, typ):
        match typ:
            case "Z":
                val = bool(self.buf.ru8())
            case "F":
                val = self.buf.rf32()
            case "D":
                val = self.buf.rf64()
            case "B":
                val = self.buf.ri8()
            case "S":
                val = self.buf.ri16()
            case "C":
                val = chr(self.buf.ru16())
            case "I":
                val = self.buf.ri32()
            case "J":
                val = self.buf.ri64()
            case "L" | "[":
                val = self.read_element()
            case _:
                raise ValueError(f"Unknown classdata type {typ}")

        return val

    def read_classdesc_data(self, obj, classdata):
        fields = []
        head = obj
        while head["type"] != "null":
            head = self.resolve(head)
            fields.insert(0, head["data"]["fields"])
            head = head["data"]["super"]

        _fields = []
        for group in fields:
            _fields += group
        fields = _fields

        for field in fields:
            classdata[field["name"]] = self.read_type(field["type"])

    def debug_print(self, name):
        print("    " * self.level + name + " (" + str(self.buf.tell()) + ")")

    def read_element(self):
        if debug:
            self.level += 1

        tc = self.buf.ru8()
        obj = {}
        obj["type"] = None
        obj["data"] = {}

        match tc:
            case 0x70:
                obj["type"] = "null"
                if debug:
                    self.debug_print(obj["type"])
            case 0x71:
                obj["type"] = "reference"
                if debug:
                    self.debug_print(obj["type"])
                obj["data"]["handle"] = self.buf.ru32() - 0x7e0000
            case 0x72:
                obj["type"] = "classdesc"
                if debug:
                    self.debug_print(obj["type"])
                obj["data"]["name"] = self.buf.rs(self.buf.ru16())
                obj["data"]["serial-version-uid"] = self.buf.rh(8)
                self.handle(obj)
                obj["data"]["flags"] = utils.unpack_flags(
                    self.buf.ru8(),
                    (
                        (0, "WRITE_METHOD"),
                        (1, "SERIALIZABLE"),
                        (2, "EXTERNALIZABLE"),
                        (3, "BLOCK_DATA"),
                        (4, "ENUM"),
                    ),
                )
                obj["data"]["fields"] = []
                for i in range(0, self.buf.ru16()):
                    field = {}
                    field["type"] = self.buf.rs(1)
                    field["name"] = self.buf.rs(self.buf.ru16())
                    if field["type"] in "L[":
                        field["class-name"] = self.read_element()

                    obj["data"]["fields"].append(field)
                obj["data"]["annotation"] = []
                while True:
                    obj2 = self.read_element()
                    if obj2["type"] == "endblockdata":
                        break

                    obj["data"]["annotation"].append(obj2)
                obj["data"]["super"] = self.read_element()

            case 0x73:
                obj["type"] = "object"
                if debug:
                    self.debug_print(obj["type"])
                obj["data"]["classdesc"] = self.resolve(self.read_element())
                self.handle(obj)

                obj["data"]["classdata"] = {}
                if "SERIALIZABLE" in obj["data"]["classdesc"]["data"]["flags"]["names"]:
                    self.read_classdesc_data(obj["data"]["classdesc"], obj["data"]["classdata"])

                    if "WRITE_METHOD" in obj["data"]["classdesc"]["data"]["flags"]["names"]:
                        obj["data"]["object-annotation"] = []
                        while True:
                            obj2 = self.read_element()
                            if obj2["type"] == "endblockdata":
                                break

                            obj["data"]["object-annotation"].append(obj2)
                elif (
                    "EXTERNALIZABLE" in obj["data"]["classdesc"]["data"]["flags"]["names"]
                    and "BLOCK_DATA" not in obj["data"]["classdesc"]["data"]["flags"]["names"]
                ):
                    raise ValueError(f"Invalid state for flags: {obj['data']['flags']['names']}")
                elif (
                    "EXTERNALIZABLE" in obj["data"]["classdesc"]["data"]["flags"]["names"]
                    and "BLOCK_DATA" in obj["data"]["classdesc"]["data"]["flags"]["names"]
                ):
                    raise ValueError(f"Invalid state for flags: {obj['data']['flags']['names']}")
                else:
                    raise ValueError(f"Invalid state for flags: {obj['data']['classdesc']['data']['flags']['names']}")

            case 0x74:
                obj["type"] = "string"
                self.handle(obj)
                obj["data"]["payload"] = self.buf.rs(self.buf.ru16())
                if debug:
                    self.debug_print(obj["type"] + " " + obj["data"]["payload"])
            case 0x75:
                obj["type"] = "array"
                if debug:
                    self.debug_print(obj["type"])
                obj["data"]["classdesc"] = self.resolve(self.read_element())
                self.handle(obj)
                obj["data"]["values"] = []

                if (
                    len(obj["data"]["classdesc"]["data"]["name"]) == 2
                    and obj["data"]["classdesc"]["data"]["name"][1] in "BCDFIJSZ"
                ):
                    typ = obj["data"]["classdesc"]["data"]["name"][1]
                    for i in range(0, self.buf.ru32()):
                        obj["data"]["values"].append(self.read_type(typ))
                else:
                    for i in range(0, self.buf.ru32()):
                        obj["data"]["values"].append(self.read_element())
            case 0x77:
                obj["type"] = "blockdata"
                if debug:
                    self.debug_print(obj["type"])
                obj["data"]["payload"] = self.buf.rh(self.buf.ru8())
            case 0x78:
                obj["type"] = "endblockdata"
                if debug:
                    self.debug_print(obj["type"])
            case _:
                raise ValueError(f"Unknown type 0x{hex(tc)[2:].zfill(2)}")

        if debug:
            self.level -= 1

        return obj

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "java-serialization"

        if debug:
            self.level = 0

        self.buf.skip(2)
        meta["version"] = self.buf.ru16()

        self.index = 0
        self.handles: dict = {}
        meta["elements"] = []
        while True:
            bak = self.buf.backup()

            try:
                meta["elements"].append(self.read_element())
            except Exception as e:
                if debug:
                    for handle in self.handles.values():
                        if handle["type"] == "classdesc":
                            print(handle["data"]["name"], handle)

                    raise e

                self.buf.restore(bak)
                break

        return meta
