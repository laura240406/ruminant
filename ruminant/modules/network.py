from . import chew
from .. import module, utils, constants, ruminant_types
from ..buf import Buf
import ipaddress


@module.register
class HttpFramedModule(module.RuminantModule):
    desc = "HTTP framed streams like mjpeg."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(7) == b"--FRAME"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "http-frame"
        self.buf.rl()
        self.buf.rl()
        self.buf.rl()

        return meta


@module.register
class PcapNgModule(module.RuminantModule):
    desc = "pcapng files as produced by Wireshark."

    @staticmethod
    def identify(buf: Buf, ctx={}) -> bool:
        return buf.peek(4) == b"\x0a\x0d\x0d\x0a"

    def register_detectors(self):
        self.detectors = {}

        def register(protocol, ports):
            def inner(f):
                if protocol not in self.detectors:
                    self.detectors[protocol] = []

                self.detectors[protocol].append({"ports": ports, "func": f})

                return f

            return inner

        def dns_read_name(base, unit):
            length = self.buf.ru8()
            if length == 0:
                return None

            if length & 0xc0 == 0xc0:
                length = ((length & 0x3f) << 8) + self.buf.ru8()
                with self.buf:
                    self.buf.seek(base)
                    self.buf.setunit(unit)

                    self.buf.skip(length)

                    return dns_read_name(base, unit)
            else:
                this_part = self.buf.rs(length)
                next_part = dns_read_name(base, unit)

                if next_part is not None:
                    this_part = this_part + "." + next_part

                return this_part

        @register("udp", [53])
        def decode_dns():
            base, length = self.buf.tell(), self.buf.unit

            packet = {}
            packet["type"] = "DNS"
            packet["transaction-id"] = self.buf.ru16()
            packet["direction"] = ["question", "reply"][self.buf.rb(1)]
            packet["opcode"] = utils.unraw(self.buf.rb(4), 1, {0x00: "QUERY", 0x01: "IQUERY", 0x02: "STATUS"}, True)
            packet["authoriative-answer"] = bool(self.buf.rb(1))
            packet["truncation"] = bool(self.buf.rb(1))
            packet["recursion-desired"] = bool(self.buf.rb(1))
            packet["recursion-available"] = bool(self.buf.rb(1))
            packet["zero"] = self.buf.rb(1)
            packet["authentic-data"] = bool(self.buf.rb(1))
            packet["checking-disabled"] = bool(self.buf.rb(1))
            packet["rcode"] = utils.unraw(
                self.buf.rb(4),
                1,
                {
                    0x00: "NoError",
                    0x01: "FormErr",
                    0x02: "ServFail",
                    0x03: "NXDomain",
                    0x04: "NotImp",
                    0x05: "Refused",
                    0x06: "YXDomain",
                    0x07: "YXRRSet",
                    0x08: "NXRRSet",
                    0x09: "NotAuth",
                    0x0a: "NotZone",
                    0x0b: "DSOTYPENI",
                },
                True,
            )
            packet["question-count"] = self.buf.ru16()
            packet["answer-count"] = self.buf.ru16()
            packet["authority-rr-count"] = self.buf.ru16()
            packet["additional-rr-count"] = self.buf.ru16()

            packet["questions"] = []
            for i in range(0, packet["question-count"]):
                record = {}
                record["name"] = dns_read_name(base, length)

                record["type"] = utils.unraw(self.buf.ru16(), 2, constants.DNS_RECORD_TYPES, True)
                tmp = self.buf.ru16()
                record["msb"] = tmp >> 15
                record["class"] = utils.unraw(
                    tmp & 0x7fff,
                    2,
                    {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                    True,
                )
                packet["questions"].append(record)

            packet["answers"] = []
            packet["authority-rrs"] = []
            packet["additional-rrs"] = []
            for i in range(0, 3):
                for j in range(
                    0,
                    [
                        packet["answer-count"],
                        packet["authority-rr-count"],
                        packet["additional-rr-count"],
                    ][i],
                ):
                    record = {}
                    record["name"] = dns_read_name(base, length)

                    record["type"] = utils.unraw(self.buf.ru16(), 2, constants.DNS_RECORD_TYPES, True)

                    match record["type"]:
                        case "A":
                            tmp = self.buf.ru16()
                            record["msb"] = tmp >> 15
                            record["class"] = utils.unraw(
                                tmp & 0x7fff,
                                2,
                                {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                                True,
                            )
                            record["ttl"] = self.buf.ru32()
                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            record["rdata"] = {}
                            record["rdata"]["ip"] = ".".join([str(self.buf.ru8()) for k in range(0, 4)])

                            self.buf.sapunit()
                        case "OPT":
                            record["udp-payload-size"] = self.buf.ru16()
                            record["extended-rcode"] = self.buf.ru8()
                            record["edns0-version"] = self.buf.ru8()
                            record["flags"] = utils.unpack_flags(self.buf.ru16(), ((15, "DO"),))

                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            record["rdata"] = {}
                            record["rdata"]["options"] = []
                            while self.buf.hasunit():
                                opt = {}
                                opt["code"] = utils.unraw(
                                    self.buf.ru16(),
                                    2,
                                    {0x000a: "COOKIE", 0x000f: "Extended DNS Error"},
                                    True,
                                )
                                opt["length"] = self.buf.ru16()
                                opt["data"] = {}

                                self.buf.pasunit(opt["length"])

                                match opt["code"]:
                                    case "COOKIE":
                                        opt["data"]["cookie"] = self.buf.rh(self.buf.unit)
                                    case "Extended DNS Error":
                                        opt["data"]["info-code"] = utils.unraw(
                                            self.buf.ru16(),
                                            2,
                                            {
                                                0x0000: "Other Error",
                                                0x0001: "Unsupported DNSKEY Algorithm",
                                                0x0002: "Unsupported DS Digest Type",
                                                0x0003: "Stale Answer",
                                                0x0004: "Forged Answer",
                                                0x0005: "Indeterminate",
                                                0x0006: "DNSSEC Bogus",
                                                0x0007: "Signature Expired",
                                                0x0008: "Signature Not Yet Valid",
                                                0x0009: "DNSKEY Missing",
                                                0x000a: "RRSIGs Missing",
                                                0x000b: "No Zone Key Bit Set",
                                                0x000c: "NSEC Missing",
                                                0x000d: "Cached Error",
                                                0x000e: "Not Ready",
                                                0x000f: "Blocked",
                                                0x0010: "Censored",
                                                0x0011: "Filtered",
                                                0x0012: "Prohibited",
                                                0x0013: "Stale NXDOMAIN Answer",
                                                0x0014: "Not Authoritative",
                                                0x0015: "Not Supported",
                                                0x0016: "No Reachable Authority",
                                                0x0017: "Network Error",
                                                0x0018: "Invalid Data",
                                                0x0019: "Signature Expired Before Valid",
                                                0x001a: "Too Early",
                                                0x001b: "Unsupported NSEC3 Iterations",
                                            },
                                            True,
                                        )
                                        opt["data"]["extra-text"] = self.buf.rs(self.buf.unit)
                                    case _:
                                        opt["data"]["payload"] = self.buf.rh(self.buf.unit)

                                self.buf.sapunit()

                                record["rdata"]["options"].append(opt)

                            self.buf.sapunit()
                        case "SOA":
                            tmp = self.buf.ru16()
                            record["msb"] = tmp >> 15
                            record["class"] = utils.unraw(
                                tmp & 0x7fff,
                                2,
                                {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                                True,
                            )
                            record["ttl"] = self.buf.ru32()
                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            record["rdata"] = {}
                            record["rdata"]["mname"] = dns_read_name(base, length)
                            record["rdata"]["rname"] = dns_read_name(base, length)
                            record["rdata"]["serial"] = self.buf.ru32()
                            record["rdata"]["refresh"] = self.buf.ru32()
                            record["rdata"]["retry"] = self.buf.ru32()
                            record["rdata"]["expire"] = self.buf.ru32()
                            record["rdata"]["minimum"] = self.buf.ru32()

                            self.buf.sapunit()
                        case "AAAA":
                            tmp = self.buf.ru16()
                            record["msb"] = tmp >> 15
                            record["class"] = utils.unraw(
                                tmp & 0x7fff,
                                2,
                                {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                                True,
                            )
                            record["ttl"] = self.buf.ru32()
                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            record["rdata"] = {}
                            record["rdata"]["address"] = ipaddress.IPv6Address(self.buf.read(16)).compressed

                            self.buf.sapunit()
                        case "MX":
                            tmp = self.buf.ru16()
                            record["msb"] = tmp >> 15
                            record["class"] = utils.unraw(
                                tmp & 0x7fff,
                                2,
                                {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                                True,
                            )
                            record["ttl"] = self.buf.ru32()
                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            record["rdata"] = {}
                            record["rdata"]["preference"] = self.buf.ru16()
                            record["rdata"]["exchange"] = dns_read_name(base, length)

                            self.buf.sapunit()
                        case "TXT":
                            tmp = self.buf.ru16()
                            record["msb"] = tmp >> 15
                            record["class"] = utils.unraw(
                                tmp & 0x7fff,
                                2,
                                {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                                True,
                            )
                            record["ttl"] = self.buf.ru32()
                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            record["rdata"] = {}
                            chunks = []
                            while self.buf.hasunit():
                                chunks.append(self.buf.rs(self.buf.ru8()))
                            record["rdata"]["content"] = chunks[0] if len(chunks) == 1 else chunks

                            self.buf.sapunit()
                        case "CAA":
                            tmp = self.buf.ru16()
                            record["msb"] = tmp >> 15
                            record["class"] = utils.unraw(
                                tmp & 0x7fff,
                                2,
                                {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                                True,
                            )
                            record["ttl"] = self.buf.ru32()
                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            record["rdata"] = {}
                            record["rdata"]["flags"] = utils.unpack_flags(self.buf.ru8(), ((7, "issuer-critical"),))
                            record["rdata"]["tag"] = self.buf.rs(self.buf.ru8())
                            record["rdata"]["value"] = self.buf.rs(self.buf.unit)

                            self.buf.sapunit()
                        case "DNSKEY":
                            # https://datatracker.ietf.org/doc/html/rfc4034
                            tmp = self.buf.ru16()
                            record["msb"] = tmp >> 15
                            record["class"] = utils.unraw(
                                tmp & 0x7fff,
                                2,
                                {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                                True,
                            )
                            record["ttl"] = self.buf.ru32()
                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            key_tag = 0
                            with self.buf:
                                for j in range(0, self.buf.unit):
                                    key_tag += self.buf.ru8() if j % 2 else self.buf.ru8() << 8

                                key_tag = ((key_tag & 0xffff) + (key_tag >> 16)) & 0xffff

                            record["rdata"] = {}
                            temp = self.buf.ru16()
                            record["rdata"]["flags"] = utils.unpack_flags(
                                temp,
                                (
                                    (0, "secure-entry-point"),
                                    (8, "zone-key"),
                                ),
                            )
                            record["rdata"]["flags"]["key-signing-key"] = (
                                "secure-entry-point" in record["rdata"]["flags"]["names"]
                                and "zone-key" in record["rdata"]["flags"]["names"]
                            )

                            record["rdata"]["protocol"] = self.buf.ru8()
                            match record["rdata"]["protocol"]:
                                case 3:
                                    record["rdata"]["algorithm"] = utils.unraw(
                                        self.buf.ru8(),
                                        1,
                                        constants.DNSSEC_ALGORITHMS,
                                        True,
                                    )
                                    record["rdata"]["key-tag"] = key_tag
                                    record["rdata"]["key"] = self.buf.rh(self.buf.unit)
                                case _:
                                    record["rdata"]["rest"] = self.buf.rh(self.buf.unit)
                                    record["unknown"] = True

                            self.buf.sapunit()
                        case "RRSIG":
                            tmp = self.buf.ru16()
                            record["msb"] = tmp >> 15
                            record["class"] = utils.unraw(
                                tmp & 0x7fff,
                                2,
                                {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                                True,
                            )
                            record["ttl"] = self.buf.ru32()
                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            record["rdata"] = {}
                            record["rdata"]["type-covered"] = utils.unraw(self.buf.ru16(), 2, constants.DNS_RECORD_TYPES, True)
                            record["rdata"]["algorithm"] = utils.unraw(self.buf.ru8(), 1, constants.DNSSEC_ALGORITHMS, True)
                            record["rdata"]["labels"] = self.buf.ru8()
                            record["rdata"]["original-ttl"] = self.buf.ru32()
                            record["rdata"]["signature-expiration"] = utils.unix_to_date(self.buf.ru32())
                            record["rdata"]["signature-inception"] = utils.unix_to_date(self.buf.ru32())
                            record["rdata"]["key-tag"] = self.buf.ru16()
                            record["rdata"]["signers-name"] = dns_read_name(base, length)
                            record["rdata"]["signature"] = self.buf.rh(self.buf.unit)

                            self.buf.sapunit()
                        case "HTTPS":
                            tmp = self.buf.ru16()
                            record["msb"] = tmp >> 15
                            record["class"] = utils.unraw(
                                tmp & 0x7fff,
                                2,
                                {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                                True,
                            )
                            record["ttl"] = self.buf.ru32()
                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            record["rdata"] = {}
                            record["rdata"]["priority"] = self.buf.ru16()
                            record["rdata"]["target-name"] = dns_read_name(base, length)

                            record["rdata"]["params"] = []
                            while self.buf.hasunit():
                                param = {}
                                param["key"] = utils.unraw(
                                    self.buf.ru16(),
                                    2,
                                    {
                                        0x0000: "mandatory",
                                        0x0001: "alpn",
                                        0x0002: "no-default-alpn",
                                        0x0003: "port",
                                        0x0004: "ipv4hint",
                                        0x0005: "ech",
                                        0x0006: "ipv6hint",
                                    },
                                    True,
                                )
                                param["length"] = self.buf.ru16()

                                self.buf.pasunit(param["length"])

                                match param["key"]:
                                    case "alpn":
                                        param["value"] = []
                                        while self.buf.hasunit():
                                            param["value"].append(self.buf.rs(self.buf.ru8()))
                                    case "ipv4hint":
                                        param["value"] = []
                                        while self.buf.hasunit():
                                            param["value"].append(".".join([str(self.buf.ru8()) for i in range(0, 4)]))
                                    case "ipv6hint":
                                        param["value"] = []
                                        while self.buf.hasunit():
                                            param["value"].append(ipaddress.IPv6Address(self.buf.read(16)).compressed)
                                    case "ech":
                                        param["value"] = self.read_ech_config_list()
                                    case _:
                                        param["value"] = self.buf.rh(param["length"])
                                        param["unknown"] = True

                                self.buf.sapunit()

                                record["rdata"]["params"].append(param)

                            self.buf.sapunit()
                        case "NS":
                            tmp = self.buf.ru16()
                            record["msb"] = tmp >> 15
                            record["class"] = utils.unraw(
                                tmp & 0x7fff,
                                2,
                                {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                                True,
                            )
                            record["ttl"] = self.buf.ru32()
                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            record["rdata"] = {}
                            record["rdata"]["nsdname"] = dns_read_name(base, length)

                            self.buf.sapunit()
                        case "SSHFP":
                            tmp = self.buf.ru16()
                            record["msb"] = tmp >> 15
                            record["class"] = utils.unraw(
                                tmp & 0x7fff,
                                2,
                                {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                                True,
                            )
                            record["ttl"] = self.buf.ru32()
                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            record["rdata"] = {}
                            record["rdata"]["algorithm"] = utils.unraw(
                                self.buf.ru8(),
                                1,
                                {0x00: "reserved", 0x01: "RSA", 0x02: "DSS"},
                                True,
                            )
                            record["rdata"]["fingerprint-type"] = utils.unraw(
                                self.buf.ru8(),
                                1,
                                {0x00: "reserved", 0x01: "SHA-1"},
                                True,
                            )
                            record["rdata"]["fingerprint"] = self.buf.rh(self.buf.unit)

                            self.buf.sapunit()
                        case "OPENPGPKEY":
                            tmp = self.buf.ru16()
                            record["msb"] = tmp >> 15
                            record["class"] = utils.unraw(
                                tmp & 0x7fff,
                                2,
                                {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                                True,
                            )
                            record["ttl"] = self.buf.ru32()
                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            record["rdata"] = {}
                            with self.buf.subunit():
                                record["rdata"]["key"] = chew(self.buf)

                            self.buf.sapunit()
                        case "SRV":
                            tmp = self.buf.ru16()
                            record["msb"] = tmp >> 15
                            record["class"] = utils.unraw(
                                tmp & 0x7fff,
                                2,
                                {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                                True,
                            )
                            record["ttl"] = self.buf.ru32()
                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            record["rdata"] = {}
                            record["rdata"]["priority"] = self.buf.ru16()
                            record["rdata"]["weight"] = self.buf.ru16()
                            record["rdata"]["port"] = self.buf.ru16()
                            record["rdata"]["target"] = dns_read_name(base, length)

                            self.buf.sapunit()
                        case "DS":
                            tmp = self.buf.ru16()
                            record["msb"] = tmp >> 15
                            record["class"] = utils.unraw(
                                tmp & 0x7fff,
                                2,
                                {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                                True,
                            )
                            record["ttl"] = self.buf.ru32()
                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            record["rdata"] = {}
                            record["rdata"]["key-tag"] = self.buf.ru16()
                            record["rdata"]["algorithm"] = utils.unraw(self.buf.ru8(), 1, constants.DNSSEC_ALGORITHMS, True)
                            record["rdata"]["digest-type"] = utils.unraw(self.buf.ru8(), 1, constants.DNSSEC_DIGESTS, True)
                            record["rdata"]["digest"] = self.buf.rh(self.buf.unit)

                            self.buf.sapunit()
                        case "NSEC3":
                            tmp = self.buf.ru16()
                            record["msb"] = tmp >> 15
                            record["class"] = utils.unraw(
                                tmp & 0x7fff,
                                2,
                                {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                                True,
                            )
                            record["ttl"] = self.buf.ru32()
                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            record["rdata"] = {}
                            record["rdata"]["hash-algorithm"] = utils.unraw(self.buf.ru8(), 1, constants.DNSSEC_DIGESTS, True)
                            record["rdata"]["flags"] = utils.unpack_flags(self.buf.ru8(), ((0, "opt-out"),))
                            record["rdata"]["iterations"] = self.buf.ru16()
                            record["rdata"]["salt-length"] = self.buf.ru8()
                            record["rdata"]["salt"] = self.buf.rh(record["rdata"]["salt-length"])
                            record["rdata"]["hash-length"] = self.buf.ru8()
                            record["rdata"]["next-hashed-owner-name"] = self.buf.rh(record["rdata"]["hash-length"])

                            record["rdata"]["type-bitmaps"] = []
                            while self.buf.hasunit():
                                bitmap = {}
                                bitmap["window"] = self.buf.ru8()
                                bitmap["bitmap-length"] = self.buf.ru8()
                                bitmap["bitmap"] = self.buf.rh(bitmap["bitmap-length"])

                                record["rdata"]["type-bitmaps"].append(bitmap)

                            record["rdata"]["types"] = []
                            for entry in record["rdata"]["type-bitmaps"]:
                                bits = int(
                                    entry["bitmap"] + "00" * (32 - entry["bitmap-length"]),
                                    16,
                                )

                                for offset in range(0, 256):
                                    if bits & (1 << (255 - offset)):
                                        record["rdata"]["types"].append(
                                            utils.unraw(
                                                (entry["window"] << 8) | offset,
                                                2,
                                                constants.DNS_RECORD_TYPES,
                                                True,
                                            )
                                        )

                            self.buf.sapunit()
                        case "PTR":
                            tmp = self.buf.ru16()
                            record["msb"] = tmp >> 15
                            record["class"] = utils.unraw(
                                tmp & 0x7fff,
                                2,
                                {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                                True,
                            )
                            record["ttl"] = self.buf.ru32()
                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            record["rdata"] = {}
                            record["rdata"]["target"] = dns_read_name(base, length)

                            self.buf.sapunit()
                        case "NSEC":
                            tmp = self.buf.ru16()
                            record["msb"] = tmp >> 15
                            record["class"] = utils.unraw(
                                tmp & 0x7fff,
                                2,
                                {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                                True,
                            )
                            record["ttl"] = self.buf.ru32()
                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            record["rdata"] = {}
                            record["rdata"]["target"] = dns_read_name(base, length)

                            record["rdata"]["type-bitmaps"] = []
                            while self.buf.hasunit():
                                bitmap = {}
                                bitmap["window"] = self.buf.ru8()
                                bitmap["bitmap-length"] = self.buf.ru8()
                                bitmap["bitmap"] = self.buf.rh(bitmap["bitmap-length"])

                                record["rdata"]["type-bitmaps"].append(bitmap)

                            record["rdata"]["types"] = []
                            for entry in record["rdata"]["type-bitmaps"]:
                                bits = int(
                                    entry["bitmap"] + "00" * (32 - entry["bitmap-length"]),
                                    16,
                                )

                                for offset in range(0, 256):
                                    if bits & (1 << (255 - offset)):
                                        record["rdata"]["types"].append(
                                            utils.unraw(
                                                (entry["window"] << 8) | offset,
                                                2,
                                                constants.DNS_RECORD_TYPES,
                                                True,
                                            )
                                        )

                            self.buf.sapunit()
                        case "CNAME":
                            tmp = self.buf.ru16()
                            record["msb"] = tmp >> 15
                            record["class"] = utils.unraw(
                                tmp & 0x7fff,
                                2,
                                {0x0001: "Internet", 0x00fe: "NONE", 0x00ff: "ANY"},
                                True,
                            )
                            record["ttl"] = self.buf.ru32()
                            record["rdata-length"] = self.buf.ru16()

                            self.buf.pasunit(record["rdata-length"])

                            record["rdata"] = {}
                            record["rdata"]["target"] = dns_read_name(base, length)

                            self.buf.sapunit()
                        case _:
                            record["header"] = self.buf.rh(6)
                            record["rdata-length"] = self.buf.ru16()
                            record["rdata"] = self.buf.rh(record["rdata-length"])
                            record["unknown"] = True

                    packet[["answers", "authority-rrs", "additional-rrs"][i]].append(record)

            return packet

    def read_options(self, ctx):
        if self.buf.unit <= 4:
            return []

        opts = []
        while True:
            if self.buf.pu32() == 0:
                self.buf.skip(4)
                return opts

            opt = {}
            opt["type"] = utils.unraw(
                self.buf.ru16l() if self.little else self.buf.ru16(),
                2,
                {
                    "Section Header": {
                        0x0002: "Hardware",
                        0x0003: "OS",
                        0x0004: "User application",
                    },
                    "Interface Description": {
                        0x0002: "Interface",
                        0x0003: "Description",
                        0x0009: "Timestamp resolution",
                        0x000b: "Filter",
                        0x000c: "OS",
                    },
                    "Interface Statistics": {
                        0x0001: "Writer",
                        0x0002: "Start time",
                        0x0003: "End time",
                        0x0004: "Interface received",
                        0x0005: "Interface dropped",
                    },
                }.get(ctx, {}),
                True,
            )
            opt["length"] = self.buf.ru16l() if self.little else self.buf.ru16()

            self.buf.pasunit(opt["length"])

            match ctx, opt["type"]:
                case (
                    ("Section Header", "Hardware" | "OS" | "User application")
                    | (
                        "Interface Description",
                        "Interface" | "Description" | "OS",
                    )
                    | ("Interface Statistics", "Writer")
                ):
                    opt["data"] = self.buf.rs(self.buf.unit)
                case "Interface Description", "Timestamp resolution":
                    temp = self.buf.ru8()
                    opt["data"] = {
                        "base": 2 if temp & 0x80 else 10,
                        "exponent": -(temp & 0x7f),
                        "value": (2 if temp & 0x80 else 10) ** -(temp & 0x7f),
                    }
                case "Interface Description", "Filter":
                    opt["data"] = {
                        "code": self.buf.ru8(),
                        "filter": self.buf.rs(self.buf.unit),
                    }
                case (
                    "Interface Statistics",
                    "Start time" | "End time" | "Interface received" | "Interface dropped",
                ):
                    opt["data"] = self.buf.ru32l() if self.little else self.buf.ru32()
                case _:
                    opt["data"] = self.buf.rh(self.buf.unit)
                    opt["unknown"] = True

            self.buf.sapunit()
            if self.buf.tell() % 4 != 0:
                self.buf.skip(4 - self.buf.tell() % 4)

            opts.append(opt)

    def read_ipv4(self):
        packet = {}
        packet["version"] = self.buf.rb(4)
        packet["header-length"] = self.buf.rb(4) * 4
        self.buf.pasunit(packet["header-length"] - 1)

        packet["dscp"] = self.buf.rb(6)
        packet["ecn"] = self.buf.rb(2)
        packet["total-length"] = self.buf.ru16()
        packet["identification"] = self.buf.ru16()
        packet["reserved"] = self.buf.rb(1)
        packet["dont-fragment"] = bool(self.buf.rb(1))
        packet["more-fragments"] = bool(self.buf.rb(1))
        packet["fragment-offset"] = self.buf.rb(13)
        packet["ttl"] = self.buf.ru8()
        protocol = self.buf.ru8()
        packet["protocol"] = utils.unraw(
            protocol,
            1,
            {
                0x01: "ICMP",
                0x02: "IGMP",
                0x06: "TCP",
                0x11: "UDP",
                0x29: "ENCAP",
                0x59: "OSPF",
                0x84: "SCTP",
            },
            True,
        )
        packet["checksum"] = self.buf.ru16()
        packet["source-address"] = ".".join([str(self.buf.ru8()) for i in range(0, 4)])
        packet["destination-address"] = ".".join([str(self.buf.ru8()) for i in range(0, 4)])
        packet["options"] = self.buf.rh(self.buf.unit)

        self.buf.sapunit()

        self.buf.pasunit(packet["total-length"] - packet["header-length"])

        if packet["more-fragments"] or packet["fragment-offset"] != 0:
            packet["raw-payload"] = self.buf.rh(self.buf.unit)
            packet["reassembled-in"] = None

            identifier = (
                "IPv4 "
                + packet["source-address"]
                + " "
                + packet["destination-address"]
                + " "
                + packet["protocol"]
                + " "
                + str(packet["identification"])
            )

            if identifier not in self.reassemble:
                self.reassemble[identifier] = []

            self.reassemble[identifier].append({
                "packet": packet,
                "payload": bytes.fromhex(packet["raw-payload"]),
                "offset": packet["fragment-offset"] * 8,
                "length": packet["total-length"] - packet["header-length"],
                "final": not packet["more-fragments"],
                "id": self.id - 1,
                "protocol": protocol,
            })

            self.try_reassemble(identifier)
        else:
            match packet["protocol"]:
                case "UDP":
                    packet["payload"] = self.read_udp()
                case "TCP":
                    packet["payload"] = self.read_tcp()
                case "ICMP":
                    packet["payload"] = self.read_icmp()
                case "IGMP":
                    packet["payload"] = self.read_igmp()
                case _:
                    packet["raw-payload"] = self.buf.rh(self.buf.unit)
                    packet["unknown"] = True

        self.buf.sapunit()

        return packet

    def read_udp(self):
        packet = {}
        packet["source-port"] = self.buf.ru16()
        packet["destination-port"] = self.buf.ru16()
        packet["length"] = self.buf.ru16()

        self.buf.pasunit(packet["length"] - 6)

        packet["checksum"] = self.buf.ru16()

        detectors = []
        for detector in self.detectors["udp"]:
            if packet["destination-port"] in detector["ports"]:
                detectors.insert(0, detector["func"])
            else:
                detectors.append(detector["func"])

        found = False
        for func in detectors:
            backup = self.buf.backup()

            try:
                packet["payload"] = func()
                assert self.buf.unit == 0
                found = True
                break
            except Exception:
                self.buf.restore(backup)

        if not found:
            packet["payload"] = self.buf.rh(self.buf.unit)

        self.buf.sapunit()

        return packet

    def read_tcp(self):
        packet = {}
        packet["source-port"] = self.buf.ru16()
        packet["destination-port"] = self.buf.ru16()
        packet["sequence-number"] = self.buf.ru32()
        packet["acknowledgement-number"] = self.buf.ru32()
        packet["data-offset"] = self.buf.rb(4)
        packet["reserved"] = self.buf.rb(4)

        self.buf.pasunit(packet["data-offset"] * 4 - 13)

        packet["flags"] = utils.unpack_flags(
            self.buf.rb(8),
            (
                (0, "fin"),
                (1, "syn"),
                (2, "rst"),
                (3, "psh"),
                (4, "ack"),
                (5, "urg"),
                (6, "ece"),
                (7, "cwr"),
            ),
        )

        packet["window"] = self.buf.ru16()
        packet["checksum"] = self.buf.ru16()
        packet["urgent-pointer"] = self.buf.ru16()

        packet["options"] = []
        while self.buf.hasunit():
            opt = {}
            opt["type"] = utils.unraw(
                self.buf.ru8(),
                1,
                {
                    0x00: "End of list",
                    0x01: "No operation",
                    0x02: "Maximum segment size",
                    0x03: "Window scale",
                    0x04: "Selective Acknowledgement permitted",
                    0x05: "Selective ACKnowledgement (SACK)",
                    0x08: "Timestamp and echo of previous timestamp",
                },
                True,
            )

            match opt["type"]:
                case "No operation" | "End of list":
                    pass
                case "Maximum segment size":
                    self.buf.skip(1)
                    opt["segment-size"] = self.buf.ru16()
                case "Window scale":
                    self.buf.skip(1)
                    opt["window-scale"] = self.buf.ru8()
                case "Selective Acknowledgement permitted":
                    self.buf.skip(1)
                case "Selective ACKnowledgement (SACK)":
                    opt["ranges"] = [
                        {"start": self.buf.ru32(), "end": self.buf.ru32()} for i in range(0, (self.buf.ru8() - 2) // 8)
                    ]
                case "Timestamp and echo of previous timestamp":
                    self.buf.skip(1)
                    opt["tsval"] = self.buf.ru32()
                    opt["tsecr"] = self.buf.ru32()
                case _:
                    self.buf.skip(self.buf.unit)

            packet["options"].append(opt)

        self.buf.sapunit()

        packet["payload"] = self.buf.rh(self.buf.unit)

        return packet

    def read_icmp(self):
        packet = {}
        packet["type"] = utils.unraw(
            self.buf.ru8(),
            1,
            {0x00: "Echo Reply", 0x03: "Destination Unreachable", 0x08: "Echo Request"},
            True,
        )
        packet["code"] = utils.unraw(
            self.buf.ru8(),
            1,
            {
                "Echo Request": {0x00: "Echo Request"},
                "Destination Unreachable": {
                    0x00: "Destination network unreachable",
                    0x01: "Destination host unreachable",
                    0x02: "Destination protocol unreachable",
                    0x03: "Destination port unreachable",
                    0x04: "Fragmentation required, and DF flag set",
                    0x05: "Source route failed",
                    0x06: "Destination network unknown",
                    0x07: "Destination host unknown",
                    0x08: "Source host isolated",
                    0x09: "Network administratively prohibited",
                    0x0a: "Host administratively prohibited",
                    0x0b: "Network unreachable for ToS",
                    0x0c: "Host unreachable for ToS",
                    0x0d: "Communication administratively prohibited",
                    0x0e: "Host Precedence Violation",
                    0x0f: "Precedence cutoff in effect",
                },
                "Echo Reply": {0x00: "Echo Reply"},
            }.get(packet["type"], {}),
            True,
        )
        packet["checksum"] = self.buf.ru16()

        match packet["type"], packet["code"]:
            case ("Echo Request", "Echo Request") | ("Echo Reply", "Echo Reply"):
                packet["identifier"] = self.buf.ru16()
                packet["sequence-number"] = self.buf.ru16()
                packet["payload"] = self.buf.rh(self.buf.unit)
            case "Destination Unreachable", _:
                packet["unused"] = self.buf.ru8()
                packet["length"] = self.buf.ru8()
                packet["next-hop-mtu"] = self.buf.ru16()
                packet["ip-header"] = self.buf.rh(self.buf.unit)
            case _, _:
                packet["rest"] = self.buf.ru32()
                packet["payload"] = self.buf.rh(self.buf.unit)
                packet["unknown"] = True

        return packet

    def read_ipv6(self):
        packet = {}
        packet["version"] = self.buf.rb(4)
        packet["traffic-class"] = self.buf.rb(8)
        packet["flow-label"] = self.buf.rb(20)
        packet["payload-length"] = self.buf.ru16()

        self.buf.pasunit(packet["payload-length"] - 6 + 40)

        packet["next-header"] = self.buf.ru8()
        packet["hop-limit"] = self.buf.ru8()
        packet["source-address"] = ipaddress.IPv6Address(self.buf.read(16)).compressed
        packet["destination-address"] = ipaddress.IPv6Address(self.buf.read(16)).compressed

        next_type = packet["next-header"]
        packet["headers"] = []
        should_break = False
        while not should_break:
            hdr = {}
            hdr["type"] = utils.unraw(
                next_type,
                1,
                {
                    0x00: "Hop-by-Hop",
                    0x01: "ICMP",
                    0x02: "IGMP",
                    0x06: "TCP",
                    0x11: "UDP",
                    0x29: "ENCAP",
                    0x3a: "ICMPv6",
                    0x59: "OSPF",
                    0x84: "SCTP",
                },
                True,
            )

            match hdr["type"]:
                case "ICMPv6":
                    hdr["payload"] = self.read_icmpv6()
                    should_break = True
                case "UDP":
                    hdr["payload"] = self.read_udp()
                    should_break = True
                case "TCP":
                    hdr["payload"] = self.read_tcp()
                    should_break = True
                case "ICMP":
                    hdr["payload"] = self.read_icmp()
                    should_break = True
                case "Hop-by-Hop":
                    next_type = self.buf.ru8()
                    hdr["next-header"] = next_type
                    hdr["length"] = self.buf.ru8()
                    self.buf.pasunit(hdr["length"] * 8 + 6)

                    hdr["options"] = []
                    while self.buf.hasunit():
                        opt = {}
                        typ = self.buf.ru8()
                        opt["type"] = {
                            "name": utils.unraw(
                                typ & 0x1f,
                                1,
                                {0x00: "Pad1", 0x01: "PadN", 0x05: "Router Alert"},
                                True,
                            ),
                            "action": [
                                "skip",
                                "discard",
                                "discard-icmp",
                                "discard-icmp-multicast",
                            ][typ >> 6],
                            "may-change": bool(typ & 0x20),
                        }

                        if typ & 0x1f != 0:
                            opt["length"] = self.buf.ru8()

                            self.buf.pasunit(opt["length"])

                            match opt["type"]["name"]:
                                case "Router Alert":
                                    opt["protocol"] = utils.unraw(
                                        self.buf.ru16(),
                                        2,
                                        {
                                            0x00: "MLD",
                                            0x01: "RSVP",
                                            0x02: "Active Networks",
                                        },
                                        True,
                                    )
                                case "PadN":
                                    pass
                                case _:
                                    opt["payload"] = self.buf.rh(self.buf.unit)
                                    opt["unknown"] = True

                            self.buf.sapunit()

                        hdr["options"].append(opt)

                    self.buf.sapunit()
                case _:
                    hdr["unknown"] = True
                    should_break = True

            packet["headers"].append(hdr)

        self.buf.sapunit()

        return packet

    def read_icmpv6(self):
        packet = {}
        packet["type"] = utils.unraw(
            self.buf.ru8(),
            1,
            {
                0x01: "Destination unreachable",
                0x80: "Echo Request",
                0x81: "Echo Reply",
                0x85: "Router Solicitation",
                0x86: "Router Advertisement",
                0x87: "Neighbor Solicitation",
                0x88: "Neighbor Advertisement",
                0x8f: "Multicast Listener Reports v2",
            },
            True,
        )
        packet["code"] = utils.unraw(
            self.buf.ru8(),
            1,
            {
                "Destination unreachable": {0x01: "Host unreachable error"},
                "Echo Request": {0x00: "Echo Request"},
                "Echo Reply": {0x00: "Echo Reply"},
                "Router Solicitation": {0x00: "Router Solicitation"},
                "Router Advertisement": {0x00: "Router Advertisement"},
                "Neighbor Solicitation": {0x00: "Neighbor Solicitation"},
                "Neighbor Advertisement": {0x00: "Neighbor Advertisement"},
                "Multicast Listener Reports v2": {0x00: "Multicast Listener Reports v2"},
            }.get(packet["type"], {}),
            True,
        )
        packet["checksum"] = self.buf.ru16()

        match packet["type"], packet["code"]:
            case ("Echo Request", "Echo Request") | ("Echo Reply", "Echo Reply"):
                packet["identifier"] = self.buf.ru16()
                packet["sequence-number"] = self.buf.ru16()
                packet["payload"] = self.buf.rh(self.buf.unit)
            case "Neighbor Solicitation", "Neighbor Solicitation":
                packet["reserved"] = self.buf.ru32()
                packet["target-address"] = ipaddress.IPv6Address(self.buf.read(16)).compressed
            case "Neighbor Advertisement", "Neighbor Advertisement":
                packet["router"] = bool(self.buf.rb(1))
                packet["solicited"] = bool(self.buf.rb(1))
                packet["override"] = bool(self.buf.rb(1))
                packet["reserved"] = self.buf.rb(29)
                packet["target-address"] = ipaddress.IPv6Address(self.buf.read(16)).compressed
            case "Router Advertisement", "Router Advertisement":
                packet["hop-limit"] = self.buf.ru8()
                packet["managed-address-configuration"] = bool(self.buf.rb(1))
                packet["other-configuration"] = bool(self.buf.rb(1))
                packet["reserved"] = self.buf.rb(6)
                packet["router-lifetime"] = self.buf.ru16()
                packet["reachable-time"] = self.buf.ru32()
                packet["retrans-time"] = self.buf.ru32()
            case "Multicast Listener Reports v2", "Multicast Listener Reports v2":
                packet["extension"] = bool(self.buf.rb(1))
                packet["reserved"] = self.buf.rb(15)
                packet["multicast-address-count"] = self.buf.ru16()

                packet["multicast-addresses"] = []
                for i in range(0, packet["multicast-address-count"]):
                    mcast = {}
                    mcast["type"] = utils.unraw(
                        self.buf.ru8(),
                        1,
                        {
                            0x01: "MODE_IS_INCLUDE",
                            0x02: "MODE_IS_EXCLUDE",
                            0x03: "CHANGE_TO_INCLUDE_MODE",
                            0x04: "CHANGE_TO_EXCLUDE_MODE",
                        },
                        True,
                    )
                    mcast["auxiliary-data-length"] = self.buf.ru8()
                    mcast["source-count"] = self.buf.ru16()
                    mcast["multicast-address"] = ipaddress.IPv6Address(self.buf.read(16)).compressed
                    mcast["sources"] = [
                        ipaddress.IPv6Address(self.buf.read(16)).compressed for j in range(0, mcast["source-count"])
                    ]
                    mcast["auxiliary-data"] = self.buf.rh(mcast["auxiliary-data-length"])

                    packet["multicast-addresses"].append(mcast)
            case "Destination unreachable", _:
                packet["unused"] = self.buf.ru8()
                packet["length"] = self.buf.ru8()
                packet["next-hop-mtu"] = self.buf.ru16()
                packet["ip-header"] = self.buf.rh(self.buf.unit)
            case "Router Solicitation", "Router Solicitation":
                packet["reserved"] = self.buf.ru32()
            case _, _:
                packet["payload"] = self.buf.rh(self.buf.unit)
                packet["unknown"] = True

        if (packet["type"], packet["code"]) in (
            ("Neighbor Solicitation", "Neighbor Solicitation"),
            ("Neighbor Advertisement", "Neighbor Advertisement"),
            ("Router Advertisement", "Router Advertisement"),
            ("Router Solicitation", "Router Solicitation"),
        ):
            packet["options"] = []

            while self.buf.hasunit():
                opt = {}
                opt["type"] = utils.unraw(
                    self.buf.ru8(),
                    1,
                    {
                        0x01: "Source Link-Layer Address",
                        0x02: "Target Link-Layer Address",
                        0x03: "Prefix Information",
                        0x04: "Redirected Header",
                        0x05: "MTU",
                        0x07: "Advertisement Interval",
                        0x0e: "Nonce",
                        0x19: "Recursive DNS Server",
                    },
                    True,
                )
                opt["length"] = self.buf.ru8()

                self.buf.pasunit(opt["length"] * 8 - 2)

                match opt["type"]:
                    case "Source Link-Layer Address" | "Target Link-Layer Address":
                        opt["link-layer-address"] = self.buf.rh(self.buf.unit)
                    case "Prefix Information":
                        opt["prefix-length"] = self.buf.ru8()
                        opt["on-link"] = bool(self.buf.rb(1))
                        opt["autonomous-address-configuration"] = bool(self.buf.rb(1))
                        opt["reserved1"] = self.buf.rb(6)
                        opt["valid-lifetime"] = self.buf.ru32()
                        opt["preferred-lifetime"] = self.buf.ru32()
                        opt["reserved2"] = self.buf.ru32()
                        opt["prefix"] = ipaddress.IPv6Address(self.buf.read(16)).compressed
                    case "Advertisement Interval":
                        opt["reserved"] = self.buf.ru16()
                        opt["advertisement-interval"] = self.buf.ru32()
                    case "Recursive DNS Server":
                        opt["reserved"] = self.buf.ru16()
                        opt["lifetime"] = self.buf.ru32()

                        opt["addresses"] = []
                        while self.buf.unit >= 16:
                            opt["addresses"].append(ipaddress.IPv6Address(self.buf.read(16)).compressed)
                    case "Nonce":
                        opt["nonce"] = self.buf.rh(self.buf.unit)
                    case _:
                        opt["unknown"] = True

                self.buf.sapunit()
                packet["options"].append(opt)

        return packet

    def read_lldp(self):
        # IEEE/ISO/IEC 8802-1AB
        packet = {}

        packet["values"] = []
        while self.buf.hasunit():
            tlv = {}
            tlv["tag"] = utils.unraw(
                self.buf.rb(7),
                1,
                {
                    0x00: "End",
                    0x01: "Chassis ID",
                    0x02: "Port ID",
                    0x03: "Time To Live",
                    0x04: "Port description",
                    0x05: "System name",
                    0x06: "System description",
                    0x07: "System capabilities",
                    0x08: "Management address",
                },
                True,
            )

            tlv["length"] = self.buf.rb(9)
            self.buf.pasunit(tlv["length"])

            tlv["value"] = {}
            match tlv["tag"]:
                case "End":
                    pass
                case "Chassis ID":
                    tlv["value"]["subtype"] = utils.unraw(
                        self.buf.ru8(),
                        1,
                        {
                            0x00: "Reserved",
                            0x01: "Chassis component",
                            0x02: "Interface alias",
                            0x03: "Port component",
                            0x04: "MAC address",
                            0x05: "Network address",
                            0x06: "Interface name",
                            0x07: "Locally assigned",
                        },
                        True,
                    )
                    tlv["value"]["id"] = self.buf.rh(self.buf.unit)
                case "Port ID":
                    tlv["value"]["subtype"] = utils.unraw(
                        self.buf.ru8(),
                        1,
                        {
                            0x00: "Reserved",
                            0x01: "Interface alias",
                            0x02: "Port component",
                            0x03: "MAC address",
                            0x04: "Network address",
                            0x05: "Interface name",
                            0x06: "Agent circuit ID",
                            0x07: "Locally assigned",
                        },
                        True,
                    )
                    tlv["value"]["id"] = self.buf.rh(self.buf.unit)
                case "Time To Live":
                    tlv["value"]["seconds"] = self.buf.ru16()
                case "System capabilities":
                    bits = (
                        (0, "Other"),
                        (1, "Repeater"),
                        (2, "MAC Bridge component"),
                        (3, "802.11 Access Point"),
                        (4, "Router"),
                        (5, "Telephone"),
                        (6, "DOCSIS cable device"),
                        (7, "Station Only"),
                        (8, "C-VLAN component"),
                        (9, "S-VLAN component"),
                        (10, "Two-port MAC Relay component"),
                    )
                    tlv["value"]["capabilities"] = utils.unpack_flags(self.buf.ru16(), bits)
                    tlv["value"]["enabled"] = utils.unpack_flags(self.buf.ru16(), bits)
                case "Management address":
                    tlv["value"]["management-address-length"] = self.buf.ru8()
                    # https://www.iana.org/assignments/address-family-numbers/address-family-numbers.xhtml
                    tlv["value"]["management-address-subtype"] = utils.unraw(
                        self.buf.ru8(),
                        1,
                        {0x01: "IPv4", 0x02: "IPv6", 0x06: "MAC"},
                        True,
                    )

                    self.buf.pasunit(tlv["value"]["management-address-length"] - 1)

                    match tlv["value"]["management-address-subtype"]:
                        case "IPv4":
                            tlv["value"]["management-address"] = ".".join([str(self.buf.ru8()) for i in range(0, 4)])
                        case "IPv6":
                            tlv["value"]["management-address"] = ipaddress.IPv6Address(self.buf.read(16)).compressed
                        case "MAC":
                            tlv["value"]["management-address"] = ":".join([self.buf.rh(1) for i in range(0, 6)])
                        case _:
                            tlv["value"]["management-address"] = self.buf.rh(self.buf.unit)
                            tlv["value"]["unknown"] = True

                    self.buf.sapunit()

                    tlv["value"]["interface-numbering-subtype"] = utils.unraw(
                        self.buf.ru8(),
                        1,
                        {0x01: "Unknown", 0x02: "ifIndex", 0x03: "system port number"},
                        True,
                    )
                    tlv["value"]["interface-number"] = self.buf.ru32()
                    tlv["value"]["object-id-length"] = self.buf.ru8()

                    self.buf.pasunit(tlv["value"]["object-id-length"])

                    if self.buf.hasunit():
                        tlv["value"]["object-id"] = utils.read_oid(self.buf)
                    self.buf.sapunit()
                case "Port description" | "System name" | "System description":
                    tlv["value"]["string"] = self.buf.rs(self.buf.unit)
                case _:
                    tlv["unknown"] = True

            self.buf.sapunit()
            packet["values"].append(tlv)

        return packet

    def read_arp(self):
        packet = {}
        packet["hardware-type"] = utils.unraw(
            self.buf.ru16(),
            2,
            {
                0x0000: "Reserved",
                0x0001: "Ethernet (10Mb)",
                0x0002: "Experimental Ethernet (3Mb)",
                0x0003: "Amateur Radio AX.25",
                0x0004: "Proteon ProNET Token Ring",
                0x0005: "Chaos",
                0x0006: "IEEE 802 Networks",
                0x0007: "ARCNET",
                0x0008: "Hyperchannel",
                0x0009: "Lanstar",
                0x000A: "Autonet Short Address",
                0x000B: "LocalTalk",
                0x000C: "LocalNet (IBM PCNet or SYTEK LocalNET)",
                0x000D: "Ultra link",
                0x000E: "SMDS",
                0x000F: "Frame Relay",
                0x0010: "Asynchronous Transmission Mode (ATM)",
                0x0011: "HDLC",
                0x0012: "Fibre Channel",
                0x0013: "Asynchronous Transmission Mode (ATM)",
                0x0014: "Serial Line",
                0x0015: "Asynchronous Transmission Mode (ATM)",
                0x0016: "MIL-STD-188-220",
                0x0017: "Metricom",
                0x0018: "IEEE 1394.1995",
                0x0019: "MAPOS",
                0x001A: "Twinaxial",
                0x001B: "EUI-64",
                0x001C: "HIPARP",
                0x001D: "IP and ARP over ISO 7816-3",
                0x001E: "ARPSec",
                0x001F: "IPsec tunnel",
                0x0020: "InfiniBand (TM)",
                0x0021: "TIA-102 Project 25 Common Air Interface (CAI)",
                0x0022: "Wiegand Interface",
                0x0023: "Pure IP",
                0x0024: "HW_EXP1",
                0x0025: "HFI",
                0x0026: "Unified Bus (UB)",
            },
            True,
        )
        packet["protocol-type"] = utils.unraw(self.buf.ru16(), 2, {0x0800: "IPv4", 0x86dd: "IPv6"}, True)
        packet["hardware-length"] = self.buf.ru8()
        packet["protocol-length"] = self.buf.ru8()
        packet["operation"] = utils.unraw(self.buf.ru16(), 2, {0x00: "Reserved", 0x01: "Request", 0x02: "Reply"}, True)

        match packet["operation"]:
            case "Request" | "Reply":
                packet["sender-hardware-address"] = self.buf.rh(packet["hardware-length"])
                packet["sender-protocol-address"] = self.buf.rh(packet["protocol-length"])
                packet["target-hardware-address"] = self.buf.rh(packet["hardware-length"])
                packet["target-protocol-address"] = self.buf.rh(packet["protocol-length"])
            case _:
                packet["unknown"] = True

        return packet

    def read_igmp(self):
        packet = {}
        packet["type"] = utils.unraw(
            self.buf.ru8(),
            1,
            {
                0x11: "Membership Query",
                0x12: "IGMPv1 Membership Report",
                0x16: "IGMPv2 Membership Report",
                0x17: "Leave Group",
                0x22: "IGMPv3 Membership Report",
            },
            True,
        )

        match packet["type"]:
            case "Membership Query":
                packet["maximum-response-time"] = self.buf.ru8()
                packet["checksum"] = self.buf.ru16()
                packet["group-address"] = ".".join([str(self.buf.ru8()) for i in range(0, 4)])

                if self.buf.unit >= 4:
                    packet["reserved"] = self.buf.rb(4)
                    packet["s"] = bool(self.buf.rb(1))
                    packet["qrv"] = self.buf.rb(3)
                    packet["qqic"] = self.buf.ru8()
                    packet["sources-count"] = self.buf.ru16()
                    packet["sources"] = [
                        ".".join([str(self.buf.ru8()) for i in range(0, 4)]) for j in range(0, packet["sources-count"])
                    ]

                packet["aux-data"] = self.buf.rh(self.buf.unit)
            case "IGMPv3 Membership Report":
                packet["reserved1"] = self.buf.ru8()
                packet["checksum"] = self.buf.ru16()
                packet["reserved2"] = self.buf.ru16()
                packet["group-record-count"] = self.buf.ru16()

                packet["group-records"] = []
                for i in range(0, packet["group-record-count"]):
                    record = {}
                    record["type"] = utils.unraw(
                        self.buf.ru8(),
                        1,
                        {
                            0x01: "MODE_IS_INCLUDE",
                            0x02: "MODE_IS_EXCLUDE",
                            0x03: "CHANGE_TO_INCLUDE_MODE",
                            0x04: "CHANGE_TO_EXCLUDE_MODE",
                            0x05: "ALLOW_NEW_SOURCES",
                            0x06: "BLOCK_OLD_SOURCES",
                        },
                        True,
                    )
                    record["aux-data-length"] = self.buf.ru8()
                    record["sources-count"] = self.buf.ru16()
                    record["multicast-address"] = ".".join([str(self.buf.ru8()) for i in range(0, 4)])
                    record["sources"] = [
                        ".".join([str(self.buf.ru8()) for i in range(0, 4)]) for j in range(0, record["sources-count"])
                    ]
                    record["aux-data"] = self.buf.rh(record["aux-data-length"] * 4)

                    packet["group-records"].append(record)
            case _:
                packet["unknown"] = True

        return packet

    def read_ech_config_list(self):
        configs = {}
        configs["length"] = self.buf.ru16()

        self.buf.pasunit(configs["length"])

        configs["entries"] = []
        while self.buf.hasunit():
            config = {}
            config["version"] = self.buf.ru16()
            config["length"] = self.buf.ru16()

            self.buf.pasunit(config["length"])

            config["config-id"] = self.buf.ru8()
            config["kem-id"] = utils.unraw(self.buf.ru16(), 2, constants.IANA_HPKE_KEMS, True)
            config["public-key"] = self.buf.rh(self.buf.ru16())

            config["cipher-suites"] = []
            self.buf.pasunit(self.buf.ru16())

            while self.buf.hasunit(4):
                config["cipher-suites"].append({
                    "kdf": utils.unraw(self.buf.ru16(), 2, constants.IANA_HPKE_KDFS, True),
                    "aead": utils.unraw(self.buf.ru16(), 2, constants.IANA_HPKE_AEADS, True),
                })

            self.buf.sapunit()

            config["maximum-name-length"] = self.buf.ru8()
            config["public-name"] = self.buf.rs(self.buf.ru8())
            config["extensions"] = self.buf.rh(self.buf.ru16())

            self.buf.sapunit()

            configs["entries"].append(config)

        self.buf.sapunit()

        return configs

    def try_reassemble(self, identifier):
        if identifier not in self.reassemble:
            return

        parts = self.reassemble[identifier]

        found_final = False
        length = 0
        for part in parts:
            found_final |= part["final"]

            if part["final"]:
                length = part["offset"] + part["length"]

        if not found_final:
            return

        span = utils.Span()
        for part in parts:
            span.add(part["offset"], part["length"])

        if not (len(span.ranges) == 1 and span.ranges[0][0] == 0 and span.ranges[0][1] == length):
            return

        packet = bytearray(length)
        for part in parts:
            packet[part["offset"] : part["offset"] + part["length"]] = part["payload"]

        for part in parts:
            part["packet"]["reassembled-in"] = parts[-1]["id"]

        # swap in fake buf with IPv4 header
        buf = self.buf
        self.buf = Buf(
            b"\x45\x00"
            + (len(packet) + 20).to_bytes(2, "big")
            + b"\x00\x00\x00\x00\x00"
            + parts[-1]["protocol"].to_bytes(1, "big")
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + packet
        )
        self.buf.pasunit(self.buf.available())

        parts[-1]["packet"]["payload"] = self.read_ipv4()["payload"]

        self.buf = buf

        del self.reassemble[identifier]

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {}
        meta["type"] = "pcapng"

        meta["sections"] = []
        self.id: int = 1
        self.reassemble: dict = {}
        self.register_detectors()

        while self.buf.available() > 0:
            interfaces: dict = {}
            section: dict = {}
            section["offset"] = self.buf.tell()

            self.buf.skip(8)
            self.little = self.buf.ru32l() == 0x1a2b3c4d
            self.buf.seek(self.buf.tell() - 8)

            section["header"] = {}
            section["header"]["length"] = self.buf.ru32l() if self.little else self.buf.ru32()
            self.buf.pasunit(section["header"]["length"] - 8)

            section["header"]["little-endian"] = self.buf.ru32l() == 0x1a2b3c4d
            section["header"]["version"] = (
                f"{self.buf.ru16l() if self.little else self.buf.ru16()}.{self.buf.ru16l() if self.little else self.buf.ru16()}"
            )
            size = self.buf.ri64l() if self.little else self.buf.ri64()
            section["header"]["section-length"] = size

            if size == -1:
                body_size = self.buf.size() - self.buf.tell()
            else:
                body_size = size

            # body
            self.buf.pasunit(body_size)

            section["blocks"] = []

            while self.buf.hasunit():
                block = {}
                block["type"] = utils.unraw(
                    self.buf.ru32l() if self.little else self.buf.ru32(),
                    4,
                    {
                        0x00000001: "Interface Description",
                        0x00000005: "Interface Statistics",
                        0x00000006: "Enhanced Packet",
                    },
                    True,
                )
                block["length"] = self.buf.ru32l() if self.little else self.buf.ru32()

                self.buf.pasunit(block["length"] - 8)

                block["data"] = {}
                match block["type"]:
                    case "Interface Description":
                        # https://www.tcpdump.org/linkruminant_types.html
                        block["data"]["link-type"] = utils.unraw(
                            self.buf.ru16l() if self.little else self.buf.ru16(),
                            2,
                            {
                                0x0000: "NULL",
                                0x0001: "ETHERNET",
                                0x0002: "EXP_ETHERNET",
                                0x0003: "AX25",
                                0x0004: "PRONET",
                                0x0005: "CHAOS",
                                0x0006: "IEEE802_5",
                                0x0007: "ARCNET_BSD",
                                0x0008: "SLIP",
                                0x0009: "PPP",
                                0x000a: "FDDI",
                                0x0020: "DLT_REDBACK_SMARTEDGE",
                                0x0032: "PPP_HDLC",
                                0x0033: "PPP_ETHER",
                                0x0063: "SYMANTEC_FIREWALL",
                                0x0064: "ATM_RFC1483",
                                0x0065: "RAW",
                                0x0066: "SLIP_BSDOS",
                                0x0067: "PPP_BSDOS",
                                0x0068: "C_HDLC",
                                0x0069: "IEEE802_11",
                                0x006a: "ATM_CLIP",
                                0x006b: "FRELAY",
                                0x006c: "LOOP",
                                0x006d: "ENC",
                                0x006e: "LANE8023",
                                0x006f: "HIPPI",
                                0x0070: "NETBSD_HDLC",
                                0x0071: "LINUX_SLL",
                                0x0072: "LTALK",
                                0x0073: "DLT_ECONET",
                                0x0074: "DLT_IPFILTER",
                                0x0075: "PFLOG",
                                0x0076: "DLT_CISCO_IOS",
                                0x0077: "IEEE802_11_PRISM",
                                0x0078: "DLT_AIRONET_HEADER",
                                0x007a: "IP_OVER_FC",
                                0x007b: "SUNATM",
                                0x007c: "DLT_RIO",
                                0x007d: "DLT_PCI_EXP",
                                0x007e: "DLT_AURORA",
                                0x007f: "IEEE802_11_RADIOTAP",
                                0x0080: "TZSP",
                                0x0081: "ARCNET_LINUX",
                                0x0082: "JUNIPER_MLPPP",
                                0x0083: "JUNIPER_MLFR",
                                0x0084: "JUNIPER_ES",
                                0x0085: "JUNIPER_GGSN",
                                0x0086: "JUNIPER_MFR",
                                0x0087: "JUNIPER_ATM2",
                                0x0088: "JUNIPER_SERVICES",
                                0x0089: "JUNIPER_ATM1",
                                0x008a: "APPLE_IP_OVER_IEEE1394",
                                0x008b: "MTP2_WITH_PHDR",
                                0x008c: "MTP2",
                                0x008d: "MTP3",
                                0x008e: "SCCP",
                                0x008f: "DOCSIS",
                                0x0090: "LINUX_IRDA",
                                0x0091: "IBM_SP",
                                0x0092: "IBM_SN",
                                0x00a3: "IEEE802_11_AVS",
                                0x00a4: "JUNIPER_MONITOR",
                                0x00a5: "BACNET_MS_TP",
                                0x00a6: "PPP_PPPD",
                                0x00a7: "JUNIPER_PPPOE",
                                0x00a8: "JUNIPER_PPPOE_ATM",
                                0x00a9: "GPRS_LLC",
                                0x00aa: "GPF_T",
                                0x00ab: "GPF_F",
                                0x00ac: "GCOM_T1E1",
                                0x00ad: "GCOM_SERIAL",
                                0x00ae: "JUNIPER_PIC_PEER",
                                0x00af: "ERF_ETH",
                                0x00b0: "ERF_POS",
                                0x00b1: "LINUX_LAPD",
                                0x00b2: "JUNIPER_ETHER",
                                0x00b3: "JUNIPER_PPP",
                                0x00b4: "JUNIPER_FRELAY",
                                0x00b5: "JUNIPER_CHDLC",
                                0x00b6: "MFR",
                                0x00b7: "JUNIPER_VP",
                                0x00b8: "A429",
                                0x00b9: "A653_ICM",
                                0x00ba: "USB_FREEBSD",
                                0x00bb: "BLUETOOTH_HCI_H4",
                                0x00bc: "IEEE802_16_MAC_CPS",
                                0x00bd: "USB_LINUX",
                                0x00be: "CAN20B",
                                0x00bf: "IEEE802_15_4_LINUX",
                                0x00c0: "PPI",
                                0x00c1: "IEEE802_16_MAC_CPS_RADIO",
                                0x00c2: "JUNIPER_ISM",
                                0x00c3: "IEEE802_15_4_WITHFCS",
                                0x00c4: "SITA",
                                0x00c5: "ERF",
                                0x00c6: "RAIF1",
                                0x00c7: "IPMB_KONTRON",
                                0x00c8: "JUNIPER_ST",
                                0x00c9: "BLUETOOTH_HCI_H4_WITH_PHDR",
                                0x00ca: "AX25_KISS",
                                0x00cb: "LAPD",
                                0x00cc: "PPP_WITH_DIR",
                                0x00cd: "C_HDLC_WITH_DIR",
                                0x00ce: "FRELAY_WITH_DIR",
                                0x00cf: "LAPB_WITH_DIR",
                                0x00d1: "I2C_LINUX",
                                0x00d2: "FLEXRAY",
                                0x00d3: "MOST",
                                0x00d4: "LIN",
                                0x00d5: "X2E_SERIAL",
                                0x00d6: "X2E_XORAYA",
                                0x00d7: "IEEE802_15_4_NONASK_PHY",
                                0x00d8: "LINUX_EVDEV",
                                0x00d9: "GSMTAP_UM",
                                0x00da: "GSMTAP_ABIS",
                                0x00db: "MPLS",
                                0x00dc: "USB_LINUX_MMAPPED",
                                0x00dd: "DECT",
                                0x00de: "AOS",
                                0x00df: "WIHART",
                                0x00e0: "FC_2",
                                0x00e1: "FC_2_WITH_FRAME_DELIMS",
                                0x00e2: "IPNET",
                                0x00e3: "CAN_SOCKETCAN",
                                0x00e4: "IPV4",
                                0x00e5: "IPV6",
                                0x00e6: "IEEE802_15_4_NOFCS",
                                0x00e7: "DBUS",
                                0x00e8: "JUNIPER_VS",
                                0x00e9: "JUNIPER_SRX_E2E",
                                0x00ea: "JUNIPER_FIBRECHANNEL",
                                0x00eb: "DVB_CI",
                                0x00ec: "MUX27010",
                                0x00ed: "STANAG_5066_D_PDU",
                                0x00ee: "JUNIPER_ATM_CEMIC",
                                0x00ef: "NFLOG",
                                0x00f0: "NETANALYZER",
                                0x00f1: "NETANALYZER_TRANSPARENT",
                                0x00f2: "IPOIB",
                                0x00f3: "MPEG_2_TS",
                                0x00f4: "NG40",
                                0x00f5: "NFC_LLCP",
                                0x00f6: "PFSYNC",
                                0x00f7: "INFINIBAND",
                                0x00f8: "SCTP",
                                0x00f9: "USBPCAP",
                                0x00fa: "RTAC_SERIAL",
                                0x00fb: "BLUETOOTH_LE_LL",
                                0x00fc: "WIRESHARK_UPPER_PDU",
                                0x00fd: "NETLINK",
                                0x00fe: "BLUETOOTH_LINUX_MONITOR",
                                0x00ff: "BLUETOOTH_BREDR_BB",
                                0x0100: "BLUETOOTH_LE_LL_WITH_PHDR",
                                0x0101: "PROFIBUS_DL",
                                0x0102: "PKTAP",
                                0x0103: "EPON",
                                0x0104: "IPMI_HPM_2",
                                0x0105: "ZWAVE_R1_R2",
                                0x0106: "ZWAVE_R3",
                                0x0107: "WATTSTOPPER_DLM",
                                0x0108: "ISO_14443",
                                0x0109: "RDS",
                                0x010a: "USB_DARWIN",
                                0x010b: "OPENFLOW",
                                0x010c: "SDLC",
                                0x010d: "TI_LLN_SNIFFER",
                                0x010e: "LORATAP",
                                0x010f: "VSOCK",
                                0x0110: "NORDIC_BLE",
                                0x0111: "DOCSIS31_XRA31",
                                0x0112: "ETHERNET_MPACKET",
                                0x0113: "DISPLAYPORT_AUX",
                                0x0114: "LINUX_SLL2",
                                0x0115: "SERCOS_MONITOR",
                                0x0116: "OPENVIZSLA",
                                0x0117: "EBHSCR",
                                0x0118: "VPP_DISPATCH",
                                0x0119: "DSA_TAG_BRCM",
                                0x011a: "DSA_TAG_BRCM_PREPEND",
                                0x011b: "IEEE802_15_4_TAP",
                                0x011c: "DSA_TAG_DSA",
                                0x011d: "DSA_TAG_EDSA",
                                0x011e: "ELEE",
                                0x011f: "Z_WAVE_SERIAL",
                                0x0120: "USB_2_0",
                                0x0121: "ATSC_ALP",
                                0x0122: "ETW",
                                0x0123: "NETANALYZER_NG",
                                0x0124: "ZBOSS_NCP",
                                0x0125: "USB_2_0_LOW_SPEED",
                                0x0126: "USB_2_0_FULL_SPEED",
                                0x0127: "USB_2_0_HIGH_SPEED",
                                0x0128: "AUERSWALD_LOG",
                                0x0129: "ZWAVE_TAP",
                                0x012a: "SILABS_DEBUG_CHANNEL",
                                0x012b: "FIRA_UCI",
                                0x012c: "MDB",
                                0x012d: "DECT_NR",
                                0x012e: "EDK2_MM",
                                0x012f: "DEBUG_ONLY",
                            },
                            True,
                        )
                        block["data"]["reserved"] = self.buf.rh(2)
                        block["data"]["snap-length"] = self.buf.ru32l() if self.little else self.buf.ru32()

                        interfaces[len(interfaces)] = block["data"]["link-type"]
                    case "Enhanced Packet":
                        block["data"]["id"] = self.id
                        self.id += 1

                        block["data"]["interface-id"] = self.buf.ru32l() if self.little else self.buf.ru32()
                        temp = self.buf.ru32l() if self.little else self.buf.ru32()
                        block["data"]["timestamp"] = (temp << 32) | (self.buf.ru32l() if self.little else self.buf.ru32())
                        block["data"]["captured-packet-length"] = self.buf.ru32l() if self.little else self.buf.ru32()
                        block["data"]["original-packet-length"] = self.buf.ru32l() if self.little else self.buf.ru32()

                        self.buf.pasunit(block["data"]["captured-packet-length"])

                        match interfaces[block["data"]["interface-id"]]:
                            case "ETHERNET":
                                block["data"]["packet"] = {}
                                block["data"]["packet"]["destination-mac"] = ":".join([self.buf.rh(1) for i in range(0, 6)])
                                block["data"]["packet"]["source-mac"] = ":".join([self.buf.rh(1) for i in range(0, 6)])

                                temp = self.buf.ru16()

                                if temp <= 1500:
                                    block["data"]["packet"]["length"] = temp
                                    block["data"]["packet"]["destination-service-access-point"] = self.buf.ru8()
                                    block["data"]["packet"]["source-service-access-point"] = self.buf.ru8()
                                    block["data"]["packet"]["ctrl"] = self.buf.ru8()
                                    block["data"]["packet"]["data"] = self.buf.rh(self.buf.unit)
                                else:
                                    block["data"]["packet"]["ethertype"] = utils.unraw(
                                        temp,
                                        2,
                                        {
                                            0x0800: "IPv4",
                                            0x0806: "ARP",
                                            0x86dd: "IPv6",
                                            0x88cc: "LLDP",
                                        },
                                        True,
                                    )

                                    self.buf.pasunit(self.buf.unit if self.buf.unit is not None else 0)

                                    backup = self.buf.backup()
                                    try:
                                        match block["data"]["packet"]["ethertype"]:
                                            case "IPv4":
                                                block["data"]["packet"]["payload"] = self.read_ipv4()
                                            case "IPv6":
                                                block["data"]["packet"]["payload"] = self.read_ipv6()
                                            case "LLDP":
                                                block["data"]["packet"]["payload"] = self.read_lldp()
                                            case "ARP":
                                                block["data"]["packet"]["payload"] = self.read_arp()
                                            case _:
                                                block["data"]["packet"]["payload"] = self.buf.rh(self.buf.unit)

                                                if block["data"]["packet"]["ethertype"] not in (
                                                    "Unknown (0x88e1)",
                                                    "Unknown (0x8912)",
                                                    "Unknown (0x22e3)",
                                                ):
                                                    block["data"]["packet"]["unknown"] = True
                                    except Exception as e:
                                        if module.debug:
                                            raise e
                                        self.buf.restore(backup)
                                        block["error"] = True

                                    self.buf.sapunit()
                            case _:
                                block["data"]["packet"] = self.buf.rh(block["data"]["captured-packet-length"])

                        self.buf.sapunit()
                    case "Interface Statistics":
                        block["data"]["interface-id"] = self.buf.ru32l() if self.little else self.buf.ru32()
                        temp = self.buf.ru32l() if self.little else self.buf.ru32()
                        block["data"]["timestamp"] = (temp << 32) | (self.buf.ru32l() if self.little else self.buf.ru32())
                    case _:
                        block["unknown"] = True

                if self.buf.tell() % 4 != 0:
                    self.buf.skip(4 - self.buf.tell() % 4)

                if "unknown" not in block:
                    block["options"] = self.read_options(block["type"])
                    block["trailer-length"] = self.buf.ru32l() if self.little else self.buf.ru32()

                self.buf.sapunit()
                section["blocks"].append(block)

            self.buf.sapunit()

            meta["sections"].append(section)

        return meta
