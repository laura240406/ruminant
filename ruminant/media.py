import math
from . import utils, ruminant_profile
from .buf import Buf
from .modules import chew


class FFMpreg(object):
    """Media helper class"""

    H264_NAL_UNIT_TYPES = {
        0x00: "Unspecified",
        0x01: "Coded slice of a non-IDR picture",
        0x02: "Coded slice data partition A",
        0x03: "Coded slice data partition B",
        0x04: "Coded slice data partition C",
        0x05: "Coded slice of an IDR picture",
        0x06: "Supplemental enhancement information",
        0x07: "Sequence parameter set",
        0x08: "Picture parameter set",
        0x09: "Access unit delimiter",
        0x0a: "End of sequence",
        0x0b: "End of stream",
        0x0c: "Filler data",
        0x0d: "Sequence parameter set extension",
        0x0e: "Prefix NAL unit",
        0x0f: "Subset sequence parameter set",
        0x10: "Reserved 16",
        0x11: "Reserved 17",
        0x12: "Reserved 18",
        0x13: "Coded slice of an auxiliary coded picture without partitioning",
        0x14: "Coded slice extension",
        0x15: "Reserved 21",
        0x16: "Reserved 22",
        0x17: "Reserved 23",
        0x18: "Unspecified 24",
        0x19: "Unspecified 25",
        0x1a: "Unspecified 26",
        0x1b: "Unspecified 27",
        0x1c: "Unspecified 28",
        0x1d: "Unspecified 29",
        0x1e: "Unspecified 30",
        0x1f: "Unspecified 31",
    }
    H264_PROFILES = {
        44: "CAVLC 4:4:4 Intra",
        66: "Baseline",
        77: "Main",
        88: "Extended",
        100: "High",
        110: "High 10",
        122: "High 4:2:2",
        244: "High 4:4:4",
    }
    H265_NAL_UNIT_TYPES = {
        0x00: "TRAIL_N",
        0x01: "TRAIL_R",
        0x02: "TSA_N",
        0x03: "TSA_R",
        0x04: "STSA_N",
        0x05: "STSA_R",
        0x06: "RADL_N",
        0x07: "RADL_R",
        0x08: "RASL_N",
        0x09: "RASL_R",
        0x0a: "RSV_VCL_N10",
        0x0b: "RSV_VCL_R11",
        0x0c: "RSV_VCL_N12",
        0x0d: "RSV_VCL_R13",
        0x0e: "RSV_VCL_N14",
        0x0f: "RSV_VCL_R15",
        0x10: "BLA_W_LP",
        0x11: "BLA_W_RADL",
        0x12: "BLA_N_LP",
        0x13: "IDR_W_RADL",
        0x14: "IDR_N_LP",
        0x15: "CRA_NUT",
        0x16: "RSV_IRAP_VCL22",
        0x17: "RSV_IRAP_VCL23",
        0x18: "RSV_VCL24",
        0x19: "RSV_VCL25",
        0x1a: "RSV_VCL26",
        0x1b: "RSV_VCL27",
        0x1c: "RSV_VCL28",
        0x1d: "RSV_VCL29",
        0x1e: "RSV_VCL30",
        0x1f: "RSV_VCL31",
        0x20: "VPS_NUT",
        0x21: "SPS_NUT",
        0x22: "PPS_NUT",
        0x23: "AUD_NUT",
        0x24: "EOS_NUT",
        0x25: "EOB_NUT",
        0x26: "FD_NUT",
        0x27: "PREFIX_SEI_NUT",
        0x28: "SUFFIX_SEI_NUT",
        0x29: "RSV_NVCL41",
        0x2a: "RSV_NVCL42",
        0x2b: "RSV_NVCL43",
        0x2c: "RSV_NVCL44",
        0x2d: "RSV_NVCL45",
        0x2e: "RSV_NVCL46",
        0x2f: "RSV_NVCL47",
        0x30: "UNSPEC48",
        0x31: "UNSPEC49",
        0x32: "UNSPEC50",
        0x33: "UNSPEC51",
        0x34: "UNSPEC52",
        0x35: "UNSPEC53",
        0x36: "UNSPEC54",
        0x37: "UNSPEC55",
        0x38: "UNSPEC56",
        0x39: "UNSPEC57",
        0x3a: "UNSPEC58",
        0x3b: "UNSPEC59",
        0x3c: "UNSPEC60",
        0x3d: "UNSPEC61",
        0x3e: "UNSPEC62",
        0x3f: "UNSPEC63",
    }
    H266_NAL_UNIT_TYPES = {
        0x00: "TRAIL_NUT",
        0x01: "STSA_NUT",
        0x02: "RADL_NUT",
        0x03: "RASL_NUT",
        0x04: "RSV_VCL_4",
        0x05: "RSV_VCL_5",
        0x06: "RSV_VCL_6",
        0x07: "IDR_W_RADL",
        0x08: "IDR_N_LP",
        0x09: "CRA_NUT",
        0x0a: "GDR_NUT",
        0x0b: "RSV_IRAP_11",
        0x0c: "OPI_NUT",
        0x0d: "DCI_NUT",
        0x0e: "VPS_NUT",
        0x0f: "SPS_NUT",
        0x10: "PPS_NUT",
        0x11: "PREFIX_APS_NUT",
        0x12: "SUFFIX_APS_NUT",
        0x13: "PH_NUT",
        0x14: "AUD_NUT",
        0x15: "EOS_NUT",
        0x16: "EOB_NUT",
        0x17: "PREFIX_SEI_NUT",
        0x18: "SUFFIX_SEI_NUT",
        0x19: "FD_NUT",
        0x1a: "RSV_NVCL_26",
        0x1b: "RSV_NVCL_27",
        0x1c: "UNSPEC_28",
        0x1d: "UNSPEC_29",
        0x1e: "UNSPEC_30",
        0x1f: "UNSPEC_31",
    }
    AV1_OBU_TYPES = {
        0x00: "RESERVED",
        0x01: "SEQUENCE_HEADER",
        0x02: "TEMPORAL_DELIMITER",
        0x03: "FRAME_HEADER",
        0x04: "TILE_GROUP",
        0x05: "METADATA",
        0x06: "FRAME",
        0x07: "REDUNDANT_FRAME_HEADER",
        0x08: "TILE_LIST",
        0x09: "RESERVED",
        0x0a: "RESERVED",
        0x0b: "RESERVED",
        0x0c: "RESERVED",
        0x0d: "RESERVED",
        0x0e: "RESERVED",
        0x0f: "PADDING",
    }
    AV2_OBU_TYPES = {
        0x00: "RESERVED",
        0x01: "SEQUENCE_HEADER",
        0x02: "TEMPORAL_DELIMITER",
        0x03: "MULTI_FRAME_HEADER",
        0x04: "CLOSED_LOOP_KEY",
        0x05: "OPEN_LOOP_KEY",
        0x06: "LEADING_TILE_GROUP",
        0x07: "REGULAR_TILE_GROUP",
        0x08: "METADATA_SHORT",
        0x09: "METADATA_GROUP",
        0x0a: "SWITCH",
        0x0b: "LEADING_SEF",
        0x0c: "REGULAR_SEF",
        0x0d: "LEADING_TIP",
        0x0e: "REGULAR_TIP",
        0x0f: "BUFFER_REMOVAL_TIMING",
        0x10: "LAYER_CONFIGURATION_RECORD",
        0x11: "ATLAS_SEGMENT",
        0x12: "OPERATING_POINT_SET",
        0x13: "BRIDGE_FRAME",
        0x14: "MSDO",
        0x15: "RAS_FRAME",
        0x16: "QUANTIZATION_MATRIX",
        0x17: "FILM_GRAIN",
        0x18: "CONTENT_INTERPRETATION",
        0x19: "PADDING",
        0x1a: "RESERVED",
        0x1b: "RESERVED",
        0x1c: "RESERVED",
        0x1d: "RESERVED",
        0x1e: "RESERVED",
        0x1f: "RESERVED",
    }
    TELETEXT_TABLE = bytes.fromhex(
        "00004040202060601010505030307070"
        + "08084848282868681818585838387878"
        + "04044444242464641414545434347474"
        + "0c0c4c4c2c2c6c6c1c1c5c5c3c3c7c7c"
        + "02024242222262621212525232327272"
        + "0a0a4a4a2a2a6a6a1a1a5a5a3a3a7a7a"
        + "06064646262666661616565636367676"
        + "0e0e4e4e2e2e6e6e1e1e5e5e3e3e7e7e"
        + "01014141212161611111515131317171"
        + "09094949292969691919595939397979"
        + "05054545252565651515555535357575"
        + "0d0d4d4d2d2d6d6d1d1d5d5d3d3d7d7d"
        + "03034343232363631313535333337373"
        + "0b0b4b4b2b2b6b6b1b1b5b5b3b3b7b7b"
        + "07074747272767671717575737377777"
        + "0f0f4f4f2f2f6f6f1f1f5f5f3f3f7f7f"
    )
    # BOOK New FFMpreg constant

    @staticmethod
    def read_h264_scaling_list(buf, count):
        last_scale = 8
        next_scale = 8

        lst = []
        for i in range(0, count):
            if next_scale != 0:
                delta_scale = buf.rse()

                next_scale = (last_scale + delta_scale + 256) % 256

            lst.append(last_scale if next_scale == 0 else next_scale)
            last_scale = lst[-1]

        return lst

    @staticmethod
    def read_h264_hrd_parameters(buf):
        nal = {}
        nal["cpb-cnt-minus-one"] = buf.rue()
        nal["bit-rate-scale"] = buf.rb(4)
        nal["cpb-size-scale"] = buf.rb(4)
        nal["list"] = [
            {"bit-rate-value-minus-one": buf.rue(), "cpb-size-value-minus-one": buf.rue(), "cbr-flag": buf.rb(1)}
            for i in range(0, nal["cpb-cnt-minus-one"] + 1)
        ]
        nal["initial-cpb-removal-delay-length-minus-one"] = buf.rb(5)
        nal["cpb-removal-delay-length-minus-one"] = buf.rb(5)
        nal["dpb-output-delay-length-minus-one"] = buf.rb(5)
        nal["time-offset-length"] = buf.rb(5)

        return nal

    @staticmethod
    def read_h264_nalu(buf: Buf, slim=False, state={}) -> dict:
        """Read a H.264 NAL unit"""
        nal = {}
        nal["offset"] = buf.tell()

        buf = Buf(buf.read(buf.unit).replace(b"\x00\x00\x03", b"\x00\x00"))

        nal["length"] = buf.available()
        nal["forbidden-zero-bit"] = buf.rb(1)
        nal["ref-idc"] = buf.rb(2)
        # ISO/IEC 14496-10:2022 page 81
        nal["unit-type"] = utils.unraw(
            buf.rb(5),
            1,
            FFMpreg.H264_NAL_UNIT_TYPES,
            True,
        )

        if "seq" not in state:
            state["seq"] = {}

        if "pic" not in state:
            state["pic"] = {}

        match nal["unit-type"]:
            case "Sequence parameter set":
                # ISO/IEC 14496-10:2022 page 59\
                profile_idc = buf.ru8()
                nal["profile-idc"] = utils.unraw(
                    profile_idc,
                    1,
                    FFMpreg.H264_PROFILES,
                    True,
                )
                nal["constraint-set-flags"] = [buf.rb(1) for i in range(0, 6)]
                nal["reserved"] = buf.rb(2)
                nal["level-idc"] = buf.ru8()
                nal["seq-parameter-set-id"] = buf.rue()
                state["seq"][nal["seq-parameter-set-id"]] = {}

                if profile_idc in (
                    44,
                    83,
                    86,
                    100,
                    110,
                    118,
                    122,
                    128,
                    134,
                    135,
                    138,
                    139,
                    144,
                    244,
                ):
                    chroma_format_idc = buf.rue()
                    nal["chroma-format-idc"] = utils.unraw(
                        chroma_format_idc, 1, {0: "monochrome", 1: "4:2:0", 2: "4:2:2", 3: "4:4:4"}, True
                    )
                    state["seq"][nal["seq-parameter-set-id"]]["chroma-format-idc"] = chroma_format_idc

                    if chroma_format_idc == 3:
                        nal["separate-colour-plane-flag"] = buf.rb(1)
                        state["seq"][nal["seq-parameter-set-id"]]["separate-colour-plane-flag"] = nal[
                            "separate-colour-plane-flag"
                        ]

                    state["seq"][nal["seq-parameter-set-id"]]["chroma-array-type"] = (
                        0 if nal.get("separate-colour-plane-flag", 0) else chroma_format_idc
                    )

                    nal["bit-depth-luma-minus-eight"] = buf.rue()
                    nal["bit-depth-chroma-minus-eight"] = buf.rue()
                    nal["qpprime-y-zero-transform-bypass-flag"] = buf.rb(1)
                    nal["seq-scaling-matrix-present-flag"] = buf.rb(1)

                    if nal["seq-scaling-matrix-present-flag"]:
                        nal["seq-scaling-matrices"] = []
                        for i in range(0, 12 if chroma_format_idc == 3 else 8):
                            matrix = []
                            if buf.rb(1):
                                matrix = FFMpreg.read_h264_scaling_list(buf, 16 if i < 6 else 64)

                            nal["seq-scaling-matrices"].append(matrix)

                nal["log2-max-frame-num-minus-four"] = buf.rue()
                state["seq"][nal["seq-parameter-set-id"]]["log2-max-frame-num-minus-four"] = nal[
                    "log2-max-frame-num-minus-four"
                ]
                nal["pic-order-cnt-type"] = buf.rue()
                state["seq"][nal["seq-parameter-set-id"]]["pic-order-cnt-type"] = nal["pic-order-cnt-type"]

                if nal["pic-order-cnt-type"] == 0:
                    nal["log2-max-pic-order-cnt-lsb-minus-four"] = buf.rue()
                    state["seq"][nal["seq-parameter-set-id"]]["log2-max-pic-order-cnt-lsb-minus-four"] = nal[
                        "log2-max-pic-order-cnt-lsb-minus-four"
                    ]
                elif nal["pic-order-cnt-type"] == 1:
                    nal["delta-pic-order-always-zero-flag"] = buf.rb(1)
                    state["seq"][nal["seq-parameter-set-id"]]["delta-pic-order-always-zero-flag"] = nal[
                        "delta-pic-order-always-zero-flag"
                    ]
                    nal["offset-for-non-ref-pic"] = buf.rse()
                    nal["offset-for-top-to-bottom-field"] = buf.rse()
                    nal["num-ref-frames-in-pic-order-cnt-cycle"] = buf.rue()
                    nal["offsets-for-ref-frame"] = [buf.rse() for i in range(0, nal["num-ref-frames-in-pic-order-cnt-cycle"])]

                nal["max-num-ref-frames"] = buf.rue()
                nal["gaps-in-frame-num-value-allowed-flag"] = buf.rb(1)
                nal["pic-width-in-mbs-minus-one"] = buf.rue()
                state["seq"][nal["seq-parameter-set-id"]]["pic-width-in-mbs-minus-one"] = nal["pic-width-in-mbs-minus-one"]
                nal["pic-height-in-map-units-minus-one"] = buf.rue()
                nal["frame-mbs-only-flag"] = buf.rb(1)
                state["seq"][nal["seq-parameter-set-id"]]["frame-mbs-only-flag"] = nal["frame-mbs-only-flag"]

                if not nal["frame-mbs-only-flag"]:
                    nal["mb-adaptive-frame-field-flag"] = buf.rb(1)

                nal["direct-8x8-inference-flag"] = buf.rb(1)
                nal["frame-cropping-flag"] = buf.rb(1)

                if nal["frame-cropping-flag"]:
                    nal["frame-crop-left-offset"] = buf.rue()
                    nal["frame-crop-right-offset"] = buf.rue()
                    nal["frame-crop-top-offset"] = buf.rue()
                    nal["frame-crop-bottom-offset"] = buf.rue()

                nal["vui-parameters-present-flag"] = buf.rb(1)

                if nal["vui-parameters-present-flag"]:
                    nal["aspect-ratio-info-present-flag"] = buf.rb(1)

                    if nal["aspect-ratio-info-present-flag"]:
                        nal["aspect-ratio-idc"] = buf.rb(8)

                        if nal["aspect-ratio-idc"] == 0xff:
                            nal["sar-width"] = buf.rb(16)
                            nal["sar-height"] = buf.rb(16)

                    nal["overscan-info-present-flag"] = buf.rb(1)

                    if nal["overscan-info-present-flag"]:
                        nal["overscan-appropriate-flag"] = buf.rb(1)

                    nal["video-signal-type-present-flag"] = buf.rb(1)

                    if nal["video-signal-type-present-flag"]:
                        nal["video-format"] = buf.rb(3)
                        nal["video-full-range-flag"] = buf.rb(1)
                        nal["colour-description-present-flag"] = buf.rb(1)

                        if nal["colour-description-present-flag"]:
                            nal["colour-primaries"] = buf.rb(8)
                            nal["transfer-characteristics"] = buf.rb(8)
                            nal["matrix-coefficients"] = buf.rb(8)

                    nal["chroma-loc-info-present-flag"] = buf.rb(1)

                    if nal["chroma-loc-info-present-flag"]:
                        nal["chroma-sample-loc-type-top-field"] = buf.rue()
                        nal["chroma-sample-loc-type-bottom-field"] = buf.rue()

                    nal["timing-info-present-flag"] = buf.rb(1)

                    if nal["timing-info-present-flag"]:
                        nal["num-units-in-tick"] = buf.rb(32)
                        nal["time-scale"] = buf.rb(32)
                        nal["fixed-frame-rate-flag"] = buf.rb(1)

                    nal["nal-hrd-parameters-present-flag"] = buf.rb(1)
                    state["seq"][nal["seq-parameter-set-id"]]["nal-hrd-parameters-present-flag"] = nal[
                        "nal-hrd-parameters-present-flag"
                    ]

                    if nal["nal-hrd-parameters-present-flag"]:
                        nal["hrd-parameters"] = FFMpreg.read_h264_hrd_parameters(buf)
                        state["seq"][nal["seq-parameter-set-id"]]["hrd-parameters"] = nal["hrd-parameters"]

                    nal["vcl-hrd-parameters-present-flag"] = buf.rb(1)
                    state["seq"][nal["seq-parameter-set-id"]]["vcl-hrd-parameters-present-flag"] = nal[
                        "vcl-hrd-parameters-present-flag"
                    ]

                    if nal["vcl-hrd-parameters-present-flag"]:
                        nal["vcl-hrd-parameters"] = FFMpreg.read_h264_hrd_parameters(buf)
                        state["seq"][nal["seq-parameter-set-id"]]["vcl-hrd-parameters"] = nal["vcl-hrd-parameters"]

                    if nal["nal-hrd-parameters-present-flag"] or nal["vcl-hrd-parameters-present-flag"]:
                        nal["low-delay-hrd-flag"] = buf.rb(1)

                    nal["pic-struct-present-flag"] = buf.rb(1)
                    state["seq"][nal["seq-parameter-set-id"]]["pic-struct-present-flag"] = nal["pic-struct-present-flag"]
                    nal["bitstream-restriction-flag"] = buf.rb(1)

                    if nal["bitstream-restriction-flag"]:
                        nal["motion-vectors-over-pic-boundaries-flag"] = buf.rb(1)
                        nal["max-bytes-per-pic-denom"] = buf.rue()
                        nal["max-bits-per-mb-denom"] = buf.rue()
                        nal["log2-max-mv-length-horizontal"] = buf.rue()
                        nal["log2-max-mv-length-vertical"] = buf.rue()
                        nal["num-reorder-frames"] = buf.rue()
                        nal["max-dec-frame-buffering"] = buf.rue()

                buf.align()
            case "Picture parameter set":
                nal["pic-parameter-set-id"] = buf.rue()
                state["pic"][nal["pic-parameter-set-id"]] = {}
                nal["seq-parameter-set-id"] = buf.rue()
                state["pic"][nal["pic-parameter-set-id"]]["seq-parameter-set-id"] = nal["seq-parameter-set-id"]
                nal["entropy-coding-mode-flag"] = buf.rb(1)
                state["pic"][nal["pic-parameter-set-id"]]["entropy-coding-mode-flag"] = nal["entropy-coding-mode-flag"]
                nal["bottom-field-pic-order-in-frame-present-flag"] = buf.rb(1)
                state["pic"][nal["pic-parameter-set-id"]]["bottom-field-pic-order-in-frame-present-flag"] = nal[
                    "bottom-field-pic-order-in-frame-present-flag"
                ]
                nal["num-slice-groups-minus-one"] = buf.rue()
                state["pic"][nal["pic-parameter-set-id"]]["num-slice-groups-minus-one"] = nal["num-slice-groups-minus-one"]

                if nal["num-slice-groups-minus-one"] > 0:
                    nal["slice-group-map-type"] = buf.rue()
                    state["pic"][nal["pic-parameter-set-id"]]["slice-group-map-type"] = nal["slice-group-map-type"]

                    match nal["slice-group-map-type"]:
                        case 0:
                            nal["run-length-minus-one"] = [buf.rue() for i in range(nal["num-slice-groups-minus-one"] + 1)]
                        case 1:
                            pass
                        case 2:
                            nal["top-left-and-bottom-right"] = [
                                (buf.rue(), buf.rue()) for i in range(nal["num-slice-groups-minus-one"])
                            ]
                        case 3 | 4 | 5:
                            nal["slice-group-change-direction-flag"] = buf.rb(1)
                            nal["slice-group-change-rate-minus-one"] = buf.rue()
                            state["pic"][nal["pic-parameter-set-id"]]["slice-group-change-rate-minus-one"] = nal[
                                "slice-group-change-rate-minus-one"
                            ]
                        case 6:
                            nal["pic-size-in-map-units-minus-one"] = buf.rue()
                            v = math.ceil(math.log2(nal["num-slice-groups-minus-one"] + 1))
                            nal["slice-group-id"] = [buf.rb(v) for i in range(nal["pic-size-in-map-units-minus-one"] + 1)]

                nal["num-ref-idx-l0-default-active-minus-one"] = buf.rue()
                state["pic"][nal["pic-parameter-set-id"]]["num-ref-idx-l0-default-active-minus-one"] = nal[
                    "num-ref-idx-l0-default-active-minus-one"
                ]
                nal["num-ref-idx-l1-default-active-minus-one"] = buf.rue()
                state["pic"][nal["pic-parameter-set-id"]]["num-ref-idx-l1-default-active-minus-one"] = nal[
                    "num-ref-idx-l1-default-active-minus-one"
                ]
                nal["weighted-pred-flag"] = buf.rb(1)
                state["pic"][nal["pic-parameter-set-id"]]["weighted-pred-flag"] = nal["weighted-pred-flag"]
                nal["weighted-bipred-idc"] = buf.rb(2)
                state["pic"][nal["pic-parameter-set-id"]]["weighted-bipred-idc"] = nal["weighted-bipred-idc"]
                nal["pic-init-qp-minus26"] = buf.rse()
                nal["pic-init-qs-minus26"] = buf.rse()
                nal["chroma-qp-index-offset"] = buf.rse()
                nal["deblocking-filter-control-present-flag"] = buf.rb(1)
                state["pic"][nal["pic-parameter-set-id"]]["deblocking-filter-control-present-flag"] = nal[
                    "deblocking-filter-control-present-flag"
                ]
                nal["constrained-intra-pred-flag"] = buf.rb(1)
                nal["redundant-pic-cnt-present-flag"] = buf.rb(1)
                state["pic"][nal["pic-parameter-set-id"]]["redundant-pic-cnt-present-flag"] = nal[
                    "redundant-pic-cnt-present-flag"
                ]

                if buf.available() > 0 and not (buf._bits == 0 and buf.pu8() == 0x80):
                    nal["transform-8x8-mode-flag"] = buf.rb(1)
                    nal["pic-scaling-matrix-present-flag"] = buf.rb(1)

                    if nal["pic-scaling-matrix-present-flag"]:
                        nal["pic-scaling-matrices"] = []
                        num_matrices = 6 + (
                            (6 if state["seq"].get(nal["seq-parameter-set-id"], {}).get("chroma-format-idc") == 3 else 2)
                            * nal["transform-8x8-mode-flag"]
                        )
                        for i in range(num_matrices):
                            matrix = []
                            if buf.rb(1):
                                matrix = FFMpreg.read_h264_scaling_list(buf, 16 if i < 6 else 64)
                            nal["pic-scaling-matrices"].append(matrix)

                    nal["second-chroma-qp-index-offset"] = buf.rse()

                buf.align()
            case (
                "Coded slice of an IDR picture"
                | "Coded slice of a non-IDR picture"
                | "Coded slice of an auxiliary coded picture without partitioning"
            ):
                nal["first-mb-in-slice"] = buf.rue()
                nal["slice-type"] = buf.rue()
                nal["pic-parameter-set-id"] = buf.rue()

                seq_parameter_set_id = state["pic"].get(nal["pic-parameter-set-id"], {}).get("seq-parameter-set-id")

                if state["seq"].get(seq_parameter_set_id, {}).get("separate-colour-plane-flag"):
                    nal["colour-plane-id"] = buf.rb(2)

                nal["frame-num"] = buf.rb(
                    state["seq"].get(seq_parameter_set_id, {}).get("log2-max-frame-num-minus-four", 0) + 4
                )

                if not state["seq"].get(seq_parameter_set_id, {}).get("frame-mbs-only-flag"):
                    nal["field-pic-flag"] = buf.rb(1)

                    if nal["field-pic-flag"]:
                        nal["bottom-field-flag"] = buf.rb(1)

                if nal["unit-type"] == "Coded slice of an IDR picture":
                    nal["idr-pic-id"] = buf.rue()

                temp = state["seq"].get(seq_parameter_set_id, {}).get("pic-order-cnt-type", 0)
                if temp == 0:
                    nal["pic-order-cnt-lsb"] = buf.rb(
                        state["seq"].get(seq_parameter_set_id, {}).get("log2-max-pic-order-cnt-lsb-minus-four", 0) + 4
                    )

                    if state["pic"].get(nal["pic-parameter-set-id"], {}).get(
                        "bottom-field-pic-order-in-frame-present-flag"
                    ) and not nal.get("field-pic-flag"):
                        nal["delta-pic-order-cnt-bottom"] = buf.rse()
                if temp == 1 and not state["seq"].get(seq_parameter_set_id, {}).get("delta-pic-order-always-zero-flag"):
                    nal["delta-pic-order-cnt"] = [buf.rse()]

                    if state["pic"].get(nal["pic-parameter-set-id"], {}).get(
                        "bottom-field-pic-order-in-frame-present-flag"
                    ) and not nal.get("field-pic-flag"):
                        nal["delta-pic-order-cnt"].append(buf.rse())

                if state["pic"].get(nal["pic-parameter-set-id"], {}).get("redundant-pic-cnt-present-flag"):
                    nal["redundant-pic-cnt"] = buf.rue()

                if nal["slice-type"] % 5 == 1:
                    nal["direct-spatial-mv-pred-flag"] = buf.rb(1)

                if nal["slice-type"] % 5 in (0, 1, 3):
                    nal["num-ref-idx-active-override-flag"] = buf.rb(1)

                    if nal["num-ref-idx-active-override-flag"]:
                        nal["num-ref-idx-l0-active-minus-one"] = buf.rue()

                        if nal["slice-type"] % 5 == 1:
                            nal["num-ref-idx-l1-active-minus-one"] = buf.rue()

                if nal["slice-type"] % 5 != 2 and nal["slice-type"] % 5 != 4:
                    nal["ref-pic-list-modification-flag-l0"] = buf.rb(1)
                    if nal["ref-pic-list-modification-flag-l0"]:
                        while True:
                            nal["modification-of-pic-nums-idc"] = buf.rue()
                            if nal["modification-of-pic-nums-idc"] == 0 or nal["modification-of-pic-nums-idc"] == 1:
                                nal["abs-diff-pic-num-minus-one"] = buf.rue()
                            elif nal["modification-of-pic-nums-idc"] == 2:
                                nal["long-term-pic-num"] = buf.rue()
                            elif nal["unit-type"] == "Coded slice extension" and (
                                nal["modification-of-pic-nums-idc"] == 4 or nal["modification-of-pic-nums-idc"] == 5
                            ):
                                nal["abs-diff-view-idx-minus-one"] = buf.rue()
                            if nal["modification-of-pic-nums-idc"] == 3:
                                break
                if nal["slice-type"] % 5 == 1:
                    nal["ref-pic-list-modification-flag-l1"] = buf.rb(1)
                    if nal["ref-pic-list-modification-flag-l1"]:
                        while True:
                            nal["modification-of-pic-nums-idc"] = buf.rue()
                            if nal["modification-of-pic-nums-idc"] == 0 or nal["modification-of-pic-nums-idc"] == 1:
                                nal["abs-diff-pic-num-minus-one"] = buf.rue()
                            elif nal["modification-of-pic-nums-idc"] == 2:
                                nal["long-term-pic-num"] = buf.rue()
                            elif nal["unit-type"] == "Coded slice extension" and (
                                nal["modification-of-pic-nums-idc"] == 4 or nal["modification-of-pic-nums-idc"] == 5
                            ):
                                nal["abs-diff-view-idx-minus-one"] = buf.rue()
                            if nal["modification-of-pic-nums-idc"] == 3:
                                break

                if (
                    state["pic"].get(nal["pic-parameter-set-id"], {}).get("weighted-pred-flag", 0)
                    and nal["slice-type"] % 5 in (0, 3)
                ) or (
                    state["pic"].get(nal["pic-parameter-set-id"], {}).get("weighted-bipred-idc", 0) == 1
                    and nal["slice-type"] % 5 == 1
                ):
                    nal["luma-log2-weight-denom"] = buf.rue()
                    if state["seq"].get(seq_parameter_set_id, {}).get("chroma-array-type", 0) != 0:
                        nal["chroma-log2-weight-denom"] = buf.rue()
                    nal["luma-weight-l0-flag"] = {}
                    nal["luma-weight-l0"] = {}
                    nal["luma-offset-l0"] = {}
                    nal["chroma-weight-l0-flag"] = {}
                    nal["chroma-weight-l0"] = {}
                    nal["chroma-offset-l0"] = {}
                    for i in range(
                        0,
                        nal.get(
                            "num-ref-idx-l0-active-minus-one",
                            state["pic"].get(nal["pic-parameter-set-id"], {}).get("num-ref-idx-l0-default-active-minus-one", 0),
                        )
                        + 1,
                    ):
                        nal["luma-weight-l0-flag"][i] = buf.rb(1)
                        if nal["luma-weight-l0-flag"][i]:
                            nal["luma-weight-l0"][i] = buf.rse()
                            nal["luma-offset-l0"][i] = buf.rse()
                        if state["seq"].get(seq_parameter_set_id, {}).get("chroma-array-type", 0) != 0:
                            nal["chroma-weight-l0-flag"][i] = buf.rb(1)
                            if nal["chroma-weight-l0-flag"][i]:
                                nal["chroma-weight-l0"][i] = {}
                                nal["chroma-offset-l0"][i] = {}
                                for j in range(0, 2):
                                    nal["chroma-weight-l0"][i][j] = buf.rse()
                                    nal["chroma-offset-l0"][i][j] = buf.rse()
                    if nal["slice-type"] % 5 == 1:
                        nal["luma-weight-l1-flag"] = {}
                        nal["luma-weight-l1"] = {}
                        nal["luma-offset-l1"] = {}
                        nal["chroma-weight-l1-flag"] = {}
                        nal["chroma-weight-l1"] = {}
                        nal["chroma-offset-l1"] = {}
                        for i in range(
                            0,
                            nal.get(
                                "num-ref-idx-l1-active-minus-one",
                                state["pic"]
                                .get(nal["pic-parameter-set-id"], {})
                                .get("num-ref-idx-l1-default-active-minus-one", 0),
                            )
                            + 1,
                        ):
                            nal["luma-weight-l1-flag"][i] = buf.rb(1)
                            if nal["luma-weight-l1-flag"][i]:
                                nal["luma-weight-l1"][i] = buf.rse()
                                nal["luma-offset-l1"][i] = buf.rse()
                            if state["seq"].get(seq_parameter_set_id, {}).get("chroma-array-type", 0) != 0:
                                nal["chroma-weight-l1-flag"][i] = buf.rb(1)
                                if nal["chroma-weight-l1-flag"][i]:
                                    nal["chroma-weight-l1"][i] = {}
                                    nal["chroma-offset-l1"][i] = {}
                                    for j in range(0, 2):
                                        nal["chroma-weight-l1"][i][j] = buf.rse()
                                        nal["chroma-offset-l1"][i][j] = buf.rse()

                if nal["ref-idc"] != 0:
                    if nal["unit-type"] == "Coded slice of an IDR picture":
                        nal["no-output-of-prior-pics-flag"] = buf.rb(1)
                        nal["long-term-reference-flag"] = buf.rb(1)
                    else:
                        nal["adaptive-ref-pic-marking-mode-flag"] = buf.rb(1)
                        if nal["adaptive-ref-pic-marking-mode-flag"]:
                            nal["memory-management-control-operation"] = []
                            nal["difference-of-pic-nums-minus-one"] = {}
                            nal["long-term-pic-num"] = {}
                            nal["long-term-frame-idx"] = {}
                            nal["max-long-term-frame-idx-plus-one"] = {}
                            while True:
                                nal["memory-management-control-operation"].append(buf.rue())
                                if nal["memory-management-control-operation"][-1] in (1, 3):
                                    nal["difference-of-pic-nums-minus-one"][
                                        len(nal["memory-management-control-operation"]) - 1
                                    ] = buf.rue()
                                if nal["memory-management-control-operation"][-1] == 2:
                                    nal["long-term-pic-num"][len(nal["memory-management-control-operation"]) - 1] = buf.rue()
                                if nal["memory-management-control-operation"][-1] in (3, 6):
                                    nal["long-term-frame-idx"][len(nal["memory-management-control-operation"]) - 1] = buf.rue()
                                if nal["memory-management-control-operation"][-1] == 4:
                                    nal["max-long-term-frame-idx-plus-one"][
                                        len(nal["memory-management-control-operation"]) - 1
                                    ] = buf.rue()
                                if nal["memory-management-control-operation"][-1] == 0:
                                    break

                if state["pic"].get(nal["pic-parameter-set-id"], {}).get("entropy-coding-mode-flag", 0) and nal[
                    "slice-type"
                ] % 5 not in (2, 4):
                    nal["cabac-init-idc"] = buf.rue()

                nal["slice-qp-delta"] = buf.rse()

                if nal["slice-type"] % 5 in (3, 4):
                    if nal["slice-type"] % 5 == 3:
                        nal["sp-for-switch-flag"] = buf.rb(1)
                    nal["slice-qs-delta"] = buf.rse()

                if state["pic"].get(nal["pic-parameter-set-id"], {}).get("deblocking-filter-control-present-flag", 0):
                    nal["disable-deblocking-filter-idc"] = buf.rue()
                    if nal["disable-deblocking-filter-idc"] != 1:
                        nal["slice-alpha-c0-offset-div2"] = buf.rse()
                        nal["slice-beta-offset-div2"] = buf.rse()

                if (
                    state["pic"].get(nal["pic-parameter-set-id"], {}).get("num-slice-groups-minus-one", 0) > 0
                    and 3 <= state["pic"].get(nal["pic-parameter-set-id"], {}).get("slice-group-map-type", 0) <= 5
                ):
                    nal["slice-group-change-cycle"] = buf.rb(
                        math.ceil(
                            math.log2(
                                (
                                    (
                                        (state["seq"].get(seq_parameter_set_id, {}).get("pic-width-in-mbs-minus-one", 0) + 1)
                                        * (
                                            state["seq"]
                                            .get(seq_parameter_set_id, {})
                                            .get("pic-height-in-map-units-minus-one", 0)
                                            + 1
                                        )
                                    )
                                    / (
                                        state["pic"]
                                        .get(nal["pic-parameter-set-id"], {})
                                        .get("slice-group-change-rate-minus-one", 0)
                                        + 1
                                    )
                                )
                                + 1
                            )
                        )
                    )

                buf.align()
            case "Supplemental enhancement information":
                # BOOK New FFMpreg H.264 SEI
                typ = buf.rxu()
                length = buf.rxu()

                nal["type"] = utils.unraw(
                    typ,
                    1,
                    {
                        0x00: "buffering_period",
                        0x01: "pic_timing",
                        0x05: "user_data_unregistered",
                        0x06: "recovery_point",
                        0x2d: "frame_packing_arrangement",
                        0x89: "mastering_display_colour_volume",
                        0x90: "content_light_level_info",
                    },
                    True,
                )
                nal["length"] = length

                buf.pasunit(length)

                match nal["type"]:
                    case "user_data_unregistered":
                        nal["uuid"] = buf.ruuid()

                        match nal["uuid"]:
                            case "dc45e9bd-e6d9-48b7-962c-d820d923eeef":
                                nal["libx264-banner"] = buf.rs(buf.unit)
                            case "59948b28-11ec-45af-9675-19d41feaa94d":
                                nal["h264-vaapi-banner"] = buf.rs(buf.unit)
                            case "a4dcf53f-130a-291c-9bd6-1ac002e6bdab" | "8fbb6c74-7c3e-4f78-9f07-8cb35d3c177e":
                                nal["string"] = buf.rs(buf.unit)
                            case _:
                                nal["payload"] = buf.rh(buf.unit)
                                nal["unknown"] = True
                    case "buffering_period":
                        nal["seq-parameter-set-id"] = buf.rue()
                        sps = state["seq"].get(nal["seq-parameter-set-id"], {})

                        if sps.get("nal-hrd-parameters-present-flag"):
                            v = sps.get("hrd-parameters", {}).get("initial-cpb-removal-delay-length-minus-one", 0) + 1
                            nal["nal-initial-cpb-removal-delay-and-offset"] = [
                                (buf.rb(v), buf.rb(v))
                                for i in range(0, sps.get("hrd-parameters", {}).get("cpb-cnt-minus-one", 0) + 1)
                            ]

                        if sps.get("vcl-hrd-parameters-present-flag"):
                            v = sps.get("vcl-hrd-parameters", {}).get("initial-cpb-removal-delay-length-minus-one", 0) + 1
                            nal["vcl-initial-cpb-removal-delay-and-offset"] = [
                                (buf.rb(v), buf.rb(v))
                                for i in range(0, sps.get("vcl-hrd-parameters", {}).get("cpb-cnt-minus-one", 0) + 1)
                            ]
                    case "pic_timing":
                        sps = next(iter(state["seq"].values()), {})
                        params = sps.get("hrd-parameters", sps.get("vcl-hrd-parameters", {}))

                        if sps.get("nal-hrd-parameters-present-flag") or sps.get("vcl-hrd-parameters-present-flag"):
                            nal["cpb-removal-delay"] = buf.rb(params.get("cpb-removal-delay-length-minus-one", 0) + 1)
                            nal["dpb-output-delay"] = buf.rb(params.get("dpb-output-delay-length-minus-one", 0) + 1)
                        if sps.get("pic-struct-present-flag"):
                            nal["pic-struct"] = buf.rb(4)
                            nal["clock-ts"] = []
                            for i in range({0: 1, 1: 1, 2: 1, 3: 2, 4: 2, 5: 3, 6: 3, 7: 2, 8: 3}[nal["pic-struct"]]):
                                ts = {}
                                ts["clock-timestamp-flag"] = buf.rb(1)
                                if ts["clock-timestamp-flag"]:
                                    ts["ct-type"] = buf.rb(2)
                                    ts["nuit-field-based-flag"] = buf.rb(1)
                                    ts["counting-type"] = buf.rb(5)
                                    ts["full-timestamp-flag"] = buf.rb(1)
                                    ts["discontinuity-flag"] = buf.rb(1)
                                    ts["cnt-dropped-flag"] = buf.rb(1)
                                    ts["n-frames"] = buf.rb(8)
                                    if ts["full-timestamp-flag"]:
                                        ts["seconds-value"] = buf.rb(6)
                                        ts["minutes-value"] = buf.rb(6)
                                        ts["hours-value"] = buf.rb(5)
                                    else:
                                        ts["seconds-flag"] = buf.rb(1)
                                        if ts["seconds-flag"]:
                                            ts["seconds-value"] = buf.rb(6)
                                            ts["minutes-flag"] = buf.rb(1)
                                            if ts["minutes-flag"]:
                                                ts["minutes-value"] = buf.rb(6)
                                                ts["hours-flag"] = buf.rb(1)
                                                if ts["hours-flag"]:
                                                    ts["hours-value"] = buf.rb(5)
                                    if params.get("time-offset-length", 0) > 0:
                                        ts["time-offset"] = buf.rb(params.get("time-offset-length", 0))

                                nal["clock-ts"].append(ts)
                    case "frame_packing_arrangement":
                        nal["frame-packing-arrangement-id"] = buf.rue()
                        nal["frame-packing-arrangement-cancel-flag"] = buf.rb(1)
                        if not nal["frame-packing-arrangement-cancel-flag"]:
                            nal["frame-packing-arrangement-type"] = buf.rb(7)
                            nal["quincunx-sampling-flag"] = buf.rb(1)
                            nal["content-interpretation-type"] = buf.rb(6)
                            nal["spatial-flipping-flag"] = buf.rb(1)
                            nal["frame0-flipped-flag"] = buf.rb(1)
                            nal["field-views-flag"] = buf.rb(1)
                            nal["current-frame-is-frame0-flag"] = buf.rb(1)
                            nal["frame0-self-contained-flag"] = buf.rb(1)
                            nal["frame1-self-contained-flag"] = buf.rb(1)
                            if not nal["quincunx-sampling-flag"] and nal["frame-packing-arrangement-type"] != 5:
                                nal["frame0-grid-position-x"] = buf.rb(4)
                                nal["frame0-grid-position-y"] = buf.rb(4)
                                nal["frame1-grid-position-x"] = buf.rb(4)
                                nal["frame1-grid-position-y"] = buf.rb(4)
                            nal["frame-packing-arrangement-reserved-byte"] = buf.rb(8)
                            nal["frame-packing-arrangement-repetition-period"] = buf.rue()
                        nal["frame-packing-arrangement-extension-flag"] = buf.rb(1)
                    case "mastering_display_colour_volume":
                        nal["mdcv-display-primaries"] = [(buf.ru16(), buf.ru16()) for i in range(0, 3)]
                        nal["mdcv-white-point"] = (buf.ru16(), buf.ru16())
                        nal["mdcv-max-display-mastering-luminance"] = buf.ru32()
                        nal["mdcv-min-display-mastering-luminance"] = buf.ru32()
                    case "content_light_level_info":
                        nal["clli-max-content-light-level"] = buf.ru16()
                        nal["clli-max-pic-average-light-level"] = buf.ru16()
                    case "recovery_point":
                        nal["recovery_frame_cnt"] = buf.rue()
                        nal["exact-match-flag"] = buf.rb(1)
                        nal["broken-link-flag"] = buf.rb(1)
                        nal["changing-slice-group-idc"] = buf.rb(2)
                    case _:
                        nal["payload"] = buf.rh(buf.unit)
                        nal["unknown"] = True

                buf.sapunit()
            case "Access unit delimiter":
                nal["primary-pic-type"] = utils.unraw(
                    buf.rb(3),
                    1,
                    {
                        0x00: "2/7",
                        0x01: "0/2/5/7",
                        0x02: "0/1/2/5/6/7",
                        0x03: "4/9",
                        0x04: "3/4/8/9",
                        0x05: "2/4/7/9",
                        0x06: "0/2/3/4/5/7/8/9",
                        0x07: "0/1/2/3/4/5/6/7/8/9",
                    },
                    True,
                )
                buf.align()
            case _:
                if not slim:
                    nal["payload"] = buf.rh(buf.unit)
                nal["unknown"] = True

        return nal

    @staticmethod
    def read_h265_profile_tier_level(buf, profile_present_flag, max_num_sub_layers_minus_one):
        nal = {}

        if profile_present_flag:
            nal["general-profile-space"] = buf.rb(2)
            nal["general-tier-flag"] = buf.rb(1)
            nal["general-profile-idc"] = buf.rb(5)
            nal["general-profile-compatibility-flags"] = buf.rb(32)
            nal["general-progressive-source-flag"] = buf.rb(1)
            nal["general-interlaced-source-flag"] = buf.rb(1)
            nal["general-non-packed-constraint-flag"] = buf.rb(1)
            nal["general-frame-only-constraint-flag"] = buf.rb(1)

            if (
                nal["general-profile-idc"] in (4, 5, 6, 7, 8, 9, 10, 11)
                or nal["general-profile-compatibility-flags"] & 0x0ff00000
            ):
                nal["general-max-12bit-constraint-flag"] = buf.rb(1)
                nal["general-max-10bit-constraint-flag"] = buf.rb(1)
                nal["general-max-8bit-constraint-flag"] = buf.rb(1)
                nal["general-max-422chroma-constraint-flag"] = buf.rb(1)
                nal["general-max-420chroma-constraint-flag"] = buf.rb(1)
                nal["general-max-monochrome-constraint-flag"] = buf.rb(1)
                nal["general-intra-constraint-flag"] = buf.rb(1)
                nal["general-one-picture-only-constraint-flag"] = buf.rb(1)
                nal["general-lower-bit-rate-constraint-flag"] = buf.rb(1)
                nal["general-reserved-zero-34bits"] = buf.rb(34)
            else:
                nal["general-reserved-zero-43bits"] = buf.rb(43)

            if nal["general-profile-idc"] in (1, 2, 3, 4, 5) or nal["general-profile-compatibility-flags"] & 0x7c000000:
                nal["general-inbld-flag"] = buf.rb(1)
            else:
                nal["general-reserved-zero-bit"] = buf.rb(1)

        nal["general-level-idc"] = buf.rb(8)

        nal["sub-layer-profile-level-present-flags"] = [(buf.rb(1), buf.rb(1)) for i in range(0, max_num_sub_layers_minus_one)]

        if max_num_sub_layers_minus_one > 0:
            nal["reserved-zero-2bits"] = buf.rb(2 * (8 - max_num_sub_layers_minus_one))

        nal["sub-layers"] = []

        for i in range(0, max_num_sub_layers_minus_one):
            sub = {}
            if nal["sub-layer-profile-level-present-flags"][i][0]:
                sub["sub-layer-profile-space"] = buf.rb(2)
                sub["sub-layer-tier-flag"] = buf.rb(1)
                sub["sub-layer-profile-idc"] = buf.rb(5)
                sub["sub-layer-profile-compatibility-flags"] = buf.rb(32)
                sub["sub-layer-progressive-source-flag"] = buf.rb(1)
                sub["sub-layer-interlaced-source-flag"] = buf.rb(1)
                sub["sub-layer-non-packed-constraint-flag"] = buf.rb(1)
                sub["sub-layer-frame-only-constraint-flag"] = buf.rb(1)

                if (
                    sub["sub-layer-profile-idc"] in (4, 5, 6, 7, 8, 9, 10, 11)
                    or sub["sub-layer-profile-compatibility-flags"] & 0x0ff00000
                ):
                    sub["sub-layer-max-12bit-constraint-flag"] = buf.rb(1)
                    sub["sub-layer-max-10bit-constraint-flag"] = buf.rb(1)
                    sub["sub-layer-max-8bit-constraint-flag"] = buf.rb(1)
                    sub["sub-layer-max-422chroma-constraint-flag"] = buf.rb(1)
                    sub["sub-layer-max-420chroma-constraint-flag"] = buf.rb(1)
                    sub["sub-layer-max-monochrome-constraint-flag"] = buf.rb(1)
                    sub["sub-layer-intra-constraint-flag"] = buf.rb(1)
                    sub["sub-layer-one-picture-only-constraint-flag"] = buf.rb(1)
                    sub["sub-layer-lower-bit-rate-constraint-flag"] = buf.rb(1)
                    sub["sub-layer-reserved-zero-34bits"] = buf.rb(34)
                else:
                    sub["sub-layer-reserved-zero-43bits"] = buf.rb(43)

                if sub["sub-layer-profile-idc"] in (1, 2, 3, 4, 5) or sub["sub-layer-profile-compatibility-flags"] & 0x7c000000:
                    sub["sub-layer-inbld-flag"] = buf.rb(1)
                else:
                    sub["sub-layer-reserved-zero-bit"] = buf.rb(1)

            if nal["sub-layer-profile-level-present-flags"][i][1]:
                sub["sub-layer-level-idc"] = buf.rb(8)

            nal["sub-layers"].append(sub)

        return nal

    @staticmethod
    def read_h265_hrd_parameters(buf, cprms_present_flag, max_sub_layers_minus_one):
        nal = {}

        if cprms_present_flag:
            nal["nal-hrd-parameters-present-flag"] = buf.rb(1)
            nal["vcl-hrd-parameters-present-flag"] = buf.rb(1)

            if nal["nal-hrd-parameters-present-flag"] or nal["vcl-hrd-parameters-present-flag"]:
                nal["sub-pic-hrd-params-present-flag"] = buf.rb(1)

                if nal["sub-pic-hrd-params-present-flag"]:
                    nal["tick-divisor-minus2"] = buf.rb(8)
                    nal["du-cpb-removal-delay-increment-length-minus-one"] = buf.rb(5)
                    nal["sub-pic-cpb-params-in-pic-timing-sei-flag"] = buf.rb(1)
                    nal["dpb-output-delay-du-length-minus-one"] = buf.rb(5)

                nal["bit-rate-scale"] = buf.rb(4)
                nal["cpb-size-scale"] = buf.rb(4)

                if nal.get("sub-pic-hrd-params-present-flag"):
                    nal["cpb-size-du-scale"] = buf.rb(4)

                nal["initial-cpb-removal-delay-length-minus-one"] = buf.rb(5)
                nal["au-cpb-removal-delay-length-minus-one"] = buf.rb(5)
                nal["dpb-output-delay-length-minus-one"] = buf.rb(5)

        for i in range(max_sub_layers_minus_one + 1):
            if "fixed-pic-rate-general-flag" not in nal:
                nal["fixed-pic-rate-general-flag"] = {}
            nal["fixed-pic-rate-general-flag"][i] = buf.rb(1)

            if not nal["fixed-pic-rate-general-flag"][i]:
                if "fixed-pic-rate-within-cvs-flag" not in nal:
                    nal["fixed-pic-rate-within-cvs-flag"] = {}
                nal["fixed-pic-rate-within-cvs-flag"][i] = buf.rb(1)

            if nal.get("fixed-pic-rate-within-cvs-flag", {}).get(i, nal["fixed-pic-rate-general-flag"][i]):
                if "elemental-duration-in-tc-minus-one" not in nal:
                    nal["elemental-duration-in-tc-minus-one"] = {}
                nal["elemental-duration-in-tc-minus-one"][i] = buf.rue()
            else:
                if "low-delay-hrd-flag" not in nal:
                    nal["low-delay-hrd-flag"] = {}
                nal["low-delay-hrd-flag"][i] = buf.rb(1)

            if not nal.get("low-delay-hrd-flag", {}).get(i, 0):
                if "cpb-cnt-minus-one" not in nal:
                    nal["cpb-cnt-minus-one"] = {}
                nal["cpb-cnt-minus-one"][i] = buf.rue()

            if nal.get("nal-hrd-parameters-present-flag"):
                for j in range(nal.get("cpb-cnt-minus-one", {}).get(i, 0) + 1):
                    if "bit-rate-value-minus-one" not in nal:
                        nal["bit-rate-value-minus-one"] = {}
                    nal["bit-rate-value-minus-one"][j] = buf.rue()

                    if "cpb-size-value-minus-one" not in nal:
                        nal["cpb-size-value-minus-one"] = {}
                    nal["cpb-size-value-minus-one"][j] = buf.rue()

                    if nal.get("sub-pic-hrd-params-present-flag"):
                        if "cpb-size-du-value-minus-one" not in nal:
                            nal["cpb-size-du-value-minus-one"] = {}
                        nal["cpb-size-du-value-minus-one"][j] = buf.rue()

                        if "bit-rate-du-value-minus-one" not in nal:
                            nal["bit-rate-du-value-minus-one"] = {}
                        nal["bit-rate-du-value-minus-one"][j] = buf.rue()

                    if "cbr-flag" not in nal:
                        nal["cbr-flag"] = {}
                    nal["cbr-flag"][j] = buf.rb(1)

            if nal.get("vcl-hrd-parameters-present-flag"):
                for j in range(nal.get("cpb-cnt-minus-one", {}).get(i, 0) + 1):
                    if "bit-rate-value-minus-one" not in nal:
                        nal["bit-rate-value-minus-one"] = {}
                    nal["bit-rate-value-minus-one"][j] = buf.rue()

                    if "cpb-size-value-minus-one" not in nal:
                        nal["cpb-size-value-minus-one"] = {}
                    nal["cpb-size-value-minus-one"][j] = buf.rue()

                    if nal.get("sub-pic-hrd-params-present-flag"):
                        if "cpb-size-du-value-minus-one" not in nal:
                            nal["cpb-size-du-value-minus-one"] = {}
                        nal["cpb-size-du-value-minus-one"][j] = buf.rue()

                        if "bit-rate-du-value-minus-one" not in nal:
                            nal["bit-rate-du-value-minus-one"] = {}
                        nal["bit-rate-du-value-minus-one"][j] = buf.rue()

                    if "cbr-flag" not in nal:
                        nal["cbr-flag"] = {}
                    nal["cbr-flag"][j] = buf.rb(1)

        return nal

    @staticmethod
    def read_h265_scaling_list(buf: Buf) -> dict:
        nal: dict = {}
        nal["scaling-list-pred-mode-flag"] = [[0] * 6 for _ in range(4)]
        nal["scaling-list-pred-matrix-id-delta"] = [[0] * 6 for _ in range(4)]
        nal["scaling-list-dc-coef-minus-eight"] = [[0] * 6 for _ in range(2)]
        nal["scaling-list-delta-coef"] = []
        nal["scaling-list"] = [[[0] * 64 for _ in range(6)] for _ in range(4)]

        for size_id in range(0, 4):
            matrix_id = 0
            while matrix_id < 6:
                nal["scaling-list-pred-mode-flag"][size_id][matrix_id] = buf.rb(1)
                if not nal["scaling-list-pred-mode-flag"][size_id][matrix_id]:
                    nal["scaling-list-pred-matrix-id-delta"][size_id][matrix_id] = buf.rue()
                else:
                    next_coef = 8
                    coef_num = min(64, 1 << (4 + (size_id << 1)))
                    if size_id > 1:
                        nal["scaling-list-dc-coef-minus-eight"][size_id - 2][matrix_id] = buf.rse()
                        next_coef = nal["scaling-list-dc-coef-minus-eight"][size_id - 2][matrix_id] + 8
                    for i in range(coef_num):
                        delta = buf.rse()
                        nal["scaling-list-delta-coef"].append(delta)
                        next_coef = (next_coef + delta + 256) % 256
                        nal["scaling-list"][size_id][matrix_id][i] = next_coef
                matrix_id += 3 if size_id == 3 else 1

        return nal

    @staticmethod
    def read_h265_st_ref_pic_set(
        buf: Buf, st_rps_idx: int, num_short_term_ref_pic_sets: int, num_delta_pocs: list[int]
    ) -> dict:
        rps: dict = {}
        inter_pred = 0
        if st_rps_idx != 0:
            inter_pred = buf.rb(1)
        rps["inter-ref-pic-set-prediction-flag"] = inter_pred

        if inter_pred:
            delta_idx_minus1 = 0
            if st_rps_idx == num_short_term_ref_pic_sets:
                delta_idx_minus1 = buf.rue()
                rps["delta-idx-minus-one"] = delta_idx_minus1
            ref_rps_idx = st_rps_idx - (delta_idx_minus1 + 1)
            rps["delta-rps-sign"] = buf.rb(1)
            rps["abs-delta-rps-minus-one"] = buf.rue()
            ref_count = num_delta_pocs[ref_rps_idx] if 0 <= ref_rps_idx < len(num_delta_pocs) else 0
            used_by_curr = []
            use_delta = []
            for _ in range(0, ref_count + 1):
                u_curr = buf.rb(1)
                used_by_curr.append(u_curr)
                u_delta = 0 if u_curr else buf.rb(1)
                use_delta.append(u_delta)
            rps["used-by-curr-pic-flag"] = used_by_curr
            rps["use-delta-flag"] = use_delta
            rps["num-delta-pocs"] = sum(1 for k in range(0, ref_count + 1) if used_by_curr[k] or use_delta[k])
        else:
            num_neg = buf.rue()
            num_pos = buf.rue()
            rps["num-negative-pics"] = num_neg
            rps["num-positive-pics"] = num_pos
            rps["num-delta-pocs"] = num_neg + num_pos
            rps["delta-poc-s0-minus-one"] = []
            rps["used-by-curr-pic-s0-flag"] = []
            for _ in range(0, num_neg):
                rps["delta-poc-s0-minus-one"].append(buf.rue())
                rps["used-by-curr-pic-s0-flag"].append(buf.rb(1))
            rps["delta-poc-s1-minus-one"] = []
            rps["used-by-curr-pic-s1-flag"] = []
            for _ in range(0, num_pos):
                rps["delta-poc-s1-minus-one"].append(buf.rue())
                rps["used-by-curr-pic-s1-flag"].append(buf.rb(1))

        return rps

    @staticmethod
    def read_h265_pred_weight_table(
        buf: Buf, slice_type: int, chroma_array_type: int, num_ref_l0: int, num_ref_l1: int
    ) -> dict:
        wt: dict = {}
        wt["luma-log2-weight-denom"] = buf.rue()
        if chroma_array_type != 0:
            wt["delta-chroma-log2-weight-denom"] = buf.rse()

        def read_list(count: int) -> dict:
            entry: dict = {}
            luma_flags = [buf.rb(1) for _ in range(0, count + 1)]
            entry["luma-weight-flags"] = luma_flags
            chroma_flags = [buf.rb(1) for _ in range(0, count + 1)] if chroma_array_type != 0 else [0] * (count + 1)
            if chroma_array_type != 0:
                entry["chroma-weight-flags"] = chroma_flags
            entry["entries"] = []
            for i in range(0, count + 1):
                item: dict = {}
                if luma_flags[i]:
                    item["delta-luma-weight"] = buf.rse()
                    item["luma-offset"] = buf.rse()
                if chroma_flags[i]:
                    item["chroma"] = [{"delta-weight": buf.rse(), "delta-offset": buf.rse()} for _ in range(0, 2)]
                entry["entries"].append(item)
            return entry

        wt["l0"] = read_list(num_ref_l0)
        if slice_type == 0:  # B slice
            wt["l1"] = read_list(num_ref_l1)
        return wt

    @staticmethod
    def read_h265_nalu(buf: Buf, state={}) -> dict:
        """Read a H.265 NAL unit"""
        nal = {}
        nal["offset"] = buf.tell()

        buf = Buf(buf.read(buf.unit).replace(b"\x00\x00\x03", b"\x00\x00"))

        nal["length"] = buf.available()
        nal["forbidden-zero-bit"] = buf.rb(1)
        unit_type_raw = buf.rb(6)
        nal["unit-type"] = utils.unraw(
            unit_type_raw,
            1,
            FFMpreg.H265_NAL_UNIT_TYPES,
            True,
        )
        nal["nuh-layer-id"] = buf.rb(6)
        nal["nuh-temporal-id-plus-one"] = buf.rb(3)

        if "vps" not in state:
            state["vps"] = {}
        if "sps" not in state:
            state["sps"] = {}
        if "pps" not in state:
            state["pps"] = {}

        # BOOK New FFMpreg H.265 NAL
        match nal["unit-type"]:
            case "PREFIX_SEI_NUT" | "SUFFIX_SEI_NUT":
                nal["seis"] = []

                while buf.available() > 1:
                    typ = buf.rxu()
                    length = buf.rxu()

                    sei = {}
                    sei["type"] = utils.unraw(
                        typ,
                        1,
                        {
                            0x00: "buffering_period",
                            0x01: "pic_timing",
                            0x04: "user_data_registered_itu_t_t35",
                            0x05: "user_data_unregistered",
                            0x06: "recovery_point",
                            0x80: "structure_of_picture_info",
                            0x81: "active_parameter_sets",
                            0x84: "decoded_picture_hash",
                            0x89: "mastering_display_colour_volume",
                            0x90: "content_light_level_info",
                        },
                        True,
                    )
                    sei["length"] = length

                    buf.pasunit(length)

                    match sei["type"]:
                        case "user_data_unregistered":
                            sei["uuid"] = buf.ruuid()

                            match sei["uuid"]:
                                case "2ca2de09-b517-47db-bb55-a4fe7fc2fc4e":
                                    sei["string"] = buf.rs(buf.unit)
                                case _:
                                    sei["payload"] = buf.rh(buf.unit)
                        case "recovery_point":
                            sei["recovery-poc-cnt"] = buf.rse()
                            sei["exact-match-flag"] = buf.rb(1)
                            sei["broken-link-flag"] = buf.rb(1)
                        case "decoded_picture_hash":
                            sei["hash-type"] = utils.unraw(buf.ru8(), 1, {0: "MD5", 1: "CRC", 2: "Checksum"}, True)
                            sei["payload"] = buf.rh(max(0, (buf.unit if buf.unit is not None else buf.available())))
                        case "mastering_display_colour_volume":
                            sei["display-primaries"] = [(buf.ru16(), buf.ru16()) for i in range(0, 3)]
                            sei["white-point"] = (buf.ru16(), buf.ru16())
                            sei["max-display-mastering-luminance"] = buf.ru32()
                            sei["min-display-mastering-luminance"] = buf.ru32()
                        case "content_light_level_info":
                            sei["max-content-light-level"] = buf.ru16()
                            sei["max-pic-average-light-level"] = buf.ru16()
                        case _:
                            sei["payload"] = buf.rh(min(buf.unit if buf.unit is not None else 2**64, buf.available()))
                            sei["unknown"] = True

                    buf.align()
                    buf.sapunit()

                    nal["seis"].append(sei)
            case "AUD_NUT":
                nal["pic-type"] = utils.unraw(buf.rb(3), 1, {0x00: "I", 0x01: "P/I", 0x02: "B/P/I"}, True)
                buf.align()
            case "EOS_NUT" | "EOB_NUT" | "FD_NUT":
                pass
            case "VPS_NUT":
                nal["video-parameter-set-id"] = buf.rb(4)
                nal["base-layer-internal-flag"] = buf.rb(1)
                nal["base-layer-available-flag"] = buf.rb(1)
                nal["max-layers-minus-one"] = buf.rb(6)
                nal["max-sub-layers-minus-one"] = buf.rb(3)
                nal["temporal-id-nesting-flag"] = buf.rb(1)
                nal["reserved"] = buf.ru16()
                nal["profile-tier-level"] = FFMpreg.read_h265_profile_tier_level(buf, 1, nal["max-sub-layers-minus-one"])
                nal["sub-layer-ordering-info-present-flag"] = buf.rb(1)
                nal["sub-layer-ordering-infos"] = [
                    {
                        "max-dec-pic-buffering-minus-one": buf.rue(),
                        "max-num-reorder-pics": buf.rue(),
                        "max-latency-increase-plus1": buf.rue(),
                    }
                    for i in range(0, nal["max-sub-layers-minus-one"] + 1 if nal["sub-layer-ordering-info-present-flag"] else 1)
                ]
                nal["max-layer-id"] = buf.rb(6)
                nal["num-layer-sets-minus-one"] = buf.rue()
                nal["layer-id-included-flags"] = [
                    buf.rb(nal["max-layer-id"] + 1) for i in range(0, nal["num-layer-sets-minus-one"])
                ]
                nal["timing-info-present-flag"] = buf.rb(1)

                if nal["timing-info-present-flag"]:
                    nal["num-units-in-tick"] = buf.rb(32)
                    nal["time-scale"] = buf.rb(32)
                    nal["poc-proportional-to-timing-flag"] = buf.rb(1)

                    if nal["poc-proportional-to-timing-flag"]:
                        nal["num-ticks-poc-diff-one-minus-one"] = buf.rue()

                    nal["num-hrd-parameters"] = buf.rue()

                    nal["hrd-parameters"] = []
                    for i in range(0, nal["num-hrd-parameters"]):
                        hrd = {}
                        hrd["hrd-layer-set-idx"] = buf.rue()

                        if i > 0:
                            hrd["cprms-present-flag"] = buf.rb(1)

                        hrd |= FFMpreg.read_h265_hrd_parameters(
                            buf, hrd.get("cprms-present-flag", 1), nal["max-sub-layers-minus-one"]
                        )
                        nal["hrd-parameters"].append(hrd)

                nal["extension-flag"] = buf.rb(1)
                if nal["extension-flag"]:
                    i = buf.rb(buf.available() * 8 - buf._bits)

                    while i and not i & 1:
                        i >>= 1

                    nal["extension-data-flag"] = i >> 1

                buf.align()
                state["vps"][nal["video-parameter-set-id"]] = {
                    "max-sub-layers-minus-one": nal["max-sub-layers-minus-one"],
                }
            case "SPS_NUT":
                nal["sps-video-parameter-set-id"] = buf.rb(4)
                nal["sps-max-sub-layers-minus-one"] = buf.rb(3)
                nal["sps-temporal-id-nesting-flag"] = buf.rb(1)
                nal["profile-tier-level"] = FFMpreg.read_h265_profile_tier_level(buf, 1, nal["sps-max-sub-layers-minus-one"])
                nal["sps-seq-parameter-set-id"] = buf.rue()
                nal["chroma-format-idc"] = buf.rue()
                if nal["chroma-format-idc"] == 3:
                    nal["separate-colour-plane-flag"] = buf.rb(1)
                nal["pic-width-in-luma-samples"] = buf.rue()
                nal["pic-height-in-luma-samples"] = buf.rue()
                nal["conformance-window-flag"] = buf.rb(1)
                if nal["conformance-window-flag"]:
                    nal["conf-win-left-offset"] = buf.rue()
                    nal["conf-win-right-offset"] = buf.rue()
                    nal["conf-win-top-offset"] = buf.rue()
                    nal["conf-win-bottom-offset"] = buf.rue()
                nal["bit-depth-luma-minus-eight"] = buf.rue()
                nal["bit-depth-chroma-minus-eight"] = buf.rue()
                nal["log2-max-pic-order-cnt-lsb-minus-four"] = buf.rue()
                nal["sps-sub-layer-ordering-info-present-flag"] = buf.rb(1)
                nal["sps-max-dec-pic-buffering-minus-one"] = [0] * (nal["sps-max-sub-layers-minus-one"] + 1)
                nal["sps-max-num-reorder-pics"] = [0] * (nal["sps-max-sub-layers-minus-one"] + 1)
                nal["sps-max-latency-increase-plus1"] = [0] * (nal["sps-max-sub-layers-minus-one"] + 1)
                for i in range(
                    0 if nal["sps-sub-layer-ordering-info-present-flag"] else nal["sps-max-sub-layers-minus-one"],
                    nal["sps-max-sub-layers-minus-one"] + 1,
                ):
                    nal["sps-max-dec-pic-buffering-minus-one"][i] = buf.rue()
                    nal["sps-max-num-reorder-pics"][i] = buf.rue()
                    nal["sps-max-latency-increase-plus1"][i] = buf.rue()
                nal["log2-min-luma-coding-block-size-minus3"] = buf.rue()
                nal["log2-diff-max-min-luma-coding-block-size"] = buf.rue()
                nal["log2-min-luma-transform-block-size-minus2"] = buf.rue()
                nal["log2-diff-max-min-luma-transform-block-size"] = buf.rue()
                nal["max-transform-hierarchy-depth-inter"] = buf.rue()
                nal["max-transform-hierarchy-depth-intra"] = buf.rue()
                nal["scaling-list-enabled-flag"] = buf.rb(1)
                if nal["scaling-list-enabled-flag"]:
                    nal["sps-scaling-list-data-present-flag"] = buf.rb(1)
                    if nal["sps-scaling-list-data-present-flag"]:
                        nal["scaling-list"] = FFMpreg.read_h265_scaling_list(buf)
                nal["amp-enabled-flag"] = buf.rb(1)
                nal["sample-adaptive-offset-enabled-flag"] = buf.rb(1)
                nal["pcm-enabled-flag"] = buf.rb(1)
                if nal["pcm-enabled-flag"]:
                    nal["pcm-sample-bit-depth-luma-minus-one"] = buf.rb(4)
                    nal["pcm-sample-bit-depth-chroma-minus-one"] = buf.rb(4)
                    nal["log2-min-pcm-luma-coding-block-size-minus3"] = buf.rue()
                    nal["log2-diff-max-min-pcm-luma-coding-block-size"] = buf.rue()
                    nal["pcm-loop-filter-disabled-flag"] = buf.rb(1)
                nal["num-short-term-ref-pic-sets"] = buf.rue()
                nal["inter-ref-pic-set-prediction-flag"] = [0] * nal["num-short-term-ref-pic-sets"]
                nal["delta-idx-minus-one"] = [0] * (nal["num-short-term-ref-pic-sets"] + 1)
                nal["delta-rps-sign"] = [0] * nal["num-short-term-ref-pic-sets"]
                nal["abs-delta-rps-minus-one"] = [0] * nal["num-short-term-ref-pic-sets"]
                nal["used-by-curr-pic-flag"] = []
                nal["use-delta-flag"] = []
                nal["num-negative-pics"] = [0] * nal["num-short-term-ref-pic-sets"]
                nal["num-positive-pics"] = [0] * nal["num-short-term-ref-pic-sets"]
                nal["delta-poc-s0-minus-one"] = []
                nal["used-by-curr-pic-s0-flag"] = []
                nal["delta-poc-s1-minus-one"] = []
                nal["used-by-curr-pic-s1-flag"] = []
                num_delta_pocs = [0] * nal["num-short-term-ref-pic-sets"]
                for st_rps_idx in range(0, nal["num-short-term-ref-pic-sets"]):
                    if st_rps_idx != 0:
                        nal["inter-ref-pic-set-prediction-flag"][st_rps_idx] = buf.rb(1)
                    if nal["inter-ref-pic-set-prediction-flag"][st_rps_idx]:
                        if st_rps_idx == nal["num-short-term-ref-pic-sets"]:
                            nal["delta-idx-minus-one"][st_rps_idx] = buf.rue()
                        ref_rps_idx = st_rps_idx - (nal["delta-idx-minus-one"][st_rps_idx] + 1)
                        nal["delta-rps-sign"][st_rps_idx] = buf.rb(1)
                        nal["abs-delta-rps-minus-one"][st_rps_idx] = buf.rue()
                        used_by_curr = []
                        use_delta = []
                        for j in range(0, num_delta_pocs[ref_rps_idx] + 1):
                            u_curr = buf.rb(1)
                            used_by_curr.append(u_curr)
                            u_delta = 0
                            if not u_curr:
                                u_delta = buf.rb(1)
                            use_delta.append(u_delta)
                        nal["used-by-curr-pic-flag"].append(used_by_curr)
                        nal["use-delta-flag"].append(use_delta)
                        num_delta_pocs[st_rps_idx] = sum(
                            1 for k in range(0, num_delta_pocs[ref_rps_idx] + 1) if used_by_curr[k] or use_delta[k]
                        )
                    else:
                        nal["num-negative-pics"][st_rps_idx] = buf.rue()
                        nal["num-positive-pics"][st_rps_idx] = buf.rue()
                        num_delta_pocs[st_rps_idx] = nal["num-negative-pics"][st_rps_idx] + nal["num-positive-pics"][st_rps_idx]
                        d_poc_s0 = []
                        u_s0 = []
                        for i in range(0, nal["num-negative-pics"][st_rps_idx]):
                            d_poc_s0.append(buf.rue())
                            u_s0.append(buf.rb(1))
                        nal["delta-poc-s0-minus-one"].append(d_poc_s0)
                        nal["used-by-curr-pic-s0-flag"].append(u_s0)
                        d_poc_s1 = []
                        u_s1 = []
                        for i in range(0, nal["num-positive-pics"][st_rps_idx]):
                            d_poc_s1.append(buf.rue())
                            u_s1.append(buf.rb(1))
                        nal["delta-poc-s1-minus-one"].append(d_poc_s1)
                        nal["used-by-curr-pic-s1-flag"].append(u_s1)
                nal["long-term-ref-pics-present-flag"] = buf.rb(1)
                if nal["long-term-ref-pics-present-flag"]:
                    nal["num-long-term-ref-pics-sps"] = buf.rue()
                    nal["lt-ref-pic-poc-lsb-sps"] = [0] * nal["num-long-term-ref-pics-sps"]
                    nal["used-by-curr-pic-lt-sps-flag"] = [0] * nal["num-long-term-ref-pics-sps"]
                    for i in range(0, nal["num-long-term-ref-pics-sps"]):
                        nal["lt-ref-pic-poc-lsb-sps"][i] = buf.rb(nal["log2-max-pic-order-cnt-lsb-minus-four"] + 4)
                        nal["used-by-curr-pic-lt-sps-flag"][i] = buf.rb(1)
                nal["sps-temporal-mvp-enabled-flag"] = buf.rb(1)
                nal["strong-intra-smoothing-enabled-flag"] = buf.rb(1)
                nal["vui-parameters-present-flag"] = buf.rb(1)
                if nal["vui-parameters-present-flag"]:
                    nal["aspect-ratio-info-present-flag"] = buf.rb(1)
                    if nal["aspect-ratio-info-present-flag"]:
                        nal["aspect-ratio-idc"] = buf.rb(8)
                        if nal["aspect-ratio-idc"] == 255:
                            nal["sar-width"] = buf.rb(16)
                            nal["sar-height"] = buf.rb(16)
                    nal["overscan-info-present-flag"] = buf.rb(1)
                    if nal["overscan-info-present-flag"]:
                        nal["overscan-appropriate-flag"] = buf.rb(1)
                    nal["video-signal-type-present-flag"] = buf.rb(1)
                    if nal["video-signal-type-present-flag"]:
                        nal["video-format"] = buf.rb(3)
                        nal["video-full-range-flag"] = buf.rb(1)
                        nal["colour-description-present-flag"] = buf.rb(1)
                        if nal["colour-description-present-flag"]:
                            nal["colour-primaries"] = buf.rb(8)
                            nal["transfer-characteristics"] = buf.rb(8)
                            nal["matrix-coeffs"] = buf.rb(8)
                    nal["chroma-loc-info-present-flag"] = buf.rb(1)
                    if nal["chroma-loc-info-present-flag"]:
                        nal["chroma-sample-loc-type-top-field"] = buf.rue()
                        nal["chroma-sample-loc-type-bottom-field"] = buf.rue()
                    nal["neutral-chroma-indication-flag"] = buf.rb(1)
                    nal["field-seq-flag"] = buf.rb(1)
                    nal["frame-field-info-present-flag"] = buf.rb(1)
                    nal["default-display-window-flag"] = buf.rb(1)
                    if nal["default-display-window-flag"]:
                        nal["def-disp-win-left-offset"] = buf.rue()
                        nal["def-disp-win-right-offset"] = buf.rue()
                        nal["def-disp-win-top-offset"] = buf.rue()
                        nal["def-disp-win-bottom-offset"] = buf.rue()
                    nal["vui-timing-info-present-flag"] = buf.rb(1)
                    if nal["vui-timing-info-present-flag"]:
                        nal["vui-num-units-in-tick"] = buf.rb(32)
                        nal["vui-time-scale"] = buf.rb(32)
                        nal["vui-poc-proportional-to-timing-flag"] = buf.rb(1)
                        if nal["vui-poc-proportional-to-timing-flag"]:
                            nal["vui-num-ticks-poc-diff-one-minus-one"] = buf.rue()
                        nal["vui-hrd-parameters-present-flag"] = buf.rb(1)
                        if nal["vui-hrd-parameters-present-flag"]:
                            nal["vui-hrd-parameters"] = FFMpreg.read_h265_hrd_parameters(
                                buf, 1, nal["sps-max-sub-layers-minus-one"]
                            )
                    nal["bitstream-restriction-flag"] = buf.rb(1)
                    if nal["bitstream-restriction-flag"]:
                        nal["tiles-fixed-structure-flag"] = buf.rb(1)
                        nal["motion-vectors-over-pic-boundaries-flag"] = buf.rb(1)
                        nal["restricted-ref-pic-lists-flag"] = buf.rb(1)
                        nal["min-spatial-segmentation-idc"] = buf.rue()
                        nal["max-bytes-per-pic-denom"] = buf.rue()
                        nal["max-bits-per-min-cu-denom"] = buf.rue()
                        nal["log2-max-mv-length-horizontal"] = buf.rue()
                        nal["log2-max-mv-length-vertical"] = buf.rue()
                nal["sps-extension-present-flag"] = buf.rb(1)
                if nal["sps-extension-present-flag"]:
                    nal["sps-range-extension-flag"] = buf.rb(1)
                    nal["sps-multilayer-extension-flag"] = buf.rb(1)
                    nal["sps-extension-6bits"] = buf.rb(6)
                if nal.get("sps-range-extension-flag"):
                    nal["transform-skip-rotation-enabled-flag"] = buf.rb(1)
                    nal["transform-skip-context-enabled-flag"] = buf.rb(1)
                    nal["implicit-rdpcm-enabled-flag"] = buf.rb(1)
                    nal["explicit-rdpcm-enabled-flag"] = buf.rb(1)
                    nal["extended-precision-processing-flag"] = buf.rb(1)
                    nal["intra-smoothing-disabled-flag"] = buf.rb(1)
                    nal["high-precision-offsets-enabled-flag"] = buf.rb(1)
                    nal["persistent-rice-adaptation-enabled-flag"] = buf.rb(1)
                    nal["cabac-bypass-alignment-enabled-flag"] = buf.rb(1)
                if nal.get("sps-multilayer-extension-flag"):
                    nal["inter-view-mv-vert-constraint-flag"] = buf.rb(1)
                ctb_log2_size_y = (
                    nal["log2-min-luma-coding-block-size-minus3"] + 3 + nal["log2-diff-max-min-luma-coding-block-size"]
                )
                ctb_size_y = 1 << ctb_log2_size_y
                pic_width_in_ctbs_y = (nal["pic-width-in-luma-samples"] + ctb_size_y - 1) // ctb_size_y
                pic_height_in_ctbs_y = (nal["pic-height-in-luma-samples"] + ctb_size_y - 1) // ctb_size_y
                sep_colour = nal.get("separate-colour-plane-flag", 0)
                state["sps"][nal["sps-seq-parameter-set-id"]] = {
                    "chroma-format-idc": nal["chroma-format-idc"],
                    "separate-colour-plane-flag": sep_colour,
                    "chroma-array-type": 0 if sep_colour else nal["chroma-format-idc"],
                    "pic-size-in-ctbs-y": pic_width_in_ctbs_y * pic_height_in_ctbs_y,
                    "log2-max-pic-order-cnt-lsb-minus-four": nal["log2-max-pic-order-cnt-lsb-minus-four"],
                    "sample-adaptive-offset-enabled-flag": nal["sample-adaptive-offset-enabled-flag"],
                    "num-short-term-ref-pic-sets": nal["num-short-term-ref-pic-sets"],
                    "num-delta-pocs": num_delta_pocs,
                    "long-term-ref-pics-present-flag": nal["long-term-ref-pics-present-flag"],
                    "num-long-term-ref-pics-sps": nal.get("num-long-term-ref-pics-sps", 0),
                    "sps-temporal-mvp-enabled-flag": nal["sps-temporal-mvp-enabled-flag"],
                }
            case "PPS_NUT":
                nal["pps-pic-parameter-set-id"] = buf.rue()
                nal["pps-seq-parameter-set-id"] = buf.rue()
                nal["dependent-slice-segments-enabled-flag"] = buf.rb(1)
                nal["output-flag-present-flag"] = buf.rb(1)
                nal["num-extra-slice-header-bits"] = buf.rb(3)
                nal["sign-data-hiding-enabled-flag"] = buf.rb(1)
                nal["cabac-init-present-flag"] = buf.rb(1)
                nal["num-ref-idx-l0-default-active-minus-one"] = buf.rue()
                nal["num-ref-idx-l1-default-active-minus-one"] = buf.rue()
                nal["init-qp-minus26"] = buf.rse()
                nal["constrained-intra-pred-flag"] = buf.rb(1)
                nal["transform-skip-enabled-flag"] = buf.rb(1)
                nal["cu-qp-delta-enabled-flag"] = buf.rb(1)
                if nal["cu-qp-delta-enabled-flag"]:
                    nal["diff-cu-qp-delta-depth"] = buf.rue()
                nal["pps-cb-qp-offset"] = buf.rse()
                nal["pps-cr-qp-offset"] = buf.rse()
                nal["pps-slice-chroma-qp-offsets-present-flag"] = buf.rb(1)
                nal["weighted-pred-flag"] = buf.rb(1)
                nal["weighted-bipred-flag"] = buf.rb(1)
                nal["transquant-bypass-enabled-flag"] = buf.rb(1)
                nal["tiles-enabled-flag"] = buf.rb(1)
                nal["entropy-coding-sync-enabled-flag"] = buf.rb(1)
                if nal["tiles-enabled-flag"]:
                    nal["num-tile-columns-minus-one"] = buf.rue()
                    nal["num-tile-rows-minus-one"] = buf.rue()
                    nal["uniform-spacing-flag"] = buf.rb(1)
                    if not nal["uniform-spacing-flag"]:
                        nal["column-width-minus-one"] = [buf.rue() for i in range(0, nal["num-tile-columns-minus-one"])]
                        nal["row-height-minus-one"] = [buf.rue() for i in range(0, nal["num-tile-rows-minus-one"])]
                    nal["loop-filter-across-tiles-enabled-flag"] = buf.rb(1)
                nal["pps-loop-filter-across-slices-enabled-flag"] = buf.rb(1)
                nal["deblocking-filter-control-present-flag"] = buf.rb(1)
                if nal["deblocking-filter-control-present-flag"]:
                    nal["deblocking-filter-override-enabled-flag"] = buf.rb(1)
                    nal["pps-deblocking-filter-disabled-flag"] = buf.rb(1)
                    if not nal["pps-deblocking-filter-disabled-flag"]:
                        nal["pps-beta-offset-div2"] = buf.rse()
                        nal["pps-tc-offset-div2"] = buf.rse()
                nal["pps-scaling-list-data-present-flag"] = buf.rb(1)
                if nal["pps-scaling-list-data-present-flag"]:
                    nal["scaling-list-data"] = FFMpreg.read_h265_scaling_list(buf)
                nal["lists-modification-present-flag"] = buf.rb(1)
                nal["log2-parallel-merge-level-minus2"] = buf.rue()
                nal["slice-segment-header-extension-present-flag"] = buf.rb(1)
                nal["pps-extension-present-flag"] = buf.rb(1)
                if nal["pps-extension-present-flag"]:
                    nal["pps-range-extension-flag"] = buf.rb(1)
                    nal["pps-multilayer-extension-flag"] = buf.rb(1)
                    nal["pps-extension-6bits"] = buf.rb(6)
                if nal.get("pps-range-extension-flag"):
                    if nal["transform-skip-enabled-flag"]:
                        nal["log2-max-transform-skip-block-size-minus2"] = buf.rue()
                    nal["cross-component-prediction-enabled-flag"] = buf.rb(1)
                    nal["chroma-qp-offset-list-enabled-flag"] = buf.rb(1)
                    if nal["chroma-qp-offset-list-enabled-flag"]:
                        nal["diff-cu-chroma-qp-offset-depth"] = buf.rue()
                        nal["chroma-qp-offset-list-len-minus-one"] = buf.rue()
                        nal["cb-qp-offset-list"] = []
                        nal["cr-qp-offset-list"] = []
                        for i in range(0, nal["chroma-qp-offset-list-len-minus-one"] + 1):
                            nal["cb-qp-offset-list"].append(buf.rse())
                            nal["cr-qp-offset-list"].append(buf.rse())
                    nal["log2-sao-offset-scale-luma"] = buf.rue()
                    nal["log2-sao-offset-scale-chroma"] = buf.rue()
                if nal.get("pps-multilayer-extension-flag"):
                    nal["poc-reset-info-present-flag"] = buf.rb(1)
                    nal["pps-infer-scaling-list-flag"] = buf.rb(1)
                    if nal["pps-infer-scaling-list-flag"]:
                        nal["pps-scaling-list-ref-layer-id"] = buf.rb(6)
                    nal["num-ref-loc-offsets"] = buf.rue()
                    nal["ref-loc-offset-layer-id"] = []
                    nal["scaled-ref-layer-offset-present-flag"] = []
                    nal["scaled-ref-layer-left-offset"] = {}
                    nal["scaled-ref-layer-top-offset"] = {}
                    nal["scaled-ref-layer-right-offset"] = {}
                    nal["scaled-ref-layer-bottom-offset"] = {}
                    nal["ref-region-offset-present-flag"] = []
                    nal["ref-region-left-offset"] = {}
                    nal["ref-region-top-offset"] = {}
                    nal["ref-region-right-offset"] = {}
                    nal["ref-region-bottom-offset"] = {}
                    nal["resample-phase-set-present-flag"] = []
                    nal["phase-hor-luma"] = {}
                    nal["phase-ver-luma"] = {}
                    nal["phase-hor-chroma-plus8"] = {}
                    nal["phase-ver-chroma-plus8"] = {}
                    for i in range(0, nal["num-ref-loc-offsets"]):
                        nal["ref-loc-offset-layer-id"].append(buf.rb(6))
                        nal["scaled-ref-layer-offset-present-flag"].append(buf.rb(1))
                        if nal["scaled-ref-layer-offset-present-flag"][i]:
                            nal["scaled-ref-layer-left-offset"][nal["ref-loc-offset-layer-id"][i]] = buf.rse()
                            nal["scaled-ref-layer-top-offset"][nal["ref-loc-offset-layer-id"][i]] = buf.rse()
                            nal["scaled-ref-layer-right-offset"][nal["ref-loc-offset-layer-id"][i]] = buf.rse()
                            nal["scaled-ref-layer-bottom-offset"][nal["ref-loc-offset-layer-id"][i]] = buf.rse()
                        nal["ref-region-offset-present-flag"].append(buf.rb(1))
                        if nal["ref-region-offset-present-flag"][i]:
                            nal["ref-region-left-offset"][nal["ref-loc-offset-layer-id"][i]] = buf.rse()
                            nal["ref-region-top-offset"][nal["ref-loc-offset-layer-id"][i]] = buf.rse()
                            nal["ref-region-right-offset"][nal["ref-loc-offset-layer-id"][i]] = buf.rse()
                            nal["ref-region-bottom-offset"][nal["ref-loc-offset-layer-id"][i]] = buf.rse()
                        nal["resample-phase-set-present-flag"].append(buf.rb(1))
                        if nal["resample-phase-set-present-flag"][i]:
                            nal["phase-hor-luma"][nal["ref-loc-offset-layer-id"][i]] = buf.rue()
                            nal["phase-ver-luma"][nal["ref-loc-offset-layer-id"][i]] = buf.rue()
                            nal["phase-hor-chroma-plus8"][nal["ref-loc-offset-layer-id"][i]] = buf.rue()
                            nal["phase-ver-chroma-plus8"][nal["ref-loc-offset-layer-id"][i]] = buf.rue()
                    nal["colour-mapping-enabled-flag"] = buf.rb(1)
                    if nal["colour-mapping-enabled-flag"]:
                        nal["num-cm-ref-layers-minus-one"] = buf.rue()
                        nal["cm-ref-layer-id"] = [buf.rb(6) for i in range(0, nal["num-cm-ref-layers-minus-one"] + 1)]
                        nal["cm-octant-depth"] = buf.rb(2)
                        nal["cm-y-part-num-log2"] = buf.rb(2)
                        nal["luma-bit-depth-cm-input-minus-eight"] = buf.rue()
                        nal["chroma-bit-depth-cm-input-minus-eight"] = buf.rue()
                        nal["luma-bit-depth-cm-output-minus-eight"] = buf.rue()
                        nal["chroma-bit-depth-cm-output-minus-eight"] = buf.rue()
                        nal["cm-res-quant-bits"] = buf.rb(2)
                        nal["cm-delta-flc-bits-minus-one"] = buf.rb(2)
                        if nal["cm-octant-depth"] == 1:
                            nal["cm-adapt-threshold-u-delta"] = buf.rse()
                            nal["cm-adapt-threshold-v-delta"] = buf.rse()
                        stack = [(0, 0, 0, 0, 1 << nal["cm-octant-depth"])]
                        nal["split-octant-flag"] = []
                        nal["coded-res-flag"] = {}
                        nal["res-coeff-q"] = {}
                        nal["res-coeff-r"] = {}
                        nal["res-coeff-s"] = {}
                        while stack:
                            inp_depth, idx_y, idx_cb, idx_cr, inp_length = stack.pop()
                            split_flag = 0
                            if inp_depth < nal["cm-octant-depth"]:
                                split_flag = buf.rb(1)
                                nal["split-octant-flag"].append(split_flag)
                            if split_flag:
                                for k in range(1, -1, -1):
                                    for m in range(1, -1, -1):
                                        for n in range(1, -1, -1):
                                            stack.append((
                                                inp_depth + 1,
                                                idx_y + (1 << nal["cm-y-part-num-log2"]) * k * (inp_length // 2),
                                                idx_cb + m * (inp_length // 2),
                                                idx_cr + n * (inp_length // 2),
                                                inp_length // 2,
                                            ))
                            else:
                                for i in range(0, 1 << nal["cm-y-part-num-log2"]):
                                    idx_shift_y = idx_y + (i << (nal["cm-octant-depth"] - inp_depth))
                                    for j in range(0, 4):
                                        coded_res = buf.rb(1)
                                        nal["coded-res-flag"].setdefault(idx_shift_y, {}).setdefault(idx_cb, {}).setdefault(
                                            idx_cr, {}
                                        )[j] = coded_res
                                        if coded_res:
                                            for c in range(0, 3):
                                                q_val = buf.rue()
                                                r_val = buf.rb(nal["cm-res-quant-bits"])
                                                nal["res-coeff-q"].setdefault(idx_shift_y, {}).setdefault(
                                                    idx_cb, {}
                                                ).setdefault(idx_cr, {}).setdefault(j, {})[c] = q_val
                                                nal["res-coeff-r"].setdefault(idx_shift_y, {}).setdefault(
                                                    idx_cb, {}
                                                ).setdefault(idx_cr, {}).setdefault(j, {})[c] = r_val
                                                if q_val or r_val:
                                                    nal["res-coeff-s"].setdefault(idx_shift_y, {}).setdefault(
                                                        idx_cb, {}
                                                    ).setdefault(idx_cr, {}).setdefault(j, {})[c] = buf.rb(1)
                state["pps"][nal["pps-pic-parameter-set-id"]] = {
                    "sps-id": nal["pps-seq-parameter-set-id"],
                    "dependent-slice-segments-enabled-flag": nal["dependent-slice-segments-enabled-flag"],
                    "output-flag-present-flag": nal["output-flag-present-flag"],
                    "num-extra-slice-header-bits": nal["num-extra-slice-header-bits"],
                    "cabac-init-present-flag": nal["cabac-init-present-flag"],
                    "num-ref-idx-l0-default-active-minus-one": nal["num-ref-idx-l0-default-active-minus-one"],
                    "num-ref-idx-l1-default-active-minus-one": nal["num-ref-idx-l1-default-active-minus-one"],
                    "pps-slice-chroma-qp-offsets-present-flag": nal["pps-slice-chroma-qp-offsets-present-flag"],
                    "weighted-pred-flag": nal["weighted-pred-flag"],
                    "weighted-bipred-flag": nal["weighted-bipred-flag"],
                    "tiles-enabled-flag": nal["tiles-enabled-flag"],
                    "entropy-coding-sync-enabled-flag": nal["entropy-coding-sync-enabled-flag"],
                    "pps-loop-filter-across-slices-enabled-flag": nal["pps-loop-filter-across-slices-enabled-flag"],
                    "deblocking-filter-control-present-flag": nal["deblocking-filter-control-present-flag"],
                    "deblocking-filter-override-enabled-flag": nal.get("deblocking-filter-override-enabled-flag", 0),
                    "pps-deblocking-filter-disabled-flag": nal.get("pps-deblocking-filter-disabled-flag", 0),
                    "lists-modification-present-flag": nal["lists-modification-present-flag"],
                    "slice-segment-header-extension-present-flag": nal["slice-segment-header-extension-present-flag"],
                    "chroma-qp-offset-list-enabled-flag": nal.get("chroma-qp-offset-list-enabled-flag", 0),
                }
            case (
                "TRAIL_N"
                | "TRAIL_R"
                | "TSA_N"
                | "TSA_R"
                | "STSA_N"
                | "STSA_R"
                | "RADL_N"
                | "RADL_R"
                | "RASL_N"
                | "RASL_R"
                | "BLA_W_LP"
                | "BLA_W_RADL"
                | "BLA_N_LP"
                | "IDR_W_RADL"
                | "IDR_N_LP"
                | "CRA_NUT"
            ):
                nal["first-slice-segment-in-pic-flag"] = buf.rb(1)
                if 16 <= unit_type_raw <= 23:
                    nal["no-output-of-prior-pics-flag"] = buf.rb(1)
                pps_id = buf.rue()
                nal["slice-pic-parameter-set-id"] = pps_id
                pps = state["pps"].get(pps_id)
                sps = state["sps"].get(pps["sps-id"]) if pps else None
                if pps and sps:
                    dependent = 0
                    if not nal["first-slice-segment-in-pic-flag"]:
                        if pps["dependent-slice-segments-enabled-flag"]:
                            dependent = buf.rb(1)
                            nal["dependent-slice-segment-flag"] = dependent
                        addr_bits = (sps["pic-size-in-ctbs-y"] - 1).bit_length() if sps["pic-size-in-ctbs-y"] > 1 else 0
                        if addr_bits:
                            nal["slice-segment-address"] = buf.rb(addr_bits)

                    if not dependent:
                        if pps["num-extra-slice-header-bits"]:
                            nal["slice-reserved-flags"] = buf.rb(pps["num-extra-slice-header-bits"])
                        slice_type_raw = buf.rue()
                        nal["slice-type"] = utils.unraw(slice_type_raw, 1, {0: "B", 1: "P", 2: "I"}, True)
                        if pps["output-flag-present-flag"]:
                            nal["pic-output-flag"] = buf.rb(1)
                        if sps["separate-colour-plane-flag"]:
                            nal["colour-plane-id"] = buf.rb(2)
                        slice_temporal_mvp = 0
                        if unit_type_raw not in (19, 20):  # not IDR_W_RADL / IDR_N_LP
                            poc_bits = sps["log2-max-pic-order-cnt-lsb-minus-four"] + 4
                            nal["slice-pic-order-cnt-lsb"] = buf.rb(poc_bits)
                            st_sps_flag = buf.rb(1)
                            nal["short-term-ref-pic-set-sps-flag"] = st_sps_flag
                            if not st_sps_flag:
                                nal["short-term-ref-pic-set"] = FFMpreg.read_h265_st_ref_pic_set(
                                    buf,
                                    sps["num-short-term-ref-pic-sets"],
                                    sps["num-short-term-ref-pic-sets"],
                                    sps["num-delta-pocs"],
                                )
                            elif sps["num-short-term-ref-pic-sets"] > 1:
                                idx_bits = (sps["num-short-term-ref-pic-sets"] - 1).bit_length()
                                nal["short-term-ref-pic-set-idx"] = buf.rb(idx_bits)
                            if sps["long-term-ref-pics-present-flag"]:
                                num_lt_sps = buf.rue() if sps["num-long-term-ref-pics-sps"] > 0 else 0
                                num_lt_pics = buf.rue()
                                nal["num-long-term-sps"] = num_lt_sps
                                nal["num-long-term-pics"] = num_lt_pics
                                lt_entries = []
                                for i in range(0, num_lt_sps + num_lt_pics):
                                    entry: dict = {}
                                    if i < num_lt_sps:
                                        if sps["num-long-term-ref-pics-sps"] > 1:
                                            entry["lt-idx-sps"] = buf.rb((sps["num-long-term-ref-pics-sps"] - 1).bit_length())
                                    else:
                                        entry["poc-lsb-lt"] = buf.rb(poc_bits)
                                        entry["used-by-curr-pic-lt-flag"] = buf.rb(1)
                                    entry["delta-poc-msb-present-flag"] = buf.rb(1)
                                    if entry["delta-poc-msb-present-flag"]:
                                        entry["delta-poc-msb-cycle-lt"] = buf.rue()
                                    lt_entries.append(entry)
                                nal["long-term-pics"] = lt_entries
                            if sps["sps-temporal-mvp-enabled-flag"]:
                                slice_temporal_mvp = buf.rb(1)
                                nal["slice-temporal-mvp-enabled-flag"] = slice_temporal_mvp
                        sao_luma = 0
                        sao_chroma = 0
                        if sps["sample-adaptive-offset-enabled-flag"]:
                            sao_luma = buf.rb(1)
                            nal["slice-sao-luma-flag"] = sao_luma
                            if sps["chroma-array-type"] != 0:
                                sao_chroma = buf.rb(1)
                                nal["slice-sao-chroma-flag"] = sao_chroma
                        if slice_type_raw in (0, 1):
                            num_ref_l0 = pps["num-ref-idx-l0-default-active-minus-one"]
                            num_ref_l1 = pps["num-ref-idx-l1-default-active-minus-one"]
                            override = buf.rb(1)
                            nal["num-ref-idx-active-override-flag"] = override
                            if override:
                                num_ref_l0 = buf.rue()
                                nal["num-ref-idx-l0-active-minus-one"] = num_ref_l0
                                if slice_type_raw == 0:
                                    num_ref_l1 = buf.rue()
                                    nal["num-ref-idx-l1-active-minus-one"] = num_ref_l1
                            if not pps["lists-modification-present-flag"]:
                                if slice_type_raw == 0:
                                    nal["mvd-l1-zero-flag"] = buf.rb(1)
                                if pps["cabac-init-present-flag"]:
                                    nal["cabac-init-flag"] = buf.rb(1)
                                if slice_temporal_mvp:
                                    col_l0 = buf.rb(1) if slice_type_raw == 0 else 1
                                    if slice_type_raw == 0:
                                        nal["collocated-from-l0-flag"] = col_l0
                                    if (col_l0 and num_ref_l0 > 0) or (not col_l0 and num_ref_l1 > 0):
                                        nal["collocated-ref-idx"] = buf.rue()
                                if (pps["weighted-pred-flag"] and slice_type_raw == 1) or (
                                    pps["weighted-bipred-flag"] and slice_type_raw == 0
                                ):
                                    nal["pred-weight-table"] = FFMpreg.read_h265_pred_weight_table(
                                        buf, slice_type_raw, sps["chroma-array-type"], num_ref_l0, num_ref_l1
                                    )
                                nal["five-minus-max-num-merge-cand"] = buf.rue()
                        if not pps["lists-modification-present-flag"] or slice_type_raw == 2:
                            nal["slice-qp-delta"] = buf.rse()
                            if pps["pps-slice-chroma-qp-offsets-present-flag"]:
                                nal["slice-cb-qp-offset"] = buf.rse()
                                nal["slice-cr-qp-offset"] = buf.rse()
                            if pps["chroma-qp-offset-list-enabled-flag"]:
                                nal["cu-chroma-qp-offset-enabled-flag"] = buf.rb(1)
                            deblock_disabled = pps["pps-deblocking-filter-disabled-flag"]
                            if pps["deblocking-filter-override-enabled-flag"]:
                                override = buf.rb(1)
                                nal["deblocking-filter-override-flag"] = override
                                if override:
                                    deblock_disabled = buf.rb(1)
                                    nal["slice-deblocking-filter-disabled-flag"] = deblock_disabled
                                    if not deblock_disabled:
                                        nal["slice-beta-offset-div2"] = buf.rse()
                                        nal["slice-tc-offset-div2"] = buf.rse()
                            if pps["pps-loop-filter-across-slices-enabled-flag"] and (
                                sao_luma or sao_chroma or not deblock_disabled
                            ):
                                nal["slice-loop-filter-across-slices-enabled-flag"] = buf.rb(1)

            case _:
                nal["unknown"] = True

        return nal

    @staticmethod
    def read_h266_profile_tier_level(buf: Buf, profile_tier_present_flag: int, max_num_sub_layers_minus1: int) -> dict:
        ptl: dict = {}
        if profile_tier_present_flag:
            ptl["general-profile-idc"] = buf.rb(7)
            ptl["general-tier-flag"] = buf.rb(1)
        ptl["general-level-idc"] = buf.rb(8)
        ptl["frame-only-constraint-flag"] = buf.rb(1)
        ptl["multilayer-enabled-flag"] = buf.rb(1)
        if profile_tier_present_flag:
            # general_constraints_info()
            gci: dict = {}
            gci["present-flag"] = buf.rb(1)
            if gci["present-flag"]:
                gci["intra-only-constraint-flag"] = buf.rb(1)
                gci["all-layers-independent-constraint-flag"] = buf.rb(1)
                gci["one-au-only-constraint-flag"] = buf.rb(1)
                gci["sixteen-minus-max-bitdepth-constraint-idc"] = buf.rb(4)
                gci["three-minus-max-chroma-format-constraint-idc"] = buf.rb(2)
                gci["no-mixed-nalu-types-in-pic-constraint-flag"] = buf.rb(1)
                gci["no-trail-constraint-flag"] = buf.rb(1)
                gci["no-stsa-constraint-flag"] = buf.rb(1)
                gci["no-rasl-constraint-flag"] = buf.rb(1)
                gci["no-radl-constraint-flag"] = buf.rb(1)
                gci["no-idr-constraint-flag"] = buf.rb(1)
                gci["no-cra-constraint-flag"] = buf.rb(1)
                gci["no-gdr-constraint-flag"] = buf.rb(1)
                gci["no-aps-constraint-flag"] = buf.rb(1)
                gci["no-idr-rpl-constraint-flag"] = buf.rb(1)
                gci["one-tile-per-pic-constraint-flag"] = buf.rb(1)
                gci["pic-header-in-slice-header-constraint-flag"] = buf.rb(1)
                gci["one-slice-per-pic-constraint-flag"] = buf.rb(1)
                gci["no-rectangular-slice-constraint-flag"] = buf.rb(1)
                gci["one-slice-per-subpic-constraint-flag"] = buf.rb(1)
                gci["no-subpic-info-constraint-flag"] = buf.rb(1)
                gci["three-minus-max-log2-ctu-size-constraint-idc"] = buf.rb(2)
                gci["no-partition-constraints-override-constraint-flag"] = buf.rb(1)
                gci["no-mtt-constraint-flag"] = buf.rb(1)
                gci["no-qtbtt-dual-tree-intra-constraint-flag"] = buf.rb(1)
                gci["no-palette-constraint-flag"] = buf.rb(1)
                gci["no-ibc-constraint-flag"] = buf.rb(1)
                gci["no-isp-constraint-flag"] = buf.rb(1)
                gci["no-mrl-constraint-flag"] = buf.rb(1)
                gci["no-mip-constraint-flag"] = buf.rb(1)
                gci["no-cclm-constraint-flag"] = buf.rb(1)
                gci["no-ref-pic-resampling-constraint-flag"] = buf.rb(1)
                gci["no-res-change-in-clvs-constraint-flag"] = buf.rb(1)
                gci["no-weighted-prediction-constraint-flag"] = buf.rb(1)
                gci["no-ref-wraparound-constraint-flag"] = buf.rb(1)
                gci["no-temporal-mvp-constraint-flag"] = buf.rb(1)
                gci["no-sbtmvp-constraint-flag"] = buf.rb(1)
                gci["no-amvr-constraint-flag"] = buf.rb(1)
                gci["no-bdof-constraint-flag"] = buf.rb(1)
                gci["no-smvd-constraint-flag"] = buf.rb(1)
                gci["no-dmvr-constraint-flag"] = buf.rb(1)
                gci["no-mmvd-constraint-flag"] = buf.rb(1)
                gci["no-affine-motion-constraint-flag"] = buf.rb(1)
                gci["no-prof-constraint-flag"] = buf.rb(1)
                gci["no-bcw-constraint-flag"] = buf.rb(1)
                gci["no-ciip-constraint-flag"] = buf.rb(1)
                gci["no-gpm-constraint-flag"] = buf.rb(1)
                gci["no-luma-transform-size-64-constraint-flag"] = buf.rb(1)
                gci["no-transform-skip-constraint-flag"] = buf.rb(1)
                gci["no-bdpcm-constraint-flag"] = buf.rb(1)
                gci["no-mts-constraint-flag"] = buf.rb(1)
                gci["no-lfnst-constraint-flag"] = buf.rb(1)
                gci["no-joint-cbcr-constraint-flag"] = buf.rb(1)
                gci["no-sbt-constraint-flag"] = buf.rb(1)
                gci["no-act-constraint-flag"] = buf.rb(1)
                gci["no-explicit-scaling-list-constraint-flag"] = buf.rb(1)
                gci["no-dep-quant-constraint-flag"] = buf.rb(1)
                gci["no-sign-data-hiding-constraint-flag"] = buf.rb(1)
                gci["no-cu-qp-delta-constraint-flag"] = buf.rb(1)
                gci["no-chroma-qp-offset-constraint-flag"] = buf.rb(1)
                gci["no-sao-constraint-flag"] = buf.rb(1)
                gci["no-alf-constraint-flag"] = buf.rb(1)
                gci["no-ccalf-constraint-flag"] = buf.rb(1)
                gci["no-lmcs-constraint-flag"] = buf.rb(1)
                gci["no-ladf-constraint-flag"] = buf.rb(1)
                gci["no-virtual-boundaries-constraint-flag"] = buf.rb(1)
                num_sub_bytes = buf.rb(8)
                gci["num-reserved-bits"] = num_sub_bytes
                for _ in range(0, num_sub_bytes):
                    buf.rb(1)
            buf.align()
            ptl["general-constraints-info"] = gci
        sub_layer_level_present = [buf.rb(1) for _ in range(0, max_num_sub_layers_minus1)]
        if max_num_sub_layers_minus1 > 0:
            for _ in range(max_num_sub_layers_minus1, 8):
                buf.rb(1)
        sub_layer_levels = []
        for i in range(0, max_num_sub_layers_minus1):
            if sub_layer_level_present[i]:
                sub_layer_levels.append(buf.rb(8))
        if sub_layer_levels:
            ptl["sublayer-level-idc"] = sub_layer_levels
        if profile_tier_present_flag:
            num_sub_profiles = buf.rb(8)
            ptl["sub-profile-idc"] = [buf.rb(32) for _ in range(0, num_sub_profiles)]
        return ptl

    @staticmethod
    def read_h266_nalu(buf: Buf, state={}) -> dict:
        """Read a H.266 NAL unit"""
        nal = {}
        nal["offset"] = buf.tell()

        buf = Buf(buf.read(buf.unit).replace(b"\x00\x00\x03", b"\x00\x00"))

        nal["length"] = buf.available()
        nal["forbidden-zero-bit"] = buf.rb(1)
        nal["nuh-reserved-zero-bit"] = buf.rb(1)
        nal["nuh-layer-id"] = buf.rb(6)
        nal["unit-type"] = utils.unraw(buf.rb(5), 1, FFMpreg.H266_NAL_UNIT_TYPES, True)
        nal["nuh-temporal-id-plus-one"] = buf.rb(3)

        if "vps" not in state:
            state["vps"] = {}
        if "sps" not in state:
            state["sps"] = {}
        if "pps" not in state:
            state["pps"] = {}

        # BOOK New FFMpreg H.266 NAL
        match nal["unit-type"]:
            case "AUD_NUT":
                nal["irap-or-gdr-flag"] = buf.rb(1)
                nal["pic-type"] = utils.unraw(buf.rb(3), 1, {0x00: "I", 0x01: "P/I", 0x02: "B/P/I"}, True)
            case "EOS_NUT" | "EOB_NUT" | "FD_NUT":
                pass
            case "OPI_NUT":
                nal["ols-info-present-flag"] = buf.rb(1)
                nal["htid-info-present-flag"] = buf.rb(1)
                if nal["ols-info-present-flag"]:
                    nal["ols-idx"] = buf.rue()
                if nal["htid-info-present-flag"]:
                    nal["htid-plus1"] = buf.rb(3)
                nal["extension-flag"] = buf.rb(1)
            case "VPS_NUT":
                nal["vps-id"] = buf.rb(4)
                nal["max-layers-minus1"] = buf.rb(6)
                nal["max-sublayers-minus1"] = buf.rb(3)
                if nal["max-layers-minus1"] > 0 and nal["max-sublayers-minus1"] > 0:
                    nal["default-ptl-dpb-hrd-max-tid-flag"] = buf.rb(1)
                if nal["max-layers-minus1"] > 0:
                    nal["all-independent-layers-flag"] = buf.rb(1)
                state["vps"][nal["vps-id"]] = {
                    "max-layers-minus1": nal["max-layers-minus1"],
                    "max-sublayers-minus1": nal["max-sublayers-minus1"],
                }
            case "SPS_NUT":
                nal["sps-id"] = buf.rb(4)
                nal["vps-id"] = buf.rb(4)
                nal["max-sublayers-minus1"] = buf.rb(3)
                nal["chroma-format-idc"] = buf.rb(2)
                nal["log2-ctu-size-minus5"] = buf.rb(2)
                nal["ptl-dpb-hrd-params-present-flag"] = buf.rb(1)
                if nal["ptl-dpb-hrd-params-present-flag"]:
                    nal["profile-tier-level"] = FFMpreg.read_h266_profile_tier_level(buf, 1, nal["max-sublayers-minus1"])
                nal["gdr-enabled-flag"] = buf.rb(1)
                nal["ref-pic-resampling-enabled-flag"] = buf.rb(1)
                if nal["ref-pic-resampling-enabled-flag"]:
                    nal["res-change-in-clvs-allowed-flag"] = buf.rb(1)
                nal["pic-width-max-in-luma-samples"] = buf.rue()
                nal["pic-height-max-in-luma-samples"] = buf.rue()
                nal["conformance-window-flag"] = buf.rb(1)
                if nal["conformance-window-flag"]:
                    nal["conf-win-left-offset"] = buf.rue()
                    nal["conf-win-right-offset"] = buf.rue()
                    nal["conf-win-top-offset"] = buf.rue()
                    nal["conf-win-bottom-offset"] = buf.rue()
                state["sps"][nal["sps-id"]] = {
                    "vps-id": nal["vps-id"],
                    "chroma-format-idc": nal["chroma-format-idc"],
                    "log2-ctu-size-minus5": nal["log2-ctu-size-minus5"],
                    "pic-width-max-in-luma-samples": nal["pic-width-max-in-luma-samples"],
                    "pic-height-max-in-luma-samples": nal["pic-height-max-in-luma-samples"],
                }
            case "PPS_NUT":
                nal["pps-id"] = buf.rb(6)
                nal["sps-id"] = buf.rb(4)
                nal["mixed-nalu-types-in-pic-flag"] = buf.rb(1)
                nal["pic-width-in-luma-samples"] = buf.rue()
                nal["pic-height-in-luma-samples"] = buf.rue()
                nal["conformance-window-flag"] = buf.rb(1)
                if nal["conformance-window-flag"]:
                    nal["conf-win-left-offset"] = buf.rue()
                    nal["conf-win-right-offset"] = buf.rue()
                    nal["conf-win-top-offset"] = buf.rue()
                    nal["conf-win-bottom-offset"] = buf.rue()
                nal["scaling-window-explicit-signalling-flag"] = buf.rb(1)
                if nal["scaling-window-explicit-signalling-flag"]:
                    nal["scaling-win-left-offset"] = buf.rse()
                    nal["scaling-win-right-offset"] = buf.rse()
                    nal["scaling-win-top-offset"] = buf.rse()
                    nal["scaling-win-bottom-offset"] = buf.rse()
                nal["output-flag-present-flag"] = buf.rb(1)
                nal["no-pic-partition-flag"] = buf.rb(1)
                nal["subpic-id-mapping-present-flag"] = buf.rb(1)
                state["pps"][nal["pps-id"]] = {
                    "sps-id": nal["sps-id"],
                    "pic-width-in-luma-samples": nal["pic-width-in-luma-samples"],
                    "pic-height-in-luma-samples": nal["pic-height-in-luma-samples"],
                    "output-flag-present-flag": nal["output-flag-present-flag"],
                    "no-pic-partition-flag": nal["no-pic-partition-flag"],
                }
            case "PREFIX_SEI_NUT" | "SUFFIX_SEI_NUT":
                nal["seis"] = []
                while buf.available() > 1:
                    typ = buf.rxu()
                    length = buf.rxu()
                    sei: dict = {
                        "type": utils.unraw(
                            typ,
                            1,
                            {
                                0x00: "buffering_period",
                                0x01: "pic_timing",
                                0x04: "user_data_registered_itu_t_t35",
                                0x05: "user_data_unregistered",
                                0x89: "mastering_display_colour_volume",
                                0x90: "content_light_level_info",
                            },
                            True,
                        ),
                        "length": length,
                    }
                    buf.pasunit(length)
                    match sei["type"]:
                        case "user_data_unregistered":
                            sei["uuid"] = buf.ruuid()
                            sei["payload"] = buf.rh(buf.unit)
                        case "mastering_display_colour_volume":
                            sei["display-primaries"] = [(buf.ru16(), buf.ru16()) for _ in range(0, 3)]
                            sei["white-point"] = (buf.ru16(), buf.ru16())
                            sei["max-display-mastering-luminance"] = buf.ru32()
                            sei["min-display-mastering-luminance"] = buf.ru32()
                        case "content_light_level_info":
                            sei["max-content-light-level"] = buf.ru16()
                            sei["max-pic-average-light-level"] = buf.ru16()
                        case _:
                            sei["payload"] = buf.rh(min(buf.unit if buf.unit is not None else 2**64, buf.available()))
                            sei["unknown"] = True
                    buf.align()
                    buf.sapunit()
                    nal["seis"].append(sei)
            case _:
                nal["unknown"] = True

        return nal

    @staticmethod
    def read_av1_obu(buf: Buf, state={}) -> dict:
        """Read an AV1 OBU"""
        obu = {}
        obu["offset"] = buf.tell()
        obu["forbidden-bit"] = buf.rb(1)
        obu["type"] = utils.unraw(
            buf.rb(4),
            1,
            FFMpreg.AV1_OBU_TYPES,
            True,
        )
        obu["extension-flag"] = buf.rb(1)
        obu["has-size-flag"] = buf.rb(1)
        obu["reserved1"] = buf.rb(1)

        if obu["extension-flag"]:
            obu["temporal-id"] = buf.rb(3)
            obu["spatial-id"] = buf.rb(2)
            obu["reserved2"] = buf.rb(3)

        if obu["has-size-flag"]:
            length = buf.ruleb()
        else:
            length = buf.unit if buf.unit is not None else buf.available()

        obu["length"] = length

        # BOOK New FFMpreg AV1 OBU
        buf.pasunit(length)
        match obu["type"]:
            case "SEQUENCE_HEADER":
                # https://aomediacodec.github.io/av1-spec/#sequence-header-obu-syntax
                obu["seq-profile"] = buf.rb(3)
                obu["still-picture"] = buf.rb(1)
                obu["reduced-still-picture-header"] = buf.rb(1)

                if obu["reduced-still-picture-header"]:
                    obu["operating-points"] = [
                        {
                            "operating-point-idc": 0,
                            "seq-level-idx": buf.rb(5),
                        }
                    ]
                else:
                    obu["timing-info-present"] = buf.rb(1)

                    if obu["timing-info-present"]:
                        obu["num-units-in-display-tick"] = buf.rb(32)
                        obu["time-scale"] = buf.rb(32)
                        obu["equal-picture-interval"] = buf.rb(1)

                        if obu["equal-picture-interval"]:
                            obu["num-ticks-per-picture-minus-one"] = buf.ruvlc()

                        obu["decoder-model-info-present-flag"] = buf.rb(1)
                        if obu["decoder-model-info-present-flag"]:
                            obu["buffer-delay-length-minus-one"] = buf.rb(5)
                            obu["num-units-in-decoding-tick"] = buf.rb(32)
                            obu["buffer-removal-time-length-minus-one"] = buf.rb(5)
                            obu["frame-presentation-time-length-minus-one"] = buf.rb(5)

                    obu["initial-display-delay-present-flag"] = buf.rb(1)
                    obu["operating-points-cnt-minus-one"] = buf.rb(5)

                    obu["operating-points"] = []
                    for i in range(0, obu["operating-points-cnt-minus-one"] + 1):
                        op = {}
                        op["operating-point-idc"] = buf.rb(12)
                        op["seq-level-idx"] = buf.rb(5)

                        if op["seq-level-idx"] > 7:
                            op["seq-tier"] = buf.rb(1)

                        if obu.get("decoder-model-info-present-flag"):
                            op["decoder-model-present-for-this-op"] = buf.rb(1)

                            if op["decoder-model-present-for-this-op"]:
                                n = obu["buffer-delay-length-minus-one"] + 1
                                op["decoder-buffer-delay"] = buf.rb(n)
                                op["encoder-buffer-delay"] = buf.rb(n)
                                op["low-delay-mode-flag"] = buf.rb(1)

                        if obu.get("initial-display-delay-present-flag"):
                            op["initial-display-delay-present-for-this-op"] = buf.rb(1)

                            if op["initial-display-delay-present-for-this-op"]:
                                op["initial-display-delay-minus-one"] = buf.rb(4)

                        obu["operating-points"].append(op)

                obu["frame-width-bits-minus-one"] = buf.rb(4)
                obu["frame-height-bits-minus-one"] = buf.rb(4)
                obu["max-frame-width-minus-one"] = buf.rb(obu["frame-width-bits-minus-one"] + 1)
                obu["max-frame-height-minus-one"] = buf.rb(obu["frame-height-bits-minus-one"] + 1)

                if not obu["reduced-still-picture-header"]:
                    obu["frame-id-numbers-present-flag"] = buf.rb(1)

                if obu.get("frame-id-numbers-present-flag"):
                    obu["delta-frame-id-length-minus-two"] = buf.rb(4)
                    obu["additional-frame-id-length-minus-one"] = buf.rb(3)

                obu["use-128x128-superblock"] = buf.rb(1)
                obu["enable-filter-intra"] = buf.rb(1)
                obu["enable-intra-edge-filter"] = buf.rb(1)

                if not obu["reduced-still-picture-header"]:
                    obu["enable-interintra-compound"] = buf.rb(1)
                    obu["enable-masked-compound"] = buf.rb(1)
                    obu["enable-warped-motion"] = buf.rb(1)
                    obu["enable-dual-filter"] = buf.rb(1)
                    obu["enable-order-hint"] = buf.rb(1)

                    if obu.get("enable-order-hint"):
                        obu["enable-jnt-comp"] = buf.rb(1)
                        obu["enable-ref-frame-mvs"] = buf.rb(1)

                    obu["seq-choose-screen-content-tools"] = buf.rb(1)

                    if obu["seq-choose-screen-content-tools"]:
                        obu["seq-force-screen-content-tools"] = 2
                    else:
                        obu["seq-force-screen-content-tools"] = buf.rb(1)

                    if obu.get("seq-force-screen-content-tools", 0) > 0:
                        obu["seq-choose-integer-mv"] = buf.rb(1)

                        if obu["seq-choose-integer-mv"]:
                            obu["seq-force-integer-mv"] = 2
                        else:
                            obu["seq-force-integer-mv"] = buf.rb(1)
                    else:
                        obu["seq-force-integer-mv"] = 2

                    if obu.get("enable-order-hint"):
                        obu["order-hint-bits-minus-1"] = buf.rb(3)
                else:
                    obu["seq-force-screen-content-tools"] = 2
                    obu["seq-force-integer-mv"] = 2

                obu["enable-superres"] = buf.rb(1)
                obu["enable-cdef"] = buf.rb(1)
                obu["enable-restoration"] = buf.rb(1)

                obu["high-bitdepth"] = buf.rb(1)

                if obu["seq-profile"] == 2 and obu["high-bitdepth"]:
                    obu["twelve-bit"] = buf.rb(1)
                    bit_depth = 12 if obu.get("twelve-bit") else 10
                else:
                    bit_depth = 10 if obu["high-bitdepth"] else 8

                if obu["seq-profile"] == 1:
                    obu["monochrome"] = 0
                else:
                    obu["monochrome"] = buf.rb(1)

                obu["color-description-present-flag"] = buf.rb(1)

                if obu["color-description-present-flag"]:
                    obu["color-primaries"] = buf.rb(8)
                    obu["transfer-characteristics"] = buf.rb(8)
                    obu["matrix-coefficients"] = buf.rb(8)

                if obu.get("monochrome"):
                    obu["color-range"] = buf.rb(1)
                    obu["subsampling-x"] = 1
                    obu["subsampling-y"] = 1
                else:
                    if (
                        obu.get("color-primaries") == 1
                        and obu.get("transfer-characteristics") == 13
                        and obu.get("matrix-coefficients") == 0
                    ):
                        obu["color-range"] = 1
                        obu["subsampling-x"] = 0
                        obu["subsampling-y"] = 0
                    else:
                        obu["color-range"] = buf.rb(1)

                        if obu["seq-profile"] == 0:
                            obu["subsampling-x"] = 1
                            obu["subsampling-y"] = 1
                        elif obu["seq-profile"] == 1:
                            obu["subsampling-x"] = 0
                            obu["subsampling-y"] = 0
                        else:
                            if bit_depth == 12:
                                obu["subsampling-x"] = buf.rb(1)
                                if obu["subsampling-x"]:
                                    obu["subsampling-y"] = buf.rb(1)
                                else:
                                    obu["subsampling-y"] = 0
                            else:
                                obu["subsampling-x"] = 1
                                obu["subsampling-y"] = 0

                        if obu.get("subsampling-x") and obu.get("subsampling-y"):
                            obu["chroma-sample-position"] = buf.rb(2)

                    obu["separate-uv-delta-q"] = buf.rb(1)

                obu["film-grain-params-present"] = buf.rb(1)

                buf.align()
                state["seq"] = obu
            case "TEMPORAL_DELIMITER" | "PADDING":
                pass
            case "METADATA":
                obu["metadata-type"] = utils.unraw(
                    buf.ruleb(),
                    1,
                    {
                        1: "HDR_CLL",
                        2: "HDR_MDCV",
                        3: "SCALABILITY",
                        4: "ITUT_T35",
                        5: "TIMECODE",
                    },
                    True,
                )
                match obu["metadata-type"]:
                    case "HDR_CLL":
                        obu["max-cll"] = buf.rb(16)
                        obu["max-fall"] = buf.rb(16)
                    case "HDR_MDCV":
                        obu["primaries"] = [(buf.rb(16), buf.rb(16)) for _ in range(0, 3)]
                        obu["white-point"] = (buf.rb(16), buf.rb(16))
                        obu["luminance-max"] = buf.rb(32)
                        obu["luminance-min"] = buf.rb(32)
                    case "ITUT_T35":
                        country = buf.rb(8)
                        obu["country-code"] = country
                        if country == 0xff:
                            obu["country-code-extension"] = buf.rb(8)
                        obu["payload"] = buf.rh(max(0, buf.unit if buf.unit is not None else buf.available()))
                    case "SCALABILITY":
                        obu["scalability-mode-idc"] = buf.rb(8)
                        if obu["scalability-mode-idc"] == 14:  # SCALABILITY_SS
                            cnt_m1 = buf.rb(2)
                            dim_flag = buf.rb(1)
                            desc_flag = buf.rb(1)
                            tgroup_flag = buf.rb(1)
                            buf.rb(3)  # reserved
                            obu["spatial-layers-cnt-minus-1"] = cnt_m1
                            if dim_flag:
                                obu["spatial-layer-dimensions"] = [
                                    {"max-width": buf.rb(16), "max-height": buf.rb(16)} for _ in range(0, cnt_m1 + 1)
                                ]
                            if desc_flag:
                                obu["spatial-layer-ref-ids"] = [buf.rb(8) for _ in range(0, cnt_m1 + 1)]
                            if tgroup_flag:
                                tg_size = buf.rb(8)
                                groups = []
                                for _ in range(0, tg_size):
                                    g: dict = {
                                        "temporal-id": buf.rb(3),
                                        "temporal-switching-up-point": buf.rb(1),
                                        "spatial-switching-up-point": buf.rb(1),
                                    }
                                    ref_cnt = buf.rb(3)
                                    g["ref-pic-diffs"] = [buf.rb(8) for _ in range(0, ref_cnt)]
                                    groups.append(g)
                                obu["temporal-groups"] = groups
                    case "TIMECODE":
                        obu["counting-type"] = buf.rb(5)
                        obu["full-timestamp-flag"] = buf.rb(1)
                        obu["discontinuity-flag"] = buf.rb(1)
                        obu["cnt-dropped-flag"] = buf.rb(1)
                        obu["n-frames"] = buf.rb(9)
                        if obu["full-timestamp-flag"]:
                            obu["seconds"] = buf.rb(6)
                            obu["minutes"] = buf.rb(6)
                            obu["hours"] = buf.rb(5)
                        elif buf.rb(1):
                            obu["seconds"] = buf.rb(6)
                            if buf.rb(1):
                                obu["minutes"] = buf.rb(6)
                                if buf.rb(1):
                                    obu["hours"] = buf.rb(5)
                        tlen = buf.rb(5)
                        obu["time-offset-length"] = tlen
                        if tlen > 0:
                            obu["time-offset-value"] = buf.rb(tlen)
                    case _:
                        obu["unknown"] = True
            case "FRAME_HEADER" | "REDUNDANT_FRAME_HEADER" | "FRAME":
                seq = state.get("seq")
                if seq is not None:
                    reduced = seq.get("reduced-still-picture-header", 0)
                    frame_id_present = seq.get("frame-id-numbers-present-flag", 0)
                    id_len = (
                        seq.get("additional-frame-id-length-minus-one", 0) + seq.get("delta-frame-id-length-minus-two", 0) + 3
                        if frame_id_present
                        else 0
                    )
                    if reduced:
                        obu["show-existing-frame"] = 0
                        obu["frame-type"] = "KEY_FRAME"
                        frame_type_raw = 0
                        obu["show-frame"] = 1
                        obu["showable-frame"] = 0
                        obu["error-resilient-mode"] = 1
                    else:
                        obu["show-existing-frame"] = buf.rb(1)
                        if obu["show-existing-frame"]:
                            obu["frame-to-show-map-idx"] = buf.rb(3)
                            if seq.get("decoder-model-info-present-flag") and not seq.get("equal-picture-interval"):
                                n_fpt = seq.get("frame-presentation-time-length-minus-one", 0) + 1
                                obu["frame-presentation-time"] = buf.rb(n_fpt)
                            if frame_id_present:
                                obu["display-frame-id"] = buf.rb(id_len)
                            buf.align()
                            buf.sapunit()
                            return obu

                        frame_type_raw = buf.rb(2)
                        obu["frame-type"] = utils.unraw(
                            frame_type_raw,
                            1,
                            {0: "KEY_FRAME", 1: "INTER_FRAME", 2: "INTRA_ONLY_FRAME", 3: "SWITCH_FRAME"},
                            True,
                        )
                        obu["show-frame"] = buf.rb(1)
                        if (
                            obu["show-frame"]
                            and seq.get("decoder-model-info-present-flag")
                            and not seq.get("equal-picture-interval")
                        ):
                            n_fpt = seq.get("frame-presentation-time-length-minus-one", 0) + 1
                            obu["frame-presentation-time"] = buf.rb(n_fpt)
                        obu["showable-frame"] = (frame_type_raw != 0) if obu["show-frame"] else buf.rb(1)
                        obu["error-resilient-mode"] = (
                            1 if (frame_type_raw == 3 or (frame_type_raw == 0 and obu["show-frame"])) else buf.rb(1)
                        )

                    frame_is_intra = frame_type_raw in (0, 2)
                    obu["disable-cdf-update"] = buf.rb(1)
                    if seq.get("seq-force-screen-content-tools", 2) == 2:
                        obu["allow-screen-content-tools"] = buf.rb(1)
                    else:
                        obu["allow-screen-content-tools"] = seq.get("seq-force-screen-content-tools", 0)
                    if obu["allow-screen-content-tools"]:
                        if seq.get("seq-force-integer-mv", 2) == 2:
                            obu["force-integer-mv"] = buf.rb(1)
                        else:
                            obu["force-integer-mv"] = seq.get("seq-force-integer-mv", 0)
                    else:
                        obu["force-integer-mv"] = 0
                    if frame_is_intra:
                        obu["force-integer-mv"] = 1
                    if frame_id_present:
                        obu["current-frame-id"] = buf.rb(id_len)
                    if frame_type_raw == 3:
                        obu["frame-size-override-flag"] = 1
                    elif reduced:
                        obu["frame-size-override-flag"] = 0
                    else:
                        obu["frame-size-override-flag"] = buf.rb(1)
                    order_hint_bits = seq.get("order-hint-bits-minus-1", -1) + 1 if seq.get("enable-order-hint") else 0
                    if order_hint_bits:
                        obu["order-hint"] = buf.rb(order_hint_bits)
                    if frame_is_intra or obu["error-resilient-mode"]:
                        obu["primary-ref-frame"] = 7
                    else:
                        obu["primary-ref-frame"] = buf.rb(3)
                    if seq.get("decoder-model-info-present-flag"):
                        brt_present = buf.rb(1)
                        obu["buffer-removal-time-present-flag"] = brt_present
                        if brt_present:
                            n_brt = seq.get("buffer-removal-time-length-minus-one", 0) + 1
                            brts = []
                            for op in seq.get("operating-points", []):
                                if op.get("decoder-model-present-for-this-op"):
                                    op_idc = op.get("operating-point-idc", 0)
                                    in_t = (op_idc >> obu.get("temporal-id", 0)) & 1
                                    in_s = (op_idc >> (obu.get("spatial-id", 0) + 8)) & 1
                                    if op_idc == 0 or (in_t and in_s):
                                        brts.append(buf.rb(n_brt))
                            obu["buffer-removal-times"] = brts
                    if frame_type_raw == 3 or (frame_type_raw == 0 and obu["show-frame"]):
                        obu["refresh-frame-flags"] = 0xff
                    else:
                        obu["refresh-frame-flags"] = buf.rb(8)
                    if (
                        (not frame_is_intra or obu["refresh-frame-flags"] != 0xff)
                        and obu["error-resilient-mode"]
                        and order_hint_bits
                    ):
                        obu["ref-order-hint"] = [buf.rb(order_hint_bits) for _ in range(0, 8)]
                    if frame_is_intra:
                        if obu["frame-size-override-flag"]:
                            w_bits = seq.get("frame-width-bits-minus-one", 0) + 1
                            h_bits = seq.get("frame-height-bits-minus-one", 0) + 1
                            obu["frame-width"] = buf.rb(w_bits) + 1
                            obu["frame-height"] = buf.rb(h_bits) + 1
                        else:
                            obu["frame-width"] = seq.get("max-frame-width-minus-one", 0) + 1
                            obu["frame-height"] = seq.get("max-frame-height-minus-one", 0) + 1
                        if seq.get("enable-superres"):
                            obu["use-superres"] = buf.rb(1)
                            if obu["use-superres"]:
                                obu["coded-denom"] = buf.rb(3)
                        if buf.rb(1):
                            obu["render-width"] = buf.rb(16) + 1
                            obu["render-height"] = buf.rb(16) + 1
            case _:
                obu["unknown"] = True

        buf.align()
        buf.sapunit()

        return obu

    @staticmethod
    def read_av2_rg(buf: Buf, n: int) -> int:
        for q in range(0, 32):
            if buf.rb(1) == 0:
                return (q << n) + buf.rb(n)
        return -1

    @staticmethod
    def read_av2_metadata_unit(buf: Buf, metadata_type: int, payload_size: int) -> dict:
        unit: dict = {}
        unit["metadata-type"] = utils.unraw(
            metadata_type,
            1,
            {
                1: "HDR_CLL",
                2: "HDR_MDCV",
                3: "ITUT_T35",
                4: "TIMECODE",
                5: "DECODED_FRAME_HASH",
                6: "BANDING_HINTS",
                7: "ICC_PROFILE",
                8: "SCAN_TYPE",
                9: "TEMPORAL_POINT_INFO",
                10: "USER_DATA_UNREGISTERED",
            },
            True,
        )
        unit["payload-size"] = payload_size
        buf.pasunit(payload_size)

        match unit["metadata-type"]:
            case "HDR_CLL":
                unit["max-cll"] = buf.rb(16)
                unit["max-fall"] = buf.rb(16)
            case "HDR_MDCV":
                unit["primaries"] = [(buf.rb(16), buf.rb(16)) for _ in range(0, 3)]
                unit["white-point"] = (buf.rb(16), buf.rb(16))
                unit["luminance-max"] = buf.rb(32)
                unit["luminance-min"] = buf.rb(32)
            case "ITUT_T35":
                country = buf.rb(8)
                unit["country-code"] = country
                t35_size = payload_size - 1
                if country == 0xff:
                    unit["country-code-extension"] = buf.rb(8)
                    t35_size -= 1
                unit["payload"] = buf.rh(max(0, t35_size))
            case "TIMECODE":
                unit["counting-type"] = buf.rb(5)
                unit["full-timestamp-flag"] = buf.rb(1)
                unit["discontinuity-flag"] = buf.rb(1)
                unit["cnt-dropped-flag"] = buf.rb(1)
                unit["n-frames"] = buf.rb(9)
                if unit["full-timestamp-flag"]:
                    unit["seconds"] = buf.rb(6)
                    unit["minutes"] = buf.rb(6)
                    unit["hours"] = buf.rb(5)
                elif buf.rb(1):
                    unit["seconds"] = buf.rb(6)
                    if buf.rb(1):
                        unit["minutes"] = buf.rb(6)
                        if buf.rb(1):
                            unit["hours"] = buf.rb(5)
                tlen = buf.rb(5)
                unit["time-offset-length"] = tlen
                if tlen > 0:
                    unit["time-offset-value"] = buf.rb(tlen)
            case "BANDING_HINTS":
                unit["coding-banding-present-flag"] = buf.rb(1)
                unit["source-banding-present-flag"] = buf.rb(1)
                if unit["coding-banding-present-flag"] and buf.rb(1):
                    num_comp = 3 if buf.rb(1) else 1
                    comps: list[dict | None] = []
                    for _ in range(0, num_comp):
                        present = buf.rb(1)
                        if present:
                            comps.append({"max-band-width-minus-4": buf.rb(6), "max-band-step-minus-1": buf.rb(4)})
                        else:
                            comps.append(None)
                    unit["components"] = comps
                    if buf.rb(1):
                        rows = buf.rb(5) + 1
                        cols = buf.rb(5) + 1
                        unit["band-unit-rows"] = rows
                        unit["band-unit-cols"] = cols
                        if buf.rb(1):
                            unit["band-block-in-luma-samples"] = buf.rb(3)
                            unit["vert-sizes"] = [buf.rb(5) + 1 for _ in range(0, rows)]
                            unit["horz-sizes"] = [buf.rb(5) + 1 for _ in range(0, cols)]
                        unit["band-unit-flags"] = [buf.rb(1) for _ in range(0, rows * cols)]
            case "ICC_PROFILE":
                unit["payload"] = buf.rh(max(0, payload_size))
            case "SCAN_TYPE":
                unit["pic-struct-type"] = buf.rb(5)
                unit["source-scan-type-idc"] = buf.rb(2)
                unit["duplicate-flag"] = buf.rb(1)
            case "TEMPORAL_POINT_INFO":
                unit["frame-presentation-time"] = buf.ruleb()
            case "DECODED_FRAME_HASH":
                unit["hash-type"] = buf.rb(4)
                per_plane = buf.rb(1)
                unit["per-plane"] = per_plane
                unit["has-grain"] = buf.rb(1)
                is_mono = buf.rb(1)
                unit["is-monochrome"] = is_mono
                buf.rb(1)  # reserved
                if per_plane:
                    unit["plane-hashes"] = [buf.rh(16) for _ in range(0, 1 if is_mono else 3)]
                else:
                    unit["frame-hash"] = buf.rh(16)
            case "USER_DATA_UNREGISTERED":
                unit["uuid"] = buf.ruuid()
                unit["payload"] = buf.rh(max(0, payload_size - 16))
            case _:
                unit["payload"] = buf.rh(max(0, payload_size))
                unit["unknown"] = True

        buf.align()
        buf.sapunit()
        return unit

    @staticmethod
    def read_av2_obu(buf: Buf, state={}) -> dict:
        """Read an AV2 OBU"""
        obu: dict = {}
        obu["offset"] = buf.tell()
        obu["length"] = buf.ruleb()
        buf.pasunit(obu["length"])

        obu["extension-flag"] = buf.rb(1)
        obu["type"] = utils.unraw(
            buf.rb(5),
            1,
            FFMpreg.AV2_OBU_TYPES,
            True,
        )
        obu["tlayer-id"] = buf.rb(2)

        if obu["extension-flag"]:
            obu["mlayer-id"] = buf.rb(3)
            obu["xlayer-id"] = buf.rb(5)
            payload_size = obu["length"] - 2
        else:
            payload_size = obu["length"] - 1

        if "seq" not in state:
            state["seq"] = {}

        # BOOK New FFMpreg AV2 OBU
        match obu["type"]:
            case "TEMPORAL_DELIMITER" | "PADDING":
                pass
            case "CLOSED_LOOP_KEY" | "REGULAR_TILE_GROUP":
                is_first = buf.rb(1)
                obu["is-first-tile-group"] = is_first
                frame_hdr_present = 1 if is_first else buf.rb(1)
                obu["frame-header-present-flag"] = frame_hdr_present
                if frame_hdr_present:
                    cur_mfh_id = buf.ruvlc()
                    obu["cur-mfh-id"] = cur_mfh_id
                    seq = None
                    if cur_mfh_id == 0:
                        seq_id = buf.ruvlc()
                        obu["seq-header-id"] = seq_id
                        seq = state["seq"].get(seq_id)
                    if seq is not None:
                        single_pic = seq.get("single-picture-header-flag", 0)
                        if single_pic:
                            frame_type = "KEY_FRAME"
                            obu["frame-type"] = frame_type
                            obu["immediate-output-frame"] = 1
                            obu["implicit-output-frame"] = 0
                            obu["frame-size-override-flag"] = 0
                        else:
                            if obu["type"] == "CLOSED_LOOP_KEY":
                                frame_type = "KEY_FRAME"
                            else:
                                frame_is_inter = buf.rb(1)
                                frame_type = "INTER_FRAME" if frame_is_inter else "INTRA_ONLY_FRAME"
                            obu["frame-type"] = frame_type
                            lt_bits = seq.get("long-term-frame-id-bits", 0)
                            if frame_type == "KEY_FRAME" and lt_bits:
                                obu["long-term-id"] = buf.rb(lt_bits) - 1
                            imm = buf.rb(1)
                            obu["immediate-output-frame"] = imm
                            if imm or seq.get("monotonic-output-order-flag", 0):
                                obu["implicit-output-frame"] = 0
                            else:
                                obu["implicit-output-frame"] = buf.rb(1)
                            obu["frame-size-override-flag"] = buf.rb(1)
                            oh_bits = seq.get("order-hint-bits", 0)
                            if oh_bits:
                                obu["order-hint"] = buf.rb(oh_bits)
                                if frame_type == "INTER_FRAME":
                                    sig_prim = buf.rb(1)
                                    obu["signal-primary-ref-frame"] = sig_prim
                                    obu["disable-cross-frame-cdf-init"] = buf.rb(1)
                                    if sig_prim:
                                        obu["primary-ref-frame"] = buf.rb(3)
            case "SEQUENCE_HEADER":
                seq_id = buf.ruvlc()
                obu["seq-header-id"] = seq_id
                obu["seq-profile-idc"] = buf.rb(5)
                single_pic = buf.rb(1)
                obu["single-picture-header-flag"] = single_pic
                obu["seq-level-idx"] = buf.rb(5)
                if obu["seq-level-idx"] > 3 and not single_pic:
                    obu["seq-tier"] = buf.rb(1)
                else:
                    obu["seq-tier"] = 0
                obu["chroma-format-idc"] = buf.ruvlc()
                obu["bit-depth-idc"] = buf.ruvlc()
                if single_pic:
                    obu["seq-lcr-id"] = 0
                    obu["still-picture"] = 1
                    obu["max-tlayer-id"] = 0
                    obu["max-mlayer-id"] = 0
                    obu["seq-max-mlayer-cnt"] = 1
                    obu["monotonic-output-order-flag"] = 1
                else:
                    obu["seq-lcr-id"] = buf.rb(3)
                    obu["still-picture"] = buf.rb(1)
                    obu["max-tlayer-id"] = buf.rb(2)
                    obu["max-mlayer-id"] = buf.rb(3)
                    if obu["max-mlayer-id"] > 0:
                        n = obu["max-mlayer-id"].bit_length()
                        obu["seq-max-mlayer-cnt"] = buf.rb(n) + 1
                    else:
                        obu["seq-max-mlayer-cnt"] = 1
                    obu["monotonic-output-order-flag"] = buf.rb(1)
                obu["frame-width-bits-minus-1"] = buf.rb(4)
                obu["frame-height-bits-minus-1"] = buf.rb(4)
                obu["max-frame-width"] = buf.rb(obu["frame-width-bits-minus-1"] + 1) + 1
                obu["max-frame-height"] = buf.rb(obu["frame-height-bits-minus-1"] + 1) + 1
                if buf.rb(1):
                    obu["cropping-window"] = {
                        "left": buf.ruvlc(),
                        "right": buf.ruvlc(),
                        "top": buf.ruvlc(),
                        "bottom": buf.ruvlc(),
                    }
                if not single_pic:
                    obu["seq-initial-display-delay-present-flag"] = buf.rb(1)
                    if obu["seq-initial-display-delay-present-flag"]:
                        obu["seq-initial-display-delay-minus-1"] = buf.rb(4)
                    obu["decoder-model-info-present-flag"] = buf.rb(1)
                    if obu["decoder-model-info-present-flag"]:
                        obu["num-units-in-decoding-tick"] = buf.rb(32)
                        if buf.rb(1):
                            obu["decoder-buffer-delay"] = buf.ruvlc()
                            obu["encoder-buffer-delay"] = buf.ruvlc()
                            obu["low-delay-mode-flag"] = buf.rb(1)
                if obu["max-mlayer-id"] > 0 and buf.rb(1):
                    for curr in range(1, obu["max-mlayer-id"] + 1):
                        for _ in range(curr, -1, -1):
                            buf.rb(1)
                if obu["max-tlayer-id"] > 0 and buf.rb(1):
                    multi = buf.rb(1) if obu["max-mlayer-id"] > 0 else 0
                    for ml in range(0, obu["max-mlayer-id"] + 1):
                        for curr in range(1, obu["max-tlayer-id"] + 1):
                            for _ in range(curr, -1, -1):
                                if multi or ml == 0:
                                    buf.rb(1)
                state["seq"][seq_id] = obu
            case "MSDO":
                num_streams = buf.rb(3) + 2
                obu["num-streams"] = num_streams
                obu["multistream-profile-idc"] = buf.rb(5)
                obu["multistream-level-idx"] = buf.rb(5)
                obu["multistream-tier"] = buf.rb(1)
                even = buf.rb(1)
                obu["even-allocation-flag"] = even
                if not even:
                    obu["large-picture-idc"] = buf.rb(3)
                obu["sub-streams"] = [
                    {
                        "sub-xlayer-id": buf.rb(5),
                        "max-profile": buf.rb(5),
                        "max-level": buf.rb(5),
                        "max-tier": buf.rb(1),
                    }
                    for _ in range(0, num_streams)
                ]
                obu["doh-constraint-flag"] = buf.rb(1)
            case "MULTI_FRAME_HEADER":
                obu["mfh-seq-header-id"] = buf.ruvlc()
                obu["mfh-id"] = buf.ruvlc() + 1
                if buf.rb(1):
                    w_bits = buf.rb(4) + 1
                    h_bits = buf.rb(4) + 1
                    obu["mfh-frame-width"] = buf.rb(w_bits) + 1
                    obu["mfh-frame-height"] = buf.rb(h_bits) + 1
                if buf.rb(1):
                    obu["mfh-apply-deblocking-filter"] = [buf.rb(1) for _ in range(0, 4)]
                if buf.rb(1):
                    obu["mfh-ext-seg-flag"] = buf.rb(1)
                    obu["mfh-allow-seg-info-change"] = buf.rb(1)
            case "CONTENT_INTERPRETATION":
                scan_type = buf.rb(2)
                obu["scan-type-idc"] = scan_type
                color_desc = buf.rb(1)
                chroma_pos = buf.rb(1)
                aspect_info = buf.rb(1)
                timing_present = buf.rb(1)
                buf.rb(2)  # reserved
                if color_desc:
                    color_idc = FFMpreg.read_av2_rg(buf, 2)
                    obu["color-description-idc"] = color_idc
                    if color_idc == 0:
                        obu["color-primaries"] = buf.rb(8)
                        obu["transfer-characteristics"] = buf.rb(8)
                        obu["matrix-coefficients"] = buf.rb(8)
                    obu["full-range-flag"] = buf.rb(1)
                if chroma_pos:
                    obu["chroma-sample-position-top"] = buf.ruvlc()
                    obu["chroma-sample-position-bottom"] = obu["chroma-sample-position-top"] if scan_type == 1 else buf.ruvlc()
                if aspect_info:
                    ar_idc = buf.rb(8)
                    obu["aspect-ratio-idc"] = ar_idc
                    if ar_idc == 255:
                        obu["sar-width"] = buf.ruvlc()
                        obu["sar-height"] = buf.ruvlc()
                if timing_present:
                    obu["num-units-in-display-tick"] = buf.rb(32)
                    obu["time-scale"] = buf.rb(32)
                    if buf.rb(1):
                        obu["num-ticks-per-picture-minus-1"] = buf.ruvlc()
            case "METADATA_SHORT":
                obu["is-suffix"] = buf.rb(1)
                obu["layer-idc"] = buf.rb(3)
                cancel = buf.rb(1)
                obu["cancel-flag"] = cancel
                obu["persistence-idc"] = buf.rb(3)
                start_pos = buf.tell()
                meta_type = buf.ruleb()
                leb_bytes = buf.tell() - start_pos
                if not cancel:
                    mu_size = max(0, payload_size - 1 - leb_bytes)
                    obu["unit"] = FFMpreg.read_av2_metadata_unit(buf, meta_type, mu_size)
                else:
                    obu["metadata-type"] = meta_type
            case "METADATA_GROUP":
                obu["is-suffix"] = buf.rb(1)
                obu["necessity-idc"] = buf.rb(2)
                obu["application-id"] = buf.rb(5)
                unit_cnt = buf.ruleb() + 1
                units = []
                xlayer_id = obu.get("xlayer-id", 0)
                for _ in range(0, unit_cnt):
                    meta_type = buf.ruleb()
                    hdr_size = buf.rb(7)
                    cancel = buf.rb(1)
                    hdr_rem = hdr_size
                    mu_size = 0
                    meta_hdr: dict = {"cancel-flag": cancel}
                    if not cancel:
                        start_pos = buf.tell()
                        mu_size = buf.ruleb()
                        hdr_rem -= buf.tell() - start_pos
                        meta_hdr["layer-idc"] = buf.rb(3)
                        meta_hdr["persistence-idc"] = buf.rb(3)
                        meta_hdr["priority"] = buf.rb(8)
                        buf.rb(2)  # reserved
                        hdr_rem -= 2
                        if meta_hdr["layer-idc"] == 3:
                            if xlayer_id == 31:  # GLOBAL_XLAYER_ID
                                xmap = buf.rb(32)
                                hdr_rem -= 4
                                meta_hdr["xlayer-map"] = xmap
                                meta_hdr["mlayer-maps"] = []
                                for n in range(0, 31):
                                    if xmap & (1 << n):
                                        meta_hdr["mlayer-maps"].append(buf.rb(8))
                                        hdr_rem -= 1
                            else:
                                meta_hdr["mlayer-map"] = buf.rb(8)
                                hdr_rem -= 1
                    for _ in range(0, max(0, hdr_rem)):
                        buf.rb(8)
                    if not cancel:
                        unit = FFMpreg.read_av2_metadata_unit(buf, meta_type, mu_size)
                        unit["header"] = meta_hdr
                        units.append(unit)
                    else:
                        units.append({"metadata-type": meta_type, "header": meta_hdr})
                obu["units"] = units
            case _:
                obu["unknown"] = True

        buf.align()
        buf.sapunit()
        return obu

    @staticmethod
    def read_dvbsub_packet(buf: Buf) -> dict:
        """Read a DVB subtitle packet"""
        # BOOK New FFMpreg DVBSUB type
        op = {}

        buf.skip(1)
        op["type"] = utils.unraw(
            buf.ru8(),
            1,
            {
                0x10: "Page Composition Segment",
                0x11: "Region Composition Segments",
                0x12: "CLUT Definition Segment",
                0x13: "Object Data Segment",
                0x14: "Display Definition Segment",
                0x80: "End of Display Set",
            },
            True,
        )
        op["page-id"] = buf.ru16()
        op["length"] = buf.ru16()

        buf.pasunit(op["length"])

        op["data"] = {}
        match op["type"]:
            case "Display Definition Segment":
                op["data"]["dds-version"] = buf.rb(4)
                op["data"]["display-window-flag"] = buf.rb(4)
                op["data"]["width"] = buf.ru16() + 1
                op["data"]["height"] = buf.ru16() + 1
            case "Page Composition Segment":
                op["data"]["page-timeout"] = buf.ru8()
                op["data"]["page-version-number"] = buf.rb(4)
                op["data"]["page-state"] = buf.rb(2)
                op["data"]["reserved"] = buf.rb(2)
            case "Region Composition Segments":
                op["data"]["region-id"] = buf.ru8()
                op["data"]["region_version_number"] = buf.rb(4)
                op["data"]["region_fill_flag"] = buf.rb(1)
                op["data"]["reserved0"] = buf.rb(3)
                op["data"]["region-width"] = buf.ru16()
                op["data"]["region-height"] = buf.ru16()
                op["data"]["region-level-of-compatibility"] = buf.rb(3)
                op["data"]["region-depth"] = buf.rb(3)
                op["data"]["reserved1"] = buf.rb(2)
                op["data"]["clut-id"] = buf.ru8()
                op["data"]["region-8-bit-pixel-code"] = buf.ru8()
                op["data"]["region-4-bit-pixel-code"] = buf.rb(4)
                op["data"]["region-2-bit-pixel-code"] = buf.rb(2)
                op["data"]["reserved2"] = buf.rb(2)
            case "CLUT Definition Segment":
                op["data"]["clut-id"] = buf.ru8()
                op["data"]["clut-version-number"] = buf.ru8() >> 4

                op["data"]["entries"] = []
                while buf.hasunit():
                    entry = {}
                    entry["id"] = buf.ru8()
                    entry["2-bit-clut-entry-flag"] = buf.rb(1)
                    entry["4-bit-clut-entry-flag"] = buf.rb(1)
                    entry["8-bit-clut-entry-flag"] = buf.rb(1)
                    entry["reserved"] = buf.rb(4)
                    entry["full-range-flag"] = buf.rb(1)

                    if entry["full-range-flag"]:
                        entry["y"] = buf.ru8()
                        entry["cr"] = buf.ru8()
                        entry["cb"] = buf.ru8()
                        entry["t"] = buf.ru8()
                    else:
                        entry["y"] = buf.rb(4)
                        entry["cr"] = buf.rb(4)
                        entry["cb"] = buf.rb(4)
                        entry["t"] = buf.rb(4)

                    op["data"]["entries"].append(entry)
            case "Object Data Segment":
                op["data"]["object-id"] = buf.ru16()
                op["data"]["version-number"] = buf.rb(4)
                op["data"]["coding-method"] = buf.rb(2)
                op["data"]["non-modifying-colour-flag"] = buf.rb(1)
                op["data"]["reserved"] = buf.rb(1)

                if op["data"]["coding-method"] == 0b00:
                    op["data"]["topfield-pixel-code-length"] = buf.ru16()
                    op["data"]["bottomfield-pixel-code-length"] = buf.ru16()
            case "End of Display Set":
                pass
            case _:
                op["unknown"] = True

        buf.sapunit()

        return op

    @staticmethod
    def read_ac3_frame(buf: Buf) -> dict:
        """Read an AC3 frame"""
        AC3_FRAME_SIZES = [
            [
                64,
                64,
                80,
                80,
                96,
                96,
                112,
                112,
                128,
                128,
                160,
                160,
                192,
                192,
                224,
                224,
                256,
                256,
                320,
                320,
                384,
                384,
                448,
                448,
                512,
                512,
                640,
                640,
                768,
                768,
                896,
                896,
                1024,
                1024,
                1152,
                1152,
                1280,
                1280,
            ],
            [
                69,
                70,
                87,
                88,
                104,
                105,
                121,
                122,
                139,
                140,
                174,
                175,
                208,
                209,
                243,
                244,
                278,
                279,
                348,
                349,
                417,
                418,
                487,
                488,
                557,
                558,
                696,
                697,
                835,
                836,
                975,
                976,
                1114,
                1115,
                1253,
                1254,
                1393,
                1394,
            ],
            [
                96,
                96,
                120,
                120,
                144,
                144,
                168,
                168,
                192,
                192,
                240,
                240,
                288,
                288,
                336,
                336,
                384,
                384,
                480,
                480,
                576,
                576,
                672,
                672,
                768,
                768,
                960,
                960,
                1152,
                1152,
                1344,
                1344,
                1536,
                1536,
                1728,
                1728,
                1920,
                1920,
            ],
        ]

        frame: dict = {}

        buf.skip(2)
        frame["crc1"] = buf.ru16()
        fscod = buf.rb(2)
        frame["fscod"] = utils.unraw(fscod, 1, {0b00: "48 kHz", 0b01: "44.1 kHz", 0b10: "32 kHz"}, True)
        frame["frmsizecod"] = buf.rb(6)
        frame["bsid"] = buf.rb(5)
        frame["bsmod"] = buf.rb(3)

        frame["length"] = AC3_FRAME_SIZES[fscod][frame["frmsizecod"]] * 2
        buf.pasunit(frame["length"] - 6)

        frame["acmod"] = buf.rb(3)

        if (frame["acmod"] & 0x1) and (frame["acmod"] != 0x1):
            frame["cmixlev"] = buf.rb(2)

        if frame["acmod"] & 0x4:
            frame["surmixlev"] = buf.rb(2)

        if frame["acmod"] == 0x2:
            frame["dsurmod"] = buf.rb(2)

        frame["lfeon"] = buf.rb(1)
        frame["dialnorm"] = buf.rb(5)

        frame["compre"] = buf.rb(1)
        if frame["compre"]:
            frame["compr"] = buf.rb(8)

        frame["langcode"] = buf.rb(1)
        if frame["langcode"]:
            frame["langcod"] = buf.rb(8)

        if frame["acmod"] == 0:
            frame["dialnorm2"] = buf.rb(5)

            frame["compr2e"] = buf.rb(1)
            if frame["compr2e"]:
                frame["compr2"] = buf.rb(8)

            frame["langcod2e"] = buf.rb(1)
            if frame["langcod2e"]:
                frame["langcod2"] = buf.rb(8)

        frame["audprodie"] = buf.rb(1)
        if frame["audprodie"]:
            frame["mixlevel"] = buf.rb(5)
            frame["roomtyp"] = buf.rb(2)

        if frame["acmod"] == 0:
            frame["audprodi2e"] = buf.rb(1)
            if frame["audprodi2e"]:
                frame["mixlevel2"] = buf.rb(5)
                frame["roomtyp2"] = buf.rb(2)

        frame["copyrightb"] = buf.rb(1)
        frame["origbs"] = buf.rb(1)

        frame["timecod1e"] = buf.rb(1)
        if frame["timecod1e"]:
            frame["timecod1"] = buf.rb(14)

        frame["timecod2e"] = buf.rb(1)
        if frame["timecod2e"]:
            frame["timecod2"] = buf.rb(14)

        frame["addbsie"] = buf.rb(1)
        if frame["addbsie"]:
            frame["addbsil"] = buf.rb(6)
            frame["addbsi"] = [buf.rb(8) for _ in range(frame["addbsil"] + 1)]

        buf.align()

        buf.sapunit()

        return frame

    @staticmethod
    def read_mp2_frame(buf: Buf) -> dict:
        """Read a MP2 frame"""
        frame = {}

        # actually MP3
        if (buf.pu16() >> 1) & 0x03 == 0b01:
            return FFMpreg.read_mp3_frame(buf)

        buf.rb(12)
        frame["version-id"] = buf.rb(1)
        frame["layer"] = buf.rb(2)
        frame["protection-bit"] = buf.rb(1)
        frame["bitrate"] = [
            [
                None,
                8,
                16,
                24,
                32,
                40,
                48,
                56,
                64,
                80,
                96,
                112,
                128,
                144,
                160,
                None,
            ],
            [
                None,
                32,
                48,
                56,
                64,
                80,
                96,
                112,
                128,
                160,
                192,
                224,
                256,
                320,
                384,
                None,
            ],
        ][frame["version-id"]][buf.rb(4)]
        if frame["bitrate"] is not None:
            frame["bitrate"] *= 1000
        frame["sampling-rate"] = [[22050, 24000, 16000, None], [44100, 48000, 32000, None]][frame["version-id"]][buf.rb(2)]
        frame["padding-bit"] = buf.rb(1)
        frame["private-bit"] = buf.rb(1)
        frame["channel-mode"] = buf.rb(2)
        frame["mode-extension"] = buf.rb(2)
        frame["copyright"] = buf.rb(1)
        frame["original-copy"] = buf.rb(1)
        frame["emphasis"] = buf.rb(2)

        if frame["protection-bit"] == 0:
            frame["crc"] = buf.pb(16)

        try:
            frame["length"] = (144 * frame["bitrate"] // frame["sampling-rate"]) + frame["padding-bit"]
        except Exception:
            frame["length"] = buf.available() + 4
            frame["invalid"] = True

        buf.skip(frame["length"] - 4)

        return frame

    @staticmethod
    def read_mp3_frame(buf: Buf) -> dict:
        """Read a MP3 frame"""
        frame = {}

        # actually MP2
        if (buf.pu16() >> 1) & 0x03 != 0b01:
            return FFMpreg.read_mp2_frame(buf)

        buf.rb(11)
        frame["version"] = utils.unraw(
            buf.rb(2),
            1,
            {0b00: "MPEG-2.5", 0b10: "MPEG-2", 0b11: "MPEG-1"},
            True,
        )
        frame["layer"] = utils.unraw(buf.rb(2), 1, {0b01: "Layer III"}, True)
        frame["error-protection"] = buf.rb(1) == 0
        frame["bitrate"] = {
            "MPEG-1": [
                None,
                32,
                40,
                48,
                56,
                64,
                80,
                96,
                112,
                128,
                160,
                192,
                224,
                256,
                320,
                -1,
            ],
            "MPEG-2": [
                None,
                8,
                16,
                24,
                32,
                40,
                48,
                56,
                64,
                80,
                96,
                112,
                128,
                144,
                160,
                -1,
            ],
            "MPEG-2.5": [
                None,
                8,
                16,
                24,
                32,
                40,
                48,
                56,
                64,
                80,
                96,
                112,
                128,
                144,
                160,
                -1,
            ],
        }[frame["version"]][buf.rb(4)]
        frame["frequency"] = {
            "MPEG-1": [44100, 48000, 32000, -1],
            "MPEG-2": [22050, 24000, 16000, -1],
            "MPEG-2.5": [11025, 12000, 8000, -1],
        }[frame["version"]][buf.rb(2)]
        frame["padding"] = buf.rb(1)
        frame["private"] = buf.rb(1)
        frame["mode"] = utils.unraw(
            buf.rb(2),
            1,
            {
                0b00: "Stereo",
                0b01: "Joint Stereo",
                0b10: "Dual Channel",
                0b11: "Single Channel",
            },
            True,
        )
        frame["mode-extension"] = buf.rb(2)
        frame["copyrighted"] = bool(buf.rb(1))
        frame["original"] = bool(buf.rb(1))
        frame["emphasis"] = buf.rb(2)

        if frame["error-protection"]:
            frame["crc"] = buf.pb(16)

        buf.skip(
            ((144 if frame["version"] == "MPEG-1" else 72) * frame["bitrate"] * 1000) // frame["frequency"]
            + frame["padding"]
            - 4
        )

        return frame

    @staticmethod
    def read_aac_frame(buf: Buf) -> dict:
        """Read an AAC frame"""
        frame = {}

        buf.rb(12)
        frame["id"] = utils.unraw(buf.rb(1), 1, {0x00: "MPEG-4", 0x01: "MPEG-2"}, True)
        frame["layer"] = buf.rb(2)
        frame["protection"] = buf.rb(1)
        frame["profile"] = utils.unraw(buf.rb(2), 1, {0x00: "Main", 0x01: "LC", 0x02: "SSR"}, True)
        frame["sampling-frequency"] = utils.unraw(
            buf.rb(4),
            1,
            {
                0x00: "96000",
                0x01: "88200",
                0x02: "64000",
                0x03: "48000",
                0x04: "44100",
                0x05: "32000",
                0x06: "24000",
                0x07: "22050",
                0x08: "16000",
                0x09: "12000",
                0x0a: "11025",
                0x0b: "8000",
                0x0c: "7350",
            },
            True,
        )
        frame["private"] = buf.rb(1)
        frame["channel-configuration"] = utils.unraw(
            buf.rb(3),
            1,
            {
                0x01: "Mono",
                0x02: "Stereo",
                0x03: "3.0",
                0x04: "3.0 + 1 rear",
                0x05: "4.0",
                0x06: "5.1 surround",
                0x07: "7.1 surround",
            },
            True,
        )
        frame["original"] = buf.rb(1)
        frame["home"] = buf.rb(1)
        frame["copyright"] = buf.rb(1)
        frame["copyright-start"] = buf.rb(1)
        frame["frame-length"] = buf.rb(13)
        frame["buffer-fullness"] = buf.rb(11)
        frame["block-count"] = buf.rb(2)

        buf.pasunit(frame["frame-length"] - 7)

        if frame["protection"] == 0:
            frame["crc"] = buf.ru16()

        if buf.rb(3) == 0b110:
            count = buf.rb(4)

            if buf.rb(4) == 0b0000:
                buf.rb(5)
                buf.skip(1)
                frame["version-string"] = buf.rs(count - 1)

        buf.align()

        buf.sapunit()

        return frame

    @staticmethod
    def read_mpeg2_packet(buf: Buf, state={}) -> dict:
        """Read a MPEG2 packet"""
        frame: dict = {}
        frame["offset"] = buf.tell()

        buf = Buf(buf.readunit())
        typ = buf.ru8()

        if typ >= 1 and typ <= 0xaf:
            frame["type"] = f"Slice Row {typ}"
            frame["quantizer-scale-code"] = buf.rb(5)
            intra_slice_flag = buf.rb(1)
            frame["intra-slice-flag"] = intra_slice_flag
            if intra_slice_flag:
                frame["intra-slice"] = buf.rb(1)
                frame["slice-id"] = buf.rb(7)
                extra_info: list[int] = []
                while buf.rb(1):
                    extra_info.append(buf.rb(8))
                if extra_info:
                    frame["extra-information-slice"] = extra_info
            return frame

        frame["type"] = utils.unraw(
            typ,
            1,
            {
                0x00: "Picture Start",
                0xb2: "User Data",
                0xb3: "Sequence Header",
                0xb4: "Sequence Error",
                0xb5: "Extension",
                0xb7: "Sequence End",
                0xb8: "Group of Pictures",
            },
            True,
        )

        match frame["type"]:
            case "Sequence Error" | "Sequence End":
                pass
            case "Sequence Header":
                frame["horizontal-size"] = buf.rb(12)
                frame["vertical-size"] = buf.rb(12)
                frame["aspect-ratio"] = utils.unraw(
                    buf.rb(4), 1, {0b0001: "1:1", 0b0010: "4:3", 0b0011: "16:9", 0b0100: "2.21:1"}, True
                )
                frame["framerate"] = utils.unraw(
                    buf.rb(4),
                    1,
                    {
                        0b0001: "23.976",
                        0b0010: "24",
                        0b0011: "25",
                        0b0100: "29.97",
                        0b0101: "30",
                        0b0110: "50",
                        0b0111: "59.94",
                        0b1000: "60",
                    },
                    True,
                )
                frame["bitrate"] = buf.rb(18)
                frame["marker"] = buf.rb(1)
                frame["vbv-buffer-size"] = buf.rb(10)
                frame["constrained-parameters"] = buf.rb(1)
                frame["load-intra-quantizer-matrix"] = buf.rb(1)

                if frame["load-intra-quantizer-matrix"]:
                    frame["intra-quantizer-matrix"] = hex(buf.rb(512))[2:].zfill(128)

                frame["load-non-intra-quantizer-matrix"] = buf.rb(1)

                if frame["load-non-intra-quantizer-matrix"]:
                    frame["non-intra-quantizer-matrix"] = hex(buf.rb(512))[2:].zfill(128)

                state["seq"] = {
                    "horizontal-size": frame["horizontal-size"],
                    "vertical-size": frame["vertical-size"],
                    "progressive-sequence": 1,
                    "chroma-format": "4:2:0",
                }
            case "Extension":
                frame["extension-type"] = utils.unraw(
                    buf.rb(4),
                    1,
                    {
                        0x01: "Sequence",
                        0x02: "Sequence Display",
                        0x03: "Quant Matrix",
                        0x04: "Sequence Scalable",
                        0x07: "Picture Display",
                        0x08: "Picture Coding",
                        0x09: "Picture Spatial",
                        0x0a: "Picture Temporal",
                    },
                    True,
                )

                match frame["extension-type"]:
                    case "Sequence":
                        if buf.rb(1):
                            frame["profile-and-level-indication"] = utils.unraw(
                                buf.rb(7),
                                1,
                                {
                                    0b0000010: "4:2:2 Profile @ Main Level",
                                    0b0000101: "Multi-view Profile @ Low Level",
                                    0b0000100: "Multi-view Profile @ Main Level",
                                    0b0000011: "Multi-view Profile @ High-1440 Level",
                                    0b0000001: "Multi-view Profile @ High Level",
                                    0b0001110: "4:2:2 Profile @ High Level",
                                },
                            )
                        else:
                            frame["profile-and-level-indication"] = {
                                "profile": utils.unraw(
                                    buf.rb(3),
                                    1,
                                    {
                                        0b001: "High Profile",
                                        0b010: "Spatially Scalable Profile",
                                        0b011: "SNR Scalable Profile",
                                        0b100: "Main Profile",
                                        0b101: "Simple Profile",
                                    },
                                ),
                                "level": utils.unraw(
                                    buf.rb(4),
                                    1,
                                    {
                                        0b0100: "High Level",
                                        0b0110: "High-1440 Level",
                                        0b1000: "Main Level",
                                        0b1010: "Low Level",
                                    },
                                ),
                            }
                        frame["progressive-sequence"] = buf.rb(1)
                        frame["chroma-format"] = utils.unraw(buf.rb(2), 1, {0b01: "4:2:0", 0b10: "4:2:2", 0b11: "4:4:4"})
                        frame["horizontal-size-extension"] = buf.rb(2)
                        frame["vertical-size-extension"] = buf.rb(2)
                        frame["bit-rate-extension"] = buf.rb(12)
                        frame["marker-bit"] = buf.rb(1)
                        frame["vbv-buffer-size-extension"] = buf.rb(8)
                        frame["low-delay"] = buf.rb(1)
                        frame["frame-rate-extension-n"] = buf.rb(2)
                        frame["frame-rate-extension-d"] = buf.rb(5)
                        seq = state.setdefault("seq", {})
                        seq["progressive-sequence"] = frame["progressive-sequence"]
                        seq["chroma-format"] = (
                            frame["chroma-format"]["name"]
                            if isinstance(frame["chroma-format"], dict)
                            else frame["chroma-format"]
                        )
                    case "Sequence Display":
                        frame["video-format"] = utils.unraw(
                            buf.rb(3),
                            1,
                            {0: "Component", 1: "PAL", 2: "NTSC", 3: "SECAM", 4: "MAC", 5: "Unspecified"},
                            True,
                        )
                        frame["colour-description"] = buf.rb(1)
                        if frame["colour-description"]:
                            frame["colour-primaries"] = buf.rb(8)
                            frame["transfer-characteristics"] = buf.rb(8)
                            frame["matrix-coefficients"] = buf.rb(8)
                        frame["display-horizontal-size"] = buf.rb(14)
                        frame["marker-bit"] = buf.rb(1)
                        frame["display-vertical-size"] = buf.rb(14)
                    case "Quant Matrix":
                        for name in (
                            "intra-quantizer-matrix",
                            "non-intra-quantizer-matrix",
                            "chroma-intra-quantizer-matrix",
                            "chroma-non-intra-quantizer-matrix",
                        ):
                            if buf.rb(1):
                                frame[name] = hex(buf.rb(512))[2:].zfill(128)
                    case "Sequence Scalable":
                        frame["scalable-mode"] = utils.unraw(
                            buf.rb(2),
                            1,
                            {0: "Data partitioning", 1: "Spatial scalability", 2: "SNR scalability", 3: "Temporal scalability"},
                            True,
                        )
                        frame["layer-id"] = buf.rb(4)
                        if frame["scalable-mode"] == "Spatial scalability":
                            frame["lower-layer-prediction-horizontal-size"] = buf.rb(14)
                            buf.rb(1)
                            frame["lower-layer-prediction-vertical-size"] = buf.rb(14)
                            frame["horizontal-subsampling-factor-m"] = buf.rb(5)
                            frame["horizontal-subsampling-factor-n"] = buf.rb(5)
                            frame["vertical-subsampling-factor-m"] = buf.rb(5)
                            frame["vertical-subsampling-factor-n"] = buf.rb(5)
                        if frame["scalable-mode"] == "Temporal scalability":
                            frame["picture-mux-enable"] = buf.rb(1)
                            if frame["picture-mux-enable"]:
                                frame["mux-to-progressive-sequence"] = buf.rb(1)
                            frame["picture-mux-order"] = buf.rb(3)
                            frame["picture-mux-factor"] = buf.rb(3)
                    case "Picture Display":
                        seq = state.get("seq", {})
                        pic = state.get("pic", {})
                        if seq.get("progressive-sequence"):
                            if pic.get("repeat-first-field"):
                                count = 3 if pic.get("top-field-first") else 2
                            else:
                                count = 1
                        else:
                            count = 1 if pic.get("picture-structure", 3) != 3 else (3 if pic.get("repeat-first-field") else 2)
                        offsets = []
                        for _ in range(0, count):
                            hx = buf.rb(16)
                            buf.rb(1)
                            hy = buf.rb(16)
                            buf.rb(1)
                            offsets.append({"horizontal": hx, "vertical": hy})
                        frame["frame-centre-offsets"] = offsets
                    case "Picture Coding":
                        frame["f-code"] = bin(buf.rb(16))[2:].zfill(16)
                        frame["intra-dc-precision"] = buf.rb(2) + 8
                        frame["picture-structure"] = buf.rb(2)
                        frame["top-field-first"] = buf.rb(1)
                        frame["frame-pred-frame-dct"] = buf.rb(1)
                        frame["concealment-motion-vectors"] = buf.rb(1)
                        frame["q-scale-type"] = buf.rb(1)
                        frame["intra-vlc-format"] = buf.rb(1)
                        frame["alternate-scan"] = buf.rb(1)
                        frame["repeat-first-field"] = buf.rb(1)
                        frame["chroma-420-type"] = buf.rb(1)
                        frame["progressive-frame"] = buf.rb(1)
                        frame["composite-display-flag"] = buf.rb(1)
                        if frame["composite-display-flag"]:
                            frame["v-axis"] = buf.rb(1)
                            frame["field-sequence"] = buf.rb(3)
                            frame["sub-carrier"] = buf.rb(1)
                            frame["burst-amplitude"] = buf.rb(7)
                            frame["sub-carrier-phase"] = buf.rb(8)
                        state["pic"] = {
                            "picture-structure": frame["picture-structure"],
                            "top-field-first": frame["top-field-first"],
                            "repeat-first-field": frame["repeat-first-field"],
                        }
                        buf.align()
                        if buf.available():
                            frame["rest"] = buf.rh(buf.available())
                    case "Picture Spatial":
                        frame["lower-layer-temporal-reference"] = buf.rb(10)
                        buf.rb(1)
                        frame["lower-layer-horizontal-offset"] = buf.rb(15)
                        buf.rb(1)
                        frame["lower-layer-vertical-offset"] = buf.rb(15)
                        frame["spatial-temporal-weight-code-table-index"] = buf.rb(2)
                        frame["lower-layer-progressive-frame"] = buf.rb(1)
                        frame["lower-layer-deinterlaced-field-select"] = buf.rb(1)
                    case "Picture Temporal":
                        frame["reference-select-code"] = buf.rb(2)
                        frame["forward-temporal-reference"] = buf.rb(10)
                        buf.rb(1)
                        frame["backward-temporal-reference"] = buf.rb(10)
                    case _:
                        frame["unknown"] = True
            case "Group of Pictures":
                frame["drop-frame-flag"] = buf.rb(1)
                frame["time-code-hours"] = buf.rb(5)
                frame["time-code-minutes"] = buf.rb(6)
                frame["marker-bit"] = buf.rb(1)
                frame["time-code-seconds"] = buf.rb(6)
                frame["time-code-pictures"] = buf.rb(6)
                frame["closed-gop"] = buf.rb(1)
                frame["broken-link"] = buf.rb(1)
            case "Picture Start":
                frame["temporal-reference"] = buf.rb(10)
                frame["picture-coding-type"] = utils.unraw(
                    buf.rb(3),
                    1,
                    {
                        0b001: "Intra-coded frame",
                        0b010: "Predictive-coded frame",
                        0b011: "Bidirectionally predictive-coded frame",
                        0b100: "DC intra-coded frame",
                    },
                    True,
                )
                frame["vbv-delay"] = buf.rb(16)

                if frame["picture-coding-type"] in ("Predictive-coded frame", "Bidirectionally predictive-coded frame"):
                    frame["full-pel-forward-vector"] = buf.rb(1)
                    frame["forward-f-code"] = buf.rb(3)

                if frame["picture-coding-type"] == "Bidirectionally predictive-coded frame":
                    frame["full-pel-backward-vector"] = buf.rb(1)
                    frame["backward-f-code"] = buf.rb(3)

                extra = b""
                while buf.rb(1):
                    extra += bytes([buf.rb(8)])

                frame["extra"] = extra.hex()
            case "User Data":
                if buf.pu64() == 0x0087711281025781:
                    buf.skip(8)
                    frame["string"] = buf.rs(buf.ru16())
                else:
                    frame["user-data"] = buf.rh(buf.unit)
                    frame["unknown"] = True
            case _:
                frame["blob"] = chew(buf.read(), blob_mode=True)
                frame["unknown"] = True

        return frame

    @staticmethod
    def find_start_codes(buf: Buf, limit: int = -1) -> list[tuple[int, int]]:
        """Scan the unit for occurences os the 000001 MPEG start code and return pairs of offset and length of each section"""
        bak = buf.backup()
        if buf.unit is None:
            buf.setunit(buf.available())

        offsets: list[int] = []
        while buf.hasunit(3):
            if buf.peek(3) == b"\x00\x00\x01":
                buf.skip(3)
                offsets.append(buf.tell())

                if limit != -1 and len(offsets) > limit:
                    break
            else:
                buf.skip(1)

        offsets.append(buf.tell())

        buf.restore(bak)

        pairs: list[tuple[int, int]] = []
        if len(offsets) > 1:
            for i in range(0, len(offsets) - 1):
                pairs.append((offsets[i], offsets[i + 1] - offsets[i]))

        return pairs

    @staticmethod
    def decode_hamming_8_4(byte: int) -> int:
        d1 = (byte >> 0) & 1
        p1 = (byte >> 1) & 1
        d2 = (byte >> 2) & 1
        p2 = (byte >> 3) & 1
        d3 = (byte >> 4) & 1
        p3 = (byte >> 5) & 1
        d4 = (byte >> 6) & 1

        s1 = d1 ^ d3 ^ d4 ^ p1 ^ 1
        s2 = d1 ^ d2 ^ d4 ^ p2 ^ 1
        s3 = d1 ^ d2 ^ d3 ^ p3 ^ 1

        syndrome = (s3 << 2) | (s2 << 1) | s1

        if syndrome == 0b110:
            d2 ^= 1
        elif syndrome == 0b101:
            d3 ^= 1
        elif syndrome == 0b011:
            d4 ^= 1
        elif syndrome == 0b111:
            d1 ^= 1

        return d1 | (d2 << 1) | (d3 << 2) | (d4 << 3)

    @staticmethod
    def read_teletext_packet(buf: Buf) -> dict:
        """Read a Teletext packet"""
        packet: dict = {}

        typ = buf.ru8()

        if typ >= 0x80 and typ <= 0xfe:
            packet["type"] = "User Defined"
        else:
            packet["type"] = utils.unraw(
                typ, 1, {0x02: "Teletext non-subtitle", 0x03: "Teletext subtitle", 0xff: "Stuffing"}, True
            )

        packet["length"] = buf.ru8()
        buf.pasunit(packet["length"])

        if packet["type"] == "User Defined":
            packet["payload"] = buf.rh(buf.unit)
        elif packet["type"] in ("Teletext non-subtitle", "Teletext subtitle"):
            packet["reserved"] = buf.rb(2)
            packet["parity"] = buf.rb(1)
            packet["line-offset"] = buf.rb(5)
            packet["framing-code"] = buf.ru8()

            nibble1 = FFMpreg.decode_hamming_8_4(buf.ru8())
            nibble2 = FFMpreg.decode_hamming_8_4(buf.ru8())
            mag_raw = nibble1 & 0x07
            r1 = (nibble1 >> 3) & 0x01
            r2_5 = nibble2 & 0x0f
            packet["magazine"] = 8 if mag_raw == 0 else mag_raw
            packet["row"] = (r2_5 << 1) | r1

            packet["line"] = b""
            while buf.hasunit():
                packet["line"] += bytes([FFMpreg.TELETEXT_TABLE[buf.ru8()]])

            packet["line"] = packet["line"].decode("latin-1")

        buf.sapunit()

        return packet

    @staticmethod
    def read_dirac_packet(buf: Buf) -> dict:
        packet: dict = {}
        buf.skip(4)

        typ = buf.ru8()

        if typ & 0b00001000:
            packet["type"] = "picture"
            packet["frame-flags"] = {
                "picture-syntax": ["dirac", "vc-2"][typ >> 7],
                "arithmetic-coding": bool(typ & 0x40),
                "reserved": (typ >> 5) & 0x01,
                "variant-profile-flag": bool(typ & 0x10),
                "picture-flag": bool(typ & 0x08),
                "num-refs": typ & 0x07,
            }
        else:
            packet["type"] = utils.unraw(
                typ,
                1,
                {
                    0x00: "sequence-header",
                    0x20: "auxiliary-data",
                    0x10: "end-of-sequence",
                },
                True,
            )

        packet["next-offset"] = buf.ru32()
        packet["previous-offset"] = buf.ru32()

        packet["data"] = {}
        if packet["next-offset"] != 13:
            buf.pasunit(packet["next-offset"] - 13)

            match packet["type"]:
                case "picture":
                    packet["data"]["frame-counter"] = buf.ru32()
                case "auxiliary-data":
                    packet["data"]["string"] = buf.rs(buf.unit)
                case "sequence-header":
                    packet["data"]["parse-parameters"] = {}
                    packet["data"]["parse-parameters"]["major-version"] = buf.riue()
                    packet["data"]["parse-parameters"]["minor-version"] = buf.riue()
                    packet["data"]["parse-parameters"]["profile"] = buf.riue()
                    packet["data"]["parse-parameters"]["level"] = buf.riue()

                    packet["data"]["base-video-format"] = utils.unraw(
                        buf.riue(),
                        1,
                        {
                            0x00: "Custom Format",
                            0x01: "QSIF525",
                            0x02: "QCIF",
                            0x03: "SIF525",
                            0x04: "CIF",
                            0x05: "4SIF525",
                            0x06: "4CIF",
                            0x07: "SD 480I-60 (525 Line 59.94 Field/s Standard Definition)",
                            0x08: "SD 576I-50 (625 Line 50 Field/s Standard Definition)",
                            0x09: "HD 720P-60 (720 Line 59.94 Frame/s High Definition)",
                            0x0a: "HD 720P-50 (720 Line 50 Frame/s High Definition)",
                            0x0b: "HD 1080I-60 (1080 Line 60 Field/s High Definition)",
                            0x0c: "HD 1080I-50 (1080 Line 50 Field/s High Definition)",
                            0x0d: "HD 1080P-60 (1080 Line 59.94 Frame/s High Definition)",
                            0x0e: "HD 1080P50 (1080 Line 50 Frame/s High Definition)",
                            0x0f: "DC 2K-24 (2K D-Cinema, 24fps)",
                            0x10: "DC 4K-24 (4K D-Cinema, 24fps)",
                            0x11: "UHDTV 4K-60 (2160-line 59.94 Frame/s UHDTV)",
                            0x12: "UHDTV 4K-50 (2160-line 50 Frame/s UHDTV)",
                            0x13: "UHDTV 8K-60 (4320-line 59.94 Frame/s UHDTV)",
                            0x14: "UHDTV 8K-50 (4320-line 50 Frame/s UHDTV)",
                        },
                        True,
                    )

                    packet["data"]["source-parameters"] = {}
                    packet["data"]["source-parameters"]["custom-dimensions"] = buf.rb(1)
                    if packet["data"]["source-parameters"]["custom-dimensions"]:
                        packet["data"]["source-parameters"]["frame-width"] = buf.riue()
                        packet["data"]["source-parameters"]["frame-height"] = buf.riue()
                    packet["data"]["source-parameters"]["custom-chroma-sampling"] = buf.rb(1)
                    if packet["data"]["source-parameters"]["custom-chroma-sampling"]:
                        packet["data"]["source-parameters"]["chroma-format"] = utils.unraw(
                            buf.riue(),
                            1,
                            {0x00: "4:4:4", 0x01: "4:2:2", 0x02: "4:2:0"},
                            True,
                        )
                    packet["data"]["source-parameters"]["custom-scan-format"] = buf.rb(1)
                    if packet["data"]["source-parameters"]["custom-scan-format"]:
                        packet["data"]["source-parameters"]["scan-format"] = utils.unraw(
                            buf.riue(),
                            1,
                            {0x00: "progressive", 0x01: "interlaced"},
                            True,
                        )
                    packet["data"]["source-parameters"]["custom-frame-rate"] = buf.rb(1)
                    if packet["data"]["source-parameters"]["custom-frame-rate"]:
                        packet["data"]["source-parameters"]["frame-rate-index"] = buf.riue()
                        if packet["data"]["source-parameters"]["frame-rate-index"] == 0:
                            packet["data"]["source-parameters"]["frame-rate-num"] = buf.riue()
                            packet["data"]["source-parameters"]["frame-rate-denom"] = buf.riue()
                        else:
                            (
                                packet["data"]["source-parameters"]["frame-rate-num"],
                                packet["data"]["source-parameters"]["frame-rate-denom"],
                            ) = {
                                0x01: (24000, 1001),
                                0x02: (24, 1),
                                0x03: (25, 1),
                                0x04: (30000, 1001),
                                0x05: (30, 1),
                                0x06: (50, 1),
                                0x07: (60000, 1001),
                                0x08: (60, 1),
                                0x09: (15000, 1001),
                                0x0a: (25, 2),
                            }.get(
                                packet["data"]["source-parameters"]["frame-rate-index"],
                                (0, 1),
                            )
                        packet["data"]["source-parameters"]["frame-rate"] = (
                            packet["data"]["source-parameters"]["frame-rate-num"]
                            / packet["data"]["source-parameters"]["frame-rate-denom"]
                        )

                    packet["data"]["source-parameters"]["custom-pixel-aspect-ratio"] = buf.rb(1)
                    if packet["data"]["source-parameters"]["custom-pixel-aspect-ratio"]:
                        packet["data"]["source-parameters"]["pixel-aspect-ratio-index"] = buf.riue()
                        if packet["data"]["source-parameters"]["pixel-aspect-ratio-index"] == 0:
                            packet["data"]["source-parameters"]["pixel-aspect-ratio-num"] = buf.riue()
                            packet["data"]["source-parameters"]["pixel-aspect-ratio-denom"] = buf.riue()
                        else:
                            (
                                packet["data"]["source-parameters"]["pixel-aspect-ratio-num"],
                                packet["data"]["source-parameters"]["pixel-aspect-ratio-denom"],
                            ) = {
                                0x01: (1, 1),
                                0x02: (10, 11),
                                0x03: (12, 11),
                                0x04: (40, 33),
                                0x05: (16, 11),
                                0x06: (4, 3),
                            }.get(
                                packet["data"]["source-parameters"]["pixel-aspect-ratio-index"],
                                (0, 1),
                            )

                    packet["data"]["source-parameters"]["custom-clean-area"] = buf.rb(1)
                    if packet["data"]["source-parameters"]["custom-clean-area"]:
                        packet["data"]["source-parameters"]["clean-area-width"] = buf.riue()
                        packet["data"]["source-parameters"]["clean-area-height"] = buf.riue()
                        packet["data"]["source-parameters"]["clean-area-left-offset"] = buf.riue()
                        packet["data"]["source-parameters"]["clean-area-top-offset"] = buf.riue()

                    packet["data"]["source-parameters"]["custom-signal"] = buf.rb(1)
                    if packet["data"]["source-parameters"]["custom-signal"]:
                        packet["data"]["source-parameters"]["signal-index"] = buf.riue()

                        if packet["data"]["source-parameters"]["signal-index"] == 0:
                            packet["data"]["source-parameters"]["signal-luma-offset"] = buf.riue()
                            packet["data"]["source-parameters"]["signal-luma-excursion"] = buf.riue()
                            packet["data"]["source-parameters"]["signal-chroma-offset"] = buf.riue()
                            packet["data"]["source-parameters"]["signal-chroma-excursion"] = buf.riue()
                        else:
                            packet["data"]["source-parameters"]["signal-luma-offset"] = {
                                0x01: 0,
                                0x02: 16,
                                0x03: 64,
                                0x04: 256,
                            }.get(packet["data"]["source-parameters"]["signal-index"], 0)
                            packet["data"]["source-parameters"]["signal-luma-excursion"] = {
                                0x01: 255,
                                0x02: 219,
                                0x03: 876,
                                0x04: 3504,
                            }.get(packet["data"]["source-parameters"]["signal-index"], 0)
                            packet["data"]["source-parameters"]["signal-chroma-offset"] = {
                                0x01: 128,
                                0x02: 128,
                                0x03: 512,
                                0x04: 2048,
                            }.get(packet["data"]["source-parameters"]["signal-index"], 0)
                            packet["data"]["source-parameters"]["signal-chroma-excursion"] = {
                                0x01: 255,
                                0x02: 224,
                                0x03: 896,
                                0x04: 3584,
                            }.get(packet["data"]["source-parameters"]["signal-index"], 0)

                    # eww br*t*sh
                    packet["data"]["source-parameters"]["custom-colour-spec"] = buf.rb(1)
                    if packet["data"]["source-parameters"]["custom-colour-spec"]:
                        packet["data"]["source-parameters"]["colour-spec-index"] = buf.riue()
                        packet["data"]["source-parameters"]["colour-spec-primaries"] = utils.unraw(
                            packet["data"]["source-parameters"]["colour-spec-index"],
                            1,
                            {
                                0x00: "HDTV",
                                0x01: "SDTV 525",
                                0x02: "SDTV 625",
                                0x03: "HDTV",
                                0x04: "HDTV",
                            },
                            True,
                        )
                        packet["data"]["source-parameters"]["colour-spec-matrix"] = utils.unraw(
                            packet["data"]["source-parameters"]["colour-spec-index"],
                            1,
                            {
                                0x00: "HDTV",
                                0x01: "SDTV",
                                0x02: "SDTV",
                                0x03: "HDTV",
                                0x04: "HDTV",
                            },
                            True,
                        )
                        packet["data"]["source-parameters"]["colour-spec-transfer-function"] = utils.unraw(
                            packet["data"]["source-parameters"]["colour-spec-index"],
                            1,
                            {
                                0x00: "TV gamma",
                                0x01: "TV gamma",
                                0x02: "TV gamma",
                                0x03: "TV gamma",
                                0x04: "DCinema gamma",
                            },
                            True,
                        )

                        if packet["data"]["source-parameters"]["colour-spec-index"] == 0:
                            packet["data"]["source-parameters"]["custom-colour-spec-primaries"] = buf.rb(1)
                            if packet["data"]["source-parameters"]["custom-colour-spec-primaries"]:
                                packet["data"]["source-parameters"]["colour-spec-primaries-index"] = buf.riue()
                                packet["data"]["source-parameters"]["colour-spec-primaries"] = utils.unraw(
                                    packet["data"]["source-parameters"]["colour-spec-primaries-index"],
                                    1,
                                    {
                                        0x00: "HDTV",
                                        0x01: "SDTV 525",
                                        0x02: "SDTV 625",
                                        0x03: "DCinema",
                                    },
                                    True,
                                )

                        if packet["data"]["source-parameters"]["colour-spec-index"] == 0:
                            packet["data"]["source-parameters"]["custom-colour-spec-matrix"] = buf.rb(1)
                            if packet["data"]["source-parameters"]["custom-colour-spec-matrix"]:
                                packet["data"]["source-parameters"]["colour-spec-matrix-index"] = buf.riue()
                                packet["data"]["source-parameters"]["colour-spec-matrix"] = utils.unraw(
                                    packet["data"]["source-parameters"]["colour-spec-matrix-index"],
                                    1,
                                    {
                                        0x00: "HDTV",
                                        0x01: "SDTV",
                                        0x02: "Reversible",
                                    },
                                    True,
                                )

                        if packet["data"]["source-parameters"]["colour-spec-index"] == 0:
                            packet["data"]["source-parameters"]["custom-colour-spec-transfer-function"] = buf.rb(1)
                            if packet["data"]["source-parameters"]["custom-colour-spec-transfer-function"]:
                                packet["data"]["source-parameters"]["colour-spec-transfer-function-index"] = buf.riue()
                                packet["data"]["source-parameters"]["colour-spec-transfer-function"] = utils.unraw(
                                    packet["data"]["source-parameters"]["colour-spec-transfer-function-index"],
                                    1,
                                    {
                                        0x00: "TV gamma",
                                        0x01: "Extended Gamut",
                                        0x02: "Linear",
                                        0x03: "DCI Gamma",
                                    },
                                    True,
                                )

                    buf.align()

            buf.sapunit()

        return packet

    @staticmethod
    def read_prores_packet(buf: Buf) -> dict:
        packet = {}
        packet["header-length"] = buf.ru16()
        packet["version"] = buf.ru8()
        packet["reserved1"] = buf.ru8()
        packet["creator"] = buf.rs(4)
        packet["width"] = buf.ru16()
        packet["height"] = buf.ru16()
        packet["chroma-format"] = utils.unraw(
            buf.ru8(),
            1,
            {
                0x80: "4:2:2 Progressive",
                0x84: "4:2:2 Interlaced (Top Field First)",
                0x88: "4:2:2 Interlaced (Bottom Field First)",
                0xc0: "4:4:4 Progressive",
                0xc4: "4:4:4 Interlaced (Top Field First)",
                0xc8: "4:4:4 Interlaced (Bottom Field First)",
            },
            True,
        )
        packet["aspect-ratio"] = utils.unraw(
            buf.ru8(),
            1,
            {
                0x00: "Unspecified",
                0x01: "1:1 (Square Pixels)",
                0x02: "4:3",
                0x03: "16:9",
            },
            True,
        )
        packet["color-primaries"] = utils.unraw(
            buf.ru8(),
            1,
            {
                0x00: "Reserved",
                0x01: "ITU-R BT.709",
                0x02: "Unspecified",
                0x04: "ITU-R BT.470 System M",
                0x05: "ITU-R BT.470 System B, G",
                0x06: "SMPTE 170M / ITU-R BT.601",
                0x07: "SMPTE 240M",
                0x08: "Generic Film (Illuminant C)",
                0x09: "ITU-R BT.2020 / BT.2100",
                0x0a: "SMPTE ST 428-1 (CIE 1931 XYZ)",
                0x0b: "DCI-P3 (SMPTE RP 431-2)",
                0x0c: "P3-D65 (SMPTE EG 432-1)",
                0x16: "EBU Tech. 3213-E",
            },
            True,
        )
        packet["transfer-function"] = utils.unraw(
            buf.ru8(),
            1,
            {
                0x00: "Reserved",
                0x01: "ITU-R BT.709",
                0x02: "Unspecified",
                0x04: "Gamma 2.2 Curve",
                0x05: "Gamma 2.8 Curve",
                0x06: "SMPTE 170M / ITU-R BT.601",
                0x07: "SMPTE 240M",
                0x08: "Linear",
                0x09: "Logarithmic (100:1 range)",
                0x0a: "Logarithmic (316.22777:1 range)",
                0x0b: "IEC 61966-2-4",
                0x0c: "ITU-R BT.1361 Extended Gamut",
                0x0d: "IEC 61966-2-1 (sRGB)",
                0x0e: "ITU-R BT.2020 (10-bit)",
                0x0f: "ITU-R BT.2020 (12-bit)",
                0x10: "SMPTE ST 2084 (PQ / HDR10)",
                0x11: "SMPTE ST 428-1",
                0x12: "ARIB STD-B67 (HLG)",
            },
            True,
        )
        packet["matrix-coefficients"] = utils.unraw(
            buf.ru8(),
            1,
            {
                0x00: "Identity / GBR",
                0x01: "ITU-R BT.709",
                0x02: "Unspecified",
                0x04: "FCC Title 47 CFR 73.682",
                0x05: "ITU-R BT.470 System B, G / BT.601 PAL",
                0x06: "SMPTE 170M / ITU-R BT.601 NTSC",
                0x07: "SMPTE 240M",
                0x08: "YCgCo",
                0x09: "ITU-R BT.2020 Non-constant Luminance",
                0x0a: "ITU-R BT.2020 Constant Luminance",
                0x0b: "SMPTE ST 2085",
                0x0c: "Chromaticity-derived Non-constant Luminance",
                0x0d: "Chromaticity-derived Constant Luminance",
                0x0e: "ICtCp",
            },
            True,
        )
        packet["alpha-channel"] = utils.unraw(
            buf.ru8(),
            1,
            {
                0x00: "None",
                0x01: "8-bit",
                0x02: "16-bit",
            },
            True,
        )
        packet["reserved2"] = buf.ru8()
        packet["quantization-flags"] = buf.ru8()
        packet["luma-qmat"] = buf.rh(64)
        packet["chroma-qmat"] = buf.rh(64)

        return packet

    @staticmethod
    def read_pgs_packet(buf: Buf) -> dict:
        packet = {}
        packet["type"] = utils.unraw(
            buf.ru8(),
            1,
            {
                0x14: "Palette Definition Segment",
                0x15: "Object Definition Segment",
                0x16: "Presentation Composition Segment",
                0x17: "Window Definition Segment",
                0x80: "End of Display Set Segment",
            },
            True,
        )
        packet["length"] = buf.ru16()

        buf.pasunit(packet["length"])

        match packet["type"]:
            case "Presentation Composition Segment":
                packet["width"] = buf.ru16()
                packet["height"] = buf.ru16()
                packet["frame-rate"] = buf.ru8()
                packet["composition-number"] = buf.ru16()
                packet["composition-state"] = utils.unraw(
                    buf.ru8(), 1, {0x00: "Normal", 0x40: "Acquisition Point", 0x80: "Epoch Start"}, True
                )
                packet["palette-update"] = utils.unraw(
                    buf.ru8(), 1, {0x00: "Normal composition", 0x80: "Palette only update"}, True
                )
                packet["palette-id"] = buf.ru8()
                packet["object-count"] = buf.ru8()

                packet["objects"] = []
                for i in range(0, packet["object-count"]):
                    obj: dict = {}
                    obj["id"] = buf.ru16()
                    obj["window-id"] = buf.ru8()
                    obj["flags"] = utils.unpack_flags(buf.ru8(), ((7, "force-crop-present"),))
                    obj["x-pos"] = buf.ru16()
                    obj["y-pos"] = buf.ru16()

                    if "force-crop-present" in obj["flags"]["names"]:
                        obj["crop-x-pos"] = buf.ru16()
                        obj["crop-y-pos"] = buf.ru16()
                        obj["crop-width"] = buf.ru16()
                        obj["crop-height"] = buf.ru16()

                    packet["objects"].append(obj)
            case "Window Definition Segment":
                packet["window-count"] = buf.ru8()

                packet["windows"] = []
                for i in range(0, packet["window-count"]):
                    window = {}
                    window["id"] = buf.ru8()
                    window["x"] = buf.ru16()
                    window["y"] = buf.ru16()
                    window["width"] = buf.ru16()
                    window["height"] = buf.ru16()

                    packet["windows"].append(window)
            case "Palette Definition Segment":
                packet["palette-id"] = buf.ru8()
                packet["palette-version"] = buf.ru8()

                packet["entries"] = []
                while buf.hasunit():
                    packet["entries"].append({
                        "palette-entry-id": buf.ru8(),
                        "y": buf.ru8(),
                        "cb": buf.ru8(),
                        "cr": buf.ru8(),
                        "alpha": buf.ru8(),
                    })
            case "Object Definition Segment":
                packet["object-id"] = buf.ru16()
                packet["object-version"] = buf.ru8()
                packet["flags"] = utils.unpack_flags(buf.ru8(), ((7, "first"), (6, "last")))

                if "first" in packet["flags"]["names"]:
                    packet["object-data-length"] = buf.ru24()
                    packet["object-width"] = buf.ru16()
                    packet["object-height"] = buf.ru16()
            case "End of Display Set Segment":
                pass
            case _:
                packet["payload"] = buf.rh(buf.unit)
                packet["unknown"] = True

        buf.sapunit()

        return packet

    @staticmethod
    def read_dts_frame(buf: Buf) -> dict:
        frame: dict = {}

        assert buf.ru32() == 0x7ffe8001
        frame["ftype"] = ("Normal", "Termination")[buf.rb(1)]
        frame["short"] = buf.rb(5)
        frame["crc-present"] = buf.rb(1)
        frame["nblks"] = buf.rb(7)
        frame["fsize"] = buf.rb(14)
        frame["amode"] = utils.unraw(buf.rb(6), 1, {0x00: "Mono", 0x02: "Stereo", 0x09: "5.1"}, True)
        frame["sfreq"] = [
            None,
            8000,
            16000,
            32000,
            None,
            None,
            44100,
            48000,
            88200,
            96000,
            176400,
            192000,
            None,
            None,
            None,
            None,
        ][buf.rb(4)]
        frame["rate"] = [
            32000,
            56000,
            64000,
            96000,
            112000,
            128000,
            192000,
            224000,
            256000,
            320000,
            384000,
            448000,
            512000,
            576000,
            640000,
            768000,
            960000,
            1024000,
            1152000,
            1280000,
            1344000,
            1408000,
            1411200,
            1472000,
            1536000,
            1920000,
            2048000,
            3072000,
            3840000,
            "open",
            "lossless",
            None,
        ][buf.rb(5)]
        frame["mix"] = buf.rb(1)
        frame["dynf"] = buf.rb(1)
        frame["timef"] = buf.rb(1)
        frame["auxf"] = buf.rb(1)
        frame["hdcd"] = buf.rb(1)
        frame["ext-audio-id"] = buf.rb(3)
        frame["ext-audio"] = buf.rb(1)
        frame["aspf"] = buf.rb(1)
        frame["lfe"] = buf.rb(2)
        frame["hights"] = buf.rb(1)

        if frame["crc-present"]:
            frame["crc"] = buf.pu16()

        buf.skip(frame["fsize"] - 10)

        if buf.available() > 4 and buf.pu32() in (0x64582025, 0x47002025):
            base = buf.tell()

            frame["substream"] = {}
            frame["substream"]["type"] = utils.unraw(
                buf.ru32(), 4, {0x64582025: "DTS-HD", 0x47002025: "DTS Express / LBR"}, True
            )
            frame["substream"]["wide"] = buf.rb(1)
            frame["substream"]["header-size"] = buf.rb(12 if frame["substream"]["wide"] else 8)
            frame["substream"]["size"] = buf.rb(20 if frame["substream"]["wide"] else 16)

            buf.align()
            buf.skip(frame["substream"]["size"] + 1 - (buf.tell() - base))

        return frame

    @staticmethod
    def read_vp9_color_config(buf: Buf, packet: dict) -> None:
        packet["color-space"] = utils.unraw(
            buf.rb(3),
            1,
            {
                0b000: "UNKNOWN",
                0b001: "BT_601",
                0b010: "BT_709",
                0b011: "SMPTE_170",
                0b100: "SMPTE_240",
                0b101: "BT_2020",
                0b110: "RESERVED",
                0b111: "RGB",
            },
            True,
        )
        if packet["color-space"] != "RGB":
            packet["color-range"] = buf.rb(1)

            if packet["profile"] in (1, 3):
                packet["subsampling-x"] = buf.rb(1)
                packet["subsampling-y"] = buf.rb(1)
                packet["reserved-zero"] = buf.rb(1)
        else:
            if packet["profile"] in (1, 3):
                packet["reserved-zero"] = buf.rb(1)

    @staticmethod
    def read_vp9_frame_size(buf: Buf, packet: dict) -> None:
        packet["frame-width"] = buf.rb(16) + 1
        packet["frame-height"] = buf.rb(16) + 1

    @staticmethod
    def read_vp9_render_size(buf: Buf, packet: dict) -> None:
        packet["render-and-frame-size-different"] = buf.rb(1)
        if packet["render-and-frame-size-different"]:
            packet["render-width"] = buf.rb(16) + 1
            packet["render-height"] = buf.rb(16) + 1

    @staticmethod
    def read_single_vp9_packet(buf: Buf) -> dict:
        # https://storage.googleapis.com/downloads.webmproject.org/docs/vp9/vp9-bitstream-specification-v0.7-20170222-draft.pdf
        packet = {}

        assert buf.rb(2) == 0b10
        packet["profile"] = [0, 2, 1, 3][buf.rb(2)]
        if packet["profile"] == 3:
            packet["reserved"] = buf.rb(1)
        packet["show-existing-frame"] = buf.rb(1)
        if packet["show-existing-frame"]:
            packet["frame-to-show-map-idx"] = buf.rb(3)
            return packet
        packet["inter-frame"] = buf.rb(1)
        packet["show-frame"] = buf.rb(1)
        packet["error-resilient-mode"] = buf.rb(1)

        if not packet["inter-frame"]:
            assert buf.rb(24) == 0x498342
            if packet["profile"] >= 2:
                packet["ten-or-twelve-bit"] = buf.rb(1)
            FFMpreg.read_vp9_color_config(buf, packet)
            FFMpreg.read_vp9_frame_size(buf, packet)
            FFMpreg.read_vp9_render_size(buf, packet)
        else:
            if packet["show-frame"] == 0:
                packet["intra-only"] = buf.rb(1)
            if packet["error-resilient-mode"] == 0:
                packet["reset-frame-context"] = buf.rb(1)
            if packet.get("intra-only"):
                assert buf.rb(24) == 0x498342
                if packet["profile"] > 0:
                    FFMpreg.read_vp9_color_config(buf, packet)
                packet["refresh-frame-flags"] = buf.rb(8)
                FFMpreg.read_vp9_frame_size(buf, packet)
                FFMpreg.read_vp9_render_size(buf, packet)
            else:
                packet["refresh-frame-flags"] = buf.rb(8)
                packet["ref-frame-idx-and-sign-bias"] = [[buf.rb(3), buf.rb(1)] for _ in range(0, 3)]
                packet["found-ref"] = [buf.rb(1) for _ in range(0, 3)]
                if sum(packet["found-ref"]) == 0:
                    FFMpreg.read_vp9_frame_size(buf, packet)
                    FFMpreg.read_vp9_render_size(buf, packet)
                packet["allow-high-precision-mv"] = buf.rb(1)
                packet["is-filter-switchable"] = buf.rb(1)
                if packet["is-filter-switchable"] == 0:
                    packet["raw-interpolation-filter"] = buf.rb(2)
        if packet["error-resilient-mode"] == 0:
            packet["refresh-frame-context"] = buf.rb(1)
            packet["frame-parallel-decoding-mode"] = buf.rb(1)
        packet["frame-context-idx"] = buf.rb(2)
        packet["loop-filter-level"] = buf.rb(6)
        packet["loop-filter-sharpness"] = buf.rb(3)
        packet["loop-filter-delta-enabled"] = buf.rb(1)
        if packet["loop-filter-delta-enabled"]:
            packet["loop-filter-delta-update"] = buf.rb(1)
            if packet["loop-filter-delta-update"] == 1:
                packet["ref-delta"] = []
                for i in range(0, 4):
                    if buf.rb(1):
                        packet["ref-delta"].append(buf.rsb(6))
                    else:
                        packet["ref-delta"].append(None)
                packet["mode-delta"] = []
                for i in range(0, 2):
                    if buf.rb(1):
                        packet["mode-delta"].append(buf.rsb(6))
                    else:
                        packet["mode-delta"].append(None)
        packet["base-q-idx"] = buf.rb(8)
        packet["delta-q-y-dc"] = buf.rsb(4) if buf.rb(1) else None
        packet["delta-q-uv-dc"] = buf.rsb(4) if buf.rb(1) else None
        packet["delta-q-uv-ac"] = buf.rsb(4) if buf.rb(1) else None

        return packet

    @staticmethod
    def read_vp9_packet(buf: Buf) -> list[dict] | dict:
        payload = buf.readunit()
        if not payload:
            return {}

        last_byte = payload[-1]

        if (last_byte & 0xe0) == 0xc0:
            bytes_per_size = ((last_byte >> 3) & 0x03) + 1
            frame_count = (last_byte & 0x07) + 1
            trailer_len = 2 + (bytes_per_size * frame_count)

            if len(payload) >= trailer_len and payload[-trailer_len] == last_byte:
                size_start = len(payload) - 1 - (bytes_per_size * frame_count)

                frame_sizes = []
                for i in range(frame_count):
                    entry_start = size_start + (i * bytes_per_size)
                    entry_bytes = payload[entry_start : entry_start + bytes_per_size]
                    frame_sizes.append(int.from_bytes(entry_bytes, "little"))

                frames = []
                offset = 0
                for sz in frame_sizes:
                    frame_data = payload[offset : offset + sz]
                    frames.append(FFMpreg.read_single_vp9_packet(Buf(frame_data)))
                    offset += sz

                return frames

        return FFMpreg.read_single_vp9_packet(Buf(payload))

    @staticmethod
    def read_vp8_packet(buf: Buf) -> dict:
        packet: dict = {}

        if buf.unit == 0:
            return {}

        tag = buf.ru24l()
        packet["key-frame"] = not bool(tag & 0x01)
        packet["version"] = (tag >> 1) & 0x07
        packet["show-frame"] = bool(tag & 0x10)
        packet["first-partition-size"] = tag >> 5

        if packet["key-frame"]:
            assert buf.ru24() == 0x9d012a
            packet["horizontal-scaling"] = ["1", "5/4", "5/3", "2"][buf.pu16l() >> 14]
            packet["width"] = buf.ru16l() & 0x3fff
            packet["vertical-scaling"] = ["1", "5/4", "5/3", "2"][buf.pu16l() >> 14]
            packet["height"] = buf.ru16l() & 0x3fff
            packet["color-space"] = ["YUV", "Reserved"][buf.rb(1)]
            packet["value-clamping"] = buf.rb(1)

        buf.align()

        return packet

    @staticmethod
    def read_wvtt_packet(buf: Buf) -> dict:
        packet: dict = {}

        packet["length"] = buf.ru32()
        packet["type"] = buf.rs(4)
        buf.pasunit(packet["length"] - 8)

        match packet["type"]:
            case "vtte":
                pass
            case "vttc":
                packet["children"] = []
                while buf.hasunit():
                    packet["children"].append(FFMpreg.read_wvtt_packet(buf))
            case "payl":
                packet["text"] = buf.rs(buf.unit)
            case _:
                packet["payload"] = buf.rh(buf.unit)
                packet["unknown"] = True

        buf.sapunit()

        return packet

    @staticmethod
    def read_mpeg4p2_packet(buf: Buf, state={}) -> dict:
        """Read a MPEG-4 Part 2 packet"""
        frame: dict = {}
        frame["offset"] = buf.tell()

        buf = Buf(buf.readunit())
        typ = buf.ru8()

        if typ >= 0x00 and typ <= 0x1f:
            frame["type"] = "video-object-start"
        elif typ >= 0x20 and typ <= 0x2f:
            frame["type"] = "video-object-layer-start"
        elif typ >= 0x30 and typ <= 0x3f:
            frame["type"] = "reserved"
        elif typ >= 0x40 and typ <= 0x5f:
            frame["type"] = "fgs-bp-start"
        elif typ >= 0x60 and typ <= 0xaf:
            frame["type"] = "reserved"
        elif typ >= 0xc6 and typ <= 0xff:
            frame["type"] = "system"
        else:
            frame["type"] = utils.unraw(
                typ,
                1,
                {
                    0xb0: "visual-object-sequence-start",
                    0xb1: "visual-object-sequence-end",
                    0xb2: "user-data-start",
                    0xb3: "group-of-vop-start",
                    0xb4: "video-session-error",
                    0xb5: "visual-object-start",
                    0xb6: "vop-start",
                    0xb7: "slice-start",
                    0xb8: "extension-start",
                    0xb9: "fgs-vop-start",
                    0xba: "fba-object-start",
                    0xbb: "fba-object-plane-start",
                    0xbc: "mesh-object-start",
                    0xbd: "mesh-object-plane-start",
                    0xbe: "still-texture-object-start",
                    0xbf: "texture-spatial-layer-start",
                    0xc0: "texture-snr-layer-start",
                    0xc1: "texture-tile-start",
                    0xc2: "texture-shape-layer-start",
                    0xc3: "stuffing-start",
                    0xc4: "reserved",
                    0xc5: "reserved",
                },
                True,
            )

        match frame["type"]:
            case "visual-object-sequence-start":
                frame["profile-and-level"] = buf.ru8()
            case "visual-object-sequence-end" | "stuffing-start":
                pass
            case "visual-object-start":
                frame["is-visual-object-identifier"] = buf.rb(1)
                if frame["is-visual-object-identifier"]:
                    frame["visual-object-verid"] = buf.rb(4)
                    frame["visual-object-priority"] = buf.rb(3)
                frame["visual-object-type"] = utils.unraw(
                    buf.rb(4),
                    1,
                    {0x0001: "video ID", 0x0002: "still texture ID", 0x0003: "mesh ID", 0x0004: "FBA ID", 0x0005: "3D mesh ID"},
                    True,
                )
            case "group-of-vop-start":
                frame["time-code-hours"] = buf.rb(5)
                frame["time-code-minutes"] = buf.rb(6)
                buf.rb(1)  # marker
                frame["time-code-seconds"] = buf.rb(6)
                frame["closed-gov"] = buf.rb(1)
                frame["broken-link"] = buf.rb(1)
            case "user-data-start":
                if buf.peek(4) == b"Lavc":
                    frame["libavcodec-string"] = buf.rzs()
                else:
                    frame["payload"] = buf.rh(buf.unit)
            case "video-object-layer-start":
                frame["random-accessible-vol"] = buf.rb(1)
                frame["video-object-type-indication"] = utils.unraw(
                    buf.rb(8),
                    1,
                    {
                        0x00: "Reserved",
                        0x01: "Simple Object Type",
                        0x02: "Simple Scalable Object Type",
                        0x03: "Core Object Type",
                        0x04: "Main Object Type",
                        0x05: "N-bit Object Type",
                        0x06: "Basic Anim. 2D Texture",
                        0x07: "Anim. 2D Mesh",
                        0x08: "Simple Face",
                        0x09: "Still Scalable Texture",
                        0x0a: "Advanced Real Time Simple",
                        0x0b: "Core Scalable",
                        0x0c: "Advanced Coding Efficiency",
                        0x0d: "Advanced Scalable Texture",
                        0x0e: "Simple FBA",
                        0x0f: "Simple Studio",
                        0x10: "Core Studio",
                        0x11: "Advanced Simple",
                        0x12: "Fine Granularity Scalable",
                    },
                    True,
                )

                if frame["video-object-type-indication"] == "Fine Granularity Scalable":
                    frame["fgs_layer_type"] = buf.rb(2)
                else:
                    verid = 1
                    frame["is-object-layer-identifier"] = buf.rb(1)
                    if frame["is-object-layer-identifier"]:
                        verid = buf.rb(4)
                        frame["video-object-layer-verid"] = verid
                        frame["video-object-layer-priority"] = buf.rb(3)
                    ar = buf.rb(4)
                    frame["aspect-ratio-info"] = utils.unraw(
                        ar,
                        1,
                        {1: "1:1", 2: "12:11", 3: "10:11", 4: "16:11", 5: "40:33", 15: "extended PAR"},
                        True,
                    )
                    if ar == 15:
                        frame["par-width"] = buf.rb(8)
                        frame["par-height"] = buf.rb(8)
                    frame["vol-control-parameters"] = buf.rb(1)
                    if frame["vol-control-parameters"]:
                        frame["chroma-format"] = utils.unraw(buf.rb(2), 1, {1: "4:2:0"}, True)
                        frame["low-delay"] = buf.rb(1)
                        frame["vbv-parameters"] = buf.rb(1)
                        if frame["vbv-parameters"]:
                            frame["first-half-bit-rate"] = buf.rb(15)
                            buf.rb(1)
                            frame["latter-half-bit-rate"] = buf.rb(15)
                            buf.rb(1)
                            frame["first-half-vbv-buffer-size"] = buf.rb(15)
                            buf.rb(1)
                            frame["latter-half-vbv-buffer-size"] = buf.rb(3)
                            frame["first-half-vbv-occupancy"] = buf.rb(11)
                            buf.rb(1)
                            frame["latter-half-vbv-occupancy"] = buf.rb(15)
                            buf.rb(1)
                    shape = buf.rb(2)
                    frame["video-object-layer-shape"] = utils.unraw(
                        shape, 1, {0: "rectangular", 1: "binary", 2: "binary only", 3: "grayscale"}, True
                    )
                    if shape == 3 and verid != 1:
                        frame["video-object-layer-shape-extension"] = buf.rb(4)
                    buf.rb(1)  # marker
                    time_inc_res = buf.rb(16)
                    frame["vop-time-increment-resolution"] = time_inc_res
                    time_inc_bits = max(1, (time_inc_res - 1).bit_length()) if time_inc_res > 0 else 1
                    buf.rb(1)  # marker
                    frame["fixed-vop-rate"] = buf.rb(1)
                    if frame["fixed-vop-rate"]:
                        frame["fixed-vop-time-increment"] = buf.rb(time_inc_bits)
                    if shape == 0:  # rectangular
                        buf.rb(1)
                        frame["video-object-layer-width"] = buf.rb(13)
                        buf.rb(1)
                        frame["video-object-layer-height"] = buf.rb(13)
                        buf.rb(1)
                    frame["interlaced"] = buf.rb(1)
                    frame["obmc-disable"] = buf.rb(1)
                    sprite_bits = 1 if verid == 1 else 2
                    frame["sprite-enable"] = buf.rb(sprite_bits)
                    not_8_bit = buf.rb(1)
                    frame["not-8-bit"] = not_8_bit
                    if not_8_bit:
                        frame["quant-precision"] = buf.rb(4)
                        frame["bits-per-pixel"] = buf.rb(4)
                    frame["quant-type"] = buf.rb(1)
                    if frame["quant-type"]:
                        if buf.rb(1):
                            frame["intra-quant-mat"] = True
                        if buf.rb(1):
                            frame["nonintra-quant-mat"] = True
                    if verid != 1:
                        frame["quarter-sample"] = buf.rb(1)
                    frame["complexity-estimation-disable"] = buf.rb(1)
                    frame["resync-marker-disable"] = buf.rb(1)
                    frame["data-partitioned"] = buf.rb(1)
                    if frame["data-partitioned"]:
                        frame["reversible-vlc"] = buf.rb(1)
                    if verid != 1:
                        frame["newpred-enable"] = buf.rb(1)
                        frame["reduced-resolution-vop-enable"] = buf.rb(1)
                    frame["scalability"] = buf.rb(1)
                    state["vol"] = {
                        "vop-time-increment-resolution": time_inc_res,
                        "vop-time-increment-bits": time_inc_bits,
                        "video-object-layer-shape": shape,
                        "interlaced": frame["interlaced"],
                        "quant-precision": frame.get("quant-precision", 5),
                    }
            case "vop-start":
                coding_type = buf.rb(2)
                frame["vop-coding-type"] = utils.unraw(coding_type, 1, {0: "I", 1: "P", 2: "B", 3: "S"}, True)
                mtb = 0
                while buf.rb(1):
                    mtb += 1
                frame["modulo-time-base"] = mtb
                buf.rb(1)  # marker
                vol = state.get("vol")
                if vol:
                    frame["vop-time-increment"] = buf.rb(vol["vop-time-increment-bits"])
                    buf.rb(1)  # marker
                    vop_coded = buf.rb(1)
                    frame["vop-coded"] = vop_coded
                    if vop_coded:
                        if coding_type == 1:
                            frame["vop-rounding-type"] = buf.rb(1)
                        frame["intra-dc-vlc-thr"] = buf.rb(3)
                        if vol["interlaced"]:
                            frame["top-field-first"] = buf.rb(1)
                            frame["alternate-vertical-scan-flag"] = buf.rb(1)
                        frame["vop-quant"] = buf.rb(vol["quant-precision"])
                        if coding_type != 0:
                            frame["vop-fcode-forward"] = buf.rb(3)
                        if coding_type == 2:
                            frame["vop-fcode-backward"] = buf.rb(3)
            case _:
                frame["blob"] = chew(buf.read(), blob_mode=True)
                frame["unknown"] = True

        buf.align()

        return frame

    # BOOK New FFMpreg method


ruminant_profile.add_class(FFMpreg)
