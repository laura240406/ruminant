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
    def read_h265_nalu(buf: Buf, state={}) -> dict:
        """Read a H.265 NAL unit"""
        nal = {}
        nal["offset"] = buf.tell()

        buf = Buf(buf.read(buf.unit).replace(b"\x00\x00\x03", b"\x00\x00"))

        nal["length"] = buf.available()
        nal["forbidden-zero-bit"] = buf.rb(1)
        nal["unit-type"] = utils.unraw(
            buf.rb(6),
            1,
            FFMpreg.H265_NAL_UNIT_TYPES,
            True,
        )
        nal["nuh-layer-id"] = buf.rb(6)
        nal["nuh-temporal-id-plus-one"] = buf.rb(3)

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
                            0x80: "structure_of_picture_info",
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

                    buf.sapunit()

                    nal["seis"].append(sei)
            case "AUD_NUT":
                nal["pic-type"] = utils.unraw(buf.rb(3), 1, {0x00: "I", 0x01: "P/I", 0x02: "B/P/I"}, True)
                buf.align()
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

            case _:
                nal["unknown"] = True

        return nal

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

        # BOOK New FFMpreg H.266 NAL
        match nal["unit-type"]:
            case "AUD_NUT":
                nal["irap-or-gdr-flag"] = buf.rb(1)
                nal["pic-type"] = utils.unraw(buf.rb(3), 1, {0x00: "I", 0x01: "P/I", 0x02: "B/P/I"}, True)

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
            case "TEMPORAL_DELIMITER":
                pass
            case _:
                obu["unknown"] = True

        buf.sapunit()

        return obu

    @staticmethod
    def read_av2_obu(buf: Buf, state={}) -> dict:
        """Read an AV2 OBU"""
        obu = {}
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

        # BOOK New FFMpreg AV2 OBU
        match obu["type"]:
            case "TEMPORAL_DELIMITER":
                pass
            case _:
                obu["unknown"] = True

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
    def read_mpeg2_packet(buf: Buf) -> dict:
        """Read a MPEG2 packet"""
        frame: dict = {}
        frame["offset"] = buf.tell()

        buf = Buf(buf.readunit())
        typ = buf.ru8()

        if typ >= 1 and typ <= 0xaf:
            frame["type"] = f"Slice Row {typ}"
        else:
            frame["type"] = utils.unraw(
                typ,
                1,
                {
                    0x00: "Picture Start",
                    0xb2: "User Data",
                    0xb3: "Sequence Header",
                    0xb5: "Extension",
                    0xb8: "Group of Pictures",
                },
                True,
            )

        match frame["type"]:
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
                        buf.align()
                        frame["rest"] = buf.rh(buf.unit)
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
    def read_mpeg4p2_packet(buf: Buf) -> dict:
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
            case _:
                frame["blob"] = chew(buf.read(), blob_mode=True)
                frame["unknown"] = True

        buf.align()

        return frame

    # BOOK New FFMpreg method


ruminant_profile.add_class(FFMpreg)
