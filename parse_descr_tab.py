#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
解析 SM2752 UFS 2.2 的 DESCR_ATT_FLAG_UFS22.tab (3KB) 文件，
依据 UFS/UFS_Query_Def.h 与 _Platform/ISP_IndexBlock_Usage.h 中的结构体定义，
输出每个字段的 CSV 明细（列：描述, 字段, 偏移, 长度, 值, 原始HEX数据）。
"""

import argparse
import csv
import os
import struct
from typing import Callable, List, Optional, Tuple


EXPECTED_SIZE = 3072  # 3KB


def hex_bytes(data: bytes) -> str:
    return " ".join(f"{b:02X}" for b in data)


def decode_uint_be(data: bytes) -> int:
    return int.from_bytes(data, "big")


def decode_uint_le(data: bytes) -> int:
    return int.from_bytes(data, "little")


def decode_utf16be_str(data: bytes) -> str:
    # UFS String Descriptor UC[] is UTF-16BE, terminated or padded with 0x0000
    chars = []
    for i in range(0, len(data) - 1, 2):
        code = (data[i] << 8) | data[i + 1]
        if code == 0:
            break
        chars.append(chr(code) if 0x20 <= code <= 0x7E or code > 0x7F else f"\\u{code:04X}")
    text = "".join(chars)
    return text if text else "(空)"


def decode_ascii_or_hex(data: bytes) -> str:
    if all(b == 0 for b in data):
        return "0x00 (全0)"
    if all(0x20 <= b <= 0x7E or b == 0 for b in data):
        s = data.rstrip(b"\x00").decode("ascii", errors="replace")
        if s:
            return f'"{s}"'
    return f"0x{data.hex().upper()}"


def fmt_int_be(data: bytes) -> str:
    val = decode_uint_be(data)
    w = len(data) * 2
    return f"0x{val:0{w}X} ({val})"


def fmt_int_le(data: bytes) -> str:
    val = decode_uint_le(data)
    w = len(data) * 2
    return f"0x{val:0{w}X} ({val})"


def fmt_bytes_summary(data: bytes) -> str:
    if all(b == 0 for b in data):
        return "全0"
    if len(data) <= 8:
        return " ".join(f"0x{b:02X}" for b in data)
    non_zero = sum(1 for b in data if b != 0)
    return f"非零字节数: {non_zero}/{len(data)}"


def decode_power_array(data: bytes) -> str:
    vals = [struct.unpack(">H", data[i : i + 2])[0] for i in range(0, len(data), 2)]
    if all(v == 0 for v in vals):
        return "全0"
    if len(set(vals)) == 1:
        return f"全部为 0x{vals[0]:04X} ({vals[0]})"
    return ", ".join(f"0x{v:04X}" for v in vals)


def decode_lword_array_be(data: bytes) -> str:
    vals = [struct.unpack(">I", data[i : i + 4])[0] for i in range(0, len(data), 4)]
    if all(v == 0 for v in vals):
        return "全0"
    return ", ".join(f"0x{v:08X}" for v in vals)


FLAG_IDN_NAMES = {
    0x01: "fDeviceInit",
    0x02: "fPermanentWPEn",
    0x03: "fPowerOnWPEn",
    0x04: "fBackgroundOpsEn",
    0x05: "fDeviceLifeSpanModeEn",
    0x06: "fPurgeEnable",
    0x07: "fRefreshEnable",
    0x08: "fPhyResourceRemoval",
    0x09: "fBusyRTC",
    0x0B: "fPermanentlyDisableFwUpdate",
    0x0E: "fWriteBoosterEn",
    0x0F: "fWriteBoosterBufferFlushEn",
    0x10: "fWriteBoosterBufferFlushDuringHibernate",
    0x11: "fHPBReset",
    0x12: "fHPBEn",
}


ATTR_IDN_NAMES = {
    0x00: "AtbBootLunEn",
    0x01: "AtbMAX_DATA_SIZE_FOR_HPB_SINGLE_CMD",
    0x02: "AtbCurrentPowerMode",
    0x03: "AtbActiveICCLevel",
    0x04: "AtbOutOfOrderDataEn",
    0x05: "AtbBackgroundOpStatus",
    0x06: "AtbPurgeStatus",
    0x07: "AtbMaxDataInSize",
    0x08: "AtbMaxDataOutSize",
    0x09: "AtdDynCapNeeded",
    0x0A: "AtbRefClkFreq",
    0x0B: "AtbConfigDescrLock",
    0x0C: "AtbMaxNumOfRTT",
    0x0D: "AtwExceptionEventControl",
    0x0E: "AtwExceptionEventStatus",
    0x0F: "AtdSecondsPassed",
    0x10: "AtwContextConf",
    0x14: "AtbDeviceFFUStatus",
    0x15: "AtbPSAState",
    0x16: "AtdPSADataSize",
    0x17: "AtbRefClkGatingWaitTime",
    0x18: "AtbDeviceCaseRoughTemperaure",
    0x19: "AtbDeviceTooHighTempBoundary",
    0x1A: "AtbDeviceTooLowTempBoundary",
    0x1B: "AtbThrottlingStatus",
    0x1C: "AtbWriteBoosterBufferFlushStatus",
    0x1D: "AtbAvailableWriteBoosterBufferSize",
    0x1E: "AtbWriteBoosterBufferLifeTimeEst",
    0x1F: "AtdCurrentWriteBoosterBufferSize",
    0x20: "AtbPreEraseSetCap",
    0x21: "AtbPreEraseCurCap",
    0x22: "AtbPreEraseMaxCap",
    0x2C: "AtbRefreshStatus",
    0x2D: "AtbRefreshFreq",
    0x2E: "AtbRefreshUnit",
    0x2F: "AtbRefreshMethod",
    0x30: "AtbReserve30",
}


ATTR_AP_BITS = [
    (0x01, "RD"),
    (0x02, "WR_ONLY"),
    (0x04, "RD_ONLY"),
    (0x08, "WR_ONCE"),
    (0x10, "PERSISTENT"),
    (0x20, "VOLATILE"),
    (0x40, "PWM_ON_RESET"),
    (0x80, "IS_WRITTEN"),
]


def decode_attr_ap(val: int) -> str:
    if val == 0:
        return "0x00 (RESERVED/不支持)"
    flags = [name for mask, name in ATTR_AP_BITS if val & mask]
    return f"0x{val:02X} ({'|'.join(flags)})"


def decode_flag_byte(byte_idx: int, val: int) -> str:
    set_bits = []
    for bit in range(8):
        if val & (1 << bit):
            idn = byte_idx * 8 + bit
            name = FLAG_IDN_NAMES.get(idn, f"Flag_{idn:02X}h")
            set_bits.append(f"BIT{bit}:{name}=1")
    if not set_bits:
        return f"0x{val:02X} (全0)"
    return f"0x{val:02X} ({', '.join(set_bits)})"


class TabParser:
    def __init__(self, buf: bytes):
        self.buf = buf
        self.rows: List[Tuple[str, str, str, int, str, str]] = []
        self.cursor = 0

    def add(
        self,
        desc: str,
        field: str,
        size: int,
        decoder: Optional[Callable[[bytes], str]] = None,
        offset: Optional[int] = None,
    ) -> None:
        if offset is None:
            offset = self.cursor
        raw = self.buf[offset : offset + size]
        if len(raw) != size:
            raise ValueError(f"Offset 0x{offset:04X} size {size} exceeds buffer {len(self.buf)}")
        if decoder is None:
            if size in (1, 2, 4, 8):
                val_str = fmt_int_be(raw)
            else:
                val_str = fmt_bytes_summary(raw)
        else:
            val_str = decoder(raw)
        self.rows.append(
            (
                desc,
                field,
                f"0x{offset:04X}",
                size,
                val_str,
                hex_bytes(raw),
            )
        )
        self.cursor = offset + size

    def parse(self) -> List[Tuple[str, str, str, int, str, str]]:
        # ------------------------------------------------------------------
        # 1. Device Descriptor (0x0000, 0x59 = 89B)
        # ------------------------------------------------------------------
        d = "Device Descriptor"
        self.add(d, "ustDevice.bLength", 1)
        self.add(d, "ustDevice.bDescriptorIDN", 1)
        self.add(d, "ustDevice.bDevice", 1)
        self.add(d, "ustDevice.bDeviceClass", 1)
        self.add(d, "ustDevice.bDeviceSubClass", 1)
        self.add(d, "ustDevice.bProtocol", 1)
        self.add(d, "ustDevice.bNumberLU", 1)
        self.add(d, "ustDevice.bNumberWLU", 1)
        self.add(d, "ustDevice.bBootEnable", 1)
        self.add(d, "ustDevice.bDescrAccessEn", 1)
        self.add(d, "ustDevice.bInitPowerMode", 1)
        self.add(d, "ustDevice.bHighPriorityLUN", 1)
        self.add(d, "ustDevice.bSecureRemovalType", 1)
        self.add(d, "ustDevice.bSecurityLU", 1)
        self.add(d, "ustDevice.bBackgroundOpsTermLat", 1)
        self.add(d, "ustDevice.bInitActiveICCLevel", 1)
        self.add(d, "ustDevice.wSpecVersion", 2)
        self.add(d, "ustDevice.wManufactureDate", 2)
        self.add(d, "ustDevice.iManufacturerName", 1)
        self.add(d, "ustDevice.iProductName", 1)
        self.add(d, "ustDevice.iSerialNumber", 1)
        self.add(d, "ustDevice.iOemID", 1)
        self.add(d, "ustDevice.wManufacturerID", 2)
        self.add(d, "ustDevice.bUD0BaseOffset", 1)
        self.add(d, "ustDevice.bUDConfigPLength", 1)
        self.add(d, "ustDevice.bDeviceRTTCap", 1)
        self.add(d, "ustDevice.wPeriodicRTCUpdate", 2)
        self.add(d, "ustDevice.bUFSFeaturesSupport", 1)
        self.add(d, "ustDevice.bFFUTimeout", 1)
        self.add(d, "ustDevice.bQueueDepth", 1)
        self.add(d, "ustDevice.wDeviceVersion", 2)
        self.add(d, "ustDevice.bNumSecureWPArea", 1)
        self.add(d, "ustDevice.dPSAMaxDataSize", 4)
        self.add(d, "ustDevice.bPSAStateTimeout", 1)
        self.add(d, "ustDevice.iProductRevisionLevel", 1)
        self.add(d, "ustDevice.u08Reserved_0x2B[5]", 5)
        self.add(d, "ustDevice.u08Reserved_0x30[16]", 16)
        self.add(d, "ustDevice.wHPBVersion", 2)
        self.add(d, "ustDevice.bHPBControl", 1)
        self.add(d, "ustDevice.u08Reserved_0x43[10]", 10)
        self.add(d, "ustDevice.wExtendedWriteBoosterSupport", 2)
        self.add(d, "ustDevice.dExtendedUFSFeaturesSupport", 4)
        self.add(d, "ustDevice.bWriteBoosterBufferPreserveUserSpaceEn", 1)
        self.add(d, "ustDevice.bWriteBoosterBufferType", 1)
        self.add(d, "ustDevice.dNumSharedWriteBoosterBufferAllocUnits", 4)
        assert self.cursor == 0x0059

        # ------------------------------------------------------------------
        # 2. Configuration Descriptors [0..3] (0x0059, 4 * 0xE6 = 920B)
        # ------------------------------------------------------------------
        for cfg_idx in range(4):
            cd = f"Configuration Descriptor [{cfg_idx}] Header"
            if cfg_idx == 0:
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bLength", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bDescriptorIDN", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bConfDescContinue", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bBootEnable", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bDescrAccessEn", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bInitPowerMode", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bHighPriorityLUN", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bSecureRemovalType", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bInitActiveICCLevel", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.wPeriodicRTCUpdate", 2)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bHPBControl", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bRPMBRegionEnable", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bRPMBRegion1Size", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bRPMBRegion2Size", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bRPMBRegion3Size", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bWriteBoosterBufferPreserveUserSpaceEn", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bWriteBoosterBufferType", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.dNumSharedWriteBoosterBufferAllocUnits", 4)
            else:
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bLength", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bDescriptorIDN", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.bConfDescContinue", 1)
                self.add(cd, f"ustConfig[{cfg_idx}].ustHeader.u08Reserved_0x03[19]", 19)

            for lu_idx in range(8):
                ld = f"Configuration Descriptor [{cfg_idx}] LU[{cfg_idx * 8 + lu_idx}] Param"
                p = f"ustConfig[{cfg_idx}].ustParam[{lu_idx}]"
                self.add(ld, f"{p}.bLUEnable", 1)
                self.add(ld, f"{p}.bBootLunID", 1)
                self.add(ld, f"{p}.bLUWriteProtect", 1)
                self.add(ld, f"{p}.bMemoryType", 1)
                self.add(ld, f"{p}.dNumAllocUnits", 4)
                self.add(ld, f"{p}.bDataReliability", 1)
                self.add(ld, f"{p}.bLogicalBlockSize", 1)
                self.add(ld, f"{p}.bProvisioningType", 1)
                self.add(ld, f"{p}.wContextCapabilities", 2)
                self.add(ld, f"{p}.u08Reserved_0x0D[3]", 3)
                self.add(ld, f"{p}.wLUMaxActiveHPBRegions", 2)
                self.add(ld, f"{p}.wHPBPinnedRegionStartIdx", 2)
                self.add(ld, f"{p}.wNumHPBPinnedRegions", 2)
                self.add(ld, f"{p}.dLUNumWriteBoosterBufferAllocUnits", 4)
        assert self.cursor == 0x03F1

        # ------------------------------------------------------------------
        # 3. Interconnect Descriptor (0x03F1, 6B)
        # ------------------------------------------------------------------
        d = "Interconnect Descriptor"
        self.add(d, "ustInterconnect.bLength", 1)
        self.add(d, "ustInterconnect.bDescriptorIDN", 1)
        self.add(d, "ustInterconnect.bcdUniproVersion", 2)
        self.add(d, "ustInterconnect.bcdMphyVersion", 2)
        assert self.cursor == 0x03F7

        # ------------------------------------------------------------------
        # 4. Geometry Descriptor (0x03F7, 0x57 = 87B)
        # ------------------------------------------------------------------
        d = "Geometry Descriptor"
        self.add(d, "ustGeom.bLength", 1)
        self.add(d, "ustGeom.bDescriptorIDN", 1)
        self.add(d, "ustGeom.bMediaTechnology", 1)
        self.add(d, "ustGeom.u08Reserved_0x03", 1)
        self.add(d, "ustGeom.qTotalRawDeviceCapacity[2]", 8)
        self.add(d, "ustGeom.bMaxNumberLU", 1)
        self.add(d, "ustGeom.dSegmentSize", 4)
        self.add(d, "ustGeom.bAllocationUnitSize", 1)
        self.add(d, "ustGeom.bMinAddrBlockSize", 1)
        self.add(d, "ustGeom.bOptimalReadBlockSize", 1)
        self.add(d, "ustGeom.bOptimalWriteBlockSize", 1)
        self.add(d, "ustGeom.bMaxInBufferSize", 1)
        self.add(d, "ustGeom.bMaxOutBufferSize", 1)
        self.add(d, "ustGeom.bRPMB_ReadWriteSize", 1)
        self.add(d, "ustGeom.bDynamicCapacityResourcePolicy", 1)
        self.add(d, "ustGeom.bDataOrdering", 1)
        self.add(d, "ustGeom.bMaxContexIDNumber", 1)
        self.add(d, "ustGeom.bSysDataTagUnitSize", 1)
        self.add(d, "ustGeom.bSysDataTagResSize", 1)
        self.add(d, "ustGeom.bSupportedSecRTypes", 1)
        self.add(d, "ustGeom.wSupportedMemoryTypes", 2)
        self.add(d, "ustGeom.dSystemCodeMaxNAllocU", 4)
        self.add(d, "ustGeom.wSystemCodeCapAdjFac", 2)
        self.add(d, "ustGeom.dNonPersistMaxNAllocU", 4)
        self.add(d, "ustGeom.wNonPersistCapAdjFac", 2)
        self.add(d, "ustGeom.dEnhanced1MaxNAllocU", 4)
        self.add(d, "ustGeom.wEnhanced1CapAdjFac", 2)
        self.add(d, "ustGeom.dEnhanced2MaxNAllocU", 4)
        self.add(d, "ustGeom.wEnhanced2CapAdjFac", 2)
        self.add(d, "ustGeom.dEnhanced3MaxNAllocU", 4)
        self.add(d, "ustGeom.wEnhanced3CapAdjFac", 2)
        self.add(d, "ustGeom.dEnhanced4MaxNAllocU", 4)
        self.add(d, "ustGeom.wEnhanced4CapAdjFac", 2)
        self.add(d, "ustGeom.dOptimalLogicalBlockSize", 4)
        self.add(d, "ustGeom.bHPBRegionSize", 1)
        self.add(d, "ustGeom.bHPBNumberLU", 1)
        self.add(d, "ustGeom.bHPBSubRegionSize", 1)
        self.add(d, "ustGeom.wDeviceMaxActiveHPBRegions", 2)
        self.add(d, "ustGeom.u08Reserved_0x4D[2]", 2)
        self.add(d, "ustGeom.dWriteBoosterBufferMaxNAllocUnits", 4)
        self.add(d, "ustGeom.bDeviceMaxWriteBoosterLUs", 1)
        self.add(d, "ustGeom.bWriteBoosterBufferCapAdjFac", 1)
        self.add(d, "ustGeom.bSupportedWriteBoosterBufferUserSpaceReductionTypes", 1)
        self.add(d, "ustGeom.bSupportedWriteBoosterBufferTypes", 1)
        assert self.cursor == 0x044E

        # ------------------------------------------------------------------
        # 5. Power Parameters Descriptor (0x044E, 0x62 = 98B)
        # ------------------------------------------------------------------
        d = "Power Parameters Descriptor"
        self.add(d, "ustPower.bLength", 1)
        self.add(d, "ustPower.bDescriptorIDN", 1)
        self.add(d, "ustPower.wActiveICCLevelsVCC[16]", 32, decode_power_array)
        self.add(d, "ustPower.wActiveICCLevelsVCCQ[16]", 32, decode_power_array)
        self.add(d, "ustPower.wActiveICCLevelsVCCQ2[16]", 32, decode_power_array)
        assert self.cursor == 0x04B0

        # ------------------------------------------------------------------
        # 6. Device Health Descriptor (0x04B0, 0x25 = 37B) + Reserved (8B)
        # ------------------------------------------------------------------
        d = "Device Health Descriptor"
        self.add(d, "ustHealth.bLength", 1)
        self.add(d, "ustHealth.bDescriptorIDN", 1)
        self.add(d, "ustHealth.bPreEOLInfo", 1)
        self.add(d, "ustHealth.bDeviceLifeTimeEstA", 1)
        self.add(d, "ustHealth.bDeviceLifeTimeEstB", 1)
        self.add(d, "ustHealth.VendorPropInfo[8]", 32, decode_lword_array_be)
        # Note: in ST_QUERY_TAB, UFS_DESCRIPTOR_DEVICE_HEALTHREV_OFFSET (0x4D5, 8B) overlaps
        # dRefreshTotalCount/dRefreshProgress of strQueryDeviceHealthDescriptor (45B total).
        self.add(d, "ustHealth.dRefreshTotalCount (HEALTHREV[0..3])", 4)
        self.add(d, "ustHealth.dRefreshProgress (HEALTHREV[4..7])", 4)
        assert self.cursor == 0x04DD

        # ------------------------------------------------------------------
        # 7. String Descriptors & Descriptor Trailing Flags (0x04DD ~ 0x083F)
        # ------------------------------------------------------------------
        d = "String Descriptor (Manufacturer Name)"
        self.add(d, "ustManuName.bLength", 1)
        self.add(d, "ustManuName.bDescriptorIDN", 1)
        self.add(d, "ustManuName.UC[16]", 16, decode_utf16be_str)

        d = "String Descriptor (Product Name)"
        self.add(d, "ustProdName.bLength", 1)
        self.add(d, "ustProdName.bDescriptorIDN", 1)
        self.add(d, "ustProdName.UC[32]", 32, decode_utf16be_str)

        d = "String Descriptor (Product Revision Level)"
        self.add(d, "ustRevLevel.bLength", 1)
        self.add(d, "ustRevLevel.bDescriptorIDN", 1)
        self.add(d, "ustRevLevel.UC[8]", 8, decode_utf16be_str)

        d = "String Descriptor (Serial Number)"
        self.add(d, "ustSeriName.bLength", 1)
        self.add(d, "ustSeriName.bDescriptorIDN", 1)
        self.add(d, "ustSeriName.UC[62]", 62, decode_utf16be_str)

        d = "Descriptor Control / Reserved"
        self.add(d, "u08FFUDowngradeAllowCnt (INDEX_FFU_ALLOW_CNT)", 1)
        self.add(d, "u08ReconfigLunAPL (INDEX_RECONFIGLUN_APL)", 1)
        self.add(d, "u08IndexRSV1[673] (UFS_Descriptor_RSV1)", 673)
        self.add(d, "u08VersionFlag (INDEX_DESC_VERSION_FLAG)", 1)
        self.add(d, "u08UpdateFlag (INDEX_DESC_UPDATE_FLAG)", 1)
        assert self.cursor == 0x0800

        d = "String Descriptor (OEM ID)"
        self.add(d, "ustOem.bLength", 1)
        self.add(d, "ustOem.bDescriptorIDN", 1)
        self.add(d, "ustOem.UC[62]", 62, decode_utf16be_str)
        assert self.cursor == 0x0840

        # ------------------------------------------------------------------
        # 8. Proprietary ModePage / Debug / MPHY Settings (0x0840 ~ 0x08FF)
        # ------------------------------------------------------------------
        d = "Vendor / ModePage / Debug Setting"
        self.add(d, "UFS_MODEPAGE_SAVED_VALUE", 7, fmt_bytes_summary)
        self.add(d, "UFS_WEAKDIFN_SETTING", 1)
        self.add(d, "UFS_LV3SWITCH_SETTING", 1)
        self.add(d, "UFS_FE_RMA_SETTING", 1)
        self.add(d, "UFS_VOLTAGE_SETTING", 4, fmt_bytes_summary)
        self.add(d, "UFS_MPHY_DEBUGPIN_SETTING", 128)
        self.add(d, "UFS_SELF_BURNIN_PARA", 7, fmt_bytes_summary)
        self.add(d, "UFS_SWITCH_BOOTAB_FEATURE_FLAG", 1)
        self.add(d, "UFS_FACTORY_RESET_PASSWORD", 4, fmt_int_le)
        self.add(d, "UFS_MANUFACTURE_SET_CHECKING", 1)
        self.add(d, "UFS_VSF_DEBUGPIN_SETTING", 6, fmt_bytes_summary)
        self.add(d, "UFS_MP_FLOW_PARAM", 1)
        self.add(d, "UFS_MODEPAGE_SWP_VALUE", 4, fmt_int_le)
        self.add(d, "UFS_MODEPAGE_WCE_VALUE", 4, fmt_int_le)
        self.add(d, "UFS_MODEPAGE_RCD_VALUE", 4, fmt_int_le)
        self.add(d, "MP_Package_Version", 4, decode_ascii_or_hex)
        self.add(d, "UFS_Descriptor_RSV2", 14)
        assert self.cursor == 0x0900

        # ------------------------------------------------------------------
        # 9. UFS Flags (0x0900 ~ 0x090F)
        # ------------------------------------------------------------------
        for i in range(8):
            self.add(
                "UFS Flag Value",
                f"UFS_Flag[{i}] (IDN {i*8:02X}h..{i*8+7:02X}h)",
                1,
                lambda raw, idx=i: decode_flag_byte(idx, raw[0]),
            )
        for i in range(8):
            self.add(
                "UFS Written Flag",
                f"UFS_Written_Flag[{i}] (IDN {i*8:02X}h..{i*8+7:02X}h)",
                1,
                lambda raw, idx=i: decode_flag_byte(idx, raw[0]),
            )
        assert self.cursor == 0x0910

        # ------------------------------------------------------------------
        # 10. UFS Attributes Property & Default Values (0x0910 ~ 0x099F)
        #     and Content Region (0x09A0 ~ 0x09FF)
        # ------------------------------------------------------------------
        for idn in range(0x90 // 2):  # 72 Attribute slots (IDN 0x00 ~ 0x47)
            name = ATTR_IDN_NAMES.get(idn, f"Reserved_IDN_0x{idn:02X}")
            desc = f"UFS Attribute [IDN 0x{idn:02X}: {name}]"
            self.add(desc, f"QUERY_ATTR_PROPERTY(0x{idn:02X})", 1, lambda raw: decode_attr_ap(raw[0]))
            self.add(desc, f"QUERY_ATTR_ADDR(0x{idn:02X})", 1)
        assert self.cursor == 0x09A0

        d = "UFS Attribute Content"
        self.add(d, "QUERY_ATTR_dSecondsPassed (IDN 0Fh)", 4, fmt_int_le)
        self.add(d, "QUERY_ATTR_dPSADataSize (IDN 16h)", 4, fmt_int_le)
        self.add(d, "UFS_Attribute_Content_Reserved[88]", 88)
        assert self.cursor == 0x0A00

        # ------------------------------------------------------------------
        # 11. Index Block MP / FFU / RPMB / SecureBoot Region (0x0A00 ~ 0x0BFF)
        # ------------------------------------------------------------------
        d = "Index Protocol Info (MP / FFU / Condition)"
        self.add(d, "INDEX_MPFLOW_PASS", 4, decode_ascii_or_hex)
        self.add(d, "INDEX_FFU_MARK", 4, decode_ascii_or_hex)
        self.add(d, "INDEX_FFU_COUNT", 1)
        self.add(d, "INDEX_FFU_ERR_CODE", 1)
        self.add(d, "INDEX_FFU_START", 1)
        self.add(d, "INDEX_ISP_INFO_SN", 1)
        self.add(d, "INDEX_NVREG_RPMB_KEY_EXIST", 1)
        self.add(d, "INDEX_FFU_SIGN_EN", 1)
        self.add(d, "INDEX_REV_1[2]", 2)
        self.add(d, "INDEX_CONDITION_DTOOL_VU_PAR", 4, fmt_int_le)
        self.add(d, "INDEX_H8_ENTER_LV2_TIME", 4, fmt_int_be)
        self.add(d, "INDEX_CONDITION_ABKOPS", 1)
        self.add(d, "INDEX_SET_CONDITION_RSV[7]", 7)

        d = "Index Protocol Info (RPMB / Manufacture / Security)"
        self.add(d, "INDEX_NVREG_RPMB_KEY0[32]", 32)
        self.add(d, "INDEX_NVREG_RPMB_KEY1[32]", 32)
        self.add(d, "INDEX_NVREG_RPMB_KEY2[32]", 32)
        self.add(d, "INDEX_NVREG_RPMB_KEY3[32]", 32)
        self.add(d, "INDEX_MANUFACTURE_DATA[64]", 64)
        self.add(d, "INDEX_ENTER_IDLE_TIME", 4, fmt_int_le)
        self.add(d, "INDEX_DIS_L1_FLAG", 1)
        self.add(d, "INDEX_DIS_MANU_DATA_FLAG", 1)
        self.add(d, "INDEX_RPMB_BLOCK_COUNT", 3, fmt_int_le)
        self.add(d, "INDEX_REV_2[7]", 7)
        self.add(d, "INDEX_SECURE_BOOT_NF_HMAC[32]", 32)
        self.add(d, "INDEX_SECURE_BOOT_RAM_HMAC[32]", 32)
        self.add(d, "INDEX_REV_2_1", 1)
        self.add(d, "INDEX_REV_3[3]", 3)
        self.add(d, "INDEX_FFU_PASS_COUNT", 4, fmt_int_le)
        self.add(d, "INDEX_FFU_FAIL_COUNT", 4, fmt_int_le)
        self.add(d, "INDEX_Protocol_Reserved_End[196]", EXPECTED_SIZE - self.cursor)
        assert self.cursor == EXPECTED_SIZE

        return self.rows


def main() -> None:
    default_input = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "Bin_Builder",
        "UFS_22",
        "DESCR_ATT_FLAG_UFS22.tab",
    )
    parser = argparse.ArgumentParser(
        description="解析 DESCR_ATT_FLAG_UFS22.tab (3KB) 并导出为 CSV"
    )
    parser.add_argument(
        "-i",
        "--input",
        default=default_input,
        help=f"输入 .tab 文件路径 (默认: {default_input})",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="输出 .csv 文件路径 (默认与输入文件同目录同名 .csv)",
    )
    args = parser.parse_args()

    input_path = os.path.abspath(args.input)
    output_path = (
        os.path.abspath(args.output)
        if args.output
        else os.path.splitext(input_path)[0] + ".csv"
    )

    with open(input_path, "rb") as f:
        data = f.read()

    if len(data) != EXPECTED_SIZE:
        raise ValueError(
            f"输入文件大小应为 {EXPECTED_SIZE} 字节 (3KB)，实际为 {len(data)} 字节: {input_path}"
        )

    rows = TabParser(data).parse()

    with open(output_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["描述", "字段", "偏移", "长度", "值", "原始HEX数据"])
        writer.writerows(rows)

    print(f"解析完成: 共 {len(rows)} 个字段, 覆盖 {sum(r[3] for r in rows)} 字节")
    print(f"输出文件: {output_path}")


if __name__ == "__main__":
    main()
