/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __SHCA_IB_MAD_CABLE_INFO_H__
#define __SHCA_IB_MAD_CABLE_INFO_H__

#include <shca_endian.h>

#ifndef __KERNEL__
    #include <stdbool.h>
    #include <stdint.h>
    #include <stdio.h>
    #include <string.h>
#else
    #include <linux/types.h>
#endif

enum cableHostDpstate {
	CABLE_DPSTATE_DEACTIVATED = 1,
	CABLE_DPSTATE_INIT        = 2,
	CABLE_DPSTATE_DEINIT      = 3,
	CABLE_DPSTATE_ACTIVATED   = 4,
	CABLE_DPSTATE_TX_TURN_ON  = 5,
	CABLE_DPSTATE_TX_TURN_OFF = 6,
	CABLE_DPSTATE_INITIALIZED = 7,
	CABLE_DPSTATE_UNKNOWN,
};

enum cableModuleState {
	CABLE_MODULE_LOW_PWR = 1,
	CABLE_MODULE_PWR_UP,
	CABLE_MODULE_READY,
	CABLE_MODULE_PWR_DOWN,
	CABLE_MODULE_FAULT,
	CABLE_MODULE_UNKNOWN
};

#define UNSUPPORTED_CABLE_STR "UNSUPPORTED"
#define CABLE_TYPE_FLAG      8
enum identifierValue {
	IDENTIFIER_00H = 0,
	IDENTIFIER_01H,
	IDENTIFIER_02H,
	IDENTIFIER_03H,
	IDENTIFIER_04H,
	IDENTIFIER_05H,
	IDENTIFIER_06H,
	IDENTIFIER_07H,
	IDENTIFIER_08H,
	IDENTIFIER_09H,
	IDENTIFIER_0AH,
	IDENTIFIER_0BH,
	IDENTIFIER_0CH,
	IDENTIFIER_0DH,
	IDENTIFIER_0EH,
	IDENTIFIER_0FH,
	IDENTIFIER_10H,
	IDENTIFIER_11H,
	IDENTIFIER_12H,
	IDENTIFIER_13H,
	IDENTIFIER_14H,
	IDENTIFIER_15H,
	IDENTIFIER_16H,
	IDENTIFIER_17H,
	IDENTIFIER_18H,
	IDENTIFIER_19H,
	IDENTIFIER_1AH,
	IDENTIFIER_1BH,
	IDENTIFIER_1CH,
	IDENTIFIER_1DH,
	IDENTIFIER_1EH,
	IDENTIFIER_1FH,
	IDENTIFIER_20H,
	IDENTIFIER_21H,
	IDENTIFIER_22H,
	IDENTIFIER_23H,
	IDENTIFIER_24H,
	IDENTIFIER_25H
};

enum cableTechnologyValue {
	CABLETECHNOLOGY_00H = 0,
	CABLETECHNOLOGY_01H,
	CABLETECHNOLOGY_02H,
	CABLETECHNOLOGY_03H,
	CABLETECHNOLOGY_04H,
	CABLETECHNOLOGY_05H,
	CABLETECHNOLOGY_06H,
	CABLETECHNOLOGY_07H,
	CABLETECHNOLOGY_08H,
	CABLETECHNOLOGY_09H,
	CABLETECHNOLOGY_0AH,
	CABLETECHNOLOGY_0BH,
	CABLETECHNOLOGY_0CH,
	CABLETECHNOLOGY_0DH,
	CABLETECHNOLOGY_0EH,
	CABLETECHNOLOGY_0FH,
	CABLETECHNOLOGY_10H,
	CABLETECHNOLOGY_11H,
};

enum mediaTypeValue {
	MEDIATYPE_OPTICAL_INTERFACE = 0,
	MEDIATYPE_PASSIVE_COPPER_CABLES,
	MEDIATYPE_ACTIVE_COPPER_CABLES,
	MEDIATYPE_NO_INSERTED,
	MEDIATYPE_MLO,
	MEDIATYPE_UNKNOWN_TYPE,
	MEDIATYPE_LAST,
};

#define CHECK_SIZE_OF_STRUCT(TAG, SIZE) \
	extern char _check_size_of_##TAG[(sizeof(struct TAG) == (SIZE)) ? 1 : -1]

enum CablePktBlockType {
	CABLE_PKT_BLOCK_TYPE_1 = 1,
	CABLE_PKT_BLOCK_TYPE_2,
	CABLE_PKT_BLOCK_TYPE_3,
	CABLE_PKT_BLOCK_TYPE_4,
	CABLE_PKT_BLOCK_TYPE_5,
	CABLE_PKT_BLOCK_TYPE_6,
	CABLE_PKT_BLOCK_TYPE_7,
	CABLE_PKT_BLOCK_TYPE_INVALID,
};

struct ib_cable_info_typ1_t {
	uint8_t type;
	uint8_t identifier;
	uint8_t cableTechnology;
	uint8_t mediaType;
	uint8_t compliance[16];
	__be32 assembly_length;
	__be32 smf_length;
	__be32 om5_length;
	__be32 om4_length;
	__be32 om3_length;
	__be32 om2_length;
	uint8_t pad[20];
} __packed;

CHECK_SIZE_OF_STRUCT(ib_cable_info_typ1_t, 64);

struct ib_cable_info_typ2_t {
	uint8_t type;
	uint8_t OUI[3];
	__be32 wave_length;
	uint8_t dateCode[8];
	uint8_t vendor[16];
	uint8_t serialNumber[16];
	uint8_t partNumber[16];
} __packed;

CHECK_SIZE_OF_STRUCT(ib_cable_info_typ2_t, 64);

struct ib_cable_info_typ3_t {
	uint8_t type;
	uint8_t laneNum;
	uint8_t revision[2];

	__be16 temperature;
	__be16 voltage;

	__be16 powerClass;
	__be16 cmisMaxPower;

	__be32 resev1;

	uint8_t RxCDRsupport;
	uint8_t RxCDRstatus;
	uint8_t TxCDRsupport;
	uint8_t TxCDRstatus;

	__be16 biasCurrentLane[8];

	uint8_t FwVersionMajor;
	uint8_t FwVersionMinor;
	__be16 FwVersionBuild;

	uint8_t resev[12];

	__be16 maxPower;
	uint8_t lineDirectDrive;
	uint8_t attenuation25GHz;

	uint8_t attenuation2_5GHz;
	uint8_t attenuation5GHz;
	uint8_t attenuation7GHz;
	uint8_t attenuation12GHz;

	uint8_t TxLosAlarm;
	uint8_t RxLosAlarm;
	uint8_t isNotConnected;
	uint8_t memory_map_revision;
} __packed;

CHECK_SIZE_OF_STRUCT(ib_cable_info_typ3_t, 64);

struct ib_cable_info_typ4_t {
	uint8_t type;
	uint8_t ibCableWidth;
	__be16 cableBreakout;

	__be16 SMFLength;
	__be16 WavelengthTolerance;

	uint8_t cableRxAMP;
	uint8_t CableRxEmphasis;
	uint8_t CableRxPostEmphasis;
	uint8_t CableTxEqualization;

	uint8_t DPstate[4];

	uint8_t ModuleState;
	uint8_t resv;
	__be16 nominalBitRate;

	uint8_t RxOutputValid_resv;
	uint8_t RxOutputValid;
	uint8_t RxInputValid_resv;
	uint8_t RxInputValid;

	uint8_t DataPathFwFault_resv;
	uint8_t DataPathFwFault;
	uint8_t TxFault;
	uint8_t TxLOS;

	uint8_t TxCDRLOL;
	uint8_t RxLOS;
	uint8_t RxCDRLOL;
	uint8_t TxAdaptiveEQfault;

	uint8_t ActiveSetHostComplianceCode[16];
	uint8_t ActiveSetMediaComplianceCode[16];
} __packed;

CHECK_SIZE_OF_STRUCT(ib_cable_info_typ4_t, 64);

static inline const char *hostDpstateStr(enum cableHostDpstate state)
{
	static const char * const module_str[] = {
		[CABLE_DPSTATE_DEACTIVATED] = "deactived",
		[CABLE_DPSTATE_INIT]        = "init",
		[CABLE_DPSTATE_DEINIT]      = "deinit",
		[CABLE_DPSTATE_ACTIVATED]   = "activated",
		[CABLE_DPSTATE_TX_TURN_ON]  = "tx_turn_on",
		[CABLE_DPSTATE_TX_TURN_OFF] = "tx_turn_off",
		[CABLE_DPSTATE_INITIALIZED] = "initialized",
		[CABLE_DPSTATE_UNKNOWN] = "unknown",
	};
	if (state < CABLE_DPSTATE_UNKNOWN && state >= CABLE_DPSTATE_DEACTIVATED)
		return module_str[state];
	return "unknown";
}

static inline const char *moduleStateStr(enum cableModuleState state)
{
	static const char * const host_str[] = {
		[CABLE_MODULE_LOW_PWR] = "low_pwr",
		[CABLE_MODULE_PWR_UP]  = "pwr_up",
		[CABLE_MODULE_READY]   = "ready",
		[CABLE_MODULE_PWR_DOWN] = "power_down",
		[CABLE_MODULE_FAULT]  = "fault",
		[CABLE_MODULE_UNKNOWN] = "unknown",
	};
	if (state < CABLE_MODULE_UNKNOWN && state >= CABLE_MODULE_LOW_PWR)
		return host_str[state];
	return "unknown";
}

static inline const char *identifierStr(enum identifierValue type)
{
	const char * const identStr[] = {
		[IDENTIFIER_00H] = "Unknown",
		[IDENTIFIER_01H] = "GBIC",
		[IDENTIFIER_02H] = "Module/connector soldered to motherboard (using SFF-8472)",
		[IDENTIFIER_03H] = "SFP/SFP+/SFP28 and later with SFF-8472 management interface",
		[IDENTIFIER_04H] = "300 pin XBI",
		[IDENTIFIER_05H] = "XENPAK",
		[IDENTIFIER_06H] = "XFP",
		[IDENTIFIER_07H] = "XFF",
		[IDENTIFIER_08H] = "XFP-E",
		[IDENTIFIER_09H] = "XPAK",
		[IDENTIFIER_0AH] = "X2",
		[IDENTIFIER_0BH] = "DWDM-SFP/SFP+ (not using SFF-8472)",
		[IDENTIFIER_0CH] = "QSFP (INF-8438)",
		[IDENTIFIER_0DH] = "QSFP+ or later with SFF-8636 or SFF-8436 management interface (SFF-8436, SFF-8635, SFF-8665, SFF-8685 et al.)",
		[IDENTIFIER_0EH] = "CXP or later",
		[IDENTIFIER_0FH] = "Shielded Mini Multilane HD 4X",
		[IDENTIFIER_10H] = "Shielded Mini Multilane HD 8X",
		[IDENTIFIER_11H] = "QSFP28 or later with SFF-8636 management interface (SFF-8665 et al.)",
		[IDENTIFIER_12H] = "CXP2 (aka CXP28) or later",
		[IDENTIFIER_13H] = "CDFP (Style 1/Style2) INF-TA-1003",
		[IDENTIFIER_14H] = "Shielded Mini Multilane HD 4X Fanout Cable",
		[IDENTIFIER_15H] = "Shielded Mini Multilane HD 8X Fanout Cable",
		[IDENTIFIER_16H] = "CDFP (Style 3) INF-TA-1003",
		[IDENTIFIER_17H] = "microQSFP",
		[IDENTIFIER_18H] = "QSFP-DD Double Density 8X Pluggable Transceiver",
		[IDENTIFIER_19H] = "OSFP 8X Pluggable Transceiver",
		[IDENTIFIER_1AH] = "SFP-DD Double Density 2X Pluggable Transceiver with SFP-DD Management Interface Specification",
		[IDENTIFIER_1BH] = "DSFP Dual Small Form Factor Pluggable Transceiver",
		[IDENTIFIER_1CH] = "x4 MiniLink/OcuLink",
		[IDENTIFIER_1DH] = "x8 MiniLink",
		[IDENTIFIER_1EH] = "QSFP+ or later with Common Management Interface Specification (CMIS)",
		[IDENTIFIER_1FH] = "SFP-DD Double Density 2X Pluggable Transceiver with Common Management Interface Specification (CMIS)",
		[IDENTIFIER_20H] = "SFP+ and later with Common Management Interface Specification (CMIS)",
		[IDENTIFIER_21H] = "OSFP-XD with Common Management interface Specification (CMIS)",
		[IDENTIFIER_22H] = "OIF-ELSFP with Common Management interface Specification (CMIS)",
		[IDENTIFIER_23H] = "CDFP (x4 PCIe) SFF-TA-1032 with Common Management interface Specification (CMIS)",
		[IDENTIFIER_24H] = "CDFP (x8 PCIe) SFF-TA-1032 with Common Management interface Specification (CMIS)",
		[IDENTIFIER_25H] = "CDFP (x16 PCIe) SFF-TA-1032 with Common Management interface Specification (CMIS)",
	};
	if (type <= IDENTIFIER_25H && type >= IDENTIFIER_00H)
		return identStr[type];
	return "unknown";
}

static inline const char *cableTechnologyStr(enum cableTechnologyValue type)
{
	const char * const cableTechStr[] = {
		[CABLETECHNOLOGY_00H] = "850 nm VCSEL",
		[CABLETECHNOLOGY_01H] = "1310 nm VCSEL",
		[CABLETECHNOLOGY_02H] = "1550 nm VCSEL",
		[CABLETECHNOLOGY_03H] = "1310 nm FP",
		[CABLETECHNOLOGY_04H] = "1310 nm DFB",
		[CABLETECHNOLOGY_05H] = "1550 nm DFB",
		[CABLETECHNOLOGY_06H] = "1310 nm EML",
		[CABLETECHNOLOGY_07H] = "1550 nm EML",
		[CABLETECHNOLOGY_08H] = "Others",
		[CABLETECHNOLOGY_09H] = "1490 nm DFB",
		[CABLETECHNOLOGY_0AH] = "Copper cable unequalized",
		[CABLETECHNOLOGY_0BH] = "Copper cable passive equalized",
		[CABLETECHNOLOGY_0CH] = "Copper cable, near and far end limiting active equalizers",
		[CABLETECHNOLOGY_0DH] = "Copper cable, far end limiting active equalizers",
		[CABLETECHNOLOGY_0EH] = "Copper cable, near end limiting active equalizers",
		[CABLETECHNOLOGY_0FH] = "Copper cable, linear active equalizers",
		[CABLETECHNOLOGY_10H] = "C-band tunable laser",
		[CABLETECHNOLOGY_11H] = "L-band tunable laser",
	};
	if (type <= CABLETECHNOLOGY_11H && type >= CABLETECHNOLOGY_00H)
		return cableTechStr[type];
	return "unknown";
}

static inline const char *mediaTypeStr(enum mediaTypeValue type)
{
	const char * const mediaStr[] = {
		[MEDIATYPE_OPTICAL_INTERFACE] = "Optical module",
		[MEDIATYPE_PASSIVE_COPPER_CABLES] = "QSFP_PASSIVE_COPPER_CABLES",
		[MEDIATYPE_ACTIVE_COPPER_CABLES] = "QSFP_ACTIVE_COPPER_CABLES",
		[MEDIATYPE_NO_INSERTED] = "QSFP_NO_INSERTED",
		[MEDIATYPE_MLO] = "QSFP_MLO",
		[MEDIATYPE_UNKNOWN_TYPE] = "QSFP_UNKNOWN_TYPE",
	};
	if (type < MEDIATYPE_LAST && type >= MEDIATYPE_OPTICAL_INTERFACE)
		return mediaStr[type];
	return "unknown";
}

struct ib_cable_info_typ5_t {
	uint8_t type;
	uint8_t resv[3];

	__be16 moduleFWfault;
	__be16 errorCodeResponse;

	__be16 RxPowerCurrentLane[8];
	__be16 TxPowerCurrentLane[8];
	__be16 BiasCurrentLane[8];

	uint8_t resv2[8];
} __packed;

CHECK_SIZE_OF_STRUCT(ib_cable_info_typ5_t, 64);

struct ib_cable_info_typ6_t {
	uint8_t type;
	uint8_t DigitalDiagnosticMonitoring;
	uint8_t interuputFlag;
	uint8_t rxPowerType;

	__be16 tempHighAlarm;
	__be16 tempLowAlarm;
	__be16 tempHighWarning;
	__be16 tempLowWarning;

	__be16 vccHighAlarm;
	__be16 vccLowAlarm;
	__be16 vccHighWarning;
	__be16 vccLowWarning;

	__be16 rxPowerHighAlarm;
	__be16 rxPowerLowAlarm;
	__be16 rxPowerHighWarning;
	__be16 rxPowerLowWarning;

	__be16 txBiasHighAlarm;
	__be16 txBiasLowAlarm;
	__be16 txBiasHighWarning;
	__be16 txBiasLowWarning;

	__be16 txPowerHighAlarm;
	__be16 txPowerLowAlarm;
	__be16 txPowerHighWarning;
	__be16 txPowerLowWarning;

	uint8_t rxPowerAlarmHigh;
	uint8_t rxPowerWarningHigh;
	uint8_t rxPowerWarningLow;
	uint8_t rxPowerAlarmLow;

	uint8_t txPowerAlarmHigh;
	uint8_t txPowerWarningHigh;
	uint8_t txPowerWarningLow;
	uint8_t txPowerAlarmLow;

	uint8_t biasPowerAlarmHigh;
	uint8_t biasPowerWarningHigh;
	uint8_t biasPowerWarningLow;
	uint8_t biasPowerAlarmLow;

	uint8_t resv[8];
} __packed;

CHECK_SIZE_OF_STRUCT(ib_cable_info_typ6_t, 64);

struct ib_cable_info_typ7_t {
	uint8_t type;
	uint8_t resv[3];

	uint8_t tx_equalization_control;
	uint8_t tx_equalization_value;
	uint8_t rx_emphasis_control;
	uint8_t rx_emphasis_value;

	uint8_t rx_post_emphasis_control;
	uint8_t rx_post_emphasis_value;
	uint8_t rx_amplitude_control;
	uint8_t rx_amplitude_value;

	uint8_t tx_adaptive_equalization_freeze;
	uint8_t rx_output_disable;
	uint8_t tx_adaptive_equalization_enable;
	uint8_t tx_rx_implement;
	uint8_t tx_pre[8];
	uint8_t tx_post[8];
	uint8_t tx_main[8];
	uint8_t resv2[24];
} __packed;

CHECK_SIZE_OF_STRUCT(ib_cable_info_typ7_t, 64);

struct ib_cable_info_all_t {
	struct ib_cable_info_typ1_t type1;
	struct ib_cable_info_typ2_t type2;
	struct ib_cable_info_typ3_t type3;
	struct ib_cable_info_typ4_t type4;
	struct ib_cable_info_typ5_t type5;
	struct ib_cable_info_typ6_t type6;
	struct ib_cable_info_typ7_t type7;
};

#define IB_CABLE_STATUS_NO_RUNNING 0
#define IB_CABLE_STATUS_RUNNING    1

#define IB_CABLE_FW_IMAGE_PARTITION_A 0x3
#define IB_CABLE_FW_IMAGE_PARTITION_B 0x30

struct ib_cable_upgrade_ctrl_t {
	uint8_t status;
	uint8_t major;
	uint8_t minor;
	uint8_t tag;
	uint8_t vendor_pn[16];
	__be32 psn_num;
	__be32 image_size;
	uint8_t partition;
} __packed;

struct ib_cable_upgrade_data_t {
	uint8_t data[64];
} __packed;

#endif
