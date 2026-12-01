/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_cli_fw.h
 * @author   zhouyz
 * @date     2023.8.3
 * @brief    cli与固件的交互协议的结构体和枚举等
 * @note     创建文件
 */

#ifndef __SHCA_CLI_FW_H__
#define __SHCA_CLI_FW_H__

#include "shca_types.h"

#define SHCA_FWMGR_MAGIC_NUM (0x275438)
#define SHCA_DRIVER_TRANSMISSION_LEN_MAX                                       \
	(4160)
#define SHCA_IOCTL_FRAG_SIZE   (4096)
#define SHCA_MAD_FRAG_SIZE     (152)
#define SHCA_DEVINFO_SEPARATOR ";#"

#define PCIE_SCOPE_DATA_SIZE   (4084)
#define PCIE_SCOPE_PARAMS_SIZE (256)

enum ShcaCommonClass {
	SHCA_COMMON_CLASS_NULL = 0,
	SHCA_COMMON_CLASS_CUSTOM,
	SHCA_COMMON_CLASS_CONFIG,
	SHCA_COMMON_CLASS_CMD,
	SHCA_COMMON_CLASS_UPGRADE,
	SHCA_COMMON_CLASS_DEVICE,
	SHCA_COMMON_CLASS_SWITCH,
	SHCA_COMMON_CLASS_MFG,
	SHCA_COMMON_CLASS_MNGT,
	SHCA_COMMON_CLASS_CABLEINFO,
	SHCA_COMMON_CLASS_NODEDESC,
	SHCA_COMMON_CLASS_SYSGUID,
	SHCA_COMMON_CLASS_STREAM,
	SHCA_COMMON_CLASS_PRBS,
	SHCA_COMMON_CLASS_SERDES_EYE,
	SHCA_COMMON_CLASS_TEMP,
	SHCA_COMMON_CLASS_PERFORMANCE,
	SHCA_COMMON_CLASS_BER,
	SHCA_COMMON_CLASS_FWINFO,
	SHCA_COMMON_CLASS_PERF,
	SHCA_COMMON_CLASS_HISTOGRAM,
	SHCA_COMMON_CLASS_HISTOGRAM_CLEAR,
	SHCA_COMMON_CLASS_PHY_RESET,
	SHCA_COMMON_CLASS_MAX,
};

enum ShcaFwMgrErrorCode {
	SHCA_FWMGR_OK     = 0,
	SHCA_FWMGR_FAILED = 0x1,
	SHCA_FWMGR_MAGIC_ERR,
	SHCA_FWMGR_CMD_CLASS_ERR,
	SHCA_FWMGR_RESP_LEN_OVER_LIMIT,

	SHCA_FWMGR_FRAG_USING,
	SHCA_FWMGR_FRAG_FRAGSID_ERR,
	SHCA_FWMGR_FRAG_TIMEOUT,

	SHCA_FWMGR_CFG_TLVID_INVALID,
	SHCA_FWMGR_CFG_CSV_HASH_ERROR,
	SHCA_FWMGR_CFG_CMD_INVALID,
	SHCA_FWMGR_CFG_CFGTYPE_ERR,
	SHCA_FWMGR_CFG_USER_SET_CFG_ERR,

	SHCA_FWMGR_UPGRADE_TYPE_ERR,
	SHCA_FWMGR_UPGRADE_DIRT_ERR,
	SHCA_FWMGR_UPGRADE_FRAGSIZE_ERR,
	SHCA_FWMGR_UPGRADE_MAGIC_NUM_ERR,
	SHCA_FWMGR_UPGRADE_PKT_SIZE_ERR,
	SHCA_FWMGR_UPGRADE_IMAGE_SIZE_ERR,
	SHCA_FWMGR_UPGRADE_FLASHALL_SIZE_ERR,
	SHCA_FWMGR_UPGRADE_DUMP_PARTID_ERR,
	SHCA_FWMGR_UPGRADE_DUMPING_OTHER_PART,
	SHCA_FWMGR_UPGRADE_FIRST_MIX_START,
	SHCA_FWMGR_UPGRADE_CUR_IMAGE_BREAK,
	SHCA_FWMGR_UPGRADE_INCOMPATIBLE,
	SHCA_FWMGR_UPGRADE_PLAT_ERR,
	SHCA_FWMGR_UPGRADE_VER_ERR,
	SHCA_FWMGR_UPGRADE_508_NOT_SUPPORT_CPLD_UPDATE,
	SHCA_FWMGR_UPGRADE_INVALID_NOT_SUPPORT_CPLD_UPDATE,
	SHCA_FWMGR_UPGRADE_MACHINE_TYPE_ERR,

	SHCA_FWMGR_MAX_ERR,
};

static inline const char *nameFwMgrErrorCode(enum ShcaFwMgrErrorCode e)
{
	static const char * const myEnums[] = {
		[SHCA_FWMGR_FAILED]                     = "common error",
		[SHCA_FWMGR_MAGIC_ERR]                  = "magic number error",
		[SHCA_FWMGR_CMD_CLASS_ERR]              = "cmdClass error",
		[SHCA_FWMGR_RESP_LEN_OVER_LIMIT]        = "resp size over limit",
		[SHCA_FWMGR_FRAG_USING] =
		    "The service is currently being used by other users. Please wait for a while before using the service again.",
		[SHCA_FWMGR_FRAG_FRAGSID_ERR]           = "fragsid error",
		[SHCA_FWMGR_FRAG_TIMEOUT]               = "service is timeout",
		[SHCA_FWMGR_CFG_TLVID_INVALID]          = "tlvid invalid",
		[SHCA_FWMGR_CFG_CSV_HASH_ERROR]         = "tlvhash error",
		[SHCA_FWMGR_CFG_CMD_INVALID]            = "config cmd error",
		[SHCA_FWMGR_CFG_CFGTYPE_ERR]            = "config type error",
		[SHCA_FWMGR_CFG_USER_SET_CFG_ERR]       = "value out of range",
		[SHCA_FWMGR_UPGRADE_TYPE_ERR]           = "upgrade type error",
		[SHCA_FWMGR_UPGRADE_DIRT_ERR]           = "upgrade dirt error",
		[SHCA_FWMGR_UPGRADE_FRAGSIZE_ERR]       = "fragsize error",
		[SHCA_FWMGR_UPGRADE_MAGIC_NUM_ERR]      = "packet magic number error",
		[SHCA_FWMGR_UPGRADE_PKT_SIZE_ERR]       = "packet size error",
		[SHCA_FWMGR_UPGRADE_IMAGE_SIZE_ERR]     = "image size error",
		[SHCA_FWMGR_UPGRADE_FLASHALL_SIZE_ERR]  = "packet size out of range",
		[SHCA_FWMGR_UPGRADE_DUMP_PARTID_ERR]    = "partID error",
		[SHCA_FWMGR_UPGRADE_DUMPING_OTHER_PART] = "dumping other part",
		[SHCA_FWMGR_UPGRADE_FIRST_MIX_START] =
		    "current parts of image are different, please reboot hca",
		[SHCA_FWMGR_UPGRADE_CUR_IMAGE_BREAK] =
		    "current images are broken, please force update for twice",
		[SHCA_FWMGR_UPGRADE_INCOMPATIBLE] =
		    "current images version is incompatible, please force update for twice",
		[SHCA_FWMGR_UPGRADE_PLAT_ERR] =
		    "The platform type of the images don't match the currently running platform, Please check both the platform type of the currently used image and the platform type currently in operation.",
		[SHCA_FWMGR_UPGRADE_VER_ERR] =
		    "The version verification of new package has failed.\n"
		    "If you want to update the package, you need to add either \"--force\" or \"-f\".",
		[SHCA_FWMGR_UPGRADE_508_NOT_SUPPORT_CPLD_UPDATE] =
		    "The 508 Machine doesn't support upgrading the CPLD image.",
		[SHCA_FWMGR_UPGRADE_INVALID_NOT_SUPPORT_CPLD_UPDATE] =
		    "The Invalid Board doesn't support upgrading the CPLD image.",
		[SHCA_FWMGR_UPGRADE_MACHINE_TYPE_ERR] =
		    "The Machine Type of the package is error."
	};
	return e < SHCA_FWMGR_MAX_ERR ? myEnums[e] : "unknown error";
}

struct ShcaFwMgrHead {
	U32 magic;
	enum ShcaCommonClass cmdClass;
	enum ShcaFwMgrErrorCode errorCode;
	U32 timeout;
	U32 reserved[5];
	U32 size;
};

struct ShcaFwMgrInfo {
	struct ShcaFwMgrHead head;
	U8 data[SHCA_DRIVER_TRANSMISSION_LEN_MAX];
};

enum ShcaConfigCmd {
	SHCA_CONF_CMD_SET = 0,
	SHCA_CONF_CMD_QUERY,
	SHCA_CONF_CMD_RESET,
	SHCA_CONF_CMD_SHOW_CONFS,
};

enum ShcaConfigType {
	SHCA_CONF_TYPE_DEFAULT = 0,
	SHCA_CONF_TYPE_CURRENT,
	SHCA_CONF_TYPE_NEXT,
	SHCA_CONF_TYPE_NEW,
	SHCA_CONF_TYPE_ALL,
};

struct ShcaConfigHead {
	enum ShcaConfigCmd cmd;
	enum ShcaConfigType type;
	U32 tlvID;
	U32 hash;
	U32 reserved[2];
};

struct ShcaConfigInfo {
	struct ShcaConfigHead head;
	U8 tlvData[SHCA_MAD_FRAG_SIZE];
};

struct ShcaCmdHead {
	U32 structID;
	U32 hash;
	U32 reserved[4];
};

struct ShcaCmdInfo {
	struct ShcaCmdHead head;
	U8 structData[SHCA_MAD_FRAG_SIZE];
};

enum ShcaCliHalDevFlash {
	SHCA_CLI_HAL_FLASH_UBOOT0,
	SHCA_CLI_HAL_FLASH_UBOOT1,
	SHCA_CLI_HAL_FLASH_FW0,
	SHCA_CLI_HAL_FLASH_FW1,
	SHCA_CLI_HAL_FLASH_SBR0,
	SHCA_CLI_HAL_FLASH_SBR1,
	SHCA_CLI_HAL_FLASH_BOOT_FLAG,
	SHCA_CLI_HAL_FLASH_NVDATA,
	SHCA_CLI_HAL_FLASH_NVDATA1,
	SHCA_CLI_HAL_FLASH_MFG_DEFAULT0,
	SHCA_CLI_HAL_FLASH_MFG_DEFAULT1,
	SHCA_CLI_HAL_FLASH_MFG_CFG,
	SHCA_CLI_HAL_FLASH_USER_DEFAULT0,
	SHCA_CLI_HAL_FLASH_USER_DEFAULT1,
	SHCA_CLI_HAL_FLASH_USER_CFG,
	SHCA_CLI_HAL_FLASH_TERMLOG0,
	SHCA_CLI_HAL_FLASH_CORE_DUMP,
	SHCA_CLI_HAL_FLASH_IB_SERDES0,
	SHCA_CLI_HAL_FLASH_IB_SERDES1,
	SHCA_CLI_HAL_FLASH_MAX,
};

static inline const char *nameHalDevFlash(enum ShcaCliHalDevFlash e)
{
	static const char * const myEnums[] = {
		[SHCA_CLI_HAL_FLASH_UBOOT0]        = "HAL_FLASH_UBOOT0",
		[SHCA_CLI_HAL_FLASH_UBOOT1]        = "HAL_FLASH_UBOOT1",
		[SHCA_CLI_HAL_FLASH_FW0]           = "HAL_FLASH_FW0",
		[SHCA_CLI_HAL_FLASH_FW1]           = "HAL_FLASH_FW1",
		[SHCA_CLI_HAL_FLASH_SBR0]          = "HAL_FLASH_SBR0",
		[SHCA_CLI_HAL_FLASH_SBR1]          = "HAL_FLASH_SBR1",
		[SHCA_CLI_HAL_FLASH_BOOT_FLAG]     = "HAL_FLASH_BOOT_FLAG",
		[SHCA_CLI_HAL_FLASH_NVDATA]        = "HAL_FLASH_NVDATA",
		[SHCA_CLI_HAL_FLASH_NVDATA1]       = "HAL_FLASH_NVDATA1",
		[SHCA_CLI_HAL_FLASH_MFG_DEFAULT0]  = "HAL_FLASH_MFG_DEFAULT0",
		[SHCA_CLI_HAL_FLASH_MFG_DEFAULT1]  = "HAL_FLASH_MFG_DEFAULT1",
		[SHCA_CLI_HAL_FLASH_MFG_CFG]       = "HAL_FLASH_MFG_CFG",
		[SHCA_CLI_HAL_FLASH_USER_DEFAULT0] = "HAL_FLASH_USER_DEFAULT0",
		[SHCA_CLI_HAL_FLASH_USER_DEFAULT1] = "HAL_FLASH_USER_DEFAULT1",
		[SHCA_CLI_HAL_FLASH_USER_CFG]      = "HAL_FLASH_USER_CFG",
		[SHCA_CLI_HAL_FLASH_TERMLOG0]      = "HAL_FLASH_TERMLOG0",
		[SHCA_CLI_HAL_FLASH_CORE_DUMP]     = "HAL_FLASH_CORE_DUMP",
		[SHCA_CLI_HAL_FLASH_IB_SERDES0]    = "HAL_FLASH_IB_SERDES0",
		[SHCA_CLI_HAL_FLASH_IB_SERDES1]    = "HAL_FLASH_IB_SERDES1",
	};
	return myEnums[e];
}

enum ShcaUpgradeDirt {
	SHCA_UPGRADE_DIRT_BURN,
	SHCA_UPGRADE_DIRT_BACKUP,
};

enum ShcaUpgradeType {
	SHCA_UPGRADE_TYPE_INVALID,
	SHCA_UPGRADE_TYPE_NORMAL,
	SHCA_UPGRADE_TYPE_BIG,
	SHCA_UPGRADE_TYPE_PART,
	SHCA_UPGRADE_TYPE_SW_LOG,
};

union ShcaUpgradeTypeInfo {
	enum ShcaUpgradeDirt dirt;
	U32 partID;
};

enum ShcaUpgradeDest {
	SHCA_UPGRADE_DEST_FLASH,
	SHCA_UPGRADE_DEST_CPLD,
	SHCA_UPGRADE_DEST_OPTICAL,
	SHCA_UPGRADE_MAX,
};

struct ShcaUpgradeHead {
	enum ShcaUpgradeDest dest;
	enum ShcaUpgradeType type;
	U64 uuid;
	U32 fragSid;
	U32 fragSize;
	union ShcaUpgradeTypeInfo info;
	U32 fileSize;
	BOOL verCheckEnable;
	U32 reserved2;
};

struct ShcaUpgradeInfo {
	struct ShcaUpgradeHead head;
	U8 fragData[SHCA_IOCTL_FRAG_SIZE];
};

struct ShcaDeviceHead {
	U64 uuid;
	U32 fragSid;
	U32 fragSize;
};

struct ShcaDeviceInfo {
	struct ShcaDeviceHead head;
	U8 deviceDate[SHCA_IOCTL_FRAG_SIZE];
};

enum ShcaMngtType {
	SHCA_MNGT_TYPE_INVALID,
	SHCA_MNGT_TYPE_DUMP,
	SHCA_MNGT_TYPE_MAD,
	SHCA_MNGT_TYPE_SYSGUID,
	SHCA_MNGT_TYPE_PERF_DUMP,
	SHCA_MNGT_TYPE_PRBS,
};

struct ShcaMngtHead {
	enum ShcaMngtType type;
	U32 portNum;
	U32 reserved2[2];
};

struct ShcaMngtInfo {
	struct ShcaMngtHead head;
	U8 data[SHCA_IOCTL_FRAG_SIZE];
};

struct ShcaSysGuidInfo {
	BOOL option;
	U32 reserved2;
	U64 sysguid;
};
#define PRBS_LANE_NUM_MAX 8
#define PRBS_LANE_NUM 4

enum FwPrbsMode_e {
	PRBS_MODE_PRBS11 = 0x2,
	PRBS_MODE_PRBS13 = 0x3,
	PRBS_MODE_PRBS15 = 0x4,
	PRBS_MODE_PRBS23 = 0x5,
	PRBS_MODE_PRBS31 = 0x6,
	PRBS_MODE_PRQS10 = 0x10,
};

enum FwPrbsRate_e {
	PRBS_RATE_CHANGE,
	PRBS_RATE_2_5G,
	PRBS_RATE_53G,
	PRBS_RATE_106G,
	PRBS_RATE_MAX,
};

enum FwPrbsLoopback_e {
	PRBS_LP_NOT,
	PRBS_LP_SERIAL,
	PRBS_LP_PARALLEL,
	PRBS_LP_ECHO,
};

enum ShcaPrbsOpt_e {
	PRBS_OPT_EN,
	PRBS_OPT_DS,
	PRBS_OPT_TU,
	PRBS_OPT_QU,
};

struct ShcaPrbsInfo_t {
	enum ShcaPrbsOpt_e opt;

	U16 lane;

	enum FwPrbsMode_e mode;
	enum FwPrbsRate_e rate;
	U32 polarity;
	enum FwPrbsLoopback_e loopback;

	U64 timeSec;
	U64 error;
	U64 total;
	U64 laneError[PRBS_LANE_NUM_MAX];
};

#pragma pack(4)
struct FwUpgradeImageHdr {
	U32 headerSign[16];
	U32 magicNum;
	U8  vendor[8];
	U32 timestamp;
	U32 imageSize;
	U32 imageType;
	U8  signature[64];
	U8  hashIn[32];
	U32 platform;
	U32 boardModel;
	U8  opticalModel[16];
	U8  password[4];
	U32 opticalSize;
	U8  reserved1[4];
	U32 checkSumImage;
	U32 imageIdExp;
	U64 entryPoint;
	U64 loadAddr;
	U32 imageVersion;
	U32 patchLoadaddr;
	U32 patchSize;
	U32 patchVersion;
	U8  reserved2[48];
	U32 commitId;
	U32 imageVersionExt;
	U32 checkSumHeader;
};

struct ShcaPcieScopeCmd {
	U16 flag;
	U16 funSel;
	U8  funcParams[PCIE_SCOPE_PARAMS_SIZE];
	U32 length;
	U8  data[PCIE_SCOPE_DATA_SIZE];
};
#pragma pack()

#endif
