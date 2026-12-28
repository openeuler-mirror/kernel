/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __SHCA_CSV_CFG_H__
#define __SHCA_CSV_CFG_H__

#include "shca_types.h"

#define SHCA_CSV_CFG_VERSION          (0)
enum {
	SHCA_CSV_CFG_FW_TLVID = 1,
	SHCA_CSV_CFG_CTRL_TLVID = 2,
	SHCA_CSV_TEMP_CFG_TLVID = 3,
	SHCA_CSV_IDO_CFG_TLVID = 4,
	SHCA_CSV_DEVICE_INFO_TLVID = 5,
	SHCA_CSV_DEVICE_DESC_TLVID = 6,
	SHCA_CSV_SYS_GUID_TLVID = 7,
	SHCA_CSV_RESET_SUPPORT_TLVID = 8,
	SHCA_CSV_PCS_SW_TLVID = 9,
	SHCA_LINK_RETRY_TLVID = 10,
	SHCA_MFG_CAP_GENERAL_TLVID = 11,
	SHCA_RECEIVE_INLINE_TLVID = 12,
	SHCA_CACHELINE_CFG_TLVID = 13,
	SHCA_CSV_DEVICE_EX_INFO_TLVID = 14,
	SHCA_TX_FFE_SET_TLVID = 15,
	SHCA_ERROR_LED_TIME_TLVID = 16,
	SHCA_SMBUS_REGISTER_TLVID = 17,
	SHCA_CQC_LOAD_OST_TH_CFG_TLVID = 18,
	SHCA_PCS_RECOVER_HANDLE_CFG_TLVID = 19,
	SHCA_LINK_ACTDEFER_TMO_CFG_TLVID = 20,
	SHCA_SERDES_PLL_BW_CFG_TLVID = 21,
};

enum NumOfVlP1Enum {
	NOVP1_1_VL_VL0_ONLY = 0x1,
	NOVP1_2_VLS_VL0_VL1 = 0x2,
	NOVP1_4_VLS_VL0_VL3 = 0x3,
};

enum AppModeEnum {
	ICM_LEVEL_2_PAGE_TABLE = 0,
	ICM_LEVEL_1_PAGE_TABLE = 1,
};

enum PhyRateModeStCopEnum {
	NO_BYPASS = 0x0,
	BYPASS = 0x1,
};

enum PhyRateCopEnum {
	COP_RATE_SDR = 0x1,
	COP_RATE_HDR = 0x2,
	COP_RATE_NDR = 0x3,
};

enum SocPvtModeEnum {
	PVT_MODE_TMON = 0x0,
	PVT_MODE_DTS = 0x1,
};

#pragma pack(4)
struct shca_csv_cfg_fw {
	enum NumOfVlP1Enum numOfVlP1;
	U32 rsv0;
	BOOL dumpStateCore;
	BOOL dumpStateLog;
	BOOL mctpPldmInitCtrl;
	BOOL mctpOverPcieEn;
	enum AppModeEnum appMode;
	U32 drvHrtCheckSec;
	enum PhyRateModeStCopEnum phyRateModeStCop;
	enum PhyRateCopEnum phyRateCop;
	BOOL ctxRegionMode;
	BOOL pblRegionMode;
};

struct shca_csv_cfg_ctrl {
	U32 rsv;
	BOOL rdmaCtrlROrdering;
	BOOL rdmaCtrlWOrdering;
	BOOL rdmaAtomicOrdering;
	BOOL rdmaDateROrdering;
	BOOL rdmaDateWOrdering;
	BOOL rdmaCqeEqeOrdering;
	BOOL pcieRelaxOrdering;
};

struct shca_csv_temp_cfg {
	U32 socTempTds;
	U32 socPvtCaliParaM;
	U32 socPvtCaliParaN;
	U32 socPvtCaliParaK;
	enum SocPvtModeEnum socPvtMode;
	U32 socTempPollCycle;
};

struct shca_csv_ido_cfg {
	BOOL pcieAndRdmaIdoState;
};

struct shca_csv_device_info {
	S8 device_type[12];
	S8 device_name[24];
	U16 reserve0;
	U16 reserve1;
	U32 device_version;
	U32 reserve2;
};

struct shca_csv_device_desc {
	S8 rate[32];
	S8 portType[32];
	S8 hostInterface[32];
};

struct shca_csv_sys_guid {
	U64 sysGuid;
};

struct shca_csv_reset_support {
	U8 support_swreset;
	U8 support_global_reset;
	U16 rsv;
};

struct shca_csv_pcs_sw {
	U32 rsv;
};

struct shca_link_retry {
	BOOL retryswitch;
};

struct shca_mfg_cap_general {
	U8 log_max_srq;
	U8 log_max_mkey;
	U8 log_max_qp;
	U8 log_max_cq;
	U8 log_max_aeq_sz;
	U8 log_max_ceq_sz;
	U16 rsv;
	BOOL ceqe_mode;
};

struct shca_receive_inline {
	BOOL receiveInline;
};

struct shca_cacheline_cfg {
	BOOL cacheline;
};

struct shca_csv_device_ex_info {
	S8 manufacturer[24];
	S8 device_model[24];
};

struct shca_tx_ffe_set {
	BOOL cfg_enable;
	U8 tx_ffe_main;
	U8 tx_ffe_post;
	U8 tx_ffe_pre0;
	U8 tx_ffe_pre1;
	U8 tx_ffe_pre2;
	U8 rsv1;
	U8 rsv2;
	U8 rsv3;
};

struct shca_error_led_time {
	U32 errorled_time;
};

struct shca_smbus_register {
	BOOL rw_switch;
};

struct shca_cqc_load_ost_th_cfg {
	BOOL cqcLoadOstThCfg;
};

struct shca_pcs_recover_handle_cfg {
	BOOL pcsRecoverHandleCfg;
};

struct shca_link_actdefer_tmo_cfg {
	U32 linkActdeferTmoCfg;
};

struct shca_serdes_pll_bw_cfg {
	U32 serdesPllBwCfg;
};
#pragma pack()

#endif
