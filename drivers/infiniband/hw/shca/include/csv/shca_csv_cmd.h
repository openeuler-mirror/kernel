/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __SHCA_CSV_CMD_H__
#define __SHCA_CSV_CMD_H__

#include "shca_types.h"

enum {
	RESET_STRUCTID = 1,
	TEMPGET_STRUCTID = 2,
	RUNTIMEGET_STRUCTID = 3,
	DEVICEOPERAINFO_STRUCTID = 4,
	DEVICESUPPORTINFO_STRUCTID = 5,
	DEVICETROUBINFO_STRUCTID = 6,
	DEVICETOOLINFO_STRUCTID = 7,
	PHYCOUNTERSBERINFO_STRUCTID = 8,
	CLEARCOUNTER_STRUCTID = 9,
	PRODUCTINFO_STRUCTID = 10,
	CONFIGPORTSTATE_STRUCTID = 11,
	CONFIGPORTSPEEDS_STRUCTID = 12,
	SHOWFECCAPABILITYINFO_STRUCTID = 13,
	SERTUNTRANSMITTERINFO_STRUCTID = 14,
	CFGPORTTRAPARA_STRUCTID = 15,
	SAVETRANSMITTER_STRUCTID = 16,
	CFGLANETRAPARA_STRUCTID = 17,
	CFGPORTTRAPARADATA_STRUCTID = 18,
	PCIEOPERAINFO_STRUCTID = 19,
	SERDESEYEOPENINGINFO_STRUCTID = 20,
	CLEARFECERRHISTOGRAM_STRUCTID = 21,
	CONFIGLOOPBACKMODE_STRUCTID = 22,
	CONFIGAUTONEGOTIATION_STRUCTID = 23,
	PCIEEYEOPENINGINFO_STRUCTID = 24,
	CONFIGVENDORINFOSET_STRUCTID = 25,
	CONFIGVENDORINFOGET_STRUCTID = 26,
	SHOWFECERRHISTOGRAM_STRUCTID = 27,
	SHOWSYMBOLTOTCNT_STRUCTID = 28,
	BOARDPOWERINFO_STRUCTID = 29,
	BOARDTEMPGET_STRUCTID = 30,
	BANDWIDTHINFO_STRUCTID = 31,
	VER_STRUCTID = 32,
	FWGETCHIPLOTID_STRUCTID = 33,
	LOGDEBUGLEVELSET_STRUCTID = 34,
	REGVALSET_STRUCTID = 35,
	LOGDEBUGLEVELGET_STRUCTID = 36,
	REGVALGET_STRUCTID = 37,
	SERDESVERSIONGET_STRUCTID = 38,
	SERDESVREGPORTGET_STRUCTID = 39,
	SERDESVREGLANEGET_STRUCTID = 40,
	SERDESCALCODEGET_STRUCTID = 41,
	SERDESADAPTGET_STRUCTID = 42,
	SERDESPERFORMANCE_STRUCTID = 43,
	ATOMICCAPSET_STRUCTID = 44,
	ATOMICCAPGET_STRUCTID = 45,
};

enum ShcaCsvFwResetType {
	SHCA_FW_RESET_SOFTRESET = 0,
	SHCA_FW_RESET_GLOBALRESET = 1,
};
enum ShcaCsvFwConfigPortSpeedsSpeed {
	SHCA_FW_CONFIGPORTSPEEDS_NDR = 0,
	SHCA_FW_CONFIGPORTSPEEDS_HDR = 1,
	SHCA_FW_CONFIGPORTSPEEDS_SDR = 2,
};
enum ShcaCsvFwConfigLoopbackModeLoopbackMode {
	SHCA_FW_CONFIGLOOPBACKMODE_NOLOOPBACK = 0,
	SHCA_FW_CONFIGLOOPBACKMODE_MAC = 1,
	SHCA_FW_CONFIGLOOPBACKMODE_PREGEAR = 2,
	SHCA_FW_CONFIGLOOPBACKMODE_POSTGEAR = 4,
	SHCA_FW_CONFIGLOOPBACKMODE_PRERS = 8,
	SHCA_FW_CONFIGLOOPBACKMODE_LINKPHY = 16,
	SHCA_FW_CONFIGLOOPBACKMODE_RMTMAC = 32,
};
enum ShcaCsvFwConfigAutoNegotiationAutoNegotiation {
	SHCA_FW_CONFIGAUTONEGOTIATION_DISABLE = 0,
	SHCA_FW_CONFIGAUTONEGOTIATION_ENABLE = 1,
};
enum ShcaCsvFwLogDebugLevelSetLevel {
	SHCA_FW_LOGDEBUGLEVELSET_INVALID = 0,
	SHCA_FW_LOGDEBUGLEVELSET_FATAL = 1,
	SHCA_FW_LOGDEBUGLEVELSET_ERROR = 2,
	SHCA_FW_LOGDEBUGLEVELSET_WARN = 3,
	SHCA_FW_LOGDEBUGLEVELSET_INFO = 4,
	SHCA_FW_LOGDEBUGLEVELSET_DEBUG = 5,
	SHCA_FW_LOGDEBUGLEVELSET_TRACE = 6,
};

struct ShcaCsvFwReset {
	enum ShcaCsvFwResetType type;
	U32 status;
};
#define SHCA_CSV_FW_RESET (4220070137)

struct ShcaCsvFwTempGet {
	S8 temp[32];
};
#define SHCA_CSV_FW_TEMPGET (3463354870)

struct ShcaCsvFwRunTimeGet {
	S8 runningTime[32];
};
#define SHCA_CSV_FW_RUNTIMEGET (767008328)

struct ShcaCsvFwDeviceOperaInfo {
	U32 state;
	U32 physicalState;
	U32 speed;
	U32 width;
	U32 FEC;
	U32 loopbackMode;
	U32 autoNegotiation;
};
#define SHCA_CSV_FW_DEVICEOPERAINFO (3046063580)

struct ShcaCsvFwDeviceSupportInfo {
	U32 enabledLinkSpeedSdr;
	U32 enabledLinkSpeedDdr;
	U32 enabledLinkSpeedQdr;
	U32 enabledLinkSpeedFdr;
	U32 enabledLinkSpeedEdr;
	U32 enabledLinkSpeedHdr;
	U32 enabledLinkSpeedNdr;
	U32 qsfpCableRateSdr;
	U32 qsfpCableRateDdr;
	U32 qsfpCableRateQdr;
	U32 qsfpCableRateFdr;
	U32 qsfpCableRateEdr;
	U32 qsfpCableRateHdr;
	U32 qsfpCableRateNdr;
};
#define SHCA_CSV_FW_DEVICESUPPORTINFO (3707263024)

struct ShcaCsvFwDeviceTroubInfo {
	U32 statusOpcode;
	U32 groupOpcode;
	U32 recommendation;
};
#define SHCA_CSV_FW_DEVICETROUBINFO (1360024096)

struct ShcaCsvFwDeviceToolInfo {
	S8 firmwareVersion[32];
};
#define SHCA_CSV_FW_DEVICETOOLINFO (1310239854)

struct ShcaCsvFwPhyCountersBERInfo {
	S8 timeClear[16];
	float symbolBER[4];
	U32 effPhyErrors;
	float effPhyBER;
	U32 phErrorsPerLane[4];
	double phyBER;
	U32 linkDownCounter;
	U32 linkErrRecCounter;
	U32 symbolErrors;
};
#define SHCA_CSV_FW_PHYCOUNTERSBERINFO (2652913225)

struct ShcaCsvFwClearCounter {
	S8 strOutput[32];
};
#define SHCA_CSV_FW_CLEARCOUNTER (353990802)

struct ShcaCsvFwProductInfo {
	S8 partNumber[16];
	S8 partName[16];
	S8 serialNumber[16];
	S8 revision[4];
	S8 FWVersion[16];
};
#define SHCA_CSV_FW_PRODUCTINFO (4234900977)

struct ShcaCsvFwConfigPortState {
	U32 state;
	S8 strOutput[32];
};
#define SHCA_CSV_FW_CONFIGPORTSTATE (1081931927)

struct ShcaCsvFwConfigPortSpeeds {
	enum ShcaCsvFwConfigPortSpeedsSpeed speed;
	S8 strOutput[32];
};
#define SHCA_CSV_FW_CONFIGPORTSPEEDS (2753613189)

struct ShcaCsvFwShowFECCapabilityInfo {
	S8 strOutput[32];
	U32 fecCapability106G;
	U32 fecCapability53G;
	U32 fecCapability2p5G;
};
#define SHCA_CSV_FW_SHOWFECCAPABILITYINFO (2758049205)

struct ShcaCsvFwSerTunTransmitterInfo {
	S8 serdesTxParameters[28];
	U8 lane0[5];
	U8 lane1[5];
	U8 lane2[5];
	U8 lane3[5];
};
#define SHCA_CSV_FW_SERTUNTRANSMITTERINFO (1303935068)

struct ShcaCsvFwCfgPortTraPara {
	U8 fir_pre2;
	U8 fir_pre1;
	U8 fir_pre0;
	U8 fir_main;
	U8 fir_post;
	U8 reserved[3];
	S8 strOutput[64];
};
#define SHCA_CSV_FW_CFGPORTTRAPARA (854936843)

struct ShcaCsvFwSaveTransmitter {
	U8 fir_pre2;
	U8 fir_pre1;
	U8 fir_pre0;
	U8 fir_main;
	U8 fir_post;
	U8 reserved[3];
	S8 strOutput[64];
};
#define SHCA_CSV_FW_SAVETRANSMITTER (1018845140)

struct ShcaCsvFwCfgLaneTraPara {
	U8 fir_pre2;
	U8 fir_pre1;
	U8 fir_pre0;
	U8 fir_main;
	U8 fir_post;
	U8 lane;
	U8 reserved[2];
	S8 strOutput[64];
};
#define SHCA_CSV_FW_CFGLANETRAPARA (587095531)

struct ShcaCsvFwCfgPortTraParaData {
	S8 strOutput[64];
};
#define SHCA_CSV_FW_CFGPORTTRAPARADATA (2837789616)

struct ShcaCsvFwPcieOperaInfo {
	U32 linkSpeedActive;
	U32 linkWidthActive;
};
#define SHCA_CSV_FW_PCIEOPERAINFO (3927264352)

struct ShcaCsvFwSerdesEyeOpeningInfo {
	U8 lane[4];
	U32 nrzFom[4];
	U32 pam4Upper[4];
	U32 pam4Mid[4];
	U32 pam4Lower[4];
};
#define SHCA_CSV_FW_SERDESEYEOPENINGINFO (1073931464)

struct ShcaCsvFwClearFecErrHistogram {
	S8 outStringPtr[32];
};
#define SHCA_CSV_FW_CLEARFECERRHISTOGRAM (1059513933)

struct ShcaCsvFwConfigLoopbackMode {
	enum ShcaCsvFwConfigLoopbackModeLoopbackMode loopbackMode;
};
#define SHCA_CSV_FW_CONFIGLOOPBACKMODE (413199825)

struct ShcaCsvFwConfigAutoNegotiation {
	enum ShcaCsvFwConfigAutoNegotiationAutoNegotiation autoNegotiation;
};
#define SHCA_CSV_FW_CONFIGAUTONEGOTIATION (2680827072)

struct ShcaCsvFwPcieEyeOpeningInfo {
	U8 lane[16];
	U32 fomValue[16];
};
#define SHCA_CSV_FW_PCIEEYEOPENINGINFO (3559136758)

struct ShcaCsvFwConfigVendorInfoSet {
	S8 PartNumber[16];
	S8 SerialNumber[16];
	U32 MfgDate;
	S8 Revision[4];
	S8 Reserved[28];
	U32 ReworkDate;
	U64 Guid;
	S8 Psid[16];
	S8 Uuid[32];
	S8 outStringPtr[16];
};
#define SHCA_CSV_FW_CONFIGVENDORINFOSET (989971519)

struct ShcaCsvFwConfigVendorInfoGet {
	S8 PartNumber[16];
	S8 SerialNumber[16];
	U32 MfgDate;
	S8 Revision[4];
	S8 Reserved[28];
	U32 ReworkDate;
	U64 Guid;
	S8 Psid[16];
	S8 Uuid[32];
};
#define SHCA_CSV_FW_CONFIGVENDORINFOGET (3288591926)

struct ShcaCsvFwShowFecErrHistogram {
	U32 lane;
	U32 reserved;
	U64 bin0;
	U64 bin1;
	U64 bin2;
	U64 bin3;
	U64 bin4;
	U64 bin5;
	U64 bin6;
	U64 bin7;
	U64 bin8;
	U64 bin9;
	U64 bin10;
	U64 bin11;
	U64 bin12;
	U64 bin13;
	U64 bin14;
	U64 bin15;
};
#define SHCA_CSV_FW_SHOWFECERRHISTOGRAM (3015709938)

struct ShcaCsvFwShowSymbolTotCnt {
	U8 lane[4];
	U32 reserved;
	U64 totalcnt[4];
};
#define SHCA_CSV_FW_SHOWSYMBOLTOTCNT (758849404)

struct ShcaCsvFwBoardPowerInfo {
	S8 outStringPtr[32];
};
#define SHCA_CSV_FW_BOARDPOWERINFO (3235963080)

struct ShcaCsvFwBoardTempGet {
	S8 outStringPtr[32];
};
#define SHCA_CSV_FW_BOARDTEMPGET (114062024)

struct ShcaCsvFwBandWidthInfo {
	S8 outStringPtr[32];
	S8 strOutput[120];
};
#define SHCA_CSV_FW_BANDWIDTHINFO (328415800)

struct ShcaCsvFwVer {
	S8 gitBranchPtr[40];
	S8 commitIDPtr[8];
	S8 buildTimePtr[8];
	S8 dockerIDPtr[40];
	S8 versionPtr[16];
	S8 makeModePtr[8];
	S8 buildModePtr[6];
	S8 fwArchPtr[6];
	S8 cpldVersion[4];
};
#define SHCA_CSV_FW_VER (3536681089)

struct ShcaCsvFwFwGetChipLotId {
	U32 chipId;
	U32 reserved;
	S8 lotIdPtr[32];
	S8 markInfoPtr[32];
};
#define SHCA_CSV_FW_FWGETCHIPLOTID (2845743314)

struct ShcaCsvFwLogDebugLevelSet {
	U32 mid;
	enum ShcaCsvFwLogDebugLevelSetLevel level;
};
#define SHCA_CSV_FW_LOGDEBUGLEVELSET (3690538052)

struct ShcaCsvFwRegValSet {
	U32 addr;
	U32 value;
};
#define SHCA_CSV_FW_REGVALSET (80389085)

struct ShcaCsvFwLogDebugLevelGet {
	U32 mid;
	U32 level;
};
#define SHCA_CSV_FW_LOGDEBUGLEVELGET (700483530)

struct ShcaCsvFwRegValGet {
	U32 addr;
	U32 value;
};
#define SHCA_CSV_FW_REGVALGET (2318979669)

struct ShcaCsvFwSerdesVersionGet {
	S8 strOutput[32];
};
#define SHCA_CSV_FW_SERDESVERSIONGET (3845594741)

struct ShcaCsvFwSerdesVregPortGet {
	float Vp;
	float Vph;
	float Vpdig;
	float Bg_out;
	float Cp_Vreg;
	float Pmix_Vreg;
	float Div_Vreg;
	float Pll_Vddh;
	float Lane_Vddh;
	float Cp_Bgref;
};
#define SHCA_CSV_FW_SERDESVREGPORTGET (3216943045)

struct ShcaCsvFwSerdesVregLaneGet {
	float Rx_vddldo[4];
	float Rx_clk_vreg[4];
	float BgRef[4];
	float Vpref[4];
	float Tx_vreg[4];
	float Tx_clk_vreg[4];
	float Vddh[4];
};
#define SHCA_CSV_FW_SERDESVREGLANEGET (3192890868)

struct ShcaCsvFwSerdesCalCodeGet {
	U16 Lane;
	U16 Tx_status;
	U16 Rx_status;
	U16 Pll0_vco_sel;
	U16 Pll0_range_sel;
	U16 Pll0_calib_fine_bin;
	U16 Pll0_calib_coarse_bin;
	U16 Refres_res_code;
	U16 Refres_resmode;
	U16 Sidget_cal_code;
	U16 Att_cal_code;
	U16 Attp_cal_code;
	U16 Hfeq_cal_code;
	U16 Vga1_cal_code;
	U16 Vref_p_cal_code;
	U16 Vref_m_cal_code;
	U16 Adc_data0_offset;
	U16 Adc_data15_offset;
	U16 Adc_data31_offset;
	U16 Adc_data47_offset;
	U16 Adc_data0_gain;
	U16 Adc_data15_gain;
	U16 Adc_data31_gain;
	U16 Adc_data47_gain;
	U16 Adc_clk90_skew;
	U16 Adc_clk180_skew;
	U16 Adc_clk270_skew;
	U16 Tx_clkgen_dcc0;
	U16 Tx_clkgen_dcc90;
	U16 Tx_clkgen_dcc180;
	U16 Tx_clkgen_dcc270;
	U16 Tx_clkgen_phc_i;
	U16 Tx_clkgen_phc_q;
	U16 Tx_fine_ctrl_a;
	U16 Tx_fine_ctrl_b;
	U16 Tx_fine_ctrl_c;
	U16 Tx_fine_ctrl_d;
	U16 reserved;
};
#define SHCA_CSV_FW_SERDESCALCODEGET (1050870267)

struct ShcaCsvFwSerdesAdaptGet {
	U16 Lane;
	S16 Att_gain_ctrl_i;
	S32 Vga_gain_i;
	S16 Vga_fine_code_adapt_stats;
	S16 Rx_ana_ctle_rz_o;
	S16 Rx_ctle_rz_therm;
	S16 Rx_ctle_cz_therm;
	S16 Dig_dfe_coeffh;
	S16 Dig_dfe_coeffl;
	S16 Dig_dfe_coeff_unscaled_dfe_train;
	S16 Dig_level_target_adpt[4];
	S16 Dig_ffe_fixed_coeff_c0_7[8];
	S16 Dig_ffe_fixed_coeff_c8_14[7];
	S16 Dig_ffe_floating_coeff_c0_7[8];
	S16 Dig_cdr_level_target_adpt_0_3[4];
	S16 Dig_cdr_ffe_coeff_c0_6[7];
	S16 Dig_top_comp_th[4];
	S16 Dig_mid_comp_th[4];
	S16 Dig_bot_comp_th[4];
	U16 reserved;
};
#define SHCA_CSV_FW_SERDESADAPTGET (1824523389)

struct ShcaCsvFwSerdesPerformance {
	U16 Lane;
	U16 Int_pll0_lock;
	U16 Lost_lock_count;
	U16 Int_rx0_cdr_lock_o;
	U16 Port0_adc_peak[4];
	float Port0_ppm[4];
};
#define SHCA_CSV_FW_SERDESPERFORMANCE (3009366907)

struct ShcaCsvFwAtomicCapSet {
	S8 outStringPtr[32];
};
#define SHCA_CSV_FW_ATOMICCAPSET (278476861)

struct ShcaCsvFwAtomicCapGet {
	S8 outStringPtr[32];
};
#define SHCA_CSV_FW_ATOMICCAPGET (538253238)
BOOL shcaCsvFwResetNecceCheck(void *point);
BOOL shcaCsvFwResetValueCheck(VOID *point);
BOOL shcaCsvFwConfigPortStateNecceCheck(VOID *point);
BOOL shcaCsvFwConfigPortSpeedsNecceCheck(VOID *point);
BOOL shcaCsvFwConfigPortSpeedsValueCheck(VOID *point);
BOOL shcaCsvFwCfgPortTraParaNecceCheck(VOID *point);
BOOL shcaCsvFwSaveTransmitterNecceCheck(VOID *point);
BOOL shcaCsvFwCfgLaneTraParaNecceCheck(VOID *point);
BOOL shcaCsvFwConfigLoopbackModeNecceCheck(VOID *point);
BOOL shcaCsvFwConfigLoopbackModeValueCheck(VOID *point);
BOOL shcaCsvFwConfigAutoNegotiationNecceCheck(VOID *point);
BOOL shcaCsvFwConfigAutoNegotiationValueCheck(VOID *point);
BOOL shcaCsvFwLogDebugLevelSetNecceCheck(VOID *point);
BOOL shcaCsvFwLogDebugLevelSetValueCheck(VOID *point);
BOOL shcaCsvFwRegValSetNecceCheck(VOID *point);
BOOL shcaCsvFwLogDebugLevelGetNecceCheck(VOID *point);
BOOL shcaCsvFwRegValGetNecceCheck(VOID *point);
BOOL shcaCsvFwSerdesCalCodeGetNecceCheck(VOID *point);
BOOL shcaCsvFwSerdesAdaptGetNecceCheck(VOID *point);
BOOL shcaCsvFwSerdesPerformanceNecceCheck(VOID *point);
#endif
