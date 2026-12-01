/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __MAD_STR_DEF__
#define __MAD_STR_DEF__

#include "shca_ib_mad_types.h"
#include "shca_vs_vendor.h"

#define ARR_SIZE(a) (sizeof(a) / sizeof((a)[0]))

#define UNKNOWN "??"

#define CASE(ret, val, str)                                                    \
case val:                                                                      \
	ret = str;                                                                 \
	break

static inline const char *mad_get_head_status_str(uint16_t status)
{
	char *ret = UNKNOWN;

	switch (status) {
#if defined(HAVE_IBDIAG_FILE) || defined(SHCA_SUPPORT_RTEMS) ||  defined(SHCA_SUPPORT_TEST) || defined(__KERNEL__)
		CASE(ret, IB_MAD_STATUS_SUCCESS, "Success");
		CASE(ret, IB_MAD_STATUS_BUSY, "Temporarily busy, MAD discarded");
		CASE(ret, IB_MAD_STATUS_REDIRECT, "Redirection");
		CASE(ret, IB_MAD_STATUS_UNSUP_CLASS_VER, "Bad version or class");
		CASE(ret, IB_MAD_STATUS_UNSUP_METHOD, "The method specified is not supported");
		CASE(ret, IB_MAD_STATUS_UNSUP_METHOD_ATTR, "The method/attribute combination is not supported");
		CASE(ret, IB_MAD_STATUS_INVALID_FIELD, "One or more fields contain an invalid value");
#else
		CASE(ret, CL_NTOH16(IB_MAD_STATUS_SUCCESS), "Success");
		CASE(ret, CL_NTOH16(IB_MAD_STATUS_BUSY), "Temporarily busy, MAD discarded");
		CASE(ret, CL_NTOH16(IB_MAD_STATUS_REDIRECT), "Redirection");
		CASE(ret, CL_NTOH16(IB_MAD_STATUS_UNSUP_CLASS_VER), "Bad version or class");
		CASE(ret, CL_NTOH16(IB_MAD_STATUS_UNSUP_METHOD), "The method specified is not supported");
		CASE(ret, CL_NTOH16(IB_MAD_STATUS_UNSUP_METHOD_ATTR), "The method/attribute combination is not supported");
		CASE(ret, CL_NTOH16(IB_MAD_STATUS_INVALID_FIELD), "One or more fields contain an invalid value");
#endif
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_node_type_str(uint8_t node_type)
{
	char *ret = UNKNOWN;

	switch (node_type) {
		CASE(ret, IB_NODE_TYPE_CA, "CA");
		CASE(ret, IB_NODE_TYPE_SWITCH, "SW");
		CASE(ret, IB_NODE_TYPE_ROUTER, "RT");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_port_state_str(uint8_t port_state)
{
	char *ret = UNKNOWN;

	switch (port_state) {
		CASE(ret, IB_LINK_NO_CHANGE, "NOP");
		CASE(ret, IB_LINK_DOWN, "DOWN");
		CASE(ret, IB_LINK_INIT, "INIT");
		CASE(ret, IB_LINK_ARMED, "ARMED");
		CASE(ret, IB_LINK_ACTIVE, "ACTIVE");
		CASE(ret, IB_LINK_ACT_DEFER, "ACTDEFER");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_port_phy_state_str(uint8_t state)
{
	char *ret = UNKNOWN;

	switch (state) {
		CASE(ret, IB_PORT_PHYS_STATE_NO_CHANGE, "NO_CHANGE");
		CASE(ret, IB_PORT_PHYS_STATE_SLEEP, "SLEEP");
		CASE(ret, IB_PORT_PHYS_STATE_POLLING, "POLLING");
		CASE(ret, IB_PORT_PHYS_STATE_DISABLED, "DISABLED");
		CASE(ret, IB_PORT_PHYS_STATE_PORTCONFTRAIN, "PORTCONFTRAIN");
		CASE(ret, IB_PORT_PHYS_STATE_LINKUP, "LINK_UP");
		CASE(ret, IB_PORT_PHYS_STATE_LINKERRRECOVER, "LINKERRRECOVER");
		CASE(ret, IB_PORT_PHYS_STATE_PHYTEST, "PHYTEST");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_link_down_default_str(uint8_t state)
{
	char *ret = UNKNOWN;

	switch (state) {
		CASE(ret, IB_PORT_LNKDWNDFTSTATE_NO_CHANGE, "NO_CHANGE");
		CASE(ret, IB_PORT_LNKDWNDFTSTATE_SLEEP, "SLEEP");
		CASE(ret, IB_PORT_LNKDWNDFTSTATE_POLLING, "POLLING");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_width_enable_str(uint8_t enable)
{
	char *ret = UNKNOWN;

	switch (enable) {
		CASE(ret, IB_LINK_WIDTH_ENABLE_1X, "1X");
		CASE(ret, IB_LINK_WIDTH_ENABLE_4X, "4X");
		CASE(ret, IB_LINK_WIDTH_ENABLE_1X_4X, "1X or 4X");
		CASE(ret, IB_LINK_WIDTH_ENABLE_8X, "8X");
		CASE(ret, IB_LINK_WIDTH_ENABLE_1X_8X, "1X or 8X");
		CASE(ret, IB_LINK_WIDTH_ENABLE_4X_8X, "4X or 8X");
		CASE(ret, IB_LINK_WIDTH_ENABLE_1X_4X_8X, "1X or 4X or 8X");
		CASE(ret, IB_LINK_WIDTH_ENABLE_2X, "2X");
		CASE(ret, IB_LINK_WIDTH_ENABLE_1X_2X, "1X or 2X");
		CASE(ret, IB_LINK_WIDTH_ENABLE_2X_4X, "2X or 4X");
		CASE(ret, IB_LINK_WIDTH_ENABLE_1X_2X_4X, "1X or 2X or 4X");
		CASE(ret, IB_LINK_WIDTH_ENABLE_2X_8X, "2X or 8X");
		CASE(ret, IB_LINK_WIDTH_ENABLE_1X_2X_8X, "1X or 2X or 8X");
		CASE(ret, IB_LINK_WIDTH_ENABLE_2X_4X_8X, "2X or 4X or 8X");
		CASE(ret, IB_LINK_WIDTH_ENABLE_1X_2X_4X_8X, "1X or 2X or 4X or 8X");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_width_supported_str(uint8_t supported)
{
	char *ret = UNKNOWN;

	switch (supported) {
		CASE(ret, IB_LINK_WIDTH_SUPPORTED_1X, "1X");
		CASE(ret, IB_LINK_WIDTH_SUPPORTED_1X_4X, "1X or 4X");
		CASE(ret, IB_LINK_WIDTH_SUPPORTED_1X_4X_8X, "1X or 4X or 8X");
		CASE(ret, IB_LINK_WIDTH_SUPPORTED_1X_2X, "1X or 2X");
		CASE(ret, IB_LINK_WIDTH_SUPPORTED_1X_2X_4X, "1X or 2X or 4X");
		CASE(ret, IB_LINK_WIDTH_SUPPORTED_1X_2X_4X_8X, "1X or 2X or 4X or 8X");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_width_active_str(uint8_t active)
{
	char *ret = UNKNOWN;

	switch (active) {
		CASE(ret, IB_LINK_WIDTH_ACTIVE_1X, "1X");
		CASE(ret, IB_LINK_WIDTH_ACTIVE_4X, "4X");
		CASE(ret, IB_LINK_WIDTH_ACTIVE_8X, "8X");
		CASE(ret, IB_LINK_WIDTH_ACTIVE_12X, "12X");
		CASE(ret, IB_LINK_WIDTH_ACTIVE_2X, "2X");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_speed_enable_str(uint8_t enable)
{
	char *ret = UNKNOWN;

	switch (enable) {
		CASE(ret, IB_LINK_SPEED_ENABLE_2, "2.5G");
		CASE(ret, IB_LINK_SPEED_ENABLE_2_5, "2.5G or 5.0G");
		CASE(ret, IB_LINK_SPEED_ENABLE_2_10, "2.5G or 10.0G");
		CASE(ret, IB_LINK_SPEED_ENABLE_2_5_10, "2.5G or 5.0G or 10.0G");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_speed_supported_str(uint8_t supported)
{
	char *ret = UNKNOWN;

	switch (supported) {
		CASE(ret, IB_LINK_SPEED_SUPPORTED_2, "2.5 Gbps");
		CASE(ret, IB_LINK_SPEED_SUPPORTED_2_5, "2.5 Gbps or 5.0 Gbps");
		CASE(ret, IB_LINK_SPEED_SUPPORTED_2_10, "2.5 Gbps or 10.0 Gbps");
		CASE(ret, IB_LINK_SPEED_SUPPORTED_2_5_10, "2.5 Gbps or 5.0 Gbps or 10.0 Gbps");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_speed_active_str(uint8_t active)
{
	char *ret = UNKNOWN;

	switch (active) {
		CASE(ret, IB_LINK_SPEED_ACTIVE_EXTENDED, "EXTENDED");
		CASE(ret, IB_LINK_SPEED_ACTIVE_2_5, "2.5 Gbps");
		CASE(ret, IB_LINK_SPEED_ACTIVE_5, "5.0 Gbps");
		CASE(ret, IB_LINK_SPEED_ACTIVE_10, "10.0 Gbps");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_mtu_str(uint8_t mtu)
{
	char *ret = UNKNOWN;

	switch (mtu) {
		CASE(ret, IB_MTU_LEN_256, "256");
		CASE(ret, IB_MTU_LEN_512, "512");
		CASE(ret, IB_MTU_LEN_1024, "1024");
		CASE(ret, IB_MTU_LEN_2048, "2048");
		CASE(ret, IB_MTU_LEN_4096, "4096");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_vl_opt_str(uint8_t vl)
{
	char *ret = UNKNOWN;

	switch (vl) {
		CASE(ret, IB_VL_CAP_NO_CHANGE, "NO_CHANGE");
		CASE(ret, IB_VL_CAP_0, "VL0");
		CASE(ret, IB_VL_CAP_0_1, "VL0-VL1");
		CASE(ret, IB_VL_CAP_0_3, "VL0-VL3");
		CASE(ret, IB_VL_CAP_0_7, "VL0-VL7");
		CASE(ret, IB_VL_CAP_0_14, "VL0-VL14");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_speed_ext_str(uint8_t speed)
{
	char *ret = UNKNOWN;

	switch (speed) {
		CASE(ret, IB_LINK_SPEED_EXT_NONE, "NO_EXTENDED");
		CASE(ret, IB_LINK_SPEED_EXT_FDR, "14.0625 Gbps");
		CASE(ret, IB_LINK_SPEED_EXT_EDR, "25.78125 Gbps");
		CASE(ret, IB_LINK_SPEED_EXT_HDR, "53.125 Gbps");
		CASE(ret, IB_LINK_SPEED_EXT_NDR, "106.25 Gbps");
		CASE(ret, IB_LINK_SPEED_EXT_HDR | IB_LINK_SPEED_EXT_NDR, "53.125 Gbps or 106.25 Gbps");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_sm_state_str(uint8_t state)
{
	char *ret = UNKNOWN;

	switch (state) {
		CASE(ret, IB_SMINFO_STATE_NOTACTIVE, "NOT_ACTIVE");
		CASE(ret, IB_SMINFO_STATE_DISCOVERING, "DISCOVERING");
		CASE(ret, IB_SMINFO_STATE_STANDBY, "STANDBY");
		CASE(ret, IB_SMINFO_STATE_MASTER, "MASTER");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_mgmt_class_str(uint8_t class)
{
	char *ret = UNKNOWN;

	switch (class) {
		CASE(ret, IB_MCLASS_SUBN_LID, "sm_lid");
		CASE(ret, IB_MCLASS_SUBN_DIR, "sm_dr");
		CASE(ret, IB_MCLASS_PERF, "perf");
		CASE(ret, IB_SHCA_VENDOR_CLASS, "vendor");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_method_str(uint8_t method)
{
	char *ret = UNKNOWN;

	switch (method) {
		CASE(ret, IB_MAD_METHOD_GET, "get");
		CASE(ret, IB_MAD_METHOD_SET, "set");
		CASE(ret, IB_MAD_METHOD_TRAP, "trap");
		CASE(ret, IB_MAD_METHOD_TRAP_REPRESS, "trap_repress");
		CASE(ret, IB_MAD_METHOD_GET_RESP, "respond");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_sm_attr_str(uint16_t attr)
{
	char *ret = UNKNOWN;

	switch (attr) {
		CASE(ret, IB_MAD_ATTR_NOTICE, "notice");
		CASE(ret, IB_MAD_ATTR_NODE_DESC, "node_desc");
		CASE(ret, IB_MAD_ATTR_NODE_INFO, "node_info");
		CASE(ret, IB_MAD_ATTR_SWITCH_INFO, "switch_info");
		CASE(ret, IB_MAD_ATTR_GUID_INFO, "guid_info");
		CASE(ret, IB_MAD_ATTR_PORT_INFO, "port_info");
		CASE(ret, IB_MAD_ATTR_P_KEY_TABLE, "pkey_table");
		CASE(ret, IB_MAD_ATTR_SLVL_TABLE, "sl2vl");
		CASE(ret, IB_MAD_ATTR_VL_ARBITRATION, "vl_arb");
		CASE(ret, IB_MAD_ATTR_SM_INFO, "sm_info");
		CASE(ret, IB_MAD_ATTR_PORT_INFO_EXT, "port_info_ext");
		CASE(ret, IB_MAD_ATTR_LIN_FWD_TBL, "line_fwd_tbl");
		CASE(ret, IB_MAD_ATTR_RND_FWD_TBL, "random_fwd_tbl");
		CASE(ret, IB_MAD_ATTR_MCAST_FWD_TBL, "mult_fwd_tbl");
		CASE(ret, IB_MAD_ATTR_FW_BASIC_INFO, "fw_basic_info");
		CASE(ret, IB_MAD_ATTR_SW_RESET, "fw_reset_cfg");
		CASE(ret, IB_MAD_ATTR_TEMPERATURE, "chip_temp_info");
		CASE(ret, IB_MAD_ATTR_SW_REG_ACCESS, "fw_reg_access");
		CASE(ret, IB_MAD_ATTR_PHY_ERR_INFO, "port_ber");
		CASE(ret, IB_MAD_ATTR_TIME_CFG, "time_cfg");
		CASE(ret, IB_MAD_ATTR_PCIE_INFO, "pcie_info");
		CASE(ret, IB_MAD_ATTR_PHY_INFO, "phy_info");
		CASE(ret, IB_MAD_ATTR_PRBS, "prbs");
		CASE(ret, IB_MAD_ATTR_PRBS_DETAIL, "prbs_detail");
		CASE(ret, IB_MAD_ATTR_DP_STREAM, "dp_stream");
		CASE(ret, IB_MAD_ATTR_SERDES_EYE_INFO, "eye_info");
		CASE(ret, IB_MAD_ATTR_CABLE_INFO, "cable_info");
		CASE(ret, IB_MAD_ATTR_HISTOGRAM, "histogram");
		CASE(ret, IB_MAD_ATTR_CABLE_BASEINFO, "cable_base_info");
		CASE(ret, IB_MAD_ATTR_SW_CFG_INFO, "sw_cfg_info");
		CASE(ret, IB_MAD_ATTR_AR_LIN_FWD_TBL, "arlft");
		CASE(ret, IB_MAD_ATTR_FRN_UPDATA_TBL, "frnut");
		CASE(ret, IB_ATTR_VL2VL_TABLE, "vl2vl");
		CASE(ret, IB_ATTR_TESTLFT_TABLE, "testlft");
		CASE(ret, IB_MAD_ATTR_LED_LOCATE, "led");
		CASE(ret, IB_MAD_ATTR_PHY_STATE, "phy_state");
		CASE(ret, IB_MAD_ATTR_PHY_REG, "phy_reg");
		CASE(ret, IB_MAD_ATTR_PHY_STATE_ATB, "phy_atb");
		CASE(ret, IB_MAD_ATTR_CHIP_INFO, "chip_info");
		CASE(ret, IB_MAD_ATTR_LINK_STATE_COUNT, "link_state_count");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_pm_attr_str(uint16_t attr)
{
	char *ret = UNKNOWN;

	switch (attr) {
		CASE(ret, IB_MAD_ATTR_CLASS_PORT_INFO, "class_port_info");
		CASE(ret, IB_MAD_ATTR_PORT_SMPL_CTRL, "sample_ctrl");
		CASE(ret, IB_MAD_ATTR_PORT_SMPL_RSLT, "sample_result");
		CASE(ret, IB_MAD_ATTR_PORT_CNTRS, "port_counter");
		CASE(ret, IB_MAD_ATTR_PORT_CNTRS_EXT, "port_counter_ext");
		CASE(ret, IB_MAD_ATTR_PORT_RCV_ERR_DET, "recv_err_det");
		CASE(ret, IB_MAD_ATTR_PORT_XMIT_DIS_DET, "xmit_dis_det");
		CASE(ret, IB_MAD_ATTR_FLOW_CTRL_COUNTER, "flow_ctrl_counter");
		CASE(ret, IB_MAD_ATTR_PORT_XMIT_DATA_SL, "port_xmit_data_sl");
		CASE(ret, IB_MAD_ATTR_PORT_RCV_DATA_SL, "port_rcv_data_sl");
		CASE(ret, IB_MAD_ATTR_FECN_RECV_SL, "fecn_recv_sl");
		CASE(ret, IB_MAD_ATTR_BECN_RECV_SL, "becn_recv_sl");
		CASE(ret, IB_MAD_ATTR_EXT_SPEED_CNTRS, "port_ext_speed");
		CASE(ret, IB_MAD_ATTR_VL_XMIT_FLOW_CTL_ERR, "port_vl_xmit_flow_ctl_update_err");
		CASE(ret, IB_MAD_ATTR_PORT_VL_XMIT_WAIT, "port_vl_xmit_wait");
		CASE(ret, IB_MAD_ATTR_PORT_RCV_CON_CTRL, "port_rcv_con_ctrl");
		CASE(ret, IB_MAD_ATTR_PORT_VENDOR_DFX, "port_vendor");
		CASE(ret, IB_MAD_ATTR_VHCA, "vhca");
		CASE(ret, IB_MAD_ATTR_PORT_XMIT_CON_CTRL, "port_xmit_con_ctrl");
		CASE(ret, IB_MAD_ATTR_PORT_VL_OP_DATA, "vl_op_data");
		CASE(ret, IB_MAD_ATTR_PORT_VL_OP_PKTS, "vl_op_pkts");
		CASE(ret, IB_MAD_ATTR_PORT_OP_RCV_COUNT, "op_rcv_count");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_vendor_attr_str(uint16_t attr)
{
	char *ret = UNKNOWN;

	switch (attr) {
		CASE(ret, IB_MAD_ATTR_PERF_DUMP, "perf_dump");
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_attr_str(uint8_t class, uint16_t attr)
{
	const char *ret = UNKNOWN;

	switch (class) {
	case IB_MCLASS_SUBN_LID:
	case IB_MCLASS_SUBN_DIR:
		ret = mad_get_sm_attr_str(attr);
		break;

	case IB_MCLASS_PERF:
		ret = mad_get_pm_attr_str(attr);
		break;

	case IB_SHCA_VENDOR_CLASS:
		ret = mad_get_vendor_attr_str(attr);
		break;

	default:
		break;
	}

	return ret;
}

#ifndef CL_NTOH16
#define CL_NTOH16(x)		((uint16_t)(\
	(((uint16_t)(x) & 0x00FF) << 8) |		\
	(((uint16_t)(x) & 0xFF00) >> 8)))
#endif

static inline const char *mad_get_state_str(uint8_t state)
{
	char *ret = UNKNOWN;

	switch (state) {
#if defined(HAVE_IBDIAG_FILE) || defined(SHCA_SUPPORT_RTEMS) || defined(SHCA_SUPPORT_TEST) || defined(__KERNEL__)
		CASE(ret, IB_MAD_STATUS_SUCCESS, "success");
		CASE(ret, IB_MAD_STATUS_BUSY, "busy");
		CASE(ret, IB_MAD_STATUS_REDIRECT, "redirect");
		CASE(ret, IB_MAD_STATUS_UNSUP_CLASS_VER, "unsup_version_or_class");
		CASE(ret, IB_MAD_STATUS_UNSUP_METHOD, "unsup_method");
		CASE(ret, IB_MAD_STATUS_UNSUP_METHOD_ATTR, "unsup_method_or_attr");
		CASE(ret, IB_MAD_STATUS_INVALID_FIELD, "invalid_field");
#else
		CASE(ret, CL_NTOH16(IB_MAD_STATUS_SUCCESS), "success");
		CASE(ret, CL_NTOH16(IB_MAD_STATUS_BUSY), "busy");
		CASE(ret, CL_NTOH16(IB_MAD_STATUS_REDIRECT), "redirect");
		CASE(ret, CL_NTOH16(IB_MAD_STATUS_UNSUP_CLASS_VER), "unsup_version_or_class");
		CASE(ret, CL_NTOH16(IB_MAD_STATUS_UNSUP_METHOD), "unsup_method");
		CASE(ret, CL_NTOH16(IB_MAD_STATUS_UNSUP_METHOD_ATTR), "unsup_method_or_attr");
		CASE(ret, CL_NTOH16(IB_MAD_STATUS_INVALID_FIELD), "invalid_field");
#endif
	default:
		break;
	}

	return ret;
}

static inline const char *mad_get_sa_method_str(uint8_t method)
{
	(void)(method);
	return UNKNOWN;
}

static inline const char *mad_get_sa_attr_str(uint16_t attr)
{
	(void)(attr);
	return UNKNOWN;
}

#endif
