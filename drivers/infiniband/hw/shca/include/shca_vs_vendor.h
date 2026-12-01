/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023，Wuxi Stars Micro System Technologies Co., Ltd.
 * 简介: cli 解析参数
 * @file	shca_vs_vendor.h
 * @author	zhouyz
 * @date	2023.08.31
 *修改内容
 * @author	zhouyz
 * @date	2023.08.31
 *
 **/

#ifndef SHCA_VS_VENDOR_H
#define SHCA_VS_VENDOR_H
#include "shca_endian.h"
#include "shca_vendor.h"

#define IB_SHCA_SWITCH_PORT_NUM_MAX 80

#define IB_MAD_ATTR_MGT_MSG       (0xff01)

#define IB_SHCA_ATTR_CFG_INFO       (0x0011)
#define IB_SHCA_ATTR_FRN_RECORD     (0x0012)
#define IB_MAD_ATTR_PORT_VENDOR_DFX (0xf000)
#define IB_MAD_ATTR_VHCA            (0xf001)
#define IB_MAD_ATTR_SW_CFG_INFO     (0xffb0)
#define IB_MAD_ATTR_FW_BASIC_INFO   (0xffb1)
#define IB_MAD_ATTR_SW_REG_ACCESS   (0xffb2)
#define IB_MAD_ATTR_PHY_ERR_INFO    (0xffb3)
#define IB_MAD_ATTR_SW_RESET        (0xffb9)
#define IB_MAD_ATTR_VL_WRR          (0xffba)
#define IB_MAD_ATTR_TIME_CFG        (0xffbd)
#define IB_MAD_ATTR_LED_LOCATE      (0xffbe)
#define IB_MAD_ATTR_TEMPERATURE     (0xffbf)
#define IB_MAD_ATTR_AR_LIN_FWD_TBL  (0xffb6)
#define IB_MAD_ATTR_FRN_UPDATA_TBL  (0xffb8)
#define IB_ATTR_VL2VL_TABLE         (0xffbb)
#define IB_ATTR_TESTLFT_TABLE       (0xffbc)
#define IB_MAD_ATTR_PHY_RESET       (0xffc5)
#define IB_MAD_ATTR_PHY_STATE       (0xffc6)
#define IB_MAD_ATTR_PHY_REG         (0xffc7)
#define IB_MAD_ATTR_PHY_STATE_ATB   (0xffc8)

#define IB_MAD_ATTR_PCIE_INFO  (0xffc0)
#define IB_MAD_ATTR_PHY_INFO   (0xffc1)
#define IB_MAD_ATTR_HISTOGRAM  (0xffc3)
#define IB_MAD_ATTR_LINK_STATE_COUNT (0xffcb)
#define IB_MAD_ATTR_CHIP_INFO  (0xffcc)

#define IB_MAD_ATTR_CABLE_INFO         (0xffc2)
#define IB_MAD_ATTR_CABLE_BASEINFO     (0xffc4)
#define IB_MAD_ATTR_CABLE_UPGRADE_CTRL (0xffc9)
#define IB_MAD_ATTR_CABLE_UPGRADE_DATA (0xffca)

#define IB_MAD_ATTR_PRBS        (0xffa0)
#define IB_MAD_ATTR_PRBS_DETAIL (0xffa1)
#define IB_MAD_ATTR_DP_STREAM      (0xffa2)
#define IB_MAD_ATTR_DP_STREAM_DATA (0xffa3)

#define IB_MAD_ATTR_SERDES_EYE_INFO (0xffa5)
#define IB_MAD_ATTR_PERF_DUMP (0xffa6)

#define IB_MAD_ATTR_SW_SHELL (0xffcd)
#define IB_MAD_ATTR_SW_CFG_BASE (0xffce)

#define CHECK_SIZE_OF_STRUCT(TAG, SIZE) \
	extern char _check_size_of_##TAG[(sizeof(struct TAG) == (SIZE)) ? 1 : -1]

struct ib_sw_hw_running_info_t {
	__be16 major_version;
	__be16 minor_version;
	__be16 patch_version;
	__be16 build_version;
	__be32 build_id;
	uint8_t month;
	uint8_t day;
	__be16 year;
	uint8_t second;
	uint8_t min;
	__be16 hour;
	__be32 uptime;
	uint8_t psid[16];
	uint8_t sn[16];
	__be16 next_major_version;
	__be16 next_minor_version;
	__be16 next_patch_version;
	__be16 next_build_version;
} __packed;

#define REG_CABLE_READ  0x1
#define REG_CABLE_WRITE 0x2
#define REG_IIC_READ    0x3
#define REG_IIC_WRITE   0x4
#define REG_SPI_READ    0x5
#define REG_SPI_WRITE   0x6
#define REG_SPI_ERASE   0x7
#define REG_CPU_READ    0x8
#define REG_CPU_WRITE   0x9

#define REG_ACCESS_SUCCESS 0

struct ib_sw_reg_access_t {
	__be16 dev_id;
	__be16 address;
	__be32 offset;
	__be32 size;
	__be32 status;
	__be32 data[12];
} __packed;

struct ib_fw_reset_cfg_t {
	__be32 mode;
	__be32 delay;
} __packed;

struct ib_sw_time_cfg_t {
	__be32 year;
	__be32 month;
	__be32 day;
	__be32 hour;
	__be32 minute;
	__be32 second;
	__be32 zone;
} __packed;

struct ib_led_locate_t {
	uint8_t port81[41];
	uint8_t reserved[23];
} __packed;

static inline void ib_led_locate_set(struct ib_led_locate_t *data_buf, uint8_t portnum, uint8_t action)
{
	uint8_t tmp = data_buf->port81[portnum / 2];

	if (portnum % 2)
		tmp = (tmp & 0xf0) | action;
	else
		tmp = (tmp & 0x0f) | action << 4;
	data_buf->port81[portnum / 2] = tmp;
}

static inline uint8_t ib_led_locate_get(struct ib_led_locate_t *data_buf, uint8_t portnum)
{
	uint8_t tmp = data_buf->port81[portnum / 2];

	if (portnum % 2)
		tmp = (tmp & 0x0f);
	else
		tmp = (tmp & 0xf0) >> 4;
	return tmp;
}

#define SPLIT_PORT_NUM 40

struct ib_sw_hw_cfg_t {
	uint8_t pri_port[SPLIT_PORT_NUM / 2];
	uint8_t igr_ftb_cache;
	uint8_t igr_fctbs_mode;
	uint8_t egr_vl_map_mode;
	uint8_t link_level_retry_mode;
	uint8_t reserved[3];
	uint8_t forwarding_mode;
	__be64 guid;
	uint8_t reserved2[28];
} __packed;

static inline void ib_sw_hw_cfg_set(struct ib_sw_hw_cfg_t *data_buf, uint8_t portnum, uint8_t action)
{
	uint8_t tmp = data_buf->pri_port[portnum / 2];

	if (portnum % 2)
		tmp = (tmp & 0xf0) | action;
	else
		tmp = (tmp & 0x0f) | action << 4;
	data_buf->pri_port[portnum / 2] = tmp;
}

static inline uint8_t ib_sw_hw_cfg_get(struct ib_sw_hw_cfg_t *data_buf, uint8_t portnum)
{
	uint8_t tmp = data_buf->pri_port[portnum / 2];

	if (portnum % 2)
		tmp = (tmp & 0x0f);
	else
		tmp = (tmp & 0xf0) >> 4;
	return tmp;
}

struct ib_chip_temp_info_t {
	__be32 current_temp;
	__be32 temp_high_limit;
	__be32 temp_low_limit;
	__be32 temp_threshold_hi;
	uint8_t phy_temp[40];
	uint8_t reserved[8];
} __packed;

#define BER_CLOSE_TO_0 "15E-255"
#define FLOAT_CLOSE_TO_0    1e-38
#define DOUBLE_CLOSE_TO_0   1e-308
#define BER_MIN 15E-255
#define OUT_BUFF_SIZE  4096

#define IB_BER_MODE_PORT 0
#define IB_BER_MODE_LANE 1
#define IB_BER_MODE_LANE_EXT 2

struct ib_port_ber_t {
	__be64 eff_phy_err;
	__be64 eff_phy_count;
	__be64 raw_phy_err_lane;
	__be64 raw_phy_count_lane;
	__be64 time_since_last_clear;
	__be32 lane_symbol_ce_max;
} __packed;

struct ib_port_ber_tol_t {
	U64 raw_phy_ber;
	U32 eff_phy_ber;
	__be64 since_time;
	__be64 eff_phy_err;
	__be64 raw_phy_err;
	__be32 major_err;
} __packed;

struct ib_port_ber_lane_t {
	U32 symbol_ber_lane[8];
	__be32 symbol_ce_max[8];
} __packed;

struct ib_port_ber_raw_lane_t {
	__be32 raw_phy_count_lane[8];
} __packed;

struct ib_pcie_info_t {
	__be16 domain;
	__be16 bdf;
} __packed;

#define IB_PHY_INFO_VENDOE_LEN 16

struct ib_phy_info_t {
	char vendor[IB_PHY_INFO_VENDOE_LEN];
} __packed;

struct ib_sw_time_t {
	__be32 year;
	__be32 month;
	__be32 day;
	__be32 hour;
	__be32 minute;
	__be32 second;
	__be32 timeZone;
	uint8_t reserved[36];
} __packed;

struct ib_port_vendor_dfx_t {
	uint8_t resv;
	uint8_t port_select;
	__be16 counter_select;

	__be16 ingress_vl0_fccl;
	__be16 ingress_vl1_fccl;
	__be16 ingress_vl2_fccl;
	__be16 ingress_vl3_fccl;

	__be16 ingress_vl0_fctbs;
	__be16 ingress_vl1_fctbs;
	__be16 ingress_vl2_fctbs;
	__be16 ingress_vl3_fctbs;

	__be16 ingress_vl0_abr;
	__be16 ingress_vl1_abr;
	__be16 ingress_vl2_abr;
	__be16 ingress_vl3_abr;

	__be16 ingress_vl0_free_space;
	__be16 ingress_vl1_free_space;
	__be16 ingress_vl2_free_space;
	__be16 ingress_vl3_free_space;

	uint8_t ingress_reserved[8];

	__be16 egress_vl0_credit;
	__be16 egress_vl1_credit;
	__be16 egress_vl2_credit;
	__be16 egress_vl3_credit;

	__be64 xmit_ecn_pkt_cnt;
	__be64 xmit_retry_pkt_cnt;
	__be64 xmit_no_retry_pkt_cnt;

	__be16 egress_ack_total_cnt;
	__be16 egress_nak_total_cnt;
	uint8_t egress_ack_valid_cnt;
	uint8_t egress_nak_valid_cnt;
	__be16 egress_reserved_1;

	uint8_t egress_reserved_2[8];

	__be32 rcv_retry_pkt_cnt_vl0;
	__be32 rcv_retry_pkt_cnt_vl1;
	__be32 rcv_retry_pkt_cnt_vl2;
	__be32 rcv_retry_pkt_cnt_vl3;

	__be32 rcv_no_retry_pkt_cnt_vl0;
	__be32 rcv_no_retry_pkt_cnt_vl1;
	__be32 rcv_no_retry_pkt_cnt_vl2;
	__be32 rcv_no_retry_pkt_cnt_vl3;

	__be16 next_trans_seq;
	__be16 next_recv_seq;
	__be16 retry_pkt_seq_num;
	__be16 replay_pkt_seq_num;

	__be16 acked_pkt_seq_num;
	__be16 link_rsv6;

	__be32 psn_err_pkt_cnt;
	__be32 vcrc_err_pkt_cnt;
	__be32 ebp_err_pkt_cnt;
	__be32 ack_nak_cnt;

	__be64 nak_cnt;

	__be16 pkt_retry_count;
	__be16 err_ack_nak_pkt_cnt;

	uint8_t resv2[28];
} __packed;

struct ib_port_vhca_t {
	uint8_t resv;
	uint8_t port_select;
	__be16 counter_select;

	__be32 vhca_tx_pkt_cnt;
	__be32 vhca_rx_pkt_cnt;
	__be32 vhca_rx_vc0_pkt_cnt;
	__be32 vhca_rx_vc1_pkt_cnt;
	__be32 vhca_rx_vc2_pkt_cnt;
	__be32 vhca_rx_vc3_pkt_cnt;
	__be32 vhca_rx_vc4_pkt_cnt;

	uint8_t resv2[160];
} __packed;

#define IB_DP_STREAM_OPT_EN 0
#define IB_DP_STREAM_OPT_DS 1
#define IB_DP_STREAM_OPT_QU 2

struct ib_dp_stream_t {
	U8 opt;
	__be32 dlid;
	__be64 since_time;
	__be64 count;
} __packed;

#define IB_PRBS_LANE_NUM 8

struct ib_prbs_t {
	__be16 opt;
	__be16 lane;
	U8 rate;
	U8 mode;
	U8 loopback;
	U8 polarity;
	__be64 since_time;
	__be64 error_count;
	__be64 total_count;
} __packed;

struct ib_prbs_detail_t {
	__be64 lane_error[IB_PRBS_LANE_NUM];
} __packed;

#define IB_EYE_INFO_SW_LANE_NUM 8
#define IB_EYE_INFO_HCA_LANE_NUM 4
struct lane_eye_info_t {
	__be32 nrz_form;
	__be32 pam_lower;
	__be32 pam_mid;
	__be32 pam_upper;
} __packed;

struct ib_eye_info_t {
	struct lane_eye_info_t lane_info[4];
} __packed;

struct ib_frn_record {
	uint8_t index;
	uint8_t type;
	uint8_t old_port;
	uint8_t new_port;
	__be32 slid;
	__be32 dlid;
} __packed;

struct vendorShcaPerfDumpData_s {
	U8 mod;
	U8 tag;
	U8 time;
	U8 status;
	U8 data[12];
	__be16 spt_cache_miss_last_rd_out;
	__be16 spt_cache_miss_last_rd_total;
	__be16 spt_cache_miss_cur_rd_out;
	__be16 spt_cache_miss_cur_rd_total;
	__be16 mpt_cache_miss_last_rd_out;
	__be16 mpt_cache_miss_last_rd_total;
	__be16 mpt_cache_miss_cur_rd_out;
	__be16 mpt_cache_miss_cur_rd_total;

	__be64 line_transmitted_port_1;
	__be64 line_transmitted_loop_back;
	U8 pcie_internal_back_pressure;
	U8 pcie_read_stalled_due_to_no_read_engines;
	U8 rx_packet_buffer_full_port_1;
	U8 resv1;
	__be32 outbound_stalled_reads;
	__be32 outbound_stalled_writes;
	__be32 pcie_inbound_bw_utilization;
	__be32 pcie_inbound_used_bw;
	__be32 pcie_outbound_bw_utilization;
	__be32 pcie_outbound_used_bw;
	__be16 receive_wqe_cache_hit;
	__be16 receive_wqe_cache_total;

	__be32 cqc_cep_load_done_dfx;
	__be32 cqc_cep_load_only_done_dfx;

	__be32 cqc_cep_load_miss_dfx;
	__be32 cqc_cep_load_only_miss_dfx;

	__be32 srqc_rx_load_done_cnt;
	__be32 srqc_rx_load_miss_dfx;

	__be32 qpc_tx_load_done_dfx;
	__be32 qpc_rx_load_done_dfx;

	__be32 qpc_tx_load_miss_dfx;
	__be32 qpc_rx_load_miss_dfx;

	__be16 irbk_cache_miss_last_rd_out_cnt;
	__be16 irbk_cache_miss_last_rd_total_cnt;
	__be16 irbk_cache_miss_cur_rd_out_cnt;
	__be16 irbk_cache_miss_cur_rd_total_cnt;
	__be32 ssnt_cache_hit_stats_rd_in_cnt;
	__be32 ssnt_cache_hit_stats_rd_total_cnt;
	__be32 resp_cache_hit_stats_rd_in_cnt;
	__be32 resp_cache_hit_stats_rd_total_cnt;

	__be32 rd_crl_halt_time;
	__be32 rd_data_halt_time;
	__be32 wr_ctl_halt_time;
	__be32 wr_data_halt_time;
	__be32 rd_crl_max_halt_dur_time;
	__be32 rd_data_max_halt_dur_time;
	__be32 wr_ctl_max_halt_dur_time;
	__be32 wr_data_max_halt_dur_time;
	__be32 pcie_avg_latency_mngr;
	__be32 pcie_avg_latency_data;
	__be32 pcie_max_latency_mngr;
	__be32 pcie_max_latency_data;
	__be32 pcie_min_latency_mngr;
	__be32 pcie_min_latency_data;

	__be64 txBandwidth;
	__be64 rxBandwidth;
	__be64 txPacketRate;
	__be64 rxPacketRate;

} __packed;

CHECK_SIZE_OF_STRUCT(vendorShcaPerfDumpData_s, 232);

#define DFXDUMPMOD_START        0x01
#define DFXDUMPMOD_GET_RESULT   0x02
#define DFXDUMPMOD_OP_MASK      0x0F
#define DFXDUMPMOD_CLEAN        0x10

#define DFXDUMPSTATUS_OK        0x01
#define DFXDUMPSTATUS_RUNNING   0x02
#define DFXDUMPSTATUS_BUSY      0x03
#define DFXDUMPSTATUS_ERR       0x04

#define HISTOGRAM_OK            0x01
#define HISTOGRAM_BUSY          0x02

#define HISTOFRAM_LANE_VAL_SIZE 16

struct ib_histogram_t {
	uint8_t tag;
	uint8_t lane_num;
	uint8_t clear;
	uint8_t recved;
	__be32 ce_max;
	__be64 lane_value[HISTOFRAM_LANE_VAL_SIZE];
} __packed;

struct ib_cable_base_info_t {
	uint8_t temp[40];
} __packed;

#define PORT_RESET_ACTION            1
#define PHY_RESET_PORT_MAX_SIZE      80

struct serdes_eyefom_pam4_t {
	__be32 pam4_lower;
	__be32 pam4_mid;
	__be32 pam4_upper;
} __packed;

struct ib_serdes_monitor_info {
	union {
		uint8_t mem[8];
		double ber;
	} pcs_ber;
	struct serdes_eyefom_pam4_t eyefom;
	__be32 vga_gain_i;
	__be16 dig_level_target_adpt_0;
	__be16 dig_level_target_adpt_1;
	__be16 dig_level_target_adpt_2;
	__be16 dig_level_target_adpt_3;
	__be16 dig_ffe_fixed_coeff_c11;
	__be16 rx_ctle_cz_therm;
	uint8_t att_gain_ctrl_i;
	uint8_t rx_ctle_rz_therm;
	uint8_t rx_ana_ctle_rz_o;
	uint8_t adc_peak;
	uint8_t tx_clkgen_dcc0;
	uint8_t tx_clkgen_dcc90;
	uint8_t tx_clkgen_dcc180;
	uint8_t tx_clkgen_dcc270;
	uint8_t tx_clkgen_phc_i;
	uint8_t tx_clkgen_phc_q;
	uint8_t reserved[18];
} __packed;

#define PHY_REG_SIZE 16

struct ib_phy_reg_info_t {
	__be32 phy_reg_value[PHY_REG_SIZE];
} __packed;

#define PHY_STATE_ATB_COMMON 0
#define PHY_STATE_ATB_LANE   1

union phy_state_atb_u {
	uint8_t mem[4];
	float value;
};
struct ib_phy_state_atb_info_common {
	union phy_state_atb_u vp;
	union phy_state_atb_u vph_3;
	union phy_state_atb_u vpdig;
	union phy_state_atb_u bg_out;
	union phy_state_atb_u pll_cp_vreg;
	union phy_state_atb_u pll_pmix_vreg;
	union phy_state_atb_u pll_div_vreg;
	union phy_state_atb_u pll_vddh;
	union phy_state_atb_u lane_vddh;
	union phy_state_atb_u lane_cp_bgref;
	uint8_t reserved[24];
} __packed;

struct ib_phy_state_atb_info_lane {
	union phy_state_atb_u rx_vddldo;
	union phy_state_atb_u rx_vreg_clk_sense;
	union phy_state_atb_u rx_bgref;
	union phy_state_atb_u rx_vpref;
	union phy_state_atb_u tx_vreg;
	union phy_state_atb_u tx_vreg_clk_sense;
	uint8_t reserved[40];
} __packed;

struct ib_link_state_count {
	__be32 down_cnt;
	__be32 init_cnt;
	__be32 arm_cnt;
	__be32 active_cnt;
	__be32 actdefer_cnt;
	__be64 link_err_recover;
	__be64 link_downed;
} __packed;

struct ib_chip_info {
	uint8_t mark_id[16];
} __packed;

#define IB_VL_WRR_PART_NUM 15
struct ib_vl_wrr_table_t {
	uint8_t vl_weight[IB_VL_WRR_PART_NUM];
} __packed;

struct ib_shell_data {
	uint32_t session_id;
	uint32_t total_size;
	uint16_t psn;
	uint8_t frag_size;
	uint8_t reserve;
	uint8_t data[52];
} __packed;

struct ib_sw_hw_cfg_base {
	uint8_t data[64];
} __packed;
#endif
