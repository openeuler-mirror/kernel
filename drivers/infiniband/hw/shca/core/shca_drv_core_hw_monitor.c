// SPDX-License-Identifier: GPL-2.0-only

#include <linux/jiffies.h>
#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/timer.h>
#include <linux/random.h>
#include <linux/delay.h>
#include <linux/debugfs.h>
#include <linux/vmalloc.h>
#include <linux/uaccess.h>

#include "shca_driver.h"
#include "shca_types.h"
#include "shca_drv_log.h"
#include "shca_drv_core_tout.h"
#include "shca_drv_core_common.h"
#include "shca_drv_core_eq.h"
#include "shca_drv_core_hw_monitor.h"

#define MODULE_NUM 7
char *module_name_list[MODULE_NUM] = {"pcs", "dp", "rdma_sch", "rdma_cache", "rdma_txrx", "pcie_sys", "pcie_proc"};

struct err_bit_desc_s pcs_err_desc[] = {
	{0, " "},
	{1, "pcs hrbt err"},
	{2, "pcs major errs"},
	{3, "pcs pre config timeout"},
	{4, "pcs cfg_debounce width 0"},
	{5, "pcs cfg rcvr timeout"},
	{6, "pcs cfg wait rmt timeout"},
	{7, "pcs cfg tx rev timeout"},
	{8, "pcs cfg enbanced timeout"},
	{9, "pcs cfg idle fail"},
	{10, "pcs recover retrain timeout"},
	{11, "pcs recover wait rmt timeout"},
	{12, "pcs recover idle timeout"},
	{13, "pcs pma speed chg timeout"},
	{14, "pcs ltms enter sleeping"},
	{15, "pcs multi recover reach"},
	{16, "pcs wrt rxeq timeout"},
	{17, "pcs wce rxeq timeout sdr"},
	{18, "pcs wce rxeq timeout hdr"},
	{19, "pcs wce rxeq timeout ndr"},
	{20, "pcs wce rxload timeout sdr"},
	{21, "pcs wce rxload timeout hdr"},
	{22, "pcs wce rxload timeout ndr"},
	{23, "pcs rxeq req timeout"},
	{24, "pcs eq fom fail"},
	{25, "pcs eq fom good"},
};

struct err_bit_desc_s dp_err_desc[] = {
	{0, " "},
	{1, "tx_ecc_err"},
	{2, "rx_ecc_error"},
	{3, "pp_err"},
	{4, "rx_vl_overlow"},
	{5, "rx_lb_vl_overflow"},
	{6, "vl15_overflow"},
	{7, "lb_vl15_overflow"},
	{8, "out_not_match"},
	{9, "pkt_not_sch"},
	{10, " "},
	{11, "tx_vl_overflow"},
	{12, "tx_vl15_overflow"},
	{13, "tx_pkt_not_sch"},
	{14, "tx_dmatx_err"},
};

struct err_bit_desc_s rdma_sch_load_qpc_err_dec[] = {
	{0, "dci_ram_1bit_ecc err"},
	{1, "ctrl_buf_1bit_ecc err"},
	{2, "pa_buf_1bit_ecc err"},
	{3, "send_wqe_buf_1bit_ecc err"},
	{4, "ud_wqe_buf_1bit_ecc err"},
	{5, "dma_buf_1bit_ecc err"},
	{6, "wqe_buf_1bit_ecc err"},
	{7, "dci_ram_2bit_ecc err"},
	{8, "ctrl_buf_2bit_ecc err"},
	{9, "pa_buf_2bit_ecc err"},
	{10, "send_wqe_buf_2bit_ecc err"},
	{11, "ud_wqe_buf_2bit_ecc err"},
	{12, "dma_buf_2bit_ecc err"},
	{13, "wqe_buf_2bit_ecc err"},
	{14, "log_page_size_err"},
	{15, "log_rqe_size_err"},
	{16, "ost_buf_2bit_ecc err"},
	{17, "ost_buf_1bit_ecc err"},
	{18, "qpn_err"},
	{19, "wqe_info_check_err"},
	{20, "load_qpc_err_irq"},
	{21, "dma_err_irq"},
	{22, "cfg_wqe_size_err"},
	{23, "qpc_get_fsm_timeout_irq"},
	{24, "wqe_get_fsm_timeout_irq"},
	{25, "ost_fifo_ctrl_fsm_timeout_irq"},
	{26, "wqe_sch_fsm_timeout_irq"},
	{27, "wqe_check_fsm_tmo"},
	{28, "dci_wqe_proc_fsm_tmo"},
	{29, "sq_wqe_proc_fsm_tmo"},
	{30, "resp_wqe_proc_fsm_tmo"},
	{31, "wqe_indx_err"},
};

struct err_bit_desc_s rdma_sch_tx_db_err_desc[] = {
	{0, "wqe_idx_ram 1bit ecc err out of threshold"},
	{1, "dbbf ram 1bit ecc err out of threshold"},
	{2, "vl2qp ram 1bit ecc err out of threshold"},
	{3, "cbs ram 1bit ecc err out of threshold"},
	{4, "wqe_idx_ram checked 2bit ecc err"},
	{5, "dbbf ram checked 2bit ecc err"},
	{6, "vl2qp ram checked 2bit ecc err"},
	{7, "cbs ram checked 2bit ecc err"},
	{8, "schdule invalid qp"},
	{9, "wqe_size error"},
};

struct err_bit_desc_s rdma_cache_debug_err_desc[] = {
	{0, "qpc_cache_load_full"},
	{1, "cqc_cache_load_full"},
	{2, "srqc_cache_load_full"},
	{3, "qpc_cache_cnt_overflow"},
	{4, "qpc_cache_cnt_underflow"},
	{5, "qpc_cache_illegal_index"},
	{6, "cqc_cache_illegal_index"},
	{7, "srqc_cache_illegal_index"},
	{8, "invalid_pfpt"},
	{9, "invalid_cfpt"},
	{10, "srqc_cache_cnt_overflow"},
	{11, "srqc_cache_cnt_underflow"},
	{12, "qpc_load_va2pa_err"},
	{13, "cqc_load_va2pa_err"},
	{14, "srqc_load_va2pa_err"},
};

struct err_bit_desc_s rdma_cache_sram_mb_ecc_err_desc[] = {
	{0, " "},
	{1, " "},
	{2, " "},
	{3, " "},
	{4, " "},
	{5, " "},
	{6, " "},
	{7, " "},
	{8, "qpc_cache_seg0~8 sram_mb_ecc_err"},
	{9, " "},
	{10, " "},
	{11, " "},
	{12, "cqc_cache_seg0~3 sram_mb_ecc_err"},
	{13, " "},
	{14, " "},
	{15, "srqc_cache_seg0~2 sram_mb_ecc_err"},
	{16, "spt_sram_mb_ecc_err"},
	{17, "mpt_sram_mb_ecc_err"},
	{18, " "},
	{19, "pbl_sram_mb_ecc_err"},
	{20, "cfpt_sram_mb_ecc_err"},
	{21, "pfpt_sram_mb_ecc_err"},
	{22, "ctx_pa_sram_mb_ecc_err"},
	{23, "va_info_sram_mb_ecc_err"},
	{24, " "},
	{25, "req_info_sram_mb_ecc_err"},
	{26, "va2pa_req_sram_mb_ecc_err"},
	{27, "resp_cache_sram_mb_ecc_err"},
	{28, " "},
	{29, " "},
	{30, "darb_sram_mb_ecc_err"},
};

struct err_bit_desc_s rdma_cache_sram_sb_ecc_err_desc[] = {
	{0, " "},
	{1, " "},
	{2, " "},
	{3, " "},
	{4, " "},
	{5, " "},
	{6, " "},
	{7, " "},
	{8, "qpc_cache_seg0~8 sram_sb_ecc_err"},
	{9, " "},
	{10, " "},
	{11, " "},
	{12, "cqc_cache_seg0~3 sram_sb_ecc_err"},
	{13, " "},
	{14, " "},
	{15, "srqc_cache_seg0~2 sram_sb_ecc_err"},
	{16, "spt_sram_sb_ecc_err"},
	{17, "mpt_sram_sb_ecc_err"},
	{18, " "},
	{19, "pbl_sram_sb_ecc_err"},
	{20, "cfpt_sram_sb_ecc_err"},
	{21, "pfpt_sram_sb_ecc_err"},
	{22, "ctx_pa_sram_sb_ecc_err"},
	{23, "va_info_sram_sb_ecc_err"},
	{24, " "},
	{25, "req_info_sram_sb_ecc_err"},
	{26, "va2pa_req_sram_sb_ecc_err"},
	{27, "resp_cache_sram_sb_ecc_err"},
	{28, " "},
	{29, " "},
	{30, "darb_sram_sb_ecc_err"},
};

struct err_bit_desc_s rdma_cache_cam_err_desc[] = {
	{0, "qpc_cache cam muti-hit"},
	{1, "cqc_cache cam muti-hit"},
	{2, "srqc_cache cam muti-hit"},
	{3, "mpf_cache cam muti-hit"},
};

struct err_bit_desc_s rdma_cache_timeout_err_desc[] = {
	{0, "qpc_cache_fsm_timeout"},
	{1, "cqc_cache_fsm_timeout"},
	{2, "srqc_cache_fsm_timeout"},
	{3, "resp_cache_fsm_timeout"},
	{4, "mpt_cache_fsm_timeout"},
	{5, "va2pa_fsm_timeout"},
	{6, "pbl_dma_ctrl_fsm_timeout"},
	{7, "icm_ctrl_fsm_timeout"},
	{8, "dma_arb_fsm_timeout"},
	{9, "icm_arb_fsm_timeout"},
};

struct err_bit_desc_s rdma_cache_darb_err_desc[] = {
	{0, "dma_ctrl_rd_err"},
	{1, "retry failed"},

};

struct err_bit_desc_s rdma_cache_ctx_ctl_err_desc[] = {
	{0, "FW operation cache context interrupt"},
	{1, "cache debug interrupt"},
	{2, "sram muti-bit ecc error interrupt"},
	{3, "sram single-bit ecc error interrupt"},
	{4, "cam muti-hit error interrupt"},
	{5, "timeout error interrupt(eg.fsm timeout)"},
	{6, "darb reread exceed limit error interrupts"},
};

struct err_bit_desc_s rdma_txrx_cep_err_desc[] = {
	{0, "cqe_cnt_ram_max_sb_ecc_err"},
	{1, "eqc_ram_max_sb_ecc_err"},
	{2, "cq_db_ram_max_sb_ecc_err"},
	{3, "eq_db_ram_max_sb_ecc_err"},
	{4, "cqe_head_ram_max_sb_ecc_err"},
	{5, "aqe_head_ram_max_sb_ecc_err"},
	{6, " "},
	{7, " "},
	{8, " "},
	{9, " "},
	{10, " "},
	{11, " "},
	{12, " "},
	{13, " "},
	{14, " "},
	{15, " "},
	{16, "cqe_cnt_ram_mb_ecc_err"},
	{17, "eqc_ram_mb_ecc_err"},
	{18, "cq_db_ram_mb_ecc_err"},
	{19, "eq_db_ram_mb_ecc_err"},
	{20, "cqe_head_ram_mb_ecc_err"},
	{21, "aqe_head_ram_mb_ecc_err"},
	{22, "fsm_rf_timeout"},
	{23, "sch_tcam_err"},
	{24, "rd_cqc_err"},
	{25, "cq_pbl_err"},
	{26, "eq_pbl_err"},
	{27, "eq_overflow_err"},
	{28, "eq_destoried_err"},
	{29, "eq2int_pf_err"},
	{30, "cq2eq_pf_err"},
	{31, "qp2cq_pf_err"},
};

struct err_bit_desc_s rdma_txrx_sgid_err_desc[] = {
	{0, "sgid_ram_ecc_1bit"},
	{1, "sgid_ram_ecc_multi"},
	{2, "sgid_mismatch"},
};

struct err_bit_desc_s rdma_txrx_dct_err_desc[] = {
	{0, "dctc_ram_ecc_1bit"},
	{1, "dctc_ram_ecc_multi"},
	{2, "hasht_ram_ecc_1bit"},
	{3, "hasht_ram_ecc_multi"},
};

struct err_bit_desc_s rdma_txrx_txeng_err_desc[] = {
	{0, "pdf_ecc_multi"},
	{1, "pdf_ecc_1bit"},
	{2, "wpb_ecc_multi"},
	{3, "wpb_ecc_1bit"},
	{4, "wp_fsm_tmo"},
	{5, "tx_sub_qpc_ecc_multi"},
	{6, "tx_sub_qpc_ecc_1bit"},
	{7, "pgh_header_ecc_multi"},
	{8, "pgh_header_ecc_1bit"},
	{9, "pgh_msg_ecc_multi"},
	{10, "pgh_msg_ecc_1bit"},
	{11, "pgh_fsm_timeout"},
	{12, "pgh_fsm1_timeout"},
	{13, "pgh_fsm2_timeout"},
};

struct err_bit_desc_s rdma_txrx_timeout_err_desc[] = {
	{0, "acktp_timeout_fifo_ecc_1bit"},
	{1, "acktp_timeout_fifo_ecc_multi"},
	{2, "acktp_bitmap_ecc_1bit"},
	{3, "acktp_bitmap_ecc_multi"},
	{4, "int_acktp_rd_pbl0_err"},
	{5, "int_acktp_rd_pbl1_err"},
	{6, "int_acktp_wr_pbl0_err"},
	{7, "int_acktp_wr_pbl1_err"},
	{8, "int_darb2acktp_rdrsp_err"},
	{9, "int_qpc2acktp_rd_err"},
	{10, "int_qpc2acktp_wr_err"},
	{11, "int_acktp_rf_timeout"},
	{12, "int_acktp_mf_timeout"},
	{13, " "},
	{14, " "},
	{15, " "},
	{16, "dcttp_timeout_fifo_ecc_1bit"},
	{17, "dcttp_timeout_fifo_ecc_multi"},
	{18, "dcttp_bitmap_ecc_1bit"},
	{19, "dcttp_bitmap_ecc_multi"},
	{20, "int_dcttp_rd_pbl0_err"},
	{21, "int_dcttp_rd_pbl1_err"},
	{22, "int_dcttp_rw_pbl0_err"},
	{23, "int_dcttp_rw_pbl1_err"},
	{24, "int_darb2dcttp_rdrsp_err"},
	{25, "int_qpc2dcttp_rd_err"},
	{26, "int_dcttp_rf_timeout"},
	{27, "int_dcttp_mf_timeout"},
};

struct err_bit_desc_s rdma_txrx_ssnt_irbk_err_desc[] = {
	{0, "ssnt_ram_ecc_1bit"},
	{1, "ssnt_ram_ecc_multi"},
	{2, "irbk_ram_ecc_1bit"},
	{3, "irbk_ram_ecc_multi"},

};

struct err_bit_desc_s rdma_txrx_wrcmd_err_desc[] = {
	{0, "ram_ecc_1bit"},
	{1, "ram_ecc_multi"},
	{2, "fsm_timeout"},
	{3, "data_noenough"},
};

struct err_bit_desc_s rdma_txrx_ecc_err_desc[] = {
	{0, "qpc_com_ecc_1bit"},
	{1, "qpc_com_ecc_multi"},
	{2, "qpc_tgt_page_ecc_1bit"},
	{3, "qpc_tgt_page_ecc_multi"},
	{4, "qpc_tgt_bp_ecc_1bit"},
	{5, "qpc_tgt_bp_ecc_multi"},
	{6, "qpc_ini_ecc_1bit"},
	{7, "qpc_ini_ecc_multi"},
	{8, "qpc_tx_ecc_1bit"},
	{9, "qpc_tx_ecc_multi"},
	{10, "qpc_data_ecc_1bit"},
	{11, "qpc_data_ecc_multi"},
	{12, "rqedma_ecc_1bit"},
	{13, "rqedma_ecc_multi"},
	{14, "sgereq_ecc_1bit"},
	{15, "sgereq_ecc_multi"},
	{16, "rqe_ecc_1bit"},
	{17, "rqe_ecc_multi"},
	{18, "vapa_data_ecc_1bit"},
	{19, "vapa_data_ecc_multi"},
	{20, "vapa_sge_ecc_1bit"},
	{21, "vapa_sge_ecc_multi"},
	{22, "preqpc_ecc_1bit"},
	{23, "preqpc_ecc_multi"},
	{24, "hdr_ecc_1bit"},
	{25, "hdr_ecc_multi"},
};

struct err_bit_desc_s rdma_txrx_fsm_err_desc[] = {
	{0, "subman_fsm_tmo"},
	{1, "context_1st_fsm_tmo"},
	{2, "context_2nd_fsm_tmo"},
	{3, "sge_1st_fsm_tmp"},
	{4, "sge_2nd_fsm_tmp"},
	{5, "sge_3rd_fsm_tmp"},
	{6, "va2pa_fsm_tmo"},
	{7, "hdr_fsm_tmo"},
	{8, "dbr_err"},
	{9, "rq_page_size_err"},
	{10, "srq_page_size_err"},
};

struct err_bit_desc_s rdma_txrx_cc_err_desc[] = {
	{0, "ram_ecc_1bit"},
	{1, "ram_ecc_multi"},
	{2, "cam_multi_hit"},
	{3, "rc_ram_ecc_1bit"},
	{4, "rc_ram_ecc_multi"},
	{5, "timer_ram0_ecc_1bit"},
	{6, "timer_ram0_ecc_multi"},
	{7, "timer_ram1_ecc_1bit"},
	{8, "timer_ram1_ecc_multi"},
	{9, "fsm_timeout"},
};

struct err_bit_desc_s rdma_txrx_darb_err_desc[] = {
	{0, "rdrsp+ram_ecc_1bit"},
	{1, "rdrsp_ram_ecc_multi"},
	{2, "wrreq_ram_ecc_1bit"},
	{3, "wrreq_ram_ecc_multi"},
	{4, "darb_fsm_tmo_timer"},
	{5, "iarb_fsm_tmo_timer"},
};

struct err_bit_desc_s rdma_txrx_pkey_err_desc[] = {
	{0, "cep"},
	{1, "sgid_intr"},
	{2, "pkey_interrupt"},
	{3, "dct"},
	{4, "tx_ent_int"},
	{5, "timeout_int"},
	{6, "ssnt_irbk_ram"},
	{7, "wrcmd_int"},
	{8, "rxt_ecc_int"},
	{9, "rxt_fsm_int"},
	{10, "cc_intr"},
	{11, "darb_int"},
	{12, "resp_pa_err"},
};

struct err_bit_desc_s pcie_sys_err_desc[] = {
	{0, "pcie_ctrl_ram0_1bit_ecc_int_src"},
	{1, "pcie_ctrl_ram1_1bit_ecc_int_src"},
	{2, "pcie_ctrl_ram2_1bit_ecc_int_src"},
	{3, "pcie_ctrl_ram3_1bit_ecc_int_src"},
	{4, "pcie_ctrl_ram4_1bit_ecc_int_src"},
	{5, "pcie_ctrl_ram5_1bit_ecc_int_src"},
	{6, "pcie_ctrl_ram6_1bit_ecc_int_src"},
	{7, "pcie_ctrl_ram7_1bit_ecc_int_src"},
	{8, "pcie_ctrl_ram8_1bit_ecc_int_src"},
	{9, "pcie_ctrl_ram9_1bit_ecc_int_src"},
	{10, "pcie_ctrl_ram10_1bit_ecc_int_src"},
	{11, "pcie_ctrl_ram11_1bit_ecc_int_src"},
	{12, "pcie_ctrl_ram12_1bit_ecc_int_src"},
	{13, "pcie_ctrl_ram13_1bit_ecc_int_src"},
	{14, "pcie_ctrl_ram14_1bit_ecc_int_src"},
	{15, "pcie_ctrl_ram15_1bit_ecc_int_src"},
	{16, "pcie_ctrl_ram16_1bit_ecc_int_src"},
	{17, "pcie_ctrl_aer_int_src"},
	{18, "pcie_phy_ext_sram0_1bit_ecc"},
	{19, "pcie_phy_ext_sram1_1bit_ecc"},
	{20, "pcie_phy_ext_sram2_1bit_ecc"},
	{21, "pcie_phy_ext_sram3_1bit_ecc"},
	{22, " "},
	{23, " "},
	{24, " "},
	{25, "reg_err_ltssmchange_int_src"},
	{26, "reg_err_witdh_degrade_int_src"},
	{27, "reg_err_speed_degrade_int_src"},
};

struct err_bit_desc_s pcie_proc_err_desc[] = {
	{0, "mctp_rx_intr_err"},
	{1, "mctp_tx_intr_err"},
	{2, "tx_mctp_exception"},
	{3, "rx_mctp_exception"},
	{4, "rx_proc_exception"},
};

STATIC struct err_desc_p desc_p_array[] = {
	{0xA6, 1, "pcs_reg_1", 26, pcs_err_desc},
	{0xA7, 1, "pcs_reg_2", 26, pcs_err_desc},
	{0xA8, 1, "pcs_reg_3", 26, pcs_err_desc},
	{0xA9, 1, "pcs_reg_4", 26, pcs_err_desc},

	{0x7E, 1, "dp_reg", 15, dp_err_desc},

	{0x93, 1, "rdma_sch_load_qpc", 32,  rdma_sch_load_qpc_err_dec},
	{0x93, 2, "rdma_sch_tx_db", 10,  rdma_sch_tx_db_err_desc},

	{0x94, 1, "rdma_cache_debug", 15,  rdma_cache_debug_err_desc},
	{0x94, 2, "rdma_cache_sram_mb_ecc", 31,  rdma_cache_sram_mb_ecc_err_desc},
	{0x94, 3, "rdma_cache_sram_sb_ecc_err", 31,  rdma_cache_sram_sb_ecc_err_desc},
	{0x94, 4, "rdma_cache_cam_err", 4,  rdma_cache_cam_err_desc},
	{0x94, 5, "rdma_cache_timeout", 10,  rdma_cache_timeout_err_desc},
	{0x94, 6, "rdma_cache_darb", 2,  rdma_cache_darb_err_desc},
	{0x94, 7, "rdma_cache_ctx_ctl", 7,  rdma_cache_ctx_ctl_err_desc},

	{0x95, 1, "rdma_txrx_cep", 32,  rdma_txrx_cep_err_desc},
	{0x95, 2, "rdma_txrx_sgid", 3,  rdma_txrx_sgid_err_desc},
	{0x95, 3, "rdma_txrx_dct", 4,  rdma_txrx_dct_err_desc},
	{0x95, 4, "rdma_txrx_txeng", 14,  rdma_txrx_txeng_err_desc},
	{0x95, 5, "rdma_txrx_timeout", 28,  rdma_txrx_timeout_err_desc},
	{0x95, 6, "rdma_txrx_ssnt_irbk", 4,  rdma_txrx_ssnt_irbk_err_desc},
	{0x95, 7, "rdma_txrx_wrcmd", 4,  rdma_txrx_wrcmd_err_desc},
	{0x95, 8, "rdma_txrx_ecc", 26,  rdma_txrx_ecc_err_desc},
	{0x95, 9, "rdma_txrx_fsm", 11,  rdma_txrx_fsm_err_desc},
	{0x95, 10, "rdma_txrx_cc", 10,  rdma_txrx_cc_err_desc},
	{0x95, 11, "rdma_txrx_darb", 6,  rdma_txrx_darb_err_desc},
	{0x95, 12, "rdma_txrx_pkey", 13,  rdma_txrx_pkey_err_desc},

	{0x9c, 1, "pcie_sys", 28,  pcie_sys_err_desc},
	{0x88, 2, "pcie_proc", 5,  pcie_proc_err_desc},
};

#define HW_MONITOR_BUF_LEN_1K 1024
void drv_core_clear_hw_exception(struct shca_core_dev *dev,
													enum sync_rst_func_type type)
{
	struct shca_hw_monitor *hw_monitor = &dev->priv.hw_monitor;
	S32 i = 0;

	if (type == SHCA_SYNC_RST_TYPE_SWRESET) {
		LOG_DEV_DEBUG(DEV_BDF(dev), "clear (pcs rdma dp) hw exception statistic after swreset\n");
		for (i = 0; i < HW_MONITOR_REG_NUM; i++) {
			if (strncmp(desc_p_array[i].irq_name, "pcs", 3) == 0 ||
				strncmp(desc_p_array[i].irq_name, "rdma", 4) == 0 ||
				strncmp(desc_p_array[i].irq_name, "dp", 2) == 0) {
				memset(&hw_monitor->reg[i], 0, sizeof(struct reg_s));
				break;
			}
			continue;
		}
	} else if (type == SHCA_SYNC_RST_TYPE_GLOBAL_RESET) {
		LOG_DEV_DEBUG(DEV_BDF(dev), "clear all hw exception statistic after global reset\n");
		memset(hw_monitor->reg, 0, sizeof(struct reg_s) * HW_MONITOR_REG_NUM);
	}
}

STATIC ssize_t drv_core_log_online_read(struct file *filp,
				char __user *buf, size_t count, loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	struct shca_hw_monitor *hw_monitor = &dev->priv.hw_monitor;
	char outbuf[8];
	int err;

	err = snprintf(outbuf, sizeof(outbuf), "%d\n", hw_monitor->log_online);
	if (err < 0)
		goto out;

	err = simple_read_from_buffer(buf, count, pos, outbuf, err);
out:
	return err;
}

STATIC ssize_t drv_core_log_online_write(struct file *filp,
			const S8 __user *buf, size_t count, loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	struct shca_hw_monitor *hw_monitor = &dev->priv.hw_monitor;
	char input_str[8] = {0};
	S32 log_online;
	ssize_t ret = 0;
	S32 err;

	if (*pos != 0) {
		ret = -EINVAL;
		goto out;
	}

	if (copy_from_user(input_str, buf, count)) {
		ret = -EFAULT;
		goto out;
	}
	err = sscanf(input_str, "%d", &log_online);
	if (err != 1) {
		ret = -EINVAL;
		goto out;
	}
	hw_monitor->log_online = log_online;

	ret = count;

out:
	return ret;
}

STATIC ssize_t drv_core_show_regs(struct file *filp,
				char __user *buf, size_t count, loff_t *pos)
{
	char *outbuf;
	struct shca_core_dev *dev = filp->private_data;
	S32 outlen = 0;
	S32 i = 0;
	ssize_t ret = 0;

	(void)filp;
	outbuf = kzalloc(HW_MONITOR_BUF_LEN_1K, GFP_KERNEL);
	if (unlikely(outbuf == NULL)) {
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc mem failed\n");
		goto out;
	}
	outlen += snprintf(outbuf + outlen, HW_MONITOR_BUF_LEN_1K - outlen, "%s",
										"\nInput follow regs which you want to clear\n\n");
	for (i = 0; i < HW_MONITOR_REG_NUM; i++)
		outlen += snprintf(outbuf + outlen, HW_MONITOR_BUF_LEN_1K - outlen, "%s\n", desc_p_array[i].irq_name);

	outlen += snprintf(outbuf + outlen, HW_MONITOR_BUF_LEN_1K - outlen, "%s", "all\n\n");

	ret = simple_read_from_buffer(buf, count, pos, outbuf, outlen);
	kfree(outbuf);

out:
	return ret;
}

STATIC ssize_t drv_core_clear_info_by_reg(struct file *filp,
			const S8 __user *buf, size_t count, loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	struct shca_hw_monitor *hw_monitor = &dev->priv.hw_monitor;
	char reg_name[64] = {0};
	ssize_t ret = 0;
	S32 i = 0;

	if (*pos != 0 || count >= 64) {
		ret = -EINVAL;
		goto out;
	}

	if (copy_from_user(reg_name, buf, count)) {
		ret = -EFAULT;
		goto out;
	}

	if (strncmp(reg_name, "all", 3) == 0) {
		memset(hw_monitor->reg, 0, sizeof(struct reg_s) * HW_MONITOR_REG_NUM);
		goto out;
	}

	for (i = 0; i < HW_MONITOR_REG_NUM; i++) {
		if (strcmp(desc_p_array[i].irq_name, reg_name) == 0) {
			memset(&hw_monitor->reg[i], 0, sizeof(struct reg_s));
			break;
		}
		continue;
	}
	ret = count;
out:
	return ret;
}

STATIC ssize_t drv_core_get_info_by_reg(struct file *filp,
				char __user *buf, size_t count, loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	struct shca_hw_monitor *hw_monitor = &dev->priv.hw_monitor;
	char reg_name[96] = {0};
	char *info_buf;
	S32 info_len = 0;
	ssize_t ret = 0;
	S32 i = 0;
	S32 k = 0;
	S32 found = 0;

	info_buf = kzalloc(HW_MONITOR_BUF_LEN_1K, GFP_KERNEL);
	if (unlikely(info_buf == NULL)) {
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc mem failed\n");

		return ret;
	}
	if (strlen(hw_monitor->current_reg_name_set) == 0) {
		info_len += snprintf(info_buf + info_len, HW_MONITOR_BUF_LEN_1K - info_len,
						"%s", "\nPlease input reg name, then cat it\neg:\n");
		for (i = 0; i < HW_MONITOR_REG_NUM; i++)
			info_len += snprintf(info_buf + info_len, HW_MONITOR_BUF_LEN_1K - info_len, "%s\n", desc_p_array[i].irq_name);
		info_len += snprintf(info_buf + info_len, HW_MONITOR_BUF_LEN_1K - info_len, "%s", "\n");
		goto out;
	}
	memcpy(reg_name, hw_monitor->current_reg_name_set, sizeof(hw_monitor->current_reg_name_set));

	for (i = 0; i < HW_MONITOR_REG_NUM; i++) {
		if (strcmp(desc_p_array[i].irq_name, reg_name) == 0) {
			found = 1;
			break;
		}
	}

	if (found == 0) {
		info_len += snprintf(info_buf + info_len, HW_MONITOR_BUF_LEN_1K - info_len, "reg_name(%s) error\n", reg_name);
		info_len += snprintf(info_buf + info_len, HW_MONITOR_BUF_LEN_1K - info_len, "%s", "Please input correct reg name\n");
		goto out;
	}
	info_len += snprintf(info_buf + info_len, HW_MONITOR_BUF_LEN_1K - info_len, "reg_vector:0x%02x\nreg_name:%s\n\n",
							desc_p_array[i].irq_vec, desc_p_array[i].irq_name);

	info_len += snprintf(info_buf + info_len, HW_MONITOR_BUF_LEN_1K - info_len, "%s",
							"bit_pos\t\terr_count\terr_name\n");

	for (k = 0; k < desc_p_array[i].err_count; k++) {
		if (hw_monitor->reg[i].err_bit_pos[k] != 0) {
			info_len += snprintf(info_buf + info_len, HW_MONITOR_BUF_LEN_1K - info_len,
									"%d \t\t%d\t\t%s\n", k,
									hw_monitor->reg[i].err_bit_pos[k],
									desc_p_array[i].desc[k].err_string);
		}
	}

out:
	ret = simple_read_from_buffer(buf, count, pos, info_buf, info_len);
	kfree(info_buf);

	return ret;
}

STATIC ssize_t drv_core_set_reg_name(struct file *filp,
			const S8 __user *buf, size_t count, loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	struct shca_hw_monitor *hw_monitor = &dev->priv.hw_monitor;
	char reg_name[64] = {0};
	ssize_t ret = 0;

	if (*pos != 0) {
		ret = -EINVAL;
		goto out;
	}

	if (copy_from_user(reg_name, buf, count)) {
		ret = -EFAULT;
		goto out;
	}

	memset(hw_monitor->current_reg_name_set, 0, sizeof(hw_monitor->current_reg_name_set));

	if (strlen(reg_name) != 0)
		memcpy(hw_monitor->current_reg_name_set, reg_name, count - 1);
	ret = count;

out:
	return ret;
}

STATIC ssize_t drv_core_get_total_info(struct file *filp,
				char __user *buf, size_t count, loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	struct shca_hw_monitor *hw_monitor = &dev->priv.hw_monitor;
	char *outbuf;
	int outlen = 0;
	ssize_t ret = 0;
	S32 i = 0;
	S32 k = 0;
	S32 m = 0;
	S32 err_count = 0;

	outbuf = kzalloc(HW_MONITOR_BUF_LEN_1K, GFP_KERNEL);
	if (unlikely(outbuf == NULL)) {
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc mem failed\n");
		goto out;
	}

	outlen += snprintf(outbuf + outlen, HW_MONITOR_BUF_LEN_1K - outlen, "%s", "\nmodule_item\t\ttotal_num\n");

	for (i = 0; i < MODULE_NUM; i++) {
		for (k = 0; k < HW_MONITOR_REG_NUM; k++) {
			if (strncmp(desc_p_array[k].irq_name, module_name_list[i], strlen(module_name_list[i])) == 0) {
				for (m = 0; m < desc_p_array[k].err_count; m++) {
					err_count += hw_monitor->reg[k].err_bit_pos[m];
				}

			} else
				break;
		}
		outlen += snprintf(outbuf + outlen, HW_MONITOR_BUF_LEN_1K - outlen, "%s    \t\t%d\n",
					module_name_list[i], err_count);
		err_count = 0;
	}

	outlen += snprintf(outbuf + outlen, HW_MONITOR_BUF_LEN_1K - outlen, "%s", "\n");
	ret = simple_read_from_buffer(buf, count, pos, outbuf, outlen);
	kfree(outbuf);
out:
	return ret;
}

STATIC const struct file_operations clear_by_reg_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.read	= drv_core_show_regs,
	.write	= drv_core_clear_info_by_reg,
};

STATIC const struct file_operations get_by_reg_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.read	= drv_core_get_info_by_reg,
	.write	= drv_core_set_reg_name,
};

STATIC const struct file_operations get_total_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.read	= drv_core_get_total_info,
};

STATIC const struct file_operations log_online = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.read	= drv_core_log_online_read,
	.write	= drv_core_log_online_write,
};

void drv_core_hw_monitor_debugfs_init(struct shca_core_dev *dev)
{
	struct shca_hw_monitor *hw_monitor = &dev->priv.hw_monitor;

	hw_monitor->hw_monitor_debugfs = debugfs_create_dir("hw_monitor", dev->priv.dbg_root);

	if (!hw_monitor->hw_monitor_debugfs) {
		LOG_DEV_ERROR(DEV_BDF(dev), "create hw monitor debugfs dir failed\n");
		goto end;
	}

	debugfs_create_file("clear_by_reg", 0600, hw_monitor->hw_monitor_debugfs,
							dev, &clear_by_reg_fops);
	debugfs_create_file("get_by_reg", 0600, hw_monitor->hw_monitor_debugfs,
							dev, &get_by_reg_fops);
	debugfs_create_file("total_info", 0600, hw_monitor->hw_monitor_debugfs,
							dev, &get_total_fops);
	debugfs_create_file("log_online", 0600, hw_monitor->hw_monitor_debugfs,
							dev, &log_online);

end:
	return;
}

void drv_core_hw_monitor_debugfs_cleanup(struct shca_core_dev *dev)
{
	struct shca_hw_monitor *hw_monitor = &dev->priv.hw_monitor;

	debugfs_remove_recursive(hw_monitor->hw_monitor_debugfs);
	hw_monitor->hw_monitor_debugfs = NULL;
}

STATIC void drv_core_log_hw_monitor_info(struct shca_core_dev *dev)
{
	struct shca_hw_monitor *hw_monitor = &dev->priv.hw_monitor;
	S32 i = 0;
	S32 k = 0;

	for (i = 0; i < HW_MONITOR_REG_NUM; i++) {
		for (k = 0; k < desc_p_array[i].err_count; k++) {
			if (hw_monitor->reg[i].err_bit_pos[k] != 0) {
				LOG_DEV_DEBUG(DEV_BDF(dev), "irq:0x%02x(%s) bit:%d(%s) count:%d\n",
					desc_p_array[i].irq_vec,
					desc_p_array[i].irq_name,
					k,
					desc_p_array[i].desc[k].err_string,
					hw_monitor->reg[i].err_bit_pos[k]);
			}
		}
	}
}

#if defined(SHCA_HAVE_TIMER_SETUP)
STATIC void drv_core_flush_hw_exception(struct timer_list *t)
{
	struct shca_core_dev *dev = from_timer(dev, t, priv.hw_monitor.hw_monitor_timer);
#else
STATIC void drv_core_flush_hw_exception(unsigned long data)
{
	struct shca_core_dev *dev = (struct shca_core_dev *)data;
#endif
	struct shca_hw_monitor *hw_monitor = &dev->priv.hw_monitor;
	unsigned long next;

	drv_core_log_hw_monitor_info(dev);

	next = jiffies + msecs_to_jiffies(drv_core_tout_ms(dev, SHCA_TO_HW_EXCEPTION_FLUSH_INTERVAL_MS));
	mod_timer(&hw_monitor->hw_monitor_timer, next);
}

void drv_core_start_hw_exception_flush(struct shca_core_dev *dev)
{
	U64 interval_ms = drv_core_tout_ms(dev, SHCA_TO_HW_EXCEPTION_FLUSH_INTERVAL_MS);
	struct shca_hw_monitor *hw_monitor = &dev->priv.hw_monitor;

#if defined(SHCA_HAVE_TIMER_SETUP)
	timer_setup(&hw_monitor->hw_monitor_timer, drv_core_flush_hw_exception, 0);
#else
	init_timer(&hw_monitor->hw_monitor_timer);
	hw_monitor->hw_monitor_timer.data = (unsigned long)dev;
	hw_monitor->hw_monitor_timer.function = drv_core_flush_hw_exception;
#endif

	hw_monitor->hw_monitor_timer.expires = jiffies + msecs_to_jiffies(interval_ms);
	add_timer(&hw_monitor->hw_monitor_timer);

}

void drv_core_stop_hw_exception_flush(struct shca_core_dev *dev)
{
	struct shca_hw_monitor *hw_monitor = &dev->priv.hw_monitor;

	del_timer_sync(&hw_monitor->hw_monitor_timer);
}

S32 drv_core_hw_monitor_event_notifier(struct notifier_block *nb, unsigned long action, void *data)
{
	struct shca_drv_core_eqe *eqe = data;
	struct shca_hw_monitor *hw_monitor = shca_nb_cof(nb, struct shca_hw_monitor, nb);
	S32 err_code = 0;
	S32 ret = NOTIFY_OK;
	S32 irq_vector;
	S32 reg_index;
	S32 bit_pos;
	S32 i;

	(void)action;
	LOG_DEV_DEBUG(DEV_BDF(hw_monitor->dev), "health_monitor notifier\n");

	err_code = eqe->data.health_monitor.err_code;
	irq_vector = HW_MONITOR_IRQ_NUM(err_code);
	reg_index = HW_MONITOR_REG_INDEX(err_code);
	bit_pos = HW_MONITOR_BIT_POS(err_code);

	for (i = 0; i < HW_MONITOR_REG_NUM; i++) {
		if ((desc_p_array[i].irq_vec == irq_vector) && (desc_p_array[i].reg_seq == reg_index)) {
			hw_monitor->reg[i].err_bit_pos[bit_pos]++;
			break;
		}
	}

	if (hw_monitor->log_online) {
		LOG_DEV_WARN(DEV_BDF(hw_monitor->dev), "irq:0x%02x(%s) bit:%d err(%s)\n", irq_vector,
			desc_p_array[i].irq_name, bit_pos, desc_p_array[i].desc[bit_pos].err_string);
	}

	return ret;
}

void drv_core_hw_monitor_start(struct shca_core_dev *dev)
{
	struct shca_hw_monitor *hw_monitor = &dev->priv.hw_monitor;

	hw_monitor->dev = dev;

	SHCA_NB_INIT(&hw_monitor->nb, drv_core_hw_monitor_event_notifier, MONITOR_HW);
	shca_drv_core_eq_notifier_register(dev, &hw_monitor->nb);
	drv_core_start_hw_exception_flush(dev);
	drv_core_hw_monitor_debugfs_init(dev);
}

void drv_core_hw_monitor_stop(struct shca_core_dev *dev)
{
	drv_core_hw_monitor_debugfs_cleanup(dev);
	drv_core_stop_hw_exception_flush(dev);
	shca_drv_core_eq_notifier_unregister(dev, &dev->priv.hw_monitor.nb);
}
