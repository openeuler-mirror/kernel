/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_FW_H__
#define __SHCA_DRV_CORE_FW_H__

#include "shca_driver.h"
#include "shca_types.h"
#include "shca_drv_core_register.h"

#ifdef SHCA_SUPPORT_FPGA
#define SHCA_QP_MIN_SPECIFICATION       (1)
#define SHCA_QP_MAX_SPECIFICATION       (13)
#else
#define SHCA_QP_MIN_SPECIFICATION       (1)
#define SHCA_QP_MAX_SPECIFICATION       (18)
#endif
#define SHCA_MR_MIN_SPECIFICATION       (13)
#define SHCA_MR_MAX_SPECIFICATION       (24)
#define SHCA_CQ_MIN_SPECIFICATION       (4)
#define SHCA_CQ_MAX_SPECIFICATION       (19)

#define SHCA_QP_NUM_MIN                 (1024)
#define SHCA_QP_NUM_MAX_ONE_EIGHTH      (32768)
#define SHCA_QP_NUM_MAX_ONE_FOURTH      (65536)
#define SHCA_QP_NUM_MAX_ONE_HALF        (131072)
#define SHCA_QP_NUM_MAX_DEFAULT         (262144)
#define SHCA_QP_AUTO                    (-1)

#ifndef __maybe_unused
#define __maybe_unused __attribute__((unused))
#endif

extern int g_icm_qp_specification;
extern int g_icm_mr_specification;
extern int g_icm_cq_specification;
extern S32 g_icm_app_mode;
extern int g_cap_dct;
extern S32 g_context_region_size;
extern S32 g_pbl_region_size;
extern int g_icm_qp_num;

enum drv_core_context_region_size_type {
	SHCA_CONTEXT_REGION_SIZE_ONE_EIGHTH = 1,
	SHCA_CONTEXT_REGION_SIZE_ONE_FOURTH = 2,
	SHCA_CONTEXT_REGION_SIZE_ONE_HALF   = 3,
	SHCA_CONTEXT_REGION_SIZE_DEFAULT    = 4
};

enum drv_core_pbl_region_size_type {
	SHCA_PBL_REGION_SIZE_ONE_EIGHTH = 1,
	SHCA_PBL_REGION_SIZE_ONE_FOURTH = 2,
	SHCA_PBL_REGION_SIZE_ONE_HALF   = 3,
	SHCA_PBL_REGION_SIZE_DEFAULT    = 4
};

S32 drv_core_query_board_id(struct shca_core_dev *dev);
S32 drv_core_query_hca_caps(struct shca_core_dev *dev);
S32 drv_core_set_hca_cap(struct shca_core_dev *dev);
S32 drv_core_cmd_init_hca(struct shca_core_dev *dev);
S32 drv_core_cmd_teardown_hca(struct shca_core_dev *dev);
S32 drv_core_cmd_force_teardown_hca(struct shca_core_dev *dev);
S32 drv_core_cmd_fast_teardown_hca(struct shca_core_dev *dev);
S32 drv_core_disable_dp_rx(struct shca_core_dev *dev);
S32 shca_drv_core_query_fw_cfg(struct shca_core_dev *dev, U8 part_id, U8 tlv_id,
			VOID *data_out, S32 size_out);
S32 drv_core_pre_swreset(struct shca_core_dev *dev);
S32 drv_core_set_and_clear_drop_stop(struct shca_core_dev *dev);
S32 drv_core_query_fw_ido_enable(struct shca_core_dev *dev, BOOL *ido_enable);
S32 drv_core_query_fw_ceqe_mode(struct shca_core_dev *dev, BOOL *ceqe_mode);
S32 drv_core_query_fw_page_region_mode(struct shca_core_dev *dev, BOOL *ctx_region, BOOL *pbl_region);

__maybe_unused static inline VOID drv_core_received_soc_high_temp(struct shca_core_dev *dev)
{

	drv_core_write_general_irq(dev, RECEIVED_SOC_HIGH_TEMP);
}

#endif
