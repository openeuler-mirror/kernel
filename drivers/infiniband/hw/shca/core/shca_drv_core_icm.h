/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_ICM_H__
#define __SHCA_DRV_CORE_ICM_H__

#include <linux/mutex.h>
#include "shca_types.h"
#include "shca_driver.h"
#include "shca_drv_log.h"
#include "shca_ifc_fw.h"
#include "shca_drv_core_hugepage.h"

#define PAGE_SIZE_4K						(0x1000)
#define PAGE_SIZE_2M						(0x200000)

#define SHCA_ICM_INVALID_VALUE			(0)
#define SHCA_ICM_INVALID_ADDR				(0xFFFFFFFFFFFFFFFF)
#define SHCA_PBL_ENTRY_PER_SEG				(8)
#define SHCA_PBL_ENTRY_ORDER				(28)
#define SHCA_PBL_ENTRY_SIZE				(8)
#define SHCA_CTX_ENTRY_SIZE				(8)
#define SHCA_PBL_2M_ENTRY_NUM				(PAGE_SIZE_2M/SHCA_PBL_ENTRY_SIZE)
#define SHCA_CTX_INVALID_BIT				(0)
#define FPT_INDEX_GET(a)					((a >> 21))
#define SPT_INDEX_GET(a)					((a >> 12) & 0x1FF)
#define PAGE_OFFSET_4k						(0xFFF)
#define PAGE_OFFSET_2M						(0x1FFFFF)

#define SHCA_CONTEXT_DESTROY				(2)
#define SHCA_2M_PAGE_ORDER					(9)
#define SHCA_VA_INVALIED_VALUE				(0xFF)
#define SHCA_4K_PAGE_ENTRY_NUM				(512)
#define SHCA_PBL_ENTRY_INDEX_INVALID_VAL	(0xFFFFFFFFFFFFFFFF)
#define SHCA_ACK_TIMEOUT_NUM				(2)

#define QUICK_DESTROY_MPT_REG_VAL_GET(num)	((1ul<<24) | num)

#define QUICK_DESTROY_MPT_REG_DONE_BIT      (25)
#define QUICK_DESTROY_MPT_DONE_PULL_MAX     (200)
#define QUICK_DESTROY_MPT_DONE_CLEAR_VAL    (~(1ul<<25))

#define PHY_TO_VRIT_MEM                     (24 * 1024)
#define ADDR_PRINT_NUM                      (1024)

#define REGION_MODE_4K                      (0)
#define REGION_MODE_2M                      (1)

#define SHCA_QP_MAX_SPEC                   (18)
#define SHCA_MR_MAX_SPEC                   (24)
#define SHCA_CQ_MAX_SPEC                   (19)
#define SHCA_SRQ_MAX_SPEC                  (23)

#define SHCA_ICM_REGION_SHIFT_ONE_EIGHTH    (3)
#define SHCA_ICM_REGION_SHIFT_ONE_FOURTH    (2)
#define SHCA_ICM_REGION_SHIFT_ONE_HALF      (1)
#define SHCA_ICM_REGION_SHIFT_ONE_DEFAULT   (0)

#define SHCA_GET_CTX_REGION_SHIFT(size)  (\
	(size) == SHCA_CONTEXT_REGION_SIZE_ONE_EIGHTH ? SHCA_ICM_REGION_SHIFT_ONE_EIGHTH : \
	(size) == SHCA_CONTEXT_REGION_SIZE_ONE_FOURTH ? SHCA_ICM_REGION_SHIFT_ONE_FOURTH : \
	(size) == SHCA_CONTEXT_REGION_SIZE_ONE_HALF    ? SHCA_ICM_REGION_SHIFT_ONE_HALF  : \
	(size) == SHCA_CONTEXT_REGION_SIZE_DEFAULT	  ? SHCA_ICM_REGION_SHIFT_ONE_DEFAULT : 0 \
)
#define SHCA_GET_PBL_REGION_SHIFT(size)  (\
	(size) == SHCA_PBL_REGION_SIZE_ONE_EIGHTH ? SHCA_ICM_REGION_SHIFT_ONE_EIGHTH : \
	(size) == SHCA_PBL_REGION_SIZE_ONE_FOURTH ? SHCA_ICM_REGION_SHIFT_ONE_FOURTH : \
	(size) == SHCA_PBL_REGION_SIZE_ONE_HALF    ? SHCA_ICM_REGION_SHIFT_ONE_HALF  : \
	(size) == SHCA_PBL_REGION_SIZE_DEFAULT	  ? SHCA_ICM_REGION_SHIFT_ONE_DEFAULT : 0 \
)
#define SHCA_GET_PBL_DIV(size)	(\
	(size) == SHCA_PBL_REGION_SIZE_ONE_EIGHTH ? 8 : \
	(size) == SHCA_PBL_REGION_SIZE_ONE_FOURTH ? 4 : \
	(size) == SHCA_PBL_REGION_SIZE_ONE_HALF    ? 2	: \
	(size) == SHCA_PBL_REGION_SIZE_DEFAULT	  ? 1 : 0 \
)

#define SHCA_QPC_FPT_INDEX					(FPT_INDEX_GET(SHCA_ICM_QPC_BASE_ADDR))
#define SHCA_CQC_FPT_INDEX					(FPT_INDEX_GET(SHCA_ICM_CQC_BASE_ADDR))
#define SHCA_SRQC_FPT_INDEX					(FPT_INDEX_GET(SHCA_ICM_SRQC_BASE_ADDR))
#define SHCA_MPT_FPT_INDEX					(FPT_INDEX_GET(SHCA_ICM_MPT_BASE_ADDR))
#define SHCA_RESP_FPT_INDEX					(FPT_INDEX_GET(SHCA_ICM_RESP_BASE_ADDR))
#define SHCA_IRBK_FPT_INDEX					(FPT_INDEX_GET(SHCA_ICM_IRBK_BASE_ADDR))
#define SHCA_SSNT_FPT_INDEX					(FPT_INDEX_GET(SHCA_ICM_SSNT_BASE_ADDR))

enum destroy_mpt_flag {
	CMD_PATH_DESTROY_MPT  = 0,
	BAR_DESTROY_MPT       = 1,
};

S32 shca_icm_init_fpt_write(struct shca_core_dev *core_dev, U32 flag, U32 num, U32 fpt_index, U64 *paddr);

S32 shca_icm_context_num_get(struct shca_core_dev *core_dev, enum shca_context_type type, U32 *num);

void shca_icm_context_num_put(struct shca_core_dev *core_dev, enum shca_context_type type, U32 num);

S32 shca_icm_context_create(struct shca_core_dev *core_dev, enum shca_context_type type, U32 num, void *ctx);

S32 shca_icm_context_modify(struct shca_core_dev *core_dev, enum shca_context_type type, U32 num, void *ctx);

S32 shca_icm_context_read(struct shca_core_dev *core_dev, enum shca_context_type type, U32 num, void *ctx);

S32 shca_icm_context_destroy(struct shca_core_dev *core_dev, enum shca_context_type type, U32 num);

S32 shca_icm_context_rewrite(struct shca_core_dev *core_dev, enum shca_context_type type,
									U32 num, void *ctxIn, void *ctxOut);

S32 shca_icm_context_destroy_mr(struct shca_core_dev *core_dev, U32 num, enum destroy_mpt_flag destroy_flag);

S32 shca_icm_pbl_alloc(struct shca_core_dev *core_dev, enum shca_context_type type, U64 pbl_entry_cnt,
							U8 *pbl_mode, U64 *pbl_entry_index);

void shca_icm_pbl_free(struct shca_core_dev *core_dev, U64 pbl_entry_index, U64 pbl_entry_cnt);

U64 shca_icm_fpt_alloc(struct shca_core_dev *core_dev, enum shca_context_type type, U64 fpt_entry_cnt, U8 *pbl_mode);

void shca_icm_fpt_free(struct shca_core_dev *core_dev, U64 fpt_index, U64 fpt_entry_cnt);

void shca_icm_context_num2lineraddr(struct shca_core_dev *core_dev, enum shca_context_type type,
											U32 num, U64 *liner_addr);

void shca_icm_context_num2paddr(struct shca_core_dev *core_dev, enum shca_context_type type, U32 num, U64 *ctx_paddr);

void shca_icm_context_num2vaddr(struct shca_core_dev *core_dev, enum shca_context_type type, U32 num, U64 *ctx_vaddr);

void shca_icm_pbl_index2paddr(struct shca_core_dev *core_dev, U64 pbl_index, U64 *pbl_paddr);

void shca_icm_fpt_set(struct shca_core_dev *core_dev, U64 fpt_index, U64 fpt_entry_cnt, U64 *fpt_entry);

void shca_icm_pbl_set(struct shca_core_dev *core_dev, U64 pbl_entry_index, U64 pbl_entry);

S32 shca_bitmap_init(struct shca_core_dev *core_dev, struct shca_context_bitmap *bitmap, U32 num, U32 reserved_bot);

U32 shca_bitmap_alloc(struct shca_context_bitmap *bitmap);

void shca_bitmap_free(struct shca_core_dev *core_dev, struct shca_context_bitmap *bitmap, U32 obj);

void shca_bitmap_cleanup(struct shca_context_bitmap *bitmap);

S32 drv_core_icm_init(struct shca_core_dev *core_dev);

S32 drv_core_icm_exit(struct shca_core_dev *core_dev);

S32 shca_pbl_buddy_init(struct shca_pbl_buddy *buddy, S32 max_order);

U64 shca_pbl_buddy_alloc(struct shca_pbl_buddy *buddy, S32 order);

void drv_core_icm_create_debugfs_files(struct shca_core_dev *dev);

void drv_core_icm_clean_debug_files(struct shca_core_dev *dev);

S32 drv_core_icm_page_num(struct shca_core_dev *core_dev,
									enum huge_page_type ctx_page_type,
									enum huge_page_type pbl_page_type);

S32 shca_drv_core_query_fw_cacheline_cfg(struct shca_core_dev *dev, BOOL *cacheline_cfg);

VOID shca_drv_core_icm_region_type_get(struct shca_core_dev *core_dev,
														U32 *ctx_region_type,
														U32 *pbl_region_type);

VOID shca_drv_core_ctx_component_specification_set(struct shca_core_dev *core_dev, S32 ctx_region_size);

VOID shca_drv_core_pbl_specification_set(struct shca_core_dev *core_dev, S32 pbl_region_size);

#endif
