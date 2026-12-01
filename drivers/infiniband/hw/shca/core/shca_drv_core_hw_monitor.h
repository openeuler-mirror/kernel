/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_HW_MONITOR_H__
#define __SHCA_DRV_CORE_HW_MONITOR_H__

#include "shca_driver.h"
#include "shca_types.h"
#include "shca_ifc_fw.h"

struct err_bit_desc_s {
	S32 bit_pos;
	char *err_string;
};

struct err_desc_p {
	S32 irq_vec;
	S32 reg_seq;
	char *irq_name;
	S32 err_count;
	struct err_bit_desc_s *desc;
};

#define HW_MONITOR_VECTOR_OFFSET    20
#define HW_MONITOR_INDEX_OFFSET    12
#define HW_MONITOR_IRQ_NUM(errCode)	(((errCode) >> HW_MONITOR_VECTOR_OFFSET) & 0x1FF)
#define HW_MONITOR_REG_INDEX(errCode)	(((errCode) >> HW_MONITOR_INDEX_OFFSET) & 0xFF)
#define HW_MONITOR_BIT_POS(errCode)	(((errCode) & 0xFFF) - 1)

void drv_core_hw_monitor_start(struct shca_core_dev *dev);
void drv_core_hw_monitor_stop(struct shca_core_dev *dev);
S32 drv_core_hw_monitor_init(struct shca_core_dev *dev);
void drv_core_hw_monitor_cleanup(struct shca_core_dev *dev);
void drv_core_clear_hw_exception(struct shca_core_dev *dev, enum sync_rst_func_type type);
#endif
