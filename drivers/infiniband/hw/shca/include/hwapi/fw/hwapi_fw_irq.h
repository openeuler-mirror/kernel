/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2020, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file   hwapi_fw_irq.h
 * @author hcy
 * @date   2023.03.29
 * @brief
 * @note   重大修改可以放在这里
 */

#ifndef __HWAPI_FW_IRQ_H__
#define __HWAPI_FW_IRQ_H__

#define HWAPI_FW_IRQ_CMD       (0)
#define HWAPI_FW_IRQ_DMA_READ  (1)
#define HWAPI_FW_IRQ_DMA_WRITE (2)
#define HWAPI_FW_IRQ_PCIE_PROC (3)
#define HWAPI_FW_IRQ_DLINK_SRS (4)
#define HWAPI_FW_IRQ_DLINK_FCP (5)

#define HWAPI_FW_IRQ_VECTOR_BIT_TEST(val, vector) ((val) & (1 << (vector)))

struct HwapiFwRegIrq {
	U32 status;
	U32 en;
	U32 set;
	U32 clr;
};

#endif
