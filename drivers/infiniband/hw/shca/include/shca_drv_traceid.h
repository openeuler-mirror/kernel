/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_drv_traceid.h
 * @date     2023.7.25
 * @brief    trace id 驱动侧使用头文件
 * @note     创建文件
 */

#ifndef __SHCA_DRV_TRACEID_H__
#define __SHCA_DRV_TRACEID_H__

#include "shca_types.h"
#include "shca_traceid.h"

#include <linux/sched.h>
#include <asm/current.h>

struct shca_drv_thread_priv {
	struct thread_info	thrd_info;
	U8			reserved[512];
	union shca_traceId_u		trace_id;
};

static inline U64 drv_trace_id_get(void)
{
	struct shca_drv_thread_priv *stack;

	stack = (struct shca_drv_thread_priv *)current->stack;
	return stack->trace_id.traceId;
}

static inline void drv_trace_id_set(U64 trace_id)
{
	struct shca_drv_thread_priv *stack;

	stack = (struct shca_drv_thread_priv *)current->stack;
	stack->trace_id.traceId = trace_id;
}

static inline void drv_trace_id_clear(void)
{
	drv_trace_id_set(0);
}

#endif
