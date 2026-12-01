// SPDX-License-Identifier: GPL-2.0-only

#include <linux/sched.h>
#include <linux/ktime.h>
#include <asm/current.h>

#include "shca_drv_log.h"
#include "shca_types.h"
#include "shca_drv_traceid.h"
#include "shca_driver.h"
#include "shca_drv_core_traceid.h"

U64 g_drv_core_traceid_sn;

void drv_core_trace_id_build(void)
{
	struct shca_drv_thread_priv *stack;
	U64 time;

	stack = (struct shca_drv_thread_priv *)current->stack;
	time = ktime_get_ns();

	stack->trace_id.traceId = ((time << DRV_CORE_TRACE_ID_TIME_SHIFT) & DRV_CORE_TRACE_ID_TIME_MASK)
			| (((g_drv_core_traceid_sn++ << DRV_CORE_TRACE_ID_SN_SHIFT) & DRV_CORE_TRACE_ID_SN_MASK))
			| (TRACEID_FLAG_SHCA_CORE);

}
