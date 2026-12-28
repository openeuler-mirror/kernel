/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_TRACEID_H__
#define __SHCA_DRV_CORE_TRACEID_H__

#include "shca_types.h"

#define DRV_CORE_TRACE_ID_TIME_MASK   0xFFFFFFFF00000000LLU
#define DRV_CORE_TRACE_ID_SN_MASK     0x00000000FFFFFFF0LLU
#define DRV_CORE_TRACE_ID_FLAG_MASK   0x000000000000000FLLU

#define DRV_CORE_TRACE_ID_TIME_SHIFT  32
#define DRV_CORE_TRACE_ID_SN_SHIFT    4
#define DRV_CORE_TRACE_ID_FLAG_SHIFT  0

void drv_core_trace_id_build(void);

#endif
