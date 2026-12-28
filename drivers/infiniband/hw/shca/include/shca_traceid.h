/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_traceid.h
 * @date     2023.7.25
 * @brief    trace id 头文件
 * @note     创建文件
 */

#ifndef __SHCA_TRACEID_H__
#define __SHCA_TRACEID_H__

#include "shca_types.h"

enum shca_traceId_flag {
	TRACEID_FLAG_SHCA_IB		= 0,
	TRACEID_FLAG_SHCA_CORE		= 1,
	TRACEID_FLAG_IB_CORE		= 2,
	TRACEID_FLAG_USER		= 3,
	TRACEID_FLAG_CLI		= 4,
	TRACEID_FLAG_FW			= 5,
};

union shca_traceId_u {
	U64	traceId;
	struct {
		U64	flag:4;
		U64	context:60;
	};
};

static inline U64 shca_cmr_trace_id_build(enum shca_traceId_flag flags,
											U16 *sn,
											U64 time_stamp)
{
	union shca_traceId_u trace_id = {.traceId = 0};

	trace_id.flag = flags & 0xF;
	trace_id.context = (time_stamp & 0xFFFFFFFFFFF) << 16;
	trace_id.context |= *sn;

	(*sn)++;

	return trace_id.traceId;
}


#define TRACE_ID_CHIP_IN_FLAG            (0x5LLU)
#define TRACE_ID_CHIP_IN_CONTEXTID_SHIFT (57)
#define TRACE_ID_CHIP_IN_CONTEXTID_MASK  (0x7FLLU)
#define TRACE_ID_CHIP_IN_SN_MASK      (0x1FFFFFFFFFFFFF0LLU)

U64 shcaFwTraceIdBuild(void);

void shcaTraceIdSet(U64 traceId);

U64 shcaTraceIdGet(void);

#endif
