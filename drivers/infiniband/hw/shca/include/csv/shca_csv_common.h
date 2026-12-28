/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023，Wuxi Stars Micro System Technologies Co., Ltd.
 * todo:本h文件是通过csv文件生成的，用于提供参数结构体定义
 * @file    shca_csv_common.h
 * @author  张子旭
 * @date    2023.05.15
 *
 */

#ifndef __SHCA_CSV_COMMON_H__
#define __SHCA_CSV_COMMON_H__

#include "shca_types.h"
#include "shca_mutexlock.h"

#define SHCA_CSV_IS_BOOL(val)       (((val) == SHCA_TRUE || (val) == SHCA_FALSE)?SHCA_TRUE:SHCA_FALSE)

#define SHCA_CSV_IS_IN_RANGE(val, min, max)                                    \
	((((val) > (min) && (val) < (max)) || ((val) == (min)) ||                  \
	((val) == (max)))                                                        \
	 ? SHCA_TRUE                                                           \
	 : SHCA_FALSE)

struct ShcaCsvCfgEntry {
	U32 tlvid;
	VOID *pTlv;
	U32 size;
	VOID (*resetCallback)(VOID *pTlv);

	BOOL(*isValidCallback)(VOID *pTlv);
	U32 hash;
	ShcaMutex_s lock;
};

struct ShcaCsvCfgTable {
	struct ShcaCsvCfgEntry *pEntries;
	U32 entryNum;
};

struct ShcaCsvCfgTable *shcaCsvNvdataTableGet(void);
struct ShcaCsvCfgTable *shcaCsvMfgTableGet(void);
struct ShcaCsvCfgTable *shcaCsvCfgTableGet(void);

#endif
