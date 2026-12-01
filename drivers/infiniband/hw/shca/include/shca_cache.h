/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_cache.h
 * @author   yantong
 * @date     2023.7.10
 * @brief    无效和清除cache
 * @note     创建文件
 */

#ifndef __SHCA_CACHE_H__
#define __SHCA_CACHE_H__

#include "shca_types.h"

#define CACHE_LEN_SIZE 32

VOID shcaMemCacheClean(VOID *pStartAddr, U64 size);

VOID shcaMemCacheInvalid(VOID *pStartAddr, U64 size);

S32 shcaCacheCleanDcacheArea(VOID *pStartAddr, U32 size);
#endif
