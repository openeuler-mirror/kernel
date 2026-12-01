/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_atomic.h
 * @author   yantong
 * @date     2023.3.23
 * @brief    原子操作
 * @note     创建文件
 */

#ifndef __ATOMIC_H__
#define __ATOMIC_H__

#ifdef __aarch64__
#define __arm64__
#endif

#include "shca_types.h"

#ifdef __arm64__
#include "./arch/arm64/shca_atomic.h"
#endif

#ifdef __arm__
#include "./arch/arm/shca_atomic.h"
#endif

#ifdef __x86_64__
#include "./arch/x86_64/shca_atomic.h"
#endif

#ifdef __i386__
#include "./arch/x86/shca_atomic.h"
#endif












#endif
