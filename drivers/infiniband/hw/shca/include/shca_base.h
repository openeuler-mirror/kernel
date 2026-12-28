/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_base.h
 * @author   yantong
 * @date     2023.3.23
 * @brief    对C基础库进行封装
 * @note     创建文件
 */

#ifndef __SHCA_BASE_H__
#define __SHCA_BASE_H__

#include "shca_define.h"
#include "shca_types.h"
#include <string.h>

#ifndef MEMSET
#define MEMSET ((VOID)memset)
#endif

#ifndef MEMCPY
#define MEMCPY ((VOID)memcpy)
#endif

#ifndef MEMMOVE
#define MEMMOVE memmove
#endif

#ifndef MEMCMP
#define MEMCMP memcmp
#endif

#ifndef MEMCHR
#define MEMCHR memchr
#endif

#ifndef STRCAT
#define STRCAT strcat
#endif

#ifndef STR_N_CAT
#define STR_N_CAT strncat
#endif

#ifndef STRCHR
#define STRCHR strchr
#endif

#ifndef STRCMP
#define STRCMP strcmp
#endif

#ifndef STR_N_CMP
#define STR_N_CMP strncmp
#endif

#ifndef STR_N_CASE_CMP
#define STR_N_CASE_CMP strncasecmp
#endif

#ifndef STRCPY
#define STRCPY strcpy
#endif

#ifndef STR_N_CPY
#define STR_N_CPY strncpy
#endif

#ifndef STRLEN
#define STRLEN strlen
#endif

#ifndef STRRCHR
#define STRRCHR strrchr
#endif

#ifndef P_RINTF
#define P_RINTF ((VOID)printf)
#endif

#ifndef SPRINTF
#define SPRINTF sprintf
#endif

#ifndef SNPRINTF
#define SNPRINTF snprintf
#endif

#ifndef VSNPRINTF
#define VSNPRINTF vsnprintf
#endif

#ifndef ATOI
#define ATOI atoi
#endif

#define SHCA_SNPRINTF(p1, val, p2, ...) shcaSnprintf(p1, val, p2, ##__VA_ARGS__)
#define SHCA_ROUNDUP(n, d)  (((n) + (d) - 1) / d)

S32 shcaSnprintf(S8 *buf, S32 size, CONST S8 *fmt, ...);

#endif
