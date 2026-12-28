/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_log.h
 * @author   yantong
 * @date     2023.3.22
 * @brief    日志公共头文件
 * @note
 */

#ifndef __SHCA_LOG_H__
#define __SHCA_LOG_H__

#include <stdio.h>
#include <string.h>
#include "shca_types.h"
#include "shca_mid.h"

#ifdef __cplusplus
EXTERN "C"
{
#endif

#define SHCA_LOG_FD_NULL        NULL
#define SHCA_LOG_FILE_NULL      NULL

#define LOG_DBG_LEN (47)

enum LogLevel {
	LOG_LEVEL_INVALID,
	LOG_LEVEL_FATAL,
	LOG_LEVEL_ERROR,
	LOG_LEVEL_WARN,
	LOG_LEVEL_INFO,
	LOG_LEVEL_DEBUG,
	LOG_LEVEL_TRACE,
	LOG_LEVEL_MAX,
};

#ifndef SHCA_SUPPORT_RTEMS
#if defined(SHCA_SUPPORT_DEBUG)
#define LOG_LEVEL_DEFAULT LOG_LEVEL_DEBUG
#else
#define LOG_LEVEL_DEFAULT LOG_LEVEL_INFO
#endif
#endif

void logSetPersistSwitch(int on);

#ifdef SHCA_SUPPORT_RTEMS
S32 logSyncRst(void);

#endif

S32 logInit0(void);

S32 logUninit0(void);

S32 logInit(void);

U32 logGetDebugLevel(U32 mid);

void logSetDebugLevel(U32 mid, U32 level);

void logSetSerialSwitch(int on);

VOID logFileSizeMaxSet(U32 size, BOOL flag);

BOOL logLimit(U32 cycle, U32 totalCount, U32 *pStartTime, U8 *pCurrConut);

void logStore(FILE *pStream,
	const char *bdf,
	enum ShcaModuleId  mid,
	enum LogLevel  level,
	const char *pFile,
	const char *pFuncName,
	u32         line,
	const char *pFormat, ...) __printf(8, 9);

#if defined(SHCA_SUPPORT_FPGA) && defined(SHCA_SUPPORT_RTEMS)
#define SHCA_LOG_STORE(pStream, bdf, mid, level, fmt, ...)\
	logStore(pStream, \
		bdf, \
		mid, \
		level, \
		NULL, \
		__func__, \
		__LINE__, \
		fmt, \
		##__VA_ARGS__)

#else
#define SHCA_LOG_STORE(pStream, bdf, mid, level, fmt, ...)\
	do {                                            \
		if (level <= logGetDebugLevel(mid)) {          \
			logStore(pStream,                       \
			bdf,                            \
			mid,                            \
			level,                          \
			(strrchr(__FILE__, '/') ? (strrchr(__FILE__, '/') + 1) : __FILE__), \
			__func__,                       \
			__LINE__,                      \
			fmt,                            \
			##__VA_ARGS__);                 \
	}                                           \
	} while (0)

#endif

#define SHCA_LOG_INVALID(pStream, mid, fmt, ...) \
	SHCA_LOG_STORE(pStream, NULL, mid, LOG_LEVEL_INVALID, fmt, ##__VA_ARGS__)

#define SHCA_LOG_FATAL(pStream, mid, fmt, ...)   \
	SHCA_LOG_STORE(pStream, NULL, mid, LOG_LEVEL_FATAL, fmt, ##__VA_ARGS__)

#define SHCA_LOG_ERROR(pStream, mid, fmt, ...)   \
	SHCA_LOG_STORE(pStream, NULL, mid, LOG_LEVEL_ERROR, fmt, ##__VA_ARGS__)

#define SHCA_LOG_WARN(pStream, mid, fmt, ...)    \
	SHCA_LOG_STORE(pStream, NULL, mid, LOG_LEVEL_WARN, fmt, ##__VA_ARGS__)

#define SHCA_LOG_INFO(pStream, mid, fmt, ...)    \
	SHCA_LOG_STORE(pStream, NULL, mid, LOG_LEVEL_INFO, fmt, ##__VA_ARGS__)

#define SHCA_LOG_DEBUG(pStream, mid, fmt, ...)   \
	SHCA_LOG_STORE(pStream, NULL, mid, LOG_LEVEL_DEBUG, fmt, ##__VA_ARGS__)

#ifdef SHCA_SUPPORT_DEBUG
#define SHCA_LOG_TRACE(pStream, mid, fmt, ...)   \
		SHCA_LOG_STORE(pStream, NULL, mid, LOG_LEVEL_TRACE, fmt, ##__VA_ARGS__)
#else
#define SHCA_LOG_TRACE(pStream, mid, fmt, ...)
#endif

#define SHCA_LOG_DEV_INVALID(pStream, bdf, mid, fmt, ...) \
	SHCA_LOG_STORE(pStream, bdf, mid, LOG_LEVEL_INVALID, fmt, ##__VA_ARGS__)

#define SHCA_LOG_DEV_FATAL(pStream, bdf, mid, fmt, ...)   \
	SHCA_LOG_STORE(pStream, bdf, mid, LOG_LEVEL_FATAL, fmt, ##__VA_ARGS__)

#define SHCA_LOG_DEV_ERROR(pStream, bdf, mid, fmt, ...)   \
	SHCA_LOG_STORE(pStream, bdf, mid, LOG_LEVEL_ERROR, fmt, ##__VA_ARGS__)

#define SHCA_LOG_DEV_WARN(pStream, bdf, mid, fmt, ...)    \
	SHCA_LOG_STORE(pStream, bdf, mid, LOG_LEVEL_WARN, fmt, ##__VA_ARGS__)

#define SHCA_LOG_DEV_INFO(pStream, bdf, mid, fmt, ...)    \
	SHCA_LOG_STORE(pStream, bdf, mid, LOG_LEVEL_INFO, fmt, ##__VA_ARGS__)

#define SHCA_LOG_DEV_DEBUG(pStream, bdf, mid, fmt, ...)   \
	SHCA_LOG_STORE(pStream, bdf, mid, LOG_LEVEL_DEBUG, fmt, ##__VA_ARGS__)

#define SHCA_LOG_DEV_TRACE(pStream, bdf, mid, fmt, ...)   \
	SHCA_LOG_STORE(pStream, bdf, mid, LOG_LEVEL_TRACE, fmt, ##__VA_ARGS__)

#define SHCA_LOG_LIMIT(pStream, mid, level, cycle, totalCount, fmt, ...)    \
do {                                                                   \
	static U32 startTime;                                          \
	static U8 currCount;                                           \
	if (!logLimit(cycle, totalCount, &startTime, &currCount)) {        \
		SHCA_LOG_STORE(pStream, NULL, mid, level, fmt, ##__VA_ARGS__);            \
	}                                                                  \
} while (0)

#define SHCA_LOG_LIMIT_INVALID(pStream, mid, cycle, totalCount, fmt, ...) \
	SHCA_LOG_LIMIT(pStream, mid, LOG_LEVEL_INVALID, cycle, totalCount, fmt, ##__VA_ARGS__)

#define SHCA_LOG_LIMIT_FATAL(pStream, mid, cycle, totalCount, fmt, ...) \
	SHCA_LOG_LIMIT(pStream, mid, LOG_LEVEL_FATAL, cycle, totalCount, fmt, ##__VA_ARGS__)

#define SHCA_LOG_LIMIT_ERROR(pStream, mid, cycle, totalCount, fmt, ...) \
	SHCA_LOG_LIMIT(pStream, mid, LOG_LEVEL_ERROR, cycle, totalCount, fmt, ##__VA_ARGS__)

#define SHCA_LOG_LIMIT_WARN(pStream, mid, cycle, totalCount, fmt, ...) \
	SHCA_LOG_LIMIT(pStream, mid, LOG_LEVEL_WARN, cycle, totalCount, fmt, ##__VA_ARGS__)

#define SHCA_LOG_LIMIT_INFO(pStream, mid, cycle, totalCount, fmt, ...) \
	SHCA_LOG_LIMIT(pStream, mid, LOG_LEVEL_INFO, cycle, totalCount, fmt, ##__VA_ARGS__)

#define SHCA_LOG_LIMIT_DEBUG(pStream, mid, cycle, totalCount, fmt, ...) \
	SHCA_LOG_LIMIT(pStream, mid, LOG_LEVEL_DEBUG, cycle, totalCount, fmt, ##__VA_ARGS__)

#ifdef SHCA_SUPPORT_DEBUG
#define SHCA_LOG_LIMIT_TRACE(pStream, mid, cycle, totalCount, fmt, ...) \
	SHCA_LOG_LIMIT(pStream, mid, LOG_LEVEL_TRACE, cycle, totalCount, fmt, ##__VA_ARGS__)
#else
#define SHCA_LOG_LIMIT_TRACE(pStream, mid, cycle, totalCount, fmt, ...)
#endif

int shca_log_dfx_init(void);
void shca_log_dfx_open(void *buffer, unsigned int max_len);
unsigned int shca_log_dfx_close(void);

#ifdef SHCA_SUPPORT_RTEMS
int shca_dfx_printf(const char *fmt, ...);
#else
#define shca_dfx_printf(fmt, ...) printf(fmt, ##__VA_ARGS__)
#endif

#ifdef __cplusplus
}
#endif

#endif
