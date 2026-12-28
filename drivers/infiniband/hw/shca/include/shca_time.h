/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_time.h
 * @author   yantong
 * @date     2023.3.23
 * @brief    时间函数
 * @note     创建文件
 */

#ifndef __SHCA_TIME_H__
#define __SHCA_TIME_H__

#include <stdio.h>
#include <time.h>
#include "shca_types.h"
#include "shca_define.h"

#ifdef SHCA_SUPPORT_RTEMS
#include <osp_porting/osp_timer.h>
#include <osp_porting/osp_common.h>
#include <osp_porting/osp_task.h>
#include <osp_porting/osp_status.h>
#include <rtems/counter.h>
#else
#include <sys/time.h>
#include <unistd.h>
#endif

#define SHCA_NS2US(_ns)              ((_ns)/1000ULL)

#define SHCA_MS2US(_ms)              ((_ms)*1000ULL)
#define SHCA_MS2SEC(_ms)             ((_ms)/1000ULL)
#define SHCA_MS2NS(_ms)              ((_ms)*1000000ULL)
#define SHCA_MS2MIN(_ms)             ((_ms)/60000ULL)
#define SHCA_MS2HOUR(_ms)            ((_ms)/3600000ULL)

#define SHCA_SEC2DAY(_sec)           ((_sec)/86400ULL)
#define SHCA_SEC2HOUR(_sec)          ((_sec)/3600ULL)
#define SHCA_SEC2MIN(_sec)           ((_sec)/60ULL)
#define SHCA_SEC2MS(_sec)            ((_sec)*1000ULL)
#define SHCA_SEC2US(_sec)            ((_sec)*1000000ULL)

#define SHCA_MIN2US(_min)            ((_min)*60000000ULL)
#define SHCA_MIN2MS(_min)            ((_min)*60000ULL)
#define SHCA_MIN2SEC(_min)           ((_min)*60ULL)
#define SHCA_MIN2HOUR(_min)          ((_min)/60ULL)
#define SHCA_MIN2DAY(_min)           ((_min)/1440ULL)

#define SHCA_DAY2US(_d)              ((_d)*86400000000ULL)
#define SHCA_DAY2MS(_d)              ((_d)*86400000ULL)
#define SHCA_DAY2SEC(_d)             ((_d)*86400ULL)
#define SHCA_DAY2MIN(_d)             ((_d)*1440ULL)
#define SHCA_DAY2HOUR(_d)            ((_d)*24ULL)

#define SHCA_HOUR2US(_h)             ((_h)*3600000000ULL)
#define SHCA_HOUR2MS(_h)             ((_h)*3600000ULL)
#define SHCA_HOUR2SEC(_h)            ((_h)*3600ULL)
#define SHCA_HOUR2MIN(_h)            ((_h)*60ULL)
#define SHCA_HOUR2DAY(_h)            ((_h)/24ULL)

#define SHCA_US2MS(_us)              ((_us)/1000ULL)
#define SHCA_US2SEC(_us)             ((_us)/1000000ULL)
#define SHCA_US2MIN(_us)             ((_us)/60000000ULL)
#define SHCA_US2HOUR(_us)            ((_us)/3600000000ULL)
#define SHCA_US2DAY(_us)             ((_us)/86400000000ULL)

#define SHCA_TSC2US(tsc)             SHCA_TSC_2US(tsc)
#define SHCA_US2TSC(us)              SHCA_US_2TSC(us)

#define SHCA_YEAR_SINCE              (1900)
#define SHCA_TIME_REF_BASE_REGION_CNT (2)

#define SHCA_MONOTIME_US_GET              shcaMonotimeUsGet(VOID)
#define SHCA_MONOTIME_MS_GET              shcaMonotimeMsGet(VOID)
#define SHCA_MONOTIME_SEC_GET             shcaMonotimeSecGet(VOID)
#define SHCA_CURRENT_TIME_US_GET          shcaCurrentTimeUsGet(VOID)
#define SHCA_CURRENT_TIME_MS_GET          shcaCurrentTimeMsGet(VOID)
#define SHCA_CURRENT_TIME_SEC_GET         shcaCurrentTimeSecGet(VOID)
#define SHCA_USLEEP(value)                shcaUsleep(value)
#define SHCA_MSLEEP(value)                shcaMsleep(value)
#define SHCA_CNT_FREQ_GET                 shcaCntFreqGet(VOID)
#define SHCA_TSC_FREQ_GET                 shcaTscFreqGet(VOID)
#define SHCA_TSC_US_GET                   shcaTscUsGet(VOID)
#define SHCA_TSC_MS_GET                   shcaTscMsGet(VOID)
#define SHCA_TSC_SEC_GET                  shcaTscSecGet(VOID)
#define SHCA_GET_TIME_OF_DAY(p)           shcaGetTimeOfDay(p)
#define SHCA_CURRENT_TIME_US_SET(value)   shcaCurrentTimeUsSet(value)
#define SHCA_TIME_STAMP_GET(value, p)     shcaTimeStampGet(value, p)
#define SHCA_TIME_GET_CONFIGURED          shcaTimeGetConfigured(VOID)
#define SHCA_TSC_TO_WALL_US(value)        shcaTsc2WallUs(value)
#define SHCA_TIME_BASE_INIT               shcaTimeBaseInit(VOID)

struct ShcaTimeBase {
	U64 baseUs;
	U64 baseTsc;
} __packed;

struct ShcaTimeMgr {
	BOOL configured;
	U32 idx;
	struct ShcaTimeBase timeBase[SHCA_TIME_REF_BASE_REGION_CNT];
} __packed;


struct SHCASystemTime {
	U32 timeSec;
	U32 timeMin;
	U32 timeHour;
	U32 timeDay;
	U32 timeMon;
	U32 timeYear;
} __packed;

EXTERN struct ShcaTimeMgr *gpShcaTimeMgr;

#ifdef SHCA_SUPPORT_NO_INLINE
U64 shcaMonotimeUsGet(void);

U64 shcaMonotimeMsGet(void);

U64 shcaMonotimeSecGet(void);
U64 shcaCurrentTimeUsGet(void);

U64 shcaCurrentTimeMsGet(void);

U64 shcaCurrentTimeSecGet(void);

VOID shcaUsleep(U64 waitUs);

VOID shcaMsleep(U64 waitMs);
#else

static inline U64 shcaMonotimeUsGet(VOID)
{
	U64 curUs = 0;
	struct timespec tv = {0};

#ifdef SHCA_SUPPORT_RTEMS

	OspStatusCode_e ret;

	ret = ospClockGetUptime(&tv);
	if (ret != OSP_SUCCESSFUL) {
		printf("shca mono time get fail(err:%d)", ret);
		return curUs;
	}
#else
	clock_gettime(CLOCK_MONOTONIC, &tv);
#endif

	curUs = SHCA_SEC2US(tv.tv_sec) + SHCA_NS2US(tv.tv_nsec);

	return curUs;
}

static inline U64 shcaMonotimeMsGet(VOID)
{
	return SHCA_US2MS(shcaMonotimeUsGet());
}

static inline U64 shcaMonotimeSecGet(VOID)
{
	return SHCA_US2SEC(shcaMonotimeUsGet());
}

static inline U64 shcaCurrentTimeUsGet(VOID)
{
#ifdef SHCA_SUPPORT_RTEMS

	struct timespec tv = {0};
	OspStatusCode_e ret;

	ret = ospClockGetTimespec(&tv);
	if (ret != OSP_SUCCESSFUL) {
		printf("shca sys time get fail(err:%d)", ret);
		return 0;
	}
	return (SHCA_SEC2US(tv.tv_sec) + SHCA_NS2US(tv.tv_nsec));
#else
	struct timeval tv = {0};

	gettimeofday(&tv, NULL);
	return (SHCA_SEC2US(tv.tv_sec) + tv.tv_usec);
#endif
}

static inline U64 shcaCurrentTimeMsGet(VOID)
{
	return SHCA_US2MS(shcaCurrentTimeUsGet());
}

static inline U64 shcaCurrentTimeSecGet(VOID)
{
	return SHCA_US2SEC(shcaCurrentTimeUsGet());
}

static inline VOID shcaUsleep(U64 waitUs)
{
#ifdef SHCA_SUPPORT_RTEMS

	OspStatusCode_e ret;

	ret = ospTaskWakeAfter(OSP_MICROSECONDS_TO_TICKS(waitUs));
	if (ret != OSP_SUCCESSFUL)
		printf("shca sys time get fail(err:%d)", ret);
#else
	S32 err = 0;

	err = usleep(waitUs);
	if (err == -1)
		printf("shca sys time get fail");
#endif
}

static inline VOID shcaMsleep(U64 waitMs)
{
	shcaUsleep(SHCA_MS2US(waitMs));
}
#endif

S32 shcaSystemRunTimeGet(struct timespec *upTime);

#define SHCA_TSC_GET()    shcaMonotimeUsGet()
#define SHCA_TSC_2US(tsc) (tsc)
#define SHCA_US_2TSC(us)  (us)
#define SHCA_US_GET()     shcaMonotimeUsGet()
#define SHCA_MS_GET()     shcaMonotimeMsGet()
#define SHCA_SEC_GET()    shcaMonotimeSecGet()

void shcaUdelay(U32 usec);

VOID shcaGetTimeOfDay(struct timeval *pTime);

S32 shcaCurrentTimeUsSet(U64 timeMs);

BOOL shcaTimeStampGet(U32 stamp, struct SHCASystemTime *timeInfo);

BOOL shcaTimeGetConfigured(void);

U64 shcaTsc2WallUs(U64 tsc);

#define SHCA_TSC_2WALLUS(tsc) shcaTsc2WallUs(tsc)

S32 shcaTimeBaseInit(void);
#endif
