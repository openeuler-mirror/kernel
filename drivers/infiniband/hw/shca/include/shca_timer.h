/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_timer.h
 * @author   yantong
 * @date     2023.3.23
 * @brief    timer定时器
 * @note     新增文件
 */

#ifndef __SHCA_TIMER_H__
#define __SHCA_TIMER_H__

#include "shca_types.h"
#include "shca_thread.h"
#include "shca_rbtree.h"
#include "shca_mutexlock.h"
#include "shca_slist.h"
#include "shca_atomic.h"

#ifdef __cplusplus
EXTERN "C" {
#endif

#define SHCA_TIMER_WAIT_TIME    (10000)
#define SHCA_TIMER_HANDLE_TIME  (5000)
#define SHCA_TIMER_ITEM_ADD_MAX_TIMES  (100)

#define SHCA_MEMBER_OFFSET(_type, _member)                                \
	    ((size_t)(VOID *)(&((_type *)0)->_member))

#ifndef PCLINT
#define SHCA_MEMBERS_OFFSET(_type, _member_src, _member_dst)              \
	    (SHCA_MEMBER_OFFSET(_type, _member_dst) - SHCA_MEMBER_OFFSET(_type, _member_src))
#else
#define SHCA_MEMBERS_OFFSET(_type, _member_src, _member_dst)     (16)
#endif

#define SHCA_TIMER_INIT                             shcaTimerInit(VOID)
#define SHCA_MONO_TIMER_ADD_ITEM(p)                 shcaMonoTimerAddItem(p)
#define SHCA_REAL_TIMER_ADD_ITEM(p)                 shcaRealTimerAddItem(p)
#define SHCA_MONO_TIMER_DEL_ITEM(p)                 shcaMonoTimerDelItem(p)
#define SHCA_REAL_TIMER_DEL_ITEM(p)                 shcaRealTimerDelItem(p)
#define SHCA_MONO_TIMER_IS_TIMEOUT(p)               shcaMonoTimerIsTimeout(p)
#define SHCA_REAL_TIMER_IS_TIMEOUT(p)               shcaRealTimerIsTimeout(p)
#define SHCA_MONO_TIMER_MODIFY_ITEM(p, val1, val2)  shcaMonoTimerModifyItem(p, val1, val2)
#define SHCA_REAL_TIMER_MODIFY_ITEM(p, value)       shcaRealTimerModifyItem(p, value)
#define SHCA_TIMER_DESTORY                          shcaTimerDestory(VOID)

enum ShcaTimerItemType {
		SHCA_JOB_DELAY_TIMER = 0,
		SHCA_INTR_PIPE_DELAY_TIMER,
		SHCA_JOB_UPGD_TIMER,
		SHCA_JOB_UPLD_TIMER,
		SHCA_CTRL_PRBGT_TIMER,
		SHCA_CTRL_CCBGT_TIMER,
		SHCA_DAL_DEV_TIMER,
		SHCA_DAL_IO_TIMER,
		SHCA_BBUL_TIMER,
		SHCA_BBUM_TIMER,
		SHCA_SCSI_RESET_JOB_TIMER,
		SHCA_CTRL_PS_READY_TIMER,
		SHCA_CTRL_PS_HOTSPARE_TIMER,
		SHCA_UKEY_MONITOR_TIMER,
		SHCA_BPLANE_MONITOR_TIMER,
		SHCA_ECC_CNT_PROC_TIMER,
		SHCA_HEARTBEAT_TIMER,
		SHCA_TEMP_MONITOR_TIMER,
		SHCA_EVENTLOG_MONITOR_TIMER,
		SHCA_APU_ATU_CHECK,
		SHCA_JOB_TEMLOG_TIMER,
		SHCA_JOB_BMC_TIMER,
		SHCA_PLDM_UPDATE,
		SHCA_PLDM_LOG_EXPORT_SHOW,
		SHCA_PLDM_LOG_EXPORT_ALL,
		SHCA_PLDM_REG_EXPORT,
		SHCA_SXE_PXE_MEM_TIMER,
		SHCA_USER_CMD_RESET_TIMER,
		SHCA_PRBS_TU_TIMER,
		SHCA_CABLE_UPGRADE_DELAY_TIMER,
		SHCA_CABLE_UPGRADE_WAIT_TIMER,
		SHCA_MONITOR_POLL_TIMER,
		SHCA_FW_FSM_PLDM_EVT_MESSAGE_TIMER,
		SHCA_ERROR_LED_TIMER,
		SHCA_TIMER_ITEMTYPE_COUNT,
		SHCA_TIMER_INVAL,
};

enum ShcaTimerState {
		SHCA_TIMER_STOP = 0,
		SHCA_TIMER_RUNNING,
};

enum ShcaItemState {
		SHCA_TIMER_ITEM_INIT = 0,
		SHCA_TIMER_ITEM_WAIT,
};

enum {
		SHCA_TIMER_ITEM_CONTINUE = 0,
		SHCA_TIMER_ITEM_CLEAR,
};


struct TimerItemInfo {
		U64                  timerWake;
		U64                  interval;
		enum ShcaTimerItemType  type;
		struct Atomic             state;
} SHCA_PACKED;

typedef VOID (*ShcaTimerFunc)(VOID *pCallBackCtx, S32 error);

struct TimerItemCfg {
		struct TimerItemInfo  timerJob;
		VOID *pCallBackCtx;
		ShcaTimerFunc        func;
} SHCA_PACKED;

struct MonoTimerCfg {
		struct ShcaRbNode         node;
		struct TimerItemCfg       timerItem;
} SHCA_PACKED;

struct RealTimerCfg {
		struct SlistItem          listItem;
		struct TimerItemCfg       timerItem;
} SHCA_PACKED;


struct ShcaMonoTimer {
		ShcaMutex_s          lockData;
		struct ShcaRbRoot         rbtItemRoot;
		struct ShcaRbTreeOps      rbTreeOps;
		struct MonoTimerCfg       *pItem;
} SHCA_PACKED;

struct ShcaRealTimer {
		ShcaMutex_s          lockData;
		struct RealTimerCfg       *pItem;
		struct Slist              timerList;
} SHCA_PACKED;

struct ShcaTimerCfg {
		struct Atomic             itemCnt;
		struct Atomic             monoItemCnt;
		struct Atomic             realItemCnt;
		struct Atomic             monoItemMax;
		struct Atomic             realItemMax;
		enum ShcaTimerState     stopped;
		struct ShcaThreadInfo     thread;
		struct ShcaMonoTimer      monoTimer;
		ShcaSem_s            timerSem;
		struct ShcaRealTimer      realTimer;
} SHCA_PACKED;


S32 shcaTimerInit(void);

S32 shcaMonoTimerAddItem(struct MonoTimerCfg *pTimerItem);

S32 shcaRealTimerAddItem(struct RealTimerCfg *pTimerItem);

S32 shcaMonoTimerDelItem(struct MonoTimerCfg *pTimerItem);

S32 shcaRealTimerDelItem(struct RealTimerCfg *pTimerItem);

BOOL shcaMonoTimerIsTimeout(struct MonoTimerCfg *pTimerItem);

BOOL shcaRealTimerIsTimeout(struct RealTimerCfg *pTimerItem);

S32 shcaMonoTimerModifyItem(struct MonoTimerCfg *pTimerItem, U64 interval, U32 flag);

S32 shcaRealTimerModifyItem(struct RealTimerCfg *pTimerItem, U64 timerWakeMs);

VOID shcaTimerDestory(void);

#ifdef __cplusplus
}
#endif

#endif
