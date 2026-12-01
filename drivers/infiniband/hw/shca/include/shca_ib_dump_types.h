/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @autour	wangxc
 * @date	2023.10.10
 * @file	shca_ibdump_types.h
 * @brief   ibdump 相关数据结构定义
 * @note	新增文件
 *
 */

#ifndef __SHCA_IB_DUMP_TYPES_H__
#define __SHCA_IB_DUMP_TYPES_H__

#include "shca_types.h"

#define IB_DUMP_MODE_FILTER_OFF       0x0
#define IB_DUMP_MODE_FILTER_DLID_EN   0x1
#define IB_DUMP_MODE_FILTER_SLID_EN   0x2
#define IB_DUMP_MODE_FILTER_DGID_EN   0x4
#define IB_DUMP_MODE_FILTER_OPCODE_EN 0x8
#define IB_DUMP_MODE_FILTER_DQP_EN    0x10
#define IB_DUMP_MODE_FILTER_SQP_EN    0x20
#define IB_DUMP_MODE_PORT_EN          0x40
#define IB_DUMP_MODE_CLEAR_ALL        0x80
#define IB_DUMP_MODE_MASK             0x7F

struct DumpFilterModeParams {
	U32 dlidStart;
	U32 dlidEnd;
	U32 slidStart;
	U32 slidEnd;
	U32 dgid;
	U32 dgidMask;
	U32 opcode;
	U32 dqpn;
	U32 sqpn;
};

struct ShcaIbdumpCtl {
	U32 port;
	U32 qpNum;
	BOOL enable;
	U32 mode;
	struct DumpFilterModeParams params;
};

#endif
