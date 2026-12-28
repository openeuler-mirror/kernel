/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_ifc_utils.h
 * @author   zhuguangchuan
 * @date     2023.5.25
 * @brief    驱动与管理工具交互协议的结构体和宏定义，包括： ioctl命令相关的结构体和宏、
 *           用户态ibverbs相关的结构体和宏（如果有）等等；
 * @note     创建文件
 */

#ifndef __SHCA_IFC_UTILS_H__
#define __SHCA_IFC_UTILS_H__

#include "shca_types.h"

#define SHCA_CMD_IOCTL_SYNC_CMD _IOWR('M', 1, struct shca_ioctl_sync_cmd)
#define SHCA_CMD_IOCTL_PCIE_SCOPE_CMD _IOWR('M', 2, struct shca_ioctl_sync_cmd)

#define SHCA_CMD_IOCTL_LEN_MAX  25600

struct shca_ioctl_sync_cmd {
	S32	domain;
	U8	bus;
	U8	deviceId:5;
	U8	func:3;
	U8	reserved[2];
	U32	len_req;
	U32	len_resp;
	U64	addr_req;
	U64	addr_resp;
	U64	trace_id;
};

#endif
