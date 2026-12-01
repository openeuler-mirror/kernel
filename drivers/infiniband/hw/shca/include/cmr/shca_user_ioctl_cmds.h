/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file   : shca_user_ioctl_cmds.h
 * @author : wangbing
 * @date   : 2023年4月17日
 * @brief  : 用户ioctl命令结构定义
 * @note   : 创建文件
 */

#ifndef SHCA_USER_IOCTL_CMDS_H
#define SHCA_USER_IOCTL_CMDS_H

#include <rdma/ib_user_ioctl_cmds.h>

enum shca_ib_uapi_uar_alloc_type {
	SHCA_IB_UAPI_UAR_ALLOC_TYPE_FWB = 0x0,
	SHCA_IB_UAPI_UAR_ALLOC_TYPE_NO_FWB = 0x1,
};

enum shca_ib_uar_alloc_attrs {
	SHCA_IB_ATTR_UAR_OBJ_ALLOC_HANDLE = (1U << UVERBS_ID_NS_SHIFT),
	SHCA_IB_ATTR_UAR_OBJ_ALLOC_TYPE,
	SHCA_IB_ATTR_UAR_OBJ_ALLOC_MMAP_OFFSET,
	SHCA_IB_ATTR_UAR_OBJ_ALLOC_MMAP_LENGTH,
	SHCA_IB_ATTR_UAR_OBJ_ALLOC_PAGE_ID,
};

enum shca_ib_uar_obj_destroy_attrs {
	SHCA_IB_ATTR_UAR_OBJ_DESTROY_HANDLE = (1U << UVERBS_ID_NS_SHIFT),
};

enum shca_ib_uar_obj_methods {
	SHCA_IB_METHOD_UAR_OBJ_ALLOC = (1U << UVERBS_ID_NS_SHIFT),
	SHCA_IB_METHOD_UAR_OBJ_DESTROY,
};
enum shca_ib_objects {
	SHCA_IB_OBJECT_UAR = (1U << UVERBS_ID_NS_SHIFT),
};

#endif
