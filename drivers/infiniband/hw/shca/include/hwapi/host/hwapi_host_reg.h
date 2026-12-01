/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2020, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file   hwapi_host_reg.h
 * @author hcy
 * @date   2023.03.15
 * @brief
 * @note   重大修改可以放在这里
 */

#ifndef __HWAPI_HOST_REG_H__
#define __HWAPI_HOST_REG_H__

#include "hwapi/hwapi_pcie_proc.h"
#include "shca_fw_reg.h"
#include "shca_ifc_hw.h"

#define HWAPI_HOST_FWB_CNT_PER_PAGE (8)
#define HWAPI_HOST_FWB_SIZE         (256)
#define HWAPI_HOST_FWB_START        (2048)

struct HwapiHostRegCmd {
	U32 addrL;
	U32 addrH;
	U32 cmdEn;
	U32 cmdDone;
};

struct HwapiPcieProcReg {
	struct shca_pci_bar_reg pciReg;
};

union HwapiHostFwb {
	U64 dbVal;
	U8  wqe[HWAPI_HOST_FWB_SIZE];
};

struct HwapiHostUarPage {
	U8             reserved1[0x20];
	U64            cqDbVal;
	U8             reserved2[0x20];
	U32            eqDbVal;
	U8             reserved3[0x7B4];
	union HwapiHostFwb fwb[HWAPI_HOST_FWB_CNT_PER_PAGE];
};

struct HwapiHostUars {
	U8                 pad[HWAPI_HOST_PCIE_UAR_START];
	struct HwapiHostUarPage uars[HWAPI_HOST_PCIE_UAR_MAX_PAGES];
};

#endif
