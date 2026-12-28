/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2020, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file   hwapi_fw_reg.h
 * @author hcy
 * @date   2023.03.15
 * @brief
 * @note   重大修改可以放在这里
 */

#ifndef __HWAPI_FW_REG_H__
#define __HWAPI_FW_REG_H__

#include "hwapi/hwapi_gdma.h"
#include "hwapi/fw/hwapi_fw_irq.h"
#include "shca_fw_reg.h"

#pragma pack(4)

struct HwapiFwRegDmaCtrl {
	U32 hostAddrL;
	U32 hostAddrH;
	U32 ocmAddr;
	U32 len;
	U32 status;
	U32 en;
};

struct HwapiFwEqeCtrl {
	U32 eqid;
	U32 done;
};

#define HWAPI_FW_REG_EQE_SIZE (64)

struct HwapiFwEqeData {
	U8 data[HWAPI_FW_REG_EQE_SIZE];
};

struct HwapiFwEq {
	U32              cfg_cep;
	U32              cfg_cep_rdma;
	U32              rsv_08;
	U32              rsv_0c;
	U32              cfg_cep_cqdma;
	U32              cfg_cep_cqdma_intr;
	U32              rsv_18;
	U32              rsv_1c;
	struct HwapiFwEqeData eqeData;
	U32              softEqn;
	U32              bakEqn;
	U32              soft_eq_cfg_eqid0;
	U32              soft_eq_cfg_eqid1;
};

union shcaFwConfMc {
	U32 val;
	struct {
		U32 opcode : 3;
		U32 rwFlag : 1;
		U32 McGid : 8;
		U32 reserved1 : 20;
	} reg;
};

union shcaFwMcCfgProc {
	U32 val;
	struct {
		U32 qpn : 24;
		U32 reserved : 7;
		U32 valid : 1;
	} reg;
};

struct HwapiFwMc {
	U32               mode;
	union shcaFwConfMc    mcConf;
	union shcaFwMcCfgProc mcData[128];
};

#define HWAPI_REG_RSVD_CMD       (0x10)
#define HWAPI_REG_OFFSET_GDMA    (0x2000)
#define HWAPI_REG_OFFSET_CTX_CTL (0x118000)
#define HWAPI_REG_OFFSET_ICM     (0x1000)
#define HWAPI_REG_OFFSET_EQ      (0x23800)
#define HWAPI_REG_PAD_LEN_CMD_DMA                                                                           \
	(HWAPI_REG_OFFSET_GDMA - HWAPI_REG_RSVD_CMD - sizeof(struct HwapiFwRegDmaCtrl) * 2 - sizeof(struct HwapiFwRegIrq) \
	- sizeof(struct HwapiFwMc))

#define HWAPI_REG_PAD_LEN_GDMA (HWAPI_REG_OFFSET_CTX_CTL - sizeof(struct GDma0))
#define HWAPI_REG_PAD_LEN_CTX  (HWAPI_REG_OFFSET_ICM - sizeof(struct ShcaContextCtlReg))
#define HWAPI_REG_PAD_LEN_ICM  (HWAPI_REG_OFFSET_EQ - sizeof(struct ShcaIcmReg))

struct HwapiFwReg {
	U8                  cmd[HWAPI_REG_RSVD_CMD];
	struct HwapiFwRegDmaCtrl dmaR;
	struct HwapiFwRegDmaCtrl dmaW;
	struct HwapiFwRegIrq     irq;
	struct HwapiFwMc         mcgrp;
	U8                  cmdDmaPad[HWAPI_REG_PAD_LEN_CMD_DMA];

	struct GDma0 gdma;
	U8      gdmaPad[HWAPI_REG_PAD_LEN_GDMA];

	struct ShcaContextCtlReg ctx;
	U8                  ctxPad[HWAPI_REG_PAD_LEN_CTX];
	struct ShcaIcmReg        icm;
	U8                  icmPad[HWAPI_REG_PAD_LEN_ICM];

	struct HwapiFwEq eq;
};

#define HWAPI_FW_REG_PCIE_PROC_OFFSET 0
#define HWAPI_FW_REG_CPU_IO_OFFSET    (HWAPI_FW_PCIE_MMIO_SIZE)

#pragma pack()

#endif
