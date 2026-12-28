/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2020, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file   hwapi_pcie_proc.h
 * @author hcy
 * @date   2023.02.28
 * @brief  硬件提供的 PCIe 接口
 * @note   重大修改可以放在这里
 */

#ifndef __HWAPI_HOST_PCIE_H__
#define __HWAPI_HOST_PCIE_H__

#include "hwapi/fw/hwapi_fw_global.h"
#include "../shca_ifc_hw.h"

#define HWAPI_HOST_PCIE_VENDOR_ID         PCI_VENDOR_ID_1FF2
#define HWAPI_HOST_PCIE_DEVICE_ID         PCI_DEVICE_ID_FFA1
#define HWAPI_HOST_PCIE_BAR_ID            0
#define HWAPI_HOST_PCIE_MSIX_VECTOR       512
#define HWAPI_HOST_PCIE_MSIX_TABLE_OFFSET 0
#define HWAPI_HOST_PCIE_MSIX_PBA_COUNT    0x2000
#define HWAPI_HOST_PCIE_MSIX_PBA_OFFSET   HWAPI_HOST_PCIE_MSIX_PBA_COUNT
#define HWAPI_HOST_PCIE_REG_START         0x3000
#define HWAPI_HOST_PCIE_UAR_START         0x100000
#define HWAPI_HOST_PCIE_UAR_PAGE_SIZE     0x1000
#define HWAPI_HOST_PCIE_UAR_MMIO_SIZE     (31 * 1024 * 1024)

#define HWAPI_HOST_PCIE_UAR_MAX_PAGES                                          \
	(HWAPI_HOST_PCIE_UAR_MMIO_SIZE / HWAPI_HOST_PCIE_UAR_PAGE_SIZE)

#define HWAPI_HOST_PCIE_MMIO_SIZE                                              \
	(HWAPI_HOST_PCIE_UAR_START + HWAPI_HOST_PCIE_UAR_MMIO_SIZE)

#define HWAPI_HOST_PCIE_IRQ_PAGE       0
#define HWAPI_HOST_PCIE_IRQ_ASYNC      1
#define HWAPI_HOST_PCIE_IRQ_SOFT       2
#define HWAPI_HOST_PCIE_IRQ_CMD_REPLY  3
#define HWAPI_HOST_PCIE_IRQ_DATA_CARRY 4
#define HWAPI_HOST_PCIE_IRQ_COMP_START 5
#define HWAPI_HOST_PCIE_IRQ_MAX        64

#endif
