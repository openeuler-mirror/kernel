/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2020, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file   hwapi_fw_global.h
 * @author hcy
 * @date   2023.03.03
 * @brief  硬件提供给固件的接口
 * @note   重大修改可以放在这里
 */

#ifndef __HWAPI_FW_GLOBAL_H__
#define __HWAPI_FW_GLOBAL_H__

#define HWAPI_FW_REG_BASE_ADDR  (0xF8010000)
#define HWAPI_FW_SRAM_BASE_ADDR (0xF9010000)
#define HWAPI_FW_IRQ_COUNT      9
#define HWAPI_FW_IRQ_START      60

#define HWAPI_FW_PCIE_MMIO_SIZE   (4 * 1024 * 1024)
#define HWAPI_FW_REG_MMIO_SIZE    (2 * 1024 * 1024)

#define HWAPI_FW_MMIO_SIZE       (HWAPI_FW_PCIE_MMIO_SIZE + HWAPI_FW_REG_MMIO_SIZE)

#define HWAPI_FW_BAR0_BASE_ADDR  HWAPI_FW_REG_BASE_ADDR
#define HWAPI_FW_REG0_BASE_ADDR  (HWAPI_FW_BAR0_BASE_ADDR + HWAPI_FW_PCIE_MMIO_SIZE)

#endif
