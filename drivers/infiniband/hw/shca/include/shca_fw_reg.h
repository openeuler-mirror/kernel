/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @autour	maze1
 * @date	2023.06.02
 * @file	shca_fw_reg.h
 * @brief   固件侧寄存器定义
 * @note	新增文件
 *
 */

#ifndef __SHCA_FW_REG_H__
#define __SHCA_FW_REG_H__

#include "shca_types.h"
#include "hwapi/fw/hwapi_fw_global.h"

#ifdef SHCA_SUPPORT_SIM

#define SHCA_BAR0_BASE_ADDR                    HWAPI_FW_BAR0_BASE_ADDR
#define SHCA_BAR0_TOP_CFG_BASE_ADDR            (HWAPI_FW_BAR0_BASE_ADDR + 0x4000)

#define SIM_PERIPHERAL_REG_BASE                HWAPI_FW_REG0_BASE_ADDR
#define SHCA_CONTEXT_DATA_REG_BASE_ADDR        HWAPI_FW_SRAM_BASE_ADDR

#define SHCA_CQDMA_BAR0_OFFSET                 (0x3000)
#define SHCA_CQDMA_BAR0_ADDR                   (SHCA_BAR0_BASE_ADDR + SHCA_CQDMA_BAR0_OFFSET)
#define CQDMA_REG_BASE_OFFSET                  (0)
#define CQDMA_REG_BASE                         (SIM_PERIPHERAL_REG_BASE + CQDMA_REG_BASE_OFFSET)
#define GDMA_REG_BASE_OFFSET                   (0x2000)
#define GDMA_REG_BASE                          (SIM_PERIPHERAL_REG_BASE + GDMA_REG_BASE_OFFSET)
#define FLASH_REG_BASE_OFFSET                   (0x10000)
#define FLASH_REG_BASE                          (SIM_PERIPHERAL_REG_BASE + FLASH_REG_BASE_OFFSET)
#define SHCA_CONTEXT_CONFIG_REG_BASE_OFFSET    (0x11A000)
#define SHCA_CONTEXT_CONFIG_REG_BASE_ADDR      (SIM_PERIPHERAL_REG_BASE + SHCA_CONTEXT_CONFIG_REG_BASE_OFFSET)
#define SHCA_CONTEXT_CONFIG_REG_ADDR            SHCA_CONTEXT_CONFIG_REG_BASE_ADDR
#define SHCA_ICM_REG_BASE_OFFSET               (0x11B000)
#define SHCA_ICM_REG_BASE_ADDR                 (SIM_PERIPHERAL_REG_BASE + SHCA_ICM_REG_BASE_OFFSET)
#define SHCA_TX_DB_REG_BASE_OFFSET             (0x11C000)
#define SHCA_TX_DB_REG_BASE_ADDR               (SIM_PERIPHERAL_REG_BASE + SHCA_TX_DB_REG_BASE_OFFSET)
#define RDMA_TX_WQE_REG_BASE_ADDR              (SHCA_TX_DB_REG_BASE_ADDR + 0x10000)
#define SHCA_RDMA_VA2PA_CFG                    (RDMA_TX_WQE_REG_BASE_ADDR + 0x10000)
#define RDMA_RXTX_TOP_BASE_OFFSET              (0x13A000)
#define RDMA_RXTX_TOP_BASE_ADDR                (SIM_PERIPHERAL_REG_BASE + RDMA_RXTX_TOP_BASE_OFFSET)
#define SHCA_RDMA_CQC_CACHE_CFG                (SIM_PERIPHERAL_REG_BASE + 0x13A400)
#define SHCA_RDMA_SRQC_CACHE_CFG               (SIM_PERIPHERAL_REG_BASE + 0x13A800)
#define SHCA_RDMA_CACHE_DMA_ARB_CFG            (SIM_PERIPHERAL_REG_BASE + 0x13AC00)
#define SHCA_RDMA_TXRX_COM_CFG                 (SIM_PERIPHERAL_REG_BASE + 0x13B000)
#define SHCA_RDMA_IRBK_CACHE                   (SIM_PERIPHERAL_REG_BASE + 0x13B400)
#define SHCA_RDMA_CQEQ_CFG                     (SIM_PERIPHERAL_REG_BASE + 0x13B800)
#define SHCA_RDMA_SSNT_CACHE                   (SIM_PERIPHERAL_REG_BASE + 0x13BC00)
#define SHCA_RDMA_RESP_CACHE                   (SIM_PERIPHERAL_REG_BASE + 0x13C000)
#define SHCA_RDMA_RX_ACK_PROC_CFG              (SIM_PERIPHERAL_REG_BASE + 0x13C400)
#define SHCA_RDMA_RX_PRE_PROC_CFG              (SIM_PERIPHERAL_REG_BASE + 0x13C800)
#define SHCA_RDMA_ACK_TIMEOUT_PROC             (SIM_PERIPHERAL_REG_BASE + 0x13CC00)
#define SHCA_RDMA_TX_ENG_CFG                   (SIM_PERIPHERAL_REG_BASE + 0x13D000)
#define SHCA_RDMA_TXRX_DMA_ARB_CFG             (SIM_PERIPHERAL_REG_BASE + 0x13D400)
#define SHCA_RDMA_TXRX_ICM_ARB_CFG             (SIM_PERIPHERAL_REG_BASE + 0x13D800)
#define SHCA_RDMA_QPC_CFG                      (SIM_PERIPHERAL_REG_BASE + 0x13DC00)
#define SHCA_RDMA_RX_DMA_CFG                   (SIM_PERIPHERAL_REG_BASE + 0x13E000)
#define SHCA_PCIE_TX_NP_PROC_REGS              (SIM_PERIPHERAL_REG_BASE + 0x13E400)

#define RDMA_ICM_CFG_INCRE_SSNT_EN_REG         (SHCA_RDMA_VA2PA_CFG)
#define RDMA_ICM_CFG_ATMO_BASE_ADDR_REG        (SHCA_RDMA_VA2PA_CFG)
#define RDMA_TXRX_COM_CFG_CACHELINE_EN_REG     (SHCA_RDMA_TXRX_COM_CFG)
#define RDMA_TMO_CFG_CACHELINE_EN_REG          (SHCA_RDMA_ACK_TIMEOUT_PROC)

#define SHCA_EQ_REG_BASE_ADDR                  RDMA_RXTX_TOP_BASE_ADDR

#define SHCA_RDMA_TXRX_DMA_ARB_CFG_ATOMIC_ENDIAN (RDMA_RXTX_TOP_BASE_ADDR + 0x1000)
#define SHCA_RDMA_ACK_TMO_ACK_TP               (RDMA_RXTX_TOP_BASE_ADDR + 0x1000)
#define SHCA_RDMA_TMO_MONITOR_QP_NUM           (RDMA_RXTX_TOP_BASE_ADDR + 0x1014)
#define SHCA_RDMA_ACK_TMO_FPT_SET              (RDMA_RXTX_TOP_BASE_ADDR + 0x102C)
#define RDMA_TXRX_RECEIVE_INLINE_ADDR          (RDMA_RXTX_TOP_BASE_ADDR + 0x1004)

#define DLINK_X4_TX_BASE_OFFSET                (0x145000)
#define DLINK_X4_TX_REG_BASE                   (SIM_PERIPHERAL_REG_BASE + DLINK_X4_TX_BASE_OFFSET)
#define PCIE_PROC_REG_BASE_OFFSET              (0x140000)
#define PCIE_PROC_REG_BASE                     (SIM_PERIPHERAL_REG_BASE + PCIE_PROC_REG_BASE_OFFSET)
#define PCIE_SYS_REG_BASE_OFFSET               (0x14A000)
#define PCIE_SYS_REG_BASE                      (SIM_PERIPHERAL_REG_BASE + PCIE_SYS_REG_BASE_OFFSET)
#define DP_REG_BASE_OFFSET                     (0x14C000)
#define DP_REG_BASE                            (SIM_PERIPHERAL_REG_BASE + DP_REG_BASE_OFFSET)
#define DP_INT_REG_BASE                        ((DP_REG_BASE) + 0x0)
#define DP_TX_REG_BASE                         ((DP_REG_BASE) + 0x10000)
#define DP_RX_REG_BASE                         ((DP_REG_BASE) + 0x20000)
#define DP_PP_REG_BASE                         ((DP_REG_BASE) + 0x30000)
#define SHCA_PKEY_TABLE_BASE_ADDR              (0x80650000)
#define RDMA_TXRX_PORT_LID_REG_BASE_OFFSET     (0x14D000)
#define RDMA_TXRX_PORT_LID_REG_BASE            (SIM_PERIPHERAL_REG_BASE + RDMA_TXRX_PORT_LID_REG_BASE_OFFSET)

#define RDMA_TXRX_PORT_GID_REG_BASE_OFFSET (0x14D010)
#define RDMA_TXRX_PORT_GID_REG_BASE        (SIM_PERIPHERAL_REG_BASE + RDMA_TXRX_PORT_GID_REG_BASE_OFFSET)

#define SHCA_PFSWRST_REG_ADDR                           (SIM_PERIPHERAL_REG_BASE + 0x14DF8c)

#define SHCA_PCS_RX_LANE_0_LOCK_REG_ADDR                (SIM_PERIPHERAL_REG_BASE + 0x14DF90)

#define SHCA_PCS_RX_LANE_1_LOCK_REG_ADDR                (SIM_PERIPHERAL_REG_BASE + 0x14DF94)

#define SHCA_PCS_RX_LANE_2_LOCK_REG_ADDR                (SIM_PERIPHERAL_REG_BASE + 0x14DF98)

#define SHCA_PCS_RX_LANE_3_LOCK_REG_ADDR                (SIM_PERIPHERAL_REG_BASE + 0x14DF9C)

#define SHCA_PCS_RX_LANE_0_SYM_CE_CNT_REG_ADDR          (SIM_PERIPHERAL_REG_BASE + 0x14DFA0)

#define SHCA_PCS_RX_LANE_1_SYM_CE_CNT_REG_ADDR          (SIM_PERIPHERAL_REG_BASE + 0x14DFA4)

#define SHCA_PCS_RX_LANE_2_SYM_CE_CNT_REG_ADDR          (SIM_PERIPHERAL_REG_BASE + 0x14DFA8)

#define SHCA_PCS_RX_LANE_3_SYM_CE_CNT_REG_ADDR          (SIM_PERIPHERAL_REG_BASE + 0x14DFAC)

#define SHCA_PCS_RX_LANE_0_SYM_SUM_L_CNT_REG_ADDR       (SIM_PERIPHERAL_REG_BASE + 0x14DFB0)

#define SHCA_PCS_RX_LANE_1_SYM_SUM_L_CNT_REG_ADDR       (SIM_PERIPHERAL_REG_BASE + 0x14DFB4)

#define SHCA_PCS_RX_LANE_2_SYM_SUM_L_CNT_REG_ADDR       (SIM_PERIPHERAL_REG_BASE + 0x14DFB8)

#define SHCA_PCS_RX_LANE_3_SYM_SUM_L_CNT_REG_ADDR       (SIM_PERIPHERAL_REG_BASE + 0x14DFBC)

#define SHCA_PCS_RX_LANE_0_SYM_SUM_H_CNT_REG_ADDR       (SIM_PERIPHERAL_REG_BASE + 0x14DFC0)

#define SHCA_PCS_RX_LANE_1_SYM_SUM_H_CNT_REG_ADDR       (SIM_PERIPHERAL_REG_BASE + 0x14DFC4)

#define SHCA_PCS_RX_LANE_2_SYM_SUM_H_CNT_REG_ADDR       (SIM_PERIPHERAL_REG_BASE + 0x14DFC8)

#define SHCA_PCS_RX_LANE_3_SYM_SUM_H_CNT_REG_ADDR       (SIM_PERIPHERAL_REG_BASE + 0x14DFCC)

#define SHCA_PCS_MAC_INT_STATUS_REG_ADDR                (SIM_PERIPHERAL_REG_BASE + 0x14DFD0)

#define SHCA_PCS_MAC_EQ_LANE_MONITOR_SPD_REG_ADDR       (SIM_PERIPHERAL_REG_BASE + 0x14DFD4)

#define SHCA_PCS_MAC_EQ_COM_RD_EN_REG_ADDR              (SIM_PERIPHERAL_REG_BASE + 0x14DFD8)

#define SHCA_PCS_MAC_ALIGN_DESKEW_OBS_REG_ADDR          (SIM_PERIPHERAL_REG_BASE + 0x14DFDC)

#define SHCA_IB_LINK_RX_REG_ADDR                        (SIM_PERIPHERAL_REG_BASE + 0x14DFE0)

#define SHCA_PCS_MAC_PATH_EN_REG_ADDR                   (SIM_PERIPHERAL_REG_BASE + 0x14DFE4)

#define SHCA_PCS_LINK_SPEED_ACTIVE_REG_ADDR             (SIM_PERIPHERAL_REG_BASE + 0x14DFE8)

#define SHCA_PCS_LINK_SPEED_EXT_ACTIVE_REG_ADDR         (SIM_PERIPHERAL_REG_BASE + 0x14DFEC)

#define SHCA_SOC_CTRL_BL_ADDR                           (SIM_PERIPHERAL_REG_BASE + 0x14DFF0)

#define SHCA_SOC_CTRL_PT_ADDR                           (SIM_PERIPHERAL_REG_BASE + 0x14DFF4)

#define SHCA_SOC_CTRL_OS_ADDR                           (SIM_PERIPHERAL_REG_BASE + 0x14DFF8)

#define SHCA_SOC_CTRL_SBR_ADDR                          (SIM_PERIPHERAL_REG_BASE + 0x14DFFC)

#define RDMA_TXRX_PORT_STATE_REG_BASE_OFFSET   (0x14E000)
#define RDMA_TXRX_PORT_STATE_REG_BASE          (SIM_PERIPHERAL_REG_BASE + RDMA_TXRX_PORT_STATE_REG_BASE_OFFSET)

#define RDMA_WQE_PROC_CFG_BASE_ADDR            (0x14E000)
#define SHCA_RDMA_SIGNATURE                    (RDMA_WQE_PROC_CFG_BASE_ADDR + 0x88)
#define SHCA_SOC_CTRL_BL_ADDR            (SIM_PERIPHERAL_REG_BASE + 0x14DFF0)
#define SHCA_SOC_CTRL_PT_ADDR            (SIM_PERIPHERAL_REG_BASE + 0x14DFF4)
#define SHCA_SOC_CTRL_OS_ADDR            (SIM_PERIPHERAL_REG_BASE + 0x14DFF8)
#define SHCA_SOC_CTRL_SBR_ADDR           (SIM_PERIPHERAL_REG_BASE + 0x14DFFC)

#define SHCA_WDT_REG_BASE_ADDR                 (0x80000000)
#define SW_RESET_REG_BASE_ADDR                 (0x80800000)

#define SHCA_TOP_CRG_BASE_ADDR                 (0x14C100)
#define SHCA_TOP_STS2_PROCESS                  (SHCA_TOP_CRG_BASE_ADDR + 0x140)
#define SHCA_TOP_GLB_RST_CFG                   (SHCA_TOP_CRG_BASE_ADDR + 0x208)
#define SHCA_TOP_RST_INBAND_N_CNT              (SHCA_TOP_CRG_BASE_ADDR + 0x1e8)
#define SHCA_TOP_RST_FLR_REQ_CNT               (SHCA_TOP_CRG_BASE_ADDR + 0x1ec)
#define SHCA_TOP_RST_ARM_JTAG_CNT              (SHCA_TOP_CRG_BASE_ADDR + 0x1f0)
#define SHCA_TOP_SDB_RST_CNT                   (SHCA_TOP_CRG_BASE_ADDR + 0x1f4)
#define SHCA_TOP_PCIE_PERST_CNT                (SHCA_TOP_CRG_BASE_ADDR + 0x1f8)
#define SHCA_TOP_PF_SW_RST_TASK_CNT            (SHCA_TOP_CRG_BASE_ADDR + 0x1fc)
#define SHCA_TOP_GLB_RST_CHIP_CNT              (SHCA_TOP_CRG_BASE_ADDR + 0x200)
#define SHCA_TOP_RST_CNT_CLR                   (SHCA_TOP_CRG_BASE_ADDR + 0x1e4)
#define SHCA_TOP_PCIE_PERST_STS1               (SHCA_TOP_CRG_BASE_ADDR + 0x190)
#define SHCA_TOP_PERST_ALL_CHIP                (SHCA_TOP_CRG_BASE_ADDR + 0x210)

#define DBI_RO_WR_EN                           (0x14C300)
#define PCIESYS_R5_READY_STATUS                (0x14C400)
#define SHCA_TX_P_PROC_BASE_ADDR
#else
#define SHCA_BAR0_TOP_CFG_BASE_ADDR            (0x80801000)
#define PCIE_PROC_REG_BASE                     (0x80500000)
#define SHCA_TX_P_PROC_BASE_ADDR               (0x80502000)
#define SHCA_PCIE_TX_NP_PROC_REGS              (0x80504000)
#define SHCA_CQDMA_BAR0_ADDR                   (0x80506000)
#define CQDMA_REG_BASE                         (0x80506000)

#define PCIE_SYS_REG_BASE                      (0x81000000)
#define SHCA_PCIE_CTRL_REG                     (0x81002000)
#define SHCA_PCIE_LTSSM_TRACE                  (0x81004000)
#define SHCA_PCIE_REG                          (0x81040000)
#define SHCA_PCIE_PCS                          (0x81070000)
#define SHCA_PCIE_PMA                          (0x81100000)
#define SHCA_PCIE_PF1_4K                       (0x83400000)
#define DBI_RO_WR_EN                           (PCIE_SYS_REG_BASE + 0x08BC)
#define PCIESYS_R5_READY_STATUS                (PCIE_SYS_REG_BASE + 0x0344)
#define PCIE_SYS_ATOMIC_CAP_REG                (PCIE_SYS_REG_BASE + 0x0098)

#define SHCA_RDMA_BAR0_CFG                     (0x80690000)
#define SHCA_RDMA_BAR1_CFG                     (0x80610000)
#define SHCA_RDMA_CACHE_DMA_ARB_CFG            (0x806A0000)
#define SHCA_RDMA_CQC_CACHE_CFG                (0x806C0000)
#define SHCA_RDMA_CQEQ_CFG                     (0x80650000)
#define SHCA_TX_DB_REG_BASE_ADDR               (0x80600000)
#define SHCA_RDMA_IRBK_CACHE                   (0x80670000)
#define SHCA_RDMA_QPC_CFG                      (0x806D0000)
#define SHCA_RDMA_RESP_CACHE                   (0x80678000)
#define SHCA_RDMA_RX_ACK_PROC_CFG              (0x80638000)
#define SHCA_RDMA_RX_DMA_CFG                   (0x80688000)
#define SHCA_RDMA_RX_PRE_PROC_CFG              (0x80630000)
#define SHCA_RDMA_SRQC_CACHE_CFG               (0x806C4000)
#define SHCA_RDMA_SSNT_CACHE                   (0x80674000)
#define SHCA_RDMA_ACK_TIMEOUT_PROC             (0x80668000)
#define SHCA_RDMA_TX_ENG_CFG                   (0x80640000)
#define SHCA_RDMA_TXRX_COM_CFG                 (0x80660000)
#define SHCA_RDMA_TXRX_DMA_ARB_CFG             (0x80680000)
#define SHCA_RDMA_TXRX_ICM_ARB_CFG             (0x8067C000)
#define SHCA_RDMA_VA2PA_CFG                    (0x806B0000)
#define RDMA_WQE_PROC_CFG_BASE_ADDR            (0x80620000)
#define SHCA_RDMA_SIGNATURE                    (RDMA_WQE_PROC_CFG_BASE_ADDR + 0x88)

#define GDMA_REG_BASE                          (0xBE500000)
#define SHCA_ICM_REG_BASE_ADDR                 (SHCA_RDMA_VA2PA_CFG + 0x1000)
#define SHCA_CONTEXT_CONFIG_REG_BASE_ADDR      (SHCA_RDMA_QPC_CFG)
#define SHCA_CONTEXT_CONFIG_REG_ADDR           (SHCA_CONTEXT_CONFIG_REG_BASE_ADDR + 0x80)
#define SHCA_CONTEXT_DATA_REG_BASE_ADDR        (0x806E0000)
#define SHCA_RDMA_TXRX_DMA_ARB_CFG_ATOMIC_ENDIAN (SHCA_RDMA_TXRX_DMA_ARB_CFG + 0x1000)
#define SHCA_RDMA_ACK_TMO_ACK_TP               (SHCA_RDMA_ACK_TIMEOUT_PROC + 0x1000)
#define SHCA_RDMA_TMO_MONITOR_QP_NUM           (SHCA_RDMA_ACK_TIMEOUT_PROC + 0x1014)
#define SHCA_RDMA_ACK_TMO_FPT_SET              (SHCA_RDMA_VA2PA_CFG + 0x102C)
#define RDMA_TXRX_RECEIVE_INLINE_ADDR          (SHCA_RDMA_RX_PRE_PROC_CFG + 0x1004)
#define RDMA_TXRX_FPGA_TIME_SYNC               (SHCA_RDMA_TXRX_COM_CFG + 0x2000)
#define RDMA_ICM_CFG_INCRE_SSNT_EN_REG         (SHCA_RDMA_VA2PA_CFG + 0x1024)
#define RDMA_ICM_CFG_ATMO_BASE_ADDR_REG        (SHCA_RDMA_VA2PA_CFG + 0x1020)
#define RDMA_TXRX_COM_CFG_CACHELINE_EN_REG     (SHCA_RDMA_TXRX_COM_CFG + 0x0808)
#define RDMA_TMO_CFG_CACHELINE_EN_REG          (SHCA_RDMA_ACK_TIMEOUT_PROC + 0x1000)

#define SHCA_RDMA_TX_DB_PROC_CFG_DESTROY_QP_TIMEOUT_REG   (SHCA_TX_DB_REG_BASE_ADDR + 0x1468)

#define RDMA_TX_WQE_REG_BASE_ADDR              (0x80610000)
#define RDMA_CACHE_REG_BASE_ADDR               (0x80620000)
#define RDMA_RXTX_TOP_BASE_ADDR                (0x80640000)
#define SHCA_EQ_REG_BASE_ADDR                  (0x80610000)

#define DLINK_X4_TX_REG_BASE                   (0x80100000)
#define SHCA_TOP_CFG_BASE_ADDR                 (0xB8000000)
#define RST_INBAND_N_CNT                       (0x1e8)
#define RST_FLR_REQ_CNT                        (0x1ec)
#define RST_ARM_JTAG_CNT                       (0x1f0)
#define SDB_RST_CNT                            (0x1f4)
#define PCIE_PERST_CNT                         (0x1f8)
#define PF_SW_RST_TASK_CNT                     (0x1fc)
#define GLB_RST_CHIP_CNT                       (0x200)
#define RST_CNT_CLR                            (0x1e4)

#define SHCA_PCS_BASE_ADDR                          (0x80300000)

#define SHCA_PCS_RX_LANE_0_BASE_ADDR                (SHCA_PCS_BASE_ADDR + 0x9000)

#define SHCA_PCS_RX_LANE_1_BASE_ADDR                (SHCA_PCS_BASE_ADDR + 0x9800)

#define SHCA_PCS_RX_LANE_2_BASE_ADDR                (SHCA_PCS_BASE_ADDR + 0xA000)

#define SHCA_PCS_RX_LANE_3_BASE_ADDR                (SHCA_PCS_BASE_ADDR + 0xA800)

#define SHCA_RS_ASL_LANE_LOCK_OFFSET                (0xC4)
#define SHCA_PCS_RX_LANE_0_LOCK_REG_ADDR            (SHCA_PCS_RX_LANE_0_BASE_ADDR + SHCA_RS_ASL_LANE_LOCK_OFFSET)

#define SHCA_PCS_RX_LANE_1_LOCK_REG_ADDR            (SHCA_PCS_RX_LANE_1_BASE_ADDR + SHCA_RS_ASL_LANE_LOCK_OFFSET)

#define SHCA_PCS_RX_LANE_2_LOCK_REG_ADDR            (SHCA_PCS_RX_LANE_2_BASE_ADDR + SHCA_RS_ASL_LANE_LOCK_OFFSET)

#define SHCA_PCS_RX_LANE_3_LOCK_REG_ADDR            (SHCA_PCS_RX_LANE_3_BASE_ADDR + SHCA_RS_ASL_LANE_LOCK_OFFSET)

#define SHCA_RS_LANE_SYM_CE_CNT_OFFSET              (0x34)

#define SHCA_PCS_RX_LANE_0_SYM_CE_CNT_REG_ADDR      (SHCA_PCS_RX_LANE_0_BASE_ADDR + SHCA_RS_LANE_SYM_CE_CNT_OFFSET)

#define SHCA_PCS_RX_LANE_1_SYM_CE_CNT_REG_ADDR      (SHCA_PCS_RX_LANE_1_BASE_ADDR + SHCA_RS_LANE_SYM_CE_CNT_OFFSET)

#define SHCA_PCS_RX_LANE_2_SYM_CE_CNT_REG_ADDR      (SHCA_PCS_RX_LANE_2_BASE_ADDR + SHCA_RS_LANE_SYM_CE_CNT_OFFSET)

#define SHCA_PCS_RX_LANE_3_SYM_CE_CNT_REG_ADDR      (SHCA_PCS_RX_LANE_3_BASE_ADDR + SHCA_RS_LANE_SYM_CE_CNT_OFFSET)

#define SHCA_RS_LANE_SYM_SUM_L_CNT_OFFSET           (0x38)

#define SHCA_PCS_RX_LANE_0_SYM_SUM_L_CNT_REG_ADDR   (SHCA_PCS_RX_LANE_0_BASE_ADDR + SHCA_RS_LANE_SYM_SUM_L_CNT_OFFSET)

#define SHCA_PCS_RX_LANE_1_SYM_SUM_L_CNT_REG_ADDR   (SHCA_PCS_RX_LANE_1_BASE_ADDR + SHCA_RS_LANE_SYM_SUM_L_CNT_OFFSET)

#define SHCA_PCS_RX_LANE_2_SYM_SUM_L_CNT_REG_ADDR   (SHCA_PCS_RX_LANE_2_BASE_ADDR + SHCA_RS_LANE_SYM_SUM_L_CNT_OFFSET)

#define SHCA_PCS_RX_LANE_3_SYM_SUM_L_CNT_REG_ADDR   (SHCA_PCS_RX_LANE_3_BASE_ADDR + SHCA_RS_LANE_SYM_SUM_L_CNT_OFFSET)

#define SHCA_RS_LANE_SYM_SUM_H_CNT_OFFSET           (0x3C)

#define SHCA_PCS_RX_LANE_0_SYM_SUM_H_CNT_REG_ADDR   (SHCA_PCS_RX_LANE_0_BASE_ADDR + SHCA_RS_LANE_SYM_SUM_H_CNT_OFFSET)

#define SHCA_PCS_RX_LANE_1_SYM_SUM_H_CNT_REG_ADDR   (SHCA_PCS_RX_LANE_1_BASE_ADDR + SHCA_RS_LANE_SYM_SUM_H_CNT_OFFSET)

#define SHCA_PCS_RX_LANE_2_SYM_SUM_H_CNT_REG_ADDR   (SHCA_PCS_RX_LANE_2_BASE_ADDR + SHCA_RS_LANE_SYM_SUM_H_CNT_OFFSET)

#define SHCA_PCS_RX_LANE_3_SYM_SUM_H_CNT_REG_ADDR   (SHCA_PCS_RX_LANE_3_BASE_ADDR + SHCA_RS_LANE_SYM_SUM_H_CNT_OFFSET)

#define SHCA_PCS_MAC_INT_STATUS_REG_ADDR            (SHCA_PCS_BASE_ADDR + 0x10BC)

#define SHCA_PCS_MAC_EQ_LANE_MONITOR_SPD_REG_ADDR   (SHCA_PCS_BASE_ADDR + 0x1E58)

#define SHCA_PCS_MAC_EQ_COM_RD_EN_REG_ADDR          (SHCA_PCS_BASE_ADDR + 0x1804)

#define SHCA_PCS_MAC_ALIGN_DESKEW_OBS_REG_ADDR      (SHCA_PCS_BASE_ADDR + 0x16BC)

#define SHCA_PCS_MAC_PATH_EN_REG_ADDR               (SHCA_PCS_BASE_ADDR + 0x1064)

#define SHCA_PCS_LINK_SPEED_ACTIVE_REG_ADDR         (SHCA_PCS_BASE_ADDR + 0x1044)

#define SHCA_PCS_LINK_SPEED_EXT_ACTIVE_REG_ADDR     (SHCA_PCS_BASE_ADDR + 0x1048)

#define SHCA_IB_LINK_RX_REG_ADDR                    (0x80102000)


#define SHCA_PFSWRST_REG_ADDR                       (SHCA_TOP_CFG_BASE_ADDR + 0x1300)

#define SHCA_SOC_CTRL_BASE_ADDR                     (0xBE1004D0)

#define SHCA_SOC_CTRL_BL_ADDR                       (SHCA_SOC_CTRL_BASE_ADDR + 0x0)

#define SHCA_SOC_CTRL_PT_ADDR                       (SHCA_SOC_CTRL_BASE_ADDR + 0x4)

#define SHCA_SOC_CTRL_OS_ADDR                       (SHCA_SOC_CTRL_BASE_ADDR + 0x8)

#define SHCA_SOC_CTRL_SBR_ADDR                      (SHCA_SOC_CTRL_BASE_ADDR + 0xC)

#define SHCA_LINK_TX_REG                       (0x80100000)
#define SHCA_LINK_RX_REG                       (0x80102000)

#define DP_REG_BASE                            (0x80200000)
#define DP_INT_REG_BASE                        ((DP_REG_BASE) + 0x0)
#define DP_TX_REG_BASE                         ((DP_REG_BASE) + 0x10000)
#define DP_RX_REG_BASE                         ((DP_REG_BASE) + 0x20000)
#define DP_PP_REG_BASE                         ((DP_REG_BASE) + 0x30000)

#define SHCA_TOP_CRG_BASE_ADDR                 (0xB8000000)
#define SHCA_TOP_CFG_REG                       (0x80800000)

#define SHCA_TOP_STS2_PROCESS                  (SHCA_TOP_CRG_BASE_ADDR + 0x140)
#define SHCA_TOP_RST_INBAND_N_CNT              (SHCA_TOP_CRG_BASE_ADDR + 0x1e8)
#define SHCA_TOP_RST_FLR_REQ_CNT               (SHCA_TOP_CRG_BASE_ADDR + 0x1ec)
#define SHCA_TOP_RST_ARM_JTAG_CNT              (SHCA_TOP_CRG_BASE_ADDR + 0x1f0)
#define SHCA_TOP_SDB_RST_CNT                   (SHCA_TOP_CRG_BASE_ADDR + 0x1f4)
#define SHCA_TOP_PCIE_PERST_CNT                (SHCA_TOP_CRG_BASE_ADDR + 0x1f8)
#define SHCA_TOP_PF_SW_RST_TASK_CNT            (SHCA_TOP_CRG_BASE_ADDR + 0x1fc)
#define SHCA_TOP_GLB_RST_CHIP_CNT              (SHCA_TOP_CRG_BASE_ADDR + 0x200)
#define SHCA_TOP_GLB_RST_CFG                   (SHCA_TOP_CRG_BASE_ADDR + 0x208)
#define SHCA_TOP_RST_CNT_CLR                   (SHCA_TOP_CRG_BASE_ADDR + 0x1e4)
#define SHCA_TOP_PCIE_PERST_STS1               (SHCA_TOP_CRG_BASE_ADDR + 0x190)
#define SHCA_TOP_PERST_ALL_CHIP                (SHCA_TOP_CRG_BASE_ADDR + 0x210)

#ifdef SHCA_SUPPORT_ASIC
#define SHCA_FW_START_SUCCESS_FLAG_REG_ADDR    (0xb800012c)
#endif

#define SHCA_SOC_CTRL_BASE_ADDR                (0xBE1004D0)
#define SHCA_SOC_CTRL_BL_ADDR            (SHCA_SOC_CTRL_BASE_ADDR + 0x0)
#define SHCA_SOC_CTRL_PT_ADDR            (SHCA_SOC_CTRL_BASE_ADDR + 0x4)
#define SHCA_SOC_CTRL_OS_ADDR            (SHCA_SOC_CTRL_BASE_ADDR + 0x8)
#define SHCA_SOC_CTRL_SBR_ADDR           (SHCA_SOC_CTRL_BASE_ADDR + 0xC)

#define SW_RESET_REG_BASE_ADDR                 (SHCA_TOP_CFG_REG)
#define SHCA_WDT_REG_BASE_ADDR                 (0xBE602000)

#define OCM_SYS_REG_BASE                       (0xBE400000)
#define OCM_SYS_CFG_REG_BASE                   ((OCM_SYS_REG_BASE) + 0)
#define OCM_SYS_QSPI_REG_BASE                  ((OCM_SYS_REG_BASE) + 0x10000)

#define PVT_REG_BASE                           (0xB8002000)

#define SECURE_BOOT_REG                             (0xBE10000C)
#define SECURE_BOOT_FLAG                            4
#define SECURE_BOOT_MASK                            1

#endif

#define SHCA_TX_DB_CBS_RATE_CFG                (SHCA_TX_DB_REG_BASE_ADDR + 0x1028)
#define SHCA_TX_DB_VL2QP_CFG                   (SHCA_TX_DB_REG_BASE_ADDR + 0x1030)
#define SHCA_TX_P_INT_SRC_STS                  (SHCA_TX_P_PROC_BASE_ADDR + 0x1060)
#define SHCA_TX_P_INT_SRC_EN                   (SHCA_TX_P_PROC_BASE_ADDR + 0x1064)
#define SHCA_TX_P_INT_SRC_SET                  (SHCA_TX_P_PROC_BASE_ADDR + 0x1068)
#define SHCA_TX_P_INT_SRC_CLR                  (SHCA_TX_P_PROC_BASE_ADDR + 0x106C)
#define SHCA_TX_P_INT_COAL                     (SHCA_TX_P_PROC_BASE_ADDR + 0x10F4)

#define SHCA_CONTEXT_INFO_REG_OFFSET           (0x200)
#define CONTEXT_LEN_U32                        (128)

#define TX_DB_WQE_IDX_CFG_0                    (0x1338)
#define TX_DB_WQE_IDX_CFG_1                    (0x133c)
#define DBBF_SW_CLR                            (0x1434)

#define SHCA_RDMA_CACHE_CFG_MASK               (0x1064)

#define SHCA_CFG_TX_WQE_PARSER_ENDIAN_OFFSET   (0x1420)
#define SHCA_TXRX_DMA_ARB_OFFSET               (0x1010)

#define SHCA_CONFIG_SRN_HW_VERSION 0xB200

#if (SHCA_CONFIG_SRN_HW_VERSION == 0xB100)
#define SHCA_SRN_PCI_EP_PCIE_COM_SOC_BASEE_ADDR      0x83000000

#define SHCA_PCIE_CTRL_VPD_INT_EN                    0x401008
#define SHCA_PCIE_CTRL_VPD_INT_CLR                   0x403008

#elif(SHCA_CONFIG_SRN_HW_VERSION == 0xB200)
#define SHCA_SRN_PCI_EP_PCIE_COM_SOC_BASEE_ADDR      0x81002000

#define SHCA_PCIE_CTRL_VPD_INT_EN                    0x0124
#define SHCA_PCIE_CTRL_VPD_INT_CLR                   0x0154

#else
#error "please define shca_config_srn_hw_version"
#endif

#define SHCA_PCIE_REG_CTRL_VPD_INT_CLR_ADDR      (SHCA_SRN_PCI_EP_PCIE_COM_SOC_BASEE_ADDR + \
						  SHCA_PCIE_CTRL_VPD_INT_CLR)
#define SHCA_PCIE_REG_CTRL_VPD_INT_EN_ADDR       (SHCA_SRN_PCI_EP_PCIE_COM_SOC_BASEE_ADDR + \
						  SHCA_PCIE_CTRL_VPD_INT_EN)

#if (SHCA_CONFIG_SRN_HW_VERSION == 0xB100)
    #define SHCA_SRN_PCI_EP_PCIE_CTRL_SOC_BASE_ADDR      0x82000000
#elif(SHCA_CONFIG_SRN_HW_VERSION == 0xB200)
    #define SHCA_SRN_PCI_EP_PCIE_CTRL_SOC_BASE_ADDR      0x81000000
#else
    #error "please define config_srn_hw_version"
#endif

#define SHCA_PCIE_CTRL_PF0_VPD_CAP_OFFS      0x00d0
	#define SHCA_PCIE_CTRL_VPD_BASE_REG_OFF          0x0000
	#define SHCA_PCIE_CTRL_VPD_DATA_REG_OFF          0x0004

#define SHCA_PCIE_CTRL_VPD_BASE_REG_ADDR             (SHCA_SRN_PCI_EP_PCIE_CTRL_SOC_BASE_ADDR + \
						     SHCA_PCIE_CTRL_PF0_VPD_CAP_OFFS + \
						     SHCA_PCIE_CTRL_VPD_BASE_REG_OFF)
#define SHCA_PCIE_CTRL_VPD_DATA_REG_ADDR             (SHCA_SRN_PCI_EP_PCIE_CTRL_SOC_BASE_ADDR + \
						     SHCA_PCIE_CTRL_PF0_VPD_CAP_OFFS + \
						     SHCA_PCIE_CTRL_VPD_DATA_REG_OFF)

#ifdef SHCA_SUPPORT_SIM
    #define SHCA_FW_REG_ES_DP_REG_BASE_ADDR   (0xF8410000)
    #define SHCA_FW_REG_PORT_MODE             (0xF8410050)
    #define SHCA_FW_REG_MCQ_ENTRY_OPER_OFFSET (0x0054)
    #define SHCA_FW_RGE_QP_ENTRY_OFFSET_START (0x0058)
    #define SHCA_FW_RGE_QP_ENTRY_OFFSET_END   (0x0254)
#else
    #define SHCA_FW_REG_PORT_MODE             (0x80300000)
    #define SHCA_FW_REG_ES_DP_REG_BASE_ADDR   (0x80220000)
    #define SHCA_FW_REG_MCQ_ENTRY_OPER_OFFSET (0x3450)
    #define SHCA_FW_RGE_QP_ENTRY_OFFSET_START (0x3454)
    #define SHCA_FW_RGE_QP_ENTRY_OFFSET_END   (0x3650)

    #define SHCA_FW_RGE_GID_BITS_111_TO_80    (0x8023015c)
    #define SHCA_FW_RGE_GID_BITS_79_TO_48     (0x80230160)
    #define SHCA_FW_RGE_GID_BITS_47_TO_32     (0x80230164)
#endif

union ShcaTxrxDmaArbReg {
	U32 val;
	struct {
		U32 cfgPktSwitchEn : 1;
		U32 cfgAtoRo       : 1;
		U32 cfgPktRdRo     : 1;
		U32 cfgPktWrRo     : 1;
		U32 cfgAtorspDataSwitchEn : 1;
		U32 cfgAtoreqDataSwitchEn : 1;
		U32 cfgAtoWrSwitchEn      : 1;
		U32 cfgTxRxDmaArbDfx      : 1;
		U32 cfgLastReadQpnAndAddr : 4;
		U32 cfgLastWriteQpnAndeAddr : 4;
		U32 cfgDebugPktrdDataRd   : 1;
		U32 cfgDebugWrreqDataRd   :1;
		U32 rsv6                  :6;
		U32 cfgCqEqRoEN           :1;
		U32 cfgCqEqSwitchEn       :1;
		U32 rsv7                  :6;
	} reg;
};

union ShcaIcmCtxModeReg {
	U32 val;

	struct {
		U32 cfgIcmCtxMode : 2;
		U32 rsv           : 30;
	} reg;
};

union ShcaIcmQpcBaseAddrReg {
	U32 val;

	struct {
		U32 rsv               : 11;
		U32 cfgIcmQpcBaseAddr : 21;
	} reg;

};

union ShcaIcmCqcBaseAddrReg {
	U32 val;

	struct {
		U32 rsv               : 11;
		U32 cfgIcmCqcBaseAddr : 21;
	} reg;

};

union ShcaIcmSrqcBaseAddrReg {
	U32 val;

	struct {
		U32 rsv                : 11;
		U32 cfgIcmSrqcBaseAddr : 21;
	} reg;

};

union ShcaIcmMptBaseAddrReg {
	U32 val;

	struct {
		U32 rsv               : 11;
		U32 cfgIcmMptBaseAddr : 21;
	} reg;

};

union ShcaIcmRespBaseAddrReg {
	U32 val;

	struct {
		U32 rsv                : 11;
		U32 cfgIcmRespBaseAddr : 21;
	} reg;

};

union ShcaIcmIrbkBaseAddrReg {
	U32 val;

	struct {
		U32 rsv                : 11;
		U32 cfgIcmIrbkBaseAddr : 21;
	} reg;

};

union ShcaIcmSsntBaseAddrReg {
	U32 val;

	struct {
		U32 rsv                : 11;
		U32 cfgIcmIrbkBaseAddr : 21;
	} reg;
};

union ShcaIcmAtimeoutBaseAddrReg {
	U32 val;

	struct {
		U32 rsv                    : 11;
		U32 cfgIcmAtimeoutBaseAddr : 21;
	} reg;
};

union ShcaIcmFptInit {
	U32 val;

	struct {
		U32 fptInit : 1;
		U32 rsv     : 15;
		U32 fptInitDone : 1;
		U32 rsvd     : 15;
	} reg;
};

union ShcaIcmFptCtrl {
	U32 val;

	struct {
		U32 fptIndex : 13;
		U32 rsv      : 2;
		U32 fptType  : 1;
		U32 fptCmd   : 1;
		U32 fptCmdEn : 1;
		U32 rsvd      : 14;
	} reg;
};

enum ShcaLinkSpeedActive {
	LINK_SPEED_ACTIVE_SDR = 0,
	LINK_SPEED_ACTIVE_DDR,
	LINK_SPEED_ACTIVE_QDR,
	LINK_SPEED_ACTIVE_FDR,
	LINK_SPEED_ACTIVE_EDR,
	LINK_SPEED_ACTIVE_HDR,
	LINK_SPEED_ACTIVE_NDR,
	LINK_SPEED_ACTIVE_ERR,
};

enum ShcaIcmFptType {
	ICM_FPT_CONTEXT,
	ICM_FPT_PBL,
};

enum ShcaIcmFptCmd {
	ICM_FPT_READ,
	ICM_FPT_WRITE,
};

union ShcaIcmFptWdataL {
	U32 val;

	struct {
		U32 fptWdataL;
	} reg;
};

union ShcaIcmFptWdataH {
	U32 val;

	struct {
		U32 fptWdataH;
	} reg;
};

union ShcaIcmFptRdataL {
	U32 val;

	struct {
		U32 fptRdataL;
	} reg;
};

union ShcaIcmFptRdataH {
	U32 val;

	struct {
		U32 fptRdataH;
	} reg;
};

struct ShcaIcmReg {
	VOLATILE U32         icmCtxModeReg;
	VOLATILE U32         icmQpcBaseAddrReg;
	VOLATILE U32         icmCqcBaseAddrReg;
	VOLATILE U32         icmSrqcBaseAddrReg;
	VOLATILE U32         icmMptBaseAddrReg;
	VOLATILE U32         icmRespBaseAddrReg;
	VOLATILE U32         icmIrbkBaseAddrReg;
	VOLATILE U32         icmSsntBaseAddrReg;
	VOLATILE U32         icmAtimeoutBaseAddrReg;
	VOLATILE U32         icmDtimeoutBaseAddrReg;
	VOLATILE U32         icmFptInitReg;
	VOLATILE U32         icmFptCtrlReg;
	VOLATILE U32         icmFptWdataLReg;
	VOLATILE U32         icmFptWdataHReg;
	VOLATILE U32         icmFptRdataLReg;
	VOLATILE U32         icmFptRdataHReg;
};

union ShcaContextReturnStatusReg {
	U32 val;

	struct {
		U32 done :    1;
		U32 errFlag : 1;
		U32 type    : 4;
		U32 opcode  : 2;
		U32 index   : 24;
	} reg;
};

union ShcaContextClrReg {
	U32 val;

	struct {
		U32 intFlag : 1;
		U32 intClr  : 1;
		U32 doneClr : 1;
		U32 rsv     : 29;
	} reg;
};

union ShcaContextIntEnableReg {
	U32 val;

	struct {
		U32 intMask : 1;
		U32 rsv     : 31;
	} reg;
};

struct ShcaContextCtlReg {
	VOLATILE U32    statusReg;
	VOLATILE U32    clrReg;
	VOLATILE U32    intEnableReg;
};

union ShcaContextConfigReg {
	U32 val;
	struct {
		U32 type            : 3;
		U32 opcode          : 2;
		U32 index           : 24;
		U32 qp_modify_state : 3;
	} reg;
};

struct ShcaContextDataReg {
	VOLATILE U32 context[CONTEXT_LEN_U32];
	VOLATILE U32      contextConfigReg;
};

union ShcaTxDbCbsRateCfg {
	U32 val;
	struct {
		U32 stat_rate : 4;
		U32 qpn       : 17;
		U32 rsv1      : 3;
		U32 done      : 1;
		U32 rsv2      : 3;
		U32 vld       : 1;
		U32 rsv       : 3;
	} reg;
};

union ShcaTxDbVl2qpCfg {
	U32 val;
	struct {
		U32 qp_vld : 1;
		U32 qpn    : 17;
		U32 vl_vld : 1;
		U32 pf_id  : 1;
		U32 sl     : 4;
		U32 port   : 2;
		U32 rsv1   : 2;
		U32 done   : 1;
		U32 vld    : 1;
		U32 rsv2   : 2;
	} reg;
};

#define PCS_IRQ_CLR                            0xffffffff

#define PCS_REG_0_INT_SET                      0x803010b0
#define PCS_REG_0_INT_EN                       0x803010b4
#define PCS_REG_0_INT_CLR                      0x803010b8
#define PCS_REG_0_INT_STAT                     0x803010bc

#define DLINK_REG_X4_TX_IRQ_STS         (DLINK_X4_TX_REG_BASE + 0x140)
#define DLINK_REG_X4_TX_IRQ_EN          (DLINK_X4_TX_REG_BASE + 0x144)
#define DLINK_REG_X4_TX_IRQ_SET         (DLINK_X4_TX_REG_BASE + 0x148)
#define DLINK_REG_X4_TX_IRQ_CLR         (DLINK_X4_TX_REG_BASE + 0x14c)
#define DLINK_REG_X4_FSM_STS            (DLINK_X4_TX_REG_BASE + 0x20d0)
#define DLINK_REG_X4_FSM_EN             (DLINK_X4_TX_REG_BASE + 0x20d4)
#define DLINK_REG_X4_FSM_SET            (DLINK_X4_TX_REG_BASE + 0x20d8)
#define DLINK_REG_X4_FSM_CLR            (DLINK_X4_TX_REG_BASE + 0x20dc)
#define DLINK_REG_X4_PKT_CHK_STS        (DLINK_X4_TX_REG_BASE + 0x20e0)
#define DLINK_REG_X4_PKT_CHK_EN         (DLINK_X4_TX_REG_BASE + 0x20e4)
#define DLINK_REG_X4_PKT_CHK_SET        (DLINK_X4_TX_REG_BASE + 0x20e8)
#define DLINK_REG_X4_PKT_CHK_CLR        (DLINK_X4_TX_REG_BASE + 0x20ec)

#define DLINK_REG_X1_0_TX_IRQ_STS       (DLINK_X4_TX_REG_BASE + 0x4140)
#define DLINK_REG_X1_0_TX_IRQ_EN        (DLINK_X4_TX_REG_BASE + 0x4144)
#define DLINK_REG_X1_0_TX_IRQ_SET       (DLINK_X4_TX_REG_BASE + 0x4148)
#define DLINK_REG_X1_0_TX_IRQ_CLR       (DLINK_X4_TX_REG_BASE + 0x414c)
#define DLINK_REG_X1_0_FSM_STS          (DLINK_X4_TX_REG_BASE + 0x60d0)
#define DLINK_REG_X1_0_FSM_EN           (DLINK_X4_TX_REG_BASE + 0x60d4)
#define DLINK_REG_X1_0_FSM_SET          (DLINK_X4_TX_REG_BASE + 0x60d8)
#define DLINK_REG_X1_0_FSM_CLR          (DLINK_X4_TX_REG_BASE + 0x60dc)
#define DLINK_REG_X1_0_PKT_CHK_STS      (DLINK_X4_TX_REG_BASE + 0x60e0)
#define DLINK_REG_X1_0_PKT_CHK_EN       (DLINK_X4_TX_REG_BASE + 0x60e4)
#define DLINK_REG_X1_0_PKT_CHK_SET      (DLINK_X4_TX_REG_BASE + 0x60e8)
#define DLINK_REG_X1_0_PKT_CHK_CLR      (DLINK_X4_TX_REG_BASE + 0x60ec)

#define DLINK_REG_X1_1_TX_IRQ_STS       (DLINK_X4_TX_REG_BASE + 0x8140)
#define DLINK_REG_X1_1_TX_IRQ_EN        (DLINK_X4_TX_REG_BASE + 0x8144)
#define DLINK_REG_X1_1_TX_IRQ_SET       (DLINK_X4_TX_REG_BASE + 0x8148)
#define DLINK_REG_X1_1_TX_IRQ_CLR       (DLINK_X4_TX_REG_BASE + 0x814c)
#define DLINK_REG_X1_1_FSM_STS          (DLINK_X4_TX_REG_BASE + 0xa0d0)
#define DLINK_REG_X1_1_FSM_EN           (DLINK_X4_TX_REG_BASE + 0xa0d4)
#define DLINK_REG_X1_1_FSM_SET          (DLINK_X4_TX_REG_BASE + 0xa0d8)
#define DLINK_REG_X1_1_FSM_CLR          (DLINK_X4_TX_REG_BASE + 0xa0dc)
#define DLINK_REG_X1_1_PKT_CHK_STS      (DLINK_X4_TX_REG_BASE + 0xa0e0)
#define DLINK_REG_X1_1_PKT_CHK_EN       (DLINK_X4_TX_REG_BASE + 0xa0e4)
#define DLINK_REG_X1_1_PKT_CHK_SET      (DLINK_X4_TX_REG_BASE + 0xa0e8)
#define DLINK_REG_X1_1_PKT_CHK_CLR      (DLINK_X4_TX_REG_BASE + 0xa0ec)

#define DLINK_REG_X1_2_TX_IRQ_STS       (DLINK_X4_TX_REG_BASE + 0xc140)
#define DLINK_REG_X1_2_TX_IRQ_EN        (DLINK_X4_TX_REG_BASE + 0xc144)
#define DLINK_REG_X1_2_TX_IRQ_SET       (DLINK_X4_TX_REG_BASE + 0xc148)
#define DLINK_REG_X1_2_TX_IRQ_CLR       (DLINK_X4_TX_REG_BASE + 0xc14c)
#define DLINK_REG_X1_2_FSM_STS          (DLINK_X4_TX_REG_BASE + 0xe0d0)
#define DLINK_REG_X1_2_FSM_EN           (DLINK_X4_TX_REG_BASE + 0xe0d4)
#define DLINK_REG_X1_2_FSM_SET          (DLINK_X4_TX_REG_BASE + 0xe0d8)
#define DLINK_REG_X1_2_FSM_CLR          (DLINK_X4_TX_REG_BASE + 0xe0dc)
#define DLINK_REG_X1_2_PKT_CHK_STS      (DLINK_X4_TX_REG_BASE + 0xe0e0)
#define DLINK_REG_X1_2_PKT_CHK_EN       (DLINK_X4_TX_REG_BASE + 0xe0e4)
#define DLINK_REG_X1_2_PKT_CHK_SET      (DLINK_X4_TX_REG_BASE + 0xe0e8)
#define DLINK_REG_X1_2_PKT_CHK_CLR      (DLINK_X4_TX_REG_BASE + 0xe0ec)

#define PCIE_PROC_REG_INT_SRS_STS           (PCIE_PROC_REG_BASE + 0xb8)
#define PCIE_PROC_REG_INT_SRS_EN            (PCIE_PROC_REG_BASE + 0xbc)
#define PCIE_PROC_REG_INT_SRS_SET           (PCIE_PROC_REG_BASE + 0xc0)
#define PCIE_PROC_REG_INT_SRS_CLR           (PCIE_PROC_REG_BASE + 0xc4)

#define PCIE_PROC_REG_RX_ECC_STS            (PCIE_PROC_REG_BASE + 0xe8)
#define PCIE_PROC_REG_RX_ECC_EN             (PCIE_PROC_REG_BASE + 0xec)
#define PCIE_PROC_REG_RX_ECC_SET            (PCIE_PROC_REG_BASE + 0xf0)
#define PCIE_PROC_REG_RX_ECC_CLR            (PCIE_PROC_REG_BASE + 0xf4)

#define PCIE_PROC_REG_TX_P_STS              (PCIE_PROC_REG_BASE + 0x3060)
#define PCIE_PROC_REG_TX_P_EN               (PCIE_PROC_REG_BASE + 0x3064)
#define PCIE_PROC_REG_TX_P_SET              (PCIE_PROC_REG_BASE + 0x3068)
#define PCIE_PROC_REG_TX_P_CLR              (PCIE_PROC_REG_BASE + 0x306c)

#define PCIE_PROC_REG_TX_ECC1_STS           (PCIE_PROC_REG_BASE + 0x4230)
#define PCIE_PROC_REG_TX_ECC1_EN            (PCIE_PROC_REG_BASE + 0x4234)
#define PCIE_PROC_REG_TX_ECC1_SET           (PCIE_PROC_REG_BASE + 0x4238)
#define PCIE_PROC_REG_TX_ECC1_CLR           (PCIE_PROC_REG_BASE + 0x423C)

#define PCIE_PROC_REG_TX_ECC2_STS           (PCIE_PROC_REG_BASE + 0x4240)
#define PCIE_PROC_REG_TX_ECC2_EN            (PCIE_PROC_REG_BASE + 0x4244)
#define PCIE_PROC_REG_TX_ECC2_SET           (PCIE_PROC_REG_BASE + 0x4248)
#define PCIE_PROC_REG_TX_ECC2_CLR           (PCIE_PROC_REG_BASE + 0x424c)

#define PCIE_SYS_MEM_ECC_INT_STS        (PCIE_SYS_REG_BASE + 0x404004)
#define PCIE_SYS_MEM_ECC_INT_EN         (PCIE_SYS_REG_BASE + 0x405004)
#define PCIE_SYS_MEM_ECC_INT_SET        (PCIE_SYS_REG_BASE + 0x406004)
#define PCIE_SYS_MEM_ECC_INT_CLR        (PCIE_SYS_REG_BASE + 0x407004)

#define DP_REG_INT_STS                      (DP_INT_REG_BASE + 0x00)
#define DP_REG_INT_EN                       (DP_INT_REG_BASE + 0x04)
#define DP_REG_INT_SET                      (DP_INT_REG_BASE + 0x08)
#define DP_REG_INT_CLR                      (DP_INT_REG_BASE + 0x0c)

#define DP_REG_TX_DEBUG_BUS0                (DP_TX_REG_BASE + 0x6f8)
#define DP_REG_TX_DEBUG_BUS1                (DP_TX_REG_BASE + 0x708)
#define DP_REG_TX_DEBUG_BUS2                (DP_TX_REG_BASE + 0x718)
#define DP_REG_TX_DEBUG_BUS3                (DP_TX_REG_BASE + 0x728)
#define DP_REG_TX_DEBUG_BUS4                (DP_TX_REG_BASE + 0x738)
#define DP_REG_TX_DEBUG_BUS5                (DP_TX_REG_BASE + 0x748)
#define DP_REG_TX_ECC_STATUS                (DP_TX_REG_BASE + 0x848)
#define DP_REG_TX_VL_CREDIT                 (DP_TX_REG_BASE + 0x758)
#define DP_REG_TX_BLOCK_INT_STATUS          (DP_TX_REG_BASE + 0x798)
#define DP_REG_TX_ERR_STATS                 (DP_TX_REG_BASE + 0x788)

#define DP_REG_RX_DEBUG_BUS0                (DP_RX_REG_BASE + 0x748)
#define DP_REG_RX_DEBUG_BUS1                (DP_RX_REG_BASE + 0x758)
#define DP_REG_RX_DEBUG_BUS2                (DP_RX_REG_BASE + 0x768)
#define DP_REG_RX_DRCHN_CFG                 (DP_RX_REG_BASE + 0x104)
#define DP_REG_RX_ECC_STATUS                (DP_RX_REG_BASE + 0x8D0)
#define DP_REG_RX_INT_STATS                 (DP_RX_REG_BASE + 0x7B8)
#define DP_REG_RX_PORT_PROC_ERR             (DP_RX_REG_BASE + 0x8CC)
#define DP_REG_RX_BLOCK_INT_STATUS          (DP_RX_REG_BASE + 0x8D4)

#define DP_REG_PP_UNDEF_OPCODE_PORT0        (DP_PP_REG_BASE + 0x4a0)
#define DP_REG_PP_UNDEF_OPCODE_LB_PORT0     ((DP_PP_REG_BASE) + (0x4c8))
#define DP_REG_PP_ERR_CNT_VL_PORT0          ((DP_PP_REG_BASE) + (0x47c))
#define DP_REG_PP_ERR_CNT_MCAST_PORT0       ((DP_PP_REG_BASE) + (0x4a8))
#define DP_REG_PP_ERR_CNT_UCAST_PORT0       ((DP_PP_REG_BASE) + (0x4a4))
#define DP_REG_PP_ERR_CNT_UCAST_LB_PORT0    ((DP_PP_REG_BASE) + (0x4cc))
#define DP_REG_PP_INSERT_ERR                (DP_PP_REG_BASE + 0x710)
#define DP_REG_PP_INSERT_CFG                (DP_PP_REG_BASE + 0x728)

#define SW_RESET_REG_INT_STS           (SW_RESET_REG_BASE_ADDR + 0x300)
#define SW_RESET_REG_INT_EN            (SW_RESET_REG_BASE_ADDR + 0x304)
#define SW_RESET_REG_INT_SET           (SW_RESET_REG_BASE_ADDR + 0x308)
#define SW_RESET_REG_INT_CLR           (SW_RESET_REG_BASE_ADDR + 0x30c)

 #define DP_PP_UCAST_CTRL_ADDR(_i)       (DP_PP_REG_BASE + 0x01A0 + 4 * (_i))
#define DP_PP_UCAST_LID_ADDR(_i)        (DP_PP_REG_BASE + 0x01B0 + 4 * (_i))

#define RDMA_TXRX_PORT_LID_REG_PORT1            (RDMA_TXRX_PORT_LID_REG_BASE + 0x00)
#define RDMA_TXRX_PORT_LID_REG_PORT2            (RDMA_TXRX_PORT_LID_REG_BASE + 0x04)
#define RDMA_TXRX_PORT_LID_REG_PORT3            (RDMA_TXRX_PORT_LID_REG_BASE + 0x08)
#define RDMA_TXRX_PORT_LID_REG_PORT4            (RDMA_TXRX_PORT_LID_REG_BASE + 0x0c)

#define RDMA_TXRX_PORT_STATE_REG_PORT1          (RDMA_TXRX_PORT_STATE_REG_BASE + 0x00)
#define RDMA_TXRX_PORT_STATE_REG_PORT2          (RDMA_TXRX_PORT_STATE_REG_BASE + 0x04)
#define RDMA_TXRX_PORT_STATE_REG_PORT3          (RDMA_TXRX_PORT_STATE_REG_BASE + 0x08)
#define RDMA_TXRX_PORT_STATE_REG_PORT4          (RDMA_TXRX_PORT_STATE_REG_BASE + 0x0c)

#define FLASH_OFFSET_REG_OFFSET                0x00
#define FLASH_DATA_REG_OFFSET                  0x10
#define FLASH_DATA_REG_LEN                     0x100000
#define FLASH_MEM_SIZE                         (32 * 1024 * 1024)
#define FLASH_OFFSET_REG_ADDR           (FLASH_REG_BASE + FLASH_OFFSET_REG_OFFSET)
#define FLASH_DATA_REG_ADDR             (FLASH_REG_BASE + FLASH_DATA_REG_OFFSET)

#define WDT_LDATA_REG_ADDR   (SHCA_WDT_REG_BASE_ADDR + 0x0000)
#define WDT_VALUE_REG_ADDR   (SHCA_WDT_REG_BASE_ADDR + 0x0004)
#define WDT_IEN_REG_ADDR     (SHCA_WDT_REG_BASE_ADDR + 0x0008)
#define WDT_INTCLR_REG_ADDR  (SHCA_WDT_REG_BASE_ADDR + 0x000C)
#define WDT_INTRAW_REG_ADDR  (SHCA_WDT_REG_BASE_ADDR + 0x0010)
#define WDT_INT_REG_ADDR     (SHCA_WDT_REG_BASE_ADDR + 0x0014)
#define WDT_DIV_REG_ADDR     (SHCA_WDT_REG_BASE_ADDR + 0x0018)
#define WDT_LOCK_REG_ADDR    (SHCA_WDT_REG_BASE_ADDR + 0x0C00)
#define WDT_ITCR_REG_ADDR    (SHCA_WDT_REG_BASE_ADDR + 0x0F00)
#define WDT_TOPA_REG_ADDR    (SHCA_WDT_REG_BASE_ADDR + 0x0F04)
#define WDT_SW0_REG_ADDR     (SHCA_WDT_REG_BASE_ADDR + 0x0F10)

#define WDT_ID4A_REG_ADDR    (SHCA_WDT_REG_BASE_ADDR + 0x0FD0)
#define WDT_ID5A_REG_ADDR    (SHCA_WDT_REG_BASE_ADDR + 0x0FD4)
#define WDT_ID6A_REG_ADDR    (SHCA_WDT_REG_BASE_ADDR + 0x0FD8)
#define WDT_ID7A_REG_ADDR    (SHCA_WDT_REG_BASE_ADDR + 0x0FDC)
#define WDT_ID0A_REG_ADDR    (SHCA_WDT_REG_BASE_ADDR + 0x0FE0)
#define WDT_ID1A_REG_ADDR    (SHCA_WDT_REG_BASE_ADDR + 0x0FE4)
#define WDT_ID2A_REG_ADDR    (SHCA_WDT_REG_BASE_ADDR + 0x0FE8)
#define WDT_ID3A_REG_ADDR    (SHCA_WDT_REG_BASE_ADDR + 0x0FEC)
#define WDT_PCELLID0A_REG_ADDR   (SHCA_WDT_REG_BASE_ADDR + 0x0FF0)

#define SHCA_RDMA_RX_PRE_PROC_REG_BASE_ADDR    (0x80630000)

#define WATERLINE_VL15_REG_BASE_ADDR    SHCA_RDMA_RX_PRE_PROC_REG_BASE_ADDR
#define WATERLINE_VL15_DPFLUSH_OFFSET   (0x1200)
#define WATERLINE_VL15_RPP_OFFSET       (0x1014)
#define WATERLINE_VL15_RPP_MASK         (0x3FF)
#define WATERLINE_VL15_DPFLUSH_MASK     (0x1F)
#define WATERLINE_VL15_FIFO_MASK        (0x1F0000)
#define WATERLINE_VL15_FIFO_FIRST_BIT_POS   (16)
#define WATERLINE_VL15_DPFLUSH_REG_ADDR (WATERLINE_VL15_REG_BASE_ADDR + 0x1200)
#define WATERLINE_VL15_RPP_REG_ADDR     (WATERLINE_VL15_REG_BASE_ADDR + 0x1014)

#define SHCA_RDMA_RX_ACK_PROC_REG_BASE_ADDR     (0x80638000)

#define CNT_RESP_LOW_ADDR               (SHCA_RDMA_RX_ACK_PROC_REG_BASE_ADDR + 0x4018)
#define CNT_RESP_HIGH_ADDR              (SHCA_RDMA_RX_ACK_PROC_REG_BASE_ADDR + 0x401C)
#define CNT_CNP_LOW_ADDR                (SHCA_RDMA_RX_ACK_PROC_REG_BASE_ADDR + 0x4020)
#define CNT_CNP_HIGH_ADDR               (SHCA_RDMA_RX_ACK_PROC_REG_BASE_ADDR + 0x4024)
#define CNT_FAKE_ACK_TMO_LOW_ADDR       (SHCA_RDMA_RX_ACK_PROC_REG_BASE_ADDR + 0x4028)
#define CNT_FAKE_ACK_TMO_HIGH_ADDR      (SHCA_RDMA_RX_ACK_PROC_REG_BASE_ADDR + 0x402C)
#define CNT_FAKE_ACK_ERR_LOW_ADDR       (SHCA_RDMA_RX_ACK_PROC_REG_BASE_ADDR + 0x4030)
#define CNT_FAKE_ACK_ERR_HIGH_ADDR      (SHCA_RDMA_RX_ACK_PROC_REG_BASE_ADDR + 0x4034)
#define CNT_DP_ERR_ADDR                 (SHCA_RDMA_RX_ACK_PROC_REG_BASE_ADDR + 0x4038)


#define PCIE_CTRL_PROTREG_IDO_CTRL_ADDR         (0x810024A0UL)
#define PCIE_CTRL_PROTREG_IDO_CTRL_MASK         (0x00000007UL)

#define PCIE_IDO_REQUEST_ENABLE_ADDR            (0x81000098UL)
#define PCIE_IDO_REQUEST_ENABLE_MASK            (0x00000300UL)

#define PCIE_PROC_REGS_IDO_ADDR                 (0x80500118UL)
#define PCIE_PROC_REGS_IDO_MASK                 (0x00000003uL)

#define RDMA_TXRX_CFG_CEP_ADDR                  (0x80644800UL)
#define RDMA_TXRX_CFG_CEP_MASK                  (0x00000001UL)

#if defined(SHCA_SUPPORT_ASIC)
#define SRAM_ECC_ERR_REG_INT_EN_OFFSET  (0x4)
#define SRAM_ECC_ERR_REG_INT_STS_OFFSET (0x8)
#define SRAM_ECC_ERR_REG_INT_CLR_OFFSET (0xc)
#define SRAM_ECC_ERR_REG_INT_SET_OFFSET (0x94)

#define SRAM_ECC_ERR_REG_INT_EN         ((OCM_SYS_CFG_REG_BASE) + SRAM_ECC_ERR_REG_INT_EN_OFFSET)
#define SRAM_ECC_ERR_REG_INT_STS        ((OCM_SYS_CFG_REG_BASE) + SRAM_ECC_ERR_REG_INT_STS_OFFSET)
#define SRAM_ECC_ERR_REG_INT_CLR        ((OCM_SYS_CFG_REG_BASE) + SRAM_ECC_ERR_REG_INT_CLR_OFFSET)
#define SRAM_ECC_ERR_REG_INT_SET        ((OCM_SYS_CFG_REG_BASE) + SRAM_ECC_ERR_REG_INT_SET_OFFSET)

#define PVT_OVER_TEMP_REG_INT_STS       ((PVT_REG_BASE) + 0xe00)
#define PVT_OVER_TEMP_REG_INT_EN        ((PVT_REG_BASE) + 0xe04)
#define PVT_OVER_TEMP_REG_INT_SET       ((PVT_REG_BASE) + 0xe08)
#define PVT_OVER_TEMP_REG_INT_CLR       ((PVT_REG_BASE) + 0xe0c)
#define PVT_TMON_OVER_TEMP_BITPOS       (0)
#define PVT_DTS_OVER_TEMP_BITPOS        (1)

#define PVT_OVER_TEMP_RESET_REG         (0xB8000010)
#define PVT_OVER_TEMP_RESET_REG_VAL     (0x0000007f)

#endif

#endif
