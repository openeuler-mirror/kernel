/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright(c) 2024 - 2026 Mucse Corporation. */

#ifndef MCE_IOCTL_H
#define MCE_IOCTL_H

#include <linux/types.h>

#define MCE_IOCTL_BASE 0xdd
#define MCE_IOCTL_GETDCBINFO _IOR(MCE_IOCTL_BASE, 0, struct mce_ioctl_dcbinfo)
#define MCE_IOCTL_SETPFC _IOW(MCE_IOCTL_BASE, 1, struct ieee_pfc)
#define MCE_IOCTL_SETETS _IOW(MCE_IOCTL_BASE, 2, struct ieee_ets)
#define MCE_IOCTL_SETDSCP _IOW(MCE_IOCTL_BASE, 3, struct mce_dscp_setup)
#define MCE_IOCTL_SETRX _IOW(MCE_IOCTL_BASE, 4, struct rx_qos)
#define MCE_IOCTL_MBX_CMD _IOW(MCE_IOCTL_BASE, 5, struct mce_mbx_cmd)
#define MCE_IOCTL_GET_DEVINFO _IOW(MCE_IOCTL_BASE, 6, struct mce_ioctl_devinfo)
#define MCE_IOCTL_DMA_OP _IOW(MCE_IOCTL_BASE, 7, struct mce_dma_op)
#define MCE_IOCTL_REG_OP _IOW(MCE_IOCTL_BASE, 8, struct mce_reg_op)
#define MCE_IOCTL_SETVLAN_TO_Q _IOW(MCE_IOCTL_BASE, 9, struct mce_reg_op)
#define MCE_IOCTL_DMA_BUF_RW _IOW(MCE_IOCTL_BASE, 10, struct mce_dma_buf_rw)
#define MCE_IOCTL_SETDCB_STATE _IOW(MCE_IOCTL_BASE, 11, struct mce_dma_buf_rw)
#define MCE_IOCTL_SETPF_SPEED _IOW(MCE_IOCTL_BASE, 12, struct mce_pf_speed)
#define MCE_IOCTL_SETSP_TIMEOUT _IOW(MCE_IOCTL_BASE, 13, struct mce_pf_speed)
#define MCE_IOCTL_SET_RDMA_PRI _IOW(MCE_IOCTL_BASE, 14, struct mce_rdma_pri)
#define MCE_IOCTL_SETPRIV_EN _IOW(MCE_IOCTL_BASE, 15, struct mce_pri_en_setup)
#define MCE_IOCTL_SET_DCB_TOOLS_CONTROL \
	_IOW(MCE_IOCTL_BASE, 16, struct mce_dcb_tools_control)
#define MCE_IOCTL_GET_DCB_TOOLS_CONTROL \
	_IOR(MCE_IOCTL_BASE, 17, struct mce_dcb_tools_control)
#define MCE_IOCTL_SET_TC_RATE_LIMIT \
	_IOW(MCE_IOCTL_BASE, 18, struct mce_tc_rate_limit)
#define MCE_IOCTL_GET_TC_RATE_LIMIT \
	_IOR(MCE_IOCTL_BASE, 19, struct mce_tc_rate_limit)

struct mce_dscp_setup {
	int flag;
	u8 dscp;
	u8 prio;
};

enum {
	DSCP_EN,
};

struct mce_pri_en_setup {
	int priv;
	int flag;
};

struct mce_dcb_state {
	int flags;
};

struct mce_dcb_tools_control {
	int enable;
};

struct mce_tc_rate_limit {
	/* Each TC's value applies independently to all its QGs, in Mbps. */
	__u32 max_rate[IEEE_8021QAZ_MAX_TCS]; /* 0 means unlimited */
};

struct mce_vlan_to_q_setup {
	int flag;
	u16 vlan;
	u8 queue;
};

struct rx_qos {
	int rx_prio2buffer[IEEE_8021QAZ_MAX_TCS];
	int rx_buffer[IEEE_8021QAZ_MAX_TCS];
};

struct mce_ioctl_dcbinfo {
	int dcb_en;
	struct ieee_ets ets;
	int ets_en;
	struct ieee_pfc pfc;
	int pfc_en;
	u8 prio2buf[IEEE_8021QAZ_MAX_TCS];
	int rx_buffer[IEEE_8021QAZ_MAX_TCS];
	u8 dscp_map[MCE_MAX_DSCP];
	int dscp_en;
	int vlan_to_q_en;
	u8 vlan_to_q[MCE_MAX_VLAN];
	int speed_limit;
	u16 nic_prio;
	u16 rdma_prio;
	int sp_timeout;
};

struct mce_ioctl_devinfo {
	u16 nr_pf;
	u16 bd_number;
	char pci_name[20];
	char adpt_name[20];
	u8 mac_addr[8];
	u16 device_id;
	u16 sub_device_id;
	u16 sub_vendor;
	u16 linkup;
	char eth_name[IFNAMSIZ];
};

struct mce_mbx_cmd {
	int opcode;
	int timeout_us;
	int flags;
	int data_bytes;
	int data[60];
};

enum REG_REGION {
	REG_BAR0 = 0,
	REG_BAR2,
	REG_BAR4,
	REG_RDMA,
	REG_NIC,
	REG_RPU,
	REG_PCS,
	REG_SOC,
};

struct mce_reg_op {
	int op;
#define REG_OP_RD 0
#define REG_OP_WR 1
	int region;

	int offset;
	int value;
};

struct mce_dma_op {
	int op;
#define DMA_OP_ALLOC 0
#define DMA_OP_FREE 1
#define DMA_OP_FREE 1
	int bytes;
	__u32 dma_phy_lo;
	__u32 dma_phy_hi;
};

struct mce_dma_buf_rw {
	int op;
#define DMA_BUF_RD 1
#define DMA_BUF_WR 2
	void *user_buf;
	int dma_offset;
	int bytes;
};

struct mce_pf_speed {
	int flag;
	int speed;
};

struct mce_sp_timeout {
	int flag;
	int timeout;
};

struct mce_rdma_pri {
	int flag;
	u8 rdma_pri;
};
#endif
