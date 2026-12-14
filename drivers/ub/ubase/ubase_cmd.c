// SPDX-License-Identifier: GPL-2.0+
/*
 * Copyright (c) 2025-2026 HiSilicon Technologies Co., Ltd. All rights reserved.
 *
 */

#include <linux/delay.h>
#include <linux/iommu.h>
#include <linux/ktime.h>

#include "ubase_arq.h"
#include "ubase_hw.h"
#include "ubase_mailbox.h"
#include "ubase_timing.h"
#include "ubase_cmd.h"

/* When use tracepoint, must define "CREATE_TRACE_POINTS" before include the
 * trace header file.
 * If many source file need include the same header file, the
 * "CREATE_TRACE_POINTS" only define once.
 */
#define CREATE_TRACE_POINTS
#include "ubase_trace.h"

static uint del_jfs_send_cmd_timeout = UBASE_DEL_JFS_SEND_CMD_TIMEOUT;
module_param(del_jfs_send_cmd_timeout, uint, 0644);
MODULE_PARM_DESC(del_jfs_send_cmd_timeout,
		 "delete jfs send cmd msg timeout(ms), default:45000");

static uint del_jfs_wait_ae_timeout = UBASE_DEL_JFS_WAIT_AE_TIMEOUT;
module_param(del_jfs_wait_ae_timeout, uint, 0644);
MODULE_PARM_DESC(del_jfs_wait_ae_timeout,
		 "delete jfs wait ae timeout(ms), default:21000");

static bool ubase_cmd_is_a0k0_mue(struct ubase_dev *udev)
{
	struct ub_entity *ue = container_of(udev->dev, struct ub_entity, dev);

	switch (uent_device(ue)) {
	case UBASE_DEV_ID_K_0_URMA_MUE:
	case UBASE_DEV_ID_K_0_CDMA_MUE:
	case UBASE_DEV_ID_K_0_PMU_MUE:
	case UBASE_DEV_ID_A_0_URMA_MUE:
	case UBASE_DEV_ID_A_0_CDMA_MUE:
	case UBASE_DEV_ID_A_0_PMU_MUE:
	case UBASE_DEV_ID_A_0_UBOE_MUE:
		break;
	default:
		return false;
	}

	return true;
}

static bool ubase_cmd_is_a0k0_ue(struct ubase_dev *udev)
{
	struct ub_entity *ue = container_of(udev->dev, struct ub_entity, dev);

	switch (uent_device(ue)) {
	case UBASE_DEV_ID_K_0_URMA_UE:
	case UBASE_DEV_ID_K_0_CDMA_UE:
	case UBASE_DEV_ID_K_0_PMU_UE:
	case UBASE_DEV_ID_A_0_URMA_UE:
	case UBASE_DEV_ID_A_0_CDMA_UE:
	case UBASE_DEV_ID_A_0_PMU_UE:
	case UBASE_DEV_ID_A_0_UBOE_UE:
		break;
	default:
		return false;
	}

	return true;
}

static bool ubase_cmd_fw_support_handshake(struct ubase_dev *udev)
{
	return !!(udev->hw.cmdq.handshake_reg_val &
		  BIT(UBASE_SW_HANDSHAKE_1_FW_CAP_B));
}

static bool ubase_cmd_dev_support_handshake(struct ubase_dev *udev)
{
	return ubase_cmd_is_a0k0_mue(udev) || ubase_cmd_is_a0k0_ue(udev);
}

static bool ubase_cmd_support_first_cmd_retry(struct ubase_dev *udev)
{
	return ubase_cmd_is_a0k0_ue(udev) &&
	       ubase_cmd_fw_support_handshake(udev);
}

static bool ubase_cmd_support_pa(struct ubase_dev *udev)
{
	return ubase_cmd_is_a0k0_mue(udev) &&
	       ubase_cmd_fw_support_handshake(udev);
}

static int ubase_alloc_cmd_queue_pa(struct ubase_dev *udev,
				    struct ubase_cmdq_ring *ring,
				    size_t size)
{
	struct iommu_domain *domain;
	phys_addr_t pa;

	domain = iommu_get_domain_for_dev(udev->dev);
	if (!domain) {
		ubase_err(udev, "failed to get iommu domain.\n");
		return -EIO;
	}

	ring->desc = dma_alloc_attrs(udev->dev, size, &ring->desc_dma_addr,
				     GFP_KERNEL, DMA_ATTR_FORCE_CONTIGUOUS);
	if (!ring->desc)
		return -ENOMEM;

	pa = iommu_iova_to_phys(domain, ring->desc_dma_addr);
	if (!pa) {
		ubase_err(udev, "failed to translate iova to pa.\n");
		dma_free_attrs(udev->dev, size, ring->desc,
			       ring->desc_dma_addr,
			       DMA_ATTR_FORCE_CONTIGUOUS);
		ring->desc = NULL;
		return -EIO;
	}

	ring->pa = pa;
	return 0;
}

static inline void ubase_free_cmd_queue_pa(struct ubase_dev *udev,
					   struct ubase_cmdq_ring *ring,
					   size_t size)
{
	dma_free_attrs(udev->dev, size, ring->desc, ring->desc_dma_addr,
		       DMA_ATTR_FORCE_CONTIGUOUS);
	ring->pa = 0;
	ring->desc = NULL;
}

static int ubase_alloc_cmd_queue(struct ubase_dev *udev,
				 struct ubase_cmdq_ring *ring)
{
	size_t size = ring->desc_num * sizeof(struct ubase_cmdq_desc);

	if (ubase_cmd_support_pa(udev))
		return ubase_alloc_cmd_queue_pa(udev, ring, size);

	ring->desc = dma_alloc_coherent(udev->dev, size, &ring->desc_dma_addr,
					GFP_KERNEL);
	if (!ring->desc)
		return -ENOMEM;

	return 0;
}

static void ubase_free_cmd_queue(struct ubase_dev *udev,
				 struct ubase_cmdq_ring *ring)
{
	size_t size = ring->desc_num * sizeof(struct ubase_cmdq_desc);

	if (!ring->desc)
		return;

	if (ring->pa) {
		ubase_free_cmd_queue_pa(udev, ring, size);
		return;
	}

	dma_free_coherent(udev->dev, size, ring->desc, ring->desc_dma_addr);
	ring->desc = NULL;
}

static int ubase_cmd_queue_init(struct ubase_dev *udev)
{
	struct ubase_cmdq_ring *csq = &udev->hw.cmdq.csq;
	struct ubase_cmdq_ring *crq = &udev->hw.cmdq.crq;
	int ret;

	spin_lock_init(&csq->lock);
	spin_lock_init(&crq->lock);

	csq->pi = 0;
	csq->ci = 0;
	crq->pi = 0;
	crq->ci = 0;
	csq->desc_num = UBASE_CMDQ_DESC_NUM;
	crq->desc_num = UBASE_CMDQ_DESC_NUM;
	csq->tx_timeout = UBASE_CMDQ_TX_TIMEOUT;

	ret = ubase_alloc_cmd_queue(udev, csq);
	if (ret) {
		ubase_err(udev, "failed to alloc csq, ret = %d.\n", ret);
		return ret;
	}

	ret = ubase_alloc_cmd_queue(udev, crq);
	if (ret) {
		ubase_err(udev, "failed to alloc crq, ret = %d.\n", ret);
		goto err_csq;
	}

	return 0;

err_csq:
	ubase_free_cmd_queue(udev, csq);
	return ret;
}

static void ubase_cmd_queue_uninit(struct ubase_dev *udev)
{
	struct ubase_cmdq_ring *csq = &udev->hw.cmdq.csq;
	struct ubase_cmdq_ring *crq = &udev->hw.cmdq.crq;

	ubase_free_cmd_queue(udev, csq);
	ubase_free_cmd_queue(udev, crq);
}

static int ubase_cmd_write_handshake1_reg(struct ubase_dev *udev, u32 val)
{
	u32 read_val;

	ubase_write_dev(&udev->hw, UBASE_SW_HANDSHAKE_1_REG, val);
	read_val = ubase_read_dev(&udev->hw, UBASE_SW_HANDSHAKE_1_REG);
	if (read_val != val) {
		ubase_err(udev,
			  "failed to write handshake1 reg, write=0x%x, read=0x%x.\n",
			  val, read_val);
		return -EIO;
	}

	return 0;
}

static int ubase_cmd_init_handshake_reg(struct ubase_dev *udev)
{
	u32 old_val, new_val;

	if (!ubase_cmd_dev_support_handshake(udev))
		return 0;

	/* when the resource space is disabled, ubase_read_dev return U32_MAX */
	old_val = ubase_read_dev(&udev->hw, UBASE_SW_HANDSHAKE_1_REG);
	if (old_val == U32_MAX) {
		ubase_err(udev,
			  "failed to read handshake1 reg, reg_val = 0x%x.\n",
			  old_val);
		return -EIO;
	}

	udev->hw.cmdq.handshake_reg_val = old_val;
	ubase_info(udev, "cmdq handshake1 = 0x%x.\n", old_val);

	if (!ubase_cmd_fw_support_handshake(udev))
		return 0;

	new_val = old_val | BIT(UBASE_SW_HANDSHAKE_1_DRV_CAP_B);
	return ubase_cmd_write_handshake1_reg(udev, new_val);
}

static void ubase_cmd_uninit_handshake_reg(struct ubase_dev *udev)
{
	if (!ubase_cmd_fw_support_handshake(udev) ||
	    !ubase_cmd_dev_support_handshake(udev))
		return;

	ubase_write_dev(&udev->hw, UBASE_SW_HANDSHAKE_1_REG,
			udev->hw.cmdq.handshake_reg_val);
}

static void ubase_cmd_init_regs(struct ubase_dev *udev)
{
	struct ubase_cmdq_ring *csq = &udev->hw.cmdq.csq;
	struct ubase_cmdq_ring *crq = &udev->hw.cmdq.crq;
	u32 reg_val;

	spin_lock_bh(&csq->lock);
	spin_lock(&crq->lock);

	/* csq init */
	if (csq->pa) {
		ubase_write_dev(&udev->hw, UBASE_CSQ_BASEADDR_L_REG,
				lower_32_bits(csq->pa));
		ubase_write_dev(&udev->hw, UBASE_CSQ_BASEADDR_H_REG,
				upper_32_bits(csq->pa));
	} else {
		ubase_write_dev(&udev->hw, UBASE_CSQ_BASEADDR_L_REG,
				lower_32_bits(csq->desc_dma_addr));
		ubase_write_dev(&udev->hw, UBASE_CSQ_BASEADDR_H_REG,
				upper_32_bits(csq->desc_dma_addr));
	}
	reg_val = csq->desc_num >> UBASE_CMDQ_DESC_NUM_S;
	ubase_write_dev(&udev->hw, UBASE_CSQ_DEPTH_REG, reg_val);
	ubase_write_dev(&udev->hw, UBASE_CSQ_HEAD_REG, 0);
	ubase_write_dev(&udev->hw, UBASE_CSQ_TAIL_REG, 0);

	/* crq init */
	if (crq->pa) {
		ubase_write_dev(&udev->hw, UBASE_CRQ_BASEADDR_L_REG,
				lower_32_bits(crq->pa));
		ubase_write_dev(&udev->hw, UBASE_CRQ_BASEADDR_H_REG,
				upper_32_bits(crq->pa));
	} else {
		ubase_write_dev(&udev->hw, UBASE_CRQ_BASEADDR_L_REG,
				lower_32_bits(crq->desc_dma_addr));
		ubase_write_dev(&udev->hw, UBASE_CRQ_BASEADDR_H_REG,
				upper_32_bits(crq->desc_dma_addr));
	}
	reg_val = crq->desc_num >> UBASE_CMDQ_DESC_NUM_S;
	ubase_write_dev(&udev->hw, UBASE_CRQ_DEPTH_REG, reg_val);
	ubase_write_dev(&udev->hw, UBASE_CRQ_HEAD_REG, 0);
	ubase_write_dev(&udev->hw, UBASE_CRQ_TAIL_REG, 0);

	spin_unlock(&crq->lock);
	spin_unlock_bh(&csq->lock);
}

static void ubase_cmd_uninit_regs(struct ubase_dev *udev)
{
	struct ubase_cmdq_ring *csq = &udev->hw.cmdq.csq;
	struct ubase_cmdq_ring *crq = &udev->hw.cmdq.crq;

	spin_lock_bh(&csq->lock);
	spin_lock(&crq->lock);

	ubase_write_dev(&udev->hw, UBASE_CSQ_BASEADDR_L_REG, 0);
	ubase_write_dev(&udev->hw, UBASE_CSQ_BASEADDR_H_REG, 0);
	ubase_write_dev(&udev->hw, UBASE_CSQ_DEPTH_REG, 0);
	ubase_write_dev(&udev->hw, UBASE_CSQ_HEAD_REG, 0);
	ubase_write_dev(&udev->hw, UBASE_CSQ_TAIL_REG, 0);

	ubase_write_dev(&udev->hw, UBASE_CRQ_BASEADDR_L_REG, 0);
	ubase_write_dev(&udev->hw, UBASE_CRQ_BASEADDR_H_REG, 0);
	ubase_write_dev(&udev->hw, UBASE_CRQ_DEPTH_REG, 0);
	ubase_write_dev(&udev->hw, UBASE_CRQ_HEAD_REG, 0);
	ubase_write_dev(&udev->hw, UBASE_CRQ_TAIL_REG, 0);

	spin_unlock(&crq->lock);
	spin_unlock_bh(&csq->lock);
}

static void ubase_write_desc_to_cmdq(struct ubase_dev *udev,
				     struct ubase_cmdq_desc *desc, int num)
{
	struct ubase_cmdq_ring *csq = &udev->hw.cmdq.csq;
	struct ubase_cmdq_desc *desc_to_use;
	int cnt = 0;

	while (cnt < num) {
		desc_to_use = &csq->desc[csq->pi];
		*desc_to_use = desc[cnt];
		trace_ubase_csq_tx(udev->dev, cnt, csq->pi, csq->ci, desc);
		(csq->pi)++;
		if (csq->pi >= csq->desc_num)
			csq->pi = 0;
		cnt++;
	}

	ubase_write_dev(&udev->hw, UBASE_CSQ_TAIL_REG, csq->pi);
}

static int ubase_remain_cmdq_space(struct ubase_cmdq_ring *csq)
{
	u32 used = (csq->pi - csq->ci + csq->desc_num) % csq->desc_num;

	return csq->desc_num - used - 1;
}

static bool ubase_wait_resp_timeout(struct ubase_dev *udev)
{
#define MSLEEP_TIME_MS 4

	struct ubase_cmdq_ring *csq = &udev->hw.cmdq.csq;
	ktime_t end = ktime_add_us(ktime_get(), csq->tx_timeout);
	u32 ci;

	do {
		msleep(MSLEEP_TIME_MS);

		ci = ubase_read_dev(&udev->hw, UBASE_CSQ_HEAD_REG);
		if (ci == csq->pi)
			return true;
	} while (ktime_before(ktime_get(), end));

	return false;
}

static bool ubase_poll_resp_timeout(struct ubase_dev *udev)
{
	struct ubase_cmdq_ring *csq = &udev->hw.cmdq.csq;
	u32 timeout = 0;
	u32 ci;

	do {
		ci = ubase_read_dev(&udev->hw, UBASE_CSQ_HEAD_REG);
		if (ci == csq->pi)
			return true;
		udelay(1);
		timeout++;
	} while (timeout < csq->tx_timeout);

	return false;
}

static inline bool ubase_peer_cmdq_unready(u16 ret)
{
	return ret == ENXIO;
}

static bool ubase_is_cmdq_e2e_msg(struct ubase_dev *udev,
				  struct ubase_cmdq_desc *desc)
{
	struct ubase_ue2ue_ctrlq_head *ue2ue_head =
		(struct ubase_ue2ue_ctrlq_head *)desc->data;
	u16 opcode = le16_to_cpu(desc->opcode);

	return !ubase_dev_ctrlq_supported(udev) &&
	       opcode == UBASE_OPC_UE2UE_UBASE &&
	       ue2ue_head->head.sub_cmd == UBASE_UE2UE_CTRLQ_MSG;
}

static int ubase_get_cmd_result(struct ubase_dev *udev,
				struct ubase_cmdq_desc *desc,
				int num, u32 sw_pi, bool *is_unready)
{
	struct ubase_cmdq_ring *csq = &udev->hw.cmdq.csq;
	u32 pi = sw_pi;
	int handle;
	u16 ret;

	for (handle = 0; handle < num; handle++) {
		desc[handle] = csq->desc[pi];
		trace_ubase_csq_rx(udev->dev, handle, pi, csq->ci, desc);
		pi++;
		if (pi >= csq->desc_num)
			pi = 0;
	}

	if (desc->flag & UBASE_CMD_FLAG_OUT) {
		ret = le16_to_cpu(desc->ret);
		/*
		 * If the MUE's cmdq is not ready, the E2E message sent by the
		 * UE will fail, and the firmware returns error code ENXIO.
		 * In this case, change the error code to ETIMEDOUT so that the
		 * UE can retry during the ELR or probe process.
		 */
		if (ubase_peer_cmdq_unready(ret) &&
		    ubase_is_cmdq_e2e_msg(udev, desc)) {
			*is_unready = true;
			ret = ETIMEDOUT;
		}
	} else {
		ret = ETIMEDOUT;
	}

	return -ret;
}

static int ubase_csq_data_is_valid(struct ubase_dev *udev, u32 hw_ci)
{
	struct ubase_cmdq_ring *csq = &udev->hw.cmdq.csq;
	u32 sw_ci = csq->ci;
	u32 sw_pi = csq->pi;

	if (sw_pi > sw_ci)
		return hw_ci >= sw_ci && hw_ci <= sw_pi;

	return hw_ci >= sw_ci || hw_ci <= sw_pi;
}

static int ubase_csq_clean(struct ubase_dev *udev)
{
	struct ubase_cmdq_ring *csq = &udev->hw.cmdq.csq;
	s64 hw_ci;
	int clean;

	hw_ci = ubase_read_dev(&udev->hw, UBASE_CSQ_HEAD_REG);
	/* Make sure head is ready before touch any data */
	rmb();
	if (!ubase_csq_data_is_valid(udev, hw_ci)) {
		ubase_warn(udev,
			   "the cmd head is incorrect! cmd head = (%lld, %u-%u).\n",
			   hw_ci, csq->pi, csq->ci);
		ubase_warn(udev,
			   "any further commands to the firmware are disabled!\n");
		set_bit(UBASE_STATE_CMD_DISABLE_B, &udev->state_bits);
		ubase_warn(udev,
			   "the firmware watchdog is expected to reset soon!\n");
		return -EIO;
	}

	clean = (int)((hw_ci - (s64)(csq->ci) + (s64)(csq->desc_num)) %
		      (s64)(csq->desc_num));
	csq->ci = hw_ci;

	return clean;
}

int ubase_send_cmd(struct ubase_dev *udev,
		   struct ubase_cmdq_desc *desc, int num)
{
	struct ubase_cmdq_ring *csq = &udev->hw.cmdq.csq;
	bool is_completed = false;
	bool is_unready = false;
	int cleaned, free_num;
	u32 sw_pi;
	int ret;

	spin_lock_bh(&csq->lock);
	atomic_inc(&udev->hw.cmdq.csq_cnt);
	if (test_bit(UBASE_STATE_CMD_DISABLE_B, &udev->state_bits)) {
		atomic_dec(&udev->hw.cmdq.csq_cnt);
		spin_unlock_bh(&csq->lock);
		return -EBUSY;
	}

	if (test_bit(UBASE_STATE_CMD_ISOLATED_B, &udev->state_bits)) {
		atomic_dec(&udev->hw.cmdq.csq_cnt);
		spin_unlock_bh(&csq->lock);
		return -ECONNABORTED;
	}

	free_num = ubase_remain_cmdq_space(csq);
	if (num > free_num) {
		csq->ci = ubase_read_dev(&udev->hw, UBASE_CSQ_HEAD_REG);
		atomic_dec(&udev->hw.cmdq.csq_cnt);
		spin_unlock_bh(&csq->lock);
		ubase_warn_rl(udev, cmdq_space_insuffice,
			      "the requested space(%d) exceeds the remaining space(%d), csq ci: %u.\n",
			      num, free_num, csq->ci);
		return -EBUSY;
	}

	/**
	 * Record the location of desc in the ring for this time
	 * which will be use for hardware to write back
	 */
	sw_pi = csq->pi;

	ubase_write_desc_to_cmdq(udev, desc, num);
	is_completed = ubase_poll_resp_timeout(udev);
	if (!is_completed) {
		ret = -EBADE;
		goto err_clr_cmdq;
	}
	ret = ubase_get_cmd_result(udev, desc, num, sw_pi, &is_unready);

err_clr_cmdq:
	cleaned = ubase_csq_clean(udev);

	atomic_dec(&udev->hw.cmdq.csq_cnt);
	spin_unlock_bh(&csq->lock);

	if (cleaned < 0)
		ret = cleaned;
	else if (cleaned != num)
		ubase_warn_rl_hr(udev, csq_clean_bd_mismatch,
				 "cleaned %dBD, need to clean %dBD.\n", cleaned,
				 num);

	if (is_unready)
		ubase_warn(udev, "peer cmdq is not ready.\n");

	return ret;
}

static int ubase_send_cmd_query_fw_ver(struct ubase_dev *udev,
				       struct ubase_cmdq_desc *desc,
				       u32 retry_cnt)
{
	struct ubase_cmdq_ring *csq = &udev->hw.cmdq.csq;
	int ret = -ETIMEDOUT;
	u32 i, sw_pi;

	for (i = 0; i < retry_cnt; i++) {
		ubase_cmd_setup_basic_desc(desc, UBASE_OPC_QUERY_FW_VER,
					   true, 1);

		sw_pi = csq->pi;
		ubase_write_desc_to_cmdq(udev, desc, 1);
		if (!ubase_wait_resp_timeout(udev)) {
			dev_err_ratelimited(udev->dev,
					    "query fw version wait ci update timeout, retry_cnt = %u.\n",
					    i + 1);
			continue;
		}

		memcpy(desc, &csq->desc[sw_pi], sizeof(*desc));
		trace_ubase_csq_rx(udev->dev, 0, sw_pi, csq->ci, desc);
		csq->ci = ubase_read_dev(&udev->hw, UBASE_CSQ_HEAD_REG);

		if (!(desc->flag & UBASE_CMD_FLAG_OUT)) {
			dev_err_ratelimited(udev->dev,
					    "query fw version wait resp timeout, retry_cnt = %u.\n",
					    i + 1);
			continue;
		}

		if (desc->ret) {
			ret = -le16_to_cpu(desc->ret);
			dev_err_ratelimited(udev->dev,
					    "failed to query fw version, retry_cnt = %u, ret = %d.\n",
					    i + 1, ret);
		} else {
			ret = 0;
		}

		break;
	}

	return ret;
}

static int ubase_cmd_query_version(struct ubase_dev *udev)
{
#define MAX_RETRY_CNT 20

	u32 handshake_val = udev->hw.cmdq.handshake_reg_val;
	struct ubase_query_version_cmd *resp;
	u32 fw_ver, new_val, retry_cnt = 1;
	struct ubase_cmdq_desc desc;
	int ret, clear_ret;

	if (ubase_cmd_support_first_cmd_retry(udev)) {
		new_val = handshake_val | BIT(UBASE_SW_HANDSHAKE_1_DRV_CAP_B) |
			  BIT(UBASE_SW_HANDSHAKE_1_UE_FIRST_CMD_B);
		ret = ubase_cmd_write_handshake1_reg(udev, new_val);
		if (ret)
			return ret;

		retry_cnt = MAX_RETRY_CNT;
	}

	ret = ubase_send_cmd_query_fw_ver(udev, &desc, retry_cnt);
	if (ret)
		goto out;

	clear_bit(UBASE_STATE_CMD_ISOLATED_B, &udev->state_bits);

	resp = (struct ubase_query_version_cmd *)desc.data;
	udev->caps.dev_caps.fw_version = le32_to_cpu(resp->fw_version);
	fw_ver = udev->caps.dev_caps.fw_version;

	ubase_info(udev, "The firmware version is %u.%u.%u.%u\n",
		   u32_get_bits(fw_ver, UBASE_FW_VERSION_BYTE3_MASK),
		   u32_get_bits(fw_ver, UBASE_FW_VERSION_BYTE2_MASK),
		   u32_get_bits(fw_ver, UBASE_FW_VERSION_BYTE1_MASK),
		   u32_get_bits(fw_ver, UBASE_FW_VERSION_BYTE0_MASK));

out:
	if (ubase_cmd_support_first_cmd_retry(udev)) {
		new_val = handshake_val | BIT(UBASE_SW_HANDSHAKE_1_DRV_CAP_B);
		clear_ret = ubase_cmd_write_handshake1_reg(udev, new_val);
		if (!ret)
			ret = clear_ret;
	}

	return ret;
}

static inline void ubase_crq_table_init(struct ubase_dev *udev)
{
	struct ubase_crq_table *crq_table = &udev->crq_table;

	mutex_init(&crq_table->lock);
	INIT_LIST_HEAD(&crq_table->nbs.list);
}

static inline void ubase_crq_table_uninit(struct ubase_dev *udev)
{
	struct ubase_crq_table *crq_table = &udev->crq_table;

	mutex_destroy(&crq_table->lock);
}

int ubase_cmd_init(struct ubase_dev *udev)
{
	int ret;

	set_bit(UBASE_STATE_CMD_DISABLE_B, &udev->state_bits);

	if (!test_bit(UBASE_STATE_RST_HANDLING_B, &udev->state_bits)) {
		ret = ubase_cmd_init_handshake_reg(udev);
		if (ret)
			return ret;

		ubase_crq_table_init(udev);
	}

	ret = ubase_cmd_queue_init(udev);
	if (ret) {
		ubase_err(udev, "failed to init ubase cmd queue.\n");
		goto err_queue_init;
	}

	ubase_arq_init(udev);

	ubase_cmd_init_regs(udev);

	atomic_set(&udev->hw.cmdq.csq_cnt, 0);

	ret = ubase_cmd_query_version(udev);
	if (ret)
		goto err_query_version;

	clear_bit(UBASE_STATE_CMD_DISABLE_B, &udev->state_bits);
	return 0;

err_query_version:
	ubase_cmd_uninit_regs(udev);
	ubase_arq_uninit(udev);
	ubase_cmd_queue_uninit(udev);
err_queue_init:
	if (!test_bit(UBASE_STATE_RST_HANDLING_B, &udev->state_bits)) {
		ubase_crq_table_uninit(udev);
		ubase_cmd_uninit_handshake_reg(udev);
	}

	return ret;
}

void ubase_cmd_disable(struct ubase_dev *udev)
{
#define UBASE_CMDQ_CLEAN_WAIT_TIME	4

	__ubase_cmd_disable(udev);
	/* wait to ensure the firmware completes csq commands. */
	while (atomic_read(&udev->hw.cmdq.csq_cnt))
		msleep(UBASE_CMDQ_CLEAN_WAIT_TIME);

	ubase_cmd_uninit_regs(udev);
}

void ubase_cmd_uninit(struct ubase_dev *udev)
{
	if (udev->reset_stage != UBASE_RESET_STAGE_UNINIT) {
		ubase_cmd_disable(udev);
		/* wait to ensure the firmware completes crq commands. */
		msleep(UBASE_CMDQ_CLEAR_WAIT_TIME);
	}

	ubase_arq_uninit(udev);
	ubase_cmd_queue_uninit(udev);

	if (!test_bit(UBASE_STATE_RST_HANDLING_B, &udev->state_bits)) {
		ubase_crq_table_uninit(udev);
		ubase_cmd_uninit_handshake_reg(udev);
	}
}

void ubase_cmd_setup_basic_desc(struct ubase_cmdq_desc *desc,
				enum ubase_opcode_type opcode, bool is_read,
				u8 num)
{
	memset(desc, 0, sizeof(*desc));
	desc->opcode = cpu_to_le16(opcode);
	desc->flag = UBASE_CMD_FLAG_NO_INTR | UBASE_CMD_FLAG_IN;
	desc->bd_num = num;

	if (is_read)
		desc->flag |= cpu_to_le16(UBASE_CMD_FLAG_WR);
}

static u16 ubase_calc_bd_num(struct ubase_cmd_buf *buf)
{
	u32 data_size = buf->data_size > UBASE_CMD_DATA_LENGTH ?
			buf->data_size - UBASE_CMD_DATA_LENGTH : 0;

	return DIV_ROUND_UP(data_size, sizeof(struct ubase_cmdq_desc)) + 1;
}

static int ubase_cmd_buf_check(struct ubase_dev *udev, struct ubase_cmd_buf *in,
			       struct ubase_cmd_buf *out, u16 *num)
{
#define MAX_BB_NUM	32

	u32 max_data_size = MAX_BB_NUM * sizeof(struct ubase_cmdq_desc) -
			    UBASE_CMD_HEADER_LENGTH;

	if (in->is_read && (!out || !out->data || out->data_size == 0)) {
		ubase_err(udev, "output buffer is empty.\n");
		return -EINVAL;
	}

	if (max_t(u32, in->data_size, out->data_size) > max_data_size) {
		ubase_err(udev,
			  "data size(%u) exceeds the maximum(%u).\n",
			  max_t(u32, in->data_size, out->data_size),
			  max_data_size);
		return -EINVAL;
	}

	*num = max_t(u16, ubase_calc_bd_num(in), ubase_calc_bd_num(out));

	return 0;
}

static void ubase_cmd_setup_desc_by_inbuf(struct ubase_dev *udev,
					  struct ubase_cmd_buf *in,
					  struct ubase_cmdq_desc *desc,
					  u16 num)
{
#define UBASE_CMDQ_DESC_MEMCPY_COMMENT					\
	"the size of the desc is the larger value between in and out."	\
	"the data_size is copied and filled into the subsequent desc."

	ubase_cmd_setup_basic_desc(&desc[0], in->opcode, in->is_read, num);
	if (in->data)
		unsafe_memcpy(desc->data, in->data, in->data_size,
			      UBASE_CMDQ_DESC_MEMCPY_COMMENT);
}

static void ubase_cmd_setup_desc_by_outbuf(struct ubase_dev *udev,
					   struct ubase_cmd_buf *out,
					   struct ubase_cmdq_desc *desc)
{
	if (!out || out->data_size == 0)
		return;

	out->opcode = desc[0].opcode;
	out->is_read = (desc[0].flag & UBASE_CMD_FLAG_WR) ? true : false;
	memcpy(out->data, desc->data, out->data_size);
}

static int ubase_cmd_send_inout_real(struct ubase_dev *udev,
				     struct ubase_cmd_buf *in,
				     struct ubase_cmd_buf *out)
{
	struct ubase_cmdq_desc *desc;
	u16 num;
	int ret;

	ret = ubase_cmd_buf_check(udev, in, out, &num);
	if (ret)
		return ret;

	desc = kcalloc(num, sizeof(struct ubase_cmdq_desc), GFP_ATOMIC);
	if (!desc) {
		ubase_err(udev, "failed to alloc desc, size = %lu.\n",
			  num * sizeof(struct ubase_cmdq_desc));
		return -ENOMEM;
	}

	ubase_cmd_setup_desc_by_inbuf(udev, in, desc, num);

	ret = ubase_send_cmd(udev, desc, num);
	if (ret)
		goto err_send_cmd;

	ubase_cmd_setup_desc_by_outbuf(udev, out, desc);

err_send_cmd:
	kfree(desc);

	return ret;
}

static void ubase_free_bd_data(void *msg_data, u32 bd_num)
{
	if (!msg_data || bd_num <= 1)
		return;

	kfree(msg_data);
}

static void ubase_cmd_exec_callback(struct ubase_dev *udev, u16 opcode,
				    void *msg_data, u32 msg_data_len)
{
	struct ubase_crq_table *crq_table = &udev->crq_table;
	struct ubase_crq_event_nbs *nbs;

	mutex_lock(&crq_table->lock);
	list_for_each_entry(nbs, &crq_table->nbs.list, list) {
		if (nbs->nb.opcode == opcode) {
			nbs->nb.crq_handler(nbs->nb.back, msg_data,
					    msg_data_len);
			break;
		}
	}
	mutex_unlock(&crq_table->lock);
}

static int ubase_gen_multi_bd_data(struct ubase_dev *udev, u32 bd_num,
				   void **msg_data, u32 msg_data_len)
{
	struct ubase_cmdq_ring *crq = &udev->hw.cmdq.crq;
	struct ubase_cmdq_desc *desc;
	u32 pos = 0;
	u32 i;

	*msg_data = kzalloc(msg_data_len, GFP_KERNEL);
	if (!(*msg_data)) {
		ubase_err(udev, "failed to alloc crq msg data.");
		UBASE_MOVE_CRQ_RING_PTR(crq, bd_num);
		return -ENOMEM;
	}

	for (i = 0; i < bd_num; i++) {
		desc = &crq->desc[crq->ci];
		trace_ubase_crq(udev->dev, i, crq->pi, crq->ci, desc);
		if (i == 0) {
			memcpy(*msg_data, desc->data, UBASE_CMD_DATA_LENGTH);
			pos += UBASE_CMD_DATA_LENGTH;
		} else {
			memcpy(*msg_data + pos, desc, sizeof(*desc));
			pos += sizeof(*desc);
		}

		UBASE_MOVE_CRQ_RING_PTR(crq, 1);
	}

	return 0;
}

static void ubase_gen_single_bd_data(struct ubase_dev *udev, void **msg_data)
{
	struct ubase_cmdq_ring *crq = &udev->hw.cmdq.crq;
	struct ubase_cmdq_desc *desc;

	desc = &crq->desc[crq->ci];
	trace_ubase_crq(udev->dev, 1, crq->pi, crq->ci, desc);
	*msg_data = crq->desc[crq->ci].data;
	UBASE_MOVE_CRQ_RING_PTR(crq, 1);
}

static int ubase_gen_bd_data(struct ubase_dev *udev, u32 bd_num,
			     void **msg_data, u32 msg_data_len)
{
	if (bd_num == 1) {
		ubase_gen_single_bd_data(udev, msg_data);
		return 0;
	}

	return ubase_gen_multi_bd_data(udev, bd_num, msg_data, msg_data_len);
}

static bool ubase_cmd_crq_empty(struct ubase_dev *udev, struct ubase_hw *hw)
{
	hw->cmdq.crq.pi = ubase_read_dev(hw, UBASE_CRQ_TAIL_REG);

	return hw->cmdq.crq.pi == hw->cmdq.crq.ci;
}

static void ubase_cmd_crq_handler(struct ubase_dev *udev)
{
	struct ubase_cmdq_ring *crq = &udev->hw.cmdq.crq;
	u32 msg_data_len;
	void *msg_data;
	u16 opcode;
	u8 bd_num;
	u8 flag;
	int ret;

	while (!ubase_cmd_crq_empty(udev, &udev->hw)) {
		if (test_bit(UBASE_STATE_CMD_DISABLE_B, &udev->state_bits)) {
			ubase_warn_rl(udev, cmdq_is_disable,
				      "command queue needs re-initializing.\n");
			return;
		}

		opcode = crq->desc[crq->ci].opcode;
		bd_num = crq->desc[crq->ci].bd_num;
		flag = crq->desc[crq->ci].flag;

		if (unlikely(!bd_num || !(flag & UBASE_CMD_FLAG_OUT))) {
			dev_err_ratelimited(udev->dev,
					    "drop invalid crq message, opcode = 0x%x, bd_num = %u, flag = 0x%x.\n",
					    opcode, bd_num, flag);
			crq->ci = crq->pi;
			ubase_write_dev(&udev->hw, UBASE_CRQ_HEAD_REG, crq->ci);
			continue;
		}
		msg_data_len = bd_num * sizeof(struct ubase_cmdq_desc) -
			       UBASE_CMD_HEADER_LENGTH;

		ret = ubase_gen_bd_data(udev, bd_num, &msg_data, msg_data_len);
		if (ret) {
			ubase_write_dev(&udev->hw, UBASE_CRQ_HEAD_REG, crq->ci);
			continue;
		}

		if (ubase_is_arq_msg(opcode))
			ubase_add_to_arq(udev, opcode, msg_data, msg_data_len);
		else
			ubase_cmd_exec_callback(udev, opcode, msg_data,
						msg_data_len);

		ubase_free_bd_data(msg_data, bd_num);
		ubase_write_dev(&udev->hw, UBASE_CRQ_HEAD_REG, crq->ci);
	}
}

void ubase_crq_service_task(struct ubase_delay_work *ubase_work)
{
	struct ubase_dev *udev = container_of(ubase_work, struct ubase_dev,
				 service_task);
	struct ubase_crq_table *crq_table = &udev->crq_table;

	if (!test_and_clear_bit(UBASE_STATE_CRQ_SERVICE_SCHED,
				&udev->service_task.state))
		return;

	if (time_is_before_eq_jiffies(crq_table->last_crq_scheduled +
				      UBASE_CRQ_SCHED_TIMEOUT))
		ubase_warn(udev,
			   "crq service task is scheduled after %ums on cpu%d!\n",
			   jiffies_to_msecs(jiffies - crq_table->last_crq_scheduled),
			   smp_processor_id());

	ubase_cmd_crq_handler(udev);
}

static inline bool ubase_mbx_need_extend_timeout(struct ubase_dev *udev,
						 struct ubase_mbx_attr *attr)
{
	return (udev->caps.hw_ver == UBASE_HW_VER_K_0) &&
	       (attr->op == UBASE_MB_DESTROY_JFS_CONTEXT ||
		attr->op == UBASE_MB_DESTROY_RC_CONTEXT);
}

static inline u32 ubase_mbx_get_send_cmd_timeout(struct ubase_dev *udev,
						 struct ubase_mbx_attr *attr)
{
	return ubase_mbx_need_extend_timeout(udev, attr) ?
	       del_jfs_send_cmd_timeout : UBASE_MBX_TX_TIMEOUT;
}

static inline u32 ubase_mbx_get_wait_ae_timeout(struct ubase_dev *udev,
						struct ubase_mbx_attr *attr)
{
	return ubase_mbx_need_extend_timeout(udev, attr) ?
	       del_jfs_wait_ae_timeout : UBASE_MBX_TX_TIMEOUT;
}

static int ubase_cmd_wait_mbx_completed(struct ubase_dev *udev,
					union ubase_mbox *mbx,
					struct ubase_mbx_attr *attr)
{
	u32 timeout = ubase_mbx_get_wait_ae_timeout(udev, attr);
	struct ubase_mbx_event_context *ctx = &udev->mb_cmd.ctx;
	struct ubase_irq_table *irq_table = &udev->irq_table;
	struct ubase_aeq *aeq = &irq_table->aeq;
	int ret;

	atomic_inc(&udev->mb_cmd.mbx_cnt);
	complete(&aeq->poll);
	if (!wait_for_completion_timeout(&ctx->done,
					 msecs_to_jiffies(timeout))) {
		ubase_err_rl(udev, mailbox_cmd_timeout,
			     "cmd seq_num 0x%x mailbox cmd code 0x%x timeout.\n",
			     ctx->seq_num, mbx->cmd);
		atomic_dec(&udev->mb_cmd.mbx_cnt);
		udev->mbx_stats.event_hw_timeout_cnt++;
		if (attr->op == UBASE_MB_DESTROY_JFS_CONTEXT)
			udev->mbx_stats.destroy_jfs_event_hw_timeout_cnt++;

		return -EBUSY;
	}

	ret = ctx->result;
	if (ret)
		ubase_err(udev,
			  "cmd seq_num(0x%x) mailbox cmd code(0x%x) error, ret = %d.\n",
			  ctx->seq_num, mbx->cmd, ret);

	atomic_dec(&udev->mb_cmd.mbx_cnt);

	return ret;
}

static void ubase_setup_mbx_info(struct ubase_dev *udev, union ubase_mbox *mbx)
{
	mbx->seq_num = ++udev->mb_cmd.ctx.seq_num;
	mbx->event_en = 1;
}

static void ubase_mbx_log_busy_stats(struct ubase_dev *udev)
{
	ubase_err_rl(udev, mbx_buff_not_empty,
		     "incomplete mailbox events exist, mbx stats: %llu, %llu, %llu, %llu, %llu, %llu, %llu, %llu, %llu, %llu\n",
		     udev->mbx_stats.event_hw_cnt,
		     udev->mbx_stats.cmd_timeout_cnt,
		     udev->mbx_stats.event_hw_timeout_cnt,
		     udev->mbx_stats.destroy_jfs_cmd_timeout_cnt,
		     udev->mbx_stats.destroy_jfs_event_hw_timeout_cnt,
		     udev->mbx_stats.ae_cnt,
		     udev->mbx_stats.seq_num_err_cnt,
		     udev->mbx_stats.buff_cnt,
		     udev->mbx_stats.buff_free_cnt,
		     udev->mbx_stats.buff_not_empty_cnt);
}

int ubase_post_mailbox_by_event(struct ubase_dev *udev,
				struct ubase_cmd_buf *in,
				struct ubase_cmd_buf *out,
				struct ubase_cmd_mailbox *mailbox,
				struct ubase_mbx_attr *attr)
{
#define RETRY_INTERVAL_MIN	4000
#define RETRY_INTERVAL_MAX	5000

	u32 timeout = ubase_mbx_get_send_cmd_timeout(udev, attr);
	struct ubase_mbx_event_context *ctx = &udev->mb_cmd.ctx;
	union ubase_mbox *mbx = (union ubase_mbox *)in->data;
	unsigned long end, flags;
	int ret;

	if (!mbx) {
		ubase_err(udev, "input mailbox data field is empty.\n");
		return -EINVAL;
	}

	raw_spin_lock_irqsave(&udev->mb_cmd.mbx_lock, flags);
	if (ctx->mbx_buff) {
		raw_spin_unlock_irqrestore(&udev->mb_cmd.mbx_lock, flags);
		udev->mbx_stats.buff_not_empty_cnt++;
		ubase_mbx_log_busy_stats(udev);
		return -EBUSY;
	}

	reinit_completion(&ctx->done);
	ubase_setup_mbx_info(udev, mbx);
	raw_spin_unlock_irqrestore(&udev->mb_cmd.mbx_lock, flags);

	trace_ubase_alloc_mailbox_user(udev->dev, &mailbox->count, ctx->seq_num);
	if (atomic_inc_not_zero(&mailbox->count)) {
		ctx->mbx_buff = mailbox;
		udev->mbx_stats.buff_cnt++;
	}

	trace_ubase_add_mailbox_count(udev->dev, &mailbox->count, ctx->seq_num);

	end = msecs_to_jiffies(timeout) + jiffies;
	while (1) {
		ret = __ubase_cmd_send_inout(udev, in, out);
		if (!ret)
			break;

		if (time_after(jiffies, end)) {
			ubase_err_rl(udev, wait_mbox_fail,
				     "failed to wait mbox, ret = %d.\n",
				     ret);
			udev->mbx_stats.cmd_timeout_cnt++;
			if (attr->op == UBASE_MB_DESTROY_JFS_CONTEXT)
				udev->mbx_stats.destroy_jfs_cmd_timeout_cnt++;

			raw_spin_lock_irqsave(&udev->mb_cmd.mbx_lock, flags);
			ubase_mailbox_buff_free(udev);
			raw_spin_unlock_irqrestore(&udev->mb_cmd.mbx_lock, flags);
			return -ETIMEDOUT;
		}

		usleep_range(RETRY_INTERVAL_MIN, RETRY_INTERVAL_MAX);
	}

	udev->mbx_stats.event_hw_cnt++;

	return ubase_cmd_wait_mbx_completed(udev, mbx, attr);
}

int __ubase_cmd_send_inout(struct ubase_dev *udev, struct ubase_cmd_buf *in,
			   struct ubase_cmd_buf *out)
{
	if (!in) {
		ubase_err(udev, "input buffer is empty.\n");
		return -EINVAL;
	}

	if (udev->reset_stage == UBASE_RESET_STAGE_UNINIT)
		return -EAGAIN;

	return ubase_cmd_send_inout_real(udev, in, out);
}

int __ubase_cmd_send_in(struct ubase_dev *udev, struct ubase_cmd_buf *in)
{
	struct ubase_cmd_buf out;

	out.data_size = 0;

	return __ubase_cmd_send_inout(udev, in, &out);
}

/**
 * ubase_cmd_send_inout_ex() - query(and write) cmd extension function
 * @aux_dev: auxiliary device
 * @in: the intput cmd buff
 * @out: the output cmd buff
 * @time_out: timeout duration, unit: ms
 *
 * When the timeout parameter is set to 0, this function behaves the same as
 * 'ubase_cmd_send_inout'. When the timeout parameter is not 0, if the cmdq
 * channel is disabled and it recovers within the timeout period, the cmdq can
 * still process commands normally.
 * This function is applicable to scenarios such as concurrent resets, where the
 * cmdq channel is first set to be disabled and then restored to normal operation.
 *
 * Context: Process context. Takes and releases <lock>, BH-safe. May sleep.
 * Return: 0 on success, negative error code otherwise
 */
int ubase_cmd_send_inout_ex(struct auxiliary_device *aux_dev,
			    struct ubase_cmd_buf *in, struct ubase_cmd_buf *out,
			    u32 time_out)
{
	struct ubase_dev *udev;
	u32 try_cnt = 0;

	if (!aux_dev || !in || !out)
		return -EINVAL;

	udev = ubase_get_udev_by_adev(aux_dev);
	if (!time_out)
		return __ubase_cmd_send_inout(udev, in, out);

	while (test_bit(UBASE_STATE_CMD_DISABLE_B, &udev->state_bits) &&
	       (try_cnt * UBASE_CMDQ_WAIT_TIME) < time_out) {
		msleep(UBASE_CMDQ_WAIT_TIME);
		try_cnt++;
	}

	if ((try_cnt * UBASE_CMDQ_WAIT_TIME) >= time_out) {
		ubase_warn(udev,
			   "cmd send timeout, due to cmd enter disable state for %ums.\n",
			   try_cnt * UBASE_CMDQ_WAIT_TIME);
		return -EBUSY;
	}

	return __ubase_cmd_send_inout(udev, in, out);
}
EXPORT_SYMBOL(ubase_cmd_send_inout_ex);

/**
 * ubase_cmd_send_inout() - query(and write) cmd function
 * @aux_dev: auxiliary device
 * @in: the intput cmd buff
 * @out: the output cmd buff
 *
 * The firmware determines the processing behavior based on 'in->opcode'.
 * 'in->data_size' and 'in->data' represent the length of valid data and the
 * address where the data is stored for interaction with the firmware.
 * 'in->is_read' determines whether to read the query results.
 * 'out->data_size' and 'out->data' represent the length of valid data and the
 * address where the data is stored for the reading the query results.
 *
 * Context: Process context. Takes and releases <lock>, BH-safe.
 * Return: 0 on success, negative error code otherwise
 */
int ubase_cmd_send_inout(struct auxiliary_device *aux_dev,
			 struct ubase_cmd_buf *in,
			 struct ubase_cmd_buf *out)
{
	if (!aux_dev || !in || !out)
		return -EINVAL;

	return __ubase_cmd_send_inout(__ubase_get_udev_by_adev(aux_dev), in, out);
}
EXPORT_SYMBOL(ubase_cmd_send_inout);

/**
 * ubase_cmd_send_in_ex() - write cmd extension function
 * @aux_dev: auxiliary device
 * @in: the intput cmd buff
 * @time_out: timeout duration, unit: ms
 *
 * When the timeout parameter is set to 0, this function behaves the same as
 * 'ubase_cmd_send_in'. When the timeout parameter is not 0, if the cmdq
 * channel is disabled and it recovers within the timeout period, the cmdq can
 * still process commands normally.
 * This function is applicable to scenarios such as concurrent resets, where the
 * cmdq channel is first set to disabled and then restored to normal operation.
 *
 * Context: Process context. Takes and releases <lock>, BH-safe. May sleep.
 * Return: 0 on success, negative error code otherwise
 */
int ubase_cmd_send_in_ex(struct auxiliary_device *aux_dev,
			 struct ubase_cmd_buf *in, u32 time_out)
{
	struct ubase_cmd_buf out;

	if (!aux_dev || !in)
		return -EINVAL;

	out.data_size = 0;

	return ubase_cmd_send_inout_ex(aux_dev, in, &out, time_out);
}
EXPORT_SYMBOL(ubase_cmd_send_in_ex);

/**
 * ubase_cmd_send_in() - write cmd function
 * @aux_dev: auxiliary device
 * @in: the intput cmd buff
 *
 * This function is only used for writing cmdq opcodes. 'in->is_read' must be
 * false. The firmware determines the processing behavior based on 'in->opcode'.
 * 'in->data_size' and 'in->data' represent the length of valid data and the
 * address where the data is stored for interaction with the firmware.
 *
 * Context: Process context. Takes and releases <lock>, BH-safe.
 * Return: 0 on success, negative error code otherwise
 */
int ubase_cmd_send_in(struct auxiliary_device *aux_dev,
		      struct ubase_cmd_buf *in)
{
	if (!aux_dev || !in)
		return -EINVAL;

	return __ubase_cmd_send_in(__ubase_get_udev_by_adev(aux_dev), in);
}
EXPORT_SYMBOL(ubase_cmd_send_in);

static int __ubase_cmd_get_data_size(struct ubase_dev *udev, u16 opcode,
				     u16 *data_size)
{
	struct ubase_cmdq_desc desc;
	u8 bd_num;
	int ret;

	ubase_cmd_setup_basic_desc(&desc, opcode, true, 1);
	desc.flag |= UBASE_CMD_FLAG_GET_BD_NUM;

	ret = ubase_send_cmd(udev, &desc, 1);
	if (ret) {
		ubase_err(udev,
			  "failed to send cmd in get cmd data size, opcode = 0x%x, ret = %d.\n",
			  opcode, ret);
		return ret;
	}

	bd_num = *(u8 *)desc.data;
	if (unlikely(!bd_num)) {
		ubase_err(udev,
			  "failed to get cmd data size, bd_num = %u, opcode = 0x%x.\n",
			  bd_num, opcode);
		return -EIO;
	}

	*data_size = bd_num * sizeof(desc) - UBASE_CMD_HEADER_LENGTH;

	return 0;
}

/**
 * ubase_cmd_get_data_size() - obtain the valid data length from cmdq opcode
 * @aux_dev: auxiliary device
 * @opcode: cmdq opcode
 * @data_size: Save the valid data length of cmdq opcode
 *
 * For each opcode, the firmware has a corresponding valid data length.
 * This function queries the firmware to obtain the valid data length
 * corresponding to the opcode.
 *
 * Context: Process context. Takes and releases <lock>, BH-safe.
 * Return: 0 on success, negative error code otherwise
 */
int ubase_cmd_get_data_size(struct auxiliary_device *aux_dev, u16 opcode,
			    u16 *data_size)
{
	if (!aux_dev || !data_size)
		return -EINVAL;

	return __ubase_cmd_get_data_size(__ubase_get_udev_by_adev(aux_dev),
					 opcode, data_size);
}
EXPORT_SYMBOL(ubase_cmd_get_data_size);

int __ubase_register_crq_event(struct ubase_dev *udev,
			       struct ubase_crq_event_nb *nb)
{
	struct ubase_crq_event_nbs *nbs, *tmp, *new_nbs;
	struct ubase_crq_table *crq_table;
	int ret;

	crq_table = &udev->crq_table;
	mutex_lock(&crq_table->lock);
	list_for_each_entry_safe(nbs, tmp, &crq_table->nbs.list, list) {
		if (unlikely(nbs->nb.opcode == nb->opcode)) {
			ret = -EEXIST;
			goto err_crq_register;
		}
	}

	new_nbs = kzalloc(sizeof(*new_nbs), GFP_KERNEL);
	if (!new_nbs) {
		ret = -ENOMEM;
		goto err_crq_register;
	}

	new_nbs->nb = *nb;
	list_add_tail(&new_nbs->list, &crq_table->nbs.list);
	mutex_unlock(&crq_table->lock);

	return 0;

err_crq_register:
	mutex_unlock(&crq_table->lock);

	ubase_err(udev, "failed to register crq event, opcode = 0x%x, ret = %d.\n",
		  nb->opcode, ret);
	return ret;
}

/**
 * ubase_register_crq_event() - register crq event processing function
 * @aux_dev: auxiliary device
 * @nb: the crq event notification block
 *
 * Register the crq handler function. When the firmware reports a crq event,
 * if the opcode reported by the firmware matches the registered 'nb->opcode',
 * the 'nb->crq_handler' function will be called to process it.
 *
 * Context: Any context.
 * Return: 0 on success, negative error code otherwise
 */
int ubase_register_crq_event(struct auxiliary_device *aux_dev,
			     struct ubase_crq_event_nb *nb)
{
	struct ubase_dev *udev;

	if (!aux_dev || !nb || !nb->crq_handler)
		return -EINVAL;

	udev = __ubase_get_udev_by_adev(aux_dev);
	return __ubase_register_crq_event(udev, nb);
}
EXPORT_SYMBOL(ubase_register_crq_event);

void __ubase_unregister_crq_event(struct ubase_dev *udev, u16 opcode)
{
	struct ubase_crq_event_nbs *nbs, *tmp;
	struct ubase_crq_table *crq_table;

	crq_table = &udev->crq_table;
	mutex_lock(&crq_table->lock);
	list_for_each_entry_safe(nbs, tmp, &crq_table->nbs.list, list) {
		if (nbs->nb.opcode == opcode) {
			list_del(&nbs->list);
			kfree(nbs);
			break;
		}
	}
	mutex_unlock(&crq_table->lock);
}

/**
 * ubase_unregister_crq_event() - unregister crq event processing function
 * @aux_dev: auxiliary device
 * @opcode: cmdq crq opcode
 *
 * Unregisters the crq processing function. This function is called when user
 * no longer want to handle the crq opcode events reported by the firmware.
 *
 * Context: Any context.
 */
void ubase_unregister_crq_event(struct auxiliary_device *aux_dev, u16 opcode)
{
	struct ubase_dev *udev;

	if (!aux_dev)
		return;

	udev = __ubase_get_udev_by_adev(aux_dev);
	__ubase_unregister_crq_event(udev, opcode);
}
EXPORT_SYMBOL(ubase_unregister_crq_event);

void ubase_mask_key_words(struct ubase_cmdq_desc *desc, u16 opc, int idx)
{
	struct ubase_cfg_dma_buf_req *req;
	union ubase_mbox *mb;

	switch (opc) {
	case UBASE_OPC_TP_TIMER_VA_CONFIG:
	case UBASE_OPC_TP_EXTDB_VA_CONFIG:
	case UBASE_OPC_TA_EXTDB_VA_CONFIG:
	case UBASE_OPC_TA_TIMER_VA_CONFIG:
		if (idx)
			return;
		req = (struct ubase_cfg_dma_buf_req *)desc->data;
		req->addr_l = 0;
		req->addr_h = 0;
		break;
	case UBASE_OPC_POST_MB:
		if (idx)
			return;
		mb = (union ubase_mbox *)desc->data;
		mb->in_param_l = 0;
		mb->in_param_h = 0;
		break;
	case UBASE_OPC_CFG_VPORT_BUF:
		if (idx)
			memset(desc, 0, sizeof(struct ubase_cmdq_desc));
		else
			memset(desc->data, 0, sizeof(desc->data));
		break;
	default:
		return;
	}
}
