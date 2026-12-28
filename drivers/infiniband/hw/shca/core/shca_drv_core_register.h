/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_REGISTER_H__
#define __SHCA_DRV_CORE_REGISTER_H__

#include <linux/delay.h>
#include <linux/rwsem.h>
#include <linux/pci.h>

#include "shca_ifc_hw.h"
#include "shca_ifc_fw.h"
#include "shca_endian.h"
#include "shca_driver.h"
#include "shca_drv_core_tout.h"

#define SHCA_SET_DATA_LINK_RESET   (0x1)
#define SHCA_SET_DATA_LINK_SOC_RESET   (0x1)

#define SHCA_FW_FSM_DISCONNECT 0x10

#define PCIESYS_DROP_STOP_CAP_OFFSET 0xfc
#define PCIESYS_R5_READY_STATUS_OFFSET 0xf8

#ifndef __maybe_unused
#define __maybe_unused __attribute__((unused))
#endif

static inline const S8 *drv_core_fw_run_state_to_str(U8 state)
{
	static const S8 *drv_core_fw_run_state_str[] = {
		[SHCA_FW_FSM_ERR_STAT]  = "FW_ERR_STAT",
		[SHCA_FW_FSM_UNINITIAL] = "FW_STATE_UNINITIAL",
		[SHCA_FW_FSM_WAIT]	= "FW_STATE_WAIT",
		[SHCA_FW_FSM_READY]	= "FW_STATE_READY",
		[SHCA_FW_FSM_OPERATION]	= "FW_STATE_OPERATION",
		[SHCA_FW_FSM_MAX]	= "UNKNOWN STATE",
		"UNKNOWN STATE",
		"UNKNOWN STATE",
		"UNKNOWN STATE",
		"UNKNOWN STATE",
		"UNKNOWN STATE",
		"UNKNOWN STATE",
		"UNKNOWN STATE",
		"UNKNOWN STATE",
		"UNKNOWN STATE",
		"UNKNOWN STATE",
		[SHCA_FW_FSM_DISCONNECT] = "FW_STATE_DISCONNECT"
	};
	state = state > SHCA_FW_FSM_DISCONNECT ? SHCA_FW_FSM_MAX : state;
	return drv_core_fw_run_state_str[state];
}

__maybe_unused static inline U8 drv_core_get_fw_rev_major(struct shca_core_dev *dev)
{
	return (SHCA_LE_32_TO_HOST(ioread32(&dev->pci_bar_reg->fw_majorv_minorv_patchv))
		>> SHCA_OFFSET_24) & 0xff;
}

__maybe_unused static inline U16 drv_core_get_fw_rev_minor(struct shca_core_dev *dev)
{
	return (SHCA_LE_32_TO_HOST(ioread32(&dev->pci_bar_reg->fw_majorv_minorv_patchv))
		>> SHCA_OFFSET_8) & 0xffff;
}

__maybe_unused static inline U8 drv_core_get_fw_rev_subminor(struct shca_core_dev *dev)
{
	return SHCA_LE_32_TO_HOST(ioread32(&dev->pci_bar_reg->fw_majorv_minorv_patchv)) & 0xff;
}

__maybe_unused static inline U16 drv_core_get_fw_rev_build_num(struct shca_core_dev *dev)
{
	return (SHCA_LE_32_TO_HOST(ioread32(&dev->pci_bar_reg->fw_buildnum_cmdv)) >> SHCA_OFFSET_16) & 0xffff;
}

__maybe_unused static inline U8 drv_core_get_cmd_ifc_rev(struct shca_core_dev *dev)
{
	return (SHCA_LE_32_TO_HOST(ioread32(&dev->pci_bar_reg->fw_buildnum_cmdv)) >> SHCA_OFFSET_8) & 0xff;
}

__maybe_unused static BOOL drv_core_write_cmdq_dma_addr(struct shca_core_dev *dev,
	dma_addr_t dma_addr)
{
	U32 cmd_addr_h = (U32)((U64)(dma_addr) >> SHCA_OFFSET_32);
	U32 cmd_addr_l = (U32)(dma_addr);

	if (unlikely(cmd_addr_l & 0xfff)) {
		LOG_DEV_ERROR(DEV_BDF(dev), "invalid command queue address\n");
		return SHCA_FALSE;
	}
	iowrite32(SHCA_HOST_TO_LE_32(cmd_addr_h), &dev->pci_bar_reg->cmdq_phy_addr_h);
	iowrite32(SHCA_HOST_TO_LE_32(cmd_addr_l), &dev->pci_bar_reg->cmdq_phy_addr_l);

	return SHCA_TRUE;
}

__maybe_unused static inline U16 drv_core_read_cmdq_depth(struct shca_core_dev *dev)
{
	return SHCA_LE_32_TO_HOST(ioread32(&dev->pci_bar_reg->cmdq_depth_stride)) >> SHCA_OFFSET_16;
}

__maybe_unused static inline U16 drv_core_read_cmdq_width(struct shca_core_dev *dev)
{
	return SHCA_LE_32_TO_HOST(ioread32(&dev->pci_bar_reg->cmdq_depth_stride)) & 0xffff;
}

__maybe_unused static inline VOID drv_core_write_cmd_dbell(struct shca_core_dev *dev, U32 dbell_mask)
{
	iowrite32(SHCA_HOST_TO_LE_32(dbell_mask), &dev->pci_bar_reg->cmd_dbell);
}

__maybe_unused static inline VOID drv_core_write_cmd_done(struct shca_core_dev *dev, U32 done_mask)
{
	iowrite32(SHCA_HOST_TO_LE_32(done_mask), &dev->pci_bar_reg->cmd_done);
}

__maybe_unused static inline U32 drv_core_read_cmd_done(struct shca_core_dev *dev)
{
	return SHCA_LE_32_TO_HOST(ioread32(&dev->pci_bar_reg->cmd_done));
}

__maybe_unused static inline U8 drv_core_read_fw_state(struct shca_core_dev *dev)
{
	U32 reg_value;
	U8 fw_state;

	reg_value = (SHCA_LE_32_TO_HOST(ioread32(&dev->pci_bar_reg->fw_run_state)));
	if (unlikely(reg_value == 0xffffffff)) {
		fw_state = SHCA_FW_FSM_DISCONNECT;
		goto end;
	}

	fw_state = reg_value & 0xf;
end:
	return fw_state;
}

__maybe_unused static inline VOID drv_core_set_swreset(struct shca_core_dev *dev)
{
	iowrite32(SHCA_HOST_TO_LE_32(SHCA_SET_DATA_LINK_RESET), &dev->pci_bar_reg->swreset);
}

__maybe_unused static inline S32 drv_core_get_swreset(struct shca_core_dev *dev)
{
	return SHCA_LE_32_TO_HOST(ioread32(&dev->pci_bar_reg->swreset));
}

__maybe_unused static inline VOID drv_core_set_global_reset(struct shca_core_dev *dev)
{
	down_write(&dev->internal_error_sem);
	iowrite32(SHCA_HOST_TO_LE_32(SHCA_SET_DATA_LINK_SOC_RESET), &dev->pci_bar_reg->global_reset);
	up_write(&dev->internal_error_sem);
	msleep(drv_core_tout_ms(dev, SHCA_TO_HCA_GLOBAL_RESET_SLEEP_MS));
}

__maybe_unused static inline S32 drv_core_get_global_reset(struct shca_core_dev *dev)
{
	return SHCA_LE_32_TO_HOST(ioread32(&dev->pci_bar_reg->global_reset));
}

__maybe_unused static inline U32 drv_core_read_cmd_exec_to(struct shca_core_dev *dev)
{
	return SHCA_LE_32_TO_HOST(ioread32(&dev->pci_bar_reg->cmd_exec_to));
}

__maybe_unused static inline U32 drv_core_read_cmd_q_init_to(struct shca_core_dev *dev)
{
	return SHCA_LE_32_TO_HOST(ioread32(&dev->pci_bar_reg->cmd_q_init_to));
}

__maybe_unused static inline U32 drv_core_read_health_hw_id(struct shca_core_dev *dev)
{
	struct shca_core_health *health = &dev->priv.health;
	struct health_buffer __iomem *h = health->health;

	return SHCA_LE_32_TO_HOST(ioread32(&h->hw_id));
}

__maybe_unused static inline U32 drv_core_read_health_rfr_val(struct shca_core_dev *dev)
{
	struct shca_core_health *health = &dev->priv.health;
	struct health_buffer __iomem *h = health->health;
	union rfr_reg rfr;

	rfr.val = SHCA_LE_32_TO_HOST(ioread32(&h->rfr.val));
	return rfr.val;
}

__maybe_unused static inline U8 drv_core_read_health_irisc_index(struct shca_core_dev *dev)
{
	struct shca_core_health *health = &dev->priv.health;
	struct health_buffer __iomem *h = health->health;
	union irisc_index_synd_reg irisc_index_synd;

	irisc_index_synd.val = SHCA_LE_32_TO_HOST(ioread32(&h->irisc_index_synd.val));
	return irisc_index_synd.reg.irisc_index;
}

__maybe_unused static inline U8 drv_core_read_health_synd(struct shca_core_dev *dev)
{
	struct shca_core_health *health = &dev->priv.health;
	struct health_buffer __iomem *h = health->health;
	union irisc_index_synd_reg irisc_index_synd;

	irisc_index_synd.val = SHCA_LE_32_TO_HOST(ioread32(&h->irisc_index_synd.val));
	return irisc_index_synd.reg.synd;

}
__maybe_unused static inline U16 drv_core_read_health_ext_synd(struct shca_core_dev *dev)
{
	struct shca_core_health *health = &dev->priv.health;
	struct health_buffer __iomem *h = health->health;
	union irisc_index_synd_reg irisc_index_synd;

	irisc_index_synd.val = SHCA_LE_32_TO_HOST(ioread32(&h->irisc_index_synd.val));
	return irisc_index_synd.reg.ext_synd;
}

__maybe_unused static inline U32 drv_core_read_health_counter(struct shca_core_dev *dev)
{
	struct shca_core_health *health = &dev->priv.health;

	return SHCA_LE_32_TO_HOST(ioread32(health->health_counter));
}

__maybe_unused static inline VOID drv_core_write_drv_heartbeat(struct shca_core_dev *dev, U32 counter)
{
	iowrite32(SHCA_HOST_TO_LE_32(counter), &dev->pci_bar_reg->drv_heartbeat);
}

__maybe_unused static inline S32 drv_core_read_io_eqn(struct shca_core_dev *dev,
															enum drv_core_events_type type)
{
	return SHCA_LE_32_TO_HOST(ioread32(&dev->pci_bar_reg->rdma_eq_aeqid[type]));
}

__maybe_unused static inline VOID drv_core_write_io_eqn(struct shca_core_dev *dev,
												enum drv_core_events_type type, U32 eq_io_id)
{
	iowrite32(SHCA_HOST_TO_LE_32(eq_io_id), &dev->pci_bar_reg->rdma_eq_aeqid[type]);
}

__maybe_unused static inline S32 drv_core_read_io_pf1_eqn(struct shca_core_dev *dev,
															enum drv_core_events_type type)
{
	return SHCA_LE_32_TO_HOST(ioread32(&dev->pci_bar_reg->rdma_eq_aeqid_pf1[type]));
}

__maybe_unused static inline VOID drv_core_write_io_pf1_eqn(struct shca_core_dev *dev,
												enum drv_core_events_type type, U32 eq_io_id)
{
	iowrite32(SHCA_HOST_TO_LE_32(eq_io_id), &dev->pci_bar_reg->rdma_eq_aeqid_pf1[type]);
}

__maybe_unused static inline U32 drv_core_read_mgt_eqn(struct shca_core_dev *dev)
{
	return SHCA_LE_32_TO_HOST(ioread32(&dev->pci_bar_reg->mgt_eq_aeqid));
}

__maybe_unused static inline VOID drv_core_write_mgt_eqn(struct shca_core_dev *dev, U32 eq_cmd_id)
{
	iowrite32(SHCA_HOST_TO_LE_32(eq_cmd_id), &dev->pci_bar_reg->mgt_eq_aeqid);
}

__maybe_unused static inline VOID drv_core_write_general_irq(struct shca_core_dev *dev, U32 cmd)
{
	iowrite32(SHCA_HOST_TO_LE_32(cmd), &dev->pci_bar_reg->general_irq);
}

__maybe_unused static inline U32 drv_core_read_cmd_completion_status(struct shca_core_dev *dev)
{
	return SHCA_LE_32_TO_HOST(ioread32(&dev->pci_bar_reg->cmd_completion_status));
}

__maybe_unused static inline S32 drv_core_read_pciesys_drop_stop(struct shca_core_dev *dev, U8 *val)
{
	S32 pos;
	S32 ret = 0;

	pos = pci_find_ext_capability(dev->pdev, PCI_EXT_CAP_ID_VNDR);
	if (!pos) {
		ret = -EIO;
		goto out;
	}

	ret = pci_read_config_byte(dev->pdev, pos + PCIESYS_DROP_STOP_CAP_OFFSET, val);

out:
	return ret;
}

__maybe_unused static inline S32 drv_core_read_pciesys_r5_ready_status(struct shca_core_dev *dev, U32 *val)
{
	S32 pos;
	S32 ret = 0;

	pos = pci_find_ext_capability(dev->pdev, PCI_EXT_CAP_ID_VNDR);
	if (!pos) {
		ret = -EIO;
		goto out;
	}

	ret = pci_read_config_dword(dev->pdev, pos + PCIESYS_R5_READY_STATUS_OFFSET, val);
	if (ret)
		goto out;

	*val = SHCA_LE_32_TO_HOST(*val);
out:
	return ret;
}

void drv_core_reg_debugfs_init(struct shca_core_dev *dev);
void drv_core_reg_debugfs_uninit(struct shca_core_dev *dev);

#endif
