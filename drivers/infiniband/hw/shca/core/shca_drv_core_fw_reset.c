// SPDX-License-Identifier: GPL-2.0-only

#include <linux/delay.h>
#include <linux/bitmap.h>
#include <linux/atomic.h>
#include <linux/pci.h>
#include <linux/pci_regs.h>
#include <linux/sched.h>

#include "shca_driver.h"
#include "shca_types.h"
#include "shca_drv_core_fw.h"
#include "shca_drv_core_fw_reset.h"
#include "shca_drv_core_fw_reset_debugfs.h"
#include "shca_drv_core_tout.h"
#include "shca_drv_core_eq.h"
#include "shca_drv_core_health.h"
#include "shca_drv_core_hw_monitor.h"
#include "shca_drv_log.h"
#include "shca_drv_core_register.h"
#include "shca_drv_core_cmd.h"
#include "shca_drv_core_common.h"

STATIC void drv_core_sync_reset_events_handle(struct shca_fw_reset *fw_reset, struct shca_drv_core_eqe *eqe)
{
	U8 rst_bit;
	U8 sync_event_rst_type;
	struct drv_core_eqe_sync_fw_update *sync_fw_update_eqe;

	sync_fw_update_eqe = &eqe->data.sync_fw_update;
	sync_event_rst_type = sync_fw_update_eqe->sync_rst_state & SYNC_RST_STATE_MASK;
	switch (sync_event_rst_type) {
	case SHCA_SYNC_RST_STATE_RESET_NOW:
		LOG_DEV_INFO(DEV_BDF(fw_reset->dev), "receive SHCA_SYNC_RST_STATE_RESET_NOW type is %s\n",
					drv_core_sync_rst_type_to_str(sync_fw_update_eqe->sync_rst_type));

		rst_bit = sync_fw_update_eqe->sync_rst_type;

		if (test_bit(rst_bit, &fw_reset->sync_rst_type_bits)) {
			LOG_DEV_WARN(DEV_BDF(fw_reset->dev), "the previous %s is in progress, abort the current reset\n",
					drv_core_sync_rst_type_to_str(sync_fw_update_eqe->sync_rst_type));
			break;
		}

		if (sync_fw_update_eqe->sync_rst_type == SHCA_SYNC_RST_TYPE_SWRESET) {
			if (test_bit(SHCA_SYNC_RST_TYPE_GLOBAL_RESET, &fw_reset->sync_rst_type_bits)) {
				LOG_DEV_WARN(DEV_BDF(fw_reset->dev), "global reset is in progress, abort the current swreset\n");
				break;
			}

			set_bit(rst_bit, &fw_reset->sync_rst_type_bits);
			queue_work(fw_reset->wq, &fw_reset->swreset_work);
			break;
		} else if (sync_fw_update_eqe->sync_rst_type == SHCA_SYNC_RST_TYPE_GLOBAL_RESET) {
			set_bit(rst_bit, &fw_reset->sync_rst_type_bits);
			queue_work(fw_reset->wq, &fw_reset->global_reset_work);
		} else
			LOG_DEV_WARN(DEV_BDF(fw_reset->dev), "reset 0x%02x is invalid\n", rst_bit);

		break;
	default:
		LOG_DEV_ERROR(DEV_BDF(fw_reset->dev), "reset event %u is not supported\n", sync_event_rst_type);
		break;
	}
}

S32 drv_core_fw_reset_event_notifier(struct notifier_block *nb, unsigned long action, void *data)
{
	struct shca_drv_core_eqe *eqe = data;
	struct shca_fw_reset *fw_reset = shca_nb_cof(nb, struct shca_fw_reset, nb);
	S32 ret = NOTIFY_OK;
	(void)action;

	LOG_DEV_DEBUG(DEV_BDF(fw_reset->dev), "%s: fw reset event\n", __func__);
	if (test_bit(SHCA_FW_RESET_FLAGS_DROP_NEW_REQUESTS, &fw_reset->reset_flags)) {
		ret = NOTIFY_DONE;
		goto out;
	}

	switch (eqe->sub_type) {
	case SHCA_GENERAL_SUBTYPE_PCI_SYNC_FOR_FW_UPDATE_EVENT:
		LOG_DEV_DEBUG(DEV_BDF(fw_reset->dev), "SHCA_GENERAL_SUBTYPE_PCI_SYNC_FOR_FW_UPDATE_EVENT\n");
		drv_core_sync_reset_events_handle(fw_reset, eqe);
		break;
	default:
		ret = NOTIFY_DONE;
	}
out:
	return ret;
}

#define PRINT_PCI_BAR_REG(REG) LOG_DEV_DEBUG(DEV_BDF(dev), \
	"dev->pci_bar_reg->"#REG" is 0x%08x\n", ioread32(&dev->pci_bar_reg->REG))

void drv_core_hca_print_pci_bar_reg(struct shca_core_dev *dev)
{
	U32 event;

	SHCA_BUG_ON(dev == NULL || dev->pci_bar_reg == NULL);
	if (drv_core_read_fw_state(dev) == SHCA_FW_FSM_DISCONNECT) {
		LOG_DEV_ERROR(DEV_BDF(dev), "bar0 disconnect(registers all f)\n");
		goto end;
	}
	PRINT_PCI_BAR_REG(swreset);
	PRINT_PCI_BAR_REG(cmd_dbell);
	PRINT_PCI_BAR_REG(cmd_done);
	PRINT_PCI_BAR_REG(swreset);
	PRINT_PCI_BAR_REG(cmdq_phy_addr_l);
	PRINT_PCI_BAR_REG(cmdq_phy_addr_h);
	PRINT_PCI_BAR_REG(fw_majorv_minorv_patchv);
	PRINT_PCI_BAR_REG(fw_buildnum_cmdv);
	PRINT_PCI_BAR_REG(fw_run_state);
	PRINT_PCI_BAR_REG(cmdq_depth_stride);
	PRINT_PCI_BAR_REG(cmd_exec_to);
	PRINT_PCI_BAR_REG(cmd_q_init_to);
	PRINT_PCI_BAR_REG(health_counter);
	PRINT_PCI_BAR_REG(health.hw_id);
	PRINT_PCI_BAR_REG(health.rfr.val);
	PRINT_PCI_BAR_REG(health.irisc_index_synd.val);
	PRINT_PCI_BAR_REG(general_irq);
	PRINT_PCI_BAR_REG(nm_irq);
	PRINT_PCI_BAR_REG(swreset);
	PRINT_PCI_BAR_REG(global_reset);
	PRINT_PCI_BAR_REG(cmd_completion_status);
	for (event = 0; event < SHCA_EVENT_TYPE_IO_MAX; event++)
		PRINT_PCI_BAR_REG(rdma_eq_aeqid[event]);

end:
	return;
}

S32 drv_core_hca_swreset(struct shca_core_dev *dev)
{
	ULong end;
	ULong delay_ms;
	U32 r5_ready_status;
	S32 ret = SHCA_FW_RESET_OK;

	delay_ms = drv_core_cmd_erase_flash_touch_ms(dev, SHCA_TO_ERASE_FLASH_CMD_MS);

	drv_core_hca_print_pci_bar_reg(dev);

	down_write(&dev->internal_error_sem);

	drv_core_pre_swreset(dev);

	drv_core_set_swreset(dev);
	LOG_DEV_DEBUG(DEV_BDF(dev), "swreset register write done\n");

	up_write(&dev->internal_error_sem);

	msleep(drv_core_tout_ms(dev, SHCA_TO_HCA_SWRESET_SLEEP_MS));

	end = jiffies + msecs_to_jiffies(delay_ms);
	do {
		cond_resched();

		if (pci_channel_offline(dev->pdev)) {
			LOG_DEV_ERROR(DEV_BDF(dev), "pci channel offline, skip wait swreset ready, pci error state:%d\n",
							dev->pdev->error_state);
			ret = -SHCA_FW_RESET_FAILED_FOR_PCI_OFFLINE;
			goto out;
		}

		drv_core_read_pciesys_r5_ready_status(dev, &r5_ready_status);
		if (r5_ready_status == PCIESYS_R5_READY_STATUS_OK)
			break;
	} while (!time_after(jiffies, end));

#ifdef SHCA_SUPPORT_INJECT
	INJECT_START(dev, dev->priv.fw_reset->inject_sw_reset_timeout.inject_name, &r5_ready_status)
	INJECT_END
#endif

	if (r5_ready_status != PCIESYS_R5_READY_STATUS_OK) {
		LOG_DEV_ERROR(DEV_BDF(dev), "hca swreset timeout\n");
		ret = -SHCA_FW_RESET_SWRESET_TIMEOUT;
		goto out;
	}

	drv_core_clear_hw_exception(dev, SHCA_SYNC_RST_TYPE_SWRESET);
	LOG_DEV_DEBUG(DEV_BDF(dev), "hca swreset finished\n");

out:
	return ret;
}

STATIC S32 __drv_core_hca_global_reset(struct shca_core_dev *dev)
{
	ULong end;
	U32 r5_ready_status;
	S32 ret = SHCA_FW_RESET_OK;
	ULong delay_ms = drv_core_tout_ms(dev, SHCA_TO_GLOBAL_RESET_MS);

	drv_core_set_and_clear_drop_stop(dev);
	drv_core_set_global_reset(dev);

	end = jiffies + msecs_to_jiffies(delay_ms);
	do {
		cond_resched();

		if (pci_channel_offline(dev->pdev)) {
			LOG_DEV_ERROR(DEV_BDF(dev), "pci channel offline, skip wait global reset ready, pci error state:%d\n",
							dev->pdev->error_state);
			ret = -SHCA_FW_RESET_FAILED_FOR_PCI_OFFLINE;
			goto out;
		}
		drv_core_read_pciesys_r5_ready_status(dev, &r5_ready_status);
		if (r5_ready_status == PCIESYS_R5_READY_STATUS_OK) {
			break;
		}
	} while (!time_after(jiffies, end));

#ifdef SHCA_SUPPORT_INJECT
	INJECT_START(dev, dev->priv.fw_reset->inject_global_reset_timeout.inject_name, &r5_ready_status)
	INJECT_END
#endif

	if (r5_ready_status != PCIESYS_R5_READY_STATUS_OK) {
		LOG_DEV_ERROR(DEV_BDF(dev), "hca global reset timeout\n");
		ret = -SHCA_FW_RESET_GLOBAL_RESET_TIMEOUT;
		goto out;
	}

	drv_core_clear_hw_exception(dev, SHCA_SYNC_RST_TYPE_GLOBAL_RESET);
	LOG_DEV_DEBUG(DEV_BDF(dev), "hca global reset finished\n");
out:
	return ret;
}

S32 drv_core_hca_global_reset(struct shca_core_dev *dev)
{
	if ((dev->recovery_ctrl & RECOVERY_BY_GLOBAL_RESET_WHEN_RUNNING) == 0) {
		LOG_DEV_WARN(DEV_BDF(dev), "global reset is unsupported\n");
		return -SHCA_FW_RESET_NOT_SUPPORT_GLOBAL_RESET;
	}

	return __drv_core_hca_global_reset(dev);
}

S32 drv_core_hca_reset(struct shca_core_dev *dev)
{
	S32 ret = -SHCA_FW_RESET_NOT_SUPPORT;

	if (dev->recovery_ctrl & RECOVERY_BY_SWRESET_WHEN_RUNNING) {
		ret = drv_core_hca_swreset(dev);
		if (ret == 0) {
			LOG_DEV_DEBUG(DEV_BDF(dev), "hca swreset success\n");
			goto out;
		}
		LOG_DEV_ERROR(DEV_BDF(dev), "hca swreset failed\n");
	}

	LOG_DEV_DEBUG(DEV_BDF(dev), "hca global reset run\n");
	ret = drv_core_hca_global_reset(dev);

	if (ret == -SHCA_FW_RESET_NOT_SUPPORT_GLOBAL_RESET)
		ret = -SHCA_FW_RESET_NOT_SUPPORT;
out:
	LOG_DEV_INFO(DEV_BDF(dev), "hca reset result %s\n", drv_core_fw_reset_state_to_str(-ret));
	return ret;
}

void drv_core_fw_reset_events_start(struct shca_core_dev *dev)
{
	struct shca_fw_reset *fw_reset = dev->priv.fw_reset;

	SHCA_NB_INIT(&fw_reset->nb, drv_core_fw_reset_event_notifier, GENERAL);
	shca_drv_core_eq_notifier_register(dev, &fw_reset->nb);
	drv_core_reset_debugfs_init(dev);
}

void drv_core_fw_reset_events_stop(struct shca_core_dev *dev)
{
	drv_core_reset_debugfs_cleanup(dev);
	shca_drv_core_eq_notifier_unregister(dev, &dev->priv.fw_reset->nb);
}

void drv_core_drain_fw_reset(struct shca_core_dev *dev)
{
	struct shca_fw_reset *fw_reset = dev->priv.fw_reset;

	set_bit(SHCA_FW_RESET_FLAGS_DROP_NEW_REQUESTS, &fw_reset->reset_flags);
	cancel_work_sync(&fw_reset->swreset_work);
	cancel_work_sync(&fw_reset->global_reset_work);
}

void drv_core_inflow_fw_reset(struct shca_core_dev *dev)
{
	struct shca_fw_reset *fw_reset = dev->priv.fw_reset;

	clear_bit(SHCA_FW_RESET_FLAGS_DROP_NEW_REQUESTS, &fw_reset->reset_flags);
}

STATIC void drv_core_fw_reset_complete_reload(struct shca_core_dev *dev)
{
	LOG_DEV_DEBUG(DEV_BDF(dev), "%s working\n", __func__);
	drv_core_unload_one(dev);

	drv_core_set_and_clear_drop_stop(dev);

	if (drv_core_health_wait_pci_up(dev))
		LOG_DEV_ERROR(DEV_BDF(dev), "reload flow aborted because PCI is still not working\n");
	else
		drv_core_load_one(dev, SHCA_FALSE);
}

void drv_core_set_error_state(struct shca_core_dev *dev)
{
	dev->state = SHCA_DEVICE_STATE_INTERNAL_ERROR;
}

void drv_core_set_error_state_action(struct shca_core_dev *dev)
{
	drv_core_cmd_flush(dev);
	drv_core_notifier_call_chain(dev->priv.events, SHCA_EVENT_TYPE_SYSTEM_ERROR, (void *)1);
}

STATIC void drv_core_sync_reset_event(struct shca_fw_reset *fw_reset,
								enum sync_rst_func_type rst_type)
{
	S32 err = 0;
	struct shca_core_dev *dev = fw_reset->dev;

	LOG_DEV_INFO(DEV_BDF(dev), "sync reset now, hca is going to reset\n");
	drv_core_stop_health_poll(dev, SHCA_TRUE);
	drv_core_drain_health_wq(dev);
	mutex_lock(&dev->ifc_state_mutex);
	drv_core_set_error_state(dev);
	if (rst_type == SHCA_SYNC_RST_TYPE_SWRESET) {
		err = drv_core_hca_swreset(dev);
		if (err)
			err = __drv_core_hca_global_reset(dev);
	} else
		err = __drv_core_hca_global_reset(dev);
	mutex_unlock(&dev->ifc_state_mutex);

	if (err != SHCA_FW_RESET_OK) {
		LOG_DEV_ERROR(DEV_BDF(dev), "swreset or global reset failed, result %s\n",
						drv_core_fw_reset_state_to_str(-err));
		goto out;
	}

	drv_core_set_error_state_action(dev);
	drv_core_fw_reset_complete_reload(dev);

out:
	fw_reset->ret = err;
}

STATIC void drv_core_sync_swreset_event(struct work_struct *work)
{
	struct shca_fw_reset *fw_reset = container_of(work, struct shca_fw_reset, swreset_work);

	drv_core_sync_reset_event(fw_reset, SHCA_SYNC_RST_TYPE_SWRESET);

	clear_bit(SHCA_SYNC_RST_TYPE_SWRESET, &fw_reset->sync_rst_type_bits);
}

STATIC void drv_core_sync_global_reset_event(struct work_struct *work)
{
	struct shca_fw_reset *fw_reset = container_of(work, struct shca_fw_reset,
									global_reset_work);

	drv_core_sync_reset_event(fw_reset, SHCA_SYNC_RST_TYPE_GLOBAL_RESET);

	clear_bit(SHCA_SYNC_RST_TYPE_GLOBAL_RESET, &fw_reset->sync_rst_type_bits);
}

void shca_drv_core_fw_reset_push_eqe(struct shca_core_dev *dev, U8 reset_type)
{
	struct shca_drv_core_eqe eqe = {0};

	eqe.data.sync_fw_update.sync_rst_type = reset_type;
	eqe.data.sync_fw_update.sync_rst_state = SHCA_SYNC_RST_STATE_RESET_NOW;
	eqe.sub_type = SHCA_GENERAL_SUBTYPE_PCI_SYNC_FOR_FW_UPDATE_EVENT;
	drv_core_fw_reset_event_notifier(&dev->priv.fw_reset->nb.nb, 0, &eqe);
}
EXPORT_SYMBOL(shca_drv_core_fw_reset_push_eqe);

#ifdef SHCA_SUPPORT_INJECT
STATIC void drv_core_fw_inject_init(struct shca_fw_reset *fw_reset, struct shca_core_dev *dev)
{
	fw_reset->inject_setup.dev = dev;
	fw_reset->inject_setup.inject_status = 0;
	fw_reset->inject_setup.inject_name = DRV_CORE_INJECT_SETUP_RESET_INJECT_NAME;
	fw_reset->inject_teardown.dev = dev;
	fw_reset->inject_teardown.inject_status = 0;
	fw_reset->inject_teardown.inject_name = DRV_CORE_INJECT_TEARDOWN_RESET_INJECT_NAME;

	fw_reset->inject_sw_reset_timeout.dev = dev;
	fw_reset->inject_sw_reset_timeout.inject_status = 0;
	fw_reset->inject_sw_reset_timeout.inject_name = DRV_CORE_INJECT_SW_RESET_TIMEOUT_INJECT_NAME;
	fw_reset->inject_global_reset_timeout.dev = dev;
	fw_reset->inject_global_reset_timeout.inject_status = 0;
	fw_reset->inject_global_reset_timeout.inject_name = DRV_CORE_INJECT_GLOBAL_RESET_TIMEOUT_INJECT_NAME;
}
#endif

S32 drv_core_fw_reset_init(struct shca_core_dev *dev)
{
	S32 ret = 0;
	struct shca_fw_reset *fw_reset = kzalloc(sizeof(*fw_reset), GFP_KERNEL);

	if (!fw_reset) {
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc mem failed\n");
		ret = -ENOMEM;
		goto out;
	}

#ifdef SHCA_SUPPORT_INJECT
	drv_core_fw_inject_init(fw_reset, dev);
#endif
	fw_reset->wq = create_singlethread_workqueue("shca_fw_reset_events");
	if (!fw_reset->wq) {
		kfree(fw_reset);
		LOG_DEV_ERROR(DEV_BDF(dev), "init workqueue(\"shca_fw_reset_events\") failed\n");
		ret = -ENOMEM;
		goto out;
	}

	fw_reset->dev = dev;
	dev->priv.fw_reset = fw_reset;

	INIT_WORK(&fw_reset->swreset_work, drv_core_sync_swreset_event);
	INIT_WORK(&fw_reset->global_reset_work, drv_core_sync_global_reset_event);
out:
	return ret;
}

void drv_core_fw_reset_cleanup(struct shca_core_dev *dev)
{
	struct shca_fw_reset *fw_reset = dev->priv.fw_reset;

	destroy_workqueue(fw_reset->wq);
	fw_reset->wq = NULL;
	kfree(dev->priv.fw_reset);
	dev->priv.fw_reset = NULL;
}
