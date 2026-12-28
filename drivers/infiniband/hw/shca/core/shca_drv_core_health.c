// SPDX-License-Identifier: GPL-2.0-only

#include <linux/jiffies.h>
#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/timer.h>
#include <linux/random.h>
#include <linux/delay.h>

#include "shca_define.h"
#include "shca_driver.h"
#include "shca_drv_core_fw.h"
#include "shca_drv_core_health.h"
#include "shca_types.h"
#include "shca_drv_log.h"
#include "shca_drv_core_tout.h"
#include "shca_drv_core_cmd.h"
#include "shca_drv_core_register.h"
#include "shca_drv_traceid.h"
#include "shca_drv_core_fw_reset.h"
#include "shca_drv_core_common.h"

#define SHCA_DRV_HEALTH_MAX_MISSES       (15)
#define SHCA_DRV_CORE_HEALTH_NAME_LEN    (64)

enum {
	SHCA_DROP_NEW_HEALTH_WORK,
	SHCA_START_HEALTH_POLL,
};

BOOL drv_core_sensor_pci_not_working(struct shca_core_dev *dev)
{
	return (drv_core_read_fw_state(dev) == SHCA_FW_FSM_DISCONNECT);
}

STATIC BOOL drv_core_sensor_fw_synd_rfr(struct shca_core_dev *dev)
{
	struct shca_core_health *health = &dev->priv.health;
	U8 synd;
	U32 rfr;
	BOOL ret = SHCA_FALSE;

	if (!test_bit(SHCA_START_HEALTH_POLL, &health->flag))
		goto out;

	synd = drv_core_read_health_synd(dev);
	if (synd == 0)
		goto out;

	rfr = drv_core_read_health_rfr_val(dev);
	if ((rfr != INVALID_U32) && (rfr & FW_REQUEST_RESET)) {
		LOG_DEV_WARN(DEV_BDF(dev), "FW requests reset, synd: 0x%02x, reset type:0x%02x(%s)\n",
			synd, rfr & FW_REQUEST_RESET, rfr & BIT0 ? "global reset" : "swreset");
		ret = SHCA_TRUE;
	}

out:
	return ret;
}

S32 drv_core_health_check_fatal_sensors(struct shca_core_dev *dev)
{
	struct shca_core_health *health = &dev->priv.health;
	S32 ret;

	if (drv_core_sensor_fw_synd_rfr(dev))
		ret = -SHCA_SENSOR_FW_SYND_RFR;
	else if (pci_channel_offline(dev->pdev))
		ret = -SHCA_SENSOR_PCI_ERR;
	else if (drv_core_sensor_pci_not_working(dev))
		ret = -SHCA_SENSOR_PCI_COMM_ERR;
	else if (health->miss_counter >= SHCA_DRV_HEALTH_MAX_MISSES)
		ret = -SHCA_SENSOR_FW_NO_HEARTBEAT;
	else
		ret = SHCA_SENSOR_NO_ERR;

	return ret;
}

STATIC unsigned long drv_get_next_poll_jiffies(struct shca_core_dev *dev)
{
	unsigned long next;

	get_random_bytes(&next, sizeof(next));
	next %= HZ;
	next += jiffies + msecs_to_jiffies(drv_core_tout_ms(dev, SHCA_TO_HEALTH_POLL_INTERVAL_MS));

	return next;
}

STATIC unsigned long drv_get_next_drv_heartbeat_jiffies(struct shca_core_dev *dev)
{
	unsigned long next;

	next = jiffies + msecs_to_jiffies(drv_core_tout_ms(dev, SHCA_TO_DRV_HEARTBEAT_INTERVAL_MS));

	return next;
}

STATIC void drv_core_print_health_info(struct shca_core_dev *dev)
{
	if (drv_core_read_health_synd(dev) == 0)
		goto out;

	if (drv_core_sensor_pci_not_working(dev)) {
		LOG_DEV_ERROR(DEV_BDF(dev), "PCI slot is unavailable\n");
		goto out;
	}

	LOG_DEV_INFO(DEV_BDF(dev), "fw_ver %u.%03u.%u.%03u, hw_id 0x%08x\n"
		"rfr %u, irisc_index %u, synd 0x%x:%s, ext_synd 0x%04x\n",
		drv_core_get_fw_rev_major(dev), drv_core_get_fw_rev_minor(dev),
		drv_core_get_fw_rev_subminor(dev), drv_core_get_fw_rev_build_num(dev),
		drv_core_read_health_hw_id(dev), drv_core_read_health_rfr_val(dev),
		drv_core_read_health_irisc_index(dev), drv_core_read_health_synd(dev),
		drv_core_health_synd_str(drv_core_read_health_synd(dev)), drv_core_read_health_ext_synd(dev));

out:
	return;
}

void drv_core_trigger_health_fatal_work(struct shca_core_dev *dev)
{
	struct shca_core_health *health = &dev->priv.health;
	unsigned long flags;

	spin_lock_irqsave(&health->wq_lock, flags);
	if (!test_bit(SHCA_DROP_NEW_HEALTH_WORK, &health->flag))
		queue_work(health->wq, &health->fatal_err_work);
	else
		LOG_DEV_WARN(DEV_BDF(dev), "new health works are not permitted at this stage\n");

	spin_unlock_irqrestore(&health->wq_lock, flags);
}

STATIC VOID drv_core_health_miss_counter_print(struct shca_core_dev *dev, S32 miss_counter)
{
	static S32 counter_ranges = 1;

	if ((miss_counter >= SHCA_DRV_HEALTH_MAX_MISSES) &&
			!(miss_counter % (SHCA_DRV_HEALTH_MAX_MISSES*counter_ranges*counter_ranges))) {
		if (counter_ranges < SHCA_DRV_HEALTH_MAX_MISSES*2)
			counter_ranges++;

		goto end_print;
	}

	if (counter_ranges > 1 && miss_counter == 0) {
		LOG_DEV_INFO(DEV_BDF(dev), " device's heartbeat has recovered again\n");
		counter_ranges = 1;
		goto end;
	}

	goto end;

end_print:
	LOG_DEV_WARN(DEV_BDF(dev), "device's health compromised - reached miss count %d\n", miss_counter);
end:
	return;
}

#if defined(SHCA_HAVE_TIMER_SETUP)
STATIC void drv_core_poll_health(struct timer_list *t)
{
	struct shca_core_dev *dev = from_timer(dev, t, priv.health.timer);
#else
STATIC void drv_core_poll_health(unsigned long data)
{
	struct shca_core_dev *dev = (struct shca_core_dev *)data;
#endif
	struct shca_core_health *health = &dev->priv.health;
	S32 fatal_error;
	U8  prev_synd;
	U32 count;

	drv_trace_id_clear();

	if (dev->state == SHCA_DEVICE_STATE_INTERNAL_ERROR) {
		LOG_LIMIT_ERROR(DEV_BDF(dev), 60, 3, "device state is INTERNEL_ERROR\n");
		goto out;
	}

	fatal_error = drv_core_health_check_fatal_sensors(dev);

	if (fatal_error == -SHCA_SENSOR_PCI_ERR) {
		LOG_DEV_ERROR(DEV_BDF(dev), "Fatal error SHCA_SENSOR_PCI_ERR, skip\n");
		goto out;
	}

	if ((fatal_error != SHCA_SENSOR_NO_ERR) &&
		(health->fatal_error == 0)) {
		LOG_DEV_ERROR(DEV_BDF(dev), "Fatal error %d(%s) detected\n", fatal_error,
											drv_core_health_fatal_err_str(fatal_error));
		dev->priv.health.fatal_error = fatal_error;
		drv_core_print_health_info(dev);
		drv_core_set_error_state(dev);
		drv_core_trigger_health_fatal_work(dev);
		return;
	}

	count = drv_core_read_health_counter(dev);
	if (count == health->prev)
		++health->miss_counter;
	else
		health->miss_counter = 0;
	health->prev = count;

	drv_core_health_miss_counter_print(dev, health->miss_counter);

	prev_synd = health->synd;
	health->synd = drv_core_read_health_synd(dev);
	if ((health->synd != 0) && (health->synd != prev_synd))
		queue_work(health->wq, &health->err_work);

out:
	mod_timer(&health->timer, drv_get_next_poll_jiffies(dev));
}

void drv_core_start_health_poll(struct shca_core_dev *dev)
{
	U64 poll_interval_ms = drv_core_tout_ms(dev, SHCA_TO_HEALTH_POLL_INTERVAL_MS);
	struct shca_core_health *health = &dev->priv.health;

#if defined(SHCA_HAVE_TIMER_SETUP)
	timer_setup(&health->timer, drv_core_poll_health, 0);
#else
	init_timer(&health->timer);
	health->timer.data = (unsigned long)dev;
	health->timer.function = drv_core_poll_health;
#endif

	health->fatal_error = SHCA_SENSOR_NO_ERR;
	clear_bit(SHCA_DROP_NEW_HEALTH_WORK, &health->flag);

	health->health = &dev->pci_bar_reg->health;
	set_bit(SHCA_START_HEALTH_POLL, &health->flag);
	health->health_counter = &dev->pci_bar_reg->health_counter;
	health->miss_counter = 0;

	health->timer.expires = jiffies + msecs_to_jiffies(poll_interval_ms);
	add_timer(&health->timer);

}

void drv_core_stop_health_poll(struct shca_core_dev *dev, BOOL disable_health)
{
	struct shca_core_health *health = &dev->priv.health;
	unsigned long flag;

	if (disable_health) {
		spin_lock_irqsave(&health->wq_lock, flag);
		set_bit(SHCA_DROP_NEW_HEALTH_WORK, &health->flag);
		spin_unlock_irqrestore(&health->wq_lock, flag);
	}

	clear_bit(SHCA_START_HEALTH_POLL, &health->flag);
	del_timer_sync(&health->timer);
}

#if defined(SHCA_HAVE_TIMER_SETUP)
STATIC void drv_core_drv_heartbeat(struct timer_list *t)
{
	struct shca_core_dev *dev = from_timer(dev, t, priv.health.drv_heartbeat_timer);
#else
STATIC void drv_core_drv_heartbeat(unsigned long data)
{
	struct shca_core_dev *dev = (struct shca_core_dev *)data;
#endif
	struct shca_core_health *health = &dev->priv.health;
	U32 count = jiffies & 0xffffffff;

	drv_trace_id_clear();

	drv_core_write_drv_heartbeat(dev, count);

	mod_timer(&health->drv_heartbeat_timer, drv_get_next_drv_heartbeat_jiffies(dev));
}

void drv_core_start_drv_heartbeat(struct shca_core_dev *dev)
{
	U64 heartbeat_interval_ms = drv_core_tout_ms(dev, SHCA_TO_DRV_HEARTBEAT_INTERVAL_MS);
	struct shca_core_health *health = &dev->priv.health;

#if defined(SHCA_HAVE_TIMER_SETUP)
	timer_setup(&health->drv_heartbeat_timer, drv_core_drv_heartbeat, 0);
#else
	init_timer(&health->drv_heartbeat_timer);
	health->drv_heartbeat_timer.data = (unsigned long)dev;
	health->drv_heartbeat_timer.function = drv_core_drv_heartbeat;
#endif
	health->drv_heartbeat = &dev->pci_bar_reg->drv_heartbeat;

	health->drv_heartbeat_timer.expires = jiffies + msecs_to_jiffies(heartbeat_interval_ms);
	add_timer(&health->drv_heartbeat_timer);

}

void drv_core_stop_drv_heartbeat(struct shca_core_dev *dev)
{
	struct shca_core_health *health = &dev->priv.health;

	del_timer_sync(&health->drv_heartbeat_timer);
}

STATIC void drv_core_fw_err_work(struct work_struct *work)
{
	struct shca_core_health *health;
	struct shca_core_dev *dev;
	struct shca_core_priv *priv;

	health = container_of(work, struct shca_core_health, fatal_err_work);
	priv = container_of(health, struct shca_core_priv, health);
	dev = container_of(priv, struct shca_core_dev, priv);

	drv_trace_id_clear();

	health = container_of(work, struct shca_core_health, err_work);

	if (health->synd != 0)
		LOG_DEV_DEBUG(DEV_BDF(dev), "FW syndrome:%u(%s)\n", health->synd, drv_core_health_synd_str(health->synd));

	if (health->miss_counter != 0)
		LOG_DEV_DEBUG(DEV_BDF(dev), "FW heartbeat miss_counter:%d\n", health->miss_counter);
}

STATIC S32 drv_core_health_reset_devcice(struct shca_core_dev *dev)
{
	S32 ret = -SHCA_FW_RESET_NOT_SUPPORT;
	S32 fatal_error;
	U32 rfr = 0;

	fatal_error = drv_core_health_check_fatal_sensors(dev);
	mutex_lock(&dev->ifc_state_mutex);
	if (fatal_error == -SHCA_SENSOR_FW_SYND_RFR) {
		rfr = drv_core_read_health_rfr_val(dev);
		if (rfr != INVALID_U32) {
			LOG_DEV_WARN(DEV_BDF(dev), "fw requests reset, rfr value:0x%02x, %s\n",
							rfr, rfr & BIT0 ? "global reset" : "swreset");

			if (rfr & BIT0) {
				ret = drv_core_hca_global_reset(dev);
			} else {
				ret = drv_core_hca_reset(dev);
			}
		}
	} else if (fatal_error == -SHCA_SENSOR_FW_NO_HEARTBEAT) {
		LOG_DEV_ERROR(DEV_BDF(dev), "fw heartbeat lost, trigger global reset\n");
		ret = drv_core_hca_global_reset(dev);
	} else {
		ret = -SHCA_FW_RESET_FW_NOT_REQUEST;
		LOG_DEV_WARN(DEV_BDF(dev), "fw didn't request reset, NOP\n");
	}

	mutex_unlock(&dev->ifc_state_mutex);

	return ret;
}

STATIC S32 drv_core_health_recover_device(struct shca_core_dev *dev)
{
	S32 ret;

	ret = drv_core_do_recover_device(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "health do recovery device failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto out;

	}

out:
	return ret;
}

S32 drv_core_health_wait_pci_up(struct shca_core_dev *dev)
{
	ULong end;

	end = jiffies + msecs_to_jiffies(drv_core_tout_ms(dev, SHCA_TO_FW_RESET_MS));
	while (drv_core_sensor_pci_not_working(dev)) {
		if (time_after(jiffies, end))
			return -ETIMEDOUT;
		if (test_bit(SHCA_INTERFACE_STATE_BREAK_FW_INIT, &dev->ifc_state)) {
			LOG_DEV_WARN(DEV_BDF(dev), "device is being removed, stop load\n");
			return -ENODEV;
		}

		if (pci_channel_offline(dev->pdev)) {
			LOG_DEV_WARN(DEV_BDF(dev), "pci channel offline, skip wait pci up, pci error state:%d\n",
							dev->pdev->error_state);
			return -ENODEV;
		}

		msleep(100);
	}

	return 0;
}

STATIC S32 drv_core_health_try_recover(struct shca_core_dev *dev)
{
	S32 ret;
	ULong end;
	S32 fatal_error;

	LOG_DEV_DEBUG(DEV_BDF(dev), "starting to recover\n");
	end = jiffies + msecs_to_jiffies(drv_core_tout_ms(dev, SHCA_TO_HEALTH_RECOVER_WAIT_MS));
	do {
		fatal_error = drv_core_health_check_fatal_sensors(dev);
		if (fatal_error == SHCA_SENSOR_NO_ERR) {
			if (dev->recovery_ctrl & RECOVERY_BY_SWRESET_WHEN_RUNNING) {
				LOG_DEV_INFO(DEV_BDF(dev), "PCI channel regained, execute swreset to recover hardware\n");
				ret = drv_core_hca_swreset(dev);
				if (ret == SHCA_FW_RESET_OK) {
					goto unload;
				} else {
					LOG_DEV_ERROR(DEV_BDF(dev), "swreset failed, health recovery terminated\n");
					goto out;
				}
			} else {
				LOG_DEV_WARN(DEV_BDF(dev), "swreset is unsupported\n");
				ret = -SHCA_FW_RESET_NOT_SUPPORT;
				goto out;
			}

		} else if (fatal_error == -SHCA_SENSOR_PCI_ERR) {
			LOG_DEV_ERROR(DEV_BDF(dev), "pcie channel offline, skip wait, pcie error state:%d\n",
							dev->pdev->error_state);
			ret = -ENODEV;
			goto out;
		} else if (fatal_error == -SHCA_SENSOR_PCI_COMM_ERR) {
			cond_resched();
		} else
			break;
	} while (!time_after(jiffies, end));

	ret = drv_core_health_reset_devcice(dev);
	if (ret != SHCA_FW_RESET_OK) {
		goto out;
	}

unload:
	drv_core_notifier_call_chain(dev->priv.events, SHCA_EVENT_TYPE_SYSTEM_ERROR, (void *)1);
	drv_core_cmd_flush(dev);
	drv_core_unload_one(dev);

	drv_core_set_and_clear_drop_stop(dev);

	if (drv_core_health_wait_pci_up(dev)) {
		LOG_DEV_ERROR(DEV_BDF(dev), "health recovery flow aborted,PCI reads still not working\n");
		ret = -EIO;
		goto out;
	}

	drv_core_pci_disable_device(dev);
	LOG_DEV_DEBUG(DEV_BDF(dev), "starting recovery device\n");
	if (drv_core_health_recover_device(dev) || drv_core_health_check_fatal_sensors(dev)) {
		ret = -EIO;
		goto out;
	}

	LOG_DEV_DEBUG(DEV_BDF(dev), "health recovery success\n");
	ret = 0;
out:
	return ret;
}

STATIC void drv_core_fw_fatal_err_work(struct work_struct *work)
{
	struct shca_core_health *health;
	struct shca_core_dev *dev;
	struct shca_core_priv *priv;
	unsigned long flag;

	health = container_of(work, struct shca_core_health, fatal_err_work);
	priv = container_of(health, struct shca_core_priv, health);
	dev = container_of(priv, struct shca_core_dev, priv);

	drv_trace_id_clear();

	LOG_DEV_DEBUG(DEV_BDF(dev), "starting %s\n", __func__);
	spin_lock_irqsave(&health->wq_lock, flag);
	if (test_bit(SHCA_DROP_NEW_HEALTH_WORK, &health->flag)) {
		spin_unlock_irqrestore(&health->wq_lock, flag);
		LOG_DEV_WARN(DEV_BDF(dev), "health works are not permitted at this stage\n");
		goto out;
	}
	spin_unlock_irqrestore(&health->wq_lock, flag);

	if (drv_core_health_try_recover(dev))
		LOG_DEV_ERROR(DEV_BDF(dev), "health recovery failed\n");

out:
	LOG_DEV_DEBUG(DEV_BDF(dev), "%s finished\n", __func__);
}

void drv_core_drain_health_wq(struct shca_core_dev *dev)
{
	struct shca_core_health *health = &dev->priv.health;
	unsigned long flags;

	spin_lock_irqsave(&health->wq_lock, flags);
	set_bit(SHCA_DROP_NEW_HEALTH_WORK, &health->flag);
	spin_unlock_irqrestore(&health->wq_lock, flags);

	cancel_work_sync(&health->err_work);
	cancel_work_sync(&health->fatal_err_work);
}

S32 drv_core_health_init(struct shca_core_dev *dev)
{
	struct shca_core_health *health = &dev->priv.health;
	S8 *name;
	S32 ret = 0;

	name = kmalloc(SHCA_DRV_CORE_HEALTH_NAME_LEN, GFP_KERNEL);
	if (name == NULL) {
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc health name failed\n");
		ret = -ENOMEM;
		goto out;
	}

	strcpy(name, "shca_health_");
	strcat(name, dev_name(dev->dev));
	health->wq = create_singlethread_workqueue(name);
	kfree(name);
	if (health->wq == NULL) {
		LOG_DEV_ERROR(DEV_BDF(dev), "create health wq failed\n");
		ret = -ENOMEM;
		goto out;
	}

	spin_lock_init(&health->wq_lock);
	INIT_WORK(&health->fatal_err_work, drv_core_fw_fatal_err_work);
	INIT_WORK(&health->err_work, drv_core_fw_err_work);

out:
	return ret;
}

void drv_core_health_cleanup(struct shca_core_dev *dev)
{
	struct shca_core_health *health = &dev->priv.health;

	destroy_workqueue(health->wq);
}
