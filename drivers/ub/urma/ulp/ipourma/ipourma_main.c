// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025. All rights reserved.
 *
 * Description: ip over urma kernel module main entry
 */

#include <linux/module.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/kernel.h>
#include <linux/inet.h>
#include <linux/netdevice.h>
#include <linux/mutex.h>
#include <linux/rtnetlink.h>
#include <linux/string.h>
#include "ipourma_netdev.h"
#include "ipourma_res.h"
#include "ipourma_ub.h"
#include "ipourma_fs.h"
#include "ipourma_netlink.h"
#include "ipourma_sysfs.h"
#include "ub/urma/ubcore_api.h"
#include "ub/urma/ubcore_uapi.h"
#include "ipourma_main.h"

static int tx_ring_size = IPOURMA_TX_RING_SIZE;
module_param(tx_ring_size, int, 0444);
MODULE_PARM_DESC(tx_ring_size, "size of tx ring, minimum 16, limited by device capability");

static int rx_ring_size = IPOURMA_RX_RING_SIZE;
module_param(rx_ring_size, int, 0444);
MODULE_PARM_DESC(rx_ring_size, "size of rx ring, minimum 32, limited by device capability");

static int page_level = IPOURMA_DEF_PAGE_LEVEL;
module_param(page_level, int, 0444);
MODULE_PARM_DESC(page_level, "register 2^page_level bytes memory at once, should be in [12, 21]");

int ipourma_ctp_sl = IPOURMA_SL_INVALID;
module_param_named(ctp_sl, ipourma_ctp_sl, int, 0444);
MODULE_PARM_DESC(ctp_sl, "ctp sl, -1 = auto-select from device cap (default)");

int ipourma_utp_sl = IPOURMA_SL_INVALID;
module_param_named(utp_sl, ipourma_utp_sl, int, 0444);
MODULE_PARM_DESC(utp_sl, "utp sl, -1 = auto-select from device cap (default)");

int ipourma_tjetty_aging_en;
module_param_named(tjetty_aging_en, ipourma_tjetty_aging_en, int, 0444);
MODULE_PARM_DESC(tjetty_aging_en, "enable tjetty aging, 0: disabled (default), 1: enabled");

int ipourma_min_eid_cnt = IPOURMA_DEF_JETTY_CNT;
module_param_named(min_eid_cnt, ipourma_min_eid_cnt, int, 0444);
MODULE_PARM_DESC(min_eid_cnt, "number of jetties created per device, default 9");

static int ipourma_ubcore_add_device(struct ubcore_device *ubc_dev);
static void ipourma_ubcore_remove_device(struct ubcore_device *ubc_dev, void *client_ctx);
static void ipourma_unregister_netdev(struct ipourma_dev_priv *priv);
static void ipourma_do_eid_change_handler(struct ubcore_event *event,
					struct ubcore_event_handler *handler);

struct ubcore_client g_ipourma_ubcore_client = {
	.list_node = LIST_HEAD_INIT(g_ipourma_ubcore_client.list_node),
	.client_name = "ipourma",
	.add = ipourma_ubcore_add_device,
	.remove = ipourma_ubcore_remove_device,
};

// alloc netdev for the first legal eid on ubcore_device
// set client ctx data in ubcore
static int ipourma_ubcore_add_device(struct ubcore_device *ubc_dev)
{
	struct net_device *ipou_ndev = NULL;
	struct ipourma_dev_priv *priv = NULL;
	uint32_t ipourma_en;

	ipourma_en = ubc_dev->attr.dev_cap.feature.bs.ipourma_en;
	if (ipourma_en == 0)
		return -EOPNOTSUPP;
	/* need to skip unsupported device */
	if (strstr(ubc_dev->dev_name, "udma") == NULL)
		return -EOPNOTSUPP;

	ipou_ndev = ipourma_alloc_netdev(ubc_dev);
	if (IS_ERR_OR_NULL(ipou_ndev)) {
		pr_err("alloc netdev failed.\n");
		return -EOPNOTSUPP;
	}
	priv = netdev_priv(ipou_ndev);
	ubcore_set_client_ctx_data(ubc_dev, &g_ipourma_ubcore_client, priv);

	queue_work(priv->register_wq, &priv->register_netdev);

	return 0;
}

static void ipourma_ubcore_remove_device(struct ubcore_device *ubc_dev, void *client_ctx)
{
	struct ipourma_dev_priv *priv = client_ctx;
	struct net_device *dev;

	if (IS_ERR_OR_NULL(priv))
		return;

	dev = priv->dev;
	if (IS_ERR_OR_NULL(dev))
		pr_err("ubcore_remove_device:priv->dev is NULL.\n");
	else
		ipourma_unregister_netdev(priv);
}

/*
 * Definition of a series of functions that support debugfs.
 */
struct ipourma_address_iter *ipourma_address_iter_init(struct ipourma_dev_priv *priv)
{
	struct ipourma_address_iter *iter;

	if (IS_ERR_OR_NULL(priv) || IS_ERR_OR_NULL(priv->urma_dev)) {
		pr_err("address_iter_init: priv or priv->urma_dev is NULL\n");
		return NULL;
	}
	iter = kzalloc(sizeof(*iter), GFP_KERNEL);
	if (iter) {
		iter->priv = priv;
		iter->index = 0;
	}
	return iter;
}

int ipourma_address_iter_next(struct ipourma_address_iter *iter)
{
	struct ubcore_eid_table *eid_table;
	uint32_t eid_cnt;

	if (!iter || !iter->priv || !iter->priv->urma_dev) {
		pr_err("address_iter_next: debugfs iter next NULL\n");
		return 1;
	}
	eid_table = &iter->priv->urma_dev->eid_table;
	spin_lock(&eid_table->lock);
	eid_cnt = eid_table->eid_cnt;
	spin_unlock(&eid_table->lock);
	if (iter->index >= eid_cnt - 1)
		return 1; // return 1 means stop

	iter->index++;
	return 0;
}

void ipourma_address_iter_read(struct ipourma_address_iter *iter, union ubcore_eid *eid)
{
	struct ubcore_eid_table *eid_table;
	struct ubcore_eid_entry *entry;
	uint32_t eid_cnt;

	if (!iter || !iter->priv || !iter->priv->urma_dev || !eid) {
		if (eid != NULL)
			memset(eid, 0, UBCORE_EID_SIZE);
		pr_err("address_iter_read: ptr NULL\n");
		return;
	}
	eid_table = &iter->priv->urma_dev->eid_table;
	spin_lock(&eid_table->lock);
	eid_cnt = eid_table->eid_cnt;

	if (iter->index < 0 || iter->index >= eid_cnt || !eid_table->eid_entries) {
		spin_unlock(&eid_table->lock);
		pr_err("address_iter_read: invalid index %d (address_cnt=%d)\n",
			iter->index, eid_cnt);
		return;
	}
	entry = &eid_table->eid_entries[iter->index];
	if (entry->valid)
		memcpy(eid->raw, entry->eid.raw, sizeof(entry->eid.raw));
	else
		memset(eid, 0, UBCORE_EID_SIZE);
	spin_unlock(&eid_table->lock);
}

static int ipourma_netdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct ipourma_dev_priv *priv = NULL;

	/* Only react to netdevs created by the ipourma rtnl_link_ops; matching on
	 * the name alone could dereference a foreign netdev_priv.
	 */
	if (dev->rtnl_link_ops != ipourma_get_rtnl_link_ops())
		return NOTIFY_DONE;
	priv = (struct ipourma_dev_priv *)netdev_priv(dev);

	switch (event) {
	case NETDEV_REGISTER:
		ipourma_create_debug_files(priv);
		if (!priv->netdev_registered) {
			/* First register; initial bringup is driven by the
			 * register_netdev work's set_dev_up. */
			priv->netdev_registered = true;
		} else if (net_eq(dev_net(dev), &init_net)) {
			/* Move-in: auto-up only when returning to init_net
			 * (netns del refund); other namespaces stay down. */
			if (!priv->unregistering &&
					!IS_ERR_OR_NULL(priv->net_config_wq))
				queue_work(priv->net_config_wq,
					   &(priv->set_dev_up));
		}
		break;
	case NETDEV_UNREGISTER:
		ipourma_delete_debug_files(priv);
		break;
	}
	return NOTIFY_DONE;
}

static struct notifier_block ipourma_netdev_nb = {
	.notifier_call = ipourma_netdev_event,
};

/* Caller holds evt_lock: keeps register + flag atomic vs. ndo_uninit. */
static int ipourma_priv_eid_init(struct net_device *dev)
{
	struct ipourma_dev_priv *priv = netdev_priv(dev);
	struct ubcore_device *urma_dev = priv->urma_dev;
	uint32_t eid_cnt;
	uint32_t i, j = 0;

	priv->eid_info = kcalloc(UBCORE_MAX_SIP,
		sizeof(struct ubcore_eid_info), GFP_KERNEL);
	if (IS_ERR_OR_NULL(priv->eid_info)) {
		priv->eid_count = 0;
		pr_err("eid_info create failed.\n");
		return -ENOMEM;
	}
	priv->eid_info_exist = kcalloc(UBCORE_MAX_SIP,
		sizeof(struct ubcore_eid_info), GFP_KERNEL);
	if (IS_ERR_OR_NULL(priv->eid_info_exist)) {
		kfree(priv->eid_info);
		priv->eid_info = NULL;
		priv->eid_count = 0;
		pr_err("eid_info_exist create failed.\n");
		return -ENOMEM;
	}
	priv->tx_ring_is_full = kcalloc(priv->jetty_cnt, sizeof(bool), GFP_KERNEL);
	if (IS_ERR_OR_NULL(priv->tx_ring_is_full)) {
		kfree(priv->eid_info_exist);
		priv->eid_info_exist = NULL;
		kfree(priv->eid_info);
		priv->eid_info = NULL;
		priv->eid_count = 0;
		pr_err("tx_ring_is_full create failed.\n");
		return -ENOMEM;
	}

	priv->eid_change_handler.event_callback = ipourma_do_eid_change_handler;
	/* Our handler cannot be dispatched before this completes. */
	if (!priv->eid_dying) {
		ubcore_register_event_handler(priv->urma_dev, &priv->eid_change_handler);
		priv->eid_handler_registered = true;
	}

	spin_lock(&urma_dev->eid_table.lock);
	if (IS_ERR_OR_NULL(urma_dev->eid_table.eid_entries))
		goto eid_table_unlock;
	eid_cnt = urma_dev->eid_table.eid_cnt;
	for (i = 0; i < eid_cnt; i++) {
		if (eid_is_empty(&urma_dev->eid_table.eid_entries[i].eid))
			continue;
		priv->eid_count++;
	}

	for (i = 0, j = 0; i < eid_cnt && j < priv->eid_count; i++) {
		if (eid_is_empty(&urma_dev->eid_table.eid_entries[i].eid)
			|| urma_dev->eid_table.eid_entries[i].valid == false)
			continue;
		pr_debug("    eid:"EID_FMT"\n",
			EID_ARGS(urma_dev->eid_table.eid_entries[i].eid));

		priv->eid_info[i].eid = urma_dev->eid_table.eid_entries[i].eid;
		priv->eid_info[i].eid_index = i;
		priv->eid_info_exist[j++] = priv->eid_info[i];
	}
	if (j != priv->eid_count)
		pr_err("eid count error\n");
	pr_debug("eid_count:%d\n", priv->eid_count);

eid_table_unlock:
	spin_unlock(&urma_dev->eid_table.lock);
	return IPOURMA_OK;
}

static void ipourma_cleanup_res(struct net_device *dev)
{
	if (IS_ERR_OR_NULL(dev))
		return;
	ipourma_urma_dev_uninit(dev);
}

static bool ipourma_proc_eid_exist(struct ipourma_dev_priv *priv)
{
	uint32_t eid_count = priv->eid_count;
	bool ok = true;

	priv->eid_count = 0;
	for (uint32_t i = 0; i < eid_count; i++) {
		union ubcore_eid eid;
		uint32_t eid_idx;

		if (eid_is_empty(&priv->eid_info_exist[i].eid))
			continue;
		eid = priv->eid_info_exist[i].eid;
		eid_idx = priv->eid_info_exist[i].eid_index;
		memset(&priv->eid_info[eid_idx], 0, sizeof(priv->eid_info[eid_idx]));
		priv->eid_info[eid_idx].eid = eid;
		priv->eid_info[eid_idx].eid_index = eid_idx;
		/* On failure create_new_eid queues set_dev_down; stop so the
		 * caller will not also queue set_dev_up. */
		if (ipourma_create_new_eid(priv, eid_idx) != IPOURMA_OK) {
			ok = false;
			break;
		}
		priv->eid_count++;
	}
	return ok;
}

/* register netdev */
void ipourma_register_netdev(struct work_struct *work)
{
	struct ipourma_dev_priv *priv;
	int ret = 0;
	bool eid_ok;

	priv = container_of(work, struct ipourma_dev_priv, register_netdev);

	/* Hold rtnl_lock across register + setup so no ndo callback can run
	 * before the device is fully initialized. evt_lock serializes the
	 * async eid handler only. */
	rtnl_lock();
	ret = register_netdevice(priv->dev);
	if (ret != 0) {
		pr_err("register %s failed, ret = %d\n", priv->dev->name, ret);
		rtnl_unlock();
		return;
	}

	mutex_lock(&priv->evt_lock);
	if (priv->eid_dying) {
		mutex_unlock(&priv->evt_lock);
		goto out_unregister;
	}
	if (IS_ERR_OR_NULL(priv->net_config_wq)) {
		mutex_unlock(&priv->evt_lock);
		pr_err("%s create work queue failed, ret = %d\n", priv->dev->name, ret);
		goto out_unregister;
	}
	ret = ipourma_priv_eid_init(priv->dev);
	if (ret != IPOURMA_OK) {
		mutex_unlock(&priv->evt_lock);
		pr_err("%s init eid resources failed, ret = %d\n", priv->dev->name, ret);
		goto out_unregister;
	}
	/* Bring the device up only if all eids were created; set_dev_up is
	 * queued after rtnl_unlock since it takes rtnl_lock itself. */
	eid_ok = ipourma_proc_eid_exist(priv);
	ipourma_register_sysfs(priv);
	mutex_unlock(&priv->evt_lock);
	rtnl_unlock();

	if (eid_ok && !priv->unregistering)
		queue_work(priv->net_config_wq, &(priv->set_dev_up));
	return;

out_unregister:
	/* Drop rtnl before cleanup_res, which flushes net_config_wq. */
	if (priv->dev->reg_state == NETREG_REGISTERED)
		unregister_netdevice(priv->dev);
	rtnl_unlock();
	ipourma_cleanup_res(priv->dev);
}

static inline void ipourma_flush_register_wq(struct ipourma_dev_priv *priv)
{
	if (!IS_ERR_OR_NULL(priv->register_wq)) {
		flush_workqueue(priv->register_wq);
		destroy_workqueue(priv->register_wq);
		priv->register_wq = NULL;
	}
}

static void ipourma_unregister_netdev(struct ipourma_dev_priv *priv)
{
	/* ubcore detach (eid handler, sysfs) and set_ip stop run in ndo_uninit
	 * during unregister_netdev. Skip unregister if `ip link del` already did
	 * it, to avoid a double unregister; heavy teardown and free need no rtnl. */
	bool wait_todo = false;

	ipourma_flush_register_wq(priv);
	/* Drain a pending set_dev_up: a late ndo_open would hang the unregister. */
	priv->unregistering = true;
	if (!IS_ERR_OR_NULL(priv->net_config_wq))
		flush_workqueue(priv->net_config_wq);
	rtnl_lock();
	switch (priv->dev->reg_state) {
	case NETREG_REGISTERED:
		unregister_netdevice(priv->dev);
		wait_todo = true;
		break;
	case NETREG_UNREGISTERING:
	case NETREG_UNREGISTERED:
		wait_todo = true;
		break;
	default:
		break;
	}
	rtnl_unlock();
	if (wait_todo)
		wait_for_completion(&priv->todo_done);
	ipourma_cleanup_res(priv->dev);
	ipourma_unalloc_netdev(priv->dev);
}

static void ipourma_do_eid_change_handler(struct ubcore_event *event,
					struct ubcore_event_handler *handler)
{
	if (event->event_type != UBCORE_EVENT_EID_CHANGE)
		return;

	struct ubcore_device *ub_dev = event->ub_dev;
	uint32_t eid_idx = event->element.eid_idx;
	struct ipourma_dev_priv *priv;
	union ubcore_eid eid;
	uint32_t eid_idx_tmp;
	uint32_t eid_cnt = 0;
	int ret;

	spin_lock(&ub_dev->eid_table.lock);
	eid_cnt = ub_dev->eid_table.eid_cnt;
	if (eid_idx >= eid_cnt ||
		IS_ERR_OR_NULL(ub_dev->eid_table.eid_entries))
		goto unlock_table_out;
	eid_idx_tmp = ub_dev->eid_table.eid_entries[eid_idx].eid_index;
	if (eid_idx_tmp != event->element.eid_idx ||
		ub_dev->eid_table.eid_entries[eid_idx].valid == false)
		goto unlock_table_out;
	eid = ub_dev->eid_table.eid_entries[eid_idx].eid;
	spin_unlock(&ub_dev->eid_table.lock);

	priv = ubcore_get_client_ctx_data(ub_dev, &g_ipourma_ubcore_client);
	if (IS_ERR_OR_NULL(priv))
		return;
	if (eid_idx >= UBCORE_MAX_SIP || IS_ERR_OR_NULL(priv->eid_info)) {
		netdev_warn(priv->dev, "eid index exceed, eid index:%u\n", eid_idx);
		return;
	}
	if (eid_is_empty(&eid)) {
		netdev_warn(priv->dev, "get an empty eid. eid index:%u\n", eid_idx);
		return;
	}

	/* Serialize with the ndo callbacks and the register work. No rtnl_lock
	 * here (see ndo_uninit). */
	mutex_lock(&priv->evt_lock);
	if (priv->eid_dying) {
		mutex_unlock(&priv->evt_lock);
		return;
	}
	if (!eid_is_empty(&priv->eid_info[eid_idx].eid)) {
		netdev_info(priv->dev, "get an old eid, index:%u, eid:"EID_FMT"\n",
		eid_idx, EID_ARGS(priv->eid_info[eid_idx].eid));
		mutex_unlock(&priv->evt_lock);
		return;
	}
	priv->eid_info[eid_idx].eid = eid;
	priv->eid_info[eid_idx].eid_index = eid_idx;
	ret = ipourma_create_new_eid(priv, eid_idx);
	if (ret != IPOURMA_OK) {
		mutex_unlock(&priv->evt_lock);
		netdev_err(priv->dev, "create eid resources failed, index:%u, ret:%d\n",
			eid_idx, ret);
		return;
	}
	netdev_info(priv->dev, " get a new eid, index:%u, eid:"EID_FMT"\n",
		eid_idx, EID_ARGS(priv->eid_info[eid_idx].eid));
	priv->eid_count++;
	mutex_unlock(&priv->evt_lock);
	return;
unlock_table_out:
	spin_unlock(&ub_dev->eid_table.lock);
}

static int ipourma_param_init(void)
{
	/* ring sizes here are requested values only, the actual sizes
	 * are derived from device capability at device init
	 */
	if (tx_ring_size < IPOURMA_MIN_TX_RING_SIZE ||
		rx_ring_size < IPOURMA_MIN_RX_RING_SIZE) {
		pr_err("invalid ring size.\n");
		return -EOPNOTSUPP;
	}

	if (rx_ring_size < tx_ring_size)
		pr_info("rx ring size is recommended to be no less than tx ring size for better throughput\n");

	if (ipourma_min_eid_cnt <= 0) {
		pr_err("invalid min_eid_cnt %d.\n", ipourma_min_eid_cnt);
		return -EOPNOTSUPP;
	}

	if (page_level < IPOURMA_MIN_PAGE_LEVEL || page_level > IPOURMA_MAX_PAGE_LEVEL) {
		pr_err("invalid page level.\n");
		return -EOPNOTSUPP;
	}

	ipourma_tx_ring_size = tx_ring_size;
	ipourma_rx_ring_size = rx_ring_size;
	ipourma_register_seg_size = (1 << page_level);

	return 0;
}

static int __init ipourma_init(void)
{
	int ret = 0;

	ret = ipourma_param_init();
	if (ret != 0) {
		pr_err("ipourma param init failed.\n");
		return ret;
	}

	ret = ubcore_register_client(&g_ipourma_ubcore_client);
	if (ret != 0) {
		pr_err("Register ubcore client failed.\n");
		return ret;
	}
	pr_info("Register ubcore client success.\n");

	ret = ipourma_register_debugfs();
	if (!ret) {
		pr_info("Register debugfs success.\n");
	} else {
		pr_err("Register debugfs failed.\n");
		return ret;
	}

	register_netdevice_notifier(&ipourma_netdev_nb);

	ret = ipourma_netlink_init();
	if (!ret) {
		pr_info("[ipourma] Register netlink success.\n");
	} else {
		pr_err("[ipourma] Register netlink failed.\n");
		return ret;
	}

	return 0;
}

static void __exit ipourma_exit(void)
{
	ubcore_unregister_client(&g_ipourma_ubcore_client);
	unregister_netdevice_notifier(&ipourma_netdev_nb);
	ipourma_unregister_debugfs();
	ipourma_netlink_uninit();
	ipourma_route_tbl_uninit();
}
#if !defined(CONFIG_IPOURMA_TEST) && !defined(CONFIG_IPOURMA_KFUZZ)

module_init(ipourma_init);
module_exit(ipourma_exit);

MODULE_DESCRIPTION("ip over urma kernel module");
MODULE_AUTHOR("huawei");
MODULE_LICENSE("GPL");
#endif
