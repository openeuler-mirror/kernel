// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2021-2025. All rights reserved.
 *
 * Description: ubcore device add and remove ops file
 * Author: Qian Guoxin
 * Create: 2021-08-03
 * Note:
 * History: 2021-08-03: create file
 */

#include <linux/netdevice.h>
#include <linux/version.h>
#include <linux/module.h>
#include <linux/err.h>
#include <linux/device.h>
#include <linux/cdev.h>
#include <linux/kstrtox.h>
#include <net/netns/generic.h>
#include <ub/urma/ubcore_uapi.h>
#include <ub/urma/ubcore_jetty.h>
#include <ub/urma/ubcore_perf.h>
#include "ubcore_log.h"
#include "ubcore_device.h"
#include "ubcore_tp_table.h"
#include "ubcore_workqueue.h"
#include "ubcore_main.h"
#include "ubcore_cdev_file.h"
#include "ubcore_uvs_cmd.h"
#include "ubcore_vtp.h"
#include "ubcore_connect_adapter.h"
#include "ubcore_priv.h"
#include "net/ubcore_session.h"
#include "net/ubcore_cm.h"

#define UBCORE_MAX_MUE_NUM 16
#define UBCORE_DEVICE_NAME "ubcore"
#define UBCORE_SHARING_MAX_LEN 16

struct ubcore_ctx {
	dev_t ubcore_devno;
	struct cdev ubcore_cdev;
	struct device *ubcore_dev;
};

static LIST_HEAD(g_client_list);
static LIST_HEAD(g_device_list);
static LIST_HEAD(g_dying_device_list);

/*
 * g_device_rwsem and g_lists_rwsem protect both g_device_list and g_client_list.
 * g_device_rwsem protects writer access by device and client
 * g_lists_rwsem protects reader access to these lists.
 * Iterators of these lists must lock it for read, while updates
 * to the lists must be done with a write lock.
 */
static DECLARE_RWSEM(g_device_rwsem);

/*
 * g_clients_rwsem protect g_client_list.
 */
static DECLARE_RWSEM(g_clients_rwsem);
static struct ubcore_device *g_ub_mue;

static unsigned int g_ubcore_net_id;
static LIST_HEAD(g_ubcore_net_list);
/*
 * g_ubcore_net_rwsem protects g_ubcore_net_list, g_dev_ns_shared and g_eid_ns_shared.
 * All paths that access g_ubcore_net_list or modify ns mode flags must hold this lock.
 * Lock ordering: g_ubcore_net_rwsem -> g_device_rwsem -> dev->ldev_mutex
 *
 * A separate spinlock (g_ubcore_net_lock) was previously used to protect list
 * add/del operations. It is replaced by g_ubcore_net_rwsem because all callers
 * are in process context (pernet ops .init/.exit, ioctl handlers, and netlink
 * .doit callbacks), where sleeping is allowed. rwsem provides the same
 * exclusion guarantee without spinlock's atomic context restrictions, and
 * additionally allows concurrent readers.
 */
static DECLARE_RWSEM(g_ubcore_net_rwsem);

static bool g_dev_ns_shared;
static bool g_eid_ns_shared;

bool ubcore_dev_ns_shared(void)
{
	return READ_ONCE(g_dev_ns_shared);
}
EXPORT_SYMBOL(ubcore_dev_ns_shared);

bool ubcore_eid_ns_shared(void)
{
	return READ_ONCE(g_eid_ns_shared);
}
EXPORT_SYMBOL(ubcore_eid_ns_shared);

static void ubcore_global_release_file(struct kref *ref)
{
	struct ubcore_global_file *file;

	ubcore_log_info_rl("release ubcore global file.\n");
	file = container_of(ref, struct ubcore_global_file, ref);
	kfree(file);
}

static int ubcore_global_open(struct inode *i_node, struct file *filp)
{
	struct ubcore_global_file *file;

	file = kzalloc(sizeof(struct ubcore_global_file), GFP_KERNEL);
	if (file == NULL)
		return -ENOMEM;

	kref_init(&file->ref);
	filp->private_data = file;

	ubcore_log_info_rl("open ubcore global file succeed.\n");
	return 0;
}

static long ubcore_global_ioctl(struct file *filp, unsigned int cmd,
				unsigned long arg)
{
	struct ubcore_cmd_hdr hdr;
	struct ubcore_global_file *file;
	int ret;

	if (filp == NULL || filp->private_data == NULL) {
		ubcore_log_err_rl("invalid param");
		return -EINVAL;
	}

	file = filp->private_data;

	if (cmd == UBCORE_UVS_CMD) {
		ret = ubcore_copy_from_user(&hdr, (void *)arg,
					    sizeof(struct ubcore_cmd_hdr));
		if ((ret != 0) || (hdr.args_len > UBCORE_MAX_CMD_SIZE)) {
			ubcore_log_err_rl(
				"length of ioctl input parameter is out of range.\n");
			return -EINVAL;
		}

		if ((hdr.args_len == 0) || (hdr.args_addr == 0)) {
			ubcore_log_err_rl(
				"hdr args len and args addr can't be 0.\n");
			return -EINVAL;
		}

		kref_get(&file->ref);
		ret = ubcore_uvs_global_cmd_parse(file, &hdr);
		kref_put(&file->ref, ubcore_global_release_file);
		return ret;
	}

	ubcore_log_err_rl("bad ioctl command.\n");
	return -ENOIOCTLCMD;
}

static int ubcore_global_close(struct inode *i_node, struct file *filp)
{
	struct ubcore_global_file *file = filp->private_data;

	ubcore_log_info_rl("closing ubcore global device.\n");
	kref_put(&file->ref, ubcore_global_release_file);

	return 0;
}

static const struct file_operations g_ubcore_global_ops = {
	.owner = THIS_MODULE,
	.open = ubcore_global_open,
	.release = ubcore_global_close,
	.unlocked_ioctl = ubcore_global_ioctl,
	.compat_ioctl = ubcore_global_ioctl,
};

static dev_t g_dynamic_mue_devnum;
static struct ubcore_ctx g_ubcore_ctx = { 0 };

static ssize_t dev_sharing_show(struct device *dev,
	struct device_attribute *attr, char *buf)
{
	return snprintf(buf, UBCORE_SHARING_MAX_LEN, "%u\n", ubcore_dev_ns_shared());
}

static ssize_t dev_sharing_store(struct device *dev,
	struct device_attribute *attr, const char *buf, size_t len)
{
	bool value;
	int ret;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;

	if (kstrtobool(buf, &value) != 0)
		return -EINVAL;

	ret = ubcore_set_dev_ns_mode(value);
	if (ret != 0)
		return ret;

	return (ssize_t)len;
}
static DEVICE_ATTR_RW(dev_sharing);  /* dev_sharing read/write attribute */

static ssize_t eid_sharing_show(struct device *dev,
	struct device_attribute *attr, char *buf)
{
	return snprintf(buf, UBCORE_SHARING_MAX_LEN, "%u\n", ubcore_eid_ns_shared());
}

static ssize_t eid_sharing_store(struct device *dev,
	struct device_attribute *attr, const char *buf, size_t len)
{
	bool value;
	int ret;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;

	if (kstrtobool(buf, &value) != 0)
		return -EINVAL;

	ret = ubcore_set_eid_ns_mode(value);
	if (ret != 0)
		return ret;

	return (ssize_t)len;
}
static DEVICE_ATTR_RW(eid_sharing);

static struct attribute *ubcore_global_attrs[] = {
	&dev_attr_dev_sharing.attr,
	&dev_attr_eid_sharing.attr,
	NULL,
};

static const struct attribute_group ubcore_global_attr_group = {
	.attrs = ubcore_global_attrs,
};

static const void *ubcore_net_namespace(const struct device *dev)
{
	struct ubcore_logic_device *ldev = dev_get_drvdata(dev);
	struct ubcore_device *ubc_dev;

	if (ldev == NULL || ldev->ub_dev == NULL) {
		ubcore_log_info_rl("init net %pK", ldev);
		return &init_net;
	}

	ubc_dev = ldev->ub_dev;
	if (ubc_dev->transport_type == UBCORE_TRANSPORT_UB)
		return read_pnet(&ldev->net);
	else
		return &init_net;
}

static char *ubcore_devnode(const struct device *dev, umode_t *mode)

{
	if (mode)
		*mode = UBCORE_DEVNODE_MODE;

	return kasprintf(GFP_KERNEL, "ubcore/%s", dev_name(dev));
}

static struct class g_ubcore_class = { .name = "ubcore",
				       .devnode = ubcore_devnode,
				       .ns_type = &net_ns_type_operations,
				       .namespace = ubcore_net_namespace };
struct ubcore_net {
	possible_net_t net;
	struct list_head node;
};

struct ubcore_upi_entry {
	struct ubcore_device *dev;
	uint32_t upi;
	struct list_head node;
};

struct ubcore_event_work {
	struct work_struct work;
	struct ubcore_event event;
};

void ubcore_set_client_ctx_data(struct ubcore_device *dev,
				struct ubcore_client *client, void *data)
{
	struct ubcore_client_ctx *ctx;

	if (dev == NULL || client == NULL || client->client_name == NULL ||
	    strnlen(dev->dev_name, UBCORE_MAX_DEV_NAME) >=
		    UBCORE_MAX_DEV_NAME ||
	    strnlen(client->client_name, UBCORE_MAX_DEV_NAME) >=
		    UBCORE_MAX_DEV_NAME) {
		ubcore_log_err_rl("dev or client is null");
		return;
	}

	down_read(&dev->client_ctx_rwsem);
	list_for_each_entry(ctx, &dev->client_ctx_list, list_node) {
		if (ctx->client == client) {
			ctx->data = data;
			goto out;
		}
	}
	ubcore_log_err_rl(
		"no client ctx found, device_name: %s, client_name: %s.\n",
		dev->dev_name, client->client_name);

out:
	up_read(&dev->client_ctx_rwsem);
}
EXPORT_SYMBOL(ubcore_set_client_ctx_data);

static struct ubcore_client_ctx *
ubcore_lookup_client_context(struct ubcore_device *dev,
			     struct ubcore_client *client)
{
	struct ubcore_client_ctx *found_ctx = NULL;
	struct ubcore_client_ctx *ctx, *tmp;

	if (dev == NULL || client == NULL) {
		ubcore_log_err_rl("dev is null");
		return NULL;
	}

	down_read(&dev->client_ctx_rwsem);
	list_for_each_entry_safe(ctx, tmp, &dev->client_ctx_list, list_node) {
		if (ctx->client == client) {
			found_ctx = ctx;
			break;
		}
	}
	up_read(&dev->client_ctx_rwsem);
	return found_ctx;
}

void *ubcore_get_client_ctx_data(struct ubcore_device *dev,
				 struct ubcore_client *client)
{
	struct ubcore_client_ctx *found_ctx = NULL;

	if (dev == NULL || client == NULL || client->client_name == NULL ||
	    strnlen(dev->dev_name, UBCORE_MAX_DEV_NAME) >=
		    UBCORE_MAX_DEV_NAME ||
	    strnlen(client->client_name, UBCORE_MAX_DEV_NAME) >=
		    UBCORE_MAX_DEV_NAME) {
		ubcore_log_err_rl("dev or client is null");
		return NULL;
	}

	found_ctx = ubcore_lookup_client_context(dev, client);
	if (found_ctx == NULL) {
		ubcore_log_warn_rl(
			"no client ctx found, dev_name: %s, client_name: %s.\n",
			dev->dev_name, client->client_name);
		return NULL;
	} else {
		return found_ctx->data;
	}
}
EXPORT_SYMBOL(ubcore_get_client_ctx_data);

static int create_client_ctx(struct ubcore_device *dev,
			     struct ubcore_client *client)
{
	struct ubcore_client_ctx *ctx;

	ctx = kmalloc(sizeof(struct ubcore_client_ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;

	ctx->data = NULL;
	ctx->client = client;

	down_write(&dev->client_ctx_rwsem);
	list_add(&ctx->list_node, &dev->client_ctx_list);
	downgrade_write(&dev->client_ctx_rwsem);
	if (client->add && client->add(dev) != 0) {
		list_del(&ctx->list_node);
		kfree(ctx);
		up_read(&dev->client_ctx_rwsem);
		return -EPERM;
	}
	up_read(&dev->client_ctx_rwsem);
	return 0;
}

static void destroy_client_ctx(struct ubcore_device *dev,
			       struct ubcore_client_ctx *ctx)
{
	if (dev == NULL || ctx == NULL)
		return;

	down_write(&dev->client_ctx_rwsem);
	list_del(&ctx->list_node);
	kfree(ctx);
	up_write(&dev->client_ctx_rwsem);
}

int ubcore_register_client(struct ubcore_client *new_client)
{
	struct ubcore_device *dev;

	if (new_client == NULL || new_client->client_name == NULL ||
	    new_client->add == NULL || new_client->remove == NULL) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -1;
	}

	if (strnlen(new_client->client_name, UBCORE_MAX_DEV_NAME) >=
	    UBCORE_MAX_DEV_NAME) {
		ubcore_log_err_rl("Invalid parameter, client name.\n");
		return -1;
	}

	down_write(&g_device_rwsem);
	list_for_each_entry(dev, &g_device_list, list_node) {
		if (create_client_ctx(dev, new_client) != 0)
			ubcore_log_warn_rl(
				"ubcore device: %s add client:%s context failed.\n",
				dev->dev_name, new_client->client_name);
	}
	down_write(&g_clients_rwsem);
	list_add_tail(&new_client->list_node, &g_client_list);
	up_write(&g_clients_rwsem);

	up_write(&g_device_rwsem);

	ubcore_log_notice_rl("ubcore client: %s register success.\n",
			new_client->client_name);
	return 0;
}
EXPORT_SYMBOL(ubcore_register_client);

void ubcore_unregister_client(struct ubcore_client *rm_client)
{
	struct ubcore_client_ctx *found_ctx = NULL;
	struct ubcore_device *dev;

	if (rm_client == NULL || rm_client->client_name == NULL ||
	    rm_client->add == NULL || rm_client->remove == NULL) {
		ubcore_log_err_rl("Invalid parameter");
		return;
	}
	if (strnlen(rm_client->client_name, UBCORE_MAX_DEV_NAME) >=
	    UBCORE_MAX_DEV_NAME) {
		ubcore_log_err_rl("Invalid parameter, client name.\n");
		return;
	}

	down_write(&g_device_rwsem);

	down_write(&g_clients_rwsem);
	list_del(&rm_client->list_node);
	up_write(&g_clients_rwsem);

	downgrade_write(&g_device_rwsem);
	list_for_each_entry(dev, &g_device_list, list_node) {
		found_ctx = ubcore_lookup_client_context(dev, rm_client);
		if (found_ctx == NULL) {
			ubcore_log_warn_rl(
				"no client ctx found, dev_name: %s, client_name: %s.\n",
				dev->dev_name, rm_client->client_name);
			continue;
		}
		if (rm_client->remove)
			rm_client->remove(dev, found_ctx->data);

		destroy_client_ctx(dev, found_ctx);
		ubcore_log_info_rl(
			"dev remove client, dev_name: %s, client_name: %s.\n",
			dev->dev_name, rm_client->client_name);
	}

	up_read(&g_device_rwsem);
	ubcore_log_notice_rl("ubcore client: %s unregister success.\n",
			rm_client->client_name);
}
EXPORT_SYMBOL(ubcore_unregister_client);

struct ubcore_device *ubcore_find_device(union ubcore_eid *eid,
					 enum ubcore_transport_type type)
{
	struct ubcore_device *dev, *target = NULL;
	uint32_t idx;

	down_read(&g_device_rwsem);
	list_for_each_entry(dev, &g_device_list, list_node) {
		if (IS_ERR_OR_NULL(dev->eid_table.eid_entries))
			continue;
		for (idx = 0; idx < dev->attr.dev_cap.max_eid_cnt; idx++) {
			if (memcmp(&dev->eid_table.eid_entries[idx].eid, eid,
				   sizeof(union ubcore_eid)) == 0 &&
			    dev->transport_type == type) {
				target = dev;
				ubcore_get_device(target);
				break;
			}
		}
		if (target != NULL)
			break;
	}
	up_read(&g_device_rwsem);
	return target;
}

static struct ubcore_device *
ubcore_find_device_with_name_locked(const char *dev_name)
{
	struct ubcore_device *dev, *target = NULL;

	list_for_each_entry(dev, &g_device_list, list_node) {
		if (strcmp(dev->dev_name, dev_name) == 0) {
			target = dev;
			ubcore_get_device(target);
			break;
		}
	}
	return target;
}

struct ubcore_device *ubcore_find_device_with_name(const char *dev_name)
{
	struct ubcore_device *target;

	down_read(&g_device_rwsem);
	target = ubcore_find_device_with_name_locked(dev_name);
	up_read(&g_device_rwsem);
	return target;
}

bool ubcore_check_dev_is_exist(const char *dev_name)
{
	struct ubcore_device *dev = NULL;

	dev = ubcore_find_device_with_name(dev_name);
	if (dev != NULL)
		ubcore_put_device(dev);

	return dev != NULL ? true : false;
}

void ubcore_get_device(struct ubcore_device *dev)
{
	if (IS_ERR_OR_NULL(dev)) {
		ubcore_log_err_rl("Invalid parameter\n");
		return;
	}

	atomic_inc(&dev->use_cnt);
}

void ubcore_put_device(struct ubcore_device *dev)
{
	if (IS_ERR_OR_NULL(dev)) {
		ubcore_log_err_rl("Invalid parameter\n");
		return;
	}

	if (atomic_dec_and_test(&dev->use_cnt))
		complete(&dev->comp);
}
EXPORT_SYMBOL(ubcore_put_device);

struct ubcore_device *
ubcore_find_mue_device_legacy(enum ubcore_transport_type type)
{
	if (g_ub_mue == NULL) {
		ubcore_log_info_rl("mue is not registered yet\n");
		return NULL;
	}

	if (g_ub_mue->transport_type != type) {
		ubcore_log_info_rl("mue of tran type:%d, not registered yet\n",
				(int)type);
		return NULL;
	}

	ubcore_get_device(g_ub_mue);
	return g_ub_mue;
}

struct ubcore_device *ubcore_find_mue_by_dev(struct ubcore_device *dev)
{
	if (dev == NULL)
		return NULL;

	if (dev->attr.tp_maintainer) {
		ubcore_get_device(dev);
		return dev;
	}

	return ubcore_find_mue_device_legacy(dev->transport_type);
}

struct ubcore_device *ubcore_find_mue_device_by_name(char *dev_name)
{
	struct ubcore_device *dev;

	dev = ubcore_find_device_with_name(dev_name);
	if (dev == NULL) {
		ubcore_log_err_rl("can not find dev by name:%s", dev_name);
		return NULL;
	}

	if (dev->attr.tp_maintainer)
		return dev;

	ubcore_log_err_rl("dev:%s is not mue", dev_name);
	ubcore_put_device(dev);
	return NULL;
}

struct ubcore_device **
ubcore_get_all_mue_device(enum ubcore_transport_type type, uint32_t *dev_cnt)
{
	struct ubcore_device **dev_list;
	struct ubcore_device *dev;
	uint32_t count = 0;
	int i = 0;

	*dev_cnt = 0;
	down_read(&g_device_rwsem);
	list_for_each_entry(dev, &g_device_list, list_node) {
		if (dev->attr.tp_maintainer && dev->transport_type == type)
			++count;
	}

	if (count == 0) {
		up_read(&g_device_rwsem);
		return NULL;
	}

	dev_list = kcalloc(count, sizeof(struct ubcore_device *), GFP_KERNEL);
	if (dev_list == NULL) {
		up_read(&g_device_rwsem);
		return NULL;
	}

	list_for_each_entry(dev, &g_device_list, list_node) {
		if (dev->attr.tp_maintainer && dev->transport_type == type) {
			dev_list[i++] = dev;
			ubcore_get_device(dev);
		}
	}
	*dev_cnt = count;
	up_read(&g_device_rwsem);

	return dev_list;
}

static void ubcore_free_driver_obj(void *obj,
	enum ubcore_hash_table_type type)
{
	/*	tpid list and tpid state table is free by device,
		do not need print which will cause soft lock.
	*/
	if (type == UBCORE_HT_TPID_LIST ||
		type == UBCORE_HT_TPID_STATE) {
		return;
	}
	// obj alloced by driver, should not free by ubcore
	ubcore_log_err_rl("obj was not free correctly, type: %d.", type);
}

static void ubcore_free_jfs_obj(void *obj)
{
	ubcore_free_driver_obj(obj, UBCORE_HT_JFS);
}

static void ubcore_free_jfr_obj(void *obj)
{
	ubcore_free_driver_obj(obj, UBCORE_HT_JFR);
}

static void ubcore_free_jfc_obj(void *obj)
{
	ubcore_free_driver_obj(obj, UBCORE_HT_JFC);
}

static void ubcore_free_jetty_obj(void *obj)
{
	ubcore_free_driver_obj(obj, UBCORE_HT_JETTY);
}

static void ubcore_free_cp_vtpn_obj(void *obj)
{
	ubcore_free_driver_obj(obj, UBCORE_HT_CP_VTPN);
}

static void ubcore_free_ex_tp_obj(void *obj)
{
	ubcore_free_driver_obj(obj, UBCORE_HT_EX_TP);
}

static void ubcore_free_rc_tpid_obj(void *obj)
{
	ubcore_free_driver_obj(obj, UBCORE_HT_RC_TP_ID);
}

static void ubcore_free_rm_tpid_obj(void *obj)
{
	ubcore_free_driver_obj(obj, UBCORE_HT_RM_TP_ID);
}

static inline void ubcore_free_tpid_list_obj(void *obj)
{
	ubcore_free_driver_obj(obj, UBCORE_HT_TPID_LIST);
}

static inline void ubcore_free_tp_state_ht_obj(void *obj)
{
	ubcore_free_driver_obj(obj, UBCORE_HT_TPID_STATE);
}

static inline void ubcore_free_tp_reuse_ht_obj(void *obj)
{
	ubcore_free_driver_obj(obj, UBCORE_HT_TPID_REUSE);
}

static struct ubcore_ht_param g_ht_params[] = {
	[UBCORE_HT_JFS] = { UBCORE_HASH_TABLE_SIZE,
			    offsetof(struct ubcore_jfs, hnode),
			    offsetof(struct ubcore_jfs, jfs_id) +
				    offsetof(struct ubcore_jetty_id, id),
			    sizeof(uint32_t), NULL, ubcore_free_jfs_obj,
			    ubcore_jfs_get },

	[UBCORE_HT_JFR] = { UBCORE_HASH_TABLE_SIZE,
			    offsetof(struct ubcore_jfr, hnode),
			    offsetof(struct ubcore_jfr, jfr_id) +
				    offsetof(struct ubcore_jetty_id, id),
			    sizeof(uint32_t), NULL, ubcore_free_jfr_obj,
			    ubcore_jfr_get },
	[UBCORE_HT_JFC] = { UBCORE_HASH_TABLE_SIZE,
			    offsetof(struct ubcore_jfc, hnode),
			    offsetof(struct ubcore_jfc, id), sizeof(uint32_t),
			    NULL, ubcore_free_jfc_obj,
				ubcore_jfc_get },
	[UBCORE_HT_JETTY] = { UBCORE_HASH_TABLE_SIZE,
			      offsetof(struct ubcore_jetty, hnode),
			      offsetof(struct ubcore_jetty, jetty_id) +
				      offsetof(struct ubcore_jetty_id, id),
			      sizeof(uint32_t), NULL, ubcore_free_jetty_obj,
			      ubcore_jetty_get },
	/* key: currently tp_handle */
	[UBCORE_HT_CP_VTPN] = { UBCORE_HASH_TABLE_SIZE,
				offsetof(struct ubcore_vtpn, hnode),
				offsetof(struct ubcore_vtpn, tp_handle),
				sizeof(uint64_t), NULL, ubcore_free_cp_vtpn_obj,
				ubcore_vtpn_get },
	[UBCORE_HT_EX_TP] = { UBCORE_HASH_TABLE_SIZE,
			      offsetof(struct ubcore_ex_tp_info, hnode),
			      offsetof(struct ubcore_ex_tp_info, tp_handle),
			      sizeof(uint64_t), NULL, ubcore_free_ex_tp_obj,
			      NULL },
	[UBCORE_HT_RC_TP_ID] = { UBCORE_HASH_TABLE_SIZE,
			      offsetof(struct ubcore_tpid_ctx, hnode),
			      offsetof(struct ubcore_tpid_ctx, key),
			      sizeof(struct ubcore_tpid_key), NULL,
			      ubcore_free_rc_tpid_obj, ubcore_tpid_get },
	[UBCORE_HT_RM_TP_ID] = { UBCORE_HASH_TABLE_SIZE,
				offsetof(struct ubcore_rm_tp_info, hnode),
				offsetof(struct ubcore_rm_tp_info, key),
				sizeof(struct ubcore_rm_tp_key),
				NULL, ubcore_free_rm_tpid_obj,
				NULL },
	[UBCORE_HT_TPID_LIST] = {UBCORE_HASH_TABLE_SIZE,
				offsetof(struct ubcore_tpid_list, hnode),
				offsetof(struct ubcore_tpid_list, lk),
				sizeof(struct ubcore_tpid_list_key),
				NULL, ubcore_free_tpid_list_obj,
				ubcore_tpid_list_get},
	[UBCORE_HT_TPID_STATE] = {UBCORE_HASH_TABLE_SIZE,
				offsetof(struct ubcore_tpid_state, hnode),
				offsetof(struct ubcore_tpid_state, tp_id),
				sizeof(uint64_t),
				NULL, ubcore_free_tp_state_ht_obj,
				ubcore_tpid_state_get},
	[UBCORE_HT_TPID_REUSE] = {UBCORE_HASH_TABLE_SIZE,
				offsetof(struct ubcore_tpid_reuse, hnode),
				offsetof(struct ubcore_tpid_reuse, rk),
				sizeof(struct ubcore_tpid_reuse_key),
				NULL, ubcore_free_tp_reuse_ht_obj,
				ubcore_tpid_reuse_get},
};

static inline void ubcore_set_vtpn_hash_table_size(uint32_t vtpn_size)
{
	if (vtpn_size == 0 || vtpn_size > UBCORE_HASH_TABLE_SIZE)
		return;
	g_ht_params[UBCORE_HT_CP_VTPN].size = vtpn_size;
}

static void ubcore_update_hash_tables_size(const struct ubcore_device_cap *cap)
{
	if (cap->max_jfs != 0 && cap->max_jfs < g_ht_params[UBCORE_HT_JFS].size)
		g_ht_params[UBCORE_HT_JFS].size = cap->max_jfs;
	if (cap->max_jfr != 0 && cap->max_jfr < g_ht_params[UBCORE_HT_JFR].size)
		g_ht_params[UBCORE_HT_JFR].size = cap->max_jfr;
	if (cap->max_jfc != 0 && cap->max_jfc < g_ht_params[UBCORE_HT_JFC].size)
		g_ht_params[UBCORE_HT_JFC].size = cap->max_jfc;
	if (cap->max_jetty != 0 &&
	    cap->max_jetty < g_ht_params[UBCORE_HT_JETTY].size)
		g_ht_params[UBCORE_HT_JETTY].size = cap->max_jetty;
	ubcore_set_vtpn_hash_table_size(cap->max_vtp_cnt_per_ue);
}

static int ubcore_alloc_hash_tables(struct ubcore_device *dev)
{
	uint32_t i, j;
	int ret;

	ubcore_update_hash_tables_size(&dev->attr.dev_cap);
	for (i = 0; i < ARRAY_SIZE(g_ht_params); i++) {
		if (g_ht_params[i].size == 0)
			continue;
		ret = ubcore_hash_table_alloc(&dev->ht[i], &g_ht_params[i]);
		if (ret != 0) {
			ubcore_log_err_rl("alloc hash tables failed.\n");
			goto free_tables;
		}
	}

	return 0;

free_tables:
	for (j = 0; j < i; j++)
		ubcore_hash_table_free(&dev->ht[j]);
	return -1;
}

static void ubcore_free_hash_tables(struct ubcore_device *dev)
{
	uint32_t i;

	for (i = 0; i < ARRAY_SIZE(g_ht_params); i++)
		ubcore_hash_table_free(&dev->ht[i]);
}

static void ubcore_device_release(struct device *device)
{
}

static int ubcore_create_eidtable(struct ubcore_device *dev)
{
	struct ubcore_eid_entry *entry_list;

	if (dev->attr.dev_cap.max_eid_cnt > UBCORE_MAX_EID_CNT ||
	    dev->attr.dev_cap.max_eid_cnt == 0) {
		ubcore_log_err_rl("dev max_eid_cnt invalid:%u\n",
			       dev->attr.dev_cap.max_eid_cnt);
		return -EINVAL;
	}

	entry_list = kcalloc(1,
			     dev->attr.dev_cap.max_eid_cnt *
				     sizeof(struct ubcore_eid_entry),
			     GFP_KERNEL);
	if (entry_list == NULL)
		return -ENOMEM;

	dev->eid_table.eid_entries = entry_list;
	spin_lock_init(&dev->eid_table.lock);
	dev->eid_table.eid_cnt = dev->attr.dev_cap.max_eid_cnt;
	dev->dynamic_eid = 1;
	return 0;
}

static void ubcore_destroy_eidtable(struct ubcore_device *dev)
{
	struct ubcore_eid_entry *e = NULL;

	spin_lock(&dev->eid_table.lock);
	e = dev->eid_table.eid_entries;
	dev->eid_table.eid_entries = NULL;
	spin_unlock(&dev->eid_table.lock);
	if (e != NULL)
		kfree(e);
}

static struct ubcore_cc_entry *ubcore_get_cc_entry(struct ubcore_device *dev,
						   uint32_t *cc_entry_cnt)
{
	struct ubcore_cc_entry *cc_entry = NULL;
	*cc_entry_cnt = 0;

	if (dev->ops == NULL || dev->ops->query_cc == NULL) {
		ubcore_log_err_rl("Invalid parameter!\n");
		return NULL;
	}

	cc_entry = dev->ops->query_cc(dev, cc_entry_cnt);
	if (cc_entry == NULL) {
		ubcore_log_err_rl("Failed to query cc entry\n");
		return NULL;
	}

	if (*cc_entry_cnt > UBCORE_CC_IDX_TABLE_SIZE || *cc_entry_cnt == 0) {
		kfree(cc_entry);
		ubcore_log_err_rl("cc_entry_cnt invalid, %u.\n", *cc_entry_cnt);
		return NULL;
	}

	return cc_entry;
}

struct ubcore_nlmsg *ubcore_new_mue_dev_msg(struct ubcore_device *dev)
{
	struct ubcore_update_mue_dev_info_req *data;
	struct ubcore_cc_entry *cc_entry;
	struct ubcore_cc_entry *array;
	struct ubcore_nlmsg *req_msg;
	uint32_t cc_entry_cnt;
	uint32_t cc_len;

	/* If not support cc, cc_entry may be NULL, cc_entry_cnt is 0 */
	cc_entry = ubcore_get_cc_entry(dev, &cc_entry_cnt);

	cc_len = (uint32_t)sizeof(struct ubcore_update_mue_dev_info_req) +
		 cc_entry_cnt * (uint32_t)sizeof(struct ubcore_cc_entry);
	req_msg = kcalloc(1, sizeof(struct ubcore_nlmsg) + cc_len, GFP_KERNEL);
	if (req_msg == NULL)
		goto out;

	/* fill msg head */
	req_msg->msg_type = UBCORE_CMD_UPDATE_MUE_DEV_INFO_REQ;
	req_msg->transport_type = dev->transport_type;
	req_msg->payload_len = cc_len;

	/* fill msg payload */
	data = (struct ubcore_update_mue_dev_info_req *)req_msg->payload;
	data->dev_fea = dev->attr.dev_cap.feature;
	data->cc_entry_cnt = cc_entry_cnt;
	data->opcode = UBCORE_UPDATE_MUE_ADD;
	(void)strscpy(data->dev_name, dev->dev_name, UBCORE_MAX_DEV_NAME - 1);

	if (dev->netdev != NULL &&
	    strnlen(dev->netdev->name, IFNAMSIZ) < IFNAMSIZ)
		(void)strscpy(data->netdev_name, dev->netdev->name,
			      UBCORE_MAX_DEV_NAME - 1);

	if (cc_entry != NULL) {
		array = (struct ubcore_cc_entry *)data->data;
		(void)memcpy(array, cc_entry,
			     sizeof(struct ubcore_cc_entry) * cc_entry_cnt);
	}

out:
	if (cc_entry != NULL)
		kfree(cc_entry);
	return req_msg;
}

static int ubcore_create_main_device(struct ubcore_device *dev)
{
	struct ubcore_logic_device *ldev = &dev->ldev;
	struct net *net = &init_net;
	int ret;

	/* create /sys/class/ubcore/<dev->dev_name> */
	write_pnet(&ldev->net, net);
	ldev->ub_dev = dev;
	ldev->dev = &dev->dev;

	device_initialize(&dev->dev);
	dev->dev.class = &g_ubcore_class;
	dev->dev.release = ubcore_device_release;
	/* dev_set_name will alloc mem use put_device to free */
	(void)dev_set_name(&dev->dev, "%s", dev->dev_name);
	dev_set_drvdata(&dev->dev, ldev);

	ret = device_add(&dev->dev);
	if (ret) {
		put_device(&dev->dev); /* to free res used by kobj */
		return ret;
	}

	if (ubcore_fill_logic_device_attr(ldev, dev) != 0) {
		device_del(&dev->dev);
		put_device(&dev->dev);
		ldev->dev = NULL;
		ubcore_log_err_rl("failed to fill attributes, device:%s.\n",
			       dev->dev_name);
		return -EPERM;
	}

	return 0;
}

static void ubcore_destroy_main_device(struct ubcore_device *dev)
{
	struct ubcore_logic_device *ldev = &dev->ldev;

	ubcore_unfill_logic_device_attr(ldev, dev);
	device_del(ldev->dev);
	put_device(ldev->dev);
	ldev->dev = NULL;
}

static void uninit_ubcore_mue(struct ubcore_device *dev)
{
	if (!dev->attr.tp_maintainer)
		return;

	if (g_ub_mue == dev)
		g_ub_mue = NULL;
}

static int init_ubcore_mue(struct ubcore_device *dev)
{
	if (!dev->attr.tp_maintainer)
		return 0;

	/* set mue device */
	if (dev->transport_type == UBCORE_TRANSPORT_UB && g_ub_mue == NULL)
		g_ub_mue = dev;

	return 0;
}

static int init_ubcore_device(struct ubcore_device *dev)
{
	if (dev->ops->query_device_attr != NULL &&
	    dev->ops->query_device_attr(dev, &dev->attr) != 0) {
		ubcore_log_err_rl("Failed to query device attributes");
		return -1;
	}

	if (init_ubcore_mue(dev) != 0)
		return -1;

	INIT_LIST_HEAD(&dev->list_node);
	init_rwsem(&dev->client_ctx_rwsem);
	INIT_LIST_HEAD(&dev->client_ctx_list);
	INIT_LIST_HEAD(&dev->port_list);
	init_rwsem(&dev->event_handler_rwsem);
	INIT_LIST_HEAD(&dev->event_handler_list);

	init_completion(&dev->comp);
	atomic_set(&dev->use_cnt, 1);

	if (ubcore_create_eidtable(dev) != 0) {
		ubcore_log_err_rl("create eidtable failed.\n");
		goto destroy_upi;
	}

	if (ubcore_alloc_hash_tables(dev) != 0) {
		ubcore_log_err_rl("alloc hash tables failed.\n");
		goto destroy_eidtable;
	}

	mutex_init(&dev->ldev_mutex);
	INIT_LIST_HEAD(&dev->ldev_list);
	return 0;

destroy_eidtable:
	ubcore_destroy_eidtable(dev);
destroy_upi:
	uninit_ubcore_mue(dev);
	return -1;
}

static void uninit_ubcore_device(struct ubcore_device *dev)
{
	mutex_destroy(&dev->ldev_mutex);
	ubcore_free_hash_tables(dev);
	ubcore_destroy_eidtable(dev);
	uninit_ubcore_mue(dev);
}

int ubcore_config_rsvd_jetty(struct ubcore_device *dev, uint32_t min_jetty_id,
			     uint32_t max_jetty_id)
{
	struct ubcore_device_cfg cfg = { 0 };
	int ret = 0;

	if (dev == NULL || dev->ops == NULL ||
	    dev->ops->config_device == NULL ||
	    dev->ops->query_device_attr == NULL ||
	    dev->transport_type != UBCORE_TRANSPORT_UB) {
		return -EINVAL;
	}

	cfg.ue_idx = dev->attr.ue_idx;
	cfg.mask.bs.reserved_jetty_id_min = 1;
	cfg.mask.bs.reserved_jetty_id_max = 1;
	cfg.reserved_jetty_id_min = min_jetty_id;
	cfg.reserved_jetty_id_max = max_jetty_id;

	ret = dev->ops->config_device(dev, &cfg);
	if (ret) {
		ubcore_log_info_rl("dev:%s, not support reserved jetty\n",
				dev->dev_name);
		dev->attr.reserved_jetty_id_max = U32_MAX;
		dev->attr.reserved_jetty_id_min = U32_MAX;
	} else {
		dev->ops->query_device_attr(dev, &dev->attr);
	}

	return ret;
}

static int ubcore_config_device_default(struct ubcore_device *dev)
{
	struct ubcore_device_cfg cfg = { 0 };

	if (dev == NULL || dev->ops == NULL ||
	    dev->ops->config_device == NULL) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}

	cfg.ue_idx = dev->attr.ue_idx;

	cfg.mask.bs.rc_cnt = 1;
	cfg.mask.bs.rc_depth = 1;
	cfg.rc_cfg.rc_cnt = dev->attr.dev_cap.max_rc;
	cfg.rc_cfg.depth = dev->attr.dev_cap.max_rc_depth;

	(void)ubcore_config_rsvd_jetty(dev, UBCORE_RESERVED_JETTY_ID_MIN,
				       UBCORE_RESERVED_JETTY_ID_MAX);
	/* slice and mask.slice are set to 0 by default */

	/* If suspend_period and cnt cannot be read, do not need to configure it */
	return dev->ops->config_device(dev, &cfg);
}

static int ubcore_config_device_in_register(struct ubcore_device *dev)
{
	return ubcore_config_device_default(dev);
}

static void ubcore_clients_add(struct ubcore_device *dev)
{
	struct ubcore_client *client = NULL;

	down_read(&g_clients_rwsem);
	list_for_each_entry(client, &g_client_list, list_node) {
		if (create_client_ctx(dev, client) != 0)
			ubcore_log_warn_rl(
				"ubcore device: %s add client:%s context failed.\n",
				dev->dev_name, client->client_name);
	}
	up_read(&g_clients_rwsem);
}

static void ubcore_clients_remove(struct ubcore_device *dev)
{
	struct ubcore_client_ctx *ctx, *tmp;

	down_read(&dev->client_ctx_rwsem);
	list_for_each_entry_safe(ctx, tmp, &dev->client_ctx_list, list_node) {
		if (ctx->client && ctx->client->remove)
			ctx->client->remove(dev, ctx->data);
	}
	up_read(&dev->client_ctx_rwsem);

	down_write(&dev->client_ctx_rwsem);
	list_for_each_entry_safe(ctx, tmp, &dev->client_ctx_list, list_node) {
		list_del(&ctx->list_node);
		kfree(ctx);
	}
	up_write(&dev->client_ctx_rwsem);
}

static int ubcore_create_logic_device(struct ubcore_logic_device *ldev,
				      struct ubcore_device *dev,
				      struct net *net)
{
	/* create /sys/class/ubcore/<dev->dev_name> */
	write_pnet(&ldev->net, net);
	ldev->ub_dev = dev;

	ldev->dev = device_create(&g_ubcore_class, dev->dev.parent, MKDEV(0, 0),
				  ldev, "%s", dev->dev_name);
	if (IS_ERR(ldev->dev)) {
		ubcore_log_err_rl("device create failed, device:%s.\n",
			       dev->dev_name);
		return -ENOMEM;
	}

	if (ubcore_fill_logic_device_attr(ldev, dev) != 0) {
		device_unregister(ldev->dev);
		ldev->dev = NULL;
		ubcore_log_err_rl("failed to fill attributes, device:%s.\n",
			       dev->dev_name);
		return -EPERM;
	}

	return 0;
}

static void ubcore_destroy_logic_device(struct ubcore_logic_device *ldev,
					struct ubcore_device *dev)
{
	ubcore_unfill_logic_device_attr(ldev, dev);
	device_unregister(ldev->dev);
	ldev->dev = NULL;
}

static void ubcore_remove_one_logic_device(struct ubcore_device *dev,
					   struct net *net)
{
	struct ubcore_logic_device *ldev, *tmp;

	mutex_lock(&dev->ldev_mutex);
	list_for_each_entry_safe(ldev, tmp, &dev->ldev_list, node) {
		if (net_eq(read_pnet(&ldev->net), net)) {
			ubcore_destroy_logic_device(ldev, dev);
			list_del(&ldev->node);
			kfree(ldev);
			break;
		}
	}
	mutex_unlock(&dev->ldev_mutex);
}

static void ubcore_remove_logic_devices(struct ubcore_device *dev)
{
	struct ubcore_logic_device *ldev, *tmp;

	if (dev->transport_type != UBCORE_TRANSPORT_UB)
		return;

	mutex_lock(&dev->ldev_mutex);
	list_for_each_entry_safe(ldev, tmp, &dev->ldev_list, node) {
		ubcore_destroy_logic_device(ldev, dev);
		list_del(&ldev->node);
		kfree(ldev);
	}
	mutex_unlock(&dev->ldev_mutex);
}

static int ubcore_add_one_logic_device(struct ubcore_device *dev,
				       struct net *net)
{
	struct ubcore_logic_device *ldev;
	int ret;

	mutex_lock(&dev->ldev_mutex);
	list_for_each_entry(ldev, &dev->ldev_list, node) {
		if (net_eq(read_pnet(&ldev->net), net)) {
			mutex_unlock(&dev->ldev_mutex);
			return 0;
		}
	}

	ldev = kzalloc(sizeof(struct ubcore_logic_device), GFP_KERNEL);
	if (ldev == NULL) {
		mutex_unlock(&dev->ldev_mutex);
		return -ENOMEM;
	}

	ret = ubcore_create_logic_device(ldev, dev, net);
	if (ret) {
		kfree(ldev);
		mutex_unlock(&dev->ldev_mutex);
		ubcore_log_err_rl("add device failed %s in net %u", dev->dev_name,
			       net->ns.inum);
		return ret;
	}

	list_add_tail(&ldev->node, &dev->ldev_list);
	mutex_unlock(&dev->ldev_mutex);
	ubcore_log_info_rl("add device %s in net %u", dev->dev_name,
			   net->ns.inum);
	return 0;
}

static int ubcore_copy_logic_devices(struct ubcore_device *dev)
{
	struct ubcore_net *unet;
	int ret = 0;

	if (dev->transport_type != UBCORE_TRANSPORT_UB)
		return 0;

	list_for_each_entry(unet, &g_ubcore_net_list, node) {
		if (net_eq(read_pnet(&unet->net), read_pnet(&dev->ldev.net)))
			continue;
		ret = ubcore_add_one_logic_device(dev, read_pnet(&unet->net));
		if (ret != 0) {
			ubcore_log_err_rl("add device failed %s in net %u", dev->dev_name,
			       read_pnet(&unet->net)->ns.inum);
			break;
		}
	}

	if (ret)
		ubcore_remove_logic_devices(dev);

	return ret;
}

int ubcore_cdev_register(void)
{
	int ret;

	// If sysfs is created, return Success
	// Need to add mutex
	if (!IS_ERR_OR_NULL(g_ubcore_ctx.ubcore_dev))
		return 0;

	ret = alloc_chrdev_region(&g_ubcore_ctx.ubcore_devno, 0, 1,
				  UBCORE_DEVICE_NAME);
	if (ret != 0) {
		ubcore_log_err_rl("alloc chrdev region failed, ret:%d.\n", ret);
		return ret;
	}

	cdev_init(&g_ubcore_ctx.ubcore_cdev, &g_ubcore_global_ops);
	g_ubcore_ctx.ubcore_cdev.owner = THIS_MODULE;

	ret = cdev_add(&g_ubcore_ctx.ubcore_cdev, g_ubcore_ctx.ubcore_devno, 1);
	if (ret != 0) {
		ubcore_log_err_rl("chrdev add failed, ret:%d.\n", ret);
		goto unreg_cdev_region;
	}

	/* /dev/ubcore */
	g_ubcore_ctx.ubcore_dev = device_create(&g_ubcore_class, NULL,
						g_ubcore_ctx.ubcore_devno, NULL,
						UBCORE_DEVICE_NAME);
	if (IS_ERR(g_ubcore_ctx.ubcore_dev)) {
		ret = (int)PTR_ERR(g_ubcore_ctx.ubcore_dev);
		ubcore_log_err_rl("couldn't create device %s, ret:%d.\n",
			       UBCORE_DEVICE_NAME, ret);
		g_ubcore_ctx.ubcore_dev = NULL;
		goto del_cdev;
	}
	ret = sysfs_create_group(&g_ubcore_ctx.ubcore_dev->kobj, &ubcore_global_attr_group);
	if (ret != 0) {
		ubcore_log_err_rl("sysfs create group failed, ret:%d.\n", ret);
		goto destroy_device;
	}
	ubcore_log_info_rl("ubcore device created success.\n");
	return 0;

destroy_device:
	device_destroy(&g_ubcore_class, g_ubcore_ctx.ubcore_cdev.dev);
	g_ubcore_ctx.ubcore_dev = NULL;
del_cdev:
	cdev_del(&g_ubcore_ctx.ubcore_cdev);
unreg_cdev_region:
	unregister_chrdev_region(g_ubcore_ctx.ubcore_devno, 1);
	return ret;
}

int ubcore_cdev_unregister(void)
{
	// If sysfs is not created, return Success
	// Need to add mutex
	if (IS_ERR_OR_NULL(g_ubcore_ctx.ubcore_dev))
		return 0;

	sysfs_remove_group(&g_ubcore_ctx.ubcore_dev->kobj,
						&ubcore_global_attr_group);
	device_destroy(&g_ubcore_class, g_ubcore_ctx.ubcore_cdev.dev);
	cdev_del(&g_ubcore_ctx.ubcore_cdev);
	unregister_chrdev_region(g_ubcore_ctx.ubcore_devno, 1);
	ubcore_log_info_rl("ubcore sysfs device destroyed success.\n");
	return 0;
}

typedef int (*ubcore_device_handler)(void);

int ubcore_register_device(struct ubcore_device *dev)
{
	struct ubcore_device *find_dev = NULL;
	int ret;

	if (dev == NULL || dev->ops == NULL ||
	    strnlen(dev->dev_name, UBCORE_MAX_DEV_NAME) == 0 ||
	    strnlen(dev->dev_name, UBCORE_MAX_DEV_NAME) >=
		    UBCORE_MAX_DEV_NAME) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}

	find_dev = ubcore_find_device_with_name(dev->dev_name);
	if (find_dev != NULL) {
		ubcore_log_err_rl("Duplicate device name %s.\n", dev->dev_name);
		ubcore_put_device(find_dev);
		return -EEXIST;
	}

	if (init_ubcore_device(dev) != 0) {
		ubcore_log_err_rl("failed to init ubcore device.\n");
		return -EINVAL;
	}

	ret = ubcore_create_main_device(dev);
	if (ret) {
		uninit_ubcore_device(dev);
		ubcore_log_err_rl("create main device failed.\n");
		return ret;
	}

	if (ubcore_config_device_in_register(dev) != 0) {
		ubcore_log_err_rl("failed to config ubcore device.\n");
		ret = -EPERM;
		goto destroy_mdev;
	}
	ubcore_cgroup_reg_dev(dev);

	down_read(&g_ubcore_net_rwsem);
	down_write(&g_device_rwsem);
	/* Client add callbacks may create sessions on this device. */
	list_add_tail(&dev->list_node, &g_device_list);
	ubcore_clients_add(dev);
	if (g_dev_ns_shared) {
		ret = ubcore_copy_logic_devices(dev);
		if (ret) {
			list_del_init(&dev->list_node);
			ubcore_session_shutdown(dev);
			ubcore_clients_remove(dev);
			up_write(&g_device_rwsem);
			up_read(&g_ubcore_net_rwsem);

			ubcore_log_err_rl("copy logic device failed, device:%s.\n",
					dev->dev_name);
			goto err;
		}
	}
	up_write(&g_device_rwsem);
	up_read(&g_ubcore_net_rwsem);

	ubcore_log_notice_rl("ubcore device: %s register success.\n",
		dev->dev_name);
	return 0;

err:
	ubcore_cgroup_unreg_dev(dev);
destroy_mdev:
	ubcore_destroy_main_device(dev);
	uninit_ubcore_device(dev);
	return ret;
}
EXPORT_SYMBOL(ubcore_register_device);

void ubcore_unregister_device(struct ubcore_device *dev)
{
	struct ubcore_dying_device dying_dev;

	if (dev == NULL || strnlen(dev->dev_name, UBCORE_MAX_DEV_NAME) >=
				   UBCORE_MAX_DEV_NAME) {
		ubcore_log_warn_rl("Invalid input dev is null ptr.\n");
		return;
	}

	dying_dev.dev = dev;

	down_write(&g_device_rwsem);

	/* Remove device from g_device_list */
	list_del_init(&dev->list_node);
	list_add_tail(&dying_dev.list_node, &g_dying_device_list);

	/* Destroy uburma device, may be scheduled.
	 * This should not be done within a spin_lock_irqsave
	 */
	up_write(&g_device_rwsem);
	ubcore_session_shutdown(dev);
	ubcore_clients_remove(dev);

	ubcore_drain_workqueue((int)UBCORE_DISPATCH_EVENT_WQ);
	ubcore_drain_workqueue((int)UBCORE_SIP_NOTIFY_WQ);
	ubcore_flush_dev_vtp_work(dev);

	down_read(&g_device_rwsem);
	ubcore_cgroup_unreg_dev(dev);

	ubcore_remove_logic_devices(dev);
	ubcore_destroy_main_device(dev);
	up_read(&g_device_rwsem);

	down_write(&g_device_rwsem);
	list_del_init(&dying_dev.list_node);
	up_write(&g_device_rwsem);

	ubcore_free_dev_nl_sessions(dev);
	/* Pair with set use_cnt = 1 when init device */
	ubcore_put_device(dev);
	/* Wait for use cnt == 0 */
	wait_for_completion(&dev->comp);
	uninit_ubcore_device(
		dev); /* Protect eid table access security based on ref cnt */

	ubcore_log_notice_rl("ubcore device: %s unregister success.\n",
		dev->dev_name);
}
EXPORT_SYMBOL(ubcore_unregister_device);

void ubcore_stop_requests(struct ubcore_device *dev)
{
	struct ubcore_client_ctx *ctx, *tmp;

	if (dev == NULL || strnlen(dev->dev_name, UBCORE_MAX_DEV_NAME) >=
				   UBCORE_MAX_DEV_NAME) {
		ubcore_log_err_rl("Invalid parameter");
		return;
	}
	down_read(&dev->client_ctx_rwsem);
	list_for_each_entry_safe(ctx, tmp, &dev->client_ctx_list, list_node) {
		if (ctx->client && ctx->client->stop)
			ctx->client->stop(dev, ctx->data);
	}
	up_read(&dev->client_ctx_rwsem);
	ubcore_log_notice_rl("ubcore device: %s stop success.\n", dev->dev_name);
}
EXPORT_SYMBOL(ubcore_stop_requests);

static inline bool list_is_uninitialized(const struct list_head *head)
{
	return (READ_ONCE(head->next) == NULL) || (READ_ONCE(head->prev) == NULL);
}

void ubcore_register_event_handler(struct ubcore_device *dev,
				   struct ubcore_event_handler *handler)
{
	if (dev == NULL || handler == NULL) {
		ubcore_log_err_rl("Invalid argument.\n");
		return;
	}

	down_write(&dev->event_handler_rwsem);
	if (list_is_uninitialized(&dev->event_handler_list)) {
		up_write(&dev->event_handler_rwsem);
		ubcore_log_err_rl("Linked list is not initialized.\n");
		return;
	}
	list_add_tail(&handler->node, &dev->event_handler_list);
	up_write(&dev->event_handler_rwsem);
}
EXPORT_SYMBOL(ubcore_register_event_handler);

static void ubcore_dispatch_event_clients(struct ubcore_event *event)
{
	struct ubcore_event_handler *handler;
	struct ubcore_device *dev = event->ub_dev;

	down_read(&dev->event_handler_rwsem);
	list_for_each_entry(handler, &dev->event_handler_list, node)
		handler->event_callback(event, handler);
	up_read(&dev->event_handler_rwsem);
}

static void ubcore_dispatch_event_task(struct work_struct *work)
{
	struct ubcore_event_work *l_ubcore_event =
		container_of(work, struct ubcore_event_work, work);

	ubcore_dispatch_event_clients(&l_ubcore_event->event);
	kfree(l_ubcore_event);
}

int ubcore_dispatch_event(struct ubcore_event *event)
{
	struct ubcore_event_work *l_ubcore_event;

	l_ubcore_event = kzalloc(sizeof(*l_ubcore_event), GFP_ATOMIC);
	if (!l_ubcore_event)
		return -ENOMEM;

	INIT_WORK(&l_ubcore_event->work, ubcore_dispatch_event_task);
	l_ubcore_event->event = *event;

	if (ubcore_queue_work((int)UBCORE_DISPATCH_EVENT_WQ,
			      &l_ubcore_event->work) != 0) {
		kfree(l_ubcore_event);
		ubcore_log_err_rl("Queue work failed");
	}

	return 0;
}

void ubcore_unregister_event_handler(struct ubcore_device *dev,
				     struct ubcore_event_handler *handler)
{
	if (dev == NULL || handler == NULL) {
		ubcore_log_err_rl("Invalid argument.\n");
		return;
	}

	down_write(&dev->event_handler_rwsem);
	list_del(&handler->node);
	up_write(&dev->event_handler_rwsem);
}
EXPORT_SYMBOL(ubcore_unregister_event_handler);

static bool ubcore_preprocess_event(struct ubcore_event *event)
{
	struct ubcore_flushdone_tp_cfg flushdone_cfg = {0};
	union ubcore_modify_tpid_cfg cfg = {
			.flushdone_cfg = &flushdone_cfg
		};

	if (event->event_type == UBCORE_EVENT_TPID_FLUSH_DONE) {
		ubcore_log_info_rl("ubcore detect tp id: %u flush done, update state.\n",
			event->element.tpid_info.tpid);

		cfg.flushdone_cfg->tpid = event->element.tpid_info.tpid;
		(void)ubcore_modify_tpid(event->ub_dev, UBCORE_TPID_STATE_RESET, &cfg);

		return true;
	}

	return false;
}

void ubcore_dispatch_async_event(struct ubcore_event *event)
{
	if (event == NULL || event->ub_dev == NULL) {
		ubcore_log_err_rl("Invalid argument.\n");
		return;
	}

	if (ubcore_preprocess_event(event))
		return;

	if (ubcore_dispatch_event(event) != 0)
		ubcore_log_err_rl("ubcore_dispatch_event failed");
}
EXPORT_SYMBOL(ubcore_dispatch_async_event);

/**
 * ubcore_eid_valid - check an eid and return a snapshot of it.
 * @udata: NULL for kernel space, otherwise the ucontext that owns the eid.
 * @eid_out: optional, filled with the eid when the check succeeds.
 *
 * User space also checks the netns rule of ubcore_eid_accessible(). The check
 * and the copy are done under eid_table.lock.
 *
 * Return: 0 on success, -EINVAL or -EPERM on failure.
 */
int ubcore_eid_valid(struct ubcore_device *dev, uint32_t eid_index,
		     struct ubcore_udata *udata, union ubcore_eid *eid_out)
{
	struct ubcore_eid_entry *entry;
	struct net *net = NULL;

	if (udata != NULL) {
		/* uctx must be set */
		if (udata->uctx == NULL) {
			ubcore_log_err_rl("Invalid parameter.\n");
			return -EINVAL;
		}

		/* compare uctx->eid_index with the given eid_index */
		if (udata->uctx->eid_index != eid_index) {
			ubcore_log_err_rl(
				"eid_indx: %u is consistent with the eid_indx: %u in uctx.\n",
				eid_index, udata->uctx->eid_index);
			return -EINVAL;
		}

		net = current->nsproxy->net_ns;
	}

	spin_lock(&dev->eid_table.lock);
	if (eid_index >= dev->eid_table.eid_cnt) {
		spin_unlock(&dev->eid_table.lock);
		ubcore_log_err_rl("eid_indx: %u is over the up limit: %u",
			       eid_index, dev->eid_table.eid_cnt);
		return -EINVAL;
	}

	if (IS_ERR_OR_NULL(dev->eid_table.eid_entries)) {
		spin_unlock(&dev->eid_table.lock);
		return -EINVAL;
	}

	entry = &dev->eid_table.eid_entries[eid_index];
	if (!entry->valid) {
		spin_unlock(&dev->eid_table.lock);
		return -EINVAL;
	}

	/* Kernel space has no meaningful current netns, so the netns is checked
	 * for user space only, same rule as ubcore_eid_accessible().
	 */
	if (net && !ubcore_eid_ns_shared() && !net_eq(entry->net, net)) {
		spin_unlock(&dev->eid_table.lock);
		return -EPERM;
	}

	if (eid_out)
		*eid_out = entry->eid;
	spin_unlock(&dev->eid_table.lock);

	return 0;
}

bool ubcore_eid_accessible(struct ubcore_device *dev, uint32_t eid_index)
{
	struct net *net;

	if (eid_index >= dev->eid_table.eid_cnt) {
		ubcore_log_err_rl("eid_indx: %u is over the up limit: %u",
			       eid_index, dev->eid_table.eid_cnt);
		return false;
	}

	spin_lock(&dev->eid_table.lock);
	if (IS_ERR_OR_NULL(dev->eid_table.eid_entries)) {
		spin_unlock(&dev->eid_table.lock);
		return false;
	}

	if (!dev->eid_table.eid_entries[eid_index].valid) {
		spin_unlock(&dev->eid_table.lock);
		return false;
	}
	net = dev->eid_table.eid_entries[eid_index].net;
	spin_unlock(&dev->eid_table.lock);

	if (ubcore_eid_ns_shared())
		return true;
	else
		return net_eq(net, current->nsproxy->net_ns);
}

void ubcore_clear_pattern1_eid(struct ubcore_device *dev, union ubcore_eid *eid)
{
	struct ubcore_ueid_cfg cfg;
	uint32_t eid_idx = 0;

	if (ubcore_update_eidtbl_by_eid(dev, eid, &eid_idx, false, NULL) != 0)
		return;

	cfg.eid = *eid;
	cfg.eid_index = eid_idx;
	cfg.upi = 0;
	(void)ubcore_delete_ueid(dev, dev->attr.ue_idx, &cfg);
}

void ubcore_clear_pattern3_eid(struct ubcore_device *dev, union ubcore_eid *eid)
{
	struct ubcore_ueid_cfg cfg;
	uint32_t pattern3_upi = 0;
	uint32_t eid_idx = 0;

	if (ubcore_update_eidtbl_by_eid(dev, eid, &eid_idx, false, NULL) != 0)
		return;

	if (pattern3_upi != (uint32_t)UCBORE_INVALID_UPI) {
		cfg.eid = *eid;
		cfg.eid_index = eid_idx;
		cfg.upi = pattern3_upi;
		(void)ubcore_delete_ueid(dev, dev->attr.ue_idx, &cfg);
	} else {
		ubcore_log_err_rl("upi not configured\n");
	}
}

int ubcore_process_mue_update_eid_tbl_notify_msg(struct ubcore_device *dev,
						 struct ubcore_resp *resp)
{
	struct ubcore_update_eid_tbl_notify *msg_notify =
		(struct ubcore_update_eid_tbl_notify *)resp->data;
	struct ubcore_event event = { 0 };
	struct net *net = &init_net;
	union ubcore_eid eid;
	int ret = 0;
	uint32_t i;

	if (dev->eid_table.eid_entries == NULL) {
		ubcore_log_err_rl("eid_table is NULL\n");
		ret = -EINVAL;
		goto free_resp;
	}

	// If in dynamic eid mode, flush it and change to static eid mode.
	if (dev->dynamic_eid) {
		event.ub_dev = dev;
		event.event_type = UBCORE_EVENT_EID_CHANGE;
		for (i = 0; i < dev->attr.dev_cap.max_eid_cnt; i++) {
			if (dev->eid_table.eid_entries[i].valid == true) {
				eid = dev->eid_table.eid_entries[i].eid;
				if (dev->attr.pattern ==
				    (uint8_t)UBCORE_PATTERN_1)
					ubcore_clear_pattern1_eid(dev, &eid);
				else
					ubcore_clear_pattern3_eid(dev, &eid);
				event.element.eid_idx = i;
				ubcore_dispatch_async_event(&event);
			}
		}
		dev->dynamic_eid = false;
	}

	if (msg_notify->is_alloc_eid)
		net = read_pnet(&dev->ldev.net);

	if (ubcore_update_eidtbl_by_idx(dev, &msg_notify->eid,
					msg_notify->eid_idx,
					msg_notify->is_alloc_eid, net) != 0) {
		ubcore_log_err_rl("ubcore_update_eidtbl_by_idx fail\n");
		ret = -1;
		goto free_resp;
	}

free_resp:
	kfree(resp);
	return ret;
}

bool ubcore_dev_accessible(struct ubcore_device *dev, struct net *net)
{
	struct ubcore_logic_device *ldev;

	if (ubcore_dev_ns_shared() || net_eq(net, read_pnet(&dev->ldev.net)))
		return true;

	mutex_lock(&dev->ldev_mutex);
	list_for_each_entry(ldev, &dev->ldev_list, node) {
		if (net_eq(read_pnet(&ldev->net), net)) {
			mutex_unlock(&dev->ldev_mutex);
			return true;
		}
	}
	mutex_unlock(&dev->ldev_mutex);
	return false;
}

struct ubcore_ucontext *
ubcore_alloc_ucontext(struct ubcore_device *dev, uint32_t eid_index,
		      struct ubcore_udrv_priv *udrv_data)
{
	struct ubcore_ucontext *ucontext;
	struct ubcore_cg_object cg_obj;
	uint32_t perf_alloc_ucontext_type;
	int ret;

	UBCORE_PERF_TRACE_BEGIN(PERF_CORE_ALLOC_UCONTEXT);

	if (dev == NULL ||
	    strnlen(dev->dev_name, UBCORE_MAX_DEV_NAME) >=
		    UBCORE_MAX_DEV_NAME ||
	    dev->ops == NULL || dev->ops->alloc_ucontext == NULL ||
	    eid_index >= UBCORE_MAX_EID_CNT) {
		ubcore_log_err_rl("Invalid argument.\n");
		UBCORE_PERF_TRACE_END(PERF_CORE_ALLOC_UCONTEXT);
		return ERR_PTR(-EINVAL);
	}

	if (!ubcore_dev_accessible(dev, current->nsproxy->net_ns) ||
		!ubcore_eid_accessible(dev, eid_index)) {
		ubcore_log_err_rl("Device or EID not accessible.\n");
		UBCORE_PERF_TRACE_END(PERF_CORE_ALLOC_UCONTEXT);
		return ERR_PTR(-EPERM);
	}

	memset(&cg_obj, 0, sizeof(cg_obj));
	ret = ubcore_cgroup_try_charge(&cg_obj, dev,
				       UBCORE_RESOURCE_HCA_HANDLE);
	if (ret != 0) {
		ubcore_log_err_rl("cgroup charge fail:%d ,dev_name :%s\n", ret,
			       dev->dev_name);
		UBCORE_PERF_TRACE_END(PERF_CORE_ALLOC_UCONTEXT);
		return ERR_PTR(ret);
	}

	if (ubcore_is_bonding_dev(dev))
		perf_alloc_ucontext_type = PERF_AGG_ALLOC_UCONTEXT;
	else
		perf_alloc_ucontext_type = PERF_UB_ALLOC_UCONTEXT;

	UBCORE_PERF_TRACE_BEGIN(perf_alloc_ucontext_type);
	ucontext = dev->ops->alloc_ucontext(dev, eid_index, udrv_data);
	UBCORE_PERF_TRACE_END(perf_alloc_ucontext_type);

	if (IS_ERR_OR_NULL(ucontext)) {
		ubcore_log_err_rl("failed to alloc ucontext.\n");
		ubcore_cgroup_uncharge(&cg_obj, dev,
				       UBCORE_RESOURCE_HCA_HANDLE);
		UBCORE_PERF_TRACE_END(PERF_CORE_ALLOC_UCONTEXT);
		return UBCORE_CHECK_RETURN_ERR_PTR(ucontext, UBCORE_DRV_ERRNO);
	}

	ucontext->eid_index = eid_index;
	ucontext->ub_dev = dev;
	ucontext->cg_obj = cg_obj;

	UBCORE_PERF_TRACE_END(PERF_CORE_ALLOC_UCONTEXT);
	return ucontext;
}
EXPORT_SYMBOL(ubcore_alloc_ucontext);

void ubcore_free_ucontext(struct ubcore_device *dev,
			  struct ubcore_ucontext *ucontext)
{
	int ret;
	struct ubcore_cg_object cg_obj;

	ubcore_log_info_rl("Start free ucontext, dev ptr: %p, ucontext ptr: %p.\n",
			dev, ucontext);
	if (dev == NULL || ucontext == NULL || dev->ops == NULL ||
	    dev->ops->free_ucontext == NULL) {
		if (dev != NULL) {
			ubcore_log_info_rl("dev->ops ptr: %p, free_ucontext ptr: %p.\n",
				dev->ops, dev->ops ? dev->ops->free_ucontext : NULL);
		}
		ubcore_log_err_rl("Invalid argument.\n");
		return;
	}
	cg_obj = ucontext->cg_obj;

	ret = dev->ops->free_ucontext(ucontext);
	if (ret != 0)
		ubcore_log_err_rl("failed to free_adu, ret: %d.\n", ret);

	ubcore_cgroup_uncharge(&cg_obj, dev, UBCORE_RESOURCE_HCA_HANDLE);
}
EXPORT_SYMBOL(ubcore_free_ucontext);

int ubcore_invalidate_ucontext(struct ubcore_ucontext *ucontext)
{
	struct ubcore_device *dev;
	int ret;

	if (!ucontext || !ucontext->ub_dev)
		return -EINVAL;

	dev = ucontext->ub_dev;
	if (!dev->ops)
		return -EINVAL;

	if (!dev->ops->invalidate_ucontext)
		return -EOPNOTSUPP;

	ret = dev->ops->invalidate_ucontext(ucontext);
	if (ret != 0 && ret != -EOPNOTSUPP)
		ubcore_log_err_rl("failed to invalidate ucontext, dev: %s, ret: %d.\n",
			       dev->dev_name, ret);

	return ret;
}
EXPORT_SYMBOL(ubcore_invalidate_ucontext);

int ubcore_add_ueid(struct ubcore_device *dev, uint16_t ue_idx,
		    struct ubcore_ueid_cfg *cfg)
{
	int ret;

	if (dev == NULL || cfg == NULL || dev->ops == NULL ||
	    ue_idx >= UBCORE_MAX_UE_CNT) {
		ubcore_log_err_rl("Invalid argument.\n");
		return -EINVAL;
	}

	if (dev->ops->add_ueid == NULL)
		return 0;

	ret = dev->ops->add_ueid(dev, ue_idx, cfg);
	if (ret != 0)
		ubcore_log_err_rl("failed to add ueid, ue_idx:%hu, eid:" EID_FMT
			       ", upi:%u, eid_idx:%u, ret:%d\n",
			       ue_idx, EID_ARGS(cfg->eid), cfg->upi,
			       cfg->eid_index, ret);
	else
		ubcore_log_info_rl("success to add ueid, ue_idx:%hu, eid:" EID_FMT
				", upi:%u, eid_idx:%u, ret:%d\n",
				ue_idx, EID_ARGS(cfg->eid), cfg->upi,
				cfg->eid_index, ret);

	return ret;
}
EXPORT_SYMBOL(ubcore_add_ueid);

int ubcore_delete_ueid(struct ubcore_device *dev, uint16_t ue_idx,
		       struct ubcore_ueid_cfg *cfg)
{
	int ret;

	if (dev == NULL || cfg == NULL || dev->ops == NULL ||
	    ue_idx >= UBCORE_MAX_UE_CNT) {
		ubcore_log_err_rl("Invalid argument.\n");
		return -EINVAL;
	}

	if (dev->ops->delete_ueid == NULL)
		return 0;

	ret = dev->ops->delete_ueid(dev, ue_idx, cfg);
	if (ret != 0)
		ubcore_log_err_rl("failed to del ueid, ue_idx:%hu, eid:" EID_FMT
			       ", upi:%u, eid_idx:%u, ret:%d\n",
			       ue_idx, EID_ARGS(cfg->eid), cfg->upi,
			       cfg->eid_index, ret);
	else
		ubcore_log_info_rl("success to del ueid, ue_idx:%hu, eid:" EID_FMT
				", upi:%u, eid_idx:%u, ret:%d\n",
				ue_idx, EID_ARGS(cfg->eid), cfg->upi,
				cfg->eid_index, ret);

	return ret;
}
EXPORT_SYMBOL(ubcore_delete_ueid);

int ubcore_query_device_attr(struct ubcore_device *dev,
			     struct ubcore_device_attr *attr)
{
	int ret;

	if (dev == NULL || attr == NULL || dev->ops == NULL ||
	    dev->ops->query_device_attr == NULL) {
		ubcore_log_err_rl("Invalid argument.\n");
		return -EINVAL;
	}

	ret = dev->ops->query_device_attr(dev, attr);
	if (ret != 0) {
		ubcore_log_err_rl("failed to query device attr, ret: %d.\n", ret);
		return ret;
	}
	return 0;
}
EXPORT_SYMBOL(ubcore_query_device_attr);

int ubcore_query_device_status(struct ubcore_device *dev,
			       struct ubcore_device_status *status)
{
	int ret;

	if (dev == NULL || status == NULL || dev->ops == NULL ||
	    dev->ops->query_device_status == NULL) {
		ubcore_log_err_rl("Invalid argument.\n");
		return -EINVAL;
	}

	ret = dev->ops->query_device_status(dev, status);
	if (ret != 0) {
		ubcore_log_err_rl("failed to query device status, ret: %d.\n",
			       ret);
		return -EPERM;
	}
	return 0;
}
EXPORT_SYMBOL(ubcore_query_device_status);

int ubcore_query_resource(struct ubcore_device *dev, struct ubcore_res_key *key,
			  struct ubcore_res_val *val)
{
	int ret;

	if (dev == NULL || key == NULL || val == NULL || dev->ops == NULL ||
	    dev->ops->query_res == NULL) {
		ubcore_log_err_rl("Invalid argument.\n");
		return -EINVAL;
	}
	ret = dev->ops->query_res(dev, key, val);
	if (ret != 0) {
		ubcore_log_err_rl("failed to query res, ret: %d.\n", ret);
		return -EPERM;
	}
	return 0;
}
EXPORT_SYMBOL(ubcore_query_resource);

int ubcore_config_device(struct ubcore_device *dev,
			 struct ubcore_device_cfg *cfg)
{
	int ret;

	if (dev == NULL || cfg == NULL || dev->ops == NULL ||
	    dev->ops->config_device == NULL) {
		ubcore_log_err_rl("Invalid argument.\n");
		return -EINVAL;
	}

	ret = dev->ops->config_device(dev, cfg);
	if (ret != 0) {
		ubcore_log_err_rl("failed to config device, ret: %d.\n", ret);
		return -EPERM;
	}
	return 0;
}
EXPORT_SYMBOL(ubcore_config_device);

/*
 * Temporary compatibility protocol; keep in sync with ubagg_ioctl.c.
 * Remove these definitions together with ubcore_get_path_set().
 * uctx is NULL and in/out.addr point to kernel buffers.
 */
enum ubagg_kernel_ctl_opcode {
	UBAGG_KERNEL_CTL_GET_PATH_SET = 0x10000,
};

struct ubagg_get_path_set_in {
	union ubcore_eid src_bonding_eid;
	union ubcore_eid dst_bonding_eid;
	enum ubcore_tp_type tp_type;
	bool iodie_level;
};

static struct ubcore_device *ubcore_find_path_set_device(void)
{
	struct ubcore_device *dev, *target = NULL;

	/* Any local ubagg device can forward a global topology query. */
	down_read(&g_device_rwsem);
	list_for_each_entry(dev, &g_device_list, list_node) {
		if (dev->transport_type != UBCORE_TRANSPORT_UB ||
		    !ubcore_is_bonding_dev(dev) || dev->ops == NULL ||
		    dev->ops->user_ctl == NULL)
			continue;
		target = dev;
		ubcore_get_device(target);
		break;
	}
	up_read(&g_device_rwsem);
	return target;
}

int ubcore_get_path_set(union ubcore_eid *src_bonding_eid,
	union ubcore_eid *dst_bonding_eid, enum ubcore_tp_type tp_type,
	bool iodie_level, struct ubcore_path_set *path_set)
{
	struct ubagg_get_path_set_in in = {0};
	struct ubcore_user_ctl ctl = {0};
	struct ubcore_device *dev;
	int ret;

	if (IS_ERR_OR_NULL(src_bonding_eid) || IS_ERR_OR_NULL(dst_bonding_eid) ||
	    IS_ERR_OR_NULL(path_set))
		return -EINVAL;

	memset(path_set, 0, sizeof(*path_set));
	if (!memchr_inv(src_bonding_eid->raw, 0, sizeof(src_bonding_eid->raw)) ||
	    !memchr_inv(dst_bonding_eid->raw, 0, sizeof(dst_bonding_eid->raw)))
		return -EINVAL;

	dev = ubcore_find_path_set_device();
	if (dev == NULL)
		return -ENODEV;

	in.src_bonding_eid = *src_bonding_eid;
	in.dst_bonding_eid = *dst_bonding_eid;
	in.tp_type = tp_type;
	in.iodie_level = iodie_level;
	ctl.in.opcode = UBAGG_KERNEL_CTL_GET_PATH_SET;
	ctl.in.addr = (uintptr_t)&in;
	ctl.in.len = sizeof(in);
	ctl.out.addr = (uintptr_t)path_set;
	ctl.out.len = sizeof(*path_set);

	ret = ubcore_user_control(dev, &ctl);
	ubcore_put_device(dev);
	if (ret == 0 && (ctl.out.len != sizeof(*path_set) ||
			 path_set->path_count > ARRAY_SIZE(path_set->paths)))
		ret = -EIO;
	if (ret != 0)
		memset(path_set, 0, sizeof(*path_set));
	return ret;
}
EXPORT_SYMBOL(ubcore_get_path_set);

int ubcore_user_control(struct ubcore_device *dev,
			struct ubcore_user_ctl *k_user_ctl)
{
	int ret;

	if (k_user_ctl == NULL) {
		ubcore_log_err_rl("invalid parameter with input nullptr.\n");
		return -1;
	}

	if (dev == NULL || dev->ops == NULL || dev->ops->user_ctl == NULL) {
		ubcore_log_err_rl("invalid parameter with dev nullptr.\n");
		return -1;
	}

	ret = dev->ops->user_ctl(dev, k_user_ctl);
	if (ret != 0) {
		/* Do not change ret into -UBCORE_DRV_ERRNO, different from other ops */
		ubcore_log_err_rl("[DRV_ERROR]Failed to exec user_ctl, ret: %d.\n", ret);
		return ret;
	}

	return 0;
}
EXPORT_SYMBOL(ubcore_user_control);

int ubcore_query_stats(struct ubcore_device *dev, struct ubcore_stats_key *key,
		       struct ubcore_stats_val *val)
{
	int ret;

	if (dev == NULL || key == NULL || val == NULL || dev->ops == NULL ||
	    dev->ops->query_stats == NULL) {
		ubcore_log_err_rl("Invalid argument.\n");
		return -EINVAL;
	}

	ret = dev->ops->query_stats(dev, key, val);
	if (ret != 0) {
		ubcore_log_err_rl("Failed to query stats, ret: %d.\n", ret);
		return -EPERM;
	}
	return 0;
}
EXPORT_SYMBOL(ubcore_query_stats);

struct ubcore_eid_info *ubcore_get_eid_list(struct ubcore_device *dev,
					    uint32_t *cnt)
{
	struct ubcore_eid_info *eid_list;
	struct ubcore_eid_info *tmp;
	uint32_t count;
	uint32_t i;

	if (dev == NULL || dev->attr.dev_cap.max_eid_cnt == 0 ||
	    dev->attr.dev_cap.max_eid_cnt > UBCORE_MAX_EID_CNT || cnt == NULL ||
	    IS_ERR_OR_NULL(dev->eid_table.eid_entries) ||
	    strnlen(dev->dev_name, UBCORE_MAX_DEV_NAME) >=
		    UBCORE_MAX_DEV_NAME) {
		ubcore_log_err_rl("invalid input parameter.\n");
		return NULL;
	}

	tmp = vmalloc(dev->attr.dev_cap.max_eid_cnt *
		      sizeof(struct ubcore_eid_info));
	if (tmp == NULL)
		return NULL;

	spin_lock(&dev->eid_table.lock);
	for (i = 0, count = 0; i < dev->attr.dev_cap.max_eid_cnt; i++) {
		if (dev->eid_table.eid_entries[i].valid == true) {
			tmp[count].eid = dev->eid_table.eid_entries[i].eid;
			tmp[count].eid_index = i;
			count++;
		}
	}
	spin_unlock(&dev->eid_table.lock);
	if (count == 0) {
		vfree(tmp);
		ubcore_log_warn_rl("There is no eids in device: %s eid_table.\n",
				dev->dev_name);
		return NULL;
	}
	*cnt = count;

	eid_list = vmalloc(count * sizeof(struct ubcore_eid_info));
	if (eid_list == NULL) {
		vfree(tmp);
		return NULL;
	}
	for (i = 0; i < count; i++)
		eid_list[i] = tmp[i];

	vfree(tmp);
	return eid_list;
}
EXPORT_SYMBOL(ubcore_get_eid_list);

void ubcore_free_eid_list(struct ubcore_eid_info *eid_list)
{
	if (eid_list != NULL)
		vfree(eid_list);
}
EXPORT_SYMBOL(ubcore_free_eid_list);

static void ubcore_modify_eid_ns(struct ubcore_device *dev, struct net *net)
{
	struct ubcore_eid_entry *e;
	uint32_t i;

	if (dev->eid_table.eid_entries == NULL)
		return;

	spin_lock(&dev->eid_table.lock);
	for (i = 0; i < dev->eid_table.eid_cnt; i++) {
		e = &dev->eid_table.eid_entries[i];
		if (e->valid && !net_eq(e->net, net))
			e->net = net;
	}
	spin_unlock(&dev->eid_table.lock);
}

static void ubcore_invalidate_eid_ns(struct ubcore_device *dev, struct net *net)
{
	struct ubcore_eid_entry *e;
	uint32_t i;

	if (dev->eid_table.eid_entries == NULL)
		return;

	spin_lock(&dev->eid_table.lock);
	for (i = 0; i < dev->eid_table.eid_cnt; i++) {
		e = &dev->eid_table.eid_entries[i];
		if (e->valid && net_eq(e->net, net)) {
			e->net = &init_net;
			e->valid = false;
		}
	}
	spin_unlock(&dev->eid_table.lock);
}

static void ubcore_reset_eid_ns(struct ubcore_device *dev, struct net *net)
{
	struct ubcore_eid_entry *e;
	struct net *dev_net;
	uint32_t i;

	if (dev->eid_table.eid_entries == NULL)
		return;

	dev_net = read_pnet(&dev->ldev.net);
	spin_lock(&dev->eid_table.lock);
	for (i = 0; i < dev->eid_table.eid_cnt; i++) {
		e = &dev->eid_table.eid_entries[i];
		if (e->valid && net_eq(e->net, net))
			e->net = dev_net;

	}
	spin_unlock(&dev->eid_table.lock);
}

static int ubcore_modify_dev_ns(struct ubcore_device *dev, struct net *net,
				bool exit)
{
	struct net *cur;
	int ret;

	cur = read_pnet(&dev->ldev.net);
	if (net_eq(net, cur))
		return 0;

	kobject_uevent(&dev->ldev.dev->kobj, KOBJ_REMOVE);
	ubcore_clients_remove(dev);
	write_pnet(&dev->ldev.net, net);
	ret = device_rename(dev->ldev.dev, dev_name(dev->ldev.dev));
	if (ret) {
		write_pnet(&dev->ldev.net, cur);
		ubcore_log_err_rl("Failed to rename device in the new ns.\n");
		goto out;
	}

	ubcore_remove_logic_devices(dev);
	ubcore_modify_eid_ns(dev, net);

out:
	ubcore_clients_add(dev);
	kobject_uevent(&dev->ldev.dev->kobj, KOBJ_ADD);
	return ret;
}

int ubcore_set_dev_ns(char *device_name, uint32_t ns_fd)
{
	struct ubcore_device *dev = NULL, *tmp;
	struct net *net;
	int ret = 0;

	down_read(&g_ubcore_net_rwsem);
	if (g_dev_ns_shared) {
		up_read(&g_ubcore_net_rwsem);
		ubcore_log_err_rl(
			"Can not set device to ns under shared ns mode.\n");
		return -EPERM;
	}

	net = get_net_ns_by_fd(ns_fd);
	if (IS_ERR(net)) {
		ubcore_log_err_rl("Failed to get ns by fd.\n");
		ret = PTR_ERR(net);
		goto up_net_rwsem;
	}

	/* Find device by name */
	/* device_name len checked by genl */
	down_read(&g_device_rwsem);
	list_for_each_entry(tmp, &g_device_list, list_node) {
		if (strcmp(dev_name(tmp->ldev.dev), device_name) == 0) {
			dev = tmp;
			break;
		}
	}
	if (dev == NULL || dev->transport_type != UBCORE_TRANSPORT_UB) {
		ret = -EINVAL;
		ubcore_log_err_rl("Failed to find device.\n");
		goto out;
	}

	/* Put device in the new ns */
	ret = ubcore_modify_dev_ns(dev, net, false);

out:
	up_read(&g_device_rwsem);
	put_net(net);
up_net_rwsem:
	up_read(&g_ubcore_net_rwsem);
	return ret;
}

int ubcore_set_dev_ns_mode(bool shared)
{
	struct ubcore_device *dev;
	int ret = 0;

	down_write(&g_ubcore_net_rwsem);
	if (g_dev_ns_shared == shared) {
		up_write(&g_ubcore_net_rwsem);
		return 0;
	}

	/* shared on->off: reject if any namespace exists */
	if (g_dev_ns_shared && !list_empty(&g_ubcore_net_list)) {
		up_write(&g_ubcore_net_rwsem);
		ubcore_log_err_rl("Failed to modify ns mode with existing ns");
		return -EPERM;
	}

	/* exclusive->shared: reject if any device has logic devices (exposed)
	 * or is still bound to a non-init ns, then create logic devices in
	 * all namespaces for each device
	 */
	if (!g_dev_ns_shared) {
		down_read(&g_device_rwsem);
		list_for_each_entry(dev, &g_device_list, list_node) {
			if (dev->transport_type != UBCORE_TRANSPORT_UB)
				continue;
			if (!list_empty(&dev->ldev_list)) {
				ubcore_log_err_rl("Failed to switch to shared mode, device %s has logic devices\n",
					       dev->dev_name);
				up_read(&g_device_rwsem);
				up_write(&g_ubcore_net_rwsem);
				return -EPERM;
			}
			/*
			 * A device moved to another ns has an empty ldev_list
			 * but a non-init ldev.net. Once in shared mode nothing
			 * ever reassigns it, so it would dangle after that ns
			 * dies. Require moving the device back to init_net first.
			 */
			if (!net_eq(read_pnet(&dev->ldev.net), &init_net)) {
				ubcore_log_err_rl(
					"Failed to switch to shared mode, device %s is in ns %u\n",
					dev->dev_name,
					read_pnet(&dev->ldev.net)->ns.inum);
				up_read(&g_device_rwsem);
				up_write(&g_ubcore_net_rwsem);
				return -EPERM;
			}
		}
		list_for_each_entry(dev, &g_device_list, list_node) {
			if (dev->transport_type != UBCORE_TRANSPORT_UB)
				continue;

			ret = ubcore_copy_logic_devices(dev);
			if (ret)
				break;
		}
		if (ret) {
			list_for_each_entry(dev, &g_device_list, list_node) {
				if (dev->transport_type != UBCORE_TRANSPORT_UB)
					continue;
				ubcore_remove_logic_devices(dev);
			}
		}
		up_read(&g_device_rwsem);
		if (ret) {
			up_write(&g_ubcore_net_rwsem);
			return ret;
		}
	}

	g_dev_ns_shared = shared;
	ubcore_log_info_rl("Dev ns mode changed to %s\n", shared ? "shared" : "exclusive");
	up_write(&g_ubcore_net_rwsem);
	return 0;
}

int ubcore_set_eid_ns_mode(bool shared)
{
	down_write(&g_ubcore_net_rwsem);
	if (g_eid_ns_shared == shared) {
		up_write(&g_ubcore_net_rwsem);
		return 0;
	}

	/* shared on->off: reject if any namespace exists */
	if (g_eid_ns_shared && !list_empty(&g_ubcore_net_list)) {
		up_write(&g_ubcore_net_rwsem);
		ubcore_log_err_rl("Failed to modify ns mode with existing ns");
		return -EPERM;
	}

	g_eid_ns_shared = shared;
	ubcore_log_info_rl("Eid ns mode changed to %s\n", shared ? "shared" : "exclusive");
	up_write(&g_ubcore_net_rwsem);
	return 0;
}

int ubcore_expose_dev_ns(char *device_name, uint32_t ns_fd)
{
	struct ubcore_device *dev = NULL;
	struct net *net;
	struct net *cur;
	int ret = 0;

	net = get_net_ns_by_fd(ns_fd);
	if (IS_ERR(net)) {
		ubcore_log_err_rl("Failed to get ns by fd.\n");
		return PTR_ERR(net);
	}

	if (strnlen(device_name, UBCORE_MAX_DEV_NAME) >= UBCORE_MAX_DEV_NAME) {
		ubcore_log_err_rl("device_name is invalid.\n");
		ret = -EINVAL;
		goto put_net;
	}

	/*
	 * Look up the device and add the logic device inside one
	 * g_device_rwsem read section. ubcore_unregister_device() removes the
	 * device from g_device_list under the write lock before sweeping its
	 * logic devices, so a device that disappears here can never get a new
	 * logic device that outlives the unregister cleanup.
	 *
	 * The shared-mode check must stay inside the g_ubcore_net_rwsem read
	 * section, otherwise a concurrent mode switch can slip in between the
	 * check and the lookup (TOCTOU).
	 */
	down_read(&g_ubcore_net_rwsem);
	if (g_dev_ns_shared) {
		ubcore_log_err_rl("Can not expose device under shared ns mode.\n");
		ret = -EPERM;
		goto up_net_rwsem;
	}

	down_read(&g_device_rwsem);
	dev = ubcore_find_device_with_name_locked(device_name);
	if (dev == NULL || dev->transport_type != UBCORE_TRANSPORT_UB) {
		ubcore_log_err_rl("Failed to find device.\n");
		ret = -ENODEV;
		goto up_device_rwsem;
	}

	cur = read_pnet(&dev->ldev.net);
	if (net_eq(net, cur)) {
		ubcore_log_info_rl("Device %s is already in net: %u\n",
				device_name, net->ns.inum);
		goto up_device_rwsem;
	}

	ret = ubcore_add_one_logic_device(dev, net);
	if (ret != 0)
		ubcore_log_err_rl("Failed to expose device %s to %u\n",
			       device_name, ns_fd);
	else
		ubcore_log_info_rl("Expose device %s to %u\n", device_name, ns_fd);

up_device_rwsem:
	up_read(&g_device_rwsem);
up_net_rwsem:
	up_read(&g_ubcore_net_rwsem);
	if (dev != NULL)
		ubcore_put_device(dev);
put_net:
	put_net(net);
	return ret;
}

int ubcore_unexpose_dev_ns(char *device_name, uint32_t ns_fd)
{
	struct ubcore_device *dev = NULL;
	struct net *net;
	int ret = 0;

	net = get_net_ns_by_fd(ns_fd);
	if (IS_ERR(net)) {
		ubcore_log_err_rl("Failed to get ns by fd.\n");
		return PTR_ERR(net);
	}

	if (strnlen(device_name, UBCORE_MAX_DEV_NAME) >= UBCORE_MAX_DEV_NAME) {
		ubcore_log_err_rl("device_name is invalid.\n");
		ret = -EINVAL;
		goto put_net;
	}

	dev = ubcore_find_device_with_name(device_name);
	if (dev == NULL || dev->transport_type != UBCORE_TRANSPORT_UB) {
		ubcore_log_err_rl("Failed to find device.\n");
		ret = -ENODEV;
		goto put_device;
	}

	down_read(&g_ubcore_net_rwsem);
	if (g_dev_ns_shared) {
		up_read(&g_ubcore_net_rwsem);
		ubcore_log_err_rl("Can not unexpose device under shared ns mode.\n");
		ret = -EPERM;
		goto put_device;
	}
	ubcore_remove_one_logic_device(dev, net);
	ubcore_reset_eid_ns(dev, net);
	up_read(&g_ubcore_net_rwsem);

	ubcore_log_info_rl("Unexpose device %s to %u\n", device_name, ns_fd);

put_device:
	if (dev != NULL)
		ubcore_put_device(dev);
put_net:
	put_net(net);
	return ret;
}

static int ubcore_set_eid_ns_by_idx(struct ubcore_device *dev, uint32_t eid_idx,
				struct net *net)
{
	spin_lock(&dev->eid_table.lock);
	if (dev->eid_table.eid_entries == NULL) {
		spin_unlock(&dev->eid_table.lock);
		return -EINVAL;
	}

	if (eid_idx >= dev->attr.dev_cap.max_eid_cnt) {
		spin_unlock(&dev->eid_table.lock);
		ubcore_log_err_rl("eid_idx is invalid\n, eid_idx:%u, max_eid_cnt:%u\n",
			eid_idx, dev->attr.dev_cap.max_eid_cnt);
		return -EINVAL;
	}

	ubcore_dispatch_async_event(&(struct ubcore_event) {
		.ub_dev = dev,
		.event_type = UBCORE_EVENT_EID_CHANGE,
		.element.eid_idx = eid_idx,
	});
	dev->eid_table.eid_entries[eid_idx].net = net;
	spin_unlock(&dev->eid_table.lock);

	return 0;
}

static int ubcore_get_eid_by_idx(struct ubcore_device *dev, uint32_t eid_idx,
	union ubcore_eid *eid)
{
	spin_lock(&dev->eid_table.lock);
	if (dev->eid_table.eid_entries == NULL) {
		spin_unlock(&dev->eid_table.lock);
		return -EINVAL;
	}

	if (eid_idx >= dev->attr.dev_cap.max_eid_cnt) {
		spin_unlock(&dev->eid_table.lock);
		ubcore_log_err_rl("eid_idx is invalid\n, eid_idx:%u, max_eid_cnt:%u\n",
			eid_idx, dev->attr.dev_cap.max_eid_cnt);
		return -EINVAL;
	}

	*eid = dev->eid_table.eid_entries[eid_idx].eid;
	spin_unlock(&dev->eid_table.lock);

	return 0;
}

int ubcore_set_dev_eid_ns(char *device_name, uint32_t eid_index, uint32_t ns_fd)
{
	struct ubcore_logic_device *tmp_ldev = NULL;
	struct ubcore_device *dev = NULL;
	union ubcore_eid eid = { 0 };
	bool is_ldev_exist = false;
	struct net *net;
	struct net *cur;
	int ret = 0;

	if (ubcore_dev_ns_shared()) {
		ubcore_log_err_rl("Can not set eid ns under shared ns mode.\n");
		return -EPERM;
	}

	dev = ubcore_find_device_with_name(device_name);
	if (dev == NULL) {
		ubcore_log_err_rl("find dev_name: %s failed.\n", device_name);
		return -EPERM;
	}

	net = get_net_ns_by_fd(ns_fd);
	if (IS_ERR(net)) {
		ubcore_log_err_rl("failed to get ns by fd.\n");
		ret = PTR_ERR(net);
		goto put_device;
	}

	cur = read_pnet(&dev->ldev.net);
	if (net_eq(net, cur)) {
		ubcore_log_info_rl("Device %s is already in net: %u\n",
				device_name, net->ns.inum);
		is_ldev_exist = true;
	}

	if (!is_ldev_exist) {
		mutex_lock(&dev->ldev_mutex);
		list_for_each_entry(tmp_ldev, &dev->ldev_list, node) {
			if (net_eq(read_pnet(&tmp_ldev->net), net)) {
				is_ldev_exist = true;
				break;
			}
		}
		mutex_unlock(&dev->ldev_mutex);
	}

	if (is_ldev_exist == false) {
		ubcore_log_err_rl("failed to find ldev for dev_name:%s, net_fd:%u.\n",
			device_name, ns_fd);
		ret = -EPERM;
		goto put_net;
	}

	// get eid
	ret = ubcore_get_eid_by_idx(dev, eid_index, &eid);
	if (ret != 0) {
		goto put_net;
	}

	// normal eid
	ret = ubcore_set_eid_ns_by_idx(dev, eid_index, net);
	ubcore_log_info_rl("set dev:%s eid: "EID_FMT", idx: %u ns:%u\n",
		device_name, EID_ARGS(dev->eid_table.eid_entries[eid_index].eid), eid_index, ns_fd);

put_net:
	put_net(net);
put_device:
	ubcore_put_device(dev);
	return ret;
}

void ubcore_net_exit(struct net *net)
{
	struct ubcore_net *unet = net_generic(net, g_ubcore_net_id);
	struct ubcore_dying_device *dying_dev;
	struct ubcore_device *dev;

	if (unet == NULL)
		return;

	ubcore_log_info_rl("net exit %u, net:0x%p", net->ns.inum, net);
	down_write(&g_ubcore_net_rwsem);
	if (list_empty(&unet->node)) {
		up_write(&g_ubcore_net_rwsem);
		return;
	}
	list_del_init(&unet->node);

	if (!g_dev_ns_shared) {
		down_read(&g_device_rwsem);
		list_for_each_entry(dev, &g_device_list, list_node) {
			if (dev->transport_type != UBCORE_TRANSPORT_UB)
				continue;
			ubcore_remove_one_logic_device(dev, net);
			ubcore_reset_eid_ns(dev, net);
			(void)ubcore_modify_dev_ns(dev, &init_net, true);
		}
		list_for_each_entry(dying_dev, &g_dying_device_list, list_node) {
			dev = dying_dev->dev;
			if (dev->transport_type != UBCORE_TRANSPORT_UB)
				continue;
			ubcore_remove_one_logic_device(dev, net);
			write_pnet(&dev->ldev.net, &init_net);
		}
		up_read(&g_device_rwsem);
	} else {
		down_write(&g_device_rwsem);
		list_for_each_entry(dev, &g_device_list, list_node) {
			if (dev->transport_type != UBCORE_TRANSPORT_UB)
				continue;
			ubcore_remove_one_logic_device(dev, net);
			/*
			 * The device may still be bound to the dying ns if it
			 * was moved there before switching to shared mode. Reset
			 * it before handling eid entries, so that neither
			 * ldev.net nor eid entries keep a pointer to the freed ns.
			 */
			if (net_eq(read_pnet(&dev->ldev.net), net))
				write_pnet(&dev->ldev.net, &init_net);
			if (g_eid_ns_shared)
				ubcore_reset_eid_ns(dev, net);
			else
				ubcore_invalidate_eid_ns(dev, net);
		}
		list_for_each_entry(dying_dev, &g_dying_device_list, list_node) {
			dev = dying_dev->dev;
			if (dev->transport_type != UBCORE_TRANSPORT_UB)
				continue;
			ubcore_remove_one_logic_device(dev, net);
			write_pnet(&dev->ldev.net, &init_net);
		}
		up_write(&g_device_rwsem);
	}
	up_write(&g_ubcore_net_rwsem);
}

static int ubcore_net_init(struct net *net)
{
	struct ubcore_net *unet = net_generic(net, g_ubcore_net_id);
	struct ubcore_device *dev;
	int ret = 0;

	if (unet == NULL)
		return 0;

	ubcore_log_info_rl("net init %u, net:0x%p", net->ns.inum, net);
	write_pnet(&unet->net, net);
	if (net_eq(net, &init_net)) {
		INIT_LIST_HEAD(&unet->node);
		return 0;
	}

	down_write(&g_ubcore_net_rwsem);
	list_add_tail(&unet->node, &g_ubcore_net_list);

	if (!g_dev_ns_shared) {
		up_write(&g_ubcore_net_rwsem);
		return 0;
	}

	down_read(&g_device_rwsem);
	list_for_each_entry(dev, &g_device_list, list_node) {
		if (dev->transport_type != UBCORE_TRANSPORT_UB)
			continue;

		ret = ubcore_add_one_logic_device(dev, net);
		if (ret)
			break;
	}
	up_read(&g_device_rwsem);
	up_write(&g_ubcore_net_rwsem);
	if (ret)
		ubcore_net_exit(net);

	/* return ret will cause error starting a container */
	return 0;
}

static struct pernet_operations g_ubcore_net_ops = {
	.init = ubcore_net_init,
	.exit = ubcore_net_exit,
	.id = &g_ubcore_net_id,
	.size = sizeof(struct ubcore_net)
};

int ubcore_register_pnet_ops(void)
{
	return register_pernet_device(&g_ubcore_net_ops);
}
void ubcore_unregister_pnet_ops(void)
{
	unregister_pernet_device(&g_ubcore_net_ops);
}

int ubcore_class_register(void)
{
	int ret;

	// Allocate device numbers for MUE
	ret = alloc_chrdev_region(&g_dynamic_mue_devnum, 0, UBCORE_MAX_MUE_NUM,
				  UBCORE_DEVICE_NAME);
	if (ret != 0) {
		ubcore_log_err_rl(
			"couldn't register dynamic device number for mue.\n");
		return ret;
	}

	ret = class_register(&g_ubcore_class);
	if (ret) {
		unregister_chrdev_region(g_dynamic_mue_devnum,
					 UBCORE_MAX_MUE_NUM);
		ubcore_log_err_rl("couldn't create ubcore class\n");
	}
	return ret;
}

void ubcore_class_unregister(void)
{
	class_unregister(&g_ubcore_class);
	unregister_chrdev_region(g_dynamic_mue_devnum, UBCORE_MAX_MUE_NUM);
}

void ubcore_dispatch_mgmt_event(struct ubcore_mgmt_event *event)
{
	struct ubcore_eid_info *eid_info;
	struct net *net = &init_net;
	int ret;

	if (event == NULL || event->ub_dev == NULL ||
	    event->element.eid_info == NULL) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return;
	}
	eid_info = event->element.eid_info;

	switch (event->event_type) {
	case UBCORE_MGMT_EVENT_EID_ADD:
		net = read_pnet(&event->ub_dev->ldev.net);
		ret = ubcore_update_eidtbl_by_idx(event->ub_dev, &eid_info->eid,
						  eid_info->eid_index, true,
						  net);
		break;
	case UBCORE_MGMT_EVENT_EID_RMV:
		ret = ubcore_update_eidtbl_by_idx(event->ub_dev, &eid_info->eid,
						  eid_info->eid_index, false,
						  net);
		break;
	default:
		ubcore_log_err_rl("Invalid event_type: %d.\n", event->event_type);
		return;
	}

	if (ret != 0)
		ubcore_log_err_rl(
			"Failed to update eid table, index: %u, type: %d.\n",
			eid_info->eid_index, event->event_type);

	if (ubcore_call_cm_eid_ops(event->ub_dev, event->element.eid_info,
				   event->event_type) != 0)
		ubcore_log_warn_rl("cast eid to ubcm failed.\n");
}
EXPORT_SYMBOL(ubcore_dispatch_mgmt_event);

struct ubcore_device *ubcore_get_device_by_eid(union ubcore_eid *eid,
					       enum ubcore_transport_type type)
{
	struct ubcore_device *dev, *target = NULL;
	uint32_t idx;

	if (eid == NULL || type >= UBCORE_TRANSPORT_MAX) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return NULL;
	}

	down_read(&g_device_rwsem);
	list_for_each_entry(dev, &g_device_list, list_node) {
		if (IS_ERR_OR_NULL(dev->eid_table.eid_entries))
			continue;
		for (idx = 0; idx < dev->attr.dev_cap.max_eid_cnt; idx++) {
			if (memcmp(&dev->eid_table.eid_entries[idx].eid, eid,
				   sizeof(union ubcore_eid)) == 0 &&
			    dev->transport_type == type) {
				target = dev;
				ubcore_get_device(target);
				break;
			}
		}
		if (target != NULL)
			break;
	}
	up_read(&g_device_rwsem);
	return target;
}
EXPORT_SYMBOL(ubcore_get_device_by_eid);
