// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2024-2025. All rights reserved.
 *
 * Description: ubcore kernel module
 * Author: Yanchao Zhao
 * Create: 2024-01-18
 * Note:
 * History: 2024-01-18: create file
 */
#include <linux/version.h>
#include <linux/module.h>
#include <linux/list.h>
#include <linux/ctype.h>
#include <linux/time64.h>
#include <linux/timekeeping.h>
#include <linux/vmalloc.h>
#include <ub/urma/ubcore_types.h>
#include <ub/urma/ubcore_api.h>
#include <ub/urma/ubcore_uapi.h>
#include <ub/urma/ubcore_perf.h>
#include "ubcore_genl_define.h"
#include "ubcore_msg.h"
#include "ubcore_priv.h"
#include "ubcore_cmd.h"
#include "ubcore_device.h"
#include "ubcore_main.h"
#include "ubcore_main_ue_eid.h"
#include "ubcore_genl_admin.h"
#include "ubcore_tp.h"
#include "ubcore_hash_table.h"
#include "ubcore_connect_adapter.h"
#include "ubcore_h2d/ubcore_h2d_query.h"

#define CB_ARGS_DEV_BUF 0
#define CB_ARGS_CMD_TYPE 1
#define CB_ARGS_SART_IDX 2
#define CB_ARGS_NEXT_TYPE 3
#define CB_ARGS_BUF_LEN 4
#define CB_ARGS_KEY_CNT 5

enum {
	UBCORE_RES_TPG_TP_CNT,
	UBCORE_RES_TPG_DSCP,
	UBCORE_RES_TPG_TP_VAL,
	UBCORE_RES_JTGRP_JETTY_CNT,
	UBCORE_RES_JTGRP_JETTY_VAL,
	UBCORE_RES_SEGVAL_SEG_CNT,
	UBCORE_RES_SEGVAL_SEG_VAL,
	UBCORE_RES_DEV_SEG_CNT,
	UBCORE_RES_DEV_SEG_VAL,
	UBCORE_RES_DEV_JFS_CNT,
	UBCORE_RES_DEV_JFS_VAL,
	UBCORE_RES_DEV_JFR_CNT,
	UBCORE_RES_DEV_JFR_VAL,
	UBCORE_RES_DEV_JFC_CNT,
	UBCORE_RES_DEV_JFC_VAL,
	UBCORE_RES_DEV_JETTY_CNT,
	UBCORE_RES_DEV_JETTY_VAL,
	UBCORE_RES_DEV_JTGRP_CNT,
	UBCORE_RES_DEV_JTGRP_VAL,
	UBCORE_RES_DEV_RC_CNT,
	UBCORE_RES_DEV_RC_VAL,
	UBCORE_RES_DEV_VTP_CNT,
	UBCORE_RES_DEV_VTP_VAL,
	UBCORE_RES_DEV_TP_CNT,
	UBCORE_RES_DEV_TP_VAL,
	UBCORE_RES_DEV_TPG_CNT,
	UBCORE_RES_DEV_TPG_VAL,
	UBCORE_RES_DEV_UTP_CNT,
	UBCORE_RES_DEV_UTP_VAL,
	UBCORE_RES_UPI_VAL,
	UBCORE_RES_VTP_VAL,
	UBCORE_RES_TP_VAL,
	UBCORE_RES_UTP_VAL,
	UBCORE_RES_JFS_VAL,
	UBCORE_RES_JFR_VAL,
	UBCORE_RES_JETTY_VAL,
	UBCORE_RES_JFC_VAL,
	UBCORE_RES_RC_VAL,
	UBCORE_ATTR_RES_LAST
};

static int ubcore_parse_admin_res_cmd(struct netlink_callback *cb, void *dst,
				      uint32_t copy_len)
{
	struct nlattr **attrs = genl_dumpit_info(cb)->info.attrs;

	uint64_t args_addr;

	if (!attrs[UBCORE_HDR_ARGS_LEN] || !attrs[UBCORE_HDR_ARGS_ADDR])
		return -EINVAL;

	args_addr = nla_get_u64(attrs[UBCORE_HDR_ARGS_ADDR]);

	return ubcore_copy_from_user(dst, (void __user *)(uintptr_t)args_addr,
				     copy_len);
}

static int ubcore_admin_get_eid_attr(struct genl_info *info, int attr,
				     const union ubcore_eid **eid)
{
	if (info->attrs[attr] == NULL)
		return -EINVAL;

	if (nla_len(info->attrs[attr]) != sizeof(**eid)) {
		ubcore_log_err_rl("invalid eid attr len: %u/%zu.\n",
			       (uint32_t)nla_len(info->attrs[attr]),
			       sizeof(**eid));
		return -EINVAL;
	}

	*eid = nla_data(info->attrs[attr]);
	return 0;
}

static int ubcore_admin_reply_main_ue_eid(struct genl_info *info,
					  const union ubcore_eid *main_ue_eid)
{
	struct sk_buff *msg;
	void *hdr;
	int ret;

	msg = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (msg == NULL)
		return -ENOMEM;

	hdr = genlmsg_put_reply(msg, info, &ubcore_genl_family, 0,
				UBCORE_CMD_ADMIN_LOOKUP_MAIN_UE_EID);
	if (hdr == NULL) {
		nlmsg_free(msg);
		return -ENOMEM;
	}

	ret = nla_put(msg, UBCORE_ATTR_MAIN_UE_EID, sizeof(*main_ue_eid),
		      main_ue_eid);
	if (ret != 0) {
		genlmsg_cancel(msg, hdr);
		nlmsg_free(msg);
		return ret;
	}

	genlmsg_end(msg, hdr);
	return genlmsg_reply(msg, info);
}

static int ubcore_admin_reply_status(struct genl_info *info, uint8_t cmd,
				     int status)
{
	struct sk_buff *msg;
	void *hdr;
	int ret;

	msg = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (msg == NULL)
		return -ENOMEM;

	hdr = genlmsg_put_reply(msg, info, &ubcore_genl_family, 0, cmd);
	if (hdr == NULL) {
		nlmsg_free(msg);
		return -ENOMEM;
	}

	ret = nla_put_s32(msg, UBCORE_ATTR_STATUS, status);
	if (ret != 0) {
		genlmsg_cancel(msg, hdr);
		nlmsg_free(msg);
		return ret;
	}

	genlmsg_end(msg, hdr);
	return genlmsg_reply(msg, info);
}

static int ubcore_admin_get_eid_batch_attrs(struct genl_info *info,
					    const union ubcore_eid **main_ue_eid,
					    const union ubcore_eid **eids,
					    uint32_t *eid_num)
{
	size_t eid_list_len;
	int ret;

	ret = ubcore_admin_get_eid_attr(info, UBCORE_ATTR_MAIN_UE_EID,
				       main_ue_eid);
	if (ret != 0)
		return ret;

	if (info->attrs[UBCORE_ATTR_EID_NUM] == NULL ||
	    info->attrs[UBCORE_ATTR_EID_LIST] == NULL)
		return -EINVAL;

	*eid_num = nla_get_u32(info->attrs[UBCORE_ATTR_EID_NUM]);
	if (*eid_num == 0 ||
	    *eid_num > UBCORE_MAIN_UE_EID_BATCH_EID_MAX) {
		ubcore_log_err_rl("invalid main ue eid batch num: %u.\n",
			       *eid_num);
		return -EINVAL;
	}

	eid_list_len = (size_t)(*eid_num) * sizeof(**eids);
	if ((size_t)nla_len(info->attrs[UBCORE_ATTR_EID_LIST]) !=
	    eid_list_len) {
		ubcore_log_err_rl("invalid eid list len: %u/%zu.\n",
			       (uint32_t)nla_len(info->attrs[UBCORE_ATTR_EID_LIST]),
			       eid_list_len);
		return -EINVAL;
	}

	*eids = nla_data(info->attrs[UBCORE_ATTR_EID_LIST]);
	return 0;
}

int ubcore_query_stats_ops(struct sk_buff *skb, struct genl_info *info)
{
	struct ubcore_cmd_query_stats arg = { 0 };
	struct ubcore_stats_com_val com_val;
	struct ubcore_stats_key key = { 0 };
	struct ubcore_stats_val val;
	struct ubcore_device *dev;
	struct sk_buff *msg;
	void *hdr;
	int ret = -EINVAL;

	if (!info->attrs[UBCORE_ATTR_DEV_NAME] ||
		!info->attrs[UBCORE_ATTR_TOOL_QUERY_KEY] ||
		!info->attrs[UBCORE_ATTR_TOOL_QUERY_KEY_TYPE])
		return ret;
	(void)strscpy(arg.in.dev_name, (char *)nla_data(info->attrs[UBCORE_ATTR_DEV_NAME]),
			UBCORE_MAX_DEV_NAME);
	arg.in.key = nla_get_u32(info->attrs[UBCORE_ATTR_TOOL_QUERY_KEY]);
	arg.in.type = nla_get_u32(info->attrs[UBCORE_ATTR_TOOL_QUERY_KEY_TYPE]);
	dev = ubcore_find_device_with_name(arg.in.dev_name);
	if (dev == NULL) {
		ubcore_log_err_rl("find dev failed, dev:%s, arg_in: %s.\n",
			       dev == NULL ? "NULL" : dev->dev_name,
			       arg.in.dev_name);
		return -EINVAL;
	}

	key.type = (uint8_t)arg.in.type;
	key.key = arg.in.key;
	val.addr = (uint64_t)&com_val;
	val.len = (uint32_t)sizeof(struct ubcore_stats_com_val);

	ret = ubcore_query_stats(dev, &key, &val);
	if (ret != 0) {
		ubcore_put_device(dev);
		return ret;
	}

	ubcore_put_device(dev);
	(void)memcpy(&arg.out, &com_val, sizeof(struct ubcore_stats_com_val));
	msg = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (msg == NULL)
		return -ENOMEM;
	hdr = genlmsg_put_reply(msg, info, &ubcore_genl_family, 0,
						UBCORE_CMD_QUERY_STATS);
	if (hdr == NULL) {
		nlmsg_free(msg);
		return -ENOMEM;
	}
	ret = nla_put(msg, UBCORE_ATTR_STATS, sizeof(arg.out), &arg.out);
	if (ret != 0) {
		genlmsg_cancel(msg, hdr);
		nlmsg_free(msg);
		return ret;
	}
	genlmsg_end(msg, hdr);
	return genlmsg_reply(msg, info);
}

static int ubcore_update_ueid(struct netlink_callback *cb,
			      enum ubcore_msg_opcode op)
{
	struct ubcore_cmd_update_ueid arg;
	struct ubcore_update_eid_ctx *ctx;
	struct net *net = &init_net;
	struct ubcore_device *dev;
	int ret = -EINVAL;
	struct timespec64 tv;

	ret = ubcore_parse_admin_res_cmd(cb, &arg,
					 sizeof(struct ubcore_cmd_update_ueid));
	if (ret)
		return ret;

	arg.in.dev_name[UBCORE_MAX_DEV_NAME - 1] = '\0';
	dev = ubcore_find_device_with_name(arg.in.dev_name);
	if (dev == NULL) {
		ubcore_log_err_rl("find dev_name: %s failed.\n", arg.in.dev_name);
		return -EPERM;
	}

	if (dev->dynamic_eid) {
		ubcore_log_err_rl(
			"The dynamic mode of mue does not support eid change\n");
		ubcore_put_device(dev);
		return -EPERM;
	}
	if (dev->attr.tp_maintainer) {
		ubcore_put_device(dev);
		return -EPERM;
	}

	if (arg.in.ns_fd >= 0) {
		net = get_net_ns_by_fd(arg.in.ns_fd);
		if (IS_ERR(net)) {
			ubcore_put_device(dev);
			ubcore_log_err_rl("invalid net ns.\n");
			return (int)PTR_ERR(net);
		}
		if (!ubcore_dev_accessible(dev, net)) {
			ubcore_put_device(dev);
			put_net(net);
			ubcore_log_err_rl("invalid net ns.\n");
			return -EPERM;
		}
	} else if (op == UBCORE_MSG_ALLOC_EID) {
		net = read_pnet(&dev->ldev.net);
	}

	ctx = kcalloc(1, sizeof(struct ubcore_update_eid_ctx), GFP_KERNEL);
	if (ctx == NULL) {
		ubcore_put_device(dev);
		if (arg.in.ns_fd >= 0)
			put_net(net);
		return -ENOMEM;
	}
	ret = ubcore_msg_discover_eid(dev, arg.in.eid_index, op, net, ctx);
	if (ret != 0) {
		ubcore_put_device(dev);
		if (arg.in.ns_fd >= 0)
			put_net(net);
		kfree(ctx);
		return -EPERM;
	}

	if (arg.in.ns_fd >= 0)
		ctx->net = net;
	ctx->dev = dev;
	ktime_get_ts64(&tv);
	ctx->start_ts = tv.tv_sec;
	cb->args[0] = (long)ctx;
	return 0;
}

int ubcore_set_eid_mode_ops(struct sk_buff *skb, struct genl_info *info)
{
	struct ubcore_cmd_set_eid_mode arg;
	struct ubcore_device *dev;
	struct ubcore_event event;
	union ubcore_eid eid;
	uint64_t args_addr;
	int ret = -EINVAL;
	uint32_t i;

	if (!info->attrs[UBCORE_HDR_ARGS_LEN] ||
	    !info->attrs[UBCORE_HDR_ARGS_ADDR])
		return ret;
	args_addr = nla_get_u64(info->attrs[UBCORE_HDR_ARGS_ADDR]);
	ret = ubcore_copy_from_user(&arg, (void __user *)(uintptr_t)args_addr,
				    sizeof(struct ubcore_cmd_set_eid_mode));
	if (ret != 0)
		return -EPERM;

	arg.in.dev_name[UBCORE_MAX_DEV_NAME - 1] = '\0';
	dev = ubcore_find_device_with_name(arg.in.dev_name);
	if (dev == NULL) {
		ubcore_log_err_rl("find dev_name: %s failed.\n", arg.in.dev_name);
		return -EPERM;
	}

	if (dev->dynamic_eid == arg.in.eid_mode) {
		ubcore_put_device(dev);
		return 0;
	}
	if (IS_ERR_OR_NULL(dev->eid_table.eid_entries)) {
		ubcore_put_device(dev);
		return -EINVAL;
	}

	/* change eid mode, need to flush eids */
	event.ub_dev = dev;
	event.event_type = UBCORE_EVENT_EID_CHANGE;
	for (i = 0; i < dev->attr.dev_cap.max_eid_cnt; i++) {
		if (dev->eid_table.eid_entries[i].valid == true) {
			eid = dev->eid_table.eid_entries[i].eid;
			if (dev->attr.pattern == (uint8_t)UBCORE_PATTERN_1)
				ubcore_clear_pattern1_eid(dev, &eid);
			else
				ubcore_clear_pattern3_eid(dev, &eid);
			event.element.eid_idx = i;
			ubcore_dispatch_async_event(&event);
		}
	}
	dev->dynamic_eid = arg.in.eid_mode;
	ubcore_put_device(dev);
	return 0;
}

int ubcore_set_dev_ns_mode_ops(struct sk_buff *skb, struct genl_info *info)
{
	uint8_t ns_mode;

	if (!info->attrs[UBCORE_ATTR_DEV_NS_MODE])
		return -EINVAL;

	ns_mode = nla_get_u8(info->attrs[UBCORE_ATTR_DEV_NS_MODE]);
	return ubcore_set_dev_ns_mode(ns_mode != 0);
}

int ubcore_set_eid_ns_mode_ops(struct sk_buff *skb, struct genl_info *info)
{
	uint8_t ns_mode;

	if (!info->attrs[UBCORE_ATTR_EID_NS_MODE])
		return -EINVAL;

	ns_mode = nla_get_u8(info->attrs[UBCORE_ATTR_EID_NS_MODE]);
	return ubcore_set_eid_ns_mode(ns_mode != 0);
}

int ubcore_show_system_ops(struct sk_buff *skb, struct genl_info *info)
{
	struct sk_buff *msg;
	void *hdr;
	int ret;

	msg = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (msg == NULL)
		return -ENOMEM;

	hdr = genlmsg_put_reply(msg, info, &ubcore_genl_family, 0,
				UBCORE_CMD_SHOW_SYSTEM);
	if (hdr == NULL) {
		nlmsg_free(msg);
		return -ENOMEM;
	}

	ret = nla_put_u8(msg, UBCORE_ATTR_DEV_NS_MODE,
			 ubcore_dev_ns_shared() ? 1 : 0);
	if (ret != 0) {
		genlmsg_cancel(msg, hdr);
		nlmsg_free(msg);
		return ret;
	}

	ret = nla_put_u8(msg, UBCORE_ATTR_EID_NS_MODE,
			 ubcore_eid_ns_shared() ? 1 : 0);
	if (ret != 0) {
		genlmsg_cancel(msg, hdr);
		nlmsg_free(msg);
		return ret;
	}

	genlmsg_end(msg, hdr);
	return genlmsg_reply(msg, info);
}

int ubcore_set_dev_ns_ops(struct sk_buff *skb, struct genl_info *info)
{
	if (!info->attrs[UBCORE_ATTR_DEV_NAME] ||
	    !info->attrs[UBCORE_ATTR_NS_FD])
		return -EINVAL;

	return ubcore_set_dev_ns(
		(char *)nla_data(info->attrs[UBCORE_ATTR_DEV_NAME]),
		nla_get_u32(info->attrs[UBCORE_ATTR_NS_FD]));
}

int ubcore_expose_dev_ns_ops(struct sk_buff *skb, struct genl_info *info)
{
	if (!info->attrs[UBCORE_ATTR_DEV_NAME] ||
	    !info->attrs[UBCORE_ATTR_NS_FD])
		return -EINVAL;

	return ubcore_expose_dev_ns(
		(char *)nla_data(info->attrs[UBCORE_ATTR_DEV_NAME]),
		nla_get_u32(info->attrs[UBCORE_ATTR_NS_FD]));
}

int ubcore_unexpose_dev_ns_ops(struct sk_buff *skb, struct genl_info *info)
{
	if (!info->attrs[UBCORE_ATTR_DEV_NAME] ||
	    !info->attrs[UBCORE_ATTR_NS_FD])
		return -EINVAL;

	return ubcore_unexpose_dev_ns(
		(char *)nla_data(info->attrs[UBCORE_ATTR_DEV_NAME]),
		nla_get_u32(info->attrs[UBCORE_ATTR_NS_FD]));
}

int ubcore_set_dev_eid_ns_ops(struct sk_buff *skb, struct genl_info *info)
{
	if (!info->attrs[UBCORE_ATTR_DEV_NAME] ||
	    !info->attrs[UBCORE_ATTR_NS_FD] ||
		!info->attrs[UBCORE_ATTR_EID_IDX])
		return -EINVAL;

	return ubcore_set_dev_eid_ns(
		(char *)nla_data(info->attrs[UBCORE_ATTR_DEV_NAME]),
		nla_get_u16(info->attrs[UBCORE_ATTR_EID_IDX]),
		nla_get_u32(info->attrs[UBCORE_ATTR_NS_FD]));
}

int ubcore_set_sl(struct sk_buff *skb, struct genl_info *info)
{
	struct ubcore_cmd_set_sl arg = {0};
	struct ubcore_device *dev;
	int ret = -EINVAL;

	if (!info->attrs[UBCORE_ATTR_DEV_NAME] ||
		!info->attrs[UBCORE_ATTR_PRIORITY] ||
		!info->attrs[UBCORE_ATTR_SL]) {
		ubcore_log_err_rl("info attr invalid!\n");
		return ret;
	}

	(void)strscpy(arg.in.dev_name, (char *)nla_data(info->attrs[UBCORE_ATTR_DEV_NAME]),
			UBCORE_MAX_DEV_NAME);
	arg.in.SL = nla_get_u32(info->attrs[UBCORE_ATTR_SL]);
	arg.in.priority = nla_get_u32(info->attrs[UBCORE_ATTR_PRIORITY]);

	dev = ubcore_find_device_with_name(arg.in.dev_name);
	if (dev == NULL) {
		ubcore_log_err_rl("find dev_name: %s failed.\n", arg.in.dev_name);
		return -ENODEV;
	}
	if (dev->ops == NULL || dev->ops->set_sl == NULL) {
		ubcore_log_err_rl("Invalid parameter.\n");
		ubcore_put_device(dev);
		return -EINVAL;
	}
	if (arg.in.priority >= UBCORE_MAX_PRIORITY_CNT) {
		ubcore_log_err_rl("Invalid parameter.\n");
		ubcore_put_device(dev);
		return -EINVAL;
	}
	ret = dev->ops->set_sl(dev, arg.in.priority, arg.in.SL);
	ubcore_put_device(dev);
	if (ret != 0)
		ubcore_log_err_rl("ops ubcore->set_sl failed!\n");
	return ret;
}

int ubcore_admin_insert_main_ue_eid(struct sk_buff *skb,
				    struct genl_info *info)
{
	const union ubcore_eid *main_ue_eid;
	const union ubcore_eid *eid;
	int ret;

	ret = ubcore_admin_get_eid_attr(info, UBCORE_ATTR_EID, &eid);
	if (ret != 0)
		return ret;

	ret = ubcore_admin_get_eid_attr(info, UBCORE_ATTR_MAIN_UE_EID,
					&main_ue_eid);
	if (ret != 0)
		return ret;

	return ubcore_insert_main_ue_eid(eid, main_ue_eid);
}

int ubcore_admin_delete_main_ue_eid(struct sk_buff *skb,
				    struct genl_info *info)
{
	const union ubcore_eid *eid;
	int ret;

	ret = ubcore_admin_get_eid_attr(info, UBCORE_ATTR_EID, &eid);
	if (ret != 0)
		return ret;

	return ubcore_delete_main_ue_eid(eid);
}

int ubcore_admin_lookup_main_ue_eid(struct sk_buff *skb,
				    struct genl_info *info)
{
	union ubcore_eid main_ue_eid;
	const union ubcore_eid *eid;
	int ret;

	ret = ubcore_admin_get_eid_attr(info, UBCORE_ATTR_EID, &eid);
	if (ret != 0)
		return ret;

	ret = ubcore_lookup_main_ue_eid(eid, &main_ue_eid);
	if (ret != 0)
		return ret;

	return ubcore_admin_reply_main_ue_eid(info, &main_ue_eid);
}

int ubcore_admin_flush_main_ue_eid(struct sk_buff *skb,
				   struct genl_info *info)
{
	ubcore_flush_main_ue_eid();
	return ubcore_admin_reply_status(info,
					 UBCORE_CMD_ADMIN_FLUSH_MAIN_UE_EID,
					 0);
}

int ubcore_admin_insert_main_ue_eid_batch(struct sk_buff *skb,
					  struct genl_info *info)
{
	const union ubcore_eid *main_ue_eid;
	const union ubcore_eid *eids;
	uint32_t eid_num;
	uint32_t i;
	int ret;

	ret = ubcore_admin_get_eid_batch_attrs(info, &main_ue_eid, &eids,
					       &eid_num);
	if (ret != 0)
		return ret;

	for (i = 0; i < eid_num; i++) {
		ret = ubcore_insert_main_ue_eid(&eids[i], main_ue_eid);
		if (ret != 0)
			return ret;
	}

	return 0;
}

static void ubcore_fill_res_binary(void *res_buf, struct sk_buff *msg,
				   struct netlink_callback *cb, int attrtype)
{
	if (nla_put(msg, attrtype, (int)cb->args[CB_ARGS_BUF_LEN], res_buf))
		return;

	cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_ATTR_RES_LAST;
}

static void ubcore_fill_res_tpg(void *res_buf, struct sk_buff *msg,
				struct netlink_callback *cb)
{
	uint32_t idx = (uint32_t)cb->args[CB_ARGS_SART_IDX];
	struct ubcore_res_tpg_val *tpg_val = res_buf;

	if (cb->args[CB_ARGS_NEXT_TYPE] == UBCORE_RES_TPG_TP_CNT) {
		if (nla_put_u32(msg, UBCORE_RES_TPG_TP_CNT, tpg_val->tp_cnt))
			return;
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_TPG_DSCP;
	}
	if (cb->args[CB_ARGS_NEXT_TYPE] == UBCORE_RES_TPG_DSCP) {
		if (nla_put_u8(msg, UBCORE_RES_TPG_DSCP, tpg_val->dscp))
			return;
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_TPG_TP_VAL;
	}

	for (; idx < tpg_val->tp_cnt; ++idx) {
		if (nla_put_u32(msg, UBCORE_RES_TPG_TP_VAL,
				tpg_val->tp_list[idx]))
			return;
		cb->args[CB_ARGS_SART_IDX] = idx;
	}
	if (idx == tpg_val->tp_cnt)
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_ATTR_RES_LAST;
}

static void ubcore_fill_res_jtgrp(void *res_buf, struct sk_buff *msg,
				  struct netlink_callback *cb)
{
	struct ubcore_res_jetty_group_val *jtgrp_val = res_buf;
	uint32_t idx = (uint32_t)cb->args[CB_ARGS_SART_IDX];

	if (cb->args[CB_ARGS_NEXT_TYPE] == UBCORE_RES_JTGRP_JETTY_CNT) {
		if (nla_put_u32(msg, UBCORE_RES_JTGRP_JETTY_CNT,
				jtgrp_val->jetty_cnt))
			return;

		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_JTGRP_JETTY_VAL;
	}

	for (; idx < jtgrp_val->jetty_cnt; ++idx) {
		if (nla_put_u32(msg, UBCORE_RES_JTGRP_JETTY_VAL,
				jtgrp_val->jetty_list[idx]))
			return;

		cb->args[CB_ARGS_SART_IDX] = idx;
	}

	if (idx == jtgrp_val->jetty_cnt)
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_ATTR_RES_LAST;
}

static void ubcore_fill_res_seg(void *res_buf, struct sk_buff *msg,
				struct netlink_callback *cb)
{
	uint32_t idx = (uint32_t)cb->args[CB_ARGS_SART_IDX];
	struct ubcore_res_seg_val *seg_val = res_buf;

	if (cb->args[CB_ARGS_NEXT_TYPE] == UBCORE_RES_SEGVAL_SEG_CNT) {
		if (nla_put_u32(msg, UBCORE_RES_SEGVAL_SEG_CNT,
				seg_val->seg_cnt))
			return;

		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_SEGVAL_SEG_VAL;
	}
	for (; idx < seg_val->seg_cnt; ++idx) {
		if (nla_put(msg, UBCORE_RES_SEGVAL_SEG_VAL,
			    sizeof(struct ubcore_seg_info),
			    seg_val->seg_list + idx))
			return;

		cb->args[CB_ARGS_SART_IDX] = idx;
	}

	if (idx == seg_val->seg_cnt)
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_ATTR_RES_LAST;
}

static int ubcore_fill_res_dev_ta_cnt(void *res_buf, struct sk_buff *msg,
				      struct netlink_callback *cb)
{
	struct ubcore_res_dev_ta_val *dev_val = res_buf;

	if (cb->args[CB_ARGS_NEXT_TYPE] == UBCORE_RES_DEV_SEG_CNT) {
		if (nla_put_u32(msg, UBCORE_RES_DEV_SEG_CNT, dev_val->seg_cnt))
			return -1;

		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_DEV_JFS_CNT;
	}

	if (cb->args[CB_ARGS_NEXT_TYPE] == UBCORE_RES_DEV_JFS_CNT) {
		if (nla_put_u32(msg, UBCORE_RES_DEV_JFS_CNT, dev_val->jfs_cnt))
			return -1;

		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_DEV_JFR_CNT;
	}

	if (cb->args[CB_ARGS_NEXT_TYPE] == UBCORE_RES_DEV_JFR_CNT) {
		if (nla_put_u32(msg, UBCORE_RES_DEV_JFR_CNT, dev_val->jfr_cnt))
			return -1;

		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_DEV_JFC_CNT;
	}

	if (cb->args[CB_ARGS_NEXT_TYPE] == UBCORE_RES_DEV_JFC_CNT) {
		if (nla_put_u32(msg, UBCORE_RES_DEV_JFC_CNT, dev_val->jfc_cnt))
			return -1;

		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_DEV_JETTY_CNT;
	}

	if (cb->args[CB_ARGS_NEXT_TYPE] == UBCORE_RES_DEV_JETTY_CNT) {
		if (nla_put_u32(msg, UBCORE_RES_DEV_JETTY_CNT,
				dev_val->jetty_cnt))
			return -1;

		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_DEV_JTGRP_CNT;
	}

	if (cb->args[CB_ARGS_NEXT_TYPE] == UBCORE_RES_DEV_JTGRP_CNT) {
		if (nla_put_u32(msg, UBCORE_RES_DEV_JTGRP_CNT,
				dev_val->jetty_group_cnt))
			return -1;

		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_DEV_RC_CNT;
	}

	if (cb->args[CB_ARGS_NEXT_TYPE] == UBCORE_RES_DEV_RC_CNT) {
		if (nla_put_u32(msg, UBCORE_RES_DEV_RC_CNT, dev_val->rc_cnt))
			return -1;

		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_ATTR_RES_LAST;
	}

	return 0;
}

static int ubcore_fill_res_dev_tp_cnt(void *res_buf, struct sk_buff *msg,
				      struct netlink_callback *cb)
{
	struct ubcore_res_dev_tp_val *dev_val = res_buf;

	if (cb->args[CB_ARGS_NEXT_TYPE] == UBCORE_RES_DEV_VTP_CNT) {
		if (nla_put_u32(msg, UBCORE_RES_DEV_VTP_CNT, dev_val->vtp_cnt))
			return -1;

		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_DEV_TP_CNT;
	}

	if (cb->args[CB_ARGS_NEXT_TYPE] == UBCORE_RES_DEV_TP_CNT) {
		if (nla_put_u32(msg, UBCORE_RES_DEV_TP_CNT, dev_val->tp_cnt))
			return -1;

		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_DEV_TPG_CNT;
	}

	if (cb->args[CB_ARGS_NEXT_TYPE] == UBCORE_RES_DEV_TPG_CNT) {
		if (nla_put_u32(msg, UBCORE_RES_DEV_TPG_CNT, dev_val->tpg_cnt))
			return -1;

		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_DEV_UTP_CNT;
	}

	if (cb->args[CB_ARGS_NEXT_TYPE] == UBCORE_RES_DEV_UTP_CNT) {
		if (nla_put_u32(msg, UBCORE_RES_DEV_UTP_CNT, dev_val->utp_cnt))
			return -1;

		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_ATTR_RES_LAST;
	}

	return 0;
}

static int ubcore_fill_res(uint32_t type, void *res_buf, struct sk_buff *skb,
			   struct netlink_callback *cb)
{
	switch (type) {
	case UBCORE_RES_KEY_TPG:
		ubcore_fill_res_tpg(res_buf, skb, cb);
		break;
	case UBCORE_RES_KEY_JETTY_GROUP:
		ubcore_fill_res_jtgrp(res_buf, skb, cb);
		break;
	case UBCORE_RES_KEY_SEG:
		ubcore_fill_res_seg(res_buf, skb, cb);
		break;
	case UBCORE_RES_KEY_DEV_TA:
		ubcore_fill_res_dev_ta_cnt(res_buf, skb, cb);
		break;
	case UBCORE_RES_KEY_DEV_TP:
		ubcore_fill_res_dev_tp_cnt(res_buf, skb, cb);
		break;
	case UBCORE_RES_KEY_VTP:
		ubcore_fill_res_binary(res_buf, skb, cb, UBCORE_RES_VTP_VAL);
		break;
	case UBCORE_RES_KEY_TP:
		ubcore_fill_res_binary(res_buf, skb, cb, UBCORE_RES_TP_VAL);
		break;
	case UBCORE_RES_KEY_UTP:
		ubcore_fill_res_binary(res_buf, skb, cb, UBCORE_RES_UTP_VAL);
		break;
	case UBCORE_RES_KEY_JFS:
		ubcore_fill_res_binary(res_buf, skb, cb, UBCORE_RES_JFS_VAL);
		break;
	case UBCORE_RES_KEY_JFR:
		ubcore_fill_res_binary(res_buf, skb, cb, UBCORE_RES_JFR_VAL);
		break;
	case UBCORE_RES_KEY_JETTY:
		ubcore_fill_res_binary(res_buf, skb, cb, UBCORE_RES_JETTY_VAL);
		break;
	case UBCORE_RES_KEY_JFC:
		ubcore_fill_res_binary(res_buf, skb, cb, UBCORE_RES_JFC_VAL);
		break;
	case UBCORE_RES_KEY_RC:
		ubcore_fill_res_binary(res_buf, skb, cb, UBCORE_RES_RC_VAL);
		break;
	default:
		ubcore_log_err_rl("key type :%u no support.\n", type);
		return -1;
	}
	return 0;
}

static void ubcore_put_list_res(void *res_buf, struct sk_buff *msg,
				struct netlink_callback *cb, int cnt_type,
				int val_type)
{
	struct ubcore_res_list_val *reslist = res_buf;
	uint32_t idx = (uint32_t)cb->args[CB_ARGS_SART_IDX];

	if (nla_put_u32(msg, cnt_type, reslist->cnt))
		return;

	for (; idx < reslist->cnt; ++idx) {
		if (nla_put_u32(msg, val_type, reslist->list[idx]))
			return;

		cb->args[CB_ARGS_SART_IDX] = idx;
	}
	if (idx == reslist->cnt)
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_ATTR_RES_LAST;
}

static int ubcore_fill_list_res(uint32_t type, void *res_buf,
				struct sk_buff *skb,
				struct netlink_callback *cb)
{
	switch (type) {
	case UBCORE_RES_KEY_JETTY_GROUP:
		ubcore_put_list_res(res_buf, skb, cb,
				    UBCORE_RES_JTGRP_JETTY_CNT,
				    UBCORE_RES_JTGRP_JETTY_VAL);
		break;
	case UBCORE_RES_KEY_SEG:
		ubcore_fill_res_seg(res_buf, skb, cb);
		break;
	case UBCORE_RES_KEY_JFS:
		ubcore_put_list_res(res_buf, skb, cb, UBCORE_RES_DEV_JFS_CNT,
				    UBCORE_RES_DEV_JFS_VAL);
		break;
	case UBCORE_RES_KEY_JFR:
		ubcore_put_list_res(res_buf, skb, cb, UBCORE_RES_DEV_JFR_CNT,
				    UBCORE_RES_DEV_JFR_VAL);
		break;
	case UBCORE_RES_KEY_JETTY:
		ubcore_put_list_res(res_buf, skb, cb, UBCORE_RES_DEV_JETTY_CNT,
				    UBCORE_RES_DEV_JETTY_VAL);
		break;
	case UBCORE_RES_KEY_JFC:
		ubcore_put_list_res(res_buf, skb, cb, UBCORE_RES_DEV_JFC_CNT,
				    UBCORE_RES_DEV_JFC_VAL);
		break;
	case UBCORE_RES_KEY_RC:
		ubcore_put_list_res(res_buf, skb, cb, UBCORE_RES_DEV_RC_CNT,
				    UBCORE_RES_DEV_RC_VAL);
		break;
	case UBCORE_RES_KEY_TPG:
		ubcore_put_list_res(res_buf, skb, cb, UBCORE_RES_DEV_TPG_CNT,
				    UBCORE_RES_DEV_TPG_VAL);
		break;
	case UBCORE_RES_KEY_VTP:
		ubcore_put_list_res(res_buf, skb, cb, UBCORE_RES_DEV_VTP_CNT,
				    UBCORE_RES_DEV_VTP_VAL);
		break;
	case UBCORE_RES_KEY_TP:
		ubcore_put_list_res(res_buf, skb, cb, UBCORE_RES_DEV_TP_CNT,
				    UBCORE_RES_DEV_TP_VAL);
		break;
	case UBCORE_RES_KEY_UTP:
		ubcore_put_list_res(res_buf, skb, cb, UBCORE_RES_DEV_UTP_CNT,
				    UBCORE_RES_DEV_UTP_VAL);
		break;
	case UBCORE_RES_KEY_DEV_TA:
		ubcore_fill_res_dev_ta_cnt(res_buf, skb, cb);
		break;
	case UBCORE_RES_KEY_DEV_TP:
		ubcore_fill_res_dev_tp_cnt(res_buf, skb, cb);
		break;
	default:
		ubcore_log_err_rl("key type :%u no support.\n", type);
		return -1;
	}
	return 0;
}

static uint32_t ubcore_get_query_res_len(uint32_t type,
					 struct netlink_callback *cb)
{
	switch (type) {
	case UBCORE_RES_KEY_VTP:
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_VTP_VAL;
		return (uint32_t)sizeof(struct ubcore_res_vtp_val);
	case UBCORE_RES_KEY_TP:
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_TP_VAL;
		return (uint32_t)sizeof(struct ubcore_res_tp_val);
	case UBCORE_RES_KEY_TPG:
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_TPG_TP_CNT;
		return (uint32_t)sizeof(struct ubcore_res_tpg_val);
	case UBCORE_RES_KEY_UTP:
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_UTP_VAL;
		return (uint32_t)sizeof(struct ubcore_res_utp_val);
	case UBCORE_RES_KEY_JFS:
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_JFS_VAL;
		return (uint32_t)sizeof(struct ubcore_res_jfs_val);
	case UBCORE_RES_KEY_JFR:
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_JFR_VAL;
		return (uint32_t)sizeof(struct ubcore_res_jfr_val);
	case UBCORE_RES_KEY_JETTY:
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_JETTY_VAL;
		return (uint32_t)sizeof(struct ubcore_res_jetty_val);
	case UBCORE_RES_KEY_JETTY_GROUP:
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_JTGRP_JETTY_CNT;
		return (uint32_t)sizeof(struct ubcore_res_jetty_group_val);
	case UBCORE_RES_KEY_JFC:
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_JFC_VAL;
		return (uint32_t)sizeof(struct ubcore_res_jfc_val);
	case UBCORE_RES_KEY_RC:
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_RC_VAL;
		return (uint32_t)sizeof(struct ubcore_res_rc_val);
	case UBCORE_RES_KEY_SEG:
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_SEGVAL_SEG_CNT;
		return (uint32_t)sizeof(struct ubcore_res_seg_val);
	case UBCORE_RES_KEY_DEV_TA:
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_DEV_SEG_CNT;
		return (uint32_t)sizeof(struct ubcore_res_dev_ta_val);
	case UBCORE_RES_KEY_DEV_TP:
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_DEV_VTP_CNT;
		return (uint32_t)sizeof(struct ubcore_res_dev_tp_val);
	default:
		break;
	}
	return 0;
}

static uint32_t ubcore_get_list_res_len(uint32_t type,
					struct netlink_callback *cb)
{
	switch (type) {
	case UBCORE_RES_KEY_VTP:
	case UBCORE_RES_KEY_TP:
	case UBCORE_RES_KEY_TPG:
	case UBCORE_RES_KEY_UTP:
	case UBCORE_RES_KEY_JFS:
	case UBCORE_RES_KEY_JFR:
	case UBCORE_RES_KEY_JETTY:
	case UBCORE_RES_KEY_JETTY_GROUP:
	case UBCORE_RES_KEY_JFC:
	case UBCORE_RES_KEY_RC:
		return (uint32_t)sizeof(struct ubcore_res_list_val);
	case UBCORE_RES_KEY_SEG:
		cb->args[CB_ARGS_NEXT_TYPE] = UBCORE_RES_SEGVAL_SEG_CNT;
		return (uint32_t)sizeof(struct ubcore_res_seg_val);
	default:
		break;
	}
	return 0;
}

static void *ubcore_query_dev_info(struct ubcore_device *dev,
				   struct ubcore_cmd_query_res *arg,
				   uint32_t res_len)
{
	struct ubcore_res_key key = { 0 };
	struct ubcore_res_val val = { 0 };
	void *res_buf;
	int ret;

	res_buf = kzalloc(res_len, GFP_KERNEL);
	if (res_buf == NULL)
		return NULL;

	key.type = (uint8_t)arg->in.type;
	key.key = arg->in.key;
	key.key_ext = arg->in.key_ext;
	key.key_cnt = arg->in.key_cnt;
	val.addr = (uint64_t)res_buf;
	val.len = res_len;

	// urma only alloc memory for the struct
	// driver will alloc memory for the list pointer in the struct; urma need to vfree it later

	ret = ubcore_query_resource(dev, &key, &val);
	if (ret != 0) {
		kfree(res_buf);
		res_buf = NULL;
	}

	return res_buf;
}

#define CB_ARGS_REC_CTX 0

enum {
	UBCORE_TPID_DUMP_PHASE_HDR = 0,
	UBCORE_TPID_DUMP_PHASE_LIST,
};

/*
 * Incremental dumpit cursor. Only a small fixed-size context plus at most one
 * referenced tpid_list is kept in kernel memory at any time; one record is
 * produced per netlink message as the netlink core re-invokes dumpit until the
 * whole hash table has been traversed.
 */
struct ubcore_tpid_dump_ctx {
	struct ubcore_device *dev; /* referenced for the whole dump */
	uint8_t cmd;
	bool query_tpid;
	bool finished;
	uint64_t tpid;
	uint32_t bucket; /* current hash bucket */
	uint32_t lpos; /* index within the current bucket */
	uint32_t phase; /* current phase when streaming a tpid_list */
	uint32_t node_idx; /* node index within the current phase */
	struct ubcore_tpid_list *cur_tl; /* referenced list being streamed */
};

static void *ubcore_tpid_emit_begin(struct sk_buff *skb,
				    struct netlink_callback *cb,
				    uint8_t cmd, uint32_t rec_type)
{
	void *hdr;

	hdr = genlmsg_put(skb, NETLINK_CB(cb->skb).portid, cb->nlh->nlmsg_seq,
			  &ubcore_genl_family, NLM_F_MULTI, cmd);
	if (hdr == NULL)
		return NULL;
	if (nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_REC_TYPE, rec_type) != 0) {
		genlmsg_cancel(skb, hdr);
		return NULL;
	}
	return hdr;
}

static int ubcore_tpid_emit_list_hdr(struct sk_buff *skb,
				     struct netlink_callback *cb,
				     uint8_t cmd,
				     struct ubcore_tpid_list *tl)
{
	void *hdr;

	hdr = ubcore_tpid_emit_begin(skb, cb, cmd,
				     UBCORE_TPID_SHOW_REC_LIST_HDR);
	if (hdr == NULL)
		return -EMSGSIZE;

	mutex_lock(&tl->lock);
	if (nla_put(skb, UBCORE_TPID_SHOW_ATTR_LOCAL_EID,
		    sizeof(tl->lk.local_eid), &tl->lk.local_eid) != 0 ||
	    nla_put(skb, UBCORE_TPID_SHOW_ATTR_PEER_EID,
		    sizeof(tl->lk.peer_eid), &tl->lk.peer_eid) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_TRANS_MODE,
			(uint32_t)tl->lk.trans_mode) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_SHARE_MODE,
			(uint32_t)tl->lk.share_mode) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_TP_TYPE,
			tl->lk.tp_type) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_LINK_TYPE,
			tl->lk.link_type) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_TP_LIST_CNT, tl->cnt) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_REF_CNT,
			(uint32_t)kref_read(&tl->ref_cnt)) != 0 ||
		nla_put(skb, UBCORE_TPID_SHOW_ATTR_LOCAL_CNA,
			sizeof(tl->lk.local_cna), &tl->lk.local_cna) != 0 ||
		nla_put(skb, UBCORE_TPID_SHOW_ATTR_PEER_CNA,
			sizeof(tl->lk.peer_cna), &tl->lk.peer_cna) != 0) {
		mutex_unlock(&tl->lock);
		genlmsg_cancel(skb, hdr);
		return -EMSGSIZE;
	}
	mutex_unlock(&tl->lock);
	genlmsg_end(skb, hdr);
	return 0;
}

static int ubcore_tpid_emit_node(struct sk_buff *skb,
				 struct netlink_callback *cb,
				 uint8_t cmd, uint32_t rec_type,
				 struct ubcore_tpid_list *tl,
				 struct list_head *head, uint32_t idx)
{
	struct ubcore_tpid_list_node *e;
	uint64_t tp_handle = 0;
	uint32_t cnt = 0;
	bool found = false;
	void *hdr;

	mutex_lock(&tl->lock);
	list_for_each_entry(e, head, node) {
		if (cnt == idx) {
			tp_handle = e->tp_info.tp_handle.value;
			found = true;
			break;
		}
		cnt++;
	}
	mutex_unlock(&tl->lock);

	if (!found)
		return -ENOENT;

	hdr = ubcore_tpid_emit_begin(skb, cb, cmd, rec_type);
	if (hdr == NULL)
		return -EMSGSIZE;
	if (nla_put_u64_64bit(skb, UBCORE_TPID_SHOW_ATTR_TP_HANDLE,
			      tp_handle, UBCORE_TPID_SHOW_ATTR_UNSPEC) != 0) {
		genlmsg_cancel(skb, hdr);
		return -EMSGSIZE;
	}
	genlmsg_end(skb, hdr);
	return 0;
}

static int ubcore_tpid_emit_state(struct sk_buff *skb,
				  struct netlink_callback *cb,
				  uint8_t cmd,
				  struct ubcore_device *dev, uint64_t tpid)
{
	struct ubcore_tpid_state *state;
	void *hdr;
	uint8_t found;
	uint32_t status, ref_cnt, tx_psn;
	uint8_t alloced;

	hdr = ubcore_tpid_emit_begin(skb, cb, cmd,
				     UBCORE_TPID_SHOW_REC_TPID_STATE);
	if (hdr == NULL)
		return -EMSGSIZE;

	state = ubcore_find_get_tp_id_state_entry(dev, tpid);
	if (state != NULL) {
		mutex_lock(&state->lock);
		found = 1;
		status = (uint32_t)state->tpid_status;
		alloced = state->alloced ? 1 : 0;
		ref_cnt = (uint32_t)kref_read(&state->ref_cnt);
		tx_psn = state->tx_psn;
		mutex_unlock(&state->lock);
		ubcore_tpid_state_kref_put(state);
	} else {
		found = 0;
		status = UBCORE_TPID_MAX;
		alloced = 0;
		ref_cnt = 0;
		tx_psn = 0;
	}

	if (nla_put_u8(skb, UBCORE_TPID_SHOW_ATTR_FOUND, found) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_STATUS, status) != 0 ||
	    nla_put_u8(skb, UBCORE_TPID_SHOW_ATTR_ALLOCED, alloced) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_REF_CNT, ref_cnt) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_TX_PSN, tx_psn) != 0) {
		genlmsg_cancel(skb, hdr);
		return -EMSGSIZE;
	}
	genlmsg_end(skb, hdr);
	return 0;
}

static int ubcore_tpid_emit_reuse(struct sk_buff *skb,
				  struct netlink_callback *cb,
				  uint8_t cmd,
				  struct ubcore_tpid_reuse *reuse)
{
	void *hdr;

	hdr = ubcore_tpid_emit_begin(skb, cb, cmd,
				     UBCORE_TPID_SHOW_REC_REUSE_ENTRY);
	if (hdr == NULL)
		return -EMSGSIZE;

	mutex_lock(&reuse->lock);
	if (nla_put(skb, UBCORE_TPID_SHOW_ATTR_LOCAL_EID,
		    sizeof(reuse->rk.lk.local_eid),
		    &reuse->rk.lk.local_eid) != 0 ||
	    nla_put(skb, UBCORE_TPID_SHOW_ATTR_PEER_EID,
		    sizeof(reuse->rk.lk.peer_eid),
		    &reuse->rk.lk.peer_eid) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_TRANS_MODE,
			(uint32_t)reuse->rk.lk.trans_mode) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_SHARE_MODE,
			(uint32_t)reuse->rk.lk.share_mode) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_TP_TYPE,
			reuse->rk.lk.tp_type) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_LINK_TYPE,
			reuse->rk.lk.link_type) != 0 ||
	    nla_put_u64_64bit(skb, UBCORE_TPID_SHOW_ATTR_STAG,
			      reuse->rk.stag,
			      UBCORE_TPID_SHOW_ATTR_UNSPEC) != 0 ||
	    nla_put_u64_64bit(skb, UBCORE_TPID_SHOW_ATTR_DTAG,
			      reuse->rk.dtag,
			      UBCORE_TPID_SHOW_ATTR_UNSPEC) != 0 ||
	    nla_put_u64_64bit(skb, UBCORE_TPID_SHOW_ATTR_TP_HANDLE,
			      reuse->tp_handle.value,
			      UBCORE_TPID_SHOW_ATTR_UNSPEC) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_REUSE_STATE,
			(uint32_t)reuse->reuse_state) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_REF_CNT,
			(uint32_t)kref_read(&reuse->ref_cnt)) != 0 ||
	    nla_put_s32(skb, UBCORE_TPID_SHOW_ATTR_USE_CNT,
			atomic_read(&reuse->use_cnt)) != 0 ||
	    nla_put_u64_64bit(skb, UBCORE_TPID_SHOW_ATTR_PEER_TP_HANDLE,
			      reuse->peer_tp_handle.value,
			      UBCORE_TPID_SHOW_ATTR_UNSPEC) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_TX_PSN,
			reuse->tx_psn) != 0 ||
	    nla_put_u8(skb, UBCORE_TPID_SHOW_ATTR_IS_REF,
			reuse->is_ref ? 1 : 0) != 0 ||
	    nla_put(skb, UBCORE_TPID_SHOW_ATTR_LOCAL_CNA,
			sizeof(reuse->rk.lk.local_cna), &reuse->rk.lk.local_cna) != 0 ||
	    nla_put(skb, UBCORE_TPID_SHOW_ATTR_PEER_CNA,
			sizeof(reuse->rk.lk.peer_cna), &reuse->rk.lk.peer_cna) != 0) {
		mutex_unlock(&reuse->lock);
		ubcore_tpid_reuse_kref_put(reuse);
		genlmsg_cancel(skb, hdr);
		return -EMSGSIZE;
	}
	mutex_unlock(&reuse->lock);
	ubcore_tpid_reuse_kref_put(reuse);
	genlmsg_end(skb, hdr);
	return 0;
}

/* Find and reference the (bucket, lpos) tpid_list, advancing the cursor. */
static struct ubcore_tpid_list *ubcore_tpid_dump_find_list(
	struct ubcore_tpid_dump_ctx *ctx)
{
	struct ubcore_hash_table *ht = &ctx->dev->ht[UBCORE_HT_TPID_LIST];
	struct ubcore_tpid_list *tl;
	struct ubcore_tpid_list *found = NULL;
	uint32_t bucket = ctx->bucket;
	uint32_t pos = ctx->lpos;

	spin_lock(&ht->lock);
	if (ht->head == NULL) {
		spin_unlock(&ht->lock);
		return NULL;
	}
	while (bucket < ht->p.size) {
		uint32_t cnt = 0;

		hlist_for_each_entry(tl, &ht->head[bucket], hnode) {
			if (cnt == pos) {
				found = tl;
				break;
			}
			cnt++;
		}
		if (found != NULL)
			break;
		bucket++;
		pos = 0;
	}
	if (found != NULL) {
		ubcore_tpid_list_get(found);
		ctx->bucket = bucket;
		ctx->lpos = pos;
	}
	spin_unlock(&ht->lock);
	return found;
}

/* Stream the next tpid_reuse entry, one per dumpit call. */
static int ubcore_tpid_dump_reuse(struct sk_buff *skb,
				  struct netlink_callback *cb,
				  struct ubcore_tpid_dump_ctx *ctx)
{
	struct ubcore_hash_table *ht = &ctx->dev->ht[UBCORE_HT_TPID_REUSE];
	struct ubcore_tpid_reuse *reuse;
	struct ubcore_tpid_reuse *found = NULL;
	uint32_t bucket = ctx->bucket;
	uint32_t pos = ctx->lpos;

	spin_lock(&ht->lock);
	if (ht->head != NULL) {
		while (bucket < ht->p.size) {
			uint32_t cnt = 0;

			hlist_for_each_entry(reuse, &ht->head[bucket], hnode) {
				if (cnt == pos) {
					found = reuse;
					kref_get(&found->ref_cnt);
					break;
				}
				cnt++;
			}
			if (found != NULL)
				break;
			bucket++;
			pos = 0;
		}
	}
	spin_unlock(&ht->lock);
	if (found == NULL) {
		ctx->finished = true;
		return 0;
	}

	/* Do not use reuse's lock here; other paths can
	 * deadlock with ht->lock held. */
	if (ubcore_tpid_emit_reuse(skb, cb, ctx->cmd, found) != 0) {
		/* skb full: keep cursor, retry this entry on next call */
		return (int)skb->len;
	}
	ctx->bucket = bucket;
	ctx->lpos = pos + 1;
	return (int)skb->len;
}

/* Stream the next tpid_list record (header or one node), one per dumpit call. */
static int ubcore_tpid_dump_list(struct sk_buff *skb,
				 struct netlink_callback *cb,
				 struct ubcore_tpid_dump_ctx *ctx)
{
	struct ubcore_tpid_list *tl;

	if (ctx->query_tpid) {
		if (ubcore_tpid_emit_state(skb, cb, ctx->cmd,
					   ctx->dev, ctx->tpid) != 0)
			/* skb full: retry on next call */
			return (int)skb->len;
		ctx->finished = true;
		return (int)skb->len;
	}

	while (true) {
		if (ctx->cur_tl == NULL) {
			tl = ubcore_tpid_dump_find_list(ctx);
			if (tl == NULL) {
				ctx->finished = true;
				return 0;
			}
			ctx->cur_tl = tl;
			ctx->phase = UBCORE_TPID_DUMP_PHASE_HDR;
			ctx->node_idx = 0;
		}
		tl = ctx->cur_tl;

		if (ctx->phase == UBCORE_TPID_DUMP_PHASE_HDR) {
			if (ubcore_tpid_emit_list_hdr(skb, cb, ctx->cmd, tl) != 0)
				/* skb full: keep HDR phase, retry next call */
				return (int)skb->len;
			ctx->phase = UBCORE_TPID_DUMP_PHASE_LIST;
			ctx->node_idx = 0;
			return (int)skb->len;
		}

		/* UBCORE_TPID_DUMP_PHASE_LIST */
		if (ctx->phase == UBCORE_TPID_DUMP_PHASE_LIST &&
			ctx->node_idx < tl->cnt) {
			int r = ubcore_tpid_emit_node(
				skb, cb, ctx->cmd,
				UBCORE_TPID_SHOW_REC_TP_LIST,
				tl, &tl->create_list,
				ctx->node_idx);
			if (r == -EMSGSIZE)
				/* skb full: keep idx, retry */
				return (int)skb->len;
			if (r == 0) {
				ctx->node_idx++;
				return (int)skb->len;
			}
		}
		ubcore_tpid_list_kref_put(tl);
		ctx->cur_tl = NULL;
		ctx->lpos++;
	}
}

static int ubcore_tpid_show_common_dump(struct sk_buff *skb,
					struct netlink_callback *cb)
{
	struct ubcore_tpid_dump_ctx *ctx =
		(struct ubcore_tpid_dump_ctx *)cb->args[CB_ARGS_REC_CTX];

	if (ctx == NULL || ctx->finished)
		return 0;

	if (ctx->cmd == UBCORE_CMD_SHOW_TPID_REUSE)
		return ubcore_tpid_dump_reuse(skb, cb, ctx);

	return ubcore_tpid_dump_list(skb, cb, ctx);
}

static int ubcore_tpid_show_common_done(struct netlink_callback *cb)
{
	struct ubcore_tpid_dump_ctx *ctx =
		(struct ubcore_tpid_dump_ctx *)cb->args[CB_ARGS_REC_CTX];

	if (ctx != NULL) {
		if (ctx->cur_tl != NULL)
			ubcore_tpid_list_kref_put(ctx->cur_tl);
		if (ctx->dev != NULL)
			ubcore_put_device(ctx->dev);
		kfree(ctx);
	}
	cb->args[CB_ARGS_REC_CTX] = 0;
	return 0;
}

int ubcore_show_tpid_list_start(struct netlink_callback *cb)
{
	struct nlattr **attrs = genl_dumpit_info(cb)->info.attrs;
	struct ubcore_tpid_dump_ctx *ctx;
	struct ubcore_device *dev;

	if (!attrs[UBCORE_ATTR_DEV_NAME]) {
		ubcore_log_err_rl("dev name attr is missing.\n");
		return -EINVAL;
	}

	dev = ubcore_find_device_with_name(
		(const char *)nla_data(attrs[UBCORE_ATTR_DEV_NAME]));
	if (dev == NULL) {
		ubcore_log_err_rl("find dev failed, dev_name: %s.\n",
			       (const char *)nla_data(attrs[UBCORE_ATTR_DEV_NAME]));
		return -EINVAL;
	}

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (ctx == NULL) {
		ubcore_put_device(dev);
		return -ENOMEM;
	}
	ctx->dev = dev; /* released in done */
	ctx->cmd = UBCORE_CMD_SHOW_TPID_LIST;
	ctx->query_tpid = attrs[UBCORE_ATTR_TPID_QUERY_FLAG] &&
			  nla_get_u8(attrs[UBCORE_ATTR_TPID_QUERY_FLAG]) != 0;
	if (ctx->query_tpid && !attrs[UBCORE_ATTR_TPID]) {
		ubcore_log_err_rl("tpid attr is missing.\n");
		ubcore_put_device(dev);
		kfree(ctx);
		return -EINVAL;
	}
	ctx->tpid = ctx->query_tpid ? nla_get_u64(attrs[UBCORE_ATTR_TPID]) : 0;

	cb->args[CB_ARGS_REC_CTX] = (long)ctx;
	return 0;
}

int ubcore_show_tpid_list_dump(struct sk_buff *skb, struct netlink_callback *cb)
{
	return ubcore_tpid_show_common_dump(skb, cb);
}

int ubcore_show_tpid_list_done(struct netlink_callback *cb)
{
	return ubcore_tpid_show_common_done(cb);
}

int ubcore_show_tpid_reuse_start(struct netlink_callback *cb)
{
	struct nlattr **attrs = genl_dumpit_info(cb)->info.attrs;
	struct ubcore_tpid_dump_ctx *ctx;
	struct ubcore_device *dev;

	if (!attrs[UBCORE_ATTR_DEV_NAME]) {
		ubcore_log_err_rl("dev name attr is missing.\n");
		return -EINVAL;
	}

	dev = ubcore_find_device_with_name(
		(const char *)nla_data(attrs[UBCORE_ATTR_DEV_NAME]));
	if (dev == NULL) {
		ubcore_log_err_rl("find dev failed, dev_name: %s.\n",
			       (const char *)nla_data(attrs[UBCORE_ATTR_DEV_NAME]));
		return -EINVAL;
	}

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (ctx == NULL) {
		ubcore_put_device(dev);
		return -ENOMEM;
	}
	ctx->dev = dev; /* released in done */
	ctx->cmd = UBCORE_CMD_SHOW_TPID_REUSE;

	cb->args[CB_ARGS_REC_CTX] = (long)ctx;
	return 0;
}

int ubcore_show_tpid_reuse_dump(struct sk_buff *skb, struct netlink_callback *cb)
{
	return ubcore_tpid_show_common_dump(skb, cb);
}

int ubcore_show_tpid_reuse_done(struct netlink_callback *cb)
{
	return ubcore_tpid_show_common_done(cb);
}

int ubcore_query_res_start(struct netlink_callback *cb)
{
	struct ubcore_cmd_query_res arg = { 0 };
	struct ubcore_device *dev;
	uint32_t res_len;
	void *res_buf;

	struct nlattr **attrs = genl_dumpit_info(cb)->info.attrs;

	if (!attrs[UBCORE_ATTR_DEV_NAME] ||
		!attrs[UBCORE_ATTR_TOOL_QUERY_KEY] ||
		!attrs[UBCORE_ATTR_TOOL_QUERY_KEY_TYPE])
		return -EINVAL;

	(void)strscpy(arg.in.dev_name, (char *)nla_data(attrs[UBCORE_ATTR_DEV_NAME]),
			UBCORE_MAX_DEV_NAME);
	arg.in.key = nla_get_u32(attrs[UBCORE_ATTR_TOOL_QUERY_KEY]);
	arg.in.type = nla_get_u32(attrs[UBCORE_ATTR_TOOL_QUERY_KEY_TYPE]);

	if (attrs[UBCORE_ATTR_TOOL_QUERY_KEY_EXT])
		arg.in.key_ext = nla_get_u32(attrs[UBCORE_ATTR_TOOL_QUERY_KEY_EXT]);
	if (attrs[UBCORE_ATTR_TOOL_QUERY_KEY_CNT])
		arg.in.key_cnt = nla_get_u32(attrs[UBCORE_ATTR_TOOL_QUERY_KEY_CNT]);

	if (arg.in.key_cnt == 0)
		res_len = ubcore_get_list_res_len((uint32_t)arg.in.type, cb);
	else
		res_len = ubcore_get_query_res_len((uint32_t)arg.in.type, cb);
	if (res_len == 0) {
		ubcore_log_err_rl(
			"Failed to check res len, type: %u, res_len: %u.\n",
			(uint32_t)arg.in.type, res_len);
		return -EINVAL;
	}
	dev = ubcore_find_device_with_name(arg.in.dev_name);
	if (dev == NULL) {
		ubcore_log_err_rl("find dev failed, arg_in: %s.\n",
			       arg.in.dev_name);
		return -EINVAL;
	}

	if (arg.in.type == (uint32_t)UBCORE_RES_KEY_VTP &&
	    dev->attr.virtualization == true) {
		ubcore_log_warn_rl(
			"UE device do not support query VTP, dev: %s, type: %u.\n",
			dev->dev_name, arg.in.type);
		ubcore_put_device(dev);
		return -EINVAL;
	}

	res_buf = ubcore_query_dev_info(dev, &arg, res_len);
	if (!res_buf) {
		ubcore_put_device(dev);
		ubcore_log_err_rl("Failed to query res by arg\n");
		return -1;
	}
	ubcore_put_device(dev);
	cb->args[CB_ARGS_DEV_BUF] = (long)res_buf;
	cb->args[CB_ARGS_CMD_TYPE] = (long)arg.in.type;
	cb->args[CB_ARGS_SART_IDX] = 0;
	cb->args[CB_ARGS_BUF_LEN] = res_len;
	cb->args[CB_ARGS_KEY_CNT] = arg.in.key_cnt;
	return 0;
}

static int ubcore_list_res_done(struct netlink_callback *cb)
{
	uint32_t type = (uint32_t)(unsigned long)cb->args[CB_ARGS_CMD_TYPE];
	void *res_buf = (void *)cb->args[CB_ARGS_DEV_BUF];
	struct ubcore_res_seg_val *seg_val;
	struct ubcore_res_list_val *list_val;

	switch (type) {
	case UBCORE_RES_KEY_JFS:
	case UBCORE_RES_KEY_JFR:
	case UBCORE_RES_KEY_JETTY:
	case UBCORE_RES_KEY_JFC:
	case UBCORE_RES_KEY_RC:
	case UBCORE_RES_KEY_JETTY_GROUP:
	case UBCORE_RES_KEY_VTP:
	case UBCORE_RES_KEY_TP:
	case UBCORE_RES_KEY_TPG:
	case UBCORE_RES_KEY_UTP:
		list_val = res_buf;
		vfree(list_val->list);
		break;
	case UBCORE_RES_KEY_SEG:
		seg_val = res_buf;
		vfree(seg_val->seg_list);
		break;
	default:
		break;
	}
	kfree(res_buf);

	return 0;
}

int ubcore_query_res_done(struct netlink_callback *cb)
{
	uint32_t type = (uint32_t)(unsigned long)cb->args[CB_ARGS_CMD_TYPE];
	void *res_buf = (void *)cb->args[CB_ARGS_DEV_BUF];
	struct ubcore_res_jetty_group_val *jtgrp_val;
	struct ubcore_res_seg_val *seg_val;
	struct ubcore_res_tpg_val *tpg_val;

	if (cb->args[CB_ARGS_KEY_CNT] == 0)
		return ubcore_list_res_done(cb);

	switch (type) {
	case UBCORE_RES_KEY_TPG:
		tpg_val = res_buf;
		vfree(tpg_val->tp_list);
		break;
	case UBCORE_RES_KEY_JETTY_GROUP:
		jtgrp_val = res_buf;
		vfree(jtgrp_val->jetty_list);
		break;
	case UBCORE_RES_KEY_SEG:
		seg_val = res_buf;
		vfree(seg_val->seg_list);
		break;
	default:
		break;
	}
	kfree(res_buf);

	return 0;
}

int ubcore_query_res_dump(struct sk_buff *skb, struct netlink_callback *cb)
{
	uint32_t type = (uint32_t)cb->args[CB_ARGS_CMD_TYPE];
	void *res_buf = (void *)cb->args[CB_ARGS_DEV_BUF];
	void *hdr;
	int ret;

	if (cb->args[CB_ARGS_NEXT_TYPE] == UBCORE_ATTR_RES_LAST)
		return 0;

	hdr = genlmsg_put(skb, NETLINK_CB(cb->skb).portid, cb->nlh->nlmsg_seq,
			  &ubcore_genl_family, NLM_F_MULTI,
			  UBCORE_CMD_QUERY_RES);
	if (!hdr)
		return 0;

	if (cb->args[CB_ARGS_KEY_CNT] == 0)
		ret = ubcore_fill_list_res(type, res_buf, skb, cb);
	else
		ret = ubcore_fill_res(type, res_buf, skb, cb);
	if (ret < 0)
		genlmsg_cancel(skb, hdr);
	else
		genlmsg_end(skb, hdr);

	return (int)skb->len;
}

static void ubcore_free_eid_ctx(struct ubcore_update_eid_ctx *ctx)
{
	bool free_req = true;

	if (ctx->net)
		put_net(ctx->net);
	if (ctx->dev)
		ubcore_put_device(ctx->dev);
	if (ctx->s) {
		kfree(ctx->s->resp);
		ctx->s->resp = NULL;
		free_req = ubcore_release_msg_session_req(ctx->s, ctx->req_msg);
		ubcore_destroy_msg_session(ctx->s);
	}
	if (free_req)
		kfree(ctx->req_msg);
	ctx->req_msg = NULL;
	kfree(ctx);
	ubcore_log_info_rl("updata eid done");
}

static int ubcore_dump_eid_ret(struct sk_buff *skb, struct netlink_callback *cb,
			       enum ubcore_cmd cmd_type)
{
	struct ubcore_update_eid_ctx *ctx =
		(struct ubcore_update_eid_ctx *)cb->args[0];
	void *hdr;
	int ret;

	hdr = genlmsg_put(skb, NETLINK_CB(cb->skb).portid, cb->nlh->nlmsg_seq,
			  &ubcore_genl_family, NLM_F_MULTI, (uint8_t)cmd_type);
	if (!hdr)
		return -ENOMEM;
	ret = ubcore_update_uvs_eid_ret(ctx);
	if (nla_put_s32(skb, UBCORE_UPDATE_EID_RET, ret))
		genlmsg_cancel(skb, hdr);
	else
		genlmsg_end(skb, hdr);

	return ret;
}

int ubcore_add_eid_dump(struct sk_buff *skb, struct netlink_callback *cb)
{
	return ubcore_dump_eid_ret(skb, cb, UBCORE_CMD_ADD_EID);
}

int ubcore_delete_eid_dump(struct sk_buff *skb, struct netlink_callback *cb)
{
	return ubcore_dump_eid_ret(skb, cb, UBCORE_CMD_DEL_EID);
}

int ubcore_delete_eid_done(struct netlink_callback *cb)
{
	struct ubcore_update_eid_ctx *ctx =
		(struct ubcore_update_eid_ctx *)cb->args[0];

	ubcore_free_eid_ctx(ctx);
	return 0;
}

int ubcore_add_eid_done(struct netlink_callback *cb)
{
	struct ubcore_update_eid_ctx *ctx =
		(struct ubcore_update_eid_ctx *)cb->args[0];

	ubcore_free_eid_ctx(ctx);
	return 0;
}

int ubcore_delete_eid_start(struct netlink_callback *cb)
{
	return ubcore_update_ueid(cb, UBCORE_MSG_DEALLOC_EID);
}

int ubcore_add_eid_start(struct netlink_callback *cb)
{
	return ubcore_update_ueid(cb, UBCORE_MSG_ALLOC_EID);
}

int ubcore_perf_start_ops(struct sk_buff *skb, struct genl_info *info)
{
	ubcore_perf_start();
	return 0;
}

int ubcore_perf_stop_ops(struct sk_buff *skb, struct genl_info *info)
{
	ubcore_perf_stop();
	return 0;
}

int ubcore_perf_show_ops(struct sk_buff *skb, struct genl_info *info)
{
	struct ubcore_latency_stat *stat;
	struct sk_buff *msg;
	void *hdr;
	int ret;

	stat = vzalloc(sizeof(*stat));
	if (stat == NULL)
		return -ENOMEM;

	ubcore_perf_dump_info(stat);

	msg = genlmsg_new(nla_total_size(sizeof(*stat)), GFP_KERNEL);
	if (msg == NULL) {
		vfree(stat);
		return -ENOMEM;
	}

	hdr = genlmsg_put_reply(msg, info, &ubcore_genl_family, 0,
				UBCORE_CMD_PERF_SHOW);
	if (hdr == NULL) {
		nlmsg_free(msg);
		vfree(stat);
		return -ENOMEM;
	}

	ret = nla_put(msg, UBCORE_ATTR_PERF_STAT, sizeof(*stat), stat);
	if (ret != 0) {
		genlmsg_cancel(msg, hdr);
		nlmsg_free(msg);
		vfree(stat);
		return ret;
	}

	genlmsg_end(msg, hdr);
	vfree(stat);
	return genlmsg_reply(msg, info);
}

#define CB_ARGS_H2D_CTX 0

struct ubcore_h2d_genl_ctx {
	uint32_t npu_id;
	char dev_name[UBCORE_MAX_DEV_NAME];
	uint32_t type;
	uint32_t key;
	uint32_t key_ext;
	uint32_t key_cnt;
	uint64_t tpid;
	bool query_tpid;
	void *res_buf;
	uint32_t res_len;
	uint32_t res_idx;
	bool res_count_sent;
	bool res_finished;
	/* H2D tpid list / reuse batch streaming */
	struct ubcore_h2d_hdp_tpid_list_cursor list_cursor;
	struct ubcore_h2d_hdp_tpid_reuse_cursor reuse_cursor;
	uint32_t res_off;	/* byte offset of the current item in res_buf */
	uint32_t res_subidx;	/* handle index inside the current list item */
	bool item_hdr_sent;	/* LIST_HDR of the current item already sent */
	struct ubcore_h2d_hdp_tpid_state_resp tpid_state;
};

static int ubcore_h2d_start_common(struct netlink_callback *cb, bool need_dev,
				   bool need_key, bool allow_tpid)
{
	const struct genl_dumpit_info *dump_info = genl_dumpit_info(cb);
	struct nlattr **attrs;
	struct ubcore_h2d_genl_ctx *ctx;

	if (dump_info == NULL)
		return -EINVAL;

	attrs = dump_info->info.attrs;
	if (attrs == NULL || attrs[UBCORE_ATTR_NPU_ID] == NULL)
		return -EINVAL;
	if (need_dev && attrs[UBCORE_ATTR_DEV_NAME] == NULL)
		return -EINVAL;
	if (need_key && (attrs[UBCORE_ATTR_TOOL_QUERY_KEY] == NULL ||
			 attrs[UBCORE_ATTR_TOOL_QUERY_KEY_TYPE] == NULL))
		return -EINVAL;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (ctx == NULL)
		return -ENOMEM;

	ctx->npu_id = nla_get_u32(attrs[UBCORE_ATTR_NPU_ID]);
	if (need_dev) {
		(void)strscpy(ctx->dev_name,
			      (const char *)nla_data(attrs[UBCORE_ATTR_DEV_NAME]),
			      sizeof(ctx->dev_name));
	}

	if (need_key) {
		ctx->key = nla_get_u32(attrs[UBCORE_ATTR_TOOL_QUERY_KEY]);
		ctx->type = nla_get_u32(attrs[UBCORE_ATTR_TOOL_QUERY_KEY_TYPE]);
		if (attrs[UBCORE_ATTR_TOOL_QUERY_KEY_EXT] != NULL)
			ctx->key_ext = nla_get_u32(
				attrs[UBCORE_ATTR_TOOL_QUERY_KEY_EXT]);
		if (attrs[UBCORE_ATTR_TOOL_QUERY_KEY_CNT] != NULL)
			ctx->key_cnt = nla_get_u32(
				attrs[UBCORE_ATTR_TOOL_QUERY_KEY_CNT]);
	}

	if (allow_tpid) {
		if (attrs[UBCORE_ATTR_TPID_QUERY_FLAG] != NULL)
			ctx->query_tpid = nla_get_u8(
				attrs[UBCORE_ATTR_TPID_QUERY_FLAG]) != 0;
		if (attrs[UBCORE_ATTR_TPID] != NULL)
			ctx->tpid = nla_get_u64(attrs[UBCORE_ATTR_TPID]);
		if (ctx->query_tpid && attrs[UBCORE_ATTR_TPID] == NULL) {
			kfree(ctx);
			return -EINVAL;
		}
	}

	cb->args[CB_ARGS_H2D_CTX] = (long)ctx;
	return 0;
}

static bool ubcore_h2d_query_res_supported(uint32_t type)
{
	switch (type) {
	case UBCORE_RES_KEY_JFC:
	case UBCORE_RES_KEY_JFS:
	case UBCORE_RES_KEY_JFR:
	case UBCORE_RES_KEY_JETTY:
	case UBCORE_RES_KEY_RC:
		return true;
	default:
		return false;
	}
}

static uint32_t ubcore_h2d_query_res_val_len(uint32_t type)
{
	switch (type) {
	case UBCORE_RES_KEY_JFC:
		return (uint32_t)sizeof(struct ubcore_res_jfc_val);
	case UBCORE_RES_KEY_JFS:
		return (uint32_t)sizeof(struct ubcore_res_jfs_val);
	case UBCORE_RES_KEY_JFR:
		return (uint32_t)sizeof(struct ubcore_res_jfr_val);
	case UBCORE_RES_KEY_JETTY:
		return (uint32_t)sizeof(struct ubcore_res_jetty_val);
	case UBCORE_RES_KEY_RC:
		return (uint32_t)sizeof(struct ubcore_res_rc_val);
	default:
		return 0;
	}
}

static int ubcore_h2d_query_res_attrs(uint32_t type, bool list,
				      int *cnt_attr, int *val_attr)
{
	switch (type) {
	case UBCORE_RES_KEY_JFC:
		*cnt_attr = UBCORE_RES_DEV_JFC_CNT;
		*val_attr = list ? UBCORE_RES_DEV_JFC_VAL :
				   UBCORE_RES_JFC_VAL;
		break;
	case UBCORE_RES_KEY_JFS:
		*cnt_attr = UBCORE_RES_DEV_JFS_CNT;
		*val_attr = list ? UBCORE_RES_DEV_JFS_VAL :
				   UBCORE_RES_JFS_VAL;
		break;
	case UBCORE_RES_KEY_JFR:
		*cnt_attr = UBCORE_RES_DEV_JFR_CNT;
		*val_attr = list ? UBCORE_RES_DEV_JFR_VAL :
				   UBCORE_RES_JFR_VAL;
		break;
	case UBCORE_RES_KEY_JETTY:
		*cnt_attr = UBCORE_RES_DEV_JETTY_CNT;
		*val_attr = list ? UBCORE_RES_DEV_JETTY_VAL :
				   UBCORE_RES_JETTY_VAL;
		break;
	case UBCORE_RES_KEY_RC:
		*cnt_attr = UBCORE_RES_DEV_RC_CNT;
		*val_attr = list ? UBCORE_RES_DEV_RC_VAL :
				   UBCORE_RES_RC_VAL;
		break;
	default:
		return -EOPNOTSUPP;
	}

	return 0;
}

static int ubcore_h2d_query_res_prepare(struct ubcore_h2d_genl_ctx *ctx)
{
	struct ubcore_cmd_query_res arg = { 0 };
	struct ubcore_res_list_val *list;
	void *res_buf;
	uint32_t data_len = 0;
	uint32_t res_len;
	int ret;

	if (ctx->key_cnt > 1 || ctx->key_ext != 0)
		return -EINVAL;

	if (ctx->type < UBCORE_RES_KEY_VTP ||
	    ctx->type > UBCORE_RES_KEY_DEV_TP)
		return -EINVAL;
	if (!ubcore_h2d_query_res_supported(ctx->type))
		return -EOPNOTSUPP;

	if (ctx->key_cnt == 0) {
		res_len = (uint32_t)sizeof(struct ubcore_res_list_val);
	} else {
		res_len = ubcore_h2d_query_res_val_len(ctx->type);
		if (res_len == 0)
			return -EOPNOTSUPP;
	}

	/*
	 * Compatibility adapter: the H2D helper still takes the command
	 * struct.  It can switch to ubcore_h2d_query_key once that API is
	 * frozen, without changing the netlink attributes or dump code.
	 */
	arg.in.type = ctx->type;
	arg.in.key = ctx->key;
	arg.in.key_ext = ctx->key_ext;
	arg.in.key_cnt = ctx->key_cnt;
	(void)strscpy(arg.in.dev_name, ctx->dev_name,
		      sizeof(arg.in.dev_name));

	res_buf = ubcore_h2d_query_npu_res(ctx->npu_id, &arg, res_len,
					   &data_len);
	if (IS_ERR(res_buf))
		return (int)PTR_ERR(res_buf);
	if (res_buf == NULL)
		return -EIO;

	if (ctx->key_cnt == 0) {
		list = res_buf;
		if (data_len < (uint32_t)sizeof(*list) ||
		    list->cnt > (data_len - (uint32_t)sizeof(*list)) /
				(uint32_t)sizeof(uint32_t)) {
			ret = -EPROTO;
			goto free_res;
		}
	} else if (data_len != res_len) {
		ret = -EPROTO;
		goto free_res;
	}

	ctx->res_buf = res_buf;
	ctx->res_len = data_len;
	ctx->res_idx = 0;
	ctx->res_count_sent = false;
	ctx->res_finished = false;
	return 0;

free_res:
	kvfree(res_buf);
	return ret;
}

int ubcore_h2d_query_res_start(struct netlink_callback *cb)
{
	struct ubcore_h2d_genl_ctx *ctx;
	int ret;

	ret = ubcore_h2d_start_common(cb, true, true, false);
	if (ret != 0)
		return ret;

	ctx = (struct ubcore_h2d_genl_ctx *)cb->args[CB_ARGS_H2D_CTX];
	ret = ubcore_h2d_query_res_prepare(ctx);
	if (ret != 0) {
		cb->args[CB_ARGS_H2D_CTX] = 0;
		kfree(ctx);
	}

	return ret;
}

int ubcore_h2d_query_res_dump(struct sk_buff *skb, struct netlink_callback *cb)
{
	struct ubcore_h2d_genl_ctx *ctx =
		(struct ubcore_h2d_genl_ctx *)cb->args[CB_ARGS_H2D_CTX];
	struct ubcore_res_list_val *list;
	uint32_t *ids;
	bool cnt_written = false;
	int cnt_attr;
	int val_attr;
	void *hdr;
	int ret;

	if (ctx == NULL || ctx->res_buf == NULL || ctx->res_finished)
		return 0;

	hdr = genlmsg_put(skb, NETLINK_CB(cb->skb).portid,
			  cb->nlh->nlmsg_seq, &ubcore_genl_family,
			  NLM_F_MULTI, UBCORE_CMD_H2D_QUERY_RES);
	if (hdr == NULL)
		return 0;

	ret = ubcore_h2d_query_res_attrs(ctx->type, ctx->key_cnt == 0,
					 &cnt_attr, &val_attr);
	if (ret != 0)
		goto cancel;

	if (ctx->key_cnt == 0) {
		list = ctx->res_buf;
		ids = (uint32_t *)((uint8_t *)ctx->res_buf + sizeof(*list));
		if (!ctx->res_count_sent) {
			if (nla_put_u32(skb, cnt_attr, list->cnt) != 0)
				goto cancel;
			ctx->res_count_sent = true;
			cnt_written = true;
		}
		while (ctx->res_idx < list->cnt) {
			if (nla_put_u32(skb, val_attr, ids[ctx->res_idx]) != 0)
				goto cancel;
			ctx->res_idx++;
		}
		ctx->res_finished = true;
	} else {
		if (nla_put(skb, val_attr, (int)ctx->res_len,
			    ctx->res_buf) != 0)
			goto cancel;
		ctx->res_finished = true;
	}

	genlmsg_end(skb, hdr);
	return (int)skb->len;

cancel:
	if (cnt_written)
		ctx->res_count_sent = false;
	genlmsg_cancel(skb, hdr);
	return (int)skb->len;
}

int ubcore_h2d_query_res_done(struct netlink_callback *cb)
{
	struct ubcore_h2d_genl_ctx *ctx =
		(struct ubcore_h2d_genl_ctx *)cb->args[CB_ARGS_H2D_CTX];

	if (ctx != NULL) {
		kvfree(ctx->res_buf);
		kfree(ctx);
	}
	cb->args[CB_ARGS_H2D_CTX] = 0;
	return 0;
}

/*
 * H2D TPID list / state / reuse dump
 *
 * The NPU-side ubcore serves the tpid hash tables in cursor-addressed
 * batches over the H2D write channel: one ubcore_h2d_query_tpid_list()
 * call returns a batch of packed tpid_list items plus the cursor of the
 * next batch, ubcore_h2d_query_tpid_reuse() does the same for the reuse
 * table.  Each batch is validated once on arrival and then streamed
 * record by record, using the same netlink record format as the local
 * device dump so one tool can parse both.
 */

static int ubcore_h2d_tpid_emit_list_hdr(struct sk_buff *skb,
					  struct netlink_callback *cb,
					  uint8_t cmd,
					  const struct ubcore_h2d_hdp_tpid_list_item *item)
{
	const struct ubcore_h2d_hdp_tpid_list_key *key = &item->hdr.key;
	void *hdr;

	hdr = ubcore_tpid_emit_begin(skb, cb, cmd,
				     UBCORE_TPID_SHOW_REC_LIST_HDR);
	if (hdr == NULL)
		return -EMSGSIZE;

	if (nla_put(skb, UBCORE_TPID_SHOW_ATTR_LOCAL_EID,
		    sizeof(key->local_eid), key->local_eid) != 0 ||
	    nla_put(skb, UBCORE_TPID_SHOW_ATTR_PEER_EID,
		    sizeof(key->peer_eid), key->peer_eid) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_TRANS_MODE,
			key->trans_mode) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_SHARE_MODE,
			key->share_mode) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_TP_TYPE,
			key->tp_type) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_LINK_TYPE,
			key->link_type) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_TP_LIST_CNT,
			item->tp_cnt) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_REF_CNT,
			item->hdr.ref_cnt) != 0 ||
	    nla_put(skb, UBCORE_TPID_SHOW_ATTR_LOCAL_CNA,
		    sizeof(key->local_cna), key->local_cna) != 0 ||
	    nla_put(skb, UBCORE_TPID_SHOW_ATTR_PEER_CNA,
		    sizeof(key->peer_cna), key->peer_cna) != 0) {
		genlmsg_cancel(skb, hdr);
		return -EMSGSIZE;
	}

	genlmsg_end(skb, hdr);
	return 0;
}

static int ubcore_h2d_tpid_emit_node(struct sk_buff *skb,
				     struct netlink_callback *cb,
				     uint8_t cmd, uint64_t tp_handle)
{
	void *hdr;

	hdr = ubcore_tpid_emit_begin(skb, cb, cmd,
				     UBCORE_TPID_SHOW_REC_TP_LIST);
	if (hdr == NULL)
		return -EMSGSIZE;

	if (nla_put_u64_64bit(skb, UBCORE_TPID_SHOW_ATTR_TP_HANDLE,
			      tp_handle, UBCORE_TPID_SHOW_ATTR_UNSPEC) != 0) {
		genlmsg_cancel(skb, hdr);
		return -EMSGSIZE;
	}

	genlmsg_end(skb, hdr);
	return 0;
}

static int ubcore_h2d_tpid_emit_state(struct sk_buff *skb,
				       struct netlink_callback *cb,
				       uint8_t cmd,
				       const struct ubcore_h2d_hdp_tpid_state_resp *state)
{
	void *hdr;

	hdr = ubcore_tpid_emit_begin(skb, cb, cmd,
				     UBCORE_TPID_SHOW_REC_TPID_STATE);
	if (hdr == NULL)
		return -EMSGSIZE;

	if (nla_put_u8(skb, UBCORE_TPID_SHOW_ATTR_FOUND, state->found) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_STATUS,
			state->status) != 0 ||
	    nla_put_u8(skb, UBCORE_TPID_SHOW_ATTR_ALLOCED,
		       state->alloced != 0) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_REF_CNT,
			state->ref_cnt) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_TX_PSN,
			state->tx_psn) != 0) {
		genlmsg_cancel(skb, hdr);
		return -EMSGSIZE;
	}

	genlmsg_end(skb, hdr);
	return 0;
}

static int ubcore_h2d_tpid_emit_reuse(struct sk_buff *skb,
				       struct netlink_callback *cb,
				       uint8_t cmd,
				       const struct ubcore_h2d_hdp_tpid_reuse_item *item)
{
	const struct ubcore_h2d_hdp_tpid_list_key *key = &item->key.lk;
	void *hdr;

	hdr = ubcore_tpid_emit_begin(skb, cb, cmd,
				     UBCORE_TPID_SHOW_REC_REUSE_ENTRY);
	if (hdr == NULL)
		return -EMSGSIZE;

	if (nla_put(skb, UBCORE_TPID_SHOW_ATTR_LOCAL_EID,
		    sizeof(key->local_eid), key->local_eid) != 0 ||
	    nla_put(skb, UBCORE_TPID_SHOW_ATTR_PEER_EID,
		    sizeof(key->peer_eid), key->peer_eid) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_TRANS_MODE,
			key->trans_mode) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_SHARE_MODE,
			key->share_mode) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_TP_TYPE,
			key->tp_type) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_LINK_TYPE,
			key->link_type) != 0 ||
	    nla_put_u64_64bit(skb, UBCORE_TPID_SHOW_ATTR_STAG, item->key.stag,
			      UBCORE_TPID_SHOW_ATTR_UNSPEC) != 0 ||
	    nla_put_u64_64bit(skb, UBCORE_TPID_SHOW_ATTR_DTAG, item->key.dtag,
			      UBCORE_TPID_SHOW_ATTR_UNSPEC) != 0 ||
	    nla_put_u64_64bit(skb, UBCORE_TPID_SHOW_ATTR_TP_HANDLE,
			      item->tp_handle,
			      UBCORE_TPID_SHOW_ATTR_UNSPEC) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_REUSE_STATE,
			item->reuse_state) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_REF_CNT,
			item->ref_cnt) != 0 ||
	    nla_put_s32(skb, UBCORE_TPID_SHOW_ATTR_USE_CNT,
			(int32_t)item->use_cnt) != 0 ||
	    nla_put_u64_64bit(skb, UBCORE_TPID_SHOW_ATTR_PEER_TP_HANDLE,
			      item->peer_tp_handle,
			      UBCORE_TPID_SHOW_ATTR_UNSPEC) != 0 ||
	    nla_put_u32(skb, UBCORE_TPID_SHOW_ATTR_TX_PSN,
			item->tx_psn) != 0 ||
	    nla_put_u8(skb, UBCORE_TPID_SHOW_ATTR_IS_REF, item->is_ref) != 0 ||
	    nla_put(skb, UBCORE_TPID_SHOW_ATTR_LOCAL_CNA,
		    sizeof(key->local_cna), key->local_cna) != 0 ||
	    nla_put(skb, UBCORE_TPID_SHOW_ATTR_PEER_CNA,
		    sizeof(key->peer_cna), key->peer_cna) != 0) {
		genlmsg_cancel(skb, hdr);
		return -EMSGSIZE;
	}

	genlmsg_end(skb, hdr);
	return 0;
}

/* Check the packed tpid_list items of one batch against its length. */
static int ubcore_h2d_tpid_list_batch_valid(const void *buf, uint32_t len)
{
	const struct ubcore_h2d_hdp_tpid_list_resp *resp = buf;
	uint64_t item_hdr = (uint64_t)offsetof(
		struct ubcore_h2d_hdp_tpid_list_item, tp_handles);
	uint64_t off = (uint64_t)offsetof(
		struct ubcore_h2d_hdp_tpid_list_resp, data);
	uint32_t i;

	if (len < (uint32_t)sizeof(*resp))
		return -EPROTO;

	for (i = 0; i < resp->cnt; i++) {
		const struct ubcore_h2d_hdp_tpid_list_item *item;
		uint64_t item_len;

		if (off + item_hdr > (uint64_t)len)
			return -EPROTO;
		item = (const struct ubcore_h2d_hdp_tpid_list_item *)
			((const uint8_t *)buf + off);
		item_len = item_hdr +
			(uint64_t)item->tp_cnt * (uint64_t)sizeof(uint64_t);
		if (off + item_len > (uint64_t)len)
			return -EPROTO;
		off += item_len;
	}
	return 0;
}

/* Check the fixed-size tpid_reuse items of one batch against its length. */
static int ubcore_h2d_tpid_reuse_batch_valid(const void *buf, uint32_t len)
{
	const struct ubcore_h2d_hdp_tpid_reuse_resp *resp = buf;
	uint64_t data_len;

	if (len < (uint32_t)sizeof(*resp))
		return -EPROTO;

	data_len = (uint64_t)resp->cnt *
		(uint64_t)sizeof(struct ubcore_h2d_hdp_tpid_reuse_item);
	if (data_len > (uint64_t)len - (uint64_t)sizeof(*resp))
		return -EPROTO;
	return 0;
}

/*
 * Fetch the next tpid list batch into ctx->res_buf.  An empty batch means
 * the device has nothing (more) to serve: mark the whole dump finished so
 * a broken cursor can never spin the dump forever.
 */
static int ubcore_h2d_tpid_list_fetch(struct ubcore_h2d_genl_ctx *ctx)
{
	struct ubcore_h2d_hdp_tpid_list_resp *resp;
	uint32_t data_len = 0;
	void *buf;
	int ret;

	buf = ubcore_h2d_query_tpid_list(ctx->npu_id, ctx->dev_name,
		&ctx->list_cursor, &data_len);
	if (IS_ERR(buf))
		return (int)PTR_ERR(buf);
	if (buf == NULL)
		return -EIO;

	ret = ubcore_h2d_tpid_list_batch_valid(buf, data_len);
	if (ret != 0) {
		kvfree(buf);
		return ret;
	}

	resp = buf;
	if (resp->cnt == 0) {
		kvfree(buf);
		ctx->list_cursor.finished = 1;
		ctx->res_finished = true;
		return 0;
	}

	ctx->res_buf = buf;
	ctx->res_len = data_len;
	ctx->res_idx = 0;
	ctx->res_off = (uint32_t)offsetof(
		struct ubcore_h2d_hdp_tpid_list_resp, data);
	ctx->res_subidx = 0;
	ctx->item_hdr_sent = false;
	ctx->list_cursor = resp->next_cursor;
	return 0;
}

/* Fetch the next tpid reuse batch into ctx->res_buf. */
static int ubcore_h2d_tpid_reuse_fetch(struct ubcore_h2d_genl_ctx *ctx)
{
	struct ubcore_h2d_hdp_tpid_reuse_resp *resp;
	uint32_t data_len = 0;
	void *buf;
	int ret;

	buf = ubcore_h2d_query_tpid_reuse(ctx->npu_id, ctx->dev_name,
		&ctx->reuse_cursor, &data_len);
	if (IS_ERR(buf))
		return (int)PTR_ERR(buf);
	if (buf == NULL)
		return -EIO;

	ret = ubcore_h2d_tpid_reuse_batch_valid(buf, data_len);
	if (ret != 0) {
		kvfree(buf);
		return ret;
	}

	resp = buf;
	if (resp->cnt == 0) {
		kvfree(buf);
		ctx->reuse_cursor.finished = 1;
		ctx->res_finished = true;
		return 0;
	}

	ctx->res_buf = buf;
	ctx->res_len = data_len;
	ctx->res_idx = 0;
	ctx->res_off = (uint32_t)offsetof(
		struct ubcore_h2d_hdp_tpid_reuse_resp, data);
	ctx->reuse_cursor = resp->next_cursor;
	return 0;
}

int ubcore_h2d_show_tpid_list_start(struct netlink_callback *cb)
{
	struct ubcore_h2d_genl_ctx *ctx;
	int ret;

	ret = ubcore_h2d_start_common(cb, true, false, true);
	if (ret != 0)
		return ret;

	ctx = (struct ubcore_h2d_genl_ctx *)cb->args[CB_ARGS_H2D_CTX];
	if (ctx->query_tpid) {
		/* single tpid state query: fetch now, the dump only emits */
		ret = ubcore_h2d_query_tpid_state(ctx->npu_id, ctx->dev_name,
			ctx->tpid, &ctx->tpid_state);
	} else {
		/* fetch the first batch, the dump keeps pulling the rest */
		ret = ubcore_h2d_tpid_list_fetch(ctx);
	}

	if (ret != 0) {
		cb->args[CB_ARGS_H2D_CTX] = 0;
		kfree(ctx);
	}
	return ret;
}

int ubcore_h2d_show_tpid_list_dump(struct sk_buff *skb,
				   struct netlink_callback *cb)
{
	struct ubcore_h2d_genl_ctx *ctx =
		(struct ubcore_h2d_genl_ctx *)cb->args[CB_ARGS_H2D_CTX];
	const struct ubcore_h2d_hdp_tpid_list_resp *resp;
	const struct ubcore_h2d_hdp_tpid_list_item *item;
	int ret;

	if (ctx == NULL || ctx->res_finished)
		return 0;

	if (ctx->query_tpid) {
		if (ubcore_h2d_tpid_emit_state(skb, cb,
			UBCORE_CMD_H2D_SHOW_TPID_LIST,
			&ctx->tpid_state) != 0)
			/* skb full: retry on the next call */
			return (int)skb->len;
		ctx->res_finished = true;
		return (int)skb->len;
	}

	while (!ctx->res_finished) {
		if (ctx->res_buf == NULL) {
			ret = ubcore_h2d_tpid_list_fetch(ctx);
			if (ret != 0)
				return ret;
			if (ctx->res_finished)
				break;	/* empty tail batch */
		}

		resp = ctx->res_buf;
		item = (const struct ubcore_h2d_hdp_tpid_list_item *)
			((const uint8_t *)ctx->res_buf + ctx->res_off);

		if (!ctx->item_hdr_sent) {
			if (ubcore_h2d_tpid_emit_list_hdr(skb, cb,
				UBCORE_CMD_H2D_SHOW_TPID_LIST,
				item) != 0)
				/* skb full: keep position, retry next call */
				return (int)skb->len;
			ctx->item_hdr_sent = true;
		}

		if (ctx->res_subidx < item->tp_cnt) {
			if (ubcore_h2d_tpid_emit_node(skb, cb,
				UBCORE_CMD_H2D_SHOW_TPID_LIST,
				item->tp_handles[ctx->res_subidx]) != 0)
				/* skb full: keep index, retry next call */
				return (int)skb->len;
			ctx->res_subidx++;
			continue;
		}

		/* the current list is done: move to the next one */
		ctx->res_idx++;
		ctx->res_off += (uint32_t)offsetof(
			struct ubcore_h2d_hdp_tpid_list_item, tp_handles) +
			item->tp_cnt * (uint32_t)sizeof(uint64_t);
		ctx->res_subidx = 0;
		ctx->item_hdr_sent = false;

		if (ctx->res_idx >= resp->cnt) {
			kvfree(ctx->res_buf);
			ctx->res_buf = NULL;
			if (ctx->list_cursor.finished)
				ctx->res_finished = true;
		}
	}

	return (int)skb->len;
}

int ubcore_h2d_show_tpid_list_done(struct netlink_callback *cb)
{
	struct ubcore_h2d_genl_ctx *ctx =
		(struct ubcore_h2d_genl_ctx *)cb->args[CB_ARGS_H2D_CTX];

	if (ctx != NULL) {
		kvfree(ctx->res_buf);
		kfree(ctx);
	}
	cb->args[CB_ARGS_H2D_CTX] = 0;
	return 0;
}

int ubcore_h2d_show_tpid_reuse_start(struct netlink_callback *cb)
{
	struct ubcore_h2d_genl_ctx *ctx;
	int ret;

	ret = ubcore_h2d_start_common(cb, true, false, false);
	if (ret != 0)
		return ret;

	ctx = (struct ubcore_h2d_genl_ctx *)cb->args[CB_ARGS_H2D_CTX];
	ret = ubcore_h2d_tpid_reuse_fetch(ctx);
	if (ret != 0) {
		cb->args[CB_ARGS_H2D_CTX] = 0;
		kfree(ctx);
	}
	return ret;
}

int ubcore_h2d_show_tpid_reuse_dump(struct sk_buff *skb,
				    struct netlink_callback *cb)
{
	struct ubcore_h2d_genl_ctx *ctx =
		(struct ubcore_h2d_genl_ctx *)cb->args[CB_ARGS_H2D_CTX];
	const struct ubcore_h2d_hdp_tpid_reuse_resp *resp;
	const struct ubcore_h2d_hdp_tpid_reuse_item *item;
	int ret;

	if (ctx == NULL || ctx->res_finished)
		return 0;

	while (!ctx->res_finished) {
		if (ctx->res_buf == NULL) {
			ret = ubcore_h2d_tpid_reuse_fetch(ctx);
			if (ret != 0)
				return ret;
			if (ctx->res_finished)
				break;	/* empty tail batch */
		}

		resp = ctx->res_buf;
		item = (const struct ubcore_h2d_hdp_tpid_reuse_item *)
			((const uint8_t *)ctx->res_buf + ctx->res_off);

		if (ubcore_h2d_tpid_emit_reuse(skb, cb,
			UBCORE_CMD_H2D_SHOW_TPID_REUSE,
			item) != 0)
			/* skb full: keep position, retry next call */
			return (int)skb->len;

		ctx->res_idx++;
		ctx->res_off += (uint32_t)sizeof(*item);

		if (ctx->res_idx >= resp->cnt) {
			kvfree(ctx->res_buf);
			ctx->res_buf = NULL;
			if (ctx->reuse_cursor.finished)
				ctx->res_finished = true;
		}
	}

	return (int)skb->len;
}

int ubcore_h2d_show_tpid_reuse_done(struct netlink_callback *cb)
{
	struct ubcore_h2d_genl_ctx *ctx =
		(struct ubcore_h2d_genl_ctx *)cb->args[CB_ARGS_H2D_CTX];

	if (ctx != NULL) {
		kvfree(ctx->res_buf);
		kfree(ctx);
	}
	cb->args[CB_ARGS_H2D_CTX] = 0;
	return 0;
}

int ubcore_h2d_set_log_level_ops(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr **attrs;
	uint32_t npu_id;
	uint32_t level;

	(void)skb;
	if (info == NULL || info->attrs == NULL)
		return -EINVAL;

	attrs = info->attrs;
	if (attrs[UBCORE_ATTR_NPU_ID] == NULL ||
	    attrs[UBCORE_ATTR_LOG_LEVEL] == NULL)
		return -EINVAL;

	npu_id = nla_get_u32(attrs[UBCORE_ATTR_NPU_ID]);
	level = nla_get_u32(attrs[UBCORE_ATTR_LOG_LEVEL]);
	if (level >= UBCORE_LOG_LEVEL_MAX)
		return -EINVAL;

	return ubcore_h2d_set_log_level(npu_id, level);
}

int ubcore_h2d_set_ratelimit_burst_ops(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr **attrs;
	uint32_t npu_id;
	uint32_t burst;

	(void)skb;
	if (info == NULL || info->attrs == NULL)
		return -EINVAL;

	attrs = info->attrs;
	if (attrs[UBCORE_ATTR_NPU_ID] == NULL ||
	    attrs[UBCORE_ATTR_RATELIMIT_BURST] == NULL)
		return -EINVAL;

	npu_id = nla_get_u32(attrs[UBCORE_ATTR_NPU_ID]);
	burst = nla_get_u32(attrs[UBCORE_ATTR_RATELIMIT_BURST]);
	/* burst is later stored into an int field of ratelimit_state, cap the
	 * uint to S32_MAX to keep the int conversion non-negative.
	 */
	if (burst > (uint32_t)S32_MAX)
		return -EINVAL;

	return ubcore_h2d_set_ratelimit_burst(npu_id, burst);
}
