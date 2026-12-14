// SPDX-License-Identifier: GPL-2.0+
/*
 * Copyright (c) 2025-2026 HiSilicon Technologies Co., Ltd. All rights reserved.
 *
 */

#include <ub/ubase/ubase_comm_dev.h>

#include "ubase_cmd.h"
#include "ubase_timing.h"
#include "ubase_proxy.h"

int ubase_handle_ue_isolated_notify_event(void *dev, void *data, u32 len)
{
	struct ubase_isolated_notify_cmd *cmd = data;
	struct ubase_ue_node *ue_pos;
	struct ubase_dev *udev = dev;
	u16 bus_ue_id;

	if (len != sizeof(*cmd)) {
		ubase_err(udev,
			  "mbx ue isolated notify event len error, len = %u, expect = %lu.\n",
			  len, sizeof(*cmd));
		return -EINVAL;
	}

	mutex_lock(&udev->ue_list_lock);
	bus_ue_id = le16_to_cpu(cmd->bus_ue_id);
	list_for_each_entry(ue_pos, &udev->ue_list, list) {
		if (ue_pos->bus_ue_id != bus_ue_id)
			continue;

		ue_pos->isolated = cmd->status;
		mutex_unlock(&udev->ue_list_lock);
		ubase_info(udev, "update ue(%u) isolated status to %u.\n",
			   bus_ue_id, cmd->status);

		return 0;
	}

	mutex_unlock(&udev->ue_list_lock);
	ubase_warn(udev, "recv unknown bus ue(%u) isolated status event.\n",
		   bus_ue_id);

	return -ENXIO;
}

int ubase_handle_self_isolated_notify_event(void *dev, void *data, u32 len)
{
	struct ubase_self_isolated_notify_cmd *cmd = data;
	struct ubase_dev *udev = dev;
	struct ub_entity *ue;

	if (len != sizeof(*cmd)) {
		ubase_err(udev,
			  "ue isolated notify len error, len = %u, expect = %lu.\n",
			  len, sizeof(*cmd));
		return -EINVAL;
	}

	ue = container_of(udev->dev, struct ub_entity, dev);
	if (cmd->status) {
		set_bit(UBASE_STATE_CMD_ISOLATED_B, &udev->state_bits);
		ubase_info(udev, "ue%u's cmdq enters the isolated state.\n",
			   ue->entity_idx);
	} else {
		clear_bit(UBASE_STATE_CMD_ISOLATED_B, &udev->state_bits);
		ubase_info(udev, "ue%u's cmdq exits the isolated state.\n",
			   ue->entity_idx);
	}

	return 0;
}

int ubase_init_ue_isolated_state(struct ubase_dev *udev)
{
	ubase_update_ue_isolated_state(udev);
	return 0;
}

int ubase_update_ue_isolated_state(struct ubase_dev *udev)
{
#define BITMAP_MAX_LEN 160U
#define BITMAP_LEN 32U

	struct ubase_query_ue_isolated_state_cmd resp = {0};
	struct ubase_ue_node *ue_node;
	struct ubase_cmd_buf in, out;
	unsigned long new_bitmap;
	u32 offset, idx, shift;
	int ret;

	if (!ubase_dev_mbx_proxy_supported(udev))
		return -EOPNOTSUPP;

	__ubase_fill_inout_buf(&in, UBASE_OPC_QUERY_UE_ISOLATED_STATE, true,
			       0, NULL);
	__ubase_fill_inout_buf(&out, UBASE_OPC_QUERY_UE_ISOLATED_STATE, true,
			       sizeof(resp), &resp);
	ret = __ubase_cmd_send_inout(udev, &in, &out);
	if (ret) {
		ubase_err(udev,
			  "failed to query mbx ue isolate state, ret = %d.\n",
			  ret);
		return ret;
	}

	mutex_lock(&udev->ue_list_lock);
	list_for_each_entry(ue_node, &udev->ue_list, list) {
		if (ue_node->bus_ue_id < le16_to_cpu(resp.first_bus_ue_id))
			continue;

		offset = ue_node->bus_ue_id - le16_to_cpu(resp.first_bus_ue_id);
		if (offset >= BITMAP_MAX_LEN)
			continue;

		idx = offset / BITMAP_LEN;
		shift = offset % BITMAP_LEN;
		new_bitmap = le32_to_cpu(resp.bitmap[idx]);
		if (test_bit(shift, &new_bitmap))
			ue_node->isolated = 1;
		else
			ue_node->isolated = 0;
	}
	mutex_unlock(&udev->ue_list_lock);

	return 0;
}

int ubase_ue_req_ctx_buf(struct ubase_dev *udev)
{
	struct ubase_proxy_set_ctx_va_cmd req = {0};
	struct ubase_cmd_buf in;
	int ret;
	u16 i;

	__ubase_fill_inout_buf(&in, UBASE_OPC_SET_CTX_VA_REQ, false, sizeof(req),
			       &req);

	for (i = 0; i < UBASE_CTX_VA_TYPE_NUM; i++) {
		req.ctx_type = cpu_to_le16(i);
		ret = __ubase_cmd_send_in(udev, &in);
		if (ret) {
			ubase_err(udev,
				  "failed to set ctx va buf, ctx_type = %u, ret = %d.\n",
				  i, ret);
			return ret;
		}

		if (!wait_for_completion_timeout(&udev->ctx_status.ctx_va_done,
						 msecs_to_jiffies(UBASE_WAIT_PROXY_RESP_TIME))) {
			ubase_err(udev,
				  "wait ctx va resp timeout, ctx_type = %u.\n",
				  i);
			return -ETIMEDOUT;
		}

		if (udev->ctx_status.ctx_ret) {
			ubase_err(udev,
				  "failed to set ctx buf to hw, ctx_type = %u, ctx_ret = %d.\n",
				  i, udev->ctx_status.ctx_ret);
			return -EIO;
		}
	}

	return 0;
}

int ubase_handle_ue_ctx_va_resp(void *dev, void *data, u32 len)
{
	struct ubase_proxy_set_ctx_va_cmd *cmd = data;
	struct ubase_dev *udev = dev;
	u16 ctx_type;

	if (len != sizeof(*cmd)) {
		dev_err_ratelimited(udev->dev,
				    "ubase handle ctx va event msg len(%u) error, except len = %zu.\n",
				    len, sizeof(*cmd));
		return -EINVAL;
	}

	ctx_type = le16_to_cpu(cmd->ctx_type);
	if (ctx_type >= UBASE_CTX_VA_TYPE_NUM) {
		dev_err_ratelimited(udev->dev,
				    "ubase handle ctx va event ctx type(%u) error.\n",
				    ctx_type);
		return -EINVAL;
	}

	udev->ctx_status.ctx_ret = cmd->result;
	complete(&udev->ctx_status.ctx_va_done);

	return 0;
}

static void ubase_update_ue_cmdq_ratelimit_record(struct ubase_ue_node *ue_node,
						  u8 status)
{
	struct ubase_cmdq_ratelimit_stats *record;
	u64 idx, total;

	record = &ue_node->cmdq_ratelimit_stats;
	if (status)
		record->limited_cnt++;
	else
		record->unlimited_cnt++;

	total = record->limited_cnt + record->unlimited_cnt;
	idx = (total - 1) % UBASE_CMDQ_RATELIMIT_STAT_MAX_NUM;
	record->stats[idx].limited = status;
	record->stats[idx].time = ktime_get_real_seconds();
}

static int ubase_record_ue_cmdq_ratelimit_state(struct ubase_dev *udev,
						u16 bus_ue_id, u8 status)
{
	struct ubase_ue_node *ue_pos;

	mutex_lock(&udev->ue_list_lock);
	list_for_each_entry(ue_pos, &udev->ue_list, list) {
		if (ue_pos->bus_ue_id != bus_ue_id)
			continue;

		ubase_update_ue_cmdq_ratelimit_record(ue_pos, status);
		mutex_unlock(&udev->ue_list_lock);
		ubase_info(udev,
			   "update ue(%u) cmdq ratelimit status to %u.\n",
			   bus_ue_id, status);
		return 0;
	}

	mutex_unlock(&udev->ue_list_lock);
	ubase_warn(udev, "recv unknown ue(%u) cmdq ratelimit event.\n",
		   bus_ue_id);

	return -ENXIO;
}

int ubase_handle_ue_cmdq_ratelimit_notify(void *dev, void *data, u32 len)
{
	struct ubase_cmdq_ratelimit_cmd *cmd = data;
	struct ubase_dev *udev = dev;
	u16 bus_ue_id;

	if (len < sizeof(*cmd)) {
		ubase_err(udev,
			  "cmdq ratelimit notify len error, len = %u, expect = %lu.\n",
			  len, sizeof(*cmd));
		return -EINVAL;
	}

	bus_ue_id = le16_to_cpu(cmd->bus_ue_id);
	return ubase_record_ue_cmdq_ratelimit_state(udev, bus_ue_id,
						    cmd->status);
}

int ubase_query_ue_cmdq_ratelimit_state(struct ubase_dev *udev, u16 bus_ue_id,
					u8 *status)
{
	struct ubase_cmdq_ratelimit_cmd resp = {0};
	struct ubase_cmdq_ratelimit_cmd req = {0};
	struct ubase_cmd_buf in, out;
	int ret;

	req.bus_ue_id = cpu_to_le16(bus_ue_id);
	__ubase_fill_inout_buf(&in, UBASE_OPC_UE_CMDQ_RATELIMIT, true,
			       sizeof(req), &req);
	__ubase_fill_inout_buf(&out, UBASE_OPC_UE_CMDQ_RATELIMIT, true,
			       sizeof(resp), &resp);
	ret = __ubase_cmd_send_inout(udev, &in, &out);
	if (ret) {
		ubase_err(udev,
			  "failed to query ue(%u) cmdq ratelimit state, ret = %d.\n",
			  bus_ue_id, ret);
		return ret;
	}

	*status = resp.status;
	return 0;
}

int ubase_update_ue_cmdq_ratelimit_state(struct ubase_dev *udev, u16 bus_ue_id)
{
	u8 status;
	int ret;

	if (!ubase_dev_mbx_proxy_supported(udev))
		return 0;

	ret = ubase_query_ue_cmdq_ratelimit_state(udev, bus_ue_id, &status);
	if (ret)
		return ret;

	if (!status)
		return 0;

	return ubase_record_ue_cmdq_ratelimit_state(udev, bus_ue_id, status);
}
