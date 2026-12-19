// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D query implementation
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note:
 * History: 2026-11-03: Create file
 */

#include <linux/errno.h>
#include <linux/err.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/vmalloc.h>
#include <ub/urma/ubcore_uapi.h>

#include "ubcore_log.h"
#include "ubcore_priv.h"
#include "ubcore_connect_adapter.h"
#include "ubcore_tp.h"
#include "ubcore_h2d.h"
#include "ubcore_h2d_types.h"
#include "ubcore_h2d_query.h"

// UBCORE_H2D_TPID_LIST_MAX_DATA_LEN <= UBCORE_H2D_MAX_WRITE_DATA_LEN
// UBCORE_H2D_TPID_REUSE_MAX_DATA_LEN <= UBCORE_H2D_MAX_WRITE_DATA_LEN
#define UBCORE_H2D_QUERY_RES_MAX_DATA_LEN UBCORE_H2D_MAX_WRITE_DATA_LEN
#define UBCORE_H2D_TPID_LIST_MAX_DATA_LEN (256U * 1024U)
#define UBCORE_H2D_TPID_REUSE_MAX_DATA_LEN (64U * 1024U)

static void ubcore_h2d_copy_dev_name(char dst[UBCORE_MAX_DEV_NAME],
	const char src[UBCORE_MAX_DEV_NAME])
{
	(void)memcpy(dst, src, UBCORE_MAX_DEV_NAME);
	dst[UBCORE_MAX_DEV_NAME - 1] = '\0';
}

/* ---------- set_log_level ---------- */

int ubcore_h2d_set_log_level(uint32_t npu_id, uint32_t level)
{
	struct ubcore_h2d_hdp_set_log_level_req req = {0};
	struct ubcore_h2d_context *ctx;
	union ubcore_eid remote_eid;
	uint32_t resp_len;
	int ret;

	ctx = ubcore_h2d_get_context_by_npu(npu_id, &remote_eid);
	if (ctx == NULL) {
		ubcore_log_err_rl("Failed to find h2d ctx of npu: %u.\n", npu_id);
		return -ENODEV;
	}

	req.level = level;

	/* no response body: only the status travels back, resp_len reads 0 */
	ret = ubcore_h2d_normal_sync_send(ctx, &remote_eid,
		UBCORE_H2D_HDP_MSG_SET_LOG_LEVEL_REQ, &req,
		(uint32_t)sizeof(req), NULL, 0, &resp_len);

	ubcore_h2d_put_context(ctx);
	return ret;
}

static int ubcore_h2d_set_log_level_handler(struct ubcore_h2d_context *ctx,
	const struct ubcore_h2d_hdp_base_header *hdr,
	const union ubcore_eid *src_eid, const void *payload, uint32_t payload_len)
{
	const struct ubcore_h2d_hdp_set_log_level_req *req = payload;

	if (payload_len < (uint32_t)sizeof(*req))
		return -EINVAL;

	if (req->level >= UBCORE_LOG_LEVEL_MAX)
		return -EINVAL;
	g_ubcore_log_level = req->level;
	ubcore_log_info_rl("h2d set log level to %u.\n", req->level);

	return ubcore_h2d_send_response(ctx, src_eid,
		UBCORE_H2D_HDP_MSG_RESP, hdr->msn, 0,
		UBCORE_H2D_STATUS_OK, NULL, 0);
}

/* ---------- query resource ---------- */

static const struct ubcore_h2d_opt g_ubcore_h2d_set_log_level_opt = {
	.msg_type = UBCORE_H2D_HDP_MSG_SET_LOG_LEVEL_REQ,
	.min_len = sizeof(struct ubcore_h2d_hdp_set_log_level_req),
	.max_len = sizeof(struct ubcore_h2d_hdp_set_log_level_req),
	.handler = ubcore_h2d_set_log_level_handler,
};

int ubcore_h2d_set_log_level_register_opt(void)
{
	return ubcore_h2d_register_opt(&g_ubcore_h2d_set_log_level_opt);
}

void ubcore_h2d_set_log_level_unregister_opt(void)
{
	ubcore_h2d_unregister_opt(UBCORE_H2D_HDP_MSG_SET_LOG_LEVEL_REQ);
}

/* ---------- set_ratelimit_burst ---------- */
int ubcore_h2d_set_ratelimit_burst(uint32_t npu_id, uint32_t burst)
{
	struct ubcore_h2d_hdp_set_ratelimit_burst_req req = {0};
	struct ubcore_h2d_context *ctx;
	union ubcore_eid remote_eid;
	uint32_t resp_len;
	int ret;

	ctx = ubcore_h2d_get_context_by_npu(npu_id, &remote_eid);
	if (ctx == NULL) {
		ubcore_log_err_rl("Failed to find h2d ctx of npu: %u.\n", npu_id);
		return -ENODEV;
	}

	req.burst = burst;

	/* no response body: only the status travels back, resp_len reads 0 */
	ret = ubcore_h2d_normal_sync_send(ctx, &remote_eid,
		UBCORE_H2D_HDP_MSG_SET_RATELIMIT_BURST_REQ, &req,
		(uint32_t)sizeof(req), NULL, 0, &resp_len);

	ubcore_h2d_put_context(ctx);
	return ret;
}

static int ubcore_h2d_set_ratelimit_burst_handler(struct ubcore_h2d_context *ctx,
		  const struct ubcore_h2d_hdp_base_header *hdr,
		  const union ubcore_eid *src_eid, const void *payload, uint32_t payload_len)
{
	const struct ubcore_h2d_hdp_set_ratelimit_burst_req *req = payload;

	if (payload_len < (uint32_t)sizeof(*req))
		return -EINVAL;

	/* burst is later stored into an int field of ratelimit_state, cap the
	 * uint to S32_MAX to keep the int conversion non-negative.
	 */
	if (req->burst > (uint32_t)S32_MAX)
		return -EINVAL;
	WRITE_ONCE(ubcore_ratelimit_burst, req->burst);
	ubcore_log_info_rl("h2d set ratelimit burst to %u.\n", req->burst);

	return ubcore_h2d_send_response(ctx, src_eid,
		UBCORE_H2D_HDP_MSG_SET_RATELIMIT_BURST_RESP, hdr->msn, 0,
		UBCORE_H2D_STATUS_OK, NULL, 0);
}

static const struct ubcore_h2d_opt g_ubcore_h2d_set_ratelimit_burst_opt = {
	.msg_type = UBCORE_H2D_HDP_MSG_SET_RATELIMIT_BURST_REQ,
	.min_len = sizeof(struct ubcore_h2d_hdp_set_ratelimit_burst_req),
	.max_len = sizeof(struct ubcore_h2d_hdp_set_ratelimit_burst_req),
	.handler = ubcore_h2d_set_ratelimit_burst_handler,
};

int ubcore_h2d_set_ratelimit_burst_register_opt(void)
{
	return ubcore_h2d_register_opt(&g_ubcore_h2d_set_ratelimit_burst_opt);
}

void ubcore_h2d_set_ratelimit_burst_unregister_opt(void)
{
	ubcore_h2d_unregister_opt(UBCORE_H2D_HDP_MSG_SET_RATELIMIT_BURST_REQ);
}

/* ---------- npu res query ---------- */
static bool ubcore_h2d_need_huge_sync_send(uint32_t type, uint32_t key_cnt)
{
	/* key_cnt == 0, query_resource result is larger than send bytes*/
	return key_cnt == 0;
}

/* need to flatten the res_val to array, which is the array pointer*/
static bool ubcore_h2d_res_array_loc(uint32_t type, uint32_t key_cnt, void *val,
				     const void **array, uint32_t *array_cnt,
				     uint32_t *element_size, uint32_t *ptr_offset)
{
	struct ubcore_res_list_val *list_val = val;
	struct ubcore_res_seg_val *seg_val = val;
	struct ubcore_res_tpg_val *tpg_val = val;
	struct ubcore_res_jetty_group_val *jetty_group_val = val;

	*array = NULL;
	*array_cnt = 0;
	*element_size = 0;
	*ptr_offset = 0;

	if (key_cnt == 0) {
		if (type == UBCORE_RES_KEY_SEG) {
			*array = seg_val->seg_list;
			*array_cnt = seg_val->seg_cnt;
			*element_size = (uint32_t)sizeof(*seg_val->seg_list);
			*ptr_offset = (uint32_t)offsetof(struct ubcore_res_seg_val, seg_list);
		} else {
			*array = list_val->list;
			*array_cnt = list_val->cnt;
			*element_size = (uint32_t)sizeof(*list_val->list);
			*ptr_offset = (uint32_t)offsetof(struct ubcore_res_list_val, list);
		}
		return true;
	}

	switch (type) {
	case UBCORE_RES_KEY_TPG:
		*array = tpg_val->tp_list;
		*array_cnt = tpg_val->tp_cnt;
		*element_size = (uint32_t)sizeof(*tpg_val->tp_list);
		*ptr_offset = (uint32_t)offsetof(struct ubcore_res_tpg_val, tp_list);
		break;
	case UBCORE_RES_KEY_JETTY_GROUP:
		*array = jetty_group_val->jetty_list;
		*array_cnt = jetty_group_val->jetty_cnt;
		*element_size = (uint32_t)sizeof(*jetty_group_val->jetty_list);
		*ptr_offset = (uint32_t)offsetof(
			struct ubcore_res_jetty_group_val, jetty_list);
		break;
	case UBCORE_RES_KEY_SEG:
		*array = seg_val->seg_list;
		*array_cnt = seg_val->seg_cnt;
		*element_size = (uint32_t)sizeof(*seg_val->seg_list);
		*ptr_offset = (uint32_t)offsetof(struct ubcore_res_seg_val, seg_list);
		break;
	default:
		/* flat val: the raw struct bytes travel alone */
		return false;
	}
	return true;
}

static bool ubcore_h2d_query_res_valid(uint32_t type, uint32_t key_cnt)
{
	if (type < UBCORE_RES_KEY_VTP || type > UBCORE_RES_KEY_DEV_TP)
		return false;
	if (key_cnt == 0)
		return type != UBCORE_RES_KEY_DEV_TA && type != UBCORE_RES_KEY_DEV_TP;
	return true;
}

/*
 * The exact result struct size the driver writes into the res_val buffer of
 * this (type, key_cnt) query form: the device side driver fills the typed
 * struct (and allocates the trailing list array) regardless of val->len, so
 * the request res_len must match it exactly. 0 = the form has no struct.
 */
static uint32_t ubcore_h2d_query_res_expected_len(uint32_t type, uint32_t key_cnt)
{
	if (key_cnt == 0) {
		if (type == UBCORE_RES_KEY_SEG)
			return (uint32_t)sizeof(struct ubcore_res_seg_val);
		/* every other list query writes struct ubcore_res_list_val */
		return (uint32_t)sizeof(struct ubcore_res_list_val);
	}

	switch (type) {
	case UBCORE_RES_KEY_VTP:
		return (uint32_t)sizeof(struct ubcore_res_vtp_val);
	case UBCORE_RES_KEY_TP:
		return (uint32_t)sizeof(struct ubcore_res_tp_val);
	case UBCORE_RES_KEY_TPG:
		return (uint32_t)sizeof(struct ubcore_res_tpg_val);
	case UBCORE_RES_KEY_UTP:
		return (uint32_t)sizeof(struct ubcore_res_utp_val);
	case UBCORE_RES_KEY_JFS:
		return (uint32_t)sizeof(struct ubcore_res_jfs_val);
	case UBCORE_RES_KEY_JFR:
		return (uint32_t)sizeof(struct ubcore_res_jfr_val);
	case UBCORE_RES_KEY_JETTY:
		return (uint32_t)sizeof(struct ubcore_res_jetty_val);
	case UBCORE_RES_KEY_JETTY_GROUP:
		return (uint32_t)sizeof(struct ubcore_res_jetty_group_val);
	case UBCORE_RES_KEY_JFC:
		return (uint32_t)sizeof(struct ubcore_res_jfc_val);
	case UBCORE_RES_KEY_RC:
		return (uint32_t)sizeof(struct ubcore_res_rc_val);
	case UBCORE_RES_KEY_SEG:
		return (uint32_t)sizeof(struct ubcore_res_seg_val);
	case UBCORE_RES_KEY_DEV_TA:
		return (uint32_t)sizeof(struct ubcore_res_dev_ta_val);
	case UBCORE_RES_KEY_DEV_TP:
		return (uint32_t)sizeof(struct ubcore_res_dev_tp_val);
	default:
		return 0;
	}
}


static int ubcore_h2d_query_res_build(struct ubcore_h2d_context *ctx,
	const struct ubcore_h2d_hdp_base_header *hdr,
	const void *payload, uint32_t payload_len,
	uint32_t cap, void *resp_buf, uint32_t *resp_len)
{
	const struct ubcore_h2d_hdp_query_res_req *req = payload;
	struct ubcore_res_key key = {0};
	struct ubcore_res_val val = {0};
	struct ubcore_device *dev;
	/* rebuild resource list parameter*/
	const void *array = NULL;
	void *res_buf;
	char dev_name[UBCORE_MAX_DEV_NAME];
	uint32_t expect_len;
	uint32_t element_size;
	uint32_t ptr_offset;
	uint32_t array_cnt;
	uint64_t total_len;
	int ret;

	(void)hdr;
	(void)ctx;

	if (payload_len < (uint32_t)sizeof(*req) || resp_buf == NULL)
		return -EINVAL;

	/* res_len must be the exact struct size of the (type, key_cnt) form:
	 * the driver writes the full typed struct into the buffer. */
	expect_len = ubcore_h2d_query_res_expected_len(req->type, req->key_cnt);
	if (!ubcore_h2d_query_res_valid(req->type, req->key_cnt) ||
	    req->res_len != expect_len) {
		ubcore_log_err_rl(
			"Invalid h2d query res req, type: %u, key_cnt: %u, res_len: %u, expect_len: %u.\n",
			req->type, req->key_cnt, req->res_len, expect_len);
		return -EINVAL;
	}

	ubcore_h2d_copy_dev_name(dev_name, req->dev_name);

	res_buf = kzalloc(req->res_len, GFP_KERNEL);
	if (res_buf == NULL)
		return -ENOMEM;

	dev = ubcore_find_device_with_name(dev_name);
	if (dev == NULL) {
		ubcore_log_err_rl("h2d query res dev not found, dev_name: %s.\n",
			dev_name);
		kfree(res_buf);
		return -ENODEV;
	}

	key.type = (uint8_t)req->type;
	key.key = req->key;
	key.key_ext = req->key_ext;
	key.key_cnt = req->key_cnt;
	val.addr = (uint64_t)res_buf;
	val.len = req->res_len;

	ret = ubcore_query_resource(dev, &key, &val);
	if (ret != 0) {
		ubcore_log_err_rl("h2d query res failed, type: %u, key: %u, ret: %d.\n",
			req->type, req->key, ret);
		kfree(res_buf);
		ubcore_put_device(dev);
		return ret;
	}

	/* Store the values in point list to an array for message transmission.*/
	(void)ubcore_h2d_res_array_loc(req->type, req->key_cnt, res_buf,
		&array, &array_cnt, &element_size, &ptr_offset);
	total_len = (uint64_t)req->res_len + (uint64_t)array_cnt * element_size;

	if (total_len > (uint64_t)cap) {
		if (array != NULL)
			vfree(array);
		kfree(res_buf);
		ubcore_put_device(dev);
		*resp_len = (uint32_t)min_t(uint64_t, total_len,
			(uint64_t)U32_MAX);
		return -EMSGSIZE;
	}

	(void)memcpy(resp_buf, res_buf, req->res_len);
	if (array != NULL) {
		*(void **)((uint8_t *)resp_buf + ptr_offset) = NULL;
		(void)memcpy((uint8_t *)resp_buf + req->res_len, array,
			(size_t)array_cnt * element_size);
		vfree(array);
	}
	kfree(res_buf);
	ubcore_put_device(dev);

	*resp_len = (uint32_t)total_len;
	return 0;
}

/* Device side */
static int ubcore_h2d_query_res_handler(struct ubcore_h2d_context *ctx,
	const struct ubcore_h2d_hdp_base_header *hdr,
	const union ubcore_eid *src_eid, const void *payload, uint32_t payload_len)
{
	const struct ubcore_h2d_hdp_query_res_req *req = payload;
	struct ubcore_h2d_hdp_outlen_resp outlen_resp;
	uint32_t cap;
	uint32_t resp_len = 0;
	void *resp_buf;
	int ret;

	if (payload_len < (uint32_t)sizeof(*req))
		return -EINVAL;

	if (req->type == UBCORE_RES_KEY_TPG ||
		req->type == UBCORE_RES_KEY_JETTY_GROUP ||
		req->type == UBCORE_RES_KEY_SEG) {
		ubcore_log_err_rl(
			"h2d query res form not supported, type: %u, key_cnt: %u.\n",
			req->type, req->key_cnt);
		return -EINVAL;
	}

	if (ubcore_h2d_need_huge_sync_send(req->type, req->key_cnt)) {
		/* write mode */
		if (payload_len != (uint32_t)sizeof(*req) +
			(uint32_t)sizeof(struct ubcore_h2d_hdp_write_seg_desc))
			return -EINVAL;
		return ubcore_h2d_write_request(ctx, hdr, src_eid,
			(const struct ubcore_h2d_hdp_write_seg_desc *)(req + 1),
			payload, (uint32_t)sizeof(*req));
	}

	/* resp data capacity: 0 is the default inline_len */
	cap = hdr->cap;
	if (cap == 0 || cap > UBCORE_H2D_INLINE_RESP_DATA_LEN)
		cap = UBCORE_H2D_INLINE_RESP_DATA_LEN;

	resp_buf = kzalloc(cap, GFP_KERNEL);
	if (resp_buf == NULL)
		return -ENOMEM;

	ret = ubcore_h2d_query_res_build(ctx, hdr, payload, payload_len, cap,
		resp_buf, &resp_len);
	if (ret == -EMSGSIZE) {
		outlen_resp.total_len = resp_len;
		(void)ubcore_h2d_send_response(ctx, src_eid,
			UBCORE_H2D_HDP_MSG_QUERY_NPU_RES_RESP, hdr->msn, 0,
			UBCORE_H2D_STATUS_EMSGSIZE, &outlen_resp, (uint32_t)sizeof(outlen_resp));
		ret = 0;
	} else if (ret == 0) {
		ret = ubcore_h2d_send_response(ctx, src_eid,
			UBCORE_H2D_HDP_MSG_QUERY_NPU_RES_RESP, hdr->msn, 0,
			UBCORE_H2D_STATUS_OK, resp_buf, resp_len);
	}
	kfree(resp_buf);
	return ret;
}

static const struct ubcore_h2d_opt g_ubcore_h2d_query_res_opt = {
	.msg_type = UBCORE_H2D_HDP_MSG_QUERY_NPU_RES_REQ,
	.min_len = sizeof(struct ubcore_h2d_hdp_query_res_req),
	.max_len = sizeof(struct ubcore_h2d_hdp_query_res_req) +
		sizeof(struct ubcore_h2d_hdp_write_seg_desc),
	.handler = ubcore_h2d_query_res_handler,
	/* the same query runs in the write mode of the huge sync send */
	.build = ubcore_h2d_query_res_build,
};

int ubcore_h2d_query_res_register_opt(void)
{
	return ubcore_h2d_register_opt(&g_ubcore_h2d_query_res_opt);
}

void ubcore_h2d_query_res_unregister_opt(void)
{
	ubcore_h2d_unregister_opt(UBCORE_H2D_HDP_MSG_QUERY_NPU_RES_REQ);
}

/* Host side */
void *ubcore_h2d_query_npu_res(uint32_t npu_id,
				struct ubcore_cmd_query_res *arg,
				uint32_t res_len, uint32_t *data_len)
{
	struct ubcore_h2d_hdp_query_res_req req = {0};
	struct ubcore_h2d_context *ctx;
	union ubcore_eid remote_eid;
	void *resp_buf;
	uint32_t resp_len = 0;
	uint32_t resp_cap;
	int ret;

	if (IS_ERR_OR_NULL(arg) || data_len == NULL || res_len == 0 ||
	    res_len > UBCORE_H2D_INLINE_RESP_DATA_LEN) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return ERR_PTR(-EINVAL);
	}
	*data_len = 0;

	/* todo: query resource by key, not supported now*/
	if (arg->in.type == UBCORE_RES_KEY_TPG ||
		arg->in.type == UBCORE_RES_KEY_JETTY_GROUP ||
		arg->in.type == UBCORE_RES_KEY_SEG) {
		ubcore_log_err_rl("h2d query res form not supported, type: %u, key_cnt: %u.\n",
			arg->in.type, arg->in.key_cnt);
		return ERR_PTR(-EINVAL);
	}

	ctx = ubcore_h2d_get_context_by_npu(npu_id, &remote_eid);
	if (ctx == NULL) {
		ubcore_log_err_rl("Failed to find h2d ctx of npu: %u.\n", npu_id);
		return ERR_PTR(-ENODEV);
	}

	req.type = arg->in.type;
	req.key = arg->in.key;
	req.key_ext = arg->in.key_ext;
	req.key_cnt = arg->in.key_cnt;
	req.res_len = res_len;
	(void)memcpy(req.dev_name, arg->in.dev_name, sizeof(req.dev_name));

	if (ubcore_h2d_need_huge_sync_send(arg->in.type, arg->in.key_cnt)) {
		resp_cap = UBCORE_H2D_QUERY_RES_MAX_DATA_LEN;
		resp_buf = kvzalloc(resp_cap, GFP_KERNEL);
		if (resp_buf == NULL) {
			ret = -ENOMEM;
			goto put_ctx;
		}
		ret = ubcore_h2d_huge_sync_send(ctx, &remote_eid,
			UBCORE_H2D_HDP_MSG_QUERY_NPU_RES_REQ, &req,
			(uint32_t)sizeof(req), resp_buf, resp_cap, &resp_len);
	} else {
		resp_cap = res_len;
		resp_buf = kvzalloc(resp_cap, GFP_KERNEL);
		if (resp_buf == NULL) {
			ret = -ENOMEM;
			goto put_ctx;
		}
		ret = ubcore_h2d_normal_sync_send(ctx, &remote_eid,
			UBCORE_H2D_HDP_MSG_QUERY_NPU_RES_REQ, &req,
			(uint32_t)sizeof(req), resp_buf, resp_cap, &resp_len);
	}
	if (ret != 0) {
		ubcore_log_err_rl("h2d query npu res failed, npu: %u, ret: %d.\n",
			npu_id, ret);
		goto free_resp;
	}

	*data_len = resp_len;
	ubcore_h2d_put_context(ctx);

	ubcore_log_info_rl("h2d query npu res success, npu: %u, resp_len: %u.\n",
			npu_id, resp_len);
	return resp_buf;

free_resp:
	kvfree(resp_buf);
put_ctx:
	ubcore_h2d_put_context(ctx);
	return ERR_PTR(ret);
}

/* ---------- query tpid list ---------- */

static struct ubcore_tpid_list *ubcore_h2d_tpid_list_next(
	struct ubcore_hash_table *ht, uint32_t *bucket, uint32_t *pos)
{
	struct ubcore_tpid_list *tl;
	struct ubcore_tpid_list *found = NULL;
	uint32_t b = *bucket;
	uint32_t p = *pos;
	uint32_t cnt;

	spin_lock(&ht->lock);
	if (ht->head != NULL) {
		while (b < ht->p.size) {
			cnt = 0;

			hlist_for_each_entry(tl, &ht->head[b], hnode) {
				if (cnt == p) {
					found = tl;
					break;
				}
				cnt++;
			}
			if (found != NULL)
				break;
			b++;
			p = 0;
		}
	}
	if (found != NULL) {
		ubcore_tpid_list_get(found);
		*bucket = b;
		*pos = p + 1;
	}
	spin_unlock(&ht->lock);
	return found;
}

static void ubcore_h2d_tpid_key_to_hdp(const struct ubcore_tpid_list_key *lk,
	struct ubcore_h2d_hdp_tpid_list_key *key)
{
	(void)memcpy(key->local_eid, &lk->local_eid, sizeof(key->local_eid));
	(void)memcpy(key->peer_eid, &lk->peer_eid, sizeof(key->peer_eid));
	key->trans_mode = (uint32_t)lk->trans_mode;
	key->share_mode = (uint32_t)lk->share_mode;
	key->tp_type = (uint32_t)lk->tp_type;
	key->link_type = (uint32_t)lk->link_type;
	(void)memcpy(key->local_cna, &lk->local_cna, sizeof(key->local_cna));
	(void)memcpy(key->peer_cna, &lk->peer_cna, sizeof(key->peer_cna));
}

static int ubcore_h2d_query_tpid_list_build(struct ubcore_h2d_context *ctx,
	const struct ubcore_h2d_hdp_base_header *hdr,
	const void *payload, uint32_t payload_len,
	uint32_t cap, void *resp_buf, uint32_t *resp_len)
{
	/* transport struct */
	const struct ubcore_h2d_hdp_tpid_list_query_req *req = payload;
	struct ubcore_h2d_hdp_tpid_list_resp *resp = resp_buf;
	struct ubcore_h2d_hdp_tpid_list_item *item;
	/* query info */
	struct ubcore_device *dev;
	struct ubcore_hash_table *ht;
	struct ubcore_tpid_list *tl;
	struct ubcore_tpid_list_node *tl_node;
	char dev_name[UBCORE_MAX_DEV_NAME];
	/* cursor struct */
	struct ubcore_h2d_hdp_tpid_list_cursor next = {0};
	uint32_t bucket, lpos;
	/* store parameters */
	uint64_t write_cap, item_hdr, off, now_list_len;
	uint32_t cnt = 0, j;
	bool batch_write_end = false;

	(void)hdr;
	(void)ctx;

	/* item_hdr is the size of the other information of a tpid_list item before the tp_handle.*/
	item_hdr = (uint64_t)offsetof(struct ubcore_h2d_hdp_tpid_list_item, tp_handles);
	if (payload_len < (uint32_t)sizeof(*req) || resp_buf == NULL ||
	    cap < (uint32_t)sizeof(*resp) + (uint32_t)item_hdr +
		(uint32_t)sizeof(uint64_t)) {
		return -EINVAL;
	}

	/* max capacity of single write request */
	write_cap = min_t(uint64_t, (uint64_t)cap, (uint64_t)req->max_data_len);
	if (write_cap < (uint64_t)sizeof(*resp) + item_hdr + sizeof(uint64_t))
		return -EINVAL;

	/*	Prevent host send a finished request, return empty batch
		and cursor stays finished */
	if (req->cursor.finished) {
		next.finished = 1;
		resp->next_cursor = next;
		resp->cnt = 0;
		resp->reserved = 0;
		*resp_len = (uint32_t)sizeof(*resp);
		return 0;
	}

	ubcore_h2d_copy_dev_name(dev_name, req->dev_name);

	dev = ubcore_find_device_with_name(dev_name);
	if (dev == NULL) {
		ubcore_log_err_rl("h2d query tpid list dev not found, dev_name: %s.\n",
			dev_name);
		return -ENODEV;
	}

	ht = &dev->ht[UBCORE_HT_TPID_LIST];
	bucket = req->cursor.bucket;
	lpos = req->cursor.lpos;
	off = (uint64_t)offsetof(struct ubcore_h2d_hdp_tpid_list_resp, data);

	tl = ubcore_h2d_tpid_list_next(ht, &bucket, &lpos);
	while (tl != NULL && !batch_write_end) {
		mutex_lock(&tl->lock);
		now_list_len = item_hdr + (uint64_t)tl->cnt * sizeof(uint64_t);
		if (off + now_list_len > write_cap) {
			if (cnt == 0) {
				mutex_unlock(&tl->lock);
				ubcore_log_err_rl(
				"first list node out of max_write_len, dev_name: %s, len = %llu.\n",
							dev_name, off + now_list_len);
				ubcore_tpid_list_kref_put(tl);
				ubcore_put_device(dev);
				*resp_len = (uint32_t)(off + now_list_len);
				return -EMSGSIZE;
			}
			/* the list does not fit the remaining budget: serve it
			 * whole in the next batch, the cursor stays */
			batch_write_end = true;
			next.bucket = bucket;
			next.lpos = lpos - 1;
		} else {
			item = (struct ubcore_h2d_hdp_tpid_list_item *)
				((uint8_t *)resp_buf + off);
			ubcore_h2d_tpid_key_to_hdp(&tl->lk, &item->hdr.key);
			item->hdr.ref_cnt = (uint32_t)kref_read(&tl->ref_cnt);
			item->tp_cnt = 0;
			item->reserved = 0;
			j = 0;
			list_for_each_entry(tl_node, &tl->create_list, node) {
				if (j >= tl->cnt)
					break;
				item->tp_handles[j] =
					tl_node->tp_info.tp_handle.value;
				j++;
			}
			item->tp_cnt = j;
			off += item_hdr + (uint64_t)j * sizeof(uint64_t);
			cnt++;
		}
		mutex_unlock(&tl->lock);
		ubcore_tpid_list_kref_put(tl);
		if (!batch_write_end)
			tl = ubcore_h2d_tpid_list_next(ht, &bucket, &lpos);
	}
	ubcore_put_device(dev);

	if (!batch_write_end)
		next.finished = 1;

	resp->next_cursor = next;
	resp->cnt = cnt;
	resp->reserved = 0;
	*resp_len = (uint32_t)off;
	return 0;
}

/* Device side */
static int ubcore_h2d_query_tpid_list_handler(struct ubcore_h2d_context *ctx,
	const struct ubcore_h2d_hdp_base_header *hdr,
	const union ubcore_eid *src_eid, const void *payload, uint32_t payload_len)
{
	const struct ubcore_h2d_hdp_tpid_list_query_req *req = payload;

	/* write mode only: the write seg descriptor rides at the tail */
	if (payload_len != (uint32_t)sizeof(*req) +
		(uint32_t)sizeof(struct ubcore_h2d_hdp_write_seg_desc)) {
		ubcore_log_err_rl("h2d tpid list query is write mode only, len: %u.\n",
			payload_len);
		return -EINVAL;
	}

	return ubcore_h2d_write_request(ctx, hdr, src_eid,
		(const struct ubcore_h2d_hdp_write_seg_desc *)(req + 1),
		payload, (uint32_t)sizeof(*req));
}

static const struct ubcore_h2d_opt g_ubcore_h2d_tpid_list_opt = {
	/* only support write mode */
	.msg_type = UBCORE_H2D_HDP_MSG_QUERY_TPID_LIST_REQ,
	.min_len = sizeof(struct ubcore_h2d_hdp_tpid_list_query_req) +
		sizeof(struct ubcore_h2d_hdp_write_seg_desc),
	.max_len = sizeof(struct ubcore_h2d_hdp_tpid_list_query_req) +
		sizeof(struct ubcore_h2d_hdp_write_seg_desc),
	.handler = ubcore_h2d_query_tpid_list_handler,
	.build = ubcore_h2d_query_tpid_list_build,
};

int ubcore_h2d_tpid_list_register_opt(void)
{
	return ubcore_h2d_register_opt(&g_ubcore_h2d_tpid_list_opt);
}

void ubcore_h2d_tpid_list_unregister_opt(void)
{
	ubcore_h2d_unregister_opt(UBCORE_H2D_HDP_MSG_QUERY_TPID_LIST_REQ);
}

/* Host side */
void *ubcore_h2d_query_tpid_list(uint32_t npu_id, const char *dev_name,
	const struct ubcore_h2d_hdp_tpid_list_cursor *cursor, uint32_t *data_len)
{
	struct ubcore_h2d_hdp_tpid_list_query_req req = {0};
	struct ubcore_h2d_context *ctx;
	union ubcore_eid remote_eid;
	uint32_t resp_len = 0;
	void *resp_buf;
	int ret;

	if (IS_ERR_OR_NULL(dev_name) || data_len == NULL || cursor == NULL) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return ERR_PTR(-EINVAL);
	}
	*data_len = 0;

	ctx = ubcore_h2d_get_context_by_npu(npu_id, &remote_eid);
	if (ctx == NULL) {
		ubcore_log_err_rl("Failed to find h2d ctx of npu: %u.\n", npu_id);
		return ERR_PTR(-ENODEV);
	}

	(void)strscpy(req.dev_name, dev_name, sizeof(req.dev_name));
	if (cursor != NULL)
		req.cursor = *cursor;
	req.max_data_len = UBCORE_H2D_TPID_LIST_MAX_DATA_LEN;

	/* one batch per call, always the write mode with the fixed budget */
	resp_buf = kvzalloc(UBCORE_H2D_TPID_LIST_MAX_DATA_LEN, GFP_KERNEL);
	if (resp_buf == NULL) {
		ubcore_h2d_put_context(ctx);
		return ERR_PTR(-ENOMEM);
	}
	ret = ubcore_h2d_huge_sync_send(ctx, &remote_eid,
		UBCORE_H2D_HDP_MSG_QUERY_TPID_LIST_REQ, &req,
		(uint32_t)sizeof(req), resp_buf,
		UBCORE_H2D_TPID_LIST_MAX_DATA_LEN, &resp_len);
	if (ret != 0) {
		ubcore_log_err_rl("h2d query tpid list failed, npu: %u, ret: %d.\n",
			npu_id, ret);
		kvfree(resp_buf);
		ubcore_h2d_put_context(ctx);
		return ERR_PTR(ret);
	}

	*data_len = resp_len;
	ubcore_h2d_put_context(ctx);

	ubcore_log_info_rl("h2d query tpid list success, npu: %u, resp_len: %u.\n",
			npu_id, resp_len);
	return resp_buf;
}

/* ---------- query tpid state ---------- */

/* Device side */
static int ubcore_h2d_query_tpid_state_handler(struct ubcore_h2d_context *ctx,
	const struct ubcore_h2d_hdp_base_header *hdr,
	const union ubcore_eid *src_eid, const void *payload, uint32_t payload_len)
{
	const struct ubcore_h2d_hdp_tpid_state_query_req *req = payload;
	struct ubcore_h2d_hdp_tpid_state_resp resp = {0};
	struct ubcore_device *dev;
	struct ubcore_tpid_state *state;
	char dev_name[UBCORE_MAX_DEV_NAME];

	if (payload_len != (uint32_t)sizeof(*req))
		return -EINVAL;

	ubcore_h2d_copy_dev_name(dev_name, req->dev_name);

	dev = ubcore_find_device_with_name(dev_name);
	if (dev == NULL) {
		ubcore_log_err_rl("h2d query tpid state dev not found, dev_name: %s.\n",
			dev_name);
		return -ENODEV;
	}

	state = ubcore_find_get_tp_id_state_entry(dev, req->tp_id);
	if (state != NULL) {
		mutex_lock(&state->lock);
		resp.found = 1;
		ubcore_h2d_tpid_key_to_hdp(&state->lk, &resp.key);
		resp.status = (uint32_t)state->tpid_status;
		resp.alloced = state->alloced ? 1 : 0;
		resp.tx_psn = state->tx_psn;
		resp.ref_cnt = (uint32_t)kref_read(&state->ref_cnt);
		mutex_unlock(&state->lock);
		ubcore_tpid_state_kref_put(state);
	}
	ubcore_put_device(dev);

	return ubcore_h2d_send_response(ctx, src_eid,
		UBCORE_H2D_HDP_MSG_QUERY_TPID_STATE_RESP, hdr->msn, 0,
		UBCORE_H2D_STATUS_OK, &resp, (uint32_t)sizeof(resp));
}

static const struct ubcore_h2d_opt g_ubcore_h2d_tpid_state_opt = {
	.msg_type = UBCORE_H2D_HDP_MSG_QUERY_TPID_STATE_REQ,
	.min_len = sizeof(struct ubcore_h2d_hdp_tpid_state_query_req),
	.max_len = sizeof(struct ubcore_h2d_hdp_tpid_state_query_req),
	.handler = ubcore_h2d_query_tpid_state_handler,
};

int ubcore_h2d_tpid_state_register_opt(void)
{
	return ubcore_h2d_register_opt(&g_ubcore_h2d_tpid_state_opt);
}

void ubcore_h2d_tpid_state_unregister_opt(void)
{
	ubcore_h2d_unregister_opt(UBCORE_H2D_HDP_MSG_QUERY_TPID_STATE_REQ);
}

/* Host side */
int ubcore_h2d_query_tpid_state(uint32_t npu_id, const char *dev_name,
	uint64_t tp_id, struct ubcore_h2d_hdp_tpid_state_resp *resp_val)
{
	struct ubcore_h2d_hdp_tpid_state_query_req req = {0};
	struct ubcore_h2d_context *ctx;
	union ubcore_eid remote_eid;
	uint32_t resp_len = 0;
	int ret;

	if (IS_ERR_OR_NULL(dev_name) || resp_val == NULL) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}
	(void)memset(resp_val, 0, sizeof(*resp_val));

	ctx = ubcore_h2d_get_context_by_npu(npu_id, &remote_eid);
	if (ctx == NULL) {
		ubcore_log_err_rl("Failed to find h2d ctx of npu: %u.\n", npu_id);
		return -ENODEV;
	}

	(void)strscpy(req.dev_name, dev_name, sizeof(req.dev_name));
	req.tp_id = tp_id;

	/* small size resp, always use send channel */
	ret = ubcore_h2d_normal_sync_send(ctx, &remote_eid,
		UBCORE_H2D_HDP_MSG_QUERY_TPID_STATE_REQ, &req,
		(uint32_t)sizeof(req), resp_val, (uint32_t)sizeof(*resp_val), &resp_len);
	ubcore_h2d_put_context(ctx);
	if (ret != 0) {
		ubcore_log_err_rl("h2d query tpid state failed, npu: %u, ret: %d.\n",
			npu_id, ret);
		return ret;
	}

	ubcore_log_info_rl("h2d query tpid state success, npu: %u, resp_len: %u.\n",
			npu_id, resp_len);
	return 0;
}

/* ---------- query tpid reuse ---------- */

static struct ubcore_tpid_reuse *ubcore_h2d_tpid_reuse_next(
	struct ubcore_hash_table *ht, uint32_t *bucket, uint32_t *pos)
{
	struct ubcore_tpid_reuse *reuse;
	struct ubcore_tpid_reuse *found = NULL;
	uint32_t b = *bucket;
	uint32_t p = *pos;
	uint32_t cnt;

	spin_lock(&ht->lock);
	if (ht->head != NULL) {
		while (b < ht->p.size) {
			cnt = 0;

			hlist_for_each_entry(reuse, &ht->head[b], hnode) {
				if (cnt == p) {
					found = reuse;
					break;
				}
				cnt++;
			}
			if (found != NULL)
				break;
			b++;
			p = 0;
		}
	}
	if (found != NULL) {
		kref_get(&found->ref_cnt);
		*bucket = b;
		*pos = p + 1;
	}
	spin_unlock(&ht->lock);
	return found;
}

static void ubcore_h2d_reuse_key_to_hdp(const struct ubcore_tpid_reuse_key *rk,
	struct ubcore_h2d_hdp_tpid_reuse_key *key)
{
	ubcore_h2d_tpid_key_to_hdp(&rk->lk, &key->lk);
	key->stag = rk->stag;
	key->dtag = rk->dtag;
}

static int ubcore_h2d_query_tpid_reuse_build(struct ubcore_h2d_context *ctx,
	const struct ubcore_h2d_hdp_base_header *hdr,
	const void *payload, uint32_t payload_len,
	uint32_t cap, void *resp_buf, uint32_t *resp_len)
{
	/* transport struct */
	const struct ubcore_h2d_hdp_tpid_reuse_query_req *req = payload;
	struct ubcore_h2d_hdp_tpid_reuse_resp *resp = resp_buf;
	struct ubcore_h2d_hdp_tpid_reuse_item *item;
	/* query info */
	struct ubcore_device *dev;
	struct ubcore_hash_table *ht;
	struct ubcore_tpid_reuse *reuse;
	char dev_name[UBCORE_MAX_DEV_NAME];
	/* cursor struct */
	struct ubcore_h2d_hdp_tpid_reuse_cursor next = {0};
	uint32_t bucket, lpos;
	/* store parameters */
	uint64_t write_cap, off, item_len;
	uint32_t cnt = 0;
	bool batch_write_end = false;

	(void)hdr;
	(void)ctx;
	*resp_len = 0;

	item_len = (uint64_t)sizeof(*item);
	if (payload_len < (uint32_t)sizeof(*req) || resp_buf == NULL ||
	    cap < (uint32_t)sizeof(*resp) + (uint32_t)item_len) {
		return -EINVAL;
	}

	write_cap = min_t(uint64_t, (uint64_t)cap, (uint64_t)req->max_data_len);
	if (write_cap < (uint64_t)sizeof(*resp) + item_len)
		return -EINVAL;

	/* like tpid_list, prevent host send a finished request */
	if (req->cursor.finished) {
		next.finished = 1;
		resp->next_cursor = next;
		resp->cnt = 0;
		resp->reserved = 0;
		*resp_len = (uint32_t)sizeof(*resp);
		return 0;
	}

	ubcore_h2d_copy_dev_name(dev_name, req->dev_name);

	dev = ubcore_find_device_with_name(dev_name);
	if (dev == NULL) {
		ubcore_log_err_rl("h2d query tpid reuse dev not found, dev_name: %s.\n",
			dev_name);
		return -ENODEV;
	}

	ht = &dev->ht[UBCORE_HT_TPID_REUSE];
	bucket = req->cursor.bucket;
	lpos = req->cursor.lpos;
	off = (uint64_t)offsetof(struct ubcore_h2d_hdp_tpid_reuse_resp, data);

	reuse = ubcore_h2d_tpid_reuse_next(ht, &bucket, &lpos);
	while (reuse != NULL && !batch_write_end) {
		/* the lookup advanced past reuse: it sits at (bucket, lpos - 1) */
		if (off + item_len > write_cap) {
			/* the node does not fit the remaining budget: serve it
			 * whole in the next batch, the cursor stays */
			batch_write_end = true;
			next.bucket = bucket;
			next.lpos = lpos - 1;
		} else {
			item = (struct ubcore_h2d_hdp_tpid_reuse_item *)
				((uint8_t *)resp_buf + off);
			mutex_lock(&reuse->lock);
			ubcore_h2d_reuse_key_to_hdp(&reuse->rk, &item->key);
			item->tp_handle = reuse->tp_handle.value;
			item->peer_tp_handle = reuse->peer_tp_handle.value;
			item->reuse_state = (uint32_t)reuse->reuse_state;
			item->tx_psn = reuse->tx_psn;
			item->use_cnt = (uint32_t)atomic_read(&reuse->use_cnt);
			item->ref_cnt = (uint32_t)kref_read(&reuse->ref_cnt);
			item->is_ref = reuse->is_ref ? 1 : 0;
			item->tp_handle_valid = reuse->tp_handle_valid ? 1 : 0;
			memset(item->reserved, 0, sizeof(item->reserved));
			mutex_unlock(&reuse->lock);
			off += item_len;
			cnt++;
		}
		ubcore_tpid_reuse_kref_put(reuse);
		if (!batch_write_end)
			reuse = ubcore_h2d_tpid_reuse_next(ht, &bucket, &lpos);
	}
	ubcore_put_device(dev);

	if (!batch_write_end)
		next.finished = 1;

	resp->next_cursor = next;
	resp->cnt = cnt;
	resp->reserved = 0;
	*resp_len = (uint32_t)off;
	return 0;
}

static int ubcore_h2d_query_tpid_reuse_handler(struct ubcore_h2d_context *ctx,
	const struct ubcore_h2d_hdp_base_header *hdr,
	const union ubcore_eid *src_eid, const void *payload, uint32_t payload_len)
{
	const struct ubcore_h2d_hdp_tpid_reuse_query_req *req = payload;

	/* write mode only: the write seg descriptor rides at the tail */
	if (payload_len != (uint32_t)sizeof(*req) +
		(uint32_t)sizeof(struct ubcore_h2d_hdp_write_seg_desc)) {
		ubcore_log_err_rl("h2d tpid reuse query is write mode only, len: %u.\n",
			payload_len);
		return -EINVAL;
	}

	return ubcore_h2d_write_request(ctx, hdr, src_eid,
		(const struct ubcore_h2d_hdp_write_seg_desc *)(req + 1),
		payload, (uint32_t)sizeof(*req));
}

static const struct ubcore_h2d_opt g_ubcore_h2d_tpid_reuse_opt = {
	/* only support write mode */
	.msg_type = UBCORE_H2D_HDP_MSG_QUERY_TPREUSE_REQ,
	.min_len = sizeof(struct ubcore_h2d_hdp_tpid_reuse_query_req) +
		sizeof(struct ubcore_h2d_hdp_write_seg_desc),
	.max_len = sizeof(struct ubcore_h2d_hdp_tpid_reuse_query_req) +
		sizeof(struct ubcore_h2d_hdp_write_seg_desc),
	.handler = ubcore_h2d_query_tpid_reuse_handler,
	.build = ubcore_h2d_query_tpid_reuse_build,
};

int ubcore_h2d_tpid_reuse_register_opt(void)
{
	return ubcore_h2d_register_opt(&g_ubcore_h2d_tpid_reuse_opt);
}

void ubcore_h2d_tpid_reuse_unregister_opt(void)
{
	ubcore_h2d_unregister_opt(UBCORE_H2D_HDP_MSG_QUERY_TPREUSE_REQ);
}

void *ubcore_h2d_query_tpid_reuse(uint32_t npu_id, const char *dev_name,
	const struct ubcore_h2d_hdp_tpid_reuse_cursor *cursor, uint32_t *data_len)
{
	struct ubcore_h2d_hdp_tpid_reuse_query_req req = {0};
	struct ubcore_h2d_context *ctx;
	union ubcore_eid remote_eid;
	uint32_t resp_len = 0;
	void *resp_buf;
	int ret;

	if (IS_ERR_OR_NULL(dev_name) || data_len == NULL) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return ERR_PTR(-EINVAL);
	}
	*data_len = 0;

	ctx = ubcore_h2d_get_context_by_npu(npu_id, &remote_eid);
	if (ctx == NULL) {
		ubcore_log_err_rl("Failed to find h2d ctx of npu: %u.\n", npu_id);
		return ERR_PTR(-ENODEV);
	}

	(void)strscpy(req.dev_name, dev_name, sizeof(req.dev_name));
	if (cursor != NULL)
		req.cursor = *cursor;
	req.max_data_len = UBCORE_H2D_TPID_REUSE_MAX_DATA_LEN;

	resp_buf = kvzalloc(UBCORE_H2D_TPID_REUSE_MAX_DATA_LEN, GFP_KERNEL);
	if (resp_buf == NULL) {
		ubcore_h2d_put_context(ctx);
		return ERR_PTR(-ENOMEM);
	}
	ret = ubcore_h2d_huge_sync_send(ctx, &remote_eid,
		UBCORE_H2D_HDP_MSG_QUERY_TPREUSE_REQ, &req,
		(uint32_t)sizeof(req), resp_buf,
		UBCORE_H2D_TPID_REUSE_MAX_DATA_LEN, &resp_len);
	if (ret != 0) {
		ubcore_log_err_rl("h2d query tpid reuse failed, npu: %u, ret: %d.\n",
			npu_id, ret);
		kvfree(resp_buf);
		ubcore_h2d_put_context(ctx);
		return ERR_PTR(ret);
	}

	*data_len = resp_len;
	ubcore_h2d_put_context(ctx);
	return resp_buf;
}
