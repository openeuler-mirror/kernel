// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D query implementation
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note: the D side handles QUERY_NPU_REQ and answers with a GEN_RESP;
 * the host side query wrappers are Part 2.
 * History: 2026-11-03: Create file
 * History: 2026-11-06: Implement the device side QUERY_NPU opt
 */

#include <linux/atomic.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/kref.h>
#include <linux/list.h>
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
#include "ubcore_tp.h"
#include "ubcore_tpid_table.h"
#include "ubcore_connect_adapter.h"
#include "ubcore_h2d_types.h"
#include "ubcore_h2d_query.h"

/* ---------- host side query wrappers, Part 2 ---------- */

int ubcore_h2d_query_jfc(const char *dev_name, uint32_t npu_id,
			 struct ubcore_h2d_jfc_item *buf,
			 uint32_t buf_cnt, uint32_t *out_cnt)
{
	(void)dev_name;
	(void)npu_id;
	(void)buf;
	(void)buf_cnt;
	(void)out_cnt;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_jfc_by_id(const char *dev_name, uint32_t npu_id,
			       uint32_t jfc_id,
			       struct ubcore_h2d_jfc_item *item)
{
	(void)dev_name;
	(void)npu_id;
	(void)jfc_id;
	(void)item;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_jfs(const char *dev_name, uint32_t npu_id,
			 struct ubcore_h2d_jfs_item *buf,
			 uint32_t buf_cnt, uint32_t *out_cnt)
{
	(void)dev_name;
	(void)npu_id;
	(void)buf;
	(void)buf_cnt;
	(void)out_cnt;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_jfs_by_id(const char *dev_name, uint32_t npu_id,
			       uint32_t jfs_id,
			       struct ubcore_h2d_jfs_item *item)
{
	(void)dev_name;
	(void)npu_id;
	(void)jfs_id;
	(void)item;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_jfr(const char *dev_name, uint32_t npu_id,
			 struct ubcore_h2d_jfr_item *buf,
			 uint32_t buf_cnt, uint32_t *out_cnt)
{
	(void)dev_name;
	(void)npu_id;
	(void)buf;
	(void)buf_cnt;
	(void)out_cnt;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_jfr_by_id(const char *dev_name, uint32_t npu_id,
			       uint32_t jfr_id,
			       struct ubcore_h2d_jfr_item *item)
{
	(void)dev_name;
	(void)npu_id;
	(void)jfr_id;
	(void)item;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_jetty(const char *dev_name, uint32_t npu_id,
			   struct ubcore_h2d_jetty_item *buf,
			   uint32_t buf_cnt, uint32_t *out_cnt)
{
	(void)dev_name;
	(void)npu_id;
	(void)buf;
	(void)buf_cnt;
	(void)out_cnt;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_jetty_by_id(const char *dev_name, uint32_t npu_id,
				 uint32_t jetty_id,
				 struct ubcore_h2d_jetty_item *item)
{
	(void)dev_name;
	(void)npu_id;
	(void)jetty_id;
	(void)item;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_rc(const char *dev_name, uint32_t npu_id,
			struct ubcore_h2d_rc_item *buf,
			uint32_t buf_cnt, uint32_t *out_cnt)
{
	(void)dev_name;
	(void)npu_id;
	(void)buf;
	(void)buf_cnt;
	(void)out_cnt;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_rc_by_id(const char *dev_name, uint32_t npu_id,
			      uint32_t rc_id,
			      struct ubcore_h2d_rc_item *item)
{
	(void)dev_name;
	(void)npu_id;
	(void)rc_id;
	(void)item;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_tpid_list(const char *dev_name, uint32_t npu_id,
			       struct ubcore_h2d_query_cursor *cursor,
			       void *buf, uint32_t *in_out_buf_len,
			       uint32_t *out_cnt)
{
	(void)dev_name;
	(void)npu_id;
	(void)cursor;
	(void)buf;
	(void)in_out_buf_len;
	(void)out_cnt;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_tpid_reuse(const char *dev_name, uint32_t npu_id,
				struct ubcore_h2d_query_cursor *cursor,
				void *buf, uint32_t *in_out_buf_len,
				uint32_t *out_cnt)
{
	(void)dev_name;
	(void)npu_id;
	(void)cursor;
	(void)buf;
	(void)in_out_buf_len;
	(void)out_cnt;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_tpid_state(const char *dev_name, uint32_t npu_id,
				uint64_t tpid,
				struct ubcore_h2d_tpid_state *state)
{
	(void)dev_name;
	(void)npu_id;
	(void)tpid;
	(void)state;

	return -EOPNOTSUPP;
}

/* ---------- device side QUERY_NPU handling ---------- */

/*
 * One batch buffer of a query response: the resp data area
 * (ubcore_h2d_hdp_query_npu_resp_data + items) is built contiguously and
 * posted with one GEN_RESP.
 */
struct ubcore_h2d_query_buf {
	struct ubcore_h2d_hdp_query_npu_resp_data *data_hdr;
	uint32_t out_cnt;
	uint32_t more;
	uint64_t next_key;
	uint32_t write_mode;	/* request carried UBCORE_H2D_HDP_FLAG_WRITE_MODE */
	uint8_t *items;		/* items area, right after data_hdr */
	uint32_t cap;		/* byte capacity of the items area */
	uint32_t used;		/* bytes used by items */
};

static int ubcore_h2d_query_buf_init(struct ubcore_h2d_query_buf *qb,
				     const struct ubcore_h2d_hdp_base_header *req_hdr)
{
	struct ubcore_h2d_hdp_query_npu_resp_data *data_hdr;
	uint32_t total_cap;
	uint32_t item_cap;
	uint8_t *buf;

	/* cap is the byte capacity of the whole resp data area; 0 or an
	 * oversized value fall back to the inline maximum */
	total_cap = le16_to_cpu(req_hdr->cap);
	if (total_cap == 0 || total_cap > UBCORE_H2D_INLINE_RESP_DATA_LEN)
		total_cap = UBCORE_H2D_INLINE_RESP_DATA_LEN;
	item_cap = (total_cap > (uint32_t)sizeof(*data_hdr)) ?
		total_cap - (uint32_t)sizeof(*data_hdr) : 0;

	/* the items area follows the resp data header in the same buffer:
	 * always allocate room for the header so the pointer stays in the
	 * object even when the caller gave no room for items */
	buf = kzalloc(max_t(uint32_t, total_cap, (uint32_t)sizeof(*data_hdr)), GFP_KERNEL);
	if (buf == NULL)
		return -ENOMEM;

	data_hdr = (struct ubcore_h2d_hdp_query_npu_resp_data *)buf;
	qb->data_hdr = data_hdr;
	qb->out_cnt = 0;
	qb->more = 0;
	qb->next_key = 0;
	qb->items = buf + (uint32_t)sizeof(*data_hdr);
	qb->cap = item_cap;
	qb->used = 0;
	qb->write_mode =
		((le16_to_cpu(req_hdr->flag) & UBCORE_H2D_HDP_FLAG_WRITE_MODE) != 0) ?
		1U : 0U;
	return 0;
}

static void ubcore_h2d_copy_tpid_key(struct ubcore_h2d_tpid_record_key *dst,
				     const struct ubcore_tpid_list_key *src)
{
	(void)memcpy(dst->local_eid, &src->local_eid, UBCORE_EID_SIZE);
	(void)memcpy(dst->peer_eid, &src->peer_eid, UBCORE_EID_SIZE);
	dst->trans_mode = (uint32_t)src->trans_mode;
	dst->share_mode = (uint32_t)src->share_mode;
	dst->tp_type = (uint32_t)src->tp_type;
	dst->link_type = (uint32_t)src->link_type;
	(void)memcpy(dst->local_cna, &src->local_cna, UBCORE_NET_ADDR_BYTES);
	(void)memcpy(dst->peer_cna, &src->peer_cna, UBCORE_NET_ADDR_BYTES);
}

/* TPID_STATE, mode BY_KEY: one item keyed by the tp id */
static int ubcore_h2d_fill_tpid_state(struct ubcore_device *dev,
				      struct ubcore_h2d_query_buf *qb, uint64_t tpid)
{
	struct ubcore_h2d_tpid_state *item;
	struct ubcore_tpid_state *state;

	if (qb->cap - qb->used < (uint32_t)sizeof(*item))
		return -ENOSPC;
	item = (struct ubcore_h2d_tpid_state *)(qb->items + qb->used);

	state = ubcore_find_get_tp_id_state_entry(dev, tpid);
	if (state != NULL) {
		mutex_lock(&state->lock);
		item->tp_handle = tpid;
		item->ref_cnt = (uint32_t)kref_read(&state->ref_cnt);
		item->status = (uint32_t)state->tpid_status;
		item->found = 1;
		item->alloced = state->alloced ? 1 : 0;
		mutex_unlock(&state->lock);
		ubcore_tpid_state_kref_put(state);
	} else {
		(void)memset(item, 0, sizeof(*item));
		item->tp_handle = tpid;
		/* not found: found = 0 and an invalid status */
		item->status = (uint32_t)UBCORE_TPID_MAX;
	}

	qb->used += (uint32_t)sizeof(*item);
	qb->out_cnt = 1;
	return 0;
}

/*
 * TPID_LIST, mode LIST: dump the dev->ht[UBCORE_HT_TPID_LIST] buckets
 * starting at the (bucket << 32 | lpos) cursor, one variable-size
 * ubcore_h2d_tpid_record per entry, until the batch is full.
 */
static int ubcore_h2d_fill_tpid_list(struct ubcore_device *dev,
				     struct ubcore_h2d_query_buf *qb, uint64_t key)
{
	struct ubcore_hash_table *ht = &dev->ht[UBCORE_HT_TPID_LIST];
	struct ubcore_h2d_tpid_record *rec;
	struct ubcore_tpid_list *tl;
	struct ubcore_tpid_list_node *node;
	uint32_t bucket = (uint32_t)(key >> 32);
	uint32_t lpos = (uint32_t)key;
	uint32_t rec_hdr_len;

	rec_hdr_len = (uint32_t)offsetof(struct ubcore_h2d_tpid_record, tp_handles);

	spin_lock(&ht->lock);
	if (ht->head != NULL) {
		while (bucket < ht->p.size) {
			struct ubcore_tpid_list *found = NULL;
			struct ubcore_tpid_list *pos_tl;
			uint32_t rec_size;
			uint64_t *handles;
			uint32_t tp_copied;
			uint32_t pos = 0;

			hlist_for_each_entry(pos_tl, &ht->head[bucket], hnode) {
				if (pos == lpos) {
					found = pos_tl;
					break;
				}
				pos++;
			}
			if (found == NULL) {
				bucket++;
				lpos = 0;
				continue;
			}
			ubcore_tpid_list_get(found);
			spin_unlock(&ht->lock);

			/* one record; fields are protected by tl->lock */
			mutex_lock(&found->lock);
			rec_size = rec_hdr_len +
				(uint64_t)found->cnt * (uint32_t)sizeof(uint64_t);
			if (qb->used + rec_size > qb->cap) {
				mutex_unlock(&found->lock);
				ubcore_tpid_list_kref_put(found);
				if (qb->out_cnt == 0) {
					/* not even one record fits */
					return -ENOSPC;
				}
				qb->more = 1;
				qb->next_key = ((uint64_t)bucket << 32) |
					(uint64_t)lpos;
				return 0;
			}

			rec = (struct ubcore_h2d_tpid_record *)(qb->items + qb->used);
			ubcore_h2d_copy_tpid_key(&rec->key, &found->lk);
			rec->ref_cnt = (uint32_t)kref_read(&found->ref_cnt);
			rec->start_idx = 0;

			handles = rec->tp_handles;
			tp_copied = 0;
			list_for_each_entry(node, &found->create_list, node) {
				handles[tp_copied++] =
					node->tp_info.tp_handle.value;
				if (tp_copied >= found->cnt)
					break;
			}
			rec->tp_cnt = tp_copied;
			mutex_unlock(&found->lock);
			ubcore_tpid_list_kref_put(found);

			qb->used += rec_hdr_len +
				tp_copied * (uint32_t)sizeof(uint64_t);
			qb->out_cnt++;
			lpos++;
			spin_lock(&ht->lock);
		}
	}
	spin_unlock(&ht->lock);
	qb->more = 0;
	qb->next_key = 0;
	return 0;
}

/*
 * TPID_REUSE, mode LIST: dump the dev->ht[UBCORE_HT_TPID_REUSE] buckets
 * starting at the (bucket << 32 | lpos) cursor, one fixed-size
 * ubcore_h2d_tpid_reuse_item per entry, until the batch is full.
 */
static int ubcore_h2d_fill_tpid_reuse(struct ubcore_device *dev,
				      struct ubcore_h2d_query_buf *qb, uint64_t key)
{
	struct ubcore_hash_table *ht = &dev->ht[UBCORE_HT_TPID_REUSE];
	struct ubcore_h2d_tpid_reuse_item *item;
	struct ubcore_tpid_reuse *reuse;
	uint32_t bucket = (uint32_t)(key >> 32);
	uint32_t lpos = (uint32_t)key;

	spin_lock(&ht->lock);
	if (ht->head != NULL) {
		while (bucket < ht->p.size) {
			struct ubcore_tpid_reuse *found = NULL;
			struct ubcore_tpid_reuse *pos_reuse;
			uint32_t pos = 0;

			hlist_for_each_entry(pos_reuse, &ht->head[bucket],
					     hnode) {
				if (pos == lpos) {
					found = pos_reuse;
					kref_get(&found->ref_cnt);
					break;
				}
				pos++;
			}
			if (found == NULL) {
				bucket++;
				lpos = 0;
				continue;
			}
			spin_unlock(&ht->lock);

			if (qb->cap - qb->used < (uint32_t)sizeof(*item)) {
				ubcore_tpid_reuse_kref_put(found);
				if (qb->out_cnt == 0)
					return -ENOSPC;
				qb->more = 1;
				qb->next_key = ((uint64_t)bucket << 32) |
					(uint64_t)lpos;
				return 0;
			}

			item = (struct ubcore_h2d_tpid_reuse_item *)
				(qb->items + qb->used);
			mutex_lock(&found->lock);
			ubcore_h2d_copy_tpid_key(&item->key, &found->rk.lk);
			item->stag = found->rk.stag;
			item->dtag = found->rk.dtag;
			item->peer_tp_handle = found->peer_tp_handle.value;
			item->reuse_state = (uint32_t)found->reuse_state;
			item->use_cnt = (int32_t)atomic_read(&found->use_cnt);
			item->tx_psn = found->tx_psn;
			item->is_ref = found->is_ref ? 1 : 0;
			mutex_unlock(&found->lock);
			ubcore_tpid_reuse_kref_put(found);

			qb->used += (uint32_t)sizeof(*item);
			qb->out_cnt++;
			lpos++;
			spin_lock(&ht->lock);
		}
	}
	spin_unlock(&ht->lock);
	qb->more = 0;
	qb->next_key = 0;
	return 0;
}

/* ---------- resource queries: JFC / JFS / JFR / JETTY / RC ---------- */

static uint32_t ubcore_h2d_res_val_len(uint32_t cmd)
{
	switch (cmd) {
	case UBCORE_QUERY_NPU_CMD_JFC_LIST:
		return (uint32_t)sizeof(struct ubcore_res_jfc_val);
	case UBCORE_QUERY_NPU_CMD_JFS_LIST:
		return (uint32_t)sizeof(struct ubcore_res_jfs_val);
	case UBCORE_QUERY_NPU_CMD_JFR_LIST:
		return (uint32_t)sizeof(struct ubcore_res_jfr_val);
	case UBCORE_QUERY_NPU_CMD_JETTY_LIST:
		return (uint32_t)sizeof(struct ubcore_res_jetty_val);
	case UBCORE_QUERY_NPU_CMD_RC_LIST:
		return (uint32_t)sizeof(struct ubcore_res_rc_val);
	default:
		return 0;
	}
}

static uint32_t ubcore_h2d_res_item_len(uint32_t cmd)
{
	switch (cmd) {
	case UBCORE_QUERY_NPU_CMD_JFC_LIST:
		return (uint32_t)sizeof(struct ubcore_h2d_jfc_item);
	case UBCORE_QUERY_NPU_CMD_JFS_LIST:
		return (uint32_t)sizeof(struct ubcore_h2d_jfs_item);
	case UBCORE_QUERY_NPU_CMD_JFR_LIST:
		return (uint32_t)sizeof(struct ubcore_h2d_jfr_item);
	case UBCORE_QUERY_NPU_CMD_JETTY_LIST:
		return (uint32_t)sizeof(struct ubcore_h2d_jetty_item);
	case UBCORE_QUERY_NPU_CMD_RC_LIST:
		return (uint32_t)sizeof(struct ubcore_h2d_rc_item);
	default:
		return 0;
	}
}

static uint8_t ubcore_h2d_res_key_type(uint32_t cmd)
{
	switch (cmd) {
	case UBCORE_QUERY_NPU_CMD_JFC_LIST:
		return (uint8_t)UBCORE_RES_KEY_JFC;
	case UBCORE_QUERY_NPU_CMD_JFS_LIST:
		return (uint8_t)UBCORE_RES_KEY_JFS;
	case UBCORE_QUERY_NPU_CMD_JFR_LIST:
		return (uint8_t)UBCORE_RES_KEY_JFR;
	case UBCORE_QUERY_NPU_CMD_JETTY_LIST:
		return (uint8_t)UBCORE_RES_KEY_JETTY;
	case UBCORE_QUERY_NPU_CMD_RC_LIST:
		return (uint8_t)UBCORE_RES_KEY_RC;
	default:
		return 0;
	}
}

static void ubcore_h2d_copy_res_item(uint32_t cmd, const void *res_val, void *item)
{
	switch (cmd) {
	case UBCORE_QUERY_NPU_CMD_JFC_LIST: {
		const struct ubcore_res_jfc_val *val = res_val;
		struct ubcore_h2d_jfc_item *it = item;

		it->jfc_id = val->jfc_id;
		it->state = val->state;
		it->depth = val->depth;
		break;
	}
	case UBCORE_QUERY_NPU_CMD_JFS_LIST: {
		const struct ubcore_res_jfs_val *val = res_val;
		struct ubcore_h2d_jfs_item *it = item;

		it->jfs_id = val->jfs_id;
		it->state = val->state;
		it->priority = val->priority;
		it->depth = val->depth;
		it->jfc_id = val->jfc_id;
		break;
	}
	case UBCORE_QUERY_NPU_CMD_JFR_LIST: {
		const struct ubcore_res_jfr_val *val = res_val;
		struct ubcore_h2d_jfr_item *it = item;

		it->jfr_id = val->jfr_id;
		it->state = val->state;
		it->depth = val->depth;
		it->jfc_id = val->jfc_id;
		break;
	}
	case UBCORE_QUERY_NPU_CMD_JETTY_LIST: {
		const struct ubcore_res_jetty_val *val = res_val;
		struct ubcore_h2d_jetty_item *it = item;

		it->jetty_id = val->jetty_id;
		it->send_jfc_id = val->send_jfc_id;
		it->recv_jfc_id = val->recv_jfc_id;
		it->jfr_id = val->jfr_id;
		it->jfs_depth = val->jfs_depth;
		it->state = val->state;
		it->priority = val->priority;
		break;
	}
	case UBCORE_QUERY_NPU_CMD_RC_LIST: {
		const struct ubcore_res_rc_val *val = res_val;
		struct ubcore_h2d_rc_item *it = item;

		it->type = val->type;
		it->rc_id = val->rc_id;
		it->depth = val->depth;
		it->state = val->state;
		break;
	}
	default:
		break;
	}
}

/* by-id resource query: one item, filled from the driver val struct */
static int ubcore_h2d_fill_res_item_by_key(struct ubcore_device *dev, uint32_t cmd,
					   uint32_t id, void *item)
{
	struct ubcore_res_key key = { 0 };
	struct ubcore_res_val val = { 0 };
	uint32_t res_len;
	void *res_buf;
	int ret;

	res_len = ubcore_h2d_res_val_len(cmd);
	if (res_len == 0)
		return -EINVAL;

	res_buf = kzalloc(res_len, GFP_KERNEL);
	if (res_buf == NULL)
		return -ENOMEM;

	key.type = ubcore_h2d_res_key_type(cmd);
	key.key = id;
	key.key_cnt = 1;
	val.addr = (uint64_t)res_buf;
	val.len = res_len;

	ret = ubcore_query_resource(dev, &key, &val);
	if (ret != 0) {
		kfree(res_buf);
		return ret;
	}

	ubcore_h2d_copy_res_item(cmd, res_buf, item);
	kfree(res_buf);
	return 0;
}

/* res cmd, mode BY_KEY: one item keyed by the id */
static int ubcore_h2d_fill_res_by_key(struct ubcore_device *dev, uint32_t cmd,
				      struct ubcore_h2d_query_buf *qb, uint64_t key)
{
	uint32_t item_len = ubcore_h2d_res_item_len(cmd);
	int ret;

	if (item_len == 0)
		return -EINVAL;
	if (qb->cap < item_len)
		return -ENOSPC;

	ret = ubcore_h2d_fill_res_item_by_key(dev, cmd, (uint32_t)key,
					      qb->items);
	if (ret != 0)
		return ret;

	qb->used = item_len;
	qb->out_cnt = 1;
	return 0;
}

/*
 * res cmd, mode LIST: query the full id list from the driver, then map the
 * ids from the start index in key into items; failing ids are skipped with
 * a log so the cursor keeps moving.
 */
static int ubcore_h2d_fill_res_list(struct ubcore_device *dev, uint32_t cmd,
				    struct ubcore_h2d_query_buf *qb, uint64_t key)
{
	struct ubcore_res_key res_key = { 0 };
	struct ubcore_res_val val = { 0 };
	struct ubcore_res_list_val *list_val;
	uint32_t item_len = ubcore_h2d_res_item_len(cmd);
	uint32_t start = (uint32_t)key;
	uint32_t i;
	int ret;

	if (item_len == 0)
		return -EINVAL;

	list_val = kzalloc(sizeof(*list_val), GFP_KERNEL);
	if (list_val == NULL)
		return -ENOMEM;

	res_key.type = ubcore_h2d_res_key_type(cmd);
	res_key.key_cnt = 0; /* query the id list */
	val.addr = (uint64_t)list_val;
	val.len = (uint32_t)sizeof(*list_val);

	ret = ubcore_query_resource(dev, &res_key, &val);
	if (ret != 0) {
		kfree(list_val);
		ubcore_log_err_rl("Failed to query res list, cmd: %u, ret: %d.\n",
				cmd, ret);
		return ret;
	}

	for (i = start; i < list_val->cnt &&
	     qb->cap - qb->used >= item_len &&
	     qb->out_cnt < UBCORE_H2D_MAX_ITEM_CNT; i++) {
		ret = ubcore_h2d_fill_res_item_by_key(dev, cmd,
				list_val->list[i], qb->items + qb->used);
		if (ret != 0) {
			/* skip the broken entry, keep the cursor moving */
			ubcore_log_err_rl("Failed to query res %u, id: %u, ret: %d.\n",
					  cmd, list_val->list[i], ret);
			continue;
		}
		qb->used += item_len;
		qb->out_cnt++;
	}

	qb->more = (i < list_val->cnt) ? 1 : 0;
	qb->next_key = (qb->more != 0) ? (uint64_t)i : 0;

	/* the driver allocated the id list, urma recycles it */
	vfree(list_val->list);
	kfree(list_val);
	return 0;
}

static int ubcore_h2d_query_npu_handler(struct ubcore_h2d_context *ctx,
	const struct ubcore_h2d_hdp_base_header *hdr,
	const union ubcore_eid *src_eid, const void *payload, uint32_t payload_len)
{
	const struct ubcore_h2d_hdp_query_npu_req *req = payload;
	struct ubcore_h2d_query_buf qb;
	struct ubcore_device *dev;
	char dev_name[UBCORE_MAX_DEV_NAME];
	uint32_t cmd;
	uint32_t mode;
	uint64_t key;
	uint32_t msn;
	int ret;

	if (payload_len < (uint32_t)sizeof(*req))
		return -EINVAL;

	/* dev_name is not guaranteed to be NUL-terminated on the wire */
	(void)memcpy(dev_name, req->dev_name, UBCORE_MAX_DEV_NAME - 1);
	dev_name[UBCORE_MAX_DEV_NAME - 1] = '\0';

	cmd = le32_to_cpu(req->cmd);
	mode = le32_to_cpu(req->mode);
	key = le64_to_cpu(req->key);
	msn = le32_to_cpu(hdr->msn);

	if (cmd >= UBCORE_QUERY_NPU_CMD_MAX ||
	    mode >= UBCORE_H2D_QUERY_MODE_MAX) {
		ubcore_log_err_rl("Invalid query cmd: %u, mode: %u.\n", cmd, mode);
		(void)ubcore_h2d_send_response(ctx, src_eid,
			UBCORE_H2D_HDP_MSG_QUERY_NPU_RESP, msn, 0,
			UBCORE_H2D_STATUS_EINVAL, NULL, 0);
		return 0;
	}

	dev = ubcore_find_device_with_name(dev_name);
	if (dev == NULL) {
		ubcore_log_err_rl("h2d query: dev %s not found.\n", dev_name);
		(void)ubcore_h2d_send_response(ctx, src_eid,
			UBCORE_H2D_HDP_MSG_QUERY_NPU_RESP, msn, 0,
			UBCORE_H2D_STATUS_ENODEV, NULL, 0);
		return 0;
	}

	ret = ubcore_h2d_query_buf_init(&qb, hdr);
	if (ret != 0)
		goto put_dev;

	switch (cmd) {
	case UBCORE_QUERY_NPU_CMD_TPID_STATE:
		if (mode != UBCORE_H2D_QUERY_MODE_BY_KEY) {
			ret = -EINVAL;
			break;
		}
		ret = ubcore_h2d_fill_tpid_state(dev, &qb, key);
		break;
	case UBCORE_QUERY_NPU_CMD_TPID_LIST:
		if (mode != UBCORE_H2D_QUERY_MODE_LIST) {
			ret = -EINVAL;
			break;
		}
		ret = ubcore_h2d_fill_tpid_list(dev, &qb, key);
		break;
	case UBCORE_QUERY_NPU_CMD_TPID_REUSE:
		if (mode != UBCORE_H2D_QUERY_MODE_LIST) {
			ret = -EINVAL;
			break;
		}
		ret = ubcore_h2d_fill_tpid_reuse(dev, &qb, key);
		break;
	case UBCORE_QUERY_NPU_CMD_JFC_LIST:
	case UBCORE_QUERY_NPU_CMD_JFS_LIST:
	case UBCORE_QUERY_NPU_CMD_JFR_LIST:
	case UBCORE_QUERY_NPU_CMD_JETTY_LIST:
	case UBCORE_QUERY_NPU_CMD_RC_LIST:
		if (mode == UBCORE_H2D_QUERY_MODE_BY_KEY)
			ret = ubcore_h2d_fill_res_by_key(dev, cmd, &qb, key);
		else
			ret = ubcore_h2d_fill_res_list(dev, cmd, &qb, key);
		break;
	default:
		ret = -EINVAL;
		break;
	}

	if (ret == -ENOSPC && qb.write_mode != 0) {
		/* the result does not fit inline and the host asked for the
		 * write-mode channel: try the (Part 2) write response */
		int wret = ubcore_h2d_write_respond(ctx, hdr, src_eid,
						   qb.items, qb.used);

		if (wret == 0)
			goto free_buf;
		/* Part 1: the write channel is not available yet, report the
		 * inline overflow to the caller */
		(void)ubcore_h2d_send_response(ctx, src_eid,
			UBCORE_H2D_HDP_MSG_QUERY_NPU_RESP, msn, 0,
			UBCORE_H2D_STATUS_EMSGSIZE, NULL, 0);
		goto free_buf;
	}

	if (ret != 0) {
		ubcore_log_err_rl("h2d query fill failed, cmd: %u, mode: %u, ret: %d.\n",
			       cmd, mode, ret);
		(void)ubcore_h2d_send_response(ctx, src_eid,
			UBCORE_H2D_HDP_MSG_QUERY_NPU_RESP, msn, 0,
			ubcore_h2d_errno_to_status(ret), NULL, 0);
		goto free_buf;
	}

	/* success: fill the resp data header and post data area in one msg */
	qb.data_hdr->cmd = cpu_to_le32(cmd);
	qb.data_hdr->mode = cpu_to_le32(mode);
	qb.data_hdr->out_cnt = cpu_to_le32(qb.out_cnt);
	qb.data_hdr->more = cpu_to_le32(qb.more);
	qb.data_hdr->next_key = cpu_to_le64(qb.next_key);
	(void)ubcore_h2d_send_response(ctx, src_eid,
		UBCORE_H2D_HDP_MSG_QUERY_NPU_RESP, msn, 0,
		UBCORE_H2D_STATUS_OK, qb.data_hdr,
		(uint32_t)sizeof(*qb.data_hdr) + qb.used);

free_buf:
	kfree(qb.data_hdr);
put_dev:
	ubcore_put_device(dev);
	return 0;
}

static const struct ubcore_h2d_opt g_ubcore_h2d_query_opt = {
	.msg_type = UBCORE_H2D_HDP_MSG_QUERY_NPU_REQ,
	.min_len = sizeof(struct ubcore_h2d_hdp_query_npu_req),
	.max_len = sizeof(struct ubcore_h2d_hdp_query_npu_req),
	.handler = ubcore_h2d_query_npu_handler,
};

int ubcore_h2d_query_register_opt(void)
{
	return ubcore_h2d_register_opt(&g_ubcore_h2d_query_opt);
}

void ubcore_h2d_query_unregister_opt(void)
{
	ubcore_h2d_unregister_opt(UBCORE_H2D_HDP_MSG_QUERY_NPU_REQ);
}
