// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 *
 * Description: ub_mad datapath implementation
 * Author: Chen Yutao
 * Create: 2025-02-21
 * Note:
 * History: 2025-02-21: create file
 */

#include <linux/jiffies.h>
#include <linux/jhash.h>
#include <ub/urma/ubcore_uapi.h>
#include "ubcore_main_ue_eid.h"
#include "net/ubcore_cm.h"
#include "net/ubcore_protocol.h"
#include "ubcore_log.h"
#include "ubcore_priv.h"
#include "ub_mad_priv.h"

uint32_t ubcore_max_retry_cnt = 11;
uint32_t ubmad_retry_interval_ms = 2;

/** reliable communication **/
/* msn mgr */
void ubmad_init_msn_mgr(struct ubmad_msn_mgr *msn_mgr)
{
	uint32_t idx;

	for (idx = 0; idx < UBMAD_MSN_HLIST_SIZE; idx++)
		INIT_HLIST_HEAD(&msn_mgr->msn_hlist[idx]);
	spin_lock_init(&msn_mgr->msn_hlist_lock);
	atomic64_set(&msn_mgr->msn_gen, 0);
	atomic_set(&msn_mgr->cnt, 0);
	INIT_LIST_HEAD(&msn_mgr->msn_lru_list);
}

void ubmad_uninit_msn_mgr(struct ubmad_msn_mgr *msn_mgr)
{
	struct ubmad_msn_node *msn_node;
	struct ubmad_rt_work *rt_work;
	unsigned long flag;
	uint32_t idx;

	spin_lock_irqsave(&msn_mgr->msn_hlist_lock, flag);
	for (idx = 0; idx < UBMAD_MSN_HLIST_SIZE; idx++) {
		while (!hlist_empty(&msn_mgr->msn_hlist[idx])) {
			msn_node = hlist_entry(msn_mgr->msn_hlist[idx].first,
					       struct ubmad_msn_node, node);
			rt_work = msn_node->rt_work;
			msn_node->rt_work = NULL;
			hlist_del(&msn_node->node);
			if (!list_empty(&msn_node->lru_node))
				list_del(&msn_node->lru_node);
			spin_unlock_irqrestore(&msn_mgr->msn_hlist_lock, flag);

			/* cancel_delayed_work_sync() may sleep, no spinlock held */
			if (rt_work != NULL) {
				cancel_delayed_work_sync(&rt_work->delay_work);
				kfree(rt_work);
			}
			kfree(msn_node);

			spin_lock_irqsave(&msn_mgr->msn_hlist_lock, flag);
		}
	}
	atomic_set(&msn_mgr->cnt, 0);
	INIT_LIST_HEAD(&msn_mgr->msn_lru_list);
	spin_unlock_irqrestore(&msn_mgr->msn_hlist_lock, flag);
}

/* msn node */
static uint32_t ubmad_reliable_hash(uint64_t msn, uint32_t msg_type, uint32_t size)
{
	uint64_t key[2] = { msn, msg_type };

	return jhash(key, sizeof(key), 0) % size;
}

static struct ubmad_msn_node *
ubmad_create_msn_node(uint64_t msn, uint32_t msg_type,
		      struct ubmad_msn_mgr *msn_mgr)
{
	struct ubmad_msn_node *msn_node;
	unsigned long flag;
	uint32_t hash;

	msn_node = kzalloc(sizeof(struct ubmad_msn_node), GFP_KERNEL);
	if (IS_ERR_OR_NULL(msn_node))
		return ERR_PTR(-ENOMEM);

	msn_node->msn = msn;
	msn_node->msg_type = msg_type;
	msn_node->rt_work = NULL;
	INIT_HLIST_NODE(&msn_node->node);
	INIT_LIST_HEAD(&msn_node->lru_node);

	hash = ubmad_reliable_hash(msn, msg_type, UBMAD_MSN_HLIST_SIZE);
	spin_lock_irqsave(&msn_mgr->msn_hlist_lock, flag);
	hlist_add_head(&msn_node->node, &msn_mgr->msn_hlist[hash]);
	atomic_inc(&msn_mgr->cnt);
	spin_unlock_irqrestore(&msn_mgr->msn_hlist_lock, flag);

	return msn_node;
}

static void ubmad_destroy_msn_node(struct ubmad_msn_node *msn_node,
				   struct ubmad_msn_mgr *msn_mgr)
{
	unsigned long flag;

	spin_lock_irqsave(&msn_mgr->msn_hlist_lock, flag);
	hlist_del(&msn_node->node);
	if (!list_empty(&msn_node->lru_node))
		list_del(&msn_node->lru_node);
	atomic_dec(&msn_mgr->cnt);
	kfree(msn_node);
	spin_unlock_irqrestore(&msn_mgr->msn_hlist_lock, flag);
}

static bool ubmad_check_recv_msn_duplicate(struct ubmad_msn_mgr *msn_mgr,
					    uint64_t msn, uint32_t msg_type)
{
	struct ubmad_msn_node *cur;
	struct ubmad_msn_node *new_node;
	struct hlist_node *next;
	unsigned long flag;
	uint32_t hash = ubmad_reliable_hash(msn, msg_type, UBMAD_MSN_HLIST_SIZE);
	bool duplicate = false;

	/* Pre-allocate node outside the spinlock to allow GFP_KERNEL. */
	new_node = kzalloc(sizeof(struct ubmad_msn_node), GFP_KERNEL);
	if (IS_ERR_OR_NULL(new_node)) {
		ubcore_log_err_rl("Failed to alloc recv msn_node, msg_type %u msn %llu.\n",
			     msg_type, msn);
		return false;
	}
	new_node->msn = msn;
	new_node->msg_type = msg_type;
	INIT_HLIST_NODE(&new_node->node);
	INIT_LIST_HEAD(&new_node->lru_node);

	/* Atomic find-or-insert under a single critical section. */
	spin_lock_irqsave(&msn_mgr->msn_hlist_lock, flag);
	hlist_for_each_entry_safe(cur, next, &msn_mgr->msn_hlist[hash], node) {
		if (cur->msn == msn && cur->msg_type == msg_type) {
			list_move_tail(&cur->lru_node, &msn_mgr->msn_lru_list);
			duplicate = true;
			break;
		}
	}
	if (!duplicate) {
		hlist_add_head(&new_node->node, &msn_mgr->msn_hlist[hash]);
		list_add_tail(&new_node->lru_node, &msn_mgr->msn_lru_list);
		atomic_inc(&msn_mgr->cnt);
	}
	spin_unlock_irqrestore(&msn_mgr->msn_hlist_lock, flag);

	if (duplicate) {
		kfree(new_node);
		ubcore_log_info_rl("Recv duplicate msg_type %u msn %llu, already processed.\n",
			      msg_type, msn);
		return true;
	}

	if (atomic_read(&msn_mgr->cnt) > UBMAD_RECV_MSN_MAX) {
		spin_lock_irqsave(&msn_mgr->msn_hlist_lock, flag);
		cur = list_first_entry_or_null(
			&msn_mgr->msn_lru_list, struct ubmad_msn_node, lru_node);
		if (!IS_ERR_OR_NULL(cur)) {
			hlist_del(&cur->node);
			list_del(&cur->lru_node);
			atomic_dec(&msn_mgr->cnt);
			spin_unlock_irqrestore(&msn_mgr->msn_hlist_lock, flag);
			ubcore_log_info_rl("Evict oldest recv msn %llu, cnt %d.\n",
				      cur->msn, atomic_read(&msn_mgr->cnt));
			kfree(cur);
		} else {
			spin_unlock_irqrestore(&msn_mgr->msn_hlist_lock, flag);
		}
	}

	ubcore_log_info_rl("Recv new msg_type %u msn %llu, added to recv_msn_mgr, cnt %d.\n",
		      msg_type, msn, atomic_read(&msn_mgr->cnt));
	return false;
}

/* init retransmit buffer */
static struct ubmad_ini_rtbuffer *ubmad_create_ini_rtbuffer(
				struct ubmad_tjetty *tjetty, uint64_t msn, uint32_t msg_type,
				void *data, uint32_t payload_len)
{
	struct ubmad_ini_rtbuffer *ini_rt_buffer;
	unsigned long flag;
	uint32_t hash;

	if (payload_len > UBMAD_RTBUFFER_PKTSIZE)
		return NULL;

	ini_rt_buffer = vzalloc(sizeof(struct ubmad_ini_rtbuffer));
	if (IS_ERR_OR_NULL(ini_rt_buffer))
		return NULL;

	ini_rt_buffer->msn = msn;
	ini_rt_buffer->msg_type = msg_type;
	ini_rt_buffer->payload_len = payload_len;
	memcpy(ini_rt_buffer->data, data, payload_len);
	INIT_HLIST_NODE(&ini_rt_buffer->node);

	hash = ubmad_reliable_hash(msn, msg_type, UBMAD_INI_RTBUFFER_SIZE);
	spin_lock_irqsave(&tjetty->ini_rt_spinlock, flag);
	hlist_add_head(&ini_rt_buffer->node, &tjetty->ini_rt_hlist[hash]);
	spin_unlock_irqrestore(&tjetty->ini_rt_spinlock, flag);

	return ini_rt_buffer;
}

/*
 * Safely copy out ini rtbuffer payload while holding ini_rt_spinlock.
 * Unlike ubmad_get_ini_rtbuffer() (now removed), this function does not
 * return a pointer that could be UAF'd after the lock is dropped.
 * Return: payload length on success, 0 if not found or dst too small.
 */
static uint32_t ubmad_copy_ini_rtbuffer(struct ubmad_tjetty *tjetty,
					uint64_t msn, uint32_t msg_type,
					void *dst, uint32_t dst_len)
{
	struct ubmad_ini_rtbuffer *cur;
	struct hlist_node *next;
	unsigned long flag;
	uint32_t payload_len = 0;
	uint32_t hash;

	hash = ubmad_reliable_hash(msn, msg_type, UBMAD_INI_RTBUFFER_SIZE);
	spin_lock_irqsave(&tjetty->ini_rt_spinlock, flag);
	hlist_for_each_entry_safe(cur, next, &tjetty->ini_rt_hlist[hash], node) {
		if (cur->msn == msn && cur->msg_type == msg_type) {
			payload_len = cur->payload_len;
			if (payload_len > dst_len)
				payload_len = 0;
			else
				memcpy(dst, cur->data, payload_len);
			break;
		}
	}
	spin_unlock_irqrestore(&tjetty->ini_rt_spinlock, flag);
	return payload_len;
}

static void ubmad_release_ini_rtbuffer(
		struct ubmad_tjetty *tjetty, uint64_t msn, uint32_t msg_type)
{
	struct ubmad_ini_rtbuffer *cur;
	unsigned long flag;
	struct hlist_node *next;
	uint32_t hash;

	hash = ubmad_reliable_hash(msn, msg_type, UBMAD_INI_RTBUFFER_SIZE);
	spin_lock_irqsave(&tjetty->ini_rt_spinlock, flag);
	hlist_for_each_entry_safe(cur, next, &tjetty->ini_rt_hlist[hash], node) {
		if (cur->msn == msn && cur->msg_type == msg_type) {
			hlist_del(&cur->node);
			spin_unlock_irqrestore(&tjetty->ini_rt_spinlock, flag);
			vfree(cur);
			return;
		}
	}
	spin_unlock_irqrestore(&tjetty->ini_rt_spinlock, flag);
	ubcore_log_info_rl("Failed to release ini rtbuffer: already releasd.\n");
}

/* target retransmit buffer hash node */
static struct ubmad_tgt_hash_node *ubmad_get_tgt_hash_node(
		struct ubmad_tjetty *tjetty, uint64_t msn, uint32_t msg_type)
{
	struct ubmad_tgt_hash_node *cur;
	unsigned long flag;
	struct hlist_node *next;
	uint32_t hash;

	hash = ubmad_reliable_hash(msn, msg_type, UBMAD_TGT_HASH_SIZE);
	spin_lock_irqsave(&tjetty->tgt_hash_lock, flag);
	hlist_for_each_entry_safe(cur, next, &tjetty->tgt_hash_hlist[hash], node) {
		if (cur->msn == msn && cur->msg_type == msg_type) {
			spin_unlock_irqrestore(&tjetty->tgt_hash_lock, flag);
			return cur;
		}
	}
	spin_unlock_irqrestore(&tjetty->tgt_hash_lock, flag);
	return NULL;
}

static struct ubmad_tgt_hash_node *ubmad_find_and_create_tgt_hash_node(
				struct ubmad_tjetty *tjetty, uint64_t msn,
				uint32_t msg_type, uint8_t *tgt_flag)
{
	struct ubmad_tgt_hash_node *tgt_hash_node;
	struct ubmad_tgt_hash_node *cur;
	unsigned long flag;
	struct hlist_node *next;
	uint32_t hash;

	tgt_hash_node = kzalloc(sizeof(struct ubmad_tgt_hash_node), GFP_KERNEL);
	if (IS_ERR_OR_NULL(tgt_hash_node))
		return NULL;

	hash = ubmad_reliable_hash(msn, msg_type, UBMAD_TGT_HASH_SIZE);
	spin_lock_irqsave(&tjetty->tgt_hash_lock, flag);

	hlist_for_each_entry_safe(cur, next, &tjetty->tgt_hash_hlist[hash], node) {
		if (cur->msn == msn && cur->msg_type == msg_type) {
			spin_unlock_irqrestore(&tjetty->tgt_hash_lock, flag);
			kfree(tgt_hash_node);
			return cur;
		}
	}
	tgt_hash_node->msn = msn;
	tgt_hash_node->msg_type = msg_type;
	tgt_hash_node->idx = atomic64_fetch_inc(&tjetty->tgt_idx_gen);
	INIT_HLIST_NODE(&tgt_hash_node->node);
	(*tgt_flag) = 1;

	hlist_add_head(&tgt_hash_node->node, &tjetty->tgt_hash_hlist[hash]);
	spin_unlock_irqrestore(&tjetty->tgt_hash_lock, flag);

	return tgt_hash_node;
}

static void ubmad_release_tgt_hash_node(
		struct ubmad_tjetty *tjetty, uint64_t msn, uint32_t msg_type)
{
	struct ubmad_tgt_hash_node *cur;
	unsigned long flag;
	struct hlist_node *next;
	uint32_t hash;

	hash = ubmad_reliable_hash(msn, msg_type, UBMAD_TGT_HASH_SIZE);
	spin_lock_irqsave(&tjetty->tgt_hash_lock, flag);
	hlist_for_each_entry_safe(cur, next, &tjetty->tgt_hash_hlist[hash], node) {
		if (cur->msn == msn && cur->msg_type == msg_type) {
			hlist_del(&cur->node);
			kfree(cur);
			spin_unlock_irqrestore(&tjetty->tgt_hash_lock, flag);
			return;
		}
	}
	spin_unlock_irqrestore(&tjetty->tgt_hash_lock, flag);
}

/* repost send conn data */
static int ubmad_repost_send_conn_data(struct ubmad_rt_work *rt_work)
{
	struct ubmad_jetty_resource *rsrc = rt_work->rsrc;
	union ubcore_eid dst = rt_work->dst;
	struct ubmad_tjetty *tjetty = ubmad_get_tjetty(&dst, rsrc);
	uint64_t msn = rt_work->msn;
	int ret = 0;

	if (IS_ERR_OR_NULL(tjetty))
		return -1;

	/* rsrc may be partially destroyed while rt_work is pending */
	if (IS_ERR_OR_NULL(rsrc->jetty) || IS_ERR_OR_NULL(rsrc->send_seg) ||
	    IS_ERR_OR_NULL(rsrc->send_seg_bitmap)) {
		ubmad_put_tjetty(tjetty);
		return -1;
	}

	uint32_t sge_idx;
	uint64_t sge_addr;
	struct ubcore_jetty *jetty = rsrc->jetty;
	struct ubcore_sge sge = { 0 };
	struct ubcore_jfs_wr jfs_wr = { 0 };
	struct ubcore_jfs_wr *jfs_bad_wr = NULL;

	/* make segment */
	sge_idx = ubmad_bitmap_get_id(rsrc->send_seg_bitmap);
	if (sge_idx >= rsrc->send_seg_bitmap->size) {
		ubcore_log_err_rl("get sge_idx failed\n");
		ubmad_put_tjetty(tjetty);
		return -1;
	}

	sge_addr = rsrc->send_seg->seg.ubva.va +
				(uint64_t)rsrc->cfg.sge_size * sge_idx;

	/* make message - copy under lock to avoid UAF race with release_ini_rtbuffer */
	uint32_t payload_len = ubmad_copy_ini_rtbuffer(tjetty, msn,
					rt_work->msg_type,
					(void *)sge_addr, UBMAD_RTBUFFER_PKTSIZE);

	if (payload_len == 0) {
		ubcore_log_info_rl("Failed to get rtbuffer in repost, msn = %llu.\n", msn);
		goto repost_put_id;
	}

	/* make work request */
	jfs_wr.opcode = UBCORE_OPC_SEND;
	jfs_wr.tjetty = tjetty->tjetty;
	sge.addr = sge_addr;
	sge.len = payload_len;
	sge.tseg = rsrc->send_seg;
	jfs_wr.send.src.sge = &sge;
	jfs_wr.send.src.num_sge = 1;
	jfs_wr.user_ctx = sge_addr;
	jfs_wr.flag.bs.complete_enable = 1;

	if (atomic_fetch_add(1, &rsrc->tx_in_queue) >=
		UBMAD_TX_THREDSHOLD(rsrc->cfg.send_sge_num)) {
		atomic_fetch_sub(1, &rsrc->tx_in_queue);
		ubcore_log_err_rl("Invalid threshold, tx_in_queue: %u.\n",
			     (uint32_t)atomic_read(&rsrc->tx_in_queue));
		ret = -1;
		goto repost_put_id;
	}
	ret = ubcore_post_jetty_send_wr(jetty, &jfs_wr, &jfs_bad_wr);
	if (ret != 0) {
		ubcore_log_err_rl("ubcore post send failed. msn %llu eid " EID_FMT
			     "\n", msn, EID_ARGS(dst));
		atomic_fetch_sub(1, &rsrc->tx_in_queue);
		goto repost_put_id;
	}
	ubmad_put_tjetty(tjetty);
	return 0;

repost_put_id:
	ubmad_put_tjetty(tjetty);
	(void)ubmad_bitmap_put_id(rsrc->send_seg_bitmap, sge_idx);
	return -1;
}

static int ubmad_try_repost_all_response(
						struct ubcore_device *dev,
						struct ubmad_jetty_resource *rsrc,
						union ubcore_eid *dst, uint64_t msn,
						uint32_t resp_msg_type)
{
	struct ubmad_tjetty *tjetty = ubmad_get_tjetty(dst, rsrc);
	int ret = 0;
	uint8_t hash_flag = 0;

	if (IS_ERR_OR_NULL(tjetty)) {
		tjetty = ubmad_import_jetty(dev, rsrc, dst);
		if (IS_ERR_OR_NULL(tjetty))
			return -1;
	}
	struct ubmad_tgt_hash_node *hash_node = ubmad_find_and_create_tgt_hash_node(
		tjetty, msn, resp_msg_type, &hash_flag);

	if (IS_ERR_OR_NULL(hash_node)) {
		ubmad_put_tjetty(tjetty);
		return -1;
	}
	if (hash_flag == 1) {
		ubmad_put_tjetty(tjetty);
		return -2;
	}
	int idx = (hash_node->idx & UBMAD_TGT_RTBUFFER_MASK);

	// msn + 1 means resp buffer overflow, direct pass req to adaptor
	if (tjetty->tgt_rt_buffer[idx].msn != msn) {
		if (tjetty->tgt_rt_buffer[idx].msn == msn + 1)
			ret = -2;
		ubmad_put_tjetty(tjetty);
		return ret;
	}

	uint32_t sge_idx;
	uint64_t sge_addr;
	struct ubcore_jetty *jetty = rsrc->jetty;
	struct ubcore_sge sge = { 0 };
	struct ubcore_jfs_wr jfs_wr = { 0 };
	struct ubcore_jfs_wr *jfs_bad_wr = NULL;

	/* make segment */
	sge_idx = ubmad_bitmap_get_id(rsrc->send_seg_bitmap);
	if (sge_idx >= rsrc->send_seg_bitmap->size) {
		ubcore_log_err_rl("get sge_idx failed\n");
		ubmad_put_tjetty(tjetty);
		return -1;
	}
	sge_addr = rsrc->send_seg->seg.ubva.va +
				(uint64_t)rsrc->cfg.sge_size * sge_idx;

	/* make message */
	memcpy((void *)sge_addr, tjetty->tgt_rt_buffer[idx].data,
						tjetty->tgt_rt_buffer[idx].payload_len);

	/* make work request */
	jfs_wr.opcode = UBCORE_OPC_SEND;
	jfs_wr.tjetty = tjetty->tjetty;
	sge.addr = sge_addr;
	sge.len = tjetty->tgt_rt_buffer[idx].payload_len;
	sge.tseg = rsrc->send_seg;
	jfs_wr.send.src.sge = &sge;
	jfs_wr.send.src.num_sge = 1;
	jfs_wr.user_ctx = sge_addr;
	jfs_wr.flag.bs.complete_enable = 1;

	if (atomic_fetch_add(1, &rsrc->tx_in_queue) >=
		UBMAD_TX_THREDSHOLD(rsrc->cfg.send_sge_num)) {
		atomic_fetch_sub(1, &rsrc->tx_in_queue);
		ubcore_log_err_rl("Invalid threshold, tx_in_queue: %u.\n",
			     (uint32_t)atomic_read(&rsrc->tx_in_queue));
		ret = -1;
		goto repost_resp_put_id;
	}
	ret = ubcore_post_jetty_send_wr(jetty, &jfs_wr, &jfs_bad_wr);
	if (ret != 0) {
		ubcore_log_err_rl("ubcore post send failed. msn %llu eid " EID_FMT
			     "\n", msn, EID_ARGS(*dst));
		atomic_fetch_sub(1, &rsrc->tx_in_queue);
		goto repost_resp_put_id;
	}
	ubmad_put_tjetty(tjetty);
	return 0;

repost_resp_put_id:
	(void)ubmad_bitmap_put_id(rsrc->send_seg_bitmap, sge_idx);
	ubmad_put_tjetty(tjetty);
	return -1;
}

/* retransmission work */
static void ubmad_rt_work_handler(struct work_struct *work)
{
	struct delayed_work *delay_work =
		container_of(work, struct delayed_work, work);
	struct ubmad_rt_work *rt_work =
		container_of(delay_work, struct ubmad_rt_work, delay_work);

	struct ubmad_jetty_resource *rsrc = rt_work->rsrc;
	struct ubmad_msn_mgr *msn_mgr = rt_work->msn_mgr;
	union ubcore_eid *dst = &(rt_work->dst);

	unsigned long flag;
	struct ubmad_msn_node *cur;
	struct hlist_node *next;
	uint32_t hash = ubmad_reliable_hash(rt_work->msn, rt_work->msg_type,
			UBMAD_MSN_HLIST_SIZE);
	bool found = false;
	struct ubmad_tjetty *tjetty;

	spin_lock_irqsave(&msn_mgr->msn_hlist_lock, flag);
	hlist_for_each_entry_safe(cur, next, &msn_mgr->msn_hlist[hash], node) {
		if (cur->msn == rt_work->msn && cur->msg_type == rt_work->msg_type) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&msn_mgr->msn_hlist_lock, flag);

	if (!found) {
		/*
		 * ack path has already taken ownership of rt_work and rtbuffer;
		 * we must NOT touch them.
		 */
		ubcore_log_info_rl("rt: ack already received, msn %llu, rt_cnt %u.\n",
			      rt_work->msn, rt_work->rt_cnt);
		return;
	}

	rt_work->rt_cnt++;
	if (ubmad_repost_send_conn_data(rt_work) == 0 &&
			rt_work->rt_cnt <= ubcore_max_retry_cnt) {
		ubcore_log_info_rl("rt: repost success, msn %llu, rt_cnt %u, next after %ums.\n",
			rt_work->msn, rt_work->rt_cnt, ubmad_retry_interval_ms);
		if (queue_delayed_work(rt_work->rt_wq, &rt_work->delay_work,
					msecs_to_jiffies(1 << rt_work->rt_cnt)) != true) {
			ubcore_log_err_rl("queue rt work failed\n");
			goto clear_rt_work;
		}
		return;
	}

	ubcore_log_info_rl("rt: stop retransmit, msn %llu, rt_cnt %u, max_retry %u.\n",
		      rt_work->msn, rt_work->rt_cnt, ubcore_max_retry_cnt);

clear_rt_work:
	/*
	 * Atomically detach rt_work from msn_node under hlist_lock.
	 * Only when (cur->rt_work == rt_work) we own rt_work and rtbuffer.
	 * Otherwise ack path has already taken ownership.
	 */
	found = false;
	spin_lock_irqsave(&msn_mgr->msn_hlist_lock, flag);
	hlist_for_each_entry_safe(cur, next, &msn_mgr->msn_hlist[hash], node) {
		if (cur->msn == rt_work->msn && cur->msg_type == rt_work->msg_type) {
			if (cur->rt_work == rt_work) {
				cur->rt_work = NULL;
				found = true;
			}
			break;
		}
	}
	spin_unlock_irqrestore(&msn_mgr->msn_hlist_lock, flag);

	if (!found)
		return;

	tjetty = ubmad_get_tjetty(dst, rsrc);
	if (!IS_ERR_OR_NULL(tjetty)) {
		ubmad_release_ini_rtbuffer(tjetty, rt_work->msn, rt_work->msg_type);
		ubmad_put_tjetty(tjetty);
	}

	ubcore_log_info_rl("Do not repost, found: %u, rt_work->rt_cnt: %u.\n",
		      (uint32_t)found, rt_work->rt_cnt);

	kfree(rt_work);
}

struct ubmad_rt_work *ubmad_create_rt_work(struct workqueue_struct *rt_wq,
					   struct ubmad_msn_mgr *msn_mgr, uint64_t msn,
					   uint32_t msg_type, union ubcore_eid dst,
					   struct ubmad_jetty_resource *rsrc)
{
	struct ubmad_rt_work *rt_work;

	rt_work = kzalloc(sizeof(struct ubmad_rt_work),
			  GFP_KERNEL); // free in ubmad_rt_work_handler()
	if (IS_ERR_OR_NULL(rt_work))
		return ERR_PTR(-ENOMEM);
	rt_work->msn = msn;
	rt_work->msg_type = msg_type;
	rt_work->msn_mgr = msn_mgr;
	rt_work->rsrc = rsrc;
	rt_work->dst = dst;
	rt_work->rt_wq = rt_wq;
	rt_work->rt_cnt = 1;

	INIT_DELAYED_WORK(&rt_work->delay_work, ubmad_rt_work_handler);
	if (queue_delayed_work(rt_wq, &rt_work->delay_work,
			       msecs_to_jiffies(ubmad_retry_interval_ms)) != true) {
		ubcore_log_err_rl("queue rt work failed\n");
		kfree(rt_work);
		return NULL;
	}

	ubcore_log_info_rl("Created rt_work, msn %llu, interval %ums, dst " EID_FMT ".\n",
		      msn, ubmad_retry_interval_ms, EID_ARGS(dst));
	return rt_work;
}

/** post **/
// prepare msg to send
static int ubmad_prepare_msg(uint64_t sge_addr, struct ubmad_send_buf *send_buf,
			     uint32_t msn, uint32_t sge_size)
{
	struct ubmad_msg *msg = (struct ubmad_msg *)sge_addr;

	if (sizeof(struct ubmad_msg) + send_buf->payload_len > sge_size) {
		ubcore_log_err_rl(
			"msg header %lu + payload_len %u exceeds sge max length %u\n",
			sizeof(struct ubmad_msg), send_buf->payload_len,
			sge_size);
		return -EINVAL;
	}

	msg->version = UBMAD_MSG_CUR_VERSION;
	msg->msn = msn;
	msg->msg_type = send_buf->msg_type;
	msg->payload_len = send_buf->payload_len;
	if (send_buf->msg_type == UBMAD_UBC_CONN_REQ ||
	    send_buf->msg_type == UBMAD_UBC_CONN_RESP ||
		send_buf->msg_type == UBMAD_UBC_SINGLE_REQ ||
		send_buf->msg_type == UBMAD_GEN_DATA ||
		send_buf->msg_type == UBMAD_GEN_ACK ||
		send_buf->msg_type == UBMAD_GEN_RESP)
		(void)memcpy((void *)msg->payload, send_buf->payload,
			     send_buf->payload_len);

	return 0;
}

static int ubmad_do_post_send_reliable_data(struct ubcore_jetty *jetty,
					 struct ubmad_tjetty *tjetty,
					 struct ubcore_jfs_wr *jfs_wr,
					 struct workqueue_struct *rt_wq,
					 struct ubmad_jetty_resource *rsrc)
{
	uint64_t sge_addr = jfs_wr->send.src.sge->addr;
	uint32_t pld_len = jfs_wr->send.src.sge->len;
	struct ubmad_msg *msg = (struct ubmad_msg *)sge_addr;
	uint64_t msn = msg->msn;
	uint32_t msg_type = msg->msg_type;
	union ubcore_eid *dst_eid = &tjetty->tjetty->cfg.id.eid;

	struct ubmad_msn_node *msn_node;
	struct ubmad_rt_work *rt_work;
	struct ubmad_ini_rtbuffer *rtbuffer;
	struct ubcore_jfs_wr *jfs_bad_wr = NULL;
	struct ubmad_msn_node *cur;
	struct ubmad_msn_node *free_msn_node = NULL;
	struct hlist_node *next;
	unsigned long flag;
	uint32_t hash = ubmad_reliable_hash(msn, msg_type, UBMAD_MSN_HLIST_SIZE);
	bool rt_work_found = false;
	bool rt_work_queued = false;
	int ret;

	if (pld_len > UBMAD_RTBUFFER_PKTSIZE) {
		ubcore_log_err_rl("Failed to create rtbuffer, msg_type %u packet size too large.\n",
			       msg_type);
		return -EINVAL;
	}

	/* Initialize rtbuffer before publishing it to retry path. */
	rtbuffer = ubmad_create_ini_rtbuffer(tjetty, msn, msg_type,
					       (void *)sge_addr, pld_len);
	if (IS_ERR_OR_NULL(rtbuffer)) {
		ubcore_log_err_rl("Failed to create rtbuffer, msg_type %u msn %llu.\n",
			       msg_type, msn);
		return -1;
	}

	msn_node = ubmad_create_msn_node(msn, msg_type, &tjetty->msn_mgr);
	if (IS_ERR_OR_NULL(msn_node)) {
		ubcore_log_err_rl("create msn_node failed. msg_type %u msn %llu eid " EID_FMT
			     "\n", msg_type, msn, EID_ARGS(*dst_eid));
		ret = -1;
		goto release_rtbuffer;
	}

	rt_work = kzalloc(sizeof(*rt_work), GFP_KERNEL);
	if (IS_ERR_OR_NULL(rt_work)) {
		ubcore_log_err_rl("Failed to alloc rt_work. msg_type %u msn %llu.\n",
			       msg_type, msn);
		ret = -ENOMEM;
		goto destroy_msn_node;
	}
	rt_work->msn = msn;
	rt_work->msg_type = msg_type;
	rt_work->msn_mgr = &tjetty->msn_mgr;
	rt_work->rsrc = rsrc;
	rt_work->dst = tjetty->tjetty->cfg.id.eid;
	rt_work->rt_wq = rt_wq;
	rt_work->rt_cnt = 1;
	INIT_DELAYED_WORK(&rt_work->delay_work, ubmad_rt_work_handler);

	/* Pair with the ack path reading rt_work under msn_hlist_lock. */
	spin_lock_irqsave(&tjetty->msn_mgr.msn_hlist_lock, flag);
	msn_node->rt_work = rt_work;
	spin_unlock_irqrestore(&tjetty->msn_mgr.msn_hlist_lock, flag);

	if (atomic_fetch_add(1, &rsrc->tx_in_queue) >=
		UBMAD_TX_THREDSHOLD(rsrc->cfg.send_sge_num)) {
		atomic_fetch_sub(1, &rsrc->tx_in_queue);
		ubcore_log_err_rl("Invalid threshold, tx_in_queue: %u.\n",
			     (uint32_t)atomic_read(&rsrc->tx_in_queue));
		ret = -1;
		goto destroy_rt_work;
	}

	/* After a successful post, ack may free msn_node/rt_work at any time. */
	ret = ubcore_post_jetty_send_wr(jetty, jfs_wr, &jfs_bad_wr);
	if (ret != 0) {
		ubcore_log_err_rl("ubcore post send failed. msg_type %u msn %llu eid " EID_FMT
			     "\n", msg_type, msn, EID_ARGS(*dst_eid));
		atomic_fetch_sub(1, &rsrc->tx_in_queue);
		goto destroy_rt_work;
	}

	/*
	 * Queue retry work only if ack has not already removed the msn_node.
	 * Do not dereference msn_node/rt_work after dropping the lock unless
	 * this path still owns rt_work.
	 */
	spin_lock_irqsave(&tjetty->msn_mgr.msn_hlist_lock, flag);
	hlist_for_each_entry_safe(cur, next, &tjetty->msn_mgr.msn_hlist[hash], node) {
		if (cur->msn == msn && cur->msg_type == msg_type &&
		    cur->rt_work == rt_work) {
			rt_work_found = true;
			rt_work_queued = queue_delayed_work(rt_wq, &rt_work->delay_work,
					msecs_to_jiffies(ubmad_retry_interval_ms));
			if (!rt_work_queued) {
				cur->rt_work = NULL;
				hlist_del(&cur->node);
				atomic_dec(&tjetty->msn_mgr.cnt);
				free_msn_node = cur;
			}
			break;
		}
	}
	spin_unlock_irqrestore(&tjetty->msn_mgr.msn_hlist_lock, flag);

	if (rt_work_found && !rt_work_queued) {
		ubcore_log_err_rl("queue rt work failed\n");
		ubmad_release_ini_rtbuffer(tjetty, msn, msg_type);
		kfree(rt_work);
		kfree(free_msn_node);
	}

	ubcore_log_info_rl("send data successfully. msg_type %u msn %llu eid " EID_FMT
			  ", max_retry %u, interval %ums.\n",
		      msg_type, msn, EID_ARGS(*dst_eid), ubcore_max_retry_cnt,
		      ubmad_retry_interval_ms);
	return 0;

destroy_rt_work:
	spin_lock_irqsave(&tjetty->msn_mgr.msn_hlist_lock, flag);
	msn_node->rt_work = NULL;
	spin_unlock_irqrestore(&tjetty->msn_mgr.msn_hlist_lock, flag);
	kfree(rt_work);
destroy_msn_node:
	ubmad_destroy_msn_node(msn_node, &tjetty->msn_mgr);
release_rtbuffer:
	ubmad_release_ini_rtbuffer(tjetty, msn, msg_type);
	return ret;
}

static int ubmad_do_post_send_wk0_resp_data(struct ubcore_jetty *jetty,
					struct ubmad_tjetty *tjetty,
					struct ubcore_jfs_wr *jfs_wr,
					struct ubmad_jetty_resource *rsrc)
{
	uint64_t sge_addr = jfs_wr->send.src.sge->addr;
	uint32_t pld_len = jfs_wr->send.src.sge->len;
	struct ubmad_msg *msg = (struct ubmad_msg *)sge_addr;
	uint64_t msn = msg->msn;
	union ubcore_eid *dst_eid = &tjetty->tjetty->cfg.id.eid;
	struct ubcore_jfs_wr *jfs_bad_wr = NULL;
	int ret;

	if (atomic_fetch_add(1, &rsrc->tx_in_queue) >=
		UBMAD_TX_THREDSHOLD(rsrc->cfg.send_sge_num)) {
		atomic_fetch_sub(1, &rsrc->tx_in_queue);
		ubcore_log_err_rl("Invalid threshold, tx_in_queue: %u.\n",
			     (uint32_t)atomic_read(&rsrc->tx_in_queue));
		return -1;
	}
	ret = ubcore_post_jetty_send_wr(jetty, jfs_wr, &jfs_bad_wr);
	if (ret != 0) {
		ubcore_log_err_rl("ubcore post send failed. msn %llu eid " EID_FMT
			     "\n",
			     msn, EID_ARGS(*dst_eid));
		atomic_fetch_sub(1, &rsrc->tx_in_queue);
		return -1;
	}

	struct ubmad_tgt_hash_node *tgt_hash_node = ubmad_get_tgt_hash_node(tjetty, msn,
									     msg->msg_type);

	if (IS_ERR_OR_NULL(tgt_hash_node)) {
		ubcore_log_err_rl("get resp target hash node failed, msn %llu.\n", msn);
		return -1;
	}

	uint64_t hash_idx = (tgt_hash_node->idx & UBMAD_TGT_RTBUFFER_MASK);

	if (tjetty->tgt_rt_buffer[hash_idx].msn != msn && pld_len <= UBMAD_RTBUFFER_PKTSIZE) {
		ubmad_release_tgt_hash_node(tjetty, tjetty->tgt_rt_buffer[hash_idx].msn,
			msg->msg_type);
		tjetty->tgt_rt_buffer[hash_idx].msn = msn;
		tjetty->tgt_rt_buffer[hash_idx].payload_len = pld_len;
		memcpy(tjetty->tgt_rt_buffer[hash_idx].data, (void *)sge_addr, pld_len);
	}

	// set rt_buffer.msn to msn + 1 means direct pass req to adaptor
	if (pld_len > UBMAD_RTBUFFER_PKTSIZE)
		tjetty->tgt_rt_buffer[hash_idx].msn = msn + 1;

	ubcore_log_info_rl("send conn resp data successfully. msn %llu eid " EID_FMT "\n",
		      msn, EID_ARGS(*dst_eid));
	return 0;
}

static int ubmad_do_post_send_unreliable_data(struct ubcore_jetty *jetty,
					struct ubmad_tjetty *tjetty,
					struct ubcore_jfs_wr *jfs_wr,
					struct ubmad_jetty_resource *rsrc)
{
	uint64_t sge_addr = jfs_wr->send.src.sge->addr;
	struct ubmad_msg *msg = (struct ubmad_msg *)sge_addr;
	uint64_t msn = msg->msn;
	union ubcore_eid *dst_eid = &tjetty->tjetty->cfg.id.eid;
	struct ubcore_jfs_wr *jfs_bad_wr = NULL;
	int ret;

	if (atomic_fetch_add(1, &rsrc->tx_in_queue) >=
		UBMAD_TX_THREDSHOLD(rsrc->cfg.send_sge_num)) {
		atomic_fetch_sub(1, &rsrc->tx_in_queue);
		ubcore_log_err_rl("Invalid threshold, tx_in_queue: %u.\n",
			     (uint32_t)atomic_read(&rsrc->tx_in_queue));
		return -1;
	}
	ret = ubcore_post_jetty_send_wr(jetty, jfs_wr, &jfs_bad_wr);
	if (ret != 0) {
		ubcore_log_err_rl("ubcore post send failed. msn %llu eid " EID_FMT
			     "\n",
			     msn, EID_ARGS(*dst_eid));
		atomic_fetch_sub(1, &rsrc->tx_in_queue);
		return -1;
	}

	ubcore_log_info_rl("send conn single successfully. msn %llu eid " EID_FMT "\n",
		      msn, EID_ARGS(*dst_eid));
	return 0;
}

static int ubmad_do_post_send(struct ubmad_jetty_resource *rsrc,
			      struct ubmad_tjetty *tjetty,
			      struct ubmad_send_buf *send_buf, uint64_t msn,
			      struct workqueue_struct *rt_wq)
{
	uint32_t sge_idx;
	uint64_t sge_addr;
	struct ubcore_jetty *jetty = rsrc->jetty;
	struct ubmad_msg *msg;

	struct ubcore_sge sge = { 0 };
	struct ubcore_jfs_wr jfs_wr = { 0 };

	int ret;

	/* prepare */
	/* get sge
	 * data msg sge id put in ubmad_rt_work_handler().
	 * ack sge id put in ubmad_send_work_handler()
	 */
	sge_idx = ubmad_bitmap_get_id(rsrc->send_seg_bitmap);
	if (sge_idx >= rsrc->send_seg_bitmap->size) {
		ubcore_log_err_rl("get sge_idx failed\n");
		return -1;
	}
	sge_addr = rsrc->send_seg->seg.ubva.va +
				(uint64_t)rsrc->cfg.sge_size * sge_idx;

	// prepare msg, msg stored in sge
	ret = ubmad_prepare_msg(sge_addr, send_buf, msn, rsrc->cfg.sge_size);
	if (ret != 0) {
		ubcore_log_err_rl("prepare msg failed. ret %d payload_len %u\n", ret,
			     send_buf->payload_len);
		goto put_id;
	}

	// prepare wr
	jfs_wr.opcode = UBCORE_OPC_SEND;
	jfs_wr.tjetty = tjetty->tjetty;
	sge.addr = sge_addr;
	sge.len = send_buf->payload_len +
		  sizeof(struct ubmad_msg); // only need to send data len
	sge.tseg = rsrc->send_seg;
	jfs_wr.send.src.sge = &sge;
	jfs_wr.send.src.num_sge = 1;
	jfs_wr.user_ctx = sge_addr;
	jfs_wr.flag.bs.complete_enable = 1;

	/* post */
	msg = (struct ubmad_msg *)sge_addr;
	switch (msg->msg_type) {
	case UBMAD_UBC_CONN_REQ:
		ret = ubmad_do_post_send_reliable_data(jetty, tjetty, &jfs_wr,
						      rt_wq, rsrc);
		break;
	case UBMAD_UBC_CONN_RESP:
		/* resp data is unreliable, do not need rt_wq */
		ret = ubmad_do_post_send_wk0_resp_data(jetty, tjetty, &jfs_wr, rsrc);
		break;
	case UBMAD_UBC_SINGLE_REQ:
		ret = ubmad_do_post_send_unreliable_data(jetty, tjetty, &jfs_wr, rsrc);
		break;
	case UBMAD_GEN_DATA:
	case UBMAD_GEN_RESP:
		/*	this type maybe belong to CM agent or H2D agent,
			use reliable to divide it, H2D agent is unreliable */
		if (rsrc->cfg.reliable)
			ret = ubmad_do_post_send_reliable_data(jetty, tjetty,
						    &jfs_wr, rt_wq, rsrc);
		else
			ret = ubmad_do_post_send_unreliable_data(jetty, tjetty,
							&jfs_wr, rsrc);
		break;

	default:
		ubcore_log_err_rl("invalid msg_type %d\n", msg->msg_type);
		ret = -EINVAL;
	}
	if (ret != 0) {
		ubcore_log_err_rl("post send failed. msg type %d ret %d\n",
			     msg->msg_type, ret);
		goto put_id;
	}

	return 0;

put_id:
	(void)ubmad_bitmap_put_id(rsrc->send_seg_bitmap, sge_idx);
	return ret;
}

static int ubmad_do_post_write(struct ubmad_jetty_resource *rsrc,
			      struct ubmad_tjetty *tjetty,
			      struct ubcore_target_seg *src_tseg,
			      struct ubcore_target_seg *dst_tseg,
			      int write_len)
{
	union ubcore_eid *dst_eid = &tjetty->tjetty->cfg.id.eid;
	struct ubcore_jetty *jetty = rsrc->jetty;
	struct ubcore_jfs_wr *jfs_bad_wr = NULL;
	struct ubcore_sge src_sge = { 0 };
	struct ubcore_sge dst_sge = { 0 };
	struct ubcore_jfs_wr jfs_wr = { 0 };
	int ret;

	jfs_wr.opcode = UBCORE_OPC_WRITE;
	jfs_wr.tjetty = tjetty->tjetty;
	src_sge.addr = src_tseg->seg.ubva.va;
	src_sge.len = (uint32_t)write_len;
	src_sge.tseg = src_tseg;
	dst_sge.addr = dst_tseg->seg.ubva.va;
	dst_sge.len = (uint32_t)write_len;
	dst_sge.tseg = dst_tseg;
	jfs_wr.rw.src.sge = &src_sge;
	jfs_wr.rw.src.num_sge = 1;
	jfs_wr.rw.dst.sge = &dst_sge;
	jfs_wr.rw.dst.num_sge = 1;
	jfs_wr.flag.bs.complete_enable = 1;

	ret = ubcore_post_jetty_send_wr(jetty, &jfs_wr, &jfs_bad_wr);
	if (ret != 0) {
		ubcore_log_err_rl("ubcore post write failed. eid " EID_FMT "\n",
			     EID_ARGS(*dst_eid));
		return -1;
	}

	ubcore_log_info_rl("post write successfully. eid " EID_FMT "\n",
		      EID_ARGS(*dst_eid));
	return 0;
}

/*	if jetty_work_handler failed, release the write gate. */
static void ubmad_report_write_failure(struct ubmad_agent_priv *agent_priv)
{
	struct ubmad_send_cr send_cr = {0};
	struct ubcore_cr cr = {0};

	if (agent_priv->agent.send_handler == NULL) {
		/* no completion channel: the drop cannot be reported */
		ubcore_log_err_rl("write dropped without a send handler.\n");
		return;
	}

	/* Temporarily use status 3 to indicate jetty_work fail.*/
	cr.status = UBCORE_CR_LOC_OPERATION_ERR;
	send_cr.cr = &cr;
	(void)agent_priv->agent.send_handler(&agent_priv->agent, &send_cr);
}

static void ubmad_jetty_work_handler(struct work_struct *work)
{
	struct ubmad_jetty_work *jetty_work = container_of(work, struct ubmad_jetty_work, work);
	struct ubmad_agent_priv *agent_priv = jetty_work->agent_priv;
	struct ubmad_tjetty *wk_tjetty;
	uint64_t duration;
	int ret;

	duration = (ktime_get_ns() - jetty_work->start) / UBCORE_NS_TO_MS;
	if (duration > UBCORE_WQ_THRESHOLD_MS)
		ubcore_log_info_rl("[WQ_INFO]post_wq consumes: %llu.\n", duration);

	/* rsrc may be destroyed after queue, check again */
	if (!agent_priv->valid || IS_ERR_OR_NULL(jetty_work->rsrc->jetty)) {
		ubcore_log_err_rl("agent rsrc not inited. jetty_id: %u.\n",
			     jetty_work->rsrc->cfg.jetty_id);
		if (jetty_work->do_write)
			ubmad_report_write_failure(agent_priv);
		goto put_agent_priv;
	}

	wk_tjetty = ubmad_import_jetty(agent_priv->agent.device, jetty_work->rsrc,
								&jetty_work->dst_primary_eid);
	if (IS_ERR_OR_NULL(wk_tjetty)) {
		ubcore_log_err_rl("import jetty failed. eid " EID_FMT "\n",
			     EID_ARGS(jetty_work->dst_primary_eid));
		if (jetty_work->do_write)
			ubmad_report_write_failure(agent_priv);
		goto put_agent_priv;
	}
	if (jetty_work->do_write) {
		ret = ubmad_do_post_write(jetty_work->rsrc, wk_tjetty,
					  jetty_work->write_src,
					  jetty_work->write_dst,
					  jetty_work->write_len);
		if (ret != 0) {
			ubcore_log_err_rl("do post write failed, ret: %d\n", ret);
			ubmad_report_write_failure(agent_priv);
		}
	} else {
		ret = ubmad_do_post_send(
			jetty_work->rsrc, wk_tjetty, jetty_work->send_buf,
			jetty_work->send_buf->session_id,
			agent_priv->rt_wq);
		if (ret != 0)
			ubcore_log_err_rl("do post send failed, ret: %d\n", ret);
	}

	ubmad_put_tjetty(wk_tjetty);

put_agent_priv:
	ubmad_put_agent_priv(agent_priv); // get in ubmad_post_send()
	kfree(jetty_work->send_buf);
	kfree(jetty_work);
}

/* find rsrc by jfc is same */
static struct ubmad_jetty_resource *
ubmad_agent_get_rsrc_by_jfc(struct ubmad_agent_priv *agent_priv,
			    struct ubcore_jfc *jfc,
			    enum ubmad_jfce_work_type type)
{
	int i;

	for (i = 0; i < agent_priv->rsrc_num; i++) {
		if (type == UBMAD_SEND_WORK ?
			    (agent_priv->rsrc[i].jfc_s == jfc) :
			    (agent_priv->rsrc[i].jfc_r == jfc))
			return &agent_priv->rsrc[i];
	}
	return NULL;
}

static struct ubmad_agent_priv *
ubmad_get_agent_by_jfc(struct ubmad_device_priv *dev_priv,
		       struct ubcore_jfc *jfc, enum ubmad_jfce_work_type type)
{
	struct ubmad_agent_priv *agent_priv;
	unsigned long flag;

	spin_lock_irqsave(&dev_priv->agent_list_lock, flag);
	list_for_each_entry(agent_priv, &dev_priv->agent_list, node) {
		if (ubmad_agent_get_rsrc_by_jfc(agent_priv, jfc, type) != NULL) {
			ubmad_get_agent_priv(agent_priv); // put in ubmad_jfce_work_handler()
			spin_unlock_irqrestore(&dev_priv->agent_list_lock, flag);
			return agent_priv;
		}
	}
	spin_unlock_irqrestore(&dev_priv->agent_list_lock, flag);

	return NULL;
}

/* find rsrc by jetty_id is same */
static struct ubmad_jetty_resource *
ubmad_agent_get_rsrc_by_jetty_id(struct ubmad_agent_priv *agent_priv,
				 uint32_t jetty_id)
{
	uint32_t i;

	for (i = 0; i < agent_priv->rsrc_num; i++) {
		if (agent_priv->rsrc[i].cfg.jetty_id == jetty_id)
			return &agent_priv->rsrc[i];
	}
	return NULL;
}

static struct ubmad_agent_priv *
ubmad_get_agent_by_jetty_id(struct ubmad_device_priv *dev_priv,
			    uint32_t jetty_id)
{
	struct ubmad_agent_priv *agent_priv;
	unsigned long flag;

	spin_lock_irqsave(&dev_priv->agent_list_lock, flag);
	list_for_each_entry(agent_priv, &dev_priv->agent_list, node) {
		if (ubmad_agent_get_rsrc_by_jetty_id(agent_priv, jetty_id) != NULL) {
			ubmad_get_agent_priv(agent_priv); // put by caller
			spin_unlock_irqrestore(&dev_priv->agent_list_lock, flag);
			return agent_priv;
		}
	}
	spin_unlock_irqrestore(&dev_priv->agent_list_lock, flag);

	return NULL;
}

int ubmad_post_send(struct ubmad_agent *agent,
			uint32_t jetty_id,
		    struct ubmad_send_buf *send_buf,
		    struct ubmad_send_buf **bad_send_buf)
{
	struct ubmad_agent_priv *agent_priv;
	struct ubmad_jetty_resource *rsrc;
	union ubcore_eid dst_primary_eid = { 0 };
	struct ubmad_jetty_work *jetty_work;
	struct ubmad_send_buf *jetty_send_buf;
	unsigned long flag;
	uint32_t hash;
	struct ubmad_tjetty *tjetty = NULL;
	int ret;

	if (IS_ERR_OR_NULL(agent) || IS_ERR_OR_NULL(send_buf)) {
		ubcore_log_err_rl("Invalid parameter, agent or send buf is null.\n");
		return -EINVAL;
	}

	/* get agent priv and hold a kref*/
	agent_priv = container_of(agent, struct ubmad_agent_priv, agent);
	ubmad_get_agent_priv(agent_priv);

	/* check agent rsrc is inited */
	if (!agent_priv->valid) {
		ubcore_log_err_rl("agent rsrc not inited, jetty_id: %u.\n",
			     jetty_id);
		ret = -1;
		goto put_agent_priv;
	}

	/* get rsrc of agent_priv by jetty_id */
	rsrc = ubmad_agent_get_rsrc_by_jetty_id(agent_priv, jetty_id);
	if (IS_ERR_OR_NULL(rsrc)) {
		ubcore_log_err_rl("no rsrc found for jetty_id: %u.\n", jetty_id);
		ret = -EINVAL;
		goto put_agent_priv;
	}

	/* check jetty is inited */
	if (IS_ERR_OR_NULL(rsrc->jetty)) {
		ubcore_log_err_rl("rsrc jetty not inited, jetty_id: %u.\n", jetty_id);
		ret = -EINVAL;
		goto put_agent_priv;
	}

	/* import well-known jetty */
	ret = ubcore_lookup_main_ue_eid(&send_buf->dst_eid, &dst_primary_eid);
	if (ret != 0) {
		ubcore_log_err_rl("get primary eid failed, ret = %d\n", ret);
		goto put_agent_priv;
	}
	hash = jhash(&dst_primary_eid, sizeof(union ubcore_eid), 0) %
		UBMAD_MAX_TJETTY_NUM;
	spin_lock_irqsave(&rsrc->tjetty_hlist_lock, flag);
	tjetty = ubmad_get_tjetty_lockless(rsrc, hash, &dst_primary_eid); // put by user
	spin_unlock_irqrestore(&rsrc->tjetty_hlist_lock, flag);
	if (!IS_ERR_OR_NULL(tjetty)) {
		ubcore_log_info_rl("tjetty0 already imported. eid " EID_FMT "\n",
			EID_ARGS(dst_primary_eid));

		ubcore_log_info_rl("tjetty0 imported, vtpn: %u\n", tjetty->tjetty->vtpn->vtpn);
		/* post send */
		ret = ubmad_do_post_send(
			rsrc, tjetty, send_buf,
			send_buf->session_id,
			agent_priv->rt_wq);
		if (ret != 0)
			ubcore_log_err_rl("do post send failed, ret: %d\n", ret);

		ubmad_put_tjetty(tjetty);
		ubmad_put_agent_priv(agent_priv);
		return ret;
	}

	jetty_work = kcalloc(1, sizeof(struct ubmad_jetty_work), GFP_KERNEL);
	if (IS_ERR_OR_NULL(jetty_work)) {
		ret = -ENOMEM;
		goto put_agent_priv;
	}
	jetty_send_buf = kcalloc(1, sizeof(struct ubmad_send_buf) + send_buf->payload_len,
		GFP_KERNEL);
	if (IS_ERR_OR_NULL(jetty_send_buf)) {
		ret = -ENOMEM;
		kfree(jetty_work);
		goto put_agent_priv;
	}
	(void)memcpy(jetty_send_buf, send_buf,
		sizeof(struct ubmad_send_buf) + send_buf->payload_len);

	jetty_work->agent_priv = agent_priv;
	jetty_work->rsrc = rsrc;
	jetty_work->dst_primary_eid = dst_primary_eid;
	jetty_work->send_buf = jetty_send_buf;
	jetty_work->start = ktime_get_ns();
	jetty_work->do_write = false;
	jetty_work->write_src = NULL;
	jetty_work->write_dst = NULL;
	jetty_work->write_len = 0;

	INIT_WORK(&jetty_work->work, ubmad_jetty_work_handler);
	ret = queue_work(agent_priv->conn_wq, &jetty_work->work);
	if (!ret) {
		ubcore_log_err_rl("queue work failed. ret %d\n", ret);
		kfree(jetty_send_buf);
		kfree(jetty_work);
		ret = -1;
		goto put_agent_priv;
	}

	/* jettty_work still hold a kref of agent_priv*/
	return 0;

put_agent_priv:
	ubmad_put_agent_priv(agent_priv);
	return ret;
}

int ubmad_post_write(struct ubmad_agent *agent, uint32_t jetty_id,
		      union ubcore_eid *dst_eid,
		      struct ubcore_target_seg *src_tseg,
		      struct ubcore_target_seg *dst_tseg,
		      int write_len)
{
	struct ubmad_agent_priv *agent_priv;
	struct ubmad_jetty_resource *rsrc;
	union ubcore_eid dst_primary_eid = { 0 };
	struct ubmad_jetty_work *jetty_work;
	unsigned long flag;
	uint32_t hash;
	struct ubmad_tjetty *tjetty = NULL;
	int ret;

	if (IS_ERR_OR_NULL(agent) || IS_ERR_OR_NULL(dst_eid) ||
	    IS_ERR_OR_NULL(src_tseg) || IS_ERR_OR_NULL(dst_tseg)) {
		ubcore_log_err_rl("Invalid parameter, agent, dst eid or seg is null.\n");
		return -EINVAL;
	}

	/* get agent priv and hold a kref*/
	agent_priv = container_of(agent, struct ubmad_agent_priv, agent);
	ubmad_get_agent_priv(agent_priv);

	/* check agent rsrc is inited */
	if (!agent_priv->valid) {
		ubcore_log_err_rl("agent rsrc not inited, jetty_id: %u.\n",
			     jetty_id);
		ret = -1;
		goto put_agent_priv;
	}

	/* get rsrc of agent_priv by jetty_id */
	rsrc = ubmad_agent_get_rsrc_by_jetty_id(agent_priv, jetty_id);
	if (IS_ERR_OR_NULL(rsrc)) {
		ubcore_log_err_rl("no rsrc found for jetty_id: %u.\n", jetty_id);
		ret = -EINVAL;
		goto put_agent_priv;
	}

	/* check jetty is inited */
	if (IS_ERR_OR_NULL(rsrc->jetty)) {
		ubcore_log_err_rl("rsrc jetty not inited, jetty_id: %u.\n", jetty_id);
		ret = -EINVAL;
		goto put_agent_priv;
	}

	/* import well-known jetty */
	// unimport in ubmad_uninit_jetty_rsrc()
	ret = ubcore_lookup_main_ue_eid(dst_eid, &dst_primary_eid);
	if (ret != 0) {
		ubcore_log_err_rl("get primary eid failed, ret = %d\n", ret);
		goto put_agent_priv;
	}
	hash = jhash(&dst_primary_eid, sizeof(union ubcore_eid), 0) %
		UBMAD_MAX_TJETTY_NUM;
	spin_lock_irqsave(&rsrc->tjetty_hlist_lock, flag);
	tjetty = ubmad_get_tjetty_lockless(rsrc, hash, &dst_primary_eid); // put by user
	spin_unlock_irqrestore(&rsrc->tjetty_hlist_lock, flag);
	if (!IS_ERR_OR_NULL(tjetty)) {
		ubcore_log_info_rl("tjetty0 imported. vtpn: %u, eid " EID_FMT "\n",
			tjetty->tjetty->vtpn->vtpn, EID_ARGS(dst_primary_eid));

		ret = ubmad_do_post_write(rsrc, tjetty, src_tseg, dst_tseg, write_len);
		if (ret != 0)
			ubcore_log_err_rl("do post write failed, ret: %d\n", ret);

		ubmad_put_tjetty(tjetty);
		ubmad_put_agent_priv(agent_priv);
		return ret;
	}

	jetty_work = kcalloc(1, sizeof(struct ubmad_jetty_work), GFP_KERNEL);
	if (IS_ERR_OR_NULL(jetty_work)) {
		ret = -ENOMEM;
		goto put_agent_priv;
	}

	jetty_work->agent_priv = agent_priv;
	jetty_work->rsrc = rsrc;
	jetty_work->dst_primary_eid = dst_primary_eid;
	jetty_work->start = ktime_get_ns();
	jetty_work->do_write = true;
	jetty_work->write_src = src_tseg;
	jetty_work->write_dst = dst_tseg;
	jetty_work->write_len = write_len;

	INIT_WORK(&jetty_work->work, ubmad_jetty_work_handler);
	ret = queue_work(agent_priv->conn_wq, &jetty_work->work);
	if (!ret) {
		ubcore_log_err_rl("queue work failed. ret %d\n", ret);
		kfree(jetty_work);
		ret = -1;
		goto put_agent_priv;
	}

	/* jetty_work still hold a kref of agent_priv*/
	return 0;

put_agent_priv:
	ubmad_put_agent_priv(agent_priv);
	return ret;
}

static int ubmad_post_send_gen_ack(struct ubmad_jetty_resource *rsrc,
				     struct ubcore_tjetty *tjetty,
				     uint64_t msn, uint32_t acked_msg_type)
{
	struct ubcore_jfs_wr *jfs_bad_wr = NULL;
	struct ubcore_jfs_wr jfs_wr = { 0 };
	struct ubcore_sge sge = { 0 };
	struct ubmad_msg *msg;
	uint64_t sge_addr;
	uint32_t sge_idx;
	int ret;

	ubcore_log_info_rl("Post send gen ack, acked msg_type %u, msn %llu.\n",
		      acked_msg_type, msn);

	if (atomic_fetch_add(1, &rsrc->tx_in_queue) >=
		UBMAD_TX_THREDSHOLD(rsrc->cfg.send_sge_num)) {
		atomic_fetch_sub(1, &rsrc->tx_in_queue);
		ubcore_log_err_rl("Invalid threshold, tx_in_queue: %u.\n",
			     (uint32_t)atomic_read(&rsrc->tx_in_queue));
		return -1;
	}

	sge_idx = ubmad_bitmap_get_id(rsrc->send_seg_bitmap);
	if (sge_idx >= rsrc->send_seg_bitmap->size) {
		atomic_fetch_sub(1, &rsrc->tx_in_queue);
		ubcore_log_err_rl("Failed to get sge_idx for gen ack: %u.\n", sge_idx);
		return -1;
	}

	sge_addr = rsrc->send_seg->seg.ubva.va +
				(uint64_t)rsrc->cfg.sge_size * sge_idx;
	msg = (struct ubmad_msg *)sge_addr;
	msg->version = UBMAD_MSG_CUR_VERSION;
	msg->msg_type = UBMAD_GEN_ACK;
	msg->payload_len = 0;
	msg->reserved = acked_msg_type;
	msg->msn = msn;

	sge.addr = sge_addr;
	sge.len = (uint32_t)sizeof(struct ubmad_msg);
	sge.tseg = rsrc->send_seg;
	jfs_wr.opcode = UBCORE_OPC_SEND;
	jfs_wr.tjetty = tjetty;
	jfs_wr.send.src.sge = &sge;
	jfs_wr.send.src.num_sge = 1;
	jfs_wr.user_ctx = sge_addr;
	jfs_wr.flag.bs.complete_enable = 1;

	ret = ubcore_post_jetty_send_wr(rsrc->jetty, &jfs_wr, &jfs_bad_wr);
	if (ret != 0) {
		atomic_fetch_sub(1, &rsrc->tx_in_queue);
		ubcore_log_err_rl("Failed to send gen ack, ret: %d, msn: %llu.\n", ret, msn);
		ubmad_bitmap_put_id(rsrc->send_seg_bitmap, sge_idx);
		return ret;
	}

	ubcore_log_info_rl("Send gen ack successfully. acked msg_type %u msn %llu.\n",
		      acked_msg_type, msn);
	return 0;
}

void ubmad_post_send_close_req(struct ubmad_jetty_resource *rsrc,
			       struct ubcore_tjetty *tjetty)
{
	struct ubcore_jfs_wr *jfs_bad_wr = NULL;
	struct ubcore_jfs_wr jfs_wr = { 0 };
	struct ubcore_sge sge = { 0 };
	struct ubmad_msg *msg;
	uint64_t sge_addr;
	uint32_t sge_idx;
	int ret;

	if (atomic_fetch_add(1, &rsrc->tx_in_queue) >=
		UBMAD_TX_THREDSHOLD(rsrc->cfg.send_sge_num)) {
		atomic_fetch_sub(1, &rsrc->tx_in_queue);
		ubcore_log_err_rl("Invalid threshold, tx_in_queue: %u.\n",
			     (uint32_t)atomic_read(&rsrc->tx_in_queue));
		return;
	}

	sge_idx = ubmad_bitmap_get_id(rsrc->send_seg_bitmap);
	if (sge_idx >= rsrc->send_seg_bitmap->size) {
		atomic_fetch_sub(1, &rsrc->tx_in_queue);
		ubcore_log_err_rl("Failed to get sge_idx: %u.\n", sge_idx);
		return;
	}

	sge_addr = rsrc->send_seg->seg.ubva.va +
				(uint64_t)rsrc->cfg.sge_size * sge_idx;
	msg = (struct ubmad_msg *)sge_addr;
	msg->version = UBMAD_MSG_CUR_VERSION;
	msg->msg_type = UBMAD_CLOSE_REQ;
	msg->payload_len = 0;
	msg->msn = 0; // UBMAD_CLOSE_REQ is unreliable, msn does not work

	sge.addr = sge_addr;
	sge.len = (uint32_t)sizeof(struct ubmad_msg);
	sge.tseg = rsrc->send_seg;
	jfs_wr.opcode = UBCORE_OPC_SEND;
	jfs_wr.tjetty = tjetty;
	jfs_wr.send.src.sge = &sge;
	jfs_wr.send.src.num_sge = 1;
	jfs_wr.user_ctx = sge_addr;
	jfs_wr.flag.bs.complete_enable = 1;

	ret = ubcore_post_jetty_send_wr(rsrc->jetty, &jfs_wr, &jfs_bad_wr);
	if (ret != 0) {
		atomic_fetch_sub(1, &rsrc->tx_in_queue);
		ubcore_log_warn_rl(
			"Failed to send close request, ret: %d, jetty_id: %u.\n",
			ret, rsrc->jetty->jetty_id.id);
		ubmad_bitmap_put_id(rsrc->send_seg_bitmap, sge_idx);
	}
}

/*
 * 1. fill up jfr in ubmad_open_device() for first post_send of each jetty0 pair.
 * 2. supplement one consumed wqe to jfr after poll jfc_r in ubmad_jfce_handler_r().
 * 3. this function is private and in ubmad range.
 */
int ubmad_post_recv(struct ubmad_jetty_resource *rsrc)
{
	uint32_t sge_idx;
	uint64_t sge_addr;
	struct ubcore_sge sge = { 0 };
	struct ubcore_jfr_wr jfr_wr = { 0 };
	struct ubcore_jfr_wr *jfr_bad_wr = NULL;
	int ret;

	sge_idx = ubmad_bitmap_get_id(
		rsrc->recv_seg_bitmap); // put in ubmad_recv_work_handler()
	if (sge_idx >= rsrc->recv_seg_bitmap->size) {
		ubcore_log_err_rl("get sge_idx failed\n");
		return -1;
	}
	sge_addr = rsrc->recv_seg->seg.ubva.va +
				(uint64_t)rsrc->cfg.sge_size * sge_idx;

	sge.addr = sge_addr;
	sge.len = rsrc->cfg.sge_size;
	sge.tseg = rsrc->recv_seg;
	jfr_wr.src.sge = &sge;
	jfr_wr.src.num_sge = 1;
	jfr_wr.user_ctx = sge_addr;
	ret = ubcore_post_jetty_recv_wr(rsrc->jetty, &jfr_wr, &jfr_bad_wr);
	if (ret != 0) {
		ubcore_log_err_rl("ubcore post recv failed. ret %d\n", ret);
		ubmad_bitmap_put_id(rsrc->recv_seg_bitmap, sge_idx);
		return ret;
	}

	return 0;
}

/** poll **/
/* process msg after recv */
static int ubmad_cm_process_msg(struct ubcore_cr *cr,
				union ubcore_eid *local_eid,
				struct ubmad_msg *msg,
				struct ubmad_agent_priv *agent_priv)
{
	struct ubmad_recv_cr recv_cr = { 0 };

	recv_cr.cr = cr;
	recv_cr.local_eid = *local_eid;
	recv_cr.msg_type = msg->msg_type;
	recv_cr.payload = (uint64_t)msg->payload;
	recv_cr.payload_len = msg->payload_len;

	if (agent_priv->agent.recv_handler != NULL &&
	    agent_priv->agent.recv_handler(&agent_priv->agent, &recv_cr) != 0) {
		ubcore_log_err_rl("recv_handler exec failed\n");
		return -1;
	}

	return 0;
}

static int ubmad_process_gen_data(struct ubcore_cr *cr,
				    struct ubmad_jetty_resource *rsrc,
				    struct ubmad_device_priv *dev_priv,
				    struct ubmad_agent_priv *agent_priv)
{
	struct ubmad_msg *msg = (struct ubmad_msg *)cr->user_ctx;
	union ubcore_eid *seid = &cr->remote_id.eid;
	struct ubmad_tjetty *tjetty;
	int ret = 0;

	ubcore_log_info_rl(
		"Recv gen data. msn %llu, seid " EID_FMT
		"\n", msg->msn, EID_ARGS(*seid));

	/* unreliable: no need ack reply */
	if (!rsrc->cfg.reliable)
		return ubmad_cm_process_msg(cr, &rsrc->jetty->jetty_id.eid,
					    msg, agent_priv);

	tjetty = ubmad_get_tjetty(seid, rsrc);
	if (IS_ERR_OR_NULL(tjetty)) {
		tjetty = ubmad_import_jetty(dev_priv->device, rsrc, seid);
		if (IS_ERR_OR_NULL(tjetty)) {
			ubcore_log_err_rl(
				"get tjetty failed for gen data. msn %llu seid " EID_FMT "\n",
				msg->msn, EID_ARGS(*seid));
			return -1;
		}
	}

	ret = ubmad_post_send_gen_ack(rsrc, tjetty->tjetty, msg->msn,
					   msg->msg_type);
	if (ret != 0)
		ubcore_log_err_rl("Failed to send gen ack. msn %llu seid " EID_FMT "\n",
			     msg->msn, EID_ARGS(*seid));

	if (ubmad_check_recv_msn_duplicate(&tjetty->recv_msn_mgr, msg->msn,
					    msg->msg_type)) {
		ubmad_put_tjetty(tjetty);
		return 0;
	}

	ubmad_put_tjetty(tjetty);

	ret = ubmad_cm_process_msg(cr, &rsrc->jetty->jetty_id.eid, msg,
				   agent_priv);
	if (ret != 0)
		ubcore_log_err_rl("cm process gen data msg failed. msn %llu, seid " EID_FMT
			     "\n", msg->msn, EID_ARGS(*seid));
	return ret;
}

static int ubmad_process_conn_data(struct ubcore_cr *cr,
				   struct ubmad_jetty_resource *rsrc,
				   struct ubmad_device_priv *dev_priv,
				   struct ubmad_agent_priv *agent_priv)
{
	struct ubmad_msg *msg = (struct ubmad_msg *)cr->user_ctx;
	union ubcore_eid *seid = &cr->remote_id.eid;
	int ret = 0;

	ret = ubcore_net_validate_conn_req(msg->payload, msg->payload_len);
	if (ret != 0) {
		ubcore_log_err_rl("Invalid conn request, msn %llu, seid " EID_FMT "\n",
				  msg->msn, EID_ARGS(*seid));
		return ret;
	}

	ubcore_log_info_rl(
		"Finish to recv request. msn %llu, seid " EID_FMT
		"\n", msg->msn, EID_ARGS(*seid));

	ret = ubmad_try_repost_all_response(dev_priv->device, rsrc, seid, msg->msn,
						UBMAD_UBC_CONN_RESP);

	if (ret == -1) {
		ubcore_log_err_rl("try to repost response failed, msn = %llu, seid"
						EID_FMT "\n", msg->msn, EID_ARGS(*seid));
		return ret;
	}

	if (ret == 0)
		return ret;

	ret = ubmad_cm_process_msg(cr, &rsrc->jetty->jetty_id.eid, msg,
				   agent_priv);
	if (ret != 0)
		ubcore_log_err_rl("cm process msg failed. msn %llu, seid " EID_FMT
			     "\n", msg->msn, EID_ARGS(*seid));
	return ret;
}

static int ubmad_process_conn_ack(struct ubcore_cr *cr,
				  struct ubmad_jetty_resource *rsrc,
				  struct ubmad_device_priv *dev_priv,
				  struct ubmad_agent_priv *agent_priv)
{
	struct ubmad_msg *msg = (struct ubmad_msg *)cr->user_ctx;
	union ubcore_eid *seid = &cr->remote_id.eid;
	struct ubmad_tjetty *tjetty;
	struct ubmad_msn_mgr *msn_mgr;
	struct ubmad_msn_node *cur = NULL;
	struct ubmad_rt_work *rt_work = NULL;
	struct hlist_node *next;
	unsigned long flag;
	uint32_t acked_msg_type = msg->msg_type ==
		UBMAD_GEN_ACK ? msg->reserved : UBMAD_UBC_CONN_REQ;
	uint32_t hash = ubmad_reliable_hash(msg->msn, acked_msg_type, UBMAD_MSN_HLIST_SIZE);

	ubcore_log_info_rl("Recv conn ack, acked msg_type %u, msn %llu from seid " EID_FMT ".\n",
		      acked_msg_type, msg->msn, EID_ARGS(*seid));

	tjetty = ubmad_get_tjetty(seid, rsrc);
	if (IS_ERR_OR_NULL(tjetty)) {
		ubcore_log_err_rl("get tjetty failed for ack. msn %llu seid " EID_FMT "\n",
			     msg->msn, EID_ARGS(*seid));
		return -EINVAL;
	}

	msn_mgr = &tjetty->msn_mgr;
	spin_lock_irqsave(&msn_mgr->msn_hlist_lock, flag);
	hlist_for_each_entry_safe(cur, next, &msn_mgr->msn_hlist[hash], node) {
		if (cur->msn == msg->msn && cur->msg_type == acked_msg_type) {
			rt_work = cur->rt_work;
			cur->rt_work = NULL;
			hlist_del(&cur->node);
			atomic_dec(&msn_mgr->cnt);
			spin_unlock_irqrestore(&msn_mgr->msn_hlist_lock, flag);
			kfree(cur);
			goto cancel_retransmit;
		}
	}
	spin_unlock_irqrestore(&msn_mgr->msn_hlist_lock, flag);
	ubmad_put_tjetty(tjetty);

	ubcore_log_info_rl("Redundant ack, msn_node not found. msn %llu seid " EID_FMT "\n",
		      msg->msn, EID_ARGS(*seid));
	return 0;

cancel_retransmit:
	if (rt_work != NULL) {
		cancel_delayed_work_sync(&rt_work->delay_work);
		ubcore_log_info_rl("Cancelled retransmit, msn %llu, rt_cnt %u, seid " EID_FMT ".\n",
			      msg->msn, rt_work->rt_cnt, EID_ARGS(*seid));
		kfree(rt_work);
		ubmad_release_ini_rtbuffer(tjetty, msg->msn, acked_msg_type);
	} else {
		ubcore_log_info_rl("Recv ack but rt_work is NULL, msn %llu, seid " EID_FMT ".\n",
			      msg->msn, EID_ARGS(*seid));
	}

	ubmad_put_tjetty(tjetty);
	return 0;
}

static int ubmad_process_conn_resp(struct ubcore_cr *cr,
				   struct ubmad_jetty_resource *rsrc,
				   struct ubmad_device_priv *dev_priv,
				   struct ubmad_agent_priv *agent_priv)
{
	struct ubmad_msg *msg = (struct ubmad_msg *)cr->user_ctx;
	union ubcore_eid *seid = &cr->remote_id.eid;
	struct ubmad_tjetty *tjetty;
	int ret;
	struct ubmad_msn_mgr *msn_mgr;
	unsigned long flag;
	struct ubmad_msn_node *cur;
	struct hlist_node *next;
	uint32_t hash = ubmad_reliable_hash(msg->msn, UBMAD_UBC_CONN_REQ,
						  UBMAD_MSN_HLIST_SIZE);

	tjetty = ubmad_get_tjetty(seid, rsrc); // put below
	if (IS_ERR_OR_NULL(tjetty)) {
		ubcore_log_err_rl("get tjetty failed. eid " EID_FMT "\n",
			     EID_ARGS(*seid));
		return -EINVAL;
	}

	// try to remove msn_node from msn_hlist
	msn_mgr = &tjetty->msn_mgr;
	spin_lock_irqsave(&msn_mgr->msn_hlist_lock, flag);
	hlist_for_each_entry_safe(cur, next, &msn_mgr->msn_hlist[hash], node) {
		if (cur->msn == msg->msn && cur->msg_type == UBMAD_UBC_CONN_REQ) {
			struct ubmad_rt_work *rt_work = cur->rt_work;

			cur->rt_work = NULL;
			hlist_del(&cur->node);
			atomic_dec(&msn_mgr->cnt);
			kfree(cur);
			spin_unlock_irqrestore(&msn_mgr->msn_hlist_lock, flag);
			if (rt_work) {
				cancel_delayed_work_sync(&rt_work->delay_work);
				kfree(rt_work);
				ubmad_release_ini_rtbuffer(tjetty, msg->msn, UBMAD_UBC_CONN_REQ);
			}
			goto effective_resp;
		}
	}
	spin_unlock_irqrestore(&msn_mgr->msn_hlist_lock, flag);
	ubmad_put_tjetty(tjetty);

	// msn_node not in msn_hlist, indicates already removed by previous ack with same msn
	ubcore_log_info_rl("redundant ack. msn %llu seid " EID_FMT "\n", msg->msn,
		      EID_ARGS(*seid));
	return 0;

effective_resp:
	ret = ubmad_cm_process_msg(cr, &rsrc->jetty->jetty_id.eid, msg,
				   agent_priv);

	ubmad_put_tjetty(tjetty);
	ubcore_log_info_rl("recv conn resp. msn %llu seid " EID_FMT "\n", msg->msn,
		      EID_ARGS(*seid));
	return ret;
}

static int ubmad_process_conn_single(struct ubcore_cr *cr,
				   struct ubmad_jetty_resource *rsrc,
				   struct ubmad_device_priv *dev_priv,
				   struct ubmad_agent_priv *agent_priv)
{
	struct ubmad_msg *msg = (struct ubmad_msg *)cr->user_ctx;
	union ubcore_eid *seid = &cr->remote_id.eid;
	struct ubmad_tjetty *tjetty;

	tjetty = ubmad_get_tjetty(seid, rsrc); // put below
	if (IS_ERR_OR_NULL(tjetty)) {
		ubcore_log_err_rl("get tjetty failed. eid " EID_FMT "\n",
			     EID_ARGS(*seid));
		return -EINVAL;
	}

	int ret = ubmad_cm_process_msg(cr, &rsrc->jetty->jetty_id.eid, msg,
				   agent_priv);

	ubmad_put_tjetty(tjetty);
	ubcore_log_info_rl("recv conn single. msn %llu seid " EID_FMT "\n", msg->msn,
		      EID_ARGS(*seid));
	return ret;
}

static inline void ubmad_process_close_req(struct ubcore_cr *cr,
					   struct ubmad_jetty_resource *rsrc)
{
	ubmad_remove_tjetty(&cr->remote_id.eid, rsrc);

	ubcore_log_info_rl("Finish to process close request, remote eid: " EID_FMT
		      ", remote id: %u.\n",
		      EID_ARGS(cr->remote_id.eid), cr->remote_id.id);
}

static int ubmad_process_msg(struct ubcore_cr *cr,
			     struct ubmad_jetty_resource *rsrc,
			     struct ubmad_device_priv *dev_priv,
			     struct ubmad_agent_priv *agent_priv)
{
	struct ubmad_msg *msg = (struct ubmad_msg *)cr->user_ctx;
	int ret = 0;

	if (cr->completion_len < sizeof(struct ubmad_msg)) {
		ubcore_log_err_rl(
			"even header is incomplete. completion_len %u < header size %lu\n",
			cr->completion_len, sizeof(struct ubmad_msg));
		return -EINVAL;
	}
	if (msg->version != UBMAD_MSG_CUR_VERSION) {
		ubcore_log_err_rl(
			"Unsupported msg version, recv request version %u, current version %u.\n",
			msg->version, UBMAD_MSG_CUR_VERSION);
		return -EINVAL;
	}
	if (cr->completion_len != sizeof(struct ubmad_msg) + msg->payload_len) {
		ubcore_log_err_rl(
			"completion_len not right. completion_len %u != header %lu + payload len %u\n",
			cr->completion_len, sizeof(struct ubmad_msg),
			msg->payload_len);
		return -EINVAL;
	}

	ubcore_log_info_rl("process_msg: msg_type %u, msn %llu, payload_len %u.\n",
		      msg->msg_type, msg->msn, msg->payload_len);

	switch (msg->msg_type) {
	case UBMAD_UBC_CONN_REQ:
		ret = ubmad_process_conn_data(cr, rsrc, dev_priv, agent_priv);
		break;
	case UBMAD_UBC_CONN_RESP:
		ret = ubmad_process_conn_resp(cr, rsrc, dev_priv, agent_priv);
		break;
	case UBMAD_UBC_SINGLE_REQ:
		ret = ubmad_process_conn_single(cr, rsrc, dev_priv, agent_priv);
		break;
	case UBMAD_GEN_DATA:
	case UBMAD_GEN_RESP:
		ret = ubmad_process_gen_data(cr, rsrc, dev_priv, agent_priv);
		break;
	case UBMAD_GEN_ACK:
		ret = ubmad_process_conn_ack(cr, rsrc, dev_priv, agent_priv);
		break;
	case UBMAD_CLOSE_REQ:
		ubmad_process_close_req(cr, rsrc);
		break;
	default:
		ubcore_log_err_rl("Invalid msg_type: %u.\n", msg->msg_type);
		ret = -EINVAL;
	}

	return ret;
}

uint32_t ubmad_get_jetty_id_by_msg_type(uint32_t msg_type)
{
	switch (msg_type) {
	case UBMAD_UBC_CONN_REQ:
	case UBMAD_UBC_CONN_RESP:
	case UBMAD_UBC_SINGLE_REQ:
		return UBMAD_CM_JETTY_ID_0;
	case UBMAD_GEN_DATA:
	case UBMAD_GEN_ACK:
	case UBMAD_GEN_RESP:
		return UBMAD_CM_JETTY_ID_1;
	default:
		return 0U;
	}
}

// for UBMAD_UBC_CONN_DATA
int ubmad_ubc_send(struct ubcore_device *device,
		   struct ubcore_cm_send_buf *send_buf)
{
	struct ubmad_send_buf *bad_send_buf = NULL;
	struct ubmad_device_priv *dev_priv;
	struct ubmad_agent_priv *agent_priv;
	uint32_t jetty_id;
	int ret;

	if (device == NULL || send_buf == NULL) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}
	if (send_buf->msg_type != UBMAD_UBC_CONN_REQ &&
		send_buf->msg_type != UBMAD_UBC_CONN_RESP &&
		send_buf->msg_type != UBMAD_UBC_SINGLE_REQ &&
		send_buf->msg_type != UBMAD_GEN_DATA &&
		send_buf->msg_type != UBMAD_GEN_ACK &&
		send_buf->msg_type != UBMAD_GEN_RESP) {
		ubcore_log_err_rl("Invalid message type: %u.\n", send_buf->msg_type);
		return -EINVAL;
	}

	dev_priv = ubmad_get_device_priv(device);
	if (IS_ERR_OR_NULL(dev_priv)) {
		ubcore_log_err_rl("Failed to get dev_priv, dev_name: %s\n",
			     device->dev_name);
		return -1;
	}

	jetty_id = ubmad_get_jetty_id_by_msg_type(send_buf->msg_type);
	if (jetty_id == 0U) {
		ubcore_log_err_rl("Invalid jetty_id %u by send buf msg type: %u.\n",
						jetty_id, send_buf->msg_type);
		ubmad_put_device_priv(dev_priv);
		return -EINVAL;
	}

	agent_priv = ubmad_get_agent_by_jetty_id(dev_priv, jetty_id);
	ubmad_put_device_priv(dev_priv);
	if (IS_ERR_OR_NULL(agent_priv)) {
		ubcore_log_err_rl("Failed to get agent, dev_name: %s\n",
					     device->dev_name);
		return -1;
	}
	send_buf->src_eid = agent_priv->eid_info.eid;

	ubcore_log_info_rl("ubc dev: %s, s_eid: " EID_FMT ", d_eid: " EID_FMT " ",
		      device->dev_name, EID_ARGS(send_buf->src_eid),
		      EID_ARGS(send_buf->dst_eid));

	ret = ubmad_post_send(&agent_priv->agent, jetty_id,
				(struct ubmad_send_buf *)send_buf,
			    &bad_send_buf);
	if (ret != 0)
		ubcore_log_err_rl("Failed to send message, ret: %d, length: %u.\n",
			     ret, send_buf->payload_len);

	ubmad_put_agent_priv(agent_priv);
	return ret;
}

/* jfce work handler */
// polling here only indicates if send successfully
static void ubmad_send_work_handler(struct ubmad_agent_priv *agent_priv,
				    struct ubmad_jfce_work *jfce_work)
{
	struct ubmad_jetty_resource *rsrc;
	struct ubmad_msg *msg;
	uint32_t sge_idx;
	int ret;
	int cr_cnt;
	bool is_write_cr;
	struct ubcore_cr cr = {0};
	struct ubcore_jfc *jfc = jfce_work->jfc;
	struct ubmad_send_cr send_cr = {0};

	cr_cnt = 0;

	rsrc = ubmad_agent_get_rsrc_by_jfc(agent_priv, jfc, UBMAD_SEND_WORK);
	if (IS_ERR_OR_NULL(rsrc)) {
		ubcore_log_err_rl("Failed to match jfc for send.\n");
		return;
	}

	do {
		if (IS_ERR_OR_NULL(rsrc->send_seg) ||
		    IS_ERR_OR_NULL(rsrc->send_seg_bitmap))
			break;

		cr_cnt = ubcore_poll_jfc(jfc, 1, &cr);
		if (cr_cnt < 0) {
			ubcore_log_err_rl("cr_cnt %d < 0\n", cr_cnt);
			break;
		}
		if (cr_cnt == 0)
			break;

		/* cr_cnt == 1 */
		/* cr of write has no user_ctx in send seg, do not dec tx_in_queue */
		is_write_cr = cr.user_ctx < rsrc->send_seg->seg.ubva.va;
		if (!is_write_cr)
			atomic_dec(&rsrc->tx_in_queue);

		/* report the cr to the handler: cr of a write is reported even on
		 * failure, so that the writer is always woken up and recycled */
		if (cr.status == UBCORE_CR_SUCCESS || is_write_cr) {
			send_cr.cr = &cr;
			if (agent_priv->agent.send_handler != NULL &&
			    agent_priv->agent.send_handler(&agent_priv->agent,
							   &send_cr) != 0)
				ubcore_log_err_rl("send handler failed. cr_cnt %d\n",
					     cr_cnt);
		}

		// put ack msg sge id, cr of write has no sge id to put
		if (!is_write_cr) {
			msg = (struct ubmad_msg *)cr.user_ctx;
			sge_idx = (cr.user_ctx - rsrc->send_seg->seg.ubva.va) /
				  rsrc->cfg.sge_size;
			ubmad_bitmap_put_id(
				rsrc->send_seg_bitmap,
				sge_idx); // get in ubmad_do_post_send()
		}
		if (cr.status != UBCORE_CR_SUCCESS && cr.status != UBCORE_CR_ACK_TIMEOUT_ERR) {
			ubcore_log_err_rl(
				"Tx status error. cr_cnt %d, status %d, comp_len %u, user_ctx: 0x%llx.\n",
				cr_cnt, cr.status, cr.completion_len,
				cr.user_ctx);
			break;
		}
	} while (cr_cnt > 0);

	ret = ubcore_rearm_jfc(jfc, false);
}

// polling here indicates if recv msg
static void ubmad_recv_work_handler(struct ubmad_agent_priv *agent_priv,
				    struct ubmad_jfce_work *jfce_work)
{
	struct ubcore_jfc *jfc = jfce_work->jfc;
	struct ubmad_jetty_resource *rsrc;
	struct ubcore_cr cr = {0};
	uint32_t sge_idx;
	int ret;
	int cr_cnt;

	cr_cnt = 0;

	rsrc = ubmad_agent_get_rsrc_by_jfc(agent_priv, jfc, UBMAD_RECV_WORK);
	if (IS_ERR_OR_NULL(rsrc)) {
		ubcore_log_err_rl("Failed to match jfc for recv.\n");
		return;
	}

	do {
		if (IS_ERR_OR_NULL(rsrc->recv_seg) ||
		    IS_ERR_OR_NULL(rsrc->recv_seg_bitmap))
			break;

		cr_cnt = ubcore_poll_jfc(jfc, 1, &cr);
		if (cr_cnt < 0) {
			ubcore_log_err_rl("cr_cnt %d < 0\n", cr_cnt);
			break;
		}
		if (cr_cnt == 0)
			break;

		/* cr_cnt == 1 */
		if (cr.status == UBCORE_CR_SUCCESS) {
			if (ubmad_process_msg(&cr, rsrc, agent_priv->dev_priv, agent_priv) != 0)
				ubcore_log_err_rl("process msg failed\n");
		}

		// put sge id
		if (cr.user_ctx < rsrc->recv_seg->seg.ubva.va) {
			ubcore_log_err_rl(
				"invalid cr.user_ctx. sge addr should not < seg addr\n");
		} else {
			sge_idx = (cr.user_ctx - rsrc->recv_seg->seg.ubva.va) /
					rsrc->cfg.sge_size;
			// get in ubmad_post_recv()
			ubmad_bitmap_put_id(rsrc->recv_seg_bitmap, sge_idx);
		}

		// supplement one consumed wqe
		if (ubmad_post_recv(rsrc) != 0)
			ubcore_log_err_rl("post recv in jfce handler failed.\n");

		if (cr.status != UBCORE_CR_SUCCESS) {
			ubcore_log_err_rl(
				"Rx status error. cr_cnt %d, status %d, comp_len %u, user_ctx: 0x%llx.\n",
				cr_cnt, cr.status, cr.completion_len,
				cr.user_ctx);
			break;
		}
	} while (cr_cnt > 0);

	ret = ubcore_rearm_jfc(jfc, false);
}

static void ubmad_jfce_work_handler(struct work_struct *work)
{
	struct ubmad_jfce_work *jfce_work =
		container_of(work, struct ubmad_jfce_work, work);
	uint64_t duration;

	duration = (ktime_get_ns() - jfce_work->start) / UBCORE_NS_TO_MS;
	if (duration > UBCORE_WQ_THRESHOLD_MS)
		ubcore_log_info_rl("[WQ_INFO]poll_wq consumes: %llu, type: %u.\n",
			duration, jfce_work->type);

	if (!jfce_work->agent_priv->valid) {
		ubcore_log_err_rl("agent rsrc not valid, skip jfce work, type: %u.\n",
				  jfce_work->type);
		goto put_agent_priv;
	}

	switch (jfce_work->type) {
	case UBMAD_SEND_WORK:
		ubmad_send_work_handler(jfce_work->agent_priv, jfce_work);
		break;
	case UBMAD_RECV_WORK:
		ubmad_recv_work_handler(jfce_work->agent_priv, jfce_work);
		break;
	default:
		ubcore_log_err_rl("unknown work type %d\n", jfce_work->type);
	}

put_agent_priv:
	ubmad_put_agent_priv(jfce_work->agent_priv); // get in ubmad_jfce_handler()
	kfree(jfce_work); // alloc in ubmad_jfce_handler()
}

/* jfce handler */
// see ubmad_jfce_work_handler() then
static void ubmad_jfce_handler(struct ubcore_jfc *jfc,
			       enum ubmad_jfce_work_type type)
{
	struct ubmad_device_priv *dev_priv = NULL;
	struct ubmad_agent_priv *agent_priv = NULL;
	struct ubmad_jfce_work *jfce_work;
	int ret;

	dev_priv = ubmad_get_device_priv(jfc->ub_dev);
	if (IS_ERR_OR_NULL(dev_priv)) {
		ubcore_log_err_rl("fail to get dev_priv, dev_name: %s.\n",
				     jfc->ub_dev->dev_name);
		return;
	}

	// put in ubmad_jfce_work_handler()
	agent_priv = ubmad_get_agent_by_jfc(dev_priv, jfc, type);

	ubmad_put_device_priv(dev_priv);

	if (IS_ERR_OR_NULL(agent_priv)) {
		ubcore_log_err_rl("Failed to get agent_priv, dev_name: %s.\n",
			     jfc->ub_dev->dev_name);
		return;
	}
	ubcore_log_info_rl("Start to handle jfce, type: %d, jfc_id: %u.\n", type, jfc->id);

	// free in ubmad_jfce_work_handler()
	jfce_work = kzalloc(sizeof(struct ubmad_jfce_work), GFP_ATOMIC);
	if (IS_ERR_OR_NULL(jfce_work))
		goto put_agent_priv;
	jfce_work->type = type;
	jfce_work->jfc = jfc;
	jfce_work->agent_priv = agent_priv;
	jfce_work->start = ktime_get_ns();

	INIT_WORK(&jfce_work->work, ubmad_jfce_work_handler);
	switch (jfce_work->type) {
	case UBMAD_SEND_WORK:
		ret = queue_work(agent_priv->jfce_wq_s, &jfce_work->work);
		break;
	case UBMAD_RECV_WORK:
		ret = queue_work(agent_priv->jfce_wq_r, &jfce_work->work);
		break;
	default:
		ret = 0;
		ubcore_log_err_rl("wrong jfce_wrok->type:%d\n", jfce_work->type);
	}
	if (!ret) {
		ubcore_log_err_rl("queue work failed. ret %d\n", ret);
		goto free_work;
	}
	return;

free_work:
	kfree(jfce_work);
put_agent_priv:
	ubmad_put_agent_priv(agent_priv);
}

void ubmad_jfce_handler_s(struct ubcore_jfc *jfc)
{
	ubmad_jfce_handler(jfc, UBMAD_SEND_WORK);
}

void ubmad_jfce_handler_r(struct ubcore_jfc *jfc)
{
	ubmad_jfce_handler(jfc, UBMAD_RECV_WORK);
}
