// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025. All rights reserved.
 *
 * Description: ipourma underlay datapath implementaion
 */

#include <net/dst.h>
#include <linux/version.h>
#include <linux/types.h>
#include <linux/smp.h>
#include <linux/jiffies.h>
#include "ipourma_res.h"
#include "ipourma_main.h"
#include "ipourma_utils.h"
#include "ipourma_err.h"
#include "ub/urma/ubcore_uapi.h"
#include "ipourma_ub.h"

void ipourma_build_seg_cfg(struct ubcore_seg_cfg *cfg,
			   uint64_t va, uint64_t len)
{
	union ubcore_reg_seg_flag flag = {
		.bs.token_policy = UBCORE_TOKEN_NONE,
		.bs.cacheable = UBCORE_NON_CACHEABLE,
		.bs.access = UBCORE_ACCESS_LOCAL_ONLY,
	};
	cfg->va = va;
	cfg->len = len;
	cfg->flag = flag;
}

static int ipourma_prepare_tx_data(struct ubcore_device *urma_dev,
					struct ipourma_dev_priv *priv,
					struct ipourma_tx_buf *tx_req)
{
	struct sk_buff *skb = tx_req->skb;
	struct ubcore_seg_cfg cfg = {0};
	u32 offset = 1, i, j;
	u32 linear_len = skb_headlen(skb);

	pr_skb_head_plus_linear(skb, "Register tx seg");
	if (unlikely(linear_len > priv->tx_buf_size)) {
		priv->runtime_stats.tx_stats.linear_len_oversize++;
		netdev_dbg(priv->dev, "%s: linear len %u, tx buffer size %u\n",
					ipourma_err_desc(IPOURMA_UNSUPPORTED_LINEAR_DATA_LEN),
					linear_len, priv->tx_buf_size);
		return IPOURMA_UNSUPPORTED_LINEAR_DATA_LEN;
	}
	if (likely(linear_len > 0))
		memcpy(tx_req->buf_aligned, skb->data, linear_len);
	for (i = 0; i < skb_shinfo(skb)->nr_frags; i++) {
		skb_frag_t *frag = &skb_shinfo(skb)->frags[i];
		void *vaddr = skb_frag_address(frag);
		unsigned int frag_len = skb_frag_size(frag);

		ipourma_build_seg_cfg(&cfg, (u64)vaddr, frag_len);
		tx_req->seg[i + offset] = ubcore_register_seg(urma_dev, &cfg, NULL);
		if (IS_ERR_OR_NULL(tx_req->seg[i + offset]))
			goto partial_reg_out;
	}
	return IPOURMA_OK;

partial_reg_out:
	for (j = 1; j < i + offset; j++) {
		if (IS_ERR_OR_NULL(tx_req->seg[j]))
			continue;
		ubcore_unregister_seg(tx_req->seg[j]);
	}
	return IPOURMA_REGISTER_SEG_FAILED;
}

static int ipourma_setup_sges(struct ipourma_dev_priv *priv,
	struct ipourma_tx_buf *tx_req)
{
	int i, offset = 0;
	struct sk_buff *skb = tx_req->skb;
	skb_frag_t *frags = skb_shinfo(skb)->frags;
	int nr_frags = skb_shinfo(skb)->nr_frags;

	if (skb_headlen(skb)) {
		tx_req->tx_sge[0].len = skb_headlen(skb);
		offset++;
	}
	for (i = 0; i < nr_frags; i++) {
		tx_req->tx_sge[i + offset].addr = tx_req->seg[i + offset]->seg.ubva.va;
		tx_req->tx_sge[i + offset].len = skb_frag_size(&frags[i]);
		tx_req->tx_sge[i + offset].tseg = tx_req->seg[i + offset];
	}

	return (nr_frags + offset);
}

static inline uint32_t hash_eids(union ubcore_eid *src_eid,
				 union ubcore_eid *dst_eid,
				 uint32_t hash_seed)
{
	/* 2 * UBCORE_EID_SIZE / sizeof(uint32_t) */
	u32 num_u32 = UBCORE_EID_SIZE >> 1;
	u32 key[UBCORE_EID_SIZE >> 1];

	memcpy(key, src_eid, UBCORE_EID_SIZE);
	memcpy(key + (num_u32 >> 1), dst_eid, UBCORE_EID_SIZE);

	return jhash2((const u32 *)key, num_u32, hash_seed);
}

static inline void ipourma_build_tjetty_cfg(struct ubcore_tjetty_cfg *tjetty_cfg,
	union ubcore_eid *dst_eid, uint32_t jetty_id, uint32_t eid_idx, uint32_t ctp_en)
{
	tjetty_cfg->id.eid = *dst_eid;
	tjetty_cfg->id.id = jetty_id;
	tjetty_cfg->flag.bs.token_policy = UBCORE_TOKEN_NONE;
	tjetty_cfg->flag.bs.order_type = ctp_en ? UBCORE_OL : UBCORE_DEF_ORDER;
	tjetty_cfg->tp_type = ctp_en ? UBCORE_CTP : UBCORE_UTP;
	tjetty_cfg->trans_mode = UBCORE_TP_UM;
	tjetty_cfg->type = UBCORE_JETTY;
	tjetty_cfg->eid_index = eid_idx;
}

static struct ubcore_tjetty *ipourma_import_jetty(struct net_device *dev,
	union ubcore_eid *dst_eid, uint32_t jetty_id, uint32_t eid_index)
{
	struct ipourma_dev_priv *priv = netdev_priv(dev);
	struct ubcore_device *urma_dev = priv->urma_dev;
	struct ubcore_tjetty_cfg tjetty_cfg = { 0 };
	struct ubcore_tjetty *tjetty;
	uint32_t ctp_en;

	ctp_en = priv->urma_dev->attr.dev_cap.feature.bs.ctp_en;
	ipourma_build_tjetty_cfg(&tjetty_cfg, dst_eid, jetty_id, eid_index, ctp_en);
	tjetty = ubcore_import_jetty(urma_dev, &tjetty_cfg, NULL);
	if (IS_ERR_OR_NULL(tjetty)) {
		netdev_dbg(dev, "%s: dst EID = 0x%llx-0x%llx\n",
					ipourma_err_desc(IPOURMA_IMPORT_JETTY_FAILED),
					dst_eid->in6.subnet_prefix,
					dst_eid->in6.interface_id);
		return NULL;
	}

	return tjetty;
}

static inline void ipourma_renew_tjetty_node(struct ipourma_tjetty_lru *tjetty_lru,
					  struct ipourma_tjetty_hash_node *tjetty_node)
{
	list_del(&tjetty_node->lru_list);
	list_add(&tjetty_node->lru_list, &tjetty_lru->list);
	tjetty_node->last_jiffies = get_jiffies_64();
}

static struct ipourma_tjetty_hash_node *ipourma_lookup_tjetty_node(
					struct ipourma_tjetty_lru *tjetty_lru,
					union ubcore_eid *src_eid,
					union ubcore_eid *dst_eid)
{
	struct ipourma_tjetty_hmap *tjetty_hmap = &tjetty_lru->tjetty_hmap;
	uint32_t hash_key = hash_eids(src_eid, dst_eid, tjetty_hmap->hash_seed);
	struct ipourma_tjetty_hash_node *tjetty_node = NULL;

	hash_key = hash_key % IPOURMA_TJETTY_HMAP_SIZE;
	hlist_for_each_entry(tjetty_node, &tjetty_hmap->buckets[hash_key], hlist) {
		if (ipourma_are_eids_equal(&tjetty_node->key[0], src_eid) &&
		    ipourma_are_eids_equal(&tjetty_node->key[1], dst_eid))
			return tjetty_node;
	}

	return NULL;
}

void ipourma_tjetty_node_put(struct ipourma_tjetty_hash_node *tjetty_node)
{
	if (refcount_dec_and_test(&tjetty_node->refcount))
		queue_work(tjetty_node->tjetty_lru->tjetty_wq, &tjetty_node->unimport_work);
}

static void ipourma_evict_ready_tail(struct ipourma_tjetty_lru *tjetty_lru)
{
	struct ipourma_tjetty_hash_node *tjetty_node;

	if (list_empty(&tjetty_lru->list))
		return;
	tjetty_node = list_last_entry(&tjetty_lru->list,
					struct ipourma_tjetty_hash_node, lru_list);
	list_del(&tjetty_node->lru_list);
	tjetty_lru->count--;
	tjetty_node->state = IPOURMA_TJETTY_DEAD;
	hlist_del(&tjetty_node->hlist);
	ipourma_tjetty_node_put(tjetty_node);
}

void ipourma_lru_clear(struct ipourma_tjetty_lru *tjetty_lru)
{
	struct ipourma_tjetty_hash_node *tjetty_node, *next;
	struct hlist_node *tmp;
	LIST_HEAD(dead_list);
	int i;

	spin_lock_bh(&tjetty_lru->lock);
	for (i = 0; i < IPOURMA_TJETTY_HMAP_SIZE; i++) {
		hlist_for_each_entry_safe(tjetty_node, tmp,
				&tjetty_lru->tjetty_hmap.buckets[i], hlist) {
			hlist_del(&tjetty_node->hlist);
			list_del(&tjetty_node->lru_list);
			list_add(&tjetty_node->lru_list, &dead_list);
			tjetty_node->state = IPOURMA_TJETTY_DEAD;
		}
	}
	INIT_LIST_HEAD(&tjetty_lru->list);
	INIT_LIST_HEAD(&tjetty_lru->pending_list);
	tjetty_lru->count = 0;
	tjetty_lru->pending_cnt = 0;
	spin_unlock_bh(&tjetty_lru->lock);

	list_for_each_entry_safe(tjetty_node, next, &dead_list, lru_list) {
		struct sk_buff *skb;

		cancel_work_sync(&tjetty_node->import_work);
		if (refcount_read(&tjetty_node->refcount) == 0) {
			while ((skb = skb_dequeue(&tjetty_node->skb_q)) != NULL)
				dev_kfree_skb_any(skb);
			kfree(tjetty_node);
		} else {
			ipourma_tjetty_node_put(tjetty_node);
		}
	}
}

static void tjetty_aging_callback(struct work_struct *work)
{
	struct delayed_work *tjetty_aging_work = container_of(work,
							      struct delayed_work,
							      work);
	struct ipourma_tjetty_lru *tjetty_lru = container_of(tjetty_aging_work,
							     struct ipourma_tjetty_lru,
							     tjetty_aging_work);
	struct ipourma_tjetty_hash_node *tjetty_node = NULL;
	u64 now_jiffies = 0;
	u32 delay_s = 0;

	if (!spin_trylock_bh(&tjetty_lru->lock)) {
		schedule_delayed_work(tjetty_aging_work,
			msecs_to_jiffies(IPOURMA_TJETTY_CB_S * MSEC_PER_SEC));
		return;
	}
	delay_s = tjetty_lru->tjetty_aging_interval_s;
	now_jiffies = get_jiffies_64();
	while (tjetty_lru->count > 0) {
		tjetty_node = list_last_entry(&tjetty_lru->list,
					struct ipourma_tjetty_hash_node,
					lru_list);
		if (now_jiffies - tjetty_node->last_jiffies
			< (u64)tjetty_lru->tjetty_aging_timeout_s * HZ)
			break;
		ipourma_evict_ready_tail(tjetty_lru);
	}
	spin_unlock_bh(&tjetty_lru->lock);
	schedule_delayed_work(tjetty_aging_work, msecs_to_jiffies(delay_s * MSEC_PER_SEC));
}

void ipourma_init_tjetty_aging_work(struct ipourma_tjetty_lru *tjetty_lru)
{
	struct delayed_work *work = &tjetty_lru->tjetty_aging_work;
	unsigned long flags;

	spin_lock_irqsave(&tjetty_lru->lock, flags);
	tjetty_lru->tjetty_aging_interval_s = IPOURMA_TJETTY_CB_S;
	tjetty_lru->tjetty_aging_timeout_s = IPOURMA_TJETTY_TIMEOUT_S;
	INIT_DELAYED_WORK(work, tjetty_aging_callback);
	if (ipourma_tjetty_aging_en)
		schedule_delayed_work(work,
			msecs_to_jiffies((u32)tjetty_lru->tjetty_aging_interval_s * MSEC_PER_SEC));
	spin_unlock_irqrestore(&tjetty_lru->lock, flags);
}

static void ipourma_unimport_tjetty_cb(struct work_struct *work)
{
	struct ipourma_tjetty_hash_node *tjetty_node = NULL;
	struct sk_buff *skb;

	tjetty_node = container_of(work, struct ipourma_tjetty_hash_node, unimport_work);
	if (!IS_ERR_OR_NULL(tjetty_node->tjetty))
		ubcore_unimport_jetty(tjetty_node->tjetty);
	while ((skb = skb_dequeue(&tjetty_node->skb_q)) != NULL)
		dev_kfree_skb_any(skb);
	kfree(tjetty_node);
}

static void ipourma_advance_tx_tail(struct ipourma_dev_priv *priv,
	struct ipourma_tx_buf *tx_req)
{
	u32 i = 0, jetty_idx = tx_req->jetty_index;
	struct ipourma_tjetty_hash_node *tjetty_node = NULL;
	unsigned long flags;

	spin_lock_irqsave(&priv->tx_ring_locks[jetty_idx], flags);
	tx_req->tx_buf_in_use = 0;
	for (i = priv->tx_tail[jetty_idx] % priv->tx_ring_size;
		priv->tx_tail[jetty_idx] != priv->tx_head[jetty_idx];
		i = (i + 1) % priv->tx_ring_size) {
		if (priv->tx_ring[jetty_idx][i].tx_buf_in_use == 1)
			break;
		priv->tx_tail[jetty_idx]++;
	}
	if (unlikely(priv->tx_ring_is_full[jetty_idx] &&
		test_bit(IPOURMA_DEV_ADMIN_UP, &priv->flags)) &&
		priv->tx_head[jetty_idx] - priv->tx_tail[jetty_idx] <= (priv->tx_ring_size >> 1)) {
		priv->tx_ring_is_full[jetty_idx] = false;
		atomic_sub(1, &priv->tx_ring_blocked);
		if (atomic_read(&priv->tx_ring_blocked) == 0)
			netif_wake_queue(priv->dev);
	}
	if (!IS_ERR_OR_NULL(tx_req->tjetty_node)) {
		tjetty_node = tx_req->tjetty_node;
		tx_req->tjetty_node = NULL;
	}
	spin_unlock_irqrestore(&priv->tx_ring_locks[jetty_idx], flags);
	if (!IS_ERR_OR_NULL(tjetty_node))
		ipourma_tjetty_node_put(tjetty_node);
}

static void ipourma_post_send(struct ipourma_tx_buf *tx_req)
{
	struct ipourma_dev_priv *priv = tx_req->priv;
	struct ubcore_jfs_wr *jfs_bad_wr = NULL;
	int ret;

	priv->runtime_stats.tx_stats.post_send_start++;
	pr_debug("post_send start, idx %u, jetty %u\n", tx_req->idx, tx_req->jetty_index);
	if (!test_bit(IPOURMA_DEV_ADMIN_UP, &priv->flags))
		goto free_skb_out;
	ret = ipourma_prepare_tx_data(priv->urma_dev, priv, tx_req);
	if (ret != IPOURMA_OK)
		goto free_skb_out;
	tx_req->tx_wr.tjetty = tx_req->tjetty;
	tx_req->tx_wr.send.src.num_sge = (u32)ipourma_setup_sges(priv, tx_req);
	ret = ubcore_post_jetty_send_wr(priv->jetty[tx_req->jetty_index],
								&tx_req->tx_wr, &jfs_bad_wr);
	if (unlikely(ret != 0)) {
		priv->runtime_stats.tx_stats.send_wr_failed++;
		netdev_dbg(priv->dev, "%s: error code = %d\n",
					ipourma_err_desc(IPOURMA_POST_SEND_FAILED), ret);
		goto free_skb_out;
	}
	priv->runtime_stats.tx_stats.pass_to_ub++;
	pr_debug("post_send finish, idx %u, jetty %u\n", tx_req->idx, tx_req->jetty_index);
	return;
free_skb_out:
	if (!IS_ERR_OR_NULL(tx_req->skb))
		dev_kfree_skb_any(tx_req->skb);
	tx_req->skb = NULL;
	ipourma_advance_tx_tail(priv, tx_req);
}

static inline int ipourma_get_eid_index(struct net_device *dev, union ubcore_eid *eid)
{
	struct ipourma_dev_priv *priv = netdev_priv(dev);

	for (u32 i = 0; i < UBCORE_MAX_SIP; i++) {
		if (!eid_is_empty(&priv->eid_info[i].eid)
				&& ipourma_are_eids_equal(&priv->eid_info[i].eid, eid))
			return i;
	}
	return -IPOURMA_SRC_IP_ADDR_EID_MISMATCH;
}

int ipourma_check_skb(struct net_device *dev, struct sk_buff *skb)
{
	struct ipourma_dev_priv *priv = netdev_priv(dev);

	if (unlikely(skb_is_gso(skb) == true)) {
		/**
		 *  upper layer expects ipourma to do the GSO,
		 *  while ipourma or urma device doesn't support GSO
		 */
		priv->runtime_stats.tx_stats.gso_not_support++;
		netdev_dbg(dev, "%s: gso_size = %d\n",
					ipourma_err_desc(IPOURMA_NOT_SUPPORT_GSO),
					skb_shinfo(skb)->gso_size);
		return IPOURMA_NOT_SUPPORT_GSO;
	}
	if (unlikely(skb->len > priv->urma_mtu)) {
		/**
		 *  the overall length of linear & nonlinear should not
		 *  exceed the urma mtu when using send operation over CTP
		 *  ubcore doesn't define a CTP mode, use UBCORE_TP_UM for now
		 */
		if ((priv->urma_op_mode == UBCORE_OPC_SEND) &&
			(priv->urma_transport_mode == UBCORE_TP_UM)) {
			priv->runtime_stats.tx_stats.packet_size_error++;
			netdev_dbg(dev, "%s: skb len = %u\n",
						ipourma_err_desc(IPOURMA_GIANT_PACKET),
						skb->len);
			return IPOURMA_GIANT_PACKET;
		}
	}
	if (unlikely(skb_shinfo(skb)->nr_frags + 1 > priv->max_send_sge)) {
		/* try to linearize firstly */
		skb_linearize(skb);
		if (skb_shinfo(skb)->nr_frags + 1 > priv->max_send_sge) {
			priv->runtime_stats.tx_stats.frag_error++;
			netdev_dbg(dev, "%s: skb nr_frags = %d, max_send_sge = %d\n",
						ipourma_err_desc(IPOURMA_TOO_MANY_FRAGS),
						skb_shinfo(skb)->nr_frags, priv->max_send_sge);
			return IPOURMA_TOO_MANY_FRAGS;
		}
	}

	return IPOURMA_OK;
}

int ipourma_register_rx_segments(struct net_device *dev,
	struct ubcore_seg_cfg *cfg, struct ipourma_rx_buf *rx_req)
{
	struct ipourma_dev_priv *priv = netdev_priv(dev);
	u32 blk_idx;
	u32 i;

	blk_idx = rx_req->idx / priv->rx_bufs_per_blk;

	for (i = 0; i < IPOURMA_MAX_RX_SGES; i++) {
		rx_req->seg[i] = priv->ipourma_ub_rx_seg[rx_req->jetty_index][blk_idx];
		/* FIME: deal with partial failures */
		if (IS_ERR_OR_NULL(rx_req->seg[i])) {
			priv->runtime_stats.rx_stats.register_seg_failed++;
			netdev_warn(dev, "%s\n",
						ipourma_err_desc(IPOURMA_REGISTER_SEG_FAILED));
			return IPOURMA_REGISTER_SEG_FAILED;
		}
	}

	return IPOURMA_OK;
}

static inline int ipourma_add_header(struct sk_buff *skb)
{
	struct ipourma_header *header;
	size_t header_size = sizeof(struct ipourma_header);

	/* Ensure there is enough headroom for the ipourma header; skb_push()
	 * would BUG()/panic otherwise. skb_cow_head() reallocates if needed. */
	if (skb_cow_head(skb, header_size) != 0)
		return -ENOMEM;

	/* For now, addresses are not used */
	header = (struct ipourma_header *)skb_push(skb, header_size);
	header->proto = skb->protocol;

	return header_size;
}

static int ipourma_tx_submit(struct ipourma_dev_priv *priv, struct sk_buff *skb,
			struct ipourma_tjetty_hash_node *tjetty_node, u32 jetty_idx)
{
	struct net_device *dev = priv->dev;
	struct ipourma_tx_buf *tx_req;
	u32 tx_idx;

	refcount_inc(&tjetty_node->refcount);
	if (IS_ERR_OR_NULL(priv->tx_ring[jetty_idx])) {
		priv->runtime_stats.tx_stats.ring_invalid++;
		dev_kfree_skb_any(skb);
		dev->stats.tx_errors++;
		ipourma_tjetty_node_put(tjetty_node);
		return IPOURMA_ALLOC_TX_RING_FAILED;
	}
	spin_lock_bh(&priv->tx_ring_locks[jetty_idx]);
	if (priv->tx_ring_is_full[jetty_idx]) {
		spin_unlock_bh(&priv->tx_ring_locks[jetty_idx]);
		priv->runtime_stats.tx_stats.ring_full++;
		dev_kfree_skb_any(skb);
		dev->stats.tx_errors++;
		ipourma_tjetty_node_put(tjetty_node);
		return IPOURMA_TX_RING_FULL;
	}
	tx_idx = priv->tx_head[jetty_idx] % priv->tx_ring_size;
	tx_req = &priv->tx_ring[jetty_idx][tx_idx];
	tx_req->tx_buf_in_use = 1;
	if ((priv->tx_head[jetty_idx] - priv->tx_tail[jetty_idx]) == priv->tx_ring_size - 1) {
		priv->tx_ring_is_full[jetty_idx] = true;
		atomic_add(1, &priv->tx_ring_blocked);
		netif_stop_queue(dev);
		netdev_dbg(dev, "%s: head = %u, tail = %u\n",
					ipourma_err_desc(IPOURMA_TX_RING_FULL),
					priv->tx_head[jetty_idx], priv->tx_tail[jetty_idx]);
	}
	priv->tx_head[jetty_idx]++;
	spin_unlock_bh(&priv->tx_ring_locks[jetty_idx]);

	tx_req->skb = skb;
	tx_req->dst_eid = tjetty_node->key[1];
	tx_req->src_eid = tjetty_node->key[0];
	tx_req->jetty_index = jetty_idx;
	tx_req->tjetty = tjetty_node->tjetty;
	tx_req->tjetty_node = tjetty_node;

	/* take the ownership of skb */
	skb_orphan(skb);
	skb_dst_drop(skb);
	ipourma_post_send(tx_req);
	priv->runtime_stats.tx_stats.post_send_bypass++;
	return IPOURMA_OK;
}

static void ipourma_import_tjetty_work(struct work_struct *work);

static void ipourma_create_pending_node(struct ipourma_dev_priv *priv,
			struct sk_buff *skb, union ubcore_eid *src_eid,
			union ubcore_eid *dst_eid, u32 seid_idx)
{
	struct ipourma_tjetty_lru *tjetty_lru = &priv->tjetty_lru;
	struct ipourma_tjetty_hmap *tjetty_hmap = &tjetty_lru->tjetty_hmap;
	struct ipourma_tjetty_hash_node *tjetty_node;
	uint32_t hash_key;

	if (!test_bit(IPOURMA_DEV_ADMIN_UP, &priv->flags))
		goto create_failed;
	if (tjetty_lru->pending_cnt >= IPOURMA_TJETTY_MAX_PENDING)
		goto create_failed;
	tjetty_node = kzalloc(sizeof(struct ipourma_tjetty_hash_node), GFP_ATOMIC);
	if (IS_ERR_OR_NULL(tjetty_node))
		goto create_failed;

	tjetty_node->key[0] = *src_eid;
	tjetty_node->key[1] = *dst_eid;
	tjetty_node->seid_idx = seid_idx;
	tjetty_node->state = IPOURMA_TJETTY_PENDING;
	tjetty_node->tjetty_lru = tjetty_lru;
	refcount_set(&tjetty_node->refcount, 1);
	skb_queue_head_init(&tjetty_node->skb_q);
	INIT_WORK(&tjetty_node->import_work, ipourma_import_tjetty_work);
	INIT_WORK(&tjetty_node->unimport_work, ipourma_unimport_tjetty_cb);
	skb_queue_tail(&tjetty_node->skb_q, skb);

	hash_key = hash_eids(src_eid, dst_eid, tjetty_hmap->hash_seed);
	hash_key = hash_key % IPOURMA_TJETTY_HMAP_SIZE;
	hlist_add_head(&tjetty_node->hlist, &tjetty_hmap->buckets[hash_key]);
	list_add(&tjetty_node->lru_list, &tjetty_lru->pending_list);
	tjetty_lru->pending_cnt++;
	tjetty_node->last_jiffies = get_jiffies_64();
	queue_work(tjetty_lru->import_wq, &tjetty_node->import_work);
	return;

create_failed:
	priv->runtime_stats.tx_stats.pending_create_drop++;
	dev_kfree_skb_any(skb);
	priv->dev->stats.tx_errors++;
}

static struct ipourma_tjetty_hash_node *ipourma_get_tjetty_node(
			struct ipourma_dev_priv *priv, struct sk_buff *skb,
			union ubcore_eid *src_eid, union ubcore_eid *dst_eid,
			u32 seid_idx)
{
	struct ipourma_tjetty_lru *tjetty_lru = &priv->tjetty_lru;
	struct ipourma_tjetty_hash_node *tjetty_node;

	spin_lock(&tjetty_lru->lock);
	tjetty_node = ipourma_lookup_tjetty_node(tjetty_lru, src_eid, dst_eid);
	if (IS_ERR_OR_NULL(tjetty_node)) {
		ipourma_create_pending_node(priv, skb, src_eid, dst_eid, seid_idx);
		spin_unlock(&tjetty_lru->lock);
		return NULL;
	}
	if (tjetty_node->state == IPOURMA_TJETTY_READY) {
		ipourma_renew_tjetty_node(tjetty_lru, tjetty_node);
		priv->runtime_stats.tx_stats.num_tjetty_hash_hit++;
		priv->runtime_stats.tx_stats.num_import_jetty_bypass++;
		refcount_inc(&tjetty_node->refcount);
		spin_unlock(&tjetty_lru->lock);
		return tjetty_node;
	}
	if (tjetty_node->state == IPOURMA_TJETTY_PENDING &&
		skb_queue_len(&tjetty_node->skb_q) < IPOURMA_TJETTY_SKB_QLEN) {
		skb_queue_tail(&tjetty_node->skb_q, skb);
		spin_unlock(&tjetty_lru->lock);
		return NULL;
	}

	priv->runtime_stats.tx_stats.pending_drop++;
	spin_unlock(&tjetty_lru->lock);
	dev_kfree_skb_any(skb);
	priv->dev->stats.tx_errors++;
	return NULL;
}

static void ipourma_import_tjetty_work(struct work_struct *work)
{
	struct ipourma_tjetty_hash_node *tjetty_node = container_of(work,
				struct ipourma_tjetty_hash_node, import_work);
	struct ipourma_tjetty_lru *tjetty_lru = tjetty_node->tjetty_lru;
	struct ipourma_dev_priv *priv = container_of(tjetty_lru,
				struct ipourma_dev_priv, tjetty_lru);
	struct ubcore_tjetty *tjetty;
	struct sk_buff *skb;

	if (test_bit(IPOURMA_DEV_ADMIN_UP, &priv->flags))
		tjetty = ipourma_import_jetty(priv->dev, &tjetty_node->key[1],
				IPOURMA_WELL_KNOWN_JETTY_ID, tjetty_node->seid_idx);
	else
		tjetty = NULL;
	spin_lock_bh(&tjetty_lru->lock);
	if (tjetty_node->state != IPOURMA_TJETTY_DEAD &&
		!IS_ERR_OR_NULL(tjetty)) {
		tjetty_node->state = IPOURMA_TJETTY_READY;
		tjetty_node->tjetty = tjetty;
		list_del(&tjetty_node->lru_list);
		list_add(&tjetty_node->lru_list, &tjetty_lru->list);
		tjetty_lru->pending_cnt--;
		tjetty_lru->count++;
		priv->runtime_stats.tx_stats.num_import_jetty_real++;
		/* work's own reference: protects the flush loop below from a
		 * concurrent aging/capacity eviction; dropped by the final
		 * ipourma_tjetty_node_put at the end of this work */
		refcount_inc(&tjetty_node->refcount);
		while (tjetty_lru->count > tjetty_lru->tjetty_capacity)
			ipourma_evict_ready_tail(tjetty_lru);
		spin_unlock_bh(&tjetty_lru->lock);
		while ((skb = skb_dequeue(&tjetty_node->skb_q)) != NULL) {
			if (ipourma_tx_submit(priv, skb, tjetty_node, 0) == IPOURMA_OK)
				priv->runtime_stats.tx_stats.num_pending_flush++;
		}
		ipourma_tjetty_node_put(tjetty_node);
		return;
	}
	if (tjetty_node->state != IPOURMA_TJETTY_DEAD) {
		priv->runtime_stats.tx_stats.import_jetty_failed++;
		tjetty_node->state = IPOURMA_TJETTY_DEAD;
		list_del(&tjetty_node->lru_list);
		tjetty_lru->pending_cnt--;
		hlist_del(&tjetty_node->hlist);
		spin_unlock_bh(&tjetty_lru->lock);
		while ((skb = skb_dequeue(&tjetty_node->skb_q)) != NULL) {
			dev_kfree_skb_any(skb);
			priv->dev->stats.tx_errors++;
		}
		kfree(tjetty_node);
		return;
	}
	spin_unlock_bh(&tjetty_lru->lock);
	if (!IS_ERR_OR_NULL(tjetty))
		ubcore_unimport_jetty(tjetty);
}

int ipourma_xmit(struct net_device *dev, struct sk_buff *skb,
		 union ubcore_eid *src_eid, union ubcore_eid *dst_eid)
{
	struct ipourma_tjetty_hash_node *tjetty_node = NULL;
	struct ipourma_dev_priv *priv = netdev_priv(dev);
	int ret;
	u32 jetty_idx = 0;
	u32 seid_idx;

	ret = ipourma_add_header(skb);
	if (ret < 0) {
		netdev_dbg(dev, "skb headroom too short\n");
		return IPOURMA_INSUFFICIENT_MEMORY;
	}
	ret = ipourma_get_eid_index(dev, src_eid);
	if (unlikely(ret < 0)) {
		priv->runtime_stats.tx_stats.ip_eid_not_equal++;
		netdev_dbg(dev, "%s:IP=0x%llx-0x%llx\n",
			ipourma_err_desc(IPOURMA_SRC_IP_ADDR_EID_MISMATCH),
			src_eid->in6.subnet_prefix,
			src_eid->in6.interface_id);
		return IPOURMA_SRC_IP_ADDR_EID_MISMATCH;
	}
	seid_idx = (u32)ret;

	tjetty_node = ipourma_get_tjetty_node(priv, skb, src_eid, dst_eid, seid_idx);
	if (IS_ERR_OR_NULL(tjetty_node))
		return IPOURMA_OK;

	ipourma_tx_submit(priv, skb, tjetty_node, jetty_idx);
	ipourma_tjetty_node_put(tjetty_node);
	return IPOURMA_OK;
}

static struct sk_buff *ipourma_alloc_rx_skb(struct net_device *dev)
{
	struct ipourma_dev_priv *priv = netdev_priv(dev);
	struct sk_buff *skb;

	skb = alloc_skb(priv->skb_buf_size, GFP_KERNEL);
	if (IS_ERR_OR_NULL(skb)) {
		priv->runtime_stats.rx_stats.alloc_skb_failed++;
		netdev_dbg(dev, "%s\n",
					ipourma_err_desc(IPOURMA_ALLOC_RX_SKB_FAILED));
		return NULL;
	}
	skb_push(skb, skb_headroom(skb));
	skb_trim(skb, 0);

	return skb;
}

static int ipourma_alloc_rx_buffer(struct net_device *dev, u32 jetty_idx, u32 idx)
{
	struct ipourma_dev_priv *priv = netdev_priv(dev);
	struct ubcore_seg_cfg cfg = { 0 };
	struct sk_buff *skb_pass_up;
	u32 blk_idx, offset;

	skb_pass_up = ipourma_alloc_rx_skb(dev);
	if (IS_ERR_OR_NULL(skb_pass_up))
		return IPOURMA_ALLOC_RX_SKB_FAILED;

	blk_idx = idx / priv->rx_bufs_per_blk;
	offset = (idx % priv->rx_bufs_per_blk) * priv->skb_buf_size;
	priv->rx_ring[jetty_idx][idx].buf_aligned =
		priv->rx_buf_aligned[jetty_idx][blk_idx] + offset;

	if (ipourma_register_rx_segments(dev, &cfg, &priv->rx_ring[jetty_idx][idx])
			!= IPOURMA_OK) {
		dev_kfree_skb_any(skb_pass_up);
		return IPOURMA_REGISTER_SEG_FAILED;
	}

	priv->rx_ring[jetty_idx][idx].skb_pass_up = skb_pass_up;
	pr_skb_head_plus_linear(skb_pass_up, "Alloced rx buffer skb_pass_up");

	return IPOURMA_OK;
}

int ipourma_urma_post_recv(struct net_device *dev, u32 jetty_idx, u32 idx)
{
	struct ipourma_dev_priv *priv = netdev_priv(dev);
	struct ipourma_rx_buf *rx_buf = &priv->rx_ring[jetty_idx][idx];
	int ret;
	struct ubcore_jfr_wr *jfr_bad_wr = NULL;

	rx_buf->rx_sge[0].tseg = rx_buf->seg[0];
	rx_buf->rx_sge[0].addr = (u64)rx_buf->buf_aligned;
	rx_buf->rx_sge[0].len = priv->urma_mtu;
	pr_debug("post_recv start, jetty idx %u, idx %u\n", rx_buf->jetty_index, rx_buf->idx);
	ret = ubcore_post_jetty_recv_wr(priv->jetty[jetty_idx], &rx_buf->rx_wr, &jfr_bad_wr);
	if (unlikely(ret != 0)) {
		priv->runtime_stats.rx_stats.post_wr_failed++;
		netdev_dbg(dev, "%s:%d\n",
					ipourma_err_desc(IPOURMA_URMA_POST_RECV_FAILED), ret);
		if (!IS_ERR_OR_NULL(rx_buf->skb_pass_up)) {
			dev_kfree_skb_any(rx_buf->skb_pass_up);
			rx_buf->skb_pass_up = NULL;
		}
		return IPOURMA_URMA_POST_RECV_FAILED;
	}
	priv->runtime_stats.rx_stats.num_post_wr++;
	pr_debug("post_recv finish, jetty idx %u, idx %u\n", rx_buf->jetty_index, rx_buf->idx);
	return IPOURMA_OK;
}

static int ipourma_post_recv_by_jetty(struct net_device *dev, u32 jetty_idx)
{
	struct ipourma_dev_priv *priv = netdev_priv(dev);
	int ret = IPOURMA_OK;
	u32 i;

	for (i = 0; i < priv->rx_ring_size; i++) {
		if (ipourma_alloc_rx_buffer(dev, jetty_idx, i) != IPOURMA_OK) {
			ret = IPOURMA_ALLOC_RX_SKB_FAILED;
			goto post_recv_failed;
		}

		if (ipourma_urma_post_recv(dev, jetty_idx, i) != IPOURMA_OK) {
			ret = IPOURMA_URMA_POST_RECV_FAILED;
			goto post_recv_failed;
		}
	}
	return ret;

post_recv_failed:
	ipourma_uninit_rx_bufs(priv, jetty_idx);
	return ret;
}

void ipourma_replenish_segments(struct work_struct *work)
{
	struct ipourma_rx_buf *rx_buf = container_of(work, struct ipourma_rx_buf, work);
	struct ipourma_dev_priv *priv = rx_buf->priv;

	priv->runtime_stats.rx_stats.replenish_deque++;

	/* if post failed, skb will be released as well */
	rx_buf->skb_pass_up = ipourma_alloc_rx_skb(priv->dev);
	if (IS_ERR_OR_NULL(rx_buf->skb_pass_up)) {
		netdev_dbg(priv->dev, "%s: idx = %u\n",
			ipourma_err_desc(IPOURMA_REPLENISH_RX_SEG_FAILED), rx_buf->idx);
		rx_buf->skb_pass_up = NULL;
	}
	if (test_bit(IPOURMA_DEV_ADMIN_UP, &priv->flags))
		ipourma_urma_post_recv(priv->dev, rx_buf->jetty_index, rx_buf->idx);
}

int ipourma_urma_init_by_jetty(struct ipourma_dev_priv *priv, u32 jetty_idx)
{
	int ret;

	ret = ipourma_init_rings_by_jetty(priv, jetty_idx);
	if (ret != IPOURMA_OK)
		goto init_rings_by_jetty_failed;

	ret = ipourma_init_urma_resources_by_jetty(priv, jetty_idx);
	if (ret != IPOURMA_OK)
		goto init_urma_res_by_jetty_failed;

	ret = ipourma_post_recv_by_jetty(priv->dev, jetty_idx);
	if (ret != IPOURMA_OK)
		goto post_recv_by_jetty_failed;

	return ret;
post_recv_by_jetty_failed:
	ipourma_uninit_urma_resources_by_jetty(priv, jetty_idx);
init_urma_res_by_jetty_failed:
	ipourma_uninit_rings_by_jetty(priv, jetty_idx);
init_rings_by_jetty_failed:
	return ret;
}

static void ipourma_do_handle_tx_wc(struct net_device *dev,
	struct ipourma_dev_priv *priv, u32 jetty_idx, u32 idx, struct ubcore_cr *cr)
{
	struct ipourma_tx_buf *tx_req = &priv->tx_ring[jetty_idx][idx];

	if (unlikely(tx_req->tx_buf_in_use == 0))
		return;
	if (unlikely(cr->status == UBCORE_CR_SUCCESS)) {
		dev->stats.tx_packets++;
		dev->stats.tx_bytes += tx_req->skb->len;
		netif_trans_update(dev);
	}
	dev_kfree_skb_any(tx_req->skb);
	tx_req->skb = NULL;
	ipourma_advance_tx_tail(priv, tx_req);
}

void ipourma_handle_tx_wc(struct net_device *dev,
			  struct ipourma_dev_priv *priv,
			  struct ubcore_cr *cr)
{
	u32 jetty_idx, idx;

	if (cr->status >= IPOURMA_MAX_CR_STATUS) {
		priv->runtime_stats.tx_stats.cqe_err++;
		return;
	}

	priv->runtime_stats.tx_stats.cqe_stats[cr->status]++;
	if (likely(cr->status == UBCORE_CR_SUCCESS))
		priv->runtime_stats.tx_stats.cqe_success++;
	else
		priv->runtime_stats.tx_stats.cqe_err++;

	if (unlikely(cr->status == UBCORE_CR_WR_FLUSH_ERR_DONE)) {
		/* should not happen, user_ctx is invalid in this case */
		netdev_dbg(dev, "%s:%d\n",
				   ipourma_err_desc(IPOURMA_INCORRECT_CR_STATUS), cr->status);
		return;
	}
	if (unlikely(cr->status == UBCORE_CR_FLUSH_ERR))
		priv->runtime_stats.tx_stats.flush_jetty_success++;

	if (unlikely(cr->local_id < IPOURMA_WELL_KNOWN_JETTY_ID ||
		cr->local_id >= priv->jetty_cnt + IPOURMA_WELL_KNOWN_JETTY_ID)) {
		netdev_dbg(dev, "%s:%u\n",
				   ipourma_err_desc(IPOURMA_INCORRECT_WQE_JETTY_IDX), cr->local_id);
		return;
	}
	jetty_idx = cr->local_id - IPOURMA_WELL_KNOWN_JETTY_ID;
	idx = cr->user_ctx;
	if (IS_ERR_OR_NULL(priv->tx_ring[jetty_idx]) ||
		unlikely(idx >= priv->tx_ring_size)) {
		netdev_dbg(dev, "%s:jetty_idx:%u idx:%u\n",
				   ipourma_err_desc(IPOURMA_INCORRECT_WQE_IDX), jetty_idx, idx);
		return;
	}
	pr_debug("now cr status:%d\n", cr->status);
	ipourma_do_handle_tx_wc(dev, priv, jetty_idx, idx, cr);
}

static void ipourma_do_handle_rx_wc(struct net_device *dev,
					struct ipourma_dev_priv *priv,
					u32 jetty_idx, u32 idx,
					struct ubcore_cr *cr)
{
	struct ipourma_rx_buf *rx_req = &priv->rx_ring[jetty_idx][idx];
	struct sk_buff *skb;
	u32 data_len;

	/* hold the skb & segments */
	skb = rx_req->skb_pass_up;
	rx_req->skb_pass_up = NULL;
	if (IS_ERR_OR_NULL(skb)) {
		priv->runtime_stats.rx_stats.alloc_skb_retry++;
		goto rx_wc_out;
	}
	if (cr->status >= IPOURMA_MAX_CR_STATUS) {
		priv->runtime_stats.rx_stats.cqe_err++;
		dev_kfree_skb_any(skb);
		goto rx_wc_out;
	}
	priv->runtime_stats.rx_stats.cqe_stats[cr->status]++;
	if (unlikely(cr->status != UBCORE_CR_SUCCESS)) {
		priv->runtime_stats.rx_stats.cqe_err++;
		netdev_dbg(dev, "%s:%d\n",
				   ipourma_err_desc(IPOURMA_INCORRECT_CR_STATUS), cr->status);
		dev_kfree_skb_any(skb);
		goto rx_wc_out;
	}
	priv->runtime_stats.rx_stats.cqe_success++;

	if (cr->completion_len > priv->tx_buf_size ||
		cr->completion_len <= (u32)sizeof(struct ipourma_header) ||
		IS_ERR_OR_NULL(rx_req->buf_aligned)) {
		dev_kfree_skb_any(skb);
		priv->runtime_stats.rx_stats.cr_len_err++;
		goto rx_wc_out;
	}
	data_len = cr->completion_len - (u32)sizeof(struct ipourma_header);

	skb->protocol = ((struct ipourma_header *)rx_req->buf_aligned)->proto;
	memcpy(skb->head, rx_req->buf_aligned + sizeof(struct ipourma_header), data_len);
	/* update the skb pointer */
	skb->data_len = 0;
	skb_trim(skb, 0);
	skb_put(skb, data_len);

	/*
	 * ipourma is a pure L3 device (ARPHRD_NONE): there is no link-layer
	 * header, so skb->data points at the IPv6 header. Reset mac_header to
	 * the same offset so AF_PACKET captures start at the IPv6 header with a
	 * zero-length L2.
	 */
	skb_reset_mac_header(skb);

	skb->pkt_type = PACKET_HOST;
	skb->dev = dev;
	dev->stats.rx_packets++;
	dev->stats.rx_bytes += skb->len;
	pr_debug("IPoURMA received packet's proto: 0x%x\n",
			 ntohs(skb->protocol));
	pr_skb_head_plus_linear(skb, "Skb passed to kernel stack");
	if (atomic_read(&skb->users.refs) == 1) {
		netif_rx(skb);
		priv->runtime_stats.rx_stats.pass_to_kernel++;
	}
rx_wc_out:
	priv->runtime_stats.rx_stats.replenish_enque++;
	queue_work(priv->rx_wq, &(rx_req->work));
}

void ipourma_handle_rx_wc(struct net_device *dev,
			  struct ipourma_dev_priv *priv,
			  struct ubcore_cr *cr)
{
	u32 jetty_idx, idx;

	if (unlikely(cr->local_id < IPOURMA_WELL_KNOWN_JETTY_ID ||
		cr->local_id >= priv->jetty_cnt + IPOURMA_WELL_KNOWN_JETTY_ID)) {
		netdev_dbg(dev, "%s:%u\n",
				   ipourma_err_desc(IPOURMA_INCORRECT_WQE_JETTY_IDX), cr->local_id);
		return;
	}
	jetty_idx = cr->local_id - IPOURMA_WELL_KNOWN_JETTY_ID;
	idx = cr->user_ctx;
	if (IS_ERR_OR_NULL(priv->rx_ring[jetty_idx]) ||
		unlikely(idx >= priv->rx_ring_size)) {
		netdev_dbg(dev, "%s:jetty_idx:%u idx:%u\n",
				   ipourma_err_desc(IPOURMA_INCORRECT_WQE_IDX), jetty_idx, idx);
		return;
	}
	ipourma_do_handle_rx_wc(dev, priv, jetty_idx, idx, cr);
}

void ipourma_rx_cr_event(struct work_struct *work)
{
	struct ipourma_dev_priv *priv = container_of(work, struct ipourma_dev_priv, rx_cr_event);
	int done = 0, budget = IPOURMA_NAPI_RX_WEIGHT;
	int left, max_num, actual_num, i, ret;
	struct net_device *dev = priv->dev;

	priv->runtime_stats.rx_stats.deque++;
	while (done < budget) {
		left = budget - done;
		/* DO NOT exceed the weight */
		max_num = min(IPOURMA_NAPI_RX_WEIGHT, left);
		actual_num = ubcore_poll_jfc(priv->rx_jfc, max_num, priv->rx_cr);
		/* actual_num may be < 0, but it's OK to break the loop a little later */
		if (unlikely(actual_num < 0)) {
			priv->runtime_stats.rx_stats.poll_jfc_failed++;
			netdev_dbg(dev, "%s:%d\n", ipourma_err_desc(IPOURMA_POLL_JFC_FAILED),
					actual_num);
			break;
		}
		priv->runtime_stats.rx_stats.poll_jfc_success++;
		for (i = 0; i < actual_num; i++) {
			ipourma_handle_rx_wc(dev, priv, &priv->rx_cr[i]);
			done++;
			priv->runtime_stats.rx_stats.cqe_recved++;
		}
		if (actual_num != max_num) {
			/* actual_num < 0 or no more crs to poll */
			break;
		}
	}
	ret = ubcore_rearm_jfc(priv->rx_jfc, false);
	if (unlikely(ret != 0)) {
		priv->runtime_stats.rx_stats.rearm_failed++;
		netdev_dbg(dev, "%s:%d\n",
					ipourma_err_desc(IPOURMA_REARM_JFC_FAILED), ret);
	} else
		priv->runtime_stats.rx_stats.rearm_success++;
}

void ipourma_handle_tx_cqe(struct ubcore_jfc *jfc)
{
	struct ipourma_dev_priv *priv = ubcore_get_client_ctx_data(
		jfc->ub_dev, &g_ipourma_ubcore_client);

	if (IS_ERR_OR_NULL(priv))
		return;
	priv->runtime_stats.tx_stats.cqe_notify++;
	napi_schedule(&priv->napi_send);
}

void ipourma_handle_rx_cqe(struct ubcore_jfc *jfc)
{
	struct ipourma_dev_priv *priv = ubcore_get_client_ctx_data(
		jfc->ub_dev, &g_ipourma_ubcore_client);

	if (IS_ERR_OR_NULL(priv))
		return;
	priv->runtime_stats.rx_stats.cqe_notify++;
	napi_schedule(&priv->napi_recv);
}

int ipourma_napi_tx_poll(struct napi_struct *napi, int budget)
{
	struct ipourma_dev_priv *priv =
		container_of(napi, struct ipourma_dev_priv, napi_send);
	struct net_device *dev = priv->dev;
	int actual_num, i, ret;

	priv->runtime_stats.tx_stats.num_napi_tx++;
	actual_num = ubcore_poll_jfc(priv->tx_jfc, IPOURMA_NAPI_TX_WEIGHT, priv->tx_cr);
	if (unlikely(actual_num < 0)) {
		priv->runtime_stats.tx_stats.poll_jfc_failed++;
		netdev_dbg(dev, "%s:%d\n", ipourma_err_desc(IPOURMA_POLL_JFC_FAILED),
					actual_num);
	} else
		priv->runtime_stats.tx_stats.poll_jfc_success++;
	for (i = 0; i < actual_num; i++) {
		priv->runtime_stats.tx_stats.cqe_recved++;
		ipourma_handle_tx_wc(dev, priv, &priv->tx_cr[i]);
	}

	if (actual_num < budget) {
		/* no more crs to poll */
		napi_complete(napi);
	}
	ret = ubcore_rearm_jfc(priv->tx_jfc, false);
	if (unlikely(ret != 0)) {
		priv->runtime_stats.tx_stats.rearm_failed++;
		netdev_dbg(dev, "%s:%d\n",
					ipourma_err_desc(IPOURMA_REARM_JFC_FAILED), ret);
	} else
		priv->runtime_stats.tx_stats.rearm_success++;

	/* used up the budget, return w/o calling napi_complete */
	return actual_num;
}

int ipourma_napi_rx_poll(struct napi_struct *napi, int budget)
{
	struct ipourma_dev_priv *priv =
		container_of(napi, struct ipourma_dev_priv, napi_recv);

	priv->runtime_stats.rx_stats.num_napi_rx++;
	priv->runtime_stats.rx_stats.enque++;
	queue_work(priv->rx_wq, &(priv->rx_cr_event));
	napi_complete(napi);

	return 0;
}

static void ipourma_napi_add(struct net_device *dev)
{
	struct ipourma_dev_priv *priv = netdev_priv(dev);

	netif_napi_add_weight(dev, &priv->napi_send, ipourma_napi_tx_poll,
						  IPOURMA_NAPI_TX_WEIGHT);
	netif_napi_add_weight(dev, &priv->napi_recv, ipourma_napi_rx_poll,
						  IPOURMA_NAPI_RX_WEIGHT);
}

static inline void ipourma_napi_del(struct net_device *dev)
{
	struct ipourma_dev_priv *priv = netdev_priv(dev);

	netif_napi_del(&priv->napi_send);
	netif_napi_del(&priv->napi_recv);
}

int ipourma_urma_dev_init(struct net_device *dev)
{
	int ret;

	ipourma_napi_add(dev);
	ret = ipourma_init_rings(dev);
	if (ret != IPOURMA_OK)
		goto init_rings_failed;

	ret = ipourma_init_urma_resources(dev);
	if (ret != IPOURMA_OK)
		goto init_urma_res_failed;

	return ret;
init_urma_res_failed:
	ipourma_uninit_rings(dev);
init_rings_failed:
	ipourma_napi_del(dev);
	return ret;
}

void ipourma_urma_dev_uninit(struct net_device *dev)
{
	ipourma_uninit_tjetty_hmap(dev);
	ipourma_uninit_urma_resources(dev);
	ipourma_uninit_rings(dev);
	ipourma_napi_del(dev);
}
