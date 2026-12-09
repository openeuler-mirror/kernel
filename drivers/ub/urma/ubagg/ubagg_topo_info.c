// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 *
 * Description: ubagg topo info file
 * Author: Ma Chuan
 * Create: 2025-06-07
 * Note:
 * History: 2025-06-07 Create file
 */
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "ubagg_device.h"
#include "ubagg_log.h"
#include "ubagg_topo_info.h"

/* Immutable snapshots: RCU for bounded queries, references for sleeping users. */
static DEFINE_MUTEX(g_topo_mutex);

struct ubagg_topo_eid_index_entry {
	union ubcore_eid eid;
	uint32_t node_idx;
	uint32_t dev_idx;
};

struct ubagg_topo_index {
	refcount_t refs;
	size_t count;
	struct ubagg_topo_eid_index_entry entries[];
};

struct ubagg_topo_node_obj {
	refcount_t refs;
	struct ubagg_topo_node data;
};

struct ubagg_topo {
	refcount_t refs;
	struct ubagg_topo_index *index;
	u32 node_num;
	/* Insertion-order slots, not node IDs; nodes and index are shared by views. */
	struct ubagg_topo_node_obj *nodes[MAX_NODE_NUM];
};

static struct ubagg_topo __rcu *g_topo;

static void ubagg_topo_free(struct ubagg_topo *topo)
{
	u32 i;

	if (topo == NULL)
		return;
	for (i = 0; i < topo->node_num; i++)
		if (refcount_dec_and_test(&topo->nodes[i]->refs))
			kvfree(topo->nodes[i]);
	if (topo->index != NULL && refcount_dec_and_test(&topo->index->refs))
		kvfree(topo->index);
	kvfree(topo);
}

/* The published reference is retained until the RCU grace period ends. */
static struct ubagg_topo *ubagg_topo_get(void)
{
	struct ubagg_topo *topo;

	rcu_read_lock();
	topo = rcu_dereference(g_topo);
	if (topo != NULL)
		refcount_inc(&topo->refs);
	rcu_read_unlock();
	return topo;
}

/* Process context only: final release can free vmalloc-backed storage. */
static void ubagg_topo_put(struct ubagg_topo *topo)
{
	if (topo != NULL && refcount_dec_and_test(&topo->refs))
		ubagg_topo_free(topo);
}

/* Caller must hold g_topo_mutex; consumes the new published reference. */
static void ubagg_topo_replace(struct ubagg_topo *topo)
{
	struct ubagg_topo *old;

	old = rcu_dereference_protected(g_topo,
				      lockdep_is_held(&g_topo_mutex));
	rcu_assign_pointer(g_topo, topo);
	if (old != NULL) {
		synchronize_rcu();
		ubagg_topo_put(old);
	}
}

void ubagg_topo_clear(void)
{
	mutex_lock(&g_topo_mutex);
	ubagg_topo_replace(NULL);
	mutex_unlock(&g_topo_mutex);
}

static int ubagg_topo_eid_index_cmp(const void *lhs, const void *rhs)
{
	const struct ubagg_topo_eid_index_entry *left = lhs;
	const struct ubagg_topo_eid_index_entry *right = rhs;
	int ret;

	ret = memcmp(left->eid.raw, right->eid.raw, EID_LEN);
	if (ret != 0)
		return ret;
	if (left->node_idx != right->node_idx)
		return left->node_idx < right->node_idx ? -1 : 1;
	if (left->dev_idx != right->dev_idx)
		return left->dev_idx < right->dev_idx ? -1 : 1;
	return 0;
}

static void ubagg_append_topo_eid_index_entry(
	struct ubagg_topo_eid_index_entry *index, size_t *count, const char *eid,
	uint32_t node_idx, uint32_t dev_idx)
{
	if (memchr_inv(eid, 0, EID_LEN) == NULL)
		return;
	if (index != NULL) {
		memcpy(index[*count].eid.raw, eid, EID_LEN);
		index[*count].node_idx = node_idx;
		index[*count].dev_idx = dev_idx;
	}
	(*count)++;
}

/*
 * Collect only additions: existing devices cannot change and slots never move.
 * A NULL index counts entries; otherwise fill the exactly sized index.
 */
static size_t ubagg_collect_topo_eids(const struct ubagg_topo *topo,
	const struct ubagg_topo *old, struct ubagg_topo_eid_index_entry *index)
{
	size_t entry_cnt = 0;
	uint32_t node_idx;
	uint32_t dev_idx;
	uint32_t ue_idx;
	uint32_t port_idx;

	for (node_idx = 0; node_idx < topo->node_num; node_idx++) {
		const struct ubagg_topo_node *old_node = NULL;

		if (old != NULL && node_idx < old->node_num) {
			if (topo->nodes[node_idx] == old->nodes[node_idx])
				continue;
			old_node = &old->nodes[node_idx]->data;
		}
		for (dev_idx = 0; dev_idx < DEV_NUM; dev_idx++) {
			const struct ubagg_topo_agg_dev *agg_dev =
				&topo->nodes[node_idx]->data.agg_devs[dev_idx];

			if (old_node != NULL &&
			    memchr_inv(old_node->agg_devs[dev_idx].agg_eid, 0, EID_LEN) != NULL)
				continue;
			if (memchr_inv(agg_dev->agg_eid, 0, EID_LEN) == NULL)
				continue;
			ubagg_append_topo_eid_index_entry(index, &entry_cnt,
				agg_dev->agg_eid, node_idx, dev_idx);
			for (ue_idx = 0; ue_idx < IODIE_NUM; ue_idx++) {
				ubagg_append_topo_eid_index_entry(index, &entry_cnt,
					agg_dev->ues[ue_idx].primary_eid,
					node_idx, dev_idx);
				for (port_idx = 0; port_idx < PORT_NUM;
				     port_idx++)
					ubagg_append_topo_eid_index_entry(index, &entry_cnt,
						agg_dev->ues[ue_idx].port_eid[port_idx],
						node_idx, dev_idx);
			}
		}
	}

	return entry_cnt;
}

static int ubagg_build_topo_eid_index(const struct ubagg_topo *topo,
	const struct ubagg_topo *old, struct ubagg_topo_index **index)
{
	struct ubagg_topo_index *new_index;
	size_t added, old_count = old == NULL ? 0 : old->index->count;
	size_t left, right, dst;

	added = ubagg_collect_topo_eids(topo, old, NULL);
	if (added == 0 && old != NULL) {
		*index = old->index;
		refcount_inc(&(*index)->refs);
		return 0;
	}
	new_index = kvmalloc(struct_size(new_index, entries, old_count + added), GFP_KERNEL);
	if (new_index == NULL)
		return -ENOMEM;
	refcount_set(&new_index->refs, 1);
	new_index->count = old_count + added;
	ubagg_collect_topo_eids(topo, old, new_index->entries);

	sort(new_index->entries, added, sizeof(new_index->entries[0]),
	     ubagg_topo_eid_index_cmp, NULL);

	/* Merge backwards so the sorted additions need no separate allocation. */
	left = old_count;
	right = added;
	dst = new_index->count;
	while (left != 0 && right != 0) {
		if (ubagg_topo_eid_index_cmp(&old->index->entries[left - 1],
					   &new_index->entries[right - 1]) > 0)
			new_index->entries[--dst] = old->index->entries[--left];
		else
			new_index->entries[--dst] = new_index->entries[--right];
	}
	if (left != 0)
		memcpy(new_index->entries, old->index->entries,
		       left * sizeof(new_index->entries[0]));
	/* Any remaining additions are already in their final positions. */
	*index = new_index;
	return 0;
}

/* Copy a shared node on its first write; private nodes can be reused. */
static struct ubagg_topo_node *ubagg_topo_writable_node(struct ubagg_topo *topo,
	const struct ubagg_topo *old, u32 slot)
{
	struct ubagg_topo_node_obj *obj;

	if (old == NULL || slot >= old->node_num ||
	    topo->nodes[slot] != old->nodes[slot])
		return &topo->nodes[slot]->data;
	obj = kvmalloc(sizeof(*obj), GFP_KERNEL);
	if (obj == NULL)
		return NULL;
	refcount_set(&obj->refs, 1);
	obj->data = topo->nodes[slot]->data;
	/* The old view still owns a reference under g_topo_mutex. */
	refcount_dec(&topo->nodes[slot]->refs);
	topo->nodes[slot] = obj;
	return &obj->data;
}

/* Check and apply each device against the accumulated, unpublished result. */
static int ubagg_merge_topo_nodes(struct ubagg_topo *topo,
	const struct ubagg_topo *old, const struct ubagg_topo_node *nodes, u32 count,
	bool *changed)
{
	u32 i, j, dev_idx, local_idx, remote_idx;

	for (i = 0; i < count; i++) {
		const struct ubagg_topo_node *src = &nodes[i];
		struct ubagg_topo_node_obj *obj;
		struct ubagg_topo_node *dst;

		for (j = 0; j < topo->node_num; j++)
			if (topo->nodes[j]->data.node_id == src->node_id)
				break;
		if (j == topo->node_num) {
			if (topo->node_num >= MAX_NODE_NUM)
				return -ENOSPC;
			obj = kvmalloc(sizeof(*obj), GFP_KERNEL);
			if (obj == NULL)
				return -ENOMEM;
			refcount_set(&obj->refs, 1);
			obj->data = *src;
			topo->nodes[topo->node_num++] = obj;
			*changed = true;
			continue;
		}
		dst = &topo->nodes[j]->data;
		for (dev_idx = 0; dev_idx < DEV_NUM; dev_idx++) {
			const struct ubagg_topo_agg_dev *new_dev = &src->agg_devs[dev_idx];
			const struct ubagg_topo_agg_dev *old_dev = &dst->agg_devs[dev_idx];

			if (memchr_inv(new_dev, 0, sizeof(*new_dev)) == NULL)
				continue;
			if (memchr_inv(old_dev, 0, sizeof(*old_dev)) != NULL) {
				if (memcmp(old_dev, new_dev, sizeof(*old_dev)) != 0) {
					ubagg_log_err("Conflicting device %u on node %u\n",
						      dev_idx, src->node_id);
					return -EINVAL;
				}
				continue;
			}
			dst = ubagg_topo_writable_node(topo, old, j);
			if (dst == NULL)
				return -ENOMEM;
			dst->agg_devs[dev_idx] = *new_dev;
			*changed = true;
		}
		for (local_idx = 0; local_idx < IODIE_NUM * PORT_NUM; local_idx++)
			for (remote_idx = 0; remote_idx < IODIE_NUM * PORT_NUM; remote_idx++) {
				if (!src->links[local_idx][remote_idx] ||
				    dst->links[local_idx][remote_idx])
					continue;
				dst = ubagg_topo_writable_node(topo, old, j);
				if (dst == NULL)
					return -ENOMEM;
				dst->links[local_idx][remote_idx] = true;
				*changed = true;
			}
	}
	return 0;
}

int ubagg_topo_update(const struct ubagg_topo_node *nodes, u32 count)
{
	struct ubagg_topo *topo = NULL, *old;
	bool changed = false;
	u32 i;
	int ret;

	if (nodes == NULL || count == 0 || count > MAX_NODE_NUM)
		return -EINVAL;

	mutex_lock(&g_topo_mutex);
	old = rcu_dereference_protected(g_topo,
				      lockdep_is_held(&g_topo_mutex));
	topo = kvzalloc(sizeof(*topo), GFP_KERNEL);
	if (topo == NULL) {
		ret = -ENOMEM;
		goto out;
	}
	refcount_set(&topo->refs, 1);
	if (old != NULL) {
		topo->node_num = old->node_num;
		for (i = 0; i < old->node_num; i++) {
			topo->nodes[i] = old->nodes[i];
			refcount_inc(&topo->nodes[i]->refs);
		}
	}
	ret = ubagg_merge_topo_nodes(topo, old, nodes, count, &changed);
	if (ret || !changed)
		goto out;
	ret = ubagg_build_topo_eid_index(topo, old, &topo->index);
	if (ret)
		goto out;
	ubagg_topo_replace(topo);
	ubagg_log_notice_rl("Topo node count: %u, topo directory size: %zu bytes.\n",
			    topo->node_num, sizeof(*topo));
	topo = NULL;
out:
	ubagg_topo_free(topo);
	mutex_unlock(&g_topo_mutex);
	return ret;
}

/* Caller must hold RCU or a snapshot reference while using this snapshot. */
static int ubagg_lookup_topo_eid_index(const struct ubagg_topo *topo,
	const union ubcore_eid *eid, uint32_t *node_idx, uint32_t *dev_idx)
{
	size_t left = 0;
	size_t right;
	int ret = -ENOENT;

	right = topo->index->count;
	while (left < right) {
		size_t mid = left + (right - left) / 2;
		int cmp = memcmp(topo->index->entries[mid].eid.raw, eid->raw,
				 EID_LEN);

		if (cmp < 0)
			left = mid + 1;
		else
			right = mid;
	}

	if (left < topo->index->count &&
	    memcmp(topo->index->entries[left].eid.raw, eid->raw, EID_LEN) == 0) {
		*node_idx = topo->index->entries[left].node_idx;
		*dev_idx = topo->index->entries[left].dev_idx;
		ret = 0;
	}

	return ret;
}

/*
 * Caller must hold RCU or a snapshot reference; returned pointers are only valid
 * while that protection is held. Capture the snapshot once so topology data
 * and the EID index always belong to the same generation.
 */
static int ubagg_find_topo_by_eid(const struct ubagg_topo *topo,
	const union ubcore_eid *eid,
	const struct ubagg_topo_node **matched_node,
	const struct ubagg_topo_agg_dev **matched_dev, uint32_t *matched_dev_idx)
{
	uint32_t node_idx;
	uint32_t dev_idx;
	int ret;

	if (eid == NULL || memchr_inv(eid->raw, 0, EID_LEN) == NULL)
		return -EINVAL;
	if (topo == NULL)
		return -ENXIO;

	ret = ubagg_lookup_topo_eid_index(topo, eid, &node_idx, &dev_idx);
	if (ret != 0)
		return ret;
	if (node_idx >= topo->node_num || dev_idx >= DEV_NUM)
		return -EIO;

	if (matched_node != NULL)
		*matched_node = &topo->nodes[node_idx]->data;
	if (matched_dev != NULL)
		*matched_dev =
			&topo->nodes[node_idx]->data.agg_devs[dev_idx];
	if (matched_dev_idx != NULL)
		*matched_dev_idx = dev_idx;
	return 0;
}

static int ubagg_find_topo_agg_by_eid(const struct ubagg_topo *topo,
	const union ubcore_eid *eid,
	const struct ubagg_topo_node **matched_node,
	const struct ubagg_topo_agg_dev **matched_dev)
{
	const struct ubagg_topo_node *node;
	const struct ubagg_topo_agg_dev *dev;
	int ret;

	ret = ubagg_find_topo_by_eid(topo, eid, &node, &dev, NULL);
	if (ret)
		return ret;
	if (memcmp(eid->raw, dev->agg_eid, EID_LEN) != 0)
		return -ENOENT;
	if (matched_node != NULL)
		*matched_node = node;
	*matched_dev = dev;
	return 0;
}

static const struct ubagg_topo_node *
find_cur_topo_node(const struct ubagg_topo *topo);

int find_linked_port(union ubcore_eid *dst_eid,
		     bool connected[UBAGG_DEV_MAX_NUM][UBAGG_DEV_MAX_NUM])
{
	struct ubagg_topo *topo;
	const struct ubagg_topo_node *src_node = NULL;
	const struct ubagg_topo_node *dst_node = NULL;
	int ret;

	rcu_read_lock();
	topo = rcu_dereference(g_topo);
	src_node = topo == NULL ? NULL : find_cur_topo_node(topo);
	if (src_node == NULL) {
		ubagg_log_err("Failed to get current topo node\n");
		ret = -EINVAL;
		goto unlock;
	}
	ret = ubagg_find_topo_by_eid(topo, dst_eid, &dst_node, NULL, NULL);
	if (ret) {
		ubagg_log_err("Failed to get target topo node\n");
		ret = -EINVAL;
		goto unlock;
	}

	for (uint32_t local_idx = 0; local_idx < IODIE_NUM * PORT_NUM; local_idx++) {
		uint32_t local_indice = IODIE_NUM + local_idx;
		if (local_indice >= UBAGG_DEV_MAX_NUM) {
			ubagg_log_err("local_indice %u is out of range\n", local_indice);
			continue;
		}
		for (uint32_t remote_idx = 0; remote_idx < IODIE_NUM * PORT_NUM; remote_idx++) {
			uint32_t remote_indice = IODIE_NUM + remote_idx;
			if (remote_indice >= UBAGG_DEV_MAX_NUM) {
				ubagg_log_err("remote_indice %u is out of range\n", remote_indice);
				continue;
			}
			connected[local_indice][remote_indice] =
				dst_node->links[local_idx][remote_idx];
		}
	}

	/*
	 * Derive iodie-level connectivity (first IODIE_NUM x IODIE_NUM block)
	 * from port-level links: iodie i <-> iodie j is connected if any of
	 * their ports has a valid link.
	 */
	for (uint32_t local_iodie = 0; local_iodie < IODIE_NUM; local_iodie++) {
		for (uint32_t remote_iodie = 0; remote_iodie < IODIE_NUM; remote_iodie++) {
			bool has_port_link = false;
			for (uint32_t local_port = 0;
				local_port < PORT_NUM && !has_port_link; local_port++) {
				uint32_t local_indice =
					IODIE_NUM + local_iodie * PORT_NUM + local_port;
				if (local_indice >= UBAGG_DEV_MAX_NUM) {
					ubagg_log_err("local_indice %u is out of range\n",
						local_indice);
					continue;
				}
				for (uint32_t remote_port = 0; remote_port < PORT_NUM; remote_port++) {
					uint32_t remote_indice =
						IODIE_NUM + remote_iodie * PORT_NUM + remote_port;
					if (remote_indice >= UBAGG_DEV_MAX_NUM) {
						ubagg_log_err("remote_indice %u is out of range\n",
							remote_indice);
						continue;
					}
					if (connected[local_indice][remote_indice]) {
						has_port_link = true;
						break;
					}
				}
			}
			if (has_port_link)
				connected[local_iodie][remote_iodie] = true;
		}
	}

	ret = 0;

unlock:
	rcu_read_unlock();
	return ret;
}

static const struct ubagg_topo_node *
find_cur_topo_node(const struct ubagg_topo *topo)
{
	for (int i = 0; i < topo->node_num; i++)
		if (topo->nodes[i]->data.is_current)
			return &topo->nodes[i]->data;
	ubagg_log_err("can not find cur node index\n");
	return NULL;
}

int ubagg_get_primary_eid_by_agg_eid(union ubcore_eid *agg_eid,
	union ubcore_eid *primary_eid, uint32_t ue_id)
{
	struct ubagg_topo *topo;
	const struct ubagg_topo_agg_dev *agg_dev;
	int ret;

	if (agg_eid == NULL || primary_eid == NULL)
		return -EINVAL;
	if (ue_id >= IODIE_NUM) {
		ubagg_log_err("Invalid ue_id: %u.\n", ue_id);
		return -EINVAL;
	}

	rcu_read_lock();
	topo = rcu_dereference(g_topo);
	ret = ubagg_find_topo_agg_by_eid(topo, agg_eid, NULL, &agg_dev);
	if (ret) {
		ret = -EINVAL;
		goto unlock;
	}
	memcpy(primary_eid->raw, agg_dev->ues[ue_id].primary_eid, EID_LEN);
unlock:
	rcu_read_unlock();
	return ret;
}

bool ubagg_eid_belongs_to_agg(const union ubcore_eid *eid,
	const union ubcore_eid *agg_eid)
{
	struct ubagg_topo *topo;
	const struct ubagg_topo_agg_dev *agg_dev;
	bool belongs = false;

	if (agg_eid == NULL)
		return false;

	rcu_read_lock();
	topo = rcu_dereference(g_topo);
	if (ubagg_find_topo_by_eid(topo, eid, NULL, &agg_dev, NULL) == 0)
		belongs = memcmp(agg_dev->agg_eid, agg_eid->raw, EID_LEN) == 0;
	rcu_read_unlock();
	return belongs;
}

bool ubagg_eid_is_known(const union ubcore_eid *eid)
{
	struct ubagg_topo *topo;
	bool known;

	rcu_read_lock();
	topo = rcu_dereference(g_topo);
	known = ubagg_find_topo_by_eid(topo, eid, NULL, NULL, NULL) == 0;
	rcu_read_unlock();
	return known;
}

static int ubagg_get_path_set_primary(const struct ubagg_topo_node *dst_topo_info,
	const struct ubagg_topo_agg_dev *src_agg_dev,
	const struct ubagg_topo_agg_dev *dst_agg_dev,
	struct ubcore_path_set *path_set)
{
	uint32_t path_idx = 0;
	struct ubcore_path *path;

	for (uint32_t local_iodie = 0; local_iodie < IODIE_NUM; local_iodie++) {
		for (uint32_t remote_iodie = 0; remote_iodie < IODIE_NUM; remote_iodie++) {
			bool has_port_link = false;

			if (path_idx >= UBCORE_MAX_ROUTE_NUM) {
				ubagg_log_warn("Path set is full, path_count: %u.\n", path_idx);
				path_set->path_count = path_idx;
				return 0;
			}

			for (uint32_t local_port = 0;
				local_port < PORT_NUM && !has_port_link; local_port++) {
				uint32_t local_idx = local_iodie * PORT_NUM + local_port;

				for (uint32_t remote_port = 0;
					remote_port < PORT_NUM && !has_port_link; remote_port++) {
					uint32_t remote_idx = remote_iodie * PORT_NUM + remote_port;

					if (dst_topo_info->links[local_idx][remote_idx])
						has_port_link = true;
				}
			}

			if (!has_port_link)
				continue;
			if (memchr_inv(src_agg_dev->ues[local_iodie].primary_eid,
				       0, EID_LEN) == NULL ||
			    memchr_inv(dst_agg_dev->ues[remote_iodie].primary_eid,
				       0, EID_LEN) == NULL)
				continue;

			path = &path_set->paths[path_idx];
			path->src_port.chip_id = src_agg_dev->ues[local_iodie].chip_id;
			path->src_port.die_id = src_agg_dev->ues[local_iodie].die_id;
			path->src_port.port_idx = U8_MAX;
			path->src_port.reserved = 0;
			path->dst_port.chip_id = dst_agg_dev->ues[remote_iodie].chip_id;
			path->dst_port.die_id = dst_agg_dev->ues[remote_iodie].die_id;
			path->dst_port.port_idx = U8_MAX;
			path->dst_port.reserved = 0;
			(void)memcpy(&path->src_eid,
				src_agg_dev->ues[local_iodie].primary_eid,
				sizeof(union ubcore_eid));
			(void)memcpy(&path->dst_eid,
				dst_agg_dev->ues[remote_iodie].primary_eid,
				sizeof(union ubcore_eid));
			path_idx++;
		}
	}

	path_set->path_count = path_idx;
	if (path_idx == 0) {
		ubagg_log_err("Failed to get any valid primary path.\n");
		return -EINVAL;
	}
	return 0;
}

static int ubagg_get_path_set_port(const struct ubagg_topo_node *dst_topo_info,
	const struct ubagg_topo_agg_dev *src_agg_dev,
	const struct ubagg_topo_agg_dev *dst_agg_dev,
	struct ubcore_path_set *path_set)
{
	uint32_t path_idx = 0;
	struct ubcore_path *path;

	for (uint32_t local_idx = 0; local_idx < IODIE_NUM * PORT_NUM; local_idx++) {
		uint32_t local_iodie = local_idx / PORT_NUM;
		uint32_t local_port = local_idx % PORT_NUM;

		if (path_idx >= UBCORE_MAX_ROUTE_NUM) {
			ubagg_log_warn("Path set is full, path_count: %u.\n", path_idx);
			path_set->path_count = path_idx;
			return 0;
		}
		if (memchr_inv(src_agg_dev->ues[local_iodie].port_eid[local_port],
			       0, EID_LEN) == NULL)
			continue;

		for (uint32_t remote_idx = 0; remote_idx < IODIE_NUM * PORT_NUM; remote_idx++) {
			uint32_t remote_iodie = remote_idx / PORT_NUM;
			uint32_t remote_port = remote_idx % PORT_NUM;

			if (!dst_topo_info->links[local_idx][remote_idx])
				continue;
			if (path_idx >= UBCORE_MAX_ROUTE_NUM) {
				ubagg_log_warn("Path set is full, path_count: %u.\n", path_idx);
				path_set->path_count = path_idx;
				return 0;
			}

			path = &path_set->paths[path_idx];
			path->src_port.chip_id = src_agg_dev->ues[local_iodie].chip_id;
			path->src_port.die_id = src_agg_dev->ues[local_iodie].die_id;
			path->src_port.port_idx = local_port;
			path->src_port.reserved = 0;
			path->dst_port.chip_id = dst_agg_dev->ues[remote_iodie].chip_id;
			path->dst_port.die_id = dst_agg_dev->ues[remote_iodie].die_id;
			path->dst_port.port_idx = remote_port;
			path->dst_port.reserved = 0;
			(void)memcpy(&path->src_eid,
				src_agg_dev->ues[local_iodie].port_eid[local_port],
				sizeof(union ubcore_eid));
			(void)memcpy(&path->dst_eid,
				dst_agg_dev->ues[remote_iodie].port_eid[remote_port],
				sizeof(union ubcore_eid));
			path_idx++;
		}
	}

	path_set->path_count = path_idx;
	if (path_idx == 0) {
		ubagg_log_err("Failed to get any valid port path.\n");
		return -EINVAL;
	}
	return 0;
}

int ubagg_get_path_set(union ubcore_eid *src_bonding_eid,
	union ubcore_eid *dst_bonding_eid, enum ubcore_tp_type tp_type,
	bool iodie_level, struct ubcore_path_set *path_set)
{
	struct ubagg_topo *topo;
	const struct ubagg_topo_agg_dev *src_agg_dev;
	const struct ubagg_topo_agg_dev *dst_agg_dev;
	const struct ubagg_topo_node *src_topo_info;
	const struct ubagg_topo_node *dst_topo_info;
	int ret;

	if (IS_ERR_OR_NULL(src_bonding_eid) || IS_ERR_OR_NULL(dst_bonding_eid) ||
	    IS_ERR_OR_NULL(path_set))
		return -EINVAL;
	rcu_read_lock();
	topo = rcu_dereference(g_topo);
	ret = -EINVAL;
	if (topo == NULL)
		goto out;

	(void)memset(path_set, 0, sizeof(*path_set));
	ret = ubagg_find_topo_agg_by_eid(topo, src_bonding_eid,
				      &src_topo_info, &src_agg_dev);
	if (ret) {
		ubagg_log_err("Failed to get source topology by bonding EID.\n");
		ret = -EINVAL;
		goto out;
	}
	ret = ubagg_find_topo_agg_by_eid(topo, dst_bonding_eid,
				      &dst_topo_info, &dst_agg_dev);
	if (ret) {
		ubagg_log_err("Failed to get destination topology by bonding EID.\n");
		ret = -EINVAL;
		goto out;
	}
	if (src_topo_info->type != dst_topo_info->type) {
		ubagg_log_err("Source and destination topology types differ.\n");
		ret = -EINVAL;
		goto out;
	}

	path_set->topo_type = src_topo_info->type;
	path_set->chip_count = IODIE_NUM;
	path_set->die_count = IODIE_NUM_PER_CHIP;
	path_set->src_node.node_id = src_topo_info->node_id;
	path_set->src_node.super_node_id = src_topo_info->super_node_id;
	path_set->dst_node.node_id = dst_topo_info->node_id;
	path_set->dst_node.super_node_id = dst_topo_info->super_node_id;

	/* Iodie-level RTP returns topology metadata without any paths. */
	if (iodie_level && tp_type == UBCORE_RTP)
		goto out;
	if (iodie_level && tp_type == UBCORE_CTP)
		ret = ubagg_get_path_set_primary(dst_topo_info, src_agg_dev,
					       dst_agg_dev, path_set);
	else
		ret = ubagg_get_path_set_port(dst_topo_info, src_agg_dev,
					    dst_agg_dev, path_set);

out:
	rcu_read_unlock();
	return ret;
}

int ubagg_get_topo_by_eid(const union ubcore_eid *eid,
	struct ubagg_topo_by_eid_out *out)
{
	struct ubagg_topo *topo;
	const struct ubagg_topo_agg_dev *agg_dev = NULL;
	const struct ubagg_topo_node *node = NULL;
	uint32_t dev_idx;
	int ret;

	if (out == NULL)
		return -EINVAL;

	rcu_read_lock();
	topo = rcu_dereference(g_topo);
	ret = ubagg_find_topo_by_eid(topo, eid, &node, &agg_dev, &dev_idx);
	if (ret != 0)
		goto unlock;

	(void)memset(out, 0, sizeof(*out));
	out->type = node->type;
	out->super_node_id = node->super_node_id;
	out->node_id = node->node_id;
	out->is_current = node->is_current;
	out->dev_idx = dev_idx;
	(void)memcpy(out->links, node->links, sizeof(out->links));
	(void)memcpy(&out->agg_dev, agg_dev, sizeof(out->agg_dev));
	ret = 0;
unlock:
	rcu_read_unlock();
	return ret;
}

int ubagg_topo_get_peer_eid(uint32_t peer_node_id,
				 union ubcore_eid *peer_eid)
{
	struct ubagg_topo *topo;
	const struct ubagg_topo_node *peer_node = NULL;
	const struct ubagg_topo_agg_dev *agg_dev;
	int node_id, dev_id, ue_id, port_id;
	int ret;

	if (peer_eid == NULL)
		return -EINVAL;

	rcu_read_lock();
	topo = rcu_dereference(g_topo);
	if (topo == NULL) {
		ubagg_log_err("Failed to get global topo.\n");
		ret = -EINVAL;
		goto unlock;
	}

	for (node_id = 0; node_id < topo->node_num; node_id++) {
		if (topo->nodes[node_id]->data.node_id == peer_node_id) {
			peer_node = &topo->nodes[node_id]->data;
			break;
		}
	}
	if (peer_node == NULL) {
		ubagg_log_err("Failed to find peer node:%u.\n", peer_node_id);
		ret = -ENODEV;
		goto unlock;
	}

	for (dev_id = 0; dev_id < DEV_NUM; dev_id++) {
		agg_dev = &peer_node->agg_devs[dev_id];
		if (is_eid_valid(agg_dev->agg_eid)) {
			(void)memcpy(peer_eid->raw, agg_dev->agg_eid, EID_LEN);
			ret = 0;
			goto unlock;
		}

		for (ue_id = 0; ue_id < IODIE_NUM; ue_id++) {
			if (is_eid_valid(agg_dev->ues[ue_id].primary_eid)) {
				(void)memcpy(peer_eid->raw,
					     agg_dev->ues[ue_id].primary_eid,
					     EID_LEN);
				ret = 0;
				goto unlock;
			}

			for (port_id = 0; port_id < PORT_NUM; port_id++) {
				if (!is_eid_valid(
					    agg_dev->ues[ue_id].port_eid[port_id]))
					continue;

				(void)memcpy(
					peer_eid->raw,
					agg_dev->ues[ue_id].port_eid[port_id],
					EID_LEN);
				ret = 0;
				goto unlock;
			}
		}
	}

	ubagg_log_err("No valid eid found for peer node:%u.\n", peer_node_id);
	ret = -ENOENT;
unlock:
	rcu_read_unlock();
	return ret;
}

int ubagg_topo_get_local_agg(const union ubcore_eid *eid,
	struct ubagg_topo_agg_dev *out)
{
	struct ubagg_topo *topo;
	const struct ubagg_topo_node *node;
	const struct ubagg_topo_agg_dev *dev;
	int ret = -ENXIO;

	if (eid == NULL || out == NULL)
		return -EINVAL;
	rcu_read_lock();
	topo = rcu_dereference(g_topo);
	if (topo == NULL)
		goto out;
	ret = ubagg_find_topo_agg_by_eid(topo, eid, &node, &dev);
	if (ret || node != find_cur_topo_node(topo)) {
		ret = -ENODEV;
		goto out;
	}
	*out = *dev;
	ret = 0;
out:
	rcu_read_unlock();
	return ret;
}

int ubagg_topo_get_node(u32 index, struct ubagg_topo_node *out, u32 *total)
{
	struct ubagg_topo *topo;
	int ret = -ENXIO;

	if (out == NULL || total == NULL)
		return -EINVAL;
	rcu_read_lock();
	topo = rcu_dereference(g_topo);
	if (topo == NULL)
		goto out;
	*total = topo->node_num;
	if (index >= *total) {
		ret = -EINVAL;
		goto out;
	}
	*out = topo->nodes[index]->data;
	ret = 0;
out:
	rcu_read_unlock();
	return ret;
}

static int ubagg_topo_export_user_inner(struct ubagg_topo_node __user *dst,
	u32 capacity, u32 *required, bool truncate)
{
	struct ubagg_topo *topo;
	u32 i;
	int ret = 0;

	if (required == NULL)
		return -EINVAL;
	*required = 0;
	topo = ubagg_topo_get();
	if (topo == NULL)
		return -ENXIO;
	*required = topo->node_num;
	if (capacity == 0)
		goto out;
	if (capacity < *required) {
		if (!truncate) {
			ret = -ENOSPC;
			goto out;
		}
		*required = capacity;
	}
	if (dst == NULL) {
		ret = -EINVAL;
		goto out;
	}
	for (i = 0; i < *required; i++) {
		if (copy_to_user(&dst[i], &topo->nodes[i]->data, sizeof(*dst))) {
			ret = -EFAULT;
			break;
		}
	}
out:
	ubagg_topo_put(topo);
	return ret;
}

int ubagg_topo_export_user(struct ubagg_topo_node __user *dst,
	u32 capacity, u32 *required)
{
	return ubagg_topo_export_user_inner(dst, capacity, required, false);
}

int ubagg_topo_export_legacy_user(struct ubagg_topo_node __user *dst,
	u32 capacity, u32 *copied)
{
	return ubagg_topo_export_user_inner(dst, capacity, copied, true);
}
