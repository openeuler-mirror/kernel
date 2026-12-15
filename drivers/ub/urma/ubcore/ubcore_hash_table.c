// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2022-2025. All rights reserved.
 *
 * Description: implement hash table ops
 * Author: Yan Fangfang
 * Create: 2022-08-03
 * Note:
 * History: 2022-08-03  Yan Fangfang  Add base code
 */

#include <linux/slab.h>
#include "ubcore_log.h"
#include "ubcore_hash_table.h"

int ubcore_hash_table_alloc(struct ubcore_hash_table *ht,
			    const struct ubcore_ht_param *p)
{
	uint32_t i;

	if (!p || p->size == 0)
		return -EINVAL;
	ht->p = *p;
	ht->head = kvcalloc(p->size, sizeof(struct hlist_head), GFP_KERNEL);
	if (!ht->head)
		return -ENOMEM;

	for (i = 0; i < p->size; i++)
		INIT_HLIST_HEAD(&ht->head[i]);

	spin_lock_init(&ht->lock);
	kref_init(&ht->kref);
	return 0;
}

void ubcore_hash_table_free_with_cb(struct ubcore_hash_table *ht,
				    void (*free_cb)(void *))
{
	struct hlist_node *pos = NULL, *next = NULL;
	struct hlist_head tmp_list;
	struct hlist_head *head;
	uint32_t i;
	void *obj;

	INIT_HLIST_HEAD(&tmp_list);

	spin_lock(&ht->lock);
	if (!ht->head) {
		spin_unlock(&ht->lock);
		return;
	}

	for (i = 0; i < ht->p.size; i++) {
		hlist_for_each_safe(pos, next, &ht->head[i]) {
			hlist_del_init(pos);
			hlist_add_head(pos, &tmp_list);
		}
	}
	head = ht->head;
	ht->head = NULL;
	spin_unlock(&ht->lock);
	kvfree(head);

	hlist_for_each_safe(pos, next, &tmp_list) {
		obj = ubcore_ht_obj(ht, pos);
		hlist_del_init(pos);
		if (free_cb)
			free_cb(obj);
		else if (ht->p.free_f)
			ht->p.free_f(obj);
		else
			kfree(obj);
	}
}

void ubcore_hash_table_free(struct ubcore_hash_table *ht)
{
	ubcore_hash_table_free_with_cb(ht, NULL);
}

void ubcore_hash_table_add_nolock(struct ubcore_hash_table *ht,
				  struct hlist_node *hnode, uint32_t hash)
{
	INIT_HLIST_NODE(hnode);
	hlist_add_head(hnode, &ht->head[hash % ht->p.size]);
}

void ubcore_hash_table_add(struct ubcore_hash_table *ht,
			   struct hlist_node *hnode, uint32_t hash)
{
	spin_lock(&ht->lock);
	if (!ht->head) {
		spin_unlock(&ht->lock);
		return;
	}
	ubcore_hash_table_add_nolock(ht, hnode, hash);
	spin_unlock(&ht->lock);
}

void ubcore_hash_table_remove_nolock(struct ubcore_hash_table *ht,
				     struct hlist_node *hnode)
{
	if (!ht->head)
		return;

	hlist_del_init(hnode);
}

void ubcore_hash_table_remove(struct ubcore_hash_table *ht,
			      struct hlist_node *hnode)
{
	spin_lock(&ht->lock);
	ubcore_hash_table_remove_nolock(ht, hnode);
	spin_unlock(&ht->lock);
}

int ubcore_hash_table_check_remove(struct ubcore_hash_table *ht,
				   struct hlist_node *hnode)
{
	spin_lock(&ht->lock);
	if (hlist_unhashed(hnode)) {
		spin_unlock(&ht->lock);
		return -EINVAL;
	}
	ubcore_hash_table_remove_nolock(ht, hnode);
	spin_unlock(&ht->lock);
	return 0;
}

void *ubcore_hash_table_lookup_nolock_get(struct ubcore_hash_table *ht,
					  uint32_t hash, const void *key)
{
	struct hlist_node *pos = NULL;
	void *obj = NULL;

	hlist_for_each(pos, &ht->head[hash % ht->p.size]) {
		obj = ubcore_ht_obj(ht, pos);
		if (ht->p.cmp_f && ht->p.cmp_f(obj, key) == 0) {
			break;
		} else if (ht->p.key_size > 0 &&
			   memcmp(ubcore_ht_key(ht, pos), key,
				  ht->p.key_size) == 0) {
			break;
		}
		obj = NULL;
	}
	if (ht->p.get_f && obj)
		ht->p.get_f(obj);

	return obj;
}

void *ubcore_hash_table_lookup_get(struct ubcore_hash_table *ht, uint32_t hash,
				   const void *key)
{
	void *obj = NULL;

	spin_lock(&ht->lock);
	if (!ht->head) {
		spin_unlock(&ht->lock);
		return NULL;
	}
	obj = ubcore_hash_table_lookup_nolock_get(ht, hash, key);

	spin_unlock(&ht->lock);
	return obj;
}

void *ubcore_hash_table_lookup_nolock(struct ubcore_hash_table *ht,
				      uint32_t hash, const void *key)
{
	struct hlist_node *pos = NULL;
	void *obj = NULL;

	hlist_for_each(pos, &ht->head[hash % ht->p.size]) {
		obj = ubcore_ht_obj(ht, pos);
		if (ht->p.cmp_f && ht->p.cmp_f(obj, key) == 0) {
			break;
		} else if (ht->p.key_size > 0 &&
			   memcmp(ubcore_ht_key(ht, pos), key,
				  ht->p.key_size) == 0) {
			break;
		}
		obj = NULL;
	}
	return obj;
}

void *ubcore_hash_table_lookup(struct ubcore_hash_table *ht, uint32_t hash,
			       const void *key)
{
	void *obj = NULL;

	spin_lock(&ht->lock);
	if (!ht->head) {
		spin_unlock(&ht->lock);
		return NULL;
	}
	obj = ubcore_hash_table_lookup_nolock(ht, hash, key);
	spin_unlock(&ht->lock);
	return obj;
}

/* Do not insert a new entry if an old entry with the same key exists */
int ubcore_hash_table_find_add(struct ubcore_hash_table *ht,
			       struct hlist_node *hnode, uint32_t hash)
{
	spin_lock(&ht->lock);
	if (!ht->head) {
		spin_unlock(&ht->lock);
		return -EINVAL;
	}
	/* Old entry with the same key exists */
	if (ubcore_hash_table_lookup_nolock(ht, hash,
					    ubcore_ht_key(ht, hnode)) != NULL) {
		spin_unlock(&ht->lock);
		return -EEXIST;
	}
	ubcore_hash_table_add_nolock(ht, hnode, hash);
	spin_unlock(&ht->lock);
	return 0;
}

void *ubcore_hash_table_find_remove(struct ubcore_hash_table *ht, uint32_t hash,
				    const void *key)
{
	struct hlist_node *pos = NULL, *next = NULL;
	void *obj = NULL;

	spin_lock(&ht->lock);
	if (!ht->head) {
		spin_unlock(&ht->lock);
		return NULL;
	}
	hlist_for_each_safe(pos, next, &ht->head[hash % ht->p.size]) {
		obj = ubcore_ht_obj(ht, pos);
		if (ht->p.cmp_f && ht->p.cmp_f(obj, key) == 0) {
			hlist_del(pos);
			break;
		} else if (ht->p.key_size > 0 &&
			   memcmp(ubcore_ht_key(ht, pos), key,
				  ht->p.key_size) == 0) {
			hlist_del(pos);
			break;
		}
		obj = NULL;
	}
	spin_unlock(&ht->lock);
	return obj;
}
