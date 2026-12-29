/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_CACHE_EXT_H
#define _LINUX_CACHE_EXT_H

#include <linux/list.h>
#include <linux/hashtable.h>
#include <linux/spinlock.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/bitops.h>
#include <linux/page_ext.h>


struct super_block;

#ifdef CONFIG_CACHE_EXT

DECLARE_STATIC_KEY_TRUE(cache_ext_disabled);
DECLARE_STATIC_KEY_TRUE(cache_ext_refill_disabled);

static inline bool folio_test_cache_ext(struct folio *folio)
{
	bool result;
	struct page_ext *page_ext;

	if (static_branch_unlikely(&cache_ext_disabled))
		return false;

	page_ext = page_ext_get(folio_page(folio, 0));

	if (unlikely(!page_ext))
		return false;

	result = test_bit(PAGE_EXT_CACHE_EXT, &page_ext->flags);

	page_ext_put(page_ext);
	return result;
}

static inline void folio_clear_cache_ext(struct folio *folio)
{
	struct page_ext *page_ext;

	if (static_branch_unlikely(&cache_ext_disabled))
		return;

	page_ext = page_ext_get(folio_page(folio, 0));

	if (unlikely(!page_ext))
		return;

	clear_bit(PAGE_EXT_CACHE_EXT, &page_ext->flags);

	page_ext_put(page_ext);
}

static inline void folio_set_cache_ext(struct folio *folio)
{
	struct page_ext *page_ext;

	if (static_branch_unlikely(&cache_ext_disabled))
		return;

	page_ext = page_ext_get(folio_page(folio, 0));

	if (unlikely(!page_ext))
		return;

	set_bit(PAGE_EXT_CACHE_EXT, &page_ext->flags);

	page_ext_put(page_ext);
}

static inline bool folio_test_cache_ext_special_list(struct folio *folio)
{
	bool result;
	struct page_ext *page_ext;

	if (static_branch_unlikely(&cache_ext_disabled))
		return false;

	page_ext = page_ext_get(folio_page(folio, 0));

	if (unlikely(!page_ext))
		return false;

	result = test_bit(PAGE_EXT_CACHE_EXT_SPECIAL_LIST, &page_ext->flags);

	page_ext_put(page_ext);
	return result;
}

static inline void folio_clear_cache_ext_special_list(struct folio *folio)
{
	struct page_ext *page_ext;

	if (static_branch_unlikely(&cache_ext_disabled))
		return;

	page_ext = page_ext_get(folio_page(folio, 0));

	if (unlikely(!page_ext))
		return;

	clear_bit(PAGE_EXT_CACHE_EXT_SPECIAL_LIST, &page_ext->flags);

	page_ext_put(page_ext);
}

static inline void folio_set_cache_ext_special_list(struct folio *folio)
{
	struct page_ext *page_ext;

	if (static_branch_unlikely(&cache_ext_disabled))
		return;

	page_ext = page_ext_get(folio_page(folio, 0));

	if (unlikely(!page_ext))
		return;

	set_bit(PAGE_EXT_CACHE_EXT_SPECIAL_LIST, &page_ext->flags);

	page_ext_put(page_ext);
}

typedef u64 (*bpf_callback_t)(u64, u64, u64, u64, u64);

bool cache_ext_is_callback_calling_kfunc_iterate(u32 btf_id);
bool cache_ext_is_callback_calling_kfunc_sample(u32 btf_id);

struct cache_ext_list {
	struct list_head head;
};

/*
 * Cookie might be set only
 * for non-cache_ext folios.
 */
struct cache_ext_list_node {
	union {
		struct folio *folio;
		s64 cookie;
	};
	struct list_head node;
};

enum cache_ext_iterate_mode {
	CACHE_EXT_ITERATE_SKIP = 0,
	CACHE_EXT_ITERATE_HEAD,
	CACHE_EXT_ITERATE_TAIL,
	CACHE_EXT_ITERATE_MAX,
};

struct cache_ext_iterate_opts {
	u64 continue_list;
	u64 continue_mode;

	u64 nr_folios_continue;
	u64 nr_folios_isolated;
};

struct sampling_options {
	__u32 sample_size;
	__u32 select_size;
};

int bpf_cache_ext_list_splice(u64 list_id, u64 head_id, struct mem_cgroup *memcg, int nid);
int bpf_cache_ext_list_splice_tail(u64 list_id, u64 head_id, struct mem_cgroup *memcg, int nid);

int bpf_cache_ext_list_add(u64 list, struct folio *folio);
int bpf_cache_ext_list_add_tail(u64 list, struct folio *folio);
int bpf_cache_ext_list_move(u64 list, struct folio *folio, bool tail);
int bpf_cache_ext_list_del(struct folio *folio);
int bpf_cache_ext_list_iterate(struct mem_cgroup *memcg, u64 list_id,
			       int (*iter_fn)(int idx,
					    struct cache_ext_list_node *node),
			       struct cache_ext_isolation_ctx *ctx);
int bpf_cache_ext_list_sample(struct mem_cgroup *memcg, u64 list,
			      s32 (*score_fn)(struct cache_ext_list_node *a),
				  struct sampling_options *opts,
				  struct cache_ext_isolation_ctx *ctx);
int bpf_cache_ext_list_iterate_extended(struct mem_cgroup *memcg, u64 list,
					int (*iter_fn)(int idx, struct cache_ext_list_node *node),
					struct cache_ext_iterate_opts *opts,
					struct cache_ext_isolation_ctx *ctx);
u64 bpf_cache_ext_ds_registry_new_list(struct mem_cgroup *memcg);
bool bpf_cache_ext_filename_strstr(const char *str, u32 str__sz, struct folio *folio);
bool bpf_cache_ext_list_empty(u64 list_id, struct mem_cgroup *memcg, int nid);
int bpf_folio_nid(struct folio *folio);

#define CACHE_EXT_REGISTRY_MAX_ENTRIES 8

struct cache_ext_ds_registry {
	/*
	 * rwlock serializing the following:
	 * - item add/del
	 * - per-list add/del/move
	 */
	rwlock_t lock;
	struct cache_ext_list items[CACHE_EXT_REGISTRY_MAX_ENTRIES];
	int nr_entries;
};

struct cache_ext_policy {
	struct cache_ext_ops *cache_ext_ops;
	rwlock_t lock;
	struct mem_cgroup *memcg;
};

int cache_ext_policy_init(struct mem_cgroup *memcg);
void cache_ext_policy_free(struct mem_cgroup *memcg);

void cache_ext_folio_added(struct folio *folio, s64 cookie);
void cache_ext_folio_accessed(struct folio *folio);
s64 cache_ext_folio_evicted(struct folio *folio);
int cache_ext_isolate_folios(struct cache_ext_isolation_ctx *ctx, struct mem_cgroup *memcg);
int cache_ext_policy_stat_show(struct seq_file *m, void *v);

int cache_ext_folio_meta_init(struct folio *folio);
int cache_ext_folio_meta_fini(struct folio *folio);

struct cache_ext_list_node *get_cache_ext_list_node(struct folio *folio);
void put_cache_ext_list_node(struct cache_ext_list_node *node);

void set_cookie_to_folio_page_ext(struct folio *folio, s64 cookie);
s64 get_and_clear_cookie_from_folio_page_ext(struct folio *folio);

bool cache_ext_kfunc(u32 btf_id);

extern bool allow_direct_cache_ext;
extern unsigned long refill_threshold;
extern unsigned long hardware_mq_usage_threshold;
extern unsigned long refill_ms_sleep_duration;

int krefilld_run(struct super_block *sb, const char *name);

#else

static inline bool folio_test_cache_ext(struct folio *folio) { return false; }
static inline void folio_clear_cache_ext(struct folio *folio) { }
static inline void folio_set_cache_ext(struct folio *folio) { }
static inline bool folio_test_cache_ext_special_list(struct folio *folio) { return false; }
static inline void folio_clear_cache_ext_special_list(struct folio *folio) { }
static inline void folio_set_cache_ext_special_list(struct folio *folio) { }

static inline bool cache_ext_is_callback_calling_kfunc_iterate(u32 btf_id) { return false; }
static inline bool cache_ext_is_callback_calling_kfunc_sample(u32 btf_id) { return false; }

static inline int cache_ext_policy_init(struct mem_cgroup *memcg) { return 0; }
static inline void cache_ext_policy_free(struct mem_cgroup *memcg) { }

static inline void cache_ext_folio_added(struct folio *folio, s64 cookie) { }
static inline void cache_ext_folio_accessed(struct folio *folio) { }
static inline int cache_ext_folio_evicted(struct folio *folio) { return -EOPNOTSUPP; }

static inline void set_cookie_to_folio_page_ext(struct folio *folio, s64 cookie) { }
static inline s64 get_and_clear_cookie_from_folio_page_ext(struct folio *folio) { return 0; }

static inline bool cache_ext_kfunc(u32 btf_id) { return false; }

static inline int krefilld_run(struct super_block *sb, const char *name) { return 0; }

#endif

#endif
