// SPDX-License-Identifier: GPL-2.0
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/slab.h>
#include <linux/memcontrol.h>
#include <linux/atomic.h>
#include <linux/bpf.h>
#include <linux/cache_ext.h>
#include <linux/btf.h>
#include <linux/sort.h>
#include <linux/vmalloc.h>
#include <linux/mm_inline.h>

static int cache_ext_ds_registry_init(struct mem_cgroup *memcg)
{
	int nid;
	int i;

	for_each_node(nid) {
		struct cache_ext_ds_registry *registry =
			kzalloc_node(sizeof(struct cache_ext_ds_registry), GFP_KERNEL, nid);

		if (!registry)
			return -ENOMEM;

		if (memcg->nodeinfo[nid]->cache_ext_ds_registry) {
			kfree(registry);
			WARN_ON(true);
			return -EINVAL;
		}

		rwlock_init(&registry->lock);

		for (i = 0; i < CACHE_EXT_REGISTRY_MAX_ENTRIES; i++)
			INIT_LIST_HEAD(&registry->items[i].head);

		memcg->nodeinfo[nid]->cache_ext_ds_registry = registry;
	}

	return 0;
}


static void cache_ext_folio_meta_fini_unlocked(struct cache_ext_ds_registry *registry,
					 struct cache_ext_list_node *node);

static void cache_ext_ds_registry_free(struct mem_cgroup *memcg)
{
	int nid;

	for_each_node(nid) {
		struct cache_ext_ds_registry *registry =
				memcg->nodeinfo[nid]->cache_ext_ds_registry;

		kfree(registry);
		memcg->nodeinfo[nid]->cache_ext_ds_registry = NULL;
	}
}

int cache_ext_policy_init(struct mem_cgroup *memcg)
{
	struct cache_ext_policy *policy;

	if (static_branch_unlikely(&cache_ext_disabled))
		return 0;

	policy = kmalloc(sizeof(struct cache_ext_policy), GFP_KERNEL | __GFP_ZERO);

	if (!policy)
		return -ENOMEM;

	policy->memcg = memcg;
	rwlock_init(&policy->lock);
	memcg->cache_ext_policy = policy;

	if (cache_ext_ds_registry_init(memcg))
		return -ENOMEM;

	return 0;
}

void cache_ext_policy_free(struct mem_cgroup *memcg)
{
	if (static_branch_unlikely(&cache_ext_disabled))
		return;

	if (!memcg->cache_ext_policy)
		return;
	cache_ext_ds_registry_free(memcg);

	kfree(memcg->cache_ext_policy);
}

static struct cache_ext_list *
cache_ext_ds_registry_get(struct cache_ext_ds_registry *registry, u64 list_id)
{
	struct cache_ext_list *list;
	unsigned long flags;

	if (list_id <= 0 || list_id > CACHE_EXT_REGISTRY_MAX_ENTRIES)
		return NULL;

	read_lock_irqsave(&registry->lock, flags);
	list = &registry->items[list_id];
	read_unlock_irqrestore(&registry->lock, flags);
	return list;
}

static struct cache_ext_list *
cache_ext_ds_registry_get_unlocked(struct cache_ext_ds_registry *registry, u64 list_id)
{
	struct cache_ext_list *list;

	if (list_id <= 0 || list_id > CACHE_EXT_REGISTRY_MAX_ENTRIES)
		return NULL;

	list = &registry->items[list_id];
	return list;
}

static struct cache_ext_list *
cache_ext_ds_registry_get_special_list_unlocked(struct cache_ext_ds_registry *registry)
{
	struct cache_ext_list *list;

	list = &registry->items[0];

	return list;
}

static inline struct cache_ext_ds_registry *
cache_ext_ds_registry_from_memcg(struct mem_cgroup *memcg, int nid)
{
	return memcg->nodeinfo[nid]->cache_ext_ds_registry;
}

static struct cache_ext_ds_registry *
cache_ext_ds_registry_from_folio(struct folio *folio)
{
	/*
	 * These kfuncs should be called only on page cache
	 * folios, which are charged and should not return NULL
	 */
	VM_BUG_ON_FOLIO(!folio_memcg(folio), folio);

	return cache_ext_ds_registry_from_memcg(folio_memcg(folio), folio_nid(folio));
}

/*
 * Register list for each NUMA node
 * Return rergistered list id or 0 in case of error.
 * List id ranging from 1 to CACHE_EXT_REGISTRY_MAX_ENTRIES.
 * Since this functions is sleepable, can be called only on policy init
 */
static u64 cache_ext_ds_registry_new_list(struct mem_cgroup *memcg)
{
	int nid;
	u64 lock_id = 0;
	unsigned long flags;
	int fail_node;

	for_each_node(nid) {
		struct cache_ext_ds_registry *registry =
			cache_ext_ds_registry_from_memcg(memcg, nid);

		write_lock_irqsave(&registry->lock, flags);
		if (registry->nr_entries >= CACHE_EXT_REGISTRY_MAX_ENTRIES) {
			fail_node = nid;
			write_unlock_irqrestore(&registry->lock, flags);
			goto cleanup;
		}

		registry->nr_entries++;

		if (!lock_id)
			lock_id = registry->nr_entries;
		write_unlock_irqrestore(&registry->lock, flags);
	}

	return lock_id;

cleanup:
	for_each_node(nid) {
		struct cache_ext_ds_registry *registry =
			cache_ext_ds_registry_from_memcg(memcg, nid);

		if (nid == fail_node)
			break;

		write_lock_irqsave(&registry->lock, flags);
		registry->nr_entries--;
		write_unlock_irqrestore(&registry->lock, flags);
	}
	return 0;
}

__bpf_kfunc u64 bpf_cache_ext_ds_registry_new_list(struct mem_cgroup *memcg)
{
	return (u64)cache_ext_ds_registry_new_list(memcg);
}

static int cache_ext_list_add(struct cache_ext_ds_registry *registry,
			struct cache_ext_list *list, struct folio *folio, bool tail)
{
	struct cache_ext_list_node *node = get_cache_ext_list_node(folio);
	int ret = 0;
	unsigned long flags;

	if (unlikely(!node))
		return -EINVAL;

	if (!folio_test_cache_ext(folio)) {
		ret = -EINVAL;
		goto ret;
	}

	write_lock_irqsave(&registry->lock, flags);

	if (!folio_test_cache_ext(folio)) {
		ret = -EINVAL;
		goto unlock_ret;
	}

	if (!folio_test_cache_ext_special_list(folio)) {
		ret = -EINVAL;
		goto unlock_ret;
	}

	folio_clear_cache_ext_special_list(folio);

	if (tail)
		list_move_tail(&node->node, &list->head);
	else
		list_move(&node->node, &list->head);

unlock_ret:
	write_unlock_irqrestore(&registry->lock, flags);
ret:
	put_cache_ext_list_node(node);
	return ret;
}

static int cache_ext_list_splice(struct cache_ext_ds_registry *registry,
			struct cache_ext_list *list, struct cache_ext_list *head, bool tail)
{
	unsigned long flags;

	write_lock_irqsave(&registry->lock, flags);

	if (tail)
		list_splice_tail_init(&list->head, &head->head);
	else
		list_splice_init(&list->head, &head->head);

	write_unlock_irqrestore(&registry->lock, flags);

	return 0;
}


static int cache_ext_list_move(struct cache_ext_ds_registry *registry,
			struct cache_ext_list *list, struct folio *folio,
			bool tail)
{
	struct cache_ext_list_node *node = get_cache_ext_list_node(folio);
	int ret = 0;
	unsigned long flags;

	if (unlikely(!node))
		return -EINVAL;

	if (!folio_test_cache_ext(folio)) {
		ret = -EINVAL;
		goto ret;
	}

	write_lock_irqsave(&registry->lock, flags);
	if (!folio_test_cache_ext(folio)) {
		ret = -EINVAL;
		goto unlock_ret;
	}

	if (folio_test_cache_ext_special_list(folio)) {
		ret = -EEXIST;
		goto unlock_ret;
	}

	if (tail)
		list_move_tail(&node->node, &list->head);
	else
		list_move(&node->node, &list->head);


unlock_ret:
	write_unlock_irqrestore(&registry->lock, flags);
ret:
	put_cache_ext_list_node(node);
	return ret;
}

static int cache_ext_list_del(struct cache_ext_ds_registry *registry,
			struct folio *folio)
{
	struct cache_ext_list_node *node = get_cache_ext_list_node(folio);
	struct cache_ext_list *special_list =
			cache_ext_ds_registry_get_special_list_unlocked(registry);

	int ret = 0;
	unsigned long flags;

	if (unlikely(!node))
		return -EINVAL;

	if (!folio_test_cache_ext(folio)) {
		ret = -EINVAL;
		goto ret;
	}

	write_lock_irqsave(&registry->lock, flags);
	if (!folio_test_cache_ext(folio)) {
		ret = -EINVAL;
		goto unlock_ret;
	}

	if (folio_test_cache_ext_special_list(folio)) {
		ret = -EINVAL;
		goto unlock_ret;
	}

	folio_set_cache_ext_special_list(folio);
	list_move(&node->node, &special_list->head);

unlock_ret:
	write_unlock_irqrestore(&registry->lock, flags);
ret:
	put_cache_ext_list_node(node);
	return ret;
}

enum cache_ext_iter_callback_ret {
	CACHE_EXT_CONTINUE_ITER = 0,
	CACHE_EXT_STOP_ITER = 1,
	CACHE_EXT_ISOLATE_NODE = 2,
};

enum cache_ext_iter_ret {
	CACHE_EXT_DONE_ITER = 0,
	CACHE_EXT_MAX_ITER_REACHED = 8,
	CACHE_EXT_EVICT_ARRAY_FILLED = 9,
};

static int cache_ext_list_iterate(struct cache_ext_ds_registry  *registry,
			   u64 list_id, void *iter_fn,
			   struct cache_ext_isolation_ctx *ctx)
{
	uint64_t ret = CACHE_EXT_DONE_ITER, cb_ret, iter = 0;
	struct cache_ext_list_node *node, *node2;
	struct cache_ext_list *list;
	bpf_callback_t bpf_iter_fn = (bpf_callback_t)iter_fn;
	unsigned long flags;

	if (ctx->nr_folios_isolated >= ARRAY_SIZE(ctx->folios))
		return CACHE_EXT_EVICT_ARRAY_FILLED;

	write_lock_irqsave(&registry->lock, flags);
	list = cache_ext_ds_registry_get_unlocked(registry, list_id);

	if (!list)
		goto exit;

	list_for_each_entry_safe(node, node2, &list->head, node) {
		struct folio *folio = node->folio;

		if (!folio_test_lru(folio))
			continue;

		/*
		 * TODO: Ensure that we don't let the callback use any of the list
		 * helpers, or we will have a deadlock.
		 */
		cb_ret = bpf_iter_fn((u64)iter, (u64)node, (u64)0, (u64)0, (u64)0);
		iter++;

		if (cb_ret == CACHE_EXT_CONTINUE_ITER) {
			continue;
		} else if (cb_ret == CACHE_EXT_STOP_ITER) {
			ret = CACHE_EXT_DONE_ITER;
			break;
		} else if (cb_ret == CACHE_EXT_ISOLATE_NODE) {
			/*
			 * Isolate should clear cache_ext flag, but keep single
			 * folio reference.
			 * Just keep cache_ext folio ref, so don't need extra
			 * folio_get() for isolate reference.
			 */
			cache_ext_folio_meta_fini_unlocked(registry, node);
			ctx->folios[ctx->nr_folios_isolated] = folio;
			ctx->nr_folios_isolated++;
			ctx->nr_base_pages_isolated += folio_nr_pages(folio);

			mod_lruvec_state(folio_lruvec(folio),
					NR_FILE_CACHE_EXT, -folio_nr_pages(folio));

			if (ctx->nr_folios_isolated == ARRAY_SIZE(ctx->folios)) {
				ret = CACHE_EXT_EVICT_ARRAY_FILLED;
				break;
			}
		} else {
			break;
		}
	}
exit:
	write_unlock_irqrestore(&registry->lock, flags);
	return ret;
}

enum cache_ext_iterate_mode {
	CACHE_EXT_ITERATE_SKIP = 0,
	CACHE_EXT_ITERATE_HEAD,
	CACHE_EXT_ITERATE_TAIL,
	CACHE_EXT_ITERATE_MAX,
};

enum cache_ext_iterate_list {
	CACHE_EXT_ITERATE_SELF = 0,
};

static bool cache_ext_validate_iterate_opts(struct cache_ext_iterate_opts *opts)
{
	if (opts->continue_mode >= CACHE_EXT_ITERATE_MAX)
		return false;

	if (opts->continue_list != CACHE_EXT_ITERATE_SELF &&
	    opts->continue_mode == CACHE_EXT_ITERATE_SKIP)
		return false;
	return true;
}

static int cache_ext_list_iterate_extended(struct cache_ext_ds_registry *registry,
			   u64 list_id, void *iter_fn,
			   struct cache_ext_iterate_opts *opts,
			   struct cache_ext_isolation_ctx *ctx)
{
	uint64_t ret = CACHE_EXT_DONE_ITER, cb_ret, iter = 0;
	struct cache_ext_list_node *node, *node2;
	bpf_callback_t bpf_iter_fn = (bpf_callback_t)iter_fn;
	unsigned long flags;
	struct cache_ext_list *list = NULL;
	struct cache_ext_list *continue_list = NULL;

	if (!cache_ext_validate_iterate_opts(opts))
		return -EINVAL;

	if (ctx->nr_folios_isolated >= ARRAY_SIZE(ctx->folios))
		return CACHE_EXT_EVICT_ARRAY_FILLED;

	if (opts->continue_list != CACHE_EXT_ITERATE_SELF) {
		continue_list = cache_ext_ds_registry_get(registry, opts->continue_list);
		if (!continue_list)
			return -EINVAL;
	}

	write_lock_irqsave(&registry->lock, flags);

	list = cache_ext_ds_registry_get_unlocked(registry, list_id);

	if (!list) {
		ret = -EINVAL;
		goto out_unlock;
	}

	if (!continue_list)
		continue_list = list;

	list_for_each_entry_safe(node, node2, &list->head, node) {
		struct folio *folio = node->folio;

		if (!folio_test_lru(folio))
			cb_ret = CACHE_EXT_CONTINUE_ITER;
		else
			cb_ret = bpf_iter_fn((u64)iter, (u64)node, (u64)0, (u64)0, (u64)0);
		iter++;

		if (cb_ret == CACHE_EXT_CONTINUE_ITER) {
			if (opts->continue_mode == CACHE_EXT_ITERATE_HEAD)
				list_move(&node->node, &continue_list->head);
			else if (opts->continue_mode == CACHE_EXT_ITERATE_TAIL)
				list_move_tail(&node->node, &continue_list->head);

			opts->nr_folios_continue++;

			continue;
		} else if (cb_ret == CACHE_EXT_STOP_ITER) {
			ret = CACHE_EXT_DONE_ITER;
			break;
		} else if (cb_ret == CACHE_EXT_ISOLATE_NODE) {
			/*
			 * Isolate should clear cache_ext flag, but keep single
			 * folio reference.
			 * Just keep cache_ext folio ref, so don't need extra
			 * folio_get() for isolate reference.
			 */
			cache_ext_folio_meta_fini_unlocked(registry, node);
			ctx->folios[ctx->nr_folios_isolated] = folio;
			ctx->nr_folios_isolated++;
			ctx->nr_base_pages_isolated += folio_nr_pages(folio);
			opts->nr_folios_isolated++;

			mod_lruvec_state(folio_lruvec(folio),
					NR_FILE_CACHE_EXT, -folio_nr_pages(folio));

			if (ctx->nr_folios_isolated == ARRAY_SIZE(ctx->folios)) {
				ret = CACHE_EXT_EVICT_ARRAY_FILLED;
				break;
			}
		} else
			break;
	}
out_unlock:
	write_unlock_irqrestore(&registry->lock, flags);
	return ret;
}

int cache_ext_folio_meta_init(struct folio *folio, bool increase_ref)
{
	struct cache_ext_list_node *node = get_cache_ext_list_node(folio);
	struct cache_ext_ds_registry *registry = cache_ext_ds_registry_from_folio(folio);
	struct cache_ext_list *special_list;

	unsigned long flags;

	if (unlikely(!node))
		return -EINVAL;

	if (increase_ref)
		folio_get(folio);

	INIT_LIST_HEAD(&node->node);
	node->folio = folio;

	/* Paired with smp_rmb() after folio_test_cache_ext()
	 * Required to correctly order node initilaiztion with flag setting.
	 */

	write_lock_irqsave(&registry->lock, flags);

	special_list = cache_ext_ds_registry_get_special_list_unlocked(registry);

	folio_set_cache_ext(folio);
	folio_set_cache_ext_special_list(folio);

	list_add(&node->node, &special_list->head);

	write_unlock_irqrestore(&registry->lock, flags);


	put_cache_ext_list_node(node);

	return 0;
}

static void cache_ext_folio_meta_fini_unlocked(struct cache_ext_ds_registry *registry,
					 struct cache_ext_list_node *node)
{
	folio_clear_cache_ext(node->folio);
	folio_clear_cache_ext_special_list(node->folio);

	list_del(&node->node);
	node->folio = NULL;
}

/* Returns 0 if folio was removed from cache_ext */
int cache_ext_folio_meta_fini(struct folio *folio)
{
	struct cache_ext_ds_registry *registry = cache_ext_ds_registry_from_folio(folio);
	struct cache_ext_list_node *node = get_cache_ext_list_node(folio);
	unsigned long flags;
	int ret = -EINVAL;

	if (unlikely(!node))
		return -EINVAL;

	write_lock_irqsave(&registry->lock, flags);
	if (node->folio) {
		cache_ext_folio_meta_fini_unlocked(registry, node);
		folio_put(folio);
		ret = 0;
	}
	write_unlock_irqrestore(&registry->lock, flags);

	put_cache_ext_list_node(node);
	return ret;
}

__bpf_kfunc int
bpf_cache_ext_list_splice(u64 list_id, u64 head_id, struct mem_cgroup *memcg, int nid)
{
	struct cache_ext_ds_registry *registry;
	struct cache_ext_list *list;
	struct cache_ext_list *head;

	if (nid < 0 || nid >= MAX_NUMNODES)
		return -EINVAL;

	if (!node_online(nid) || !node_state(nid, N_MEMORY))
		return -EINVAL;

	if (list_id == head_id)
		return -EINVAL;

	registry = cache_ext_ds_registry_from_memcg(memcg, nid);
	list = cache_ext_ds_registry_get(registry, list_id);
	head = cache_ext_ds_registry_get(registry, head_id);

	if (!list || !head)
		return -EINVAL;

	return cache_ext_list_splice(registry, list, head, false);
};


__bpf_kfunc int
bpf_cache_ext_list_splice_tail(u64 list_id, u64 head_id, struct mem_cgroup *memcg, int nid)
{
	struct cache_ext_ds_registry *registry;
	struct cache_ext_list *list;
	struct cache_ext_list *head;


	if (nid < 0 || nid >= MAX_NUMNODES)
		return -EINVAL;

	if (!node_online(nid) || !node_state(nid, N_MEMORY))
		return -EINVAL;

	if (list_id == head_id)
		return -EINVAL;

	registry = cache_ext_ds_registry_from_memcg(memcg, nid);
	list = cache_ext_ds_registry_get(registry, list_id);
	head = cache_ext_ds_registry_get(registry, head_id);

	if (!list || !head)
		return -EINVAL;

	return cache_ext_list_splice(registry, list, head, true);
};

__bpf_kfunc int bpf_cache_ext_list_add(u64 list_id, struct folio *folio)
{
	struct cache_ext_ds_registry *registry = cache_ext_ds_registry_from_folio(folio);
	struct cache_ext_list *list = cache_ext_ds_registry_get(registry, list_id);

	if (!list)
		return -EINVAL;

	return cache_ext_list_add(registry, list, folio, false);
};

__bpf_kfunc int bpf_cache_ext_list_add_tail(u64 list_id, struct folio *folio)
{
	struct cache_ext_ds_registry *registry = cache_ext_ds_registry_from_folio(folio);
	struct cache_ext_list *list = cache_ext_ds_registry_get(registry, list_id);

	if (!list)
		return -EINVAL;

	return cache_ext_list_add(registry, list, folio, true);
};

__bpf_kfunc int bpf_cache_ext_list_move(u64 list_id, struct folio *folio, bool tail)
{
	struct cache_ext_ds_registry *registry = cache_ext_ds_registry_from_folio(folio);
	struct cache_ext_list *list = cache_ext_ds_registry_get(registry, list_id);

	if (!list)
		return -EINVAL;

	return cache_ext_list_move(registry, list, folio, tail);
};

__bpf_kfunc int bpf_cache_ext_list_del(struct folio *folio)
{
	struct cache_ext_ds_registry *registry = cache_ext_ds_registry_from_folio(folio);

	return cache_ext_list_del(registry, folio);
};

__bpf_kfunc int bpf_cache_ext_list_iterate(
	struct mem_cgroup *memcg, u64 list_id,
	int (*iter_fn)(int idx, struct cache_ext_list_node *node),
	struct cache_ext_isolation_ctx *ctx)
{
	struct cache_ext_ds_registry *registry =
			cache_ext_ds_registry_from_memcg(memcg, ctx->numa_node_id);

	if (ctx->nr_folios_to_isolate > ARRAY_SIZE(ctx->folios))
		return -EINVAL;

	if (!registry)
		return -EINVAL;

	return cache_ext_list_iterate(registry, list_id, (void *)iter_fn, ctx);
};

__bpf_kfunc int bpf_cache_ext_list_iterate_extended(
	struct mem_cgroup *memcg, u64 list_id,
	int (*iter_fn)(int idx, struct cache_ext_list_node *node),
	struct cache_ext_iterate_opts *opts,
	struct cache_ext_isolation_ctx *ctx)
{
	struct cache_ext_ds_registry *registry;

	if (!opts)
		return -EINVAL;

	if (ctx->nr_folios_to_isolate > ARRAY_SIZE(ctx->folios))
		return -EINVAL;

	registry = cache_ext_ds_registry_from_memcg(memcg, ctx->numa_node_id);
	if (!registry)
		return -EINVAL;

	return cache_ext_list_iterate_extended(registry, list_id, (void *)iter_fn, opts, ctx);
};

#define MAX_SAMPLE_FOLIOS 2048
DEFINE_PER_CPU(struct cache_ext_list_node *, sample_folios[MAX_SAMPLE_FOLIOS]);

static void __putback_list_nodes(struct cache_ext_list *list,
				 struct cache_ext_list_node **sample_folios_arr, int size)
{
	for (int i = 0; i < size; i++) {
		if (sample_folios_arr[i]->folio != NULL)
			list_add_tail(&sample_folios_arr[i]->node, &list->head);
	}
}

static int __bpf_cache_ext_list_sample(struct mem_cgroup *memcg, u64 list_id,
				s32 (*score_fn)(struct cache_ext_list_node *a),
				struct sampling_options *opts,
				struct cache_ext_isolation_ctx *ctx)
{
	unsigned int sample_size = opts->sample_size;
	int i = 0;
	unsigned long num_folios_to_sample = ctx->nr_folios_to_isolate * sample_size;
	unsigned long flags;
	struct cache_ext_list_node **sample_folios_arr;
	struct cache_ext_ds_registry *registry;
	struct cache_ext_list *list_ptr;
	int sample_folios_size = 0;
	int sample_folios_idx = 0;

	if (num_folios_to_sample > MAX_SAMPLE_FOLIOS)
		return -EINVAL;

	sample_folios_arr = this_cpu_ptr(sample_folios);

	registry = cache_ext_ds_registry_from_memcg(memcg, ctx->numa_node_id);
	write_lock_irqsave(&registry->lock, flags);
	list_ptr = cache_ext_ds_registry_get_unlocked(registry, list_id);

	if (!list_ptr) {
		write_unlock_irqrestore(&registry->lock, flags);
		return -EINVAL;
	}

	while (i < num_folios_to_sample) {
		struct cache_ext_list_node *node;

		if (list_empty(&list_ptr->head)) {
			if (i == 0) {
				__putback_list_nodes(list_ptr, sample_folios_arr,
							sample_folios_size);

				write_unlock_irqrestore(&registry->lock, flags);
				return -EINVAL;
			}

			if (sample_folios_size < ctx->nr_folios_to_isolate) {
				ctx->nr_folios_to_isolate = i;
				sample_size = 1;
				break;
			}

			sample_size = sample_folios_size / ctx->nr_folios_to_isolate;
			break;
		}
		node = list_first_entry(
			&list_ptr->head, struct cache_ext_list_node, node);

		if (!folio_test_cache_ext(node->folio)) {
			list_del_init(&node->node);
			continue;
		}

		sample_folios_arr[i] = node;
		sample_folios_size++;
		i++;
		list_del_init(&node->node);
	}

	ctx->nr_folios_isolated = 0;
	for (int i = 0; i < ctx->nr_folios_to_isolate; i++) {
		struct cache_ext_list_node *min_node = sample_folios_arr[sample_folios_idx];
		struct folio *folio = NULL;
		s64 min_score = score_fn(min_node);

		sample_folios_idx++;

		for (int j = 1; j < sample_size; j++) {
			struct cache_ext_list_node *curr_node =
					sample_folios_arr[sample_folios_idx];
			s64 curr_score = score_fn(curr_node);

			sample_folios_idx++;
			if (curr_score < min_score) {
				min_score = curr_score;
				min_node = curr_node;
			}
		}

		folio = min_node->folio;

		cache_ext_folio_meta_fini_unlocked(registry, min_node);
		ctx->folios[ctx->nr_folios_isolated] = folio;
		ctx->scores[ctx->nr_folios_isolated] = min_score;
		ctx->nr_folios_isolated++;
		ctx->nr_base_pages_isolated += folio_nr_pages(folio);

		mod_lruvec_state(folio_lruvec(folio),
				NR_FILE_CACHE_EXT, -folio_nr_pages(folio));
	}

	__putback_list_nodes(list_ptr, sample_folios_arr, sample_folios_size);
	write_unlock_irqrestore(&registry->lock, flags);

	return 0;
}

__bpf_kfunc int
bpf_cache_ext_list_sample(struct mem_cgroup *memcg, u64 list,
			  s32(score_fn)(struct cache_ext_list_node *a),
			  struct sampling_options *opts,
			  struct cache_ext_isolation_ctx *ctx)
{
	if (opts->sample_size == 0)
		return -EINVAL;

	if (ctx->nr_folios_to_isolate > ARRAY_SIZE(ctx->folios))
		return -EINVAL;

	scoped_guard(preempt) {
		return __bpf_cache_ext_list_sample(memcg, list, score_fn, opts, ctx);
	}
}

#define MAX_STRSTR_LEN (128)

__bpf_kfunc bool
bpf_cache_ext_filename_strstr(const char *str, u32 str__sz, struct folio *folio)
{
	struct address_space *mapping;
	struct inode *inode;
	struct dentry *dentry;
	int ret = 0;

	if (!str)
		return ret;

	if (str__sz == 0)
		return true;

	if (str__sz > MAX_STRSTR_LEN || str[str__sz - 1] != '\0')
		return ret;

	if (!folio)
		return ret;

	if (!folio_is_file_lru(folio))
		return ret;

	rcu_read_lock();

	mapping = folio_mapping(folio);

	if (!mapping)
		goto out;

	inode = mapping->host;

	if (!inode)
		goto out;

	dentry = d_find_alias_rcu(inode);
	if (dentry) {
		const char *name;

		spin_lock(&dentry->d_lock);
		name = dentry->d_name.name;

		if (name && (strnstr(name, str, MAX_STRSTR_LEN)))
			ret = 1;

		spin_unlock(&dentry->d_lock);
	}
out:
	rcu_read_unlock();
	return ret;
}


__bpf_kfunc bool bpf_cache_ext_list_empty(u64 list_id, struct mem_cgroup *memcg, int nid)
{
	bool empty = true;
	unsigned long flags;
	struct cache_ext_ds_registry *registry;
	struct cache_ext_list *list;

	if (!node_online(nid) || !node_state(nid, N_MEMORY))
		return empty;

	registry = cache_ext_ds_registry_from_memcg(memcg, nid);
	list = cache_ext_ds_registry_get(registry, list_id);

	if (!list)
		return empty;

	read_lock_irqsave(&registry->lock, flags);
	empty = list_empty(&list->head);
	read_unlock_irqrestore(&registry->lock, flags);

	return empty;
}

__bpf_kfunc int bpf_folio_nid(struct folio *folio)
{
	return folio_nid(folio);
}

enum cache_ext_list_ops_type {
	KF_bpf_cache_ext_list_add = 0,
	KF_bpf_cache_ext_list_add_tail,
	KF_bpf_cache_ext_list_del,
	KF_bpf_cache_ext_list_iterate,
	KF_bpf_cache_ext_list_sample,
	KF_bpf_cache_ext_list_move,
	KF_bpf_cache_ext_list_iterate_extended,
	KF_bpf_cache_ext_filename_strstr,
	KF_bpf_cache_ext_list_empty,
	KF_bpf_folio_nid,
	KF_bpf_cache_ext_list_splice,
	KF_bpf_cache_ext_list_splice_tail,
	__CACHE_EXT_KF_NR
};

BTF_KFUNCS_START(cache_ext_list_ops)
BTF_ID_FLAGS(func, bpf_cache_ext_list_add)
BTF_ID_FLAGS(func, bpf_cache_ext_list_add_tail)
BTF_ID_FLAGS(func, bpf_cache_ext_list_del)
BTF_ID_FLAGS(func, bpf_cache_ext_list_iterate)
BTF_ID_FLAGS(func, bpf_cache_ext_list_sample)
BTF_ID_FLAGS(func, bpf_cache_ext_list_move)
BTF_ID_FLAGS(func, bpf_cache_ext_list_iterate_extended)
BTF_ID_FLAGS(func, bpf_cache_ext_filename_strstr)
BTF_ID_FLAGS(func, bpf_cache_ext_list_empty)
BTF_ID_FLAGS(func, bpf_folio_nid)
BTF_ID_FLAGS(func, bpf_cache_ext_list_splice)
BTF_ID_FLAGS(func, bpf_cache_ext_list_splice_tail)
BTF_KFUNCS_END(cache_ext_list_ops)

BTF_ID_LIST(cache_ext_list_ops_list)
BTF_ID(func, bpf_cache_ext_list_add)
BTF_ID(func, bpf_cache_ext_list_add_tail)
BTF_ID(func, bpf_cache_ext_list_del)
BTF_ID(func, bpf_cache_ext_list_iterate)
BTF_ID(func, bpf_cache_ext_list_sample)
BTF_ID(func, bpf_cache_ext_list_move)
BTF_ID(func, bpf_cache_ext_list_iterate_extended)
BTF_ID(func, bpf_cache_ext_filename_strstr)
BTF_ID(func, bpf_cache_ext_list_empty)
BTF_ID(func, bpf_folio_nid)
BTF_ID(func, bpf_cache_ext_list_splice)
BTF_ID(func, bpf_cache_ext_list_splice_tail)

bool cache_ext_kfunc(u32 btf_id)
{
	int i;

	if (static_branch_unlikely(&cache_ext_disabled))
		return false;

	for (i = 0; i < __CACHE_EXT_KF_NR; i++)
		if (btf_id == cache_ext_list_ops_list[i])
			return true;

	return false;
}

bool cache_ext_is_callback_calling_kfunc_iterate(u32 btf_id)
{
	if (static_branch_unlikely(&cache_ext_disabled))
		return false;

	return (btf_id == cache_ext_list_ops_list[KF_bpf_cache_ext_list_iterate] ||
		btf_id == cache_ext_list_ops_list[KF_bpf_cache_ext_list_iterate_extended]);
}

bool cache_ext_is_callback_calling_kfunc_sample(u32 btf_id)
{
	if (static_branch_unlikely(&cache_ext_disabled))
		return false;

	return (btf_id == cache_ext_list_ops_list[KF_bpf_cache_ext_list_sample]);
}

static const struct btf_kfunc_id_set cache_ext_kfunc_set_list_ops = {
	.owner = THIS_MODULE,
	.set = &cache_ext_list_ops,
};

BTF_KFUNCS_START(cache_ext_registry_ops)
BTF_ID_FLAGS(func, bpf_cache_ext_ds_registry_new_list, KF_SLEEPABLE)
BTF_KFUNCS_END(cache_ext_registry_ops)

static const struct btf_kfunc_id_set cache_ext_kfunc_set_registry_ops = {
	.owner = THIS_MODULE,
	.set = &cache_ext_registry_ops,
};

static int __init register_cache_ext_kfuncs(void)
{
	int ret = 0;

	if (static_branch_unlikely(&cache_ext_disabled))
		return 0;

	ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS,
					&cache_ext_kfunc_set_list_ops) ||
		  register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS,
					&cache_ext_kfunc_set_registry_ops);

	if (ret) {
		pr_err("cache_ext: failed to register kfunc sets (%d)\n", ret);
		return ret;
	}

	return 0;
}
late_initcall(register_cache_ext_kfuncs);
