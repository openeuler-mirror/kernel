// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf_verifier.h>
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/kernel.h>
#include <linux/memcontrol.h>
#include <linux/mm_types.h>
#include <linux/types.h>
#include <linux/cgroup.h>
#include <linux/pagevec.h>
#include <linux/mm.h>
#include <linux/mm_inline.h>
#include <linux/page_ext.h>
#include <linux/blk-mq.h>
#include <linux/mempolicy.h>
#include <linux/fs.h>
#include <linux/backing-dev.h>
#include <linux/freezer.h>
#include <linux/delay.h>

#include "internal.h"

DEFINE_STATIC_KEY_TRUE(cache_ext_disabled);
DEFINE_STATIC_KEY_TRUE(cache_ext_refill_disabled);

static int __init setup_cache_ext(char *str)
{
	int ret = -EINVAL;

	if (!str)
		goto out;
	if (!strcmp(str, "on")) {
		static_branch_disable(&cache_ext_disabled);
		pr_info("cache_ext enabled via cmdline\n");
		ret = 0;
	} else if (!strcmp(str, "off")) {
		static_branch_enable(&cache_ext_disabled);
		pr_info("cache_ext disabled via cmdline\n");
		ret = 0;
	}
out:
	if (ret)
		pr_warn("cache_ext= cannot parse, ignored\n");
	return ret;
}
early_param("cache_ext", setup_cache_ext);

static int __init setup_cache_ext_refill(char *str)
{
	int ret = 0;

	if (!str)
		goto out;

	if (!strcmp(str, "on")) {

		if (static_branch_unlikely(&cache_ext_disabled)) {
			pr_warn("cache_ext_refill= cannot enable without cache_ext\n");
			return 0;
		}

		static_branch_disable(&cache_ext_refill_disabled);
		pr_info("cache_ext_refill enabled via cmdline\n");
		ret = 1;
	} else if (!strcmp(str, "off")) {
		static_branch_enable(&cache_ext_refill_disabled);
		pr_info("cache_ext_refill disabled via cmdline\n");
		ret = 1;
	}
out:
	if (!ret)
		pr_warn("cache_ext_refill= cannot parse, ignored\n");
	return ret;
}
__setup("cache_ext_refill=", setup_cache_ext_refill);

static const struct btf_type *cache_ext_isolation_ctx_type;
static const struct btf_type *cache_ext_stats_ctx_type;

static int bpf_cache_ext_init(struct btf *btf)
{
	s32 isolation_type_id, stats_type_id;

	isolation_type_id = btf_find_by_name_kind(btf, "cache_ext_isolation_ctx",
					BTF_KIND_STRUCT);
	if (isolation_type_id < 0) {
		pr_err("cache_ext: failed to find struct cache_ext_isolation_ctx\n");
		return -EINVAL;
	}

	stats_type_id = btf_find_by_name_kind(btf, "cache_ext_stats",
					BTF_KIND_STRUCT);
	if (stats_type_id < 0) {
		pr_err("cache_ext: failed to find struct cache_ext_stats\n");
		return -EINVAL;
	}

	cache_ext_isolation_ctx_type = btf_type_by_id(btf, isolation_type_id);
	cache_ext_stats_ctx_type = btf_type_by_id(btf, stats_type_id);
	return 0;
}

static const struct bpf_func_proto *
bpf_cache_ext_get_func_proto(enum bpf_func_id func_id,
				  const struct bpf_prog *prog)
{
	switch (func_id) {
	case BPF_FUNC_get_current_pid_tgid:
		return &bpf_get_current_pid_tgid_proto;
	default:
		return bpf_base_func_proto(func_id);
	}
}

static bool bpf_cache_ext_is_valid_access(int off, int size,
					       enum bpf_access_type type,
					       const struct bpf_prog *prog,
					       struct bpf_insn_access_aux *info)
{
	if (off % size != 0)
		return false;

	return btf_ctx_access(off, size, type, prog, info);
}

static int bpf_cache_ext_btf_struct_access(struct bpf_verifier_log *log,
						const struct bpf_reg_state *reg,
						int off, int size)
{
	/*
	 * For each of the allowed types, allow read access.
	 */
	const struct btf_type *t;

	t = btf_type_by_id(reg->btf, reg->btf_id);
	if (t == cache_ext_isolation_ctx_type) {
		unsigned long start, end;

		if (off + size > sizeof(struct cache_ext_isolation_ctx)) {
			bpf_log(log, "out of bounds access at off %d with size %d\n", off, size);
			return -EACCES;
		}
		start = offsetof(struct cache_ext_isolation_ctx, cookies);
		end = start + (CACHE_EXT_NR_ISOLATED * sizeof(s64));
		if (off >= start && off + size <= end)
			return SCALAR_VALUE;

		bpf_log(log, "Invalid write in isolation ctx at off %d with size %d\n", off, size);
		return -EACCES;
	} else if (t == cache_ext_stats_ctx_type) {
		if (off + size > sizeof(struct cache_ext_stats)) {
			bpf_log(log, "out of bounds access at off %d with size %d\n", off, size);
			return -EACCES;
		}
		return SCALAR_VALUE;
	}

	return -EACCES;
}

static int bpf_cache_ext_init_member(const struct btf_type *t,
					  const struct btf_member *member,
					  void *kdata, const void *udata)
{
	return 0;
}

static int bpf_cache_ext_check_member(const struct btf_type *t,
					   const struct btf_member *member,
					   const struct bpf_prog *prog)
{
	const char *member_name;

	member_name = btf_name_by_offset(bpf_get_btf_vmlinux(), member->name_off);

	if (prog->aux->sleepable) {

		if (member_name && strcmp(member_name, "init") == 0)
			return 0;

		pr_warn_ratelimited("cache_ext: sleepable BPF program is not allowed for atomic hook '%s'\n",
				    member_name ? member_name : "unknown");
		return -EINVAL;
	}
	return 0;
}

static int bpf_cache_ext_validate(void *kdata)
{
	return 0;
}

#define MAX_CACHE_EXT_BATCH (256)

/*
 * Inspired by isolate lru folios / move folio
 */
static bool isolate_folio_list(struct list_head *src, struct list_head *dst)
{
	int remaining = MAX_CACHE_EXT_BATCH;
	bool result = true;

	LIST_HEAD(return_folios);

	while (!list_empty(src)) {
		struct list_head *move_to = &return_folios;
		struct folio *folio;

		folio = lru_to_folio(src);

		if (!folio_test_lru(folio))
			goto move;

		if (unlikely(!folio_try_get(folio)))
			goto move;

		if (!folio_test_clear_lru(folio)) {
			/*
			 * Another thread is already isolating this folio
			 */
			folio_put(folio);
			goto move;
		}
		move_to = dst;
move:
		list_move(&folio->lru, move_to);
		remaining--;

		if (!remaining) {
			result = false;
			break;
		}
	}
	list_splice_tail(&return_folios, src);

	return result;
}

static bool return_folios_to_lru(struct list_head *dst, struct list_head *src,
				 struct list_head *putback_list, struct folio_batch *free_folios)
{
	int remaining = MAX_CACHE_EXT_BATCH;
	bool result = true;

	while (!list_empty(src)) {
		struct folio *folio = lru_to_folio(src);

		VM_BUG_ON_FOLIO(folio_test_lru(folio), folio);

		list_del(&folio->lru);
		if (unlikely(!folio_evictable(folio))) {
			list_add(&folio->lru, putback_list);
			result = false;
			continue;
		}

		folio_set_lru(folio);

		if (unlikely(folio_put_testzero(folio))) {
			result = false;
			__folio_clear_lru_flags(folio);
			folio_unqueue_deferred_split(folio);
			if (folio_batch_add(free_folios, folio) == 0)
				break;

			continue;
		}


		list_add(&folio->lru, dst);
		remaining--;

		if (!remaining) {
			result = false;
			break;
		}
	}

	return result;
}

static bool add_folio_list_to_policy(struct list_head *src, struct list_head *return_list,
				     struct lruvec *lruvec, bool activate)
{
	struct mem_cgroup *memcg = lruvec_memcg(lruvec);
	struct cache_ext_ops *ops = memcg->cache_ext_ptr ?
					memcg->cache_ext_ptr->cache_ext_ops : NULL;
	int remaining = MAX_CACHE_EXT_BATCH;
	bool result = true;

	if (!ops)
		return result;

	while (!list_empty(src)) {
		struct folio *folio = lru_to_folio(src);
		int nr = folio_nr_pages(folio);

		/*
		 * Since we relase policy and lru locks during isolation,
		 * some of the isolated folios might be already added to policy.
		 * Check flag and skip if they are already in policy
		 */
		if (folio_test_cache_ext(folio))
			goto skip;

		if (cache_ext_folio_meta_init(folio))
			goto skip;

		if (ops->folio_added)
			ops->folio_added(folio, 0);

		mod_lruvec_state(lruvec, NR_FILE_CACHE_EXT, nr);

		if (activate && ops->folio_accessed)
			ops->folio_accessed(folio);

skip:
		list_move(&folio->lru, return_list);

		remaining--;

		if (!remaining) {
			result = false;
			break;
		}
	}

	return result;
}

static void load_lru_list_to_policy(struct lruvec *lruvec, struct list_head *lru_list,
				    rwlock_t *policy_lock, unsigned long *policy_lock_flags,
				    bool activate)
{
	unsigned long flags;
	struct folio_batch free_folios;
	LIST_HEAD(isolated);
	LIST_HEAD(return_list);
	LIST_HEAD(putback_list);

	folio_batch_init(&free_folios);

	spin_lock_irqsave(&lruvec->lru_lock, flags);

	while (!isolate_folio_list(lru_list, &isolated)) {
		spin_unlock_irqrestore(&lruvec->lru_lock, flags);
		write_unlock_irqrestore(policy_lock, *policy_lock_flags);

		cond_resched();

		write_lock_irqsave(policy_lock, *policy_lock_flags);
		spin_lock_irqsave(&lruvec->lru_lock, flags);
	}

	spin_unlock_irqrestore(&lruvec->lru_lock, flags);

	while (!add_folio_list_to_policy(&isolated, &return_list, lruvec, activate)) {
		write_unlock_irqrestore(policy_lock, *policy_lock_flags);

		cond_resched();

		write_lock_irqsave(policy_lock, *policy_lock_flags);
	}

	spin_lock_irqsave(&lruvec->lru_lock, flags);

	while (!return_folios_to_lru(lru_list, &return_list,
			&putback_list, &free_folios)) {
		spin_unlock_irqrestore(&lruvec->lru_lock, flags);
		write_unlock_irqrestore(policy_lock, *policy_lock_flags);

		while (!list_empty(&putback_list)) {
			struct folio *folio = lru_to_folio(&putback_list);

			list_del(&folio->lru);
			folio_putback_lru(folio);
		}

		mem_cgroup_uncharge_folios(&free_folios);
		free_unref_folios(&free_folios);

		cond_resched();

		write_lock_irqsave(policy_lock, *policy_lock_flags);
		spin_lock_irqsave(&lruvec->lru_lock, flags);
	}

	spin_unlock_irqrestore(&lruvec->lru_lock, flags);

	WARN_ON(!list_empty(&isolated));
	WARN_ON(!list_empty(&return_list));
	WARN_ON(!list_empty(&putback_list));
}

#ifdef CONFIG_LRU_GEN
static void load_mglru_lists_to_policy(struct lruvec *lruvec, rwlock_t *policy_lock,
				       unsigned long *policy_lock_flags)
{
	int gen, zone, type = LRU_GEN_FILE;

	for (gen = 0; gen < MAX_NR_GENS; gen++) {
		bool active = lru_gen_is_active(lruvec, gen);

		for (zone = 0; zone < MAX_NR_ZONES; zone++) {
			struct list_head *head = &lruvec->lrugen.folios[gen][type][zone];

			load_lru_list_to_policy(lruvec, head,
					policy_lock, policy_lock_flags, active);
		}
	}
}
#else
static void load_mglru_lists_to_policy(struct lruvec *lruvec, rwlock_t *policy_lock,
				       unsigned long *policy_lock_flags)
{ }
#endif

static void load_lru_lists_to_policy(struct mem_cgroup *memcg, rwlock_t *policy_lock,
				     unsigned long *policy_lock_flags)
{
	int nid;

	if (!memcg->cache_ext_ptr)
		return;

	for_each_node_state(nid, N_MEMORY) {
		struct lruvec *lruvec = &memcg->nodeinfo[nid]->lruvec;

		/*
		 * cgroup_lock protects from concurrent enabling/disabling mglru
		 */
		if (lru_gen_enabled()) {
			load_mglru_lists_to_policy(lruvec, policy_lock, policy_lock_flags);
		} else {
			load_lru_list_to_policy(lruvec, &lruvec->lists[LRU_INACTIVE_FILE],
					policy_lock, policy_lock_flags, false);
			load_lru_list_to_policy(lruvec, &lruvec->lists[LRU_ACTIVE_FILE],
					policy_lock, policy_lock_flags, true);
		}

	}
}

static bool unload_folios_from_policy(struct mem_cgroup *memcg)
{
	int nid;
	struct cache_ext_ops *ops;
	int remaining = MAX_CACHE_EXT_BATCH;

	if (!memcg->cache_ext_ptr)
		return true;

	ops = memcg->cache_ext_ptr->cache_ext_ops;

	if (!ops)
		return true;

	for_each_node(nid) {
		struct lruvec *lruvec = &memcg->nodeinfo[nid]->lruvec;
		struct cache_ext_ds_registry *registry =
				memcg->nodeinfo[nid]->cache_ext_ds_registry;
		int i;

		for (i = 0; i < CACHE_EXT_REGISTRY_MAX_ENTRIES; i++) {
			struct cache_ext_list *head = &registry->items[i];

			while (!list_empty(&head->head)) {
				struct list_head *prev = head->head.prev;
				struct cache_ext_list_node *node =
					container_of(prev, struct cache_ext_list_node, node);
				struct folio *folio = node->folio;
				int nr = folio_nr_pages(folio);

				if (ops->folio_evicted)
					ops->folio_evicted(folio);

				cache_ext_folio_meta_fini(folio);

				mod_lruvec_state(lruvec, NR_FILE_CACHE_EXT, -nr);

				remaining--;

				if (!remaining)
					return false;
			}

		}
		registry->nr_entries = 0;
	}

	return true;
}

static void unload_folios_from_prev_policy(struct mem_cgroup *memcg)
{
	struct mem_cgroup *iter = NULL;
	unsigned long flags;
	struct cache_ext_policy *policy = memcg->cache_ext_ptr;

	cgroup_lock();

	while ((iter = mem_cgroup_iter(memcg, iter, NULL))) {
		write_lock_irqsave(&iter->cache_ext_policy->lock, flags);
		if (iter->cache_ext_ptr != policy) {
			write_unlock_irqrestore(&iter->cache_ext_policy->lock, flags);
			/*
			 * This memcg is loaded into something else. Skip
			 */
			continue;
		}

		while (!unload_folios_from_policy(iter)) {
			write_unlock_irqrestore(&iter->cache_ext_policy->lock, flags);
			cond_resched();
			write_lock_irqsave(&iter->cache_ext_policy->lock, flags);
		}

		iter->cache_ext_ptr = NULL;

		write_unlock_irqrestore(&iter->cache_ext_policy->lock, flags);
		cond_resched();
	}

	cgroup_unlock();
}

static void load_folios_to_new_policy(struct mem_cgroup *memcg, struct cache_ext_policy *new_policy)
{
	struct mem_cgroup *iter = NULL;
	unsigned long flags;

	cgroup_lock();

	while ((iter = mem_cgroup_iter(memcg, iter, NULL))) {
		cond_resched();
		write_lock_irqsave(&iter->cache_ext_policy->lock, flags);
		if (iter->cache_ext_ptr) {
			write_unlock_irqrestore(&iter->cache_ext_policy->lock, flags);
			/*
			 * Somethig is already loaded into this memcg. Skip
			 */
			continue;
		}
		iter->cache_ext_ptr = new_policy;

		load_lru_lists_to_policy(iter, &iter->cache_ext_policy->lock, &flags);

		write_unlock_irqrestore(&iter->cache_ext_policy->lock, flags);
	}

	cgroup_unlock();
}


DEFINE_MUTEX(cache_ext_reg_mutex);

static int bpf_cache_ext_reg(void *kdata)
{
	struct cache_ext_ops *ops = kdata;
	struct mem_cgroup *memcg = get_mem_cgroup_from_current();
	int ret = 0;

	if (memcg == NULL) {
		pr_crit("cache_ext: failed to get memcg for registration!\n");
		return -EINVAL;
	}

	ops->memcg = memcg;

	mutex_lock(&cache_ext_reg_mutex);

	if (memcg->cache_ext_policy->cache_ext_ops) {
		pr_info("cache_ext: something already loaded\n");
		mutex_unlock(&cache_ext_reg_mutex);
		mem_cgroup_put(memcg);
		return -EINVAL;
	}

	lru_cache_disable();

	unload_folios_from_prev_policy(memcg);

	pr_info("cache_ext: Calling init\n");
	if (ops->init) {
		ret = ops->init(memcg);
		if (ret) {
			struct mem_cgroup *parent_memcg = parent_mem_cgroup(memcg);
			struct cache_ext_policy *parent_policy = NULL;

			pr_err("cache_ext: init failed with error code: %d\n", ret);

			if (parent_memcg)
				parent_policy = parent_memcg->cache_ext_ptr;
			/*
			 * Return folios to the previous policy
			 */
			load_folios_to_new_policy(memcg, parent_policy);

			lru_cache_enable();
			mutex_unlock(&cache_ext_reg_mutex);
			mem_cgroup_put(memcg);
			return ret;
		}
	}

	/*
	 * Not a single cache_ext_ptr points to these ops yet,
	 * do not need locking here
	 */
	memcg->cache_ext_policy->cache_ext_ops = ops;

	load_folios_to_new_policy(memcg, memcg->cache_ext_policy);

	lru_cache_enable();
	mutex_unlock(&cache_ext_reg_mutex);
	pr_info("cache_ext: Policy %016lx loaded into memcg %016lx\n",
				(unsigned long)ops, (unsigned long)memcg);
	return 0;
}

static void bpf_cache_ext_unreg(void *kdata)
{
	struct cache_ext_ops *prev_ops = kdata;
	struct mem_cgroup *memcg = prev_ops->memcg;
	struct mem_cgroup *parent_memcg = parent_mem_cgroup(memcg);
	struct cache_ext_policy *parent_policy = NULL;

	pr_info("cache_ext: Unregistering struct ops\n");

	if (memcg == NULL) {
		pr_crit("cache_ext: failed to get memcg for release!\n");
		return;
	}

	mutex_lock(&cache_ext_reg_mutex);
	lru_cache_disable();

	if (parent_memcg)
		parent_policy = parent_memcg->cache_ext_ptr;

	unload_folios_from_prev_policy(memcg);

	/*
	 * At this point, all cache_ext_ptr pointed to these ops
	 * were NULLed, we do not need to hold lock here
	 */
	memcg->cache_ext_policy->cache_ext_ops = NULL;

	load_folios_to_new_policy(memcg, parent_policy);

	lru_cache_enable();
	mutex_unlock(&cache_ext_reg_mutex);

	pr_info("cache_ext: Policy %016lx unloaded from memcg %016lx\n",
				(unsigned long)prev_ops, (unsigned long)memcg);


	mem_cgroup_put(memcg);
}

static const struct bpf_verifier_ops bpf_cache_ext_verifier_ops = {
	.get_func_proto = bpf_cache_ext_get_func_proto,
	.is_valid_access = bpf_cache_ext_is_valid_access,
	.btf_struct_access = bpf_cache_ext_btf_struct_access,
};

/*
 * cache_ext stubs
 */
static s32 cache_ext_init_stub(struct mem_cgroup *memcg) { return -EOPNOTSUPP; }
static int isolate_folios_stub(struct cache_ext_isolation_ctx *ctx,
			      struct mem_cgroup *memcg)
{
	return -EOPNOTSUPP;
}
static void folio_added_stub(struct folio *folio, s64 cookie) {}
static void folio_accessed_stub(struct folio *folio) {}
static s64 folio_evicted_stub(struct folio *folio) { return  -EOPNOTSUPP; }
static void get_statistics_stub(struct lruvec *lruvec, struct cache_ext_stats *stats) {}

static struct cache_ext_ops __bpf_cache_ext_ops = {
	.init = cache_ext_init_stub,
	.isolate_folios = isolate_folios_stub,
	.folio_added = folio_added_stub,
	.folio_accessed = folio_accessed_stub,
	.folio_evicted = folio_evicted_stub,
	.get_statistics = get_statistics_stub,
};

/*
 * Callbacks to define the struct_ops map
 */
struct bpf_struct_ops bpf_cache_ext_ops = {
	.verifier_ops = &bpf_cache_ext_verifier_ops,
	.init = bpf_cache_ext_init,
	.reg = bpf_cache_ext_reg,
	.unreg = bpf_cache_ext_unreg,
	.init_member = bpf_cache_ext_init_member,
	.check_member = bpf_cache_ext_check_member,
	.validate = bpf_cache_ext_validate,
	.cfi_stubs = &__bpf_cache_ext_ops,
	.name = "cache_ext_ops",
	.owner = THIS_MODULE,
};

static int __init cache_ext_ops_init(void)
{
	int ret;

	if (static_branch_unlikely(&cache_ext_disabled))
		return 0;

	ret = register_bpf_struct_ops(&bpf_cache_ext_ops, cache_ext_ops);

	if (ret) {
		pr_err("cache_ext: Failed to register struct_ops (%d)\n", ret);
		return ret;
	}

	return 0;
}

late_initcall(cache_ext_ops_init);


void cache_ext_folio_added(struct folio *folio, s64 cookie)
{
	struct mem_cgroup *memcg;
	struct cache_ext_ops *pcext_ops = NULL;
	unsigned long flags;
	int ret;

	if (static_branch_unlikely(&cache_ext_disabled))
		return;

	if (!folio_is_file_lru(folio))
		return;

	if (cookie < 0)
		return;

	rcu_read_lock();

	memcg = folio_memcg(folio);

	if (!memcg)
		goto rcu_out;

	if (!memcg->cache_ext_ptr)
		goto rcu_out;

	read_lock_irqsave(&memcg->cache_ext_policy->lock, flags);

	pcext_ops = get_cache_ext_ops_memcg(memcg);

	if (pcext_ops && folio_test_cache_ext(folio))
		goto out;

	if (pcext_ops) {
		ret = cache_ext_folio_meta_init(folio);
		if (ret)
			goto out;
	}

	if (pcext_ops && pcext_ops->folio_added)
		pcext_ops->folio_added(folio, cookie);

	if (pcext_ops)
		mod_lruvec_state(folio_lruvec(folio), NR_FILE_CACHE_EXT, folio_nr_pages(folio));

out:

	read_unlock_irqrestore(&memcg->cache_ext_policy->lock, flags);

rcu_out:
	rcu_read_unlock();

}

void cache_ext_folio_accessed(struct folio *folio)
{
	struct mem_cgroup *memcg;
	struct cache_ext_ops *pcext_ops = NULL;
	unsigned long flags;

	if (static_branch_unlikely(&cache_ext_disabled))
		return;

	rcu_read_lock();

	memcg = folio_memcg(folio);

	if (!memcg)
		goto out;

	if (!memcg->cache_ext_ptr)
		goto out;

	if (!folio_test_cache_ext(folio))
		goto out;

	WARN_ON(!folio_is_file_lru(folio));

	read_lock_irqsave(&memcg->cache_ext_policy->lock, flags);

	pcext_ops = get_cache_ext_ops_memcg(memcg);
	if (pcext_ops && pcext_ops->folio_accessed)
		pcext_ops->folio_accessed(folio);

	read_unlock_irqrestore(&memcg->cache_ext_policy->lock, flags);

out:
	rcu_read_unlock();
}

s64 cache_ext_folio_evicted(struct folio *folio)
{
	s64 ret = -EINVAL;
	struct mem_cgroup *memcg;
	struct cache_ext_ops *pcext_ops = NULL;
	unsigned long flags;

	if (static_branch_unlikely(&cache_ext_disabled))
		return ret;

	if (!folio_test_cache_ext(folio))
		return ret;

	rcu_read_lock();

	memcg = folio_memcg(folio);

	if (!memcg)
		goto out;

	if (!memcg->cache_ext_ptr)
		goto out;

	WARN_ON(!folio_is_file_lru(folio));

	read_lock_irqsave(&memcg->cache_ext_policy->lock, flags);
	pcext_ops = get_cache_ext_ops_memcg(memcg);

	if (pcext_ops && pcext_ops->folio_evicted)
		ret = pcext_ops->folio_evicted(folio);

	if (pcext_ops) {
		int cache_ext_ret = cache_ext_folio_meta_fini(folio);
		/*
		 * Folio was part of the policy, adjust the cookie
		 */
		if (!cache_ext_ret) {
			struct lruvec *lruvec = folio_lruvec(folio);

			ret = max(0, ret);
			mod_lruvec_state(lruvec, NR_FILE_CACHE_EXT, -folio_nr_pages(folio));
		} else
			ret = cache_ext_ret;
	}

	read_unlock_irqrestore(&memcg->cache_ext_policy->lock, flags);

out:
	rcu_read_unlock();

	return ret;
}

/*
 * Isolate folios from registered cache_ext lists.
 *
 * The folios are guaranteed to be removed from any registered cache_ext list.
 * If a user keeps extra folio information in eBPF-maps, for example,
 * then it's his responsibility to remove the information from corresponding structures.
 *
 * Expected return value: "rc < 0" - on error, "rc = 0" - otherwise.
 */
int cache_ext_isolate_folios(struct cache_ext_isolation_ctx *ctx, struct mem_cgroup *memcg)
{
	int ret = -EINVAL;
	struct cache_ext_ops *pcext_ops = NULL;
	unsigned long flags;

	if (static_branch_unlikely(&cache_ext_disabled))
		return ret;

	if (!memcg)
		return ret;

	if (!memcg->cache_ext_ptr)
		return ret;

	rcu_read_lock();
	read_lock_irqsave(&memcg->cache_ext_policy->lock, flags);

	pcext_ops = get_cache_ext_ops_memcg(memcg);

	if (pcext_ops && pcext_ops->isolate_folios)
		ret = pcext_ops->isolate_folios(ctx, memcg);

	read_unlock_irqrestore(&memcg->cache_ext_policy->lock, flags);
	rcu_read_unlock();

	return ret;
}

static bool need_page_ext_cache_ext(void)
{
	if (static_branch_unlikely(&cache_ext_disabled))
		return false;

	return true;
}

struct page_ext_operations page_ext_cache_ext_ops  = {
	.size = sizeof(struct cache_ext_list_node),
	.need = need_page_ext_cache_ext,
	.need_shared_flags = true,
};

struct cache_ext_list_node *get_cache_ext_list_node(struct folio *folio)
{
	struct page_ext *page_ext = page_ext_get(folio_page(folio, 0));

	if (unlikely(!page_ext))
		return NULL;

	return page_ext_data(page_ext, &page_ext_cache_ext_ops);
}

void put_cache_ext_list_node(struct cache_ext_list_node *node)
{
	struct page_ext *page_ext =
		(struct page_ext *)((void *)node - page_ext_cache_ext_ops.offset);

	page_ext_put(page_ext);
}

void set_cookie_to_folio_page_ext(struct folio *folio, s64 cookie)
{
	struct cache_ext_list_node *node;

	if (static_branch_unlikely(&cache_ext_disabled))
		return;

	node = get_cache_ext_list_node(folio);

	if (unlikely(!node))
		return;

	VM_BUG_ON(folio_test_cache_ext(folio));
	node->cookie = cookie;
	put_cache_ext_list_node(node);
}

s64 get_and_clear_cookie_from_folio_page_ext(struct folio *folio)
{
	struct cache_ext_list_node *node;
	s64 cookie;

	if (static_branch_unlikely(&cache_ext_disabled))
		return 0;

	node = get_cache_ext_list_node(folio);

	if (unlikely(!node))
		return 0;

	cookie = node->cookie;


	VM_BUG_ON(folio_test_cache_ext(folio));
	node->cookie = 0;
	put_cache_ext_list_node(node);
	return cookie;
}

int cache_ext_policy_stat_show(struct seq_file *m, void *v)
{
	struct mem_cgroup *memcg = mem_cgroup_from_seq(m);
	int nid;

	if (static_branch_unlikely(&cache_ext_disabled))
		return 0;

	if (!memcg)
		return 0;

	if (!memcg->cache_ext_ptr)
		return 0;

	for_each_node_state(nid, N_MEMORY) {
		struct cache_ext_stats stats = {};
		struct lruvec *lruvec = mem_cgroup_lruvec(memcg, NODE_DATA(nid));
		struct cache_ext_ops *pcext_ops = NULL;
		unsigned long flags;
		int i;

		read_lock_irqsave(&memcg->cache_ext_policy->lock, flags);
		pcext_ops = get_cache_ext_ops_memcg(memcg);
		if (!pcext_ops || !pcext_ops->get_statistics) {
			read_unlock_irqrestore(&memcg->cache_ext_policy->lock, flags);
			break;
		}

		pcext_ops->get_statistics(lruvec, &stats);
		read_unlock_irqrestore(&memcg->cache_ext_policy->lock, flags);

		seq_printf(m, "Node # %d\n", nid);
		for (i = 0; i < stats.n && i < MAX_STATS_COUNT; i++)
			seq_printf(m, "%.*s : %llu\n", MAX_STAT_LEN,
					stats.names[i], stats.values[i]);
	}

	return 0;
}

unsigned long refill_threshold; /* 0%, disabled by default */
unsigned long hardware_mq_usage_threshold = 500;
unsigned long refill_ms_sleep_duration = 500;

static void krefilld_file_sleep(void)
{
	msleep_interruptible(READ_ONCE(refill_ms_sleep_duration));
}

void unpack_shadow(void *shadow, int *memcgidp, pg_data_t **pgdat,
			  unsigned long *evictionp, bool *workingsetp, bool *cache_ext_p);

static bool below_refill_threshold(void)
{
	unsigned long total_pages = 0, free_pages = 0;
	unsigned long refill_threshold_local = READ_ONCE(refill_threshold);
	struct zone *zone;

	free_pages = global_zone_page_state(NR_FREE_PAGES);

	for_each_populated_zone(zone) {
		total_pages += zone_managed_pages(zone);
	}

	if (!total_pages)
		return false;

	return (((total_pages - free_pages) * 10000) / total_pages) < refill_threshold_local;
}

static bool is_candidate_for_refill(struct folio *folio)
{
	int memcg_id;
	struct pglist_data *pgdat;
	unsigned long token;
	bool workingset;
	bool cache_ext;

	if (WARN_ON(!xa_is_value(folio)))
		return false;

	unpack_shadow(folio, &memcg_id, &pgdat, &token, &workingset, &cache_ext);

	return cache_ext;
}

struct folio *find_get_entry(struct xa_state *xas, pgoff_t max, xa_mark_t mark);

static unsigned int find_exceptional_entry(struct address_space *mapping, pgoff_t *start,
		pgoff_t end, pgoff_t *index)
{
	XA_STATE(xas, &mapping->i_pages, *start);
	struct folio *folio;
	unsigned long res = 0;

	rcu_read_lock();
	while ((folio = find_get_entry(&xas, end, XA_PRESENT))) {
		unsigned long base;
		unsigned long nr;

		if (!xa_is_value(folio)) {
			nr = folio_nr_pages(folio);
			base = folio->index;
			folio_put(folio);
			/* Omit large folio which begins before the start */
			if (base < *start)
				break;
			/* Omit large folio which extends beyond the end */
			if (base + nr - 1 > end)
				break;

			*start = base + nr;
		} else {
			nr = 1 << xas_get_order(&xas);
			base = xas.xa_index & ~(nr - 1);
			/* Omit order>0 value which begins before the start */
			if (base < *start)
				continue;
			/* Omit order>0 value which extends beyond the end */
			if (base + nr - 1 > end)
				break;

			*start = base + nr;

			if (!is_candidate_for_refill(folio))
				continue;

			*index = xas.xa_index;
			res = 1;
			break;
		}
	}
	rcu_read_unlock();

	return res;
}

static unsigned long refill_page_cache_mapping_pages(struct address_space *mapping,
		pgoff_t start, pgoff_t end, bool *has_refill_candidates)
{
	pgoff_t read_index;
	pgoff_t index = start;
	unsigned long count = 0;
	*has_refill_candidates = false;

	while (find_exceptional_entry(mapping, &index, end, &read_index)) {
		unsigned long read_size = inode_to_bdi(mapping->host)->ra_pages;
		struct file_ra_state ra = {
			.start = -1,
			.size = read_size,
			.prev_pos = read_index << PAGE_SHIFT,
			.ra_pages = read_size,
		};
		DEFINE_READAHEAD(ractl, NULL, &ra, mapping, read_index);

		*has_refill_candidates = true;

		page_cache_sync_ra(&ractl, read_size);

		count += ra.ra_pages;

		cond_resched();
	}

	return count;
}

static bool below_hardware_queue_threshold(struct super_block *sb)
{
	struct block_device *bdev;
	struct request_queue *q;
	struct blk_mq_hw_ctx *hctx;
	unsigned long ret;
	unsigned int active_hw_requests = 0;
	unsigned long hw_capacity = 0;
	unsigned long i;
	unsigned long hardware_usage_local = READ_ONCE(hardware_mq_usage_threshold);
	bool result = true;

	if (!sb->s_bdev)
		return false;

	bdev = sb->s_bdev;

	if (!bdev->bd_disk || !bdev->bd_disk->queue)
		return false;

	q = bdev->bd_disk->queue;

	ret = blk_queue_enter(q, 0);
	if (ret)
		return false;

	queue_for_each_hw_ctx(q, hctx, i) {
		if (!hctx || !hctx->tags)
			continue;

		hw_capacity = hctx->tags->nr_tags;
		active_hw_requests = sbitmap_weight(&hctx->tags->bitmap_tags.sb);

		if (!hw_capacity) {
			result = false;
			break;
		}

		if (((active_hw_requests * 10000) / hw_capacity) > hardware_usage_local) {
			result = false;
			break;
		}
	}

	blk_queue_exit(q);

	return result;
}

static void refill_pagecache_sb(struct super_block *sb)
{
	struct inode *inode, *toput_inode = NULL;
	unsigned long total_page_cache_refilled = 0;

	if (!below_refill_threshold())
		return;

	spin_lock(&sb->s_inode_list_lock);

	list_for_each_entry(inode, &sb->s_inodes, i_sb_list) {
		bool has_refill_candidates = false;

		if (!spin_trylock(&inode->i_lock))
			continue;
		/*
		 * We must skip inodes in unusual state.
		 */
		if (inode->i_state & (I_FREEING|I_WILL_FREE|I_NEW)) {
			spin_unlock(&inode->i_lock);
			continue;
		}

		if (!test_bit(AS_CACHE_EXT, &inode->i_mapping->flags)) {
			spin_unlock(&inode->i_lock);
			continue;
		}

		if (!inode->i_mapping->a_ops->readahead) {
			clear_bit(AS_CACHE_EXT, &inode->i_mapping->flags);
			spin_unlock(&inode->i_lock);
			continue;
		}

		__iget(inode);
		spin_unlock(&inode->i_lock);
		spin_unlock(&sb->s_inode_list_lock);

		total_page_cache_refilled +=
			refill_page_cache_mapping_pages(inode->i_mapping, 0, -1,
					&has_refill_candidates);

		if (!has_refill_candidates)
			clear_bit(AS_CACHE_EXT, &inode->i_mapping->flags);

		mod_memcg_state(root_mem_cgroup, NR_FILE_CACHE_EXT_REFILLED,
						total_page_cache_refilled);

		total_page_cache_refilled = 0;

		iput(toput_inode);
		toput_inode = inode;

		cond_resched();

		if (!below_refill_threshold() || !below_hardware_queue_threshold(sb))
			goto out;

		spin_lock(&sb->s_inode_list_lock);


	}
	spin_unlock(&sb->s_inode_list_lock);
out:
	iput(toput_inode);

}

extern bool super_lock_shared(struct super_block *sb);
extern void super_unlock_shared(struct super_block *sb);
extern spinlock_t sb_lock;
extern void put_super(struct super_block *sb);

static int krefilld(void *p)
{
	struct super_block *sb = (struct super_block *)p;
	struct task_struct *tsk = current;
	nodemask_t target_nodes;
	unsigned long ret = 0;

	nodes_clear(target_nodes);
	nodes_or(target_nodes, target_nodes, node_states[N_MEMORY]);

	if (WARN_ON(numa_set_interleave_policy(&target_nodes)))
		goto out;

	if (WARN_ON(set_task_ioprio(current, IOPRIO_PRIO_VALUE(IOPRIO_CLASS_IDLE, 0))))
		goto out;

	tsk->flags |= PF_REFILL_THREAD;

	set_freezable();
	for ( ; ; ) {
		bool born;

		krefilld_file_sleep();

		ret = try_to_freeze();

		if (kthread_should_stop())
			break;

		if (ret)
			continue;

		if (!below_refill_threshold())
			continue;

		spin_lock(&sb_lock);
		if (sb->s_count == 0) {
			spin_unlock(&sb_lock);
			continue;
		}

		if (kthread_should_stop()) {
			spin_unlock(&sb_lock);
			break;
		}

		sb->s_count++;
		spin_unlock(&sb_lock);


		born = super_lock_shared(sb);

		if (!below_hardware_queue_threshold(sb))
			goto skip;

		if (born && sb->s_root)
			refill_pagecache_sb(sb);

skip:
		super_unlock_shared(sb);

		put_super(sb);
	}

	tsk->flags &= ~(PF_REFILL_THREAD);
out:
	/*
	 * Why?
	 * To prevent kthread_stop on already stopped kthreads and avoid UAF
	 */
	for ( ; ; ) {
		set_current_state(TASK_INTERRUPTIBLE);

		if (kthread_should_stop())
			break;
		schedule();
	}

	set_current_state(TASK_RUNNING);
	return 0;

}

int krefilld_run(struct super_block *sb, const char *name)
{
	struct task_struct *tsk;

	if (static_branch_unlikely(&cache_ext_refill_disabled))
		return 0;

	tsk = kthread_create(krefilld, sb, "krefilld_%s", name);

	if (IS_ERR(tsk))
		return PTR_ERR(tsk);

	sb->krefilld = tsk;
	wake_up_process(tsk);
	return 0;
}
