// SPDX-License-Identifier: GPL-2.0
#include <linux/atomic.h>
#include <linux/bpf.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/idr.h>
#include <linux/jiffies.h>
#include <linux/list.h>
#include <linux/limits.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/path.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/task_work.h>
#include <linux/types.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>
#include <linux/wait.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>

#include "rns_budget.h"
#include "rns_capture.h"
#include "rns_cr.h"
#include "rns_control.h"
#include "rns_tcc.h"
#include "rns_bpf.h"
#include "rns_persist.h"

struct rns_main;
struct rns_policy;
struct file;
struct task_struct;

/**
 * struct rns_gate - one metadata-locked admission and drain domain
 * @frozen: reject new managed modifications
 * @inflight: admitted modifications not yet handed off
 * @wait: completion waiters; wake after releasing the metadata lock
 */
struct rns_gate {
	bool frozen;
	u64 inflight;
	wait_queue_head_t wait;
};

/**
 * struct rns_exclusion - one prepared prefix in its original native view
 * @view: owned mount/dentry identity from M4 path interpretation
 * @name: owned normalized absolute prefix
 * @length: prefix bytes excluding NUL and redundant trailing slashes
 */
struct rns_exclusion {
	struct path view;
	char *name;
	size_t length;
};

/**
 * struct rns_exclusions - immutable area rules retained independently by history
 * @refs: area and history owners
 * @count: allocated entries, including zero-initialized preparation slots
 * @release: final sleepable path cleanup after all owners return their references
 * @entries: complete rules published together
 */
struct rns_exclusions {
	refcount_t refs;
	u32 count;
	struct rcu_work release;
	struct rns_exclusion entries[];
};

/**
 * struct rns_area - private or published history area
 * @refs: caller, registry and child-chain references
 * @area_id: immutable external identity
 * @owner: immutable owner in the kernel UID domain
 * @policy: held first-install policy, independent of the management file
 * @workspace: held first-install directory, or NULL when none was supplied
 * @root: owned original CREATE root, independent of whether rules are empty
 * @storage: owned M5 context, released with the final area reference
 * @replayer: held scoped replay task, or NULL outside an explicit replay scope
 * @loader: borrowed synchronous load owner; hides partially rebuilt history
 * @aid: positive registry ID, or zero while unpublished
 * @retired: permanently prevents publication after removal
 * @deleting: deletion has closed admission, including after a partial failure
 * @delete_busy: one caller owns backend disposal and registry retirement
 * @exclusions_ready: complete inputs can be used for child publication
 * @exclusions: owned immutable rules, also independently retained by history
 * @task_users: linked task/chain relations and reserved fork relation slots
 * @index: external-identity hash entry
 * @chains: published children; does not own an additional reference
 * @gate: area admission and actual-completion count
 * @prewrites: STOP-only reservations not yet returned by the native call
 * @prewrite_stopping: a STOP freeze may accept an already reserved write
 * @prewrite_canceling: defer accepted promotions during CANCEL restoration
 * @prewrite_stop_saved: successful STOP makes held fork waits terminal
 * @list_version: unique volatile token changed with visible history
 * @management: serialize management operations within this area
 */
struct rns_area {
	refcount_t refs;
	u64 area_id;
	kuid_t owner;
	struct rns_policy *policy;
	struct file *workspace;
	struct path root;
	struct rns_persist_area *storage;
	struct task_struct *replayer;
	struct task_struct *loader;
	int aid;
	bool retired;
	bool deleting, delete_busy;
	bool exclusions_ready;
	struct rns_exclusions *exclusions;
	u64 task_users;
	struct hlist_node index;
	struct list_head chains;
	struct rns_gate gate;
	/* Pre-write reservations are protected by rns_tcc_lock. */
	u64 prewrites;
	bool prewrite_stopping;
	bool prewrite_canceling;
	bool prewrite_stop_saved;
	atomic64_t list_version;
	/* Serializes user management operations for this area. */
	struct mutex management;
};

static atomic64_t rns_list_serial = ATOMIC64_INIT(0);

void rns_area_history_changed(struct rns_area *area)
{
	u64 previous, next;

	if (!area)
		return;
	do {
		previous = atomic64_read(&rns_list_serial);
		if (previous == U64_MAX) {
			atomic64_set(&area->list_version, 0);
			return;
		}
		next = previous + 1;
	} while ((u64)atomic64_cmpxchg(&rns_list_serial, previous, next) != previous);
	atomic64_set(&area->list_version, next);
}

bool rns_area_manage_begin(struct rns_area *area)
{
	return mutex_trylock(&area->management);
}

void rns_area_manage_end(struct rns_area *area)
{
	mutex_unlock(&area->management);
}

u64 rns_area_history_version(struct rns_area *area)
{
	return atomic64_read(&area->list_version);
}

/**
 * struct rns_chain - retained history and independent main association
 * @refs: caller and registry references
 * @area: parent held until this chain's final reference is released
 * @main: private anchor, published association, or NULL while inactive
 * @chain_id: immutable external identity within the parent
 * @generation: unique publication generation during this module lifetime
 * @handle: positive registry handle, or zero while unpublished
 * @retired: permanently prevents publication after removal
 * @exit_cleanup: empty EXIT awaiting deferred history destruction
 * @siblings: entry in the parent's published-child list
 * @relations: task relations, sharing each record with its task-side index
 * @prewrite_list: STOP-only reservations holding this chain
 * @final_work: preallocated deferred destruction after the final put
 * @gate: chain admission and actual-completion count
 * @pending_forks: prepared child publications not yet completed or cancelled
 * @pending_ipc: effective IPC bindings awaiting tag publication
 * @ipc_uid: effective UID of the lifecycle Agent at activation
 * @ipc_root: that Agent was privileged root in the initial user namespace
 */
struct rns_chain {
	refcount_t refs;
	struct rns_area *area;
	struct rns_main *main;
	u64 chain_id, generation;
	int handle;
	bool retired;
	bool exit_cleanup;
	struct list_head siblings, relations, prewrite_list;
	struct rcu_work final_work;
	struct rns_gate gate;
	u64 pending_forks, pending_ipc;
	kuid_t ipc_uid;
	bool ipc_root;
};

/* Caller-owned reservation; kept on the chain until native vfs_write exits. */
struct rns_prewrite {
	struct list_head node;
	struct rns_chain *chain;
	struct task_struct *task;
	struct file *file;
	struct rns_seed_value tag;
	bool revoked;
	bool promoted;
};

/**
 * struct rns_main - actual task's derived relation index
 * @task: held task whose address is the stable internal index key
 * @refs: index/private owner and active seed preparation references
 * @relations: task side of the shared task/chain records
 * @prepared: unowned record reserved for MAIN publication
 * @pending: coherent newest prepared attribution request
 * @last: last confirmed request for idempotent consumption
 * @deleted_tag: exact DEL-revoked last request, retained until rebind or task exit
 * @seed_request: complete identity of the last successful channel publication
 * @seed_tid: original channel key, retained across native exec TID changes
 * @has_pending: newest request has not been confirmed
 * @ipc_busy: an IPC publisher owns the effective binding until tag publication
 * @indexed: published in the actual task reverse index
 * @free_work: releases the task and allocation after RCU readers finish
 */
struct rns_main {
	struct task_struct *task;
	refcount_t refs;
	struct list_head relations;
	struct rns_relation *prepared;
	struct rns_seed_value pending, last;
	struct rns_seed_value seed_request;
	struct hlist_node deleted_tag;
	u32 seed_tid;
	bool has_pending, indexed, ipc_busy;
	struct rcu_work free_work;
};

/**
 * struct rns_relation - one jointly indexed task/chain ownership record
 * @refs: linked ownership and temporary producer references
 * @main: borrowed reverse-index owner while linked
 * @task: independently held actual task once linked
 * @chain: independently held actual chain once linked
 * @task_node: task-side membership
 * @chain_node: chain-side membership of this same record
 * @roles: independent membership reasons
 * @tag: confirmed attribution identity and selector
 * @kill_event_id: original termination registration, independent of live tag
 * @free_work: releases owned references outside atomic callers and TCC locks
 */
struct rns_relation {
	refcount_t refs;
	struct rns_main *main;
	struct task_struct *task;
	struct rns_chain *chain;
	struct list_head task_node, chain_node;
	u32 roles;
	struct rns_seed_value tag;
	u64 kill_event_id;
	struct rcu_work free_work;
};

/**
 * struct rns_fork_reservation - resources owned by one admitted native fork
 * @chain: held chain, including an admission in both gate domains
 * @candidate: unpublished task index and relation; NULL after commit
 * @key: child address used only as an index key until commit
 * @tag: parent's validated attribution with a resolved fixed event
 *
 * The caller serializes commit/release and retains module lifetime. No task
 * reference is taken before native task initialization has completed. Release
 * never dereferences the key, including after failed native task allocation.
 */
struct rns_fork_reservation {
	struct rns_chain *chain;
	struct rns_main *candidate;
	unsigned long key;
	struct rns_seed_value tag;
};

/**
 * struct rns_ipc_publication - protection across registry and BPF tag publication
 * @main: held peer index, including after concurrent task exit
 * @chain: held new binding with one counted admission
 * @previous: held outgoing binding with one admission, or NULL for same/absent
 */
struct rns_ipc_publication {
	struct rns_main *main;
	struct rns_chain *chain, *previous;
};

/* The lock protects indexes, membership, identities and retirement flags. */
static DEFINE_SPINLOCK(rns_tcc_lock);
static struct workqueue_struct *rns_gc_wq;
static DEFINE_IDR(rns_area_ids);
static DEFINE_IDR(rns_chain_ids);
static DEFINE_HASHTABLE(rns_areas, 6);
static DEFINE_XARRAY(rns_main_index);
static DEFINE_HASHTABLE(rns_deleted_tags, 8);
static u64 rns_generation;
static DEFINE_MUTEX(rns_seed_lock);
static struct bpf_map __rcu *rns_seed_map;
static u64 rns_seed_manager_generation;
static u64 rns_seed_request_generation;
static atomic64_t rns_gc_pending = ATOMIC64_INIT(0);
static atomic64_t rns_owned_bytes = ATOMIC64_INIT(0);

/**
 * struct rns_area_remap - retained per-user default-to-named area mapping
 * @from: source identity
 * @to: destination identity, independent of current area existence
 * @owner: kernel UID used for lookup
 * @node: mapping table membership after commit
 */
struct rns_area_remap {
	u64 from, to;
	kuid_t owner;
	struct list_head node;
};

static LIST_HEAD(rns_area_remaps);

static void rns_seed_key_clear(struct rns_main *main, struct bpf_map *map);

static void *rns_tcc_alloc(size_t bytes, gfp_t gfp)
{
	void *object;

	object = rns_budget_kzalloc(bytes, gfp);

	if (object)
		atomic64_add(ksize(object), &rns_owned_bytes);
	return object;
}

static void rns_tcc_free(void *object)
{
	if (!object)
		return;
	atomic64_sub(ksize(object), &rns_owned_bytes);
	rns_budget_kfree(object);
}

/**
 * rns_tcc_array_alloc - charge a temporary array until its matching cleanup
 * @count: requested element count
 * @size: element size
 * @charged: receives payload bytes only on successful allocation
 *
 * Context: Sleepable. The caller retains the charge even if a later snapshot
 * changes its filled or total count. The allocation charge includes the
 * allocator size class or vmalloc pages and the budget header.
 * Return: Zeroed array or NULL, with no charge on failure or size overflow.
 */
static void *rns_tcc_array_alloc(size_t count, size_t size, size_t *charged)
{
	size_t bytes = array_size(count, size);
	void *array;

	*charged = 0;
	if (bytes == SIZE_MAX)
		return NULL;
	array = rns_budget_kvzalloc(bytes, GFP_KERNEL);
	if (array) {
		*charged = rns_budget_kvsize(array);
		atomic64_add(*charged, &rns_owned_bytes);
	}
	return array;
}

/**
 * rns_tcc_array_free - return one array's original allocation charge
 * @array: owned array, or NULL after a failed allocation
 * @charged: successful allocation's original charge, zero after failure
 */
static void rns_tcc_array_free(void *array, size_t charged)
{
	rns_budget_kvfree(array);
	atomic64_sub(charged, &rns_owned_bytes);
}

static void rns_defer(struct rcu_work *work)
{
	atomic64_inc(&rns_gc_pending);
	queue_rcu_work(rns_gc_wq, work);
}

int rns_tcc_gc_drain(void)
{
	if (!rns_gc_wq)
		return -EAGAIN;
	do {
		rcu_barrier();
		flush_workqueue(rns_gc_wq);
	} while (atomic64_read(&rns_gc_pending));
	return 0;
}

static void rns_main_put(struct rns_main *main)
{
	if (main && refcount_dec_and_test(&main->refs))
		rns_defer(&main->free_work);
}

static void rns_relation_free(struct work_struct *work)
{
	struct rns_relation *relation;

	relation = container_of(to_rcu_work(work), struct rns_relation, free_work);
	put_task_struct(relation->task);
	rns_chain_put(relation->chain);
	rns_tcc_free(relation);
	atomic64_dec(&rns_gc_pending);
}

static struct rns_relation *rns_relation_alloc(gfp_t gfp)
{
	struct rns_relation *relation;

	relation = rns_tcc_alloc(sizeof(*relation), gfp);
	if (!relation)
		return NULL;
	refcount_set(&relation->refs, 1);
	INIT_LIST_HEAD(&relation->task_node);
	INIT_LIST_HEAD(&relation->chain_node);
	INIT_RCU_WORK(&relation->free_work, rns_relation_free);
	return relation;
}

static void rns_relation_put(struct rns_relation *relation)
{
	if (!relation || !refcount_dec_and_test(&relation->refs))
		return;
	if (relation->task)
		rns_defer(&relation->free_work);
	else
		rns_tcc_free(relation);
}

static void rns_main_free(struct work_struct *work)
{
	struct rns_main *main;

	main = container_of(to_rcu_work(work), struct rns_main, free_work);
	rns_relation_put(main->prepared);
	if (main->task)
		put_task_struct(main->task);
	rns_tcc_free(main);
	atomic64_dec(&rns_gc_pending);
}

static struct rns_main *rns_main_alloc_flags(struct task_struct *task, gfp_t gfp)
{
	struct rns_main *main;

	if (!rns_gc_wq)
		return ERR_PTR(-EAGAIN);
	main = rns_tcc_alloc(sizeof(*main), gfp);
	if (!main)
		return ERR_PTR(-ENOMEM);
	main->prepared = rns_relation_alloc(gfp);
	if (!main->prepared) {
		rns_tcc_free(main);
		return ERR_PTR(-ENOMEM);
	}
	main->task = task ? get_task_struct(task) : NULL;
	refcount_set(&main->refs, 1);
	INIT_LIST_HEAD(&main->relations);
	INIT_HLIST_NODE(&main->deleted_tag);
	INIT_RCU_WORK(&main->free_work, rns_main_free);
	return main;
}

static struct rns_main *rns_main_alloc(struct task_struct *task)
{
	return rns_main_alloc_flags(task, GFP_KERNEL);
}

static struct rns_relation *rns_relation_find(struct rns_main *main,
					      struct rns_chain *chain)
{
	struct rns_relation *relation;

	list_for_each_entry(relation, &main->relations, task_node)
		if (relation->chain == chain)
			return relation;
	return NULL;
}

static void rns_main_unindex_empty(struct rns_main *main)
{
	if (!main->indexed || main->has_pending || main->seed_tid ||
	    !hlist_unhashed(&main->deleted_tag) ||
	    !list_empty(&main->relations))
		return;
	xa_erase(&rns_main_index, (unsigned long)main->task);
	main->indexed = false;
	rns_main_put(main);
}

static void rns_relation_clear(struct rns_relation *relation, u32 roles)
{
	struct rns_main *main = relation->main;

	if ((roles & RNS_TASK_MAIN) && (relation->roles & RNS_TASK_MAIN))
		relation->chain->main = NULL;
	relation->roles &= ~roles;
	if (roles & RNS_TASK_FIXED_KILL)
		relation->kill_event_id = 0;
	if (relation->roles)
		return;
	list_del_init(&relation->task_node);
	list_del_init(&relation->chain_node);
	relation->chain->area->task_users--;
	rns_relation_put(relation);
	rns_main_unindex_empty(main);
}

/**
 * rns_relation_publish - link a relation with an already charged task-user slot
 * @main: initialized task owner
 * @chain: held target chain
 * @relation: allocated, unlinked relation
 * Context: TCC metadata lock held. No allocation or admission checks.
 */
static void rns_relation_publish(struct rns_main *main, struct rns_chain *chain,
				 struct rns_relation *relation)
{
	relation->main = main;
	relation->task = get_task_struct(main->task);
	refcount_inc(&chain->refs);
	relation->chain = chain;
	list_add_tail(&relation->task_node, &main->relations);
	list_add_tail(&relation->chain_node, &chain->relations);
}

static int rns_relation_link(struct rns_main *main, struct rns_chain *chain,
			     struct rns_relation *relation)
{
	if (chain->area->task_users == U64_MAX)
		return -EOVERFLOW;
	chain->area->task_users++;
	rns_relation_publish(main, chain, relation);
	return 0;
}

static int rns_main_index_prepare(struct rns_main *candidate,
				  struct rns_main **out, bool *inserted)
{
	unsigned long key = (unsigned long)candidate->task;
	struct rns_main *main = xa_load(&rns_main_index, key);
	int ret;

	*inserted = false;
	if (READ_ONCE(candidate->task->flags) & PF_EXITING)
		return -ESRCH;
	if (!main) {
		ret = xa_insert(&rns_main_index, key, candidate, GFP_NOWAIT);
		if (ret)
			return ret;
		candidate->indexed = true;
		*inserted = true;
		main = candidate;
	}
	*out = main;
	return 0;
}

static int rns_main_attach(struct rns_chain *chain, struct rns_main *candidate)
{
	struct rns_main *main;
	struct rns_main *previous = chain->main;
	struct rns_relation *relation;
	bool inserted;
	int ret;

	ret = rns_main_index_prepare(candidate, &main, &inserted);
	if (ret)
		return ret;
	relation = rns_relation_find(main, chain);
	if (!relation) {
		if (!candidate->prepared) {
			candidate->prepared = rns_relation_alloc(GFP_NOWAIT);
			if (!candidate->prepared) {
				ret = -ENOMEM;
				goto undo_index;
			}
		}
		relation = candidate->prepared;
		ret = rns_relation_link(main, chain, relation);
		if (ret)
			goto undo_index;
		candidate->prepared = NULL;
	}
	relation->roles |= RNS_TASK_MAIN;
	chain->main = main;
	/* Pair with PF_EXITING and the exit-side lockless index lookup. */
	smp_mb();
	if (READ_ONCE(candidate->task->flags) & PF_EXITING) {
		if (inserted) {
			xa_erase(&rns_main_index, (unsigned long)main->task);
			main->indexed = false;
		}
		rns_relation_clear(relation, RNS_TASK_MAIN);
		chain->main = previous;
		return -ESRCH;
	}
	if (main != candidate)
		rns_main_put(candidate);
	return 0;
undo_index:
	if (inserted) {
		xa_erase(&rns_main_index, (unsigned long)main->task);
		main->indexed = false;
	}
	return ret;
}

static void rns_main_detach(struct rns_chain *chain)
{
	struct rns_relation *relation;

	if (!chain->main)
		return;
	relation = rns_relation_find(chain->main, chain);
	if (relation)
		rns_relation_clear(relation, RNS_TASK_MAIN);
}

static void rns_chain_free(struct work_struct *work)
{
	struct rns_chain *chain;

	chain = container_of(to_rcu_work(work), struct rns_chain, final_work);
	/* Only an unpublished candidate can retain a private MAIN anchor. */
	rns_main_put(chain->main);
	rns_cr_chain_drop(chain);
	rns_area_put(chain->area);
	rns_tcc_free(chain);
	atomic64_dec(&rns_gc_pending);
}

/**
 * rns_chain_selector_check - delegate event validity without owning history
 * @chain: retained selected chain with the metadata lock held
 * @selector: zero for the current event, otherwise a fixed identity
 * Return: Zero or the M4 validation error; M2 retains no event list.
 */
static int rns_chain_selector_check(struct rns_chain *chain, u64 selector)
{
	if (!selector && !chain->main)
		return -ESRCH;
	return rns_cr_chain_event_check(chain, selector);
}

struct rns_chain *rns_tcc_resolve(const struct rns_seed_value *tag)
{
	struct rns_chain *chain;

	if (!tag || (!tag->handle && (tag->chain_generation || tag->event_id)))
		return ERR_PTR(-EINVAL);
	if (!tag->handle)
		return NULL;
	if (!tag->chain_generation || !tag->manager_generation ||
	    !tag->request_generation)
		return ERR_PTR(-EINVAL);
	chain = rns_chain_lookup((struct rns_chain_key) {
		.handle = tag->handle,
		.generation = tag->chain_generation,
	});
	if (chain)
		return chain;
	return rns_tcc_tag_revoked(tag) ? NULL : ERR_PTR(-ESRCH);
}

static struct bpf_map *rns_attribution_map_get(int fd)
{
	struct bpf_map *map;

	map = bpf_map_get(fd);
	if (IS_ERR(map))
		return map;
	if (map->map_type != BPF_MAP_TYPE_HASH || map->key_size != sizeof(u32) ||
	    map->value_size != sizeof(struct rns_seed_entry) || !map->record ||
	    map->record->cnt != 1 || map->record->field_mask != BPF_SPIN_LOCK ||
	    map->record->spin_lock_off != offsetof(struct rns_seed_entry, lock)) {
		bpf_map_put(map);
		return ERR_PTR(-EINVAL);
	}
	return map;
}

int rns_seed_map_attach(int map_fd, u64 manager_generation)
{
	struct bpf_map *map;

	if (!manager_generation)
		return -EINVAL;
	map = rns_attribution_map_get(map_fd);
	if (IS_ERR(map))
		return PTR_ERR(map);
	mutex_lock(&rns_seed_lock);
	if (rcu_access_pointer(rns_seed_map)) {
		mutex_unlock(&rns_seed_lock);
		bpf_map_put(map);
		return -EBUSY;
	}
	rcu_assign_pointer(rns_seed_map, map);
	rns_seed_manager_generation = manager_generation;
	mutex_unlock(&rns_seed_lock);
	return 0;
}

void rns_seed_map_detach(void)
{
	struct bpf_map *map;
	struct rns_main *main;
	unsigned long key, flags;

	mutex_lock(&rns_seed_lock);
	map = rcu_replace_pointer(rns_seed_map, NULL,
				  lockdep_is_held(&rns_seed_lock));
	rns_seed_manager_generation = 0;
	if (map) {
		/* Finish this channel's ownership before another can publish seeds. */
		migrate_disable();
		rcu_read_lock();
		spin_lock_irqsave(&rns_tcc_lock, flags);
		xa_for_each(&rns_main_index, key, main) {
			rns_seed_key_clear(main, map);
			rns_main_unindex_empty(main);
		}
		spin_unlock_irqrestore(&rns_tcc_lock, flags);
		rcu_read_unlock();
		migrate_enable();
	}
	mutex_unlock(&rns_seed_lock);
	if (map) {
		synchronize_rcu();
		bpf_map_put(map);
	}
}

struct bpf_map *rns_seed_map_hold(u64 generation)
{
	struct bpf_map *map;

	mutex_lock(&rns_seed_lock);
	map = rcu_dereference_protected(rns_seed_map,
					lockdep_is_held(&rns_seed_lock));
	map = !map ? ERR_PTR(-EAGAIN) :
		generation != rns_seed_manager_generation ? ERR_PTR(-ESTALE) : map;
	if (!IS_ERR(map))
		bpf_map_inc(map);
	mutex_unlock(&rns_seed_lock);
	return map;
}

/**
 * rns_seed_binding - copy a held chain's real published request identity
 * @chain: caller-held chain, or NULL for detach
 * @value: initialized request containing the selected event
 *
 * Return: Zero, -ESRCH for a retired/unpublished/inactive binding, or -EINVAL
 * for an event outside the chain. Caller serializes retirement with use.
 */
static int rns_seed_binding(struct rns_chain *chain, struct rns_seed_value *value)
{
	unsigned long flags;
	int ret = -EINVAL;

	if (!chain)
		return value->event_id ? -EINVAL : 0;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (chain->retired || !chain->handle || !chain->generation)
		ret = -ESRCH;
	else if (!value->event_id)
		ret = rns_chain_selector_check(chain, 0);
	else
		ret = rns_chain_selector_check(chain, value->event_id);
	if (!ret) {
		value->handle = chain->handle;
		value->chain_generation = chain->generation;
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return ret;
}

/**
 * struct rns_seed_preparation - rollback ownership for one map publication
 * @main: held actual reverse-index owner
 * @target: held destination relation, or NULL for detach
 * @bound: held previous confirmed binding, or NULL
 * @previous: coherent previous request, independent of map storage
 * @generation: this request's unique producer identity
 * @had_pending: whether previous was awaiting consumption
 * @target_added: this preparation added the target's PENDING role
 * @bound_added: this preparation added the outgoing binding's PENDING role
 */
struct rns_seed_preparation {
	struct rns_main *main;
	struct rns_relation *target, *bound;
	struct rns_seed_value previous;
	u64 generation;
	bool had_pending, target_added, bound_added;
};

static bool rns_request_equal(const struct rns_seed_value *a,
			      const struct rns_seed_value *b)
{
	return a->handle == b->handle &&
		a->chain_generation == b->chain_generation &&
		a->manager_generation == b->manager_generation &&
		a->request_generation == b->request_generation &&
		a->event_id == b->event_id && a->tgid == b->tgid &&
		a->task_start_time == b->task_start_time;
}

/**
 * rns_revoked_clear - release this task's exact DEL revocation marker
 * @main: indexed task owner with TCC metadata lock held
 */
static void rns_revoked_clear(struct rns_main *main)
{
	if (!hlist_unhashed(&main->deleted_tag))
		hash_del(&main->deleted_tag);
}

/**
 * rns_tcc_tag_revoked - recognize only a confirmed tag explicitly revoked by DEL
 * @tag: coherent former attribution, not a numeric handle alone
 * Context: Atomic except NMI. No allocation or history scan occurs.
 * Return: True for the exact retained task/request identity; false otherwise.
 */
bool rns_tcc_tag_revoked(const struct rns_seed_value *tag)
{
	struct rns_main *main;
	unsigned long flags;
	bool revoked = false;

	if (!tag || !tag->handle)
		return false;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	hash_for_each_possible(rns_deleted_tags, main, deleted_tag,
			       tag->request_generation ^ tag->task_start_time) {
		if (rns_request_equal(&main->last, tag)) {
			revoked = true;
			break;
		}
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return revoked;
}

/**
 * rns_seed_key_clear - return only this task's original channel entry
 * @main: indexed owner of the recorded publication key and complete identity
 * @map: RCU-protected original channel, or NULL after channel detachment
 * Context: TCC lock, RCU and migration protection held; does not allocate.
 */
static void rns_seed_key_clear(struct rns_main *main, struct bpf_map *map)
{
	struct rns_seed_entry *entry;

	if (map && main->seed_tid) {
		entry = map->ops->map_lookup_elem(map, &main->seed_tid);
		/* Request writers share TCC; BPF changes only the acknowledgment. */
		if (entry && rns_request_equal(&entry->request, &main->seed_request))
			map->ops->map_delete_elem(map, &main->seed_tid);
	}
	main->seed_tid = 0;
}

/**
 * rns_request_live - check request shape and the held task's live group
 * @task: actual task held by the notifier
 * @request: coherent seed or confirmed attribution
 * Return: Zero, -EINVAL malformed, or -ESRCH for an exiting task.
 */
static int rns_request_live(struct task_struct *task,
			    const struct rns_seed_value *request)
{
	if (!task || !request || !request->manager_generation ||
	    !request->request_generation || !request->tgid ||
	    request->tgid != task_tgid_nr(task))
		return -EINVAL;
	if ((!request->handle && (request->event_id || request->chain_generation)) ||
	    (request->handle && !request->chain_generation))
		return -EINVAL;
	return READ_ONCE(task->flags) & PF_EXITING ? -ESRCH : 0;
}

/**
 * rns_request_validate - validate a seed against its original native task
 * @task: actual initialized task held by the notifier
 * @request: newly submitted seed or newly initialized child's attribution
 * Return: Zero or the original shape, lifetime or incarnation error.
 */
static int rns_request_validate(struct task_struct *task,
				const struct rns_seed_value *request)
{
	int ret = rns_request_live(task, request);

	if (!ret && request->task_start_time != READ_ONCE(task->start_time))
		ret = -EINVAL;
	return ret;
}

static bool rns_seed_matches_task(struct task_struct *task,
				  const struct rns_seed_value *request, u32 tid)
{
	return !rns_request_validate(task, request) &&
	       (!tid || tid == task_pid_nr(task));
}

/* The caller holds the TCC lock and a reference to main. */
static void rns_seed_expire_pending(struct rns_main *main)
{
	struct rns_relation *relation, *next;
	bool owns_key;

	if (!main->has_pending)
		return;
	/* A preparation can replace pending before publishing its own key. */
	owns_key = main->seed_tid &&
		   rns_request_equal(&main->pending, &main->seed_request);
	if (rns_seed_matches_task(main->task, &main->pending,
				  owns_key ? main->seed_tid : 0))
		return;

	main->has_pending = false;
	if (owns_key) {
		migrate_disable();
		rcu_read_lock();
		rns_seed_key_clear(main, rcu_dereference(rns_seed_map));
		rcu_read_unlock();
		migrate_enable();
	}
	list_for_each_entry_safe(relation, next, &main->relations, task_node)
		if (relation->roles & RNS_TASK_PENDING)
			rns_relation_clear(relation, RNS_TASK_PENDING);
	rns_main_unindex_empty(main);
}

static int rns_seed_prepare(struct task_struct *task, struct rns_chain *chain,
			    const struct rns_seed_value *request,
			    struct rns_seed_preparation *preparation)
{
	struct rns_main *candidate, *main;
	struct rns_relation *relation, *target = NULL, *bound = NULL;
	unsigned long flags;
	bool inserted;
	int ret;

	memset(preparation, 0, sizeof(*preparation));
	candidate = rns_main_alloc(task);
	if (IS_ERR(candidate))
		return PTR_ERR(candidate);
	spin_lock_irqsave(&rns_tcc_lock, flags);
	ret = rns_main_index_prepare(candidate, &main, &inserted);
	if (ret)
		goto out;
	if (main->ipc_busy) {
		ret = -EAGAIN;
		goto undo;
	}
	if (chain && (chain->retired || !chain->handle ||
		      chain->generation != request->chain_generation)) {
		ret = -ESRCH;
		goto undo;
	}
	if (chain && (chain->gate.frozen || chain->area->gate.frozen)) {
		ret = -EAGAIN;
		goto undo;
	}
	list_for_each_entry(relation, &main->relations, task_node) {
		if (!(relation->roles & (RNS_TASK_BOUND | RNS_TASK_PENDING)))
			continue;
		if (relation->chain->gate.frozen || relation->chain->area->gate.frozen) {
			ret = -EAGAIN;
			goto undo;
		}
		if (relation->roles & RNS_TASK_BOUND)
			bound = relation;
	}
	if (chain) {
		target = rns_relation_find(main, chain);
		if (!target) {
			target = candidate->prepared;
			ret = rns_relation_link(main, chain, target);
			if (ret)
				goto undo;
			candidate->prepared = NULL;
		}
	}
	refcount_inc(&main->refs);
	preparation->main = main;
	preparation->previous = main->pending;
	preparation->had_pending = main->has_pending;
	preparation->generation = request->request_generation;
	main->pending = *request;
	main->has_pending = true;
	if (target) {
		refcount_inc(&target->refs);
		preparation->target = target;
		preparation->target_added = !(target->roles & RNS_TASK_PENDING);
		target->roles |= RNS_TASK_PENDING;
	}
	if (bound && bound != target) {
		refcount_inc(&bound->refs);
		preparation->bound = bound;
		preparation->bound_added = !(bound->roles & RNS_TASK_PENDING);
		bound->roles |= RNS_TASK_PENDING;
	}
	/* Pair relation publication with the exit-side index lookup. */
	smp_mb();
	ret = READ_ONCE(task->flags) & PF_EXITING ? -ESRCH : 0;
	if (inserted)
		candidate = NULL;
	goto out;
undo:
	if (inserted) {
		xa_erase(&rns_main_index, (unsigned long)main->task);
		main->indexed = false;
	}
out:
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	rns_main_put(candidate);
	return ret;
}

static void rns_seed_finish(struct rns_seed_preparation *preparation, int error)
{
	struct rns_main *main = preparation->main;
	unsigned long flags;

	if (!main)
		return;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (error && main->indexed && main->has_pending &&
	    main->pending.request_generation == preparation->generation) {
		main->pending = preparation->previous;
		main->has_pending = preparation->had_pending;
		if (preparation->target_added && preparation->target->roles)
			rns_relation_clear(preparation->target, RNS_TASK_PENDING);
		if (preparation->bound_added && preparation->bound->roles)
			rns_relation_clear(preparation->bound, RNS_TASK_PENDING);
		/* Exec may have happened while the newer preparation hid this request. */
		rns_seed_expire_pending(main);
		rns_main_unindex_empty(main);
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	rns_relation_put(preparation->target);
	rns_relation_put(preparation->bound);
	rns_main_put(main);
}

int rns_tcc_confirm_task(struct task_struct *task,
			 const struct rns_seed_value *request)
{
	struct rns_main *main;
	struct rns_relation *relation, *next, *target = NULL;
	unsigned long flags;
	int ret;

	spin_lock_irqsave(&rns_tcc_lock, flags);
	ret = rns_request_validate(task, request);
	if (ret)
		goto out;
	main = xa_load(&rns_main_index, (unsigned long)task);
	ret = -EAGAIN;
	if (!main) {
		if (!request->handle)
			ret = 0;
		goto out;
	}
	if (main->ipc_busy)
		goto out;
	if (!main->has_pending) {
		ret = rns_request_equal(&main->last, request) ? 0 : -EAGAIN;
		goto out;
	}
	if (!rns_request_equal(&main->pending, request))
		goto out;
	if (request->handle) {
		list_for_each_entry(relation, &main->relations, task_node) {
			if (relation->chain->handle == request->handle &&
			    relation->chain->generation == request->chain_generation) {
				target = relation;
				break;
			}
		}
		if (!target || !(target->roles & RNS_TASK_PENDING))
			goto out;
		if (target->chain->retired || target->chain->area->retired) {
			ret = -ESRCH;
			goto out;
		}
		if (rns_chain_selector_check(target->chain, request->event_id))
			goto out;
	}
	refcount_inc(&main->refs);
	main->has_pending = false;
	rns_revoked_clear(main);
	main->last = *request;
	list_for_each_entry_safe(relation, next, &main->relations, task_node) {
		if (relation == target) {
			relation->roles &= ~RNS_TASK_PENDING;
			relation->roles |= RNS_TASK_BOUND;
			if (request->event_id) {
				relation->roles |= RNS_TASK_FIXED_KILL;
				relation->kill_event_id = request->event_id;
			}
			relation->tag = *request;
		} else {
			rns_relation_clear(relation, RNS_TASK_BOUND |
					   RNS_TASK_FIXED_KILL | RNS_TASK_PENDING);
		}
	}
	rns_main_unindex_empty(main);
	rns_main_put(main);
	ret = 0;
out:
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return ret;
}

/* An exiting task can no longer consume or publish its pending seed. */
static bool rns_relation_pending(const struct rns_relation *relation)
{
	return (relation->roles & RNS_TASK_PENDING) &&
	       !(READ_ONCE(relation->task->flags) & PF_EXITING);
}

struct task_struct *
rns_tcc_pending_task(struct rns_area *area, struct rns_chain *scope)
{
	struct task_struct *task = NULL;
	struct rns_relation *relation;
	struct rns_chain *chain;
	unsigned long flags;

	if (!area || (scope && scope->area != area))
		return ERR_PTR(-EINVAL);
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (area->retired || area->deleting || (scope && scope->retired)) {
		task = ERR_PTR(-ESRCH);
		goto out;
	}
	if (!area->gate.frozen && !(scope && scope->gate.frozen)) {
		task = ERR_PTR(-EINVAL);
		goto out;
	}
	list_for_each_entry(chain, &area->chains, siblings) {
		if (scope && chain != scope)
			continue;
		list_for_each_entry(relation, &chain->relations, chain_node) {
			if (!rns_relation_pending(relation))
				continue;
			task = relation->main->has_pending ?
				get_task_struct(relation->task) : ERR_PTR(-EAGAIN);
			goto out;
		}
	}
out:
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return task;
}

int rns_tcc_fill_registered(struct rns_chain *const *chains, size_t count,
			    struct rns_registered_task *out, size_t capacity,
			    size_t *filled, size_t *total)
{
	struct rns_relation *relation;
	struct rns_registered_task *item;
	struct rns_chain *chain;
	unsigned long flags;
	size_t i, j;
	int ret = 0;

	if (filled)
		*filled = 0;
	if (total)
		*total = 0;
	if (!filled || !total || (count && !chains) || (capacity && !out))
		return -EINVAL;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	for (i = 0; i < count; i++) {
		chain = chains[i];
		if (!chain || !chain->handle || chain->retired || chain->area->retired) {
			ret = -ESRCH;
			goto out;
		}
		if (chain->pending_forks || chain->pending_ipc) {
			ret = -EAGAIN;
			goto out;
		}
		for (j = 0; j < i; j++) {
			if (chain == chains[j]) {
				ret = -EINVAL;
				goto out;
			}
		}
		list_for_each_entry(relation, &chain->relations, chain_node) {
			if (rns_relation_pending(relation)) {
				ret = -EAGAIN;
				goto out;
			}
			if (relation->roles & RNS_TASK_FIXED_KILL)
				(*total)++;
		}
	}
	for (i = 0; i < count; i++) {
		chain = chains[i];
		list_for_each_entry(relation, &chain->relations, chain_node) {
			if (!(relation->roles & RNS_TASK_FIXED_KILL) || *filled == capacity)
				continue;
			item = &out[(*filled)++];
			item->task = get_task_struct(relation->task);
			item->leader = get_task_struct(relation->task->group_leader);
			refcount_inc(&chain->refs);
			item->chain = chain;
			item->event_id = relation->kill_event_id;
			item->request_generation = relation->tag.request_generation;
			item->task_start = item->task->start_time;
			item->leader_start = item->leader->start_time;
		}
	}
out:
	if (ret)
		*total = 0;
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return ret;
}

void rns_tcc_put_registered(struct rns_registered_task *items, size_t count)
{
	size_t i;

	if (!items)
		return;
	for (i = 0; i < count; i++) {
		put_task_struct(items[i].task);
		put_task_struct(items[i].leader);
		rns_chain_put(items[i].chain);
		items[i] = (struct rns_registered_task) {};
	}
}

int rns_seed_submit(const struct rns_task_set *tasks, struct rns_chain *chain,
		    u64 event_id, u64 manager_generation, size_t *submitted)
{
	struct rns_seed_entry entry = {
		.request = {
			.manager_generation = manager_generation,
			.event_id = event_id,
		},
	};
	struct bpf_map *map;
	struct task_struct *task;
	struct rns_seed_preparation preparation;
	unsigned long flags;
	size_t i;
	u32 tid;
	int ret;

	if (!submitted)
		return -EINVAL;
	*submitted = 0;
	if (!tasks || !tasks->count || !manager_generation)
		return -EINVAL;
	ret = rns_seed_binding(chain, &entry.request);
	if (ret)
		return ret;
	for (i = 0; i < tasks->count; i++) {
		task = tasks->tasks[i];
		if (!task)
			return -EINVAL;
		if (READ_ONCE(task->flags) & PF_EXITING)
			return -ESRCH;
	}
	mutex_lock(&rns_seed_lock);
	map = rcu_dereference_protected(rns_seed_map,
					lockdep_is_held(&rns_seed_lock));
	ret = -EAGAIN;
	if (!map || rns_seed_manager_generation != manager_generation)
		goto out;
	mutex_lock(&map->freeze_mutex);
	ret = -EPERM;
	if (READ_ONCE(map->frozen))
		goto out_map;
	ret = -EOVERFLOW;
	if (rns_seed_request_generation == U64_MAX)
		goto out_map;
	entry.request.request_generation = ++rns_seed_request_generation;
	for (i = 0; i < tasks->count; i++) {
		task = tasks->tasks[i];
		ret = -ESRCH;
		tid = task_pid_nr(task);
		entry.request.tgid = task_tgid_nr(task);
		entry.request.task_start_time = READ_ONCE(task->start_time);
		if (!tid || !entry.request.tgid)
			break;
		ret = rns_seed_prepare(task, chain, &entry.request, &preparation);
		if (ret) {
			rns_seed_finish(&preparation, ret);
			break;
		}
		migrate_disable();
		rcu_read_lock();
		/* Do not publish an identity invalidated by exec or exit. */
		spin_lock_irqsave(&rns_tcc_lock, flags);
		ret = -ESRCH;
		if (preparation.main->indexed && preparation.main->has_pending &&
		    rns_request_equal(&preparation.main->pending, &entry.request) &&
		    rns_seed_matches_task(task, &entry.request, tid))
			ret = map->ops->map_update_elem(map, &tid, &entry, BPF_F_LOCK);
		if (!ret) {
			if (preparation.main->seed_tid != tid)
				rns_seed_key_clear(preparation.main, map);
			preparation.main->seed_tid = tid;
			preparation.main->seed_request = entry.request;
		}
		spin_unlock_irqrestore(&rns_tcc_lock, flags);
		rcu_read_unlock();
		migrate_enable();
		rns_seed_finish(&preparation, ret);
		if (ret)
			break;
		(*submitted)++;
		cond_resched();
	}
out_map:
	mutex_unlock(&map->freeze_mutex);
out:
	mutex_unlock(&rns_seed_lock);
	return ret;
}

/**
 * rns_area_find - borrow an area under rns_tcc_lock
 * @area_id: external identity
 *
 * Return: Published area or NULL; valid only while the lock remains held.
 */
static struct rns_area *rns_area_find(u64 area_id)
{
	struct rns_area *area;

	hash_for_each_possible(rns_areas, area, index, area_id)
		if (area->area_id == area_id)
			return area;
	return NULL;
}

/**
 * rns_chain_find - borrow a child under rns_tcc_lock
 * @area: held parent
 * @chain_id: external identity within the parent
 *
 * Return: Published chain or NULL; valid only while the lock remains held.
 */
static struct rns_chain *rns_chain_find(struct rns_area *area, u64 chain_id)
{
	struct rns_chain *chain;

	list_for_each_entry(chain, &area->chains, siblings)
		if (chain->chain_id == chain_id)
			return chain;
	return NULL;
}

struct rns_area *rns_area_alloc(u64 area_id, kuid_t owner)
{
	struct rns_area *area;

	if (!uid_valid(owner))
		return ERR_PTR(-EINVAL);
	area = rns_tcc_alloc(sizeof(*area), GFP_KERNEL);
	if (!area)
		return ERR_PTR(-ENOMEM);
	refcount_set(&area->refs, 1);
	mutex_init(&area->management);
	rns_area_history_changed(area);
	area->area_id = area_id;
	area->owner = owner;
	INIT_LIST_HEAD(&area->chains);
	init_waitqueue_head(&area->gate.wait);
	return area;
}

struct rns_area *rns_area_lookup(u64 area_id)
{
	struct rns_area *area;
	unsigned long flags;

	spin_lock_irqsave(&rns_tcc_lock, flags);
	area = rns_area_find(area_id);
	if (area && area->loader)
		area = ERR_PTR(-EAGAIN);
	else if (area)
		refcount_inc(&area->refs);
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return area;
}

u64 rns_area_id(const struct rns_area *area)
{
	return area->area_id;
}

struct rns_area *rns_tcc_next_area(u32 *cursor)
{
	struct rns_area *area;
	unsigned long flags;
	int position;

	if (*cursor > INT_MAX)
		return NULL;
	position = *cursor;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	area = idr_get_next(&rns_area_ids, &position);
	if (area) {
		refcount_inc(&area->refs);
		*cursor = (u32)position + 1;
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return area;
}

bool rns_area_load_pending(const struct rns_area *area)
{
	return area && READ_ONCE(area->loader);
}

void rns_area_put(struct rns_area *area)
{
	if (!area || !refcount_dec_and_test(&area->refs))
		return;
	if (area->root.mnt)
		path_put(&area->root);
	rns_persist_area_free(area->storage);
	if (area->workspace)
		fput(area->workspace);
	rns_exclusions_put(area->exclusions);
	rns_policy_put(area->policy);
	rns_tcc_free(area);
}

struct rns_area *rns_area_hold(struct rns_area *area)
{
	if (area)
		refcount_inc(&area->refs);
	return area;
}

int rns_area_install_root(struct rns_area *area, const struct path *root)
{
	if (!area || !root || !root->mnt || !root->dentry ||
	    !d_is_dir(root->dentry))
		return -EINVAL;
	if (area->aid || area->root.mnt || area->retired)
		return -EALREADY;
	area->root = *root;
	path_get(&area->root);
	return 0;
}

const struct path *rns_area_root(const struct rns_area *area)
{
	return area && area->root.mnt ? &area->root : NULL;
}

int rns_area_install_inputs(struct rns_area *area, struct rns_policy *policy,
			    struct file *workspace)
{
	if (!area || !policy || !policy->config)
		return -EINVAL;
	if (area->aid || area->policy || area->workspace)
		return -EALREADY;
	refcount_inc(&policy->refs);
	area->policy = policy;
	area->exclusions_ready = !policy->config->excl_count &&
		!policy->config->excl_bytes;
	if (workspace)
		area->workspace = get_file(workspace);
	return 0;
}

/**
 * rns_exclusions_release - free a private candidate or last retained snapshot
 * @work: preallocated deferred cleanup, outside metadata locks
 */
static void rns_exclusions_release(struct work_struct *work)
{
	struct rns_exclusions *rules = container_of(to_rcu_work(work),
						  struct rns_exclusions, release);
	u32 i;

	for (i = 0; i < rules->count; i++) {
		if (rules->entries[i].view.mnt)
			path_put(&rules->entries[i].view);
		rns_tcc_free(rules->entries[i].name);
	}
	rns_tcc_free(rules);
	atomic64_dec(&rns_gc_pending);
}

void rns_exclusions_put(struct rns_exclusions *rules)
{
	if (rules && refcount_dec_and_test(&rules->refs))
		rns_defer(&rules->release);
}

struct rns_exclusions *rns_exclusions_hold(struct rns_exclusions *rules)
{
	if (rules)
		refcount_inc(&rules->refs);
	return rules;
}

struct rns_exclusions *rns_area_exclusions_get(struct rns_area *area)
{
	struct rns_exclusions *rules;
	unsigned long flags;

	if (!area)
		return NULL;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	rules = area->exclusions;
	if (rules)
		refcount_inc(&rules->refs);
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return rules;
}

/**
 * rns_exclusions_input - validate all packed prefixes before preparing any rule
 * @config: immutable validated M1 policy snapshot
 * Return: Borrowed packed strings, or an error pointer.
 */
static const char *rns_exclusions_input(const struct rns_config *config)
{
	size_t offset, left, length;
	const char *start, *cursor;
	u32 i;

	if (config->bytes > RNS_CONFIG_MAX_BYTES ||
	    config->storage_bytes > config->bytes ||
	    config->group_bytes > config->bytes ||
	    config->excl_count > RNS_EXCL_MAX ||
	    config->excl_bytes > RNS_EXCL_BYTES_MAX)
		return ERR_PTR(-EINVAL);
	offset = sizeof(*config) + config->storage_bytes + config->group_bytes;
	if (offset > config->bytes || config->bytes - offset != config->excl_bytes)
		return ERR_PTR(-EINVAL);
	start = (const char *)config + offset;
	cursor = start;
	left = config->excl_bytes;
	for (i = 0; i < config->excl_count; i++) {
		length = strnlen(cursor, left);
		if (!length || length == left || *cursor != '/')
			return ERR_PTR(-EINVAL);
		if (length >= PATH_MAX)
			return ERR_PTR(-ENAMETOOLONG);
		cursor += length + 1;
		left -= length + 1;
	}
	return left ? ERR_PTR(-EINVAL) : start;
}

int rns_area_set_excl(struct rns_area *area, const struct path *root)
{
	const struct rns_config *config;
	struct rns_exclusions *rules;
	struct rns_exclusion *entry;
	const char *cursor;
	unsigned long flags;
	u32 i;
	int ret;

	if (!area || !area->policy)
		return -EINVAL;
	config = area->policy->config;
	cursor = rns_exclusions_input(config);
	if (IS_ERR(cursor))
		return PTR_ERR(cursor);
	if (!config->excl_count)
		return 0;
	if (!root || !root->mnt || !root->dentry)
		return -EINVAL;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	ret = area->retired ? -ESRCH :
		(area->aid || area->exclusions_ready) ? -EALREADY : 0;
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	if (ret)
		return ret;
	rules = rns_tcc_alloc(struct_size(rules, entries, config->excl_count), GFP_KERNEL);
	if (!rules)
		return -ENOMEM;
	refcount_set(&rules->refs, 1);
	rules->count = config->excl_count;
	INIT_RCU_WORK(&rules->release, rns_exclusions_release);
	for (i = 0; i < rules->count; i++) {
		entry = &rules->entries[i];
		entry->name = rns_tcc_alloc(PATH_MAX, GFP_KERNEL);
		if (!entry->name) {
			ret = -ENOMEM;
			goto out;
		}
		ret = rns_path_exclusion_prepare(root, cursor, &entry->view,
						 entry->name, PATH_MAX);
		if (ret)
			goto out;
		entry->length = strnlen(entry->name, PATH_MAX);
		if (!entry->view.mnt || !entry->view.dentry ||
		    !entry->length || entry->length == PATH_MAX || *entry->name != '/') {
			ret = -EIO;
			goto out;
		}
		while (entry->length > 1 && entry->name[entry->length - 1] == '/')
			entry->name[--entry->length] = '\0';
		cursor += strlen(cursor) + 1;
	}
	spin_lock_irqsave(&rns_tcc_lock, flags);
	ret = area->retired ? -ESRCH :
		(area->aid || area->exclusions_ready) ? -EALREADY : 0;
	if (!ret) {
		area->exclusions = rules;
		area->exclusions_ready = true;
		rules = NULL;
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
out:
	rns_exclusions_put(rules);
	return ret;
}

const struct path *rns_exclusions_root(const struct rns_exclusions *rules)
{
	return rules && rules->count ? &rules->entries[0].view : NULL;
}

int rns_exclusions_export(const struct rns_exclusions *rules, u32 index,
			  struct rns_exclusion_view *view)
{
	const struct rns_exclusion *entry;

	if (!view)
		return -EINVAL;
	*view = (struct rns_exclusion_view) {};
	if (!rules || index >= rules->count)
		return 0;
	entry = &rules->entries[index];
	if (!entry->view.mnt || !entry->view.dentry || !entry->name ||
	    !entry->length || entry->length >= PATH_MAX)
		return -EIO;
	view->view = &entry->view;
	view->name = entry->name;
	view->length = entry->length;
	return 1;
}

struct rns_exclusions *
rns_exclusions_rebuild(const struct rns_exclusion_view *views, u32 count)
{
	struct rns_exclusions *rules;
	struct rns_exclusion *entry;
	u32 i;
	int ret = -EINVAL;

	if (count > RNS_EXCL_MAX || (count && !views))
		return ERR_PTR(-EINVAL);
	if (!count)
		return NULL;
	rules = rns_tcc_alloc(struct_size(rules, entries, count), GFP_KERNEL);
	if (!rules)
		return ERR_PTR(-ENOMEM);
	refcount_set(&rules->refs, 1);
	rules->count = count;
	INIT_RCU_WORK(&rules->release, rns_exclusions_release);
	for (i = 0; i < count; i++) {
		if (!views[i].view || !views[i].view->mnt || !views[i].view->dentry ||
		    !views[i].name || !views[i].length || views[i].length >= PATH_MAX ||
		    views[i].name[0] != '/' ||
		    strnlen(views[i].name, views[i].length + 1) != views[i].length ||
		    (views[i].length > 1 && views[i].name[views[i].length - 1] == '/'))
			goto fail;
		entry = &rules->entries[i];
		entry->name = rns_tcc_alloc(views[i].length + 1, GFP_KERNEL);
		if (!entry->name) {
			ret = -ENOMEM;
			goto fail;
		}
		memcpy(entry->name, views[i].name, views[i].length + 1);
		entry->length = views[i].length;
		entry->view = *views[i].view;
		path_get(&entry->view);
	}
	return rules;
fail:
	rns_exclusions_put(rules);
	return ERR_PTR(ret);
}

bool rns_exclusions_match(const struct rns_exclusions *rules,
			  const struct path *view, const char *name)
{
	u32 i;

	if (!rules || !view || !name || *name != '/')
		return false;
	for (i = 0; i < rules->count; i++) {
		const struct rns_exclusion *entry = &rules->entries[i];

		if (!path_equal(view, &entry->view))
			continue;
		if (entry->length == 1 ||
		    (!strncmp(name, entry->name, entry->length) &&
		     (!name[entry->length] || name[entry->length] == '/')))
			return true;
	}
	return false;
}

/**
 * rns_area_mapped_locked - select one exact per-user mapping under TCC lock
 * @area_id: requested source
 * @uid: lookup identity
 *
 * Return: Mapped destination or original source; mappings are not recursive.
 */
static u64 rns_area_mapped_locked(u64 area_id, kuid_t uid)
{
	struct rns_area_remap *remap;

	list_for_each_entry(remap, &rns_area_remaps, node)
		if (remap->from == area_id && uid_eq(remap->owner, uid))
			return remap->to;
	return area_id;
}

int rns_area_resolve_id(u64 area_id, kuid_t uid, u64 *resolved)
{
	unsigned long flags;

	if (!resolved)
		return -EINVAL;
	*resolved = 0;
	if (!uid_valid(uid))
		return -EINVAL;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	*resolved = rns_area_mapped_locked(area_id, uid);
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return 0;
}

struct rns_area *rns_area_resolve(u64 area_id, kuid_t uid)
{
	struct rns_area *area;
	unsigned long flags;

	spin_lock_irqsave(&rns_tcc_lock, flags);
	area = rns_area_find(rns_area_mapped_locked(area_id, uid));
	if (area && area->loader)
		area = ERR_PTR(-EAGAIN);
	else if (area)
		refcount_inc(&area->refs);
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return area;
}

/**
 * rns_area_remap_check_locked - reject relocation of an active source
 * @from: source identity
 * @to: final target
 * @uid: caller identity
 *
 * Return: Zero or -EBUSY under rns_tcc_lock.
 */
static int rns_area_remap_check_locked(u64 from, u64 to, kuid_t uid)
{
	struct rns_area *area;
	struct rns_chain *chain;
	u64 previous;

	previous = rns_area_mapped_locked(from, uid);
	if (previous != to) {
		area = rns_area_find(previous);
		if (area) {
			if (area->task_users || area->gate.frozen || area->gate.inflight)
				return -EBUSY;
			list_for_each_entry(chain, &area->chains, siblings)
				if (chain->main || chain->gate.frozen || chain->gate.inflight)
					return -EBUSY;
		}
	}
	return 0;
}

struct rns_area_remap *rns_area_remap_prepare(u64 from, u64 to, kuid_t uid)
{
	struct rns_area_remap *remap;
	unsigned long flags;
	u64 previous;
	int ret;

	if (!from || from == to)
		return NULL;
	if (!uid_valid(uid))
		return ERR_PTR(-EINVAL);
	spin_lock_irqsave(&rns_tcc_lock, flags);
	previous = rns_area_mapped_locked(from, uid);
	ret = rns_area_remap_check_locked(from, to, uid);
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	if (ret)
		return ERR_PTR(ret);
	if (previous == to)
		return NULL;
	remap = rns_tcc_alloc(sizeof(*remap), GFP_KERNEL);
	if (!remap)
		return ERR_PTR(-ENOMEM);
	remap->from = from;
	remap->to = to;
	remap->owner = uid;
	INIT_LIST_HEAD(&remap->node);
	return remap;
}

/**
 * rns_area_remap_apply_locked - publish a prepared candidate under TCC lock
 * @remap: candidate; caller frees it after unlock if its node stays private
 */
static void rns_area_remap_apply_locked(struct rns_area_remap *remap)
{
	struct rns_area_remap *old;

	if (!remap)
		return;
	list_for_each_entry(old, &rns_area_remaps, node) {
		if (old->from == remap->from && uid_eq(old->owner, remap->owner)) {
			old->to = remap->to;
			return;
		}
	}
	list_add_tail(&remap->node, &rns_area_remaps);
}

void rns_area_remap_discard(struct rns_area_remap *remap)
{
	rns_tcc_free(remap);
}

/**
 * rns_chain_ipc_identity - retain the actual Agent's IPC propagation authority
 * @chain: private chain or a chain held under the TCC metadata lock
 * @task: held lifecycle Agent task
 * Context: Atomic. No credentials are installed on the caller or its workers.
 */
static void rns_chain_ipc_identity(struct rns_chain *chain,
				   struct task_struct *task)
{
	const struct cred *cred = get_task_cred(task);

	chain->ipc_uid = cred->euid;
	chain->ipc_root = uid_eq(cred->euid, GLOBAL_ROOT_UID) &&
		cred->user_ns == &init_user_ns &&
		cap_raised(cred->cap_effective, CAP_SYS_ADMIN);
	put_cred(cred);
}

/**
 * rns_chain_alloc_private - initialize an unpublished child with no side effects
 * @area: held parent
 * @chain_id: external identity within the parent
 * @main: held lifecycle task, or NULL for saved inactive history
 * Return: Owned child or an error pointer; no index or history is published.
 */
static struct rns_chain *
rns_chain_alloc_private(struct rns_area *area, u64 chain_id,
			struct task_struct *main)
{
	struct rns_chain *chain;

	if (!area)
		return ERR_PTR(-EINVAL);
	chain = rns_tcc_alloc(sizeof(*chain), GFP_KERNEL);
	if (!chain)
		return ERR_PTR(-ENOMEM);
	chain->ipc_uid = INVALID_UID;
	if (main) {
		chain->main = rns_main_alloc(main);
		if (IS_ERR(chain->main)) {
			int ret = PTR_ERR(chain->main);

			rns_tcc_free(chain);
			return ERR_PTR(ret);
		}
		rns_chain_ipc_identity(chain, main);
	}
	refcount_set(&chain->refs, 1);
	refcount_inc(&area->refs);
	chain->area = area;
	chain->chain_id = chain_id;
	INIT_LIST_HEAD(&chain->siblings);
	INIT_LIST_HEAD(&chain->relations);
	INIT_LIST_HEAD(&chain->prewrite_list);
	INIT_RCU_WORK(&chain->final_work, rns_chain_free);
	init_waitqueue_head(&chain->gate.wait);
	return chain;
}

struct rns_chain *rns_chain_alloc(struct rns_area *area, u64 chain_id,
				  struct task_struct *main)
{
	if (!main)
		return ERR_PTR(-EINVAL);
	return rns_chain_alloc_private(area, chain_id, main);
}

/**
 * rns_chain_publish_named - atomically commit a prepared child and alias
 * @chain: private prepared chain
 * @expected_event_id: actual OPEN identity, or zero for inactive reconstruction
 * @key: successful instance identity
 * @remap: preallocated candidate, consumed on success only
 *
 * Return: Zero/errno; every fallible step precedes visible publication.
 */
static int rns_chain_publish_named(struct rns_chain *chain, u64 expected_event_id,
				   struct rns_chain_key *key,
				   struct rns_area_remap *remap)
{
	struct rns_area *area, *existing;
	unsigned long flags;
	int aid, handle, ret = 0;

	if (!chain || !key)
		return -EINVAL;
	area = chain->area;
	idr_preload(GFP_KERNEL);
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (chain->handle) {
		ret = -EALREADY;
		goto out;
	}
	if (!!chain->main != !!expected_event_id) {
		ret = -EINVAL;
		goto out;
	}
	if (chain->retired || area->retired || area->deleting) {
		ret = -ESRCH;
		goto out;
	}
	if (!area->exclusions_ready || chain->gate.frozen ||
	    (area->loader ? area->loader != current || chain->main :
			    area->gate.frozen && chain->main)) {
		ret = -EAGAIN;
		goto out;
	}
	if (remap) {
		ret = rns_area_remap_check_locked(remap->from, remap->to, remap->owner);
		if (ret)
			goto out;
	}
	if (rns_cr_chain_current(chain) != expected_event_id) {
		ret = -EAGAIN;
		goto out;
	}
	existing = rns_area_find(area->area_id);
	if ((existing && existing != area) ||
	    rns_chain_find(area, chain->chain_id)) {
		ret = -EEXIST;
		goto out;
	}
	if (rns_generation == U64_MAX) {
		ret = -EOVERFLOW;
		goto out;
	}
	aid = area->aid;
	if (!aid) {
		aid = idr_alloc(&rns_area_ids, area, 1, 0, GFP_NOWAIT);
		if (aid < 0) {
			ret = aid;
			goto out;
		}
	}
	handle = idr_alloc(&rns_chain_ids, chain, 1, 0, GFP_NOWAIT);
	if (handle < 0) {
		ret = handle;
		goto remove_area;
	}
	if (chain->main) {
		ret = rns_main_attach(chain, chain->main);
		if (ret) {
			idr_remove(&rns_chain_ids, handle);
			goto remove_area;
		}
	}
	if (!area->aid) {
		refcount_inc(&area->refs);
		area->aid = aid;
		hash_add(rns_areas, &area->index, area->area_id);
	}
	refcount_inc(&chain->refs);
	chain->handle = handle;
	chain->generation = ++rns_generation;
	list_add(&chain->siblings, &area->chains);
	key->handle = handle;
	key->generation = chain->generation;
	rns_area_remap_apply_locked(remap);
	goto out;
remove_area:
	if (!area->aid)
		idr_remove(&rns_area_ids, aid);
out:
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	idr_preload_end();
	if (!ret && remap && list_empty(&remap->node))
		rns_tcc_free(remap);
	return ret;
}

int rns_chain_publish_recovered(struct rns_chain *chain,
				struct rns_chain_key *key)
{
	return rns_chain_publish_named(chain, 0, key, NULL);
}

struct rns_chain *rns_tcc_chain_in_area(struct rns_area *area, u64 chain_id)
{
	struct rns_chain *chain;
	unsigned long flags;

	if (!area)
		return NULL;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	chain = rns_chain_find(area, chain_id);
	if (chain)
		refcount_inc(&chain->refs);
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return chain;
}

struct rns_chain *rns_chain_recover(struct rns_area *area, u64 chain_id)
{
	struct rns_chain *chain;
	unsigned long flags;

	if (!area)
		return ERR_PTR(-EINVAL);
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (area->retired) {
		chain = ERR_PTR(-ESRCH);
	} else {
		chain = rns_chain_find(area, chain_id);
		if (chain)
			refcount_inc(&chain->refs);
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return chain ?: rns_chain_alloc_private(area, chain_id, NULL);
}

static int rns_chain_activate_named(struct rns_chain *chain,
				    struct task_struct *main, u64 event,
				    struct rns_area_remap *remap);

struct rns_chain *rns_chain_create_named(struct rns_area *area, u64 chain_id,
					 struct task_struct *main,
					 struct rns_policy *policy,
					 struct rns_area_remap *remap)
{
	struct rns_chain_key key;
	struct rns_chain *chain;
	u64 event;
	int ret;

	if (!area || !main || !policy)
		return ERR_PTR(-EINVAL);
	chain = rns_tcc_chain_in_area(area, chain_id);
	if (!chain) {
		chain = rns_chain_alloc(area, chain_id, main);
		if (IS_ERR(chain))
			return chain;
		ret = rns_cr_chain_prepare(chain, policy, &event);
		if (!ret)
			ret = rns_chain_publish_named(chain, event, &key, remap);
		if (!ret)
			return chain;
		rns_chain_put(chain);
		if (ret != -EEXIST)
			return ERR_PTR(ret);
		chain = rns_tcc_chain_in_area(area, chain_id);
		if (!chain)
			return ERR_PTR(-EEXIST);
	}
	ret = rns_cr_chain_prepare(chain, policy, &event);
	if (!ret)
		ret = rns_chain_activate_named(chain, main, event, remap);
	if (!ret)
		return chain;
	rns_chain_put(chain);
	return ERR_PTR(ret);
}

struct rns_chain *rns_chain_lookup(struct rns_chain_key key)
{
	struct rns_chain *chain;
	unsigned long flags;

	spin_lock_irqsave(&rns_tcc_lock, flags);
	chain = idr_find(&rns_chain_ids, key.handle);
	if (chain && !chain->area->loader && chain->generation == key.generation)
		refcount_inc(&chain->refs);
	else
		chain = NULL;
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return chain;
}

/**
 * rns_chain_put_locked - return one owner and retire unused cold registry state
 * @chain: held chain, or NULL
 * Context: The M2 metadata lock is held; M4 checks acquire only its spinlock.
 */
static void rns_chain_put_locked(struct rns_chain *chain)
{
	bool final;

	if (!chain)
		return;
	final = refcount_dec_and_test(&chain->refs);
	if (!final && refcount_read(&chain->refs) == 1 && chain->handle &&
	    !chain->main && !chain->gate.inflight && !chain->pending_forks &&
	    !chain->pending_ipc && !chain->area->loader && !chain->area->deleting &&
	    list_empty(&chain->relations) && rns_cr_chain_cold(chain)) {
		idr_remove(&rns_chain_ids, chain->handle);
		list_del_init(&chain->siblings);
		chain->handle = 0;
		chain->retired = true;
		final = refcount_dec_and_test(&chain->refs);
	}
	if (final)
		rns_defer(&chain->final_work);
}

void rns_chain_put(struct rns_chain *chain)
{
	unsigned long flags;

	if (!chain)
		return;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	rns_chain_put_locked(chain);
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
}

bool rns_tcc_event_unload(struct rns_chain *chain, u64 event_id,
			  bool (*unload)(void *context), void *context)
{
	struct rns_prewrite *prewrite;
	struct rns_relation *relation;
	struct rns_main *main;
	unsigned long flags, key;
	bool removed = false;

	if (!chain || !event_id || !unload)
		return false;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (!chain->handle || chain->retired || chain->area->deleting ||
	    chain->area->loader ||
	    chain->pending_forks || chain->pending_ipc)
		goto out;
	list_for_each_entry(prewrite, &chain->prewrite_list, node)
		if (!prewrite->revoked && prewrite->tag.event_id == event_id)
			goto out;
	list_for_each_entry(relation, &chain->relations, chain_node)
		if ((relation->roles & RNS_TASK_BOUND) && relation->tag.event_id == event_id)
			goto out;
	xa_for_each(&rns_main_index, key, main)
		if (main->has_pending && main->pending.handle == chain->handle &&
		    main->pending.chain_generation == chain->generation &&
		    main->pending.event_id == event_id)
			goto out;
	removed = unload(context);
out:
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return removed;
}

u64 rns_chain_event_id(struct rns_chain *chain, bool active)
{
	unsigned long flags;
	u64 event = 0;

	if (!chain)
		return 0;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (!chain->retired && (!active || (chain->handle && chain->main)))
		event = rns_cr_chain_current(chain);
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return event;
}

/**
 * rns_chain_activate_named - reactivate and commit an alias under one lock
 * @chain: held existing chain
 * @main: held lifecycle task
 * @expected_event_id: actual OPEN identity
 * @remap: candidate, consumed on successful activation or active reuse
 *
 * Return: Zero/errno; a rejected alias never partially activates the chain.
 */
static int rns_chain_activate_named(struct rns_chain *chain,
				    struct task_struct *main,
				    u64 expected_event_id,
				    struct rns_area_remap *remap)
{
	struct rns_main *candidate;
	unsigned long flags;
	int ret;

	if (!chain || !main || !expected_event_id)
		return -EINVAL;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (!chain->handle)
		ret = -ESRCH;
	else if (chain->gate.frozen || chain->area->gate.frozen)
		ret = -EAGAIN;
	else if (rns_cr_chain_current(chain) != expected_event_id)
		ret = -EAGAIN;
	else if (remap && rns_area_remap_check_locked(remap->from, remap->to,
						      remap->owner))
		ret = -EBUSY;
	else
		ret = !!chain->main;
	if (ret > 0)
		rns_area_remap_apply_locked(remap);
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	if (ret) {
		if (ret > 0 && remap && list_empty(&remap->node))
			rns_tcc_free(remap);
		return ret < 0 ? ret : 0;
	}
	candidate = rns_main_alloc(main);
	if (IS_ERR(candidate))
		return PTR_ERR(candidate);
	spin_lock_irqsave(&rns_tcc_lock, flags);
	ret = 0;
	if (!chain->handle) {
		ret = -ESRCH;
	} else if (chain->gate.frozen || chain->area->gate.frozen) {
		ret = -EAGAIN;
	} else if (rns_cr_chain_current(chain) != expected_event_id) {
		ret = -EAGAIN;
	} else if (remap && rns_area_remap_check_locked(remap->from, remap->to,
							remap->owner)) {
		ret = -EBUSY;
	} else if (!chain->main) {
		ret = rns_main_attach(chain, candidate);
		if (!ret) {
			rns_chain_ipc_identity(chain, main);
			candidate = NULL;
			list_move(&chain->siblings, &chain->area->chains);
		}
	}
	if (!ret)
		rns_area_remap_apply_locked(remap);
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	if (candidate)
		rns_main_put(candidate);
	if (!ret && remap && list_empty(&remap->node))
		rns_tcc_free(remap);
	return ret;
}

void rns_tcc_task_exec(struct task_struct *task)
{
	struct rns_main *main;
	unsigned long flags;

	spin_lock_irqsave(&rns_tcc_lock, flags);
	main = xa_load(&rns_main_index, (unsigned long)task);
	if (main && main->has_pending) {
		refcount_inc(&main->refs);
		rns_seed_expire_pending(main);
		rns_main_put(main);
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
}

void rns_tcc_task_exit(struct task_struct *task)
{
	unsigned long key = (unsigned long)task;
	struct rns_main *main;
	struct rns_relation *relation, *next;
	struct bpf_map *map;
	unsigned long flags;
	u32 tid;

	rns_replayer_task_exit(task);
	/* PF_EXITING precedes the tracepoint; pair with publication's recheck. */
	smp_mb();
	migrate_disable();
	rcu_read_lock();
	spin_lock_irqsave(&rns_tcc_lock, flags);
	map = rcu_dereference(rns_seed_map);
	tid = task_pid_nr(task);
	/* The exiting task still owns its PID; no new incarnation can use it. */
	if (map && tid)
		map->ops->map_delete_elem(map, &tid);
	main = xa_load(&rns_main_index, key);
	if (!main || main->task != task)
		goto out;
	rns_revoked_clear(main);
	rns_seed_key_clear(main, map);
	if (xa_load(&rns_main_index, key) == main) {
		main->has_pending = false;
		list_for_each_entry_safe(relation, next, &main->relations, task_node) {
			if (relation->roles & RNS_TASK_MAIN)
				list_move_tail(&relation->chain->siblings,
					       &relation->chain->area->chains);
			rns_relation_clear(relation, ~0U);
		}
		rns_main_unindex_empty(main);
	}
out:
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	rcu_read_unlock();
	migrate_enable();
}

/**
 * rns_pending_target_remove - cancel all pending roles for a retired target
 * @target: still-linked relation whose chain is being permanently removed
 * Context: TCC metadata lock held; target keeps the task owner alive.
 * Preserve every confirmed role on other chains and revoke only this request's
 * published seed. The caller removes target after this returns.
 */
static void rns_pending_target_remove(struct rns_relation *target)
{
	struct rns_main *main = target->main;
	struct rns_relation *relation, *next;

	if (!main->has_pending || main->pending.handle != target->chain->handle ||
	    main->pending.chain_generation != target->chain->generation)
		return;
	main->has_pending = false;
	migrate_disable();
	rcu_read_lock();
	rns_seed_key_clear(main, rcu_dereference(rns_seed_map));
	rcu_read_unlock();
	migrate_enable();
	list_for_each_entry_safe(relation, next, &main->relations, task_node)
		if (relation != target)
			rns_relation_clear(relation, RNS_TASK_PENDING);
}

int rns_chain_exit(struct rns_chain *chain, enum rns_chain_end mode)
{
	struct rns_relation *relation, *next;
	unsigned long flags;
	bool removed = false;
	int ret = mode == RNS_CHAIN_INACTIVE ? -ESRCH :
		mode == RNS_CHAIN_EXIT ? 0 : -EALREADY;

	if ((unsigned int)mode > RNS_CHAIN_REMOVE)
		return -EINVAL;
	if (!chain)
		return ret;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (chain->area->deleting) {
		ret = -EBUSY;
	} else if (mode == RNS_CHAIN_REMOVE &&
		   (chain->gate.inflight ||
		    !list_empty(&chain->prewrite_list))) {
		ret = -EBUSY;
	} else if (chain->handle) {
		rns_main_detach(chain);
		if (mode == RNS_CHAIN_REMOVE) {
			list_for_each_entry_safe(relation, next, &chain->relations, chain_node) {
				rns_pending_target_remove(relation);
				rns_relation_clear(relation, ~0U);
			}
		}
		removed = mode == RNS_CHAIN_REMOVE ||
			  (mode == RNS_CHAIN_EXIT && !chain->gate.inflight &&
			   list_empty(&chain->prewrite_list) &&
			   list_empty(&chain->relations) &&
			   rns_cr_chain_empty(chain));
		if (removed) {
			idr_remove(&rns_chain_ids, chain->handle);
			list_del_init(&chain->siblings);
			chain->handle = 0;
			WRITE_ONCE(chain->exit_cleanup, mode == RNS_CHAIN_EXIT);
			chain->retired = true;
		} else {
			list_move_tail(&chain->siblings, &chain->area->chains);
		}
		ret = 0;
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	if (removed)
		rns_chain_put(chain);
	return ret;
}

int rns_area_remove(struct rns_area *area)
{
	unsigned long flags;
	int ret = -EALREADY;

	if (!area)
		return ret;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (area->deleting) {
		ret = -EBUSY;
	} else if (area->aid) {
		if (!list_empty(&area->chains)) {
			ret = -EBUSY;
		} else {
			idr_remove(&rns_area_ids, area->aid);
			hash_del(&area->index);
			area->aid = 0;
			area->retired = true;
			ret = 0;
		}
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	if (!ret)
		rns_area_put(area);
	return ret;
}

int rns_area_reclaim(struct rns_area *area)
{
	struct rns_chain *chain, *next;
	struct rns_prewrite *prewrite;
	struct rns_relation *relation, *later;
	unsigned long flags;
	bool changed = false, retry, frozen;
	int ret;

	if (!area)
		return -EINVAL;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (!area->aid || area->retired) {
		ret = -EALREADY;
		goto unlock;
	}
	if (area->delete_busy || area->replayer || area->gate.inflight) {
		ret = -EBUSY;
		goto unlock;
	}
	/* M4 arbitrates idle retained requests; a closed gate alone is not busy. */
	retry = area->deleting;
	frozen = area->gate.frozen;
	area->deleting = true;
	area->delete_busy = true;
	area->gate.frozen = true;
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	ret = rns_cr_area_discard(area, &changed);
	spin_lock_irqsave(&rns_tcc_lock, flags);
	area->delete_busy = false;
	if (ret) {
		if (!changed && !retry) {
			area->deleting = false;
			area->gate.frozen = frozen;
		}
		goto unlock;
	}
	list_for_each_entry_safe(chain, next, &area->chains, siblings) {
		/* Only a successful DEL revokes writes not yet promoted. */
		list_for_each_entry(prewrite, &chain->prewrite_list, node)
			prewrite->revoked = true;
		rns_main_detach(chain);
		list_for_each_entry_safe(relation, later, &chain->relations, chain_node) {
			struct rns_main *main = relation->main;

			if ((relation->roles & RNS_TASK_BOUND) &&
			    rns_request_equal(&main->last, &relation->tag) &&
			    hlist_unhashed(&main->deleted_tag))
				hash_add(rns_deleted_tags, &main->deleted_tag,
					 main->last.request_generation ^
					 main->last.task_start_time);
			rns_pending_target_remove(relation);
			rns_relation_clear(relation, ~0U);
		}
		idr_remove(&rns_chain_ids, chain->handle);
		list_del_init(&chain->siblings);
		chain->handle = 0;
		chain->retired = true;
		rns_chain_put_locked(chain);
	}
	idr_remove(&rns_area_ids, area->aid);
	hash_del(&area->index);
	area->aid = 0;
	area->retired = true;
	area->deleting = false;
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	wake_up_all(&area->gate.wait);
	rns_area_put(area);
	return 0;
unlock:
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	wake_up_all(&area->gate.wait);
	return ret;
}

void rns_tcc_fini(void)
{
	struct rns_area_remap *remap, *next;
	struct rns_chain *chain;
	struct rns_area *area;
	struct rns_main *main;
	unsigned long id, previous, key;

	rns_seed_map_detach();
	/* Pending DETACH can own a task without any chain relation. */
	xa_for_each(&rns_main_index, key, main)
		rns_tcc_task_exit(main->task);
	/* Callers have stopped; memory teardown never retries storage disposal. */
	idr_for_each_entry_ul(&rns_area_ids, area, previous, id)
		area->deleting = false;
	idr_for_each_entry_ul(&rns_chain_ids, chain, previous, id) {
		refcount_inc(&chain->refs);
		rns_chain_exit(chain, RNS_CHAIN_REMOVE);
		rns_chain_put(chain);
	}
	idr_for_each_entry_ul(&rns_area_ids, area, previous, id) {
		refcount_inc(&area->refs);
		rns_area_remove(area);
		rns_area_put(area);
	}
	rns_tcc_gc_drain();
	xa_destroy(&rns_main_index);
	idr_destroy(&rns_chain_ids);
	idr_destroy(&rns_area_ids);
	list_for_each_entry_safe(remap, next, &rns_area_remaps, node) {
		list_del(&remap->node);
		rns_tcc_free(remap);
	}
	if (rns_gc_wq) {
		destroy_workqueue(rns_gc_wq);
		rns_gc_wq = NULL;
	}
}

#define RNS_GATE_WAIT_NS (5LL * NSEC_PER_SEC)

/**
 * struct rns_replayer_context - one held executor and its scoped registration
 * @task: held executor identity used as the index key
 * @area: held scope parent; its replayer field is protected by rns_tcc_lock
 * @chain: held single-chain scope, or NULL
 * @release: preallocated final release after indexed readers quiesce
 */
struct rns_replayer_context {
	struct task_struct *task;
	struct rns_area *area;
	struct rns_chain *chain;
	struct rcu_work release;
};

static DEFINE_XARRAY(rns_replayers);

/**
 * rns_replayer_release - return the removed context's last retained owners
 * @work: preallocated RCU work queued after the single removal owner wins
 */
static void rns_replayer_release(struct work_struct *work)
{
	struct rns_replayer_context *context = container_of(work,
					struct rns_replayer_context, release.work);

	rns_chain_put(context->chain);
	rns_area_put(context->area);
	put_task_struct(context->task);
	rns_tcc_free(context);
	atomic64_dec(&rns_gc_pending);
	module_put(THIS_MODULE);
}

void rns_area_freeze(struct rns_area *area)
{
	unsigned long flags;

	if (!area)
		return;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	area->prewrite_stopping = false;
	area->gate.frozen = true;
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	rns_budget_cancel_waiters(-EAGAIN);
}

/* STOP-only freeze: pre-existing reservations may still be promoted. */
void rns_area_prewrite_stop_freeze(struct rns_area *area)
{
	unsigned long flags;

	if (!area)
		return;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	area->prewrite_stopping = true;
	area->prewrite_stop_saved = false;
	area->gate.frozen = true;
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	rns_budget_cancel_waiters(-EAGAIN);
}

/* A completed STOP is terminal for forks held behind this freeze. */
void rns_area_prewrite_stop_saved(struct rns_area *area)
{
	unsigned long flags;
	bool saved = false;

	if (!area)
		return;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (!area->retired && area->gate.frozen && area->prewrite_stopping) {
		area->prewrite_stop_saved = true;
		saved = true;
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	if (saved)
		wake_up_all(&area->gate.wait);
}

void rns_area_unfreeze(struct rns_area *area)
{
	unsigned long flags;

	if (!area)
		return;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (!area->deleting && !area->loader) {
		area->gate.frozen = false;
		area->prewrite_stopping = false;
		area->prewrite_stop_saved = false;
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	wake_up_all(&area->gate.wait);
}

void rns_chain_freeze(struct rns_chain *chain)
{
	unsigned long flags;

	if (!chain)
		return;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	chain->gate.frozen = true;
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	rns_budget_cancel_waiters(-EAGAIN);
}

void rns_chain_unfreeze(struct rns_chain *chain)
{
	unsigned long flags;

	if (!chain)
		return;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	chain->gate.frozen = false;
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	wake_up_all(&chain->gate.wait);
	wake_up_all(&chain->area->gate.wait);
}

/**
 * rns_replayer_matches_locked - check the executor's exact registered scope
 * @chain: held chain with the metadata lock held
 * Return: True for this area-wide executor or this single-chain executor.
 */
static bool rns_replayer_matches_locked(struct rns_chain *chain)
{
	struct rns_replayer_context *context;

	if (chain->area->replayer != current)
		return false;
	context = xa_load(&rns_replayers, (unsigned long)current);
	return context && context->area == chain->area &&
		(!context->chain || context->chain == chain);
}

/**
 * rns_gate_enter_locked - admit in both domains under the private metadata lock
 * @chain: held published chain
 * Return: Zero, -ESRCH retired, -EAGAIN frozen, or -EOVERFLOW for full counters.
 */
static int rns_gate_enter_locked(struct rns_chain *chain)
{
	if (!chain || !chain->handle || chain->retired || chain->area->retired)
		return -ESRCH;
	if (chain->area->loader)
		return -EAGAIN;
	if ((chain->gate.frozen || chain->area->gate.frozen) &&
	    !rns_replayer_matches_locked(chain))
		return -EAGAIN;
	if (chain->gate.inflight == U64_MAX || chain->area->gate.inflight == U64_MAX)
		return -EOVERFLOW;
	chain->gate.inflight++;
	chain->area->gate.inflight++;
	return 0;
}

/**
 * rns_gate_exit_locked - finish admission while the private metadata lock is held
 * @chain: held chain; the public wrapper wakes both domains after unlocking
 */
static void rns_gate_exit_locked(struct rns_chain *chain)
{
	if (!chain || !chain->gate.inflight || !chain->area->gate.inflight)
		return;
	chain->gate.inflight--;
	chain->area->gate.inflight--;
}

int rns_gate_enter(struct rns_chain *chain)
{
	unsigned long flags;
	int ret;

	spin_lock_irqsave(&rns_tcc_lock, flags);
	ret = rns_gate_enter_locked(chain);
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return ret;
}

void rns_gate_exit(struct rns_chain *chain)
{
	unsigned long flags;

	if (!chain)
		return;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	rns_gate_exit_locked(chain);
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	wake_up_all(&chain->gate.wait);
	wake_up_all(&chain->area->gate.wait);
}

/* Manager admission and TCC locks protect the same tag and frozen scope. */
static int rns_tcc_prewrite_check_locked(const struct rns_prewrite *prewrite)
{
	struct rns_chain *chain = prewrite->chain;
	struct rns_main *main;
	struct rns_relation *relation;

	if (!chain->handle || chain->retired || chain->area->retired)
		return -ESRCH;
	if (chain->area->deleting || chain->area->loader ||
	    chain->area->gate.frozen || chain->gate.frozen)
		return -EAGAIN;
	main = xa_load(&rns_main_index, (unsigned long)prewrite->task);
	relation = main ? rns_relation_find(main, chain) : NULL;
	if (!main || main->task != prewrite->task || main->has_pending ||
	    main->ipc_busy || !relation || !(relation->roles & RNS_TASK_BOUND) ||
	    !rns_request_equal(&main->last, &prewrite->tag) ||
	    !rns_request_equal(&relation->tag, &prewrite->tag))
		return -EAGAIN;
	return rns_chain_selector_check(chain, prewrite->tag.event_id);
}

/* Caller has allocated everything and manager READY is locked by M1. */
static int rns_tcc_prewrite_publish(void *arg)
{
	struct rns_prewrite *prewrite = arg;
	struct rns_chain *chain = prewrite->chain;
	unsigned long flags;
	int ret;

	spin_lock_irqsave(&rns_tcc_lock, flags);
	ret = rns_tcc_prewrite_check_locked(prewrite);
	if (!ret && chain->area->prewrites == U64_MAX)
		ret = -EOVERFLOW;
	if (!ret) {
		chain->area->prewrites++;
		list_add_tail(&prewrite->node, &chain->prewrite_list);
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return ret;
}

static int rns_tcc_prewrite_validate(void *arg)
{
	unsigned long flags;
	int ret;

	spin_lock_irqsave(&rns_tcc_lock, flags);
	ret = rns_tcc_prewrite_check_locked(arg);
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return ret;
}

int rns_tcc_prewrite_validate_current(struct file *file,
				      const struct rns_seed_value *tag)
{
	struct rns_prewrite snapshot = {};
	struct rns_chain *chain;
	int ret;

	if (!tag || !tag->handle)
		return -EINVAL;
	ret = rns_request_live(current, tag);
	if (ret)
		return ret;
	chain = rns_tcc_resolve(tag);
	if (IS_ERR_OR_NULL(chain))
		return chain ? PTR_ERR(chain) : -EAGAIN;
	snapshot.chain = chain;
	snapshot.task = current;
	snapshot.file = file;
	snapshot.tag = *tag;
	ret = rns_manager_prewrite_admit(tag->manager_generation,
					 rns_tcc_prewrite_validate, &snapshot);
	rns_chain_put(chain);
	return ret;
}

/* Snapshot a confirmed tag; event 0 is resolved at capture time. */
int rns_tcc_prewrite_current_tag(struct rns_seed_value *tag)
{
	struct rns_main *main;
	unsigned long flags;
	int ret = 0;

	if (!tag)
		return -EINVAL;
	memset(tag, 0, sizeof(*tag));
	spin_lock_irqsave(&rns_tcc_lock, flags);
	main = xa_load(&rns_main_index, (unsigned long)current);
	if (main && main->task == current && !main->has_pending &&
	    !main->ipc_busy && main->last.handle) {
		*tag = main->last;
		ret = 1;
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return ret;
}

struct rns_prewrite *rns_tcc_prewrite_current_file(struct file *file,
						   struct rns_seed_value *tag)
{
	int present;

	if (!file || !tag)
		return ERR_PTR(-EINVAL);
	present = rns_tcc_prewrite_current_tag(tag);
	if (present < 0)
		return ERR_PTR(present);
	if (present) {
		struct rns_chain *chain = rns_tcc_resolve(tag);
		bool excluded = false;
		int ret;

		if (IS_ERR_OR_NULL(chain))
			return ERR_CAST(chain);
		ret = rns_cr_capture_excluded_snapshot(chain, tag->event_id,
						       &file->f_path,
						       GFP_ATOMIC, &excluded);
		rns_chain_put(chain);
		if (ret)
			return ERR_PTR(ret);
		if (excluded)
			return NULL;
		return rns_tcc_prewrite_begin(tag, file);
	}
	return NULL;
}

struct rns_prewrite *rns_tcc_prewrite_begin(const struct rns_seed_value *tag,
					    struct file *file)
{
	struct rns_prewrite *prewrite;
	struct rns_chain *chain;
	int ret;

	if (!tag || !tag->handle || !file)
		return ERR_PTR(-EINVAL);
	ret = rns_request_live(current, tag);
	if (ret)
		return ERR_PTR(ret);
	if (!rns_manager_can_modify())
		return ERR_PTR(-EAGAIN);
	chain = rns_tcc_resolve(tag);
	if (IS_ERR(chain))
		return ERR_CAST(chain);
	if (!chain)
		return NULL;
	prewrite = rns_tcc_alloc(sizeof(*prewrite), GFP_ATOMIC);
	if (!prewrite) {
		rns_chain_put(chain);
		return ERR_PTR(-ENOMEM);
	}
	if (!try_module_get(THIS_MODULE)) {
		rns_tcc_free(prewrite);
		rns_chain_put(chain);
		return ERR_PTR(-ENODEV);
	}
	prewrite->chain = chain;
	prewrite->task = current;
	get_task_struct(current);
	/* The surrounding native vfs_write owns the file until its paired exit. */
	prewrite->file = file;
	prewrite->tag = *tag;
	INIT_LIST_HEAD(&prewrite->node);
	ret = rns_manager_prewrite_admit(tag->manager_generation,
					 rns_tcc_prewrite_publish, prewrite);
	/* Publication while READY was locked is the single acceptance point. */
	if (ret) {
		put_task_struct(prewrite->task);
		module_put(THIS_MODULE);
		rns_tcc_free(prewrite);
		rns_chain_put(chain);
		return ERR_PTR(ret);
	}
	return prewrite;
}

/* CANCEL keeps admission closed while all histories are reopened. */
int rns_tcc_prewrite_cancel_begin(struct rns_area *area)
{
	unsigned long flags;
	int ret;

	if (!area)
		return -EINVAL;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	ret = area->retired ? -ESRCH :
	      !area->gate.frozen || !area->prewrite_stopping ||
			      area->prewrite_canceling ?
			      -EINVAL :
			      0;
	if (!ret) {
		area->prewrite_canceling = true;
		area->prewrite_stopping = false;
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return ret;
}

void rns_tcc_prewrite_cancel_end(struct rns_area *area, bool success)
{
	unsigned long flags;

	if (!area)
		return;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (area->prewrite_canceling) {
		if (!success && area->gate.frozen && !area->retired)
			area->prewrite_stopping = true;
		area->prewrite_canceling = false;
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	wake_up_all(&area->gate.wait);
}

static bool rns_prewrite_cancel_busy(struct rns_prewrite *prewrite)
{
	unsigned long flags;
	bool busy;

	spin_lock_irqsave(&rns_tcc_lock, flags);
	busy = prewrite->chain->area->prewrite_canceling;
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return busy;
}

static bool rns_prewrite_delete_busy(struct rns_prewrite *prewrite)
{
	unsigned long flags;
	bool busy;

	spin_lock_irqsave(&rns_tcc_lock, flags);
	busy = prewrite->chain->area->delete_busy;
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return busy;
}

/* Zero = promoted, one = DEL revoked, negative errno = do not write. */
int rns_tcc_prewrite_promote(struct rns_prewrite *prewrite, struct file *file)
{
	struct rns_chain *chain;
	unsigned long flags;
	int ret;

	if (IS_ERR_OR_NULL(prewrite))
		return -EINVAL;
	if (prewrite->task != current || prewrite->file != file)
		return -EPERM;
	chain = prewrite->chain;

retry:
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (chain->area->prewrite_canceling) {
		spin_unlock_irqrestore(&rns_tcc_lock, flags);
		ret = wait_event_interruptible(chain->area->gate.wait,
					       !rns_prewrite_cancel_busy(prewrite));
		if (ret)
			return ret;
		goto retry;
	}
	if (chain->area->delete_busy) {
		spin_unlock_irqrestore(&rns_tcc_lock, flags);
		ret = wait_event_interruptible(chain->area->gate.wait,
					       !rns_prewrite_delete_busy(prewrite));
		if (ret)
			return ret;
		goto retry;
	}
	if (prewrite->revoked) {
		ret = 1;
	} else if (prewrite->promoted) {
		ret = -EALREADY;
	} else if (!chain->handle || chain->retired || chain->area->retired) {
		ret = -ESRCH;
	} else if (chain->area->deleting || chain->area->loader ||
		   chain->gate.frozen ||
		   (chain->area->gate.frozen && !chain->area->prewrite_stopping)) {
		ret = -EAGAIN;
	} else if (chain->gate.inflight == U64_MAX ||
		   chain->area->gate.inflight == U64_MAX) {
		ret = -EOVERFLOW;
	} else {
		chain->gate.inflight++;
		chain->area->gate.inflight++;
		prewrite->promoted = true;
		ret = 0;
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return ret;
}

/* The returned chain is borrowed until this reservation is finished. */
struct rns_chain *rns_tcc_prewrite_chain(struct rns_prewrite *prewrite)
{
	return IS_ERR_OR_NULL(prewrite) ? NULL : prewrite->chain;
}

int rns_tcc_prewrite_selector(struct rns_prewrite *prewrite, u64 *selector)
{
	if (IS_ERR_OR_NULL(prewrite) || !selector)
		return -EINVAL;
	*selector = prewrite->tag.event_id;
	return 0;
}

static int rns_tcc_prewrite_release(struct rns_prewrite *prewrite, bool abandon)
{
	struct rns_chain *chain;
	struct rns_area *area;
	unsigned long flags;
	int result = 0, ret;

	if (IS_ERR_OR_NULL(prewrite))
		return -EINVAL;
	if (abandon && prewrite->task != current)
		return -EPERM;
	chain = prewrite->chain;
	area = chain->area;
retry:
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (abandon && area->delete_busy) {
		spin_unlock_irqrestore(&rns_tcc_lock, flags);
		ret = wait_event_interruptible(area->gate.wait,
					       !rns_prewrite_delete_busy(prewrite));
		if (ret)
			return ret;
		goto retry;
	}
	if (!area->prewrites || list_empty(&prewrite->node)) {
		spin_unlock_irqrestore(&rns_tcc_lock, flags);
		return -EIO;
	}
	if (abandon && prewrite->revoked)
		result = 1;
	if (prewrite->promoted)
		rns_gate_exit_locked(chain);
	list_del_init(&prewrite->node);
	area->prewrites--;
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	wake_up_all(&chain->gate.wait);
	wake_up_all(&area->gate.wait);
	put_task_struct(prewrite->task);
	rns_tcc_free(prewrite);
	rns_chain_put(chain);
	module_put(THIS_MODULE);
	return result;
}

/* Sleepable: DEL outcome and lease removal share the TCC linearization. */
int rns_tcc_prewrite_abandon(struct rns_prewrite *prewrite)
{
	return rns_tcc_prewrite_release(prewrite, true);
}

int rns_tcc_prewrite_finish(struct rns_prewrite *prewrite)
{
	return rns_tcc_prewrite_release(prewrite, false);
}

/* STOP must wait for this count and normal producers before sealing history. */
int rns_tcc_prewrite_count(struct rns_area *area, u64 *count)
{
	unsigned long flags;

	if (!area || !count)
		return -EINVAL;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	*count = area->prewrites;
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return 0;
}

bool rns_gate_deny(struct rns_chain *chain)
{
	unsigned long flags;
	bool denied;

	spin_lock_irqsave(&rns_tcc_lock, flags);
	denied = !chain || !chain->handle || chain->retired || chain->area->retired ||
		chain->area->loader ||
		((chain->gate.frozen || chain->area->gate.frozen) &&
		 !rns_replayer_matches_locked(chain));
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return denied;
}

/**
 * rns_fork_wait_status - inspect a held scope without admitting a new producer
 * @chain: held original chain
 * Return: Zero when open, -EAGAIN while reversibly frozen, -ESHUTDOWN after
 * a saved STOP, or -ESRCH after retirement.
 */
static int rns_fork_wait_status(struct rns_chain *chain)
{
	unsigned long flags;
	int ret;

	spin_lock_irqsave(&rns_tcc_lock, flags);
	ret = chain->retired || chain->area->retired ? -ESRCH :
		chain->area->prewrite_stop_saved ? -ESHUTDOWN :
		chain->gate.frozen || chain->area->gate.frozen ? -EAGAIN : 0;
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return ret;
}

int rns_tcc_fork_wait(const struct rns_seed_value *tag)
{
	struct rns_chain *chain = rns_tcc_resolve(tag);
	int ret;

	if (IS_ERR_OR_NULL(chain))
		return PTR_ERR_OR_ZERO(chain);
	while ((ret = rns_fork_wait_status(chain)) == -EAGAIN) {
		/* Let native syscall return process completions needed by drain.
		 * ERESTARTSYS then retries creation without exposing gate EAGAIN.
		 */
		if (task_work_pending(current)) {
			ret = -ERESTARTSYS;
			break;
		}
		ret = wait_event_interruptible_timeout(chain->area->gate.wait,
						       rns_fork_wait_status(chain) != -EAGAIN ||
						       task_work_pending(current),
						       msecs_to_jiffies(100));
		if (ret < 0)
			break;
	}
	rns_chain_put(chain);
	return ret;
}

struct rns_fork_reservation *
rns_tcc_fork_prepare(struct task_struct *child, const struct rns_seed_value *tag)
{
	struct rns_fork_reservation *reservation;
	struct rns_relation *relation;
	struct rns_main *main;
	struct rns_chain *chain;
	struct rns_seed_value snapshot;
	unsigned long flags;
	int ret;

	if (!child || child == current || !tag)
		return ERR_PTR(-EINVAL);
	snapshot = *tag;
	if (!snapshot.handle)
		return ERR_PTR(-EINVAL);
	ret = rns_request_live(current, &snapshot);
	if (ret)
		return ERR_PTR(ret);
	chain = rns_tcc_resolve(&snapshot);
	if (IS_ERR_OR_NULL(chain))
		return ERR_CAST(chain);
	reservation = rns_tcc_alloc(sizeof(*reservation), GFP_ATOMIC);
	if (!reservation) {
		ret = -ENOMEM;
		goto put_chain;
	}
	reservation->candidate = rns_main_alloc_flags(NULL, GFP_ATOMIC);
	if (IS_ERR(reservation->candidate)) {
		ret = PTR_ERR(reservation->candidate);
		goto free_reservation;
	}
	reservation->key = (unsigned long)child;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	ret = -ESRCH;
	if (!chain->handle || chain->retired || chain->area->retired)
		goto unlock;
	/* de_thread() may change start_time while preserving this exact task. */
	main = xa_load(&rns_main_index, (unsigned long)current);
	ret = -EAGAIN;
	if (!main || main->task != current || main->has_pending || main->ipc_busy ||
	    !rns_request_equal(&main->last, &snapshot))
		goto unlock;
	relation = rns_relation_find(main, chain);
	if (!relation || !(relation->roles & RNS_TASK_BOUND) ||
	    !rns_request_equal(&relation->tag, &snapshot))
		goto unlock;
	ret = -ERESTARTSYS;
	if (chain->gate.frozen || chain->area->gate.frozen)
		goto unlock;
	ret = rns_chain_selector_check(chain, snapshot.event_id);
	if (ret)
		goto unlock;
	if (!snapshot.event_id)
		snapshot.event_id = rns_cr_chain_current(chain);
	ret = -ENOENT;
	if (!snapshot.event_id)
		goto unlock;
	ret = -EOVERFLOW;
	if (chain->pending_forks == U64_MAX || chain->area->task_users == U64_MAX)
		goto unlock;
	ret = rns_gate_enter_locked(chain);
	if (ret)
		goto unlock;
	/* A reserved NULL slot is invisible to readers and rejects duplicates. */
	ret = xa_insert(&rns_main_index, reservation->key, NULL, GFP_ATOMIC);
	if (ret) {
		rns_gate_exit_locked(chain);
		goto unlock;
	}
	chain->pending_forks++;
	chain->area->task_users++;
	reservation->chain = chain;
	reservation->tag = snapshot;
unlock:
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	if (!ret)
		return reservation;
	rns_main_put(reservation->candidate);
free_reservation:
	rns_tcc_free(reservation);
put_chain:
	rns_chain_put(chain);
	return ERR_PTR(ret);
}

int rns_tcc_fork_commit(struct rns_fork_reservation *reservation,
			struct task_struct *child, struct rns_seed_value *tag)
{
	struct rns_main *main;
	struct rns_relation *relation;
	struct rns_seed_value snapshot;
	unsigned long flags;
	void *previous;
	int ret;

	if (tag)
		memset(tag, 0, sizeof(*tag));
	if (!reservation || !child || !tag ||
	    (unsigned long)child != reservation->key)
		return -EINVAL;
	snapshot = reservation->tag;
	snapshot.task_start_time = child->start_time;
	snapshot.tgid = task_tgid_nr(child);
	ret = rns_request_validate(child, &snapshot);
	if (ret)
		return ret;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	main = reservation->candidate;
	ret = -EALREADY;
	if (!main)
		goto unlock;
	/* The reserved slot makes this replacement allocation-free. */
	main->task = get_task_struct(child);
	previous = xa_store(&rns_main_index, reservation->key, main, GFP_NOWAIT);
	if (IS_ERR(previous)) {
		main->task = NULL;
		ret = PTR_ERR(previous);
		spin_unlock_irqrestore(&rns_tcc_lock, flags);
		put_task_struct(child);
		return ret;
	}
	main->indexed = true;
	relation = main->prepared;
	rns_relation_publish(main, reservation->chain, relation);
	relation->roles = RNS_TASK_BOUND | RNS_TASK_FIXED_KILL;
	relation->tag = snapshot;
	relation->kill_event_id = snapshot.event_id;
	rns_revoked_clear(main);
	main->last = snapshot;
	main->prepared = NULL;
	reservation->candidate = NULL;
	*tag = snapshot;
	ret = 0;
unlock:
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return ret;
}

void rns_tcc_fork_release(struct rns_fork_reservation *reservation)
{
	struct rns_chain *chain;
	unsigned long flags;

	if (!reservation)
		return;
	chain = reservation->chain;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (reservation->candidate) {
		xa_release(&rns_main_index, reservation->key);
		chain->area->task_users--;
	}
	chain->pending_forks--;
	rns_gate_exit_locked(chain);
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	wake_up_all(&chain->gate.wait);
	wake_up_all(&chain->area->gate.wait);
	rns_main_put(reservation->candidate);
	rns_chain_put(chain);
	rns_tcc_free(reservation);
}

/**
 * rns_ipc_admit - reserve a publication in both the gate and snapshot domains
 * @chain: selected published chain under the TCC lock
 * Return: Zero or admission error; a failed call changes no counters.
 */
static int rns_ipc_admit(struct rns_chain *chain)
{
	int ret;

	if (chain->gate.frozen || chain->area->gate.frozen)
		return -EAGAIN;
	if (chain->pending_ipc == U64_MAX)
		return -EOVERFLOW;
	ret = rns_gate_enter_locked(chain);
	if (!ret) {
		chain->pending_ipc++;
		refcount_inc(&chain->refs);
	}
	return ret;
}

/**
 * rns_ipc_binding - verify the peer snapshot before changing any effective role
 * @main: indexed peer or NULL
 * @expected: coherent old BPF tag, zero for a never-bound task
 * @previous: borrowed outgoing chain, set only on success
 * Context: TCC lock held. Explicit requests and other publishers take priority.
 * Return: Zero or -EAGAIN for a changed or unpublished binding.
 */
static int rns_ipc_binding(struct rns_main *main,
			   const struct rns_seed_value *expected,
			   struct rns_chain **previous)
{
	struct rns_relation *relation;

	*previous = NULL;
	if (!main)
		return expected->handle ? -EAGAIN : 0;
	if (main->has_pending || main->ipc_busy ||
	    ((main->last.handle || expected->handle) &&
	     (expected->handle || hlist_unhashed(&main->deleted_tag)) &&
	     !rns_request_equal(&main->last, expected)))
		return -EAGAIN;
	list_for_each_entry(relation, &main->relations, task_node) {
		if (!(relation->roles & RNS_TASK_BOUND))
			continue;
		if (!rns_request_equal(&relation->tag, expected))
			return -EAGAIN;
		*previous = relation->chain;
		return 0;
	}
	return expected->handle && hlist_unhashed(&main->deleted_tag) ? -EAGAIN : 0;
}

/**
 * rns_ipc_user_allowed - keep automatic propagation in the Agent's user domain
 * @chain: retained source chain, with its activation-time Agent identity
 * @peer: held native listener task
 * Context: Atomic. The TCC metadata lock protects the Agent snapshot.
 * Return: True for the same effective UID, or a privileged root Agent chain.
 */
static bool rns_ipc_user_allowed(const struct rns_chain *chain,
				 struct task_struct *peer)
{
	const struct cred *cred;
	bool allowed;

	if (chain->ipc_root)
		return true;
	if (!uid_eq(current_euid(), chain->ipc_uid))
		return false;
	cred = get_task_cred(peer);
	allowed = uid_eq(cred->euid, chain->ipc_uid);
	put_cred(cred);
	return allowed;
}

int rns_tcc_ipc_allowed(struct task_struct *peer,
			const struct rns_seed_value *source)
{
	struct rns_chain *chain;
	struct rns_main *caller;
	struct rns_relation *relation;
	unsigned long flags;
	int ret;

	if (!peer || !source)
		return -EINVAL;
	ret = rns_request_live(current, source);
	if (ret || !source->handle)
		return ret ?: -EINVAL;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	chain = idr_find(&rns_chain_ids, source->handle);
	caller = xa_load(&rns_main_index, (unsigned long)current);
	ret = -ESRCH;
	if (chain && chain->generation == source->chain_generation &&
	    !chain->retired && !chain->area->retired) {
		ret = -EAGAIN;
		if (caller && !caller->has_pending && !caller->ipc_busy &&
		    rns_request_equal(&caller->last, source)) {
			relation = rns_relation_find(caller, chain);
			if (relation && (relation->roles & RNS_TASK_BOUND) &&
			    rns_request_equal(&relation->tag, source))
				ret = rns_ipc_user_allowed(chain, peer);
		}
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return ret == -ESRCH && rns_tcc_tag_revoked(source) ? 0 : ret;
}

struct rns_ipc_publication *
rns_tcc_ipc_begin(struct task_struct *peer, const struct rns_seed_value *source,
		  const struct rns_seed_value *expected, struct rns_seed_value *tag)
{
	struct rns_ipc_publication *publication;
	struct rns_main *candidate, *main, *caller;
	struct rns_relation *target, *relation, *next;
	struct rns_chain *chain, *previous;
	struct rns_seed_value value;
	unsigned long flags;
	bool inserted, skipped = false;
	int ret;

	if (!peer || peer == current || !source || !expected || !tag)
		return ERR_PTR(-EINVAL);
	value = *source;
	memset(tag, 0, sizeof(*tag));
	/* Confirmed tags are checked against their held task's index below. */
	ret = rns_request_live(current, &value);
	if (ret || !value.handle)
		return ERR_PTR(ret ? ret : -EINVAL);
	ret = rns_tcc_ipc_allowed(peer, &value);
	if (ret <= 0)
		return ret == -ESRCH && rns_tcc_tag_revoked(&value) ? NULL :
			ret ? ERR_PTR(ret) : NULL;
	if (expected->manager_generation || expected->handle) {
		ret = rns_request_live(peer, expected);
		if (ret)
			return ERR_PTR(ret);
	}
	publication = rns_tcc_alloc(sizeof(*publication), GFP_ATOMIC);
	if (!publication)
		return ERR_PTR(-ENOMEM);
	candidate = rns_main_alloc_flags(peer, GFP_ATOMIC);
	if (IS_ERR(candidate)) {
		ret = PTR_ERR(candidate);
		goto free_publication;
	}
	spin_lock_irqsave(&rns_tcc_lock, flags);
	caller = xa_load(&rns_main_index, (unsigned long)current);
	ret = -EAGAIN;
	if (!caller || caller->has_pending || caller->ipc_busy ||
	    !rns_request_equal(&caller->last, &value))
		goto unlock;
	chain = idr_find(&rns_chain_ids, value.handle);
	ret = -ESRCH;
	if (!chain || chain->generation != value.chain_generation ||
	    chain->retired || chain->area->retired)
		goto unlock;
	if (!rns_ipc_user_allowed(chain, peer)) {
		skipped = true;
		ret = 0;
		goto unlock;
	}
	target = rns_relation_find(caller, chain);
	ret = -EAGAIN;
	if (!target || !(target->roles & RNS_TASK_BOUND) ||
	    !rns_request_equal(&target->tag, &value))
		goto unlock;
	ret = rns_chain_selector_check(chain, value.event_id);
	if (ret)
		goto unlock;
	if (!value.event_id)
		value.event_id = rns_cr_chain_current(chain);
	ret = -ENOENT;
	if (!value.event_id)
		goto unlock;
	main = xa_load(&rns_main_index, (unsigned long)peer);
	ret = rns_ipc_binding(main, expected, &previous);
	if (ret)
		goto unlock;
	ret = rns_ipc_admit(chain);
	if (ret)
		goto unlock;
	publication->chain = chain;
	if (previous && previous != chain) {
		ret = rns_ipc_admit(previous);
		if (ret)
			goto unlock;
		publication->previous = previous;
	}
	ret = rns_main_index_prepare(candidate, &main, &inserted);
	if (ret)
		goto unlock;
	/* An exiting peer either observes this index or fails this recheck. */
	smp_mb();
	ret = -ESRCH;
	if (READ_ONCE(peer->flags) & PF_EXITING)
		goto undo_index;
	target = rns_relation_find(main, chain);
	if (!target) {
		target = candidate->prepared;
		ret = rns_relation_link(main, chain, target);
		if (ret)
			goto undo_index;
		candidate->prepared = NULL;
	}
	value.task_start_time = peer->start_time;
	value.tgid = task_tgid_nr(peer);
	target->roles &= ~RNS_TASK_FIXED_KILL;
	target->kill_event_id = 0;
	target->roles |= RNS_TASK_BOUND | RNS_TASK_EXT;
	target->tag = value;
	rns_revoked_clear(main);
	main->last = value;
	main->ipc_busy = true;
	refcount_inc(&main->refs);
	publication->main = main;
	list_for_each_entry_safe(relation, next, &main->relations, task_node)
		if (relation != target)
			rns_relation_clear(relation, RNS_TASK_BOUND | RNS_TASK_FIXED_KILL);
	if (inserted)
		candidate = NULL;
	*tag = value;
	ret = 0;
	goto unlock;
undo_index:
	if (inserted) {
		xa_erase(&rns_main_index, (unsigned long)peer);
		main->indexed = false;
	}
unlock:
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	rns_main_put(candidate);
	if (!ret && !skipped)
		return publication;
	rns_tcc_ipc_end(publication);
	if (skipped)
		return NULL;
	return ret == -ESRCH && rns_tcc_tag_revoked(&value) ? NULL : ERR_PTR(ret);
free_publication:
	rns_tcc_free(publication);
	return ERR_PTR(ret);
}

/**
 * rns_ipc_finish_chain - release one acquired publication domain
 * @chain: held domain, or NULL when no admission was acquired
 * Context: TCC lock not held; publication remains exclusively owned.
 */
static void rns_ipc_finish_chain(struct rns_chain *chain)
{
	unsigned long flags;

	if (!chain)
		return;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	chain->pending_ipc--;
	rns_gate_exit_locked(chain);
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	wake_up_all(&chain->gate.wait);
	wake_up_all(&chain->area->gate.wait);
	rns_chain_put(chain);
}

void rns_tcc_ipc_end(struct rns_ipc_publication *publication)
{
	unsigned long flags;

	if (!publication)
		return;
	if (publication->main) {
		spin_lock_irqsave(&rns_tcc_lock, flags);
		publication->main->ipc_busy = false;
		spin_unlock_irqrestore(&rns_tcc_lock, flags);
		rns_main_put(publication->main);
	}
	rns_ipc_finish_chain(publication->previous);
	rns_ipc_finish_chain(publication->chain);
	rns_tcc_free(publication);
}

int rns_replayer_enter(struct rns_area *area, struct rns_chain *chain)
{
	struct rns_replayer_context *context;
	unsigned long flags;
	int ret;

	if (!area || (chain && chain->area != area))
		return -EINVAL;
	context = rns_tcc_alloc(sizeof(*context), GFP_KERNEL);
	if (!context)
		return -ENOMEM;
	INIT_RCU_WORK(&context->release, rns_replayer_release);
	ret = xa_reserve(&rns_replayers, (unsigned long)current, GFP_KERNEL);
	if (ret)
		goto out;
	if (!try_module_get(THIS_MODULE)) {
		ret = -ENODEV;
		goto out_reservation;
	}
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (!area->aid || area->retired || area->deleting ||
	    (chain && (!chain->handle || chain->retired)) ||
	    current->flags & PF_EXITING) {
		ret = -ESRCH;
	} else if (area->replayer || xa_load(&rns_replayers,
					   (unsigned long)current)) {
		ret = -EBUSY;
	} else if (!(chain ? chain->gate.frozen : area->gate.frozen)) {
		ret = -EINVAL;
	} else {
		context->task = get_task_struct(current);
		context->area = area;
		context->chain = chain;
		ret = xa_err(xa_store(&rns_replayers, (unsigned long)current,
				      context, GFP_NOWAIT));
		if (!ret) {
			refcount_inc(&area->refs);
			if (chain)
				refcount_inc(&chain->refs);
			WRITE_ONCE(area->replayer, current);
		}
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	if (!ret)
		return 0;
	if (context->task)
		put_task_struct(context->task);
	module_put(THIS_MODULE);
out_reservation:
	xa_release(&rns_replayers, (unsigned long)current);
out:
	rns_tcc_free(context);
	return ret;
}

/**
 * rns_replayer_remove_locked - detach the sole indexed cleanup ownership
 * @task: exact executor identity
 * @area: expected scope, or NULL for native task-exit cleanup
 *
 * Return: Removed context or NULL, with references retained for deferred work.
 */
static struct rns_replayer_context *
rns_replayer_remove_locked(struct task_struct *task, struct rns_area *area)
{
	struct rns_replayer_context *context;

	context = xa_load(&rns_replayers, (unsigned long)task);
	if (!context || (area && context->area != area))
		return NULL;
	xa_erase(&rns_replayers, (unsigned long)task);
	WRITE_ONCE(context->area->replayer, NULL);
	return context;
}

int rns_replayer_leave(struct rns_area *area)
{
	struct rns_replayer_context *context = NULL;
	unsigned long flags;
	int ret = 0;

	if (!area)
		return -EINVAL;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (area->replayer && area->replayer != current)
		ret = -EPERM;
	else
		context = rns_replayer_remove_locked(current, area);
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	if (context)
		rns_defer(&context->release);
	return ret;
}

void rns_replayer_task_exit(struct task_struct *task)
{
	struct rns_replayer_context *context;
	unsigned long flags;

	if (!task)
		return;
	rcu_read_lock();
	if (!xa_load(&rns_replayers, (unsigned long)task)) {
		rcu_read_unlock();
		return;
	}
	spin_lock_irqsave(&rns_tcc_lock, flags);
	context = rns_replayer_remove_locked(task, NULL);
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	rcu_read_unlock();
	if (context)
		rns_defer(&context->release);
}

bool rns_task_is_replayer(void)
{
	struct rns_replayer_context *context;
	bool active;

	rcu_read_lock();
	context = xa_load(&rns_replayers, (unsigned long)current);
	active = context && READ_ONCE(context->area->replayer) == current;
	rcu_read_unlock();
	return active;
}

ktime_t rns_gate_deadline(void)
{
	return ktime_add_safe(ktime_get(), ns_to_ktime(RNS_GATE_WAIT_NS));
}

/**
 * rns_gate_status - observe the selected completion domain under metadata lock
 * @area: retained parent
 * @chain: retained child, or NULL
 *
 * Return: Zero, -EINPROGRESS, or -ESRCH for retirement.
 */
static int rns_gate_status(struct rns_area *area, struct rns_chain *chain,
			   bool drain_prewrites)
{
	unsigned long flags;
	int ret = 0;

	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (area->retired || (chain && chain->retired))
		ret = -ESRCH;
	else if ((chain ? chain->gate.inflight : area->gate.inflight) ||
		 (drain_prewrites &&
		  (chain ? !list_empty(&chain->prewrite_list) : area->prewrites != 0)))
		ret = -EINPROGRESS;
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return ret;
}

/* STOP owns the frozen area; both populations must drain before sealing. */
static int rns_prewrite_stop_status(struct rns_area *area)
{
	unsigned long flags;
	int ret;

	spin_lock_irqsave(&rns_tcc_lock, flags);
	ret = area->retired				     ? -ESRCH :
	      !area->prewrite_stopping || !area->gate.frozen ? -EINVAL :
	      area->prewrites || area->gate.inflight	     ? -EINPROGRESS :
							       0;
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return ret;
}

int rns_tcc_prewrite_stop_wait(struct rns_area *area, ktime_t deadline)
{
	ktime_t remaining;
	int ret;

	if (!area)
		return -EINVAL;
	for (;;) {
		ret = rns_prewrite_stop_status(area);
		if (ret != -EINPROGRESS)
			return ret;
		remaining = ktime_sub(deadline, ktime_get());
		if (ktime_to_ns(remaining) <= 0) {
			ret = rns_prewrite_stop_status(area);
			return ret == -EINPROGRESS ? -ETIMEDOUT : ret;
		}
		wait_event_hrtimeout(area->gate.wait,
				     rns_prewrite_stop_status(area) !=
					     -EINPROGRESS,
				     remaining);
	}
}

static int rns_gate_wait_common(struct rns_area *area, struct rns_chain *chain,
				ktime_t deadline, bool drain_prewrites)
{
	ktime_t remaining;
	wait_queue_head_t *queue;
	int ret;

	if (!area || (chain && chain->area != area))
		return -EINVAL;
	queue = chain ? &chain->gate.wait : &area->gate.wait;
	deadline = min(deadline, rns_gate_deadline());
	for (;;) {
		ret = rns_gate_status(area, chain, drain_prewrites);
		if (ret != -EINPROGRESS)
			return ret;
		remaining = ktime_sub(deadline, ktime_get());
		if (ktime_to_ns(remaining) <= 0) {
			ret = rns_gate_status(area, chain, drain_prewrites);
			return ret == -EINPROGRESS ? -ETIMEDOUT : ret;
		}
		wait_event_hrtimeout(*queue,
				     rns_gate_status(area, chain, drain_prewrites) !=
					     -EINPROGRESS,
				     remaining);
	}
}

int rns_gate_wait(struct rns_area *area, struct rns_chain *chain,
		  ktime_t deadline)
{
	return rns_gate_wait_common(area, chain, deadline, false);
}

int rns_restore_gate_wait(struct rns_area *area, struct rns_chain *chain,
			  ktime_t deadline)
{
	return rns_gate_wait_common(area, chain, deadline, true);
}

bool rns_tcc_has_active_sessions(void)
{
	struct rns_chain *chain;
	unsigned long flags, id, previous;
	bool active = false;

	spin_lock_irqsave(&rns_tcc_lock, flags);
	idr_for_each_entry_ul(&rns_chain_ids, chain, previous, id) {
		if (chain->main) {
			active = true;
			break;
		}
	}
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return active;
}

int rns_tcc_area_fill_chains(struct rns_area *area, struct rns_chain **out,
			     size_t capacity, struct rns_chain_count *count)
{
	struct rns_chain *chain;
	unsigned long flags;
	int pass, ret = 0;

	if (!count)
		return -EINVAL;
	*count = (struct rns_chain_count){};
	if (!area || (capacity && !out))
		return -EINVAL;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (area->retired) {
		ret = -ESRCH;
		goto unlock;
	}
	for (pass = 0; pass < 2; pass++) {
		list_for_each_entry(chain, &area->chains, siblings) {
			bool active = !!chain->main;

			if (active != !pass)
				continue;
			count->total++;
			count->active += active;
			if (count->filled == capacity)
				continue;
			refcount_inc(&chain->refs);
			out[count->filled++] = chain;
		}
	}
	if (capacity && count->filled < count->total)
		ret = -ENOSPC;
unlock:
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return ret;
}

void rns_tcc_snapshot_put(struct rns_chain **out, size_t filled)
{
	size_t i;

	for (i = 0; i < filled; i++) {
		rns_chain_put(out[i]);
		out[i] = NULL;
	}
}

int rns_tcc_init(void)
{
	if (rns_gc_wq)
		return -EALREADY;
	rns_gc_wq = alloc_workqueue("rns_tcc", WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	return rns_gc_wq ? 0 : -ENOMEM;
}

kuid_t rns_area_owner(const struct rns_area *area)
{
	return area->owner;
}

struct rns_policy *rns_area_policy(const struct rns_area *area)
{
	return area->policy;
}

int rns_area_prepare_storage(struct rns_area *area)
{
	struct rns_persist_area *store;

	if (!area || !area->policy)
		return -EINVAL;
	if (area->aid || area->storage)
		return -EALREADY;
	store = rns_persist_area_alloc(area->policy->storage, area->area_id, area->owner);
	if (IS_ERR(store))
		return PTR_ERR(store);
	area->storage = store;
	return 0;
}

struct rns_persist_area *rns_area_storage(const struct rns_area *area)
{
	return area->storage;
}

struct file *rns_area_workspace(const struct rns_area *area)
{
	return area->workspace;
}

struct rns_area *rns_chain_area(const struct rns_chain *chain)
{
	return chain->area;
}

u64 rns_chain_id(const struct rns_chain *chain)
{
	return chain->chain_id;
}

bool rns_chain_retired(const struct rns_chain *chain)
{
	return READ_ONCE(chain->retired);
}

bool rns_chain_exit_cleanup_pending(const struct rns_chain *chain)
{
	return READ_ONCE(chain->exit_cleanup);
}

/**
 * struct rns_kill_group - one stable held process identity and retained progress
 * @leader: borrowed independently held leader in the registered snapshot
 * @start: immutable identity of the held original leader
 * @report: initialized process report captured before signaling
 * @pid: owned stable process PID identity for later namespace projection
 * @protected: current executor or one of its actual ancestors
 * @sent: native signal submission succeeded during this plan, never reset
 * @selected: this plan must wait for and, if needed, stop this group
 * @wanted: temporary selection classification for a held registration
 * @other: temporary classification for an unselected held registration
 */
struct rns_kill_group {
	struct task_struct *leader;
	u64 start;
	struct rns_task_entry report;
	struct pid *pid;
	bool protected, sent, selected, wanted, other;
};

/**
 * struct rns_kill_plan - retained termination snapshot and submission progress
 * @area: caller-retained selected parent
 * @scope: caller-retained selected chain, or NULL for area scope
 * @chains: caller-retained complete selected array
 * @count: number of selected chains
 * @items: independently held task and registration identities
 * @groups: unique process identities and progress, borrowing leaders from items
 * @members: initialized owned item entries
 * @group_count: initialized group entries with owned PID references
 * @items_bytes: charged task snapshot allocation
 * @groups_bytes: charged process allocation
 * @signal_members: prepared scratch reused by synchronous group submission
 * @signal_bytes: original scratch allocation charge
 * @filtered: explicit selection has been applied, preserving prior progress
 */
struct rns_kill_plan {
	struct rns_area *area;
	struct rns_chain *scope;
	struct rns_chain *const *chains;
	size_t count;
	struct rns_registered_task *items;
	struct rns_kill_group *groups;
	struct task_struct **signal_members;
	size_t members, group_count, items_bytes, groups_bytes, signal_bytes;
	bool filtered;
};

/**
 * rns_kill_scope - validate the complete selected set under metadata lock
 * @area: held parent
 * @scope: selected child or NULL
 * @chains: held selected set
 * @count: actual selected count
 * @retained: allow already retired empty chains in an existing fixed snapshot
 *
 * Return: Zero or the first malformed, retired, unfrozen or incomplete error.
 */
static int rns_kill_scope(struct rns_area *area, struct rns_chain *scope,
			  struct rns_chain *const *chains, size_t count, bool retained)
{
	struct rns_chain *chain;
	unsigned long flags;
	size_t i, j, observed = 0;
	int ret = 0;

	if (!area || (count && !chains) || (scope && scope->area != area))
		return -EINVAL;
	spin_lock_irqsave(&rns_tcc_lock, flags);
	if (area->deleting) {
		ret = -EBUSY;
		goto out;
	}
	if (!area->aid || area->retired || (scope && scope->retired)) {
		ret = -ESRCH;
		goto out;
	}
	if (!(scope ? scope->gate.frozen || area->gate.frozen : area->gate.frozen) ||
	    (scope && (count != 1 || chains[0] != scope))) {
		ret = -EINVAL;
		goto out;
	}
	for (i = 0; i < count; i++) {
		if (!chains[i] || chains[i]->area != area ||
		    (!retained && (!chains[i]->handle || chains[i]->retired))) {
			ret = -ESRCH;
			goto out;
		}
		for (j = 0; j < i; j++) {
			if (chains[j] == chains[i]) {
				ret = -EINVAL;
				goto out;
			}
		}
	}
	if (!scope) {
		list_for_each_entry(chain, &area->chains, siblings) {
			for (i = 0; i < count && chains[i] != chain; i++)
				;
			if (i == count) {
				ret = -EAGAIN;
				goto out;
			}
			observed++;
		}
		if (!retained && observed != count)
			ret = -EAGAIN;
	}
out:
	spin_unlock_irqrestore(&rns_tcc_lock, flags);
	return ret;
}

/**
 * rns_kill_protected - check the complete actual ancestry under RCU
 * @leader: held candidate group leader
 *
 * Return: True for the executor or any ancestor group, without numeric limits.
 */
static bool rns_kill_protected(struct task_struct *leader)
{
	struct task_struct *task = current, *parent;
	bool protected = false;

	rcu_read_lock();
	for (;;) {
		if (same_thread_group(task, leader)) {
			protected = true;
			break;
		}
		parent = rcu_dereference(task->real_parent);
		if (!parent || parent == task)
			break;
		task = parent;
	}
	rcu_read_unlock();
	return protected;
}

/**
 * rns_kill_group_done - observe all group members, including a dead leader
 * @leader: actual held leader
 *
 * OLK-6.6 kernel/fork.c __put_task_struct() drops tsk->signal only at the
 * final task put; kernel/exit.c __exit_signal() does not release that owner.
 * The snapshot's held leader therefore retains this native signal object.
 * The live counter reaches zero when all group members leave user execution;
 * selected operation and record owners are checked separately by the gate.
 * Return: True only after the native group's live count reached zero.
 */
static bool rns_kill_group_done(struct task_struct *leader)
{
	return !atomic_read(&leader->signal->live);
}

/**
 * rns_kill_members - reject live group members absent from the complete snapshot
 * @leader: held selected group leader
 * @items: held complete confirmed fixed-registration snapshot
 * @count: actual snapshot entries
 *
 * Context: Called after the actual tracing propagation barrier was established.
 * Return: Zero or -EBUSY; no signal is sent by membership inspection.
 */
static int rns_kill_members(struct task_struct *leader,
			    const struct rns_registered_task *items, size_t count)
{
	struct task_struct *task;
	size_t i;
	int ret = 0;

	rcu_read_lock();
	for_each_thread(leader, task) {
		if (READ_ONCE(task->flags) & PF_EXITING)
			continue;
		for (i = 0; i < count; i++)
			if (items[i].task == task && items[i].leader == leader &&
			    items[i].task_start == READ_ONCE(task->start_time))
				break;
		if (i == count) {
			ret = -EBUSY;
			break;
		}
	}
	rcu_read_unlock();
	return ret;
}

/**
 * rns_kill_groups_done - test every eligible group without a per-group deadline
 * @groups: complete stable group array
 * @count: initialized entries
 *
 * Return: True when all non-protected groups stopped their user execution.
 */
static bool rns_kill_groups_done(struct rns_kill_group *groups, size_t count)
{
	size_t i;

	for (i = 0; i < count; i++)
		if (groups[i].selected && !groups[i].protected &&
		    !rns_kill_group_done(groups[i].leader))
			return false;
	return true;
}

void rns_tcc_kill_put(struct rns_kill_plan *plan)
{
	size_t i;

	if (!plan)
		return;
	for (i = 0; i < plan->group_count; i++)
		put_pid(plan->groups[i].pid);
	rns_tcc_put_registered(plan->items, plan->members);
	rns_tcc_array_free(plan->signal_members, plan->signal_bytes);
	rns_tcc_array_free(plan->groups, plan->groups_bytes);
	rns_tcc_array_free(plan->items, plan->items_bytes);
	rns_tcc_free(plan);
	module_put(THIS_MODULE);
}

struct rns_kill_plan *
rns_tcc_kill_prepare(struct rns_area *area, struct rns_chain *scope,
		     struct rns_chain *const *chains, size_t count)
{
	struct rns_kill_plan *plan;
	struct rns_registered_task *item;
	struct rns_kill_group *group;
	size_t expected = 0, filled = 0, i, j;
	int ret;

	ret = rns_kill_scope(area, scope, chains, count, false);
	if (ret)
		return ERR_PTR(ret);
	ret = rns_tracing_scope_barrier(area, scope);
	if (ret)
		return ERR_PTR(ret);
	plan = rns_tcc_alloc(sizeof(*plan), GFP_KERNEL);
	if (!plan)
		return ERR_PTR(-ENOMEM);
	__module_get(THIS_MODULE);
	plan->area = area;
	plan->scope = scope;
	plan->chains = chains;
	plan->count = count;
	ret = rns_tcc_fill_registered(chains, count, NULL, 0, &filled, &expected);
	if (ret)
		goto out;
	if (expected) {
		plan->items = rns_tcc_array_alloc(expected, sizeof(*plan->items),
						  &plan->items_bytes);
		plan->groups = rns_tcc_array_alloc(expected, sizeof(*plan->groups),
						   &plan->groups_bytes);
		plan->signal_members = rns_tcc_array_alloc(expected,
							   sizeof(*plan->signal_members),
							   &plan->signal_bytes);
		if (!plan->items || !plan->groups || !plan->signal_members) {
			ret = -ENOMEM;
			goto out;
		}
		ret = rns_tcc_fill_registered(chains, count, plan->items, expected,
					      &plan->members, &expected);
		if (ret)
			goto out;
		if (plan->members != expected) {
			ret = -EAGAIN;
			goto out;
		}
	}
	for (i = 0; i < plan->members; i++) {
		item = &plan->items[i];
		if (!item->task || !item->leader ||
		    item->task_start != READ_ONCE(item->task->start_time) ||
		    item->leader_start != READ_ONCE(item->leader->start_time) ||
		    !same_thread_group(item->task, item->leader)) {
			ret = -ESTALE;
			goto out;
		}
		for (j = 0; j < plan->group_count; j++)
			if (plan->groups[j].leader == item->leader &&
			    plan->groups[j].start == item->leader_start)
				break;
		if (j < plan->group_count)
			continue;
		group = &plan->groups[plan->group_count++];
		group->leader = item->leader;
		group->start = item->leader_start;
		group->protected = rns_kill_protected(item->leader);
		group->selected = true;
		group->pid = get_task_pid(item->leader, PIDTYPE_TGID);
		group->report.event_id = item->event_id;
		get_task_comm(group->report.comm, item->leader);
		if (!group->protected && !rns_kill_group_done(item->leader) && !group->pid) {
			ret = -ESTALE;
			goto out;
		}
	}
	return plan;
out:
	rns_tcc_kill_put(plan);
	return ERR_PTR(ret);
}

bool rns_tcc_kill_has_event(struct rns_kill_plan *plan, u64 chain_id, u64 event_id)
{
	size_t i;

	for (i = 0; i < plan->members; i++)
		if (rns_chain_id(plan->items[i].chain) == chain_id &&
		    plan->items[i].event_id == event_id &&
		    !READ_ONCE(plan->items[i].task->exit_state) &&
		    !rns_kill_group_done(plan->items[i].leader))
			return true;
	return false;
}

int rns_tcc_kill_select(struct rns_kill_plan *plan, const bool *selected, size_t count)
{
	struct rns_registered_task *item;
	struct rns_kill_group *group;
	size_t i, j, k;

	if (!plan || !selected || count != plan->count)
		return -EINVAL;
	for (i = 0; i < plan->group_count; i++) {
		plan->groups[i].wanted = false;
		plan->groups[i].other = false;
	}
	for (i = 0; i < plan->members; i++) {
		item = &plan->items[i];
		if (READ_ONCE(item->task->exit_state))
			continue;
		for (j = 0; j < count && plan->chains[j] != item->chain; j++)
			;
		if (j == count)
			return -ESTALE;
		for (k = 0; k < plan->group_count &&
		     plan->groups[k].leader != item->leader; k++)
			;
		if (k == plan->group_count)
			return -ESTALE;
		group = &plan->groups[k];
		if (selected[j])
			group->wanted = true;
		else if (!(READ_ONCE(item->task->flags) & PF_EXITING))
			group->other = true;
	}
	for (i = 0; i < plan->group_count; i++) {
		group = &plan->groups[i];
		if (!group->protected && group->other &&
		    (group->wanted || (plan->filtered && group->selected)))
			return -EBUSY;
	}
	for (i = 0; i < plan->group_count; i++) {
		group = &plan->groups[i];
		group->selected = group->wanted || (plan->filtered && group->selected);
	}
	plan->filtered = true;
	return 0;
}

static int rns_tcc_kill_execute(struct rns_kill_plan *plan, ktime_t *deadline,
				bool begin_deadline)
{
	struct rns_kill_group *group;
	wait_queue_head_t *queue;
	ktime_t remaining;
	size_t i;
	int ret;

	if (!plan || !deadline)
		return -EINVAL;
	ret = rns_kill_scope(plan->area, plan->scope, plan->chains, plan->count, true);
	if (ret)
		return ret;
	ret = rns_tracing_scope_barrier(plan->area, plan->scope);
	if (ret)
		return ret;
	for (i = 0; i < plan->group_count; i++) {
		group = &plan->groups[i];
		if (group->start != READ_ONCE(group->leader->start_time))
			return -ESTALE;
		if (!group->selected || group->protected || rns_kill_group_done(group->leader))
			continue;
		/* A new continuation caller must not become its own termination target. */
		if (rns_kill_protected(group->leader))
			return -EBUSY;
		ret = rns_kill_members(group->leader, plan->items, plan->members);
		if (ret)
			return ret;
	}
	if (begin_deadline)
		*deadline = rns_gate_deadline();
	for (i = 0; i < plan->group_count; i++) {
		group = &plan->groups[i];
		if (!group->selected || group->protected || group->sent ||
		    rns_kill_group_done(group->leader))
			continue;
		ret = rns_tracing_kill_group(group->leader, plan->items, plan->members,
					     plan->signal_members, plan->members);
		if (ret) {
			if (ret == -ESRCH && rns_kill_group_done(group->leader))
				continue;
			return ret;
		}
		group->sent = true;
		if (!((i + 1) % 64))
			cond_resched();
	}
	queue = plan->scope ? &plan->scope->gate.wait : &plan->area->gate.wait;
	while (!rns_kill_groups_done(plan->groups, plan->group_count)) {
		remaining = ktime_sub(*deadline, ktime_get());
		if (ktime_to_ns(remaining) <= 0) {
			if (!rns_kill_groups_done(plan->groups, plan->group_count))
				return -ETIMEDOUT;
			break;
		}
		wait_event_hrtimeout(*queue,
				     rns_kill_groups_done(plan->groups, plan->group_count),
				     min(remaining, ms_to_ktime(20)));
	}
	return rns_restore_gate_wait(plan->area, plan->scope, *deadline);
}

int rns_tcc_kill_run(struct rns_kill_plan *plan)
{
	ktime_t deadline;

	return rns_tcc_kill_execute(plan, &deadline, true);
}

int rns_tcc_kill_run_begin(struct rns_kill_plan *plan, ktime_t *deadline)
{
	return rns_tcc_kill_execute(plan, deadline, true);
}

int rns_tcc_kill_run_until(struct rns_kill_plan *plan, ktime_t deadline)
{
	return rns_tcc_kill_execute(plan, &deadline, false);
}

size_t rns_tcc_kill_capacity(const struct rns_kill_plan *plan)
{
	return plan ? plan->group_count : 0;
}

int rns_tcc_kill_report_range(struct rns_kill_plan *plan, size_t offset,
			      struct rns_task_entry *out, size_t capacity,
			      size_t *filled, size_t *total)
{
	struct rns_kill_group *group;
	size_t i;

	if (!filled || !total)
		return -EINVAL;
	*filled = 0;
	*total = 0;
	if (!plan || (capacity && !out))
		return -EINVAL;
	for (i = 0; i < plan->group_count; i++) {
		group = &plan->groups[i];
		if (!group->sent || !rns_kill_group_done(group->leader))
			continue;
		if (*total >= offset && *filled < capacity) {
			out[*filled] = group->report;
			out[*filled].tgid = pid_vnr(group->pid);
			(*filled)++;
		}
		(*total)++;
	}
	return 0;
}

int rns_tcc_kill_report(struct rns_kill_plan *plan, struct rns_task_entry *out,
			size_t capacity, size_t *filled, size_t *total)
{
	return rns_tcc_kill_report_range(plan, 0, out, capacity, filled, total);
}

struct pid *rns_tcc_kill_report_pid(struct rns_kill_plan *plan, size_t offset)
{
	struct rns_kill_group *group;
	size_t i;

	if (!plan)
		return NULL;
	for (i = 0; i < plan->group_count; i++) {
		group = &plan->groups[i];
		if (!group->sent || !rns_kill_group_done(group->leader))
			continue;
		if (!offset--)
			return get_pid(group->pid);
	}
	return NULL;
}
