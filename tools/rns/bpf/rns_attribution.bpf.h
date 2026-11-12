/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _RNS_ATTRIBUTION_BPF_H
#define _RNS_ATTRIBUTION_BPF_H

#include <linux/errno.h>

#include "rns_kfuncs.h"

/**
 * struct rns_task_tag - coherently published per-task attribution
 * @lock: protects the complete value and publication state
 * @busy: a notifier owns the gap between TCC confirmation and publication
 * @error: failed inheritance remains observable until explicit reattachment
 * @external: this effective tag came from IPC, not explicit attach or fork
 * @value: effective binding, including the exact task and request identities
 * @fork: owned admission, automatically released if native creation fails
 *
 * Every tag reader and writer must obey this protocol, including IPC peers.
 * No BPF helper or kfunc is called while the tag spinlock is held.
 */
struct rns_task_tag {
	struct bpf_spin_lock lock;
	__u32 busy;
	__s32 error;
	__u32 external;
	struct rns_seed_value value;
	struct rns_fork_context __attribute__((btf_type_tag("kptr"))) *fork;
};

/**
 * rns_lsm_errno - preserve native errors within the LSM verdict range
 * @ret: product helper result, zero or negative errno
 * Return: Original legal verdict, or -EIO for a malformed helper result.
 */
static __always_inline int rns_lsm_errno(int ret)
{
	if (ret < -4095 || ret > 0)
		return -EIO;
	return ret;
}

/**
 * rns_tag_read - copy a complete effective attribution
 * @tag: borrowed task storage, or NULL for an untagged task
 * @value: initialized output snapshot
 * Return: Zero, -EAGAIN during publication, or a retained inheritance error.
 */
static __always_inline int rns_tag_read(struct rns_task_tag *tag,
					struct rns_seed_value *value)
{
	int ret = 0;

	*value = (struct rns_seed_value) {};
	if (!tag)
		return 0;
	bpf_spin_lock(&tag->lock);
	if (tag->busy)
		ret = -EAGAIN;
	else if (tag->error)
		ret = tag->error;
	else
		*value = tag->value;
	bpf_spin_unlock(&tag->lock);
	if (!ret && value->handle && rns_kf_tag_revoked(value, sizeof(*value)))
		*value = (struct rns_seed_value) {};
	return ret;
}

/**
 * rns_seed_same - compare immutable identities of two channel requests
 * @left: first coherent snapshot
 * @right: second request, protected by its channel lock
 * Return: True only for the exact same request and payload.
 */
static __always_inline bool rns_seed_same(const struct rns_seed_value *left,
					  const struct rns_seed_value *right)
{
	return left->manager_generation == right->manager_generation &&
	       left->request_generation == right->request_generation &&
	       left->task_start_time == right->task_start_time &&
	       left->chain_generation == right->chain_generation &&
	       left->event_id == right->event_id &&
	       left->handle == right->handle && left->tgid == right->tgid;
}

/**
 * rns_tag_consume - consume a seed through its native lifetime context
 * @tags: task-storage map using struct rns_task_tag
 * @seeds: shared hash map using struct rns_seed_entry
 * @task: current or the actual task retained by the native invocation
 * @value: complete effective output, initialized even on failure
 * @query: native query context, NULL outside the synchronous responder
 * @context: constant selector: trusted task, query, or metadata
 *
 * Callers must preserve a negative result rather than treating it as untagged.
 * All allocations precede confirmation. Once TCC accepts a snapshot, publishing
 * it and acknowledging its generation need no allocation. A new seed submitted
 * during confirmation remains pending for the next hook.
 * Return: Zero, -ENOMEM, -EAGAIN, or the original TCC confirmation error.
 */
static __always_inline int rns_tag_consume(void *tags, void *seeds,
					   struct task_struct *task,
					   struct rns_seed_value *value,
					   struct rns_tag_query *query, int context)
{
	__u64 acknowledged;
	struct rns_seed_value request;
	struct rns_seed_entry *entry;
	struct rns_task_tag *tag;
	__u32 tid = BPF_CORE_READ(task, pid), tgid = BPF_CORE_READ(task, tgid);
	int ret;

	*value = (struct rns_seed_value) {};
	tag = bpf_task_storage_get(tags, task, NULL, 0);
	entry = bpf_map_lookup_elem(seeds, &tid);
	if (!entry)
		return rns_tag_read(tag, value);
	bpf_spin_lock(&entry->lock);
	request = entry->request;
	acknowledged = entry->ack_generation;
	bpf_spin_unlock(&entry->lock);
	if (request.tgid != tgid ||
	    request.task_start_time != BPF_CORE_READ(task, start_time))
		return rns_tag_read(tag, value);
	if (tag && acknowledged == request.request_generation)
		return rns_tag_read(tag, value);
	if (!tag) {
		tag = bpf_task_storage_get(tags, task, NULL,
					   BPF_LOCAL_STORAGE_GET_F_CREATE);
		if (!tag)
			return rns_kf_capture_error(&request, sizeof(request), -ENOMEM);
	}
	bpf_spin_lock(&tag->lock);
	if (tag->busy) {
		bpf_spin_unlock(&tag->lock);
		return -EAGAIN;
	}
	tag->busy = 1;
	bpf_spin_unlock(&tag->lock);
	if (context == 1)
		ret = rns_kf_query_confirm(query, &request, sizeof(request));
	else if (context == 3)
		ret = rns_kf_metadata_confirm(&request, sizeof(request));
	else
		ret = rns_kf_confirm_task(task, &request, sizeof(request));
	bpf_spin_lock(&tag->lock);
	if (!ret) {
		tag->value = request;
		tag->error = 0;
		tag->external = 0;
	}
	tag->busy = 0;
	bpf_spin_unlock(&tag->lock);
	if (ret)
		return ret;
	bpf_spin_lock(&entry->lock);
	if (rns_seed_same(&request, &entry->request))
		entry->ack_generation = request.request_generation;
	bpf_spin_unlock(&entry->lock);
	*value = request;
	if (value->handle && rns_kf_tag_revoked(value, sizeof(*value)))
		*value = (struct rns_seed_value) {};
	return 0;
}

/**
 * rns_tag_task - consume a seed for a verifier-trusted task
 * @tags: task-storage map
 * @seeds: shared attribution channel
 * @task: current or a held trusted task
 * @value: initialized complete output
 * Return: Original consumption or publication result.
 */
static __always_inline int rns_tag_task(void *tags, void *seeds,
					struct task_struct *task,
					struct rns_seed_value *value)
{
	return rns_tag_consume(tags, seeds, task, value, NULL, 0);
}

/**
 * rns_tag_metadata - consume the actual native structural caller's tag
 * @tags: task-storage map
 * @seeds: complete attribution channel
 * @value: initialized effective tag
 * Return: Zero for internal/unmanaged work, otherwise original source error.
 */
static __always_inline int rns_tag_metadata(void *tags, void *seeds,
					    struct rns_seed_value *value)
{
	struct task_struct *task;
	int error = 0;

	*value = (struct rns_seed_value) {};
	task = rns_kf_metadata_task(&error);
	if (!task)
		return error;
	return rns_tag_consume(tags, seeds, task, value, NULL, 3);
}

/**
 * rns_tag_current - consume current's pending seed through the shared protocol
 * @tags: task-storage map using struct rns_task_tag
 * @seeds: shared hash map using struct rns_seed_entry
 * @value: complete output, initialized even on failure
 * Return: Zero or the original consumption/publication error.
 */
static __always_inline int rns_tag_current(void *tags, void *seeds,
					   struct rns_seed_value *value)
{
	return rns_tag_task(tags, seeds, bpf_get_current_task_btf(), value);
}

/**
 * rns_tag_query_read - resolve the task held by a synchronous native query
 * @tags: product task-storage map
 * @seeds: product attribution channel
 * @query: stack query belonging to this executing callback
 * @value: initialized result, zero on every source-validation failure
 *
 * Native code retains its actual task even after PID removal. Borrow only for
 * this synchronous call; neither reacquire through the PID index nor release
 * the native owner's ref.
 * Return: Zero or the native source/attribution error.
 */
static __always_inline int rns_tag_query_read(void *tags, void *seeds,
					      struct rns_tag_query *query,
					      struct rns_seed_value *value)
{
	struct task_struct *task;

	*value = (struct rns_seed_value) {};
	task = rns_kf_query_task(query);
	if (!task)
		return -ESRCH;
	return rns_tag_consume(tags, seeds, task, value, query, 1);
}

/**
 * rns_tag_prepare_child - place early admission in native child storage
 * @tag: newly allocated child storage, not yet visible to the child
 * @child: trusted unfinished child from task_alloc
 * @request: coherent parent's attribution
 *
 * Context: Sleepable task_alloc, without a held BPF spinlock. Task-storage destruction
 * releases the owned context if a later creation step fails.
 * Return: Zero or the original preparation error; reject native fork on error.
 */
static __always_inline int
rns_tag_prepare_child(struct rns_task_tag *tag, struct task_struct *child,
		      const struct rns_seed_value *request)
{
	struct rns_fork_context *context, *old;
	int ret = 0;

	context = rns_kf_fork_prepare(child, request, sizeof(*request), &ret);
	if (!context)
		return ret;
	old = bpf_kptr_xchg(&tag->fork, context);
	if (old) {
		rns_kf_fork_release(old);
		return -EALREADY;
	}
	return 0;
}

/**
 * rns_tag_register_child - complete admitted inheritance and retain failures
 * @tag: preallocated child storage, reserved before native fork can succeed
 * @child: trusted initialized child, before its first native wakeup
 * @context: owned fork reservation, consumed here; NULL means no inheritance
 *
 * Storage must exist before native fork proceeds; this helper never allocates.
 * Failed registration keeps an error in the child's storage so later hooks
 * cannot interpret the child as untracked. The reservation survives through
 * publication; returning an error does not undo native fork.
 * Existing storage without a reservation may already hold an explicit binding.
 * Such notifications leave every field unchanged, including retained errors.
 * Return: Zero after publication or an ignored notification, or negative errno.
 */
static __always_inline int
rns_tag_register_child(struct rns_task_tag *tag, struct task_struct *child,
		       struct rns_fork_context *context)
{
	struct rns_seed_value value = {};
	int ret;

	if (!context)
		return 0;
	ret = rns_kf_fork_commit(context, child, &value, sizeof(value));
	bpf_spin_lock(&tag->lock);
	tag->value = value;
	tag->error = ret;
	tag->external = 0;
	bpf_spin_unlock(&tag->lock);
	rns_kf_fork_release(context);
	return ret;
}

/**
 * rns_fork_inherit - admit native creation from a stable parent attribution
 * @tags: task-storage map using struct rns_task_tag
 * @seeds: shared attribution request map
 * @child: trusted unfinished child from task_alloc
 *
 * Recheck the consumed snapshot while taking publication ownership. This
 * excludes a concurrent IPC publisher across the admission decision without
 * holding a BPF spinlock during helpers or kfuncs. Untagged tasks allocate no
 * child storage and never enter M2 admission.
 * Return: Zero or the exact error that must reject this native creation.
 */
static __always_inline int
rns_fork_inherit(void *tags, void *seeds, struct task_struct *child)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct rns_seed_value request;
	struct rns_task_tag *parent, *tag;
	int ret;

	ret = rns_tag_current(tags, seeds, &request);
	if (ret || !request.handle)
		return ret;
	parent = bpf_task_storage_get(tags, task, NULL, 0);
	if (!parent)
		return -EAGAIN;
	bpf_spin_lock(&parent->lock);
	if (parent->busy || parent->error ||
	    !rns_seed_same(&request, &parent->value)) {
		bpf_spin_unlock(&parent->lock);
		return -EAGAIN;
	}
	parent->busy = 1;
	bpf_spin_unlock(&parent->lock);
	tag = bpf_task_storage_get(tags, child, NULL,
				   BPF_LOCAL_STORAGE_GET_F_CREATE);
	ret = tag ? rns_tag_prepare_child(tag, child, &request) : -ENOMEM;
	bpf_spin_lock(&parent->lock);
	parent->busy = 0;
	bpf_spin_unlock(&parent->lock);
	return ret;
}

/**
 * rns_ipc_publish - publish one external peer tag under both publication rights
 * @tag: preallocated peer storage
 * @peer: held actual peer
 * @request: caller snapshot and initialized peer input/output storage
 * Return: Zero, a preserved peer error, or a preparation/admission error.
 */
static __always_inline int
rns_ipc_publish(struct rns_task_tag *tag, struct task_struct *peer,
		struct rns_ipc_request *request)
{
	struct rns_ipc_context *context;
	int ret = 0;

	bpf_spin_lock(&tag->lock);
	if (tag->busy || tag->error) {
		ret = tag->busy ? -EAGAIN : tag->error;
		bpf_spin_unlock(&tag->lock);
		return ret;
	}
	if (!tag->external && tag->value.handle == request->source.handle &&
	    tag->value.chain_generation == request->source.chain_generation) {
		bpf_spin_unlock(&tag->lock);
		return 0;
	}
	request->expected = tag->value;
	tag->busy = 1;
	bpf_spin_unlock(&tag->lock);
	context = rns_kf_ipc_begin(peer, request, sizeof(*request), &ret);
	bpf_spin_lock(&tag->lock);
	if (context) {
		tag->value = request->result;
		tag->external = 1;
	}
	tag->busy = 0;
	bpf_spin_unlock(&tag->lock);
	if (context)
		rns_kf_ipc_end(context);
	return ret;
}

/**
 * rns_ipc_connect - propagate current attribution to the actual listener task
 * @tags: task-storage map using struct rns_task_tag
 * @seeds: shared attribution request map
 * @listener: trusted Unix stream listener from the native connect hook
 *
 * Only managed callers acquire peer resources. Source and target publication
 * rights serialize complete tags; no helper runs under a BPF spinlock. The
 * published fixed attribution survives a later native connection failure.
 * Pending explicit peer requests are consumed before the IPC snapshot is used.
 * Return: Zero or the exact error to return from the LSM hook.
 */
static __always_inline int rns_ipc_connect(void *tags, void *seeds,
					   struct sock *listener)
{
	struct task_struct *task = bpf_get_current_task_btf(), *peer;
	struct rns_ipc_request request = {};
	struct rns_task_tag *caller, *tag;
	int ret;

	ret = rns_tag_current(tags, seeds, &request.source);
	if (ret || !request.source.handle)
		return ret;
	caller = bpf_task_storage_get(tags, task, NULL, 0);
	if (!caller)
		return -EAGAIN;
	bpf_spin_lock(&caller->lock);
	if (caller->busy || caller->error ||
	    !rns_seed_same(&request.source, &caller->value)) {
		bpf_spin_unlock(&caller->lock);
		return -EAGAIN;
	}
	caller->busy = 1;
	bpf_spin_unlock(&caller->lock);
	peer = rns_kf_peer_task(listener);
	ret = -ESRCH;
	if (!peer)
		goto unlock;
	if (peer == task) {
		ret = 0;
		goto put_peer;
	}
	ret = rns_kf_ipc_allowed(peer, &request.source, sizeof(request.source));
	if (ret <= 0)
		goto put_peer;
	ret = rns_tag_task(tags, seeds, peer, &request.expected);
	if (ret)
		goto put_peer;
	tag = bpf_task_storage_get(tags, peer, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
	ret = tag ? rns_ipc_publish(tag, peer, &request) : -ENOMEM;
put_peer:
	bpf_task_release(peer);
unlock:
	bpf_spin_lock(&caller->lock);
	caller->busy = 0;
	bpf_spin_unlock(&caller->lock);
	return ret;
}

#endif /* _RNS_ATTRIBUTION_BPF_H */
