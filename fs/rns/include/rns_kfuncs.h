/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _RNS_KFUNCS_H
#define _RNS_KFUNCS_H

#include "rns_bpf.h"

#ifdef __KERNEL__
#define RNS_KSYM
#else
#define RNS_KSYM __ksym
#endif

/**
 * rns_kf_capture_error - report allocation failure without replacing its errno
 * @value: complete effective attribution snapshot
 * @value__sz: exact snapshot size
 * @error: original capture preparation result
 * Return: Unchanged error; reporting never allocates or admits a modification.
 */
int rns_kf_capture_error(const void *value, __u32 value__sz, int error) RNS_KSYM;

struct task_struct;
struct sock;
struct file;
struct dentry;
struct renamedata;
struct inode;
struct qstr;
struct rw_semaphore;
struct rns_fork_reservation;
struct rns_ipc_publication;

/**
 * rns_kf_metadata_task - borrow the actual structural-operation task
 * @error: zero for native internal work, otherwise a source lookup error
 * Return: Native-held task, or NULL to skip internal work or report error.
 * Context: Exact creation LSM or regular-create frame entry, as filtered by
 * the module. No task ownership transfer.
 */
struct task_struct *rns_kf_metadata_task(int *error) RNS_KSYM;

/**
 * rns_kf_metadata_confirm - confirm a seed using the native structural context
 * @request: complete attribution snapshot
 * @request__sz: verifier-visible snapshot size
 * Return: Original confirmation result for the actual native task.
 * Context: Filtered creation LSM and regular-create frame entries only.
 */
int rns_kf_metadata_confirm(const void *request, __u32 request__sz) RNS_KSYM;

/**
 * rns_kf_create_enter - count nested VFS entries under an admitted creation
 * Context: Exact vfs_mkdir/vfs_mknod entry, including pre-LSM failures.
 * No allocation or admission for unmanaged calls. Required with exit hooks.
 * Return: One for a nested entry, zero when no outer frame exists.
 */
RNS_KSYM int rns_kf_create_enter(void);

/**
 * rns_kf_metadata_enter - pair a VFS inode hook with its pending native view
 * @dentry: original native target
 * Context: Exact vfs_create/mkobj/mkdir/mknod fentry.
 * Return: Nonzero for an existing frame; nested calls increment its depth.
 */
int rns_kf_metadata_enter(struct dentry *dentry) RNS_KSYM;

/**
 * rns_kf_create_path - retain a native mknod/regular-create directory view
 * @parent: actual native directory argument
 * @child: exact native negative lookup
 * @mode: original creation type and permissions
 * Context: Managed security_path_mknod fentry, before native inode hooks.
 * Return: Zero or preparation errno; this does not authorize modification.
 */
int rns_kf_create_path(const struct path *parent, struct dentry *child,
		       __u16 mode) RNS_KSYM;

/**
 * rns_kf_mkdir_path - retain a native directory-creation view
 * @parent: actual native directory argument
 * @child: exact negative target
 * Context: Managed security_path_mkdir fentry.
 * Return: Zero or error; the later inode hook rejects a missing view.
 */
int rns_kf_mkdir_path(const struct path *parent, struct dentry *child) RNS_KSYM;

/**
 * rns_kf_rmdir_path - retain a native directory-removal view
 * @parent: actual native directory argument
 * @child: held actual victim
 * Context: Managed security_path_rmdir fentry.
 * Return: Zero or error before native inode hooks.
 */
int rns_kf_rmdir_path(const struct path *parent, struct dentry *child) RNS_KSYM;

/**
 * rns_kf_path_rejected - retire a view when the path hook rejects modification
 * @child: original native path-hook target
 * @result: actual security_path_* return value
 * Context: Exact security_path_mknod/mkdir/rmdir fexit; zero retains the view.
 */
void rns_kf_path_rejected(struct dentry *child, int result) RNS_KSYM;

/**
 * rns_kf_open_frame - retain the actual open instance until lookup completes
 * @file: native open_last_lookups argument, borrowed for that invocation
 * Return: Zero or allocation error; a missing frame is denied at inode_create.
 * Context: Exact non-sleepable open_last_lookups entry for managed callers.
 */
int rns_kf_open_frame(struct file *file) RNS_KSYM;

/**
 * rns_kf_regular_frame - retain a direct regular-file creation invocation
 * Return: Zero or allocation error; inode_create rejects a missing frame.
 * Context: Exact vfs_create/vfs_mkobj entry for managed callers.
 */
RNS_KSYM int rns_kf_regular_frame(void);

/**
 * rns_kf_regular_prepare - prepare the actual regular-file creation target
 * @dentry: trusted native target
 * @mode: native permissions
 * @value: complete effective attribution
 * @value__sz: verifier-visible snapshot size
 * Return: Zero or an error before creation; -EAGAIN if its frame is missing.
 * Context: Non-sleepable inode_create only.
 */
int rns_kf_regular_prepare(struct dentry *dentry, __u16 mode, const void *value,
			   __u32 value__sz) RNS_KSYM;

/**
 * rns_kf_regular_finish - finalize a direct regular-file creation invocation
 * @dentry: original native target
 * @result: actual VFS return
 * Context: Exact vfs_create/vfs_mkobj exit; parent remains locked.
 */
void rns_kf_regular_finish(struct dentry *dentry, int result) RNS_KSYM;

/**
 * rns_kf_open_unlock - observe creation before its exact parent is unlocked
 * @lock: actual up_write argument, compared with the admitted parent lock
 * Context: Exact up_write entry. Other locks/tasks only pay an index lookup.
 * The open instance and original target remain alive through the observation.
 */
void rns_kf_open_unlock(struct rw_semaphore *lock) RNS_KSYM;

/**
 * rns_kf_open_finish - retire the open lookup frame after all native exits
 * @result: native lookup result, an encoded error or a non-error pointer
 * Context: Exact open_last_lookups exit. Missing completion becomes UNKNOWN,
 * never a successful CREATE against an object observed after parent unlock.
 */
void rns_kf_open_finish(long result) RNS_KSYM;

/**
 * rns_kf_rename_path - retain both original native parent views before rename
 * @source: original source parent path
 * @old: original source child
 * @target: original destination parent path
 * @new: original destination child, possibly negative
 * @flags: unchanged native rename flags
 * Return: Zero or atomic preparation error; missing paths reject later capture.
 */
int rns_kf_rename_path(const struct path *source, struct dentry *old,
		       const struct path *target, struct dentry *new,
		       unsigned int flags) RNS_KSYM;

/**
 * rns_kf_rename_enter - bind an observed path pair to its exact native VFS call
 * @rd: original borrowed native arguments
 * Return: Nonzero for an existing frame, including nested calls.
 */
int rns_kf_rename_enter(struct renamedata *rd) RNS_KSYM;

/**
 * rns_kf_rename_frame - retain original arguments for the flagless rename LSM
 * @rd: native vfs_rename argument, borrowed through its matching exit
 * Context: Exact atomic vfs_rename entry for a managed caller.
 * Return: Zero or allocation error; LSM denies a missing frame.
 */
int rns_kf_rename_frame(struct renamedata *rd) RNS_KSYM;

/**
 * rns_kf_rename_prepare - prepare one rename even when EXCHANGE calls LSM twice
 * @old: actual LSM source, reversed on the first EXCHANGE invocation
 * @new: actual LSM destination
 * @value: coherent effective attribution
 * @value__sz: verifier-visible size of one rns_seed_value
 * Context: Sleepable inode_rename with the native parents locked.
 * Return: Zero or an error before the filesystem mutation.
 */
int rns_kf_rename_prepare(struct dentry *old, struct dentry *new,
			  const void *value, __u32 value__sz) RNS_KSYM;

/**
 * rns_kf_rename_finish - complete one native rename and retire its frame
 * @rd: original VFS argument, used to match the exact invocation
 * @result: actual vfs_rename return value
 * Context: Atomic vfs_rename exit, before parent unlock.
 */
void rns_kf_rename_finish(struct renamedata *rd, int result) RNS_KSYM;

/**
 * rns_kf_whiteout_candidate - match ext4 initialization to the original name
 * @inode: native new inode, not retained while initialization can still fail
 * @dir: native parent
 * @name: native initialization name, optional outside rename
 * Context: Exact security_inode_init_security entry, no allocation or sleeping.
 */
void rns_kf_whiteout_candidate(struct inode *inode, struct inode *dir,
			       const struct qstr *name) RNS_KSYM;

/**
 * rns_kf_whiteout_ready - retain a matched, initialized, still-linked inode
 * @inode: actual unlock_new_inode argument with a live native reference
 * Context: Exact unlock_new_inode entry. Failed ext4 creation has zero nlink.
 * The reference is retained through rename completion and released by work.
 */
void rns_kf_whiteout_ready(struct inode *inode) RNS_KSYM;

/**
 * rns_kf_truncate_prepare - reserve a size change and capture its old tail
 * @dentry: actual setattr target under its native inode lock
 * @attr: native size-change arguments, including the original ATTR_FILE view
 * @value: coherent effective attribution
 * @value__sz: verifier-visible size of one rns_seed_value
 * Context: Sleepable inode_setattr LSM. Busy capture serialization returns
 * -EAGAIN before mutation instead of waiting under the native inode lock.
 * Return: Zero or a preparation error, preserving the original file.
 */
int rns_kf_truncate_prepare(struct dentry *dentry, struct iattr *attr,
			    const void *value, __u32 value__sz) RNS_KSYM;

/**
 * rns_kf_truncate_frame - retain a pathname truncate's original native view
 * @path: borrowed vfs_truncate argument, valid through its native exit
 * Context: Exact managed vfs_truncate fentry. Missing frame denies later capture.
 * Return: Zero or allocation errno; this does not authorize a modification.
 */
int rns_kf_truncate_frame(const struct path *path) RNS_KSYM;

/**
 * rns_kf_truncate_unframe - retire the matching pathname-truncate frame
 * @path: unchanged original vfs_truncate argument
 * @result: native vfs_truncate result
 * Context: Exact vfs_truncate fexit, including failures before notify_change.
 */
void rns_kf_truncate_unframe(const struct path *path, long result) RNS_KSYM;

/**
 * rns_kf_setattr_enter - distinguish the outer framed truncate from nested work
 * @dentry: native notify_change target
 * @attr: native attributes, used only during this call
 * Context: Exact notify_change fentry, before the inode_setattr LSM.
 */
void rns_kf_setattr_enter(struct dentry *dentry, struct iattr *attr) RNS_KSYM;

/**
 * rns_kf_truncate_finish - consume the matching native size-change attempt
 * @dentry: original notify_change target
 * @result: actual notify_change result
 * Context: Atomic fexit while the native inode lock remains held.
 */
void rns_kf_truncate_finish(struct dentry *dentry, int result) RNS_KSYM;

/**
 * rns_kf_unlink_ready - reject an unprepared managed inode-unlink attempt
 * @dentry: exact native target
 * Return: Zero only for the earlier original path-hook preparation.
 */
int rns_kf_unlink_ready(struct dentry *dentry) RNS_KSYM;

/**
 * rns_kf_unlink_enter - distinguish the admitted native call from nested calls
 * @dentry: borrowed exact vfs_unlink target
 * Context: Atomic original vfs_unlink fentry.
 */
void rns_kf_unlink_enter(struct dentry *dentry) RNS_KSYM;

/**
 * rns_kf_unlink_finish - consume the exact VFS attempt, including failed retries
 * @dentry: native target used only to match the prepared attempt
 * @result: actual vfs_unlink return value
 * Context: Atomic fexit; no allocation and no sleepable trash cleanup.
 */
void rns_kf_unlink_finish(struct dentry *dentry, int result) RNS_KSYM;

/**
 * rns_kf_rmdir_prepare - admit removal and retain recovery resources
 * @dentry: native victim protected by parent and victim locks
 * @value: coherent effective task attribution
 * @value__sz: verifier-visible size of one rns_seed_value
 * Context: Sleepable inode_rmdir LSM; nested internal operations are excluded.
 * Return: Zero or an error before filesystem deletion.
 */
int rns_kf_rmdir_prepare(struct dentry *dentry, const void *value,
			 __u32 value__sz) RNS_KSYM;

/**
 * rns_kf_mkdir_prepare - prepare directory creation before native mutation
 * @dentry: trusted native target
 * @mode: native permissions
 * @value: complete effective tag
 * @value__sz: verifier-visible tag size
 * Return: Zero or a preparation error; non-sleepable inode_mkdir only.
 */
int rns_kf_mkdir_prepare(struct dentry *dentry, __u16 mode, const void *value,
			 __u32 value__sz) RNS_KSYM;

/**
 * rns_kf_mknod_prepare - prepare FIFO, device or socket node creation
 * @dentry: trusted native target
 * @mode: native type and permissions
 * @value: complete effective tag
 * @value__sz: verifier-visible tag size
 * Return: Zero or an error; unsupported managed node types return EOPNOTSUPP.
 * Context: Non-sleepable inode_mknod only.
 */
int rns_kf_mknod_prepare(struct dentry *dentry, __u16 mode, const void *value,
			 __u32 value__sz) RNS_KSYM;

/**
 * rns_kf_mkdir_finish - hand off the actual final mkdir result
 * @dentry: original VFS argument
 * @result: final native status
 * Context: Exact non-sleepable vfs_mkdir exit, under the caller's parent lock.
 */
void rns_kf_mkdir_finish(struct dentry *dentry, int result) RNS_KSYM;

/**
 * rns_kf_mknod_finish - hand off the actual final node creation result
 * @dentry: original VFS argument
 * @mode: original VFS type and permissions
 * @result: final native status
 * Context: Exact non-sleepable vfs_mknod exit, under the caller's parent lock.
 */
void rns_kf_mknod_finish(struct dentry *dentry, __u16 mode, int result) RNS_KSYM;

/**
 * rns_kf_write_candidate - classify an unwrapped native write permission check
 * @file: actual trusted file_permission argument
 * @mask: original native permission mask
 * Return: Zero to skip, one to resolve the current task's attribution.
 * Context: Atomic file_permission only; no capture allocation or waiting.
 */
int rns_kf_write_candidate(struct file *file, int mask) RNS_KSYM;

/**
 * rns_kf_arm_write_or_deny - install the product methods after tag validation
 * @file: actual trusted writable regular file, already fully opened
 * @request: validated effective attribution for the current write
 * @request__sz: size of the effective attribution
 * Context: Atomic file_permission after successful effective tag consumption.
 * Does not authorize a write; the installed method resolves each actual caller.
 * Return: Zero or a preparation error before the native modification.
 */
int rns_kf_arm_write_or_deny(struct file *file, const void *request,
			     __u32 request__sz) RNS_KSYM;
void rns_kf_pwrite_permission_return(struct file *file, int mask,
				     int ret) RNS_KSYM;
void rns_kf_pwrite_vfs_entry(struct file *file, __u64 buffer, __u64 count,
			     __s64 position, int valid) RNS_KSYM;

/**
 * struct rns_tag_query - synchronous module-stack attribution response
 * @value: complete effective attribution, zero for errors and unmanaged tasks
 * @error: initialized unsupported error until the attached responder answers
 * @answered: detects multiple responders instead of silently choosing one
 * @owner: actual task held by the native invocation, independent of PID lookup
 *
 * Owned by one native call. BPF must not retain this pointer after its hook.
 */
struct rns_tag_query {
	struct rns_seed_value value;
	int error;
	bool answered;
	struct task_struct *owner;
};

/**
 * rns_kf_query_task - borrow the task held by this synchronous query
 * @query: exact native stack query from rns_capture_tag_query
 * Return: The borrowed task retained by the native caller.
 * Context: Exact query fentry only; never store or release the borrowed task.
 */
struct task_struct *rns_kf_query_task(struct rns_tag_query *query) RNS_KSYM;

/**
 * rns_kf_query_confirm - confirm the seed for the native query's held task
 * @query: exact native stack query, retaining the actual task
 * @request: complete seed snapshot
 * @request__sz: verifier-visible snapshot size
 * Return: Confirmation result, without reacquiring by PID.
 * Context: Exact query fentry only; no task ownership transfer.
 */
int rns_kf_query_confirm(struct rns_tag_query *query, const void *request,
			 __u32 request__sz) RNS_KSYM;

/**
 * rns_kf_tag_answer - return a coherent tag to the active native stack query
 * @query: exact live query argument supplied by rns_capture_tag_query
 * @value: initialized BPF snapshot of one rns_seed_value
 * @value__sz: verifier-visible exact snapshot size
 * @error: original consumption result; malformed errors become -EIO
 *
 * Context: Non-sleepable entry of rns_capture_tag_query only. No allocation,
 * reference transfer or publication; duplicate responders make the query fail.
 */
void rns_kf_tag_answer(struct rns_tag_query *query, const void *value,
		       __u32 value__sz, int error) RNS_KSYM;

/**
 * rns_kf_fput_enter - retain the exact wrapper across native file destruction
 * @file: native __fput argument, used only as an index key
 *
 * Context: Non-sleepable __fput entry, paired with the exit hook on every call.
 * Removes the file address from the live index before native address reuse.
 * Nested calls are tracked without allocation, including unwrapped files.
 */
void rns_kf_fput_enter(struct file *file) RNS_KSYM;

/**
 * rns_kf_fput_exit - retire the matching wrapper after native fops_put
 *
 * Context: Non-sleepable __fput exit. Uses the current task's invocation state,
 * never the possibly freed file pointer. The BPF program owns a module ref.
 * Return: One if a wrapper was released, zero for an unwrapped invocation.
 */
RNS_KSYM int rns_kf_fput_exit(void);

/**
 * struct rns_ipc_context - owned registry-to-tag publication protection
 * @publication: private M2 state, never dereferenced by BPF
 */
struct rns_ipc_context {
	struct rns_ipc_publication *publication;
};

/**
 * struct rns_ipc_request - coherent inputs and completed external attribution
 * @source: caller's confirmed attribution
 * @expected: peer's old attribution, zero when never bound
 * @result: output with actual peer identity and fixed event, zero on failure
 */
struct rns_ipc_request {
	struct rns_seed_value source, expected, result;
};

/**
 * rns_kf_ipc_allowed - decide user scope before reading or allocating peer tags
 * @peer: trusted held native listener task
 * @value: confirmed source rns_seed_value
 * @value__sz: exact verifier-visible source size
 * Context: Atomic; no BPF spinlock held.
 * Return: One to propagate, zero to preserve native IPC without propagation,
 * or a negative attribution error.
 */
int rns_kf_ipc_allowed(struct task_struct *peer, const void *value,
		       __u32 value__sz) RNS_KSYM;

/**
 * rns_kf_ipc_begin - commit registry state while retaining publication gates
 * @peer: trusted held Unix listener task
 * @request: initialized BPF buffer containing one rns_ipc_request
 * @request__sz: verifier-visible exact buffer size
 * @error: output zero on success, otherwise original negative errno
 *
 * Context: Atomic, no BPF spinlock held. Caller owns both tag publication
 * rights and has prepared peer storage. Copy and validate the same snapshot.
 * Return: Owned context or NULL. Success requires publishing request.result
 * before rns_kf_ipc_end(); it is not cancelled by a later connect failure.
 */
struct rns_ipc_context *
rns_kf_ipc_begin(struct task_struct *peer, void *request,
		 __u32 request__sz, int *error) RNS_KSYM;

/**
 * rns_kf_ipc_end - release protection after complete peer tag publication
 * @context: owned context, consumed exactly once
 * Context: Atomic. Does not undo the binding or release the caller's peer ref.
 */
void rns_kf_ipc_end(struct rns_ipc_context *context) RNS_KSYM;

/**
 * struct rns_fork_context - owned handoff between early and completed fork
 * @reservation: private M2 state; BPF programs must not access this field
 *
 * Store only as a referenced kptr. Native storage destruction cancels an
 * unfinished handoff, including when native fork fails after task_alloc.
 */
struct rns_fork_context {
	struct rns_fork_reservation *reservation;
};

/**
 * rns_kf_tag_revoked - identify an exact confirmed tag explicitly revoked by DEL
 * @value: initialized attribution bytes
 * @value__sz: verifier-visible snapshot size
 * Return: True for the recorded DEL identity; unknown stale tags remain errors.
 */
bool rns_kf_tag_revoked(const void *value, __u32 value__sz) RNS_KSYM;

/**
 * rns_kf_confirm_task - confirm a held request task's coherent seed snapshot
 * @task: trusted actual task, current or a retained native request owner
 * @request: initialized BPF memory containing exactly one rns_seed_value
 * @request__sz: verifier-visible size of the snapshot
 *
 * Context: Atomic BPF hook, without a held BPF spinlock. The caller excludes
 * concurrent tag readers/writers until confirmation and tag publication end.
 * No map acknowledgment occurs here. The caller acknowledges only the exact
 * generation it published, never deleting a seed by numeric task ID.
 * Return: Zero or the original TCC confirmation error; -EINVAL for wrong size.
 */
int rns_kf_confirm_task(struct task_struct *task, const void *request,
			__u32 request__sz) RNS_KSYM;

/**
 * rns_kf_fork_prepare - reserve inheritance before native fork can succeed
 * @child: trusted unfinished child from task_alloc, used only as an address
 * @request: coherent parent's attribution; event zero selects the current event
 * @request__sz: verifier-visible size, exactly one rns_seed_value
 * @error: initialized output, zero on success or the exact negative errno
 *
 * Context: Sleepable task_alloc, without a held BPF spinlock. Frozen admission
 * waits before any child publication; signals/task work use native restart.
 * Allocate child storage first.
 * Return: Owned context, or NULL with @error set. Transfer the context to the
 * child's referenced kptr or release it with rns_kf_fork_release().
 */
struct rns_fork_context *
rns_kf_fork_prepare(struct task_struct *child, const void *request,
		    __u32 request__sz, int *error) RNS_KSYM;

/**
 * rns_kf_fork_commit - register an admitted fork without allocating
 * @context: owned context removed from the child's referenced kptr
 * @child: trusted initialized child, before its first native wakeup
 * @value: initialized output buffer for the child's fixed attribution
 * @value__sz: verifier-visible output size, exactly one rns_seed_value
 *
 * Context: Atomic, without a held BPF spinlock. A later freeze does not revoke
 * prior admission. Keep @context until the complete tag or error is published.
 * Return: Zero, -EINVAL for wrong size, or the original M2 registration error.
 * This call does not consume @context and cannot undo a native fork.
 */
int rns_kf_fork_commit(struct rns_fork_context *context,
		       struct task_struct *child, void *value,
		       __u32 value__sz) RNS_KSYM;

/**
 * rns_kf_fork_release - finish or cancel one owned inheritance handoff
 * @context: owned reference, consumed exactly once
 *
 * Context: Atomic. Called explicitly after publication or by native kptr
 * destruction on failure. Does not access the unfinished/destroyed child.
 */
void rns_kf_fork_release(struct rns_fork_context *context) RNS_KSYM;

/**
 * rns_kf_peer_task - hold the task identified by a Unix listener's credentials
 * @listener: trusted Unix stream listener from unix_stream_connect
 *
 * Context: Atomic. The socket's peer lock protects acquisition of its actual
 * pid object. RCU protects the task lookup; numeric PID reuse cannot redirect
 * it. An exiting creator is not replaced with another service worker.
 * This lookup neither attaches the peer nor changes its task-storage tag.
 * Return: Task with a native BPF task reference, or NULL without a live peer.
 * The BPF caller must release a non-NULL result with bpf_task_release().
 */
struct task_struct *rns_kf_peer_task(struct sock *listener) RNS_KSYM;

#ifndef __KERNEL__
void bpf_task_release(struct task_struct *task) __ksym;
struct task_struct *bpf_task_from_pid(__s32 pid) __ksym;
#endif

#undef RNS_KSYM
#endif /* _RNS_KFUNCS_H */
