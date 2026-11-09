/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _RNS_CAPTURE_H
#define _RNS_CAPTURE_H

#include <linux/fs.h>
#include <linux/list.h>
#include <linux/types.h>

struct rns_chain;
struct rns_registered_task;
struct task_struct;

/**
 * struct rns_native_write - caller-owned lifetime of delegated internal I/O
 * @index: current task index, protected by the capture module
 * @task: borrowed current task until the paired leave
 *
 * The stack owner keeps this object alive across the native call. Internal RNS
 * filesystem work uses the same suppression as delegated native write methods;
 * native permission checks and other tasks remain unaffected.
 */
struct rns_native_write {
	struct hlist_node index;
	struct task_struct *task;
};

/**
 * rns_capture_internal_enter - suppress recursive capture of internal RNS I/O
 * @native: exclusive caller-owned guard, retained until leave
 * Context: Current task; no allocation or sleeping.
 */
void rns_capture_internal_enter(struct rns_native_write *native);

/**
 * rns_capture_internal_leave - remove exactly this task's owned internal guard
 * @native: guard from the paired enter, not reusable before this call
 * Context: Current task; no allocation or sleeping.
 */
void rns_capture_internal_leave(struct rns_native_write *native);

/**
 * rns_tracing_kill_group - commit a signal only for a fully selected group
 * @leader: held original group leader
 * @items: complete held fixed-registration snapshot of the frozen scope
 * @count: initialized snapshot entries
 * @members: caller-owned, precharged scratch reused by this synchronous plan
 * @capacity: task-pointer slots available in members, at least count
 *
 * Context: Sleepable process context outside tracing callbacks. The caller
 * retains task/leader references, frozen binding admission and module lifetime
 * until return; lifecycle teardown cannot run concurrently. Native signal-lock
 * inspection excludes live members absent from this snapshot. SIGKILL is sent
 * to a live selected thread and retains Linux's fatal group-wide semantics.
 * The caller still checks actual group exit and drains admitted operations.
 * Return: Zero after native signal submission, -EBUSY for an unselected member,
 * or another negative errno. Success is not proof of completed group exit.
 */
int rns_tracing_kill_group(struct task_struct *leader,
			   const struct rns_registered_task *items, size_t count,
			   struct task_struct **members, size_t capacity);
struct rns_event;
struct rns_seed_value;
struct rns_tag_query;

/**
 * rns_capture_tag_query - synchronous BPF response point for a native caller
 * @task: actual caller-held task whose effective attribution is requested
 * @query: initialized stack response, valid only until this call returns
 *
 * The attached non-sleepable BPF entry consumes the task's pending seed and
 * answers through rns_kf_tag_answer. The native body only observes its result.
 * Call rns_capture_task_tag instead of directly constructing this protocol.
 * Return: The response error, including -EOPNOTSUPP without a responder.
 */
int rns_capture_tag_query(struct task_struct *task, struct rns_tag_query *query);

/**
 * rns_capture_task_tag - obtain a complete task tag without a second task table
 * @task: current or an actual referenced request owner, never a numeric PID
 * @value: required output, zeroed on failure and for never-managed tasks
 *
 * Context: Process context outside an executing BPF program. Caller retains
 * the task and this module. The BPF trampoline is synchronous; no task, file
 * or caller-stack pointer escapes. M7 must keep the responder attached while
 * native capture callers exist. No capture allocation for unmanaged tasks.
 * This does not pin an event or cache operation state.
 * Return: Zero or the original tag error; missing response is -EOPNOTSUPP.
 */
int rns_capture_task_tag(struct task_struct *task, struct rns_seed_value *value);

/**
 * rns_capture_write_tag - resolve the task executing a native iterator write
 * @iocb: original live write request supplied to the native file method
 * @value: required complete output, zero on failure
 *
 * Context: Synchronous native write execution outside BPF. Queries current's
 * effective attribution; it does not select an asynchronous request owner.
 * Return: Zero or the original attribution error.
 */
int rns_capture_write_tag(struct kiocb *iocb, struct rns_seed_value *value);

/**
 * struct rns_capture_scope - operation ownership through final record handoff
 * @chain: owned chain reference and exactly one successful M2 gate admission
 * @event: owned M4 event pin, never inferred from event_id alone
 * @event_id: fixed nonzero identity resolved by the successful event pin
 */
struct rns_capture_scope {
	struct rns_chain *chain;
	struct rns_event *event;
	u64 event_id;
};

struct rns_prewrite;
/* Frame-owned scope: unpin it before finishing the prewrite reservation. */
int rns_capture_prewrite_enter(struct rns_prewrite *prewrite, struct file *file,
			       struct rns_capture_scope *scope);
void rns_capture_prewrite_leave(struct rns_capture_scope *scope);

/**
 * rns_capture_scope_enter - protect a confirmed operation through its completion
 * @tag: coherent attribution with caller-validated task and manager identities
 * @scope: fresh or released output, empty on every failure or untagged success
 *
 * Context: Atomic except NMI. The caller retains module lifetime. No filesystem
 * modification occurs here. Non-RNS tags acquire no gate/event resources.
 * Resolve the held chain, enter both M2 counting domains, then atomically pin
 * the actual M4 event. Failure releases only ownership acquired by this call.
 * Keep the scope until native effects and record handoff finish; a signal,
 * checkpoint or timeout does not release it. This is not task-tag
 * validation and does not freeze the contents of a file.
 * Return: Zero, or the original resolution/admission/history error.
 */
int rns_capture_scope_enter(const struct rns_seed_value *tag,
			    struct rns_capture_scope *scope);

/**
 * rns_capture_scope_leave - release the operation after final history handoff
 * @scope: exclusively owned initialized scope; repeat release is allowed
 * Context: Atomic except NMI. Release event, then gate, then chain ownership.
 * The caller retains the scope until its operation has finished.
 */
void rns_capture_scope_leave(struct rns_capture_scope *scope);

/**
 * struct rns_preimage_block - one owned allocation of captured old bytes
 * @node: ordered position within its preimage
 * @length: initialized bytes in data
 * @data: independent copy, not a reference to mutable page-cache contents
 */
struct rns_preimage_block {
	struct list_head node;
	size_t length;
	u8 data[];
};

/**
 * struct rns_preimage - complete old-byte range prepared before modification
 * @blocks: owned ordered blocks; initialized even when capture fails
 * @position: original requested offset
 * @old_size: stable source length before the operation
 * @length: actual captured bytes, clipped at the original end of file
 * @allocated: block bytes charged to M4 logs, excluding this caller-owned object
 *
 * Ownership may be moved into a prepared record without copying the payload.
 * Every linked block is already charged. Transfer must not charge it again;
 * rns_capture_preimage_release debits only after physically freeing each block.
 */
struct rns_preimage {
	struct list_head blocks;
	loff_t position, old_size;
	u64 length, allocated;
};

/**
 * rns_capture_preimage - prepare an independent copy of a stable source range
 * @source: held actual backing inode selected by the caller's path resolution
 * @position: nonnegative requested file offset
 * @length: requested byte count, checked before clipping at the original EOF
 * @image: new or previously released output; initialized on every return
 *
 * Context: Sleepable. Caller serializes the source's content and size through
 * capture and the subsequent modification; this helper alone does not make
 * that pair atomic. Takes the mapping invalidate lock, then individual folio
 * locks, in a NOFS scope. All payload allocations precede reading. Allocation
 * and read failures release the entire partial copy and preserve the errno.
 * These public helpers only try DATA quota; they never sleep for quota while
 * the caller holds source locks. Supported blocking entry points obtain their
 * complete ticket before formal capture admission and pass it internally.
 * No filesystem modification or history publication is performed here.
 * Return: Zero with a complete caller-owned preimage, otherwise negative errno.
 */
int rns_capture_preimage(struct inode *source, loff_t position, u64 length,
			 struct rns_preimage *image);

/**
 * rns_capture_preimage_file - capture using the caller's native file context
 * @source: held backing inode, serialized through the subsequent operation
 * @file: held native file for filesystems requiring it to read a folio
 * @position: requested offset
 * @length: requested byte count before EOF clipping
 * @image: initialized output, empty on failure
 * Return: Zero for a complete preimage, otherwise negative errno.
 */
int rns_capture_preimage_file(struct inode *source, struct file *file,
			      loff_t position, u64 length,
			      struct rns_preimage *image);

/**
 * rns_capture_preimage_nowait - copy only an immediately available cached range
 * @source: held backing inode, serialized through the subsequent write
 * @position: nonnegative native offset
 * @length: requested byte count, clipped at old EOF after validation
 * @image: new or released output, empty on failure
 *
 * Context: Process context, no caller-held mapping or folio lock. Uses
 * GFP_NOWAIT and trylocks; never invokes a filesystem read or populates holes.
 * Return: Zero with a complete copy, EAGAIN for required waiting/cache misses,
 * or the original allocation/validation error. No partial copy is published.
 */
int rns_capture_preimage_nowait(struct inode *source, loff_t position, u64 length,
				struct rns_preimage *image);

/**
 * rns_capture_preimage_release - free the current owner's preimage and debit M4
 * @image: initialized exclusively owned object, or NULL
 * Context: Sleepable. Leaves an initialized empty object; repeat release is safe.
 * After record transfer only M4 may release it. The shared release implementation
 * lives with M4 accounting; M3 uses it to unwind preparation before transfer.
 */
void rns_capture_preimage_release(struct rns_preimage *image);

/**
 * rns_capture_wrap_file - install write methods on one fully opened file
 * @file: caller-held regular file, not an unfinished open
 * @methods: module-owned write/write_iter replacements; other fields ignored
 *
 * Context: Atomic or sleepable. The caller must keep both native __fput hooks
 * attached until every installed wrapper has finished finalization. Call only
 * after request attribution and capture readiness have been established.
 * Allocation precedes publication. The original file-owned fops reference is
 * transferred to the wrapper; the replacement takes its own native file and
 * cleanup module references. Normal release and failed native operations use
 * the unchanged original methods. No per-open attribution is cached here.
 * Return: Zero on installation or identical reuse, otherwise negative errno.
 */
int rns_capture_wrap_file(struct file *file,
			  const struct file_operations *methods);

/**
 * rns_capture_original - borrow the original methods inside a write callback
 * @file: held wrapped file invoking an installed replacement
 *
 * Context: A replacement callback only, while the native file reference lives.
 * Return: Original methods, retained through the native file's final cleanup.
 */
const struct file_operations *rns_capture_original(struct file *file);

/**
 * rns_capture_write_iter - execute a managed write through prepared capture
 * @iocb: original live native request for an already wrapped regular file
 * @iter: original iterator, advanced only by the original method
 *
 * Context: Native sleepable write callback, outside BPF. Unmanaged and scoped
 * replay writes forward directly. Managed synchronous writes retain admission,
 * prepare an M4 record and serialize the backing inode until native return and
 * record consumption. Native nested backing writes bypass duplicate capture
 * only while this task is executing the outer original method.
 * NOWAIT uses nonblocking allocations, trylocks and cached uptodate data only.
 * Required waiting returns -EAGAIN before mutation.
 * Return: Original result or an explicit error before executing the method.
 */
ssize_t rns_capture_write_iter(struct kiocb *iocb, struct iov_iter *iter);

/**
 * rns_capture_write - capture a legacy synchronous file method
 * @file: held wrapped regular file
 * @buffer: unchanged original user pointer
 * @count: unchanged original requested length
 * @position: unchanged original offset pointer, advanced by the native method
 *
 * Context: Sleepable legacy write callback. Shares record preparation and inode
 * serialization with write_iter. Short, zero and error results go to M4
 * unchanged.
 * Return: Native result or an error before executing an unprepared operation.
 */
ssize_t rns_capture_write(struct file *file, const char __user *buffer,
			  size_t count, loff_t *position);

/**
 * rns_capture_splice_write - capture a synchronous native pipe-to-file method
 * @pipe: unchanged native pipe and buffered payload
 * @file: actual wrapped output file
 * @position: original mutable destination offset
 * @length: original requested byte count
 * @flags: original splice flags, including pipe nonblocking behavior
 *
 * The original method retains pipe consumption and position semantics. Nested
 * write_iter calls bypass duplicate capture.
 * Return: Native byte count/error, or a capture failure before pipe consumption.
 */
ssize_t rns_capture_splice_write(struct pipe_inode_info *pipe, struct file *file,
				 loff_t *position, size_t length, unsigned int flags);

/**
 * rns_capture_fallocate - capture allocation, zeroing, punching and range shifts
 * @file: held wrapped regular file
 * @mode: unchanged native allocation flags
 * @offset: unchanged requested start
 * @length: unchanged requested length
 * Context: Sleepable synchronous file callback.
 * Prepare the changed range, or full shifted tail, before the original method.
 * Return: Original status or a preparation error before mutation.
 */
long rns_capture_fallocate(struct file *file, int mode, loff_t offset,
			   loff_t length);

/**
 * rns_tracing_register - register this module's BPF callable functions once
 *
 * Context: Serialized module initialization. Module BTF owns the registration
 * until module removal; native callback resubscription does not register twice.
 * This does not establish business readiness or attach any BPF program.
 * Return: Zero, -EOPNOTSUPP without module BTF, or native registration errno.
 */
int rns_tracing_register(void);

/**
 * rns_lifecycle_init - subscribe to native task exit after TCC initialization
 *
 * Context: Serialized module initialization after TCC initialization.
 * Return: Zero, -EALREADY if subscribed, -EOPNOTSUPP if the native tracepoint
 * or module BTF is unavailable, or the native registration error.
 */
int rns_lifecycle_init(void);

/**
 * rns_lifecycle_fini - stop exit notifications and drain completion work
 *
 * Context: Serialized module teardown, before TCC task-index teardown, after
 * producers stop and all prepared or executing I/O owners finish. Live carriers
 * hold module references. Drains the completion queue even if its last worker
 * has just dropped that reference. Safe after failed or repeated teardown.
 */
void rns_lifecycle_fini(void);

/**
 * rns_capture_stop - close wrapper admission after saving and draining history
 *
 * Context: Sleepable management stop after history and TCC drain. No new
 * wrapper can be published after success. Existing files retain module-owned
 * methods and their native finalization hooks until their last close.
 * Return: Zero. A held, idle file does not prevent saving confirmation.
 */
int rns_capture_stop(void);

/**
 * rns_capture_files_busy - inspect file-method and finalizer ownership
 *
 * Context: Any context outside the capture file index lock. After admission
 * closes, a false result is final: no new wrapper can enter the index.
 * Return: True while a wrapped file or its native finalizer is indexed.
 */
bool rns_capture_files_busy(void);

struct rns_area;
struct rns_chain;

/**
 * rns_tracing_scope_barrier - verify tracing support for frozen task selection
 * @area: held logically frozen parent
 * @scope: held single-chain scope, or NULL for the complete area
 *
 * Context: Sleepable. M2 has validated ownership and frozen admission. The
 * caller retains its M1 operation lease through signaling and drain. M3 checks
 * native hooks and delegates retained BPF resource verification to M7. M2 then
 * rejects snapshots with pending fork/IPC/seed publication; late unselected
 * native threads are checked again by rns_tracing_kill_group under siglock.
 * This does not prevent unrelated tasks from creating threads, nor does a
 * successful check alone make an earlier member snapshot safe for signaling.
 * Return: Zero with tracing prerequisites satisfied, otherwise negative errno.
 */
int rns_tracing_scope_barrier(struct rns_area *area, struct rns_chain *scope);

#endif /* _RNS_CAPTURE_H */
