/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _RNS_CONTROL_H
#define _RNS_CONTROL_H

#include <linux/compiler_types.h>
#include <linux/refcount.h>
#include <linux/types.h>

#include "rns.h"
#include "rns_cr.h"

struct rns_area;
struct rns_chain;
struct rns_policy;

struct rns_attach;
struct rns_detach;
struct rns_create;

/**
 * rns_control_create - prepare and publish a usable, unbound session
 * @request: final validated main CREATE request
 *
 * Context: Sleepable; task access checks precede management serialization.
 * Return: Zero or first error. Published mount prefixes survive later failure.
 */
int rns_control_create(const struct rns_create *request);

/**
 * rns_control_attach - submit an authorized task binding
 * @request: validated final kernel copy of the ATTACH request
 *
 * Context: Sleepable; holds area, chain and task references through submission.
 * Return: Zero or the first dependency error; a submitted prefix is retained.
 */
int rns_control_attach(const struct rns_attach *request);

/**
 * rns_control_detach - submit removal for an authorized task snapshot
 * @request: validated final kernel copy of the DETACH request
 *
 * Context: Sleepable; task references are held through submission.
 * Return: Zero or the first dependency error; history is not removed.
 */
int rns_control_detach(const struct rns_detach *request);

struct task_struct;

/**
 * struct rns_task_set - owned, authorized task snapshot for one request
 * @count: number of held references in tasks
 * @tasks: target first, then other captured group members when requested
 */
struct rns_task_set {
	size_t count;
	struct task_struct *tasks[];
};

/**
 * rns_get_tasks - retain the same task set that passed access checks
 * @tid: target in the caller's PID namespace, or zero for current
 * @siblings: include other existing members of the target's thread group
 *
 * Context: Sleepable, outside RCU/controller locks; native mm_access semantics.
 * This snapshot does not serialize publication with fork/exit.
 * Return: Owned set or error pointer. Release with rns_put_tasks().
 */
struct rns_task_set *rns_get_tasks(pid_t tid, bool siblings);

/**
 * rns_put_tasks - release all references owned by a request snapshot
 * @set: owned snapshot, or NULL
 *
 * Context: Process context.
 */
void rns_put_tasks(struct rns_task_set *set);

struct file;

/**
 * struct rns_mount_input - immutable mount input owned by one CREATE
 * @dev: device identity supplied by the caller
 * @mount_id: mount identity supplied by the caller
 * @path: owned NUL-terminated absolute path without trailing slashes
 */
struct rns_mount_input {
	u64 dev, mount_id;
	char *path;
};

/**
 * struct rns_create_input - prepared inputs, with no published business state
 * @mounts: owned array of fully copied mount records
 * @count: number of initialized array entries
 * @workspace: held directory file for a new area, or NULL
 * @policy: owned merged policy for a new area, or NULL on reuse
 */
struct rns_create_input {
	struct rns_mount_input *mounts;
	u32 count;
	struct file *workspace;
	struct rns_policy *policy;
};

/**
 * rns_create_input_get - copy nested inputs before any CREATE publication
 * @request: final validated main request
 * @base: held startup policy for a new area; NULL for an existing area
 * @input: empty output; remains empty on error
 *
 * Context: Sleepable. Caller must first authorize the resolved area and task.
 * Reuse ignores exclusion descriptors and workspace_fd entirely.
 * Return: Zero with owned inputs, or a negative error without publication.
 */
int rns_create_input_get(const struct rns_create *request,
			 struct rns_policy *base, struct rns_create_input *input);

/**
 * rns_create_input_put - release request-owned input buffers and references
 * @input: initialized input; reset to empty, including after partial preparation
 *
 * Context: Sleepable. Never removes published mounts or area state.
 */
void rns_create_input_put(struct rns_create_input *input);

struct inode;
struct rns_config;
struct rns_setup;
struct rns_task_set;
struct rns_save_and_stop;
struct rns_stop_area;
struct rns_stop_result;

/**
 * rns_manager_can_modify - sample management admission before object lookup
 *
 * Context: Atomic except NMI. Capture rechecks after entering its area gate.
 * Return: True when management is ready; mutations acquire a rechecked lease.
 */
bool rns_manager_can_modify(void);

/**
 * rns_manager_prewrite_admit - serialize READY with a pre-write publication
 * @generation: full manager generation in the task's confirmed tag
 * @publish: atomic TCC publication callback
 * @arg: callback context retained by the caller
 *
 * Context: Atomic except NMI. The callback runs under the admission spinlock;
 * it may acquire the TCC metadata lock but must not sleep, allocate or acquire
 * the manager mutex. Lock order is admission -> TCC -> CR. READY is closed
 * under the same admission lock before STOP, manager loss or finalization.
 * Return: Callback result, -EAGAIN for closed or stale, -EINVAL for input.
 */
int rns_manager_prewrite_admit(u64 generation, int (*publish)(void *),
			       void *arg);

/**
 * rns_manager_enter - hold admission resources for one authorized mutation
 * @generation: expected policy generation, or zero for the current manager
 *
 * Context: Sleepable, after task authorization and final input preparation.
 * The lease retains the generation and its resources, not the manager file.
 * No controller mutex is held across the caller's backend execution.
 * Return: Zero with one lease held, -EAGAIN lost/stale, or -EOVERFLOW leases.
 */
int rns_manager_enter(u64 generation);

/**
 * rns_manager_leave - release one successful admission-resource lease
 *
 * Context: Sleepable; exactly once after enter success, before user copying.
 */
void rns_manager_leave(void);

/**
 * rns_manager_submit - recheck management and submit a task request
 * @tasks: owned authorized snapshot, retained by the caller
 * @chain: held authorized chain, or NULL for detach
 * @event_id: zero follows current; nonzero selects retained history
 * @submitted: receives the successfully submitted prefix length
 *
 * Context: Sleepable; a lease retains the generation through submission.
 * Return: Zero, -EAGAIN after loss of readiness, or the native submission error.
 */
int rns_manager_submit(const struct rns_task_set *tasks, struct rns_chain *chain,
		       u64 event_id, size_t *submitted);

/**
 * rns_runtime_ready - validate and acquire all required runtime facilities
 * @policy: caller-held immutable configuration for this generation
 * @links: final kernel snapshot of caller-supplied BPF link descriptors
 * @count: link descriptor count; zero does not access links
 * @generation: immutable management generation protected by a lease
 *
 * Context: Sleepable outside controller locks. Failure unwinds only this
 * preparation. Success retains complete runtime resources until ordered stop.
 * Return: Zero when every required facility is ready, or a negative errno.
 */
int rns_runtime_ready(struct rns_policy *policy, const s32 *links, u32 count,
		      u64 generation);

/**
 * rns_runtime_capture_check - verify retained capture facilities for restoration
 *
 * Owned by the runtime resource backend (M7). The caller holds the M1 operation
 * lease across this check, all signals and the subsequent drain. Ordered stop
 * cannot withdraw facilities while that lease exists. Verify the actual complete
 * link/program/map set and generation, not a cached ready flag or loader PID.
 * Loader-fd loss must not detach the retained links. Success guarantees their
 * continued lifetime through the lease; it does not grant new business entry.
 * Context: Sleepable, outside TCC and signal locks. This checks retained state;
 * it neither loads nor replaces resources and does not acquire a new lease.
 * Return: Zero when the capture contract remains established, otherwise the
 * actual negative errno. Until M7 is delivered this returns -EOPNOTSUPP.
 */
int rns_runtime_capture_check(void);

/**
 * rns_runtime_fini - release stopped management metadata before M2 teardown
 * Context: Sleepable at module teardown, after all capture references are gone.
 */
void rns_runtime_fini(void);

/**
 * struct rns_adopt_result - verified identity and retained admission state
 * @valid: every required retained resource belongs to this generation
 * @ready: runtime permits new work; false while normal stopping restricts it
 */
struct rns_adopt_result {
	bool valid, ready;
};

/**
 * rns_runtime_adopt - verify original resources without replacing runtime state
 * @policy: caller-held original immutable configuration
 * @map_fd: descriptor to compare with the retained seed map, or -1 if its pin
 *	is gone
 * @links: final kernel copy of the required link descriptors; -1 marks a gone
 *	pin while the complete retained runtime is still validated
 * @count: descriptor count; zero does not access links
 * @generation: retained generation pinned against teardown and replacement
 * @result: cleared output; valid confirms complete map/link/program identity
 *
 * Context: Sleepable, outside controller locks. All inputs remain caller-owned.
 * Verify supplied objects, the complete retained runtime, generation and
 * current admission.
 * Do not create, replace or discard resources, events, history or restore plans.
 * Incomplete restores retain their own gates and allow explicit continuation;
 * they do not by themselves close the global admission gate. Normal stopping
 * keeps ready false. No borrowed array or unheld descriptor object is retained.
 * Return: Zero with a valid result or the native verification errno. M1-only
 * delivery returns -EOPNOTSUPP and leaves the result invalid.
 */
int rns_runtime_adopt(struct rns_policy *policy, int map_fd, const s32 *links,
		      u32 count, u64 generation, struct rns_adopt_result *result);

/**
 * rns_runtime_stop - execute one retained stop action for a pinned generation
 * @request: final kernel request with validated action and generation
 * @areas: borrowed initialized output array, or NULL with capacity zero
 * @capacity: report capacity, never a processing limit
 * @result: initially cleared output with explicit validity
 *
 * Context: Sleepable outside controller locks. The backend synchronizes QUERY
 * with state transitions. Successful valid CANCEL confirms ACTIVE and a usable
 * new event before admission can reopen; completed stopping leaves it closed.
 * Return: Zero or actual errno, retaining valid failure reports and progress.
 */
int rns_runtime_stop(const struct rns_save_and_stop *request,
		     struct rns_stop_area *areas, u32 capacity,
		     struct rns_stop_result *result);

/**
 * rns_runtime_file_closed - notify deferred stop cleanup after native __fput
 *
 * Context: Atomic, after removing the finalizer from capture's index and before
 * dropping its module reference. Queues only preallocated resource cleanup;
 * it never starts, retries or cancels a restore or another management stop.
 */
void rns_runtime_file_closed(void);

/**
 * DOC: Stop admission lease boundary
 *
 * A stop or cancellation action cannot enter its backend while earlier leases
 * remain. It withdraws admission and returns -EBUSY without a success report;
 * the caller may retry the same action after those operations release leases.
 * QUERY may observe retained status while an action or earlier lease runs.
 */

/**
 * rns_manager_fini - release retained control resources after runtime shutdown
 *
 * Context: Sleepable; caller has stopped all runtime producers and withdrawn
 * control entry points. Final fops users must have closed and leases ended.
 * Return: Zero after release, or -EBUSY while an owner or lease remains.
 */
int rns_manager_fini(void);

/**
 * struct rns_policy - immutable configuration and storage retained by history
 * @refs: manager and caller references, independent of the control file
 * @config: owned immutable configuration snapshot
 * @storage: held configured directory file
 * @generation: successful CONFIG generation, immutable after publication
 * @accounted: charged history-only allocation bytes, zero for existing live policies
 */
struct rns_policy {
	refcount_t refs;
	const struct rns_config *config;
	struct file *storage;
	u64 generation;
	u64 accounted;
};

/**
 * rns_policy_from_history - build an immutable original policy for loaded history
 * @config: complete caller-held decoded native configuration
 * @bytes: exact accessible configuration byte count
 * @storage: held current trusted storage directory, never reopened from config
 * @identity: nonzero original persisted configuration identity
 * Context: Sleepable. Copies and validates input, charges the owned allocation.
 * Does not install a manager policy, authorize tasks or apply a memory threshold.
 * Return: Owned historical policy or errno; caller inputs remain owned.
 */
struct rns_policy *rns_policy_from_history(const struct rns_config *config, u32 bytes,
					   struct file *storage, u64 identity);

/**
 * rns_manager_policy_get - hold the currently configured policy
 *
 * Context: Sleepable, manager mutex; survives owner close, no READY authority.
 * Return: Owned policy/NULL absent.
 */
struct rns_policy *rns_manager_policy_get(void);

/**
 * rns_policy_merge - prepare the first area's immutable exclusion union
 * @base: held validated startup policy, unchanged on success and failure
 * @list: final immutable kernel copy of packed absolute strings
 * @bytes: packed bytes; zero with zero count ignores list
 * @count: explicit string count; merged limits apply after exact deduplication
 *
 * Return: Owned policy/errno; sleepable, no area publication or path matching.
 */
struct rns_policy *rns_policy_merge(struct rns_policy *base, const char *list,
				    u32 bytes, u32 count);

/**
 * rns_policy_put - release a policy reference
 * @policy: caller-owned reference, or NULL
 *
 * Context: Sleepable outside controller locks; final put releases all fields.
 */
void rns_policy_put(struct rns_policy *policy);

/**
 * rns_manager_setup - execute an authorized management operation
 * @file: borrowed control file; retained as identity without a self-reference
 * @request: validated main request, with status outputs filled on return
 *
 * Context: Sleepable outside controller locks, CAP_SYS_ADMIN already checked.
 * CONFIG is atomic; output faults retain effects. MAP holds its channel.
 * Return: Zero/errno; admission stays closed until complete READY checks exist.
 */
int rns_manager_setup(struct file *file, struct rns_setup *request);

/**
 * rns_manager_release - withdraw a final-closing manager's admission
 * @inode: borrowed device inode
 * @file: closing file whose identity may own the prepared configuration
 *
 * Context: Sleepable at last close, no privilege check. Prepared-only state is
 * released after leases finish. A started runtime and its history dependencies
 * remain retained; configuration cannot silently replace an orphan runtime.
 * Return: Zero; independent history and in-flight lease holders remain valid.
 */
int rns_manager_release(struct inode *inode, struct file *file);

/**
 * rns_control_ckpt - checkpoint an authorized chain and copy valid results
 * @request: validated final kernel copy of the main request
 * @argument: user main-result address
 *
 * Context: Sleepable. Takes one final label snapshot before backend execution.
 * Return: Backend status after valid output copies; first copy fault -EFAULT.
 */
int rns_control_ckpt(struct rns_ckpt *request, void __user *argument);

/**
 * rns_control_list - list retained history using a bounded zeroed array
 * @request: validated final kernel copy of the main request
 * @argument: user main-result address
 *
 * Context: Sleepable. Copies entries before the main result and releases only
 * request-owned references and storage; no history is changed.
 * Return: Zero, the first dependency error, or -EFAULT on the first copy fault.
 */
int rns_control_list(struct rns_list *request, void __user *argument);

struct rns_task_entry;
struct rns_restore;

/**
 * rns_control_restore - authorize and report one identified restore action
 * @request: validated final kernel copy, retained unchanged through execution
 * @output: user address of the main request result
 *
 * Context: Sleepable. Owns temporary report storage and dependency references.
 * Return: Actual operation errno, or -EFAULT at the first output-copy failure.
 * Valid arrays precede the main report; no effects are retried or rolled back.
 */
int rns_control_restore(const struct rns_restore *request, void __user *output);

struct rns_del;

/**
 * struct rns_stop_result - confirmed status of the requested management action
 * @areas_count: total affected areas, independent of output capacity
 * @state: retained stop stage defined by the management backend
 * @error: retained stop error, independent of a user-copy failure
 * @valid: backend confirmed that these status fields and entries are valid
 */
struct rns_stop_result {
	u32 areas_count, state;
	s32 error;
	bool valid;
};

/**
 * rns_manager_stop - handle one action for the original manager generation
 * @file: borrowed requesting control file, not an additional owned reference
 * @request: final kernel request; outputs are not management inputs
 * @areas: borrowed initialized output storage, or NULL for a count-only report
 * @capacity: requested report capacity; never limits area processing
 * @result: independently initialized status with explicit validity
 *
 * Context: Sleepable. The backend validates the original manager file and
 * generation before any effects, and serializes stop, query and cancellation.
 * Repeated actions retain committed state, failed state and remaining work.
 * The backend fills min(areas_count, capacity) entries when valid, retaining
 * the state after output faults. It does not retain these borrowed buffers.
 * Return: Zero for a successful QUERY observation, including retained stop
 * errors. REQUEST/CANCEL return zero only for the completed action with no
 * retained error. Otherwise return the actual negative errno. The controller
 * rejects invalid success reports with -EIO without altering backend state.
 */
int rns_manager_stop(struct file *file,
		     const struct rns_save_and_stop *request,
		     struct rns_stop_area *areas, u32 capacity,
		     struct rns_stop_result *result);

/**
 * rns_control_del - authorize one explicit permanent area deletion
 * @request: final kernel copy of the area request
 *
 * Context: Sleepable; independent of business READY and retains the area.
 * Return: Zero or the first validation, authorization, lookup or backend error.
 */
int rns_control_del(const struct rns_del *request);

/**
 * rns_control_stop - authorize and report one management action
 * @file: borrowed requesting control file
 * @request: final kernel request, unchanged through execution and reporting
 * @output: user address of the main result
 *
 * Context: Sleepable. Owns only temporary report storage.
 * Return: Actual business errno or -EFAULT at the first output-copy failure.
 * Valid area entries precede the main result; execution is never repeated.
 */
int rns_control_stop(struct file *file,
		     const struct rns_save_and_stop *request, void __user *output);

#endif /* _RNS_CONTROL_H */
