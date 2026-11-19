/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _RNS_TCC_H
#define _RNS_TCC_H

#include <linux/ktime.h>
#include <linux/types.h>
#include <linux/uidgid.h>

struct rns_area;
struct pid;

/**
 * rns_area_history_changed - invalidate a held area's volatile LIST token
 * @area: held original area; caller serializes visible-history publication
 *
 * Context: Atomic except NMI. Does not allocate or read disk.
 */
void rns_area_history_changed(struct rns_area *area);

/* Management callers retain the area and pair successful begin/end calls. */
bool rns_area_manage_begin(struct rns_area *area);
void rns_area_manage_end(struct rns_area *area);

/**
 * rns_area_history_version - read a held area's nonpersistent view token
 * @area: held original area
 * Return: Nonzero token, or zero after token-space exhaustion.
 */
u64 rns_area_history_version(struct rns_area *area);

struct task_struct;
struct rns_chain;
struct rns_policy;
struct rns_persist_area;
struct rns_task_set;
struct rns_seed_value;
struct file;
struct rns_area_remap;
struct rns_chain_key;
struct path;
struct rns_task_entry;
struct rns_exclusions;
struct rns_fork_reservation;
struct rns_ipc_publication;
struct rns_prewrite;
struct bpf_map;

/**
 * rns_seed_map_hold - retain the actual channel of one manager generation
 * @generation: required original manager generation
 * Context: Sleepable outside metadata locks.
 * Return: Owned map or errno; caller returns it with bpf_map_put().
 */
struct bpf_map *rns_seed_map_hold(u64 generation);

/**
 * rns_tcc_next_area - enumerate held original areas behind manager stop admission
 * @cursor: next registry position, initialized to one
 * Context: Atomic or sleepable; caller prevents new management publications.
 * Return: Owned area, or NULL at end; each reference is returned with put.
 */
struct rns_area *rns_tcc_next_area(u32 *cursor);

/**
 * enum rns_task_role - independent roles in one task/chain relation
 * @RNS_TASK_MAIN: registered lifecycle task, independent of attribution
 * @RNS_TASK_BOUND: confirmed effective attribution for this task
 * @RNS_TASK_EXT: external-peer lifetime association, never a kill authority
 * @RNS_TASK_FIXED_KILL: confirmed fixed-event task tracked for scoped stopping
 * @RNS_TASK_PENDING: submitted or prepared attribution still awaiting consumption
 */
enum rns_task_role {
	RNS_TASK_MAIN = 1U,
	RNS_TASK_BOUND = 2U,
	RNS_TASK_EXT = 4U,
	RNS_TASK_FIXED_KILL = 8U,
	RNS_TASK_PENDING = 16U,
};

/**
 * struct rns_registered_task - caller-owned confirmed stopping candidate
 * @task: held actual registered thread
 * @leader: separately held actual group leader, including a zombie leader
 * @chain: held source chain, never a numeric-handle substitute
 * @event_id: confirmed fixed selector, independent of restoration boundary
 * @request_generation: confirmed attribution request identity
 * @task_start: actual registered thread's start_time
 * @leader_start: actual group leader's start_time
 */
struct rns_registered_task {
	struct task_struct *task, *leader;
	struct rns_chain *chain;
	u64 event_id, request_generation, task_start, leader_start;
};

/**
 * rns_tcc_confirm_task - confirm exact prepared seed consumption atomically
 * @task: actual initialized task whose identity is held by the notifier
 * @request: coherent consumed request, with its original identity and selector
 *
 * Context: Atomic except NMI. Confirmed binding roles change together;
 * MAIN/EXT roles survive detach and rebind. Pending requests are not deleted
 * by another generation. M3 must check this before acknowledging consumption.
 * Return: Zero; -EINVAL malformed, -ESRCH exited, or -EAGAIN stale/unprepared.
 */
int rns_tcc_confirm_task(struct task_struct *task,
			 const struct rns_seed_value *request);

/**
 * rns_tcc_fork_prepare - reserve a child's registration before native creation
 * @child: stable child address from task_alloc, not yet a fully initialized task
 * @tag: coherent current-task attribution; zero event resolves once to current
 *
 * Context: Atomic except NMI. The caller has serialized attribution and retains
 * module lifetime until release. Allocates all required registration storage,
 * reserves the native task index slot and enters both admission domains.
 * The child is not published or dereferenced, and no child reference is taken.
 * A reservation prevents scope retirement and incomplete task snapshots.
 * Return: Owned reservation, NULL for DEL-revoked attribution, or error pointer;
 * frozen admission is
 * -ERESTARTSYS for the sleepable caller to wait/retry; an occupied child slot
 * is -EBUSY. Other errors are preserved.
 */
struct rns_fork_reservation *
rns_tcc_fork_prepare(struct task_struct *child, const struct rns_seed_value *tag);

/**
 * rns_tcc_fork_wait - sleep without admission until the original scope is open
 * @tag: coherent parent attribution retained by the caller
 * Context: Sleepable, with no held BPF spinlock or native fork reservation.
 * Return: Zero when the scope reopens, -ESHUTDOWN after a saved STOP,
 * retirement errors, or -ERESTARTSYS for signals/pending task work.
 */
int rns_tcc_fork_wait(const struct rns_seed_value *tag);

/**
 * rns_tcc_fork_commit - register the actual initialized child of a reservation
 * @reservation: exclusively owned reservation from the successful prepare
 * @child: the same child, now initialized and still before native wakeup
 * @tag: initialized output containing the child's complete fixed attribution
 *
 * Context: Atomic except NMI; caller serializes against release. Does not repeat
 * admission checks: a freeze after successful prepare allows this completion.
 * Normal completion uses only prepared storage. The reservation remains owned
 * and counted until the caller publishes the output tag and calls release.
 * Failed commit retains the reservation; output is zero on every failure.
 * Return: Zero, -EALREADY committed, -EINVAL identity, -ESRCH exited, or an
 * unexpected native index error. This does not undo an already successful fork.
 */
int rns_tcc_fork_commit(struct rns_fork_reservation *reservation,
			struct task_struct *child, struct rns_seed_value *tag);

/**
 * rns_tcc_fork_release - complete publication or cancel a failed native fork
 * @reservation: exclusively owned reservation, consumed exactly once; NULL safe
 *
 * Context: Atomic except NMI. Before commit this cancels the reserved index and
 * resources without dereferencing the child. After commit it retains the normal
 * task registration. Both paths end the in-flight protection and wake waiters.
 * Successful commit must be followed by tag publication before this release;
 * native creation failure must reach this release through M3 lifetime cleanup.
 */
void rns_tcc_fork_release(struct rns_fork_reservation *reservation);

/**
 * rns_tcc_ipc_allowed - check automatic IPC user scope before touching peer tags
 * @peer: held native listener task
 * @source: coherent confirmed current-task attribution
 * Context: Atomic except NMI; does not admit or modify either task.
 * Return: One if allowed, zero to skip propagation while preserving native IPC,
 * or a negative attribution/identity error. Root qualification is retained from
 * the lifecycle Agent, not borrowed from the listener or the current worker.
 */
int rns_tcc_ipc_allowed(struct task_struct *peer,
			const struct rns_seed_value *source);

/**
 * rns_tcc_ipc_begin - publish an external binding with protection until tag commit
 * @peer: held initialized service task, distinct from current
 * @source: coherent confirmed current-task attribution
 * @expected: coherent previous peer tag, all zero for a never-bound peer
 * @tag: separate output receiving the peer's complete fixed attribution
 *
 * Context: Atomic except NMI. M3 owns both tag publication rights, retains
 * module lifetime and handles same-chain non-external peers before this call.
 * Checks both snapshots and freezes before changing any binding. On success,
 * old MAIN/EXT roles survive; old BOUND/FIXED_KILL roles are replaced by new
 * BOUND/EXT roles without kill authority. Explicit pending requests win.
 * Both old and new scopes remain counted until rns_tcc_ipc_end(). M3 must
 * publish the output without further fallible preparation, even if connect
 * subsequently fails. This is registration protection, not an M4 event lease.
 * Return: Owned publication, NULL for skipped user scope/DEL attribution,
 * or an error pointer. Errors preserve prior bindings.
 * -EAGAIN denotes changed/pending/frozen state; other native errors propagate.
 */
struct rns_ipc_publication *
rns_tcc_ipc_begin(struct task_struct *peer, const struct rns_seed_value *source,
		  const struct rns_seed_value *expected, struct rns_seed_value *tag);

/**
 * rns_tcc_ipc_end - finish protection after the complete tag has been published
 * @publication: exclusively owned publication, consumed exactly once; NULL safe
 *
 * Context: Atomic except NMI. Keeps the effective binding and historical roles;
 * releases counts/references and wakes waiters, including after native exit.
 * This does not cancel a successfully published binding or failed connect.
 */
void rns_tcc_ipc_end(struct rns_ipc_publication *publication);

/**
 * rns_tcc_pending_task - retain one pending seed owner in a frozen scope
 * @area: caller-held parent whose membership cannot be deleted by this caller
 * @scope: held selected chain, or NULL for the whole area
 *
 * Context: Outside BPF programs. The native caller consumes the seed through
 * the existing BPF task-query protocol after this function drops TCC's lock.
 * No role or request is changed here. A repeated owner after a successful
 * query means publication has not made progress; the caller returns EAGAIN.
 * Exiting owners are skipped: they can no longer consume or publish a seed.
 * Return: Owned task, NULL with no pending relation, or a scope/state errno.
 */
struct task_struct *
rns_tcc_pending_task(struct rns_area *area, struct rns_chain *scope);

/**
 * rns_tcc_fill_registered - snapshot selected confirmed fixed task relations
 * @chains: held complete selected chain set
 * @count: number of chains
 * @out: output array, or NULL with capacity zero
 * @capacity: independent output capacity, without a hidden total limit
 * @filled: actual held output items, initialized on every return
 * @total: complete confirmed relation count
 *
 * Context: Sleepable or atomic with caller-owned storage. Any selected pending
 * request, fork or IPC publication returns -EAGAIN before taking references;
 * the pending request of an exiting task is ignored. Each item
 * owns task, leader and chain references; release only the filled prefix.
 * Return: Zero, -EINVAL malformed, -ESRCH retired, or -EAGAIN pending ownership.
 */
int rns_tcc_fill_registered(struct rns_chain *const *chains, size_t count,
			    struct rns_registered_task *out, size_t capacity,
			    size_t *filled, size_t *total);

/**
 * rns_tcc_put_registered - release an owned registered-task snapshot prefix
 * @items: caller-owned output items
 * @count: actual filled count, never the reported total
 * Context: Sleepable. The caller retains ownership of array storage.
 */
void rns_tcc_put_registered(struct rns_registered_task *items, size_t count);

/**
 * rns_tcc_gc_drain - finish nested deferred ownership releases
 * Context: Sleepable with new producers stopped and final puts submitted.
 * Return: Zero or -EAGAIN before the shared cleanup queue is initialized.
 */
int rns_tcc_gc_drain(void);

/**
 * rns_tcc_resolve - resolve a coherent current-task tag to a held chain
 * @tag: borrowed native/BPF output with caller-validated manager/task identity
 *
 * Context: Atomic except NMI. Preserve selector for M4 admission, not a lease.
 * Return: Owned chain/NULL (untagged or DEL-revoked); -EINVAL malformed,
 * or -ESRCH for an unknown stale instance.
 */
struct rns_chain *rns_tcc_resolve(const struct rns_seed_value *tag);

/**
 * rns_tcc_tag_revoked - test an exact task attribution deliberately revoked by DEL
 * @tag: coherent native/BPF attribution snapshot
 * Context: Atomic except NMI; marker lives only until rebind or actual task exit.
 * Return: True only for a recorded DEL revocation; unknown stale tags are false.
 */
bool rns_tcc_tag_revoked(const struct rns_seed_value *tag);

/**
 * struct rns_chain_key - module-local instance identity immune to handle reuse
 * @handle: positive registry handle
 * @generation: nonzero generation, never reused during this module lifetime
 */
struct rns_chain_key {
	u32 handle;
	u64 generation;
};

/**
 * rns_seed_map_attach - validate and hold the configured attribution channel
 * @map_fd: caller's HASH map descriptor using the shared locked-entry layout
 * @manager_generation: nonzero identity of the configuring manager
 *
 * Context: Sleepable, manager locked/authorized; no replacement after READY.
 * Return: Zero/native fd errno/-EINVAL layout (sole offset-zero BTF spinlock).
 * Failure preserves the channel; success does not apply attribution.
 */
int rns_seed_map_attach(int map_fd, u64 manager_generation);

/**
 * rns_seed_map_detach - drop the held attribution channel once
 *
 * Context: Sleepable after producers stop; manager before seed. Idempotent.
 */
void rns_seed_map_detach(void);

/**
 * rns_seed_submit - send one authorized snapshot through a stable channel
 * @tasks: caller-owned, authorized task references, target first
 * @chain: caller-held published binding, or NULL to request detach
 * @event_id: zero follows current; nonzero selects retained chain history
 * @manager_generation: current authorized management session identity
 * @submitted: required output, successful writes before the first error
 *
 * Context: Sleepable; caller ensures READY, authorization and serialization.
 * No TCC lock during map access; submission is not application, prefix retained.
 * Return: Zero; -EAGAIN channel, -ESRCH binding/task, -EINVAL input/event,
 * -EOVERFLOW identities, or native map errno (frozen: -EPERM).
 */
int rns_seed_submit(const struct rns_task_set *tasks, struct rns_chain *chain,
		    u64 event_id, u64 manager_generation, size_t *submitted);

/**
 * rns_area_alloc - prepare a private area without publishing it
 * @area_id: external area identity
 * @owner: owner in the kernel UID domain
 *
 * Return: Caller-owned area or error pointer; release with rns_area_put().
 */
struct rns_area *rns_area_alloc(u64 area_id, kuid_t owner);

/**
 * rns_area_lookup - find a published area by its external identity
 * @area_id: external area identity, before any named mapping
 *
 * Return: Caller-owned reference or NULL. Does not authorize the caller.
 */
struct rns_area *rns_area_lookup(u64 area_id);

/**
 * rns_area_resolve_id - resolve the caller's named mapping without fallback
 * @area_id: requested identity
 * @uid: caller identity in the kernel UID domain
 * @resolved: required output, exact mapped target or original identity
 *
 * Return: Zero or -EINVAL; a missing mapped target never causes fallback.
 */
int rns_area_resolve_id(u64 area_id, kuid_t uid, u64 *resolved);

/**
 * rns_area_resolve - hold the area selected by the caller's named mapping
 * @area_id: requested identity
 * @uid: caller identity in the kernel UID domain
 *
 * Return: Held area or NULL. A missing mapped target never falls back.
 */
struct rns_area *rns_area_resolve(u64 area_id, kuid_t uid);

/**
 * rns_area_install_inputs - retain complete inputs on an exclusively owned area
 * @area: private area, not yet visible to other callers
 * @policy: held immutable first-install policy
 * @workspace: held directory, or NULL
 *
 * Return: Zero or -EINVAL/-EALREADY; caller retains its input references.
 */
int rns_area_install_inputs(struct rns_area *area, struct rns_policy *policy,
			    struct file *workspace);

/**
 * rns_area_set_excl - prepare the installed policy's complete path-view rules
 * @area: exclusively held private area with an installed immutable policy
 * @root: held CREATE root; required for nonempty rules
 *
 * Context: Sleepable. Empty rules succeed without accessing root. Nonempty
 * rules must be installed before any child publication. A complete immutable
 * snapshot is published at once; failures leave prior state unchanged.
 * Return: Zero, -EALREADY installed/published, or validation/preparation errno.
 */
int rns_area_set_excl(struct rns_area *area, const struct path *root);

/**
 * rns_area_exclusions_get - retain the current immutable area rules for history
 * @area: held area with completed input preparation
 * Return: Owned snapshot, or NULL for no prepared nonempty rules.
 */
struct rns_exclusions *rns_area_exclusions_get(struct rns_area *area);

/**
 * rns_exclusions_hold - acquire an independent immutable rules reference
 * @rules: NULL or rules whose existing owner stays alive through this call
 * Context: Atomic except NMI; no metadata locks are acquired.
 * Return: The owned rules reference, or NULL.
 */
struct rns_exclusions *rns_exclusions_hold(struct rns_exclusions *rules);

/**
 * rns_exclusions_root - borrow the original CREATE view of retained rules
 * @rules: caller-held immutable exclusion snapshot, or NULL
 * Context: Atomic except NMI. No current-task or namespace lookup occurs.
 * Return: Borrowed common root, valid until the caller drops rules; NULL for
 * no rules. A longer-lived user must acquire its own path reference.
 */
const struct path *rns_exclusions_root(const struct rns_exclusions *rules);

/**
 * struct rns_exclusion_view - borrowed original normalized rule
 * @view: exact original native root, not a path resolved in the current task
 * @name: original absolute normalized prefix
 * @length: prefix bytes excluding its terminating NUL
 */
struct rns_exclusion_view {
	const struct path *view;
	const char *name;
	size_t length;
};

/**
 * rns_exclusions_export - borrow one immutable original rule for persistence
 * @rules: held complete immutable snapshot, or NULL for no rules
 * @index: zero-based rule number
 * @view: required output, cleared on error and end
 * Context: Atomic except NMI; caller retains rules throughout borrowed use.
 * Return: One for a rule, zero for end, or errno. No current rule is changed.
 */
int rns_exclusions_export(const struct rns_exclusions *rules, u32 index,
			  struct rns_exclusion_view *view);

/**
 * rns_exclusions_rebuild - copy historical rules with already resolved views
 * @views: caller-held complete normalized rules and trusted native identities
 * @count: exact original count, at most RNS_EXCL_MAX
 * Context: Sleepable with TCC cleanup facilities initialized. Does not resolve
 * paths in the current task, merge current policy or install current area rules.
 * Return: Owned snapshot, NULL for empty rules, or errno; release with put.
 */
struct rns_exclusions *
rns_exclusions_rebuild(const struct rns_exclusion_view *views, u32 count);

/**
 * rns_exclusions_put - return a rules reference without sleeping in the caller
 * @rules: owned snapshot or NULL
 * Context: Atomic except NMI; M2 cleanup facilities must still be alive.
 */
void rns_exclusions_put(struct rns_exclusions *rules);

/**
 * rns_exclusions_match - compare native view identity and prefix boundaries
 * @rules: held immutable rules, or NULL
 * @view: held actual operation view supplied by M4 path interpretation
 * @name: normalized absolute operation path in that same view, or NULL
 * Return: True for a matching view and exact prefix/descendant; false otherwise.
 */
bool rns_exclusions_match(const struct rns_exclusions *rules,
			  const struct path *view, const char *name);

/**
 * rns_area_remap_prepare - allocate a mapping before CREATE publishes objects
 * @from: default workspace identity
 * @to: final resolved area identity
 * @uid: caller identity
 *
 * Context: CREATE mapping serialization held through commit or discard.
 * Return: Owned candidate/NULL for no change/errno. Active source cannot move.
 */
struct rns_area_remap *rns_area_remap_prepare(u64 from, u64 to, kuid_t uid);

/**
 * rns_area_remap_discard - release an unpublished request-owned mapping
 * @remap: owned candidate or NULL
 */
void rns_area_remap_discard(struct rns_area_remap *remap);

/**
 * rns_area_put - release one owned area reference
 * @area: area reference, or NULL
 *
 * Context: Final release is sleepable and outside the registry lock.
 */
void rns_area_put(struct rns_area *area);

/**
 * rns_area_hold - retain an independently held area for a storage reference
 * @area: caller-held live area
 * Return: The same area with one additional reference, or NULL for NULL input.
 */
struct rns_area *rns_area_hold(struct rns_area *area);

/**
 * rns_chain_alloc - prepare a private chain and hold its area and main task
 * @area: caller-held area
 * @chain_id: external identity within the area
 * @main: lifecycle task held by the caller; no task attribution is installed
 *
 * Return: Caller-owned chain or error pointer; release with rns_chain_put().
 */
struct rns_chain *rns_chain_alloc(struct rns_area *area, u64 chain_id,
				  struct task_struct *main);

/**
 * rns_chain_recover - obtain saved history's child without live task state
 * @area: held authorized parent, with storage preparation owned by the caller
 * @chain_id: saved external identity; never an old kernel handle
 *
 * Context: Sleepable. A new child stays private until history loading succeeds
 * and rns_chain_publish_recovered() commits it. Reuse preserves an existing
 * child's activity and history; the loading caller must not overwrite either.
 * Return: Owned new or existing child, or an error pointer. On loading failure,
 * put only the caller's reference; never remove another publisher's child.
 */
struct rns_chain *rns_chain_recover(struct rns_area *area, u64 chain_id);

/**
 * rns_chain_publish_recovered - publish a completely loaded inactive child
 * @chain: caller-held private child, with all M4/M5 preparation completed
 * @key: output instance identity, changed only on successful publication
 *
 * Context: Sleepable. No task association or current event may be installed.
 * Inactive history preparation may publish behind a frozen area gate; it does
 * not reopen admission. M4 excludes stopped catalog membership changes.
 * Return: Zero, -EEXIST competing child/area, -EALREADY published, -EINVAL
 * active candidate, -ESRCH retired/deleting, -EAGAIN current event, or allocation
 * errno. Failure preserves caller ownership and never removes a winner.
 */
int rns_chain_publish_recovered(struct rns_chain *chain,
				struct rns_chain_key *key);

/**
 * rns_chain_create_named - publish a usable chain and prepared mapping together
 * @area: caller-held authorized private or published parent
 * @chain_id: child identity
 * @main: held authorized lifecycle task
 * @policy: held immutable area policy
 * @remap: owned mapping candidate, consumed only on success
 *
 * Context: Sleepable. Rechecks mapping activity under the publication lock.
 * Return: Owned chain/errno; failed publication never exposes a partial child.
 */
struct rns_chain *rns_chain_create_named(struct rns_area *area, u64 chain_id,
					 struct task_struct *main,
					 struct rns_policy *policy,
					 struct rns_area_remap *remap);

/**
 * rns_tcc_chain_in_area - find a published chain within a held area
 * @area: caller-held area
 * @chain_id: external chain identity
 *
 * Return: Caller-owned chain or NULL. Release with rns_chain_put().
 */
struct rns_chain *rns_tcc_chain_in_area(struct rns_area *area, u64 chain_id);

/**
 * rns_chain_lookup - resolve a published instance using both identity fields
 * @key: previously published handle and generation
 *
 * Return: Caller-owned chain or NULL, never a replacement with a stale key.
 */
struct rns_chain *rns_chain_lookup(struct rns_chain_key key);

/**
 * rns_chain_put - release one owned chain reference
 * @chain: owned reference or NULL; final release is deferred outside locks
 * Context: Atomic except NMI, while the shared cleanup queue remains alive.
 * Acquires the M2 metadata lock. An inactive cold chain with only registry
 * ownership retires atomically; persistent history remains with its area.
 */
void rns_chain_put(struct rns_chain *chain);

/**
 * rns_tcc_event_unload - serialize final removal with effective binding publication
 * @chain: held original parent
 * @event_id: exact sealed event
 * @unload: atomic M4 callback checking pins and unlinking its own metadata
 * @context: borrowed callback state, retained throughout this call
 * Context: M4 history control is held. The callback must not sleep or call M2.
 * Return: True only after callback removal; false retains the event for later CKPT.
 * Effective task bindings, seed requests, fork and IPC reservations prevent removal.
 */
bool rns_tcc_event_unload(struct rns_chain *chain, u64 event_id,
			  bool (*unload)(void *context), void *context);

/**
 * rns_chain_event_id - query active or retained OPEN identity without a lease
 * @chain: caller-held chain
 * @active: require publication and an active main; false permits preparation
 *
 * Return: OPEN ID/zero absent or retired (also inactive if active); no authority.
 */
u64 rns_chain_event_id(struct rns_chain *chain, bool active);

/**
 * enum rns_chain_end - requested lifecycle transition, never a user flag
 * @RNS_CHAIN_INACTIVE: retain every event, including an empty OPEN
 * @RNS_CHAIN_EXIT: preserve history; retire only when M4 confirms it is empty
 * @RNS_CHAIN_REMOVE: explicitly authorized removal after history handling
 */
enum rns_chain_end {
	RNS_CHAIN_EXIT,
	RNS_CHAIN_INACTIVE,
	RNS_CHAIN_REMOVE,
};

/**
 * rns_chain_exit - end activity or retire under TCC lock, without task signals
 * @chain: caller-held chain, authorized by its control/history caller
 * @mode: lifetime-only inactivation, explicit EXIT, or prepared removal
 * Return: Zero (EXIT idempotent), -ESRCH inactive retired, -EALREADY removal,
 * -EBUSY pending removal, or -EINVAL mode. EXIT retains pending/history.
 */
int rns_chain_exit(struct rns_chain *chain, enum rns_chain_end mode);

/**
 * rns_tcc_task_exec - retire a pending seed whose native identity expired
 * @task: actual task after successful exec, identified by its held object
 *
 * Context: Atomic. Keep confirmed attribution and any pending seed that
 * already matches the task's new identity.
 */
void rns_tcc_task_exec(struct task_struct *task);

/**
 * rns_tcc_task_exit - end every actual relation of the exiting thread
 * @task: actual exiting task, whose identity is valid throughout the callback
 *
 * Context: Atomic; no allocation/sleep/global scan, unassociated exits only RCU.
 */
void rns_tcc_task_exit(struct task_struct *task);

/**
 * rns_area_remove - retire an empty area after persistence disposal
 * @area: caller-held area selected for removal
 *
 * Return: Zero/-EBUSY children/-EALREADY; no DEL or backing storage disposal.
 */
int rns_area_remove(struct rns_area *area);

/**
 * rns_tcc_fini - release registries after producers and object users stop
 *
 * Context: Teardown after producers synchronize, work drains and users stop.
 */
void rns_tcc_fini(void);

/**
 * rns_area_owner - read a successfully resolved area's owner
 * @area: held valid area
 *
 * Return: Immutable owner UID of the held area.
 */
kuid_t rns_area_owner(const struct rns_area *area);

/**
 * rns_area_id - read the external identity of a retained area
 * @area: held valid parent
 * Return: Immutable external area identity.
 */
u64 rns_area_id(const struct rns_area *area);

/**
 * rns_area_policy - borrow a successfully resolved area's installed policy
 * @area: held valid area
 *
 * Return: Borrowed immutable policy, valid for the held area's lifetime.
 */
struct rns_policy *rns_area_policy(const struct rns_area *area);

/**
 * rns_area_load_pending - identify history owned by an unpublished load
 * @area: held area, including a retired load awaiting deferred release
 * Return: True until successful publication. Used only to preserve saved native
 * resources during memory teardown; it does not authorize new loader actions.
 */
bool rns_area_load_pending(const struct rns_area *area);

/**
 * rns_area_install_root - retain the original CREATE view for a private area
 * @area: exclusively owned unpublished area
 * @root: held original CREATE root, including any chroot view
 * Context: Sleepable, before rules, storage or child publication. Retains an
 * independent path reference even when no exclusion prefixes are configured.
 * Return: Zero or errno; a previously installed root is never replaced.
 */
int rns_area_install_root(struct rns_area *area, const struct path *root);

/**
 * rns_area_root - borrow the immutable first CREATE root
 * @area: caller-held area
 * Return: Borrowed original view, or NULL when not yet installed. Caller keeps
 * the area alive for the entire use; never substitutes the current task root.
 */
const struct path *rns_area_root(const struct rns_area *area);

/**
 * rns_area_prepare_storage - prepare private-area persistence ownership
 * @area: exclusively held unpublished area with immutable inputs installed
 * Context: Sleepable. Prepares references only, not history loading or READY.
 * Return: Zero, -EALREADY if already prepared/published, or preparation errno.
 */
int rns_area_prepare_storage(struct rns_area *area);

/**
 * rns_area_storage - borrow the persistence context of a held area
 * @area: held valid area
 * Return: Borrowed context for the area's lifetime, or NULL before preparation.
 */
struct rns_persist_area *rns_area_storage(const struct rns_area *area);

/**
 * rns_area_workspace - borrow the directory supplied on first area creation
 * @area: held area whose immutable inputs have been installed
 * Context: Atomic except NMI. This is not a capture boundary or authorization.
 * Return: Borrowed file, valid while area is held, or NULL if none was supplied.
 */
struct file *rns_area_workspace(const struct rns_area *area);

/**
 * rns_chain_area - borrow the immutable parent of a held chain
 * @chain: held initialized chain, including a private or retired chain
 * Context: Atomic except NMI. Does not look up or publish registry membership.
 * Return: Borrowed parent; the chain keeps it alive until its final release.
 */
struct rns_area *rns_chain_area(const struct rns_chain *chain);

/**
 * rns_chain_id - read the external identity of a held chain
 * @chain: held initialized chain, including a private or retired chain
 * Context: Atomic except NMI. This is not a reusable handle or authorization.
 * Return: Immutable external chain identity within its parent area.
 */
u64 rns_chain_id(const struct rns_chain *chain);

/**
 * rns_chain_retired - inspect retirement on a successfully obtained chain
 * @chain: held valid chain
 *
 * Return: True when permanently retired.
 */
bool rns_chain_retired(const struct rns_chain *chain);

/**
 * rns_chain_exit_cleanup_pending - inspect empty EXIT retirement provenance
 * @chain: held valid chain
 *
 * Return: True only for an empty EXIT awaiting deferred history destruction.
 */
bool rns_chain_exit_cleanup_pending(const struct rns_chain *chain);

/**
 * rns_area_reclaim - permanently discard the selected area's history
 * @area: held resolved area with management authorization already checked
 *
 * Context: Sleepable. M2/M4/M5 serialize deletion against users. The caller's
 * reference is retained and workspace business files are not rolled back.
 * In-flight work, another deletion owner or an active replayer return -EBUSY.
 * M4 arbitrates idle frozen requests against their executors and external pins.
 * A backend error with irreversible effects retains the closed area for an
 * explicit DEL retry; a no-effect initial failure restores the prior area gate
 * and never changes any chain gate. Existing restore freezes remain in force.
 * Successful retirement preserves pre-existing holders until their final put.
 * Return: Zero or negative errno; partial effects are never implicitly retried.
 */
int rns_area_reclaim(struct rns_area *area);

/**
 * rns_tcc_init - initialize M2 facilities before task hooks start
 *
 * Return: Zero or negative errno; unsupported facilities remain deferred.
 */
int rns_tcc_init(void);

/**
 * rns_area_freeze - close area admission without waiting for existing work
 * @area: caller-held area; NULL is ignored
 */
void rns_area_freeze(struct rns_area *area);

/**
 * rns_area_unfreeze - explicitly reopen an area's admission
 * @area: caller-held area with successful restoration prerequisites
 */
void rns_area_unfreeze(struct rns_area *area);

/**
 * rns_chain_freeze - close only the selected chain's admission without waiting
 * @chain: caller-held chain; NULL is ignored
 */
void rns_chain_freeze(struct rns_chain *chain);

/**
 * rns_chain_unfreeze - explicitly reopen the selected chain's admission
 * @chain: caller-held chain with successful restoration prerequisites
 */
void rns_chain_unfreeze(struct rns_chain *chain);

/**
 * rns_gate_enter - admit one operation in both counting domains
 * @chain: caller-held published chain, retained through the paired exit
 *
 * Context: Atomic or sleepable, excluding NMI.
 * Return: Zero, -ESRCH retired, -EAGAIN frozen, or -EOVERFLOW.
 * Every success increments both counters, including a scoped replayer bypass.
 */
int rns_gate_enter(struct rns_chain *chain);

/**
 * rns_gate_exit - finish exactly one successful enter and wake both domains
 * @chain: retained chain of the successful enter; current need not be executor
 *
 * Context: Atomic or sleepable, excluding NMI. A rejected enter has no exit.
 */
void rns_gate_exit(struct rns_chain *chain);

/**
 * rns_gate_deny - observe selected admission without changing counters
 * @chain: caller-held chain
 *
 * Return: True for invalid, retired or frozen scope without its own replayer.
 */
bool rns_gate_deny(struct rns_chain *chain);

/**
 * rns_replayer_enter - register the current executor in an already frozen scope
 * @area: caller-held published area
 * @chain: caller-held selected chain, or NULL for area-wide restoration
 *
 * Context: Sleepable. Holds task, area, optional chain and module references.
 * One executor per area and one area per executor; overlap returns -EBUSY.
 * Return: Zero or a preparation/state error, without any implicit thaw.
 */
int rns_replayer_enter(struct rns_area *area, struct rns_chain *chain);

/**
 * rns_replayer_leave - end only the current executor's scoped registration
 * @area: caller-held area
 *
 * Context: Sleepable or atomic, excluding NMI. Cleanup is deferred after RCU.
 * Return: Zero, including repeat cleanup; -EPERM for another active executor.
 */
int rns_replayer_leave(struct rns_area *area);

/**
 * rns_replayer_task_exit - clear only associations indexed for the exiting task
 * @task: native task identity whose lifetime covers this exit notification
 *
 * Context: Atomic exit notification; no allocation, wait or global scan.
 */
void rns_replayer_task_exit(struct task_struct *task);

/**
 * rns_task_is_replayer - observe the current task's indexed registration
 *
 * Return: True for an active registration; ordinary tasks perform one lookup.
 */
bool rns_task_is_replayer(void);

/**
 * rns_gate_deadline - create one monotonic five-second completion deadline
 *
 * Return: Deadline reused across all batches and waits of the calling action.
 */
ktime_t rns_gate_deadline(void);

/**
 * rns_gate_wait - wait for selected in-flight counters within the shared budget
 * @area: caller-held scope parent
 * @chain: held selected chain, or NULL to wait for the complete area
 * @deadline: original monotonic deadline, never restarted after wakeups
 *
 * Context: Sleepable, outside completion locks and admitted operations.
 * Waits at most five seconds even for an incorrectly distant input deadline.
 * Return: Zero for complete counters, -ETIMEDOUT, or an invalid/retired scope.
 * Task termination is a separate prerequisite; this never thaws or resets work.
 */
int rns_gate_wait(struct rns_area *area, struct rns_chain *chain,
		  ktime_t deadline);
int rns_restore_gate_wait(struct rns_area *area, struct rns_chain *chain,
			  ktime_t deadline);

/* Candidate pre-write interfaces, not connected to BPF yet. */
void rns_area_prewrite_stop_freeze(struct rns_area *area);
void rns_area_prewrite_stop_saved(struct rns_area *area);
int rns_tcc_prewrite_stop_wait(struct rns_area *area, ktime_t deadline);
int rns_tcc_prewrite_cancel_begin(struct rns_area *area);
void rns_tcc_prewrite_cancel_end(struct rns_area *area, bool success);
int rns_tcc_prewrite_current_tag(struct rns_seed_value *tag);

/**
 * rns_tcc_prewrite_validate_current - revalidate before restarting admission
 * @file: optional caller-held native file retained while waiting
 * @tag: original coherent attribution retained before releasing the lease
 *
 * Context: Process context. Takes no prewrite, gate or event ownership and does
 * not allocate or wait. A later begin still rechecks atomically at publication.
 * Return: Zero for the same live, admitted tag or a negative errno.
 */
int rns_tcc_prewrite_validate_current(struct file *file,
				      const struct rns_seed_value *tag);
struct rns_prewrite *rns_tcc_prewrite_current_file(struct file *file,
						   struct rns_seed_value *tag);
struct rns_prewrite *rns_tcc_prewrite_begin(const struct rns_seed_value *tag,
					    struct file *file);
int rns_tcc_prewrite_promote(struct rns_prewrite *prewrite, struct file *file);
struct rns_chain *rns_tcc_prewrite_chain(struct rns_prewrite *prewrite);
int rns_tcc_prewrite_selector(struct rns_prewrite *prewrite, u64 *selector);
int rns_tcc_prewrite_abandon(struct rns_prewrite *prewrite);
int rns_tcc_prewrite_finish(struct rns_prewrite *prewrite);
int rns_tcc_prewrite_count(struct rns_area *area, u64 *count);

/**
 * rns_tcc_has_active_sessions - inspect published lifecycle associations
 *
 * Context: Atomic except NMI. The caller holds the manager mutex and excludes
 * in-flight manager users, serializing CREATE against this check and STOP.
 * Return: True if a published chain still has its lifecycle MAIN.
 */
bool rns_tcc_has_active_sessions(void);

/**
 * struct rns_chain_count - one lock-consistent registry observation
 * @filled: output entries holding independent chain references
 * @total: all published chains, independent of output capacity
 * @active: published chains with a lifecycle main
 */
struct rns_chain_count {
	size_t filled;
	size_t total;
	size_t active;
};

/**
 * rns_tcc_area_fill_chains - take an active-first held snapshot
 * @area: caller-held area
 * @out: output array, required only when capacity is nonzero
 * @capacity: output capacity; zero requests counts without references
 * @count: required output, cleared even on failure
 *
 * Context: Atomic or sleepable, excluding NMI; no allocations or waits.
 * Return: Zero, -EINVAL input, -ESRCH retired, or -ENOSPC truncated output.
 * On -ENOSPC the filled entries remain caller-owned. Only filled entries
 * must be released; total and active are counts, never array lengths.
 */
int rns_tcc_area_fill_chains(struct rns_area *area, struct rns_chain **out,
			     size_t capacity, struct rns_chain_count *count);

/**
 * rns_tcc_snapshot_put - release only the references actually filled
 * @out: filled array or NULL when filled is zero
 * @filled: number of independently held entries
 *
 * Each released slot is cleared; this never removes registry objects.
 */
void rns_tcc_snapshot_put(struct rns_chain **out, size_t filled);

struct rns_kill_plan;

/**
 * rns_tcc_kill_prepare - retain a complete fixed task snapshot before signaling
 * @area: held published parent, retained by caller through plan destruction
 * @scope: held selected chain, or NULL for the whole frozen area
 * @chains: complete held array, retained unchanged through plan destruction
 * @count: selected chain count, independent of report capacity
 * Context: Sleepable; scope is frozen. Caller serializes plan use and release.
 * M3 propagation must be settled. Owns task/PID references and all report storage.
 * Return: Owned plan or an error pointer; preparation sends no signals.
 */
struct rns_kill_plan *
rns_tcc_kill_prepare(struct rns_area *area, struct rns_chain *scope,
		     struct rns_chain *const *chains, size_t count);

/* Inspect and monotonically select from the same barrier-settled snapshot. */
/**
 * rns_tcc_kill_capacity - upper bound for a prepared termination report
 * @plan: caller-owned prepared plan, retained until the corresponding put
 * Return: Number of prepared process groups, including groups not yet killed.
 */
size_t rns_tcc_kill_capacity(const struct rns_kill_plan *plan);

bool rns_tcc_kill_has_event(struct rns_kill_plan *plan, u64 chain_id, u64 event_id);
int rns_tcc_kill_select(struct rns_kill_plan *plan, const bool *selected, size_t count);
int rns_tcc_kill_run_begin(struct rns_kill_plan *plan, ktime_t *deadline);
int rns_tcc_kill_run_until(struct rns_kill_plan *plan, ktime_t deadline);

/**
 * rns_tcc_kill_run - send outstanding signals and wait on the same held tasks
 * @plan: exclusively used prepared plan; selected scope remains frozen
 * Context: Sleepable. Each call shares one five-second deadline across waits.
 * Rechecks identities and current ancestry. Successful signals are not resent;
 * errors retain snapshot, submission progress and reports. Never thaws scope.
 * Return: Zero only after eligible groups and in-flight operations have drained.
 */
int rns_tcc_kill_run(struct rns_kill_plan *plan);

/**
 * rns_tcc_kill_report_range - read a bounded range of confirmed terminations
 * @plan: held plan, serialized with execution by its caller
 * @offset: entries to skip among confirmed reports, not among task groups
 * @out: optional initialized output array, NULL only with capacity zero
 * @capacity: maximum entries to copy
 * @filled: initialized to zero, actual copied entries
 * @total: initialized to zero, all confirmed reports including skipped entries
 *
 * Each call observes current exits; stable pagination requires a drained plan.
 * No signals are sent and no reports are consumed. An offset at or beyond the
 * current total copies no entries. PID values use the caller's namespace.
 * Context: Sleepable.
 * Return: Zero or -EINVAL for invalid arguments.
 */
int rns_tcc_kill_report_range(struct rns_kill_plan *plan, size_t offset,
			      struct rns_task_entry *out, size_t capacity,
			      size_t *filled, size_t *total);

/**
 * rns_tcc_kill_report_pid - retain one original confirmed termination identity
 * @plan: exclusively held original termination plan
 * @offset: ordinal in the same confirmed sequence as kill_report_range
 * Context: Caller serializes plan use; no task lookup or allocation occurs.
 * Return: Owned PID reference, or NULL when no such observation exists.
 */
struct pid *rns_tcc_kill_report_pid(struct rns_kill_plan *plan, size_t offset);

/**
 * rns_tcc_kill_report - observe confirmed termination without sending signals
 * @plan: held plan, serialized with execution by its caller
 * @out: optional initialized output array, NULL only with capacity zero
 * @capacity: report capacity, never a processing limit
 * @filled: initialized to zero, actual copied entries
 * @total: initialized to zero, all confirmed terminated processes
 * Context: Sleepable. Project retained PID identities into the caller's namespace.
 * Return: Zero or invalid input; reporting does not acknowledge or consume state.
 */
int rns_tcc_kill_report(struct rns_kill_plan *plan, struct rns_task_entry *out,
			size_t capacity, size_t *filled, size_t *total);

/**
 * rns_tcc_kill_put - release a plan after its owning request no longer needs it
 * @plan: exclusively owned plan, or NULL; no execution/report remains active
 * Context: Sleepable while M2 cleanup facilities remain alive. No implicit thaw.
 */
void rns_tcc_kill_put(struct rns_kill_plan *plan);

#endif /* _RNS_TCC_H */
