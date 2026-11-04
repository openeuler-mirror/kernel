/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _RNS_CR_H
#define _RNS_CR_H

#include <linux/types.h>
#include <linux/errseq.h>
#include <linux/path.h>
#include "rns_capture.h"
#include "rns.h"

struct rns_area;
struct rns_chain;
struct rns_policy;
struct rns_exclusions;
struct rns_event;
struct work_struct;
struct rns_trash_ref;
struct rns_log_item;
struct rns_log_ref;
struct rns_log_index;
struct rns_catalog;
struct rns_chain_key;

/**
 * struct rns_rebuild_info - saved baseline and allocation watermarks
 * @baseline: original opening boundary, retained even for an empty history
 * @event_highwater: saved global event identity limit
 * @order_highwater: saved global operation/boundary limit
 */
struct rns_rebuild_info {
	u64 baseline, event_highwater, order_highwater;
};

struct renamedata;
struct rns_rename_record;

#define RNS_IDENTITY_HANDLE_WORDS 32U

/**
 * struct rns_saved_identity - filesystem-native identity for persistence coding
 * @uuid: exact filesystem UUID bytes
 * @magic: original filesystem type identifier
 * @ino: original inode number
 * @generation: original inode incarnation
 * @mode: original file type bits only
 * @handle_type: filesystem-native exported handle type
 * @handle_words: initialized 32-bit words in handle
 * @handle: native handle words, separately endian-encoded by M5
 *
 * This is a native descriptor, never written verbatim as an on-disk structure.
 */
struct rns_saved_identity {
	u8 uuid[16];
	u64 magic, ino;
	u32 generation, mode, handle_type, handle_words;
	u32 handle[RNS_IDENTITY_HANDLE_WORDS];
};

struct rns_identity_saved;
struct rns_mount_entry;

/**
 * struct rns_file_identity - owned native file view for capture and replay
 * @path: held native path; persisted missing directories retain only the mount
 * @inode: held native inode, NULL for empty output or a missing directory
 * @ino: original inode number, never sufficient to resolve a missing object
 * @generation: native inode generation recorded with its identity
 * @saved: optional shared decoder descriptor for missing-directory export
 * @route: owned immutable registered mount route observed with this identity
 * @object_id: decoder-local missing-directory marker, zero for native capture
 * @wb_since: writeback error state sampled when a deleted or replaced victim
 *	is captured; meaningful only with @wb_sampled
 * @wb_sampled: @wb_since was sampled; never set for decoded identities
 */
struct rns_file_identity {
	struct path path;
	struct inode *inode;
	u64 ino;
	u32 generation;
	u64 object_id;
	struct rns_identity_saved *saved;
	struct rns_mount_entry *route;
	errseq_t wb_since;
	bool wb_sampled;
};

/**
 * rns_path_identity_encode - describe a held native object without pathname lookup
 * @identity: held native object or decoded missing directory with saved handle
 * @saved: required output, cleared on failure
 * Context: Sleepable; caller retains the object or missing directory mount.
 * Missing directories only re-export their validated original descriptor; this
 * does not resolve the handle or authorize a native filesystem operation.
 * Return: Zero or errno; no fallback to an unverified same-named object.
 */
int rns_path_identity_encode(const struct rns_file_identity *identity,
			     struct rns_saved_identity *saved);

/**
 * struct rns_saved_view - native identities for a persisted mount location
 * @root: original CREATE root, including any chroot subdirectory; all-zero
 *	when that root cannot be exported and the route targets another filesystem
 * @mount: actual mount root, including any bind-subdirectory root
 *
 * The mount location relative to root is stored separately as a bounded string.
 * Native mount IDs and namespace pointers are not durable identities.
 */
struct rns_saved_view {
	struct rns_saved_identity root, mount;
};

/**
 * rns_path_route_encode - snapshot a held object's original registered view
 * @identity: held original object identity
 * @root: held original CREATE root, not the current task's implicit root
 * @saved: output native root identities
 * @name: output mount location relative to root
 * @capacity: output size including NUL, at most PATH_MAX
 * Context: Sleepable. Requires the existing registered route for another mount.
 * Return: Zero or errno; outputs are cleared on failure.
 */
int rns_path_route_encode(const struct rns_file_identity *identity,
			  const struct path *root, struct rns_saved_view *saved,
			  char *name, size_t capacity);

/**
 * rns_path_route_resolve - match a saved mount location in an explicit CREATE view
 * @root: held current authorized CREATE root; checked against the saved
 *	identity unless it was unexportable and the saved route targets another FS
 * @saved: original native root identities
 * @name: original absolute mount location relative to root
 * @mount: owned matched mount output; caller releases with mntput()
 * Context: Sleepable. Matches root, location, and mount-root identity; an
 * unexportable root is accepted only for a route to another filesystem. May
 * reconstruct a missing runtime route from that validated persisted view.
 * Object handle decoding remains separate. Never searches by device number.
 * Return: Zero or the lookup/identity error, leaving output NULL on failure.
 */
int rns_path_route_resolve(const struct path *root, const struct rns_saved_view *saved,
			   const char *name, struct vfsmount **mount);

/**
 * rns_path_view_encode - export the native root identity of a held mount view
 * @mount: held original mount, including a bind-subdirectory root
 * @saved: required mount-root identity output
 * Context: Sleepable. Uses the same filesystem UUID and export handle encoding
 * as object identities. The caller separately preserves the registered route;
 * a root identity alone cannot distinguish two binds of the same root.
 * Return: Zero or the native identity/encoding error.
 */
int rns_path_view_encode(struct vfsmount *mount, struct rns_saved_identity *saved);

/**
 * rns_path_view_match - require the saved root to be this mount's actual root
 * @mount: held candidate selected by the original registered route
 * @saved: original persisted mount-root identity
 * Context: Sleepable. Does not search other mounts or substitute the workspace.
 * Return: Zero for the exact native root, or errno. Route and namespace matching
 * remain the caller's responsibility before this filesystem-root check.
 */
int rns_path_view_match(struct vfsmount *mount, const struct rns_saved_identity *saved);

/**
 * rns_path_identity_decode - resolve a saved identity in an already matched mount
 * @mount: held original native view, independently resolved by the loader
 * @saved: validated descriptor from storage
 * @identity: required owned output, cleared on failure
 * Context: Sleepable. Checks filesystem, inode generation, type and containment.
 * Return: Zero or errno; release successful output with rns_path_file_put.
 */
int rns_path_identity_decode(struct vfsmount *mount,
			     const struct rns_saved_identity *saved,
			     struct rns_file_identity *identity);

/**
 * rns_path_directory_decode_native - decode a filesystem-scoped private parent
 * @mount: held original mount already matched by the saved route
 * @saved: complete persisted native directory identity
 * @identity: owned output, released with rns_path_file_put on success
 *
 * Private preservation directories may be above a bind mount's visible root.
 * Context: Sleepable. Checks the original filesystem and native directory
 * identity under its superblock root; the caller must check private ownership.
 * Return: Zero or the decode error; never creates a directory.
 */
int rns_path_directory_decode_native(struct vfsmount *mount,
				     const struct rns_saved_identity *saved,
				     struct rns_file_identity *identity);

/**
 * enum rns_record_kind - original semantics of a byte-preserving record
 * @RNS_RECORD_WRITE: ordinary iterator or legacy write
 * @RNS_RECORD_RANGE: copy, clone or dedupe with its original arguments
 * @RNS_RECORD_FALLOCATE: native allocation, zero, punch or shifted range
 * @RNS_RECORD_TRUNCATE: native size change with its complete removed tail
 * @RNS_RECORD_CREATE: observed new native object, identified before parent unlock
 * @RNS_RECORD_RMDIR: removed directory with its original name and metadata
 * @RNS_RECORD_UNLINK: removed non-directory with an owned recovery hardlink
 * @RNS_RECORD_RENAME: one move, replacement, exchange or whiteout operation
 */
enum rns_record_kind {
	RNS_RECORD_WRITE,
	RNS_RECORD_RANGE,
	RNS_RECORD_FALLOCATE,
	RNS_RECORD_TRUNCATE,
	RNS_RECORD_CREATE,
	RNS_RECORD_RMDIR,
	RNS_RECORD_UNLINK,
	RNS_RECORD_RENAME,
};

/**
 * enum rns_create_state - observed creation outcome while parent remains locked
 * @RNS_CREATE_ABSENT: no new object was observed for this operation
 * @RNS_CREATE_PRESENT: native creation indication and actual object agree
 * @RNS_CREATE_UNKNOWN: side effects or identity could not be determined
 */
enum rns_create_state {
	RNS_CREATE_ABSENT,
	RNS_CREATE_PRESENT,
	RNS_CREATE_UNKNOWN,
};

/**
 * struct rns_structural_state - owned original namespace and native metadata
 * @parent: owned original parent view
 * @parent_inode: independently held original directory
 * @parent_ino: original parent identity
 * @parent_generation: original parent incarnation
 * @parent_object_id: persisted directory identity, zero for native capture
 * @parent_saved: owned original handle when the parent has no native inode
 * @parent_atime: original parent access time before the namespace operation
 * @parent_mtime: original parent modification time before the operation
 * @parent_times_valid: parent times were captured; false for legacy history
 * @mode: original type/permissions for removal, requested type for creation
 * @uid: original owner for removal, observed owner for creation
 * @gid: original group for removal, observed group for creation
 * @atime: source access time before removal or observed after creation
 * @mtime: source modification time before removal or observed after creation
 * @ctime: source change time before removal or observed after creation
 * @device: actual special-node device, zero for a directory
 * @links: original link count before internal preservation
 * @name: complete original child name, not re-read after completion
 * @state: observed creation outcome, independent of a later open error
 * @result_known: whether result is an actual VFS result
 * @removed: directory death confirmed while the original parent was locked
 */
struct rns_structural_state {
	struct path parent;
	struct inode *parent_inode;
	u64 parent_ino;
	u32 parent_generation;
	u64 parent_object_id;
	struct rns_identity_saved *parent_saved;
	struct timespec64 parent_atime, parent_mtime;
	bool parent_times_valid;
	umode_t mode;
	kuid_t uid;
	kgid_t gid;
	struct timespec64 atime, mtime, ctime;
	dev_t device;
	unsigned int links;
	char name[NAME_MAX + 1];
	enum rns_create_state state;
	bool result_known, removed;
};

/**
 * struct rns_rename_state - both original namespace slots and their mode
 * @source: owned original source parent, name and metadata
 * @target: owned original target parent, name and replacement metadata
 * @identity: owned target identity, with no inode for an originally empty slot
 * @whiteout: held native whiteout, NULL unless its actual creation was observed
 * @whiteout_ino: confirmed whiteout object number
 * @whiteout_generation: confirmed whiteout incarnation
 * @flags: unchanged original native rename flags
 */
struct rns_rename_state {
	struct rns_structural_state source, target;
	struct rns_file_identity identity;
	struct inode *whiteout;
	u64 whiteout_ino;
	u32 whiteout_generation;
	unsigned int flags;
};

/**
 * rns_path_identity_get - retain an exact native positive-inode operation view
 * @path: caller-held path supplied by the native operation
 * @identity: empty output, kept empty on failure
 * Context: Atomic except NMI. No lookup, allocation or inode lock acquisition.
 * Return: Zero with independent path/inode references, or negative errno.
 */
int rns_path_identity_get(const struct path *path,
			  struct rns_file_identity *identity);

/**
 * rns_path_file_valid - verify an owned view still identifies the saved object
 * @identity: caller-owned initialized identity
 * Context: Atomic except NMI. Does not resolve names or authorize modification.
 * Return: True for the same native inode/number/generation; false otherwise.
 */
bool rns_path_file_valid(const struct rns_file_identity *identity);

/**
 * rns_path_replay_check - reject an attached source moved from its saved route
 * @identity: caller-held original native view
 * Context: Sleepable, with no native inode locks held. A detached view remains
 * usable through its retained native references; this does not resolve names.
 * Return: Zero for an unchanged or detached route, or -ESTALE for a moved mount.
 */
int rns_path_replay_check(const struct rns_file_identity *identity);

/**
 * rns_path_file_hold - acquire ownership after copying a borrowed identity
 * @identity: shallow copy of a caller-retained identity
 * Context: Atomic except NMI. Acquires native and optional descriptor references;
 * the caller subsequently returns this owned copy with rns_path_file_put().
 */
void rns_path_file_hold(struct rns_file_identity *identity);

/**
 * rns_path_identity_missing - own a proven missing directory's saved descriptor
 * @mount: held original filesystem view
 * @saved: validated original native directory identity
 * @object_id: nonzero identity proven by removal history or a saved mapping
 * @identity: empty owned output, cleared on failure
 * Context: Sleepable. This does not prove absence or authorize native changes;
 * the caller must already have established the missing-directory relationship.
 * Return: Zero or errno; allocation is charged and descriptors can be shared.
 */
int rns_path_identity_missing(struct vfsmount *mount,
			      const struct rns_saved_identity *saved, u64 object_id,
			      struct rns_file_identity *identity);

/**
 * rns_path_file_put - release an owned native file identity
 * @identity: initialized identity or NULL; reset to empty after release
 * Context: Sleepable. Atomic/NOWAIT completion must defer this destruction
 * using already prepared work. Releasing references does not delete files.
 */
void rns_path_file_put(struct rns_file_identity *identity);

/**
 * rns_path_name_locked - snapshot a name without performing VFS lookup
 * @path: held exact native operation path, never reconstructed from a dentry
 * @root: held original CREATE root
 * @buffer: output, cleared on failure
 * @capacity: output size including NUL, bounded by PATH_MAX
 * Context: Sleepable with a native inode lock held. The mount registry lock
 * never encloses VFS lookup or final path destruction. Mount transitions must
 * match the original registered route; names use a bounded RCU/rename snapshot.
 * Return: Zero, EXDEV outside root, ESTALE unknown/moved route, or errno.
 */
int rns_path_name_locked(const struct path *path, const struct path *root,
			 char *buffer, size_t capacity);

/**
 * rns_path_excluded_capture - apply mechanism and original path exclusions
 * @rules: caller-held rules, or NULL
 * @path: exact native view, possibly a negative creation target
 * @gfp: original caller allocation restrictions
 * @excluded: true for procfs/sysfs or a complete original-view prefix match
 * Context: May hold native inode locks. Non-sleepable callers must supply an
 * atomic/NOWAIT mask. Mapping readers use RCU; rename races restart the
 * snapshot internally. Temporary resources use preallocated cleanup work while
 * M4's release queue is alive.
 * Return: Zero or a preparation errno; errors cannot authorize skipping capture.
 */
int rns_path_excluded_capture(const struct rns_exclusions *rules,
			      const struct path *path, gfp_t gfp, bool *excluded);

/**
 * rns_cr_queue_release - defer already prepared resource destruction
 * @work: initialized work belonging exclusively to its resource owner
 * Context: Any capture context while M4 is initialized and not stopped.
 * The caller must prevent a second queueing until the work has been consumed.
 */
void rns_cr_queue_release(struct work_struct *work);

/**
 * rns_trash_mount_prepare - prepare private hardlink storage outside inode locks
 * @mount: held native view with its exact mount and idmap
 * Context: Sleepable control/CREATE preparation while M4 is initialized.
 * Unsupported or read-only mounts need no directory; a later link reports the
 * actual unavailable capability. Existing directories must retain private mode.
 * Return: Zero or preparation errno; no business file is deleted or rolled back.
 */
int rns_trash_mount_prepare(const struct path *mount);

/**
 * rns_trash_mount_clear - drop registered directory references after producers
 * Context: Sleepable, no native inode locks. Does not delete saved hardlinks.
 */
void rns_trash_mount_clear(void);

/**
 * rns_trash_path - borrow the preserved object's native view
 * @reference: held preservation reference
 * Return: Borrowed backup path, valid until the reference is released.
 */
const struct path *rns_trash_path(const struct rns_trash_ref *reference);

/**
 * rns_trash_release - release an owner and remove the backup after its last user
 * @reference: owned reference; NULL is ignored
 * Context: Sleepable outside native inode locks. Names and inode identity are
 * revalidated under the original private-parent lock before VFS unlink.
 * Return: Zero after releasing this owner; the final owner removes the link.
 * Errors retain the final reference for retry.
 */
int rns_trash_release(struct rns_trash_ref *reference);
struct rns_trash_ref *rns_trash_round_prepare(const struct path *victim, const char *name,
					      bool *created);
void rns_trash_retire(struct rns_trash_ref *reference);
int rns_trash_mount_sync(struct vfsmount *mount, const struct rns_saved_identity *parent);

/**
 * rns_trash_parent_encode - save the exact native preservation directory
 * @reference: held preservation link with an independently owned parent
 * @saved: initialized native descriptor output, not an on-disk structure
 * Context: Sleepable; no caller-owned native inode lock.
 * Return: Zero or the native encoding error.
 */
int rns_trash_parent_encode(const struct rns_trash_ref *reference,
			    struct rns_saved_identity *saved);

/**
 * rns_trash_forget - drop a memory handle without deleting its disk hardlink
 * @reference: owned handle, or NULL; never a pending cleanup entry
 * Context: Sleepable outside native inode locks. The caller must already have
 * transferred the link to confirmed persistent history, or be aborting a reload
 * of an already-owned disk link. This function does not confirm persistence.
 * A failed save or permanent history consumption must not use this operation.
 */
void rns_trash_forget(struct rns_trash_ref *reference);

/**
 * rns_trash_reopen - validate and acquire an existing persisted recovery link
 * @mount: held exact original mount, registered during load preparation
 * @parent: saved private-directory identity, or NULL for old mount-root records
 * @name: NUL-terminated saved private basename, never an arbitrary path
 * @ino: expected native inode number from validated persisted identity
 * @generation: expected native inode incarnation
 * Context: Sleepable outside native inode locks, while M4 is initialized. M5
 * serializes reload against disk ownership changes and checks filesystem/mount
 * identity before calling. No link is created or deleted, including on failure.
 * Each reopened handle is independently owned.
 * when decoding multiple records, not independent destructive reopen handles.
 * Abort with rns_trash_forget(); consume only after history commit with release.
 * Return: Owned memory handle, ENOENT for missing link, ESTALE for mismatch,
 * EOPNOTSUPP for unregistered mount, or the actual validation/allocation error.
 */
struct rns_trash_ref *
rns_trash_reopen(struct vfsmount *mount, const struct rns_saved_identity *parent,
		 const char *name, u64 ino, u32 generation);

/**
 * rns_cr_capture_alloc_failed - retain memory pressure for the next checkpoint
 * @chain: borrowed live chain identifying the affected area
 *
 * Context: Any capture context, including atomic and held filesystem locks.
 * M4 records a sticky indication without allocation, waiting or filesystem I/O.
 * It must not lose a concurrent failure when checkpoint processing consumes it.
 * This does not create a GAP or authorize the rejected modification. The caller
 * retains its original errno and chain ownership. The indication is shared
 * across the instance; it does not impose a per-chain memory limit.
 */
void rns_cr_capture_alloc_failed(struct rns_chain *chain);

/**
 * struct rns_cr_budget - immutable byte target for one finite CKPT attempt
 * @resident: all accounted M4 allocations still held at snapshot time
 * @logs: resident record/preimage bytes, including deferred final releases
 * @target: approximately 30 percent of logs, rounded up, or zero without work
 * @failure_generation: allocation failure observation for completion matching
 * @requested: threshold reached or an allocation failure remains unhandled
 *
 * The history owner also fixes its record selection boundary. This byte target
 * does not select records, authorize retirement or follow a growing log tail.
 */
struct rns_cr_budget {
	u64 resident, logs, target, failure_generation;
	bool requested;
};

/**
 * rns_cr_memory_charge - account an owned allocation before publishing it
 * @bytes: actual allocation bytes, including object and payload storage
 * @log: include these bytes in the resident history/offload working set
 * Context: Atomic except NMI. No allocation, sleeping or filesystem calls.
 * Return: Zero or -EOVERFLOW with both counters unchanged. There is no quota;
 * failure requires the caller to release its unpublished allocation.
 */
int rns_cr_memory_charge(u64 bytes, bool log);

/**
 * rns_cr_memory_release - subtract bytes after their final physical release
 * @bytes: allocation bytes previously charged in this same category
 * @log: the original allocation's history classification
 * Context: Atomic except NMI. Persistence alone must not call this function.
 * Return: Zero or -EINVAL for an invalid debit, with both counters unchanged.
 */
int rns_cr_memory_release(u64 bytes, bool log);

/**
 * rns_cr_budget_snapshot - fix the byte target without changing capture policy
 * @threshold_mb: active configuration threshold in MiB, nonzero
 * @budget: required caller-owned output, cleared on error
 * Context: Atomic except NMI. A concurrent allocation remains in the ledger
 * but does not enlarge this snapshot. Callers separately protect/select the
 * finite stable record set and perform any required M5 handoff.
 * Return: Zero or -EINVAL for a missing output or unrepresentable threshold.
 */
int rns_cr_budget_snapshot(u64 threshold_mb, struct rns_cr_budget *budget);

/**
 * rns_cr_budget_complete - acknowledge a successfully handled finite attempt
 * @budget: unmodified snapshot used by that attempt, or NULL
 * Context: Atomic except NMI. Call only after successful handoff, or after
 * establishing that the finite selected range has no releasable records.
 * A failed attempt leaves its allocation-failure indication pending. A new
 * failure after the snapshot remains pending even if this attempt succeeds.
 * This neither subtracts bytes nor claims that usage is below the threshold.
 */
void rns_cr_budget_complete(const struct rns_cr_budget *budget);

/**
 * rns_cr_rename_prepare - reserve one native rename with both original names
 * @chain: held admitted chain
 * @event: pinned exact event
 * @rd: borrowed original VFS arguments, including idmaps and exact flags
 * @source: exact original native source child view
 * @target: exact original native destination child view, possibly negative
 * @gfp: sleepable NOFS allocation context
 *
 * Own both original paths, parents, identities and completion storage before
 * returning. Either excluded path excludes the entire operation. Parent locks
 * are held; child inode locks have not yet been acquired by vfs_rename. Preserve
 * a replaced non-directory by owned hardlink, a replaced directory by metadata.
 * EXCHANGE exchanges two identities, not two independent replacements. WHITEOUT
 * additionally needs the resulting whiteout identity at the original name.
 * Preallocate observation and incomplete-history reporting for every mode;
 * never degrade flags to ordinary rename. No inode-pin replacement for trash.
 * Return: Owned record, NULL for exclusion, or an error pointer. Before M4
 * delivery returns -EOPNOTSUPP. Failure unwinds only this attempt's resources.
 */
struct rns_rename_record *rns_cr_rename_prepare(struct rns_chain *chain,
						struct rns_event *event,
						struct renamedata *rd,
						const struct path *source,
						const struct path *target, gfp_t gfp);

/**
 * rns_cr_rename_finish - consume one exact rename attempt after native execution
 * @record: owned reservation, consumed for success and failure
 * @rd: original VFS arguments; dentries may have moved or exchanged names
 * @result: actual vfs_rename result, including later LSM or delegation failure
 * @whiteout: held native whiteout at the original name, or NULL if unobserved
 *
 * Context: Atomic fexit, original parents still locked, child locks released.
 * Use saved names/identities, never infer original paths from moved dentries.
 * Capture final identities while protected. For ext4, whiteout comes from the
 * matched native creation and initialization, not a later pathname lookup.
 * NULL is not proof of absence; use a protected positive dentry if available.
 * A cache miss cannot prove absence. Unknown identity or partial
 * failure must preserve recovery resources and report incomplete history,
 * never publish an ordinary successful rename. A retry is a separate attempt.
 * Cleanup needing sleep uses preallocated work; no new mandatory allocation.
 * Borrowed rd, whiteout, chain and event expire when this call returns.
 */
void rns_cr_rename_finish(struct rns_rename_record *record,
			  struct renamedata *rd, int result, struct inode *whiteout);

/**
 * struct rns_truncate_record - capture fields in an M4-owned size-change record
 * @source: held stable backing inode, borrowed until record consumption
 * @before: original truncated tail, empty when extending or retaining size
 * @requested: requested native size
 * @atime: original source access time
 * @mtime: original source modification time
 */
struct rns_truncate_record {
	struct inode *source;
	struct rns_preimage before;
	loff_t requested;
	struct timespec64 atime, mtime;
};

/**
 * rns_cr_truncate_prepare - reserve the actual view and size-change identity
 * @chain: held admitted chain
 * @event: pinned exact event
 * @path: exact native setattr target view under its inode lock
 * @gfp: sleepable NOFS allocation context
 *
 * Own path/view and stable backing identity, and initialize an empty before
 * image. Source content/size must be protected by the native operation's locks
 * and remain the mutation source through completion, including layered paths.
 * Preallocate completion and incomplete-history reporting; no mandatory final
 * allocation. Chain/event remain borrowed until finish consumes the record.
 * Return: Owned record, NULL for explicit exclusion, or an error pointer.
 * Before M4 delivery returns -EOPNOTSUPP without authorizing truncation.
 */
struct rns_truncate_record *rns_cr_truncate_prepare(struct rns_chain *chain,
						    struct rns_event *event,
						    const struct path *path,
						    gfp_t gfp);

/**
 * rns_cr_truncate_finish - consume a size-change record and captured tail
 * @record: owned record and preimage, consumed on every call
 * @executed: false for preparation cancellation before native execution
 * @result: actual notify_change result, or preparation error when not executed
 * @size: backing inode size at completion while native locking still applies
 *
 * Context: Atomic fexit or sleepable cancellation under the native inode lock.
 * Cancellation cannot publish a successful TRUNCATE. Executed failure may have
 * effects; compare saved state and preserve known changes or report incomplete
 * history without dropping the prepared tail. Cleanup needing sleep must be
 * deferred using preallocated work. Borrowed gate/event expire after return.
 */
void rns_cr_truncate_finish(struct rns_truncate_record *record, bool executed,
			    int result, loff_t size);

struct rns_unlink_record;

/**
 * rns_cr_unlink_prepare - reserve removal identity and its hardlink recovery
 * @chain: held admitted chain
 * @event: pinned exact event
 * @path: native victim view under its parent lock; victim inode is unlocked
 * @gfp: sleepable allocation context with filesystem reclaim disabled
 *
 * Capture the original path/view and object identity and establish the owned
 * internal hardlink before returning success. Take and release the victim lock
 * for metadata, then call full vfs_link with the victim unlocked. Native lock
 * order is original parent, private directory, non-directory victim.
 * Do not substitute an inode pin for the required hardlink. Own all per-attempt
 * recovery and completion resources; chain/event remain borrowed until finish.
 * M3 suppresses nested capture while this synchronous preparation executes.
 * Return: Owned record, NULL for explicit exclusion, or an error pointer.
 * Failure unwinds only resources of this attempt in a legal lock context;
 * deferred release must not depend on new fallible allocation. Before M4
 * delivery returns -EOPNOTSUPP without authorizing removal.
 */
struct rns_unlink_record *rns_cr_unlink_prepare(struct rns_chain *chain,
						struct rns_event *event,
						const struct path *path, gfp_t gfp);

/**
 * rns_cr_unlink_finish - consume one exact native unlink attempt
 * @record: owned reservation and hardlink, consumed on every call
 * @victim: held original inode, not a fresh pathname lookup
 * @result: actual vfs_unlink return value, including delegation retry
 *
 * Context: Atomic fexit with gate/event held and parent still locked. Publish
 * successful removal only for confirmed native success and original identity.
 * A failed or delegated attempt must not publish an ordinary UNLINK; retain
 * partial effects through preallocated incomplete-history reporting if needed.
 * Failure releases only this attempt's preservation. Trash unlink and other
 * sleeping cleanup are deferred without new mandatory allocation. A later
 * retry prepares a new independent record. Borrowed references expire on return.
 */
void rns_cr_unlink_finish(struct rns_unlink_record *record,
			  struct inode *victim, int result);

struct rns_rmdir_record;

/**
 * rns_cr_rmdir_prepare - reserve directory identity and recovery metadata
 * @chain: held admitted chain
 * @event: pinned exact event
 * @path: actual native victim view under parent and victim inode locks
 * @gfp: sleepable allocation context with filesystem reclaim disabled
 *
 * Own the exact path/view, parent and victim identity, mode, uid, gid and
 * timestamps before deletion. Directories do not use hardlink preservation.
 * Preallocate completion and incomplete-history reporting resources. The
 * record borrows chain/event until finish and owns all recovery resources.
 * Return: Owned record, NULL for explicit exclusion, or an error pointer.
 * Before M4 delivery returns -EOPNOTSUPP without authorizing deletion.
 */
struct rns_rmdir_record *rns_cr_rmdir_prepare(struct rns_chain *chain,
					      struct rns_event *event,
					      const struct path *path, gfp_t gfp);

/**
 * rns_cr_rmdir_finish - consume a directory removal reservation exactly once
 * @record: owned reservation, consumed for success and failure
 * @victim: held original inode, never resolved again through the pathname
 * @removed: native S_DEAD observed before the original parent unlock
 *
 * Context: Atomic parent-unlock entry with event/gate still held. Success identifies
 * the deleted object from the prepared identity and held inode. The inode was
 * live when prepared; vfs_rmdir sets S_DEAD only after successful removal.
 * A live directory still at its original name, parent and link count cancels
 * the unused reservation; it does not make the event incomplete.
 * No final syscall errno is claimed by this observation. An unconfirmed result must
 * never publish an ordinary successful RMDIR. Preserve any partial effects
 * using preallocated incomplete-history reporting when absence of effects
 * cannot be established. Cleanup needing sleep is deferred without a new
 * mandatory allocation. Neither the borrowed victim nor chain/event may be
 * used after returning unless M4 acquired its own references beforehand.
 */
void rns_cr_rmdir_finish(struct rns_rmdir_record *record,
			 struct inode *victim, bool removed);

struct rns_create_record;

/**
 * rns_cr_create_prepare - reserve a create record before the native mutation
 * @chain: held admitted chain
 * @event: pinned exact event
 * @path: exact native negative-child view, protected by the native parent lock
 * @mode: native creation type and permissions
 * @gfp: required allocation context, GFP_ATOMIC for non-sleepable LSM
 *
 * Resolve and own the operation path/view and preallocate final identity and
 * failure reporting storage. No new mandatory allocation at completion. M4
 * rejects unsupported or ambiguous views before mutation, never guessing a
 * path. The record borrows chain/event until finish consumes it.
 * Return: Owned record, NULL for explicit exclusion, or error pointer.
 * Before M4 delivery returns -EOPNOTSUPP without creating history.
 */
struct rns_create_record *rns_cr_create_prepare(struct rns_chain *chain,
						struct rns_event *event,
						const struct path *path,
						umode_t mode, gfp_t gfp);

/**
 * rns_cr_create_finish - consume a prepared create record at native completion
 * @record: owned prepared record, consumed on every call
 * @dentry: borrowed native result dentry, still under the parent lock
 * @result: actual VFS result, not an earlier LSM verdict
 * @state: object outcome observed before parent unlock
 * @result_known: false when only creation state, not an open result, is known
 *
 * Context: Atomic tracing exit, with event/gate admission still held. Capture
 * the actual resulting inode identity before returning. Failure must never
 * publish a successful CREATE against a reusable pathname. An open may fail
 * after a successful creation; PRESENT still records that actual object.
 * UNKNOWN is never converted into a successful or absent operation. Partial
 * effects or missing identity use the preallocated incomplete-history report;
 * do not silently discard them. Resource cleanup needing sleep is deferred by
 * M4 without a new mandatory allocation. M3 never accesses record afterwards.
 * If the required locked completion hook is missing, M3 may report UNKNOWN
 * after unlock using a held dentry; that report must not read mutable identity
 * as proof of successful creation or publish an ordinary CREATE record.
 */
void rns_cr_create_finish(struct rns_create_record *record,
			  struct dentry *dentry, int result,
			  enum rns_create_state state, bool result_known);

/**
 * struct rns_write_record - M3-owned fields of a prepared M4 write record
 * @source: held backing inode selected by M4, borrowed until record consumption
 * @before: complete old range, prepared by M3 under capture serialization
 * @position: selected native write position before execution
 * @requested: original iterator byte count
 * @atime: original backing inode access time
 * @mtime: original backing inode modification time
 *
 * M4 owns the containing allocation, path, view and durable identity. M3 fills
 * only these fields. Completion consumes this same allocation and its payload.
 */
struct rns_write_record {
	struct inode *source;
	struct rns_preimage before;
	loff_t position;
	u64 requested;
	struct timespec64 atime, mtime;
};

/**
 * enum rns_range_method - original logical range operation
 * @RNS_RANGE_COPY: byte copy, including native filesystem offload
 * @RNS_RANGE_CLONE: clone, with zero length meaning through source EOF
 * @RNS_RANGE_DEDUPE: native sharing of identical data
 */
enum rns_range_method {
	RNS_RANGE_COPY,
	RNS_RANGE_CLONE,
	RNS_RANGE_DEDUPE,
};

/**
 * struct rns_range_request - borrowed original VFS range arguments
 * @method: exact original operation
 * @input: held native source file, borrowed during prepare
 * @output: held native target file, borrowed during prepare
 * @from: original source offset
 * @to: original target offset
 * @length: original length, including clone-to-EOF zero
 * @flags: unchanged native flags
 */
struct rns_range_request {
	enum rns_range_method method;
	struct file *input, *output;
	loff_t from, to, length;
	unsigned int flags;
};

/**
 * rns_cr_range_prepare - reserve logical destination history for a range method
 * @chain: admitted held chain
 * @event: pinned exact event
 * @request: original native arguments, borrowed only during this call
 * @gfp: NOFS allocation context
 *
 * Own target path/backing identity, original arguments and completion resources.
 * M3 fills the common byte capture fields. A clone-to-EOF captures the entire
 * old destination tail under serialization; its final byte count may exceed
 * that before-image. Preserve logical content/size, not physical extent layout.
 * Return: Owned record, NULL for explicit exclusion, or error before mutation.
 */
struct rns_write_record *rns_cr_range_prepare(struct rns_chain *chain,
					      struct rns_event *event,
					      const struct rns_range_request *request,
					      gfp_t gfp);

/**
 * rns_cr_range_finish - consume original range semantics and actual VFS result
 * @record: owned prepared record and before-image, consumed once
 * @executed: whether the original VFS operation was called
 * @result: actual byte count/error, not the later ioctl status conversion
 * @position: target offset plus positive byte count
 * @size: target backing length while capture serialization remains held
 *
 * Context: Sleepable with gate/event retained. No mandatory new allocation.
 * Negative status does not prove no effects. Dedupe changes extent sharing,
 * not logical bytes; do not invent an ordinary write or changed file length.
 */
void rns_cr_range_finish(struct rns_write_record *record, bool executed,
			 long result, loff_t position, loff_t size);

/**
 * rns_cr_fallocate_prepare - reserve the exact native allocation/range mode
 * @chain: admitted held chain
 * @event: pinned exact event
 * @file: actual file and mount view
 * @mode: unchanged native FALLOC_FL flags
 * @offset: original range start
 * @length: original range length
 * @gfp: NOFS allocation context
 *
 * Own the path, stable backing identity, exact mode and completion resources.
 * Return the same capture fields used by writes, with an empty before-image.
 * For collapse/insert M3 captures the entire old tail, not just length bytes.
 * Preserve old content and length semantics without claiming reconstruction
 * of physical extent layout. Do not disguise range operations as byte writes.
 * Return: Owned record, NULL for exclusion, or an error pointer. Before M4
 * delivery returns -EOPNOTSUPP without allowing the modification.
 */
struct rns_write_record *rns_cr_fallocate_prepare(struct rns_chain *chain,
						  struct rns_event *event,
						  struct file *file, int mode,
						  loff_t offset, loff_t length,
						  gfp_t gfp);

/**
 * rns_cr_fallocate_finish - consume a range record after its native method
 * @record: owned record and before-image, consumed exactly once
 * @executed: false for cancellation before the original method
 * @result: actual native status, or preparation error when not executed
 * @size: backing length at completion while capture serialization is held
 *
 * Context: Sleepable with event/gate retained. Zero means native success, not
 * zero bytes modified. Negative status may still have effects; retain the
 * prepared range or report incomplete history when effects cannot be excluded.
 * No new mandatory allocation. Borrowed chain/event expire after this returns.
 */
void rns_cr_fallocate_finish(struct rns_write_record *record, bool executed,
			     int result, loff_t size);

/**
 * rns_cr_write_prepare - reserve identity, path and final record before writing
 * @chain: held admitted chain
 * @event: pinned exact event, retained until record consumption
 * @file: held actual native file and mount view
 * @gfp: allocation context including NOFS/NOWAIT restrictions
 *
 * Context: Sleepable before inode capture serialization. M4 resolves the actual
 * backing inode and operation view, checks exclusions and prepares all record
 * identity and completion storage. Never guesses missing mount/path identity.
 * The returned source must remain the actual serialization/preimage identity
 * through completion; a layer that can change its backing must establish that
 * stability before returning, rather than publish a temporary lower inode.
 * An O_TMPFILE or unlinked file still carries its actual mount and inode.
 * Absence of a name is not an exclusion: M4 must retain that object identity
 * and define its replay lifetime, or reject before modification. It must not
 * manufacture a pathname from the anonymous dentry or its display name.
 * GFP_NOWAIT requires nonblocking identity/record preparation; a cache miss
 * or required lock/I/O wait returns -EAGAIN before the original write. M4
 * retains this policy for synchronous finish/discard, which must not wait
 * for I/O or a contended sleeping lock for such a record.
 * Returned record has an initialized empty before-image. It borrows chain/event
 * from the caller and holds its own path/inode resources until consumption.
 * Return: Owned record, NULL for an explicitly excluded path, or error pointer.
 * Before M4 delivery returns -EOPNOTSUPP; no write is authorized on failure.
 */
struct rns_write_record *rns_cr_write_prepare(struct rns_chain *chain,
					      struct rns_event *event,
					      struct file *file, gfp_t gfp);

/**
 * rns_cr_write_finish - consume the prepared record without fallible allocation
 * @record: owned prepared record and payload, consumed on every invocation
 * @executed: whether the original method was invoked
 * @result: native final result, never -EIOCBQUEUED
 * @position: original kiocb position after the method's final completion
 * @size: backing inode length after completion
 *
 * Context: Sleepable with chain/event admission held. Executed operations also
 * hold capture serialization; cancellation may precede its acquisition and
 * must only discard the prepared resources. Negative/zero results alone do not
 * prove absence of side effects. M4 uses the prepared before-image and actual
 * result to retain the changed range or conservatively retain the prepared
 * range if side effects cannot be excluded; it must not silently drop history.
 * No new mandatory allocation. M3 never accesses the record after this call.
 */
void rns_cr_write_finish(struct rns_write_record *record, bool executed,
			 long result, loff_t position, loff_t size);

/**
 * rns_cr_capture_excluded - inspect original exclusions without producer admission
 * @chain: caller-held chain
 * @selector: zero for current event, otherwise exact original event identity
 * @path: held native operation target
 * @gfp: original allocation restrictions
 * @excluded: required output, true only for a matching exclusion
 *
 * May read immutable rules during replay/discard, retaining the event only for
 * this lookup. When the event was consumed, consult the published immutable
 * area rules. This never grants permission to capture into a missing event.
 * Return: Zero or a path-resolution/allocation error.
 */
int rns_cr_capture_excluded(struct rns_chain *chain, u64 selector,
			    const struct path *path, gfp_t gfp, bool *excluded);

/**
 * rns_cr_capture_excluded_snapshot - inspect rules without retaining an event
 * @chain: caller-held chain
 * @selector: zero for the current event or the exact original event identity
 * @path: held native operation target
 * @gfp: allocation restrictions for the path lookup
 * @excluded: required result; false on error
 *
 * Context: Atomic except NMI, with no TCC or CR metadata lock held. Rules are
 * retained independently from the event. The result is a snapshot only: it is
 * not permission to capture or proof that a later path is still excluded.
 * Return: Zero or a path-resolution/allocation error.
 */
int rns_cr_capture_excluded_snapshot(struct rns_chain *chain, u64 selector,
				     const struct path *path, gfp_t gfp,
				     bool *excluded);

/**
 * rns_cr_capture_pin - admit and retain the exact event for one managed operation
 * @chain: caller-held chain, with a successful M2 gate admission still owned
 * @selector: zero resolves the current event once; nonzero selects that event
 * @event_id: required output, initialized to zero on every failure
 *
 * Context: Atomic except NMI; no M2 metadata lock held. M4 checks capture
 * eligibility and acquires the event reference in one protected operation.
 * A retained valid SEALED event is eligible even without an OPEN event. An
 * invalid selector never falls back to current. The pin excludes retirement
 * and remains valid through native completion and record handoff, including
 * a later checkpoint or logical freeze. It does not authorize a new operation
 * after admission closes. Rejection counters belong to M4.
 * Return: Owned event with its nonzero resolved identity, or error pointer.
 * Before M4 delivery, returns -EOPNOTSUPP without creating history.
 */
struct rns_event *rns_cr_capture_pin(struct rns_chain *chain, u64 selector,
				     u64 *event_id);

/**
 * rns_cr_capture_unpin - return one operation's retained event after handoff
 * @event: owned event or NULL, consumed exactly once
 * Context: Atomic except NMI. M4 defers final cleanup when sleep is required.
 * No fallible allocation; callers retain their chain/gate until this returns.
 */
void rns_cr_capture_unpin(struct rns_event *event);

/**
 * DOC: M4 dependencies consumed by M1
 *
 * M1-only delivery returns -EOPNOTSUPP without allocating workqueues or
 * history. Controllers initialize output storage and publish it only when
 * the backend explicitly marks the result valid.
 */

/**
 * rns_cr_init - initialize history facilities before producers register
 *
 * Return: Zero or negative errno; unsupported facilities are skipped by M1.
 */
int rns_cr_init(void);

/**
 * rns_cr_drain - finish posted work after producers stop
 *
 * Return: Zero or negative errno; M1-only delivery returns -EOPNOTSUPP.
 */
int rns_cr_drain(void);

/**
 * rns_cr_fini - release history facilities after ownership teardown
 *
 * Context: Sleepable, after drain and registry teardown.
 */
void rns_cr_fini(void);

/**
 * struct rns_ckpt_result - confirmed checkpoint transition and output
 * @switched: old event sealed and next OPEN atomically installed
 * @sealed_id: sealed identity, or zero when there was no previous OPEN
 * @next_id: newly installed nonzero OPEN identity
 * @stats: initialized counters for the sealed event
 *
 * M1 initializes this result before invoking M4. A false switched value means
 * no output is valid. A true value confirms the transition even when a later
 * backend error is returned; M1 returns these outputs without repeating it.
 */
struct rns_ckpt_result {
	bool switched;
	u64 sealed_id, next_id;
	struct rns_ckpt_stats stats;
};

/**
 * rns_cr_ckpt_rollover - checkpoint backend contract consumed by M1
 * @chain: caller-held authorized chain
 * @label: final kernel snapshot; NULL when length is zero
 * @length: label byte count, at most RNS_TURN_LABEL_MAX
 * @result: initially zero; valid only when switched is set
 *
 * Context: Sleepable. M4 completes fallible preparation before atomic metadata
 * publication, including the chain's current OPEN identity. M1 never separately
 * publishes next_id or retries effects after a result-copy failure.
 * Return: Zero after a transition, or a negative backend error.
 */
int rns_cr_ckpt_rollover(struct rns_chain *chain, const char *label, u32 length,
			 struct rns_ckpt_result *result);

/**
 * rns_cr_list_page - read a filtered page from one volatile history version
 * @area: caller-held authorized area
 * @page: immutable inputs and complete scalar outputs
 * @entries: zeroed output array, or NULL for a count-only query
 *
 * Context: Sleepable; uses bounded page memory and the existing history lock.
 * Return: Zero, EAGAIN for a changed view, or the actual preparation error.
 */
int rns_cr_list_page(struct rns_area *area, struct rns_list *page,
		     struct rns_turn *entries);

/**
 * struct rns_restore_result - confirmed results of one fixed restore request
 * @event_id: surviving event identity, zero unless confirmed by M4
 * @killed_count: total terminated tasks, independent of report capacity
 * @overlap_count: overlapping operations identified by M4
 * @unrestored_count: unfinished records in the original fixed plan
 * @phase: retained request phase
 * @error: retained operation error, independent of a user-copy fault
 * @valid: M4 confirmed the report, including after a partial failure
 */
struct rns_restore_result {
	u64 event_id;
	u32 killed_count, overlap_count, unrestored_count, phase;
	s32 error;
	bool valid;
};

/**
 * struct rns_restore_selection - held pre-freeze restore boundary and history
 * @survivor: retained checkpoint ID, zero for the original baseline
 * @boundary: monotonic boundary; all target turns use its original start,
 * explicit EVENT zero selects all history in scope, never wall-clock time
 * @allocated: charged allocation bytes, private to the owner
 * @target: separately held surviving checkpoint, or NULL for the baseline
 * @count: initialized owned entries in events
 * @cold: owned immutable area directory for disk-only members
 * @cold_count: fixed disk-only member count, without an event pointer array
 * @cold_records: original operation total of those disk-only members
 * @cold_incomplete: the fixed cold scope contains incomplete capture material
 * @session: true for only the selected chain, false for area-wide selection
 * @area: borrowed original scope identity, protected by the caller's chain
 * @chain_id: immutable original selected chain identity
 * @drained: complete fixed-boundary refresh was obtained after drain
 * @events: held selected events; array order is not file replay order
 *
 * Caller retains its selected chain/area through use and release. This snapshot
 * performs no freeze, signals, replay or history removal. Capture can still
 * append to its events. The restore executor must serialize admission closure
 * and revalidate the complete suffix after draining, preserving this boundary
 * rather than interpreting turns_back again. It cannot replay this snapshot
 * alone or infer complete operation ordering from the event array. OPEN tails
 * are conservative candidates here; their actual selected operations and late
 * completions must be checked after draining before history can be consumed.
 */
struct rns_restore_selection {
	u64 survivor, boundary;
	size_t allocated;
	struct rns_event *target;
	size_t count;
	struct rns_log_index *cold;
	u64 cold_count, cold_records;
	bool session, drained, cold_incomplete;
	struct rns_area *area;
	u64 chain_id;
	struct rns_event *events[];
};

/**
 * rns_cr_restore_point - handle an identified restore without changing its plan
 * @chain: caller-held selected chain, including its retained parent area
 * @request: final kernel request; output fields are not plan inputs
 * @killed: borrowed initialized report array, or NULL when not requested
 * @capacity: report capacity; never limits task processing or replay
 * @result: initialized output whose valid flag controls report publication
 *
 * Context: Sleepable. M4 serializes effects, rechecks admission for actions
 * that execute, and retains the original request identity, plan and progress.
 * QUERY reads retained state. Repeated START and CONTINUE use that same state;
 * output faults do not acknowledge completion or discard retained results.
 * M4 fills min(killed_count, capacity) entries when valid. All borrowed inputs
 * remain caller-owned and are not retained after this call.
 * Return: Zero for a successful QUERY observation, including retained errors
 * and unfinished progress. Execution returns zero only for complete success;
 * otherwise return the actual negative errno. Invalid success reports are
 * rejected by the controller with -EIO, without discarding retained state.
 */
int rns_cr_restore_point(struct rns_chain *chain,
			 const struct rns_restore *request,
			 struct rns_task_entry *killed, u32 capacity,
			 struct rns_restore_result *result);

/**
 * rns_cr_stop_seal - close current capture events without opening another turn
 * @area: held published parent whose admission the stop coordinator has frozen
 * Context: Sleepable, after real operation drain, with no caller replayer held.
 * Acquires its own area replayer and reserves idle requests. Nonempty or
 * incomplete OPEN events keep their IDs and configuration while becoming
 * SEALED. Empty events create no checkpoint; request-owned empty identities
 * remain available to their original plans but cannot admit further capture.
 * Retrying never reseals completed events. Errors keep the area frozen and
 * any already sealed events intact. This does not save, discard, or thaw.
 * Return: Zero after closure, or the actual readiness/preparation error.
 */
int rns_cr_stop_seal(struct rns_area *area);

/**
 * rns_cr_stop_resume - prepare a new OPEN while preserving restore-owned gates
 * @chain: held active chain, with area admission closed
 * @policy: original effective runtime policy for new capture
 * Return: Zero when prepared or independently restore-blocked, or errno.
 */
int rns_cr_stop_resume(struct rns_chain *chain, struct rns_policy *policy);

/**
 * struct rns_log_view - immutable completed-record view for storage encoding
 * @area: borrowed actual parent, retained by the batch's chain reference
 * @chain_id: original external chain identity
 * @event_id: original event identity, unchanged by later checkpoints
 * @start_order: event's original monotonic opening boundary
 * @baseline: original chain all-turns boundary
 * @stats: event counters copied with the other event fields
 * @seal_order: copied seal boundary, zero for the captured OPEN snapshot
 * @started_ns: copied event opening display timestamp
 * @ended_ns: copied sealing display timestamp
 * @state: copied history validity flags; does not declare a complete manifest
 * @label_len: copied initialized label length
 * @label: copied label including its zero-filled tail
 * @policy: borrowed original immutable configuration, not the current one
 * @rules: borrowed original immutable area exclusions
 * @identity: borrowed original native file identity
 * @write: borrowed byte/range/fallocate material, NULL for other kinds
 * @truncate: borrowed truncate material, NULL for other kinds
 * @structure: borrowed create/rmdir/unlink metadata, NULL for other kinds
 * @rename: borrowed complete two-sided rename metadata, NULL for other kinds
 * @trash: borrowed preserved native object view, NULL if no backup is needed
 * @kind: unchanged original operation kind
 * @order: actual completion order, independent of event ID and seal order
 * @resident_bytes: this record and its independently allocated preimage bytes
 * @result: original native return value
 * @position: original completion position
 * @size: original completion file size
 * @method: original range method
 * @from: original source offset
 * @offset: original destination offset
 * @length: original range length
 * @flags: original range flags
 * @mode: original fallocate mode
 *
 * Pointer fields remain borrowed until batch_put; callers never serialize
 * pointers or edit their targets. Preimage bytes are immutable owned copies.
 * A trash identity keeps the original inode alive. M5 persists the captured
 * preimages and retention reference; later writes are undone in reverse order.
 */
struct rns_log_view {
	struct rns_area *area;
	u64 chain_id, event_id, start_order, seal_order, started_ns, ended_ns;
	u64 baseline;
	struct rns_ckpt_stats stats;
	u32 state, label_len;
	char label[RNS_TURN_LABEL_MAX];
	const struct rns_policy *policy;
	const struct rns_exclusions *rules;
	const struct rns_file_identity *identity;
	const struct rns_write_record *write;
	const struct rns_truncate_record *truncate;
	const struct rns_structural_state *structure;
	const struct rns_rename_state *rename;
	const struct path *trash;
	enum rns_record_kind kind;
	u64 order, resident_bytes;
	long result;
	loff_t position, size;
	enum rns_range_method method;
	loff_t from, offset, length;
	unsigned int flags;
	int mode;
};

/**
 * rns_cr_log_view - copy a held record's immutable encoding descriptor
 * @item: synchronous export owned by M4
 * @view: required output, borrowing the export's native fields
 * Return: Zero or -EINVAL.
 */
int rns_cr_log_view(struct rns_log_item *item, struct rns_log_view *view);

/**
 * rns_cr_log_unrestorable - mark a held record's event as not restorable
 * @item: synchronous export owned by M4
 *
 * M5 reports that a preserved victim of this event lost content to a
 * writeback error. Capture continues, but restore must not undo the event.
 */
void rns_cr_log_unrestorable(struct rns_log_item *item);

/**
 * rns_cr_log_read - stream a held record's independent before-image
 * @item: synchronous export owned by M4
 * @buffer: caller-owned kernel output
 * @capacity: nonzero buffer size, at most PAGE_SIZE
 * @filled: confirmed byte count, zero on EOF or error
 * Return: Zero or errno; failed reads do not advance the cursor.
 */
int rns_cr_log_read(struct rns_log_item *item, void *buffer,
		    size_t capacity, size_t *filled);

/**
 * struct rns_catalog_info - stable stopped-area directory sizes and high-water marks
 * @chains: held historical chains, including empty histories
 * @events: all retained event identities, including explicit empty checkpoints
 * @records: all original records, resident and stored
 * @rebinds: chronological native directory reconstruction mappings
 * @event_highwater: global event identity high-water at acquisition
 * @order_highwater: global operation/boundary high-water at acquisition
 */
struct rns_catalog_info {
	u64 chains, events, records, rebinds;
	u64 event_highwater, order_highwater;
};

/**
 * struct rns_catalog_event - stopped event identity with exact final statistics
 * @chain_id: original owning chain
 * @baseline: chain's original all-turns boundary
 * @event_id: original event identity
 * @start_order: original opening boundary
 * @seal_order: original sealing boundary, zero for a closed empty request object
 * @stats: final complete accounting and display timestamps
 * @state: public incomplete/restoring/failed flags
 * @closed: empty stopped event retained only as request material
 * @label_len: initialized label bytes
 * @label: original label with zero-filled tail
 * @policy: borrowed original immutable configuration
 * @rules: borrowed original immutable exclusions
 */
struct rns_catalog_event {
	u64 chain_id, baseline, event_id, start_order, seal_order;
	struct rns_ckpt_stats stats;
	u32 state, label_len;
	bool closed;
	char label[RNS_TURN_LABEL_MAX];
	const struct rns_policy *policy;
	const struct rns_exclusions *rules;
};

struct rns_persist_reader;

/**
 * rns_cr_history_chain_get - prepare one original chain without loading rounds
 * @area: caller-held authorized parent with confirmed storage
 * @chain_id: original external session identity
 * @chain: caller-owned output reference, initialized on every return
 * Context: Sleepable management path, outside M4 control and metadata spinlocks.
 * Reuses a resident chain or privately prepares its original baseline before
 * publication. Does not create a current round, restore tasks or replay files.
 * Return: Zero or errno; failure leaves no candidate published.
 */
int rns_cr_history_chain_get(struct rns_area *area, u64 chain_id,
			     struct rns_chain **chain);

/**
 * rns_cr_history_event_get - resolve and pin one event before task binding
 * @chain: caller-held authorized original parent
 * @selector: exact original event, zero to select the resident current event
 * @resolved_event_id: selected nonzero event identity, cleared on failure
 * @held: owned event pin output, cleared on failure
 * Context: Sleepable management path outside M4 control; capture and fork never use it.
 * Return: Zero or errno. The selected identity and pin name the same event.
 * Return the pin with capture_unpin after binding publication.
 * Closed, deleting and pending-recovery events are rejected; incomplete history
 * retains its original capture-time failure semantics.
 */
int rns_cr_history_event_get(struct rns_chain *chain, u64 selector,
			     u64 *resolved_event_id, struct rns_event **held);

/**
 * rns_cr_directory_origin - hold a source proven by a live reconstruction mapping
 * @area: held original parent
 * @mount: held original native mount view
 * @saved: complete original filesystem handle
 * @identity: empty output receiving an independently owned original incarnation
 * Context: Sleepable outside storage control and the capture spinlock.
 * Return: One for a proven source, zero when absent, or errno.
 * The source is not replaced; replay follows the existing chronological maps.
 */
int rns_cr_directory_origin(struct rns_area *area, struct vfsmount *mount,
			    const struct rns_saved_identity *saved,
			    struct rns_file_identity *identity);

/**
 * struct rns_catalog_request - completed restore receipt and its commit scope
 * @input: original sanitized identity and selector, without user addresses
 * @result: last confirmed report, including phase and error
 * @survivor: surviving boundary event, zero for baseline
 * @boundary: original monotonic selection boundary
 * @chain_count: retained termination scope chain count
 * @commit_generation: original confirmed DONE association, zero before consumption
 */
struct rns_catalog_request {
	struct rns_restore input;
	struct rns_restore_result result;
	u64 survivor, boundary, chain_count;
	u64 commit_generation;
};

/**
 * struct rns_catalog_killed - historical result without a live task identity
 * @event_id: original termination attribution
 * @comm: original task name, NUL terminated
 *
 * Reloaded reports use TGID zero in the user result because the old PID namespace
 * and PID reference no longer exist. These rows never select termination targets.
 */
struct rns_catalog_killed {
	u64 event_id;
	char comm[16];
};

/**
 * rns_cr_area_thaw_loaded - release only the temporary area load barrier
 * @area: caller-held completely loaded area
 * Context: Sleepable, outside history control. Session-only requests retain
 * their own chain gates and do not own the area's temporary load barrier.
 * Checks requests and releases the load barrier under history control, without
 * a query-to-thaw race. An unfinished area-wide request retains its gate.
 */
void rns_cr_area_thaw_loaded(struct rns_area *area);
bool rns_cr_restore_pending(void);

/**
 * rns_cr_catalog_open - reserve one stopped and drained area's complete history
 * @area: caller-held parent; caller prevents reopening until catalog_close
 * @info: required output, cleared on error
 * Context: Sleepable after stop_seal, without a caller-owned replayer. All calls
 * and close must execute on the acquiring task. Rejects live requests and reserves histories
 * and native mappings without copying history-sized arrays or running file I/O.
 * M2/M4 facilities and the parent's caller reference remain alive until close.
 * Return: Owned constant-sized cursor or errno; failures retain the closed gate.
 */
struct rns_catalog *rns_cr_catalog_open(struct rns_area *area,
					struct rns_catalog_info *info);

/**
 * rns_cr_catalog_chain - read one held chain directory row
 * @catalog: exclusively used cursor on its acquiring task
 * @index: zero-based row index
 * @chain_id: required original identity output
 * @baseline: required original baseline output
 * Return: One for a row, zero for EOF, or errno; outputs cleared on failure/EOF.
 */
int rns_cr_catalog_chain(struct rns_catalog *catalog, u64 index,
			 u64 *chain_id, u64 *baseline);

/**
 * rns_cr_catalog_event - read one complete stopped event, not a live prefix
 * @catalog: exclusively used cursor on its acquiring task
 * @index: zero-based row index
 * @view: required output; pointers borrowed until close
 * Return: One for a row, zero for EOF, or errno; output cleared on failure/EOF.
 */
int rns_cr_catalog_event(struct rns_catalog *catalog, u64 index,
			 struct rns_catalog_event *view);

/**
 * rns_cr_catalog_record_next - stream resident records once, in per-round order
 * @catalog: stopped-area cursor, held exclusively by this task
 * @view: borrowed record description until the next call
 * @stored: borrowed prior commit reference, or NULL
 * Return: One for a record, zero at end, or errno.
 */
int rns_cr_catalog_record_next(struct rns_catalog *catalog, struct rns_log_view *view,
			       struct rns_log_ref **stored);

/**
 * rns_cr_catalog_read - stream the most recently selected record's before-image
 * @catalog: exclusively used cursor with a selected record
 * @buffer: caller-owned kernel buffer
 * @capacity: nonzero capacity, at most PAGE_SIZE
 * @filled: required initialized count, zero at EOF and on error
 * Context: Sleepable outside history control; stored reads use the M5 contract.
 * Return: Zero or actual errno; errors do not advance the reader.
 */
int rns_cr_catalog_read(struct rns_catalog *catalog, void *buffer,
			size_t capacity, size_t *filled);

/**
 * rns_cr_catalog_unrestorable - mark the selected record's event not restorable
 * @catalog: exclusively used cursor on its acquiring task
 *
 * The stop-time counterpart of rns_cr_log_unrestorable().
 */
void rns_cr_catalog_unrestorable(struct rns_catalog *catalog);

/**
 * rns_cr_catalog_rebind - read an original-to-recreated directory identity mapping
 * @catalog: exclusively used cursor on its acquiring task
 * @index: zero-based chronological mapping index
 * @original: required borrowed original identity output
 * @replacement: required borrowed recreated identity output
 * Return: One for an entry, zero for EOF, or errno; outputs cleared on failure/EOF.
 */
int rns_cr_catalog_rebind(struct rns_catalog *catalog, u64 index,
			  const struct rns_file_identity **original,
			  const struct rns_file_identity **replacement);

/**
 * rns_cr_catalog_close - release a stopped view without acknowledging persistence
 * @catalog: exclusively owned cursor on its acquiring task, or NULL
 * Context: Sleepable. Releases references and replayer ownership;
 * never thaws, discards history or treats traversal as a successful save.
 */
void rns_cr_catalog_close(struct rns_catalog *catalog);

/**
 * rns_cr_catalog_release_saved - retire memory after confirmed normal-stop saving
 * @catalog: exclusively owned stopped view on its acquiring task
 *
 * The caller must first confirm a durable, complete normal-stop manifest and all
 * dependent object copies, and finish the all-area save decision. This is final
 * teardown, not a save attempt or a cancel-stop path. The stopped scope remains
 * closed and must not resume without loading the committed history again.
 * Retires requests, histories and directory mappings, but leaves physical trash
 * links owned by the confirmed manifest. Storage puts release references only.
 * Context: Sleepable before M2 teardown; no new work or lifecycle admission.
 * Return: Zero with the pointer cleared and borrowed views invalidated, EINVAL
 * for invalid ownership, or ENODATA before any release if a nameless byte record
 * still needs preservation. Valid final handoff allocates nothing and performs no
 * first-time persistence or physical file deletion.
 */
int rns_cr_catalog_release_saved(struct rns_catalog **catalog);

struct path;
struct rns_mount_input;

/**
 * rns_mount_register - publish one completely prepared, root-scoped mount mapping
 * @input: immutable final kernel input, retained by the caller
 * @root: held caller root, captured once for the entire CREATE batch
 *
 * Context: Sleepable, after authorization. Resolve in the held root and verify
 * the native mount identity/device before publication. The target kernel's
 * native mount definition supplies the identity; no copied layout is used.
 * Return: Zero or validation/allocation/lookup errno. A failed replacement
 * preserves the previous mapping; identical registration is idempotent.
 */
int rns_mount_register(const struct rns_mount_input *input,
		       const struct path *root);
int rns_mount_sync(const struct path *root);

/**
 * rns_mount_clear - release all registered mount and root references
 * Context: Sleepable after all producers/readers have been stopped. Waits for
 * existing RCU observations before releasing entries; does not remove files.
 */
void rns_mount_clear(void);

/**
 * rns_cr_chain_prepare - prepare history before M2 publishes or activates a child
 * @chain: held private or published child
 * @policy: held immutable policy for new work
 * @event_id: prepared current identity, initialized by the callee
 * Context: Sleepable, outside the M2 metadata spinlock.
 * Return: Zero or a native preparation error; no M2 publication on failure.
 */
int rns_cr_chain_prepare(struct rns_chain *chain, struct rns_policy *policy,
			 u64 *event_id);

/**
 * rns_cr_chain_current - observe the prepared current event identity
 * @chain: held child
 * Context: Atomic, with the M2 metadata spinlock held. Must not acquire it again.
 * Return: Current identity or zero; does not allocate or create history.
 */
u64 rns_cr_chain_current(struct rns_chain *chain);

/**
 * rns_cr_chain_event_check - validate one binding selector against M4 history
 * @chain: held child
 * @selector: zero for current work, otherwise the exact fixed event
 * Context: Atomic, M2 metadata spinlock held; no blocking or recursive locking.
 * Return: Zero or negative errno, including -EOPNOTSUPP before M4 delivery.
 */
int rns_cr_chain_event_check(struct rns_chain *chain, u64 selector);

/**
 * rns_cr_chain_empty - confirm that all retained history is discardable
 * @chain: held child
 * Context: Atomic, M2 metadata spinlock held. Includes current and sealed work.
 * Return: True only when M4 confirms no required history; false if unavailable.
 */
bool rns_cr_chain_empty(struct rns_chain *chain);

/**
 * rns_cr_chain_cold - check whether all remaining history lives in its area directory
 * @chain: original chain with registry ownership held
 * Context: Atomic, including under the M2 metadata lock; acquires only M4's spinlock.
 * Return: True for a cold chain with no event, current turn, request or catalog owner.
 * This authorizes memory retirement only; it never consumes persistent history.
 */
bool rns_cr_chain_cold(struct rns_chain *chain);

/**
 * rns_cr_history_highwater - reserve original identities before cold load publication
 * @events: event high-water mark from a fully validated area directory
 * @operations: completion high-water mark, including original allocation gaps
 * Context: Atomic. The private loader calls this before admitting any history.
 * Raising these counters does not instantiate events or execute recovery effects.
 */
void rns_cr_history_highwater(u64 events, u64 operations);

/**
 * rns_cr_chain_drop - release a retired child's prepared history ownership
 * @chain: exclusively held final child, no producer or history user remaining
 * Context: M2 delayed cleanup worker, outside metadata locks; sleepable.
 * Does not treat module teardown as authorization to delete saved history.
 */
void rns_cr_chain_drop(struct rns_chain *chain);

/**
 * rns_cr_area_discard - permanently discard a closed area's retained history
 * @area: held published parent with exclusive M2 deletion ownership
 * @changed: initially false; set before any irreversible storage/history effect
 *
 * Context: Sleepable. M4 serializes its preparation and history users; M5 owns
 * disk operations. No M2 lock is held. Child membership is stable, but task
 * exits may still inactivate children. Success confirms complete disposal.
 * Failure with changed=true retains the closed area for an explicit retry.
 * Failure with changed=false must leave all history and preparation usable.
 * Return: Zero or negative errno; unavailable dependencies return -EOPNOTSUPP
 * with changed=false. Module teardown must not invoke permanent disposal.
 */
int rns_cr_area_discard(struct rns_area *area, bool *changed);

/**
 * rns_path_exclusion_prepare - interpret a prefix in a stable native path view
 * @root: held CREATE root snapshot, identical to mount preparation's root
 * @prefix: complete kernel-owned absolute input, possibly not yet existing
 * @view: initially empty; receives an owned native view identity on success
 * @name: caller-owned output buffer for the normalized absolute prefix
 * @capacity: output size including the required terminating NUL
 *
 * Context: Sleepable. M4 owns mount/path interpretation. A later capture query
 * must identify the actual operation in this same native view before supplying
 * its normalized name; current root or matching text alone is insufficient.
 * Prefixes need not exist yet. Failure releases intermediate references and
 * leaves view empty. Success transfers a path reference, released with path_put.
 * Return: Zero or negative errno, including -EOPNOTSUPP before M4 delivery.
 */
int rns_path_exclusion_prepare(const struct path *root, const char *prefix,
			       struct path *view, char *name, size_t capacity);

#endif /* _RNS_CR_H */
