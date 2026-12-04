// SPDX-License-Identifier: GPL-2.0
#include <linux/err.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/falloc.h>
#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/ktime.h>
#include <linux/kthread.h>
#include <linux/limits.h>
#include <linux/magic.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/file.h>
#include <linux/refcount.h>
#include <linux/random.h>
#include <linux/ratelimit.h>
#include <linux/rbtree.h>
#include <linux/sched.h>
#include <linux/seqlock.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/sort.h>
#include <linux/workqueue.h>

#include "rns_control.h"
#include "rns_budget.h"
#include "rns_cr.h"
#include "rns_log.h"
#include "rns_persist.h"
#include "rns_tcc.h"
#include "rns_trash_name.h"

struct rns_replay;
struct rns_restore_request;

/**
 * struct rns_event - stable history identity, independent of its OPEN state
 * @identity_index: resident event ID lookup
 * @node: owning history index, retained for incomplete restoration
 * @sealed_node: newest-first checkpoint index under rns_cr_control
 * @records: completed owned operation records, protected by rns_cr_lock
 * @disk: owned original directory scoped to this recovered event, or NULL
 * @spare_disk: preallocated ordinary metadata for a future cold handoff
 * @catalog_next: borrowed next record while the area catalog excludes mutation
 * @area: borrowed parent identity while the owning chain remains indexed
 * @chain_id: immutable external chain identity copied before publication
 * @refs: history ownership plus capture/export/restore pins
 * @release: final sleepable policy and payload destruction
 * @policy: immutable configuration independently retained by this event
 * @rules: original immutable area rules retained through final destruction
 * @id: nonzero identity, never changed by sealing
 * @start_order: monotonic opening boundary in the same domain as seal_order
 * @seal_order: monotonic seal boundary; zero means OPEN
 * @stats: capture totals and display timestamps, protected by rns_cr_lock
 * @label_len: bytes in label excluding its terminating NUL
 * @label: initialized immutable checkpoint label after sealing
 * @incomplete: known history loss that cannot be cleared by querying it
 * @unrestorable: a preserved victim lost content; blocks restore, not capture
 * @discarding: deletion owns this event; new users must not acquire it
 * @request: borrowed retained request, including the pre-replay drain phase
 * @closed: empty stopped identity retained only for an existing request
 * @exports: stable batch pins excluding control transitions during encoding
 */
struct rns_event {
	struct hlist_node identity_index;
	struct list_head node;
	struct list_head sealed_node;
	struct list_head records;
	struct rns_log_index *disk;
	struct rns_log_index *spare_disk;
	struct list_head *catalog_next;
	struct rns_area *area;
	u64 chain_id;
	refcount_t refs;
	struct work_struct release;
	struct rns_policy *policy;
	struct rns_exclusions *rules;
	u64 id, start_order, seal_order;
	struct rns_ckpt_stats stats;
	u32 label_len;
	char label[RNS_TURN_LABEL_MAX];
	bool incomplete;
	bool unrestorable;
	bool discarding;
	struct rns_restore_request *request;
	bool closed;
	u32 exports;
};

/**
 * struct rns_history - M4-owned history indexed by an opaque M2 chain identity
 * @index: chain-keyed lookup under rns_cr_lock
 * @chain: borrowed identity; M2 calls chain_drop before freeing the chain
 * @events: indexed events, including the current event and unfinished history
 * @open: borrowed indexed OPEN event, or NULL after stopping
 * @baseline: original opening boundary, retained when all checkpoints are undone
 * @discarded: permanent deletion completed; only final chain cleanup is allowed
 * @cold: original history remains in the confirmed area directory
 * @requests: retained request identities which still require this chain lookup
 * @catalog_node: membership in the sole stopped catalog's held history list
 * @catalog_chain: owned chain reference while that catalog is open
 */
struct rns_history {
	struct hlist_node index;
	struct rns_chain *chain;
	struct list_head events;
	struct rns_event *open;
	u64 baseline;
	bool discarded, cold;
	u32 requests;
	struct list_head catalog_node;
	struct rns_chain *catalog_chain;
};

/**
 * struct rns_record - prepared operation storage transferred into one event
 * @release: deferred cleanup outside native inode locks
 * @result: native final result, including a failed operation with possible effects
 * @position: native final iterator position
 * @size: native final file length
 * @method: exact range method for a RANGE record
 * @from: original source offset for RANGE, independent of target offset
 * @offset: original target offset for RANGE or FALLOCATE
 * @length: original range length; zero clone retains its to-EOF meaning
 * @flags: unchanged native range flags
 * @mode: unchanged native fallocate mode
 * @capture: byte-operation capture fields
 * @truncate: original truncation fields
 * @structure: original namespace slot
 * @rename: original rename source and destination slots
 * @trash: owned removal or nameless-file preservation reference
 * @node: completed event ownership, not linked before native completion
 * @order_node: resident-only completion index, protected by rns_cr_lock
 * @identity: owned native path and inode, retained independently of the file
 * @event: borrowed admission through finish; never dereferenced during cleanup
 * @order: global completion order, zero only for incomplete overflowed history
 * @kind: original operation class, not inferred from its result
 * @stored: owned confirmed M5 record reference, NULL while solely resident
 * @spare_ref: ordinary metadata prepared before capture for durable handoff
 * @spare_disk: ordinary metadata prepared before capture for the directory
 * @trash_stored: the current preservation link is covered by confirmed storage
 */
struct rns_record {
	struct rb_node order_node;
	struct list_head node;
	struct rns_file_identity identity;
	struct rns_event *event;
	struct rns_trash_ref *trash;
	u64 order;
	enum rns_record_kind kind;
	struct rns_log_ref *stored;
	struct rns_log_ref *spare_ref;
	struct rns_log_index *spare_disk;
	bool trash_stored;
	struct work_struct release;
	long result;
	loff_t position, size;
	enum rns_range_method method;
	loff_t from, offset, length;
	unsigned int flags;
	int mode;
	union {
		struct rns_write_record capture;
		struct rns_truncate_record truncate;
		struct rns_structural_state structure;
		struct rns_rename_state rename;
	};
};

/**
 * struct rns_directory_rebind - retain logical directory identity across restores
 * @index: original inode lookup under rns_directory_lock
 * @node: chronological area mapping, protected by rns_directory_lock
 * @area: borrowed parent, kept alive by its indexed histories
 * @original: independently held directory incarnation replaced by reconstruction
 * @replacement: owned actual reconstruction, never resolved from a pathname
 */
struct rns_directory_rebind {
	struct hlist_node index;
	struct list_head node;
	struct rns_area *area;
	struct rns_file_identity original, replacement;
};

/**
 * struct rns_replay_item - original material and preallocated inverse progress
 * @record: borrowed immutable record, kept alive by the plan's event pins
 * @written: confirmed old-image bytes restored, never advanced on an error
 * @stage: per-kind inverse step, UINT_MAX only after all steps complete
 * @uncertain: a native result did not identify the actual affected offset
 * @recreate_done: native mkdir/link succeeded; its resulting inode is unresolved
 * @recreated: owned native identity produced by directory reconstruction
 * @rebind: preallocated mapping; transferred to area history after mkdir
 */
struct rns_replay_item {
	struct rns_record *record;
	u64 written;
	unsigned int stage;
	bool uncertain;
	bool recreate_done;
	struct rns_file_identity recreated;
	struct rns_directory_rebind *rebind;
};

/**
 * struct rns_replay - fixed actual operation order after scope drain
 * @streams: one hot/cold cursor per selected round
 * @heap: reverse-order heap of live streams
 * @stream_count: initialized streams
 * @heap_count: live heap entries
 * @chain: caller-retained original scope identity
 * @events: borrowed selection pins; request outlives replay
 * @boundary: fixed original selection boundary
 * @session: selection covers only the requested chain when true
 * @event_count: initialized event entries
 * @count: immutable initialized operation count
 * @cursor: next operation, advanced only after complete inverse confirmation
 * @buffer: one preallocated page for bounded reads of stored before-images
 * @overlap: selected event/file pairs also present in surviving sealed history
 * @item: the only retained in-flight operation and its inverse progress
 * @lookup_record: current borrowed hot record or owned decoded record
 * @decoded: owned disk record, retained until cursor advancement succeeds
 * @cold: borrowed selection directory for disk-only members
 * @cold_lookup: owned private event used to decode the current cold record
 */
struct rns_replay {
	struct rns_replay_stream *streams;
	struct rns_replay_stream **heap;
	size_t stream_count, heap_count;
	struct rns_chain *chain;
	struct rns_event *const *events;
	u64 boundary;
	bool session;
	size_t event_count, count, cursor;
	u8 *buffer;
	u32 overlap;
	struct rns_replay_item item;
	struct rns_record *lookup_record;
	struct rns_record *decoded;
	struct rns_log_index *cold;
	struct rns_event *cold_lookup;
};

/**
 * struct rns_restore_request - one immutable target and its retained progress
 * @node: registry membership under history control
 * @discard_node: temporary membership while an explicit disposal owns execute
 * @execute: serializes calls; never acquired while waiting under history control
 * @chain: owned original instance, protecting its parent and preliminary pins
 * @input: immutable selector and request identity; no user addresses retained
 * @result: last confirmed report, protected by execute
 * @selection: owned original boundary, replaced only by its drained refresh
 * @chains: complete owned M2 snapshot, kept stable through kill-plan release
 * @chain_count: initialized snapshot entries
 * @kill: retained M2 termination progress
 * @affected: monotonically selected area chains, indexed like chains
 * @replay: retained exact inverse progress
 * @next: owned prepared OPEN events, indexed like chains
 * @storage: commit receipt, membership and scratch prepared before effects
 * @commit_generation: original confirmed disk consumption association
 */
struct rns_restore_request {
	struct list_head node;
	struct list_head discard_node;
	/* Lock order: execute then history control; lookup only tries execute. */
	struct mutex execute;
	struct rns_chain *chain;
	struct rns_restore input;
	struct rns_restore_result result;
	struct rns_restore_selection *selection;
	struct rns_chain **chains;
	size_t chain_count;
	struct rns_kill_plan *kill;
	bool *affected;
	struct rns_replay *replay;
	struct rns_event **next;
	struct rns_restore_storage *storage;
	u64 commit_generation;
};

/**
 * struct rns_log_item - one held record and its bounded sequential reader
 * @record: immutable completed record retained by the event pin
 * @event: owned event pin and export reservation, NULL before acquisition
 * @chain: owned original parent chain
 * @view: fixed metadata and borrowed immutable native-operation fields
 * @spare_ref: worker-owned handoff reference while its record is exported
 * @spare_disk: worker-owned directory reservation during this export
 * @block: next preimage list node, or NULL for a namespace operation
 * @offset: consumed bytes within block
 * @read: total confirmed preimage bytes returned
 */
struct rns_log_item {
	struct rns_record *record;
	struct rns_event *event;
	struct rns_chain *chain;
	struct rns_log_view view;
	struct rns_log_ref *spare_ref;
	struct rns_log_index *spare_disk;
	struct list_head *block;
	size_t offset;
	u64 read;
};

/**
 * struct rns_catalog - constant-sized stopped-area export reservation
 * @stream_history: next resident history during export
 * @stream_event: next resident event during export
 * @node: area exclusivity under history control
 * @histories: held history nodes with independently retained parent chains
 * @area: borrowed caller parent, also retained by replayer ownership
 * @owner: acquiring task; every operation and close uses this same task
 * @info: acquisition counts and global high-water marks
 * @item: one selected record pin and sequential read cursor
 * @player: this cursor acquired area-wide replayer ownership
 * @record_started: per-event record positions have been initialized
 * @chain_row: most recently returned chain
 * @event_row: most recently returned event
 * @event_history: owning history for event_row
 * @rebind_row: most recently returned mapping in this area
 * @chain_index: index of chain_row
 * @event_index: index of event_row
 * @rebind_index: index of rebind_row
 */
struct rns_catalog {
	struct list_head *stream_history, *stream_event;
	struct list_head node, histories;
	struct rns_area *area;
	struct task_struct *owner;
	struct rns_catalog_info info;
	struct rns_log_item item;
	bool player;
	bool record_started;
	struct list_head *chain_row, *event_row, *event_history;
	struct list_head *rebind_row;
	u64 chain_index, event_index, rebind_index;
};

static void rns_restore_request_free(struct rns_restore_request *request);
static void rns_restore_request_return(struct rns_restore_request *request);
static bool rns_cold_member(const struct rns_catalog_event *event, u64 boundary,
			    bool session, u64 chain_id,
			    struct rns_event *const *resident, size_t count);
static void rns_restore_request_owns(struct rns_restore_request *request,
				     struct rns_restore_request *owner);

/* M2 metadata lock may precede rns_cr_lock; never call M2 while holding it. */
static DEFINE_SPINLOCK(rns_cr_lock);
/* Sleepable history transitions serialize before taking rns_cr_lock. */
static DEFINE_MUTEX(rns_cr_control);
/* Control paths acquire this before history/TCC/storage locks. */
static DEFINE_MUTEX(rns_reclaim_control);
static DECLARE_WAIT_QUEUE_HEAD(rns_reclaim_wait);
static atomic64_t rns_reclaim_generation = ATOMIC64_INIT(0);
static struct task_struct *rns_reclaim_task;
/* Serialize recovered-history publication while validation performs disk I/O. */
static DEFINE_HASHTABLE(rns_histories, 6);
static DEFINE_HASHTABLE(rns_events, 10);
static struct rb_root rns_resident_records = RB_ROOT;
/* Never encloses VFS I/O; resolution drops this lock before inode locking. */
static DEFINE_MUTEX(rns_directory_lock);
static LIST_HEAD(rns_directory_rebinds);
static DEFINE_HASHTABLE(rns_directory_index, 8);
static LIST_HEAD(rns_sealed_events);
static LIST_HEAD(rns_restore_requests);
static LIST_HEAD(rns_catalogs);
static void rns_directory_rebind_free(struct rns_directory_rebind *entry);
static struct workqueue_struct *rns_cr_release_wq;
static u64 rns_event_highwater, rns_order_highwater;

bool rns_cr_reclaim_is_worker(void)
{
	return current == READ_ONCE(rns_reclaim_task);
}

u64 rns_cr_capture_record_bytes(void)
{
	return rns_budget_kvcharge(sizeof(struct rns_record)) + rns_persist_handoff_bytes();
}

void rns_cr_reclaim_kick(void)
{
	atomic64_inc(&rns_reclaim_generation);
	wake_up_all(&rns_reclaim_wait);
}

void rns_cr_reclaim_pause(void)
{
	mutex_lock(&rns_reclaim_control);
}

void rns_cr_reclaim_resume(void)
{
	mutex_unlock(&rns_reclaim_control);
	rns_cr_reclaim_kick();
}

void rns_cr_reclaim_stop(void)
{
	struct task_struct *task = READ_ONCE(rns_reclaim_task);

	rns_budget_set_reclaimer(NULL);
	if (task) {
		kthread_stop(task);
		WRITE_ONCE(rns_reclaim_task, NULL);
	}
}

/**
 * rns_catalog_find - observe the stopped-area reservation under history control
 * @area: exact parent identity
 * Return: Borrowed cursor or NULL.
 */
static struct rns_catalog *rns_catalog_find(struct rns_area *area)
{
	struct rns_catalog *catalog;

	list_for_each_entry(catalog, &rns_catalogs, node)
		if (catalog->area == area)
			return catalog;
	return NULL;
}

/**
 * struct rns_trash_dir - registered native private-directory identity
 * @node: registry membership under rns_trash_lock
 * @path: owned exact private directory view
 * @device: current native hardlink domain, including the Btrfs subvolume
 */
struct rns_trash_dir {
	struct list_head node;
	struct path path;
	dev_t device;
};

/**
 * struct rns_trash_ref - reference-counted ownership of one recovery hardlink
 * @parent: independently owned original private directory
 * @backup: owned actual linked object view
 * @inode: independently held exact preserved inode
 * @ino: original object number
 * @generation: original object incarnation
 * @name: initialized unique original name within parent
 * @pending: preallocated membership for failed physical cleanup
 * @created: this handle created a new directory entry
 */
struct rns_trash_ref {
	struct path parent, backup;
	struct inode *inode;
	u64 ino;
	u32 generation;
	char name[64];
	bool created;
	struct list_head pending;
};

static int rns_trash_retry(void);
static DEFINE_MUTEX(rns_trash_lock);
static LIST_HEAD(rns_trash_dirs);
static LIST_HEAD(rns_trash_pending);
static const struct cred *rns_trash_cred;
static u64 rns_trash_epoch, rns_trash_sequence;

/**
 * rns_trash_private - check the native directory's type, owner and private mode
 * @path: held directory view; caller serializes mutable attributes
 * Return: True only for a live root-owned private directory in this idmap.
 */
static bool rns_trash_private(const struct path *path)
{
	struct inode *inode = d_inode(path->dentry);

	return inode && S_ISDIR(inode->i_mode) && !IS_DEADDIR(inode) &&
		(inode->i_mode & 0777) == 0700 &&
		vfsuid_eq_kuid(i_uid_into_vfsuid(mnt_idmap(path->mnt), inode),
			       GLOBAL_ROOT_UID);
}

/**
 * rns_trash_mode_fix - reset a just-created directory to its private mode
 * @path: held new directory view under its locked parent
 *
 * vfs_mkdir() applies the caller's umask, or the parent's default ACL, to the
 * requested 0700, and a rejected directory would persist for later callers.
 * Context: Trash credentials, internal-write scope and write access are held.
 * Return: Zero or the native setattr error.
 */
static int rns_trash_mode_fix(const struct path *path)
{
	struct inode *inode = d_inode(path->dentry);
	struct iattr attr = { .ia_valid = ATTR_MODE | ATTR_CTIME };
	int ret;

	if (!inode)
		return -ESTALE;
	if ((inode->i_mode & S_IALLUGO) == 0700)
		return 0;
	inode_lock_nested(inode, I_MUTEX_CHILD);
	attr.ia_mode = (inode->i_mode & ~S_IALLUGO) | 0700;
	ret = notify_change(mnt_idmap(path->mnt), path->dentry, &attr, NULL);
	inode_unlock(inode);
	return ret;
}

/**
 * rns_trash_native_root - retain the mounted filesystem's hardlink domain root
 * @mount: held original native view
 *
 * Btrfs gives each subvolume a distinct getattr device, while all subvolumes
 * share the superblock root. Start at the object's parent or directory view,
 * and stop at the highest ancestor with that same native device identity.
 * Context: Sleepable, with trash credentials; no rename lock is held over I/O.
 * Return: Owned root dentry or an attribute/rename-race error.
 */
static struct dentry *rns_trash_native_root(const struct path *mount)
{
	struct path root = { .mnt = mount->mnt };
	struct kstat identity, above;
	struct path parent;
	unsigned int sequence;
	int ret;

	if (mount->mnt->mnt_sb->s_magic != BTRFS_SUPER_MAGIC)
		return dget(mount->mnt->mnt_sb->s_root);
	sequence = read_seqbegin(&rename_lock);
	root.dentry = dget(mount->dentry);
	if (!d_is_dir(root.dentry)) {
		struct dentry *directory = dget_parent(root.dentry);

		dput(root.dentry);
		root.dentry = directory;
	}
	ret = vfs_getattr(&root, &identity, STATX_BASIC_STATS, AT_STATX_SYNC_AS_STAT);
	if (ret)
		goto put;
	while (!IS_ROOT(root.dentry)) {
		if (read_seqretry(&rename_lock, sequence)) {
			ret = -EAGAIN;
			goto put;
		}
		parent = (struct path) { .mnt = root.mnt, .dentry = dget_parent(root.dentry) };
		ret = vfs_getattr(&parent, &above, STATX_BASIC_STATS, AT_STATX_SYNC_AS_STAT);
		if (ret || above.dev != identity.dev) {
			dput(parent.dentry);
			break;
		}
		dput(root.dentry);
		root.dentry = parent.dentry;
		cond_resched();
	}
	if (!ret && read_seqretry(&rename_lock, sequence))
		ret = -EAGAIN;
put:
	if (ret) {
		dput(root.dentry);
		return ERR_PTR(ret);
	}
	return root.dentry;
}

/**
 * rns_trash_device - sample the live native hardlink domain without registry locks
 * @path: held object or directory
 * @device: native device output, never persisted across kernel lifetimes
 * Return: Zero or the filesystem getattr error.
 */
static int rns_trash_device(const struct path *path, dev_t *device)
{
	struct kstat stat;
	int ret;

	if (path->mnt->mnt_sb->s_magic != BTRFS_SUPER_MAGIC) {
		*device = path->mnt->mnt_sb->s_dev;
		return 0;
	}
	ret = vfs_getattr(path, &stat, STATX_BASIC_STATS, AT_STATX_SYNC_AS_STAT);
	if (!ret)
		*device = stat.dev;
	return ret;
}

/**
 * rns_trash_mount_prepare_at - prepare the mounted hardlink domain's root
 * @mount: held view on the original filesystem
 * @held_parent: native caller's locked parent and write guard, or NULL
 * Return: Zero or errno before any caller-owned destructive operation.
 */
static int rns_trash_mount_prepare_at(const struct path *mount,
				      struct inode *held_parent)
{
	struct rns_trash_dir *entry, *candidate;
	struct rns_native_write native;
	struct path root, trash;
	struct inode *inode;
	struct dentry *child;
	const struct cred *old;
	bool locked = false;
	int ret;

	if (!rns_trash_cred)
		return -EOPNOTSUPP;
	if (!mount || !mount->mnt || !mount->dentry)
		return -EINVAL;
	old = override_creds(rns_trash_cred);
	root = (struct path) { .mnt = mount->mnt, .dentry = rns_trash_native_root(mount) };
	revert_creds(old);
	if (IS_ERR(root.dentry))
		return PTR_ERR(root.dentry);
	inode = d_inode(root.dentry);
	ret = -EOPNOTSUPP;
	if (!inode || !S_ISDIR(inode->i_mode) ||
	    (root.dentry->d_flags & DCACHE_OP_REAL))
		goto put_root;
	/* A special object store (for example bpffs) is not a regular-file FS. */
	ret = 0;
	if (!inode->i_op->create || !inode->i_op->mkdir || !inode->i_op->link ||
	    __mnt_is_readonly(root.mnt))
		goto put_root;
	candidate = rns_budget_kvzalloc(sizeof(*candidate), held_parent ? GFP_NOFS : GFP_KERNEL);
	ret = -ENOMEM;
	if (!candidate)
		goto put_root;
	old = override_creds(rns_trash_cred);
	ret = rns_trash_device(&root, &candidate->device);
	revert_creds(old);
	if (ret)
		goto free_candidate;
	rns_capture_internal_enter(&native);
	old = override_creds(rns_trash_cred);
	ret = held_parent ? 0 : mnt_want_write(root.mnt);
	if (ret)
		goto revert;
	if (inode != held_parent) {
		if (held_parent) {
			/* Do not block on an ancestor of the locked native parent. */
			if (!inode_trylock(inode)) {
				ret = -EAGAIN;
				goto drop_write;
			}
		} else {
			inode_lock_nested(inode, I_MUTEX_PARENT);
		}
		locked = true;
	}
	child = lookup_one_len(".rns-trash", root.dentry, 10);
	ret = PTR_ERR_OR_ZERO(child);
	if (!IS_ERR(child)) {
		trash = (struct path) { .mnt = root.mnt, .dentry = child };
		if (d_is_negative(child)) {
			ret = vfs_mkdir(mnt_idmap(root.mnt), inode, child, 0700);
			if (!ret)
				ret = rns_trash_mode_fix(&trash);
		}
		if (!ret && !rns_trash_private(&trash))
			ret = -ESTALE;
		if (!ret) {
			candidate->path = trash;
			path_get(&candidate->path);
		}
		dput(child);
	}
	if (locked)
		inode_unlock(inode);
drop_write:
	if (!held_parent)
		mnt_drop_write(root.mnt);
revert:
	revert_creds(old);
	rns_capture_internal_leave(&native);
	if (!ret) {
		mutex_lock(&rns_trash_lock);
		list_for_each_entry(entry, &rns_trash_dirs, node)
			if (entry->path.mnt == candidate->path.mnt &&
			    entry->device == candidate->device) {
				ret = path_equal(&entry->path, &candidate->path) ? 0 : -ESTALE;
				goto existing;
			}
		list_add(&candidate->node, &rns_trash_dirs);
		mutex_unlock(&rns_trash_lock);
		dput(root.dentry);
		return 0;
existing:
		mutex_unlock(&rns_trash_lock);
	}
	if (candidate->path.mnt)
		path_put(&candidate->path);
free_candidate:
	rns_budget_kvfree(candidate);
put_root:
	dput(root.dentry);
	return ret;
}

int rns_trash_mount_prepare(const struct path *mount)
{
	return rns_trash_mount_prepare_at(mount, NULL);
}

void rns_trash_mount_clear(void)
{
	struct rns_trash_dir *entry, *next;
	LIST_HEAD(retired);

	mutex_lock(&rns_trash_lock);
	list_splice_init(&rns_trash_dirs, &retired);
	mutex_unlock(&rns_trash_lock);
	list_for_each_entry_safe(entry, next, &retired, node) {
		path_put(&entry->path);
		rns_budget_kvfree(entry);
	}
}

/**
 * rns_trash_select - borrow no registry pointer while preparing preservation
 * @victim: original native target, whose parent is already held by its caller
 * @reference: private initialized output taking its own parent path
 * @capture: reserve a capture name and reject operations inside private trash
 * Return: Zero, unsupported mount, self-capture rejection or sequence exhaustion.
 */
static int rns_trash_select(const struct path *victim,
			    struct rns_trash_ref *reference, bool capture)
{
	struct rns_trash_dir *entry;
	struct inode *parent = d_inode(victim->dentry->d_parent);
	const struct cred *old;
	dev_t device;
	int ret;

	old = override_creds(rns_trash_cred);
	ret = rns_trash_device(victim, &device);
	revert_creds(old);
	if (ret)
		return ret;
	ret = -ENODEV;
	mutex_lock(&rns_trash_lock);
	if (capture)
		list_for_each_entry(entry, &rns_trash_dirs, node)
			if (d_inode(entry->path.dentry) == parent) {
				ret = -EOPNOTSUPP;
				goto out;
			}
	list_for_each_entry(entry, &rns_trash_dirs, node)
		if (entry->path.mnt == victim->mnt && entry->device == device) {
			reference->parent = entry->path;
			path_get(&reference->parent);
			ret = 0;
			break;
		}
	if (!ret && capture) {
		if (rns_trash_sequence == U64_MAX) {
			ret = -EOVERFLOW;
		} else {
			scnprintf(reference->name, sizeof(reference->name),
				  "%016llx-%016llx", rns_trash_epoch, ++rns_trash_sequence);
		}
	}
out:
	mutex_unlock(&rns_trash_lock);
	return ret;
}

/**
 * rns_trash_alloc - reserve an owned preservation handle before native lookup
 * Return: Charged empty handle with a module pin, or an allocation error.
 */
static struct rns_trash_ref *rns_trash_alloc(void)
{
	struct rns_trash_ref *reference;

	reference = rns_budget_kvzalloc(sizeof(*reference), GFP_NOFS);
	if (!reference)
		return ERR_PTR(-ENOMEM);
	INIT_LIST_HEAD(&reference->pending);
	/* Live recovery or failed cleanup must outlive the module's code. */
	__module_get(THIS_MODULE);
	return reference;
}

void rns_trash_forget(struct rns_trash_ref *reference)
{
	if (!reference)
		return;
	if (reference->backup.mnt)
		path_put(&reference->backup);
	if (reference->parent.mnt)
		path_put(&reference->parent);
	iput(reference->inode);
	rns_budget_kvfree(reference);
	module_put(THIS_MODULE);
}

/**
 * rns_trash_link_prepare_at - preserve an inode on its original filesystem
 * @victim: held native inode view
 * @held_parent: already locked native parent with write guard, or NULL
 * @name: deterministic round owner, or NULL for a new capture link
 * Return: Owned preservation reference or an error before native deletion.
 */
static struct rns_trash_ref *rns_trash_link_prepare_at(const struct path *victim,
						       struct inode *held_parent, const char *name)
{
	struct rns_trash_ref *reference;
	struct rns_native_write native;
	struct inode *inode, *dir;
	struct dentry *child;
	const struct cred *old;
	int ret;

	if (!rns_trash_cred || !victim || !victim->mnt || !victim->dentry)
		return ERR_PTR(-EINVAL);
	inode = d_inode(victim->dentry);
	if (!inode || S_ISDIR(inode->i_mode))
		return ERR_PTR(inode ? -EISDIR : -ENOENT);
	if ((victim->dentry->d_flags & DCACHE_OP_REAL) ||
	    inode->i_sb != victim->mnt->mnt_sb)
		return ERR_PTR(-EOPNOTSUPP);
	reference = rns_trash_alloc();
	if (IS_ERR(reference))
		return reference;
	ret = rns_trash_select(victim, reference, !name);
	if (ret == -ENODEV) {
		ret = rns_trash_mount_prepare_at(victim, held_parent);
		if (!ret)
			ret = rns_trash_select(victim, reference, !name);
	}
	if (ret == -ENODEV)
		ret = -EOPNOTSUPP;
	if (ret)
		goto free;
	reference->inode = igrab(inode);
	if (!reference->inode) {
		ret = -ESTALE;
		goto free;
	}
	reference->ino = inode->i_ino;
	reference->generation = inode->i_generation;
	if (name)
		strscpy(reference->name, name, sizeof(reference->name));
	rns_capture_internal_enter(&native);
	old = override_creds(rns_trash_cred);
	/* Link creation requires the caller to hold this mount's write guard. */
	dir = d_inode(reference->parent.dentry);
	if (!dir) {
		ret = -ESTALE;
		goto revert;
	}
	inode_lock_nested(dir, I_MUTEX_PARENT2);
	if (!rns_trash_private(&reference->parent)) {
		ret = -ESTALE;
		goto unlock;
	}
	child = lookup_one_len(reference->name, reference->parent.dentry,
			       strlen(reference->name));
	ret = PTR_ERR_OR_ZERO(child);
	if (IS_ERR(child))
		goto unlock;
	if (!d_is_negative(child)) {
		ret = name && d_inode(child) == inode ? 0 : -EEXIST;
	} else {
		ret = vfs_link(victim->dentry, mnt_idmap(reference->parent.mnt),
			       dir, child, NULL);
		reference->created = !ret;
	}
	if (!ret) {
		reference->backup = (struct path){
			.mnt = mntget(reference->parent.mnt),
			.dentry = dget(child),
		};
	}
	dput(child);
unlock:
	inode_unlock(dir);
revert:
	revert_creds(old);
	rns_capture_internal_leave(&native);
	if (!ret)
		return reference;
free:
	rns_trash_forget(reference);
	return ERR_PTR(ret);
}

static bool rns_trash_round_name_valid(const char *name)
{
	return name && *name && strnlen(name, 64) < 64 &&
	       strspn(name, "0123456789abcdef-") == strlen(name);
}

struct rns_trash_ref *rns_trash_round_prepare(const struct path *victim, const char *name,
					      bool *created)
{
	struct rns_trash_ref *ref;
	int ret;

	if (!rns_trash_round_name_valid(name))
		return ERR_PTR(-EINVAL);
	ret = rns_trash_retry();
	if (ret)
		return ERR_PTR(ret);
	ret = mnt_want_write(victim->mnt);
	if (ret)
		return ERR_PTR(ret);
	ref = rns_trash_link_prepare_at(victim, NULL, name);
	if (!IS_ERR(ref))
		*created = ref->created;
	mnt_drop_write(victim->mnt);
	return ref;
}

/**
 * rns_trash_parent_get - retain one saved directory without creating a link
 * @mount: original matched mount
 * @saved: complete native private directory, NULL for the legacy mount domain
 * @parent: owned output path, cleared on failure
 * Return: Zero or the original decode/validation error.
 */
static int rns_trash_parent_get(struct vfsmount *mount,
				const struct rns_saved_identity *saved, struct path *parent)
{
	struct rns_file_identity identity;
	struct rns_trash_dir *entry;
	struct path root = { .mnt = mount, .dentry = mount->mnt_root };
	dev_t device;
	int ret;

	*parent = (struct path) {};
	if (saved) {
		ret = rns_path_directory_decode_native(mount, saved, &identity);
		if (ret)
			return ret;
		ret = rns_trash_private(&identity.path) ? 0 : -ESTALE;
		spin_lock(&identity.path.dentry->d_lock);
		if (identity.path.dentry->d_name.len != 10 ||
		    memcmp(identity.path.dentry->d_name.name, ".rns-trash", 10))
			ret = -ESTALE;
		spin_unlock(&identity.path.dentry->d_lock);
		if (!ret) {
			*parent = identity.path;
			path_get(parent);
		}
		rns_path_file_put(&identity);
		return ret;
	}
	ret = rns_trash_device(&root, &device);
	if (ret)
		return ret;
	ret = -EOPNOTSUPP;
	mutex_lock(&rns_trash_lock);
	list_for_each_entry(entry, &rns_trash_dirs, node)
		if (entry->path.mnt == mount && entry->device == device) {
			*parent = entry->path;
			path_get(parent);
			ret = 0;
			break;
		}
	mutex_unlock(&rns_trash_lock);
	return ret;
}

int rns_trash_parent_encode(const struct rns_trash_ref *reference,
			    struct rns_saved_identity *saved)
{
	struct rns_file_identity identity;
	int ret;

	ret = rns_path_identity_get(&reference->parent, &identity);
	if (ret)
		return ret;
	ret = rns_path_identity_encode(&identity, saved);
	rns_path_file_put(&identity);
	return ret;
}

struct rns_trash_ref *
rns_trash_reopen(struct vfsmount *mount, const struct rns_saved_identity *parent,
		 const char *name, u64 ino, u32 generation)
{
	struct rns_trash_ref *reference;
	struct inode *dir, *inode;
	struct dentry *child;
	const struct cred *old;
	size_t name_len;
	int ret = -EOPNOTSUPP;

	if (!rns_trash_cred || !mount || !rns_trash_name_validate(name, &name_len))
		return ERR_PTR(-EINVAL);
	reference = rns_trash_alloc();
	if (IS_ERR(reference))
		return reference;
	old = override_creds(rns_trash_cred);
	ret = rns_trash_parent_get(mount, parent, &reference->parent);
	revert_creds(old);
	if (ret)
		goto free;
	strscpy(reference->name, name, sizeof(reference->name));
	dir = d_inode(reference->parent.dentry);
	if (!dir) {
		ret = -ESTALE;
		goto free;
	}
	old = override_creds(rns_trash_cred);
	inode_lock_nested(dir, I_MUTEX_PARENT);
	if (!rns_trash_private(&reference->parent)) {
		ret = -ESTALE;
		goto unlock;
	}
	child = lookup_one_len(name, reference->parent.dentry, name_len);
	ret = PTR_ERR_OR_ZERO(child);
	if (IS_ERR(child))
		goto unlock;
	inode = d_inode(child);
	if (!inode) {
		ret = -ENOENT;
	} else if (S_ISDIR(inode->i_mode) || (child->d_flags & DCACHE_OP_REAL) ||
		   inode->i_sb != mount->mnt_sb || inode->i_ino != ino ||
		   inode->i_generation != generation) {
		ret = -ESTALE;
	} else {
		reference->inode = igrab(inode);
		if (!reference->inode) {
			ret = -ESTALE;
		} else {
			reference->ino = ino;
			reference->generation = generation;
			reference->backup = (struct path) {
				.mnt = mntget(mount), .dentry = dget(child),
			};
		}
	}
	dput(child);
unlock:
	inode_unlock(dir);
	revert_creds(old);
	if (!ret)
		return reference;
free:
	rns_trash_forget(reference);
	return ERR_PTR(ret);
}

int rns_trash_mount_sync(struct vfsmount *mount, const struct rns_saved_identity *parent)
{
	struct path path;
	struct file *file;
	struct rns_native_write native;
	const struct cred *old;
	int ret;

	old = override_creds(rns_trash_cred);
	ret = rns_trash_parent_get(mount, parent, &path);
	revert_creds(old);
	if (ret)
		return ret;
	file = dentry_open(&path, O_RDONLY | O_DIRECTORY, rns_trash_cred);
	path_put(&path);
	if (IS_ERR(file))
		return PTR_ERR(file);
	if (file) {
		rns_capture_internal_enter(&native);
		ret = vfs_fsync(file, 0);
		rns_capture_internal_leave(&native);
		fput(file);
	}
	return ret;
}

const struct path *rns_trash_path(const struct rns_trash_ref *reference)
{
	return &reference->backup;
}

int rns_trash_release(struct rns_trash_ref *reference)
{
	struct rns_native_write native;
	struct dentry *child;
	struct inode *dir;
	const struct cred *old;
	int ret;

	if (!reference)
		return 0;
	rns_capture_internal_enter(&native);
	old = override_creds(rns_trash_cred);
	ret = mnt_want_write(reference->parent.mnt);
	if (ret)
		goto revert;
	dir = d_inode(reference->parent.dentry);
	if (!dir) {
		ret = -ESTALE;
		goto drop_write;
	}
	inode_lock_nested(dir, I_MUTEX_PARENT);
	if (!rns_trash_private(&reference->parent)) {
		ret = -ESTALE;
		goto unlock;
	}
	child = lookup_one_len(reference->name, reference->parent.dentry,
			       strlen(reference->name));
	ret = PTR_ERR_OR_ZERO(child);
	if (!IS_ERR(child)) {
		if (!d_is_negative(child)) {
			struct inode *inode = d_inode(child);

			/*
			 * A missing or replaced name no longer owns this inode. The
			 * final owner is retiring it, so leave replacements untouched
			 * and drop this stale handle instead of blocking STOP forever.
			 */
			if (inode == reference->inode && inode->i_ino == reference->ino &&
			    inode->i_generation == reference->generation)
				ret = vfs_unlink(mnt_idmap(reference->parent.mnt), dir,
						 child, NULL);
		}
		dput(child);
	}
unlock:
	inode_unlock(dir);
drop_write:
	mnt_drop_write(reference->parent.mnt);
revert:
	revert_creds(old);
	rns_capture_internal_leave(&native);
	if (ret)
		return ret;
	rns_trash_forget(reference);
	return 0;
}

/**
 * rns_trash_retire - retain a failed physical release without new allocation
 * @reference: exclusively owned recovery reference, or NULL
 * Context: Sleepable, outside history and native inode locks.
 */
void rns_trash_retire(struct rns_trash_ref *reference)
{
	if (!reference || !rns_trash_release(reference))
		return;
	mutex_lock(&rns_trash_lock);
	list_add_tail(&reference->pending, &rns_trash_pending);
	mutex_unlock(&rns_trash_lock);
}

/**
 * rns_trash_retry - retry the currently pending physical releases once
 * Return: First physical cleanup error, or zero; failures retain their budget.
 */
static int rns_trash_retry(void)
{
	struct rns_trash_ref *reference, *next;
	LIST_HEAD(pending);
	int first = 0, ret;

	mutex_lock(&rns_trash_lock);
	list_splice_init(&rns_trash_pending, &pending);
	mutex_unlock(&rns_trash_lock);
	list_for_each_entry_safe(reference, next, &pending, pending) {
		list_del_init(&reference->pending);
		ret = rns_trash_release(reference);
		if (!ret)
			continue;
		if (!first)
			first = ret;
		mutex_lock(&rns_trash_lock);
		list_add_tail(&reference->pending, &rns_trash_pending);
		mutex_unlock(&rns_trash_lock);
	}
	return first;
}

void rns_cr_queue_release(struct work_struct *work)
{
	queue_work(rns_cr_release_wq, work);
}

/**
 * rns_record_image - borrow the payload belonging to the original record class
 * @entry: initialized record
 * Return: Borrowed initialized preimage, or NULL for namespace metadata.
 */
static struct rns_preimage *rns_record_image(struct rns_record *entry)
{
	if (entry->kind == RNS_RECORD_CREATE || entry->kind == RNS_RECORD_RMDIR ||
	    entry->kind == RNS_RECORD_UNLINK || entry->kind == RNS_RECORD_RENAME)
		return NULL;
	return entry->kind == RNS_RECORD_TRUNCATE ?
		&entry->truncate.before : &entry->capture.before;
}

/**
 * rns_state_put - release an owned original namespace slot
 * @state: exclusive initialized or partially prepared slot
 * Context: Sleepable, outside history and native inode locks.
 */
static void rns_state_put(struct rns_structural_state *state)
{
	struct rns_file_identity parent = {
		.path = state->parent, .inode = state->parent_inode,
		.saved = state->parent_saved,
	};

	rns_path_file_put(&parent);
}

/**
 * rns_record_alloc - allocate a stable record and its operation metadata
 * @gfp: capture or sleepable allocation flags supplied by the caller
 * Return: Zeroed owned record or errno; the record and metadata share one allocation.
 */
static struct rns_record *rns_record_alloc(gfp_t gfp)
{
	struct rns_record *record;

	record = rns_budget_kvzalloc(sizeof(*record), gfp);
	if (!record)
		return ERR_PTR(-ENOMEM);
	record->spare_ref = rns_persist_ref_prepare(gfp);
	record->spare_disk = rns_persist_index_prepare(gfp);
	if (!record->spare_ref || !record->spare_disk) {
		rns_persist_ref_cancel(record->spare_ref);
		rns_persist_index_cancel(record->spare_disk);
		rns_budget_kvfree(record);
		return ERR_PTR(-ENOMEM);
	}
	RB_CLEAR_NODE(&record->order_node);
	return record;
}

/**
 * rns_record_free - release a private or finally retired write record
 * @entry: exclusively owned record, with no capture or replay user
 * Context: Sleepable; no history spinlock or native inode lock is held.
 */
static void rns_record_free(struct rns_record *entry)
{
	unsigned long flags;

	spin_lock_irqsave(&rns_cr_lock, flags);
	if (!RB_EMPTY_NODE(&entry->order_node))
		rb_erase(&entry->order_node, &rns_resident_records);
	spin_unlock_irqrestore(&rns_cr_lock, flags);

	rns_capture_preimage_release(rns_record_image(entry));
	if (entry->trash_stored)
		rns_trash_forget(entry->trash);
	else
		rns_trash_retire(entry->trash);
	rns_log_put(entry->stored);
	rns_persist_ref_cancel(entry->spare_ref);
	rns_persist_index_cancel(entry->spare_disk);
	if (entry->kind == RNS_RECORD_CREATE || entry->kind == RNS_RECORD_RMDIR ||
	    entry->kind == RNS_RECORD_UNLINK) {
		rns_state_put(&entry->structure);
	} else if (entry->kind == RNS_RECORD_RENAME) {
		rns_state_put(&entry->rename.source);
		rns_state_put(&entry->rename.target);
		rns_path_file_put(&entry->rename.identity);
	}
	rns_path_file_put(&entry->identity);
	rns_budget_kvfree(entry);
}

/**
 * rns_record_unload - release a disk reader without consuming saved history
 * @record: exclusively owned temporary record, or NULL
 */
static void rns_record_unload(struct rns_record *record)
{
	if (!record)
		return;
	rns_record_free(record);
}

/**
 * rns_record_release - perform cancellation cleanup after the caller leaves
 * @work: record's preallocated release work
 */
static void rns_record_release(struct work_struct *work)
{
	rns_record_free(container_of(work, struct rns_record, release));
}

/**
 * rns_record_admit - validate one caller-held chain and pinned history event
 * @chain: held original admitted chain
 * @event: pinned event whose loss/deletion state must still permit preparation
 * Return: Zero or the original state/identity error, without allocating.
 */
static int rns_record_admit(struct rns_chain *chain, struct rns_event *event)
{
	struct rns_area *area;
	unsigned long flags;
	u64 chain_id;
	int ret;

	if (!chain || !event)
		return -EINVAL;
	area = rns_chain_area(chain);
	chain_id = rns_chain_id(chain);
	spin_lock_irqsave(&rns_cr_lock, flags);
	ret = event->area != area || event->chain_id != chain_id ? -ESTALE :
		event->closed ? -ENOENT : event->discarding ? -EBUSY :
		event->incomplete ? -EIO : 0;
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	return ret;
}

/**
 * rns_record_prepare - reserve common byte-history ownership before mutation
 * @chain: admitted caller-held chain
 * @event: exact pinned event
 * @path: actual caller-held native target view
 * @gfp: original allocation restrictions
 * @kind: exact original record class
 * Return: Owned private record, NULL for exclusion, or error pointer.
 */
static struct rns_record *
rns_record_prepare(struct rns_chain *chain, struct rns_event *event,
		   const struct path *path, gfp_t gfp,
		   enum rns_record_kind kind)
{
	struct rns_record *entry;
	bool excluded;
	int ret;

	if (!chain || !event || !path || !path->mnt || !path->dentry)
		return ERR_PTR(-EINVAL);
	ret = rns_record_admit(chain, event);
	if (ret)
		return ERR_PTR(ret);
	ret = rns_path_excluded_capture(event->rules, path, gfp, &excluded);
	if (ret || excluded)
		return ret ? ERR_PTR(ret) : NULL;
	entry = rns_record_alloc(gfp);
	if (IS_ERR(entry))
		return entry;
	entry->kind = kind;
	if (rns_record_image(entry))
		INIT_LIST_HEAD(&rns_record_image(entry)->blocks);
	INIT_LIST_HEAD(&entry->node);
	INIT_WORK(&entry->release, rns_record_release);
	if (kind == RNS_RECORD_CREATE) {
		ret = d_is_negative(path->dentry) ? 0 : -EEXIST;
		if (!ret) {
			entry->identity.path = *path;
			path_get(&entry->identity.path);
		}
	} else {
		ret = rns_path_identity_get(path, &entry->identity);
		if (!ret && kind != RNS_RECORD_RENAME && !(kind == RNS_RECORD_UNLINK ?
			      !S_ISDIR(entry->identity.inode->i_mode) :
			      kind == RNS_RECORD_RMDIR ?
			      S_ISDIR(entry->identity.inode->i_mode) :
			      S_ISREG(entry->identity.inode->i_mode)))
			ret = -EINVAL;
		if (!ret && kind == RNS_RECORD_RMDIR && IS_DEADDIR(entry->identity.inode))
			ret = -ENOENT;
	}
	if (ret) {
		queue_work(rns_cr_release_wq, &entry->release);
		return ERR_PTR(ret);
	}
	entry->event = event;
	if (rns_record_image(entry))
		entry->capture.source = entry->identity.inode;
	return entry;
}

struct rns_write_record *rns_cr_write_prepare(struct rns_chain *chain,
					      struct rns_event *event,
					      struct file *file, gfp_t gfp)
{
	struct rns_record *entry;

	if (!file || !file->f_path.mnt || !file->f_path.dentry)
		return ERR_PTR(-EINVAL);
	entry = rns_record_prepare(chain, event, &file->f_path, gfp,
				   RNS_RECORD_WRITE);
	if (!IS_ERR_OR_NULL(entry) && entry->identity.inode != file_inode(file)) {
		rns_cr_queue_release(&entry->release);
		return ERR_PTR(-EINVAL);
	}
	return IS_ERR_OR_NULL(entry) ? ERR_CAST(entry) : &entry->capture;
}

struct rns_truncate_record *
rns_cr_truncate_prepare(struct rns_chain *chain, struct rns_event *event,
			const struct path *path, gfp_t gfp)
{
	struct rns_record *entry;

	entry = rns_record_prepare(chain, event, path, gfp,
				   RNS_RECORD_TRUNCATE);
	if (IS_ERR_OR_NULL(entry))
		return ERR_CAST(entry);
	entry->truncate.source = entry->identity.inode;
	return &entry->truncate;
}

/**
 * rns_state_snapshot - own the original parent/name and optional object metadata
 * @state: zero-initialized exclusive output
 * @path: actual native child under its original parent lock
 * @object: held object with its inode locked, or NULL for an empty slot
 * @mode: requested creation mode when object is NULL
 * Return: Zero or error; the owner releases partially initialized state.
 */
static int rns_state_snapshot(struct rns_structural_state *state,
			      const struct path *path, struct inode *object,
			      umode_t mode)
{
	struct name_snapshot name;
	struct inode *inode;
	int ret;

	state->parent = (struct path) {
		.mnt = mntget(path->mnt),
		.dentry = dget_parent(path->dentry),
	};
	inode = d_inode(state->parent.dentry);
	if (!inode || !S_ISDIR(inode->i_mode) || inode->i_sb != path->mnt->mnt_sb ||
	    (state->parent.dentry->d_flags & DCACHE_OP_REAL) ||
	    (path->dentry->d_flags & DCACHE_OP_REAL) ||
	    state->parent.dentry == path->dentry)
		return -ESTALE;
	state->parent_inode = igrab(inode);
	if (!state->parent_inode)
		return -ESTALE;
	state->parent_ino = inode->i_ino;
	state->parent_generation = inode->i_generation;
	state->parent_atime = inode_get_atime(inode);
	state->parent_mtime = inode_get_mtime(inode);
	state->parent_times_valid = true;
	take_dentry_name_snapshot(&name, path->dentry);
	ret = !name.name.len || name.name.len > NAME_MAX ? -ENAMETOOLONG : 0;
	if (!ret)
		memcpy(state->name, name.name.name, name.name.len);
	release_dentry_name_snapshot(&name);
	if (ret)
		return ret;
	state->mode = mode;
	if (object) {
		state->mode = object->i_mode;
		state->uid = object->i_uid;
		state->gid = object->i_gid;
		state->atime = inode_get_atime(object);
		state->mtime = inode_get_mtime(object);
		state->ctime = inode_get_ctime(object);
		state->device = object->i_rdev;
		state->links = object->i_nlink;
	}
	return 0;
}

/**
 * rns_structure_prepare - retain the original parent and child name
 * @chain: admitted held chain
 * @event: exact pinned event
 * @path: actual native child view under the original parent lock
 * @mode: native creation type/permissions, ignored for removal
 * @gfp: caller's allocation restrictions
 * @kind: CREATE, RMDIR or UNLINK
 * Return: Owned opaque record, NULL for exclusion, or error before mutation.
 */
static struct rns_record *
rns_structure_prepare(struct rns_chain *chain, struct rns_event *event,
		      const struct path *path, umode_t mode, gfp_t gfp,
		      enum rns_record_kind kind)
{
	struct rns_record *entry;
	int ret;

	if (kind == RNS_RECORD_CREATE &&
	    !(S_ISREG(mode) || S_ISDIR(mode) || S_ISFIFO(mode) ||
	      S_ISSOCK(mode) || S_ISCHR(mode) || S_ISBLK(mode)))
		return ERR_PTR(-EINVAL);
	entry = rns_record_prepare(chain, event, path, gfp, kind);
	if (IS_ERR_OR_NULL(entry))
		return entry;
	ret = rns_state_snapshot(&entry->structure, path,
				 kind == RNS_RECORD_CREATE ? NULL : entry->identity.inode,
				 mode);
	if (!ret)
		return entry;
	rns_cr_queue_release(&entry->release);
	return ERR_PTR(ret);
}

struct rns_create_record *
rns_cr_create_prepare(struct rns_chain *chain, struct rns_event *event,
		      const struct path *path, umode_t mode, gfp_t gfp)
{
	struct rns_record *entry;

	entry = rns_structure_prepare(chain, event, path, mode, gfp, RNS_RECORD_CREATE);
	return (struct rns_create_record *)entry;
}

struct rns_rmdir_record *
rns_cr_rmdir_prepare(struct rns_chain *chain, struct rns_event *event,
		     const struct path *path, gfp_t gfp)
{
	struct rns_record *entry;

	entry = rns_structure_prepare(chain, event, path, 0, gfp, RNS_RECORD_RMDIR);
	return (struct rns_rmdir_record *)entry;
}

struct rns_unlink_record *
rns_cr_unlink_prepare(struct rns_chain *chain, struct rns_event *event,
		      const struct path *path, gfp_t gfp)
{
	struct rns_record *entry;
	struct inode *inode;

	if (!path || !path->dentry || !gfpflags_allow_blocking(gfp))
		return ERR_PTR(-EINVAL);
	inode = d_inode(path->dentry);
	if (!inode || S_ISDIR(inode->i_mode))
		return ERR_PTR(inode ? -EISDIR : -ENOENT);
	/* Metadata is captured before the preservation link changes ctime. */
	inode_lock(inode);
	entry = rns_structure_prepare(chain, event, path, 0, gfp, RNS_RECORD_UNLINK);
	inode_unlock(inode);
	if (IS_ERR_OR_NULL(entry))
		return (struct rns_unlink_record *)entry;
	entry->trash = rns_trash_link_prepare_at(path, d_inode(path->dentry->d_parent), NULL);
	if (IS_ERR(entry->trash)) {
		int ret = PTR_ERR(entry->trash);

		entry->trash = NULL;
		rns_cr_queue_release(&entry->release);
		return ERR_PTR(ret);
	}
	/* The victim's content is its backup; M5 checks later writeback errors. */
	entry->identity.wb_since = filemap_sample_wb_err(inode->i_mapping);
	entry->identity.wb_sampled = true;
	return (struct rns_unlink_record *)entry;
}

/**
 * rns_rename_snapshot - capture one slot's metadata without holding both victims
 * @state: zero-initialized exclusive slot
 * @identity: independently owned native view and optional inode
 * Return: Zero or preparation error; original parents remain locked.
 */
static int rns_rename_snapshot(struct rns_structural_state *state,
			       const struct rns_file_identity *identity)
{
	struct inode *inode = identity->inode;
	int ret;

	if (inode)
		inode_lock_nested(inode, S_ISDIR(inode->i_mode) ? I_MUTEX_CHILD : I_MUTEX_NORMAL);
	ret = rns_state_snapshot(state, &identity->path, inode, 0);
	if (inode)
		inode_unlock(inode);
	return ret;
}

struct rns_rename_record *
rns_cr_rename_prepare(struct rns_chain *chain, struct rns_event *event,
		      struct renamedata *rd, const struct path *source,
		      const struct path *target, gfp_t gfp)
{
	struct rns_record *entry;
	struct rns_rename_state *state;
	struct inode *victim;
	bool excluded;
	int ret;

	if (!rd || !source || !target || !source->mnt || !target->mnt ||
	    !source->dentry || !target->dentry || !gfpflags_allow_blocking(gfp) ||
	    source->dentry != rd->old_dentry || target->dentry != rd->new_dentry ||
	    d_inode(source->dentry->d_parent) != rd->old_dir ||
	    d_inode(target->dentry->d_parent) != rd->new_dir ||
	    rd->old_mnt_idmap != mnt_idmap(source->mnt) ||
	    rd->new_mnt_idmap != mnt_idmap(target->mnt) ||
	    (rd->flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT)) ||
	    ((rd->flags & RENAME_EXCHANGE) &&
	     (rd->flags & (RENAME_NOREPLACE | RENAME_WHITEOUT))))
		return ERR_PTR(-EINVAL);
	if (source->mnt != target->mnt)
		return ERR_PTR(-EXDEV);
	ret = rns_record_admit(chain, event);
	if (ret)
		return ERR_PTR(ret);
	ret = rns_path_excluded_capture(event->rules, target, gfp, &excluded);
	if (ret || excluded)
		return ret ? ERR_PTR(ret) : NULL;
	entry = rns_record_prepare(chain, event, source, gfp, RNS_RECORD_RENAME);
	if (IS_ERR_OR_NULL(entry))
		return (struct rns_rename_record *)entry;
	state = &entry->rename;
	state->flags = rd->flags;
	victim = d_inode(target->dentry);
	if (victim) {
		ret = rns_path_identity_get(target, &state->identity);
		if (ret)
			goto cancel;
		if (victim == entry->identity.inode) {
			ret = 0;
			goto cancel;
		}
	} else {
		state->identity.path = *target;
		path_get(&state->identity.path);
	}
	ret = (rd->flags & RENAME_EXCHANGE) && !victim ? -ENOENT :
		(rd->flags & RENAME_NOREPLACE) && victim ? -EEXIST : 0;
	if (ret)
		goto cancel;
	/* These native operations have no supported persistent inverse yet. */
	if (rd->flags & (RENAME_EXCHANGE | RENAME_WHITEOUT)) {
		ret = -EOPNOTSUPP;
		goto cancel;
	}
	ret = rns_rename_snapshot(&state->source, &entry->identity);
	if (!ret)
		ret = rns_rename_snapshot(&state->target, &state->identity);
	if (ret)
		goto cancel;
	if (victim && !S_ISDIR(victim->i_mode)) {
		entry->trash =
			rns_trash_link_prepare_at(target, d_inode(target->dentry->d_parent), NULL);
		if (IS_ERR(entry->trash)) {
			ret = PTR_ERR(entry->trash);
			entry->trash = NULL;
			goto cancel;
		}
		state->identity.wb_since = filemap_sample_wb_err(victim->i_mapping);
		state->identity.wb_sampled = true;
	}
	return (struct rns_rename_record *)entry;
cancel:
	rns_cr_queue_release(&entry->release);
	return ret ? ERR_PTR(ret) : NULL;
}

struct rns_write_record *
rns_cr_range_prepare(struct rns_chain *chain, struct rns_event *event,
		     const struct rns_range_request *request, gfp_t gfp)
{
	struct rns_write_record *record;
	struct rns_record *entry;
	loff_t end;

	if (!request || !request->input || !request->output ||
	    (unsigned int)request->method > RNS_RANGE_DEDUPE ||
	    request->from < 0 || request->to < 0 || request->length < 0)
		return ERR_PTR(-EINVAL);
	if (check_add_overflow(request->from, request->length, &end) ||
	    check_add_overflow(request->to, request->length, &end))
		return ERR_PTR(-EOVERFLOW);
	record = rns_cr_write_prepare(chain, event, request->output, gfp);
	if (IS_ERR_OR_NULL(record))
		return record;
	entry = container_of(record, struct rns_record, capture);
	entry->kind = RNS_RECORD_RANGE;
	entry->method = request->method;
	entry->from = request->from;
	entry->offset = request->to;
	entry->length = request->length;
	entry->flags = request->flags;
	return record;
}

struct rns_write_record *rns_cr_fallocate_prepare(struct rns_chain *chain,
						  struct rns_event *event,
						  struct file *file, int mode,
						  loff_t offset, loff_t length,
						  gfp_t gfp)
{
	struct rns_write_record *record;
	struct rns_record *entry;
	loff_t end;

	if (offset < 0 || length <= 0)
		return ERR_PTR(-EINVAL);
	if (check_add_overflow(offset, length, &end))
		return ERR_PTR(-EFBIG);
	record = rns_cr_write_prepare(chain, event, file, gfp);
	if (IS_ERR_OR_NULL(record))
		return record;
	entry = container_of(record, struct rns_record, capture);
	entry->kind = RNS_RECORD_FALLOCATE;
	entry->mode = mode;
	entry->offset = offset;
	entry->length = length;
	return record;
}

/**
 * rns_image_valid - verify the complete transferred allocation and byte count
 * @image: caller-transferred image with charged ordered blocks
 * @expected: exact required byte count for this original operation
 * Return: True for complete initialized material and matching allocation bytes.
 */
static bool rns_image_valid(const struct rns_preimage *image, u64 expected)
{
	const struct rns_preimage_block *block;
	u64 captured = 0, allocated = 0;

	list_for_each_entry(block, &image->blocks, node) {
		if (!block->length ||
		    block->length > PAGE_SIZE - sizeof(*block) ||
		    check_add_overflow(captured, block->length, &captured) ||
		    check_add_overflow(allocated, (u64)PAGE_SIZE, &allocated))
			return false;
	}
	return image->length == expected && captured == expected &&
		image->allocated == allocated;
}

/**
 * rns_write_valid - verify complete material using the original operation class
 * @entry: prepared record with its immutable argument snapshot
 * @result: native final byte count for WRITE/RANGE, status for FALLOCATE
 * @position: native target position after completion
 * @size: native target size after completion
 * Return: True for consistent identity, preimage and original arguments.
 */
static bool rns_write_valid(const struct rns_record *entry, long result,
			    loff_t position, loff_t size)
{
	const struct rns_write_record *record = &entry->capture;
	u64 tail, expected;
	bool whole_tail;

	if (!rns_path_file_valid(&entry->identity) ||
	    record->source != entry->identity.inode ||
	    size < 0 || position < 0 ||
	    record->position < 0 || record->before.old_size < 0 ||
	    record->before.position != record->position ||
	    result == -EIOCBQUEUED)
		return false;
	if (entry->kind != RNS_RECORD_WRITE &&
	    (record->position != entry->offset ||
	     record->requested != entry->length))
		return false;
	whole_tail = (entry->kind == RNS_RECORD_RANGE &&
		      entry->method == RNS_RANGE_CLONE && !entry->length) ||
		     (entry->kind == RNS_RECORD_FALLOCATE &&
		      (entry->mode &
		       (FALLOC_FL_COLLAPSE_RANGE | FALLOC_FL_INSERT_RANGE)));
	if (entry->kind == RNS_RECORD_FALLOCATE) {
		if (result > 0)
			return false;
	} else if (result > 0 && (u64)result > record->requested &&
		   !whole_tail) {
		return false;
	}
	if (entry->kind == RNS_RECORD_RANGE &&
	    entry->method == RNS_RANGE_DEDUPE &&
	    size != record->before.old_size)
		return false;
	tail = record->position < record->before.old_size ?
		record->before.old_size - record->position : 0;
	expected = whole_tail ? tail : min(record->requested, tail);
	return rns_image_valid(&record->before, expected);
}

/**
 * rns_truncate_valid - check the original native size change and its old tail
 * @entry: prepared TRUNCATE with independently owned native identity
 * @result: actual notify_change status, not a byte count
 * @size: actual final native size under the original inode lock
 * Return: True for complete preimage and a consistent successful size change.
 */
static bool rns_truncate_valid(const struct rns_record *entry, long result,
			       loff_t size)
{
	const struct rns_truncate_record *record = &entry->truncate;
	u64 expected;

	if (!rns_path_file_valid(&entry->identity) ||
	    record->source != entry->identity.inode || result > 0 || size < 0 ||
	    record->requested < 0 || record->before.old_size < 0 ||
	    record->before.position != record->requested ||
	    (!result && size != record->requested))
		return false;
	expected = record->requested < record->before.old_size ?
		record->before.old_size - record->requested : 0;
	return rns_image_valid(&record->before, expected);
}

/**
 * rns_record_commit - publish owned material in one actual completion order
 * @entry: exclusively owned prepared record with a borrowed pinned event
 * @invalid: known material loss, retained with the record
 * @payload: original captured byte count, zero for namespace metadata
 */
static void rns_record_commit(struct rns_record *entry, bool invalid,
			      u64 payload)
{
	struct rns_event *event = entry->event;
	unsigned long flags;
	u64 bytes;

	spin_lock_irqsave(&rns_cr_lock, flags);
	if (rns_order_highwater == U64_MAX ||
	    event->stats.ops_captured == U64_MAX ||
	    check_add_overflow(event->stats.bytes_logged, payload, &bytes)) {
		invalid = true;
	} else {
		entry->order = ++rns_order_highwater;
		event->stats.ops_captured++;
		event->stats.bytes_logged = bytes;
	}
	if (entry->order) {
		struct rb_node **link = &rns_resident_records.rb_node, *parent = NULL;

		/* Completion order is allocated under this same lock. */
		while (*link) {
			parent = *link;
			link = &parent->rb_right;
		}
		rb_link_node(&entry->order_node, parent, link);
		rb_insert_color(&entry->order_node, &rns_resident_records);
	}
	list_add_tail(&entry->node, &event->records);
	if (invalid && !event->incomplete)
		rns_area_history_changed(event->area);
	event->incomplete |= invalid;
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	rns_cr_reclaim_kick();
}

void rns_cr_create_finish(struct rns_create_record *record,
			  struct dentry *dentry, int result,
			  enum rns_create_state state, bool result_known)
{
	struct rns_record *entry = (struct rns_record *)record;
	struct inode *inode;
	bool invalid;

	if (!entry)
		return;
	if (entry->kind != RNS_RECORD_CREATE) {
		rns_record_commit(entry, true, 0);
		return;
	}
	entry->result = result;
	entry->structure.state = state;
	entry->structure.result_known = result_known;
	invalid = entry->identity.path.dentry != dentry;
	/*
	 * ABSENT means this operation did not create an object. The lookup may
	 * still leave a positive dentry, as with O_CREAT opening an existing file.
	 */
	if (state == RNS_CREATE_ABSENT && !(result_known && !result)) {
		rns_cr_queue_release(&entry->release);
		return;
	}
	/* UNKNOWN may arrive after unlock; never infer its mutable inode identity. */
	if (state != RNS_CREATE_PRESENT) {
		invalid = true;
	} else if (!invalid) {
		inode = d_inode(dentry);
		invalid = !inode || (dentry->d_flags & DCACHE_OP_REAL) ||
			inode->i_sb != entry->identity.path.mnt->mnt_sb ||
			(inode->i_mode & S_IFMT) != (entry->structure.mode & S_IFMT) ||
			READ_ONCE(dentry->d_parent) != entry->structure.parent.dentry;
		if (!invalid) {
			entry->identity.inode = igrab(inode);
			invalid = !entry->identity.inode;
			if (!invalid) {
				entry->identity.ino = inode->i_ino;
				entry->identity.generation = inode->i_generation;
				entry->structure.uid = inode->i_uid;
				entry->structure.gid = inode->i_gid;
				entry->structure.atime = inode_get_atime(inode);
				entry->structure.mtime = inode_get_mtime(inode);
				entry->structure.ctime = inode_get_ctime(inode);
				entry->structure.device = inode->i_rdev;
			}
		}
	}
	rns_record_commit(entry, invalid, 0);
}

/**
 * rns_namespace_matches - verify a held dentry's protected native name and object
 * @dentry: original owned operation dentry, not a new lookup
 * @state: saved original slot or the destination slot for a moved object
 * @inode: expected exact inode, NULL for an originally empty slot
 * Return: True only for the protected parent, complete name and object.
 */
static bool rns_namespace_matches(struct dentry *dentry,
				  const struct rns_structural_state *state,
				  struct inode *inode)
{
	struct name_snapshot name;
	bool matches;

	if (READ_ONCE(dentry->d_parent) != state->parent.dentry ||
	    d_inode(dentry) != inode || d_inode(state->parent.dentry) != state->parent_inode ||
	    state->parent_inode->i_ino != state->parent_ino ||
	    state->parent_inode->i_generation != state->parent_generation)
		return false;
	take_dentry_name_snapshot(&name, dentry);
	matches = strlen(state->name) == name.name.len &&
		!memcmp(state->name, name.name.name, name.name.len);
	release_dentry_name_snapshot(&name);
	return matches;
}

void rns_cr_rmdir_finish(struct rns_rmdir_record *record,
			 struct inode *victim, bool removed)
{
	struct rns_record *entry = (struct rns_record *)record;
	bool invalid;

	if (!entry)
		return;
	if (entry->kind != RNS_RECORD_RMDIR) {
		rns_record_commit(entry, true, 0);
		return;
	}
	invalid = victim != entry->identity.inode || !victim ||
		victim->i_sb != entry->identity.path.mnt->mnt_sb ||
		victim->i_ino != entry->identity.ino ||
		victim->i_generation != entry->identity.generation;
	if (!invalid && !removed && !IS_DEADDIR(victim) &&
	    !d_unhashed(entry->identity.path.dentry) &&
	    rns_namespace_matches(entry->identity.path.dentry,
				  &entry->structure, victim) &&
	    victim->i_nlink == entry->structure.links) {
		/* The live directory still occupies its original protected slot. */
		rns_cr_queue_release(&entry->release);
		return;
	}
	invalid = invalid || !removed || !IS_DEADDIR(victim);
	entry->structure.removed = removed && !invalid;
	/* Directory death confirms removal, not the caller's final syscall errno. */
	entry->structure.result_known = false;
	entry->result = invalid ? -EIO : 0;
	rns_record_commit(entry, invalid, 0);
}

void rns_cr_unlink_finish(struct rns_unlink_record *record,
			  struct inode *victim, int result)
{
	struct rns_record *entry = (struct rns_record *)record;
	bool invalid;

	if (!entry)
		return;
	invalid = entry->kind != RNS_RECORD_UNLINK || !entry->trash || !victim ||
		victim != entry->identity.inode || victim->i_ino != entry->identity.ino ||
		victim->i_generation != entry->identity.generation ||
		victim->i_sb != entry->identity.path.mnt->mnt_sb || result > 0;
	if (result < 0 && !invalid && !d_unhashed(entry->identity.path.dentry) &&
	    d_inode(entry->identity.path.dentry) == victim &&
	    READ_ONCE(entry->identity.path.dentry->d_parent) ==
	    entry->structure.parent.dentry) {
		/* The original still exists; defer only this attempt's extra hardlink. */
		rns_cr_queue_release(&entry->release);
		return;
	}
	entry->result = result;
	entry->structure.result_known = true;
	entry->structure.removed = !invalid && !result;
	rns_record_commit(entry, invalid || result < 0, 0);
}

void rns_cr_rename_finish(struct rns_rename_record *record,
			  struct renamedata *rd, int result, struct inode *whiteout)
{
	struct rns_record *entry = (struct rns_record *)record;
	struct rns_rename_state *state;
	struct inode *source, *target;
	bool invalid;

	if (!entry)
		return;
	if (entry->kind != RNS_RECORD_RENAME) {
		rns_record_commit(entry, true, 0);
		return;
	}
	state = &entry->rename;
	source = entry->identity.inode;
	target = state->identity.inode;
	invalid = !rd || result > 0 || rd->flags != state->flags ||
		rd->old_dentry != entry->identity.path.dentry ||
		rd->new_dentry != state->identity.path.dentry ||
		rd->old_dir != state->source.parent_inode ||
		rd->new_dir != state->target.parent_inode ||
		!rns_path_file_valid(&entry->identity) ||
		(target && !rns_path_file_valid(&state->identity));
	if (result < 0 && !invalid && !whiteout &&
	    rns_namespace_matches(entry->identity.path.dentry, &state->source, source) &&
	    rns_namespace_matches(state->identity.path.dentry, &state->target, target) &&
	    source->i_nlink == state->source.links &&
	    (!target || (!IS_DEADDIR(target) &&
			(u64)target->i_nlink == (u64)state->target.links + !!entry->trash))) {
		rns_cr_queue_release(&entry->release);
		return;
	}
	if (!invalid && !result) {
		invalid = !rns_namespace_matches(entry->identity.path.dentry,
						&state->target, source);
		if (target)
			invalid |= S_ISDIR(target->i_mode) ? !IS_DEADDIR(target) : !entry->trash;
		invalid |= !!whiteout;
	}
	entry->result = result;
	state->source.result_known = true;
	state->source.removed = !invalid && !result;
	state->target.removed = state->source.removed && target;
	rns_record_commit(entry, invalid || result < 0, 0);
}

/**
 * rns_write_complete - consume one original operation without allocating
 * @entry: exclusively owned record, or NULL
 * @kind: completion interface used by M3
 * @executed: false for cancellation before the native method
 * @result: actual native result, without byte/status conversion
 * @position: final native position or original fallocate offset
 * @size: final native file length
 */
static void rns_write_complete(struct rns_record *entry,
			       enum rns_record_kind kind, bool executed,
			       long result, loff_t position, loff_t size)
{
	struct rns_preimage *image;
	bool invalid;

	if (!entry)
		return;
	if (!executed) {
		queue_work(rns_cr_release_wq, &entry->release);
		return;
	}
	entry->result = result;
	entry->position = position;
	entry->size = size;
	image = rns_record_image(entry);
	invalid = entry->kind != kind ||
		!(kind == RNS_RECORD_TRUNCATE ?
		  rns_truncate_valid(entry, result, size) :
		  rns_write_valid(entry, result, position, size));
	/* A native failure does not prove no effects; retain its prepared image. */
	rns_record_commit(entry, invalid, image ? image->length : 0);
}

void rns_cr_truncate_finish(struct rns_truncate_record *record, bool executed,
			    int result, loff_t size)
{
	struct rns_record *entry = record ?
		container_of(record, struct rns_record, truncate) : NULL;

	rns_write_complete(entry, RNS_RECORD_TRUNCATE, executed, result,
			   record ? record->requested : 0, size);
}

void rns_cr_write_finish(struct rns_write_record *record, bool executed,
			 long result, loff_t position, loff_t size)
{
	struct rns_record *entry = record ?
		container_of(record, struct rns_record, capture) : NULL;

	rns_write_complete(entry, RNS_RECORD_WRITE, executed, result,
			   position, size);
}

void rns_cr_range_finish(struct rns_write_record *record, bool executed,
			 long result, loff_t position, loff_t size)
{
	struct rns_record *entry = record ?
		container_of(record, struct rns_record, capture) : NULL;

	rns_write_complete(entry, RNS_RECORD_RANGE, executed, result,
			   position, size);
}

void rns_cr_fallocate_finish(struct rns_write_record *record, bool executed,
			     int result, loff_t size)
{
	struct rns_record *entry = record ?
		container_of(record, struct rns_record, capture) : NULL;

	rns_write_complete(entry, RNS_RECORD_FALLOCATE, executed, result,
			   record ? record->position : 0, size);
}

/**
 * rns_history_find - borrow a chain's index while an index lock is held
 * @chain: caller-held opaque chain identity
 * Return: Indexed history or NULL. Caller holds rns_cr_lock or rns_cr_control;
 * modifications require both, so either protects the index during a lookup.
 */
static struct rns_history *rns_history_find(struct rns_chain *chain)
{
	struct rns_history *history;

	hash_for_each_possible(rns_histories, history, index, (unsigned long)chain)
		if (history->chain == chain)
			return history;
	return NULL;
}

/**
 * rns_history_free - release an unindexed history after its events are removed
 * @history: exclusively owned charged allocation, or NULL
 */
static void rns_history_free(struct rns_history *history)
{
	if (!history)
		return;
	rns_budget_kvfree(history);
}

/**
 * rns_event_unsafe - check whether restore must not undo an event
 * @event: event inspected under rns_cr_lock
 * Return: True for known history loss or a lost preserved victim.
 */
static bool rns_event_unsafe(const struct rns_event *event)
{
	return event->incomplete || event->unrestorable;
}

/**
 * rns_event_find - resolve a selector under rns_cr_lock without fallback
 * @history: indexed history, possibly NULL
 * @selector: zero for current, otherwise an exact retained identity
 * Return: Borrowed event or NULL; this observation does not acquire a pin.
 */
static struct rns_event *rns_event_find(struct rns_history *history, u64 selector)
{
	struct rns_event *event;

	if (!history)
		return NULL;
	if (!selector)
		return history->open;
	hash_for_each_possible(rns_events, event, identity_index, selector)
		if (event->id == selector && event->area == rns_chain_area(history->chain) &&
		    event->chain_id == rns_chain_id(history->chain))
			return event;
	return NULL;
}

/**
 * rns_event_release - release the last event's independently owned resources
 * @work: event's preallocated final release work
 */
static void rns_event_release(struct work_struct *work)
{
	struct rns_event *event = container_of(work, struct rns_event, release);
	struct rns_record *entry, *next;

	list_for_each_entry_safe(entry, next, &event->records, node) {
		list_del(&entry->node);
		rns_record_free(entry);
		cond_resched();
	}
	rns_persist_index_put(event->disk);
	rns_persist_index_cancel(event->spare_disk);
	rns_policy_put(event->policy);
	rns_exclusions_put(event->rules);
	rns_budget_kvfree(event);
}

void rns_cr_capture_unpin(struct rns_event *event)
{
	if (event && refcount_dec_and_test(&event->refs))
		queue_work(rns_cr_release_wq, &event->release);
}

/**
 * rns_event_alloc_source - prepare one event under an independently held area
 * @area: caller-held parent, protected by a chain or fixed directory
 * @chain_id: original external session identity
 * @policy: caller-held immutable configuration for the next event
 * @rules: owned original rules; transferred only on success
 * Return: Owned, unindexed event or an error pointer; sleepable.
 */
static struct rns_event *
rns_event_alloc_source(struct rns_area *area, u64 chain_id,
		       struct rns_policy *policy, struct rns_exclusions *rules)
{
	struct rns_event *event;

	if (!area || !policy || !policy->config)
		return ERR_PTR(-EINVAL);
	if (policy->config->excl_count && !rules)
		return ERR_PTR(-EAGAIN);
	event = rns_budget_kvzalloc(sizeof(*event), GFP_KERNEL);
	if (!event)
		return ERR_PTR(-ENOMEM);
	event->spare_disk = rns_persist_index_prepare(GFP_KERNEL);
	if (!event->spare_disk) {
		rns_budget_kvfree(event);
		return ERR_PTR(-ENOMEM);
	}
	refcount_inc(&policy->refs);
	event->policy = policy;
	event->area = area;
	event->rules = rules;
	event->chain_id = chain_id;
	refcount_set(&event->refs, 1);
	INIT_LIST_HEAD(&event->node);
	INIT_LIST_HEAD(&event->sealed_node);
	INIT_LIST_HEAD(&event->records);
	INIT_WORK(&event->release, rns_event_release);
	return event;
}

/**
 * rns_event_alloc_rules - prepare an event with its original immutable rules
 * @chain: caller-held parent
 * @policy: caller-held immutable configuration
 * @rules: owned rules, transferred only on success
 * Return: Owned unindexed event or errno; the caller retains the parent.
 */
static struct rns_event *
rns_event_alloc_rules(struct rns_chain *chain, struct rns_policy *policy,
		      struct rns_exclusions *rules)
{
	return rns_event_alloc_source(rns_chain_area(chain), rns_chain_id(chain),
				      policy, rules);
}

/**
 * rns_event_alloc - acquire current rules for a newly opened event
 * @chain: caller-held parent
 * @policy: borrowed immutable configuration
 * Return: Owned unindexed event, or errno with all temporary references returned.
 */
static struct rns_event *rns_event_alloc(struct rns_chain *chain,
					 struct rns_policy *policy)
{
	struct rns_exclusions *rules = rns_area_exclusions_get(rns_chain_area(chain));
	struct rns_event *event = rns_event_alloc_rules(chain, policy, rules);

	if (IS_ERR(event))
		rns_exclusions_put(rules);
	return event;
}

int rns_cr_chain_prepare(struct rns_chain *chain, struct rns_policy *policy,
			 u64 *event_id)
{
	struct rns_history *history, *candidate = NULL;
	struct rns_event *event = NULL;
	unsigned long flags;
	int ret = 0;

	if (!event_id)
		return -EINVAL;
	*event_id = 0;
	if (!chain || !policy || !policy->config)
		return -EINVAL;
	mutex_lock(&rns_cr_control);
	if (rns_catalog_find(rns_chain_area(chain))) {
		ret = -EBUSY;
		goto out;
	}
	if (!rns_cr_release_wq || rns_chain_retired(chain)) {
		ret = -ESRCH;
		goto out;
	}
	spin_lock_irqsave(&rns_cr_lock, flags);
	history = rns_history_find(chain);
	if (history && history->discarded) {
		ret = -EBUSY;
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		goto out;
	}
	if (history && history->open) {
		if (history->open->discarding)
			ret = -EBUSY;
		else if (history->open->policy != policy)
			ret = -ESTALE;
		else
			*event_id = history->open->id;
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		goto out;
	}
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	event = rns_event_alloc(chain, policy);
	if (IS_ERR(event)) {
		ret = PTR_ERR(event);
		event = NULL;
		goto out;
	}
	if (!history) {
		candidate = rns_budget_kvzalloc(sizeof(*candidate), GFP_KERNEL);
		if (!candidate) {
			ret = -ENOMEM;
			goto out;
		}
		candidate->chain = chain;
		INIT_LIST_HEAD(&candidate->events);
	}
	spin_lock_irqsave(&rns_cr_lock, flags);
	if (rns_event_highwater == U64_MAX || rns_order_highwater == U64_MAX) {
		ret = -EOVERFLOW;
	} else {
		if (!history) {
			history = candidate;
			candidate = NULL;
			hash_add(rns_histories, &history->index, (unsigned long)chain);
		}
		event->id = ++rns_event_highwater;
		event->start_order = ++rns_order_highwater;
		if (!history->baseline)
			history->baseline = event->start_order;
		event->stats.started_ns = ktime_get_real_ns();
		list_add_tail(&event->node, &history->events);
		hash_add(rns_events, &event->identity_index, event->id);
		history->open = event;
		*event_id = event->id;
		event = NULL;
	}
	spin_unlock_irqrestore(&rns_cr_lock, flags);
out:
	rns_history_free(candidate);
	rns_cr_capture_unpin(event);
	mutex_unlock(&rns_cr_control);
	return ret;
}

/**
 * rns_rebuild_identity - retain a decoded native incarnation, including removed dirs
 * @target: empty owned output
 * @source: borrowed original identity, resolved and held by the decoder
 * Return: Zero or ESTALE; no path lookup or replacement inode is invented.
 */
static int rns_rebuild_identity(struct rns_file_identity *target,
				const struct rns_file_identity *source)
{
	if (!source || !source->inode || !source->path.mnt || !source->path.dentry ||
	    source->inode->i_ino != source->ino ||
	    source->inode->i_generation != source->generation ||
	    source->inode->i_sb != source->path.mnt->mnt_sb ||
	    source->path.dentry->d_sb != source->path.mnt->mnt_sb ||
	    (source->path.dentry->d_flags & DCACHE_OP_REAL))
		return -ESTALE;
	*target = *source;
	rns_path_file_hold(target);
	return 0;
}

/**
 * rns_rebuild_directory - retain a native directory or a persisted tombstone
 * @target: empty owned output
 * @source: borrowed directory identity from the area decoder
 * Return: Zero or ESTALE; a tombstone never authorizes a native operation.
 */
static int rns_rebuild_directory(struct rns_file_identity *target,
				 const struct rns_file_identity *source)
{
	int ret;

	if (source && !source->inode && !source->path.dentry &&
	    source->path.mnt && source->object_id && source->ino) {
		*target = *source;
		rns_path_file_hold(target);
		return 0;
	}
	ret = rns_rebuild_identity(target, source);
	if (!ret && !S_ISDIR(target->inode->i_mode)) {
		rns_path_file_put(target);
		ret = -ESTALE;
	}
	return ret;
}

/**
 * rns_rebuild_slot - retain decoded original parent metadata and a single name
 * @target: empty owned output
 * @source: borrowed complete namespace slot
 * Return: Zero or invalid metadata; missing parents need a persisted identity.
 */
static int rns_rebuild_slot(struct rns_structural_state *target,
			    const struct rns_structural_state *source)
{
	struct rns_file_identity original, parent = {};
	size_t length;
	int ret;

	if (!source)
		return -EINVAL;
	length = strnlen(source->name, sizeof(source->name));
	if (!length || length == sizeof(source->name) || strchr(source->name, '/') ||
	    !strcmp(source->name, ".") || !strcmp(source->name, "..") ||
	    !uid_valid(source->uid) || !gid_valid(source->gid) ||
	    source->state < RNS_CREATE_ABSENT || source->state > RNS_CREATE_UNKNOWN ||
	    (unsigned long)source->atime.tv_nsec >= NSEC_PER_SEC ||
	    (unsigned long)source->mtime.tv_nsec >= NSEC_PER_SEC ||
	    (unsigned long)source->ctime.tv_nsec >= NSEC_PER_SEC ||
	    (source->parent_times_valid &&
	     ((unsigned long)source->parent_atime.tv_nsec >= NSEC_PER_SEC ||
	      (unsigned long)source->parent_mtime.tv_nsec >= NSEC_PER_SEC)))
		return -EINVAL;
	original = (struct rns_file_identity) {
		.path = source->parent, .inode = source->parent_inode,
		.ino = source->parent_ino, .generation = source->parent_generation,
		.object_id = source->parent_object_id,
		.saved = source->parent_saved,
	};
	ret = rns_rebuild_directory(&parent, &original);
	if (ret)
		return ret;
	*target = *source;
	target->parent = parent.path;
	target->parent_inode = parent.inode;
	target->parent_saved = parent.saved;
	return 0;
}

/**
 * rns_rebuild_object - retain the incarnation described by namespace metadata
 * @target: empty owned output
 * @source: borrowed decoded identity
 * @mode: recorded original object type
 * Return: Zero or identity/type error; only directories may have no native inode.
 */
static int rns_rebuild_object(struct rns_file_identity *target,
			      const struct rns_file_identity *source, umode_t mode)
{
	int ret;

	ret = S_ISDIR(mode) ? rns_rebuild_directory(target, source) :
		rns_rebuild_identity(target, source);
	if (!ret && target->inode &&
	    (target->inode->i_mode & S_IFMT) != (mode & S_IFMT)) {
		rns_path_file_put(target);
		ret = -ESTALE;
	}
	return ret;
}

/**
 * rns_rebuild_preserved - check a decoded backup against its original native object
 * @identity: required original held identity
 * @path: required decoded borrowed backup path
 * @trash: required decoded owned reference, still retained by the caller
 * Return: Zero for the same native object or ESTALE; no ownership changes.
 */
static int rns_rebuild_preserved(const struct rns_file_identity *identity,
				 const struct path *path, struct rns_trash_ref *trash)
{
	if (!trash || !path || !path_equal(path, &trash->backup) ||
	    trash->inode != identity->inode || trash->ino != identity->ino ||
	    trash->generation != identity->generation ||
	    trash->backup.mnt != identity->path.mnt ||
	    d_inode(trash->backup.dentry) != identity->inode)
		return -ESTALE;
	return 0;
}

/**
 * rns_rebuild_namespace - clone namespace material without taking disk ownership
 * @record: charged zero-initialized record with its validated kind
 * @view: borrowed decoded operation
 * @trash: borrowed reloaded disk preservation, or NULL
 * Return: Zero or metadata/identity error; partial references remain in record.
 */
static int rns_rebuild_namespace(struct rns_record *record,
				 const struct rns_log_view *view,
				 struct rns_trash_ref *trash)
{
	const struct rns_file_identity *preserved = NULL;
	const struct rns_rename_state *rename;
	umode_t mode;
	int ret;

	if (record->kind == RNS_RECORD_RENAME) {
		if (!view->rename)
			return -EINVAL;
		mode = view->rename->source.mode;
	} else {
		if (!view->structure)
			return -EINVAL;
		mode = view->structure->mode;
	}
	ret = rns_rebuild_object(&record->identity, view->identity, mode);
	if (ret)
		return ret;
	if (record->kind != RNS_RECORD_RENAME) {
		ret = rns_rebuild_slot(&record->structure, view->structure);
		if (ret)
			return ret;
		if (record->kind == RNS_RECORD_RMDIR && !S_ISDIR(record->structure.mode))
			return -EINVAL;
		if (record->kind == RNS_RECORD_UNLINK) {
			if (S_ISDIR(record->structure.mode))
				return -EINVAL;
			preserved = &record->identity;
		}
	} else {
		rename = view->rename;
		if (!rename || (rename->flags & ~RENAME_NOREPLACE) || rename->whiteout ||
		    rename->whiteout_ino || rename->whiteout_generation)
			return -EINVAL;
		ret = rns_rebuild_slot(&record->rename.source, &rename->source);
		if (!ret)
			ret = rns_rebuild_slot(&record->rename.target, &rename->target);
		if (ret)
			return ret;
		record->rename.flags = rename->flags;
		if (rename->identity.inode || rename->identity.object_id) {
			ret = rns_rebuild_object(&record->rename.identity,
						 &rename->identity,
						 rename->target.mode);
			if (ret)
				return ret;
			if (!S_ISDIR(rename->target.mode))
				preserved = &record->rename.identity;
		}
	}
	if (!preserved)
		return trash || view->trash ? -EINVAL : 0;
	return rns_rebuild_preserved(preserved, view->trash, trash);
}

/**
 * rns_record_decode - materialize one private record from a borrowed disk view
 * @event: held owner identity; this call does not add a history member
 * @view: complete decoded operation with live borrowed native identities
 * @stored: owned disk reference, transferred only after successful decoding
 * @trash: optional owned preservation reference, transferred on success
 * Return: Owned unlinked record or errno; failed decoding keeps input ownership.
 */
static struct rns_record *
rns_record_decode(struct rns_event *event, const struct rns_log_view *view,
		  struct rns_log_ref **stored, struct rns_trash_ref **trash)
{
	const struct rns_preimage *source = NULL;
	struct rns_log_location location;
	struct rns_preimage *image;
	struct rns_record *record;
	int ret;

	if (view->kind == RNS_RECORD_TRUNCATE) {
		if (!view->truncate)
			return ERR_PTR(-EINVAL);
		source = &view->truncate->before;
	} else if (view->kind == RNS_RECORD_WRITE || view->kind == RNS_RECORD_RANGE ||
		   view->kind == RNS_RECORD_FALLOCATE) {
		if (!view->write)
			return ERR_PTR(-EINVAL);
		source = &view->write->before;
	} else if (view->kind != RNS_RECORD_CREATE && view->kind != RNS_RECORD_UNLINK &&
		   view->kind != RNS_RECORD_RMDIR && view->kind != RNS_RECORD_RENAME) {
		return ERR_PTR(-EINVAL);
	}
	if (source) {
		if (source->position < 0 || source->old_size < 0 ||
		    source->length > MAX_LFS_FILESIZE - source->position ||
		    (source->length && (source->position >= source->old_size ||
					source->length > source->old_size - source->position)) ||
		    !rns_path_file_valid(view->identity) ||
		    !S_ISREG(view->identity->inode->i_mode))
			return ERR_PTR(-EINVAL);
		if (view->trash || (trash && *trash)) {
			ret = rns_rebuild_preserved(view->identity, view->trash,
						    trash ? *trash : NULL);
			if (ret)
				return ERR_PTR(ret);
		}
	}
	ret = rns_log_describe(*stored, &location);
	if (ret)
		return ERR_PTR(ret);
	if (location.area != view->area || location.chain_id != view->chain_id ||
	    location.event_id != view->event_id || location.order != view->order ||
	    !location.generation || !location.segment || !location.length ||
	    location.offset > MAX_LFS_FILESIZE ||
	    location.length > MAX_LFS_FILESIZE - location.offset ||
	    location.payload_length != (source ? source->length : 0))
		return ERR_PTR(-ESTALE);
	record = rns_record_alloc(GFP_KERNEL);
	if (IS_ERR(record))
		return record;
	record->kind = view->kind;
	image = rns_record_image(record);
	if (image)
		INIT_LIST_HEAD(&image->blocks);
	ret = source ? rns_rebuild_identity(&record->identity, view->identity) :
		rns_rebuild_namespace(record, view, trash ? *trash : NULL);
	if (!ret && !source && !event->incomplete &&
	    ((view->kind == RNS_RECORD_CREATE &&
	      record->structure.state != RNS_CREATE_PRESENT) ||
	     ((view->kind == RNS_RECORD_RMDIR || view->kind == RNS_RECORD_UNLINK) &&
	      !record->structure.removed) ||
	     (view->kind == RNS_RECORD_UNLINK &&
	      (!record->structure.result_known || view->result)) ||
	     (view->kind == RNS_RECORD_RENAME && view->result)))
		ret = -EINVAL;
	if (ret) {
		rns_record_free(record);
		return ERR_PTR(ret);
	}
	if (view->kind == RNS_RECORD_TRUNCATE) {
		record->truncate = *view->truncate;
		record->truncate.source = record->identity.inode;
	} else if (source) {
		record->capture = *view->write;
		record->capture.source = record->identity.inode;
	}
	if (image) {
		INIT_LIST_HEAD(&image->blocks);
		image->allocated = 0;
	}
	INIT_WORK(&record->release, rns_record_release);
	record->event = event;
	record->order = view->order;
	record->result = view->result;
	record->position = view->position;
	record->size = view->size;
	record->method = view->method;
	record->from = view->from;
	record->offset = view->offset;
	record->length = view->length;
	record->flags = view->flags;
	record->mode = view->mode;
	record->stored = *stored;
	*stored = NULL;
	if (trash) {
		record->trash = *trash;
		record->trash_stored = !!record->trash;
		*trash = NULL;
	}
	INIT_LIST_HEAD(&record->node);
	return record;
}

/**
 * struct rns_disk_decode - single synchronous cold-record decode destination
 * @event: borrowed history identity pinned through decoding and consumption
 * @record: owned result, NULL until all record fields have been accepted
 */
struct rns_disk_decode {
	struct rns_event *event;
	struct rns_record *record;
};

/**
 * rns_disk_decode_record - acquire one unlinked record from a verified disk row
 * @context: caller-owned decode destination
 * @view: borrowed original operation metadata
 * @stored: segment ownership transferred only on success
 * @trash: preservation ownership transferred only on success
 * Return: Zero with one owned record, or errno without consuming the inputs.
 */
static int rns_disk_decode_record(void *context, const struct rns_log_view *view,
				  struct rns_log_ref **stored, struct rns_trash_ref **trash)
{
	struct rns_disk_decode *decode = context;
	struct rns_record *record;

	if (view->event_id != decode->event->id ||
	    view->chain_id != decode->event->chain_id || view->area != decode->event->area)
		return -ESTALE;
	record = rns_record_decode(decode->event, view, stored, trash);
	if (IS_ERR(record))
		return PTR_ERR(record);
	decode->record = record;
	return 0;
}

/**
 * rns_rebind_same - compare independently retained native directory incarnations
 * @left: validated held identity
 * @right: validated held identity
 * Return: True for the same object, regardless of a distinct mount alias.
 */
static bool rns_rebind_same(const struct rns_file_identity *left,
			    const struct rns_file_identity *right)
{
	struct rns_saved_identity first, second;

	if (!left->path.mnt || !right->path.mnt ||
	    left->path.mnt->mnt_sb != right->path.mnt->mnt_sb ||
	    left->ino != right->ino || left->generation != right->generation)
		return false;
	if (left->inode && right->inode)
		return left->inode == right->inode;
	if (rns_path_identity_encode(left, &first) ||
	    rns_path_identity_encode(right, &second))
		return false;
	return !memcmp(&first, &second, sizeof(first));
}

int rns_cr_directory_origin(struct rns_area *area, struct vfsmount *mount,
			    const struct rns_saved_identity *saved,
			    struct rns_file_identity *identity)
{
	struct rns_saved_identity actual;
	struct rns_directory_rebind *entry;
	int ret = 0;

	if (!identity)
		return -EINVAL;
	*identity = (struct rns_file_identity) {};
	if (!area || !mount || !saved || saved->mode != S_IFDIR)
		return -EINVAL;
	mutex_lock(&rns_directory_lock);
	hash_for_each_possible(rns_directory_index, entry, index, saved->ino) {
		if (entry->area != area || !entry->original.path.mnt ||
		    entry->original.path.mnt->mnt_sb != mount->mnt_sb ||
		    entry->original.ino != saved->ino ||
		    entry->original.generation != saved->generation)
			continue;
		ret = rns_path_identity_encode(&entry->original, &actual);
		if (ret)
			break;
		if (memcmp(&actual, saved, sizeof(actual)))
			continue;
		*identity = entry->original;
		identity->path.mnt = mount;
		rns_path_file_hold(identity);
		ret = 1;
		break;
	}
	mutex_unlock(&rns_directory_lock);
	return ret;
}

/**
 * rns_history_chain_from_reader - prepare a baseline from held original authority
 * @area: authorized parent, held by the caller
 * @chain_id: original external session identity
 * @reader: validated immutable directory retained through this call
 * @chain: owned output, cleared on failure
 * Return: Zero or errno. No event, task or current round is materialized.
 */
static int rns_history_chain_from_reader(struct rns_area *area, u64 chain_id,
					 const struct rns_persist_reader *reader,
					 struct rns_chain **chain)
{
	struct rns_rebuild_info info;
	struct rns_chain_key key;
	struct rns_history *history;
	struct rns_chain *candidate;
	unsigned long flags;
	int ret;

	*chain = NULL;
	ret = rns_persist_chain_info(reader, chain_id, &info);
	if (ret)
		return ret;
	if (!info.baseline || info.baseline > info.order_highwater)
		return -EBADMSG;
	candidate = rns_chain_recover(area, chain_id);
	if (IS_ERR(candidate))
		return PTR_ERR(candidate);
	history = rns_budget_kvzalloc(sizeof(*history), GFP_KERNEL);
	ret = history ? 0 : -ENOMEM;
	if (ret) {
		rns_budget_kvfree(history);
		goto put;
	}
	history->chain = candidate;
	history->baseline = info.baseline;
	history->cold = true;
	INIT_LIST_HEAD(&history->events);
	mutex_lock(&rns_cr_control);
	if (rns_catalog_find(area)) {
		ret = -EBUSY;
	} else {
		spin_lock_irqsave(&rns_cr_lock, flags);
		hash_add(rns_histories, &history->index, (unsigned long)candidate);
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		ret = rns_chain_publish_recovered(candidate, &key);
		if (ret) {
			spin_lock_irqsave(&rns_cr_lock, flags);
			hash_del(&history->index);
			spin_unlock_irqrestore(&rns_cr_lock, flags);
		}
	}
	mutex_unlock(&rns_cr_control);
	if (!ret) {
		*chain = candidate;
		return 0;
	}
	rns_history_free(history);
put:
	rns_chain_put(candidate);
	if (ret == -EEXIST || ret == -EALREADY) {
		candidate = rns_tcc_chain_in_area(area, chain_id);
		if (candidate) {
			*chain = candidate;
			return 0;
		}
	}
	return ret;
}

int rns_cr_history_chain_get(struct rns_area *area, u64 chain_id, struct rns_chain **chain)
{
	struct rns_log_index *index;
	struct rns_chain *resident;
	int ret;

	if (!chain)
		return -EINVAL;
	*chain = NULL;
	if (IS_ERR_OR_NULL(area))
		return -EINVAL;
	resident = rns_tcc_chain_in_area(area, chain_id);
	if (resident) {
		*chain = resident;
		return 0;
	}
	index = rns_persist_index_area(area);
	if (IS_ERR_OR_NULL(index))
		return index ? PTR_ERR(index) : -ENOENT;
	ret = rns_history_chain_from_reader(area, chain_id,
					    rns_persist_index_reader(index), chain);
	rns_persist_index_put(index);
	return ret;
}

u64 rns_cr_chain_current(struct rns_chain *chain)
{
	struct rns_event *event;
	unsigned long flags;
	u64 id = 0;

	spin_lock_irqsave(&rns_cr_lock, flags);
	event = rns_event_find(rns_history_find(chain), 0);
	if (event)
		id = event->id;
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	return id;
}

int rns_cr_chain_event_check(struct rns_chain *chain, u64 selector)
{
	struct rns_event *event;
	unsigned long flags;
	int ret;

	spin_lock_irqsave(&rns_cr_lock, flags);
	event = rns_event_find(rns_history_find(chain), selector);
	ret = !event || event->closed ? -ENOENT : event->discarding ? -EBUSY :
		event->incomplete ? -EIO : 0;
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	return ret;
}

int rns_cr_capture_excluded_snapshot(struct rns_chain *chain, u64 selector,
				     const struct path *path, gfp_t gfp,
				     bool *excluded)
{
	struct rns_event *event;
	struct rns_exclusions *rules;
	unsigned long flags;
	bool found;
	int ret;

	if (!chain || !excluded)
		return -EINVAL;
	*excluded = false;
	spin_lock_irqsave(&rns_cr_lock, flags);
	event = rns_event_find(rns_history_find(chain), selector);
	found = !!event;
	/* The indexed event owns rules until it is unindexed under this lock. */
	rules = event ? rns_exclusions_hold(event->rules) : NULL;
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	/* A missing event falls back to current area rules, as in capture. */
	if (!found)
		rules = rns_area_exclusions_get(rns_chain_area(chain));
	ret = rns_path_excluded_capture(rules, path, gfp, excluded);
	rns_exclusions_put(rules);
	return ret;
}

int rns_cr_capture_excluded(struct rns_chain *chain, u64 selector,
			    const struct path *path, gfp_t gfp, bool *excluded)
{
	struct rns_event *event;
	struct rns_exclusions *rules;
	unsigned long flags;
	int ret;

	if (!chain || !excluded)
		return -EINVAL;
	*excluded = false;
	spin_lock_irqsave(&rns_cr_lock, flags);
	event = rns_event_find(rns_history_find(chain), selector);
	if (event)
		refcount_inc(&event->refs);
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	/* This pin only reads immutable exclusions, even during discard/replay.
	 * It never authorizes a producer or makes incomplete history writable.
	 */
	/* A consumed fixed event must still allow control-plane exclusions.
	 * Published area rules are immutable; never create a replacement event.
	 */
	rules = event ? event->rules : rns_area_exclusions_get(rns_chain_area(chain));
	ret = rns_path_excluded_capture(rules, path, gfp, excluded);
	if (!event)
		rns_exclusions_put(rules);
	rns_cr_capture_unpin(event);
	return ret;
}

struct rns_event *rns_cr_capture_pin(struct rns_chain *chain, u64 selector,
				     u64 *event_id)
{
	struct rns_event *event;
	unsigned long flags;

	if (!event_id)
		return ERR_PTR(-EINVAL);
	*event_id = 0;
	if (!chain)
		return ERR_PTR(-EINVAL);
	spin_lock_irqsave(&rns_cr_lock, flags);
	event = rns_event_find(rns_history_find(chain), selector);
	if (!event || event->closed) {
		event = ERR_PTR(-ENOENT);
	} else if (event->discarding) {
		event = ERR_PTR(-EBUSY);
	} else if (event->incomplete) {
		event = ERR_PTR(-EIO);
	} else {
		refcount_inc(&event->refs);
		*event_id = event->id;
	}
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	return event;
}

bool rns_cr_chain_empty(struct rns_chain *chain)
{
	struct rns_history *history;
	struct rns_event *event;
	unsigned long flags;
	bool empty = true;

	spin_lock_irqsave(&rns_cr_lock, flags);
	history = rns_history_find(chain);
	if (history && (history->requests || history->catalog_chain || history->cold))
		empty = false;
	if (history)
		list_for_each_entry(event, &history->events, node)
			if (event->seal_order || event->stats.ops_captured ||
			    event->incomplete || event->discarding ||
			    refcount_read(&event->refs) != 1) {
				empty = false;
				break;
			}
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	return empty;
}

bool rns_cr_chain_cold(struct rns_chain *chain)
{
	struct rns_history *history;
	struct rns_event *open;
	unsigned long flags;
	bool cold;

	spin_lock_irqsave(&rns_cr_lock, flags);
	history = rns_history_find(chain);
	open = history ? history->open : NULL;
	cold = history && history->cold && !history->requests && !history->catalog_chain;
	if (cold && open) {
		/* M2 already excludes MAIN, bindings and in-flight producers. An unused
		 * successor is not history and must not pin an otherwise cold chain.
		 * Final chain work removes it under history control after unpublication.
		 */
		cold = list_is_singular(&history->events) &&
			list_first_entry(&history->events, struct rns_event, node) == open &&
			!open->seal_order && !open->stats.ops_captured && !open->incomplete &&
			list_empty(&open->records) && refcount_read(&open->refs) == 1 &&
			!open->exports && !open->request &&
			!open->discarding;
	} else if (cold) {
		cold = list_empty(&history->events);
	}
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	return cold;
}

void rns_cr_history_highwater(u64 events, u64 operations)
{
	unsigned long flags;

	spin_lock_irqsave(&rns_cr_lock, flags);
	rns_event_highwater = max(rns_event_highwater, events);
	rns_order_highwater = max(rns_order_highwater, operations);
	spin_unlock_irqrestore(&rns_cr_lock, flags);
}

/**
 * struct rns_cold_event - one stable event-to-directory handoff
 * @history: original indexed owner, protected by the held chain
 * @event: owned export pin in addition to history ownership
 * @view: copied scalar metadata and borrowed immutable dependencies
 * @confirmed: owned directory version, transferred only by final unindex
 * @spare: preallocated ordinary directory metadata borrowed from the event
 */
struct rns_cold_event {
	struct rns_history *history;
	struct rns_event *event;
	struct rns_catalog_event view;
	struct rns_log_index *confirmed;
	struct rns_log_index *spare;
};

/**
 * rns_cold_event_unindex - remove metadata only after the original view is confirmed
 * @context: held export and confirmed directory under history control
 * Context: Atomic under the M2 metadata lock; never calls back into M2.
 * Return: True for final removal, false if any source state or owner changed.
 */
static bool rns_cold_event_unindex(void *context)
{
	struct rns_cold_event *cold = context;
	struct rns_event *event = cold->event;
	unsigned long flags;
	bool removed = false;

	spin_lock_irqsave(&rns_cr_lock, flags);
	if (cold->history->open == event || !event->seal_order ||
	    event->exports != 1 || refcount_read(&event->refs) != 2 ||
	    !list_empty(&event->records) || event->request ||
	    event->discarding ||
	    memcmp(&event->stats, &cold->view.stats, sizeof(event->stats)))
		goto out;
	list_del_init(&event->node);
	hlist_del_init(&event->identity_index);
	list_del_init(&event->sealed_node);
	cold->history->cold = true;
	rns_area_history_changed(event->area);
	removed = true;
out:
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	return removed;
}

/**
 * rns_reclaim_cold_events - unload a finite set of fully saved sealed metadata
 * @through: completion boundary fixed for the worker's current batch
 * Context: Sole reclaim task, outside history control between handoff stages.
 * Return: Removed event count or first error, retaining unconfirmed objects.
 */
static int rns_reclaim_cold_events(u64 through)
{
	struct rns_cold_event cold;
	struct rns_log_index *previous;
	struct rns_chain *chain;
	struct rns_event *event, *cursor = NULL;
	unsigned long flags;
	bool removed;
	int ret = 0, count = 0;

	mutex_lock(&rns_cr_control);
	if (!list_empty(&rns_sealed_events)) {
		cursor = list_last_entry(&rns_sealed_events, struct rns_event, sealed_node);
		refcount_inc(&cursor->refs);
	}
	mutex_unlock(&rns_cr_control);
	while (cursor) {
		cold = (struct rns_cold_event) {};
		removed = false;
		chain = NULL;
		mutex_lock(&rns_cr_control);
		event = cursor;
		cursor = NULL;
		/* RESTORE, DEL or chain release unlinked the pinned row. */
		if (list_empty(&event->sealed_node)) {
			rns_cr_capture_unpin(event);
			mutex_unlock(&rns_cr_control);
			break;
		}
		/* Pin the next row before dropping control for this row's I/O. */
		if (event->sealed_node.prev != &rns_sealed_events) {
			cursor = list_prev_entry(event, sealed_node);
			refcount_inc(&cursor->refs);
		}
		spin_lock_irqsave(&rns_cr_lock, flags);
		if (event->seal_order <= through && !rns_area_load_pending(event->area) &&
		    !event->exports && !event->request &&
		    !event->discarding && list_empty(&event->records) &&
		    refcount_read(&event->refs) == 2) {
			event->exports++;
			cold.event = event;
		}
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		if (!cold.event) {
			rns_cr_capture_unpin(event);
			mutex_unlock(&rns_cr_control);
			continue;
		}
		event = cold.event;
		cold.spare = event->spare_disk;
		event->spare_disk = NULL;
		chain = rns_tcc_chain_in_area(event->area, event->chain_id);
		cold.history = chain ? rns_history_find(chain) : NULL;
		if (!cold.history) {
			/* EXIT may have unpublished a chain before deferred history GC. */
			ret = 0;
			goto release;
		}
		spin_lock_irqsave(&rns_cr_lock, flags);
		cold.view = (struct rns_catalog_event) {
			.chain_id = event->chain_id, .baseline = cold.history->baseline,
			.event_id = event->id, .start_order = event->start_order,
			.seal_order = event->seal_order, .stats = event->stats,
			.label_len = event->label_len, .policy = event->policy,
			.rules = event->rules,
			.state = rns_event_unsafe(event) ? RNS_TURN_INCOMPLETE : 0,
		};
		memcpy(cold.view.label, event->label, sizeof(cold.view.label));
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		mutex_unlock(&rns_cr_control);
		rns_persist_reclaim_begin(NULL, &cold.spare);
		ret = rns_log_save_event(event->area, &cold.view, &cold.confirmed);
		mutex_lock(&rns_cr_control);
		removed = !ret && rns_tcc_event_unload(chain, event->id,
						     rns_cold_event_unindex, &cold);
		if (removed) {
			previous = event->disk;
			event->disk = cold.confirmed;
			cold.confirmed = NULL;
			rns_persist_index_put(previous);
			count++;
			rns_cr_capture_unpin(event);
		}
release:
		rns_persist_index_put(cold.confirmed);
		cold.confirmed = NULL;
		rns_persist_reclaim_end();
		if (!removed && cold.spare) {
			event->spare_disk = cold.spare;
			cold.spare = NULL;
		}
		spin_lock_irqsave(&rns_cr_lock, flags);
		event->exports--;
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		rns_cr_capture_unpin(event);
		mutex_unlock(&rns_cr_control);
		rns_persist_index_cancel(cold.spare);
		rns_chain_put(chain);
		if (ret)
			break;
		cond_resched();
	}
	rns_cr_capture_unpin(cursor);
	return ret ?: count;
}

static int rns_log_select(struct rns_log_item *item, u64 after, u64 through);
static int rns_record_install(struct rns_log_item *item, struct rns_log_ref **ref);
static void rns_log_item_put(struct rns_log_item *item);

/**
 * rns_log_evict - transfer one confirmed record to an immutable disk directory
 * @item: exclusively held record with confirmed storage
 * @freed: actual released resident log bytes, zero on failure
 * Return: Zero after handoff or errno with the resident record still owned.
 */
static int rns_log_evict(struct rns_log_item *item, u64 *freed)
{
	struct rns_log_index *index, *previous;
	struct rns_event *event;
	struct rns_record *record;
	unsigned long flags;
	int ret = 0;

	*freed = 0;
	mutex_lock(&rns_cr_control);
	event = item->event;
	record = item->record;
	if (event->exports != 1 || event->request || event->discarding) {
		ret = -EBUSY;
		goto out;
	}
	index = rns_persist_index_current(record->stored);
	if (IS_ERR(index)) {
		ret = PTR_ERR(index);
		goto out;
	}
	previous = event->disk;
	event->disk = index;
	spin_lock_irqsave(&rns_cr_lock, flags);
	list_del_init(&record->node);
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	item->record = NULL;
	rns_record_unload(record);
	*freed = item->view.resident_bytes;
	rns_persist_index_put(previous);
out:
	mutex_unlock(&rns_cr_control);
	return ret;
}

/**
 * rns_reclaim_records - hand off a bounded completed prefix in the sole worker
 * @through: completion high-water mark fixed for this batch
 * Context: Reclaim serialization held, outside history control and capture locks.
 * Return: Released record count, zero without eligible material, or actual errno.
 */
static int rns_reclaim_records(u64 through)
{
	struct rns_log_item item;
	struct rns_log_ref *ref;
	u64 after = 0, freed;
	int ret, count = 0;
	bool busy;

	while (rns_budget_reclaim_needed() && after < through && count < 16) {
		ret = rns_log_select(&item, after, through);
		if (ret == -ESRCH || ret == -ESTALE)
			return count;
		if (ret <= 0)
			return ret ?: count;
		after = item.view.order;
		item.spare_ref = item.record->spare_ref;
		item.spare_disk = item.record->spare_disk;
		item.record->spare_ref = NULL;
		item.record->spare_disk = NULL;
		rns_persist_reclaim_begin(&item.spare_ref, &item.spare_disk);
		ref = NULL;
		ret = 0;
		busy = false;
		if (!item.record->stored) {
			ret = rns_log_save(&item, &ref);
			if (!ret)
				ret = rns_record_install(&item, &ref);
		}
		rns_log_put(ref);
		if (!ret) {
			ret = rns_log_evict(&item, &freed);
			busy = ret == -EBUSY;
		}
		rns_persist_reclaim_end();
		mutex_lock(&rns_cr_control);
		if (item.record) {
			item.record->spare_ref = item.spare_ref;
			item.record->spare_disk = item.spare_disk;
		} else {
			rns_persist_ref_cancel(item.spare_ref);
			rns_persist_index_cancel(item.spare_disk);
		}
		rns_log_item_put(&item);
		mutex_unlock(&rns_cr_control);
		if (ret && !busy)
			return ret;
		if (busy)
			continue;
		count++;
		cond_resched();
	}
	return count;
}

static int rns_reclaim_worker(void *unused)
{
	u64 observed = 0, through;
	unsigned long flags;
	int ret, cold;

	for (;;) {
		wait_event_interruptible(rns_reclaim_wait,
					 kthread_should_stop() ||
					 atomic64_read(&rns_reclaim_generation) != observed);
		if (kthread_should_stop())
			break;
		observed = atomic64_read(&rns_reclaim_generation);
		while (rns_budget_reclaim_needed() && !kthread_should_stop()) {
			mutex_lock(&rns_reclaim_control);
			spin_lock_irqsave(&rns_cr_lock, flags);
			through = rns_order_highwater;
			spin_unlock_irqrestore(&rns_cr_lock, flags);
			ret = rns_reclaim_records(through);
			cold = ret < 0 ? 0 : rns_reclaim_cold_events(through);
			mutex_unlock(&rns_reclaim_control);
			if (ret < 0 || cold < 0) {
				rns_budget_reclaim_result(ret < 0 ? ret : cold);
				break;
			}
			if (!ret && !cold)
				break;
			rns_budget_reclaim_result(0);
			cond_resched();
		}
	}
	return 0;
}

int rns_cr_ckpt_rollover(struct rns_chain *chain, const char *label, u32 length,
			 struct rns_ckpt_result *result)
{
	struct rns_event *old, *held = NULL, *next = NULL;
	struct rns_history *history;
	unsigned long flags;
	int ret;

	if (!result)
		return -EINVAL;
	*result = (struct rns_ckpt_result) {};
	if (!chain || (length && !label))
		return -EINVAL;
	length = min_t(u32, length, RNS_TURN_LABEL_MAX - 1);
	rns_cr_reclaim_pause();
	mutex_lock(&rns_cr_control);
	/* Do not count a control operation which is still waiting for this lock. */
	ret = rns_gate_enter(chain);
	if (ret)
		goto unlock;
	spin_lock_irqsave(&rns_cr_lock, flags);
	history = rns_history_find(chain);
	old = rns_event_find(history, 0);
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	if (!old) {
		ret = -ENOENT;
		goto out;
	}
	if (old->exports) {
		ret = -EBUSY;
		goto out;
	}
	refcount_inc(&old->refs);
	held = old;
	next = rns_event_alloc(chain, old->policy);
	if (IS_ERR(next)) {
		ret = PTR_ERR(next);
		next = NULL;
		goto out;
	}
	spin_lock_irqsave(&rns_cr_lock, flags);
	if (rns_event_highwater == U64_MAX || rns_order_highwater == U64_MAX) {
		ret = -EOVERFLOW;
	} else {
		old->seal_order = ++rns_order_highwater;
		list_add(&old->sealed_node, &rns_sealed_events);
		old->stats.ended_ns = ktime_get_real_ns();
		rns_area_history_changed(old->area);
		old->label_len = min_t(u32, length, sizeof(old->label) - 1);
		if (old->label_len)
			memcpy(old->label, label, old->label_len);
		next->id = ++rns_event_highwater;
		next->start_order = old->seal_order;
		next->stats.started_ns = old->stats.ended_ns;
		list_add_tail(&next->node, &history->events);
		hash_add(rns_events, &next->identity_index, next->id);
		history->open = next;
		result->sealed_id = old->id;
		result->next_id = next->id;
		result->stats = old->stats;
		result->switched = true;
		next = NULL;
	}
	spin_unlock_irqrestore(&rns_cr_lock, flags);
out:
	rns_cr_capture_unpin(next);
	rns_cr_capture_unpin(held);
	rns_gate_exit(chain);
unlock:
	mutex_unlock(&rns_cr_control);
	rns_cr_reclaim_resume();
	return ret;
}

/**
 * rns_directory_rebind_free - release unpublished or detached mapping ownership
 * @entry: exclusively owned mapping, or NULL
 * Context: Sleepable, outside the directory mapping lock.
 */
static void rns_directory_rebind_free(struct rns_directory_rebind *entry)
{
	if (!entry)
		return;
	rns_path_file_put(&entry->original);
	rns_path_file_put(&entry->replacement);
	rns_budget_kvfree(entry);
}

/**
 * rns_directory_forget - release mappings after complete save or permanent disposal
 * @area: exclusively stopped or successfully discarded parent
 * Context: History control held. Cold chain eviction is not history disposal.
 */
static void rns_directory_forget(struct rns_area *area)
{
	struct rns_directory_rebind *entry, *next;
	LIST_HEAD(retired);

	mutex_lock(&rns_directory_lock);
	list_for_each_entry_safe(entry, next, &rns_directory_rebinds, node)
		if (entry->area == area) {
			hlist_del_init(&entry->index);
			list_move_tail(&entry->node, &retired);
		}
	mutex_unlock(&rns_directory_lock);
	list_for_each_entry_safe(entry, next, &retired, node) {
		list_del(&entry->node);
		rns_directory_rebind_free(entry);
	}
}

void rns_cr_chain_drop(struct rns_chain *chain)
{
	struct rns_history *history;
	struct rns_event *event, *next;
	unsigned long flags;
	bool dropped;

	mutex_lock(&rns_cr_control);
	spin_lock_irqsave(&rns_cr_lock, flags);
	history = rns_history_find(chain);
	dropped = !!history;
	if (history)
		hash_del(&history->index);
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	if (history) {
		list_for_each_entry_safe(event, next, &history->events, node) {
			if (rns_area_load_pending(rns_chain_area(chain))) {
				struct rns_record *record;

				list_for_each_entry(record, &event->records, node) {
					rns_trash_forget(record->trash);
					record->trash = NULL;
				}
			}
			list_del_init(&event->sealed_node);
			/* Capture lookups walk the shared hash under rns_cr_lock only. */
			spin_lock_irqsave(&rns_cr_lock, flags);
			list_del_init(&event->node);
			hlist_del_init(&event->identity_index);
			spin_unlock_irqrestore(&rns_cr_lock, flags);
			if (!history->cold)
				rns_area_history_changed(event->area);
			rns_cr_capture_unpin(event);
		}
		rns_history_free(history);
	}
	mutex_unlock(&rns_cr_control);
	/* Final event work may return rules to M2's still-live release queue. */
	if (dropped)
		flush_workqueue(rns_cr_release_wq);
}

/**
 * rns_restore_requests_unlock - release disposal ownership without losing state
 * @held: privately linked requests whose execute mutexes the caller owns
 * Context: History control held; registry membership and pins are unchanged.
 */
static void rns_restore_requests_unlock(struct list_head *held)
{
	struct rns_restore_request *request, *next;

	list_for_each_entry_safe(request, next, held, discard_node) {
		list_del_init(&request->discard_node);
		mutex_unlock(&request->execute);
	}
}

/**
 * rns_restore_requests_lock - reserve every idle request in an area for disposal
 * @area: held parent whose new work is closed
 * @held: initially empty private list, filled without allocating new nodes
 * Context: History control held; never waits on an executor under that mutex.
 * Return: Zero owning every matching request, or -EBUSY with no state changed.
 */
static int rns_restore_requests_lock(struct rns_area *area, struct list_head *held)
{
	struct rns_restore_request *request;

	list_for_each_entry(request, &rns_restore_requests, node) {
		if (rns_chain_area(request->chain) != area)
			continue;
		if (!mutex_trylock(&request->execute)) {
			rns_restore_requests_unlock(held);
			return -EBUSY;
		}
		list_add_tail(&request->discard_node, held);
	}
	return 0;
}

/**
 * rns_restore_requests_detach - remove confirmed-disposable request identities
 * @held: privately owned requests, still locked and indexed
 * Context: History control held, after persistence or explicit discard confirms.
 */
static void rns_restore_requests_detach(struct list_head *held)
{
	struct rns_restore_request *request;
	struct rns_history *history;
	unsigned long flags;

	list_for_each_entry(request, held, discard_node) {
		rns_restore_request_owns(request, NULL);
		spin_lock_irqsave(&rns_cr_lock, flags);
		history = rns_history_find(request->chain);
		if (history)
			history->requests--;
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		list_del_init(&request->node);
	}
}

/**
 * rns_restore_requests_free - release detached request resources outside control
 * @held: privately linked, detached requests whose execute locks remain owned
 * Context: Sleepable, before M2 ownership facilities are destroyed.
 */
static void rns_restore_requests_free(struct list_head *held)
{
	struct rns_restore_request *request, *next;

	list_for_each_entry_safe(request, next, held, discard_node) {
		list_del_init(&request->discard_node);
		mutex_unlock(&request->execute);
		rns_restore_request_free(request);
	}
}

/**
 * rns_discard_pins - count pins owned by exclusively reserved restore requests
 * @event: indexed event whose baseline history reference is still held
 * @held: all area requests, locked until disk disposal has a definitive result
 * Context: History control held; no capture spinlock spans the traversal.
 * Return: Expected references; other capture/export/replay users remain busy.
 */
static u64 rns_discard_pins(struct rns_event *event, struct list_head *held)
{
	struct rns_restore_request *request;
	struct rns_restore_selection *selection;
	u64 pins = 1;
	size_t i;

	list_for_each_entry(request, held, discard_node) {
		selection = request->selection;
		pins += selection->target == event;
		for (i = 0; i < selection->count; i++) {
			pins += selection->events[i] == event;
			cond_resched();
		}
	}
	return pins;
}

/* History control held. A request must leave the registry before normal stop. */
static bool rns_area_has_request(struct rns_area *area)
{
	struct rns_restore_request *request;

	list_for_each_entry(request, &rns_restore_requests, node)
		if (rns_chain_area(request->chain) == area)
			return true;
	return false;
}

int rns_cr_stop_seal(struct rns_area *area)
{
	struct rns_history *history;
	struct rns_event *event;
	unsigned long flags;
	bool release;
	int bucket, ret;

	if (!area || !rns_cr_release_wq)
		return -EINVAL;
	/* This verifies the exact frozen area and excludes DEL until publication. */
	ret = rns_replayer_enter(area, NULL);
	if (ret)
		return ret;
	ret = rns_gate_wait(area, NULL, ktime_get());
	if (ret)
		goto leave;
	mutex_lock(&rns_cr_control);
	if (rns_area_has_request(area)) {
		ret = -EBUSY;
		goto unlock;
	}
	/* Reject external users before changing the first current event. */
	hash_for_each(rns_histories, bucket, history, index) {
		if (rns_chain_area(history->chain) != area || !history->open)
			continue;
		event = history->open;
		spin_lock_irqsave(&rns_cr_lock, flags);
		ret = event->discarding || refcount_read(&event->refs) != 1 ?
			-EBUSY : 0;
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		if (ret)
			goto unlock;
	}
	hash_for_each(rns_histories, bucket, history, index) {
		if (rns_chain_area(history->chain) != area || !history->open)
			continue;
		event = history->open;
		release = false;
		spin_lock_irqsave(&rns_cr_lock, flags);
		if (event->stats.ops_captured || event->incomplete) {
			if (rns_order_highwater == U64_MAX) {
				ret = -EOVERFLOW;
			} else {
				event->seal_order = ++rns_order_highwater;
				event->stats.ended_ns = ktime_get_real_ns();
				list_add(&event->sealed_node, &rns_sealed_events);
				rns_area_history_changed(event->area);
			}
		} else {
			event->closed = true;
			if (refcount_read(&event->refs) == 1) {
				list_del_init(&event->node);
				hlist_del_init(&event->identity_index);
				release = true;
			}
		}
		if (!ret)
			history->open = NULL;
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		if (release)
			rns_cr_capture_unpin(event);
		if (ret)
			break;
		cond_resched();
	}
unlock:
	mutex_unlock(&rns_cr_control);
leave:
	rns_replayer_leave(area);
	return ret;
}

/**
 * rns_discard_reserve - close event pin admission before storage disposal
 * @area: deletion-owned parent, with stable child membership
 * @changed: receives whether a previous attempt already owns events
 * @held: idle restore requests exclusively reserved for this disposal
 *
 * Caller holds rns_cr_control. Each pin check and admission change shares the
 * capture lock; no sleep or storage call occurs under that lock. On failure,
 * the caller reopens reservations only if no previous disposal took effect.
 * Return: Zero if history has no external users, otherwise -EBUSY.
 */
static int rns_discard_reserve(struct rns_area *area, bool *changed,
			       struct list_head *held)
{
	struct rns_history *history;
	struct rns_event *event;
	unsigned long flags;
	u64 pins;
	int bucket, ret = 0;

	hash_for_each(rns_histories, bucket, history, index) {
		if (rns_chain_area(history->chain) != area)
			continue;
		list_for_each_entry(event, &history->events, node) {
			pins = rns_discard_pins(event, held);
			spin_lock_irqsave(&rns_cr_lock, flags);
			*changed |= event->discarding;
			if (refcount_read(&event->refs) != pins)
				ret = -EBUSY;
			event->discarding = true;
			spin_unlock_irqrestore(&rns_cr_lock, flags);
			cond_resched();
		}
	}
	return ret;
}

/**
 * rns_discard_event_storage - reserve an event's exclusively held disk owners
 * @event: exclusively reserved resident or private replay event, or NULL
 * @reserved: pair owner reservations within one DEL attempt
 * Context: History control held, outside the capture spinlock.
 */
static void rns_discard_event_storage(struct rns_event *event, bool reserved)
{
	struct rns_record *record;

	if (!event)
		return;
	rns_persist_index_discard(event->disk, reserved);
	list_for_each_entry(record, &event->records, node)
		rns_log_ref_discard(record->stored, reserved);
}

/**
 * rns_discard_indices - mirror the exclusive disposal reservation in M5
 * @area: parent with stable history membership
 * @held: exclusively reserved requests and their private cold readers
 * @reserved: exclusive disposal owns all event users, or rollback restores access
 * Context: History control held; no capture lock spans M5 storage control.
 */
static void rns_discard_indices(struct rns_area *area, struct list_head *held,
				bool reserved)
{
	struct rns_restore_request *request;
	struct rns_replay *replay;
	struct rns_history *history;
	struct rns_event *event;
	int bucket;

	hash_for_each(rns_histories, bucket, history, index) {
		if (rns_chain_area(history->chain) != area)
			continue;
		list_for_each_entry(event, &history->events, node)
			rns_discard_event_storage(event, reserved);
	}
	list_for_each_entry(request, held, discard_node) {
		rns_persist_index_discard(request->selection->cold, reserved);
		replay = request->replay;
		if (!replay)
			continue;
		rns_discard_event_storage(replay->cold_lookup, reserved);
		if (replay->decoded)
			rns_log_ref_discard(replay->decoded->stored, reserved);
	}
}

int rns_cr_area_discard(struct rns_area *area, bool *changed)
{
	struct rns_event *event, *next;
	struct rns_history *history;
	unsigned long flags;
	bool storage_changed = false;
	LIST_HEAD(held);
	int bucket, ret;

	if (!changed)
		return -EINVAL;
	*changed = false;
	if (!area)
		return -EINVAL;
	rns_cr_reclaim_pause();
	mutex_lock(&rns_cr_control);
	ret = rns_restore_requests_lock(area, &held);
	if (ret)
		goto unlock;
	ret = rns_discard_reserve(area, changed, &held);
	if (!ret) {
		rns_discard_indices(area, &held, true);
		ret = rns_log_discard(area, &storage_changed);
		*changed |= storage_changed;
		rns_discard_indices(area, &held, false);
	}
	hash_for_each(rns_histories, bucket, history, index) {
		if (rns_chain_area(history->chain) != area)
			continue;
		if (ret) {
			if (*changed)
				continue;
			list_for_each_entry(event, &history->events, node) {
				spin_lock_irqsave(&rns_cr_lock, flags);
				event->discarding = false;
				spin_unlock_irqrestore(&rns_cr_lock, flags);
				cond_resched();
			}
			continue;
		}
		*changed = true;
		spin_lock_irqsave(&rns_cr_lock, flags);
		history->discarded = true;
		rns_area_history_changed(area);
		history->open = NULL;
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		list_for_each_entry_safe(event, next, &history->events, node) {
			list_del_init(&event->sealed_node);
			spin_lock_irqsave(&rns_cr_lock, flags);
			list_del_init(&event->node);
			hlist_del_init(&event->identity_index);
			spin_unlock_irqrestore(&rns_cr_lock, flags);
			rns_cr_capture_unpin(event);
			cond_resched();
		}
	}
	if (ret) {
		rns_restore_requests_unlock(&held);
	} else {
		rns_restore_requests_detach(&held);
		rns_directory_forget(area);
	}
unlock:
	mutex_unlock(&rns_cr_control);
	if (!ret) {
		rns_restore_requests_free(&held);
		flush_workqueue(rns_cr_release_wq);
	}
	rns_cr_reclaim_resume();
	return ret;
}

/**
 * rns_list_admitted - exclude private disk histories before M4 publication
 * @area: queried parent under history control
 * @chain_id: optional exact chain identity, NULL selects any published history
 * Return: True when matching history has entered the M4 registry.
 */
static bool rns_list_admitted(struct rns_area *area, const u64 *chain_id)
{
	struct rns_history *history;
	int bucket;

	if (rns_persist_history_admitted(area))
		return true;
	hash_for_each(rns_histories, bucket, history, index)
		if (rns_chain_area(history->chain) == area &&
		    (!chain_id || rns_chain_id(history->chain) == *chain_id))
			return true;
	return false;
}

/**
 * rns_list_resident - find the authoritative in-memory state of an event
 * @area: queried parent under history control
 * @id: original nonzero event identity
 * Return: Borrowed resident event, or NULL for a disk-only event.
 */
static struct rns_event *rns_list_resident(struct rns_area *area, u64 id)
{
	struct rns_event *event;

	hash_for_each_possible(rns_events, event, identity_index, id)
		if (event->id == id && event->area == area)
			return event;
	return NULL;
}

/**
 * rns_list_disk_state - report runtime request ownership of an unmaterialized event
 * @area: held original area under history control
 * @event: borrowed decoded scalar metadata
 */
static void rns_list_disk_state(struct rns_area *area, struct rns_catalog_event *event)
{
	struct rns_restore_request *request;
	const struct rns_persist_reader *reader;
	struct rns_restore_selection *selection;

	list_for_each_entry(request, &rns_restore_requests, node) {
		if (rns_chain_area(request->chain) != area ||
		    READ_ONCE(request->result.phase) == RNS_RESTORE_DONE)
			continue;
		selection = request->selection;
		reader = rns_persist_index_reader(selection->cold);
		if (!reader || event->event_id > reader->header->event_highwater ||
		    !rns_cold_member(event, selection->boundary, selection->session,
				     selection->chain_id, selection->events, selection->count))
			continue;

		event->state |= RNS_TURN_RESTORING;
		if (READ_ONCE(request->result.error))
			event->state |= RNS_TURN_RESTORE_FAILED;
		return;
	}
}

/**
 * rns_list_label - convert a retained label to its public string view
 * @turn: completely initialized output row
 * @label: retained label bytes
 * @length: available retained bytes
 */
static void rns_list_label(struct rns_turn *turn, const char *label, u32 length)
{
	u32 available = min_t(u32, length, sizeof(turn->label) - 1);

	turn->label_len = strnlen(label, available);
	memcpy(turn->label, label, turn->label_len);
}

/**
 * rns_list_turn - copy the current resident checkpoint state
 * @event: event held by history control
 * @turn: caller-provided output slot
 */
static void rns_list_turn(struct rns_event *event, struct rns_turn *turn)
{
	unsigned long flags;

	*turn = (struct rns_turn) {
		.event_id = event->id,
		.ended_ns = event->stats.ended_ns,
		.chain_id = event->chain_id,
	};
	/* A pinned completion can still mark a sealed event incomplete. */
	spin_lock_irqsave(&rns_cr_lock, flags);
	if (rns_event_unsafe(event))
		turn->state |= RNS_TURN_INCOMPLETE;
	if (event->request)
		turn->state |= RNS_TURN_RESTORING;
	if (event->request && event->request->result.error)
		turn->state |= RNS_TURN_RESTORE_FAILED;
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	rns_list_label(turn, event->label, event->label_len);
}

/* Native directory cookies followed by a resident-list ordinal; no sorted snapshot. */
static int rns_list_next(struct rns_area *area, const struct rns_persist_reader *reader,
			 const u64 *chain, u64 *directory, u64 *position, struct rns_turn *turn,
			 u64 *seal)
{
	struct rns_event_cursor cursor = { .chain_position = *directory,
					   .event_position = *position };
	struct rns_manifest_event saved;
	struct rns_event *event;
	struct list_head *node;
	int ret;

	if (*directory != U64_MAX) {
		while (reader && !(ret = rns_persist_event_next(reader, chain, &cursor, &saved))) {
			if (!saved.event.seal_order ||
			    !rns_list_admitted(area, &saved.event.chain_id) ||
			    rns_list_resident(area, saved.event.event_id))
				continue;
			rns_list_disk_state(area, &saved.event);
			*turn = (struct rns_turn){ .event_id = saved.event.event_id,
						   .chain_id = saved.event.chain_id,
						   .state = saved.event.state,
						   .ended_ns = saved.event.stats.ended_ns };
			rns_list_label(turn, saved.event.label, saved.event.label_len);
			*seal = saved.event.seal_order;
			*directory = cursor.chain_position;
			*position = cursor.event_position;
			return 0;
		}
		if (reader && ret != -ENOENT)
			return ret;
		*directory = U64_MAX;
		*position = 0;
	}
	node = rns_sealed_events.next;
	if (*position) {
		event = rns_list_resident(area, *position);
		if (!event || !event->seal_order || (chain && event->chain_id != *chain))
			return -EINVAL;
		node = event->sealed_node.next;
	}
	for (; node != &rns_sealed_events; node = node->next) {
		event = list_entry(node, struct rns_event, sealed_node);
		if (event->area != area || (chain && event->chain_id != *chain))
			continue;
		rns_list_turn(event, turn);
		*seal = event->seal_order;
		*position = event->id;
		return 0;
	}
	return -ENOENT;
}

static u64 rns_list_version(struct rns_area *area)
{
	unsigned long flags;
	u64 version;

	/* Join pinned completion updates before accepting a page. */
	spin_lock_irqsave(&rns_cr_lock, flags);
	version = rns_area_history_version(area);
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	return version;
}

int rns_cr_list_page(struct rns_area *area, struct rns_list *page,
		     struct rns_turn *entries)
{
	struct rns_log_index *index = NULL;
	const struct rns_persist_reader *reader;
	const u64 *chain = page->scope == RNS_LIST_SESSION ? &page->chain_id : NULL;
	struct rns_turn turn;
	u64 directory = page->before_ns, position = page->before_order;
	u64 count = 0, version, seal, at = 0, within = 0;
	u32 filled = 0;
	int ret = 0;

	page->written = 0;
	page->response_valid = 0;
	if (!area || page->scope > RNS_LIST_SESSION || page->max > RNS_LIST_MAX ||
	    (page->max && !entries) || (!page->version && page->offset))
		return -EINVAL;
	mutex_lock(&rns_cr_control);
	index = rns_list_admitted(area, chain) ? rns_persist_index_area(area) : NULL;
	if (IS_ERR(index)) {
		ret = PTR_ERR(index);
		index = NULL;
		goto out;
	}
	/* Pin cold history before sampling the page version against round GC. */
	version = rns_list_version(area);
	if (!version || (page->version && page->version != version)) {
		ret = version ? -EAGAIN : -EOVERFLOW;
		goto out;
	}
	reader = rns_persist_index_reader(index);
	if (!page->offset) {
		directory = 0;
		position = 0;
	}
	/* count is output-only; a continuation supplies the view and cookies. */
	while (!(ret = rns_list_next(area, reader, chain, &at, &within, &turn, &seal))) {
		if (count == U64_MAX) {
			ret = -EOVERFLOW;
			goto out;
		}
		count++;
	}
	if (ret != -ENOENT)
		goto out;
	ret = 0;
	if (page->offset > count) {
		ret = -EINVAL;
		goto out;
	}
	while (filled < page->max && filled < count - page->offset) {
		ret = rns_list_next(area, reader, chain, &directory, &position, &entries[filled],
				    &seal);
		if (ret) {
			ret = ret == -ENOENT ? -ESTALE : ret;
			goto out;
		}
		filled++;
	}
	if (version != rns_list_version(area)) {
		ret = -EAGAIN;
		goto out;
	}
	page->count = count;
	page->written = filled;
	page->next_offset = page->offset + filled;
	page->version = version;
	page->before_ns = directory;
	page->before_order = position;
out:
	rns_persist_index_put(index);
	mutex_unlock(&rns_cr_control);
	return ret;
}

int rns_cr_stop_resume(struct rns_chain *chain, struct rns_policy *policy)
{
	struct rns_history *history;
	struct rns_event *event;
	u64 id;
	bool blocked = false;

	mutex_lock(&rns_cr_control);
	history = rns_history_find(chain);
	if (history)
		list_for_each_entry(event, &history->events, node)
			if (event->request) {
				blocked = true;
				break;
			}
	mutex_unlock(&rns_cr_control);
	return blocked ? 0 : rns_cr_chain_prepare(chain, policy, &id);
}

/**
 * struct rns_event_load - private destination for one cold event
 * @area: independently held original parent
 * @chain_id: original session checked against the immutable directory
 * @baseline: original chain baseline
 * @event: exclusively prepared object, NULL until successful decoding
 */
struct rns_event_load {
	struct rns_area *area;
	u64 chain_id, baseline;
	struct rns_event *event;
};

/**
 * rns_event_load_view - prepare a sealed event without publishing partial state
 * @context: destination protected by history control
 * @view: original event metadata with borrowed policy
 * @rules: exclusions transferred only after successful allocation
 * Return: Zero or errno; no record objects are reconstructed.
 */
static int rns_event_load_view(void *context, const struct rns_catalog_event *view,
			       struct rns_exclusions **rules)
{
	struct rns_event_load *load = context;
	struct rns_event *event;
	struct rns_policy *policy;

	if (view->chain_id != load->chain_id || view->baseline != load->baseline ||
	    !view->seal_order || view->closed)
		return -ENOENT;
	policy = (struct rns_policy *)view->policy;
	refcount_inc(&policy->refs);
	/* Acquire lifetime ownership without changing immutable policy contents. */
	event = rns_event_alloc_source(load->area, load->chain_id, policy, *rules);
	rns_policy_put(policy);
	if (IS_ERR(event))
		return PTR_ERR(event);
	*rules = NULL;
	event->id = view->event_id;
	event->start_order = view->start_order;
	event->seal_order = view->seal_order;
	event->stats = view->stats;
	event->label_len = view->label_len;
	memcpy(event->label, view->label, view->label_len);
	event->incomplete = !!(view->state & RNS_TURN_INCOMPLETE);
	load->event = event;
	return 0;
}

/**
 * rns_event_read_source - prepare one checkpoint without registering a chain
 * @area: independently held original parent, with history control held
 * @chain_id: original authorized session
 * @baseline: verified original chain baseline
 * @reader: held confirmed area directory
 * @id: selected original event identity
 * Return: Owned unindexed event or ERR_PTR with nothing published.
 */
static struct rns_event *
rns_event_read_source(struct rns_area *area, u64 chain_id, u64 baseline,
		      const struct rns_persist_reader *reader, u64 id)
{
	struct rns_event_load load = {
		.area = area, .chain_id = chain_id, .baseline = baseline,
	};
	struct rns_persist_reader scoped = *reader;
	struct rns_event *event;
	struct rns_log_index *index;
	int ret;

	scoped.chain_id = chain_id;
	scoped.chain_bound = true;
	ret = rns_persist_visit_event(&scoped, id, rns_event_load_view, &load);
	if (ret)
		return ERR_PTR(ret);
	event = load.event;
	index = rns_persist_index_open(&scoped, event->area, id);
	if (IS_ERR(index)) {
		rns_cr_capture_unpin(event);
		return ERR_CAST(index);
	}
	event->disk = index;
	return event;
}

/**
 * rns_event_read - prepare one private checkpoint from a resident chain's directory
 * @history: held original history under history control
 * @reader: held confirmed area directory
 * @id: exact original event
 * Return: Owned unindexed event or errno, with no chain publication.
 */
static struct rns_event *rns_event_read(struct rns_history *history,
					const struct rns_persist_reader *reader, u64 id)
{
	return rns_event_read_source(rns_chain_area(history->chain),
				     rns_chain_id(history->chain), history->baseline, reader, id);
}

/**
 * rns_event_load - publish one selected checkpoint from a held disk directory
 * @history: published owning history, with history control held
 * @reader: held confirmed area directory
 * @id: selected original event identity, absent from resident history
 * Return: Borrowed newly indexed event or ERR_PTR with nothing published.
 */
static struct rns_event *rns_event_load(struct rns_history *history,
					const struct rns_persist_reader *reader, u64 id)
{
	struct rns_event *event = rns_event_read(history, reader, id), *other;
	struct list_head *before;
	unsigned long flags;

	if (IS_ERR(event))
		return event;
	before = &history->events;
	list_for_each_entry(other, &history->events, node)
		if (other->id > id) {
			before = &other->node;
			break;
		}
	spin_lock_irqsave(&rns_cr_lock, flags);
	list_add_tail(&event->node, before);
	hash_add(rns_events, &event->identity_index, event->id);
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	before = &rns_sealed_events;
	list_for_each_entry(other, &rns_sealed_events, sealed_node)
		if (other->seal_order < event->seal_order) {
			before = &other->sealed_node;
			break;
		}
	list_add_tail(&event->sealed_node, before);
	return event;
}

int rns_cr_history_event_get(struct rns_chain *chain, u64 selector,
			     u64 *resolved_event_id, struct rns_event **held)
{
	struct rns_log_index *index = NULL;
	struct rns_history *history;
	struct rns_event *event;
	unsigned long flags;
	int ret = 0;

	if (!resolved_event_id || !held)
		return -EINVAL;
	*resolved_event_id = 0;
	*held = NULL;
	if (IS_ERR_OR_NULL(chain))
		return -EINVAL;
	mutex_lock(&rns_cr_control);
	history = rns_history_find(chain);
	if (!history || history->discarded || history->catalog_chain) {
		ret = history ? -EBUSY : -ENOENT;
		goto out;
	}
	event = rns_event_find(history, selector);
	if (!event && selector) {
		index = rns_persist_index_area(rns_chain_area(chain));
		if (IS_ERR_OR_NULL(index)) {
			ret = index ? PTR_ERR(index) : -ENOENT;
			index = NULL;
			goto out;
		}
		event = rns_event_load(history, rns_persist_index_reader(index), selector);
		if (IS_ERR(event)) {
			ret = PTR_ERR(event);
			goto out;
		}
	}
	spin_lock_irqsave(&rns_cr_lock, flags);
	if (!event || event->closed) {
		ret = -ENOENT;
	} else if (event->discarding) {
		ret = -EBUSY;
	} else {
		refcount_inc(&event->refs);
		*resolved_event_id = event->id;
		*held = event;
	}
	spin_unlock_irqrestore(&rns_cr_lock, flags);
out:
	mutex_unlock(&rns_cr_control);
	rns_persist_index_put(index);
	return ret;
}

struct rns_seal_row {
	u64 seal, event;
};

static int rns_seal_compare(const void *a, const void *b)
{
	const struct rns_seal_row *left = a, *right = b;

	return left->seal > right->seal ? -1 : left->seal < right->seal;
}

/**
 * rns_restore_turn_boundary - merge resident and disk seals for a relative target
 * @history: original session protected by history control
 * @remaining: number of checkpoints to skip before the surviving boundary
 * @target: required borrowed target, cleared before lookup
 * @boundary: required original seal or baseline, cleared on failure
 * Return: Zero, ERANGE beyond baseline, or the original disk/decoding error.
 * Skipped cold events remain on disk; only the selected event is materialized.
 */
static int rns_restore_turn_boundary(struct rns_history *history, u32 remaining,
				     struct rns_event **target, u64 *boundary)
{
	struct rns_area *area = rns_chain_area(history->chain);
	u64 chain = rns_chain_id(history->chain), directory = 0, position = 0, seal;
	struct rns_log_index *index = rns_persist_index_area(area);
	const struct rns_persist_reader *reader;
	struct rns_seal_row *rows = NULL;
	struct rns_turn turn;
	size_t count = 0, used = 0, bytes = 0;
	int ret;

	*target = NULL;
	*boundary = 0;
	if (IS_ERR(index))
		return PTR_ERR(index);
	reader = rns_persist_index_reader(index);
	while (!(ret = rns_list_next(area, reader, &chain, &directory, &position, &turn, &seal)))
		count++;
	if (ret != -ENOENT)
		goto out;
	ret = -ERANGE;
	if (remaining > count)
		goto out;
	if (remaining == count) {
		*boundary = history->baseline;
		ret = 0;
		goto out;
	}
	if (check_mul_overflow(count, sizeof(*rows), &bytes)) {
		ret = -EOVERFLOW;
		goto out;
	}
	rows = rns_budget_kvzalloc(bytes, GFP_KERNEL);
	ret = rows ? 0 : -ENOMEM;
	if (ret) {
		rns_budget_kvfree(rows);
		rows = NULL;
		goto out;
	}
	directory = 0;
	position = 0;
	while (!(ret = rns_list_next(area, reader, &chain, &directory, &position, &turn, &seal))) {
		if (used == count) {
			ret = -ESTALE;
			goto out;
		}
		rows[used++] = (struct rns_seal_row){ seal, turn.event_id };
	}
	if (ret != -ENOENT || used != count) {
		ret = ret == -ENOENT ? -ESTALE : ret;
		goto out;
	}
	sort(rows, count, sizeof(*rows), rns_seal_compare, NULL);
	*target = rns_event_find(history, rows[remaining].event);
	if (!*target)
		*target = rns_event_load(history, reader, rows[remaining].event);
	ret = PTR_ERR_OR_ZERO(*target);
	if (!ret)
		*boundary = rows[remaining].seal;
out:
	if (rows) {
		rns_budget_kvfree(rows);
	}
	rns_persist_index_put(index);
	return ret;
}

/**
 * rns_restore_boundary - find the exact retained seal while control is held
 * @chain: caller-held selected chain
 * @request: validated selector fields
 * @target: borrowed surviving event, NULL for baseline; cleared on failure
 * @boundary: target seal, original chain start for all turns, or zero for all
 * Return: Zero or -ENOENT/-ERANGE, without removing events or signaling tasks.
 */
static int rns_restore_boundary(struct rns_chain *chain,
				const struct rns_restore *request,
				struct rns_event **target, u64 *boundary)
{
	struct rns_history *history = rns_history_find(chain);
	struct rns_event *event;

	*target = NULL;
	*boundary = 0;
	if (request->target_kind == RNS_RESTORE_EVENT &&
	    !request->target_event_id)
		return 0;
	if (!history)
		return request->target_kind == RNS_RESTORE_EVENT ? -ENOENT : -ERANGE;
	if (request->target_kind == RNS_RESTORE_TURNS)
		return rns_restore_turn_boundary(history, request->turns_back, target, boundary);
	list_for_each_entry_reverse(event, &history->events, node) {
		if (!event->seal_order)
			continue;
		if (event->id != request->target_event_id)
			continue;
		*target = event;
		*boundary = event->seal_order;
		return 0;
	}
	if (request->target_kind == RNS_RESTORE_EVENT) {
		struct rns_log_index *index;
		const struct rns_persist_reader *reader;
		int ret;

		if (rns_event_find(history, request->target_event_id))
			return -ENOENT;
		index = rns_persist_index_area(rns_chain_area(chain));
		if (IS_ERR(index))
			return PTR_ERR(index);
		reader = rns_persist_index_reader(index);
		if (!reader)
			return -ENOENT;
		event = rns_event_load(history, reader, request->target_event_id);
		ret = PTR_ERR_OR_ZERO(event);
		if (!ret) {
			*target = event;
			*boundary = event->seal_order;
		}
		rns_persist_index_put(index);
		return ret;
	}
	return -EINVAL;
}

/**
 * rns_restore_history_matches - compare one stable indexed history's scope
 * @history: indexed history protected by rns_cr_control
 * @chain: caller-held target
 * @area: target's held parent
 * @session: select only the target when true
 * Return: True for a history in the requested restore scope.
 */
static bool rns_restore_history_matches(struct rns_history *history,
					struct rns_chain *chain,
					struct rns_area *area, bool session)
{
	return session ? history->chain == chain :
		rns_chain_area(history->chain) == area;
}

static int rns_event_id_compare(const void *a, const void *b)
{
	const struct rns_event *left = *(const struct rns_event *const *)a;
	const struct rns_event *right = *(const struct rns_event *const *)b;

	return left->id < right->id ? -1 : left->id > right->id;
}

/**
 * rns_cold_member - classify a disk event against an immutable resident snapshot
 * @event: original decoded scalar metadata
 * @boundary: original surviving seal boundary
 * @session: restrict to one chain
 * @chain_id: original selected chain
 * @resident: independently held resident events overriding their saved versions
 * @count: resident array length
 * Return: True for a disk-only member in this original suffix.
 */
static bool rns_cold_member(const struct rns_catalog_event *event, u64 boundary,
			    bool session, u64 chain_id,
			    struct rns_event *const *resident, size_t count)
{
	size_t low = 0;

	if (event->closed || !event->seal_order || event->seal_order <= boundary ||
	    (session && event->chain_id != chain_id))
		return false;
	while (low < count) {
		size_t mid = low + (count - low) / 2;

		if (resident[mid]->id == event->event_id)
			return false;
		if (resident[mid]->id < event->event_id)
			low = mid + 1;
		else
			count = mid;
	}
	return true;
}

static void rns_restore_selection_put(struct rns_restore_selection *selection)
{
	size_t i;

	if (!selection)
		return;
	rns_cr_capture_unpin(selection->target);
	for (i = 0; i < selection->count; i++) {
		rns_cr_capture_unpin(selection->events[i]);
		cond_resched();
	}
	rns_persist_index_put(selection->cold);
	rns_budget_kvfree(selection);
}

/**
 * rns_restore_collect - hold the complete current suffix at a fixed boundary
 * @chain: held original selected chain
 * @session: selected chain only, or the whole area
 * @boundary: original monotonic boundary, never a recomputed turns_back
 * @target: held or indexed surviving checkpoint, NULL for baseline
 * Context: History control held. Capture may still append unless caller drained.
 * Return: Independently owned snapshot or an error pointer.
 */
static struct rns_restore_selection *rns_restore_collect(struct rns_chain *chain, bool session,
							 u64 boundary, struct rns_event *target)
{
	struct rns_restore_selection *selection = NULL;
	struct rns_area *area = rns_chain_area(chain);
	struct rns_history *history;
	struct rns_event *event;
	struct rns_manifest_event saved;
	const struct rns_persist_reader *reader;
	struct rns_event_cursor cursor = {};
	size_t count = 0, bytes;
	unsigned long flags;
	int bucket, ret = 0;

	if (rns_chain_retired(chain))
		return ERR_PTR(-ESRCH);
	history = rns_history_find(chain);
	if (history && history->discarded)
		return ERR_PTR(-EBUSY);
	hash_for_each(rns_histories, bucket, history, index) {
		if (!rns_restore_history_matches(history, chain, area, session))
			continue;
		list_for_each_entry(event, &history->events, node) {
			cond_resched();
			if (event->seal_order && event->seal_order <= boundary)
				continue;
			if (check_add_overflow(count, (size_t)1, &count)) {
				ret = -EOVERFLOW;
				goto out;
			}
		}
	}
	bytes = struct_size(selection, events, count);
	if (bytes == SIZE_MAX) {
		ret = -EOVERFLOW;
		goto out;
	}
	selection = rns_budget_kvzalloc(bytes, GFP_KERNEL);
	if (!selection) {
		ret = -ENOMEM;
		goto out;
	}
	selection->boundary = boundary;
	selection->session = session;
	selection->area = area;
	selection->chain_id = rns_chain_id(chain);
	spin_lock_irqsave(&rns_cr_lock, flags);
	if (target) {
		if (target->discarding || target->exports) {
			ret = -EBUSY;
		} else if (rns_event_unsafe(target)) {
			ret = -EIO;
		} else {
			refcount_inc(&target->refs);
			selection->target = target;
			selection->survivor = target->id;
		}
	}
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	if (ret)
		goto out;
	hash_for_each(rns_histories, bucket, history, index) {
		if (!rns_restore_history_matches(history, chain, area, session))
			continue;
		list_for_each_entry(event, &history->events, node) {
			cond_resched();
			if (event->seal_order && event->seal_order <= boundary)
				continue;
			spin_lock_irqsave(&rns_cr_lock, flags);
			if (event->discarding || event->exports) {
				ret = -EBUSY;
			} else if (rns_event_unsafe(event)) {
				ret = -EIO;
			} else {
				refcount_inc(&event->refs);
				selection->events[selection->count++] = event;
			}
			spin_unlock_irqrestore(&rns_cr_lock, flags);
			if (ret)
				goto out;
		}
	}
	sort(selection->events, selection->count, sizeof(*selection->events), rns_event_id_compare,
	     NULL);
	/*
	 * A failed preflight may retain directory evidence from damaged bytes.
	 * Rebuild it for this selection; an executing replay keeps its own pins.
	 */
	selection->cold = rns_persist_history_admitted(area) ?
		rns_persist_index_open(NULL, area, 0) : NULL;
	if (IS_ERR(selection->cold)) {
		ret = PTR_ERR(selection->cold);
		selection->cold = NULL;
		goto out;
	}
	reader = rns_persist_index_reader(selection->cold);
	if (reader) {
		while (!(ret = rns_persist_event_next(reader, NULL, &cursor, &saved))) {
			if (!rns_cold_member(&saved.event, boundary, session,
					     selection->chain_id, selection->events,
					     selection->count))
				continue;
			if (saved.event.state & RNS_TURN_INCOMPLETE) {
				ret = -EIO;
				goto out;
			}
			if (selection->cold_count == U64_MAX - selection->count ||
			    check_add_overflow(selection->cold_records,
					       saved.event.stats.ops_captured,
					       &selection->cold_records)) {
				ret = -EOVERFLOW;
				goto out;
			}
			selection->cold_count++;
			cond_resched();
		}
		if (ret == -ENOENT)
			ret = 0;
	}
out:
	if (!ret)
		return selection;
	rns_restore_selection_put(selection);
	return ERR_PTR(ret);
}

static struct rns_restore_selection *
rns_restore_refresh(struct rns_chain *chain,
		    const struct rns_restore_selection *original)
{
	struct rns_restore_selection *selection;
	struct rns_history *history;
	int ret;

	if (!chain || !original || original->area != rns_chain_area(chain) ||
	    original->chain_id != rns_chain_id(chain) || !rns_task_is_replayer())
		return ERR_PTR(-EINVAL);
	ret = rns_restore_gate_wait(original->area,
				    original->session ? chain : NULL, ktime_get());
	if (ret)
		return ERR_PTR(ret);

	mutex_lock(&rns_cr_control);
	history = rns_history_find(chain);
	if (original->target &&
	    (rns_event_find(history, original->survivor) != original->target ||
	     original->target->seal_order != original->boundary)) {
		selection = ERR_PTR(-ESTALE);
	} else {
		selection = rns_restore_collect(chain, original->session, original->boundary,
						original->target);
		if (!IS_ERR(selection))
			selection->drained = true;
	}
	mutex_unlock(&rns_cr_control);
	return selection;
}

/**
 * rns_replay_disk_member - retain the original saved membership when reloaded
 * @replay: held original plan
 * @event: borrowed fixed scalar metadata
 * Return: One for an eligible member, zero otherwise, or errno.
 */
static int rns_replay_disk_member(struct rns_replay *replay, const struct rns_catalog_event *event)
{
	return rns_cold_member(event, replay->boundary, replay->session,
			       rns_chain_id(replay->chain), replay->events, replay->event_count);
}

/**
 * rns_replay_cold_event - prepare one private original event for bounded decoding
 * @replay: held immutable directory and drained scope
 * @chain_id: original member chain
 * @event_id: original member event
 * Return: Owned unindexed event or errno. Its directory keeps the area alive.
 */
static struct rns_event *rns_replay_cold_event(struct rns_replay *replay, u64 chain_id,
					       u64 event_id)
{
	struct rns_area *area = rns_chain_area(replay->chain);
	struct rns_event *event;
	struct rns_rebuild_info info;
	const struct rns_persist_reader *reader = rns_persist_index_reader(replay->cold);
	int ret;

	ret = rns_persist_chain_info(reader, chain_id, &info);
	if (ret)
		return ERR_PTR(ret);
	mutex_lock(&rns_cr_control);
	event = rns_event_read_source(area, chain_id, info.baseline, reader, event_id);
	mutex_unlock(&rns_cr_control);
	return event;
}

/* One hot list and one reverse disk cursor per round; only the heap head advances. */
struct rns_replay_stream {
	struct rns_event *resident;
	struct list_head *hot;
	struct rns_manifest_record disk;
	u64 chain, event, position, order;
	bool disk_valid;
};

static u64 rns_stream_hot_order(const struct rns_replay_stream *stream)
{
	return stream->resident && stream->hot != &stream->resident->records ?
		       list_entry(stream->hot, struct rns_record, node)->order :
		       0;
}

static int rns_stream_disk_next(struct rns_replay *replay, struct rns_replay_stream *stream)
{
	struct rns_persist_reader reader = *rns_persist_index_reader(replay->cold);
	int ret;

	reader.chain_bound = true;
	reader.chain_id = stream->chain;
	reader.event_id = stream->event;
	ret = rns_persist_record_next(&reader, stream->event, true, &stream->position,
				      &stream->disk);
	stream->disk_valid = !ret;
	return ret == -ENOENT ? 0 : ret;
}

static void rns_replay_heap_down(struct rns_replay *replay, size_t at)
{
	size_t next, right;

	for (;;) {
		next = at * 2 + 1;
		if (next >= replay->heap_count)
			return;
		right = next + 1;
		if (right < replay->heap_count &&
		    replay->heap[right]->order > replay->heap[next]->order)
			next = right;
		if (replay->heap[at]->order >= replay->heap[next]->order)
			return;
		swap(replay->heap[at], replay->heap[next]);
		at = next;
	}
}

static int rns_replay_heap_reset(struct rns_replay *replay)
{
	struct rns_replay_stream *stream;
	size_t i;
	int ret;

	replay->heap_count = 0;
	for (i = 0; i < replay->stream_count; i++) {
		stream = &replay->streams[i];
		stream->position = 0;
		stream->hot = stream->resident ? stream->resident->records.prev : NULL;
		stream->disk_valid = false;
		if (!stream->resident || stream->resident->disk) {
			ret = rns_stream_disk_next(replay, stream);
			if (ret)
				return ret;
		}
		stream->order = max(rns_stream_hot_order(stream),
				    stream->disk_valid ? stream->disk.order : 0);
		if (stream->order)
			replay->heap[replay->heap_count++] = stream;
	}
	for (i = replay->heap_count / 2; i; i--)
		rns_replay_heap_down(replay, i - 1);
	return 0;
}

static int rns_replay_heap_advance(struct rns_replay *replay)
{
	struct rns_replay_stream next = *replay->heap[0], *stream = &next;
	u64 order = stream->order;
	int ret;

	if ((replay->heap_count > 1 && replay->heap[1]->order >= order) ||
	    (replay->heap_count > 2 && replay->heap[2]->order >= order))
		return -EBADMSG;
	if (rns_stream_hot_order(stream) == order)
		stream->hot = stream->hot->prev;
	if (stream->disk_valid && stream->disk.order == order) {
		ret = rns_stream_disk_next(replay, stream);
		if (ret)
			return ret;
	}
	stream->order =
		max(rns_stream_hot_order(stream), stream->disk_valid ? stream->disk.order : 0);
	if (stream->order >= order)
		return -EBADMSG;
	*replay->heap[0] = next;
	if (!stream->order)
		replay->heap[0] = replay->heap[--replay->heap_count];
	if (replay->heap_count)
		rns_replay_heap_down(replay, 0);
	return 0;
}

static int rns_replay_streams_prepare(struct rns_replay *replay, u64 cold_count)
{
	const struct rns_persist_reader *reader = rns_persist_index_reader(replay->cold);
	struct rns_manifest_event saved;
	struct rns_event_cursor cursor = {};
	struct rns_replay_stream *stream;
	size_t count, bytes, i;
	int ret;

	if (cold_count > SIZE_MAX - replay->event_count)
		return -EOVERFLOW;
	count = replay->event_count + cold_count;
	if (check_mul_overflow(count, sizeof(*stream) + sizeof(*replay->heap), &bytes))
		return -EOVERFLOW;
	if (bytes) {
		replay->streams = rns_budget_kvzalloc(bytes, GFP_KERNEL);
		if (!replay->streams)
			return -ENOMEM;
		replay->heap = (void *)(replay->streams + count);
	}
	for (i = 0; i < replay->event_count; i++) {
		stream = &replay->streams[replay->stream_count++];
		stream->resident = replay->events[i];
		stream->event = stream->resident->id;
		stream->chain = stream->resident->chain_id;
	}
	while (reader && !(ret = rns_persist_event_next(reader, NULL, &cursor, &saved))) {
		if (!rns_replay_disk_member(replay, &saved.event))
			continue;
		if (replay->stream_count >= count)
			return -ESTALE;
		stream = &replay->streams[replay->stream_count++];
		stream->chain = saved.event.chain_id;
		stream->event = saved.event.event_id;
	}
	if (reader && ret != -ENOENT)
		return ret;
	if (replay->stream_count != count)
		return -ESTALE;
	ret = rns_persist_prepare_directories(replay->cold);
	return ret ?: rns_replay_heap_reset(replay);
}

static struct rns_record *rns_replay_peek(struct rns_replay *replay)
{
	struct rns_replay_stream *stream;
	struct rns_disk_decode decode = {};
	struct rns_persist_reader reader;
	struct rns_event *cold_event = NULL;
	struct rns_record *selected;
	int ret;

	if (replay->lookup_record)
		return replay->lookup_record;
	if (!replay->heap_count)
		return ERR_PTR(-EBADMSG);
	stream = replay->heap[0];
	if (rns_stream_hot_order(stream) == stream->order) {
		selected = list_entry(stream->hot, struct rns_record, node);
	} else {
		decode.event = stream->resident;
		if (!decode.event) {
			cold_event = rns_replay_cold_event(replay, stream->chain, stream->event);
			if (IS_ERR(cold_event)) {
				ret = PTR_ERR(cold_event);
				cold_event = NULL;
				goto fail;
			}
			decode.event = cold_event;
		}
		reader = *rns_persist_index_reader(replay->cold);
		reader.chain_bound = true;
		reader.chain_id = stream->chain;
		reader.event_id = stream->event;
		ret = rns_persist_visit_record(&reader, rns_chain_area(replay->chain),
					       stream->position, rns_disk_decode_record, &decode);
		if (ret)
			goto fail;
		selected = decode.record;
	}
	replay->decoded = decode.record;
	replay->cold_lookup = cold_event;
	replay->lookup_record = selected;
	return selected;
fail:
	rns_record_unload(decode.record);
	if (cold_event)
		rns_event_release(&cold_event->release);
	return ERR_PTR(ret);
}

/* Only advance after the consumer has finished; failed I/O preserves the cursor. */
static void rns_replay_record_put(struct rns_replay *replay)
{
	rns_record_unload(replay->decoded);
	if (replay->cold_lookup)
		rns_event_release(&replay->cold_lookup->release);
	replay->decoded = NULL;
	replay->cold_lookup = NULL;
	replay->lookup_record = NULL;
}

static int rns_replay_next(struct rns_replay *replay)
{
	int ret = rns_replay_heap_advance(replay);

	if (ret)
		return ret;
	rns_replay_record_put(replay);
	return 0;
}

/**
 * rns_replay_current - reserve the current inverse before any native effect
 * @replay: exclusively executing fixed plan
 * @record: borrowed record at the current ordinal
 * Return: Zero with one current item and any required mkdir reservation, or errno.
 */
static int rns_replay_current(struct rns_replay *replay, struct rns_record *record)
{
	struct rns_replay_item *item = &replay->item;
	struct rns_directory_rebind *entry;
	bool directory;

	item->record = record;
	directory = record->kind == RNS_RECORD_RMDIR ||
		(record->kind == RNS_RECORD_RENAME &&
		 S_ISDIR(record->rename.target.mode));
	if (!directory || item->rebind || item->recreated.path.mnt)
		return 0;
	entry = rns_budget_kvzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry)
		return -ENOMEM;
	entry->area = rns_chain_area(replay->chain);
	INIT_LIST_HEAD(&entry->node);
	item->rebind = entry;
	return 0;
}

/**
 * rns_replay_put - release a request's private inverse cursor
 * @replay: owned plan or NULL; its selection remains alive through this call
 * Context: Sleepable, M2 and CR work queues still alive.
 */
static void rns_replay_put(struct rns_replay *replay)
{
	if (!replay)
		return;

	rns_path_file_put(&replay->item.recreated);
	rns_directory_rebind_free(replay->item.rebind);
	rns_replay_record_put(replay);
	rns_budget_kvfree(replay->streams);
	rns_budget_kvfree(replay);
}

/* Distinct file identities, not records or before-images, bound overlap work. */
struct rns_overlap_key {
	struct rb_node node;
	u64 chain, event, ino;
	unsigned long super;
	u32 generation;
};

static int rns_overlap_compare(const struct rns_overlap_key *a, const struct rns_overlap_key *b)
{
	if (a->chain != b->chain)
		return a->chain < b->chain ? -1 : 1;
	if (a->event != b->event)
		return a->event < b->event ? -1 : 1;
	if (a->super != b->super)
		return a->super < b->super ? -1 : 1;
	if (a->ino != b->ino)
		return a->ino < b->ino ? -1 : 1;
	if (a->generation != b->generation)
		return a->generation < b->generation ? -1 : 1;
	return 0;
}

static int rns_overlap_key(struct rb_root *root, const struct rns_overlap_key *key, bool insert)
{
	struct rb_node **link = &root->rb_node, *parent = NULL;
	struct rns_overlap_key *entry;
	int order;

	while (*link) {
		parent = *link;
		entry = rb_entry(parent, struct rns_overlap_key, node);
		order = rns_overlap_compare(key, entry);
		if (!order)
			return 1;
		link = order < 0 ? &parent->rb_left : &parent->rb_right;
	}
	if (!insert)
		return 0;
	entry = rns_budget_kvzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry)
		return -ENOMEM;
	*entry = *key;
	rb_link_node(&entry->node, parent, link);
	rb_insert_color(&entry->node, root);
	return 0;
}

static void rns_overlap_free(struct rb_root *root)
{
	struct rb_node *node;
	struct rns_overlap_key *entry;

	while ((node = rb_first(root))) {
		entry = rb_entry(node, struct rns_overlap_key, node);
		rb_erase(node, root);
		rns_budget_kvfree(entry);
	}
}

static int rns_overlap_record(struct rb_root *root, const struct rns_record *record, u64 event,
			      bool insert)
{
	struct rns_overlap_key key = { .chain = record->event->chain_id,
				       .event = event,
				       .ino = record->identity.ino,
				       .generation = record->identity.generation,
				       .super = (unsigned long)record->identity.inode->i_sb };

	return rns_overlap_key(root, &key, insert);
}

/**
 * rns_overlap_resident - add one survivor's in-memory changes to the file set
 * @event: private copy, or resident survivor under history control
 * @files: survivor file set
 *
 * Eviction and cold unload change a resident record list only under history
 * control, so the caller holds it for indexed events.
 * Return: Zero or errno.
 */
static int rns_overlap_resident(struct rns_event *event, struct rb_root *files)
{
	struct rns_record *record;
	int ret;

	list_for_each_entry(record, &event->records, node) {
		if (record->kind <= RNS_RECORD_TRUNCATE) {
			ret = rns_overlap_record(files, record, 0, true);
			if (ret < 0)
				return ret;
		}
		cond_resched();
	}
	return 0;
}

/**
 * rns_overlap_disk - add one survivor's saved changes to the file set
 * @replay: replay holding the fixed cold index view
 * @event: private copy, or pinned resident survivor
 * @files: survivor file set
 * Return: Zero or errno.
 */
static int rns_overlap_disk(struct rns_replay *replay, struct rns_event *event,
			    struct rb_root *files)
{
	struct rns_persist_reader reader = *rns_persist_index_reader(replay->cold);
	struct rns_manifest_record row;
	struct rns_disk_decode decode = { .event = event };
	u64 cursor = 0;
	int ret;

	reader.chain_bound = true;
	reader.chain_id = event->chain_id;
	reader.event_id = event->id;
	while (!(ret = rns_persist_record_next(&reader, event->id, true, &cursor, &row))) {
		decode.record = NULL;
		ret = rns_persist_visit_record(&reader, event->area, cursor, rns_disk_decode_record,
					       &decode);
		if (!ret && decode.record->kind <= RNS_RECORD_TRUNCATE)
			ret = rns_overlap_record(files, decode.record, 0, true);
		rns_record_unload(decode.record);
		if (ret < 0)
			return ret;
		cond_resched();
	}
	return ret == -ENOENT ? 0 : ret;
}

static int rns_replay_overlap(struct rns_replay *replay)
{
	struct rns_area *area = rns_chain_area(replay->chain);
	const struct rns_persist_reader *reader = rns_persist_index_reader(replay->cold);
	u64 chain = rns_chain_id(replay->chain), directory = 0, position = 0, seal;
	struct rb_root files = RB_ROOT, selected = RB_ROOT;
	struct rns_turn turn;
	struct rns_event *event;
	struct rns_record *record;
	bool private, disk = false;
	size_t i;
	int ret;

	mutex_lock(&rns_cr_control);
	while (!(ret = rns_list_next(area, reader, replay->session ? &chain : NULL, &directory,
				     &position, &turn, &seal))) {
		if (seal > replay->boundary)
			continue;
		event = rns_list_resident(area, turn.event_id);
		private = !event;
		if (event) {
			/* Survivors are unselected: walk under control, pin for disk I/O. */
			ret = rns_overlap_resident(event, &files);
			if (ret)
				break;
			disk = event->disk;
			refcount_inc(&event->refs);
		}
		mutex_unlock(&rns_cr_control);
		if (private)
			event = rns_replay_cold_event(replay, turn.chain_id, turn.event_id);
		if (IS_ERR(event)) {
			ret = PTR_ERR(event);
		} else {
			if (private) {
				ret = rns_overlap_resident(event, &files);
				disk = event->disk;
			}
			if (!ret && disk)
				ret = rns_overlap_disk(replay, event, &files);
			if (private)
				rns_event_release(&event->release);
			else
				rns_cr_capture_unpin(event);
		}
		mutex_lock(&rns_cr_control);
		if (ret)
			break;
	}
	mutex_unlock(&rns_cr_control);
	if (ret != -ENOENT)
		goto out;
	ret = 0;
	for (i = 0; i < replay->count; i++) {
		record = rns_replay_peek(replay);
		if (IS_ERR(record)) {
			ret = PTR_ERR(record);
			break;
		}
		ret = rns_path_replay_check(&record->identity);
		if (ret)
			break;
		if (record->kind <= RNS_RECORD_TRUNCATE &&
		    rns_overlap_record(&files, record, 0, false)) {
			ret = rns_overlap_record(&selected, record, record->event->id, true);
			if (ret < 0)
				break;
			if (!ret && replay->overlap++ == U32_MAX) {
				ret = -EOVERFLOW;
				break;
			}
		}
		ret = rns_replay_next(replay);
		if (ret)
			break;
	}
	if (!ret && replay->heap_count)
		ret = -EBADMSG;
out:
	rns_overlap_free(&selected);
	rns_overlap_free(&files);
	return ret;
}

static struct rns_replay *
rns_replay_prepare(struct rns_chain *chain,
		   const struct rns_restore_selection *selection)
{
	struct rns_replay *replay = NULL;
	struct rns_event *event;
	struct rns_area *area;
	size_t count = 0, bytes = sizeof(*replay) + PAGE_SIZE, i;
	int ret;

	if (!chain || !selection || !selection->drained ||
	    selection->area != rns_chain_area(chain) ||
	    selection->chain_id != rns_chain_id(chain) ||
	    !rns_task_is_replayer() || !rns_cr_release_wq)
		return ERR_PTR(-EINVAL);
	area = rns_chain_area(chain);
	ret = rns_restore_gate_wait(area, selection->session ? chain : NULL,
				    ktime_get());
	if (ret)
		return ERR_PTR(ret);
	mutex_lock(&rns_cr_control);
	if (selection->target && (rns_event_unsafe(selection->target) ||
				  selection->target->discarding || selection->target->exports)) {
		ret = rns_event_unsafe(selection->target) ? -EIO : -EBUSY;
		goto unlock;
	}
	if (selection->cold_records > U32_MAX) {
		ret = -EOVERFLOW;
		goto unlock;
	}
	count = selection->cold_records;
	for (i = 0; i < selection->count; i++) {
		event = selection->events[i];
		if (event->area != area ||
		    (selection->session && event->chain_id != rns_chain_id(chain))) {
			ret = -ESTALE;
			goto unlock;
		}
		if (event->discarding || rns_event_unsafe(event) || event->exports) {
			ret = rns_event_unsafe(event) ? -EIO : -EBUSY;
			goto unlock;
		}
		/* Capture and verified loading count both resident and saved records. */
		if (event->stats.ops_captured > U32_MAX - count) {
			ret = -EOVERFLOW;
			goto unlock;
		}
		count += event->stats.ops_captured;
	}
	replay = rns_budget_kvzalloc(bytes, GFP_KERNEL);
	if (!replay) {
		ret = -ENOMEM;
		goto unlock;
	}
	replay->chain = chain;
	replay->count = count;
	replay->session = selection->session;
	replay->boundary = selection->boundary;
	replay->events = selection->events;
	replay->event_count = selection->count;
	replay->buffer = (void *)(replay + 1);
	replay->cold = selection->cold;
	mutex_unlock(&rns_cr_control);
	ret = rns_replay_streams_prepare(replay, selection->cold_count);
	if (!ret)
		ret = rns_replay_overlap(replay);
	if (!ret)
		ret = rns_replay_heap_reset(replay);
	if (!ret)
		return replay;
	rns_replay_put(replay);
	return ERR_PTR(ret);
unlock:
	mutex_unlock(&rns_cr_control);
	return ERR_PTR(ret);
}

/**
 * rns_replay_resolve - follow reconstructed directories without changing history
 * @area: caller-held history owner
 * @original: borrowed captured object, including its original mount view
 * @identity: empty output receiving an independently held current incarnation
 * @missing_directory: allow a missing directory only as a mkdir mapping source
 * Return: Zero or identity/view error; no pathname fallback or inode-number guess.
 */
static int rns_replay_resolve(struct rns_area *area,
			      const struct rns_file_identity *original,
			      struct rns_file_identity *identity,
			      bool missing_directory)
{
	struct rns_directory_rebind *entry;
	struct rns_file_identity disk = {};
	struct rns_log_index *index;
	const struct rns_file_identity *resolved = original;
	int ret = 0;

	if ((!original->inode && !original->object_id) || !original->path.mnt)
		return -ESTALE;
	if (!original->inode || S_ISDIR(original->inode->i_mode)) {
		index = rns_persist_index_area(area);
		if (IS_ERR(index))
			return PTR_ERR(index);
		if (index) {
			ret = rns_persist_directory_resolve(index, original, &disk);
			rns_persist_index_put(index);
			if (ret < 0)
				return ret;
			if (ret)
				resolved = &disk;
			ret = 0;
		}
	}
	mutex_lock(&rns_directory_lock);
	for (;;) {
		const struct rns_file_identity *previous = resolved;

		hash_for_each_possible(rns_directory_index, entry, index, resolved->ino)
			if (entry->area == area && rns_rebind_same(&entry->original, resolved)) {
				resolved = &entry->replacement;
				break;
			}
		if (resolved == previous)
			break;
	}
	if (missing_directory && !resolved->inode && !resolved->path.dentry &&
	    resolved->object_id && resolved->ino &&
	    resolved->path.mnt->mnt_sb == original->path.mnt->mnt_sb) {
		*identity = *resolved;
		identity->path.mnt = original->path.mnt;
		rns_path_file_hold(identity);
	} else if (!resolved->inode || !resolved->path.dentry ||
	    resolved->inode->i_ino != resolved->ino ||
	    resolved->inode->i_generation != resolved->generation ||
	    resolved->inode->i_sb != original->path.mnt->mnt_sb ||
	    (resolved != original &&
	     !is_subdir(resolved->path.dentry, original->path.mnt->mnt_root))) {
		ret = -ESTALE;
	} else {
		*identity = *resolved;
		identity->path.mnt = original->path.mnt;
		rns_path_file_hold(identity);
	}
	mutex_unlock(&rns_directory_lock);
	rns_path_file_put(&disk);
	return ret;
}

/**
 * rns_replay_identity - resolve a held native object before any VFS operation
 * @area: caller-held history owner
 * @original: borrowed original incarnation
 * @identity: empty owned output
 * Return: Zero or identity error; unresolved directories always fail.
 */
static int rns_replay_identity(struct rns_area *area,
			       const struct rns_file_identity *original,
			       struct rns_file_identity *identity)
{
	return rns_replay_resolve(area, original, identity, false);
}

/**
 * rns_replay_parent - hold the actual parent for a captured namespace slot
 * @area: caller-held history owner
 * @state: immutable original parent and child name
 * @parent: empty owned identity output
 * Return: Zero or native identity error; recheck liveness after taking its lock.
 */
static int rns_replay_parent(struct rns_area *area,
			     const struct rns_structural_state *state,
			     struct rns_file_identity *parent)
{
	struct rns_file_identity original = {
		.path = state->parent,
		.inode = state->parent_inode,
		.ino = state->parent_ino,
		.generation = state->parent_generation,
		.object_id = state->parent_object_id,
		.saved = state->parent_saved,
	};

	return rns_replay_identity(area, &original, parent);
}

/**
 * rns_replay_matches - check the looked-up slot against a held object incarnation
 * @child: native lookup reference under its parent lock
 * @identity: independently held expected object
 * Return: True only for the same inode, filesystem and incarnation.
 */
static bool rns_replay_matches(struct dentry *child,
			       const struct rns_file_identity *identity)
{
	return d_inode(child) == identity->inode && identity->inode &&
		child->d_sb == identity->path.mnt->mnt_sb &&
		identity->inode->i_ino == identity->ino &&
		identity->inode->i_generation == identity->generation;
}

/**
 * rns_replay_lookup - look up an original name under a verified live parent
 * @parent: held current directory, already locked as I_MUTEX_PARENT
 * @name: complete captured single component
 * Return: Owned lookup reference or native error.
 */
static struct dentry *rns_replay_lookup(const struct rns_file_identity *parent,
					const char *name)
{
	if (!rns_path_file_valid(parent) || !S_ISDIR(parent->inode->i_mode) ||
	    IS_DEADDIR(parent->inode))
		return ERR_PTR(-ESTALE);
	return lookup_one_len(name, parent->path.dentry, strlen(name));
}

/**
 * rns_replay_metadata - restore retained ownership, permissions and timestamps
 * @path: matched native child under its locked parent and mount write guard
 * @state: captured raw filesystem ownership and attributes
 * Return: Actual native setattr result; no recursive mount write protection.
 */
static int rns_replay_metadata(const struct path *path,
			       const struct rns_structural_state *state)
{
	struct inode *inode = d_inode(path->dentry);
	struct mnt_idmap *idmap = mnt_idmap(path->mnt);
	struct iattr attr = {
		.ia_valid = ATTR_UID | ATTR_GID | ATTR_MODE |
			ATTR_ATIME | ATTR_ATIME_SET | ATTR_MTIME | ATTR_MTIME_SET,
		.ia_mode = state->mode,
		.ia_atime = state->atime,
		.ia_mtime = state->mtime,
	};
	int ret;

	attr.ia_vfsuid = make_vfsuid(idmap, i_user_ns(inode), state->uid);
	attr.ia_vfsgid = make_vfsgid(idmap, i_user_ns(inode), state->gid);
	if (!vfsuid_valid(attr.ia_vfsuid) || !vfsgid_valid(attr.ia_vfsgid))
		return -EOVERFLOW;
	inode_lock_nested(inode, I_MUTEX_CHILD);
	if (S_ISLNK(inode->i_mode)) {
		/* The preserved inode retains mode; VFS rejects symlink chmod. */
		attr.ia_valid &= ~ATTR_MODE;
		ret = inode->i_mode == state->mode ? 0 : -ESTALE;
	} else {
		ret = 0;
	}
	if (!ret)
		ret = notify_change(idmap, path->dentry, &attr, NULL);
	inode_unlock(inode);
	return ret;
}

/**
 * rns_replay_remove - undo a confirmed creation
 * @area: caller-held history owner
 * @state: original destination slot
 * @original: captured object, resolved through directory reconstruction
 * Return: Native removal result; a missing or occupied foreign slot is an error.
 */
static int rns_replay_remove(struct rns_area *area,
			     const struct rns_structural_state *state,
			     const struct rns_file_identity *original)
{
	struct rns_file_identity parent = {}, object = {};
	struct dentry *child;
	int ret;

	ret = rns_replay_parent(area, state, &parent);
	if (!ret && original->inode && !original->path.dentry && original->path.mnt) {
		/* A missing native inode must be verified by the locked lookup below. */
		object = *original;
		mntget(object.path.mnt);
		ihold(object.inode);
	} else if (!ret) {
		ret = rns_replay_identity(area, original, &object);
	}
	if (ret)
		goto put;
	ret = mnt_want_write(parent.path.mnt);
	if (ret)
		goto put;
	inode_lock_nested(parent.inode, I_MUTEX_PARENT);
	child = rns_replay_lookup(&parent, state->name);
	ret = PTR_ERR_OR_ZERO(child);
	if (!IS_ERR(child)) {
		if (!rns_replay_matches(child, &object))
			ret = d_is_negative(child) ? -ENOENT : -ESTALE;
		else if (S_ISDIR(object.inode->i_mode))
			ret = vfs_rmdir(mnt_idmap(parent.path.mnt), parent.inode, child);
		else
			ret = vfs_unlink(mnt_idmap(parent.path.mnt), parent.inode, child, NULL);
		dput(child);
	}
	inode_unlock(parent.inode);
	mnt_drop_write(parent.path.mnt);
put:
	rns_path_file_put(&object);
	rns_path_file_put(&parent);
	return ret;
}

/**
 * rns_replay_recreate - continue a deleted slot's link/mkdir and metadata steps
 * @area: caller-held history owner
 * @item: preallocated progress and optional unpublished directory mapping
 * @state: captured slot and attributes
 * @original: original removed object
 * @base: this operation's first slot-reconstruction stage
 * Return: Zero after both steps; errors preserve confirmed progress and backup.
 */
static int rns_replay_recreate(struct rns_area *area, struct rns_replay_item *item,
			       const struct rns_structural_state *state,
			       const struct rns_file_identity *original,
			       unsigned int base)
{
	struct rns_file_identity parent = {}, object = {};
	struct rns_trash_ref *trash = item->record->trash;
	struct rns_directory_rebind *rebind = item->rebind;
	struct path path;
	struct dentry *child;
	bool directory = S_ISDIR(state->mode);
	int ret;

	if (item->stage > base + 1)
		return 0;
	ret = rns_replay_parent(area, state, &parent);
	if (!ret)
		ret = rns_replay_resolve(area, original, &object,
					 directory && item->stage == base);
	if (ret)
		goto put;
	if (item->stage == base && directory && !rebind) {
		ret = -EINVAL;
		goto put;
	}
	if (!directory && (!trash || trash->inode != object.inode ||
			   trash->ino != object.ino || trash->generation != object.generation ||
			   trash->backup.mnt != parent.path.mnt ||
			   d_inode(trash->backup.dentry) != object.inode)) {
		ret = -ESTALE;
		goto put;
	}
	ret = mnt_want_write(parent.path.mnt);
	if (ret)
		goto put;
	inode_lock_nested(parent.inode, I_MUTEX_PARENT);
	child = rns_replay_lookup(&parent, state->name);
	ret = PTR_ERR_OR_ZERO(child);
	if (IS_ERR(child))
		goto unlock;
	path = (struct path) { .mnt = parent.path.mnt, .dentry = child };
	if (item->stage == base && !item->recreate_done) {
		if (d_is_positive(child)) {
			ret = -EEXIST;
			goto put_child;
		}
		ret = directory ? vfs_mkdir(mnt_idmap(path.mnt), parent.inode,
					    child, state->mode) :
			vfs_link(trash->backup.dentry, mnt_idmap(path.mnt),
				 parent.inode, child, NULL);
		if (ret)
			goto put_child;
		/* CONTINUE must resolve this effect, not issue mkdir/link again. */
		item->recreate_done = true;
	}
	/* Some filesystems drop the target dentry after a successful operation. */
	if (item->stage == base && !d_inode(child)) {
		d_drop(child);
		dput(child);
		child = rns_replay_lookup(&parent, state->name);
		ret = PTR_ERR_OR_ZERO(child);
		if (IS_ERR(child))
			goto unlock;
		path = (struct path) { .mnt = parent.path.mnt, .dentry = child };
	}
	if (item->stage == base) {
		struct inode *inode = d_inode(child);

		if (!inode || (directory ? !S_ISDIR(inode->i_mode) :
			       !rns_replay_matches(child, &object))) {
			ret = -ESTALE;
			goto put_child;
		}
		item->recreated = (struct rns_file_identity) {
			.path = path,
			.inode = inode,
			.ino = inode->i_ino,
			.generation = inode->i_generation,
		};
		path_get(&item->recreated.path);
		ihold(item->recreated.inode);
		if (directory) {
			rebind->original = object;
			object = (struct rns_file_identity) {};
			rebind->replacement = item->recreated;
			path_get(&rebind->replacement.path);
			ihold(rebind->replacement.inode);
			mutex_lock(&rns_directory_lock);
			list_add_tail(&rebind->node, &rns_directory_rebinds);
			hash_add(rns_directory_index, &rebind->index, rebind->original.ino);
			mutex_unlock(&rns_directory_lock);
			item->rebind = NULL;
		}
		item->recreate_done = false;
		item->stage = base + 1;
	}
	if (!rns_replay_matches(child, &item->recreated)) {
		ret = -ESTALE;
		goto put_child;
	}
	ret = rns_replay_metadata(&path, state);
	if (!ret)
		item->stage = base + 2;
put_child:
	dput(child);
unlock:
	inode_unlock(parent.inode);
	mnt_drop_write(parent.path.mnt);
put:
	rns_path_file_put(&object);
	rns_path_file_put(&parent);
	return ret;
}

/**
 * rns_replay_path - hold a live path for the exact file identity
 * @identity: original held object; its inode pins the expected incarnation
 * @path: empty output receiving a held current alias
 * Return: Zero or identity/alias error; never looks up a name or another inode.
 */
static int rns_replay_path(const struct rns_file_identity *identity, struct path *path)
{
	struct dentry *alias;
	struct rns_file_identity resolved;

	if (!rns_path_file_valid(identity) || !S_ISREG(identity->inode->i_mode))
		return -ESTALE;
	alias = d_find_alias(identity->inode);
	if (!alias)
		return -ENOENT;
	*path = (struct path) {
		.mnt = mntget(identity->path.mnt),
		.dentry = alias,
	};
	resolved = *identity;
	resolved.path = *path;
	if (!rns_path_file_valid(&resolved)) {
		path_put(path);
		return -ESTALE;
	}
	return 0;
}

/**
 * rns_replay_times - restore captured access/modification times on the same inode
 * @identity: held exact file object
 * @path: held current path to that object
 * @atime: original access time
 * @mtime: original modification time
 * Return: Actual mount/identity/native setattr error, or zero.
 */
static int rns_replay_times(const struct rns_file_identity *identity,
			    const struct path *path,
			    struct timespec64 atime, struct timespec64 mtime)
{
	struct rns_file_identity resolved;
	struct iattr attr = {
		.ia_valid = ATTR_ATIME | ATTR_ATIME_SET | ATTR_MTIME | ATTR_MTIME_SET,
		.ia_atime = atime,
		.ia_mtime = mtime,
	};
	int ret;

	ret = mnt_want_write(path->mnt);
	if (ret)
		return ret;
	inode_lock(identity->inode);
	resolved = *identity;
	resolved.path = *path;
	ret = rns_path_file_valid(&resolved) ?
		notify_change(mnt_idmap(path->mnt), path->dentry, &attr, NULL) : -ESTALE;
	inode_unlock(identity->inode);
	mnt_drop_write(path->mnt);
	return ret;
}

/**
 * rns_replay_parent_times - finish the directory metadata side of an inverse
 * @area: held history owner with reconstruction mappings
 * @state: original parent identity and pre-operation timestamps
 * Return: Native error or zero; legacy histories have no parent timestamp proof.
 */
static int rns_replay_parent_times(struct rns_area *area,
				   const struct rns_structural_state *state)
{
	struct rns_file_identity parent = {};
	int ret;

	if (!state->parent_times_valid)
		return 0;
	ret = rns_replay_parent(area, state, &parent);
	if (!ret)
		ret = rns_replay_times(&parent, &parent.path,
				       state->parent_atime, state->parent_mtime);
	rns_path_file_put(&parent);
	return ret;
}

/**
 * rns_replay_move - return a source to its original slot
 * @area: caller-held history owner
 * @record: captured rename with both original slots and actual object identities
 * Return: Native move result; no unrelated positive destination is replaced.
 */
static int rns_replay_move(struct rns_area *area, struct rns_record *record)
{
	struct rns_rename_state *state = &record->rename;
	struct rns_file_identity from = {}, to = {}, source = {};
	struct dentry *old, *new, *trap;
	struct renamedata rd;
	int ret;

	ret = rns_replay_parent(area, &state->target, &from);
	if (!ret)
		ret = rns_replay_parent(area, &state->source, &to);
	if (!ret)
		ret = rns_replay_identity(area, &record->identity, &source);
	if (ret)
		goto put;
	if (from.path.mnt != to.path.mnt) {
		ret = -EXDEV;
		goto put;
	}
	ret = mnt_want_write(from.path.mnt);
	if (ret)
		goto put;
	trap = lock_rename(to.path.dentry, from.path.dentry);
	old = rns_replay_lookup(&from, state->target.name);
	ret = PTR_ERR_OR_ZERO(old);
	if (IS_ERR(old))
		goto unlock;
	new = rns_replay_lookup(&to, state->source.name);
	ret = PTR_ERR_OR_ZERO(new);
	if (IS_ERR(new))
		goto put_old;
	if (old == trap || new == trap) {
		ret = -EINVAL;
		goto put_new;
	}
	if (!rns_replay_matches(old, &source)) {
		ret = d_is_negative(old) ? -ENOENT : -ESTALE;
		goto put_new;
	}
	if (d_is_positive(new)) {
		ret = -EEXIST;
		goto put_new;
	}
	rd = (struct renamedata) {
		.old_mnt_idmap = mnt_idmap(from.path.mnt),
		.old_dir = from.inode,
		.old_dentry = old,
		.new_mnt_idmap = mnt_idmap(to.path.mnt),
		.new_dir = to.inode,
		.new_dentry = new,
	};
	ret = vfs_rename(&rd);
put_new:
	dput(new);
put_old:
	dput(old);
unlock:
	unlock_rename(to.path.dentry, from.path.dentry);
	mnt_drop_write(from.path.mnt);
put:
	rns_path_file_put(&source);
	rns_path_file_put(&to);
	rns_path_file_put(&from);
	return ret;
}

/**
 * rns_replay_rename - continue move, replacement and metadata
 * @area: caller-held history owner
 * @item: immutable rename material and retained progress
 * Return: Zero only when all required steps complete, otherwise actual errno.
 */
static int rns_replay_rename(struct rns_area *area, struct rns_replay_item *item)
{
	struct rns_record *record = item->record;
	struct rns_rename_state *state = &record->rename;
	struct rns_file_identity identity = {};
	int ret;

	if (!item->stage) {
		ret = rns_replay_move(area, record);
		if (ret)
			return ret;
		item->stage = 1;
	}
	if (item->stage == 1 || item->stage == 2) {
		if (state->identity.inode || state->identity.object_id) {
			ret = rns_replay_recreate(area, item, &state->target,
						  &state->identity, 1);
		} else {
			ret = 0;
		}
		if (ret)
			return ret;
		item->stage = 3;
	}
	if (item->stage < 3 || item->stage > 5)
		return -EINVAL;
	if (item->stage == 3) {
		ret = rns_replay_identity(area, &record->identity, &identity);
		if (!ret)
			ret = rns_replay_times(&identity, &identity.path,
					       state->source.atime, state->source.mtime);
		rns_path_file_put(&identity);
		if (ret)
			return ret;
		item->stage = 4;
	}
	if (item->stage == 4) {
		ret = rns_replay_parent_times(area, &state->source);
		if (ret)
			return ret;
		item->stage = 5;
	}
	ret = rns_replay_parent_times(area, &state->target);
	if (!ret)
		item->stage = UINT_MAX;
	return ret;
}

/**
 * rns_replay_namespace - dispatch a retained namespace inverse operation
 * @area: caller-held history owner
 * @item: current immutable record and its preallocated progress
 * Return: Zero only for complete undo; unsupported kinds and errors propagate.
 */
static int rns_replay_namespace(struct rns_area *area, struct rns_replay_item *item)
{
	struct rns_record *record = item->record;
	int ret;

	if (item->stage == UINT_MAX)
		return 0;
	switch (record->kind) {
	case RNS_RECORD_CREATE:
		if (item->stage > 1)
			return -EINVAL;
		ret = item->stage ? 0 :
			rns_replay_remove(area, &record->structure, &record->identity);
		if (!ret)
			item->stage = 1;
		break;
	case RNS_RECORD_RMDIR:
	case RNS_RECORD_UNLINK:
		ret = rns_replay_recreate(area, item, &record->structure,
					  &record->identity, 0);
		break;
	case RNS_RECORD_RENAME:
		return rns_replay_rename(area, item);
	default:
		return -EOPNOTSUPP;
	}
	if (!ret)
		ret = rns_replay_parent_times(area, &record->structure);
	if (!ret)
		item->stage = UINT_MAX;
	return ret;
}

/**
 * rns_replay_chunk - write one verified chunk and confirm its actual progress
 * @item: exclusively executing inverse record
 * @file: opened original native object
 * @data: immutable verified old bytes
 * @length: requested byte count
 * Return: Zero for a full write, or errno with only confirmed bytes advanced.
 */
static int rns_replay_chunk(struct rns_replay_item *item, struct file *file,
			    const void *data, size_t length)
{
	struct rns_preimage *image = rns_record_image(item->record);
	loff_t position = image->position + item->written;
	ssize_t written;

	written = kernel_write(file, data, length, &position);
	if (written < 0)
		return written;
	if (written > length || position != image->position + item->written + written) {
		item->uncertain = true;
		return -EUCLEAN;
	}
	item->written += written;
	return written == length ? 0 : -EIO;
}

/**
 * rns_replay_stored - read and restore a stored before-image through one page
 * @item: exclusively executing inverse record with a confirmed storage reference
 * @file: opened original native object
 * @buffer: plan-owned PAGE_SIZE scratch buffer
 * Return: Zero for complete bytes, or exact read/write errno with progress retained.
 */
static int rns_replay_stored(struct rns_replay_item *item, struct file *file,
			     u8 *buffer)
{
	struct rns_preimage *image = rns_record_image(item->record);
	size_t length;
	int ret;

	while (item->written < image->length) {
		length = min_t(u64, PAGE_SIZE, image->length - item->written);
		ret = rns_log_read(item->record->stored, item->written, buffer, length);
		if (ret)
			return ret;
		ret = rns_replay_chunk(item, file, buffer, length);
		if (ret)
			return ret;
		cond_resched();
	}
	return 0;
}

/**
 * rns_replay_bytes - continue independent old bytes, file length and time steps
 * @item: initialized owned progress and pinned immutable material
 * @buffer: one preallocated PAGE_SIZE buffer for stored preimages
 * Return: Zero only after all three steps, or actual error with progress retained.
 */
static int rns_replay_bytes(struct rns_replay_item *item, u8 *buffer)
{
	struct rns_record *record = item->record;
	struct rns_preimage *image = rns_record_image(record);
	struct rns_preimage_block *block;
	struct path path;
	struct file *file;
	struct timespec64 atime, mtime;
	u64 skipped;
	int ret = 0;

	if (item->stage == UINT_MAX)
		return 0;
	if (item->stage > 2)
		return -EINVAL;
	if (item->uncertain)
		return -EUCLEAN;
	if (!image || image->old_size < 0 || image->position < 0 ||
	    image->length > MAX_LFS_FILESIZE - image->position ||
	    item->written > image->length)
		return -EINVAL;
	if ((!record->stored || image->allocated) &&
	    !rns_image_valid(image, image->length))
		return -EINVAL;
	ret = rns_replay_path(&record->identity, &path);
	if (ret)
		return ret;
	ret = inode_permission(mnt_idmap(path.mnt),
			       record->identity.inode, MAY_WRITE);
	if (ret)
		goto put_path;
	if (!item->stage) {
		file = dentry_open(&path, O_WRONLY | O_LARGEFILE, current_cred());
		if (IS_ERR(file)) {
			ret = PTR_ERR(file);
			goto put_path;
		}
		if (record->stored && !image->allocated) {
			ret = rns_replay_stored(item, file, buffer);
			goto close;
		}
		skipped = item->written;
		list_for_each_entry(block, &image->blocks, node) {
			if (skipped >= block->length) {
				skipped -= block->length;
				continue;
			}
			ret = rns_replay_chunk(item, file, block->data + skipped,
					       block->length - skipped);
			if (ret)
				break;
			skipped = 0;
			cond_resched();
		}
close:
		fput(file);
		if (ret)
			goto put_path;
		item->stage = 1;
	}
	if (item->stage == 1) {
		if (i_size_read(record->identity.inode) != image->old_size)
			ret = vfs_truncate(&path, image->old_size);
		if (ret)
			goto put_path;
		item->stage = 2;
	}
	atime = record->kind == RNS_RECORD_TRUNCATE ?
		record->truncate.atime : record->capture.atime;
	mtime = record->kind == RNS_RECORD_TRUNCATE ?
		record->truncate.mtime : record->capture.mtime;
	if (item->stage == 2) {
		ret = rns_replay_times(&record->identity, &path, atime, mtime);
		if (!ret)
			item->stage = UINT_MAX;
	}

put_path:
	path_put(&path);
	return ret;
}

static int rns_replay_run(struct rns_replay *replay, u32 *remaining)
{
	struct rns_native_write native;
	int ret;

	ret = 0;
	rns_capture_internal_enter(&native);
	while (replay->cursor < replay->count) {
		struct rns_record *record = rns_replay_peek(replay);
		struct rns_replay_item *item = &replay->item;

		if (IS_ERR(record)) {
			ret = PTR_ERR(record);
			break;
		}
		ret = rns_replay_current(replay, record);
		if (ret)
			break;
		switch (item->record->kind) {
		case RNS_RECORD_WRITE:
		case RNS_RECORD_RANGE:
		case RNS_RECORD_FALLOCATE:
		case RNS_RECORD_TRUNCATE:
			ret = rns_replay_bytes(item, replay->buffer);
			break;
		default:
			ret = rns_replay_namespace(rns_chain_area(replay->chain), item);
		}
		if (ret)
			break;
		ret = rns_replay_next(replay);
		if (ret)
			break;
		replay->cursor++;
		rns_path_file_put(&item->recreated);
		rns_directory_rebind_free(item->rebind);
		*item = (struct rns_replay_item) {};
		cond_resched();
	}
	rns_capture_internal_leave(&native);
	*remaining = replay->count - replay->cursor;
	return ret;
}

/**
 * rns_restore_request_free - release detached request ownership without thawing
 * @request: exclusively owned request, absent from the registry
 * Context: Sleepable, outside history control, before M2 teardown.
 */
static void rns_restore_request_free(struct rns_restore_request *request)
{
	size_t i;

	rns_replay_put(request->replay);
	rns_persist_restore_free(request->storage);
	rns_tcc_kill_put(request->kill);
	rns_budget_kvfree(request->affected);
	rns_restore_selection_put(request->selection);
	if (request->next)
		for (i = 0; i < request->chain_count; i++)
			rns_cr_capture_unpin(request->next[i]);
	rns_budget_kvfree(request->next);
	rns_tcc_snapshot_put(request->chains, request->chain_count);
	rns_budget_kvfree(request->chains);
	rns_chain_put(request->chain);
	rns_budget_kvfree(request);
	module_put(THIS_MODULE);
}

/**
 * rns_restore_request_owns - mark the selected public events under control
 * @request: exclusively executing request with its complete current selection
 * @owner: request to publish, or NULL when releasing its pins
 */
static void rns_restore_request_owns(struct rns_restore_request *request,
				     struct rns_restore_request *owner)
{
	unsigned long flags;
	size_t i;

	for (i = 0; i < request->selection->count; i++) {
		spin_lock_irqsave(&rns_cr_lock, flags);
		request->selection->events[i]->request = owner;
		spin_unlock_irqrestore(&rns_cr_lock, flags);
	}
	rns_area_history_changed(rns_chain_area(request->chain));
}

/**
 * rns_restore_routes_check - reject moved resident sources before publication
 * @selection: pinned selection protected from removal by history control
 * Context: Sleepable with history control held. Check a fixed resident prefix;
 * replay preparation checks the complete drained merge again, including disk.
 * Return: Zero or the first route error, without changing public history.
 */
static int rns_restore_routes_check(struct rns_restore_selection *selection)
{
	struct rns_file_identity identity;
	struct rns_record *record;
	struct list_head *last;
	unsigned long flags;
	size_t i;
	int ret = 0;

	for (i = 0; i < selection->count; i++) {
		spin_lock_irqsave(&rns_cr_lock, flags);
		last = selection->events[i]->records.prev;
		list_for_each_entry(record, &selection->events[i]->records, node) {
			identity = record->identity;
			rns_path_file_hold(&identity);
			spin_unlock_irqrestore(&rns_cr_lock, flags);
			ret = rns_path_replay_check(&identity);
			rns_path_file_put(&identity);
			spin_lock_irqsave(&rns_cr_lock, flags);
			if (ret || &record->node == last)
				break;
		}
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		if (ret)
			break;
	}
	return ret;
}

/**
 * rns_restore_request_new - fix identity and boundary before closing admission
 * @chain: original held published instance
 * @input: validated immutable selector and nonzero request ID
 * Context: History control held; caller has excluded conflicting requests.
 * Return: Indexed, locked request or errno, with no signals or file effects.
 */
static struct rns_restore_request *
rns_restore_request_new(struct rns_chain *chain, const struct rns_restore *input)
{
	struct rns_restore_request *request;
	struct rns_restore_selection *selection;
	struct rns_history *history = rns_history_find(chain);
	struct rns_event *target;
	struct rns_chain *held;
	unsigned long flags;
	u64 boundary, operations = 0;
	size_t i;
	int ret;

	/* Pair request publication and freeze against M2's deletion reservation. */
	ret = rns_gate_enter(chain);
	if (ret)
		return ERR_PTR(ret == -EAGAIN ? -EBUSY : ret);
	if (!history || history->requests == U32_MAX) {
		ret = history ? -EOVERFLOW : -ENOENT;
		goto exit_gate;
	}
	ret = rns_restore_boundary(chain, input, &target, &boundary);
	if (ret)
		goto exit_gate;
	selection = rns_restore_collect(chain, input->flags & RNS_RESTORE_SESSION_ONLY, boundary,
					target);
	if (IS_ERR(selection)) {
		ret = PTR_ERR(selection);
		goto exit_gate;
	}
	ret = rns_restore_routes_check(selection);
	if (ret)
		goto put;
	operations = selection->cold_records;
	if (operations > U32_MAX) {
		ret = -EOVERFLOW;
		goto put;
	}
	for (i = 0; i < selection->count; i++) {
		spin_lock_irqsave(&rns_cr_lock, flags);
		ret = check_add_overflow(operations,
					 selection->events[i]->stats.ops_captured, &operations) ||
			operations > U32_MAX ? -EOVERFLOW : 0;
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		if (ret)
			goto put;
	}
	held = rns_tcc_chain_in_area(rns_chain_area(chain), rns_chain_id(chain));
	if (held != chain) {
		rns_chain_put(held);
		ret = -ESTALE;
		goto put;
	}
	request = rns_budget_kvzalloc(sizeof(*request), GFP_KERNEL);
	if (!request) {
		ret = -ENOMEM;
		goto put_chain;
	}
	__module_get(THIS_MODULE);
	mutex_init(&request->execute);
	INIT_LIST_HEAD(&request->discard_node);
	mutex_lock(&request->execute);
	request->chain = held;
	request->input = (struct rns_restore) {
		.area_id = input->area_id,
		.chain_id = input->chain_id,
		.request_id = { input->request_id[0], input->request_id[1] },
		.target_kind = input->target_kind,
		.target_event_id = input->target_event_id,
		.turns_back = input->turns_back,
		.flags = input->flags,
	};
	request->selection = selection;
	request->result.valid = true;
	request->result.phase = RNS_RESTORE_DRAIN;
	request->result.unrestored_count = operations;
	spin_lock_irqsave(&rns_cr_lock, flags);
	history->requests++;
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	list_add_tail(&request->node, &rns_restore_requests);
	rns_restore_request_owns(request, request);
	if (selection->session)
		rns_chain_freeze(chain);
	else
		rns_area_freeze(rns_chain_area(chain));
	rns_gate_exit(chain);
	return request;
put_chain:
	rns_chain_put(held);
put:
	rns_restore_selection_put(selection);
exit_gate:
	rns_gate_exit(chain);
	return ERR_PTR(ret);
}

/**
 * rns_restore_request_snapshot - own the frozen scope's complete chain array
 * @request: exclusively executing request, before the first signal
 * Return: Zero with a stable array, or errno without retaining a partial view.
 */
static int rns_restore_request_snapshot(struct rns_restore_request *request)
{
	struct rns_area *area = rns_chain_area(request->chain);
	struct rns_chain_count count;
	struct rns_chain **chains;
	size_t capacity, bytes;
	int ret;

	ret = rns_tcc_area_fill_chains(area, NULL, 0, &count);
	if (ret && ret != -ENOSPC)
		return ret;
	capacity = request->selection->session ? 1 : count.total;
	if (check_mul_overflow(capacity, sizeof(*chains), &bytes))
		return -EOVERFLOW;
	chains = rns_budget_kvzalloc(bytes, GFP_KERNEL);
	if (!chains)
		return -ENOMEM;
	if (request->selection->session) {
		chains[0] = rns_tcc_chain_in_area(area, rns_chain_id(request->chain));
		count.filled = chains[0] ? 1 : 0;
		ret = chains[0] == request->chain ? 0 : -ESTALE;
	} else {
		ret = rns_tcc_area_fill_chains(area, chains, capacity, &count);
	}
	if (ret) {
		rns_tcc_snapshot_put(chains, count.filled);
		goto free;
	}
	request->chains = chains;
	request->chain_count = count.filled;
	return 0;
free:
	rns_budget_kvfree(chains);
	return ret;
}

/**
 * rns_restore_request_heads - prepare new OPEN resources before file effects
 * @request: exclusively executing request with its fixed selected scope
 * @identify: assign opening order only after existing producers have drained
 * Context: History control held; allocation-only preparation may precede drain.
 * Return: Zero with all required resources, or errno; partial preparation held.
 */
static int rns_restore_request_heads(struct rns_restore_request *request, bool identify)
{
	struct rns_history *history;
	struct rns_event *event;
	unsigned long flags;
	size_t i, bytes;
	int ret;

	if (!request->next) {
		if (check_mul_overflow(request->chain_count,
				       sizeof(*request->next), &bytes))
			return -EOVERFLOW;
		request->next = rns_budget_kvzalloc(bytes, GFP_KERNEL);
		if (!request->next)
			return -ENOMEM;
	}
	for (i = 0; i < request->chain_count; i++) {
		struct rns_chain *chain = request->chains[i];

		if (request->selection->session && chain != request->chain)
			continue;
		event = request->next[i];
		if (!event) {
			history = rns_history_find(chain);
			if (!history || rns_chain_retired(chain))
				continue;
			event = rns_event_alloc(chain, rns_area_policy(rns_chain_area(chain)));
			if (IS_ERR(event))
				return PTR_ERR(event);
			request->next[i] = event;
		}
		if (!identify || event->id)
			continue;
		spin_lock_irqsave(&rns_cr_lock, flags);
		ret = rns_event_highwater == U64_MAX ||
			rns_order_highwater == U64_MAX ? -EOVERFLOW : 0;
		if (!ret) {
			event->id = ++rns_event_highwater;
			event->start_order = ++rns_order_highwater;
		}
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		if (ret) {
			return ret;
		}
	}
	return 0;
}

static int rns_restore_request_report(struct rns_restore_request *request,
				      size_t offset, struct rns_task_entry *out,
				      size_t capacity, size_t *filled, size_t *total);

/**
 * rns_restore_commit_member - export one held original identity without locking
 * @context: exclusively executing request under history control
 * @index: original ordinal
 * @identity: required output
 * Return: One for a member, zero at end, or errno.
 */
static int rns_restore_commit_member(void *context, u64 index, u64 *identity)
{
	struct rns_restore_request *request = context;

	*identity = 0;
	if (index >= request->selection->count)
		return 0;
	*identity = request->selection->events[index]->id;
	return 1;
}

/**
 * rns_restore_commit_chain - export an original chain baseline for first storage
 * @context: exclusively executing request under history control
 * @index: original termination-scope ordinal
 * @identity: required original chain ID output
 * @baseline: required original history boundary output
 * Return: One for a row, zero at end, or errno without creating history.
 */
static int rns_restore_commit_chain(void *context, u64 index, u64 *identity,
				    u64 *baseline)
{
	struct rns_restore_request *request = context;
	struct rns_history *history;

	*identity = 0;
	*baseline = 0;
	if (index >= request->chain_count)
		return 0;
	history = rns_history_find(request->chains[index]);
	if (!history)
		return -ESTALE;
	*identity = rns_chain_id(request->chains[index]);
	*baseline = history->baseline;
	return 1;
}

/**
 * rns_restore_commit_killed - export one final termination observation
 * @context: exclusively executing request with completed termination
 * @index: original observation ordinal
 * @view: required cleared output
 * @pid: required owned native PID output, NULL unless one row is returned
 * Return: One for an observation, zero at end, or errno.
 */
static int rns_restore_commit_killed(void *context, u64 index,
				     struct rns_catalog_killed *view, struct pid **pid)
{
	struct rns_restore_request *request = context;
	struct rns_task_entry row = {};
	size_t filled, total;
	int ret;

	*view = (struct rns_catalog_killed) {};
	*pid = NULL;
	ret = rns_restore_request_report(request, index, &row, 1, &filled, &total);
	if (ret || !filled)
		return ret;
	*pid = rns_tcc_kill_report_pid(request->kill, index);
	if (!*pid)
		return -ESTALE;
	view->event_id = row.event_id;
	memcpy(view->comm, row.comm, sizeof(view->comm));
	return 1;
}

/**
 * rns_restore_request_commit - consume only after persistent confirmation
 * @request: exclusively executing request with every inverse completed
 * Return: Zero after atomic history replacement, or errno with history retained.
 */
static int rns_restore_request_commit(struct rns_restore_request *request)
{
	struct rns_area *area = rns_chain_area(request->chain);
	struct rns_catalog_request saved = {
		.input = request->input, .result = request->result,
		.survivor = request->selection->survivor,
		.boundary = request->selection->boundary,
		.chain_count = request->chain_count,
		.commit_generation = request->commit_generation,
	};
	struct rns_log_completion completion = {
		.saved = &saved, .context = request,
		.member = rns_restore_commit_member, .killed = rns_restore_commit_killed,
		.chain = rns_restore_commit_chain,
		.confirmed_generation = &request->commit_generation,
	};
	struct rns_history *history;
	struct rns_event *event;
	unsigned long flags;
	size_t i, filled, total;
	int ret;

	mutex_lock(&rns_cr_control);
	ret = rns_restore_request_report(request, 0, NULL, 0, &filled, &total);
	if (ret)
		goto out;
	saved.result.phase = RNS_RESTORE_DONE;
	saved.result.error = 0;
	saved.result.event_id = saved.survivor;
	saved.result.killed_count = total;
	spin_lock_irqsave(&rns_cr_lock, flags);
	completion.event_highwater = rns_event_highwater;
	completion.order_highwater = rns_order_highwater;
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	ret = rns_log_restore_commit(area, &request->input, request->selection,
				     &completion, request->storage);
	if (ret)
		goto out;
	for (i = 0; i < request->selection->count; i++) {
		event = request->selection->events[i];
		spin_lock_irqsave(&rns_cr_lock, flags);
		event->discarding = true;
		event->request = NULL;
		list_del_init(&event->node);
		hlist_del_init(&event->identity_index);
		list_del_init(&event->sealed_node);
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		cond_resched();
	}
	for (i = 0; i < request->chain_count; i++) {
		event = request->next[i];
		if (!event)
			continue;
		history = rns_history_find(request->chains[i]);
		spin_lock_irqsave(&rns_cr_lock, flags);
		event->stats.started_ns = ktime_get_real_ns();
		list_add_tail(&event->node, &history->events);
		hash_add(rns_events, &event->identity_index, event->id);
		history->open = event;
		request->next[i] = NULL;
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		cond_resched();
	}
	for (i = 0; i < request->selection->count; i++)
		rns_cr_capture_unpin(request->selection->events[i]);
	request->result.event_id = request->selection->survivor;
	request->result.phase = RNS_RESTORE_DONE;
	rns_area_history_changed(area);
out:
	mutex_unlock(&rns_cr_control);
	return ret;
}

static void rns_restore_mark_chain(struct rns_restore_request *request, u64 chain_id)
{
	size_t i;

	for (i = 0; i < request->chain_count; i++)
		if (rns_chain_id(request->chains[i]) == chain_id) {
			request->affected[i] = true;
			break;
		}
}

/* The complete frozen scope is retained; only signal targets are narrowed. */
static int rns_restore_select_tasks(struct rns_restore_request *request,
				    const struct rns_restore_selection *selection)
{
	const struct rns_persist_reader *reader;
	struct rns_manifest_event saved;
	struct rns_event_cursor cursor = {};
	struct rns_event *event;
	unsigned long flags;
	size_t i;
	bool captured;
	int ret;

	rns_restore_mark_chain(request, selection->chain_id);
	for (i = 0; i < selection->count; i++) {
		event = selection->events[i];
		spin_lock_irqsave(&rns_cr_lock, flags);
		captured = event->stats.ops_captured != 0;
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		if (event->seal_order || captured ||
		    rns_tcc_kill_has_event(request->kill, event->chain_id, event->id))
			rns_restore_mark_chain(request, event->chain_id);
		cond_resched();
	}
	reader = rns_persist_index_reader(selection->cold);
	if (reader) {
		while (!(ret = rns_persist_event_next(reader, NULL, &cursor, &saved))) {
			if (rns_cold_member(&saved.event, selection->boundary, false,
					    selection->chain_id, selection->events,
					    selection->count))
				rns_restore_mark_chain(request, saved.event.chain_id);
			cond_resched();
		}
		if (ret != -ENOENT)
			return ret;
	}
	return rns_tcc_kill_select(request->kill, request->affected, request->chain_count);
}

/**
 * rns_restore_request_prepare - acquire control resources before the first effect
 * @request: exclusively executing registered request with its scope frozen
 * Return: Zero with complete preparation, or errno without signals/file effects.
 */
static int rns_restore_request_prepare(struct rns_restore_request *request)
{
	struct rns_area *area = rns_chain_area(request->chain);
	struct rns_chain *scope = request->selection->session ? request->chain : NULL;
	struct rns_kill_plan *kill;
	int ret;

	if (!request->chains) {
		ret = rns_restore_request_snapshot(request);
		if (ret)
			return ret;
	}
	if (!request->kill) {
		kill = rns_tcc_kill_prepare(area, scope, request->chains,
					    request->chain_count);
		if (IS_ERR(kill)) {
			/* No signal was submitted; allow a complete fresh membership view. */
			rns_tcc_snapshot_put(request->chains, request->chain_count);
			rns_budget_kvfree(request->chains);
			request->chains = NULL;
			request->chain_count = 0;
			return PTR_ERR(kill);
		}
		request->kill = kill;
	}
	if (!scope) {
		if (!request->affected) {
			request->affected =
				rns_budget_kvzalloc(array_size(request->chain_count,
							       sizeof(*request->affected)),
						    GFP_KERNEL);
			if (!request->affected)
				return -ENOMEM;
		}
		ret = rns_restore_select_tasks(request, request->selection);
		if (ret)
			return ret;
	}
	if (!request->storage) {
		request->storage =
			rns_persist_restore_prepare(request->selection, request->chain_count,
						    rns_tcc_kill_capacity(request->kill));
		if (IS_ERR(request->storage)) {
			ret = PTR_ERR(request->storage);
			request->storage = NULL;
			return ret;
		}
	}
	mutex_lock(&rns_cr_control);
	ret = rns_restore_request_heads(request, false);
	mutex_unlock(&rns_cr_control);
	return ret;
}

/**
 * rns_restore_request_reject - withdraw a newly prepared request without effects
 * @chain: caller-held chain keeping its original parent alive through cleanup
 * @request: new locked request whose first preparation failed before execution
 * Context: Reclaim serialization held, outside history control. Never for retry.
 */
static void rns_restore_request_reject(struct rns_chain *chain,
				       struct rns_restore_request *request)
{
	struct rns_area *area = rns_chain_area(chain);
	bool session = request->selection->session;
	LIST_HEAD(held);

	mutex_lock(&rns_cr_control);
	list_add_tail(&request->discard_node, &held);
	rns_restore_requests_detach(&held);
	mutex_unlock(&rns_cr_control);
	rns_restore_requests_free(&held);
	if (session)
		rns_chain_unfreeze(chain);
	else
		rns_area_unfreeze(area);
}

/**
 * rns_restore_request_run - advance the prepared plan, preserving effect progress
 * @request: exclusively executing registered request with control resources ready
 * Return: Zero only after confirmed consumption, or the first actual errno.
 */
static int rns_restore_request_run(struct rns_restore_request *request)
{
	struct rns_area *area = rns_chain_area(request->chain);
	struct rns_chain *scope = request->selection->session ? request->chain : NULL;
	struct rns_restore_selection *selection;
	struct rns_replay *replay;
	ktime_t deadline;
	int ret;

	ret = scope ? rns_tcc_kill_run(request->kill) :
		rns_tcc_kill_run_begin(request->kill, &deadline);
	if (ret)
		return ret;
	ret = rns_replayer_enter(area, scope);
	if (ret)
		return ret;
	if (request->replay) {
		mutex_lock(&rns_cr_control);
		ret = rns_restore_request_heads(request, true);
		mutex_unlock(&rns_cr_control);
		if (ret)
			goto leave;
	}
	if (!request->replay) {
		selection = rns_restore_refresh(request->chain, request->selection);
		if (IS_ERR(selection)) {
			ret = PTR_ERR(selection);
			goto leave;
		}
		if (!scope) {
			ret = rns_restore_select_tasks(request, selection);
			if (!ret)
				ret = rns_tcc_kill_run_until(request->kill, deadline);
			if (ret) {
				rns_restore_selection_put(selection);
				goto leave;
			}
		}
		mutex_lock(&rns_cr_control);
		rns_restore_request_owns(request, NULL);
		rns_restore_selection_put(request->selection);
		request->selection = selection;
		rns_restore_request_owns(request, request);
		ret = rns_restore_request_heads(request, true);
		mutex_unlock(&rns_cr_control);
		if (ret)
			goto leave;
		replay = rns_replay_prepare(request->chain, selection);
		if (IS_ERR(replay)) {
			ret = PTR_ERR(replay);
			goto leave;
		}
		request->replay = replay;
		request->result.overlap_count = replay->overlap;
		WRITE_ONCE(request->result.phase, RNS_RESTORE_REPLAY);
	}
	ret = rns_replay_run(request->replay, &request->result.unrestored_count);
	if (ret)
		goto leave;
	WRITE_ONCE(request->result.phase, RNS_RESTORE_COMMIT);
	ret = rns_restore_request_commit(request);
leave:
	if (!ret) {
		/* Results outlive consumed payloads; release material before thawing. */
		rns_replay_put(request->replay);
		request->replay = NULL;
		mutex_lock(&rns_cr_control);
		while (request->selection->count) {
			size_t i = --request->selection->count;

			rns_cr_capture_unpin(request->selection->events[i]);
		}
		rns_persist_index_put(request->selection->cold);
		request->selection->cold = NULL;
		request->selection->cold_count = 0;
		request->selection->cold_records = 0;
		rns_cr_capture_unpin(request->selection->target);
		request->selection->target = NULL;
		mutex_unlock(&rns_cr_control);
		if (scope)
			rns_chain_unfreeze(scope);
		else
			rns_area_unfreeze(area);
	}
	/* Keep DEL excluded until a successful restore has published its thaw. */
	rns_replayer_leave(area);
	return ret;
}

/**
 * rns_restore_request_report - report this instance's retained task exits
 * @request: exclusively executing request
 * @offset: confirmed entries to skip
 * @out: optional output array, NULL only with zero capacity
 * @capacity: maximum copied entries
 * @filled: initialized copied count
 * @total: initialized complete count, independent of capacity
 * Return: Zero or errno; completed disk receipts are handled by M5.
 */
static int rns_restore_request_report(struct rns_restore_request *request, size_t offset,
				      struct rns_task_entry *out, size_t capacity, size_t *filled,
				      size_t *total)
{
	int ret = 0;

	*filled = 0;
	*total = 0;
	if (request->kill)
		ret = rns_tcc_kill_report_range(request->kill, offset, out, capacity, filled,
						total);
	return ret ?: (*total > U32_MAX ? -EOVERFLOW : 0);
}

void rns_cr_area_thaw_loaded(struct rns_area *area)
{
	struct rns_restore_request *request;
	bool frozen = false;

	mutex_lock(&rns_cr_control);
	list_for_each_entry(request, &rns_restore_requests, node)
		if (rns_chain_area(request->chain) == area && !request->selection->session &&
		    READ_ONCE(request->result.phase) != RNS_RESTORE_DONE) {
			frozen = true;
			break;
		}
	if (!frozen)
		rns_area_unfreeze(area);
	mutex_unlock(&rns_cr_control);
}

bool rns_cr_restore_pending(void)
{
	struct rns_restore_request *request;
	bool pending = false;

	mutex_lock(&rns_cr_control);
	list_for_each_entry(request, &rns_restore_requests, node)
		if (READ_ONCE(request->result.phase) != RNS_RESTORE_DONE) {
			pending = true;
			break;
		}
	mutex_unlock(&rns_cr_control);
	return pending;
}

static int rns_cr_restore_point_serialized(struct rns_chain *chain,
					   const struct rns_restore *input,
					   struct rns_task_entry *killed, u32 capacity,
					   struct rns_restore_result *result)
{
	struct rns_restore_request *request = NULL, *entry;
	struct rns_restore resolved;
	struct rns_area *area;
	bool conflict = false, created = false;
	size_t filled, total;
	int ret = 0, report;

	if (!result)
		return -EINVAL;
	*result = (struct rns_restore_result) {};
	if (!chain || !input || (capacity && !killed) ||
	    input->chain_id != rns_chain_id(chain) ||
	    !(input->request_id[0] | input->request_id[1]) ||
	    input->flags & ~RNS_RESTORE_SESSION_ONLY ||
	    input->action < RNS_RESTORE_START || input->action > RNS_RESTORE_CONTINUE)
		return -EINVAL;
	if (input->action == RNS_RESTORE_START) {
		if (input->target_kind == RNS_RESTORE_TURNS ?
		    !input->turns_back || input->target_event_id :
		    input->target_kind != RNS_RESTORE_EVENT || input->turns_back)
			return -EINVAL;
	}
	area = rns_chain_area(chain);
	/* Persist the resolved identity, rather than a workspace remapping key. */
	resolved = *input;
	resolved.area_id = rns_area_id(area);
	input = &resolved;
	mutex_lock(&rns_cr_control);
	list_for_each_entry(entry, &rns_restore_requests, node) {
		if (rns_chain_area(entry->chain) != area)
			continue;
		if (entry->input.request_id[0] == input->request_id[0] &&
		    entry->input.request_id[1] == input->request_id[1])
			request = entry;
		if (READ_ONCE(entry->result.phase) != RNS_RESTORE_DONE &&
		    (!(input->flags & RNS_RESTORE_SESSION_ONLY) ||
		     !entry->selection->session || entry->chain == chain))
			conflict = true;
	}
	if (request) {
		if (request->chain != chain || request->input.flags != input->flags ||
		    (input->action == RNS_RESTORE_START &&
		     (request->input.target_kind != input->target_kind ||
		      request->input.target_event_id != input->target_event_id ||
		      request->input.turns_back != input->turns_back))) {
			ret = -EINVAL;
		} else if (!mutex_trylock(&request->execute)) {
			ret = -EBUSY;
		}
		mutex_unlock(&rns_cr_control);
		if (ret)
			return ret;
		if (input->action != RNS_RESTORE_CONTINUE ||
		    request->result.phase == RNS_RESTORE_DONE)
			goto report;
	} else {
		ret = rns_log_restore_result(area, input, killed, capacity, result);
		if (ret) {
			mutex_unlock(&rns_cr_control);
			return ret < 0 ? ret : input->action == RNS_RESTORE_QUERY ?
				0 : result->error;
		}
		if (input->action != RNS_RESTORE_START) {
			ret = -ENOENT;
		} else if (conflict) {
			ret = -EBUSY;
		} else {
			request = rns_restore_request_new(chain, input);
			if (IS_ERR(request))
				ret = PTR_ERR(request);
			else
				created = true;
		}
		mutex_unlock(&rns_cr_control);
		if (ret)
			return ret;
	}
	ret = rns_restore_request_prepare(request);
	if (ret && created) {
		/* Not accepted: no signal or inverse effect has started. */
		rns_restore_request_reject(chain, request);
		return ret;
	}
	if (!ret)
		ret = rns_restore_request_run(request);
	mutex_lock(&rns_cr_control);
	if (request->result.error != ret)
		rns_area_history_changed(area);
	request->result.error = ret;
	mutex_unlock(&rns_cr_control);
report:
	report = rns_restore_request_report(request, 0, killed, capacity, &filled, &total);
	if (report) {
		rns_restore_request_return(request);
		return report;
	}
	request->result.killed_count = total;
	*result = request->result;
	ret = input->action == RNS_RESTORE_QUERY ? 0 : result->error;
	rns_restore_request_return(request);
	return ret;
}

int rns_cr_restore_point(struct rns_chain *chain,
			 const struct rns_restore *input,
			 struct rns_task_entry *killed, u32 capacity,
			 struct rns_restore_result *result)
{
	int ret;

	rns_cr_reclaim_pause();
	ret = rns_cr_restore_point_serialized(chain, input, killed, capacity, result);
	rns_cr_reclaim_resume();
	return ret;
}

/**
 * rns_restore_request_return - release a reply owner or retire a persisted DONE
 * @request: registered request whose execute lock is held by this caller
 * Context: Sleepable outside history control, after reply data has been copied.
 * A confirmed DONE remains queryable through its original disk receipt. Failed
 * or unconfirmed requests retain their original selection and inverse progress.
 */
static void rns_restore_request_return(struct rns_restore_request *request)
{
	struct rns_history *history;
	unsigned long flags;
	bool retired = false;

	if (request->result.phase == RNS_RESTORE_DONE && request->commit_generation) {
		mutex_lock(&rns_cr_control);
		history = rns_history_find(request->chain);
		rns_restore_request_owns(request, NULL);
		spin_lock_irqsave(&rns_cr_lock, flags);
		if (history)
			history->requests--;
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		list_del_init(&request->node);
		retired = true;
		mutex_unlock(&rns_cr_control);
	}
	mutex_unlock(&request->execute);
	if (retired)
		rns_restore_request_free(request);
}

/* Lower bound under rns_cr_lock; disk-only records have no tree entry. */
static struct rns_record *rns_record_after(u64 order)
{
	struct rb_node *node = rns_resident_records.rb_node;
	struct rns_record *record, *found = NULL;

	while (node) {
		record = rb_entry(node, struct rns_record, order_node);
		if (record->order > order) {
			found = record;
			node = node->rb_left;
		} else {
			node = node->rb_right;
		}
	}
	return found;
}

/**
 * rns_log_hold - pin a selected record and copy its original metadata
 * @item: selected candidate, with no owned pins yet
 * Context: History control held; M2 calls precede the history spinlock.
 * Return: Zero with both pins owned, or errno with no owned references.
 */
static int rns_log_hold(struct rns_log_item *item)
{
	struct rns_record *record = item->record;
	struct rns_event *event = record->event;
	struct rns_preimage *image = rns_record_image(record);
	struct rns_log_view *view = &item->view;
	struct rns_history *history;
	struct rns_chain *chain;
	unsigned long flags;
	u64 bytes;

	if (check_add_overflow((u64)sizeof(*record),
			       image ? image->allocated : 0,
			       &bytes))
		return -EOVERFLOW;
	chain = rns_tcc_chain_in_area(event->area, event->chain_id);
	if (!chain)
		return -ESRCH;
	history = rns_history_find(chain);
	if (!history) {
		rns_chain_put(chain);
		return -ESTALE;
	}
	item->chain = chain;
	item->event = event;
	spin_lock_irqsave(&rns_cr_lock, flags);
	refcount_inc(&event->refs);
	event->exports++;
	*view = (struct rns_log_view) {
		.area = event->area,
		.chain_id = event->chain_id,
		.event_id = event->id,
		.start_order = event->start_order,
		.baseline = history->baseline,
		.stats = event->stats,
		.seal_order = event->seal_order,
		.started_ns = event->stats.started_ns,
		.ended_ns = event->stats.ended_ns,
		.state = rns_event_unsafe(event) ? RNS_TURN_INCOMPLETE : 0,
		.label_len = event->label_len,
		.policy = event->policy,
		.rules = event->rules,
		.identity = &record->identity,
		.kind = record->kind,
		.order = record->order,
		.resident_bytes = bytes,
	};
	memcpy(view->label, event->label, sizeof(view->label));
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	view->result = record->result;
	view->position = record->position;
	view->size = record->size;
	view->method = record->method;
	view->from = record->from;
	view->offset = record->offset;
	view->length = record->length;
	view->flags = record->flags;
	view->mode = record->mode;
	if (record->kind == RNS_RECORD_TRUNCATE)
		view->truncate = &record->truncate;
	else if (record->kind == RNS_RECORD_RENAME)
		view->rename = &record->rename;
	else if (image)
		view->write = &record->capture;
	else
		view->structure = &record->structure;
	if (record->trash)
		view->trash = rns_trash_path(record->trash);
	if (image)
		item->block = image->blocks.next;
	return 0;
}

/**
 * rns_log_select - hold the first eligible completed record in a fixed interval
 * @item: caller-owned export storage, initialized even on failure
 * @after: exclusive previously processed completion order
 * @through: inclusive original high-water mark
 * Return: One with an owned export, zero at end, or errno without ownership.
 */
static int rns_log_select(struct rns_log_item *item, u64 after, u64 through)
{
	struct rns_event *event;
	struct rns_record *record;
	unsigned long flags;
	int ret = 0;

	*item = (struct rns_log_item) {};
	mutex_lock(&rns_cr_control);
	for (;;) {
		spin_lock_irqsave(&rns_cr_lock, flags);
		record = rns_record_after(after);
		if (!record || record->order > through) {
			spin_unlock_irqrestore(&rns_cr_lock, flags);
			break;
		}
		after = record->order;
		event = record->event;
		/* Detached events may be freeing; inspect only under their removal lock. */
		if (!list_empty(&event->node) && !event->discarding && !event->exports &&
		    !event->request)
			item->record = record;
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		if (item->record) {
			ret = rns_log_hold(item);
			if (!ret)
				ret = 1;
			break;
		}
		cond_resched();
	}
	mutex_unlock(&rns_cr_control);
	return ret;
}

int rns_cr_log_view(struct rns_log_item *item, struct rns_log_view *view)
{
	if (!item || !item->event || !view)
		return -EINVAL;
	*view = item->view;
	return 0;
}

/**
 * rns_cr_log_read - stream one pinned resident or stored original before-image
 * @item: exclusively used pinned record and private read cursor
 * @buffer: caller-owned kernel output
 * @capacity: nonzero capacity, at most PAGE_SIZE
 * @filled: required output, cleared on failure/EOF
 * Return: Zero or actual read/validation errno without advancing on failure.
 */
int rns_cr_log_read(struct rns_log_item *item, void *buffer,
		    size_t capacity, size_t *filled)
{
	struct rns_preimage_block *block;
	struct rns_preimage *image;
	struct list_head *node;
	size_t offset, done = 0, take;
	u64 read;
	int ret;

	if (!filled)
		return -EINVAL;
	*filled = 0;
	if (!item || !item->record || !buffer || !capacity || capacity > PAGE_SIZE)
		return -EINVAL;
	image = rns_record_image(item->record);
	if (!image)
		return 0;
	if (item->record->stored && !image->allocated) {
		if (item->read > image->length)
			return -EIO;
		take = min_t(u64, capacity, image->length - item->read);
		if (!take)
			return 0;
		ret = rns_log_read(item->record->stored, item->read, buffer, take);
		if (ret)
			return ret;
		item->read += take;
		*filled = take;
		return 0;
	}
	node = item->block;
	offset = item->offset;
	read = item->read;
	if (read > image->length)
		return -EIO;
	while (done < capacity && read < image->length) {
		if (node == &image->blocks)
			return -EIO;
		block = list_entry(node, struct rns_preimage_block, node);
		if (!block->length || block->length > PAGE_SIZE - sizeof(*block) ||
		    offset >= block->length || block->length - offset > image->length - read)
			return -EIO;
		take = min(block->length - offset, capacity - done);
		memcpy((u8 *)buffer + done, block->data + offset, take);
		done += take;
		read += take;
		offset += take;
		if (offset == block->length) {
			node = node->next;
			offset = 0;
		}
	}
	if (read == image->length && (node != &image->blocks || offset))
		return -EIO;
	item->block = node;
	item->offset = offset;
	item->read = read;
	*filled = done;
	return 0;
}

/* Install only after checking the exact durable record returned by M5. */
static int rns_record_install(struct rns_log_item *item, struct rns_log_ref **ref)
{
	struct rns_record *record = item->record;
	struct rns_preimage *image = rns_record_image(record);
	struct rns_log_location location;
	int ret;

	if (IS_ERR_OR_NULL(*ref) || record->stored)
		return -EINVAL;
	ret = rns_log_describe(*ref, &location);
	if (ret)
		return ret;
	if (location.area != record->event->area ||
	    location.chain_id != record->event->chain_id ||
	    location.event_id != record->event->id || location.order != record->order ||
	    !location.generation || !location.segment || !location.length ||
	    location.offset > MAX_LFS_FILESIZE ||
	    location.length > MAX_LFS_FILESIZE - location.offset ||
	    location.payload_length != (image ? image->length : 0))
		return -ESTALE;
	record->stored = *ref;
	*ref = NULL;
	return 0;
}

/**
 * rns_log_item_put - return one export without consuming history
 * @item: caller-owned export storage; history control held
 */
static void rns_log_item_put(struct rns_log_item *item)
{
	unsigned long flags;

	if (!item->event)
		return;
	spin_lock_irqsave(&rns_cr_lock, flags);
	item->event->exports--;
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	rns_cr_capture_unpin(item->event);
	rns_chain_put(item->chain);
	*item = (struct rns_log_item) {};
}

/**
 * rns_catalog_owned - validate synchronous cursor ownership
 * @catalog: candidate cursor
 * Return: True only on its acquiring task.
 */
static bool rns_catalog_owned(struct rns_catalog *catalog)
{
	return !IS_ERR_OR_NULL(catalog) && catalog->owner == current;
}

void rns_cr_catalog_close(struct rns_catalog *catalog)
{
	struct rns_history *history, *next;
	struct rns_event *event;
	struct rns_chain *chain;
	unsigned long flags;

	if (!rns_catalog_owned(catalog))
		return;
	mutex_lock(&rns_cr_control);
	rns_log_item_put(&catalog->item);
	list_for_each_entry_safe(history, next, &catalog->histories, catalog_node) {
		list_for_each_entry(event, &history->events, node) {
			spin_lock_irqsave(&rns_cr_lock, flags);
			event->catalog_next = NULL;
			event->exports--;
			spin_unlock_irqrestore(&rns_cr_lock, flags);
			rns_cr_capture_unpin(event);
		}
		list_del_init(&history->catalog_node);
		spin_lock_irqsave(&rns_cr_lock, flags);
		chain = history->catalog_chain;
		history->catalog_chain = NULL;
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		/* The last M2 put queues destruction; it never calls CR synchronously. */
		rns_chain_put(chain);
	}
	list_del_init(&catalog->node);
	mutex_unlock(&rns_cr_control);
	if (catalog->player)
		rns_replayer_leave(catalog->area);
	rns_budget_kvfree(catalog);
	module_put(THIS_MODULE);
}

int rns_cr_catalog_release_saved(struct rns_catalog **owned)
{
	struct rns_catalog *catalog;
	struct rns_history *history, *next;
	struct rns_event *event, *later;
	struct rns_chain *chain;
	unsigned long flags;

	if (!owned || !rns_catalog_owned(*owned))
		return -EINVAL;
	catalog = *owned;
	mutex_lock(&rns_cr_control);
	rns_log_item_put(&catalog->item);
	list_for_each_entry_safe(history, next, &catalog->histories, catalog_node) {
		list_for_each_entry_safe(event, later, &history->events, node) {
			spin_lock_irqsave(&rns_cr_lock, flags);
			list_del_init(&event->node);
			hlist_del_init(&event->identity_index);
			list_del_init(&event->sealed_node);
			event->exports--;
			event->discarding = true;
			spin_unlock_irqrestore(&rns_cr_lock, flags);
			/* Drop the catalog and history pins, independently of request pins. */
			rns_cr_capture_unpin(event);
			rns_cr_capture_unpin(event);
		}
		list_del_init(&history->catalog_node);
		spin_lock_irqsave(&rns_cr_lock, flags);
		hash_del(&history->index);
		chain = history->catalog_chain;
		history->catalog_chain = NULL;
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		rns_history_free(history);
		rns_chain_put(chain);
	}
	list_del_init(&catalog->node);
	rns_directory_forget(catalog->area);
	mutex_unlock(&rns_cr_control);
	flush_workqueue(rns_cr_release_wq);
	*owned = NULL;
	rns_cr_catalog_close(catalog);
	return 0;
}

struct rns_catalog *rns_cr_catalog_open(struct rns_area *area,
					struct rns_catalog_info *info)
{
	struct rns_catalog *catalog;
	struct rns_history *history;
	struct rns_event *event;
	struct rns_record *record;
	struct rns_directory_rebind *rebind;
	struct rns_chain *chain;
	unsigned long flags;
	int bucket, ret;

	if (!info)
		return ERR_PTR(-EINVAL);
	*info = (struct rns_catalog_info) {};
	if (!area)
		return ERR_PTR(-EINVAL);
	catalog = rns_budget_kvzalloc(sizeof(*catalog), GFP_KERNEL);
	if (!catalog)
		return ERR_PTR(-ENOMEM);
	__module_get(THIS_MODULE);
	catalog->area = area;
	catalog->owner = current;
	INIT_LIST_HEAD(&catalog->node);
	INIT_LIST_HEAD(&catalog->histories);
	ret = rns_replayer_enter(area, NULL);
	if (ret)
		goto fail;
	catalog->player = true;
	ret = rns_gate_wait(area, NULL, ktime_get());
	if (ret)
		goto fail;
	mutex_lock(&rns_cr_control);
	if (!rns_cr_release_wq || rns_catalog_find(area)) {
		ret = -EBUSY;
		goto unlock;
	}
	if (rns_area_has_request(area)) {
		ret = -EBUSY;
		goto unlock;
	}
	/* Validate the complete stopped set before acquiring any event pins. */
	hash_for_each(rns_histories, bucket, history, index) {
		if (rns_chain_area(history->chain) != area)
			continue;
		if (history->open || history->discarded || history->catalog_chain) {
			ret = -EBUSY;
			goto unlock;
		}
		list_for_each_entry(event, &history->events, node) {
			spin_lock_irqsave(&rns_cr_lock, flags);
			ret = event->exports || event->discarding ||
				refcount_read(&event->refs) != 1 ? -EBUSY : 0;
			spin_unlock_irqrestore(&rns_cr_lock, flags);
			if (ret)
				goto unlock;
			list_for_each_entry(record, &event->records, node) {
				if (!record->order) {
					ret = -EOVERFLOW;
					goto unlock;
				}
			}
			if (check_add_overflow(catalog->info.records, event->stats.ops_captured,
					       &catalog->info.records)) {
				ret = -EOVERFLOW;
				goto unlock;
			}
			catalog->info.events++;
			cond_resched();
		}
	}
	list_add_tail(&catalog->node, &rns_catalogs);
	hash_for_each(rns_histories, bucket, history, index) {
		if (rns_chain_area(history->chain) != area)
			continue;
		chain = rns_tcc_chain_in_area(area, rns_chain_id(history->chain));
		if (!chain) {
			/* Cold unpublication precedes deferred history destruction.
			 * Its complete baseline and rounds are already on disk.
			 */
			if (history->cold && !history->requests && list_empty(&history->events))
				continue;
			ret = -ESRCH;
			if (rns_chain_exit_cleanup_pending(history->chain)) {
				ret = -EAGAIN;
				pr_info_ratelimited("rns: session exit cleanup is pending; retry stop\n");
			}
			goto unlock;
		}
		spin_lock_irqsave(&rns_cr_lock, flags);
		history->catalog_chain = chain;
		spin_unlock_irqrestore(&rns_cr_lock, flags);
		list_add_tail(&history->catalog_node, &catalog->histories);
		list_for_each_entry(event, &history->events, node) {
			spin_lock_irqsave(&rns_cr_lock, flags);
			refcount_inc(&event->refs);
			event->exports++;
			spin_unlock_irqrestore(&rns_cr_lock, flags);
		}
		catalog->info.chains++;
	}
	mutex_lock(&rns_directory_lock);
	list_for_each_entry(rebind, &rns_directory_rebinds, node)
		if (rebind->area == area)
			catalog->info.rebinds++;
	mutex_unlock(&rns_directory_lock);
	spin_lock_irqsave(&rns_cr_lock, flags);
	catalog->info.event_highwater = rns_event_highwater;
	catalog->info.order_highwater = rns_order_highwater;
	spin_unlock_irqrestore(&rns_cr_lock, flags);
	*info = catalog->info;
unlock:
	mutex_unlock(&rns_cr_control);
fail:
	if (ret) {
		rns_cr_catalog_close(catalog);
		return ERR_PTR(ret);
	}
	return catalog;
}

/* Retained rows belong to this reserved area; consecutive reads never rescan. */
static struct list_head *rns_catalog_row(struct list_head *head, struct list_head **row,
					 u64 *previous, u64 index)
{
	struct list_head *node;
	u64 skip = index;

	if (*row && index == *previous + 1) {
		node = *row == head ? head : (*row)->next;
		skip = 0;
	} else {
		node = head->next;
	}
	while (node != head && skip--)
		node = node->next;
	*row = node;
	*previous = index;
	return node == head ? NULL : node;
}

int rns_cr_catalog_chain(struct rns_catalog *catalog, u64 index,
			 u64 *chain_id, u64 *baseline)
{
	struct rns_history *history;

	if (chain_id)
		*chain_id = 0;
	if (baseline)
		*baseline = 0;
	if (!chain_id || !baseline)
		return -EINVAL;
	if (!rns_catalog_owned(catalog))
		return -EINVAL;
	if (!rns_catalog_row(&catalog->histories, &catalog->chain_row, &catalog->chain_index,
			     index))
		return 0;
	history = list_entry(catalog->chain_row, struct rns_history, catalog_node);
	*chain_id = rns_chain_id(history->catalog_chain);
	*baseline = history->baseline;
	return 1;
}

int rns_cr_catalog_event(struct rns_catalog *catalog, u64 index,
			 struct rns_catalog_event *view)
{
	struct rns_history *history;
	struct rns_event *event;

	if (!view)
		return -EINVAL;
	*view = (struct rns_catalog_event) {};
	if (!rns_catalog_owned(catalog))
		return -EINVAL;
	if (catalog->event_row && index == catalog->event_index + 1) {
		catalog->event_row = catalog->event_row->next;
	} else {
		catalog->event_history = catalog->histories.next;
		catalog->event_row = NULL;
	}
	{
		u64 skip = index == catalog->event_index + 1 && catalog->event_row ? 0 : index;

		catalog->event_index = index;
		while (catalog->event_history != &catalog->histories) {
			history = list_entry(catalog->event_history, struct rns_history,
					     catalog_node);
			if (!catalog->event_row)
				catalog->event_row = history->events.next;
			while (catalog->event_row != &history->events) {
				event = list_entry(catalog->event_row, struct rns_event, node);
				if (!skip--)
					goto found;
				catalog->event_row = catalog->event_row->next;
			}
			catalog->event_history = catalog->event_history->next;
			catalog->event_row = NULL;
		}
	}
	return 0;
found:
	*view = (struct rns_catalog_event){
		.chain_id = event->chain_id,
		.baseline = history->baseline,
		.event_id = event->id,
		.start_order = event->start_order,
		.seal_order = event->seal_order,
		.stats = event->stats,
		.closed = event->closed,
		.label_len = event->label_len,
		.policy = event->policy,
		.rules = event->rules,
	};
	if (rns_event_unsafe(event))
		view->state |= RNS_TURN_INCOMPLETE;
	if (event->request)
		view->state |= RNS_TURN_RESTORING;
	if (event->request && event->request->result.error)
		view->state |= RNS_TURN_RESTORE_FAILED;
	memcpy(view->label, event->label, sizeof(view->label));
	return 1;
}

int rns_cr_catalog_record_next(struct rns_catalog *catalog, struct rns_log_view *view,
			       struct rns_log_ref **stored)
{
	struct rns_history *history;
	struct rns_event *event;
	struct rns_record *record;
	int ret = 0;

	if (!rns_catalog_owned(catalog) || !view || !stored)
		return -EINVAL;
	*view = (struct rns_log_view){};
	*stored = NULL;
	mutex_lock(&rns_cr_control);
	rns_log_item_put(&catalog->item);
	if (!catalog->record_started) {
		catalog->stream_history = catalog->histories.next;
		catalog->stream_event = NULL;
		catalog->record_started = true;
	}
	while (catalog->stream_history != &catalog->histories) {
		history = list_entry(catalog->stream_history, struct rns_history, catalog_node);
		if (!catalog->stream_event)
			catalog->stream_event = history->events.next;
		while (catalog->stream_event != &history->events) {
			event = list_entry(catalog->stream_event, struct rns_event, node);
			if (!event->catalog_next)
				event->catalog_next = event->records.next;
			if (event->catalog_next == &event->records) {
				catalog->stream_event = catalog->stream_event->next;
				continue;
			}
			record = list_entry(event->catalog_next, struct rns_record, node);
			event->catalog_next = record->node.next;
			catalog->item.record = record;
			ret = rns_log_hold(&catalog->item);
			if (!ret) {
				*view = catalog->item.view;
				*stored = record->stored;
				ret = 1;
			}
			goto out;
		}
		catalog->stream_history = catalog->stream_history->next;
		catalog->stream_event = NULL;
	}
out:
	mutex_unlock(&rns_cr_control);
	return ret;
}

static void rns_log_unrestorable(struct rns_log_item *item)
{
	unsigned long flags;

	spin_lock_irqsave(&rns_cr_lock, flags);
	if (!rns_event_unsafe(item->event))
		rns_area_history_changed(item->event->area);
	item->event->unrestorable = true;
	spin_unlock_irqrestore(&rns_cr_lock, flags);
}

void rns_cr_log_unrestorable(struct rns_log_item *item)
{
	if (item && item->event)
		rns_log_unrestorable(item);
}

void rns_cr_catalog_unrestorable(struct rns_catalog *catalog)
{
	if (rns_catalog_owned(catalog) && catalog->item.event)
		rns_log_unrestorable(&catalog->item);
}

int rns_cr_catalog_read(struct rns_catalog *catalog, void *buffer,
			size_t capacity, size_t *filled)
{
	if (filled)
		*filled = 0;
	if (!rns_catalog_owned(catalog) || !catalog->item.event)
		return -EINVAL;
	return rns_cr_log_read(&catalog->item, buffer, capacity, filled);
}

int rns_cr_catalog_rebind(struct rns_catalog *catalog, u64 index,
			  const struct rns_file_identity **original,
			  const struct rns_file_identity **replacement)
{
	struct rns_directory_rebind *entry;
	int ret = 0;

	if (original)
		*original = NULL;
	if (replacement)
		*replacement = NULL;
	if (!original || !replacement)
		return -EINVAL;
	if (!rns_catalog_owned(catalog))
		return -EINVAL;
	mutex_lock(&rns_directory_lock);
	{
		struct list_head *node = rns_directory_rebinds.next;
		u64 skip = index;

		if (catalog->rebind_row && index == catalog->rebind_index + 1) {
			node = catalog->rebind_row->next;
			skip = 0;
		}
		for (; node != &rns_directory_rebinds; node = node->next) {
			entry = list_entry(node, struct rns_directory_rebind, node);
			if (entry->area != catalog->area || skip--)
				continue;
			catalog->rebind_row = node;
			catalog->rebind_index = index;
			*original = &entry->original;
			*replacement = &entry->replacement;
			ret = 1;
			break;
		}
	}
	mutex_unlock(&rns_directory_lock);
	return ret;
}

int rns_cr_init(void)
{
	if (rns_cr_release_wq)
		return -EALREADY;
	rns_cr_release_wq = alloc_workqueue("rns_history", WQ_MEM_RECLAIM, 0);
	if (!rns_cr_release_wq)
		return -ENOMEM;
	rns_trash_cred = prepare_kernel_cred(&init_task);
	if (!rns_trash_cred) {
		destroy_workqueue(rns_cr_release_wq);
		rns_cr_release_wq = NULL;
		return -ENOMEM;
	}
	rns_trash_epoch = get_random_u64();
	rns_trash_sequence = 0;
	rns_reclaim_task = kthread_run(rns_reclaim_worker, NULL, "rns-reclaim");
	if (IS_ERR(rns_reclaim_task)) {
		int ret = PTR_ERR(rns_reclaim_task);

		rns_reclaim_task = NULL;
		put_cred(rns_trash_cred);
		rns_trash_cred = NULL;
		destroy_workqueue(rns_cr_release_wq);
		rns_cr_release_wq = NULL;
		return ret;
	}
	rns_budget_set_reclaimer(rns_cr_reclaim_kick);
	return 0;
}

int rns_cr_drain(void)
{
	if (!rns_cr_release_wq)
		return -EOPNOTSUPP;
	flush_workqueue(rns_cr_release_wq);
	return rns_trash_retry();
}

void rns_cr_fini(void)
{
	rns_cr_reclaim_stop();
	if (!rns_cr_release_wq)
		return;
	/* The controller has stopped producers and drained M2 chain destruction. */
	destroy_workqueue(rns_cr_release_wq);
	rns_cr_release_wq = NULL;
	rns_mount_clear();
	put_cred(rns_trash_cred);
	rns_trash_cred = NULL;
}
