// SPDX-License-Identifier: GPL-2.0
#include <linux/crc32.h>
#include <linux/bitmap.h>
#include <linux/cred.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/mount.h>
#include <linux/magic.h>
#include <linux/siphash.h>
#include <linux/namei.h>
#include <linux/mnt_idmapping.h>
#include <linux/mutex.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/pid.h>
#include <linux/printk.h>
#include <linux/random.h>
#include <linux/refcount.h>
#include <linux/slab.h>
#include <linux/sizes.h>
#include <linux/sort.h>
#include <linux/workqueue.h>
#include <linux/vmalloc.h>
#include <asm/unaligned.h>

#include "rns_control.h"
#include "rns_budget.h"
#include "rns_cr.h"
#include "rns_log.h"
#include "rns_persist.h"
#include "rns_tcc.h"

#define RNS_DISK_BLOCK 4096U
#define RNS_DISK_DATA 4032U
#define RNS_DISK_VERSION 2U
#define RNS_DISK_MAGIC 0x32534e52474f4cULL
#define RNS_DISK_LIMIT (MAX_LFS_FILESIZE / RNS_DISK_BLOCK)
#define RNS_DISK_PARENT_TIMES 1U
#define RNS_DISK_TRASH_PARENTS 2U

enum rns_disk_type {
	RNS_DISK_STATE = 1,
	RNS_DISK_ROUND,
	RNS_DISK_RECORD,
	RNS_DISK_BYTES,
	RNS_DISK_CONFIG,
	RNS_DISK_RULE,
	RNS_DISK_MEMBER,
	RNS_DISK_CHAIN,
	RNS_DISK_MAPPING,
	RNS_DISK_DONE,
	RNS_DISK_TASK,
	RNS_DISK_COLD_CLEARED,
};

enum rns_disk_state { RNS_DISK_ACTIVE = 1, RNS_DISK_STOPPED, RNS_DISK_DISCARDED };

/* All on-disk structures contain only explicitly encoded scalar fields. */
struct rns_disk_block {
	__le64 magic;
	__le32 version, type;
	__le64 area, incarnation, object, position;
	__le32 bytes, crc;
	__le64 generation;
	u8 data[RNS_DISK_DATA];
};

struct rns_disk_identity {
	u8 uuid[16];
	__le64 magic, ino;
	__le32 generation, mode, handle_type, handle_words;
	__le32 handle[RNS_IDENTITY_HANDLE_WORDS];
};

struct rns_disk_slot {
	struct rns_disk_identity parent;
	__le64 atime, mtime, ctime;
	__le32 ansec, mnsec, cnsec, mode, uid, gid, device, links;
	__le32 state, result_known, removed;
	char name[NAME_MAX + 1];
};

struct rns_disk_round {
	__le64 chain, event, end, tail, records, bytes, baseline, start, seal;
	__le64 started_ns, ended_ns;
	__le32 state, label_len, consumed, reserved;
	char label[RNS_TURN_LABEL_MAX];
	/* Zero names the original area snapshot; later snapshots are immutable. */
	__le64 config;
};

struct rns_disk_parent_times {
	__le64 atime, mtime;
	__le32 ansec, mnsec;
};

struct rns_disk_record {
	__le64 chain, event, order, previous, end, payload, route_bytes;
	__le64 result, position, size, from, offset, length;
	__le32 kind, method, flags, mode;
	__le64 old_position, old_size, requested_position, requested, atime, mtime;
	__le32 ansec, mnsec, rename_flags, reserved;
	struct rns_disk_identity object, victim, root, mount, whiteout;
	struct rns_disk_slot source, target;
	char trash[64], object_trash[64], whiteout_trash[64];
	struct rns_disk_parent_times source_parent, target_parent;
	struct rns_disk_identity object_parent, trash_parent, whiteout_parent;
};

/* The original version-2 record is an unchanged prefix of the extension. */
#define RNS_DISK_RECORD_V2_BYTES offsetof(struct rns_disk_record, source_parent)
#define RNS_DISK_RECORD_TIMES_BYTES offsetof(struct rns_disk_record, object_parent)

/**
 * rns_record_bytes - select one explicitly tagged record extension
 * @record: initialized native-endian-independent disk descriptor
 * Return: Exact encoded size; the reader separately rejects unknown flag bits.
 */
static u32 rns_record_bytes(const struct rns_disk_record *record)
{
	u32 flags = le32_to_cpu(record->reserved);

	if (flags & RNS_DISK_TRASH_PARENTS)
		return sizeof(*record);
	return flags & RNS_DISK_PARENT_TIMES ? RNS_DISK_RECORD_TIMES_BYTES :
					    RNS_DISK_RECORD_V2_BYTES;
}

struct rns_disk_state_record {
	__le64 count, digest[2], manifest_blocks, event_highwater, order_highwater;
	__le32 state, owner;
};

/* All linked objects have been durably removed; only the old log tree remains. */
struct rns_disk_cold_cleared {
	__le64 directory_ino, event_highwater, order_highwater;
	__le32 directory_generation, reserved;
};

struct rns_round {
	struct rns_disk_round disk;
	u64 generation;
	u32 bytes;
};

/* Exact original disk members stay public until their request commits. */
struct rns_consumption {
	struct list_head node;
	u64 request_id[2], chain_id;
	u32 flags;
	size_t count, bytes;
	u64 members[];
};

struct rns_persist_area {
	struct file *root, *directory, *events, *state, *manifest;
	/* Serializes publication, readers and reclamation within this area. */
	struct mutex lock;
	u64 id, incarnation, generation, count, digest[2], manifest_blocks;
	struct rns_manifest_header highwater;
	kuid_t owner;
	bool admitted, fresh, discarded, deleting;
	struct rns_policy *policy;
	struct rns_exclusions *rules;
	/* At most one uncertain publication; retry syncs these exact bytes. */
	struct file *pending_file, *pending_parent;
	struct rns_round before, after;
	bool pending_ready, pending_stop_data_synced;
	struct list_head readers, references, done, consumptions;
	struct rns_log_index *prepared;
	bool consuming, gc_needed, gc_again, gc_waiting;
	struct rns_event_cursor gc_cursor;
	struct work_struct gc_work;
	struct rns_area *gc_area;
	/* gc_failed: first cleanup error of the current scan, reported at its end. */
	int gc_failed;
};

struct rns_directory_entry {
	struct rns_saved_identity original, replacement;
	u64 order;
};

struct rns_log_index {
	refcount_t refs;
	struct rns_log_index *parent;
	struct list_head node;
	struct rns_persist_reader reader;
	struct rns_manifest_header highwater;
	struct rns_directory_entry *directories;
	size_t directory_count, directory_bytes;
	bool reserved, directories_ready;
};

struct rns_log_ref {
	struct list_head node;
	refcount_t refs;
	struct rns_log_location location;
	u32 reserved;
};

static const struct cred *rns_storage_cred;
static struct workqueue_struct *rns_storage_wq;

#define RNS_WORKSPACE_UNIT 64U
#define RNS_WORKSPACE_BYTES SZ_256K
#define RNS_WORKSPACE_UNITS (RNS_WORKSPACE_BYTES / RNS_WORKSPACE_UNIT)

/* Only the sole reclaim task accesses these temporary allocation slots. */
struct rns_reclaim_workspace {
	DECLARE_BITMAP(used, RNS_WORKSPACE_UNITS);
	u8 data[RNS_WORKSPACE_BYTES] __aligned(RNS_WORKSPACE_UNIT);
};

static struct rns_reclaim_workspace *rns_workspace;
static struct rns_log_ref **rns_worker_ref;
static struct rns_log_index **rns_worker_index;

#define RNS_COMMIT_BLOCKS 8U
struct rns_commit_workspace {
	unsigned long used;
	struct rns_disk_block blocks[RNS_COMMIT_BLOCKS];
};

static struct task_struct *rns_commit_owner;
static struct rns_commit_workspace *rns_commit_workspace;

u64 rns_persist_workspace_bytes(void)
{
	return PAGE_ALIGN(sizeof(struct rns_reclaim_workspace));
}

u64 rns_persist_handoff_bytes(void)
{
	return rns_budget_kvcharge(sizeof(struct rns_log_ref)) +
		rns_budget_kvcharge(sizeof(struct rns_log_index));
}

static void *rns_store_owned_alloc(size_t bytes, gfp_t gfp)
{
	return rns_budget_kvzalloc(bytes, gfp);
}

static bool rns_workspace_contains(const void *pointer)
{
	return rns_workspace && (unsigned long)pointer >= (unsigned long)rns_workspace->data &&
		(unsigned long)pointer < (unsigned long)rns_workspace->data + RNS_WORKSPACE_BYTES;
}

static void *rns_workspace_alloc(size_t bytes)
{
	unsigned long units, start;
	void *pointer;

	if (!rns_workspace || !bytes || bytes > RNS_WORKSPACE_BYTES)
		return NULL;
	units = DIV_ROUND_UP(bytes, RNS_WORKSPACE_UNIT);
	start = bitmap_find_next_zero_area(rns_workspace->used, RNS_WORKSPACE_UNITS,
					   0, units, 0);
	if (start >= RNS_WORKSPACE_UNITS)
		return NULL;
	bitmap_set(rns_workspace->used, start, units);
	pointer = rns_workspace->data + start * RNS_WORKSPACE_UNIT;
	memset(pointer, 0, units * RNS_WORKSPACE_UNIT);
	return pointer;
}

struct rns_log_ref *rns_persist_ref_prepare(gfp_t gfp)
{
	return rns_store_owned_alloc(sizeof(struct rns_log_ref), gfp);
}

struct rns_log_index *rns_persist_index_prepare(gfp_t gfp)
{
	return rns_store_owned_alloc(sizeof(struct rns_log_index), gfp);
}

void rns_persist_ref_cancel(struct rns_log_ref *ref)
{
	rns_budget_kvfree(ref);
}

void rns_persist_index_cancel(struct rns_log_index *index)
{
	rns_budget_kvfree(index);
}

void rns_persist_reclaim_begin(struct rns_log_ref **ref, struct rns_log_index **index)
{
	WARN_ON_ONCE(!rns_cr_reclaim_is_worker() || rns_worker_ref || rns_worker_index);
	rns_worker_ref = ref;
	rns_worker_index = index;
}

void rns_persist_reclaim_end(void)
{
	rns_worker_ref = NULL;
	rns_worker_index = NULL;
}

static void rns_ref_retire(struct rns_log_ref *ref)
{
	if (rns_cr_reclaim_is_worker() && rns_worker_ref && !*rns_worker_ref) {
		memset(ref, 0, sizeof(*ref));
		*rns_worker_ref = ref;
	} else {
		rns_budget_kvfree(ref);
	}
}

static void rns_index_retire(struct rns_log_index *index)
{
	if (rns_cr_reclaim_is_worker() && rns_worker_index && !*rns_worker_index) {
		memset(index, 0, sizeof(*index));
		*rns_worker_index = index;
	} else {
		rns_budget_kvfree(index);
	}
}

static int rns_config_select(struct rns_area *area,
			     const struct rns_catalog_event *event, u64 *identity);
static int rns_config_event_load(struct rns_area *area, u64 identity,
				 struct rns_policy **policy,
				 struct rns_exclusions **rules);
static bool rns_member_has(const u64 *members, size_t count, u64 id);

/* Metadata allocations are charged, including temporary recovery indices. */
static void *rns_store_alloc(size_t bytes)
{
	if (current == READ_ONCE(rns_commit_owner)) {
		unsigned int slot;

		if (bytes > RNS_DISK_BLOCK)
			return NULL;
		slot = find_first_zero_bit(&rns_commit_workspace->used, RNS_COMMIT_BLOCKS);
		if (slot >= RNS_COMMIT_BLOCKS)
			return NULL;
		__set_bit(slot, &rns_commit_workspace->used);
		memset(&rns_commit_workspace->blocks[slot], 0, RNS_DISK_BLOCK);
		return &rns_commit_workspace->blocks[slot];
	}
	if (rns_cr_reclaim_is_worker())
		return rns_workspace_alloc(bytes);
	return rns_store_owned_alloc(bytes, GFP_KERNEL);
}

static void rns_store_free(void *p, size_t bytes)
{
	if (p) {
		if (rns_commit_workspace &&
		    (unsigned long)p >= (unsigned long)rns_commit_workspace->blocks &&
		    (unsigned long)p <
		    (unsigned long)(rns_commit_workspace->blocks + RNS_COMMIT_BLOCKS)) {
			unsigned int slot = ((u8 *)p -
					     (u8 *)rns_commit_workspace->blocks) / RNS_DISK_BLOCK;

			WARN_ON_ONCE(current != rns_commit_owner || bytes > RNS_DISK_BLOCK);
			__clear_bit(slot, &rns_commit_workspace->used);
		} else if (rns_workspace_contains(p)) {
			unsigned long start = ((u8 *)p - rns_workspace->data) / RNS_WORKSPACE_UNIT;

			WARN_ON_ONCE(!rns_cr_reclaim_is_worker());
			bitmap_clear(rns_workspace->used, start,
				     DIV_ROUND_UP(bytes, RNS_WORKSPACE_UNIT));
		} else {
			rns_budget_kvfree(p);
		}
	}
}

/* These files are opened by the store, never borrowed user descriptors.
 * Closing them here bounds file-object memory during a long ioctl; ordinary
 * fput would retain every final reference in task_work until syscall return.
 * Call only outside VFS inode/dentry locks. Storage files have no user callbacks.
 */
static void rns_store_put(struct file *file)
{
	__fput_sync(file);
}

static int rns_store_sync(struct file *file)
{
	struct rns_native_write native;
	int ret;

	rns_capture_internal_enter(&native);
	ret = vfs_fsync(file, 0);
	rns_capture_internal_leave(&native);
	return ret;
}

static int rns_store_io(struct file *file, void *buffer, u64 block, bool write)
{
	struct rns_native_write native;
	loff_t offset;
	ssize_t ret;

	if (block >= RNS_DISK_LIMIT)
		return -EOVERFLOW;
	offset = block * RNS_DISK_BLOCK;
	rns_capture_internal_enter(&native);
	ret = write ? kernel_write(file, buffer, RNS_DISK_BLOCK, &offset) :
		      kernel_read(file, buffer, RNS_DISK_BLOCK, &offset);
	rns_capture_internal_leave(&native);
	return ret < 0 ? ret : ret == RNS_DISK_BLOCK ? 0 : -EIO;
}

static int rns_store_block(struct rns_persist_area *store, struct file *file,
			   struct rns_disk_block *block, u32 type, u64 object, u64 position,
			   u64 generation, u32 bytes, bool write)
{
	u32 checksum, actual;
	int ret;

	if (write) {
		if (!generation || bytes > RNS_DISK_DATA)
			return -EINVAL;
		*block = (struct rns_disk_block){
			.magic = cpu_to_le64(RNS_DISK_MAGIC),
			.version = cpu_to_le32(RNS_DISK_VERSION),
			.type = cpu_to_le32(type),
			.area = cpu_to_le64(store->id),
			.incarnation = cpu_to_le64(store->incarnation),
			.object = cpu_to_le64(object),
			.position = cpu_to_le64(position),
			.bytes = cpu_to_le32(bytes),
			.generation = cpu_to_le64(generation),
		};
		return 0; /* Caller fills the body, then calls rns_store_write(). */
	}
	ret = rns_store_io(file, block, position, false);
	if (ret)
		return ret;
	checksum = le32_to_cpu(block->crc);
	block->crc = 0;
	actual = crc32_le(~0U, (void *)block, sizeof(*block));
	block->crc = cpu_to_le32(checksum);
	if (actual != checksum ||
	    le64_to_cpu(block->magic) != RNS_DISK_MAGIC ||
	    le32_to_cpu(block->version) != RNS_DISK_VERSION ||
	    le64_to_cpu(block->area) != store->id ||
	    (store->incarnation && le64_to_cpu(block->incarnation) != store->incarnation) ||
	    (type && le32_to_cpu(block->type) != type) || le64_to_cpu(block->object) != object ||
	    le64_to_cpu(block->position) != position ||
	    (generation && le64_to_cpu(block->generation) != generation) ||
	    !le64_to_cpu(block->generation) || le32_to_cpu(block->bytes) > RNS_DISK_DATA)
		return -EBADMSG;
	return 0;
}

static int rns_store_write(struct file *file, struct rns_disk_block *block)
{
	block->crc = 0;
	block->crc = cpu_to_le32(crc32_le(~0U, (void *)block, sizeof(*block)));
	return rns_store_io(file, block, le64_to_cpu(block->position), true);
}

static bool rns_store_name(const char *name)
{
	return name && *name && strnlen(name, NAME_MAX + 1) <= NAME_MAX && !strchr(name, '/') &&
	       strcmp(name, ".") && strcmp(name, "..");
}

static int rns_store_permissions(struct inode *inode, bool directory)
{
	if (!inode || (directory ? !S_ISDIR(inode->i_mode) : !S_ISREG(inode->i_mode)))
		return -ESTALE;
	if (!uid_eq(inode->i_uid, GLOBAL_ROOT_UID) || !gid_eq(inode->i_gid, GLOBAL_ROOT_GID) ||
	    (inode->i_mode & 07777) != (directory ? 0700 : 0600) ||
	    (!directory && inode->i_nlink != 1))
		return -EACCES;
	return 0;
}

/**
 * rns_store_mode_fix - reset a just-created storage object to its private mode
 * @path: new object under its locked parent
 * @mode: required permission bits, 0700 or 0600
 *
 * vfs_mkdir() and vfs_create() apply the caller's umask, or the parent's
 * default ACL, to the requested mode, which would fail the exact check below.
 * Context: Storage credentials, internal-write scope and write access are held.
 * Return: Zero or the native setattr error.
 */
static int rns_store_mode_fix(const struct path *path, umode_t mode)
{
	struct inode *inode = d_inode(path->dentry);
	struct iattr attr = { .ia_valid = ATTR_MODE | ATTR_CTIME };
	int ret;

	if ((inode->i_mode & S_IALLUGO) == mode)
		return 0;
	inode_lock_nested(inode, I_MUTEX_CHILD);
	attr.ia_mode = (inode->i_mode & ~S_IALLUGO) | mode;
	ret = notify_change(mnt_idmap(path->mnt), path->dentry, &attr, NULL);
	inode_unlock(inode);
	return ret;
}

/* One trusted-relative lookup path for both files and directories. */
static struct file *rns_store_open(struct file *parent, const char *name, bool directory,
				   bool create, bool *created)
{
	struct rns_native_write native;
	const struct cred *old;
	struct path path;
	struct file *file;
	bool fresh = false;
	int ret;

	if (created)
		*created = false;
	if (!rns_store_name(name))
		return ERR_PTR(-EINVAL);
	rns_capture_internal_enter(&native);
	old = override_creds(rns_storage_cred);
	ret = create ? mnt_want_write(parent->f_path.mnt) : 0;
	if (ret)
		goto leave;
	path.mnt = parent->f_path.mnt;
	inode_lock_nested(file_inode(parent), I_MUTEX_PARENT);
	path.dentry = lookup_one_len(name, parent->f_path.dentry, strlen(name));
	if (IS_ERR(path.dentry)) {
		ret = PTR_ERR(path.dentry);
		goto unlock;
	}
	ret = 0;
	if (d_is_negative(path.dentry)) {
		ret = -ENOENT;
		if (create) {
			ret = directory ? vfs_mkdir(mnt_idmap(path.mnt), file_inode(parent),
						    path.dentry, 0700) :
					  vfs_create(mnt_idmap(path.mnt), file_inode(parent),
						     path.dentry, 0600, true);
			fresh = d_is_positive(path.dentry);
			if (!ret && fresh)
				ret = rns_store_mode_fix(&path, directory ? 0700 : 0600);
		}
	}
	if (!ret)
		ret = d_mountpoint(path.dentry) || (path.dentry->d_flags & DCACHE_OP_REAL) ?
			      -ESTALE :
			      rns_store_permissions(d_inode(path.dentry), directory);
	inode_unlock(file_inode(parent));
	file = ret ? ERR_PTR(ret) :
		     dentry_open(&path, directory ? O_RDONLY | O_DIRECTORY : O_RDWR | O_LARGEFILE,
				 rns_storage_cred);
	/* No caller can initialize an object for which opening returned no owner.
	 * Undo only this lookup's creation, retaining the dentry through removal.
	 */
	if (IS_ERR(file) && fresh) {
		inode_lock_nested(file_inode(parent), I_MUTEX_PARENT);
		ret = directory ? vfs_rmdir(mnt_idmap(path.mnt), file_inode(parent), path.dentry) :
			vfs_unlink(mnt_idmap(path.mnt), file_inode(parent), path.dentry, NULL);
		inode_unlock(file_inode(parent));
		if (!ret)
			ret = rns_store_sync(parent);
		if (ret)
			file = ERR_PTR(ret);
	}
	if (created)
		*created = fresh && !IS_ERR(file);
	dput(path.dentry);
	if (create)
		mnt_drop_write(path.mnt);
	revert_creds(old);
	rns_capture_internal_leave(&native);
	return file;
unlock:
	inode_unlock(file_inode(parent));
	if (create)
		mnt_drop_write(path.mnt);
leave:
	revert_creds(old);
	rns_capture_internal_leave(&native);
	return ERR_PTR(ret);
}

static int rns_store_remove(struct file *parent, struct file *file)
{
	struct rns_native_write native;
	/* VFS removal needs a lookup reference in addition to the open file's
	 * reference: d_delete() may detach the inode from a sole-reference dentry.
	 */
	struct dentry *entry = dget(file->f_path.dentry);
	const struct cred *old;
	int ret;

	rns_capture_internal_enter(&native);
	old = override_creds(rns_storage_cred);
	ret = mnt_want_write(parent->f_path.mnt);
	if (ret)
		goto leave;
	inode_lock_nested(file_inode(parent), I_MUTEX_PARENT);
	if (file->f_path.mnt != parent->f_path.mnt || entry->d_parent != parent->f_path.dentry ||
	    d_mountpoint(entry) || d_inode(entry) != file_inode(file))
		ret = -ESTALE;
	else if (d_unhashed(entry))
		ret = file_inode(file)->i_nlink ? -ESTALE : 0;
	else if (S_ISDIR(file_inode(file)->i_mode))
		ret = vfs_rmdir(mnt_idmap(file->f_path.mnt), file_inode(parent), entry);
	else
		ret = vfs_unlink(mnt_idmap(file->f_path.mnt), file_inode(parent), entry, NULL);
	inode_unlock(file_inode(parent));
	mnt_drop_write(parent->f_path.mnt);
leave:
	revert_creds(old);
	rns_capture_internal_leave(&native);
	dput(entry);
	return ret ?: rns_store_sync(parent);
}

/**
 * rns_persist_check_root - validate storage and its visible trusted ancestors
 * @root: borrowed configured directory file
 *
 * Context: Sleepable management caller with a filesystem root. Validate that
 * root as well, without crossing into covered mounts outside its visible tree.
 * Return: Zero for a trusted writable directory, or a negative errno.
 */
int rns_persist_check_root(struct file *root)
{
	struct dentry *parent;
	struct inode *inode;
	struct path path, boundary;
	bool first = true;
	int ret = 0;

	if (IS_ERR_OR_NULL(root))
		return -EINVAL;
	inode = file_inode(root);
	if (sb_rdonly(inode->i_sb) || (root->f_path.mnt->mnt_flags & MNT_READONLY))
		return -EROFS;
	switch (inode->i_sb->s_magic) {
	case TMPFS_MAGIC:
	case RAMFS_MAGIC:
	case OVERLAYFS_SUPER_MAGIC:
	case V9FS_MAGIC:
	case PROC_SUPER_MAGIC:
	case SYSFS_MAGIC:
		return -EOPNOTSUPP;
	}
	path = root->f_path;
	path_get(&path);
	get_fs_root(current->fs, &boundary);
	for (;;) {
		inode = d_inode(path.dentry);
		if (!inode || !S_ISDIR(inode->i_mode)) {
			ret = -ENOTDIR;
			break;
		}
		if (mnt_idmap(path.mnt) != &nop_mnt_idmap ||
		    (path.dentry->d_flags & DCACHE_OP_REAL)) {
			ret = -EOPNOTSUPP;
			break;
		}
		inode_lock_shared(inode);
		if (!uid_eq(inode->i_uid, GLOBAL_ROOT_UID) ||
		    (inode->i_mode & 0022) ||
		    (first && ((inode->i_mode & 07777) != 0700 ||
			       !gid_eq(inode->i_gid, GLOBAL_ROOT_GID))))
			ret = -EACCES;
		inode_unlock_shared(inode);
		if (ret)
			break;
		if (path_equal(&path, &boundary))
			break;
		first = false;
		if (path.dentry == path.mnt->mnt_root) {
			if (!follow_up(&path))
				break;
			continue;
		}
		if (IS_ROOT(path.dentry) || d_unhashed(path.dentry)) {
			ret = -ESTALE;
			break;
		}
		parent = dget_parent(path.dentry);
		dput(path.dentry);
		path.dentry = parent;
	}
	path_put(&path);
	path_put(&boundary);
	return ret;
}

static void rns_identity_encode(struct rns_disk_identity *disk,
				const struct rns_saved_identity *identity)
{
	u32 i;

	memcpy(disk->uuid, identity->uuid, sizeof(disk->uuid));
	disk->magic = cpu_to_le64(identity->magic);
	disk->ino = cpu_to_le64(identity->ino);
	disk->generation = cpu_to_le32(identity->generation);
	disk->mode = cpu_to_le32(identity->mode);
	disk->handle_type = cpu_to_le32(identity->handle_type);
	disk->handle_words = cpu_to_le32(identity->handle_words);
	for (i = 0; i < RNS_IDENTITY_HANDLE_WORDS; i++)
		disk->handle[i] = cpu_to_le32(identity->handle[i]);
}

static int rns_identity_decode(const struct rns_disk_identity *disk,
			       struct rns_saved_identity *identity)
{
	u32 i;

	memcpy(identity->uuid, disk->uuid, sizeof(identity->uuid));
	identity->magic = le64_to_cpu(disk->magic);
	identity->ino = le64_to_cpu(disk->ino);
	identity->generation = le32_to_cpu(disk->generation);
	identity->mode = le32_to_cpu(disk->mode);
	identity->handle_type = le32_to_cpu(disk->handle_type);
	identity->handle_words = le32_to_cpu(disk->handle_words);
	if (identity->handle_words > RNS_IDENTITY_HANDLE_WORDS ||
	    (identity->ino && !identity->handle_words))
		return -EBADMSG;
	for (i = 0; i < RNS_IDENTITY_HANDLE_WORDS; i++)
		identity->handle[i] = le32_to_cpu(disk->handle[i]);
	return 0;
}

static int rns_identity_save(struct rns_disk_identity *disk,
			     const struct rns_file_identity *identity)
{
	struct rns_saved_identity saved;
	int ret = rns_path_identity_encode(identity, &saved);

	if (!ret)
		rns_identity_encode(disk, &saved);
	return ret;
}

static struct file *rns_round_parent(struct rns_persist_area *store, u64 chain, bool create)
{
	char name[17];

	snprintf(name, sizeof(name), "%016llx", chain);
	return rns_store_open(store->events, name, true, create, NULL);
}

static struct file *rns_round_file(struct file *parent, u64 event, bool create, bool *fresh)
{
	char name[24];

	snprintf(name, sizeof(name), "%016llx.rns", event);
	return rns_store_open(parent, name, false, create, fresh);
}

static int rns_round_read(struct rns_persist_area *store, struct file *file, u64 chain, u64 event,
			  struct rns_round *round)
{
	struct rns_disk_block *block = rns_store_alloc(sizeof(*block));
	struct rns_disk_round *disk;
	u64 generation, end, tail, previous = 0;
	bool empty = false;
	int i, ret = -EBADMSG, error;

	if (!block)
		return -ENOMEM;
	memset(round, 0, sizeof(*round));
	for (i = 0; i < 2; i++) {
		error = rns_store_block(store, file, block, RNS_DISK_ROUND, event, i, 0, 0, false);
		if (error) {
			/* Only slot zero of the initial generation is unwritten. An I/O
			 * error or damaged slot must never select an older append offset.
			 */
			if (!i && error == -EBADMSG && !memchr_inv(block, 0, sizeof(*block))) {
				empty = true;
				continue;
			}
			ret = error;
			goto out;
		}
		disk = (void *)block->data;
		generation = le64_to_cpu(block->generation);
		end = le64_to_cpu(disk->end);
		tail = le64_to_cpu(disk->tail);
		if ((le32_to_cpu(block->bytes) != sizeof(*disk) &&
		     le32_to_cpu(block->bytes) != offsetof(struct rns_disk_round, config)) ||
		    le64_to_cpu(disk->chain) != chain || le64_to_cpu(disk->event) != event ||
		    !event || end < 2 || end >= RNS_DISK_LIMIT ||
		    (tail && (tail < 2 || tail >= end)) || !!tail != !!le64_to_cpu(disk->records) ||
		    le32_to_cpu(disk->label_len) > RNS_TURN_LABEL_MAX ||
		    le32_to_cpu(disk->consumed) > 1 || disk->reserved ||
		    end * RNS_DISK_BLOCK > i_size_read(file_inode(file)) || (generation & 1) != i) {
			ret = -EBADMSG;
			goto out;
		}
		if (i && ((empty && generation != 1) ||
			  (!empty && max(previous, generation) - min(previous, generation) != 1))) {
			ret = -EBADMSG;
			goto out;
		}
		previous = generation;
		if (generation > round->generation) {
			round->disk = *disk;
			round->bytes = le32_to_cpu(block->bytes);
			if (round->bytes == offsetof(struct rns_disk_round, config))
				round->disk.config = 0;
			round->generation = generation;
			ret = 0;
		}
	}
out:
	rns_store_free(block, sizeof(*block));
	return ret;
}

static void rns_round_digest(struct rns_persist_area *store, const struct rns_round *round)
{
	siphash_key_t key = { .key = { store->incarnation, store->id } };
	u64 value;

	if (!round->generation || round->disk.consumed)
		return;
	value = siphash(&round->disk, round->bytes, &key);
	store->digest[0] ^= siphash_2u64(value, round->generation, &key);
	key.key[1] ^= U64_MAX;
	store->digest[1] ^= siphash_2u64(value, round->generation, &key);
}

static void rns_chain_digest(struct rns_persist_area *store, u64 chain, u64 baseline)
{
	siphash_key_t key = { .key = { store->incarnation, store->id } };

	store->digest[0] ^= siphash_3u64(RNS_DISK_CHAIN, chain, baseline, &key);
	key.key[1] ^= U64_MAX;
	store->digest[1] ^= siphash_3u64(RNS_DISK_CHAIN, chain, baseline, &key);
}

static void rns_pending_put(struct rns_persist_area *store)
{
	if (store->pending_file)
		rns_store_put(store->pending_file);
	if (store->pending_parent)
		rns_store_put(store->pending_parent);
	store->pending_file = NULL;
	store->pending_parent = NULL;
	store->pending_ready = false;
	store->pending_stop_data_synced = false;
}

/*
 * After a sync error the exact candidate remains owned until confirmation,
 * except for appended data whose writeback failed (see below).
 */
static int rns_round_confirm(struct rns_persist_area *store)
{
	struct rns_disk_block *block;
	struct rns_round *after = &store->after;
	int ret;

	if (!store->pending_file)
		return 0;
	if (!store->pending_ready)
		return -EAGAIN;
	block = rns_store_alloc(sizeof(*block));
	if (!block)
		return -ENOMEM;
	/* A STOP batch arrived with durable data. Never discard its header retry. */
	ret = store->pending_stop_data_synced ? 0 : rns_store_sync(store->pending_file);
	/*
	 * A failed writeback is reported once and leaves its pages clean, so a
	 * retried fsync would succeed without the appended blocks on disk. Drop
	 * the append; M4 still owns its records, and the next save rewrites the
	 * blocks after the unchanged committed end. Header-only candidates keep
	 * retrying, since each attempt rewrites everything they confirm.
	 */
	if (ret && store->before.generation &&
	    le64_to_cpu(after->disk.end) > le64_to_cpu(store->before.disk.end))
		rns_pending_put(store);
	if (!ret) {
		rns_store_block(store, NULL, block, RNS_DISK_ROUND, le64_to_cpu(after->disk.event),
				after->generation & 1, after->generation, after->bytes,
				true);
		memcpy(block->data, &after->disk, after->bytes);
		ret = rns_store_write(store->pending_file, block);
	}
	if (!ret)
		ret = rns_store_sync(store->pending_file);
	if (!ret)
		ret = rns_store_sync(store->pending_parent);
	if (!ret)
		ret = rns_store_sync(store->events);
	if (!ret) {
		rns_round_digest(store, &store->before);
		rns_round_digest(store, after);
		if (store->before.generation && !store->before.disk.consumed)
			store->count--;
		if (!after->disk.consumed)
			store->count++;
		rns_pending_put(store);
	}
	rns_store_free(block, sizeof(*block));
	return ret;
}

struct rns_dir_scan {
	struct dir_context context;
	char name[NAME_MAX + 1];
	bool found;
};

static bool rns_dir_actor(struct dir_context *context, const char *name, int length, loff_t offset,
			  u64 ino, unsigned int type)
{
	struct rns_dir_scan *scan = container_of(context, struct rns_dir_scan, context);

	if ((length == 1 && name[0] == '.') || (length == 2 && name[0] == '.' && name[1] == '.'))
		return true;
	if (scan->found || length > NAME_MAX)
		return false;
	memcpy(scan->name, name, length);
	scan->found = true;
	return true;
}

static int rns_dir_next(struct file *directory, loff_t *position, char *name)
{
	struct rns_dir_scan scan = { .context = { .actor = rns_dir_actor, .pos = *position } };
	loff_t at;
	int ret;

	/*
	 * LIST passes positions back from user space. Seek through the filesystem,
	 * which rejects invalid offsets and makes linear directories revalidate.
	 */
	at = vfs_llseek(directory, *position, SEEK_SET);
	if (at < 0)
		return at;
	ret = iterate_dir(directory, &scan.context);
	*position = scan.context.pos;
	if (ret)
		return ret;
	if (!scan.found)
		return -ENOENT;
	strscpy(name, scan.name, NAME_MAX + 1);
	return 0;
}

static int rns_round_next(struct rns_persist_area *store, const u64 *chain,
			  struct rns_event_cursor *cursor, struct rns_round *round, bool consumed)
{
	char name[NAME_MAX + 1];
	struct file *parent, *file;
	u64 event;
	int ret;

	while (!cursor->done) {
		if (!cursor->opened) {
			if (chain) {
				cursor->chain_id = *chain;
			} else {
				cursor->next_chain_position = cursor->chain_position;
				ret = rns_dir_next(store->events, &cursor->next_chain_position,
						   name);
				if (ret)
					return ret;
				if (strlen(name) != 16 || kstrtou64(name, 16, &cursor->chain_id))
					return -EBADMSG;
			}
			cursor->opened = true;
		}
		parent = rns_round_parent(store, cursor->chain_id, false);
		if (IS_ERR(parent))
			return PTR_ERR(parent);
		ret = rns_dir_next(parent, &cursor->event_position, name);
		if (!ret && !strcmp(name, "chain")) {
			rns_store_put(parent);
			continue;
		}
		if (ret == -ENOENT) {
			rns_store_put(parent);
			cursor->opened = false;
			cursor->event_position = 0;
			cursor->chain_position = cursor->next_chain_position;
			cursor->done = !!chain;
			continue;
		}
		if (!ret && (strlen(name) != 20 || strcmp(name + 16, ".rns")))
			ret = -EBADMSG;
		if (!ret) {
			name[16] = 0;
			ret = kstrtou64(name, 16, &event);
		}
		if (!ret) {
			file = rns_round_file(parent, event, false, NULL);
			ret = PTR_ERR_OR_ZERO(file);
			if (!IS_ERR(file)) {
				ret = rns_round_read(store, file, cursor->chain_id, event, round);
				rns_store_put(file);
			}
		}
		rns_store_put(parent);
		if (ret || consumed || !round->disk.consumed)
			return ret;
	}
	return -ENOENT;
}

/* store->lock protects both pending membership and round publication. */
static bool rns_consumption_visible(struct rns_persist_area *store, u64 event)
{
	struct rns_consumption *pending;

	list_for_each_entry(pending, &store->consumptions, node)
		if (rns_member_has(pending->members, pending->count, event))
			return true;
	return false;
}

static int rns_visible_next(struct rns_persist_area *store, const u64 *chain,
			    struct rns_event_cursor *cursor, struct rns_round *round)
{
	int ret;

	while (!(ret = rns_round_next(store, chain, cursor, round, true)))
		if (!round->disk.consumed ||
		    rns_consumption_visible(store, le64_to_cpu(round->disk.event)))
			return 0;
	return ret;
}

static void rns_round_event(const struct rns_round *round, struct rns_catalog_event *event)
{
	const struct rns_disk_round *d = &round->disk;

	*event = (struct rns_catalog_event) {
		.chain_id = le64_to_cpu(d->chain), .event_id = le64_to_cpu(d->event),
		.baseline = le64_to_cpu(d->baseline), .start_order = le64_to_cpu(d->start),
		.seal_order = le64_to_cpu(d->seal), .state = le32_to_cpu(d->state),
		.label_len = le32_to_cpu(d->label_len), .stats = {
			.ops_captured = le64_to_cpu(d->records),
			.bytes_logged = le64_to_cpu(d->bytes),
			.started_ns = le64_to_cpu(d->started_ns),
			.ended_ns = le64_to_cpu(d->ended_ns),
		},
	};
	memcpy(event->label, d->label, sizeof(event->label));
}

static void rns_round_metadata(struct rns_round *round, const struct rns_catalog_event *event)
{
	struct rns_disk_round *d = &round->disk;

	d->chain = cpu_to_le64(event->chain_id);
	d->event = cpu_to_le64(event->event_id);
	d->baseline = cpu_to_le64(event->baseline);
	d->start = cpu_to_le64(event->start_order);
	d->seal = cpu_to_le64(event->seal_order);
	d->started_ns = cpu_to_le64(event->stats.started_ns);
	d->ended_ns = cpu_to_le64(event->stats.ended_ns);
	/* Lost history stays marked even if a later save copies a clean view. */
	d->state = cpu_to_le32((le32_to_cpu(d->state) | event->state) & RNS_TURN_INCOMPLETE);
	d->label_len = cpu_to_le32(event->label_len);
	memcpy(d->label, event->label, sizeof(d->label));
}

static int rns_slot_save(struct rns_disk_slot *d, const struct rns_structural_state *s,
			 struct rns_disk_parent_times *times)
{
	struct rns_file_identity parent = {
		.path = s->parent,
		.inode = s->parent_inode,
		.ino = s->parent_ino,
		.generation = s->parent_generation,
		.object_id = s->parent_object_id,
		.saved = s->parent_saved,
	};
	int ret = rns_identity_save(&d->parent, &parent);

	d->atime = cpu_to_le64(s->atime.tv_sec);
	d->mtime = cpu_to_le64(s->mtime.tv_sec);
	d->ctime = cpu_to_le64(s->ctime.tv_sec);
	d->ansec = cpu_to_le32(s->atime.tv_nsec);
	d->mnsec = cpu_to_le32(s->mtime.tv_nsec);
	d->cnsec = cpu_to_le32(s->ctime.tv_nsec);
	d->mode = cpu_to_le32(s->mode);
	d->uid = cpu_to_le32(__kuid_val(s->uid));
	d->gid = cpu_to_le32(__kgid_val(s->gid));
	d->device = cpu_to_le32(new_encode_dev(s->device));
	d->links = cpu_to_le32(s->links);
	d->state = cpu_to_le32(s->state);
	d->result_known = cpu_to_le32(s->result_known);
	d->removed = cpu_to_le32(s->removed);
	memcpy(d->name, s->name, sizeof(d->name));
	if (s->parent_times_valid) {
		times->atime = cpu_to_le64(s->parent_atime.tv_sec);
		times->mtime = cpu_to_le64(s->parent_mtime.tv_sec);
		times->ansec = cpu_to_le32(s->parent_atime.tv_nsec);
		times->mnsec = cpu_to_le32(s->parent_mtime.tv_nsec);
	}
	return ret;
}

static int rns_slot_decode(const struct rns_disk_slot *d,
			   const struct rns_disk_parent_times *times,
			   struct rns_structural_state *s)
{
	*s = (struct rns_structural_state){
		.parent_ino = le64_to_cpu(d->parent.ino),
		.parent_generation = le32_to_cpu(d->parent.generation),
		.atime = { (s64)le64_to_cpu(d->atime), le32_to_cpu(d->ansec) },
		.mtime = { (s64)le64_to_cpu(d->mtime), le32_to_cpu(d->mnsec) },
		.ctime = { (s64)le64_to_cpu(d->ctime), le32_to_cpu(d->cnsec) },
		.mode = le32_to_cpu(d->mode),
		.uid = KUIDT_INIT(le32_to_cpu(d->uid)),
		.gid = KGIDT_INIT(le32_to_cpu(d->gid)),
		.device = new_decode_dev(le32_to_cpu(d->device)),
		.links = le32_to_cpu(d->links),
		.state = le32_to_cpu(d->state),
		.result_known = le32_to_cpu(d->result_known),
		.removed = le32_to_cpu(d->removed),
	};
	if (times) {
		s->parent_atime = (struct timespec64) {
			(s64)le64_to_cpu(times->atime), le32_to_cpu(times->ansec),
		};
		s->parent_mtime = (struct timespec64) {
			(s64)le64_to_cpu(times->mtime), le32_to_cpu(times->mnsec),
		};
		s->parent_times_valid = true;
	}
	memcpy(s->name, d->name, sizeof(s->name));
	if (!s->name[0] || strnlen(s->name, sizeof(s->name)) == sizeof(s->name) ||
	    strchr(s->name, '/') || !strcmp(s->name, ".") || !strcmp(s->name, "..") ||
	    !uid_valid(s->uid) || !gid_valid(s->gid) || s->state > RNS_CREATE_UNKNOWN ||
	    !timespec64_valid(&s->atime) || !timespec64_valid(&s->mtime) ||
	    !timespec64_valid(&s->ctime) || le32_to_cpu(d->result_known) > 1 ||
	    le32_to_cpu(d->removed) > 1 ||
	    (times && ((unsigned long)s->parent_atime.tv_nsec >= NSEC_PER_SEC ||
		       (unsigned long)s->parent_mtime.tv_nsec >= NSEC_PER_SEC)))
		return -EBADMSG;
	return 0;
}

static int rns_store_blob(struct rns_persist_area *store, struct file *file,
			  struct rns_disk_block *block, u32 type, u64 object, u64 generation,
			  u64 first, void *data, u64 length, bool write)
{
	u64 done = 0;
	u32 bytes;
	int ret;

	while (done < length) {
		bytes = min_t(u64, RNS_DISK_DATA, length - done);
		ret = rns_store_block(store, file, block, type, object, first++, generation, bytes,
				      write);
		if (ret)
			return ret;
		if (write) {
			memcpy(block->data, (u8 *)data + done, bytes);
			ret = rns_store_write(file, block);
		} else if (le32_to_cpu(block->bytes) != bytes ||
			   (generation && le64_to_cpu(block->generation) != generation)) {
			ret = -EBADMSG;
		} else {
			memcpy((u8 *)data + done, block->data, bytes);
		}
		if (ret)
			return ret;
		done += bytes;
	}
	return 0;
}

struct rns_stop_anchor {
	struct vfsmount *mount;
	u64 ino;
	u32 generation;
	char name[64];
	struct rns_disk_identity parent;
};

static void rns_round_trash_name(char name[64], u64 incarnation, u64 event,
				 u64 ino, u32 generation)
{
	snprintf(name, 64, "%016llx-%016llx-%016llx-%08x", incarnation, event, ino, generation);
}

static int rns_preserve(struct rns_persist_area *store, u64 event,
			const struct rns_file_identity *identity, char *name,
			struct rns_disk_identity *parent_identity,
			struct rns_trash_ref **created, bool *lost,
			const struct rns_stop_anchor *anchor)
{
	struct rns_trash_ref *link;
	struct rns_saved_identity saved;
	const struct path *path;
	struct file *file;
	struct path parent;
	bool fresh = false;
	int ret;

	if (!identity->inode || S_ISDIR(identity->inode->i_mode))
		return 0;
	rns_round_trash_name(name, store->incarnation, event, identity->ino, identity->generation);
	if (anchor && strcmp(name, anchor->name))
		return -ESTALE;
	link = anchor ? rns_trash_round_lookup(&identity->path, name) :
		       rns_trash_round_prepare(&identity->path, name, &fresh);
	if (IS_ERR(link))
		return anchor && PTR_ERR(link) == -ENOENT ? -ESTALE : PTR_ERR(link);
	path = rns_trash_path(link);
	ret = rns_trash_parent_encode(link, &saved);
	if (!ret)
		rns_identity_encode(parent_identity, &saved);
	if (!ret && anchor && memcmp(parent_identity, &anchor->parent, sizeof(*parent_identity)))
		ret = -ESTALE;
	if (!ret && S_ISREG(identity->inode->i_mode)) {
		file = dentry_open(path,
				   O_RDONLY | O_LARGEFILE | O_NOATIME,
				   rns_storage_cred);
		ret = PTR_ERR_OR_ZERO(file);
		if (!IS_ERR(file)) {
			ret = rns_store_sync(file);
			rns_store_put(file);
		}
		/*
		 * A writeback error is reported to one fsync only, so a retried or
		 * concurrent fsync can succeed without the victim's content on disk.
		 * Compare with the state sampled at capture; lost content is final.
		 */
		if (identity->wb_sampled &&
		    filemap_check_wb_err(identity->inode->i_mapping, identity->wb_since)) {
			*lost = true;
			ret = 0;
		}
	}
	parent = (struct path){ .mnt = path->mnt, .dentry = dget_parent(path->dentry) };
	file = dentry_open(&parent, O_RDONLY | O_DIRECTORY, rns_storage_cred);
	dput(parent.dentry);
	if (IS_ERR(file)) {
		ret = ret ?: PTR_ERR(file);
	} else {
		ret = ret ?: rns_store_sync(file);
		rns_store_put(file);
	}
	if (fresh)
		*created = link;
	else
		rns_trash_forget(link);
	return ret;
}

static int rns_record_save(struct rns_persist_area *store, struct rns_disk_record *d,
			   const struct rns_log_view *v, char *route,
			   struct rns_trash_ref **created, bool *lost,
			   const struct rns_stop_anchor *anchor)
{
	struct rns_saved_view view;
	const struct rns_preimage *image = v->truncate ? &v->truncate->before :
					   v->write    ? &v->write->before :
							 NULL;
	struct rns_file_identity whiteout;
	int ret;

	if (!v->identity || !v->order || v->kind > RNS_RECORD_RENAME)
		return -EINVAL;
	d->chain = cpu_to_le64(v->chain_id);
	d->event = cpu_to_le64(v->event_id);
	d->order = cpu_to_le64(v->order);
	d->result = cpu_to_le64(v->result);
	d->position = cpu_to_le64(v->position);
	d->size = cpu_to_le64(v->size);
	d->from = cpu_to_le64(v->from);
	d->offset = cpu_to_le64(v->offset);
	d->length = cpu_to_le64(v->length);
	d->kind = cpu_to_le32(v->kind);
	d->method = cpu_to_le32(v->method);
	d->flags = cpu_to_le32(v->flags);
	d->mode = cpu_to_le32(v->mode);
	d->reserved = cpu_to_le32(RNS_DISK_TRASH_PARENTS);
	ret = rns_identity_save(&d->object, v->identity);
	if (!ret)
		ret = rns_path_route_encode(v->identity, rns_area_root(v->area), &view, route,
					    PATH_MAX);
	if (ret)
		return ret;
	rns_identity_encode(&d->root, &view.root);
	rns_identity_encode(&d->mount, &view.mount);
	d->route_bytes = cpu_to_le64(strlen(route) + 1);
	ret = rns_preserve(store, v->event_id, v->identity, d->object_trash,
			   &d->object_parent, &created[0], lost, anchor);
	if (ret)
		return ret;
	if (image) {
		d->payload = cpu_to_le64(image->length);
		d->old_position = cpu_to_le64(image->position);
		d->old_size = cpu_to_le64(image->old_size);
		d->requested_position =
			cpu_to_le64(v->truncate ? v->truncate->requested : v->write->position);
		d->requested = cpu_to_le64(v->write ? v->write->requested : 0);
		d->atime = cpu_to_le64(v->truncate ? v->truncate->atime.tv_sec :
						     v->write->atime.tv_sec);
		d->mtime = cpu_to_le64(v->truncate ? v->truncate->mtime.tv_sec :
						     v->write->mtime.tv_sec);
		d->ansec = cpu_to_le32(v->truncate ? v->truncate->atime.tv_nsec :
						     v->write->atime.tv_nsec);
		d->mnsec = cpu_to_le32(v->truncate ? v->truncate->mtime.tv_nsec :
						     v->write->mtime.tv_nsec);
		return 0;
	}
	if (v->kind != RNS_RECORD_RENAME) {
		if (!v->structure)
			return -EINVAL;
		ret = rns_slot_save(&d->source, v->structure, &d->source_parent);
		if (v->structure->parent_times_valid)
			d->reserved |= cpu_to_le32(RNS_DISK_PARENT_TIMES);
		if (v->kind == RNS_RECORD_UNLINK) {
			strscpy(d->trash, d->object_trash, sizeof(d->trash));
			d->trash_parent = d->object_parent;
		}
		return ret;
	}
	if (!v->rename || v->rename->source.parent_times_valid !=
			  v->rename->target.parent_times_valid)
		return -EINVAL;
	ret = rns_slot_save(&d->source, &v->rename->source, &d->source_parent);
	if (!ret)
		ret = rns_slot_save(&d->target, &v->rename->target, &d->target_parent);
	if (v->rename->source.parent_times_valid)
		d->reserved |= cpu_to_le32(RNS_DISK_PARENT_TIMES);
	d->rename_flags = cpu_to_le32(v->rename->flags);
	if (!ret && (v->rename->identity.inode || v->rename->identity.object_id)) {
		ret = rns_identity_save(&d->victim, &v->rename->identity);
		if (!ret)
			ret = rns_preserve(store, v->event_id, &v->rename->identity, d->trash,
					   &d->trash_parent, &created[1], lost, NULL);
	}
	if (!ret && v->rename->whiteout) {
		whiteout = (struct rns_file_identity){
			.path = { .mnt = v->identity->path.mnt,
				  .dentry = d_find_alias(v->rename->whiteout) },
			.inode = v->rename->whiteout,
			.ino = v->rename->whiteout_ino,
			.generation = v->rename->whiteout_generation,
		};
		ret = rns_identity_save(&d->whiteout, &whiteout);
		if (!ret)
			ret = rns_preserve(store, v->event_id, &whiteout, d->whiteout_trash,
					   &d->whiteout_parent, &created[2], lost, NULL);
		dput(whiteout.path.dentry);
	}
	return ret;
}

static int rns_record_header(struct rns_persist_area *store, struct file *file,
			     const struct rns_round *round, u64 position,
			     struct rns_disk_block *block, struct rns_manifest_record *record)
{
	struct rns_disk_record *d;
	u64 end, previous, route, payload;
	int ret;

	if (position < 2 || position >= le64_to_cpu(round->disk.end))
		return -EBADMSG;
	ret = rns_store_block(store, file, block, RNS_DISK_RECORD, le64_to_cpu(round->disk.event),
			      position, 0, 0, false);
	if (ret)
		return ret;
	d = (void *)block->data;
	end = le64_to_cpu(d->end);
	previous = le64_to_cpu(d->previous);
	route = le64_to_cpu(d->route_bytes);
	payload = le64_to_cpu(d->payload);
	if ((le32_to_cpu(d->reserved) & ~(RNS_DISK_PARENT_TIMES | RNS_DISK_TRASH_PARENTS)) ||
	    ((le32_to_cpu(d->reserved) & RNS_DISK_PARENT_TIMES) &&
	     le32_to_cpu(d->kind) <= RNS_RECORD_TRUNCATE) ||
	    le32_to_cpu(block->bytes) != rns_record_bytes(d) ||
	    d->chain != round->disk.chain ||
	    d->event != round->disk.event || !le64_to_cpu(d->order) || !route || route > PATH_MAX ||
	    payload > MAX_LFS_FILESIZE || end > le64_to_cpu(round->disk.end) ||
	    end != position + 1 + DIV_ROUND_UP_ULL(route, RNS_DISK_DATA) +
			    DIV_ROUND_UP_ULL(payload, RNS_DISK_DATA) ||
	    (previous && (previous < 2 || previous >= position)) ||
	    le32_to_cpu(d->kind) > RNS_RECORD_RENAME)
		return -EBADMSG;
	*record = (struct rns_manifest_record){
		.chain_id = le64_to_cpu(d->chain),
		.event_id = le64_to_cpu(d->event),
		.order = le64_to_cpu(d->order),
		.offset = position * RNS_DISK_BLOCK,
		.length = (end - position) * RNS_DISK_BLOCK,
		.payload_length = payload,
		.generation = le64_to_cpu(block->generation),
		.previous = previous,
	};
	return 0;
}

static struct rns_log_ref *rns_ref_new(struct rns_area *area, const struct rns_manifest_record *row)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_log_ref *ref;

	if (rns_cr_reclaim_is_worker()) {
		ref = rns_worker_ref ? *rns_worker_ref : NULL;
		if (ref)
			*rns_worker_ref = NULL;
	} else {
		ref = rns_persist_ref_prepare(GFP_KERNEL);
	}

	if (!ref)
		return ERR_PTR(-ENOMEM);
	refcount_set(&ref->refs, 1);
	ref->location = (struct rns_log_location){
		.area = rns_area_hold(area),
		.chain_id = row->chain_id,
		.event_id = row->event_id,
		.order = row->order,
		.generation = row->generation,
		.segment = row->event_id,
		.offset = row->offset,
		.length = row->length,
		.payload_length = row->payload_length,
	};
	list_add_tail(&ref->node, &store->references);
	return ref;
}

int rns_log_describe(const struct rns_log_ref *ref, struct rns_log_location *location)
{
	if (IS_ERR_OR_NULL(ref) || !location)
		return -EINVAL;
	*location = ref->location;
	return 0;
}

void rns_log_ref_discard(struct rns_log_ref *ref, bool reserved)
{
	struct rns_persist_area *store;

	if (!ref)
		return;
	store = rns_area_storage(ref->location.area);
	mutex_lock(&store->lock);
	if (reserved)
		ref->reserved++;
	else
		ref->reserved--;
	mutex_unlock(&store->lock);
}

static void rns_gc_queue(struct rns_area *area);

void rns_log_put(struct rns_log_ref *ref)
{
	struct rns_area *area;
	struct rns_persist_area *store;

	if (!ref || !refcount_dec_and_test(&ref->refs))
		return;
	area = ref->location.area;
	store = rns_area_storage(area);
	mutex_lock(&store->lock);
	list_del(&ref->node);
	rns_gc_queue(area);
	mutex_unlock(&store->lock);
	rns_ref_retire(ref);
	rns_area_put(area);
}

static int rns_chain_save(struct rns_persist_area *store, u64 chain, u64 baseline);

#define RNS_STOP_BATCH_RECORDS 32U
#define RNS_STOP_BATCH_BLOCKS (SZ_512K / RNS_DISK_BLOCK)
#define RNS_STOP_ANCHORS 4U

/* A draft is private to the STOP catalog; it is not a pending disk commit. */
struct rns_stop_batch {
	struct file *file, *parent;
	struct rns_round after;
	u64 base_generation, base_end, last_order;
	u64 chain, event;
	u32 records, next_anchor;
	struct rns_stop_anchor anchors[RNS_STOP_ANCHORS];
};

static bool rns_stop_batch_ext4(const struct super_block *sb)
{
	/* ext2 and ext3 share the same magic but are outside this rollout. */
	return sb->s_magic == EXT4_SUPER_MAGIC && !strcmp(sb->s_type->name, "ext4");
}

/* Zero means the record must take the ordinary save path. */
static u64 rns_stop_write_blocks(struct rns_persist_area *store,
				 const struct rns_log_view *view)
{
	const struct rns_file_identity *id = view->identity;
	u64 bytes, blocks;

	if (view->kind != RNS_RECORD_WRITE || !view->write || view->result <= 0 ||
	    !id || !id->path.mnt || !id->inode || !S_ISREG(id->inode->i_mode) ||
	    !rns_path_file_valid(id) || !rns_stop_batch_ext4(id->path.mnt->mnt_sb) ||
	    !rns_stop_batch_ext4(file_inode(store->directory)->i_sb))
		return 0;
	bytes = view->write->before.length;
	if (bytes != view->result || bytes > SZ_512K)
		return 0;
	blocks = 1 + DIV_ROUND_UP(PATH_MAX, RNS_DISK_DATA) +
		 DIV_ROUND_UP_ULL(bytes, RNS_DISK_DATA);
	return blocks <= RNS_STOP_BATCH_BLOCKS ? blocks : 0;
}

static void rns_stop_anchors_clear(struct rns_stop_batch *batch)
{
	u32 i;

	for (i = 0; i < RNS_STOP_ANCHORS; i++) {
		if (batch->anchors[i].mount)
			mntput(batch->anchors[i].mount);
		batch->anchors[i].mount = NULL;
	}
	batch->next_anchor = 0;
}

static const struct rns_stop_anchor *
rns_stop_anchor_find(const struct rns_stop_batch *batch, const struct rns_file_identity *id)
{
	u32 i;

	for (i = 0; i < RNS_STOP_ANCHORS; i++) {
		const struct rns_stop_anchor *a = &batch->anchors[i];

		if (a->mount == id->path.mnt && a->ino == id->ino &&
		    a->generation == id->generation)
			return a;
	}
	return NULL;
}

static void rns_stop_anchor_add(struct rns_stop_batch *batch,
				const struct rns_log_view *view,
				const struct rns_disk_record *record)
{
	const struct rns_file_identity *id = view->identity;
	struct rns_stop_anchor *a;

	if (!record->object_trash[0])
		return;
	a = &batch->anchors[batch->next_anchor++ % RNS_STOP_ANCHORS];
	if (a->mount)
		mntput(a->mount);
	a->mount = mntget(id->path.mnt);
	a->ino = id->ino;
	a->generation = id->generation;
	a->parent = record->object_parent;
	strscpy(a->name, record->object_trash, sizeof(a->name));
}

static bool rns_stop_batch_fits(const struct rns_stop_batch *batch,
				const struct rns_log_view *view, u64 blocks)
{
	u64 used = le64_to_cpu(batch->after.disk.end) - batch->base_end;

	return batch->after.disk.chain == cpu_to_le64(view->chain_id) &&
	       batch->after.disk.event == cpu_to_le64(view->event_id) &&
	       batch->records < RNS_STOP_BATCH_RECORDS &&
	       used + blocks <= RNS_STOP_BATCH_BLOCKS;
}

static int rns_stop_batch_finish(struct rns_persist_area *store,
				 struct rns_stop_batch *batch, bool commit)
{
	struct rns_round on_disk;
	int ret = 0;

	if (!batch->file)
		return 0;
	mutex_lock(&store->lock);
	if (commit) {
		ret = store->pending_file ? -EBUSY :
			rns_round_read(store, batch->file, le64_to_cpu(batch->after.disk.chain),
				       le64_to_cpu(batch->after.disk.event), &on_disk);
		if (!ret && (on_disk.generation != batch->base_generation ||
			     le64_to_cpu(on_disk.disk.end) != batch->base_end))
			ret = -ESTALE;
		/* Failure here cannot publish a header; the draft has made no links. */
		if (!ret)
			ret = rns_store_sync(batch->file);
		if (!ret) {
			store->before = on_disk;
			store->after = batch->after;
			store->pending_file = get_file(batch->file);
			store->pending_parent = get_file(batch->parent);
			store->pending_ready = true;
			store->pending_stop_data_synced = true;
			ret = rns_round_confirm(store);
			store->highwater.event_highwater =
				max(store->highwater.event_highwater,
				    le64_to_cpu(batch->after.disk.event));
			store->highwater.order_highwater =
				max3(store->highwater.order_highwater, batch->last_order,
				     le64_to_cpu(batch->after.disk.seal));
		}
	}
	rns_store_put(batch->file);
	rns_store_put(batch->parent);
	batch->file = NULL;
	batch->parent = NULL;
	batch->records = 0;
	mutex_unlock(&store->lock);
	return ret;
}

static int rns_save_one(struct rns_area *area, const struct rns_catalog_event *event,
			const struct rns_log_view *view, struct rns_log_item *item,
			struct rns_catalog *catalog, struct rns_log_ref **ref,
			struct rns_stop_batch *batch, const struct rns_stop_anchor *anchor)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_disk_block *block;
	struct rns_disk_record *record;
	struct rns_manifest_record row;
	struct rns_round round;
	struct rns_trash_ref *created[3] = {};
	struct file *parent, *file;
	char *route;
	u64 position, bytes, payload, done, last, config;
	size_t filled;
	bool fresh, handed = false, lost = false;
	int ret, i;

	block = rns_store_alloc(sizeof(*block));
	record = rns_store_alloc(sizeof(*record) + PATH_MAX);
	if (!block || !record) {
		ret = -ENOMEM;
		goto free;
	}
	route = (void *)(record + 1);
	mutex_lock(&store->lock);
	if (anchor && batch->file) {
		if (view->order <= batch->last_order) {
			ret = -ESTALE;
			goto unlock;
		}
		parent = get_file(batch->parent);
		file = get_file(batch->file);
		round = batch->after;
		rns_round_metadata(&round, event);
		goto append;
	}
	ret = rns_round_confirm(store);
	if (!ret)
		ret = rns_chain_save(store, event->chain_id, event->baseline);
	if (ret)
		goto unlock;
	parent = rns_round_parent(store, event->chain_id, true);
	if (IS_ERR(parent)) {
		ret = PTR_ERR(parent);
		goto unlock;
	}
	file = rns_round_file(parent, event->event_id, true, &fresh);
	if (IS_ERR(file)) {
		ret = PTR_ERR(file);
		rns_store_put(parent);
		goto unlock;
	}
	if (fresh) {
		ret = rns_config_select(area, event, &config);
		if (ret) {
			int cleanup = rns_store_remove(parent, file);

			ret = cleanup ?: ret;
			goto put;
		}
		/* Commit an empty prefix before data I/O can leave an orphan tail. */
		round = (struct rns_round){
			.generation = 1, .bytes = sizeof(round.disk),
			.disk.end = cpu_to_le64(2), .disk.config = cpu_to_le64(config),
		};
		rns_round_metadata(&round, event);
		store->before = (struct rns_round){};
		store->after = round;
		store->pending_file = get_file(file);
		store->pending_parent = get_file(parent);
		store->pending_ready = true;
		ret = rns_round_confirm(store);
		if (ret)
			goto put;
	} else {
		ret = rns_round_read(store, file, event->chain_id, event->event_id, &round);
		if (ret)
			goto put;
	}
	if (round.disk.consumed || round.generation == U64_MAX) {
		ret = round.disk.consumed ? -ESTALE : -EOVERFLOW;
		goto put;
	}
	last = le64_to_cpu(round.disk.tail);
	if (view && last) {
		ret = rns_record_header(store, file, &round, last, block, &row);
		if (ret)
			goto put;
		if (view->order <= row.order) {
			/* An acknowledged append may precede M4's reference installation. */
			while (row.order > view->order && row.previous) {
				ret = rns_record_header(store, file, &round, row.previous, block,
							&row);
				if (ret)
					goto put;
			}
			ret = row.order == view->order ? 0 : -ESTALE;
			if (!ret && ref) {
				*ref = rns_ref_new(area, &row);
				ret = PTR_ERR_OR_ZERO(*ref);
			}
			goto put;
		}
	}
	if (!view && (le64_to_cpu(round.disk.records) != event->stats.ops_captured ||
		      le64_to_cpu(round.disk.bytes) != event->stats.bytes_logged)) {
		ret = -ENODATA;
		goto put;
	}
	if (anchor) {
		batch->base_generation = round.generation;
		batch->base_end = le64_to_cpu(round.disk.end);
	} else {
		store->before = round;
	}
	rns_round_metadata(&round, event);
	round.generation++;
append:
	position = le64_to_cpu(round.disk.end);
	if (view) {
		ret = rns_record_save(store, record, view, route, created, &lost, anchor);
		if (ret)
			goto put;
		if (lost) {
			/* Restore must not undo this event with the victim's stale content. */
			round.disk.state |= cpu_to_le32(RNS_TURN_INCOMPLETE);
			if (item)
				rns_cr_log_unrestorable(item);
			else
				rns_cr_catalog_unrestorable(catalog);
		}
		bytes = le64_to_cpu(record->route_bytes);
		payload = le64_to_cpu(record->payload);
		record->previous = round.disk.tail;
		last = position + 1 + DIV_ROUND_UP_ULL(bytes, RNS_DISK_DATA);
		record->end = cpu_to_le64(last + DIV_ROUND_UP_ULL(payload, RNS_DISK_DATA));
		if (le64_to_cpu(record->end) >= RNS_DISK_LIMIT) {
			ret = -EFBIG;
			goto put;
		}
		ret = rns_store_blob(store, file, block, RNS_DISK_BYTES, event->event_id,
				     round.generation, position + 1, route, bytes, true);
		for (done = 0; !ret && done < payload; done += filled) {
			bytes = min_t(u64, RNS_DISK_DATA, payload - done);
			rns_store_block(store, NULL, block, RNS_DISK_BYTES, event->event_id, last++,
					round.generation, bytes, true);
			ret = item ? rns_cr_log_read(item, block->data, bytes, &filled) :
				      rns_cr_catalog_read(catalog, block->data, bytes, &filled);
			if (!ret && filled != bytes)
				ret = -ENODATA;
			if (!ret)
				ret = rns_store_write(file, block);
			if (ret)
				break;
		}
		if (ret)
			goto put;
		rns_store_block(store, NULL, block, RNS_DISK_RECORD, event->event_id, position,
				round.generation, rns_record_bytes(record), true);
		memcpy(block->data, record, le32_to_cpu(block->bytes));
		ret = rns_store_write(file, block);
		if (ret)
			goto put;
		round.disk.tail = cpu_to_le64(position);
		round.disk.end = record->end;
		le64_add_cpu(&round.disk.records, 1);
		le64_add_cpu(&round.disk.bytes, payload);
	}
	if (anchor) {
		if (!batch->file) {
			batch->file = get_file(file);
			batch->parent = get_file(parent);
		}
		batch->after = round;
		batch->last_order = view->order;
		batch->records++;
		ret = 0;
		goto put;
	}
	handed = true;
	store->after = round;
	store->pending_file = get_file(file);
	store->pending_parent = get_file(parent);
	store->pending_ready = true;
	ret = rns_round_confirm(store);
	/* Only a successfully published single-record save can seed lookup. */
	if (!ret && batch && !lost)
		rns_stop_anchor_add(batch, view, record);
	if (!ret && view && ref) {
		ret = rns_record_header(store, file, &round, position, block, &row);
		if (!ret) {
			*ref = rns_ref_new(area, &row);
			ret = PTR_ERR_OR_ZERO(*ref);
		}
	}
	store->highwater.event_highwater = max(store->highwater.event_highwater, event->event_id);
	store->highwater.order_highwater = max(store->highwater.order_highwater,
					       max(event->seal_order, view ? view->order : 0));
put:
	for (i = 0; i < ARRAY_SIZE(created); i++) {
		if (handed)
			rns_trash_forget(created[i]);
		else
			rns_trash_retire(created[i]);
	}
	rns_store_put(file);
	rns_store_put(parent);
unlock:
	mutex_unlock(&store->lock);
free:
	rns_store_free(block, sizeof(*block));
	rns_store_free(record, sizeof(*record) + PATH_MAX);
	return ret;
}

int rns_log_save(struct rns_log_item *item, struct rns_log_ref **stored)
{
	struct rns_catalog_event event;
	struct rns_log_view view;
	int ret;

	if (!stored)
		return -EINVAL;
	*stored = NULL;
	ret = rns_cr_log_view(item, &view);
	if (ret)
		return ret;
	event = (struct rns_catalog_event){
		.chain_id = view.chain_id,
		.event_id = view.event_id,
		.baseline = view.baseline,
		.start_order = view.start_order,
		.seal_order = view.seal_order,
		.stats = view.stats,
		.state = view.state,
		.label_len = view.label_len,
		.policy = view.policy,
		.rules = view.rules,
	};
	memcpy(event.label, view.label, sizeof(event.label));
	ret = rns_save_one(view.area, &event, &view, item, NULL, stored, NULL, NULL);
	if (ret && IS_ERR(*stored))
		*stored = NULL;
	return ret;
}

int rns_log_save_event(struct rns_area *area, const struct rns_catalog_event *event,
		       struct rns_log_index **index)
{
	struct rns_persist_reader reader = { .area = area,
					     .chain_id = event->chain_id,
					     .chain_bound = true };
	int ret;

	*index = NULL;
	ret = rns_save_one(area, event, NULL, NULL, NULL, NULL, NULL, NULL);
	if (!ret) {
		*index = rns_persist_index_open(&reader, area, event->event_id);
		if (IS_ERR(*index)) {
			ret = PTR_ERR(*index);
			*index = NULL;
		}
	}
	return ret;
}

static int rns_reader_round(const struct rns_persist_reader *reader, u64 event, struct file **file,
			    struct rns_round *round)
{
	struct rns_persist_area *store = rns_area_storage(reader->area);
	struct rns_event_cursor cursor = {};
	struct file *parent;
	u64 chain = reader->chain_id;
	int ret;

	if (!reader->chain_bound) {
		while (!(ret = rns_visible_next(store, NULL, &cursor, round)))
			if (le64_to_cpu(round->disk.event) == event) {
				chain = le64_to_cpu(round->disk.chain);
				break;
			}
		if (ret)
			return ret;
	}
	parent = rns_round_parent(store, chain, false);
	if (IS_ERR(parent))
		return PTR_ERR(parent);
	*file = rns_round_file(parent, event, false, NULL);
	rns_store_put(parent);
	if (IS_ERR(*file))
		return PTR_ERR(*file);
	ret = rns_round_read(store, *file, chain, event, round);
	if (ret) {
		rns_store_put(*file);
		*file = NULL;
	}
	return ret;
}

bool rns_persist_history_admitted(struct rns_area *area)
{
	struct rns_persist_area *store = rns_area_storage(area);

	return store && READ_ONCE(store->admitted);
}

struct rns_log_index *rns_persist_index_open(const struct rns_persist_reader *reader,
					     struct rns_area *area, u64 event_id)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_log_index *index;
	struct rns_round round;
	struct file *file;
	int ret = 0;

	if (!store || !store->admitted)
		return ERR_PTR(-ENODATA);
	if (rns_cr_reclaim_is_worker()) {
		index = rns_worker_index ? *rns_worker_index : NULL;
		if (index)
			*rns_worker_index = NULL;
	} else {
		index = rns_persist_index_prepare(GFP_KERNEL);
	}
	if (!index)
		return ERR_PTR(-ENOMEM);
	mutex_lock(&store->lock);
	index->reader = reader ? *reader : (struct rns_persist_reader){};
	index->reader.area = area;
	index->reader.event_id = event_id;
	index->highwater = store->highwater;
	index->reader.header = &index->highwater;
	index->reader.owner = index;
	refcount_set(&index->refs, 1);
	if (reader && reader->owner && reader->owner->directories_ready) {
		index->parent = reader->owner;
		refcount_inc(&index->parent->refs);
	}
	if (event_id) {
		ret = rns_reader_round(&index->reader, event_id, &file, &round);
		if (!ret) {
			index->reader.chain_id = le64_to_cpu(round.disk.chain);
			index->reader.chain_bound = true;
			rns_store_put(file);
		}
	}
	if (!ret) {
		rns_area_hold(area);
		list_add_tail(&index->node, &store->readers);
	}
	mutex_unlock(&store->lock);
	if (ret) {
		rns_persist_index_put(index->parent);
		rns_index_retire(index);
		return ERR_PTR(ret);
	}
	return index;
}

struct rns_log_index *rns_persist_index_area(struct rns_area *area)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_log_index *index;

	if (!rns_persist_history_admitted(area))
		return NULL;
	mutex_lock(&store->lock);
	index = store->prepared;
	if (index && !refcount_inc_not_zero(&index->refs))
		index = NULL;
	mutex_unlock(&store->lock);
	return index ?: rns_persist_index_open(NULL, area, 0);
}

struct rns_log_index *rns_persist_index_current(struct rns_log_ref *ref)
{
	struct rns_persist_reader reader = { .area = ref->location.area,
					     .chain_id = ref->location.chain_id,
					     .chain_bound = true };

	return rns_persist_index_open(&reader, reader.area, ref->location.event_id);
}

const struct rns_persist_reader *rns_persist_index_reader(struct rns_log_index *index)
{
	return index ? &index->reader : NULL;
}

void rns_persist_index_discard(struct rns_log_index *index, bool reserved)
{
	struct rns_persist_area *store;

	if (!index)
		return;
	store = rns_area_storage(index->reader.area);
	mutex_lock(&store->lock);
	index->reserved = reserved;
	mutex_unlock(&store->lock);
}

void rns_persist_index_put(struct rns_log_index *index)
{
	struct rns_persist_area *store;
	struct rns_area *area;

	if (IS_ERR_OR_NULL(index) || !refcount_dec_and_test(&index->refs))
		return;
	area = index->reader.area;
	store = rns_area_storage(area);
	mutex_lock(&store->lock);
	list_del(&index->node);
	if (store->prepared == index)
		store->prepared = NULL;
	rns_gc_queue(area);
	mutex_unlock(&store->lock);
	rns_persist_index_put(index->parent);
	rns_store_free(index->directories, index->directory_bytes);
	rns_index_retire(index);
	rns_area_put(area);
}

int rns_persist_event_next(const struct rns_persist_reader *reader, const u64 *chain_id,
			   struct rns_event_cursor *cursor, struct rns_manifest_event *event)
{
	struct rns_persist_area *store = rns_area_storage(reader->area);
	struct rns_round round;
	int ret;

	mutex_lock(&store->lock);
	ret = rns_visible_next(store, chain_id, cursor, &round);
	if (!ret)
		rns_round_event(&round, &event->event);
	if (!ret)
		event->config_id = le64_to_cpu(round.disk.config);
	mutex_unlock(&store->lock);
	return ret;
}

int rns_persist_event_read(const struct rns_persist_reader *reader, u64 chain_id, u64 event_id,
			   struct rns_manifest_event *event)
{
	struct rns_persist_area *store = rns_area_storage(reader->area);
	struct rns_persist_reader scope = *reader;
	struct rns_round round;
	struct file *file;
	int ret;

	scope.chain_id = chain_id;
	scope.chain_bound = true;
	mutex_lock(&store->lock);
	ret = rns_reader_round(&scope, event_id, &file, &round);
	if (!ret) {
		ret = round.disk.consumed && !rns_consumption_visible(store, event_id) ?
		      -ENOENT : 0;
		if (!ret)
			rns_round_event(&round, &event->event);
		if (!ret)
			event->config_id = le64_to_cpu(round.disk.config);
		rns_store_put(file);
	}
	mutex_unlock(&store->lock);
	return ret;
}

int rns_persist_visit_event(const struct rns_persist_reader *reader, u64 event_id,
			    int (*visit)(void *, const struct rns_catalog_event *,
					 struct rns_exclusions **),
			    void *context)
{
	struct rns_manifest_event event;
	struct rns_exclusions *rules;
	struct rns_policy *policy;
	int ret;

	ret = rns_persist_event_read(reader, reader->chain_id, event_id, &event);
	if (ret)
		return ret;
	ret = rns_config_event_load(reader->area, event.config_id, &policy, &rules);
	if (ret)
		return ret;
	event.event.policy = policy;
	event.event.rules = rules;
	ret = visit(context, &event.event, &rules);
	rns_exclusions_put(rules);
	rns_policy_put(policy);
	return ret;
}

int rns_persist_record_next(const struct rns_persist_reader *reader, u64 event_id, bool reverse,
			    u64 *index, struct rns_manifest_record *record)
{
	struct rns_persist_area *store = rns_area_storage(reader->area);
	struct rns_disk_block *block = rns_store_alloc(sizeof(*block));
	struct rns_round round;
	struct file *file;
	u64 position;
	int ret;

	if (!block)
		return -ENOMEM;
	mutex_lock(&store->lock);
	ret = rns_reader_round(reader, event_id, &file, &round);
	if (ret)
		goto out;
	position = reverse ? le64_to_cpu(round.disk.tail) : 2;
	if (*index) {
		ret = rns_record_header(store, file, &round, *index, block, record);
		if (ret)
			goto put;
		position = reverse ? record->previous : *index + record->length / RNS_DISK_BLOCK;
	}
	ret = !position || position >= le64_to_cpu(round.disk.end) ?
		      -ENOENT :
		      rns_record_header(store, file, &round, position, block, record);
	if (!ret)
		*index = position;
put:
	rns_store_put(file);
out:
	mutex_unlock(&store->lock);
	rns_store_free(block, sizeof(*block));
	return ret;
}

static void rns_record_view(const struct rns_disk_record *d, struct rns_log_view *view)
{
	*view = (struct rns_log_view){
		.chain_id = le64_to_cpu(d->chain),
		.event_id = le64_to_cpu(d->event),
		.order = le64_to_cpu(d->order),
		.kind = le32_to_cpu(d->kind),
		.result = (s64)le64_to_cpu(d->result),
		.position = le64_to_cpu(d->position),
		.size = le64_to_cpu(d->size),
		.from = le64_to_cpu(d->from),
		.offset = le64_to_cpu(d->offset),
		.length = le64_to_cpu(d->length),
		.method = le32_to_cpu(d->method),
		.flags = le32_to_cpu(d->flags),
		.mode = le32_to_cpu(d->mode),
	};
}

static int rns_byte_view(const struct rns_disk_record *d, struct rns_log_view *view,
			 struct rns_write_record *write, struct rns_truncate_record *truncate)
{
	struct rns_preimage image = { .position = le64_to_cpu(d->old_position),
				      .old_size = le64_to_cpu(d->old_size),
				      .length = le64_to_cpu(d->payload) };
	struct timespec64 atime = { (s64)le64_to_cpu(d->atime), le32_to_cpu(d->ansec) };
	struct timespec64 mtime = { (s64)le64_to_cpu(d->mtime), le32_to_cpu(d->mnsec) };

	if (image.position < 0 || image.old_size < 0 || image.position > MAX_LFS_FILESIZE ||
	    image.length > MAX_LFS_FILESIZE - image.position ||
	    (image.length &&
	     (image.position > image.old_size || image.length > image.old_size - image.position)) ||
	    !timespec64_valid(&atime) || !timespec64_valid(&mtime))
		return -EBADMSG;
	if (view->kind == RNS_RECORD_TRUNCATE) {
		*truncate = (struct rns_truncate_record){
			.before = image,
			.requested = le64_to_cpu(d->requested_position),
			.atime = atime,
			.mtime = mtime,
		};
		INIT_LIST_HEAD(&truncate->before.blocks);
		view->truncate = truncate;
	} else {
		*write = (struct rns_write_record){
			.before = image,
			.position = le64_to_cpu(d->requested_position),
			.requested = le64_to_cpu(d->requested),
			.atime = atime,
			.mtime = mtime,
		};
		INIT_LIST_HEAD(&write->before.blocks);
		view->write = write;
	}
	return 0;
}

int rns_log_read(struct rns_log_ref *ref, u64 offset, void *buffer, size_t length)
{
	struct rns_persist_area *store = rns_area_storage(ref->location.area);
	struct rns_disk_block *block = rns_store_alloc(sizeof(*block));
	struct rns_disk_record *d;
	struct rns_persist_reader reader = { .area = ref->location.area,
					     .chain_id = ref->location.chain_id,
					     .chain_bound = true };
	struct rns_manifest_record row;
	struct rns_round round;
	struct file *file;
	u64 first, position;
	u32 within, take;
	int ret;

	if (!block)
		return -ENOMEM;
	ret = -EINVAL;
	if (!length || length > PAGE_SIZE || offset > ref->location.payload_length ||
	    length > ref->location.payload_length - offset)
		goto free;
	mutex_lock(&store->lock);
	ret = rns_reader_round(&reader, ref->location.event_id, &file, &round);
	if (ret)
		goto unlock;
	ret = rns_record_header(store, file, &round, ref->location.offset / RNS_DISK_BLOCK, block,
				&row);
	if (!ret &&
	    (row.order != ref->location.order || row.generation != ref->location.generation ||
	     row.length != ref->location.length ||
	     row.payload_length != ref->location.payload_length))
		ret = -ESTALE;
	if (ret)
		goto put;
	d = (void *)block->data;
	first = row.offset / RNS_DISK_BLOCK + 1 +
		DIV_ROUND_UP_ULL(le64_to_cpu(d->route_bytes), RNS_DISK_DATA);
	while (length) {
		position = offset / RNS_DISK_DATA;
		within = offset % RNS_DISK_DATA;
		take = min_t(size_t, length, RNS_DISK_DATA - within);
		ret = rns_store_block(store, file, block, RNS_DISK_BYTES, row.event_id,
				      first + position, 0, 0, false);
		if (!ret && (le64_to_cpu(block->generation) != row.generation ||
			     le32_to_cpu(block->bytes) !=
				     min_t(u64, RNS_DISK_DATA,
					   row.payload_length - position * RNS_DISK_DATA)))
			ret = -EBADMSG;
		if (ret)
			break;
		memcpy(buffer, block->data + within, take);
		buffer += take;
		offset += take;
		length -= take;
	}
put:
	rns_store_put(file);
unlock:
	mutex_unlock(&store->lock);
free:
	rns_store_free(block, sizeof(*block));
	return ret;
}

static int rns_directory_compare(const void *a, const void *b)
{
	const struct rns_directory_entry *left = a, *right = b;

	return memcmp(&left->original, &right->original, sizeof(left->original));
}

static int rns_directory_add(struct rns_log_index *index, const struct rns_disk_identity *original,
			     const struct rns_disk_identity *replacement, u64 order)
{
	struct rns_directory_entry entry = {}, *grown;
	size_t bytes;
	int ret = rns_identity_decode(original, &entry.original);

	if (!ret && replacement)
		ret = rns_identity_decode(replacement, &entry.replacement);
	if (ret || entry.original.mode != S_IFDIR || !entry.original.ino)
		return ret ?: -EBADMSG;
	entry.order = order;
	if (index->directory_count == index->directory_bytes / sizeof(entry)) {
		if (check_mul_overflow(index->directory_bytes ?: 16 * sizeof(entry), (size_t)2,
				       &bytes))
			return -EOVERFLOW;
		grown = rns_store_alloc(bytes);
		if (!grown)
			return -ENOMEM;
		memcpy(grown, index->directories, index->directory_count * sizeof(entry));
		rns_store_free(index->directories, index->directory_bytes);
		index->directories = grown;
		index->directory_bytes = bytes;
	}
	index->directories[index->directory_count++] = entry;
	return 0;
}

static struct rns_log_index *rns_directory_owner(struct rns_log_index *index)
{
	while (index && index->parent)
		index = index->parent;
	return index;
}

/* Caller holds an immutable management scope. Each record header is visited once. */
int rns_persist_prepare_directories(struct rns_log_index *index)
{
	struct rns_persist_area *store;
	struct rns_disk_block *block;
	struct rns_disk_record *d;
	struct rns_event_cursor cursor = {};
	struct rns_manifest_record record;
	struct rns_persist_reader reader;
	struct rns_round round;
	struct file *file;
	u64 at;
	size_t i, out;
	int ret;

	index = rns_directory_owner(index);
	if (!index || index->directories_ready)
		return index ? 0 : -EINVAL;
	store = rns_area_storage(index->reader.area);
	block = rns_store_alloc(sizeof(*block));
	if (!block)
		return -ENOMEM;
	/* A failed preparation restarts before any inverse side effect. */
	index->directory_count = 0;
	mutex_lock(&store->lock);
	for (at = 0; at < store->manifest_blocks; at++) {
		ret = rns_store_block(store, store->manifest, block, 0, 0, at, 0, 0, false);
		if (ret)
			goto unlock;
		if (le32_to_cpu(block->type) != RNS_DISK_MAPPING)
			continue;
		if (le32_to_cpu(block->bytes) != 2 * sizeof(struct rns_disk_identity)) {
			ret = -EBADMSG;
			goto unlock;
		}
		ret = rns_directory_add(index, (void *)block->data,
					(void *)(block->data + sizeof(struct rns_disk_identity)),
					at + 1);
		if (ret)
			goto unlock;
	}
	while (!(ret = rns_round_next(store, NULL, &cursor, &round, false))) {
		reader = index->reader;
		reader.chain_bound = true;
		reader.chain_id = le64_to_cpu(round.disk.chain);
		ret = rns_reader_round(&reader, le64_to_cpu(round.disk.event), &file, &round);
		if (ret)
			goto unlock;
		at = le64_to_cpu(round.disk.tail);
		while (at) {
			ret = rns_record_header(store, file, &round, at, block, &record);
			if (ret)
				break;
			d = (void *)block->data;
			if (!d->result &&
			    ((le32_to_cpu(d->kind) == RNS_RECORD_RMDIR && d->source.removed) ||
			     (le32_to_cpu(d->kind) == RNS_RECORD_RENAME && d->target.removed &&
			      le32_to_cpu(d->victim.mode) == S_IFDIR)))
				ret = rns_directory_add(index,
							le32_to_cpu(d->kind) == RNS_RECORD_RMDIR ?
								&d->object :
								&d->victim,
							NULL, record.order);
			if (ret)
				break;
			at = record.previous;
		}
		rns_store_put(file);
		if (ret)
			goto unlock;
	}
	if (ret == -ENOENT)
		ret = 0;
	if (ret)
		goto unlock;
	sort(index->directories, index->directory_count, sizeof(*index->directories),
	     rns_directory_compare, NULL);
	/* A mapping is stronger evidence than a former removal of the same identity. */
	for (i = 0, out = 0; i < index->directory_count; i++) {
		if (out &&
		    !rns_directory_compare(&index->directories[out - 1], &index->directories[i])) {
			if (index->directories[i].replacement.ino &&
			    (!index->directories[out - 1].replacement.ino ||
			     index->directories[i].order > index->directories[out - 1].order))
				index->directories[out - 1] = index->directories[i];
		} else {
			index->directories[out++] = index->directories[i];
		}
	}
	index->directory_count = out;
	index->directories_ready = true;
	store->prepared = index;
unlock:
	mutex_unlock(&store->lock);
	rns_store_free(block, sizeof(*block));
	return ret;
}

static const struct rns_directory_entry *
rns_directory_find(struct rns_log_index *index, const struct rns_saved_identity *identity)
{
	size_t low = 0, high;
	int cmp;

	index = rns_directory_owner(index);
	if (!index || !index->directories_ready)
		return NULL;
	high = index->directory_count;
	while (low < high) {
		size_t middle = low + (high - low) / 2;

		cmp = memcmp(identity, &index->directories[middle].original, sizeof(*identity));
		if (!cmp)
			return &index->directories[middle];
		if (cmp < 0)
			high = middle;
		else
			low = middle + 1;
	}
	return NULL;
}

static int rns_directory_native(const struct rns_persist_reader *reader, struct vfsmount *mount,
				const struct rns_saved_identity *saved,
				struct rns_file_identity *identity)
{
	const struct rns_directory_entry *entry;
	int ret = rns_path_identity_decode(mount, saved, identity);

	if (!ret || (ret != -ESTALE && ret != -ENOENT) || saved->mode != S_IFDIR)
		return ret;
	ret = rns_cr_directory_origin(reader->area, mount, saved, identity);
	if (ret)
		return ret < 0 ? ret : 0;
	entry = rns_directory_find(reader->owner, saved);
	return entry ? rns_path_identity_missing(mount, saved, entry->order, identity) : -ESTALE;
}

int rns_persist_directory_resolve(struct rns_log_index *index,
				  const struct rns_file_identity *original,
				  struct rns_file_identity *identity)
{
	const struct rns_directory_entry *entry;
	struct rns_saved_identity saved;
	size_t depth = 0;
	int ret;

	memset(identity, 0, sizeof(*identity));
	index = rns_directory_owner(index);
	ret = rns_persist_prepare_directories(index);
	if (!ret)
		ret = rns_path_identity_encode(original, &saved);
	if (ret)
		return ret;
	while ((entry = rns_directory_find(index, &saved)) && entry->replacement.ino) {
		if (++depth > index->directory_count)
			return -EBADMSG;
		saved = entry->replacement;
	}
	if (!depth)
		return 0;
	ret = rns_directory_native(&index->reader, original->path.mnt, &saved, identity);
	return ret ?: 1;
}

struct rns_decoded {
	struct rns_disk_record disk;
	struct rns_log_view view;
	struct rns_write_record write;
	struct rns_truncate_record truncate;
	struct rns_rename_state rename;
	struct rns_file_identity identity[5]; /* object, parent, target parent, victim, whiteout */
	struct rns_trash_ref *trash;
	struct rns_log_ref *ref;
	char route[PATH_MAX];
};

static int rns_native_load(const struct rns_persist_reader *reader, struct vfsmount *mount,
			   const struct rns_disk_identity *disk, const char *name,
			   const struct rns_disk_identity *parent,
			   struct rns_file_identity *identity, struct rns_trash_ref **trash)
{
	struct rns_saved_identity saved, actual, directory;
	struct rns_trash_ref *link;
	int ret = rns_identity_decode(disk, &saved);

	if (ret || !saved.ino)
		return ret;
	if (!name || !*name)
		return rns_directory_native(reader, mount, &saved, identity);
	if (strnlen(name, 64) == 64)
		return -EBADMSG;
	if (parent) {
		ret = rns_identity_decode(parent, &directory);
		if (ret || directory.mode != S_IFDIR || !directory.ino)
			return ret ?: -EBADMSG;
	}
	link = rns_trash_reopen(mount, parent ? &directory : NULL, name,
				saved.ino, saved.generation);
	if (IS_ERR(link))
		return PTR_ERR(link);
	ret = rns_path_identity_get(rns_trash_path(link), identity);
	if (!ret)
		ret = rns_path_identity_encode(identity, &actual);
	if (!ret && memcmp(&actual, &saved, sizeof(actual)))
		ret = -ESTALE;
	if (!ret && trash)
		*trash = link;
	else
		rns_trash_forget(link);
	return ret;
}

static void rns_bind_slot(struct rns_structural_state *slot, const struct rns_file_identity *parent)
{
	slot->parent = parent->path;
	slot->parent_inode = parent->inode;
	slot->parent_ino = parent->ino;
	slot->parent_generation = parent->generation;
	slot->parent_object_id = parent->object_id;
	slot->parent_saved = parent->saved;
}

int rns_persist_visit_record(const struct rns_persist_reader *reader, struct rns_area *area,
			     u64 position,
			     int (*visit)(void *, const struct rns_log_view *,
					  struct rns_log_ref **, struct rns_trash_ref **),
			     void *context)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_decoded *decoded = rns_store_alloc(sizeof(*decoded));
	struct rns_disk_block *block = rns_store_alloc(sizeof(*block));
	struct rns_manifest_record row;
	struct rns_saved_view route;
	struct rns_round round;
	struct rns_disk_record *d;
	struct rns_log_view *v;
	struct vfsmount *mount = NULL;
	struct file *file;
	bool parents;
	int ret, i;

	if (!decoded || !block) {
		ret = -ENOMEM;
		goto out;
	}
	ret = rns_persist_prepare_directories(reader->owner);
	if (ret)
		goto out;
	d = &decoded->disk;
	v = &decoded->view;
	mutex_lock(&store->lock);
	ret = rns_reader_round(reader, reader->event_id, &file, &round);
	if (!ret) {
		ret = rns_record_header(store, file, &round, position, block, &row);
		if (!ret) {
			decoded->ref = rns_ref_new(area, &row);
			ret = PTR_ERR_OR_ZERO(decoded->ref);
			if (ret)
				decoded->ref = NULL;
		}
		if (!ret) {
			/* Keep the validated header before reusing the block for its path. */
			memcpy(d, block->data, le32_to_cpu(block->bytes));
			ret = rns_store_blob(store, file, block, RNS_DISK_BYTES,
					     row.event_id, row.generation, position + 1,
					     decoded->route,
					     le64_to_cpu(d->route_bytes), false);
		}
		rns_store_put(file);
	}
	mutex_unlock(&store->lock);
	if (ret)
		goto out;
	if (decoded->route[le64_to_cpu(d->route_bytes) - 1] ||
	    strlen(decoded->route) + 1 != le64_to_cpu(d->route_bytes))
		ret = -EBADMSG;
	if (!ret)
		ret = rns_identity_decode(&d->root, &route.root);
	if (!ret)
		ret = rns_identity_decode(&d->mount, &route.mount);
	if (!ret)
		ret = rns_path_route_resolve(rns_area_root(area), &route, decoded->route, &mount);
	if (ret)
		goto out;
	rns_record_view(d, v);
	parents = le32_to_cpu(d->reserved) & RNS_DISK_TRASH_PARENTS;
	ret = rns_native_load(reader, mount, &d->object, d->object_trash,
			      parents ? &d->object_parent : NULL, &decoded->identity[0],
			      v->kind == RNS_RECORD_UNLINK ? &decoded->trash : NULL);
	if (ret)
		goto out;
	if (v->kind <= RNS_RECORD_TRUNCATE) {
		ret = rns_byte_view(d, v, &decoded->write, &decoded->truncate);
	} else {
		ret = rns_slot_decode(&d->source, (le32_to_cpu(d->reserved) &
				      RNS_DISK_PARENT_TIMES) ? &d->source_parent : NULL,
				      &decoded->rename.source);
		if (!ret)
			ret = rns_native_load(reader, mount, &d->source.parent, NULL, NULL,
					      &decoded->identity[1], NULL);
		rns_bind_slot(&decoded->rename.source, &decoded->identity[1]);
		v->structure = &decoded->rename.source;
		if (!ret && v->kind == RNS_RECORD_RENAME) {
			ret = rns_slot_decode(&d->target, (le32_to_cpu(d->reserved) &
					      RNS_DISK_PARENT_TIMES) ? &d->target_parent : NULL,
					      &decoded->rename.target);
			if (!ret)
				ret = rns_native_load(reader, mount, &d->target.parent, NULL, NULL,
						      &decoded->identity[2], NULL);
			if (!ret)
				ret = rns_native_load(reader, mount, &d->victim, d->trash,
						      parents ? &d->trash_parent : NULL,
						      &decoded->identity[3],
						      (le32_to_cpu(d->rename_flags) &
						       RENAME_EXCHANGE) ? NULL : &decoded->trash);
			if (!ret)
				ret = rns_native_load(reader, mount, &d->whiteout,
						      d->whiteout_trash,
						      parents ? &d->whiteout_parent : NULL,
						      &decoded->identity[4], NULL);
			rns_bind_slot(&decoded->rename.target, &decoded->identity[2]);
			decoded->rename.identity = decoded->identity[3];
			decoded->rename.flags = le32_to_cpu(d->rename_flags);
			decoded->rename.whiteout = decoded->identity[4].inode;
			decoded->rename.whiteout_ino = decoded->identity[4].ino;
			decoded->rename.whiteout_generation = decoded->identity[4].generation;
			v->rename = &decoded->rename;
			v->structure = NULL;
		}
	}
	v->area = area;
	v->identity = &decoded->identity[0];
	v->trash = decoded->trash ? rns_trash_path(decoded->trash) : NULL;
	if (!ret)
		ret = visit(context, v, &decoded->ref, &decoded->trash);
out:
	if (mount)
		mntput(mount);
	if (decoded) {
		rns_log_put(decoded->ref);
		rns_trash_forget(decoded->trash);
		for (i = 0; i < ARRAY_SIZE(decoded->identity); i++)
			rns_path_file_put(&decoded->identity[i]);
	}
	rns_store_free(decoded, sizeof(*decoded));
	rns_store_free(block, sizeof(*block));
	return ret;
}

struct rns_done_task {
	struct rns_catalog_killed saved;
	struct pid *pid;
};

struct rns_done {
	struct list_head node;
	struct rns_catalog_request saved;
	size_t bytes;
	bool persisted;
	struct rns_done_task tasks[];
};

struct rns_restore_storage {
	struct rns_done *done;
	u64 *members;
	struct rns_consumption *pending;
	struct rns_commit_workspace *workspace;
	size_t member_capacity, task_capacity;
};

static void rns_done_free(struct rns_done *done)
{
	u32 i;

	if (!done)
		return;
	for (i = 0; i < done->saved.result.killed_count; i++)
		put_pid(done->tasks[i].pid);
	rns_store_free(done, done->bytes);
}

void rns_persist_restore_free(struct rns_restore_storage *storage)
{
	if (!storage)
		return;
	rns_done_free(storage->done);
	rns_budget_kvfree(storage->members);
	rns_budget_kvfree(storage->pending);
	rns_budget_kvfree(storage->workspace);
	rns_budget_kvfree(storage);
}

struct rns_restore_storage *
rns_persist_restore_prepare(const struct rns_restore_selection *selection,
			    size_t chains, size_t tasks)
{
	struct rns_restore_storage *storage;
	u64 capacity;
	size_t bytes, members;

	if (check_add_overflow((u64)selection->count, selection->cold_count, &capacity) ||
	    check_add_overflow(capacity, (u64)chains, &capacity) ||
	    capacity > SIZE_MAX / sizeof(u64))
		return ERR_PTR(-EOVERFLOW);
	members = capacity;
	storage = rns_store_owned_alloc(sizeof(*storage), GFP_KERNEL);
	if (!storage)
		return ERR_PTR(-ENOMEM);
	storage->member_capacity = members;
	storage->task_capacity = tasks;
	bytes = struct_size(storage->done, tasks, tasks);
	if (bytes == SIZE_MAX)
		goto overflow;
	storage->done = rns_store_owned_alloc(bytes, GFP_KERNEL);
	if (storage->done)
		storage->done->bytes = bytes;
	storage->members = rns_store_owned_alloc(array_size(members, sizeof(u64)), GFP_KERNEL);
	storage->workspace = rns_store_owned_alloc(sizeof(*storage->workspace), GFP_KERNEL);
	bytes = struct_size(storage->pending, members, (size_t)capacity);
	if (bytes == SIZE_MAX)
		goto overflow;
	storage->pending = rns_store_owned_alloc(bytes, GFP_KERNEL);
	if (storage->pending)
		storage->pending->bytes = bytes;
	if (!storage->done || (members && !storage->members) ||
	    !storage->workspace || !storage->pending) {
		rns_persist_restore_free(storage);
		return ERR_PTR(-ENOMEM);
	}
	return storage;
overflow:
	rns_persist_restore_free(storage);
	return ERR_PTR(-EOVERFLOW);
}

struct rns_disk_done {
	__le64 request[2], chain, target, survivor, boundary;
	__le32 kind, turns, flags, killed, overlap, reserved;
};

static void rns_done_encode(struct rns_disk_done *disk, const struct rns_catalog_request *saved)
{
	*disk = (struct rns_disk_done){
		.request = { cpu_to_le64(saved->input.request_id[0]),
			     cpu_to_le64(saved->input.request_id[1]) },
		.chain = cpu_to_le64(saved->input.chain_id),
		.target = cpu_to_le64(saved->input.target_event_id),
		.survivor = cpu_to_le64(saved->survivor),
		.boundary = cpu_to_le64(saved->boundary),
		.kind = cpu_to_le32(saved->input.target_kind),
		.turns = cpu_to_le32(saved->input.turns_back),
		.flags = cpu_to_le32(saved->input.flags),
		.killed = cpu_to_le32(saved->result.killed_count),
		.overlap = cpu_to_le32(saved->result.overlap_count),
	};
}

static int rns_done_decode(const struct rns_disk_done *disk, struct rns_catalog_request *saved)
{
	*saved = (struct rns_catalog_request){
		.input = { .request_id = { le64_to_cpu(disk->request[0]),
					   le64_to_cpu(disk->request[1]) },
			   .chain_id = le64_to_cpu(disk->chain),
			   .target_event_id = le64_to_cpu(disk->target),
			   .target_kind = le32_to_cpu(disk->kind),
			   .turns_back = le32_to_cpu(disk->turns),
			   .flags = le32_to_cpu(disk->flags) },
		.survivor = le64_to_cpu(disk->survivor),
		.boundary = le64_to_cpu(disk->boundary),
		.result = { .phase = RNS_RESTORE_DONE,
			    .event_id = le64_to_cpu(disk->survivor),
			    .killed_count = le32_to_cpu(disk->killed),
			    .overlap_count = le32_to_cpu(disk->overlap),
			    .valid = true },
	};
	return disk->reserved || !(saved->input.request_id[0] | saved->input.request_id[1]) ?
		       -EBADMSG :
		       0;
}

static int rns_state_write(struct rns_persist_area *store, enum rns_disk_state state)
{
	struct rns_disk_block *block = rns_store_alloc(sizeof(*block));
	struct rns_disk_state_record *disk;
	int ret;

	if (!block)
		return -ENOMEM;
	if (store->generation == U64_MAX) {
		ret = -EOVERFLOW;
		goto out;
	}
	rns_store_block(store, NULL, block, RNS_DISK_STATE, 0, 0, ++store->generation,
			sizeof(*disk), true);
	disk = (void *)block->data;
	*disk = (struct rns_disk_state_record){
		.count = cpu_to_le64(store->count),
		.digest = { cpu_to_le64(store->digest[0]), cpu_to_le64(store->digest[1]) },
		.manifest_blocks = cpu_to_le64(store->manifest_blocks),
		.event_highwater = cpu_to_le64(store->highwater.event_highwater),
		.order_highwater = cpu_to_le64(store->highwater.order_highwater),
		.owner = cpu_to_le32(__kuid_val(store->owner)),
		.state = cpu_to_le32(state),
	};
	ret = rns_store_write(store->state, block);
	if (!ret)
		ret = rns_store_sync(store->state);
	if (!ret)
		ret = rns_store_sync(store->directory);
out:
	rns_store_free(block, sizeof(*block));
	return ret;
}

static int rns_chain_save(struct rns_persist_area *store, u64 chain, u64 baseline)
{
	struct rns_disk_block *block = rns_store_alloc(sizeof(*block));
	struct file *parent, *file;
	bool fresh;
	int ret;

	if (!block)
		return -ENOMEM;
	parent = rns_round_parent(store, chain, true);
	if (IS_ERR(parent)) {
		ret = PTR_ERR(parent);
		goto free;
	}
	file = rns_store_open(parent, "chain", false, true, &fresh);
	ret = PTR_ERR_OR_ZERO(file);
	if (!IS_ERR(file)) {
		if (fresh) {
			rns_store_block(store, NULL, block, RNS_DISK_CHAIN, chain, 0, 1, 8, true);
			put_unaligned_le64(baseline, block->data);
			ret = rns_store_write(file, block);
			if (ret) {
				/* No round refers to a failed new baseline yet. */
				rns_store_remove(parent, file);
			} else {
				rns_chain_digest(store, chain, baseline);
				store->count++;
			}
		} else {
			ret = rns_store_block(store, file, block, RNS_DISK_CHAIN, chain, 0, 0, 0,
					      false);
			if (!ret && (le32_to_cpu(block->bytes) != 8 ||
				     get_unaligned_le64(block->data) != baseline))
				ret = -ESTALE;
		}
		if (!ret)
			ret = rns_store_sync(file);
		if (!ret)
			ret = rns_store_sync(parent);
		rns_store_put(file);
	}
	rns_store_put(parent);
free:
	rns_store_free(block, sizeof(*block));
	return ret;
}

int rns_persist_chain_info(const struct rns_persist_reader *reader, u64 chain_id,
			   struct rns_rebuild_info *info)
{
	struct rns_persist_area *store = rns_area_storage(reader->area);
	struct rns_disk_block *block = rns_store_alloc(sizeof(*block));
	struct file *parent, *file;
	int ret;

	if (!block)
		return -ENOMEM;
	memset(info, 0, sizeof(*info));
	mutex_lock(&store->lock);
	parent = rns_round_parent(store, chain_id, false);
	ret = PTR_ERR_OR_ZERO(parent);
	if (!IS_ERR(parent)) {
		file = rns_store_open(parent, "chain", false, false, NULL);
		ret = PTR_ERR_OR_ZERO(file);
		if (!IS_ERR(file)) {
			ret = rns_store_block(store, file, block, RNS_DISK_CHAIN, chain_id, 0, 0, 0,
					      false);
			if (!ret && le32_to_cpu(block->bytes) != 8)
				ret = -EBADMSG;
			if (!ret) {
				info->baseline = get_unaligned_le64(block->data);
				info->event_highwater = store->highwater.event_highwater;
				info->order_highwater = store->highwater.order_highwater;
			}
			rns_store_put(file);
		}
		rns_store_put(parent);
	}
	mutex_unlock(&store->lock);
	rns_store_free(block, sizeof(*block));
	return ret;
}

static u8 *rns_config_encode(const struct rns_config *config)
{
	u8 *data = rns_store_alloc(config->bytes);

	if (!data)
		return NULL;
	put_unaligned_le32(config->version, data);
	put_unaligned_le32(config->bytes, data + 4);
	put_unaligned_le64(config->memory_limit_mb, data + 8);
	put_unaligned_le32(config->log_level, data + 16);
	put_unaligned_le32(config->storage_bytes, data + 20);
	put_unaligned_le32(config->group_bytes, data + 24);
	put_unaligned_le32(config->excl_count, data + 28);
	put_unaligned_le32(config->excl_bytes, data + 32);
	memcpy(data + sizeof(*config), config->data, config->bytes - sizeof(*config));
	return data;
}

/* A snapshot is immutable and shared by all rounds saved under its policy. */
static int rns_config_write(struct rns_persist_area *store, struct file *file,
			    const struct rns_policy *policy,
			    const struct rns_exclusions *rules)
{
	const struct rns_config *config = policy->config;
	struct rns_disk_block *block = rns_store_alloc(sizeof(*block));
	struct rns_exclusion_view rule;
	struct rns_saved_identity view;
	struct rns_disk_identity identity;
	u8 *data = rns_config_encode(config);
	u64 position = 1;
	u32 i;
	int ret = -ENOMEM;

	if (!block || !data)
		goto out;
	ret = rns_store_block(store, file, block, RNS_DISK_CONFIG, 0, 0, 1, 8, true);
	if (!ret) {
		put_unaligned_le64(config->bytes, block->data);
		ret = rns_store_write(file, block);
	}
	if (!ret)
		ret = rns_store_blob(store, file, block, RNS_DISK_CONFIG, 0, 1, position,
				     data, config->bytes, true);
	position += DIV_ROUND_UP(config->bytes, RNS_DISK_DATA);
	for (i = 0; !ret && i < config->excl_count; i++) {
		ret = rns_exclusions_export(rules, i, &rule);
		if (ret != 1) {
			ret = ret < 0 ? ret : -ENODATA;
			break;
		}
		ret = rns_path_view_encode(rule.view->mnt, &view);
		if (ret)
			break;
		rns_identity_encode(&identity, &view);
		ret = rns_store_block(store, file, block, RNS_DISK_RULE, 0, position++, 1,
				      sizeof(identity) + 8, true);
		if (!ret) {
			memcpy(block->data, &identity, sizeof(identity));
			put_unaligned_le64(rule.length + 1, block->data + sizeof(identity));
			ret = rns_store_write(file, block);
		}
		if (!ret)
			ret = rns_store_blob(store, file, block, RNS_DISK_RULE, 0, 1, position,
					     (void *)rule.name, rule.length + 1, true);
		position += DIV_ROUND_UP(rule.length + 1, RNS_DISK_DATA);
	}
	if (!ret)
		ret = rns_store_sync(file);
out:
	rns_store_free(data, config->bytes);
	rns_store_free(block, sizeof(*block));
	return ret;
}

/* Decode the saved policy, never compare it with this startup's policy. */
static int rns_config_read(struct rns_area *area, struct file *file, u64 identity,
			   struct rns_policy **policy_out,
			   struct rns_exclusions **rules_out)
{
	struct rns_persist_area *store = rns_area_storage(area);
	const struct path *root = rns_area_root(area);
	struct rns_disk_block *block = rns_store_alloc(sizeof(*block));
	struct rns_exclusion_view *views = NULL;
	struct rns_saved_identity saved;
	struct rns_policy *policy = NULL;
	struct rns_exclusions *rules = NULL;
	struct rns_config *config = NULL;
	u8 *data = NULL;
	const char *cursor;
	u64 bytes = 0, position = 1, length;
	size_t view_bytes = 0, expected;
	u32 i, count = 0;
	int ret = -ENOMEM;

	*policy_out = NULL;
	*rules_out = NULL;
	if (!block)
		goto out;
	ret = rns_store_block(store, file, block, RNS_DISK_CONFIG, 0, 0, 1, 8, false);
	if (ret)
		goto out;
	bytes = get_unaligned_le64(block->data);
	if (le32_to_cpu(block->bytes) != 8 || bytes < sizeof(*config) ||
	    bytes > RNS_CONFIG_MAX_BYTES) {
		ret = -EBADMSG;
		goto out;
	}
	data = rns_store_alloc(bytes);
	config = rns_store_alloc(bytes);
	if (!data || !config) {
		ret = -ENOMEM;
		goto out;
	}
	ret = rns_store_blob(store, file, block, RNS_DISK_CONFIG, 0, 1, position,
			     data, bytes, false);
	if (ret)
		goto out;
	config->version = get_unaligned_le32(data);
	config->bytes = get_unaligned_le32(data + 4);
	config->memory_limit_mb = get_unaligned_le64(data + 8);
	config->log_level = get_unaligned_le32(data + 16);
	config->storage_bytes = get_unaligned_le32(data + 20);
	config->group_bytes = get_unaligned_le32(data + 24);
	config->excl_count = get_unaligned_le32(data + 28);
	config->excl_bytes = get_unaligned_le32(data + 32);
	config->reserved = get_unaligned_le32(data + 36);
	memcpy(config->data, data + sizeof(*config), bytes - sizeof(*config));
	policy = rns_policy_from_history(config, bytes, store->root,
					 identity ?: store->incarnation);
	if (IS_ERR(policy)) {
		ret = PTR_ERR(policy);
		policy = NULL;
		goto out;
	}
	count = config->excl_count;
	view_bytes = array_size(count, sizeof(*views));
	if (count) {
		views = rns_store_alloc(view_bytes);
		if (!views) {
			ret = -ENOMEM;
			goto out;
		}
	}
	cursor = (char *)config->data + config->storage_bytes + config->group_bytes;
	position += DIV_ROUND_UP(bytes, RNS_DISK_DATA);
	for (i = 0; i < count; i++) {
		ret = rns_store_block(store, file, block, RNS_DISK_RULE, 0, position++, 1,
				      0, false);
		if (ret)
			goto out;
		length = get_unaligned_le64(block->data + sizeof(struct rns_disk_identity));
		if (le32_to_cpu(block->bytes) != sizeof(struct rns_disk_identity) + 8 ||
		    length < 2 || length > PATH_MAX) {
			ret = -EBADMSG;
			goto out;
		}
		ret = rns_identity_decode((void *)block->data, &saved);
		if (!ret)
			ret = rns_path_view_match(root->mnt, &saved);
		if (ret)
			goto out;
		views[i].name = rns_store_alloc(length);
		views[i].length = length - 1;
		views[i].view = root;
		if (!views[i].name) {
			ret = -ENOMEM;
			goto out;
		}
		ret = rns_store_blob(store, file, block, RNS_DISK_RULE, 0, 1, position,
				     (void *)views[i].name, length, false);
		if (ret)
			goto out;
		expected = strlen(cursor);
		while (expected > 1 && cursor[expected - 1] == '/')
			expected--;
		if (length != expected + 1 || views[i].name[expected] ||
		    memcmp(views[i].name, cursor, expected)) {
			ret = -EBADMSG;
			goto out;
		}
		cursor += strlen(cursor) + 1;
		position += DIV_ROUND_UP(length, RNS_DISK_DATA);
	}
	if (i_size_read(file_inode(file)) != position * RNS_DISK_BLOCK) {
		ret = -EBADMSG;
		goto out;
	}
	rules = rns_exclusions_rebuild(views, count);
	if (IS_ERR(rules)) {
		ret = PTR_ERR(rules);
		rules = NULL;
		goto out;
	}
	*policy_out = policy;
	*rules_out = rules;
	policy = NULL;
	rules = NULL;
	ret = 0;
out:
	if (views)
		for (i = 0; i < count; i++)
			rns_store_free((void *)views[i].name, views[i].length + 1);
	rns_store_free(views, view_bytes);
	rns_exclusions_put(rules);
	rns_policy_put(policy);
	rns_store_free(config, bytes);
	rns_store_free(data, bytes);
	rns_store_free(block, sizeof(*block));
	return ret;
}

static int rns_config_matches(struct rns_persist_area *store, struct file *file,
			      const struct rns_policy *policy,
			      const struct rns_exclusions *rules)
{
	const struct rns_config *config = policy->config;
	struct rns_disk_block *block = rns_store_alloc(sizeof(*block));
	struct rns_exclusion_view rule;
	struct rns_saved_identity saved;
	struct rns_disk_identity disk;
	u8 *expected = rns_config_encode(config);
	size_t capacity = max_t(size_t, config->bytes, PATH_MAX);
	u8 *actual = rns_store_alloc(capacity);
	u64 position = 1, bytes, length;
	u32 i;
	int ret = -ENOMEM;

	if (!block || !expected || !actual)
		goto out;
	ret = rns_store_block(store, file, block, RNS_DISK_CONFIG, 0, 0, 1, 8, false);
	if (ret)
		goto out;
	bytes = get_unaligned_le64(block->data);
	if (le32_to_cpu(block->bytes) != 8 || bytes < sizeof(*config) ||
	    bytes > RNS_CONFIG_MAX_BYTES) {
		ret = -EBADMSG;
		goto out;
	}
	if (bytes != config->bytes) {
		ret = 0;
		goto out;
	}
	ret = rns_store_blob(store, file, block, RNS_DISK_CONFIG, 0, 1, position,
			     actual, bytes, false);
	if (ret)
		goto out;
	if (memcmp(actual, expected, bytes))
		goto out;
	position += DIV_ROUND_UP(bytes, RNS_DISK_DATA);
	for (i = 0; i < config->excl_count; i++) {
		ret = rns_exclusions_export(rules, i, &rule);
		if (ret != 1) {
			ret = ret < 0 ? ret : -ENODATA;
			goto out;
		}
		ret = rns_store_block(store, file, block, RNS_DISK_RULE, 0, position++, 1,
				      0, false);
		if (ret)
			goto out;
		length = get_unaligned_le64(block->data + sizeof(disk));
		if (le32_to_cpu(block->bytes) != sizeof(disk) + 8 ||
		    length < 2 || length > PATH_MAX) {
			ret = -EBADMSG;
			goto out;
		}
		ret = rns_path_view_encode(rule.view->mnt, &saved);
		if (ret)
			goto out;
		rns_identity_encode(&disk, &saved);
		if (length != rule.length + 1 || memcmp(&disk, block->data, sizeof(disk)))
			goto out;
		ret = rns_store_blob(store, file, block, RNS_DISK_RULE, 0, 1, position,
				     actual, length, false);
		if (ret)
			goto out;
		if (memcmp(actual, rule.name, length))
			goto out;
		position += DIV_ROUND_UP(length, RNS_DISK_DATA);
	}
	ret = 1;
out:
	rns_store_free(actual, capacity);
	rns_store_free(expected, config->bytes);
	rns_store_free(block, sizeof(*block));
	return ret;
}

static int rns_config_snapshot(struct rns_area *area, bool write)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_exclusions *rules = NULL;
	struct rns_policy *policy = NULL;
	struct file *file;
	int ret;

	file = rns_store_open(store->directory, "config", false, write, NULL);
	if (IS_ERR(file))
		return PTR_ERR(file);
	ret = write ? rns_config_write(store, file, store->policy, store->rules) :
		      rns_config_read(area, file, 0, &policy, &rules);
	rns_exclusions_put(rules);
	rns_policy_put(policy);
	rns_store_put(file);
	return ret;
}

/* Called under the store lock, before any round can reference the snapshot. */
static int rns_config_select(struct rns_area *area,
			     const struct rns_catalog_event *event, u64 *identity)
{
	struct rns_persist_area *store = rns_area_storage(area);
	siphash_key_t key = { .key = { store->incarnation, store->id } };
	struct rns_exclusion_view rule;
	struct rns_saved_identity view;
	struct rns_disk_identity disk;
	struct file *directory, *file;
	u8 *data;
	u64 id;
	u32 i;
	char name[17];
	bool fresh;
	int ret;

	file = rns_store_open(store->directory, "config", false, false, NULL);
	if (IS_ERR(file))
		return PTR_ERR(file);
	ret = rns_config_matches(store, file, event->policy, event->rules);
	rns_store_put(file);
	if (ret > 0) {
		*identity = 0;
		return 0;
	}
	if (ret < 0)
		return ret;
	data = rns_config_encode(event->policy->config);
	if (!data)
		return -ENOMEM;
	id = siphash(data, event->policy->config->bytes, &key);
	rns_store_free(data, event->policy->config->bytes);
	for (i = 0; i < event->policy->config->excl_count; i++) {
		ret = rns_exclusions_export(event->rules, i, &rule);
		if (ret != 1)
			return ret < 0 ? ret : -ENODATA;
		ret = rns_path_view_encode(rule.view->mnt, &view);
		if (ret)
			return ret;
		rns_identity_encode(&disk, &view);
		id = siphash_3u64(id, siphash(&disk, sizeof(disk), &key),
				  siphash(rule.name, rule.length + 1, &key), &key);
	}
	id = id ?: 1;
	directory = rns_store_open(store->directory, "configs", true, true, NULL);
	if (IS_ERR(directory))
		return PTR_ERR(directory);
	for (;;) {
		snprintf(name, sizeof(name), "%016llx", id);
		file = rns_store_open(directory, name, false, true, &fresh);
		ret = PTR_ERR_OR_ZERO(file);
		if (ret)
			break;
		if (fresh) {
			ret = rns_config_write(store, file, event->policy, event->rules);
			if (!ret)
				ret = rns_store_sync(directory);
			if (!ret)
				ret = rns_store_sync(store->directory);
			if (ret) {
				int cleanup = rns_store_remove(directory, file);

				ret = cleanup ?: ret;
			}
		} else {
			ret = rns_config_matches(store, file, event->policy, event->rules);
			ret = ret < 0 ? ret : ret ? 0 : 1;
		}
		rns_store_put(file);
		if (ret != 1)
			break;
		if (++id == 0) {
			ret = -EOVERFLOW;
			break;
		}
	}
	rns_store_put(directory);
	if (!ret)
		*identity = id;
	return ret;
}

static int rns_config_event_load(struct rns_area *area, u64 identity,
				 struct rns_policy **policy,
				 struct rns_exclusions **rules)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct file *directory, *file;
	char name[17];
	int ret;

	mutex_lock(&store->lock);
	directory = identity ? rns_store_open(store->directory, "configs", true, false, NULL) :
			       get_file(store->directory);
	ret = PTR_ERR_OR_ZERO(directory);
	if (ret)
		goto out;
	if (identity)
		snprintf(name, sizeof(name), "%016llx", identity);
	else
		strscpy(name, "config", sizeof(name));
	file = rns_store_open(directory, name, false, false, NULL);
	ret = PTR_ERR_OR_ZERO(file);
	if (!ret) {
		ret = rns_config_read(area, file, identity, policy, rules);
		rns_store_put(file);
	}
	rns_store_put(directory);
out:
	mutex_unlock(&store->lock);
	return ret;
}

/* The store lock keeps round publication/removal stable during this scan. */
static int rns_config_collect(struct rns_area *area, bool discard)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_event_cursor cursor;
	struct rns_round round;
	struct file *directory, *file;
	char name[NAME_MAX + 1];
	loff_t position = 0;
	u64 identity;
	bool held;
	int ret;

	directory = rns_store_open(store->directory, "configs", true, false, NULL);
	if (IS_ERR(directory))
		return PTR_ERR(directory) == -ENOENT ? 0 : PTR_ERR(directory);
	while (!(ret = rns_dir_next(directory, &position, name))) {
		if (strlen(name) != 16 || kstrtou64(name, 16, &identity) || !identity) {
			ret = -EBADMSG;
			break;
		}
		held = false;
		if (!discard) {
			cursor = (struct rns_event_cursor){};
			while (!(ret = rns_round_next(store, NULL, &cursor, &round, true)))
				if (le64_to_cpu(round.disk.config) == identity) {
					held = true;
					break;
				}
			if (ret && ret != -ENOENT)
				break;
		}
		if (held)
			continue;
		file = rns_store_open(directory, name, false, false, NULL);
		ret = PTR_ERR_OR_ZERO(file);
		if (!ret) {
			ret = rns_store_remove(directory, file);
			rns_store_put(file);
		}
		if (ret)
			break;
	}
	if (ret == -ENOENT)
		ret = discard ? rns_store_remove(store->directory, directory) : 0;
	rns_store_put(directory);
	return ret;
}

static void rns_gc_work(struct work_struct *work);

struct rns_persist_area *rns_persist_area_alloc(struct file *root, u64 id, kuid_t owner)
{
	struct rns_persist_area *store = rns_store_alloc(sizeof(*store));

	if (!store)
		return ERR_PTR(-ENOMEM);
	store->root = get_file(root);
	store->id = id;
	store->owner = owner;
	mutex_init(&store->lock);
	INIT_LIST_HEAD(&store->readers);
	INIT_LIST_HEAD(&store->references);
	INIT_LIST_HEAD(&store->done);
	INIT_LIST_HEAD(&store->consumptions);
	INIT_WORK(&store->gc_work, rns_gc_work);
	return store;
}

void rns_persist_area_free(struct rns_persist_area *store)
{
	struct rns_done *done, *next;
	struct rns_consumption *pending, *later;

	if (!store)
		return;
	rns_pending_put(store);
	list_for_each_entry_safe(done, next, &store->done, node) {
		list_del(&done->node);
		rns_done_free(done);
	}
	list_for_each_entry_safe(pending, later, &store->consumptions, node) {
		list_del(&pending->node);
		rns_store_free(pending, pending->bytes);
	}
	rns_policy_put(store->policy);
	rns_exclusions_put(store->rules);
	if (store->manifest)
		rns_store_put(store->manifest);
	if (store->state)
		rns_store_put(store->state);
	if (store->events)
		rns_store_put(store->events);
	if (store->directory)
		rns_store_put(store->directory);
	rns_store_put(store->root);
	rns_store_free(store, sizeof(*store));
}

int rns_persist_init(void)
{
	int ret;

	BUILD_BUG_ON(sizeof(struct rns_disk_block) != RNS_DISK_BLOCK);
	BUILD_BUG_ON(sizeof(struct rns_disk_record) > RNS_DISK_DATA);
	ret = rns_budget_workspace_charge(rns_persist_workspace_bytes());
	if (ret)
		return ret;
	rns_workspace = vzalloc(rns_persist_workspace_bytes());
	if (!rns_workspace) {
		rns_budget_workspace_release(rns_persist_workspace_bytes());
		return -ENOMEM;
	}
	rns_storage_cred = prepare_kernel_cred(&init_task);
	if (!rns_storage_cred) {
		kvfree(rns_workspace);
		rns_workspace = NULL;
		rns_budget_workspace_release(rns_persist_workspace_bytes());
		return -ENOMEM;
	}
	rns_storage_wq = alloc_workqueue("rns-round-gc", WQ_UNBOUND | WQ_MEM_RECLAIM, 1);
	if (!rns_storage_wq) {
		put_cred(rns_storage_cred);
		rns_storage_cred = NULL;
		kvfree(rns_workspace);
		rns_workspace = NULL;
		rns_budget_workspace_release(rns_persist_workspace_bytes());
		return -ENOMEM;
	}
	return 0;
}

void rns_persist_quiesce(void)
{
	if (rns_storage_wq)
		flush_workqueue(rns_storage_wq);
}

void rns_persist_fini(void)
{
	if (rns_storage_wq)
		destroy_workqueue(rns_storage_wq);
	rns_storage_wq = NULL;
	if (rns_storage_cred)
		put_cred(rns_storage_cred);
	rns_storage_cred = NULL;
	if (rns_workspace) {
		WARN_ON_ONCE(!bitmap_empty(rns_workspace->used, RNS_WORKSPACE_UNITS));
		kvfree(rns_workspace);
		rns_workspace = NULL;
		rns_budget_workspace_release(rns_persist_workspace_bytes());
	}
}

static int rns_manifest_row(struct rns_persist_area *store, struct file *file,
			    struct rns_disk_block *block, u64 *position, u32 type, const void *data,
			    u32 bytes)
{
	int ret = rns_store_block(store, NULL, block, type, 0, *position, store->generation + 1,
				  bytes, true);

	if (!ret) {
		memcpy(block->data, data, bytes);
		ret = rns_store_write(file, block);
	}
	if (!ret)
		(*position)++;
	return ret;
}

static int rns_inventory(struct rns_persist_area *store, struct file *manifest,
			 struct rns_disk_block *workspace, u64 *position)
{
	struct rns_disk_block *block = workspace ?: rns_store_alloc(sizeof(*block));
	struct rns_event_cursor cursor = {};
	struct rns_round round;
	u64 count = store->count, digest[2] = { store->digest[0], store->digest[1] }, actual = 0;
	struct file *parent, *file;
	char name[NAME_MAX + 1];
	loff_t at = 0;
	u64 chain, baseline;
	__le64 member[4];
	int ret;

	if (!block)
		return -ENOMEM;
	store->digest[0] = 0;
	store->digest[1] = 0;
	while (!(ret = rns_dir_next(store->events, &at, name))) {
		if (strlen(name) != 16 || kstrtou64(name, 16, &chain)) {
			ret = -EBADMSG;
			goto out;
		}
		parent = rns_round_parent(store, chain, false);
		ret = PTR_ERR_OR_ZERO(parent);
		if (ret)
			goto out;
		file = rns_store_open(parent, "chain", false, false, NULL);
		rns_store_put(parent);
		ret = PTR_ERR_OR_ZERO(file);
		if (ret)
			goto out;
		ret = rns_store_block(store, file, block, RNS_DISK_CHAIN, chain, 0, 1, 0, false);
		if (!ret && le32_to_cpu(block->bytes) != 8)
			ret = -EBADMSG;
		baseline = get_unaligned_le64(block->data);
		if (!ret && manifest)
			ret = rns_store_sync(file);
		rns_store_put(file);
		if (ret)
			goto out;
		rns_chain_digest(store, chain, baseline);
		actual++;
		if (manifest) {
			member[0] = cpu_to_le64(chain);
			member[1] = cpu_to_le64(baseline);
			ret = rns_manifest_row(store, manifest, block, position, RNS_DISK_CHAIN,
					       member, 16);
			if (ret)
				goto out;
		}
	}
	if (ret != -ENOENT)
		goto out;
	while (!(ret = rns_round_next(store, NULL, &cursor, &round, false))) {
		rns_round_digest(store, &round);
		actual++;
		if (manifest) {
			member[0] = round.disk.chain;
			member[1] = round.disk.event;
			member[2] = cpu_to_le64(round.generation);
			member[3] = round.disk.end;
			ret = rns_manifest_row(store, manifest, block, position, RNS_DISK_MEMBER,
					       member, sizeof(member));
			if (ret)
				break;
		}
	}
	if (ret == -ENOENT)
		ret = actual == count && store->digest[0] == digest[0] &&
				      store->digest[1] == digest[1] ?
			      0 :
			      -ESTALE;
out:
	store->digest[0] = digest[0];
	store->digest[1] = digest[1];
	if (!workspace)
		rns_store_free(block, sizeof(*block));
	return ret;
}

static int rns_identity_compare(const void *a, const void *b)
{
	u64 left = *(const u64 *)a, right = *(const u64 *)b;

	return left < right ? -1 : left > right;
}

static bool rns_member_has(const u64 *members, size_t count, u64 id)
{
	size_t low = 0;

	while (low < count) {
		size_t mid = low + (count - low) / 2;

		if (members[mid] == id)
			return true;
		if (members[mid] < id)
			low = mid + 1;
		else
			count = mid;
	}
	return false;
}

/**
 * rns_consumption_prepare - retain exact live disk members before any consumption
 * @store: original area with its publication lock held
 * @request: original request identity
 * @selection: fixed drained restore scope
 * @resident: sorted original resident event identities
 * @storage: request-owned membership buffer prepared before native effects
 * Return: Store-owned membership, retained across errors, or an error pointer.
 */
static struct rns_consumption *
rns_consumption_prepare(struct rns_persist_area *store, const struct rns_restore *request,
			const struct rns_restore_selection *selection, const u64 *resident,
			struct rns_restore_storage *storage)
{
	struct rns_consumption *pending;
	struct rns_event_cursor cursor = {};
	struct rns_round round;
	u64 capacity;
	size_t bytes;
	int ret;

	list_for_each_entry(pending, &store->consumptions, node) {
		if (pending->request_id[0] != request->request_id[0] ||
		    pending->request_id[1] != request->request_id[1])
			continue;
		return pending->chain_id == request->chain_id && pending->flags == request->flags ?
			pending : ERR_PTR(-EINVAL);
	}
	if (check_add_overflow(selection->cold_count, (u64)selection->count, &capacity) ||
	    capacity > SIZE_MAX / sizeof(pending->members[0]) ||
	    check_add_overflow((size_t)capacity * sizeof(pending->members[0]),
			       sizeof(*pending), &bytes))
		return ERR_PTR(-EOVERFLOW);
	pending = storage->pending;
	if (!pending || pending->bytes < bytes)
		return ERR_PTR(-ENOMEM);
	pending->count = 0;
	pending->request_id[0] = request->request_id[0];
	pending->request_id[1] = request->request_id[1];
	pending->chain_id = request->chain_id;
	pending->flags = request->flags;
	while (!(ret = rns_round_next(store, NULL, &cursor, &round, false))) {
		if ((selection->session && le64_to_cpu(round.disk.chain) != selection->chain_id) ||
		    (!rns_member_has(resident, selection->count, le64_to_cpu(round.disk.event)) &&
		     le64_to_cpu(round.disk.seal) <= selection->boundary))
			continue;
		if (pending->count == capacity) {
			ret = -ESTALE;
			break;
		}
		pending->members[pending->count++] = le64_to_cpu(round.disk.event);
	}
	if (ret != -ENOENT) {
		return ERR_PTR(ret);
	}
	sort(pending->members, pending->count, sizeof(pending->members[0]),
	     rns_identity_compare, NULL);
	list_add_tail(&pending->node, &store->consumptions);
	storage->pending = NULL;
	return pending;
}

int rns_log_restore_commit(struct rns_area *area, const struct rns_restore *request,
			   const struct rns_restore_selection *selection,
			   const struct rns_log_completion *completion,
			   struct rns_restore_storage *storage)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_event_cursor cursor = {};
	struct rns_round round;
	struct rns_done *done;
	struct rns_consumption *pending;
	struct file *parent, *file;
	u64 *members, chain, baseline, i;
	int ret;

	if (!storage || !storage->done || selection->count > storage->member_capacity ||
	    completion->saved->result.killed_count > storage->task_capacity)
		return -ENOMEM;
	done = storage->done;
	members = storage->members;
	for (i = 0; i < done->saved.result.killed_count; i++) {
		put_pid(done->tasks[i].pid);
		done->tasks[i].pid = NULL;
	}
	done->saved = *completion->saved;
	for (i = 0; i < selection->count; i++) {
		ret = completion->member(completion->context, i, &members[i]);
		if (ret != 1) {
			ret = ret < 0 ? ret : -ESTALE;
			return ret;
		}
	}
	for (i = 0; i < done->saved.result.killed_count; i++) {
		ret = completion->killed(completion->context, i, &done->tasks[i].saved,
					 &done->tasks[i].pid);
		if (ret != 1) {
			ret = ret < 0 ? ret : -ESTALE;
			return ret;
		}
	}
	sort(members, selection->count, sizeof(*members), rns_identity_compare, NULL);
	rns_commit_workspace = storage->workspace;
	WRITE_ONCE(rns_commit_owner, current);
	mutex_lock(&store->lock);
	ret = store->generation == U64_MAX ? -EOVERFLOW : rns_round_confirm(store);
	if (ret)
		goto unlock;
	for (i = 0; i < completion->saved->chain_count; i++) {
		ret = completion->chain(completion->context, i, &chain, &baseline);
		if (ret != 1) {
			ret = ret < 0 ? ret : -ESTALE;
			goto unlock;
		}
		ret = rns_chain_save(store, chain, baseline);
		if (ret)
			goto unlock;
	}
	ret = rns_inventory(store, NULL, NULL, NULL);
	if (ret)
		goto unlock;
	pending = rns_consumption_prepare(store, request, selection, members, storage);
	if (IS_ERR(pending)) {
		ret = PTR_ERR(pending);
		goto unlock;
	}
	store->consuming = true;
	while (!(ret = rns_round_next(store, NULL, &cursor, &round, true))) {
		if (round.disk.consumed ||
		    !rns_member_has(pending->members, pending->count,
				    le64_to_cpu(round.disk.event)))
			continue;
		if (round.generation == U64_MAX) {
			ret = -EOVERFLOW;
			break;
		}
		parent = rns_round_parent(store, le64_to_cpu(round.disk.chain), false);
		if (IS_ERR(parent)) {
			ret = PTR_ERR(parent);
			break;
		}
		file = rns_round_file(parent, le64_to_cpu(round.disk.event), false, NULL);
		if (IS_ERR(file)) {
			ret = PTR_ERR(file);
			rns_store_put(parent);
			break;
		}
		store->before = round;
		store->after = round;
		store->after.disk.consumed = cpu_to_le32(1);
		store->after.generation++;
		store->pending_file = file;
		store->pending_parent = parent;
		store->pending_ready = true;
		ret = rns_round_confirm(store);
		if (ret)
			break;
	}
	if (ret == -ENOENT) {
		ret = 0;
		list_add_tail(&done->node, &store->done);
		storage->done = NULL;
		done = NULL;
		store->highwater.event_highwater = completion->event_highwater;
		store->highwater.order_highwater = completion->order_highwater;
		store->generation++;
		if (completion->confirmed_generation)
			*completion->confirmed_generation = store->generation;
		list_del(&pending->node);
		rns_store_free(pending, pending->bytes);
		store->consuming = !list_empty(&store->consumptions);
		store->gc_needed = true;
		rns_gc_queue(area);
	}
unlock:
	mutex_unlock(&store->lock);
	WARN_ON_ONCE(storage->workspace->used);
	WRITE_ONCE(rns_commit_owner, NULL);
	rns_commit_workspace = NULL;
	return ret;
}

static int rns_done_match(const struct rns_catalog_request *saved, const struct rns_restore *input)
{
	if (saved->input.request_id[0] != input->request_id[0] ||
	    saved->input.request_id[1] != input->request_id[1])
		return 0;
	if (saved->input.chain_id != input->chain_id || saved->input.flags != input->flags ||
	    (input->action == RNS_RESTORE_START &&
	     (saved->input.target_kind != input->target_kind ||
	      saved->input.target_event_id != input->target_event_id ||
	      saved->input.turns_back != input->turns_back)))
		return -EINVAL;
	return 1;
}

int rns_log_restore_result(struct rns_area *area, const struct rns_restore *input,
			   struct rns_task_entry *killed, u32 capacity,
			   struct rns_restore_result *result)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_disk_block *block = NULL;
	struct rns_catalog_request saved;
	struct rns_done *done;
	u64 at;
	u32 i;
	int ret = 0;

	if (!store || !store->admitted)
		return 0;
	mutex_lock(&store->lock);
	list_for_each_entry(done, &store->done, node) {
		ret = rns_done_match(&done->saved, input);
		if (!ret)
			continue;
		if (ret < 0)
			goto out;
		*result = done->saved.result;
		for (i = 0; i < min(capacity, result->killed_count); i++) {
			killed[i] = (struct rns_task_entry){
				.event_id = done->tasks[i].saved.event_id,
				.tgid = pid_vnr(done->tasks[i].pid),
			};
			memcpy(killed[i].comm, done->tasks[i].saved.comm, sizeof(killed[i].comm));
		}
		goto out;
	}
	block = rns_store_alloc(sizeof(*block));
	if (!block) {
		ret = -ENOMEM;
		goto out;
	}
	for (at = 0; at < store->manifest_blocks; at++) {
		ret = rns_store_block(store, store->manifest, block, 0, 0, at, 0, 0, false);
		if (ret)
			goto out;
		if (le32_to_cpu(block->type) != RNS_DISK_DONE)
			continue;
		ret = le32_to_cpu(block->bytes) == sizeof(struct rns_disk_done) ?
			      rns_done_decode((void *)block->data, &saved) :
			      -EBADMSG;
		if (ret)
			goto out;
		ret = rns_done_match(&saved, input);
		if (ret < 0)
			goto out;
		if (!ret)
			continue;
		*result = saved.result;
		for (i = 0; i < min(capacity, result->killed_count); i++) {
			ret = rns_store_block(store, store->manifest, block, RNS_DISK_TASK, 0,
					      at + 1 + i, 0, 0, false);
			if (ret || le32_to_cpu(block->bytes) != 24) {
				ret = ret ?: -EBADMSG;
				goto out;
			}
			killed[i] = (struct rns_task_entry){
				.event_id = get_unaligned_le64(block->data),
			};
			memcpy(killed[i].comm, block->data + 8, sizeof(killed[i].comm));
		}
		ret = 1;
		goto out;
	}
out:
	mutex_unlock(&store->lock);
	rns_store_free(block, sizeof(*block));
	return ret;
}

static bool rns_round_held(struct rns_persist_area *store, u64 event, bool discard)
{
	struct rns_log_index *index;
	struct rns_log_ref *ref;

	list_for_each_entry(index, &store->readers, node)
		if ((!discard || !index->reserved) &&
		    (!event || !index->reader.event_id || index->reader.event_id == event))
			return true;
	list_for_each_entry(ref, &store->references, node)
		if ((!event || ref->location.event_id == event) &&
		    (!discard || refcount_read(&ref->refs) != ref->reserved))
			return true;
	return false;
}

struct rns_link_scan {
	struct rns_disk_block *block;
	struct rns_disk_record *saved;
	char *route;
};

static int rns_link_scan_alloc(struct rns_link_scan *scan)
{
	scan->block = rns_store_alloc(sizeof(*scan->block));
	scan->saved = rns_store_alloc(sizeof(*scan->saved));
	scan->route = rns_store_alloc(PATH_MAX);
	return scan->block && scan->saved && scan->route ? 0 : -ENOMEM;
}

static void rns_link_scan_free(struct rns_link_scan *scan)
{
	rns_store_free(scan->route, PATH_MAX);
	rns_store_free(scan->saved, sizeof(*scan->saved));
	rns_store_free(scan->block, sizeof(*scan->block));
}

/* The caller has validated the record in scan->block before reading its route. */
static noinline_for_stack int rns_record_links(struct rns_area *area, struct file *file,
					       const struct rns_manifest_record *record,
					       struct rns_link_scan *scan, bool remove, bool cold)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_disk_record *d = scan->saved;
	struct rns_saved_identity identity, directory, actual;
	struct rns_saved_view view;
	struct rns_file_identity native;
	struct rns_trash_ref *link;
	struct vfsmount *mount = NULL;
	u64 route_bytes;
	int ret, i;

	memcpy(d, scan->block->data, sizeof(*d));
	route_bytes = le64_to_cpu(d->route_bytes);
	ret = rns_store_blob(store, file, scan->block, RNS_DISK_BYTES, record->event_id,
			     record->generation, record->offset / RNS_DISK_BLOCK + 1,
			     scan->route, route_bytes, false);
	if (!ret && (scan->route[route_bytes - 1] || strlen(scan->route) + 1 != route_bytes))
		ret = -EBADMSG;
	if (!ret)
		ret = rns_identity_decode(&d->root, &view.root);
	if (!ret)
		ret = rns_identity_decode(&d->mount, &view.mount);
	if (!ret)
		ret = rns_path_route_resolve(rns_area_root(area), &view, scan->route, &mount);
	for (i = 0; !ret && i < 3; i++) {
		const char *name = i == 2 ? d->whiteout_trash : i ? d->trash : d->object_trash;
		const struct rns_saved_identity *locator = NULL;

		if (!*name)
			continue;
		ret = rns_identity_decode(i == 2 ? &d->whiteout :
					  i && le32_to_cpu(d->kind) == RNS_RECORD_RENAME ?
							   &d->victim : &d->object,
					  &identity);
		if (ret)
			break;
		if (le32_to_cpu(d->reserved) & RNS_DISK_TRASH_PARENTS) {
			ret = rns_identity_decode(i == 2 ? &d->whiteout_parent :
						  i ? &d->trash_parent : &d->object_parent,
					  &directory);
			if (!ret && (directory.mode != S_IFDIR || !directory.ino))
				ret = -EBADMSG;
			if (ret)
				break;
			locator = &directory;
		}
		if (cold) {
			char expected[64];

			/* A cold scan has no authority from a runtime-only trash locator. */
			if (!locator || !identity.ino || !identity.mode || S_ISDIR(identity.mode) ||
			    identity.magic != mount->mnt_sb->s_magic ||
			    memcmp(identity.uuid, &mount->mnt_sb->s_uuid, sizeof(identity.uuid))) {
				ret = -ESTALE;
				break;
			}
			rns_round_trash_name(expected, store->incarnation, record->event_id,
					     identity.ino, identity.generation);
			if (strncmp(name, expected, sizeof(expected))) {
				ret = -EBADMSG;
				break;
			}
		}
		link = rns_trash_reopen(mount, locator, name, identity.ino, identity.generation);
		ret = PTR_ERR_OR_ZERO(link);
		if (ret == -ENOENT) {
			/*
			 * Distinguish an absent link from an unresolvable parent, and flush
			 * an earlier removal even when retrying after an interrupted discard.
			 */
			ret = rns_trash_mount_sync(mount, locator);
			continue;
		}
		if (ret)
			break;
		ret = cold && d_mountpoint(rns_trash_path(link)->dentry) ? -ESTALE :
			      rns_path_identity_get(rns_trash_path(link), &native);
		if (!ret) {
			ret = rns_path_identity_encode(&native, &actual);
			rns_path_file_put(&native);
		}
		if (!ret && memcmp(&actual, &identity, sizeof(actual)))
			ret = -ESTALE;
		if (!ret && remove)
			ret = rns_trash_release(link);
		if (ret || !remove)
			rns_trash_forget(link);
		if (!ret && remove)
			ret = rns_trash_mount_sync(mount, locator);
	}
	if (mount)
		mntput(mount);
	return ret;
}

static int rns_round_remove_links(struct rns_area *area, struct file *file,
				  const struct rns_round *round, struct rns_link_scan *scan,
				  bool cold)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_manifest_record record;
	u64 position = le64_to_cpu(round->disk.tail), end = le64_to_cpu(round->disk.end);
	u64 generation = round->generation, order = 0;
	int ret;

	while (position) {
		ret = rns_record_header(store, file, round, position, scan->block, &record);
		if (ret)
			return ret;
		if (cold && (position + record.length / RNS_DISK_BLOCK != end ||
			     record.generation < 2 || record.generation > generation ||
			     (order && record.order >= order) ||
			     record.order <= le64_to_cpu(round->disk.baseline) ||
			     record.order > store->highwater.order_highwater ||
			     (!record.previous && position != 2)))
			return -EBADMSG;
		ret = rns_record_links(area, file, &record, scan, true, cold);
		if (ret)
			return ret;
		end = position;
		generation = record.generation - 1;
		order = record.order;
		position = record.previous;
		cond_resched();
	}
	return 0;
}

static int rns_round_cleanup(struct rns_area *area, const struct rns_round *round)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_link_scan scan;
	struct file *parent, *file;
	int ret;

	ret = rns_link_scan_alloc(&scan);
	if (ret)
		goto free;
	parent = rns_round_parent(store, le64_to_cpu(round->disk.chain), false);
	if (IS_ERR(parent)) {
		ret = PTR_ERR(parent);
		goto free;
	}
	file = rns_round_file(parent, le64_to_cpu(round->disk.event), false, NULL);
	if (IS_ERR(file)) {
		ret = PTR_ERR(file);
		goto put_parent;
	}
	ret = rns_round_remove_links(area, file, round, &scan, false);
	if (!ret)
		ret = rns_store_remove(parent, file);
	if (!ret)
		rns_area_history_changed(area);
	rns_store_put(file);
put_parent:
	rns_store_put(parent);
free:
	rns_link_scan_free(&scan);
	return ret;
}

int rns_log_collect(struct rns_area *area, u32 budget, u32 *removed, bool *done)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_round round;
	u32 examined = 0;
	int ret = 0;

	*removed = 0;
	*done = false;
	mutex_lock(&store->lock);
	if (store->consuming || store->pending_file)
		goto out;
	while (examined++ < budget &&
	       !(ret = rns_round_next(store, NULL, &store->gc_cursor, &round, true))) {
		if (!round.disk.consumed)
			continue;
		if (rns_round_held(store, le64_to_cpu(round.disk.event), false)) {
			store->gc_waiting = true;
			continue;
		}
		ret = rns_round_cleanup(area, &round);
		if (ret) {
			/* Retry it in a later scan, but do not let it starve the rest. */
			store->gc_failed = store->gc_failed ?: ret;
			ret = 0;
			continue;
		}
		(*removed)++;
	}
	if (ret == -ENOENT) {
		ret = store->gc_failed ?: rns_config_collect(area, false);
		*done = true;
		store->gc_needed = store->gc_waiting;
	}
	if (ret || *done) {
		if (ret)
			store->gc_needed = true;
		store->gc_cursor = (struct rns_event_cursor){};
		store->gc_waiting = false;
		store->gc_failed = 0;
	}
out:
	mutex_unlock(&store->lock);
	return ret;
}

static void rns_gc_work(struct work_struct *work)
{
	struct rns_persist_area *store = container_of(work, struct rns_persist_area, gc_work);
	struct rns_area *area = store->gc_area;
	u32 removed;
	bool done, again;
	int ret;

	do {
		ret = rns_log_collect(area, 64, &removed, &done);
		mutex_lock(&store->lock);
		again = !ret && (!done || store->gc_again) && !store->consuming &&
			!store->pending_file;
		store->gc_again = false;
		if (!again)
			store->gc_area = NULL;
		mutex_unlock(&store->lock);
		cond_resched();
	} while (again);
	if (ret)
		pr_warn_ratelimited("rns: background history cleanup failed for area %llu: %pe\n",
				    (unsigned long long)store->id, ERR_PTR(ret));
	rns_area_put(area);
}

/* Called with the store lock: releases racing a running scan request another pass. */
static void rns_gc_queue(struct rns_area *area)
{
	struct rns_persist_area *store = rns_area_storage(area);

	if (!store->gc_needed || !rns_storage_wq || store->consuming)
		return;
	if (store->gc_area) {
		store->gc_again = true;
		return;
	}
	store->gc_cursor = (struct rns_event_cursor){};
	store->gc_waiting = false;
	store->gc_failed = 0;
	store->gc_area = rns_area_hold(area);
	queue_work(rns_storage_wq, &store->gc_work);
}

static int rns_store_publish(struct file *parent, struct file *candidate,
			     const char *name, unsigned int flags)
{
	struct rns_native_write native;
	struct dentry *target;
	struct renamedata rename;
	const struct cred *old;
	int ret;

	ret = rns_store_sync(candidate);
	if (ret)
		return ret;
	rns_capture_internal_enter(&native);
	old = override_creds(rns_storage_cred);
	ret = mnt_want_write(parent->f_path.mnt);
	if (ret)
		goto leave;
	lock_rename(parent->f_path.dentry, parent->f_path.dentry);
	target = lookup_one_len(name, parent->f_path.dentry, strlen(name));
	ret = PTR_ERR_OR_ZERO(target);
	if (!IS_ERR(target)) {
		ret = d_mountpoint(target) || (target->d_flags & DCACHE_OP_REAL) ||
				      candidate->f_path.mnt != parent->f_path.mnt ||
				      candidate->f_path.dentry->d_parent != parent->f_path.dentry ||
				      d_unhashed(candidate->f_path.dentry) ?
			      -ESTALE :
		      d_is_positive(target) ? rns_store_permissions(d_inode(target), false) :
					      0;
		if (!ret) {
			rename = (struct renamedata){
				.old_mnt_idmap = mnt_idmap(candidate->f_path.mnt),
				.new_mnt_idmap = mnt_idmap(candidate->f_path.mnt),
				.old_dir = file_inode(parent),
				.new_dir = file_inode(parent),
				.old_dentry = candidate->f_path.dentry,
				.new_dentry = target,
				.flags = flags,
			};
			ret = vfs_rename(&rename);
		}
		dput(target);
	}
	unlock_rename(parent->f_path.dentry, parent->f_path.dentry);
	mnt_drop_write(parent->f_path.mnt);
leave:
	revert_creds(old);
	rns_capture_internal_leave(&native);
	return ret ?: rns_store_sync(parent);
}

static int rns_manifest_publish(struct rns_persist_area *store, struct file *candidate)
{
	return rns_store_publish(store->directory, candidate, "manifest", 0);
}

static int rns_stop_save_records(struct rns_area *area, struct rns_catalog *catalog)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_stop_batch *batch = NULL;
	struct rns_catalog_event event;
	struct rns_log_view view;
	struct rns_log_ref *stored;
	bool tried = false;
	int ret;

	/* The catalog pins one current record; append it before advancing. */
	while ((ret = rns_cr_catalog_record_next(catalog, &view, &stored)) == 1) {
		const struct rns_stop_anchor *anchor = NULL;
		u64 blocks;

		if (stored)
			continue;
		blocks = rns_stop_write_blocks(store, &view);
		if (blocks && !tried) {
			/* Optional scratch exhaustion keeps the whole area on the old path. */
			batch = rns_store_alloc(sizeof(*batch));
			tried = true;
		}
		if (batch) {
			bool same = batch->chain == view.chain_id && batch->event == view.event_id;

			if (blocks && same)
				anchor = rns_stop_anchor_find(batch, view.identity);
			if (batch->file &&
			    (!anchor || !rns_stop_batch_fits(batch, &view, blocks))) {
				ret = rns_stop_batch_finish(store, batch, true);
				if (ret)
					break;
			}
			if (!same || !blocks) {
				rns_stop_anchors_clear(batch);
				batch->chain = view.chain_id;
				batch->event = view.event_id;
			}
		}
		event = (struct rns_catalog_event){
			.chain_id = view.chain_id,
			.event_id = view.event_id,
			.baseline = view.baseline,
			.start_order = view.start_order,
			.seal_order = view.seal_order,
			.stats = view.stats,
			.state = view.state,
			.label_len = view.label_len,
			.policy = view.policy,
			.rules = view.rules,
		};
		memcpy(event.label, view.label, sizeof(event.label));
		ret = rns_save_one(area, &event, &view, NULL, catalog, NULL,
				   blocks ? batch : NULL, anchor);
		if (ret)
			break;
	}
	if (batch) {
		if (!ret)
			ret = rns_stop_batch_finish(store, batch, true);
		else
			rns_stop_batch_finish(store, batch, false);
		rns_stop_anchors_clear(batch);
		rns_store_free(batch, sizeof(*batch));
	}
	return ret;
}

int rns_log_flush(struct rns_area *area, struct rns_catalog *catalog,
		  const struct rns_catalog_info *info)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_disk_block *block = rns_store_alloc(sizeof(*block));
	struct rns_disk_identity identities[2];
	struct rns_catalog_event event;
	struct rns_done *done;
	const struct rns_file_identity *original, *replacement;
	struct rns_disk_done receipt;
	struct file *candidate;
	u64 at, position = 0, chain, baseline, previous_blocks;
	u8 task[24];
	u32 i;
	int ret;

	if (!block)
		return -ENOMEM;
	ret = rns_stop_save_records(area, catalog);
	if (ret)
		goto free;
	for (at = 0; at < info->events; at++) {
		ret = rns_cr_catalog_event(catalog, at, &event);
		if (ret != 1) {
			ret = ret < 0 ? ret : -ENODATA;
			goto free;
		}
		if (event.closed)
			continue;
		ret = rns_save_one(area, &event, NULL, NULL, NULL, NULL, NULL, NULL);
		if (ret)
			goto free;
	}
	ret = rns_mount_sync(rns_area_root(area));
	if (ret)
		goto free;
	mutex_lock(&store->lock);
	if (store->generation == U64_MAX) {
		ret = -EOVERFLOW;
		goto unlock;
	}
	for (at = 0; at < info->chains; at++) {
		ret = rns_cr_catalog_chain(catalog, at, &chain, &baseline);
		if (ret == 1)
			ret = rns_chain_save(store, chain, baseline);
		else
			ret = ret < 0 ? ret : -ENODATA;
		if (ret)
			goto unlock;
	}
	candidate = rns_store_open(store->directory, ".manifest.next", false, true, NULL);
	if (IS_ERR(candidate)) {
		ret = PTR_ERR(candidate);
		goto unlock;
	}
	ret = rns_inventory(store, candidate, block, &position);
	if (ret)
		goto put;
	/* Carry only immutable receipts and identity maps from the last clean stop. */
	for (at = 0; at < store->manifest_blocks; at++) {
		ret = rns_store_block(store, store->manifest, block, 0, 0, at, 0, 0, false);
		if (ret)
			goto put;
		if (le32_to_cpu(block->type) == RNS_DISK_MEMBER ||
		    le32_to_cpu(block->type) == RNS_DISK_CHAIN)
			continue;
		block->position = cpu_to_le64(position++);
		block->generation = cpu_to_le64(store->generation + 1);
		ret = rns_store_write(candidate, block);
		if (ret)
			goto put;
	}
	for (at = 0; at < info->rebinds; at++) {
		ret = rns_cr_catalog_rebind(catalog, at, &original, &replacement);
		if (ret != 1) {
			ret = ret < 0 ? ret : -ENODATA;
			goto put;
		}
		ret = rns_identity_save(&identities[0], original);
		if (!ret)
			ret = rns_identity_save(&identities[1], replacement);
		if (!ret)
			ret = rns_manifest_row(store, candidate, block, &position, RNS_DISK_MAPPING,
					       identities, sizeof(identities));
		if (ret)
			goto put;
	}
	list_for_each_entry(done, &store->done, node) {
		if (done->persisted)
			continue;
		rns_done_encode(&receipt, &done->saved);
		ret = rns_manifest_row(store, candidate, block, &position, RNS_DISK_DONE, &receipt,
				       sizeof(receipt));
		for (i = 0; !ret && i < done->saved.result.killed_count; i++) {
			put_unaligned_le64(done->tasks[i].saved.event_id, task);
			memcpy(task + 8, done->tasks[i].saved.comm, 16);
			ret = rns_manifest_row(store, candidate, block, &position, RNS_DISK_TASK,
					       task, sizeof(task));
		}
		if (ret)
			goto put;
	}
	ret = rns_manifest_publish(store, candidate);
	if (ret)
		goto put;
	previous_blocks = store->manifest_blocks;
	store->manifest_blocks = position;
	store->highwater.event_highwater = info->event_highwater;
	store->highwater.order_highwater = info->order_highwater;
	ret = rns_state_write(store, RNS_DISK_STOPPED);
	if (ret) {
		store->manifest_blocks = previous_blocks;
	} else {
		if (store->manifest)
			rns_store_put(store->manifest);
		store->manifest = get_file(candidate);
		list_for_each_entry(done, &store->done, node)
			done->persisted = true;
	}
put:
	rns_store_put(candidate);
unlock:
	mutex_unlock(&store->lock);
free:
	rns_store_free(block, sizeof(*block));
	return ret;
}

/* Shared validation for rows that do not carry chain or round membership. */
static int rns_manifest_aux(const struct rns_disk_block *block, u32 *tasks)
{
	const struct rns_disk_identity *mapping = (const void *)block->data;
	struct rns_catalog_request saved;
	struct rns_saved_identity identity;
	u32 type = le32_to_cpu(block->type), bytes = le32_to_cpu(block->bytes);
	int ret;

	if (*tasks) {
		if (type != RNS_DISK_TASK || bytes != 24)
			return -EBADMSG;
		(*tasks)--;
		return 0;
	}
	switch (type) {
	case RNS_DISK_MAPPING:
		if (bytes != 2 * sizeof(*mapping))
			return -EBADMSG;
		ret = rns_identity_decode(&mapping[0], &identity);
		if (ret || identity.mode != S_IFDIR || !identity.ino)
			return -EBADMSG;
		ret = rns_identity_decode(&mapping[1], &identity);
		if (!ret && (identity.mode != S_IFDIR || !identity.ino))
			ret = -EBADMSG;
		return ret;
	case RNS_DISK_DONE:
		if (bytes != sizeof(struct rns_disk_done))
			return -EBADMSG;
		ret = rns_done_decode((const void *)block->data, &saved);
		if (ret)
			return ret;
		*tasks = saved.result.killed_count;
		return 0;
	default:
		return -EBADMSG;
	}
}

static int rns_manifest_validate(struct rns_area *area, struct rns_disk_block *block)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_persist_reader reader = { .area = area, .chain_bound = true };
	struct rns_round round;
	struct file *file, *parent;
	u64 at, event, generation, end, baseline, count = 0, expected[2];
	u32 tasks = 0, type, bytes;
	int ret = 0;

	expected[0] = store->digest[0];
	expected[1] = store->digest[1];
	store->digest[0] = 0;
	store->digest[1] = 0;
	for (at = 0; at < store->manifest_blocks; at++) {
		ret = rns_store_block(store, store->manifest, block, 0, 0, at, store->generation, 0,
				      false);
		if (ret)
			goto out;
		type = le32_to_cpu(block->type);
		bytes = le32_to_cpu(block->bytes);
		if (tasks || (type != RNS_DISK_MEMBER && type != RNS_DISK_CHAIN)) {
			ret = rns_manifest_aux(block, &tasks);
			if (ret)
				goto out;
			continue;
		}
		switch (type) {
		case RNS_DISK_MEMBER:
			if (bytes != 32) {
				ret = -EBADMSG;
				goto out;
			}
			reader.chain_id = get_unaligned_le64(block->data);
			event = get_unaligned_le64(block->data + 8);
			generation = get_unaligned_le64(block->data + 16);
			end = get_unaligned_le64(block->data + 24);
			ret = rns_reader_round(&reader, event, &file, &round);
			if (ret)
				goto out;
			rns_store_put(file);
			if (round.generation != generation || le64_to_cpu(round.disk.end) != end ||
			    round.disk.consumed) {
				ret = -ESTALE;
				goto out;
			}
			rns_round_digest(store, &round);
			count++;
			break;
		case RNS_DISK_CHAIN:
			if (bytes != 16) {
				ret = -EBADMSG;
				goto out;
			}
			reader.chain_id = get_unaligned_le64(block->data);
			baseline = get_unaligned_le64(block->data + 8);
			parent = rns_round_parent(store, reader.chain_id, false);
			ret = PTR_ERR_OR_ZERO(parent);
			if (ret)
				goto out;
			file = rns_store_open(parent, "chain", false, false, NULL);
			rns_store_put(parent);
			ret = PTR_ERR_OR_ZERO(file);
			if (ret)
				goto out;
			ret = rns_store_block(store, file, block, RNS_DISK_CHAIN, reader.chain_id,
					      0, 1, 0, false);
			if (!ret && (le32_to_cpu(block->bytes) != 8 ||
				     get_unaligned_le64(block->data) != baseline || !baseline ||
				     baseline > store->highwater.order_highwater))
				ret = -ESTALE;
			rns_store_put(file);
			if (ret)
				goto out;
			rns_chain_digest(store, reader.chain_id, baseline);
			count++;
			break;
		}
	}
	ret = !tasks && count == store->count && store->digest[0] == expected[0] &&
			      store->digest[1] == expected[1] ?
		      0 :
		      -ESTALE;
out:
	store->digest[0] = expected[0];
	store->digest[1] = expected[1];
	return ret ?: rns_inventory(store, NULL, NULL, NULL);
}

int rns_log_stop_resolve(struct rns_area *area)
{
	struct rns_persist_area *store = rns_area_storage(area);
	int ret = 0;

	mutex_lock(&store->lock);
	if (store->pending_stop_data_synced)
		ret = rns_round_confirm(store);
	mutex_unlock(&store->lock);
	return ret;
}

int rns_log_mark_active(struct rns_area *area)
{
	struct rns_persist_area *store = rns_area_storage(area);
	int ret;

	mutex_lock(&store->lock);
	ret = rns_state_write(store, RNS_DISK_ACTIVE);
	mutex_unlock(&store->lock);
	return ret;
}

struct rns_cold_member {
	u64 chain, event;
	u64 generation, end, baseline;
	u64 tail, ino;
	u32 inode_generation;
	bool seen;
};

static int rns_cold_member_cmp(const void *a, const void *b)
{
	const struct rns_cold_member *left = a, *right = b;

	/* Event zero denotes a chain descriptor. Nonzero events are globally unique. */
	if (left->event != right->event)
		return left->event < right->event ? -1 : 1;
	return left->chain < right->chain ? -1 : left->chain > right->chain;
}

static struct rns_cold_member *rns_cold_member_find(struct rns_cold_member *members,
						    size_t count, u64 chain, u64 event)
{
	struct rns_cold_member key = { .chain = chain, .event = event };
	size_t lo = 0, hi = count;

	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		int cmp = rns_cold_member_cmp(&key, &members[mid]);

		if (!cmp)
			return &members[mid];
		if (cmp < 0)
			hi = mid;
		else
			lo = mid + 1;
	}
	return NULL;
}

static int rns_cold_manifest(struct rns_persist_area *store, struct rns_disk_block *block,
			     struct rns_cold_member *members, size_t count)
{
	u32 tasks = 0, type, bytes;
	size_t used = 0;
	u64 at;
	int ret;

	/* No bytes after the state-backed committed prefix carry authority. */
	if (i_size_read(file_inode(store->manifest)) < store->manifest_blocks * RNS_DISK_BLOCK)
		return -EBADMSG;
	for (at = 0; at < store->manifest_blocks; at++) {
		cond_resched();
		ret = rns_store_block(store, store->manifest, block, 0, 0, at, store->generation, 0,
				      false);
		if (ret)
			return ret;
		type = le32_to_cpu(block->type);
		bytes = le32_to_cpu(block->bytes);
		if (tasks || (type != RNS_DISK_MEMBER && type != RNS_DISK_CHAIN)) {
			ret = rns_manifest_aux(block, &tasks);
			if (ret)
				return ret;
			continue;
		}
		switch (type) {
		case RNS_DISK_CHAIN:
			if (bytes != 16 || used == count)
				return -EBADMSG;
			members[used] = (struct rns_cold_member) {
				.chain = get_unaligned_le64(block->data),
				.baseline = get_unaligned_le64(block->data + 8),
			};
			if (!members[used].baseline ||
			    members[used].baseline > store->highwater.order_highwater)
				return -EBADMSG;
			used++;
			break;
		case RNS_DISK_MEMBER:
			if (bytes != 32 || used == count)
				return -EBADMSG;
			members[used] = (struct rns_cold_member) {
				.chain = get_unaligned_le64(block->data),
				.event = get_unaligned_le64(block->data + 8),
				.generation = get_unaligned_le64(block->data + 16),
				.end = get_unaligned_le64(block->data + 24),
			};
			if (!members[used].event ||
			    members[used].event > store->highwater.event_highwater ||
			    !members[used].generation || members[used].end < 2 ||
			    members[used].end >= RNS_DISK_LIMIT)
				return -EBADMSG;
			used++;
			break;
		}
	}
	if (tasks || used != count)
		return -ESTALE;
	sort(members, count, sizeof(*members), rns_cold_member_cmp, NULL);
	for (used = 1; used < count; used++)
		if (!rns_cold_member_cmp(&members[used - 1], &members[used]) ||
		    (members[used].event && members[used - 1].event == members[used].event))
			return -EBADMSG;
	return 0;
}

static int rns_cold_name(const char *name, const char *suffix, u64 *id)
{
	unsigned int i;

	if (strlen(name) != 16 + strlen(suffix) || strcmp(name + 16, suffix))
		return -EBADMSG;
	*id = 0;
	for (i = 0; i < 16; i++) {
		if (!strchr("0123456789abcdef", name[i]))
			return -EBADMSG;
		*id = (*id << 4) | hex_to_bin(name[i]);
	}
	return 0;
}

static void rns_cold_round_bound(const struct rns_cold_member *member, struct rns_round *round)
{
	*round = (struct rns_round) {
		.generation = member->generation,
		.disk.chain = cpu_to_le64(member->chain),
		.disk.event = cpu_to_le64(member->event),
		.disk.end = cpu_to_le64(member->end),
		.disk.tail = cpu_to_le64(member->tail),
		.disk.baseline = cpu_to_le64(member->baseline),
	};
}

static int rns_cold_round_verify(struct rns_area *area, struct file *file,
				 struct rns_cold_member *member, u64 baseline,
				 struct rns_link_scan *scan, bool *damaged)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_manifest_record record;
	struct rns_round round;
	u64 position = 2, tail = 0, generation = 1, order = baseline, records = 0, bytes = 0;
	bool intact;
	int ret;

	/* Extra data may contain an uncommitted frame with unprovable links. */
	if (i_size_read(file_inode(file)) != member->end * RNS_DISK_BLOCK)
		return -ESTALE;
	ret = rns_round_read(store, file, member->chain, member->event, &round);
	intact = !ret;
	if (ret == -EBADMSG && !*damaged) {
		*damaged = true;
		rns_cold_round_bound(member, &round);
	} else if (ret) {
		return ret;
	} else if (round.generation != member->generation ||
		   le64_to_cpu(round.disk.end) != member->end ||
		   le64_to_cpu(round.disk.baseline) != baseline || round.disk.consumed) {
		return -ESTALE;
	}
	/* Derive the tail from the full forward sequence, never from damaged metadata. */
	while (position < member->end) {
		ret = rns_record_header(store, file, &round, position, scan->block, &record);
		if (ret)
			return ret;
		if (record.previous != tail || record.generation <= generation ||
		    record.generation > member->generation || record.order <= order ||
		    record.order > store->highwater.order_highwater)
			return -EBADMSG;
		ret = rns_record_links(area, file, &record, scan, false, true);
		if (ret)
			return ret;
		tail = position;
		generation = record.generation;
		order = record.order;
		position += record.length / RNS_DISK_BLOCK;
		records++;
		bytes += record.payload_length;
		cond_resched();
	}
	if (position != member->end ||
	    (intact && (tail != le64_to_cpu(round.disk.tail) ||
			records != le64_to_cpu(round.disk.records) ||
			bytes != le64_to_cpu(round.disk.bytes))))
		return -EBADMSG;
	member->baseline = baseline;
	member->tail = tail;
	member->ino = file_inode(file)->i_ino;
	member->inode_generation = file_inode(file)->i_generation;
	return 0;
}

static int rns_cold_chain_verify(struct rns_area *area, struct file *parent,
				 const struct rns_cold_member *chain,
				 struct rns_cold_member *members, size_t count,
				 struct rns_link_scan *scan, bool *damaged)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_cold_member *member;
	struct file *file;
	char name[NAME_MAX + 1];
	loff_t position = 0;
	u64 event;
	int ret;

	file = rns_store_open(parent, "chain", false, false, NULL);
	if (IS_ERR(file))
		return PTR_ERR(file);
	ret = rns_store_block(store, file, scan->block, RNS_DISK_CHAIN, chain->chain, 0, 1, 0,
			      false);
	if (!ret && (i_size_read(file_inode(file)) != RNS_DISK_BLOCK ||
		     le32_to_cpu(scan->block->bytes) != 8 ||
		     get_unaligned_le64(scan->block->data) != chain->baseline))
		ret = -ESTALE;
	rns_store_put(file);
	if (ret)
		return ret;
	while (!(ret = rns_dir_next(parent, &position, name))) {
		if (!strcmp(name, "chain"))
			continue;
		ret = rns_cold_name(name, ".rns", &event);
		if (ret || !event)
			return -EBADMSG;
		member = rns_cold_member_find(members, count, chain->chain, event);
		if (!member || member->seen)
			return -ESTALE;
		file = rns_round_file(parent, event, false, NULL);
		if (IS_ERR(file))
			return PTR_ERR(file);
		ret = rns_cold_round_verify(area, file, member, chain->baseline, scan, damaged);
		rns_store_put(file);
		if (ret)
			return ret;
		member->seen = true;
		cond_resched();
	}
	return ret == -ENOENT ? 0 : ret;
}

static int rns_cold_inventory_verify(struct rns_area *area, struct rns_cold_member *members,
				     size_t count, struct rns_link_scan *scan)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_cold_member *member;
	struct file *parent;
	char name[NAME_MAX + 1];
	loff_t position = 0;
	bool damaged = false;
	u64 chain;
	size_t i;
	int ret;

	while (!(ret = rns_dir_next(store->events, &position, name))) {
		ret = rns_cold_name(name, "", &chain);
		if (ret)
			return ret;
		member = rns_cold_member_find(members, count, chain, 0);
		if (!member || member->seen)
			return -ESTALE;
		parent = rns_round_parent(store, chain, false);
		if (IS_ERR(parent))
			return PTR_ERR(parent);
		ret = rns_cold_chain_verify(area, parent, member, members, count, scan, &damaged);
		rns_store_put(parent);
		if (ret)
			return ret;
		member->seen = true;
		cond_resched();
	}
	if (ret != -ENOENT)
		return ret;
	for (i = 0; i < count; i++)
		if (!members[i].seen)
			return -ESTALE;
	return damaged ? 0 : -ESTALE;
}

/*
 * STOPPED only. Keep the authoritative state and every log intact until all
 * links have been verified and the second pass has durably removed them.
 */
static int rns_cold_reclaim_links(struct rns_area *area)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_cold_member *members, *member;
	struct rns_link_scan scan;
	struct rns_round round;
	struct file *parent, *file;
	size_t i, count, bytes;
	int ret;

	if (!store->count || store->count > store->manifest_blocks || store->count > SIZE_MAX)
		return -ESTALE;
	count = store->count;
	if (check_mul_overflow(count, sizeof(*members), &bytes))
		return -EOVERFLOW;
	members = rns_store_alloc(bytes);
	if (!members)
		return -ENOMEM;
	ret = rns_link_scan_alloc(&scan);
	if (!ret)
		ret = rns_cold_manifest(store, scan.block, members, count);
	if (!ret)
		ret = rns_cold_inventory_verify(area, members, count, &scan);
	for (i = 0; !ret && i < count; i++) {
		member = &members[i];
		if (!member->event)
			continue;
		parent = rns_round_parent(store, member->chain, false);
		if (IS_ERR(parent)) {
			ret = PTR_ERR(parent);
			break;
		}
		file = rns_round_file(parent, member->event, false, NULL);
		rns_store_put(parent);
		if (IS_ERR(file)) {
			ret = PTR_ERR(file);
			break;
		}
		if (file_inode(file)->i_ino != member->ino ||
		    file_inode(file)->i_generation != member->inode_generation ||
		    i_size_read(file_inode(file)) != member->end * RNS_DISK_BLOCK) {
			ret = -ESTALE;
		} else {
			rns_cold_round_bound(member, &round);
			ret = rns_round_remove_links(area, file, &round, &scan, true);
		}
		rns_store_put(file);
		cond_resched();
	}
	rns_link_scan_free(&scan);
	rns_store_free(members, bytes);
	return ret;
}

static int rns_create_cleanup(struct rns_persist_area *store)
{
	const char *const names[] = { "config", "events", "state" };
	struct file *file;
	size_t i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(names); i++) {
		file = rns_store_open(store->directory, names[i], i == 1, false, NULL);
		if (IS_ERR(file)) {
			if (PTR_ERR(file) == -ENOENT)
				continue;
			return PTR_ERR(file);
		}
		ret = rns_store_remove(store->directory, file);
		rns_store_put(file);
		if (ret)
			return ret;
	}
	return rns_store_remove(store->root, store->directory);
}

static struct file *rns_cold_marker(struct rns_persist_area *store, bool staging)
{
	char name[40];

	snprintf(name, sizeof(name), ".discard-%016llx%s", store->id, staging ? ".next" : "");
	return rns_store_open(store->root, name, false, staging, NULL);
}

int rns_log_open(struct rns_area *area)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_disk_block *block = rns_store_alloc(sizeof(*block));
	struct rns_disk_state_record *disk;
	struct file *file;
	char name[17];
	bool fresh;
	int ret;

	if (!block)
		return -ENOMEM;
	/* A cold cleanup can outlive the canonical directory. */
	file = rns_cold_marker(store, false);
	if (!IS_ERR(file)) {
		rns_store_put(file);
		ret = -EBUSY;
		goto out;
	}
	ret = PTR_ERR(file);
	if (ret != -ENOENT)
		goto out;
	snprintf(name, sizeof(name), "%016llx", store->id);
	file = rns_store_open(store->root, name, true, true, &fresh);
	if (IS_ERR(file)) {
		ret = PTR_ERR(file);
		goto out;
	}
	store->directory = file;
	store->fresh = fresh;
	file = rns_store_open(store->directory, "state", false, fresh, NULL);
	if (IS_ERR(file)) {
		ret = PTR_ERR(file);
		goto out;
	}
	store->state = file;
	store->policy = rns_area_policy(area);
	refcount_inc(&store->policy->refs);
	store->rules = rns_area_exclusions_get(area);
	if (fresh) {
		get_random_bytes(&store->incarnation, sizeof(store->incarnation));
		if (!store->incarnation)
			store->incarnation = 1;
		ret = rns_config_snapshot(area, true);
	} else {
		ret = rns_store_block(store, store->state, block, RNS_DISK_STATE, 0, 0, 0, 0,
				      false);
		if (!ret && le32_to_cpu(block->bytes) != sizeof(*disk))
			ret = -EBADMSG;
		if (ret)
			goto out;
		disk = (void *)block->data;
		if (le32_to_cpu(disk->owner) != __kuid_val(store->owner) ||
		    le32_to_cpu(disk->state) != RNS_DISK_STOPPED) {
			ret = -ESTALE;
			goto out;
		}
		store->incarnation = le64_to_cpu(block->incarnation);
		store->generation = le64_to_cpu(block->generation);
		store->manifest_blocks = le64_to_cpu(disk->manifest_blocks);
		store->count = le64_to_cpu(disk->count);
		store->digest[0] = le64_to_cpu(disk->digest[0]);
		store->digest[1] = le64_to_cpu(disk->digest[1]);
		store->highwater.event_highwater = le64_to_cpu(disk->event_highwater);
		store->highwater.order_highwater = le64_to_cpu(disk->order_highwater);
		if (!store->incarnation || store->manifest_blocks >= RNS_DISK_LIMIT) {
			ret = -EBADMSG;
			goto out;
		}
		ret = rns_config_snapshot(area, false);
	}
	if (ret)
		goto out;
	file = rns_store_open(store->directory, "events", true, fresh, NULL);
	if (IS_ERR(file)) {
		ret = PTR_ERR(file);
		goto out;
	}
	store->events = file;
	if (!fresh) {
		file = rns_store_open(store->directory, "manifest", false, false, NULL);
		if (IS_ERR(file)) {
			ret = PTR_ERR(file);
			goto out;
		}
		store->manifest = file;
		ret = rns_manifest_validate(area, block);
		if (ret)
			goto out;
	}
	ret = rns_state_write(store, RNS_DISK_ACTIVE);
	if (!ret)
		ret = rns_store_sync(store->root);
	if (!ret) {
		rns_cr_history_highwater(store->highwater.event_highwater,
					 store->highwater.order_highwater);
		store->admitted = true;
		/* An earlier session may have stopped before collecting its rounds. */
		if (!fresh) {
			mutex_lock(&store->lock);
			store->gc_needed = true;
			rns_gc_queue(area);
			mutex_unlock(&store->lock);
		}
	}
out:
	if (ret && store->fresh) {
		int cleanup = rns_create_cleanup(store);

		if (cleanup)
			ret = cleanup;
	}
	rns_store_free(block, sizeof(*block));
	return ret;
}

enum rns_cold_directory {
	RNS_COLD_AREA, RNS_COLD_EVENTS, RNS_COLD_CHAIN, RNS_COLD_CONFIGS,
};

/* Recognize only the bounded, native RNS log tree. Never follow arbitrary names. */
static int rns_cold_log_tree(struct file *parent, enum rns_cold_directory where, bool remove)
{
	loff_t pos = 0;
	char name[NAME_MAX + 1];
	int ret;

	while (!(ret = rns_dir_next(parent, &pos, name))) {
		enum rns_cold_directory child = 0;
		size_t hex = strspn(name, "0123456789abcdef");
		struct file *file;
		bool directory = false;

		switch (where) {
		case RNS_COLD_AREA:
			if (!strcmp(name, "events") || !strcmp(name, "configs")) {
				directory = true;
				child = name[0] == 'e' ? RNS_COLD_EVENTS : RNS_COLD_CONFIGS;
			} else if (strcmp(name, "config") && strcmp(name, "manifest") &&
				   strcmp(name, ".manifest.next") && strcmp(name, "state")) {
				return -EBADMSG;
			}
			break;
		case RNS_COLD_EVENTS:
			if (hex != 16 || name[16])
				return -EBADMSG;
			directory = true;
			child = RNS_COLD_CHAIN;
			break;
		case RNS_COLD_CHAIN:
			if (strcmp(name, "chain") && (hex != 16 || strcmp(name + 16, ".rns")))
				return -EBADMSG;
			break;
		case RNS_COLD_CONFIGS:
			if (hex != 16 || name[16])
				return -EBADMSG;
			break;
		}
		file = rns_store_open(parent, name, directory, false, NULL);
		if (IS_ERR(file))
			return PTR_ERR(file);
		if (directory)
			ret = rns_cold_log_tree(file, child, remove);
		if (!ret && remove)
			ret = rns_store_remove(parent, file);
		rns_store_put(file);
		if (ret)
			return ret;
		cond_resched();
	}
	return ret == -ENOENT ? 0 : ret;
}

static int rns_cold_open_stopped(struct rns_persist_area *store, struct rns_disk_block *block)
{
	struct rns_disk_state_record *disk;
	struct file *file;
	int ret;

	file = rns_store_open(store->directory, "state", false, false, NULL);
	if (IS_ERR(file))
		return PTR_ERR(file);
	store->state = file;
	if (i_size_read(file_inode(file)) != RNS_DISK_BLOCK)
		return -EBADMSG;
	ret = rns_store_block(store, file, block, RNS_DISK_STATE, 0, 0, 0, 0, false);
	if (ret)
		return ret;
	disk = (void *)block->data;
	if (le32_to_cpu(block->bytes) != sizeof(*disk) || !le64_to_cpu(block->incarnation) ||
	    !uid_valid(make_kuid(&init_user_ns, le32_to_cpu(disk->owner))))
		return -EBADMSG;
	if (le32_to_cpu(disk->state) != RNS_DISK_STOPPED)
		return -ESTALE;
	store->incarnation = le64_to_cpu(block->incarnation);
	store->generation = le64_to_cpu(block->generation);
	store->manifest_blocks = le64_to_cpu(disk->manifest_blocks);
	store->count = le64_to_cpu(disk->count);
	store->digest[0] = le64_to_cpu(disk->digest[0]);
	store->digest[1] = le64_to_cpu(disk->digest[1]);
	store->highwater.event_highwater = le64_to_cpu(disk->event_highwater);
	store->highwater.order_highwater = le64_to_cpu(disk->order_highwater);
	if (!store->manifest_blocks || store->manifest_blocks >= RNS_DISK_LIMIT ||
	    !store->count || store->count > store->manifest_blocks)
		return -EBADMSG;
	file = rns_store_open(store->directory, "events", true, false, NULL);
	if (IS_ERR(file))
		return PTR_ERR(file);
	store->events = file;
	file = rns_store_open(store->directory, "manifest", false, false, NULL);
	if (IS_ERR(file))
		return PTR_ERR(file);
	store->manifest = file;
	return 0;
}

static struct file *rns_cold_commit(struct rns_persist_area *store, struct rns_disk_block *block)
{
	struct inode *inode = file_inode(store->directory);
	struct rns_disk_cold_cleared *disk;
	struct file *file = rns_cold_marker(store, true);
	char name[40];
	int ret;

	if (IS_ERR(file))
		return file;
	if (i_size_read(file_inode(file)) > RNS_DISK_BLOCK) {
		ret = -EBADMSG;
		goto out;
	}
	ret = rns_store_block(store, NULL, block, RNS_DISK_COLD_CLEARED, 0, 0,
			      store->generation, sizeof(*disk), true);
	if (ret)
		goto out;
	disk = (void *)block->data;
	*disk = (struct rns_disk_cold_cleared) {
		.directory_ino = cpu_to_le64(inode->i_ino),
		.directory_generation = cpu_to_le32(inode->i_generation),
		.event_highwater = cpu_to_le64(store->highwater.event_highwater),
		.order_highwater = cpu_to_le64(store->highwater.order_highwater),
	};
	ret = rns_store_write(file, block);
	if (!ret) {
		snprintf(name, sizeof(name), ".discard-%016llx", store->id);
		ret = rns_store_publish(store->root, file, name, RENAME_NOREPLACE);
	}
	if (!ret)
		return file;
out:
	rns_store_put(file);
	return ERR_PTR(ret);
}

static int rns_cold_confirm(struct rns_persist_area *store, struct file *file,
			    struct rns_disk_block *block)
{
	struct rns_disk_cold_cleared *disk;
	int ret;

	if (i_size_read(file_inode(file)) != RNS_DISK_BLOCK)
		return -EBADMSG;
	ret = rns_store_block(store, file, block, RNS_DISK_COLD_CLEARED, 0, 0, 0, 0, false);
	if (ret)
		return ret;
	disk = (void *)block->data;
	if (le32_to_cpu(block->bytes) != sizeof(*disk) || !le64_to_cpu(block->incarnation) ||
	    !le64_to_cpu(disk->directory_ino) || !le32_to_cpu(disk->directory_generation) ||
	    disk->reserved)
		return -EBADMSG;
	if (store->directory) {
		struct inode *inode = file_inode(store->directory);

		if (le64_to_cpu(disk->directory_ino) != inode->i_ino ||
		    le32_to_cpu(disk->directory_generation) != inode->i_generation)
			return -ESTALE;
	}
	store->highwater.event_highwater = le64_to_cpu(disk->event_highwater);
	store->highwater.order_highwater = le64_to_cpu(disk->order_highwater);
	ret = rns_store_sync(file);
	return ret ?: rns_store_sync(store->root);
}

int rns_log_discard_corrupt(struct rns_area *area)
{
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_disk_block *block;
	struct file *marker, *directory;
	char name[17];
	int ret;

	ret = rns_persist_check_root(store->root);
	if (ret)
		return ret;
	block = rns_store_alloc(sizeof(*block));
	if (!block)
		return -ENOMEM;
	marker = rns_cold_marker(store, false);
	if (IS_ERR(marker) && PTR_ERR(marker) != -ENOENT) {
		ret = PTR_ERR(marker);
		goto free;
	}
	snprintf(name, sizeof(name), "%016llx", store->id);
	directory = rns_store_open(store->root, name, true, false, NULL);
	if (IS_ERR(directory)) {
		ret = PTR_ERR(directory);
		if (ret != -ENOENT || IS_ERR(marker))
			goto put;
	} else {
		store->directory = directory;
	}
	if (IS_ERR(marker)) {
		/* Never discard by filename or traverse an untrusted legacy store. */
		ret = file_inode(directory)->i_generation ? 0 : -EOPNOTSUPP;
		if (!ret)
			ret = rns_cold_log_tree(directory, RNS_COLD_AREA, false);
		if (!ret)
			ret = rns_cold_open_stopped(store, block);
		if (!ret)
			ret = rns_cold_reclaim_links(area);
		if (ret)
			goto put;
		marker = rns_cold_commit(store, block);
		if (IS_ERR(marker)) {
			ret = PTR_ERR(marker);
			goto put;
		}
	}
	ret = rns_cold_confirm(store, marker, block);
	if (!ret && store->directory)
		ret = rns_cold_log_tree(directory, RNS_COLD_AREA, true);
	if (!ret && store->directory)
		ret = rns_store_remove(store->root, directory);
	if (!ret) {
		rns_cr_history_highwater(store->highwater.event_highwater,
					 store->highwater.order_highwater);
		ret = rns_store_remove(store->root, marker);
	}
put:
	if (!IS_ERR(marker))
		rns_store_put(marker);
free:
	rns_store_free(block, sizeof(*block));
	return ret;
}

int rns_log_discard(struct rns_area *area, bool *changed)
{
	const char *const files[] = { "config", "manifest", ".manifest.next" };
	size_t i;
	struct rns_persist_area *store = rns_area_storage(area);
	struct rns_event_cursor cursor = {};
	struct rns_round round;
	struct file *file, *parent;
	loff_t position = 0;
	char name[NAME_MAX + 1];
	u64 chain;
	int ret;

	*changed = false;
	mutex_lock(&store->lock);
	if (store->discarded) {
		ret = 0;
		goto out;
	}
	if (rns_round_held(store, 0, true)) {
		ret = -EBUSY;
		goto out;
	}
	if (store->pending_stop_data_synced) {
		ret = rns_round_confirm(store);
		if (ret)
			goto out;
	}
	*changed = true;
	if (!store->deleting) {
		/*
		 * Every round is removed below, so a candidate that cannot be
		 * confirmed, for example on a full disk, must not block DEL. A new
		 * round file has no confirmed header that the round scan could read.
		 */
		if (rns_round_confirm(store) && store->pending_file) {
			ret = store->before.generation ? 0 :
			      rns_store_remove(store->pending_parent, store->pending_file);
			if (ret)
				goto out;
			rns_pending_put(store);
		}
		ret = rns_state_write(store, RNS_DISK_DISCARDED);
		if (ret)
			goto out;
		store->deleting = true;
	}
	store->consuming = true;
	if (d_unhashed(store->directory->f_path.dentry))
		goto remove_directory;
	if (d_unhashed(store->events->f_path.dentry))
		goto remove_files;
	while (!(ret = rns_round_next(store, NULL, &cursor, &round, true))) {
		ret = rns_round_cleanup(area, &round);
		if (ret)
			goto out;
	}
	if (ret != -ENOENT)
		goto out;
	while (!(ret = rns_dir_next(store->events, &position, name))) {
		if (strlen(name) != 16 || kstrtou64(name, 16, &chain)) {
			ret = -EBADMSG;
			goto out;
		}
		parent = rns_round_parent(store, chain, false);
		if (IS_ERR(parent)) {
			ret = PTR_ERR(parent);
			goto out;
		}
		file = rns_store_open(parent, "chain", false, false, NULL);
		ret = PTR_ERR_OR_ZERO(file);
		if (!IS_ERR(file)) {
			ret = rns_store_remove(parent, file);
			rns_store_put(file);
		} else if (ret == -ENOENT) {
			ret = 0;
		}
		if (!ret)
			ret = rns_store_remove(store->events, parent);
		rns_store_put(parent);
		if (ret)
			goto out;
	}
	if (ret != -ENOENT)
		goto out;
	ret = rns_store_remove(store->directory, store->events);
	if (ret)
		goto out;
remove_files:
	ret = rns_config_collect(area, true);
	if (ret)
		goto out;
	for (i = 0; i < ARRAY_SIZE(files); i++) {
		file = rns_store_open(store->directory, files[i], false, false, NULL);
		ret = PTR_ERR_OR_ZERO(file);
		if (IS_ERR(file)) {
			if (ret == -ENOENT)
				continue;
			goto out;
		}
		ret = rns_store_remove(store->directory, file);
		rns_store_put(file);
		if (ret)
			goto out;
	}
	ret = rns_store_remove(store->directory, store->state);
	if (ret)
		goto out;
remove_directory:
	ret = rns_store_remove(store->root, store->directory);
	if (!ret) {
		store->admitted = false;
		store->discarded = true;
		store->gc_needed = false;
	}
out:
	mutex_unlock(&store->lock);
	return ret;
}

int rns_log_abort_create(struct rns_area *area)
{
	struct rns_persist_area *store = rns_area_storage(area);
	bool changed;

	return store && store->fresh && store->admitted && !store->count ?
		       rns_log_discard(area, &changed) :
		       0;
}
