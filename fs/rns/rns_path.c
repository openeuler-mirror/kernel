// SPDX-License-Identifier: GPL-2.0
#include <crypto/blake2s.h>
#include <linux/errno.h>
#include <linux/exportfs.h>
#include <linux/fs.h>
#include <linux/in.h>
#include <linux/limits.h>
#include <linux/lockref.h>
#include <linux/magic.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/nfs4.h>
#include <linux/nfs_fs.h>
#include <linux/path.h>
#include <linux/rculist.h>
#include <linux/refcount.h>
#include <linux/seqlock.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/workqueue.h>
#include <net/net_namespace.h>

#include "mount.h"
#include "rns_budget.h"
#include "rns_control.h"
#include "rns_cr.h"
#include "rns_tcc.h"

/**
 * struct rns_mount_anchor - one owned transition in a registered mount route
 * @node: immutable child-to-parent order within a mapping
 * @lower: owned child mount root
 * @upper: owned native parent mountpoint observed during registration
 */
struct rns_mount_anchor {
	struct list_head node;
	struct path lower, upper;
};

/**
 * struct rns_mount_entry - immutable native mapping scoped to one CREATE root
 * @node: RCU-published mapping, replaced under rns_mount_lock
 * @retired: separate destruction list; never reuses an observed RCU link
 * @root: owned root identity used to interpret the submitted pathname
 * @mount: owned native mount root, or the supplied root for a chroot view
 * @id: validated native mount identifier, not merely a supplied device number
 * @anchors: owned immutable route to root, independently checked before use
 * @refs: registry ownership plus captured native identities
 */
struct rns_mount_entry {
	struct list_head node, retired;
	struct path root, mount;
	u64 id;
	struct list_head anchors;
	refcount_t refs;
};

static LIST_HEAD(rns_mounts);
static DEFINE_MUTEX(rns_mount_lock);

static void rns_mount_free(struct rns_mount_entry *entry);

static int rns_path_excluded_aliases(const struct rns_exclusions *rules,
				     const struct path *path,
				     const struct path *root,
				     char *name, size_t capacity,
				     struct path *stale, bool *excluded);

/**
 * struct rns_identity_saved - shared descriptor needed only without a native inode
 * @refs: independently owned identity copies
 * @value: immutable original exported handle
 */
struct rns_identity_saved {
	refcount_t refs;
	struct rns_saved_identity value;
};

void rns_path_file_hold(struct rns_file_identity *identity)
{
	if (identity->inode)
		ihold(identity->inode);
	if (identity->path.mnt)
		path_get(&identity->path);
	if (identity->saved)
		refcount_inc(&identity->saved->refs);
	if (identity->route)
		refcount_inc(&identity->route->refs);
}

int rns_path_identity_missing(struct vfsmount *mount,
			      const struct rns_saved_identity *saved, u64 object_id,
			      struct rns_file_identity *identity)
{
	struct rns_saved_identity checked;
	struct rns_identity_saved *descriptor;
	int ret;

	*identity = (struct rns_file_identity) {};
	descriptor = rns_budget_kmalloc(sizeof(*descriptor), GFP_KERNEL);
	if (!descriptor)
		return -ENOMEM;
	refcount_set(&descriptor->refs, 1);
	descriptor->value = *saved;
	*identity = (struct rns_file_identity) {
		.path.mnt = mntget(mount), .ino = saved->ino,
		.generation = saved->generation, .object_id = object_id,
		.saved = descriptor,
	};
	ret = rns_path_identity_encode(identity, &checked);
	if (ret)
		rns_path_file_put(identity);
	return ret;
}

int rns_path_identity_get(const struct path *path,
			  struct rns_file_identity *identity)
{
	struct rns_mount_entry *entry;
	struct inode *inode;

	*identity = (struct rns_file_identity) {};
	inode = d_inode(path->dentry);
	/* A transient lower inode cannot serve as a stable capture identity. */
	if (path->dentry->d_flags & DCACHE_OP_REAL)
		return -EOPNOTSUPP;
	if (!igrab(inode))
		return -ESTALE;
	identity->path = *path;
	path_get(&identity->path);
	identity->inode = inode;
	identity->ino = inode->i_ino;
	identity->generation = inode->i_generation;
	rcu_read_lock();
	list_for_each_entry_rcu(entry, &rns_mounts, node) {
		if (entry->mount.mnt != path->mnt || list_empty(&entry->anchors))
			continue;
		refcount_inc(&entry->refs);
		identity->route = entry;
		break;
	}
	rcu_read_unlock();
	return 0;
}

bool rns_path_file_valid(const struct rns_file_identity *identity)
{
	struct inode *inode;

	if (!identity || !identity->inode || !identity->path.mnt)
		return false;
	inode = identity->inode;
	if (inode->i_sb != identity->path.mnt->mnt_sb ||
	    inode->i_ino != identity->ino || inode->i_generation != identity->generation)
		return false;
	if (!identity->path.dentry)
		return inode->i_sb->s_magic == NFS_SUPER_MAGIC && !S_ISDIR(inode->i_mode);
	return !(identity->path.dentry->d_flags & DCACHE_OP_REAL) &&
		d_inode(identity->path.dentry) == inode;
}

void rns_path_file_put(struct rns_file_identity *identity)
{
	if (identity->inode)
		iput(identity->inode);
	if (identity->path.mnt)
		path_put(&identity->path);
	if (identity->saved && refcount_dec_and_test(&identity->saved->refs)) {
		rns_budget_kfree(identity->saved);
	}
	if (identity->route)
		rns_mount_free(identity->route);
	*identity = (struct rns_file_identity) {};
}

/**
 * rns_path_nameless - recognize a native unlinked regular file, not a lookup error
 * @path: borrowed native view, independently retained by the caller
 * Return: True only when this actual file view has no name to match a prefix.
 */
static bool rns_path_nameless(const struct path *path)
{
	struct inode *inode;
	bool nameless;

	spin_lock(&path->dentry->d_lock);
	inode = d_inode(path->dentry);
	nameless = inode && S_ISREG(inode->i_mode) &&
		inode->i_sb == path->mnt->mnt_sb &&
		!(path->dentry->d_flags & DCACHE_OP_REAL) && d_unlinked(path->dentry);
	spin_unlock(&path->dentry->d_lock);
	return nameless;
}

/**
 * rns_native_mount_id - read an immutable ID from a caller-held native mount
 * @mount: held vfsmount embedded in the matched kernel's mount object
 * Return: Positive native identity using the target kernel's mount definition.
 */
static int rns_native_mount_id(struct vfsmount *mount)
{
	return READ_ONCE(real_mount(mount)->mnt_id);
}

/**
 * rns_mount_free - release one unobserved charged mapping
 * @entry: exclusively owned mapping, or NULL
 */
static void rns_mount_free(struct rns_mount_entry *entry)
{
	struct rns_mount_anchor *anchor, *next;

	if (!entry || !refcount_dec_and_test(&entry->refs))
		return;
	list_for_each_entry_safe(anchor, next, &entry->anchors, node) {
		path_put(&anchor->lower);
		path_put(&anchor->upper);
		rns_budget_kfree(anchor);
	}
	path_put(&entry->root);
	path_put(&entry->mount);
	rns_budget_kfree(entry);
}

/**
 * rns_mount_route_prepare - retain native transitions before publishing a map
 * @entry: private mapping with owned root/mount and initialized anchors
 * Return: Zero or error; caller frees every accumulated anchor on failure.
 */
static int rns_mount_route_prepare(struct rns_mount_entry *entry)
{
	struct path cursor = entry->mount;
	struct rns_mount_anchor *anchor;
	unsigned int steps = 0;

	while (cursor.mnt != entry->root.mnt) {
		if (++steps > PATH_MAX)
			return -EAGAIN;
		anchor = rns_budget_kzalloc(sizeof(*anchor), GFP_KERNEL);
		if (!anchor)
			return -ENOMEM;
		anchor->lower = (struct path) {
			.mnt = cursor.mnt,
			.dentry = cursor.mnt->mnt_root,
		};
		path_get(&anchor->lower);
		anchor->upper = anchor->lower;
		path_get(&anchor->upper);
		list_add_tail(&anchor->node, &entry->anchors);
		if (!follow_up(&anchor->upper))
			return -EXDEV;
		cursor = anchor->upper;
	}
	return is_subdir(cursor.dentry, entry->root.dentry) ? 0 : -EXDEV;
}

/**
 * rns_mount_route_valid - reject a moved/detached registered native route
 * @entry: immutable mapping held under the registry mutex or RCU
 * @stale: empty output, takes an unmatched reference for release after unlocking
 * Return: True if each saved child still reaches its exact original parent.
 */
static bool rns_mount_route_valid(const struct rns_mount_entry *entry,
				  struct path *stale)
{
	const struct rns_mount_anchor *anchor;

	list_for_each_entry(anchor, &entry->anchors, node) {
		struct path upper = { .mnt = mntget(anchor->lower.mnt) };

		/*
		 * follow_up() needs the child mount for its lookup under
		 * mount_lock, but dput()s its input dentry. Keep that dentry NULL
		 * so this check never calls dput() from the RCU walk. The anchor
		 * still owns the child mount.
		 */
		if (!follow_up(&upper)) {
			mntput(upper.mnt);
			return false;
		}
		if (!path_equal(&upper, &anchor->upper) ||
		    !lockref_put_not_zero(&upper.dentry->d_lockref)) {
			*stale = upper;
			return false;
		}
		/*
		 * Drop follow_up()'s dentry ref without dput(), which calls
		 * might_sleep() even on its fast path. The matching anchor owns
		 * another ref, so this decrement cannot reach zero. Its mount ref
		 * likewise keeps mntput() non-final.
		 */
		mntput(upper.mnt);
	}
	return true;
}

int rns_path_replay_check(const struct rns_file_identity *identity)
{
	const struct rns_mount_anchor *anchor;
	struct path upper;
	bool attached, same;

	if (!identity || !identity->route)
		return 0;
	list_for_each_entry(anchor, &identity->route->anchors, node) {
		upper = anchor->lower;
		path_get(&upper);
		attached = follow_up(&upper);
		same = path_equal(&upper, &anchor->upper);
		path_put(&upper);
		if (!attached)
			return 0;
		if (!same)
			return -ESTALE;
	}
	return 0;
}

/**
 * rns_mount_route_equal - compare prepared routes without pathname lookup
 * @first: stable existing mapping, protected by rns_mount_lock
 * @second: private prepared candidate
 * Return: True only for the same exact retained mount transitions.
 */
static bool rns_mount_route_equal(const struct rns_mount_entry *first,
				  const struct rns_mount_entry *second)
{
	const struct list_head *left = first->anchors.next;
	const struct list_head *right = second->anchors.next;
	const struct rns_mount_anchor *a, *b;

	while (left != &first->anchors && right != &second->anchors) {
		a = list_entry(left, struct rns_mount_anchor, node);
		b = list_entry(right, struct rns_mount_anchor, node);
		if (!path_equal(&a->lower, &b->lower) ||
		    !path_equal(&a->upper, &b->upper))
			return false;
		left = left->next;
		right = right->next;
	}
	return left == &first->anchors && right == &second->anchors;
}

int rns_mount_register(const struct rns_mount_input *input,
		       const struct path *root)
{
	struct rns_mount_entry *entry, *found = NULL, *candidate;
	struct path resolved, stale = {};
	int ret;

	if (!input || !root || !root->mnt || !root->dentry ||
	    !input->path || input->path[0] != '/' ||
	    !input->mount_id || input->mount_id > INT_MAX)
		return -EINVAL;
	if (strnlen(input->path, RNS_MOUNT_PATH_MAX + 1) > RNS_MOUNT_PATH_MAX)
		return -ENAMETOOLONG;
	/* Observe the submitted mount snapshot without activating its automount. */
	ret = vfs_path_lookup(root->dentry, root->mnt, input->path,
			      LOOKUP_FOLLOW, &resolved);
	if (ret)
		return ret;
	if (!d_is_dir(resolved.dentry)) {
		ret = -ENOTDIR;
		goto put;
	}
	if (rns_native_mount_id(resolved.mnt) != input->mount_id ||
	    resolved.dentry->d_sb->s_dev != input->dev ||
	    (resolved.dentry != resolved.mnt->mnt_root &&
	     !path_equal(&resolved, root))) {
		ret = -ESTALE;
		goto put;
	}
	candidate = rns_budget_kzalloc(sizeof(*candidate), GFP_KERNEL);
	if (!candidate) {
		ret = -ENOMEM;
		goto put;
	}
	candidate->root = *root;
	path_get(&candidate->root);
	candidate->mount = resolved;
	path_get(&candidate->mount);
	candidate->id = input->mount_id;
	refcount_set(&candidate->refs, 1);
	INIT_LIST_HEAD(&candidate->anchors);
	ret = rns_mount_route_prepare(candidate);
	if (ret)
		goto free_candidate;
	ret = rns_trash_mount_prepare(&resolved);
	if (ret)
		goto free_candidate;
	mutex_lock(&rns_mount_lock);
	if (!rns_mount_route_valid(candidate, &stale) ||
	    !path_is_under(&candidate->mount, &candidate->root)) {
		ret = -ESTALE;
		goto unlock;
	}
	list_for_each_entry(entry, &rns_mounts, node)
		if (path_equal(&entry->root, root) && entry->id == input->mount_id) {
			found = entry;
			break;
		}
	if (found) {
		if (!path_equal(&found->mount, &resolved) ||
		    !rns_mount_route_equal(found, candidate))
			ret = -ESTALE;
		goto unlock;
	}
	list_add_rcu(&candidate->node, &rns_mounts);
	mutex_unlock(&rns_mount_lock);
	goto put;
unlock:
	mutex_unlock(&rns_mount_lock);
	if (stale.mnt)
		path_put(&stale);
free_candidate:
	rns_mount_free(candidate);
put:
	path_put(&resolved);
	return ret;
}

/**
 * rns_path_locked_walk - snapshot names without reacquiring a native inode lock
 * @path: caller-held exact operation view
 * @root: held original exclusion root
 * @entry: immutable route, NULL only when both paths share the same mount
 * @buffer: caller-owned output
 * @capacity: bounded output including NUL
 * Context: Caller holds the RCU read lock for the full walk.
 * Return: Zero or error; caller validates mount anchors around this snapshot.
 */
static int rns_path_locked_walk(const struct path *path, const struct path *root,
				const struct rns_mount_entry *entry,
				char *buffer, size_t capacity)
{
	const struct list_head *next;
	const struct rns_mount_anchor *anchor;
	struct path cursor;
	struct name_snapshot name;
	struct dentry *parent;
	unsigned int sequence = 0, steps;
	size_t left, length;
	int ret;

	/*
	 * As in d_path(), a raced optimistic walk restarts under rename_lock.
	 * Native inode locks may already be held: never acquire a registry mutex
	 * here. The slow walk follows VFS's rename_lock -> d_lock ordering.
	 */
	RCU_LOCKDEP_WARN(!rcu_read_lock_held(), "path walk requires RCU read lock");
retry:
	next = entry ? entry->anchors.next : NULL;
	cursor = *path;
	steps = 0;
	left = capacity - 1;
	ret = 0;
	buffer[left] = '\0';
	read_seqbegin_or_lock(&rename_lock, &sequence);
	while (!path_equal(&cursor, root)) {
		if (++steps > PATH_MAX) {
			ret = -EAGAIN;
			break;
		}
		if (need_seqretry(&rename_lock, sequence))
			break;
		if (cursor.dentry == cursor.mnt->mnt_root) {
			if (!entry || next == &entry->anchors) {
				ret = -EXDEV;
				break;
			}
			anchor = list_entry(next, struct rns_mount_anchor, node);
			cursor = anchor->upper;
			next = next->next;
			continue;
		}
		parent = READ_ONCE(cursor.dentry->d_parent);
		if (parent == cursor.dentry) {
			ret = -EXDEV;
			break;
		}
		take_dentry_name_snapshot(&name, cursor.dentry);
		length = name.name.len;
		if (length >= left) {
			ret = -ENAMETOOLONG;
		} else {
			left -= length;
			memcpy(buffer + left, name.name.name, length);
			buffer[--left] = '/';
		}
		release_dentry_name_snapshot(&name);
		cursor.dentry = parent;
		if (ret)
			break;
	}
	if (need_seqretry(&rename_lock, sequence)) {
		sequence = 1;
		goto retry;
	}
	done_seqretry(&rename_lock, sequence);
	if (ret)
		return ret;
	if (left == capacity - 1)
		buffer[--left] = '/';
	memmove(buffer, buffer + left, capacity - left);
	return 0;
}

/**
 * rns_path_capture_name - snapshot a native view using caller lock restrictions
 * @path: held original target view
 * @root: held original rules root
 * @buffer: output cleared on failure
 * @capacity: output including NUL, at most PATH_MAX
 * @stale: empty output taking any unmatched native reference
 * Context: RCU-protected read, including atomic/native-inode-lock callers.
 * Return: Zero or errno; the caller releases stale in an appropriate context.
 */
static int rns_path_capture_name(const struct path *path, const struct path *root,
				 char *buffer, size_t capacity,
				 struct path *stale)
{
	struct rns_mount_entry *entry = NULL, *candidate;
	int ret;

	if (!buffer || !capacity)
		return -EINVAL;
	buffer[0] = '\0';
	if (!path || !root || !path->mnt || !path->dentry || !root->mnt ||
	    !root->dentry || capacity > PATH_MAX)
		return -EINVAL;
	if (capacity < 2)
		return -ENAMETOOLONG;
	if (d_is_positive(path->dentry) && d_unlinked(path->dentry))
		return -ENOENT;
	if (!path_is_under(path, root))
		return -EXDEV;
	/* Writers publish immutable routes and wait for RCU before destruction. */
	rcu_read_lock();
	if (path->mnt != root->mnt) {
		list_for_each_entry_rcu(candidate, &rns_mounts, node)
			if (candidate->mount.mnt == path->mnt &&
			    path_equal(&candidate->root, root)) {
				entry = candidate;
				break;
			}
		if (!entry) {
			ret = -ESTALE;
			goto unlock;
		}
		if (!rns_mount_route_valid(entry, stale)) {
			ret = -ESTALE;
			goto unlock;
		}
	}
	ret = rns_path_locked_walk(path, root, entry, buffer, capacity);
	if (!ret && entry && !rns_mount_route_valid(entry, stale))
		ret = -ESTALE;
unlock:
	rcu_read_unlock();
	if (ret)
		buffer[0] = '\0';
	return ret;
}

/**
 * rns_path_excluded_aliases - match the same dentry through registered views
 * @rules: caller-held immutable exclusion prefixes
 * @path: caller-held operation view, already checked against its own name
 * @root: original CREATE root used to interpret the prefixes
 * @name: reusable caller-owned name buffer
 * @capacity: buffer bytes including NUL
 * @stale: empty output taking a raced native reference for caller cleanup
 * @excluded: caller's false result, set only after a validated prefix match
 *
 * Bind views share a dentry, unlike separate hardlink names. Preserve the
 * reference implementation's filesystem-name exclusion without changing the
 * operation's recorded path. Probe only mappings in the original root and
 * validate a matching route again through the existing native-view helper.
 *
 * Context: Native inode locks may be held; the walk does not sleep.
 * Return: Zero or a native route error for an otherwise matching alias. A
 * registered view no longer under @root is skipped, as for the original view.
 */
static int rns_path_excluded_aliases(const struct rns_exclusions *rules,
				     const struct path *path,
				     const struct path *root,
				     char *name, size_t capacity,
				     struct path *stale, bool *excluded)
{
	struct rns_mount_entry *entry;
	struct path alternate;
	int ret = 0;

	rcu_read_lock();
	list_for_each_entry_rcu(entry, &rns_mounts, node) {
		if (!path_equal(&entry->root, root) ||
		    entry->mount.mnt == path->mnt ||
		    entry->mount.mnt->mnt_sb != path->mnt->mnt_sb ||
		    !is_subdir(path->dentry, entry->mount.dentry))
			continue;
		alternate = (struct path) {
			.mnt = entry->mount.mnt, .dentry = path->dentry,
		};
		ret = rns_path_locked_walk(&alternate, root, entry, name,
					   capacity);
		if (ret || !rns_exclusions_match(rules, name)) {
			ret = 0;
			continue;
		}
		ret = rns_path_capture_name(&alternate, root, name, capacity,
					    stale);
		/* A view moved or detached out of the root is no longer an alias. */
		if (ret == -EXDEV) {
			ret = 0;
			continue;
		}
		if (ret)
			break;
		*excluded = rns_exclusions_match(rules, name);
		if (*excluded)
			break;
	}
	rcu_read_unlock();
	return ret;
}

int rns_path_name_locked(const struct path *path, const struct path *root,
			 char *buffer, size_t capacity)
{
	struct path stale = {};
	int ret;

	ret = rns_path_capture_name(path, root, buffer, capacity, &stale);
	if (stale.mnt)
		path_put(&stale);
	return ret;
}

/**
 * struct rns_path_temporary - caller-prepared nonblocking cleanup resources
 * @release: initialized deferred destruction
 * @stale: owned unmatched native path, or empty
 * @name: fully owned temporary prefix-match buffer
 */
struct rns_path_temporary {
	struct work_struct release;
	struct path stale;
	char name[PATH_MAX];
};

/**
 * rns_path_temporary_release - release resources after native locks are gone
 * @work: exclusively owned temporary resources
 */
static void rns_path_temporary_release(struct work_struct *work)
{
	struct rns_path_temporary *temporary;

	temporary = container_of(work, struct rns_path_temporary, release);
	if (temporary->stale.mnt)
		path_put(&temporary->stale);
	rns_budget_kfree(temporary);
}

bool rns_control_fs(const struct super_block *sb)
{
	/* These control filesystems keep their magic values private. */
	if (sb->s_type && sb->s_type->name &&
	    (!strcmp(sb->s_type->name, "configfs") ||
	     !strcmp(sb->s_type->name, "fusectl")))
		return true;

	switch (sb->s_magic) {
	case BINFMTFS_MAGIC:
	case PROC_SUPER_MAGIC:
	case SYSFS_MAGIC:
	case SECURITYFS_MAGIC:
	case DEBUGFS_MAGIC:
	case TRACEFS_MAGIC:
	case CGROUP_SUPER_MAGIC:
	case CGROUP2_SUPER_MAGIC:
	case BPF_FS_MAGIC:
	case SELINUX_MAGIC:
	case SMACK_MAGIC:
	case EFIVARFS_MAGIC:
	case ANON_INODE_FS_MAGIC:
		return true;
	default:
		return false;
	}
}

int rns_path_excluded_capture(const struct rns_exclusions *rules,
			      const struct path *path, gfp_t gfp, bool *excluded)
{
	const struct path *root;
	struct rns_path_temporary *temporary;
	int ret;

	*excluded = false;
	/*
	 * Kernel control interfaces have no file-history inverse. Match the
	 * actual filesystem, including bind mounts, independently of user rules.
	 */
	if (rns_control_fs(path->dentry->d_sb)) {
		*excluded = true;
		return 0;
	}
	/* A memfd has no directory entry to replay. Keep unlinked files and O_TMPFILE. */
	if (path->dentry->d_sb->s_magic == TMPFS_MAGIC &&
	    (READ_ONCE(path->mnt->mnt_flags) & MNT_INTERNAL) &&
	    (READ_ONCE(path->dentry->d_flags) & DCACHE_NORCU) &&
	    str_has_prefix(path->dentry->d_name.name, "memfd:")) {
		*excluded = true;
		return 0;
	}
	if (rns_path_nameless(path))
		return 0;
	root = rns_exclusions_root(rules);
	if (!root)
		return 0;
	temporary = rns_budget_kzalloc(sizeof(*temporary), gfp);
	if (!temporary)
		return -ENOMEM;
	INIT_WORK(&temporary->release, rns_path_temporary_release);
	ret = rns_path_capture_name(path, root, temporary->name, PATH_MAX,
				    &temporary->stale);
	if (!ret)
		*excluded = rns_exclusions_match(rules, temporary->name);
	if (!ret && !*excluded)
		ret = rns_path_excluded_aliases(rules, path, root,
						temporary->name,
						PATH_MAX,
						&temporary->stale,
						excluded);
	else if (ret == -EXDEV)
		ret = 0;
	rns_cr_queue_release(&temporary->release);
	return ret;
}

int rns_mount_sync(const struct path *root)
{
	struct rns_mount_entry *entry;
	struct rns_native_write native;
	int ret;

	rns_capture_internal_enter(&native);
	mutex_lock(&rns_mount_lock);
	down_read(&root->mnt->mnt_sb->s_umount);
	ret = sync_filesystem(root->mnt->mnt_sb);
	up_read(&root->mnt->mnt_sb->s_umount);
	list_for_each_entry(entry, &rns_mounts, node) {
		if (ret || !path_equal(&entry->root, root) ||
		    entry->mount.mnt->mnt_sb == root->mnt->mnt_sb)
			continue;
		down_read(&entry->mount.mnt->mnt_sb->s_umount);
		ret = sync_filesystem(entry->mount.mnt->mnt_sb);
		up_read(&entry->mount.mnt->mnt_sb->s_umount);
	}
	mutex_unlock(&rns_mount_lock);
	rns_capture_internal_leave(&native);
	return ret;
}

void rns_mount_clear(void)
{
	struct rns_mount_entry *entry, *next;
	LIST_HEAD(retired);

	mutex_lock(&rns_mount_lock);
	list_for_each_entry_safe(entry, next, &rns_mounts, node) {
		list_del_rcu(&entry->node);
		list_add(&entry->retired, &retired);
	}
	mutex_unlock(&rns_mount_lock);
	synchronize_rcu();
	list_for_each_entry_safe(entry, next, &retired, retired) {
		list_del(&entry->retired);
		rns_mount_free(entry);
	}
	rns_trash_mount_clear();
}

void rns_path_exclusion_prepare(const struct path *root, const char *prefix,
				struct path *view, char *name)
{
	size_t length;

	length = strnlen(prefix, PATH_MAX);
	/* Prefixes describe names, including names which do not exist yet. */
	while (length > 1 && prefix[length - 1] == '/')
		length--;
	memcpy(name, prefix, length);
	name[length] = '\0';
	*view = *root;
	path_get(view);
}

#if IS_ENABLED(CONFIG_NFS_V4_1)
/*
 * NFS has no s_uuid. Qualify its persistent FSID with the configured
 * endpoint. A server address change or transparent migration is not a
 * stable identity, nor may equal addresses in different netns alias.
 */
static int rns_nfs_identity_volume(const struct super_block *sb, u8 *uuid)
{
	const struct nfs_server *server = NFS_SB(sb);
	const struct nfs_client *client;
	const struct sockaddr_in *addr;
	struct {
		__be64 domain, fsid_major, fsid_minor;
		__be32 addr;
		__be16 port, reserved;
	} key = { .domain = cpu_to_be64(0x524e532d4e465332ULL) }; /* RNS-NFS2 */

	if (!server || !server->nfs_client)
		return -EOPNOTSUPP;
	client = server->nfs_client;
	if (!client->rpc_ops || client->rpc_ops->version != 4 ||
	    client->cl_minorversion < 1 || client->cl_proto != IPPROTO_TCP ||
	    !net_eq(client->cl_net, &init_net) ||
	    client->cl_addr.ss_family != AF_INET ||
	    client->cl_addrlen < sizeof(*addr) ||
	    !(server->attr_bitmask[0] & FATTR4_WORD0_FH_EXPIRE_TYPE) ||
	    server->fh_expire_type != NFS4_FH_PERSISTENT ||
	    !(server->fsid.major || server->fsid.minor))
		return -EOPNOTSUPP;
	addr = (const struct sockaddr_in *)&client->cl_addr;
	if (!addr->sin_port || !addr->sin_addr.s_addr)
		return -EOPNOTSUPP;
	key.fsid_major = cpu_to_be64(server->fsid.major);
	key.fsid_minor = cpu_to_be64(server->fsid.minor);
	key.addr = addr->sin_addr.s_addr;
	key.port = addr->sin_port;
	blake2s(uuid, (const u8 *)&key, NULL, sizeof(sb->s_uuid), sizeof(key), 0);
	return 0;
}
#endif

/* A usable file handle must also have an identifiable durable namespace. */
static int rns_identity_volume(struct super_block *sb, u8 *uuid)
{
	if (sb->s_magic == NFS_SUPER_MAGIC) {
#if IS_ENABLED(CONFIG_NFS_V4_1)
		return rns_nfs_identity_volume(sb, uuid);
#else
		return -EOPNOTSUPP;
#endif
	}
	if (!memchr_inv(&sb->s_uuid, 0, sizeof(sb->s_uuid)))
		return -EOPNOTSUPP;
	memcpy(uuid, &sb->s_uuid, sizeof(sb->s_uuid));
	return 0;
}

int rns_path_identity_encode(const struct rns_file_identity *identity,
			     struct rns_saved_identity *saved)
{
	struct rns_saved_identity value = {};
	const struct export_operations *operations;
	u8 uuid[sizeof(value.uuid)];
	int words = RNS_IDENTITY_HANDLE_WORDS;
	int type, ret;

	*saved = (struct rns_saved_identity) {};
	if (identity && !identity->inode && !identity->path.dentry &&
	    identity->path.mnt && identity->object_id && identity->ino) {
		value = identity->saved->value;
		if (value.ino != identity->ino ||
		    value.generation != identity->generation || value.mode != S_IFDIR ||
		    !value.handle_words || value.handle_words > RNS_IDENTITY_HANDLE_WORDS ||
		    value.handle_type >= FILEID_INVALID ||
		    value.magic != identity->path.mnt->mnt_sb->s_magic ||
		    rns_identity_volume(identity->path.mnt->mnt_sb, uuid) ||
		    memcmp(value.uuid, uuid, sizeof(value.uuid)))
			return -ESTALE;
		*saved = value;
		return 0;
	}
	if (!rns_path_file_valid(identity))
		return -ESTALE;
	operations = identity->inode->i_sb->s_export_op;
	if (!operations || !operations->fh_to_dentry)
		return -EOPNOTSUPP;
	ret = rns_identity_volume(identity->inode->i_sb, value.uuid);
	if (ret)
		return ret;
	type = exportfs_encode_inode_fh(identity->inode, (struct fid *)value.handle,
					&words, NULL, 0);
	if (type < 0)
		return type;
	if (words <= 0 || words > RNS_IDENTITY_HANDLE_WORDS || type == FILEID_INVALID)
		return -EOVERFLOW;
	value.magic = identity->inode->i_sb->s_magic;
	value.ino = identity->ino;
	value.generation = identity->generation;
	value.mode = identity->inode->i_mode & S_IFMT;
	value.handle_type = type;
	value.handle_words = words;
	*saved = value;
	return 0;
}

/**
 * struct rns_identity_decode - exact object and mount-view decode requirements
 * @saved: caller-held immutable identity
 * @sb: filesystem selected by the validated mount route
 * @root: required mount root, or NULL for a non-directory on a full view
 */
struct rns_identity_decode {
	const struct rns_saved_identity *saved;
	struct super_block *sb;
	struct dentry *root;
};

/**
 * rns_identity_acceptable - require an original object within the selected view
 * @opaque: decode requirements retained by the caller
 * @entry: filesystem-provided candidate
 * Return: One only for matching native identity and any required containment.
 */
static int rns_identity_acceptable(void *opaque, struct dentry *entry)
{
	const struct rns_identity_decode *decode = opaque;
	struct inode *inode = d_inode(entry);

	return inode && inode->i_sb == decode->sb &&
		inode->i_ino == decode->saved->ino &&
		inode->i_generation == decode->saved->generation &&
		(inode->i_mode & S_IFMT) == decode->saved->mode &&
		(!decode->root || is_subdir(entry, decode->root));
}

static int rns_identity_decode_at(struct vfsmount *mount,
				  const struct rns_saved_identity *saved,
				  struct rns_file_identity *identity, struct dentry *root)
{
	struct rns_identity_decode decode;
	u32 handle[RNS_IDENTITY_HANDLE_WORDS];
	u8 uuid[sizeof(saved->uuid)];
	struct path path;
	int ret;

	*identity = (struct rns_file_identity) {};
	if (!mount || !saved || !saved->handle_words ||
	    saved->handle_words > RNS_IDENTITY_HANDLE_WORDS ||
	    saved->handle_type >= FILEID_INVALID || !saved->mode ||
	    (saved->mode & ~S_IFMT))
		return -EINVAL;
	if (saved->magic != mount->mnt_sb->s_magic ||
	    rns_identity_volume(mount->mnt_sb, uuid) ||
	    memcmp(saved->uuid, uuid, sizeof(saved->uuid)))
		return -ESTALE;
	memcpy(handle, saved->handle, sizeof(handle));
	decode = (struct rns_identity_decode) {
		.saved = saved, .sb = mount->mnt_sb, .root = root,
	};
	path.mnt = mount;
	path.dentry = exportfs_decode_fh(mount, (struct fid *)handle, saved->handle_words,
					 saved->handle_type,
					 root ? rns_identity_acceptable : NULL, &decode);
	if (IS_ERR(path.dentry))
		return PTR_ERR(path.dentry);
	if (!path.dentry)
		return -ESTALE;
	ret = rns_identity_acceptable(&decode, path.dentry) ?
		rns_path_identity_get(&path, identity) : -ESTALE;
	dput(path.dentry);
	return ret;
}

int rns_path_identity_decode(struct vfsmount *mount,
			     const struct rns_saved_identity *saved,
			     struct rns_file_identity *identity)
{
	return rns_identity_decode_at(mount, saved, identity,
				      mount ? mount->mnt_root : NULL);
}

int rns_path_file_decode(struct vfsmount *mount,
			 const struct rns_saved_identity *saved,
			 struct rns_file_identity *identity)
{
	struct dentry *root;

	if (!mount || !saved || saved->mode == S_IFDIR) {
		if (identity)
			*identity = (struct rns_file_identity) {};
		return -EINVAL;
	}
	/* A cold file's dentry may have no parent even when the inode has a name. */
	root = mount->mnt_root == mount->mnt_sb->s_root ? NULL : mount->mnt_root;
	return rns_identity_decode_at(mount, saved, identity, root);
}

int rns_path_directory_decode_native(struct vfsmount *mount,
				     const struct rns_saved_identity *saved,
				     struct rns_file_identity *identity)
{
	if (identity)
		*identity = (struct rns_file_identity) {};
	if (!saved || saved->mode != S_IFDIR)
		return -EINVAL;
	/* NFS history is contained by the view where its trash directory lives. */
	if (mount && mount->mnt_sb->s_magic == NFS_SUPER_MAGIC)
		return rns_path_identity_decode(mount, saved, identity);
	return rns_identity_decode_at(mount, saved, identity,
				      mount ? mount->mnt_sb->s_root : NULL);
}

int rns_path_view_encode(struct vfsmount *mount, struct rns_saved_identity *saved)
{
	struct rns_file_identity identity;
	struct path root;
	int ret;

	*saved = (struct rns_saved_identity) {};
	root = (struct path) { .mnt = mount, .dentry = mount->mnt_root };
	ret = rns_path_identity_get(&root, &identity);
	if (ret)
		return ret;
	ret = rns_path_identity_encode(&identity, saved);
	rns_path_file_put(&identity);
	return ret;
}

int rns_path_view_match(struct vfsmount *mount, const struct rns_saved_identity *saved)
{
	struct rns_file_identity identity;
	int ret;

	ret = rns_path_identity_decode(mount, saved, &identity);
	if (ret)
		return ret;
	ret = identity.path.dentry == mount->mnt_root ? 0 : -ESTALE;
	rns_path_file_put(&identity);
	return ret;
}

static bool rns_saved_identity_empty(const struct rns_saved_identity *saved)
{
	return !memchr_inv(saved, 0, sizeof(*saved));
}

static int rns_path_route_root_unidentified(const struct path *root)
{
	struct rns_file_identity identity;
	struct rns_saved_identity saved;
	int ret;

	ret = rns_path_identity_get(root, &identity);
	if (ret)
		return ret;
	ret = rns_path_identity_encode(&identity, &saved);
	rns_path_file_put(&identity);
	if (ret == -EOPNOTSUPP)
		return 0;
	return ret ? ret : -ESTALE;
}

int rns_path_route_encode(const struct rns_file_identity *identity,
			  const struct path *root, struct rns_saved_view *saved,
			  char *name, size_t capacity)
{
	struct rns_file_identity root_identity;
	struct path view;
	int ret;

	*saved = (struct rns_saved_view) {};
	name[0] = '\0';
	if (!root || !root->mnt || !root->dentry || !rns_path_file_valid(identity))
		return -EINVAL;
	ret = rns_path_identity_get(root, &root_identity);
	if (ret)
		return ret;
	ret = rns_path_identity_encode(&root_identity, &saved->root);
	rns_path_file_put(&root_identity);
	/*
	 * A non-exportable CREATE root is a path view, not the changed object's
	 * persistence boundary. Preserve it as an empty sentinel only when the
	 * object is reached through a separately identifiable filesystem mount.
	 */
	if (ret == -EOPNOTSUPP && root->mnt->mnt_sb != identity->path.mnt->mnt_sb)
		ret = 0;
	if (!ret)
		ret = rns_path_view_encode(identity->path.mnt, &saved->mount);
	view = identity->path.mnt == root->mnt ? *root : (struct path) {
		.mnt = identity->path.mnt, .dentry = identity->path.mnt->mnt_root,
	};
	if (!ret)
		ret = rns_path_name_locked(&view, root, name, capacity);
	if (ret) {
		*saved = (struct rns_saved_view) {};
		name[0] = '\0';
	}
	return ret;
}

int rns_path_route_resolve(const struct path *root, const struct rns_saved_view *saved,
			   const char *name, struct vfsmount **mount)
{
	struct rns_file_identity identity;
	struct rns_mount_input input;
	struct path candidate;
	char *checked;
	bool unidentified_root;
	int native_id, ret;

	*mount = NULL;
	if (!root || !root->mnt || !root->dentry || !saved || !name || name[0] != '/' ||
	    strnlen(name, PATH_MAX) == PATH_MAX)
		return -EINVAL;
	unidentified_root = rns_saved_identity_empty(&saved->root);
	if (unidentified_root) {
		ret = rns_path_route_root_unidentified(root);
		if (ret)
			return ret;
	} else {
		ret = rns_path_identity_decode(root->mnt, &saved->root, &identity);
		if (ret)
			return ret;
		ret = path_equal(&identity.path, root) ? 0 : -ESTALE;
		rns_path_file_put(&identity);
		if (ret)
			return ret;
	}
	ret = vfs_path_lookup(root->dentry, root->mnt, name,
			      LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &candidate);
	if (ret)
		return ret;
	if (unidentified_root && candidate.mnt->mnt_sb == root->mnt->mnt_sb) {
		ret = -ESTALE;
		goto put;
	}
	if (!path_equal(&candidate, root) && candidate.dentry != candidate.mnt->mnt_root) {
		ret = -ESTALE;
		goto put;
	}
	ret = rns_path_view_match(candidate.mnt, &saved->mount);
	if (ret)
		goto put;
	/*
	 * The route registry is runtime-only and is cleared on module unload. A
	 * persisted route can therefore have a valid remounted filesystem root
	 * while its in-memory mapping is absent. Rebuild that mapping only after
	 * both saved identities and the saved root-relative location have matched;
	 * rns_mount_register() rechecks the current mount ID, device and anchors.
	 * The canonical locked-name comparison below remains authoritative.
	 */
	if (candidate.mnt != root->mnt) {
		native_id = rns_native_mount_id(candidate.mnt);
		if (native_id <= 0) {
			ret = -ESTALE;
			goto put;
		}
		input = (struct rns_mount_input) {
			.dev = candidate.dentry->d_sb->s_dev,
			.mount_id = native_id,
			.path = (char *)name,
		};
		ret = rns_mount_register(&input, root);
		if (ret)
			goto put;
	}
	checked = rns_budget_kmalloc(PATH_MAX, GFP_KERNEL);
	if (!checked) {
		ret = -ENOMEM;
		goto put;
	}
	ret = rns_path_name_locked(&candidate, root, checked, PATH_MAX);
	if (!ret && strcmp(checked, name))
		ret = -ESTALE;
	rns_budget_kfree(checked);
	if (!ret)
		*mount = mntget(candidate.mnt);
put:
	path_put(&candidate);
	return ret;
}
