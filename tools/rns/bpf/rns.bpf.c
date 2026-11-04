// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "rns_attribution.bpf.h"

char LICENSE[] SEC("license") = "GPL";

SEC("fentry/__fput")
int BPF_PROG(rns_file_put_enter, struct file *file)
{
	rns_kf_fput_enter(file);
	return 0;
}

SEC("fexit/__fput")
int BPF_PROG(rns_file_put_exit, struct file *file)
{
	rns_kf_fput_exit();
	return 0;
}

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct rns_task_tag);
} rns_tags SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct rns_seed_entry);
} rns_seed_map SEC(".maps");

/**
 * rns_capture_verdict - retain allocation pressure before returning a verdict
 * @value: effective attribution used for this attempt
 * @error: original capture preparation result
 * Return: Legal LSM errno, without changing the original failure.
 */
static __always_inline int
rns_capture_verdict(const struct rns_seed_value *value, int error)
{
	if (error == -ENOMEM)
		rns_kf_capture_error(value, sizeof(*value), error);
	return rns_lsm_errno(error);
}

SEC("lsm/file_permission")
int BPF_PROG(rns_file_permission, struct file *file, int mask, int ret)
{
	struct rns_seed_value value = {};

	if (ret)
		return ret;
	if (!rns_kf_write_candidate(file, mask))
		return 0;
	ret = rns_tag_current(&rns_tags, &rns_seed_map, &value);
	if (ret || !value.handle)
		return rns_lsm_errno(ret);
	ret = rns_kf_arm_write_or_deny(file, &value, sizeof(value));
	return rns_capture_verdict(&value, ret);
}

SEC("fentry/vfs_write")
int BPF_PROG(rns_pwrite_vfs_entry, struct file *file, const char *buffer,
	     size_t count, loff_t *position)
{
	loff_t value = 0;
	int valid = position &&
		    !bpf_probe_read_kernel(&value, sizeof(value), position);

	rns_kf_pwrite_vfs_entry(file, (__u64)buffer, count, value, valid);
	return 0;
}

SEC("fexit/security_file_permission")
int BPF_PROG(rns_pwrite_permission_return, struct file *file, int mask, int ret)
{
	rns_kf_pwrite_permission_return(file, mask, ret);
	return 0;
}

SEC("fmod_ret/security_path_rename")
int BPF_PROG(rns_rename_path_enter, const struct path *source, struct dentry *old,
	     const struct path *target, struct dentry *new, unsigned int flags, int ret)
{
	struct rns_seed_value value = {};

	if (ret)
		return ret;
	ret = rns_tag_metadata(&rns_tags, &rns_seed_map, &value);
	if (ret || !value.handle)
		return rns_lsm_errno(ret);
	ret = rns_kf_rename_path(source, old, target, new, flags);
	return rns_capture_verdict(&value, ret);
}

SEC("fexit/security_path_rename")
int BPF_PROG(rns_rename_path_exit, const struct path *source, struct dentry *old,
	     const struct path *target, struct dentry *new, unsigned int flags, int ret)
{
	rns_kf_path_rejected(old, ret);
	return 0;
}

SEC("fentry/vfs_rename")
int BPF_PROG(rns_rename_enter, struct renamedata *rd)
{
	struct rns_seed_value value = {};

	if (rns_kf_rename_enter(rd))
		return 0;
	if (!rns_tag_metadata(&rns_tags, &rns_seed_map, &value) && value.handle)
		rns_kf_rename_frame(rd);
	return 0;
}

SEC("fentry/security_inode_init_security")
int BPF_PROG(rns_whiteout_candidate, struct inode *inode, struct inode *dir,
	     const struct qstr *name, void *initxattrs, void *data)
{
	rns_kf_whiteout_candidate(inode, dir, name);
	return 0;
}

SEC("fentry/unlock_new_inode")
int BPF_PROG(rns_whiteout_ready, struct inode *inode)
{
	rns_kf_whiteout_ready(inode);
	return 0;
}

SEC("lsm.s/inode_rename")
int BPF_PROG(rns_inode_rename, struct inode *old_dir, struct dentry *old,
	     struct inode *new_dir, struct dentry *new, int ret)
{
	struct rns_seed_value value = {};

	if (ret)
		return ret;
	ret = rns_tag_metadata(&rns_tags, &rns_seed_map, &value);
	if (ret || !value.handle)
		return rns_lsm_errno(ret);
	ret = rns_kf_rename_prepare(old, new, &value, sizeof(value));
	return rns_capture_verdict(&value, ret);
}

SEC("fexit/vfs_rename")
int BPF_PROG(rns_rename_exit, struct renamedata *rd, int ret)
{
	rns_kf_rename_finish(rd, ret);
	return 0;
}

SEC("fentry/vfs_truncate")
int BPF_PROG(rns_truncate_path_enter, const struct path *path, long length)
{
	struct rns_seed_value value = {};

	if (rns_kf_create_enter())
		return 0;
	if (!rns_tag_metadata(&rns_tags, &rns_seed_map, &value) && value.handle)
		rns_kf_truncate_frame(path);
	return 0;
}

SEC("fexit/vfs_truncate")
int BPF_PROG(rns_truncate_path_exit, const struct path *path, long length,
	     long ret)
{
	rns_kf_truncate_unframe(path, ret);
	return 0;
}

SEC("lsm.s/inode_setattr")
int BPF_PROG(rns_inode_setattr, struct dentry *dentry, struct iattr *attr, int ret)
{
	struct rns_seed_value value = {};

	if (ret)
		return ret;
	/* ATTR_SIZE is bit 3 in the target kernel's native iattr contract. */
	if (!(BPF_CORE_READ(attr, ia_valid) & 8))
		return 0;
	ret = rns_tag_metadata(&rns_tags, &rns_seed_map, &value);
	if (ret || !value.handle)
		return rns_lsm_errno(ret);
	ret = rns_kf_truncate_prepare(dentry, attr, &value, sizeof(value));
	return rns_capture_verdict(&value, ret);
}

SEC("fentry/notify_change")
int BPF_PROG(rns_setattr_enter, struct mnt_idmap *idmap, struct dentry *dentry,
	     struct iattr *attr, struct inode **delegated)
{
	rns_kf_setattr_enter(dentry, attr);
	return 0;
}

SEC("fexit/notify_change")
int BPF_PROG(rns_setattr_exit, struct mnt_idmap *idmap, struct dentry *dentry,
	     struct iattr *attr, struct inode **delegated, int ret)
{
	rns_kf_truncate_finish(dentry, ret);
	return 0;
}

SEC("lsm.s/inode_unlink")
int BPF_PROG(rns_inode_unlink, struct inode *dir, struct dentry *dentry, int ret)
{
	struct rns_seed_value value = {};

	if (ret)
		return ret;
	ret = rns_tag_metadata(&rns_tags, &rns_seed_map, &value);
	if (ret || !value.handle)
		return rns_lsm_errno(ret);
	ret = rns_kf_unlink_ready(dentry);
	return rns_capture_verdict(&value, ret);
}

SEC("fentry/vfs_unlink")
int BPF_PROG(rns_unlink_enter, struct mnt_idmap *idmap, struct inode *dir,
	     struct dentry *dentry, struct inode **delegated)
{
	rns_kf_unlink_enter(dentry);
	return 0;
}

SEC("fexit/vfs_unlink")
int BPF_PROG(rns_unlink_exit, struct mnt_idmap *idmap, struct inode *dir,
	     struct dentry *dentry, struct inode **delegated, int ret)
{
	rns_kf_unlink_finish(dentry, ret);
	return 0;
}

SEC("lsm.s/inode_rmdir")
int BPF_PROG(rns_inode_rmdir, struct inode *dir, struct dentry *dentry, int ret)
{
	struct rns_seed_value value = {};

	if (ret)
		return ret;
	ret = rns_tag_metadata(&rns_tags, &rns_seed_map, &value);
	if (ret || !value.handle)
		return rns_lsm_errno(ret);
	ret = rns_kf_rmdir_prepare(dentry, &value, sizeof(value));
	return rns_capture_verdict(&value, ret);
}

SEC("fentry/security_path_mkdir")
int BPF_PROG(rns_mkdir_path_enter, const struct path *parent,
	     struct dentry *child, __u16 mode)
{
	struct rns_seed_value value = {};

	if (!rns_tag_metadata(&rns_tags, &rns_seed_map, &value) && value.handle)
		rns_kf_mkdir_path(parent, child);
	return 0;
}

SEC("fexit/security_path_mkdir")
int BPF_PROG(rns_mkdir_path_exit, const struct path *parent,
	     struct dentry *child, __u16 mode, int ret)
{
	rns_kf_path_rejected(child, ret);
	return 0;
}

SEC("fentry/security_path_mknod")
int BPF_PROG(rns_mknod_path_enter, const struct path *parent,
	     struct dentry *child, __u16 mode, __u32 device)
{
	struct rns_seed_value value = {};

	if (!rns_tag_metadata(&rns_tags, &rns_seed_map, &value) && value.handle)
		rns_kf_create_path(parent, child, mode);
	return 0;
}

SEC("fexit/security_path_mknod")
int BPF_PROG(rns_mknod_path_exit, const struct path *parent,
	     struct dentry *child, __u16 mode, __u32 device, int ret)
{
	rns_kf_path_rejected(child, ret);
	return 0;
}

SEC("fentry/security_path_rmdir")
int BPF_PROG(rns_rmdir_path_enter, const struct path *parent, struct dentry *child)
{
	struct rns_seed_value value = {};

	if (!rns_tag_metadata(&rns_tags, &rns_seed_map, &value) && value.handle)
		rns_kf_rmdir_path(parent, child);
	return 0;
}

SEC("fexit/security_path_rmdir")
int BPF_PROG(rns_rmdir_path_exit, const struct path *parent,
	     struct dentry *child, int ret)
{
	rns_kf_path_rejected(child, ret);
	return 0;
}

SEC("lsm/inode_mkdir")
int BPF_PROG(rns_inode_mkdir, struct inode *dir, struct dentry *dentry,
	     __u16 mode, int ret)
{
	struct rns_seed_value value = {};

	if (ret)
		return ret;
	ret = rns_tag_metadata(&rns_tags, &rns_seed_map, &value);
	if (ret || !value.handle)
		return rns_lsm_errno(ret);
	ret = rns_kf_mkdir_prepare(dentry, mode, &value,
				   sizeof(value));
	return rns_capture_verdict(&value, ret);
}

SEC("lsm/inode_create")
int BPF_PROG(rns_inode_create, struct inode *dir, struct dentry *dentry,
	     __u16 mode, int ret)
{
	struct rns_seed_value value = {};

	if (ret)
		return ret;
	ret = rns_tag_metadata(&rns_tags, &rns_seed_map, &value);
	if (ret || !value.handle)
		return rns_lsm_errno(ret);
	ret = rns_kf_regular_prepare(dentry, mode, &value,
				     sizeof(value));
	return rns_capture_verdict(&value, ret);
}

SEC("fentry/open_last_lookups")
int BPF_PROG(rns_open_lookup_enter, struct nameidata *nd, struct file *file,
	     const struct open_flags *op)
{
	struct rns_seed_value value = {};

	if (rns_kf_create_enter())
		return 0;
	if (!rns_tag_metadata(&rns_tags, &rns_seed_map, &value) && value.handle)
		rns_kf_open_frame(file);
	return 0;
}

SEC("fexit/open_last_lookups")
int BPF_PROG(rns_open_lookup_exit, struct nameidata *nd, struct file *file,
	     const struct open_flags *op, const char *result)
{
	rns_kf_open_finish((long)result);
	return 0;
}

SEC("fentry/up_write")
int BPF_PROG(rns_create_parent_unlock, struct rw_semaphore *lock)
{
	rns_kf_open_unlock(lock);
	return 0;
}

SEC("fentry/vfs_create")
int BPF_PROG(rns_regular_enter, struct mnt_idmap *idmap, struct inode *dir,
	     struct dentry *dentry, __u16 mode, bool exclusive)
{
	struct rns_seed_value value = {};

	if (rns_kf_metadata_enter(dentry))
		return 0;
	if (!rns_tag_metadata(&rns_tags, &rns_seed_map, &value) && value.handle)
		rns_kf_regular_frame();
	return 0;
}

SEC("fexit/vfs_create")
int BPF_PROG(rns_regular_exit, struct mnt_idmap *idmap, struct inode *dir,
	     struct dentry *dentry, __u16 mode, bool exclusive, int ret)
{
	rns_kf_regular_finish(dentry, ret);
	return 0;
}

SEC("fentry/vfs_mkobj")
int BPF_PROG(rns_object_enter, struct dentry *dentry, __u16 mode,
	     void *callback, void *data)
{
	struct rns_seed_value value = {};

	if (rns_kf_metadata_enter(dentry))
		return 0;
	if (!rns_tag_metadata(&rns_tags, &rns_seed_map, &value) && value.handle)
		rns_kf_regular_frame();
	return 0;
}

SEC("fexit/vfs_mkobj")
int BPF_PROG(rns_object_exit, struct dentry *dentry, __u16 mode,
	     void *callback, void *data, int ret)
{
	rns_kf_regular_finish(dentry, ret);
	return 0;
}

SEC("lsm/inode_mknod")
int BPF_PROG(rns_inode_mknod, struct inode *dir, struct dentry *dentry,
	     __u16 mode, __u32 device, int ret)
{
	struct rns_seed_value value = {};

	if (ret)
		return ret;
	ret = rns_tag_metadata(&rns_tags, &rns_seed_map, &value);
	if (ret || !value.handle)
		return rns_lsm_errno(ret);
	ret = rns_kf_mknod_prepare(dentry, mode, &value,
				   sizeof(value));
	return rns_capture_verdict(&value, ret);
}

SEC("fentry/vfs_mkdir")
int BPF_PROG(rns_mkdir_enter, struct mnt_idmap *idmap, struct inode *dir,
	     struct dentry *dentry, __u16 mode)
{
	rns_kf_metadata_enter(dentry);
	return 0;
}

SEC("fexit/vfs_mkdir")
int BPF_PROG(rns_mkdir_exit, struct mnt_idmap *idmap, struct inode *dir,
	     struct dentry *dentry, __u16 mode, int ret)
{
	rns_kf_mkdir_finish(dentry, ret);
	return 0;
}

SEC("fentry/vfs_mknod")
int BPF_PROG(rns_mknod_enter, struct mnt_idmap *idmap, struct inode *dir,
	     struct dentry *dentry, __u16 mode, __u32 device)
{
	rns_kf_metadata_enter(dentry);
	return 0;
}

SEC("fexit/vfs_mknod")
int BPF_PROG(rns_mknod_exit, struct mnt_idmap *idmap, struct inode *dir,
	     struct dentry *dentry, __u16 mode, __u32 device, int ret)
{
	rns_kf_mknod_finish(dentry, mode, ret);
	return 0;
}

SEC("fentry/rns_capture_tag_query")
int BPF_PROG(rns_task_tag_query, struct task_struct *task,
	     struct rns_tag_query *query)
{
	struct rns_seed_value value = {};
	int ret;

	ret = rns_tag_query_read(&rns_tags, &rns_seed_map, query, &value);
	rns_kf_tag_answer(query, &value, sizeof(value), ret);
	return 0;
}

SEC("lsm.s/task_alloc")
int BPF_PROG(rns_task_alloc, struct task_struct *child, unsigned long flags,
	     int ret)
{
	if (ret)
		return ret;
	return rns_lsm_errno(rns_fork_inherit(&rns_tags, &rns_seed_map, child));
}

SEC("fentry/wake_up_new_task")
int BPF_PROG(rns_task_fork, struct task_struct *child)
{
	struct rns_fork_context *context;
	struct task_struct *held;
	struct rns_task_tag *tag;
	int same;

	tag = bpf_task_storage_get(&rns_tags, child, NULL, 0);
	if (!tag)
		return 0;
	context = bpf_kptr_xchg(&tag->fork, NULL);
	if (!context)
		return 0;
	/* fentry arguments lack verifier trust; require this exact live object. */
	held = bpf_task_from_pid(BPF_CORE_READ(child, pid));
	same = held == child;
	/* Do not replace the acquired reference with the untrusted equal pointer. */
	asm volatile("" : "+r"(same));
	if (held && same) {
		rns_tag_register_child(tag, held, context);
	} else {
		bpf_spin_lock(&tag->lock);
		tag->value = (struct rns_seed_value) {};
		tag->error = -ESRCH;
		tag->external = 0;
		bpf_spin_unlock(&tag->lock);
		rns_kf_fork_release(context);
	}
	if (held)
		bpf_task_release(held);
	return 0;
}

SEC("lsm/unix_stream_connect")
int BPF_PROG(rns_unix_connect, struct sock *sock, struct sock *listener,
	     struct sock *accepted, int ret)
{
	if (ret)
		return ret;
	return rns_lsm_errno(rns_ipc_connect(&rns_tags, &rns_seed_map, listener));
}
