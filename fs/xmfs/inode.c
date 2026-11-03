// SPDX-License-Identifier: GPL-2.0-only
/*
 * XMFS: Log Structured Filesystem for UB
 * Copyright (C) 2024. Huawei Technologies Co., Ltd
 *
 * This program can be distributed under the terms of the GNU GPL.
 * See the file COPYING.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include "xmfs_i.h"

#include <linux/kernel.h>
#include <linux/namei.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/timekeeping.h>

int xmfs_inode_eq(struct inode *inode, void *_ino)
{
	u64 ino = *(u64 *)_ino;

	if (XMFS_I(inode)->i_ino == ino && XMFS_I(inode)->pinned &&
	    !XMFS_I(inode)->die)
		return 1;
	else
		return 0;
}

int xmfs_inode_set(struct inode *inode, void *_ino)
{
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	u64 ino = *(u64 *)_ino;

	XMFS_I(inode)->i_ino = ino;
	inode->i_ino = ino;
	XMFS_I(inode)->leaf = true;
	XMFS_I(inode)->tmp = false;
	XMFS_I(inode)->die = false;
	XMFS_I(inode)->fallocate = false;
	XMFS_I(inode)->pinned = false;
	XMFS_I(inode)->write_extent_count = 0;
	XMFS_I(inode)->write_extent_cursor = 0;
	XMFS_I(inode)->write_page_in_extent = 0;
	xa_init(&XMFS_I(inode)->shared_pages);
	xmfs_simple_xattrs_init(&XMFS_I(inode)->xattrs);
	XMFS_I(inode)->write_wq = NULL;

	if (!sbi->always_hot)
		xa_init(&XMFS_I(inode)->page_freq);

	sbi->used_ino++;
	return 0;
}

unsigned int xmfs_inode_table_sync_nlink(struct xmfs_inode_table *tbl,
					 unsigned long ino)
{
	unsigned long i;
	unsigned int nlink = 0;

	for (i = 0; i < tbl->count; i++) {
		if (tbl->entries[i].i_ino == ino)
			nlink++;
	}
	for (i = 0; i < tbl->count; i++) {
		if (tbl->entries[i].i_ino == ino)
			tbl->entries[i].nlink = nlink;
	}

	return nlink;
}

bool xmfs_inode_table_remove(struct xmfs_inode_table *tbl, unsigned long ino,
			     unsigned long p_ino, const char *name)
{
	unsigned long i;

	for (i = 0; i < tbl->count; i++) {
		struct xmfs_inode_entry *entry = &tbl->entries[i];

		if (entry->i_ino != ino || entry->p_ino != p_ino ||
		    strcmp(entry->name, name))
			continue;

		tbl->count--;
		if (i < tbl->count)
			tbl->entries[i] = tbl->entries[tbl->count];
		memset(&tbl->entries[tbl->count], 0,
		       sizeof(struct xmfs_inode_entry));
		return true;
	}

	return false;
}

static struct xmfs_inode_entry *
xmfs_inode_table_lookup(struct xmfs_inode_table *tbl, unsigned long ino,
			unsigned long p_ino, const char *name,
			unsigned long *idx)
{
	unsigned long i;

	for (i = 0; i < tbl->count; i++) {
		struct xmfs_inode_entry *e = &tbl->entries[i];

		if (e->i_ino == ino && e->p_ino == p_ino &&
		    !strcmp(e->name, name)) {
			if (idx)
				*idx = i;
			return e;
		}
	}
	return NULL;
}

static bool xmfs_inode_table_dir_empty(struct xmfs_inode_table *tbl,
				       unsigned long ino)
{
	unsigned long i;

	for (i = 0; i < tbl->count; i++) {
		if (tbl->entries[i].p_ino == ino)
			return false;
	}
	return true;
}

int xmfs_inode_table_rename(struct xmfs_inode_table *tbl, unsigned long ino,
			    unsigned long old_pino, const char *old_name,
			    unsigned long new_pino, const char *new_name,
			    bool noreplace, unsigned long *victim_ino,
			    unsigned int *victim_nlink)
{
	struct xmfs_inode_entry *src, *vict;
	unsigned long i;
	bool src_dir, vict_dir;
	char saved_name[256];
	unsigned long saved_ino, saved_pino;

	if (victim_ino)
		*victim_ino = 0;
	if (victim_nlink)
		*victim_nlink = 0;
	if (!tbl || !old_name || !new_name || !old_name[0] || !new_name[0])
		return -EINVAL;

	src = xmfs_inode_table_lookup(tbl, ino, old_pino, old_name, NULL);
	if (!src)
		return -ENOENT;
	src_dir = S_ISDIR(src->mode);

	vict = NULL;
	for (i = 0; i < tbl->count; i++) {
		struct xmfs_inode_entry *e = &tbl->entries[i];

		if (e->p_ino == new_pino && !strcmp(e->name, new_name)) {
			vict = e;
			break;
		}
	}
	if (vict && vict != src) {
		vict_dir = S_ISDIR(vict->mode);
		if (src_dir && !vict_dir)
			return -ENOTDIR;
		if (!src_dir && vict_dir)
			return -EISDIR;
		if (noreplace)
			return -EEXIST;
		if (vict_dir && !xmfs_inode_table_dir_empty(tbl, vict->i_ino))
			return -ENOTEMPTY;

		saved_ino = vict->i_ino;
		saved_pino = vict->p_ino;
		memcpy(saved_name, vict->name, sizeof(saved_name));
		xmfs_inode_table_remove(tbl, saved_ino, saved_pino, saved_name);
		if (victim_nlink)
			*victim_nlink = xmfs_inode_table_sync_nlink(tbl,
								   saved_ino);
		if (victim_ino)
			*victim_ino = saved_ino;

		src = xmfs_inode_table_lookup(tbl, ino, old_pino, old_name,
					      NULL);
		if (!src)
			return -ENOENT;
	}

	src->p_ino = new_pino;
	memset(src->name, 0, sizeof(src->name));
	memcpy(src->name, new_name, min(strlen(new_name), 255UL));
	if (strlen(new_name) < 256)
		src->name[strlen(new_name)] = '\0';
	ktime_get_real_ts64(&src->ctime);
	src->mtime = src->ctime;
	xmfs_inode_table_sync_nlink(tbl, ino);
	return 0;
}

/*
 * Append a new entry describing inode to the shared inode table and
 * bump tbl->count. Callers are expected to already hold whatever
 * locking the table needs (sbi->space_lock, when contention with the
 * Host's URMA request handler is possible).
 */
void xmfs_inode_table_add_entry(struct xmfs_inode_table *tbl,
				struct inode *inode, struct inode *dir,
				struct dentry *dentry, umode_t mode,
				unsigned int nlink, loff_t size)
{
	unsigned long slot = tbl->count;
	struct xmfs_inode_entry *e = &tbl->entries[slot];

	tbl->count++;
	memset(e, 0, sizeof(*e));
	e->i_ino = inode->i_ino;
	e->p_ino = dir->i_ino;
	e->mode = mode;
	e->nlink = nlink;
	e->size = size;
	e->ctime = inode_get_ctime(inode);
	e->mtime = inode->i_mtime;
	e->atime = inode->i_atime;
	memcpy(e->name, dentry->d_name.name, dentry->d_name.len);
	if (dentry->d_name.len < 256)
		e->name[dentry->d_name.len] = '\0';
}

/*
 * Pull published size from the shared inode table into the VFS inode.
 * Close-to-open: writers grow local i_size before publish; while dirty
 * or while a shared writable mapping is held, do not shrink to a stale
 * table value. After publish and munmap, the table wins.
 * Host especially needs this: grant updates the table but may not have
 * replayed the UPDATE into a cached inode yet (or last_update advanced
 * past that slot via a local add_log), so getattr/lookup must not trust
 * a stale i_size=0.
 */
void xmfs_inode_refresh_size_from_table(struct xmfs_sb_info *sbi,
					struct inode *inode)
{
	struct xmfs_inode_table *tbl;
	unsigned long i, max_entries;
	bool need_put = false;

	if (!inode || !inode->i_ino)
		return;

	if (sbi->mode == XMFS_SHARED_MEM_MODE || sbi->mode == XMFS_HYBRID_MODE) {
		tbl = (struct xmfs_inode_table *)(sbi->kaddr +
						  INODE_TABLE_OFFSET);
	} else {
		tbl = (struct xmfs_inode_table *)get_meta(sbi,
							  INODE_TABLE_OFFSET,
							  INODE_TABLE_SIZE);
		need_put = true;
	}
	if (!tbl || tbl->magic != XMFS_INODE_TABLE_MAGIC)
		goto out;

	max_entries =
		(INODE_TABLE_SIZE - 4096) / sizeof(struct xmfs_inode_entry);
	for (i = 0; i < tbl->count && i < max_entries; i++) {
		struct xmfs_inode_entry *e = &tbl->entries[i];

		if (e->i_ino != inode->i_ino)
			continue;
		inode_lock(inode);
		/*
		 * A local extend (write or mmap of a WAL -shm file) is not
		 * in the inode table until publish. Shrinking back to the
		 * stale table size while the page is dirty, or while a
		 * shared writable mapping is still using that size, makes
		 * the next read a short read and the next fault a SIGBUS.
		 */
		if (e->size > i_size_read(inode) ||
		    (!mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) &&
		     !mapping_writably_mapped(inode->i_mapping)))
			i_size_write(inode, e->size);
		inode_unlock(inode);
		break;
	}
out:
	if (need_put && tbl)
		put_meta(sbi, tbl);
}

/*
 * Push inode's current size/ctime/mtime into its shared inode table
 * entry. Only ever called on the Host for its own local inode (the
 * table itself is the only thing other nodes can read this from -
 * see xmfs_lookup()/xmfs_iterate() - there is no separate log entry
 * for it).
 */
static void xmfs_inode_table_update_times(struct xmfs_sb_info *sbi,
					  struct inode *inode)
{
	struct xmfs_inode_table *tbl =
		(void *)(sbi->kaddr + INODE_TABLE_OFFSET);
	unsigned long ci;

	for (ci = 0; ci < tbl->count; ci++) {
		if (tbl->entries[ci].i_ino != inode->i_ino)
			continue;
		tbl->entries[ci].mode = inode->i_mode;
		tbl->entries[ci].size = i_size_read(inode);
		tbl->entries[ci].ctime = inode_get_ctime(inode);
		tbl->entries[ci].mtime = inode->i_mtime;
		tbl->entries[ci].atime = inode->i_atime;
		break;
	}
}

/*
 * Retire every page beyond new_size from inode's shared_pages, crediting
 * each one back via xmfs_mark_page_dead() when we are the memory owner
 * (D7's owner-only rule; a no-op call on a non-owner node, which just
 * still needs the local xa_erase()/i_size_write() below to stay
 * correct - see xmfs_replay_setattr(), the other caller of this
 * function, which applies the very same shrink on every other node
 * once the XMFS_SETATTR log entry below reaches it). Safe to call
 * unconditionally: it is a no-op if new_size does not shrink i_size.
 */
void xmfs_shrink_shared_pages(struct xmfs_sb_info *sbi, struct inode *inode,
			      loff_t new_size, bool retire)
{
	struct xmfs_inode_info *xmfs_inode = XMFS_I(inode);
	unsigned long start = (new_size + PAGE_SIZE - 1) >> PAGE_SHIFT;
	unsigned long i;
	void *ret;

	if (retire) {
		i = start;
		while ((ret = xa_find(&xmfs_inode->shared_pages, &i,
				      ULONG_MAX, XA_PRESENT))) {
			xa_erase(&xmfs_inode->shared_pages, i);
			inode->i_blocks--;
			xmfs_mark_page_dead(sbi, (unsigned long)ret);
			i++;
		}
	}
	if (i_size_read(inode) > new_size)
		i_size_write(inode, new_size);
	truncate_pagecache(inode, new_size);
}

int xmfs_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
		 struct iattr *attr)
{
	struct inode *inode = dentry->d_inode;
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	unsigned int ia_valid = attr->ia_valid;
	loff_t new_size;
	int err;

	if (inode->i_ino == 0)
		return simple_setattr(idmap, dentry, attr);

	if (sbi->id != 0)
		return xmfs_slave_setattr(idmap, dentry, attr);

	err = setattr_prepare(idmap, dentry, attr);
	if (err)
		return err;
	setattr_copy(idmap, d_inode(dentry), attr);
	mark_inode_dirty(inode);

	if (ia_valid & ATTR_SIZE) {
		new_size = attr->ia_size;

		if (new_size > sbi->len)
			return -EFBIG;

		/*
		 * Host truncating its own file: safe to retire the pages
		 * immediately, unlike delete (see xmfs_destroy_inode())
		 * there is no "still open elsewhere" concern here, since
		 * only the byte range beyond the new size is dropped and
		 * a reader cannot see past i_size.
		 */
		xmfs_shrink_shared_pages(sbi, inode, new_size, true);
		inode_set_ctime_current(inode);
		xmfs_inode_table_update_times(sbi, inode);
		/*
		 * The inode table update above is only ever read lazily
		 * (e.g. by xmfs_lookup()/xmfs_iterate()); it does not tell
		 * any other node's *already cached* inode to reconcile its
		 * shared_pages/live_page_count. Log it too, exactly like
		 * every other mutation, so xmfs_replay_setattr() applies
		 * the same xmfs_shrink_shared_pages() on every other node
		 * once it replays this entry (this also bumps last_update,
		 * so xmfs_revalidate() naturally forces a fresh lookup
		 * there). See B3 in
		 * design/phase1/page_liveness_ownership.md §11.
		 */
		struct xmfs_log xm_log = {};

		xm_log.ops = XMFS_SETATTR;
		xm_log.i_ino = inode->i_ino;
		xm_log.size = new_size;
		xmfs_add_log_v3(&xm_log, sbi, 0, inode->i_ino, true);
	}

	return err;
}

int xmfs_getattr(struct mnt_idmap *idmap, const struct path *path,
		 struct kstat *stat, u32 request_mask, unsigned int query_flags)
{
	struct inode *inode = d_inode(path->dentry);
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);

	xmfs_inode_refresh_size_from_table(sbi, inode);
	if (S_ISLNK(inode->i_mode) && !i_size_read(inode)) {
		char *target = kmalloc(PAGE_SIZE, GFP_KERNEL);
		size_t len;

		if (target &&
		    !xmfs_symlink_read_target(inode, target, PAGE_SIZE, &len))
			i_size_write(inode, len);
		kfree(target);
	}

	generic_fillattr(idmap, request_mask, inode, stat);
	if (request_mask & STATX_BTIME) {
		stat->result_mask |= STATX_BTIME;
		stat->btime = XMFS_I(inode)->btime;
	}
	return 0;
}

int xmfs_slave_getattr(struct mnt_idmap *idmap, const struct path *path,
		       struct kstat *stat, u32 request_mask,
		       unsigned int query_flags)
{
	struct inode *inode = d_inode(path->dentry);
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);

	xmfs_inode_refresh_size_from_table(sbi, inode);
	if (S_ISLNK(inode->i_mode) && !i_size_read(inode)) {
		char *target = kmalloc(PAGE_SIZE, GFP_KERNEL);
		size_t len;

		if (target &&
		    !xmfs_symlink_read_target(inode, target, PAGE_SIZE, &len))
			i_size_write(inode, len);
		kfree(target);
	}

	generic_fillattr(idmap, request_mask, inode, stat);
	if (request_mask & STATX_BTIME) {
		stat->result_mask |= STATX_BTIME;
		stat->btime = XMFS_I(inode)->btime;
	}
	return 0;
}

int xmfs_update_time(struct inode *inode, int flags)
{
	struct iattr attr = {};
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	struct xmfs_log xm_log;

	if (inode->i_ino == 0)
		return 0;

	if (flags == S_ATIME)
		return 0;

	if ((flags & (S_MTIME | S_CTIME | S_ATIME)) == 0)
		return 0;

	generic_update_time(inode, flags);
	xmfs_inode_table_update_times(sbi, inode);
	return 0;
	if (inode->i_ino == 0)
		return 0;

	if (flags == S_ATIME)
		return 0;

	int err;

	if ((flags & (S_MTIME | S_CTIME | S_ATIME)) == 0)
		return err;

	if (flags & S_MTIME) {
		attr.ia_mtime.tv_sec = inode->i_mtime.tv_sec;
		attr.ia_mtime.tv_nsec = inode->i_mtime.tv_nsec;
		attr.ia_valid |= ATTR_MTIME;
	}
	if (flags & S_CTIME) {
		attr.ia_ctime.tv_sec = inode->__i_ctime.tv_sec;
		attr.ia_ctime.tv_nsec = inode->__i_ctime.tv_nsec;
		attr.ia_valid |= ATTR_CTIME;
	}
	if (flags & S_ATIME) {
		attr.ia_atime.tv_sec = inode->i_atime.tv_sec;
		attr.ia_atime.tv_nsec = inode->i_atime.tv_nsec;
		attr.ia_valid |= ATTR_ATIME;
	}

	struct xmfs_inode_info *xmfs_inode = XMFS_I(inode);

	if (xmfs_inode->die) {
		xmfs_info(inode->i_sb,
			  "inode logs have been interrupted before update time");
		return -EINVAL;
	}

	struct xmfs_sb_index *xmsi;

	spin_lock(&sbi->space_lock);
	xmsi = get_xmsi(sbi);
	if (!xmsi) {
		spin_unlock(&sbi->space_lock);
		return -EINVAL;
	}
	err = 0;
	int logcount = 1;

	if (logcount + xmsi->used_trunk_count > sbi->max_chunk) {
		sbi->full = true;
		spin_unlock(&sbi->space_lock);
		put_xmsi(sbi, xmsi);
		return -ENOSPC;
	}
	spin_unlock(&sbi->space_lock);
	put_xmsi(sbi, xmsi);

	xm_log.ops = XMFS_SETATTR;
	memcpy(xm_log.name, &attr, sizeof(struct iattr));

	unsigned long xmlt_addr = xmfs_add_log_v3(&xm_log, sbi,
						  sizeof(struct iattr),
						  inode->i_ino, true);
	if (xmlt_addr < 0) {
		xmfs_inode->die = true;
		return -EINVAL;
	}

	return 0;
}

static const struct inode_operations xmfs_special_inode_operations = {
	.getattr	= xmfs_getattr,
	.setattr	= xmfs_setattr,
	.listxattr	= xmfs_listxattr,
	.update_time	= xmfs_update_time,
};

void xmfs_init_special_inode_operations(struct inode *inode)
{
	inode->i_op = &xmfs_special_inode_operations;
}

int xmfs_slave_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
		       struct iattr *attr)
{
	struct inode *inode = d_inode(dentry);
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	struct xmfs_rw_msg req = {}, grant = {};
	struct xmfs_grant_wait gw;
	bool need_grant = attr->ia_valid & ATTR_SIZE;
	int err;

	err = setattr_prepare(idmap, dentry, attr);
	if (err)
		return err;

	req.ops = XMFS_SETATTR;
	req.i_ino = inode->i_ino;
	req.p_ino = 0;
	req.data_pages = 0;
	req.log_entries = 0;
	memcpy(req.name, attr, sizeof(struct iattr));

	req.type = MSG_RW_REQUEST;
	req.slave_id = sbi->id;
	req.request_id = xmfs_next_request_id(sbi);

	/*
	 * A pure attribute touch-up (chmod/chown/utimes, no ATTR_SIZE) only
	 * needs the shared inode table updated on the Host side, so it
	 * stays fire-and-forget like before. A size change additionally
	 * needs an XMFS_SETATTR log entry so every other node's *already
	 * cached* inode reconciles shared_pages/live_page_count too (see
	 * B3 in design/phase1/page_liveness_ownership.md §11) - that needs
	 * a log slot, which only the Host can hand out, hence waiting for
	 * a grant here, exactly like xmfs_xattr_set_slave().
	 */
	if (need_grant) {
		init_completion(&gw.done);
		xa_store(&sbi->urma_cfg.grant_waits, req.request_id, &gw,
			 GFP_KERNEL);
		err = xmfs_send_request(sbi, &req, &gw, 0);
	} else {
		err = xmfs_send_request(sbi, &req, NULL, 0);
	}
	if (err)
		return err;
	if (need_grant)
		grant = gw.grant;

	setattr_copy(idmap, inode, attr);

	unsigned int ia_valid = attr->ia_valid;

	if (ia_valid & ATTR_SIZE) {
		loff_t new_size = attr->ia_size;

		if (new_size > sbi->len)
			return -EFBIG;

		if (grant.type == MSG_RW_ERROR || grant.log_trunk_addr == 0) {
			xmfs_warning(inode->i_sb,
				     "slave setattr: host did not grant a log slot for ino %lu, size change not logged",
				     inode->i_ino);
		} else {
			struct xmfs_log xm_log = {};
			unsigned long log_off =
				grant.log_trunk_addr +
				offsetof(struct xmfs_log_trunk, log[0]) +
				grant.log_slot_start * sizeof(struct xmfs_log);

			xm_log.ops = XMFS_SETATTR;
			xm_log.i_ino = inode->i_ino;
			xm_log.size = new_size;
			xm_log.version = grant.version;
			xm_log.writer_id = sbi->id;
			xmfs_data_write(sbi, log_off, &xm_log,
					sizeof(xm_log));
		}

		/*
		 * Owner-side retire is gated inside mark_page_dead() via
		 * xmfs_addr_is_local(); non-local pages are left for the
		 * pool owner's replay of this SETATTR.
		 */
		xmfs_shrink_shared_pages(sbi, inode, new_size, true);
	}
	return 0;
}
