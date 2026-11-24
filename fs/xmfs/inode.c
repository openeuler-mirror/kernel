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
#include <linux/processor.h>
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
	XMFS_I(inode)->size_pending = false;
	XMFS_I(inode)->write_extent_count = 0;
	XMFS_I(inode)->write_extent_cursor = 0;
	XMFS_I(inode)->write_page_in_extent = 0;
	xa_init(&XMFS_I(inode)->shared_pages);
	xa_init(&XMFS_I(inode)->local_pages);
	xa_init(&XMFS_I(inode)->hot_folios);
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
		if (tbl->entries[i].i_ino != ino)
			continue;
		tbl->entries[i].nlink = nlink;
		xmfs_itable_note(tbl, i);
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
		xmfs_itable_note(tbl, i);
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

bool xmfs_inode_table_dir_empty(struct xmfs_inode_table *tbl,
				unsigned long ino)
{
	unsigned long i;

	for (i = 0; i < tbl->count; i++) {
		if (tbl->entries[i].p_ino == ino)
			return false;
	}
	return true;
}

/*
 * VFS directory nlink is 2 plus the number of immediate subdirectories.
 * A nested child adds one to its parent only; ancestors stay unchanged.
 */
unsigned int xmfs_inode_table_dir_nlink(struct xmfs_inode_table *tbl,
					unsigned long ino)
{
	unsigned long i;
	unsigned int subdirs = 0;

	if (!tbl)
		return 2;
	for (i = 0; i < tbl->count; i++) {
		if (tbl->entries[i].p_ino == ino &&
		    S_ISDIR(tbl->entries[i].mode))
			subdirs++;
	}
	return 2 + subdirs;
}

bool xmfs_dir_set_nlink(struct xmfs_sb_info *sbi, struct inode *dir)
{
	struct xmfs_inode_table *tbl;
	unsigned int nlink;

	if (!sbi || !dir || !S_ISDIR(dir->i_mode))
		return false;
	tbl = xmfs_inode_table_get(sbi);
	if (!tbl || tbl->magic != XMFS_INODE_TABLE_MAGIC) {
		xmfs_inode_table_put(sbi);
		return false;
	}
	nlink = xmfs_inode_table_dir_nlink(tbl, dir->i_ino);
	xmfs_inode_table_put(sbi);
	set_nlink(dir, nlink);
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
	xmfs_itable_note(tbl, slot);
}

void xmfs_itable_note(struct xmfs_inode_table *tbl, unsigned long idx)
{
	unsigned long seq;

	while (cmpxchg(&tbl->note_lock, 0U, 1U) != 0U)
		cpu_relax();
	seq = tbl->change_seq;
	tbl->change_ring[seq % XMFS_ITABLE_RING] = idx;
	/* Entry bytes and the ring slot land before change_seq moves. */
	smp_wmb();
	tbl->change_seq = seq + 1;
	/* Publisher lock drops after change_seq is visible. */
	smp_store_release(&tbl->note_lock, 0U);
}

static int xmfs_itable_read(struct xmfs_sb_info *sbi, unsigned long off,
			    void *dst, unsigned long len)
{
	if (!len)
		return 0;
	return get_meta_and_copy(sbi, INODE_TABLE_OFFSET + off, dst, len,
				 NULL, 0);
}

static int xmfs_itable_apply(struct xmfs_sb_info *sbi,
			     struct xmfs_inode_table *snap, bool *full_out,
			     unsigned long *bytes)
{
	struct xmfs_inode_table *cache = sbi->itable_cache;
	unsigned long max_entries, count, k, idx;
	unsigned long idxs[XMFS_ITABLE_RING];
	bool full;
	int n = 0, j, err;

	max_entries = (INODE_TABLE_SIZE - 4096) /
		      sizeof(struct xmfs_inode_entry);
	count = snap->count;
	if (count > max_entries)
		count = max_entries;

	full = !sbi->itable_valid ||
	       snap->change_seq < sbi->itable_seen_seq ||
	       snap->change_seq - sbi->itable_seen_seq > XMFS_ITABLE_RING;

	cache->magic = snap->magic;
	cache->count = count;
	cache->change_seq = snap->change_seq;
	memcpy(cache->change_ring, snap->change_ring,
	       sizeof(snap->change_ring));

	if (full) {
		if (count) {
			err = xmfs_itable_read(sbi,
				offsetof(struct xmfs_inode_table, entries),
				cache->entries,
				count * sizeof(struct xmfs_inode_entry));
			if (err)
				return err;
			*bytes += count * sizeof(struct xmfs_inode_entry);
		}
		*full_out = true;
		return 0;
	}

	for (k = sbi->itable_seen_seq + 1; k <= snap->change_seq; k++) {
		idx = snap->change_ring[(k - 1) % XMFS_ITABLE_RING];
		if (idx >= count)
			continue;
		for (j = 0; j < n; j++) {
			if (idxs[j] == idx)
				break;
		}
		if (j == n && n < XMFS_ITABLE_RING)
			idxs[n++] = idx;
	}
	for (j = 0; j < n; j++) {
		err = xmfs_itable_read(sbi,
			offsetof(struct xmfs_inode_table, entries) +
			idxs[j] * sizeof(struct xmfs_inode_entry),
			&cache->entries[idxs[j]],
			sizeof(struct xmfs_inode_entry));
		if (err)
			return err;
		*bytes += sizeof(struct xmfs_inode_entry);
	}
	*full_out = false;
	return 0;
}

static int xmfs_itable_refresh(struct xmfs_sb_info *sbi)
{
	struct xmfs_inode_table *snap;
	unsigned long seq, seq2, bytes = 0;
	bool full = false, published = false;
	int err, attempt;

	if (!sbi->itable_cache) {
		sbi->itable_cache = vzalloc(INODE_TABLE_SIZE);
		if (!sbi->itable_cache)
			return -ENOMEM;
	}

	err = xmfs_itable_read(sbi,
			       offsetof(struct xmfs_inode_table, change_seq),
			       &seq, sizeof(seq));
	if (err)
		return err;
	bytes += sizeof(seq);
	if (sbi->itable_valid && seq == sbi->itable_seen_seq) {
		sbi->itable_hit++;
		sbi->itable_bytes += bytes;
		return 0;
	}

	snap = kmalloc(XMFS_ITABLE_HDR, GFP_KERNEL);
	if (!snap)
		return -ENOMEM;

	err = -EAGAIN;
	for (attempt = 0; attempt < 8; attempt++) {
		err = xmfs_itable_read(sbi, 0, snap, XMFS_ITABLE_HDR);
		if (err)
			break;
		bytes += XMFS_ITABLE_HDR;
		/* Seq sample is ordered against the header copy above. */
		smp_rmb();
		err = xmfs_itable_read(sbi,
				offsetof(struct xmfs_inode_table, change_seq),
				&seq2, sizeof(seq2));
		if (err)
			break;
		if (seq2 != snap->change_seq)
			continue;

		err = xmfs_itable_apply(sbi, snap, &full, &bytes);
		if (err)
			break;

		err = xmfs_itable_read(sbi,
				offsetof(struct xmfs_inode_table, change_seq),
				&seq2, sizeof(seq2));
		if (err)
			break;
		if (seq2 != snap->change_seq)
			continue;

		sbi->itable_seen_seq = snap->change_seq;
		sbi->itable_valid = true;
		published = true;
		if (full)
			sbi->itable_full++;
		else
			sbi->itable_delta++;
		sbi->itable_bytes += bytes;
		err = 0;
		break;
	}
	/*
	 * A racing publisher kept moving seq. Keep the last copy for this
	 * call and force the next one to rebuild, so a missed slot cannot
	 * hide behind itable_seen_seq.
	 */
	if (!published) {
		sbi->itable_valid = false;
		if (!err || err == -EAGAIN) {
			sbi->itable_bytes += bytes;
			err = 0;
		}
	}
	kfree(snap);
	return err;
}

struct xmfs_inode_table *xmfs_inode_table_get(struct xmfs_sb_info *sbi)
{
	int err;

	if (sbi->itable_owner == current) {
		sbi->itable_depth++;
		return sbi->itable_cache;
	}
	mutex_lock(&sbi->itable_lock);
	err = xmfs_itable_refresh(sbi);
	if (err) {
		mutex_unlock(&sbi->itable_lock);
		return NULL;
	}
	sbi->itable_owner = current;
	sbi->itable_depth = 1;
	return sbi->itable_cache;
}

void xmfs_inode_table_put(struct xmfs_sb_info *sbi)
{
	if (!sbi || sbi->itable_owner != current)
		return;
	if (--sbi->itable_depth)
		return;
	sbi->itable_owner = NULL;
	mutex_unlock(&sbi->itable_lock);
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
	loff_t sz = 0;
	bool found = false;

	if (!inode || !inode->i_ino)
		return;

	tbl = xmfs_inode_table_get(sbi);
	if (tbl && tbl->magic == XMFS_INODE_TABLE_MAGIC) {
		max_entries = (INODE_TABLE_SIZE - 4096) /
			      sizeof(struct xmfs_inode_entry);
		for (i = 0; i < tbl->count && i < max_entries; i++) {
			if (tbl->entries[i].i_ino != inode->i_ino)
				continue;
			sz = tbl->entries[i].size;
			found = true;
			break;
		}
	}
	xmfs_inode_table_put(sbi);
	if (!found)
		return;

	inode_lock(inode);
	/*
	 * A local extend (write or mmap of a WAL -shm file) is not in the
	 * inode table until publish. Shrinking back to the stale table size
	 * while the page is dirty, or while a shared writable mapping is
	 * still using that size, makes the next read a short read and the
	 * next fault a SIGBUS.
	 */
	if (XMFS_I(inode)->size_pending &&
	    sz < XMFS_I(inode)->pending_size) {
		if (sz > i_size_read(inode))
			i_size_write(inode, sz);
	} else if (sz > i_size_read(inode) ||
		   (!mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) &&
		    !mapping_writably_mapped(inode->i_mapping)))
		i_size_write(inode, sz);
	inode_unlock(inode);
}

/*
 * Push inode's current size/ctime/mtime into its shared inode table
 * entry. write() reaches this through file_update_time(). The table
 * is local only when metadata is LD/ST; a URMA slave's kaddr is its
 * own pool, and the Host table is reached through the inode-table
 * cache instead. Other nodes read the published entry from lookup
 * and iterate. There is no separate log record for the timestamps.
 */
static void xmfs_inode_table_update_times(struct xmfs_sb_info *sbi,
					  struct inode *inode)
{
	struct xmfs_inode_table *tbl;
	unsigned long ci, n, max_entries;
	unsigned long limit;

	if (!sbi || !inode || !xmfs_meta_use_ldst(sbi) || !sbi->kaddr)
		return;
	limit = xmfs_node_limit(sbi, 0);
	if (limit <= INODE_TABLE_OFFSET ||
	    limit - INODE_TABLE_OFFSET < INODE_TABLE_SIZE)
		return;

	tbl = (void *)(sbi->kaddr + INODE_TABLE_OFFSET);
	max_entries = (INODE_TABLE_SIZE - XMFS_ITABLE_HDR) /
		      sizeof(struct xmfs_inode_entry);
	spin_lock(&sbi->space_lock);
	if (tbl->magic != XMFS_INODE_TABLE_MAGIC) {
		spin_unlock(&sbi->space_lock);
		return;
	}
	n = tbl->count;
	if (n > max_entries)
		n = max_entries;
	for (ci = 0; ci < n; ci++) {
		if (tbl->entries[ci].i_ino != inode->i_ino)
			continue;
		tbl->entries[ci].mode = inode->i_mode;
		tbl->entries[ci].size = i_size_read(inode);
		tbl->entries[ci].ctime = inode_get_ctime(inode);
		tbl->entries[ci].mtime = inode->i_mtime;
		tbl->entries[ci].atime = inode->i_atime;
		xmfs_itable_note(tbl, ci);
		break;
	}
	spin_unlock(&sbi->space_lock);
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
/*
 * always_hot keeps one extra ref. drop_caches and reclaim drop a cache
 * folio only when the refs are the page cache plus the scanner. The
 * caller already took that ref. Truncate and evict release it first.
 */
void xmfs_pin_hot_folio(struct inode *inode, struct folio *folio)
{
	void *prev;

	prev = xa_cmpxchg(&XMFS_I(inode)->hot_folios, folio->index, NULL,
			  folio, GFP_KERNEL);
	if (prev)
		folio_put(folio);
}

void xmfs_unpin_hot_folio(struct inode *inode, unsigned long index)
{
	struct folio *folio;

	folio = xa_erase(&XMFS_I(inode)->hot_folios, index);
	if (folio)
		folio_put(folio);
}

void xmfs_unpin_hot_folios(struct inode *inode, unsigned long start)
{
	struct xarray *xa = &XMFS_I(inode)->hot_folios;
	unsigned long idx = start;
	struct folio *folio;

	while ((folio = xa_find(xa, &idx, ULONG_MAX, XA_PRESENT))) {
		xa_erase(xa, idx);
		folio_put(folio);
		idx++;
	}
}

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
	xmfs_unpin_hot_folios(inode, start);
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
	if (!(ia_valid & ATTR_SIZE))
		xmfs_inode_table_update_times(sbi, inode);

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
	/*
	 * The shared table lives in the Host pool. A URMA slave only
	 * updates its VFS inode; publishing the entry is the Host's
	 * grant path.
	 */
	if (xmfs_meta_use_ldst(sbi))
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

		if (grant.type == MSG_RW_ERROR || grant.log_trunk_addr == 0)
			xmfs_warning(inode->i_sb,
				     "slave setattr: host did not grant a log slot for ino %lu, size change not logged",
				     inode->i_ino);

		/*
		 * Owner-side retire is gated inside mark_page_dead() via
		 * xmfs_addr_is_local(); non-local pages are left for the
		 * pool owner's replay of this SETATTR.
		 */
		xmfs_shrink_shared_pages(sbi, inode, new_size, true);
	}
	return 0;
}
