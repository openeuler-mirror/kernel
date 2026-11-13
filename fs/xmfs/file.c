// SPDX-License-Identifier: GPL-2.0-only
/*
 * XMFS: Log Structured Filesystem for UB
 * Copyright (C) 2024. Huawei Technologies Co., Ltd
 *
 * This program can be distributed under the terms of the GNU GPL.
 * See the file COPYING.
 */

#include "xmfs_i.h"

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/swap.h>
#include <linux/uio.h>
#include <linux/file.h>
#include <linux/seq_file.h>
#include <linux/pagemap.h>
#include <linux/pagevec.h>
#include <linux/fadvise.h>
#include <linux/splice.h>
#include <linux/falloc.h>
#include <linux/uaccess.h>
#include <linux/highmem.h>
#include <linux/workqueue.h>

#ifdef CONFIG_XMFS_FS_URMA
static ssize_t xmfs_file_write_iter_slave(struct kiocb *iocb,
					  struct iov_iter *from);
static ssize_t xmfs_file_write_ubuf_slave(struct kiocb *iocb,
					  struct iov_iter *from);
#else
static ssize_t xmfs_file_write_iter_slave(struct kiocb *iocb,
					  struct iov_iter *from)
{
	return -EOPNOTSUPP;
}
#endif
static ssize_t xmfs_file_read_ubuf_slave(struct kiocb *iocb,
					 struct iov_iter *to);
static int xmfs_prep_slave_update_extents(struct xmfs_sb_info *sbi,
						struct xmfs_rw_msg *req);

static int xmfs_read_page(struct file *file, struct page *page)
{
	struct inode *inode = page->mapping->host;
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	struct xmfs_inode_info *xmfs_inode = XMFS_I(inode);
	unsigned long mapped_offset =
		(unsigned long)xa_load(&xmfs_inode->shared_pages, page->index);
	void *kaddr = kmap_local_page(page);

	if (mapped_offset) {
		void *data = get_data(sbi, mapped_offset, PAGE_SIZE);

		if (!data || IS_ERR(data)) {
			kunmap_local(kaddr);
			return data ? PTR_ERR(data) : -EIO;
		}
		memcpy(kaddr, data, PAGE_SIZE);
		put_data(sbi, data);
	} else {
		/*
		 * Nothing backs this index yet (hole, or a range only written
		 * on another node). The page came straight from the allocator,
		 * so it has to be zeroed before write_end() marks it uptodate.
		 */
		memset(kaddr, 0, PAGE_SIZE);
	}
	kunmap_local(kaddr);

	return 0;
}

static int xmfs_finish_data_grant(struct xmfs_sb_info *sbi,
				  struct xmfs_rw_msg *req,
				  struct xmfs_rw_msg *grant);
static int xmfs_publish_commit_logs(struct inode *inode,
				    struct xmfs_rw_msg *grant,
				    unsigned long start_index, loff_t size);

#ifdef CONFIG_XMFS_FS_URMA
static int xmfs_slave_commit_grant(struct xmfs_sb_info *sbi,
				   struct inode *inode,
				   struct xmfs_rw_msg *grant, void *write_buffer,
				   const size_t *write_lens,
				   unsigned long start_index, loff_t size)
{
	int err = 0;

	if (write_buffer) {
		err = xmfs_urma_write_buf_extents(sbi, write_buffer, grant->extents,
						  write_lens, grant->extent_count);
		if (err)
			return err;
	}

	/*
	 * Data is in the pool. Host writes the UPDATE records from this
	 * message; do not WRITE the log from here or the slot is visible
	 * before it is filled.
	 */
	err = xmfs_publish_commit_logs(inode, grant, start_index, size);
	return err;
}

static void xmfs_write_worker(struct work_struct *work)
{
	struct xmfs_write_work *ww =
		container_of(work, struct xmfs_write_work, work);
	struct inode *inode = ww->inode;
	struct address_space *mapping = inode->i_mapping;
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	struct page *page;
	struct folio *folio;
	struct xmfs_rw_msg *grant;
	unsigned long end_index = ww->end_index;
	unsigned long start_index = ww->index;
	unsigned long pages_remaining = end_index - start_index;
	unsigned long i = start_index;
	char *addr;
	int err;

	/*
	 * A single grant covers at most XMFS_MAX_DATA_EXTENTS data trunks;
	 * loop requesting further batches until [start_index, end_index) is
	 * fully covered. See design/phase1/alloc_noncontig.md §3.4/§3.6.
	 * Each batch posts data WRs first, then log WRs
	 * (design/phase2/write_batch_post.md §4.3).
	 */
	while (pages_remaining > 0) {
		struct xmfs_rw_msg req = {};
		struct xmfs_grant_wait gw;
		size_t write_lens[XMFS_MAX_DATA_EXTENTS] = {};
		unsigned long batch_start_index = i;
		unsigned int extent_cursor = 0;
		unsigned int page_in_extent = 0;
		unsigned int p, e, nr_pages;
		u32 *slots;
		void *write_buffer;

		req.ops = XMFS_UPDATE;
		req.i_ino = inode->i_ino;
		req.data_pages = pages_remaining;
		req.log_entries = 1;
		req.size = ww->size;
		req.type = MSG_RW_REQUEST;
		req.slave_id = sbi->id;
		req.spill = xmfs_should_spill(sbi, pages_remaining);
		req.request_id = xmfs_next_request_id(sbi);

		err = xmfs_prep_slave_update_extents(sbi, &req);
		if (err)
			break;
		req.local_free_pages = xmfs_local_free_pages(sbi);

		if (req.extent_count) {
			memset(&gw.grant, 0, sizeof(gw.grant));
			gw.grant.type = MSG_RW_GRANT;
			gw.grant.extent_count = req.extent_count;
			gw.grant.allocated_pages = req.allocated_pages;
			gw.grant.remaining_pages = req.remaining_pages;
			gw.grant.target_node = sbi->id;
			memcpy(gw.grant.extents, req.extents,
			       sizeof(gw.grant.extents));
			grant = &gw.grant;
		} else {
			void *old;

			init_completion(&gw.done);
			old = xa_store(&sbi->urma_cfg.grant_waits,
				       req.request_id, &gw, GFP_KERNEL);
			if (xa_err(old))
				break;
			if (xmfs_quiesce_wait(sbi)) {
				xa_erase(&sbi->urma_cfg.grant_waits,
					 req.request_id);
				break;
			}
			err = xmfs_send_request(sbi, &req, &gw, 0);
			if (err)
				break;
			grant = &gw.grant;
			if (grant->type == MSG_RW_ERROR)
				break;
			if (!grant->extent_count) {
				err = xmfs_finish_data_grant(sbi, &req, grant);
				if (err)
					break;
			}
		}

		nr_pages = grant->allocated_pages;
		if (!nr_pages)
			break;

		slots = vzalloc(sizeof(*slots) * nr_pages);
		if (!slots)
			break;
		write_buffer = urma_pool_acquire_nslots(&sbi->urma_cfg.pool,
							nr_pages, slots);
		if (!write_buffer) {
			vfree(slots);
			break;
		}

		for (p = 0; p < nr_pages; p++, i++) {
			unsigned long mapped_offset;
			void *old;

			while (extent_cursor < grant->extent_count &&
			       page_in_extent >=
				       grant->extents[extent_cursor].pages) {
				extent_cursor++;
				page_in_extent = 0;
			}
			if (extent_cursor >= grant->extent_count)
				break;
			mapped_offset = xmfs_pack_addr(
				grant->extents[extent_cursor].node_id,
				grant->extents[extent_cursor].addr +
					(unsigned long)page_in_extent *
						PAGE_SIZE);
			page_in_extent++;

			old = xa_store(&(XMFS_I(inode)->shared_pages), i,
				       (void *)mapped_offset, GFP_KERNEL);
			if (!xa_err(old)) {
				xmfs_note_local_page(inode, i, mapped_offset);
				xmfs_mark_page_dead(sbi, (unsigned long)old);
				xmfs_mark_page_live(sbi, mapped_offset);
				xmfs_maybe_seal_trunk(sbi, mapped_offset,
						      grant->version +
							      extent_cursor);
			}
			folio = filemap_get_folio(mapping, i);
			if (IS_ERR(folio)) {
				xmfs_warning(sbi->sb,
					     "write work cannot get folio %lu",
					     i);
				memset(write_buffer + p * PAGE_SIZE, 0,
				       PAGE_SIZE);
				continue;
			}
			page = folio_page(folio, 0);
			addr = kmap_local_page(page);
			memcpy(write_buffer + p * PAGE_SIZE, addr, PAGE_SIZE);
			kunmap_local(addr);
			folio_put(folio);
		}

		for (e = 0; e < grant->extent_count; e++)
			write_lens[e] = (size_t)grant->extents[e].pages *
					PAGE_SIZE;

		err = xmfs_slave_commit_grant(sbi, inode, grant, write_buffer,
					      write_lens, batch_start_index,
					      ww->size);
		urma_pool_release_nslots(&sbi->urma_cfg.pool, nr_pages, slots);
		vfree(slots);
		if (err)
			break;

		pages_remaining = grant->remaining_pages;
	}

	iput(inode);
	kfree(ww);
}
#endif

static int xmfs_finish_data_grant(struct xmfs_sb_info *sbi,
				  struct xmfs_rw_msg *req,
				  struct xmfs_rw_msg *grant)
{
	struct xmfs_data_reserve_result dr = {};
	int err;

	if (!req->data_pages)
		return 0;
	/*
	 * Extents already in the grant: Host placed them on Host (slave→host
	 * + T=Host), or Slave pre-filled them in the request. Do not alloc
	 * again.
	 */
	if (grant->extent_count)
		return 0;
	if (grant->target_node == (unsigned int)sbi->id) {
		err = xmfs_reserve_local_data(sbi, req->data_pages, &dr);
		if (err)
			return err;
		grant->extent_count = dr.extent_count;
		grant->allocated_pages = dr.allocated_pages;
		grant->remaining_pages = dr.remaining_pages;
		memcpy(grant->extents, dr.extents, sizeof(grant->extents));
		return 0;
	}
	/*
	 * T=Host and we are a slave: Host should have filled extents.
	 * Never ALLOC back to Host.
	 */
	if (!grant->target_node)
		return 0;
	return xmfs_request_remote_alloc(sbi, grant->target_node,
					 req->data_pages, grant);
}

/*
 * For non-spill UPDATE: allocate local data first so the grant can
 * reserve matching log slots (Host and Slave).
 */
static int xmfs_prep_slave_update_extents(struct xmfs_sb_info *sbi,
					  struct xmfs_rw_msg *req)
{
	struct xmfs_data_reserve_result dr = {};
	int err;

	if (!req->data_pages || req->spill)
		return 0;
	err = xmfs_reserve_local_data(sbi, req->data_pages, &dr);
	if (err)
		return err;
	req->extent_count = dr.extent_count;
	req->allocated_pages = dr.allocated_pages;
	req->remaining_pages = dr.remaining_pages;
	memcpy(req->extents, dr.extents, sizeof(req->extents));
	req->log_entries = max_t(unsigned long, 1, dr.extent_count);
	return 0;
}

void xmfs_prefetch_worker(struct work_struct *work)
{
	struct xmfs_cache_work *cw =
		container_of(work, struct xmfs_cache_work, work);
	struct inode *inode = cw->inode;
	struct address_space *mapping = inode->i_mapping;
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	struct folio *folio;
	unsigned long *offsets;
	struct page **pages;
	unsigned long mapped_offset;
	int i;
	int count = 0;

	offsets =
		kzalloc((cw->end_index - cw->index + 1) * sizeof(unsigned long),
			GFP_KERNEL);
	if (!offsets)
		return;

	pages = kzalloc((cw->end_index - cw->index + 1) * sizeof(struct page *),
			GFP_KERNEL);
	if (!pages) {
		kfree(offsets);
		return;
	}

	for (i = cw->index; i < cw->end_index; i++) {
		mapped_offset =
			(unsigned long)xa_load(&XMFS_I(inode)->shared_pages, i);
		if (!mapped_offset)
			continue;

		folio = filemap_grab_folio(mapping, i);

		if (IS_ERR(folio))
			break;

		offsets[count] = mapped_offset;
		pages[count] = &folio->page;
		count++;
	}

	if (count > 0) {
		int err = xmfs_pmem_read_multi_pages(sbi, offsets, pages, count);

		for (i = 0; i < count; i++) {
			folio = page_folio(pages[i]);

			if (!err) {
				folio_mark_uptodate(folio);
				folio_mark_dirty(folio);
			}
			folio_unlock(folio);
			folio_put(folio);
		}
	}
	kfree(offsets);
	kfree(pages);

	kfree(cw);
}

static int xmfs_write_begin(struct file *filp, struct address_space *mapping,
			    loff_t pos, unsigned int len, struct page **pagep,
			    void **fsdata)
{
	struct inode *inode = mapping->host;
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	int err = simple_write_begin(filp, mapping, pos, len, pagep, fsdata);

	/*
	 * Partial writes have to pull the old contents in first, otherwise
	 * publish would push a half-initialised page to the pool. Under
	 * close-to-open this applies to slaves too, since their writes now
	 * go through the page cache as well.
	 */
	if (err || sbi->during_replay || PageUptodate(*pagep) ||
	    len == PAGE_SIZE)
		return err;
	return xmfs_read_page(filp, *pagep);
}

static unsigned long xmfs_get_data_offset_nolock(struct inode *inode,
					  struct xmfs_sb_info *sbi,
					  struct page *page)
{
	struct xmfs_inode_info *xmfs_inode = XMFS_I(inode);
	struct xmfs_data_extent *ext;
	unsigned long ret_addr;
	char *kaddr;

	/* Skip fully consumed extents; extents never span trunk boundaries. */
	while (xmfs_inode->write_extent_cursor < xmfs_inode->write_extent_count &&
	       xmfs_inode->write_page_in_extent >=
		       xmfs_inode->write_extents[xmfs_inode->write_extent_cursor]
			       .pages) {
		xmfs_inode->write_extent_cursor++;
		xmfs_inode->write_page_in_extent = 0;
	}

	if (xmfs_inode->write_extent_cursor >= xmfs_inode->write_extent_count)
		return 0;

	ext = &xmfs_inode->write_extents[xmfs_inode->write_extent_cursor];
	ret_addr = xmfs_pack_addr(ext->node_id,
				  ext->addr +
				  (unsigned long)xmfs_inode->write_page_in_extent *
					  PAGE_SIZE);

	kaddr = kmap_local_page(page);
	xmfs_data_write(sbi, ret_addr, kaddr, PAGE_SIZE);
	kunmap_local(kaddr);
	xmfs_inode->write_page_in_extent++;
	return ret_addr;
}

static unsigned long xmfs_get_data_offset_fallocate(struct inode *inode,
					     struct xmfs_sb_info *sbi,
					     struct page *page)
{
	unsigned long index = page->index;
	unsigned long data_start = XMFS_I(inode)->data_start;
	unsigned long len = XMFS_I(inode)->data_size;

	if (index * PAGE_SIZE >= len) {
		xmfs_error(sbi->sb,
			   "Not support write more than fallocate size now");
		return -1;
	}

	char *kaddr = kmap_local_page(page);

	xmfs_data_write(sbi, data_start + index * PAGE_SIZE, kaddr, PAGE_SIZE);
	kunmap_local(kaddr);

	return data_start + index * PAGE_SIZE;
}

static int xmfs_write_end(struct file *file, struct address_space *mapping,
			  loff_t pos, unsigned int len, unsigned int copied,
			  struct page *page, void *fsdata)
{
	struct folio *folio = page_folio(page);
	struct inode *inode = folio->mapping->host;
	loff_t last_pos = pos + copied;
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);

	if (!folio_test_uptodate(folio)) {
		/* zero the stale part of the folio if we did a short copy */
		if (copied < len) {
			size_t from = offset_in_folio(folio, pos);

			folio_zero_range(folio, from + copied, len - copied);
		}
		folio_mark_uptodate(folio);
	}
	if (i_size_read(inode) < last_pos)
		i_size_write(inode, last_pos);

	/*
	 * Close-to-open: no pool write here. get_data_offset_nolock() would
	 * return 0 without reserved extents; return after dirtying so
	 * ->writepages on close or background writeback publishes.
	 */
	if (xmfs_cto_enabled(sbi) && !XMFS_I(inode)->fallocate) {
		folio_mark_dirty(folio);
		folio_unlock(folio);
		folio_put(folio);
		return copied;
	}

	unsigned long offset;

	if (XMFS_I(inode)->fallocate)
		offset = xmfs_get_data_offset_fallocate(inode, sbi, page);
	else
		offset = xmfs_get_data_offset_nolock(inode, sbi, page);
	if (offset == 0) {
		/*
		 * No write-through extent was installed. This is the legacy
		 * buffered Slave case; keep the folio dirty until the
		 * synchronous no-CTO wrapper publishes it.
		 */
		folio_mark_dirty(folio);
		folio_unlock(folio);
		folio_put(folio);
		return copied;
	} else if (offset < 0) {
		folio_unlock(folio);
		folio_put(folio);
		return offset;
	}

	void *old_ret = xa_store(&(XMFS_I(inode)->shared_pages), folio->index,
				 (void *)offset, GFP_KERNEL);
	if (xa_err(old_ret)) {
		xmfs_error(sbi->sb, "cannot store shared pages for page %ld",
			   folio->index);
	} else {
		xmfs_note_local_page(inode, folio->index, offset);
	}
	xmfs_mark_page_dead(sbi, (unsigned long)old_ret);
	xmfs_mark_page_live(sbi, offset);

	folio_unlock(folio);
	folio_put(folio);

	return copied;
}

/*
 * Buffered nowait write for io_uring. Allocation and the user copy must
 * not sleep. A miss returns -EAGAIN so the worker runs the blocking path.
 * Close-to-open still publishes from ->writepages.
 */
static ssize_t xmfs_perform_write_nowait(struct kiocb *iocb,
					 struct iov_iter *from)
{
	struct file *file = iocb->ki_filp;
	struct address_space *mapping = file->f_mapping;
	loff_t pos = iocb->ki_pos;
	ssize_t written = 0;

	do {
		struct page *page;
		struct folio *folio;
		size_t offset, bytes, copied;
		int status;

		bytes = iov_iter_count(from);
		if (!bytes)
			break;
		offset = pos & (PAGE_SIZE - 1);
		bytes = min_t(size_t, PAGE_SIZE - offset, bytes);

		page = pagecache_get_page(mapping, pos >> PAGE_SHIFT,
					  FGP_LOCK | FGP_CREAT | FGP_NOFS |
					  FGP_NOWAIT,
					  mapping_gfp_mask(mapping));
		if (!page) {
			if (!written)
				return -EAGAIN;
			break;
		}
		folio = page_folio(page);
		if (!folio_test_uptodate(folio) &&
		    bytes < folio_size(folio)) {
			folio_unlock(folio);
			folio_put(folio);
			if (!written)
				return -EAGAIN;
			break;
		}

		offset = offset_in_folio(folio, pos);
		if (bytes > folio_size(folio) - offset)
			bytes = folio_size(folio) - offset;
		copied = copy_folio_from_iter_atomic(folio, offset, bytes,
						     from);
		if (copied < bytes) {
			iov_iter_revert(from, copied);
			folio_unlock(folio);
			folio_put(folio);
			if (!written)
				return -EAGAIN;
			break;
		}

		status = xmfs_write_end(file, mapping, pos, bytes, copied,
					page, NULL);
		if (status < 0) {
			if (!written)
				return status;
			break;
		}
		written += status;
		pos += status;
		iocb->ki_pos = pos;
	} while (iov_iter_count(from));

	return written;
}

/*
 * Close-to-open write: dirty the page cache and return. No grant, no pool
 * write, no log entry - all of that happens in ->writepages, driven by
 * close/writeback. Same code for Host and Slave.
 * See design/phase3/close_to_open.md §5.1.
 */
static ssize_t xmfs_file_write_iter_cto(struct kiocb *iocb,
					struct iov_iter *from)
{
	struct file *file = iocb->ki_filp;
	struct inode *inode = file_inode(file);
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	bool nowait = iocb->ki_flags & IOCB_NOWAIT;
	ssize_t ret;

	if (nowait) {
		if (!inode_trylock(inode))
			return -EAGAIN;
		if (READ_ONCE(sbi->gc_ctl.gc_running)) {
			inode_unlock(inode);
			return -EAGAIN;
		}
	} else {
		inode_lock(inode);
		if (xmfs_quiesce_wait(sbi)) {
			inode_unlock(inode);
			return -EINTR;
		}
	}
	if (XMFS_I(inode)->die) {
		xmfs_info(sbi->sb,
			  "inode logs have been interrupted before write iter");
		inode_unlock(inode);
		return -EINVAL;
	}

	ret = generic_write_checks(iocb, from);
	if (ret <= 0)
		goto out_unlock;
	ret = file_remove_privs(file);
	if (ret)
		goto out_unlock;
	ret = file_update_time(file);
	if (ret)
		goto out_unlock;

	if (nowait)
		ret = xmfs_perform_write_nowait(iocb, from);
	else
		ret = generic_perform_write(iocb, from);
out_unlock:
	inode_unlock(inode);
	return ret;
}

static ssize_t xmfs_file_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	ssize_t ret;
	struct file *file = iocb->ki_filp;
	struct inode *inode = file_inode(file);
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	bool gc_retry = false;

	/*
	 * URMA off without a mailbox is single-writer. Slave writes stay out
	 * of the page cache so close/fsync cannot reach ->writepages.
	 */
	if (!xmfs_remote_writer(sbi))
		return -EOPNOTSUPP;

	if (xmfs_cto_enabled(sbi) && !XMFS_I(inode)->fallocate) {
		/*
		 * Full page-cache CTO (v2): write() only dirties folios.
		 * Grant, pool copy and UPDATE logs happen in ->writepages on
		 * close / writeback. The ubuf grant+copy path remains for nocto.
		 */
		return xmfs_file_write_iter_cto(iocb, from);
	}

	/*
	 * nocto and URMA grant wait. Hand the attempt to io-wq instead of
	 * sleeping on the submitter.
	 */
	if (iocb->ki_flags & IOCB_NOWAIT)
		return -EAGAIN;

	/*
	 * Shared-memory slaves use the same write loop as the host. The
	 * commit goes through the mailbox. URMA slaves keep their own path.
	 */
	if (sbi->id != 0 && sbi->mode != XMFS_SHARED_MEM_MODE) {
#ifdef CONFIG_XMFS_FS_URMA
		if (iter_is_ubuf(from))
			return xmfs_file_write_ubuf_slave(iocb, from);
#endif
		return xmfs_file_write_iter_slave(iocb, from);
	}
	inode_lock(inode);

	if (xmfs_quiesce_wait(sbi)) {
		inode_unlock(inode);
		return -EINTR;
	}
	if (XMFS_I(inode)->die) {
		xmfs_info(sbi->sb,
			  "inode logs have been interrupted before write iter");
		inode_unlock(inode);
		return -EINVAL;
	}

	unsigned long start_index = iocb->ki_pos / PAGE_SIZE;
	unsigned long end_index =
		(iov_iter_count(from) + iocb->ki_pos + PAGE_SIZE - 1) /
		PAGE_SIZE;
	struct xmfs_rw_msg req = {}, grant = {};

	ret = generic_write_checks(iocb, from);
	if (ret > 0) {
		start_index = iocb->ki_pos / PAGE_SIZE;
		end_index =
			(iov_iter_count(from) + iocb->ki_pos + PAGE_SIZE - 1) /
			PAGE_SIZE;
		if (XMFS_I(inode)->fallocate &&
		    end_index > XMFS_I(inode)->data_size / PAGE_SIZE) {
			xmfs_error(sbi->sb,
				   "write iter do not support write more than fallocate size");
			inode_unlock(inode);
			return -EOPNOTSUPP;
		}

		ret = file_remove_privs(file);
		if (ret) {
			xmfs_error(sbi->sb,
				   "write iter remove privs failed %ld", ret);
			inode_unlock(inode);
			return ret;
		}

		ret = file_update_time(file);
		if (ret) {
			xmfs_error(sbi->sb, "write iter update time failed %ld",
				   ret);
			inode_unlock(inode);
			return ret;
		}

		if (XMFS_I(inode)->fallocate) {
			ret = generic_perform_write(iocb, from);
			inode_unlock(inode);
			return ret;
		}

		/*
		 * A single grant covers at most XMFS_MAX_DATA_EXTENTS data
		 * trunks. When the write spans more (fragmented) trunks than
		 * that, loop requesting further batches until the whole
		 * [start_index, end_index) range is granted. Every batch but
		 * the first is page-aligned, since each batch always ends on
		 * a page boundary. See design/phase1/alloc_noncontig.md §3.4.
		 */
		loff_t total_size = iocb->ki_pos + iov_iter_count(from);
		unsigned long logical_page_cursor = start_index;
		unsigned long pages_remaining = end_index - start_index;
		ssize_t total_written = 0;

		while (pages_remaining > 0) {
			struct iov_iter batch_iter;
			loff_t batch_bytes;
			ssize_t batch_ret;
			int s;

			memset(&req, 0, sizeof(req));
			req.ops = XMFS_UPDATE;
			req.i_ino = inode->i_ino;
			req.data_pages = pages_remaining;
			req.log_entries = 1;
			req.size = total_size;
			req.type = MSG_RW_REQUEST;
			req.slave_id = sbi->id;
			req.spill = xmfs_should_spill(sbi, pages_remaining);
reserve_space:
			req.request_id = xmfs_next_request_id(sbi);
			if (xmfs_prep_slave_update_extents(sbi, &req)) {
				if (total_written == 0)
					total_written = -ENOSPC;
				break;
			}
			req.local_free_pages = xmfs_local_free_pages(sbi);
			memset(&grant, 0, sizeof(grant));
			if (req.extent_count) {
				grant.type = MSG_RW_GRANT;
				grant.extent_count = req.extent_count;
				grant.allocated_pages = req.allocated_pages;
				grant.remaining_pages = req.remaining_pages;
				grant.target_node = sbi->id;
				memcpy(grant.extents, req.extents,
				       sizeof(grant.extents));
			} else if (!sbi->id) {
				xmfs_host_handle_urma_request(sbi, sbi->id, &req,
							      &grant);
				if (grant.type != MSG_RW_ERROR &&
				    !grant.extent_count &&
				    xmfs_finish_data_grant(sbi, &req, &grant))
					grant.type = MSG_RW_ERROR;
			} else {
				struct xmfs_grant_wait gw = {};
				int err;

				init_completion(&gw.done);
				xa_store(&sbi->urma_cfg.grant_waits,
					 req.request_id, &gw, GFP_KERNEL);
				err = xmfs_send_request(sbi, &req, &gw, 0);
				if (err) {
					grant.type = MSG_RW_ERROR;
				} else {
					grant = gw.grant;
					if (grant.type != MSG_RW_ERROR &&
					    !grant.extent_count &&
					    xmfs_finish_data_grant(sbi, &req,
								   &grant))
						grant.type = MSG_RW_ERROR;
				}
			}
			if (grant.type == MSG_RW_ERROR) {
				if (gc_retry) {
					if (total_written == 0)
						total_written = -ENOSPC;
					break;
				}
				inode_unlock(inode);
				gc_retry = true;
				if (xmfs_quiesce_wait(sbi))
					return -EINTR;
				inode_lock(inode);
				if (XMFS_I(inode)->die) {
					inode_unlock(inode);
					xmfs_info(sbi->sb,
						  "inode logs have been interrupted before write iter");
					return -EINVAL;
				}
				goto reserve_space;
			}

			XMFS_I(inode)->write_extent_count = grant.extent_count;
			XMFS_I(inode)->write_extent_cursor = 0;
			XMFS_I(inode)->write_page_in_extent = 0;
			memcpy(XMFS_I(inode)->write_extents, grant.extents,
			       sizeof(XMFS_I(inode)->write_extents));

			batch_bytes = (loff_t)grant.allocated_pages *
					      PAGE_SIZE -
				      (iocb->ki_pos -
				       (loff_t)logical_page_cursor * PAGE_SIZE);
			if (batch_bytes > iov_iter_count(from))
				batch_bytes = iov_iter_count(from);

			batch_iter = *from;
			iov_iter_truncate(&batch_iter, batch_bytes);
			batch_ret = generic_perform_write(iocb, &batch_iter);

			XMFS_I(inode)->write_extent_count = 0;
			XMFS_I(inode)->write_extent_cursor = 0;
			XMFS_I(inode)->write_page_in_extent = 0;

			if (batch_ret <= 0) {
				if (total_written == 0)
					total_written = batch_ret;
				break;
			}

			iov_iter_advance(from, batch_ret);
			total_written += batch_ret;

			/*
			 * i_size after write_end is the file size. The
			 * pre-write end of this segment would shrink a
			 * pwrite or an append that lands inside a longer
			 * file.
			 */
			if (xmfs_publish_commit_logs(inode, &grant,
						     logical_page_cursor,
						     i_size_read(inode))) {
				if (total_written == 0)
					total_written = -EINVAL;
				break;
			}
			for (s = 0; s < grant.extent_count; s++)
				logical_page_cursor += grant.extents[s].pages;

			if (batch_ret < batch_bytes)
				break;

			pages_remaining = grant.remaining_pages;
		}

		ret = total_written;
	} else {
		inode_unlock(inode);
		return ret;
	}

	inode_unlock(inode);
	return ret;
}

const struct pipe_buf_operations xmfs_pipe_buf_ops = {
	.release	= generic_pipe_buf_release,
	.try_steal	= generic_pipe_buf_try_steal,
	.get		= generic_pipe_buf_get,
};

static size_t splice_folio_into_pipe(struct pipe_inode_info *pipe,
				     struct folio *folio, loff_t fpos,
				     size_t size)
{
	struct page *page;
	size_t spliced = 0, offset = offset_in_folio(folio, fpos);

	page = folio_page(folio, offset / PAGE_SIZE);
	size = min(size, folio_size(folio) - offset);
	offset %= PAGE_SIZE;

	while (spliced < size &&
	       !pipe_full(pipe->head, pipe->tail, pipe->max_usage)) {
		struct pipe_buffer *buf = pipe_head_buf(pipe);
		size_t part = min_t(size_t, PAGE_SIZE - offset, size - spliced);

		*buf = (struct pipe_buffer) {
			.ops	= &xmfs_pipe_buf_ops,
			.page	= page,
			.offset	= offset,
			.len	= part,
		};
		folio_get(folio);
		pipe->head++;
		page++;
		spliced += part;
		offset = 0;
	}

	return spliced;
}

static bool zero_pipe_buf_get(struct pipe_inode_info *pipe,
			      struct pipe_buffer *buf)
{
	return true;
}

static void zero_pipe_buf_release(struct pipe_inode_info *pipe,
				  struct pipe_buffer *buf)
{
}

static bool zero_pipe_buf_try_steal(struct pipe_inode_info *pipe,
				    struct pipe_buffer *buf)
{
	return false;
}

static const struct pipe_buf_operations zero_pipe_buf_ops = {
	.release	= zero_pipe_buf_release,
	.try_steal	= zero_pipe_buf_try_steal,
	.get		= zero_pipe_buf_get,
};

static size_t splice_zeropage_into_pipe(struct pipe_inode_info *pipe,
					loff_t fpos, size_t size)
{
	size_t offset = fpos & ~PAGE_MASK;

	size = min_t(size_t, size, PAGE_SIZE - offset);

	if (!pipe_full(pipe->head, pipe->tail, pipe->max_usage)) {
		struct pipe_buffer *buf = pipe_head_buf(pipe);

		*buf = (struct pipe_buffer) {
			.ops	= &zero_pipe_buf_ops,
			.page	= ZERO_PAGE(0),
			.offset	= offset,
			.len	= size,
		};
		pipe->head++;
	}

	return size;
}

/*
 * io_uring nowait read. Remote extents and a user page that is not
 * resident both return -EAGAIN; the worker then takes the blocking copy.
 */
static int xmfs_read_ubuf_nowait(struct xmfs_sb_info *sbi, void __user *buf,
				 struct xmfs_read_extent *exts, int ext_cnt,
				 size_t size)
{
	size_t copied = 0;
	int i;

	for (i = 0; i < ext_cnt && copied < size; i++) {
		size_t len = min_t(size_t, exts[i].nr_pages * PAGE_SIZE,
				   size - copied);
		unsigned long packed = exts[i].start_offset;
		void *src;

		if (!len)
			break;
		if (!xmfs_addr_use_ldst(sbi, packed))
			return -EAGAIN;
		src = sbi->kaddr + xmfs_addr_offset(packed);
		if (copy_to_user_nofault(buf + copied, src, len))
			return -EAGAIN;
		copied += len;
	}
	return 0;
}

static int xmfs_bvec_copy_local(struct iov_iter *to, struct xmfs_sb_info *sbi,
				struct xmfs_read_extent *exts, int nr_exts,
				size_t size)
{
	size_t copied = 0;
	int i;

	for (i = 0; i < nr_exts && copied < size; i++) {
		size_t len = min_t(size_t, exts[i].nr_pages * PAGE_SIZE,
				   size - copied);
		void *src;

		if (!len)
			break;
		src = sbi->kaddr + xmfs_addr_offset(exts[i].start_offset);
		if (copy_to_iter(src, len, to) != len)
			return -EFAULT;
		copied += len;
	}
	return 0;
}

#ifdef CONFIG_XMFS_FS_URMA
static int xmfs_bvec_write(const struct bio_vec *bv, unsigned int nr,
			   size_t skip, size_t pos, const void *src, size_t len)
{
	size_t at = skip;

	while (nr && pos >= bv->bv_len - at) {
		pos -= bv->bv_len - at;
		bv++;
		nr--;
		at = 0;
	}
	if (nr)
		at += pos;
	while (len && nr) {
		size_t n = min_t(size_t, bv->bv_len - at, len);
		char *dst = kmap_local_page(bv->bv_page);

		memcpy(dst + bv->bv_offset + at, src, n);
		kunmap_local(dst);
		src += n;
		len -= n;
		bv++;
		nr--;
		at = 0;
	}
	return len ? -EFAULT : 0;
}

static unsigned int xmfs_bvec_nsegs(const struct bio_vec *bv, unsigned long nr,
				    size_t skip, size_t len)
{
	unsigned int n = 0;

	while (len && n < nr) {
		size_t room = bv[n].bv_len - (n ? 0 : skip);

		if (room >= len)
			return n + 1;
		len -= room;
		n++;
	}
	return n;
}

struct xmfs_bvec_piece {
	size_t off;
	size_t len;
	void *src;
};

struct xmfs_bvec_io {
	struct work_struct work;
	struct kiocb *iocb;
	struct xmfs_sb_info *sbi;
	struct bio_vec *bv;
	unsigned int nr_bv;
	size_t bv_skip;
	ssize_t total;
	int error;
	int posted;
	atomic_t left;
	atomic_t queued;
	void *staging;
	u32 *slots;
	int nslots;
	struct xmfs_bvec_piece *pieces;
	int npieces;
};

static void xmfs_bvec_io_free(struct xmfs_bvec_io *io)
{
	if (io->staging)
		urma_pool_release_nslots(&io->sbi->urma_cfg.pool, io->nslots,
					 io->slots);
	kvfree(io->slots);
	kvfree(io->pieces);
	kvfree(io->bv);
	kfree(io);
}

static void xmfs_bvec_try_finish(struct xmfs_bvec_io *io)
{
	if (atomic_read(&io->left))
		return;
	/* Pairs with smp_store_release() of posted in the reader. */
	if (!smp_load_acquire(&io->posted))
		return;
	if (atomic_cmpxchg(&io->queued, 0, 1) == 0)
		queue_work(system_unbound_wq, &io->work);
}

static void xmfs_bvec_wr_done(void *data, int err)
{
	struct xmfs_bvec_io *io = data;

	if (err)
		cmpxchg(&io->error, 0, err);
	atomic_dec(&io->left);
	xmfs_bvec_try_finish(io);
}

static void xmfs_bvec_finish(struct work_struct *work)
{
	struct xmfs_bvec_io *io = container_of(work, struct xmfs_bvec_io, work);
	struct kiocb *iocb = io->iocb;
	ssize_t res = io->error ? io->error : io->total;
	int i;

	if (!io->error) {
		for (i = 0; i < io->npieces; i++) {
			if (xmfs_bvec_write(io->bv, io->nr_bv, io->bv_skip,
					    io->pieces[i].off, io->pieces[i].src,
					    io->pieces[i].len)) {
				res = -EFAULT;
				break;
			}
		}
		if (res >= 0) {
			iocb->ki_pos += io->total;
			file_accessed(iocb->ki_filp);
		}
	}
	xmfs_bvec_io_free(io);
	iocb->ki_complete(iocb, res);
}

struct xmfs_sync_remote {
	struct completion done;
	int err;
};

static void xmfs_sync_remote_done(void *data, int err)
{
	struct xmfs_sync_remote *wait = data;

	wait->err = err;
	complete(&wait->done);
}

static int xmfs_bvec_remote_sync(struct iov_iter *to, struct xmfs_sb_info *sbi,
				 unsigned long packed, size_t len)
{
	struct xmfs_sync_remote wait;
	struct xmfs_urma_pool *pool = &sbi->urma_cfg.pool;
	int nslots = DIV_ROUND_UP(len, pool->slot_size);
	u32 *slots;
	void *staging;
	int err;

	slots = kmalloc_array(nslots, sizeof(*slots), GFP_KERNEL);
	if (!slots)
		return -ENOMEM;
	staging = urma_pool_acquire_nslots(pool, nslots, slots);
	if (!staging) {
		kfree(slots);
		return -ENOMEM;
	}
	init_completion(&wait.done);
	wait.err = -EIO;
	err = xmfs_urma_post_read(sbi, staging, len, packed,
				  xmfs_sync_remote_done, &wait, false);
	if (err) {
		urma_pool_release_nslots(pool, nslots, slots);
		kfree(slots);
		return err;
	}
	wait_for_completion(&wait.done);
	if (!wait.err && copy_to_iter(staging, len, to) != len)
		wait.err = -EFAULT;
	urma_pool_release_nslots(pool, nslots, slots);
	kfree(slots);
	return wait.err;
}

static ssize_t xmfs_bvec_copy_sync(struct iov_iter *to, struct xmfs_sb_info *sbi,
				   struct xmfs_read_extent *exts, int nr_exts,
				   size_t size)
{
	size_t copied = 0;
	int i, err;

	for (i = 0; i < nr_exts && copied < size; i++) {
		size_t len = min_t(size_t, exts[i].nr_pages * PAGE_SIZE,
				   size - copied);

		if (!len)
			break;
		if (xmfs_addr_use_ldst(sbi, exts[i].start_offset)) {
			void *src = sbi->kaddr +
				xmfs_addr_offset(exts[i].start_offset);

			if (copy_to_iter(src, len, to) != len)
				return -EFAULT;
		} else {
			err = xmfs_bvec_remote_sync(to, sbi,
						    exts[i].start_offset, len);
			if (err)
				return err;
		}
		copied += len;
	}
	return 0;
}

static ssize_t xmfs_bvec_read_async(struct kiocb *iocb, struct iov_iter *to,
				    struct xmfs_sb_info *sbi,
				    struct xmfs_read_extent *exts, int nr_exts,
				    size_t size)
{
	gfp_t gfp = GFP_NOWAIT | __GFP_NOWARN;
	struct xmfs_urma_pool *pool = &sbi->urma_cfg.pool;
	struct xmfs_bvec_io *io;
	unsigned int nsegs, nremote = 0;
	size_t copied = 0;
	int i, posted_ok = 0;

	for (i = 0; i < nr_exts && copied < size; i++) {
		size_t len = min_t(size_t, exts[i].nr_pages * PAGE_SIZE,
				   size - copied);

		if (len && !xmfs_addr_use_ldst(sbi, exts[i].start_offset))
			nremote++;
		copied += len;
	}
	if (!nremote)
		return xmfs_bvec_copy_local(to, sbi, exts, nr_exts, size);

	nsegs = xmfs_bvec_nsegs(to->bvec, to->nr_segs, to->iov_offset, size);
	if (!nsegs)
		return -EFAULT;
	io = kzalloc(sizeof(*io), gfp);
	if (!io)
		return -EAGAIN;
	io->bv = kvmalloc(array_size(nsegs, sizeof(*io->bv)), gfp);
	io->pieces = kvmalloc(array_size(nremote, sizeof(*io->pieces)), gfp);
	io->nslots = DIV_ROUND_UP(size, pool->slot_size);
	io->slots = kvmalloc(array_size(io->nslots, sizeof(*io->slots)), gfp);
	if (!io->bv || !io->pieces || !io->slots) {
		xmfs_bvec_io_free(io);
		return -EAGAIN;
	}
	memcpy(io->bv, to->bvec, nsegs * sizeof(*io->bv));
	io->nr_bv = nsegs;
	io->bv_skip = to->iov_offset;
	io->total = size;
	io->iocb = iocb;
	io->sbi = sbi;
	INIT_WORK(&io->work, xmfs_bvec_finish);
	atomic_set(&io->left, nremote);
	io->staging = urma_pool_acquire_nslots_nowait(pool, io->nslots,
						      io->slots);
	if (!io->staging) {
		xmfs_bvec_io_free(io);
		return -EAGAIN;
	}

	copied = 0;
	for (i = 0; i < nr_exts && copied < size; i++) {
		size_t len = min_t(size_t, exts[i].nr_pages * PAGE_SIZE,
				   size - copied);
		int err;

		if (!len)
			break;
		if (xmfs_addr_use_ldst(sbi, exts[i].start_offset)) {
			void *src = sbi->kaddr +
				xmfs_addr_offset(exts[i].start_offset);

			err = xmfs_bvec_write(io->bv, io->nr_bv, io->bv_skip,
					      copied, src, len);
			if (err) {
				/* No WR is in flight yet only when nothing
				 * was posted. A later local extent can run
				 * after a remote post; keep the WRs and fail
				 * the completion.
				 */
				if (!posted_ok) {
					xmfs_bvec_io_free(io);
					return err;
				}
				cmpxchg(&io->error, 0, err);
			}
		} else {
			struct xmfs_bvec_piece *piece =
				&io->pieces[io->npieces++];

			piece->off = copied;
			piece->len = len;
			piece->src = io->staging + copied;
			err = xmfs_urma_post_read(sbi, piece->src, len,
						  exts[i].start_offset,
						  xmfs_bvec_wr_done, io, true);
			if (err)
				xmfs_bvec_wr_done(io, err);
			else
				posted_ok++;
		}
		copied += len;
	}
	if (!posted_ok) {
		xmfs_bvec_io_free(io);
		return -EAGAIN;
	}
	/* WRs are queued. Pairs with smp_load_acquire() of posted. */
	smp_store_release(&io->posted, 1);
	xmfs_bvec_try_finish(io);
	return -EIOCBQUEUED;
}
#endif

static ssize_t xmfs_read_bvec(struct kiocb *iocb, struct iov_iter *to,
			      struct xmfs_sb_info *sbi,
			      struct xmfs_read_extent *exts, int nr_exts,
			      size_t size)
{
	int i;

	for (i = 0; i < nr_exts; i++) {
		if (!xmfs_addr_use_ldst(sbi, exts[i].start_offset)) {
#ifdef CONFIG_XMFS_FS_URMA
			if (iocb->ki_flags & IOCB_NOWAIT) {
				if (!iocb->ki_complete)
					return -EAGAIN;
				return xmfs_bvec_read_async(iocb, to, sbi, exts,
							    nr_exts, size);
			}
			return xmfs_bvec_copy_sync(to, sbi, exts, nr_exts,
						   size);
#else
			return -EOPNOTSUPP;
#endif
		}
	}
	return xmfs_bvec_copy_local(to, sbi, exts, nr_exts, size);
}

static int xmfs_collect_read_extents(struct xmfs_inode_info *inode, pgoff_t start,
			      pgoff_t end, struct xmfs_read_extent *exts,
			      unsigned int max_exts)
{
	XA_STATE(xas, &inode->shared_pages, start);

	void *entry;
	unsigned long offset;
	pgoff_t index;
	unsigned int nr_exts = 0;
	bool in_extent = false;

	pgoff_t cur_index = 0;
	unsigned long cur_offset = 0;
	unsigned int cur_pages = 0;

	xas_lock(&xas);

	xas_for_each(&xas, entry, end - 1) {
		offset = (unsigned long)entry;

		index = xas.xa_index;

		if (!in_extent) {
			cur_index = index;
			cur_offset = offset;
			cur_pages = 1;
			in_extent = true;
			continue;
		}

		if (index == cur_index + cur_pages &&
		    offset == cur_offset + ((unsigned long)cur_pages
					    << PAGE_SHIFT)) {
			cur_pages++;
			continue;
		}

		if (nr_exts >= max_exts) {
			xas_unlock(&xas);
			return -ENOSPC;
		}
		exts[nr_exts].start_index = cur_index;
		exts[nr_exts].start_offset = cur_offset;
		exts[nr_exts].nr_pages = cur_pages;
		nr_exts++;

		cur_index = index;
		cur_offset = offset;
		cur_pages = 1;
	}

	xas_unlock(&xas);

	if (in_extent) {
		if (nr_exts >= max_exts)
			return -ENOSPC;
		exts[nr_exts].start_index = cur_index;
		exts[nr_exts].start_offset = cur_offset;
		exts[nr_exts].nr_pages = cur_pages;
		nr_exts++;
	}

	return nr_exts;
}

static void xmfs_hot_fill_worker(struct work_struct *work)
{
	struct xmfs_cache_work *cw =
		container_of(work, struct xmfs_cache_work, work);
	struct inode *inode = cw->inode;
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	pgoff_t i;

	for (i = cw->index; i < cw->end_index; i++) {
		unsigned long mapped, now;
		struct folio *folio;
		char *kaddr;
		int err = 0;

		mapped = (unsigned long)xa_load(&XMFS_I(inode)->shared_pages,
						i);
		if (!mapped)
			continue;
		folio = filemap_grab_folio(inode->i_mapping, i);
		if (IS_ERR(folio))
			continue;
		if (folio_test_dirty(folio) || folio_test_writeback(folio)) {
			folio_unlock(folio);
			folio_put(folio);
			continue;
		}
		now = (unsigned long)xa_load(&XMFS_I(inode)->shared_pages, i);
		if (now != mapped) {
			folio_clear_uptodate(folio);
			folio_unlock(folio);
			folio_put(folio);
			continue;
		}
		if (folio_test_uptodate(folio)) {
			folio_get(folio);
			folio_unlock(folio);
			xmfs_pin_hot_folio(inode, folio);
			folio_put(folio);
			continue;
		}
		kaddr = kmap_local_folio(folio, 0);
		err = get_data_and_copy(sbi, mapped, kaddr, PAGE_SIZE, NULL, 0);
		kunmap_local(kaddr);
		now = (unsigned long)xa_load(&XMFS_I(inode)->shared_pages, i);
		if (err || now != mapped) {
			folio_unlock(folio);
			folio_put(folio);
			continue;
		}
		folio_mark_uptodate(folio);
		folio_get(folio);
		folio_unlock(folio);
		xmfs_pin_hot_folio(inode, folio);
		folio_put(folio);
	}
	iput(inode);
	kfree(cw);
}

static void xmfs_queue_hot_fill(struct inode *inode, pgoff_t start,
				pgoff_t end)
{
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	struct xmfs_cache_work *cw;

	if (!sbi->always_hot || start >= end || !sbi->prefetch_wq)
		return;
	cw = kmalloc(sizeof(*cw), GFP_NOWAIT | __GFP_NOWARN);
	if (!cw)
		return;
	cw->inode = inode;
	cw->index = start;
	cw->end_index = end;
	ihold(inode);
	INIT_WORK(&cw->work, xmfs_hot_fill_worker);
	queue_work(sbi->prefetch_wq, &cw->work);
}

static struct folio *xmfs_hot_folio(struct inode *inode, pgoff_t index)
{
	struct folio *folio;
	bool ok;

	folio = filemap_get_folio(inode->i_mapping, index);
	if (IS_ERR(folio))
		return NULL;
	folio_lock(folio);
	ok = folio_test_uptodate(folio);
	folio_unlock(folio);
	if (!ok) {
		folio_put(folio);
		return NULL;
	}
	return folio;
}

static void xmfs_hold_hot_folio(struct inode *inode, struct folio *folio)
{
	folio_get(folio);
	xmfs_pin_hot_folio(inode, folio);
}

static int xmfs_copy_hot_folio(struct folio *folio, unsigned int skip,
			       size_t len, struct iov_iter *to,
			       void __user *ubuf, bool nowait)
{
	if (ubuf) {
		char *kaddr = kmap_local_folio(folio, 0);
		int err = 0;

		if (nowait) {
			if (copy_to_user_nofault(ubuf, kaddr + skip, len))
				err = -EAGAIN;
		} else if (copy_to_user(ubuf, kaddr + skip, len)) {
			err = -EFAULT;
		}
		kunmap_local(kaddr);
		return err;
	}
	if (copy_page_to_iter(folio_page(folio, 0), skip, len, to) != len)
		return -EFAULT;
	return 0;
}

struct xmfs_hot_miss {
	bool on;
	pgoff_t index;
	pgoff_t end;
	unsigned long pool;
	size_t off;
	size_t len;
};

static int xmfs_flush_hot_miss(struct kiocb *iocb, struct iov_iter *to,
			       struct xmfs_sb_info *sbi, struct inode *inode,
			       void __user *ubuf, struct xmfs_hot_miss *miss,
			       bool nowait)
{
	struct xmfs_read_extent ext;
	int err;

	if (!miss->on)
		return 0;
	ext.start_index = miss->index;
	ext.start_offset = miss->pool;
	ext.nr_pages = DIV_ROUND_UP(miss->len, PAGE_SIZE);
	if (!ext.nr_pages)
		ext.nr_pages = 1;
	if (ubuf && nowait) {
		if (!xmfs_addr_use_ldst(sbi, miss->pool) ||
		    copy_to_user_nofault(ubuf + miss->off,
					 sbi->kaddr +
					 xmfs_addr_offset(miss->pool),
					 miss->len))
			return -EAGAIN;
		err = 0;
	} else if (ubuf) {
		err = xmfs_urma_read_ubuf(sbi, ubuf + miss->off, &ext, 1,
					  miss->len);
	} else {
		err = xmfs_read_bvec(iocb, to, sbi, &ext, 1, miss->len);
	}
	if (!err)
		xmfs_queue_hot_fill(inode, miss->index, miss->end);
	miss->on = false;
	return err;
}

static bool xmfs_hot_needs_remote(struct xmfs_sb_info *sbi, struct inode *inode,
				  struct xmfs_read_extent *exts, int nr_exts,
				  size_t size, unsigned int first_skip)
{
	size_t done = 0;
	int e;

	for (e = 0; e < nr_exts && done < size; e++) {
		unsigned int skip = e ? 0 : first_skip;
		unsigned long pool = exts[e].start_offset;
		pgoff_t idx = exts[e].start_index;
		unsigned int pg;

		for (pg = 0; pg < exts[e].nr_pages && done < size; pg++) {
			unsigned int n = min_t(unsigned int, PAGE_SIZE - skip,
					       size - done);
			struct folio *folio = xmfs_hot_folio(inode, idx);

			if (folio)
				folio_put(folio);
			else if (!xmfs_addr_use_ldst(sbi, pool))
				return true;
			done += n;
			pool += n;
			skip = 0;
			idx++;
		}
	}
	return false;
}

/* Pages in this read that already have an uptodate folio. */
static unsigned int xmfs_count_hot_pages(struct inode *inode,
					 struct xmfs_read_extent *exts,
					 int nr_exts, size_t size,
					 unsigned int first_skip)
{
	unsigned int hits = 0;
	size_t done = 0;
	int e;

	for (e = 0; e < nr_exts && done < size; e++) {
		unsigned int skip = e ? 0 : first_skip;
		pgoff_t idx = exts[e].start_index;
		unsigned int pg;

		for (pg = 0; pg < exts[e].nr_pages && done < size; pg++) {
			unsigned int n = min_t(unsigned int, PAGE_SIZE - skip,
					       size - done);
			struct folio *folio = xmfs_hot_folio(inode, idx);

			if (folio) {
				hits++;
				folio_put(folio);
			}
			done += n;
			skip = 0;
			idx++;
		}
	}
	return hits;
}

static bool xmfs_extents_cover(struct xmfs_read_extent *exts, int nr,
			       pgoff_t index, pgoff_t end, size_t size,
			       unsigned int skip)
{
	pgoff_t expect = index;
	size_t bytes = 0;
	int i;

	for (i = 0; i < nr; i++) {
		if (exts[i].start_index != expect)
			return false;
		expect += exts[i].nr_pages;
		bytes += (size_t)exts[i].nr_pages << PAGE_SHIFT;
	}
	return expect == end && bytes >= size + skip;
}

static int xmfs_read_hot(struct kiocb *iocb, struct iov_iter *to,
			 struct xmfs_sb_info *sbi, struct inode *inode,
			 struct xmfs_read_extent *exts, int nr_exts,
			 size_t size, unsigned int first_skip)
{
	void __user *ubuf = iter_is_ubuf(to) ? to->ubuf : NULL;
	bool nowait = iocb->ki_flags & IOCB_NOWAIT;
	struct xmfs_hot_miss miss = { };
	size_t done = 0;
	int e, err;

	if (nowait && xmfs_hot_needs_remote(sbi, inode, exts, nr_exts, size,
					    first_skip))
		return -EAGAIN;

	for (e = 0; e < nr_exts && done < size; e++) {
		unsigned int skip = e ? 0 : first_skip;
		unsigned long pool = exts[e].start_offset;
		pgoff_t idx = exts[e].start_index;
		unsigned int pg;

		/*
		 * The next extent is a different pool address. A miss
		 * run must not read across that gap.
		 */
		err = xmfs_flush_hot_miss(iocb, to, sbi, inode, ubuf, &miss,
					  nowait);
		if (err)
			return err;

		for (pg = 0; pg < exts[e].nr_pages && done < size; pg++) {
			unsigned int n = min_t(unsigned int, PAGE_SIZE - skip,
					       size - done);
			struct folio *folio = xmfs_hot_folio(inode, idx);

			if (folio) {
				err = xmfs_flush_hot_miss(iocb, to, sbi, inode,
							  ubuf, &miss, nowait);
				if (err) {
					folio_put(folio);
					return err;
				}
				xmfs_hold_hot_folio(inode, folio);
				err = xmfs_copy_hot_folio(folio, skip, n, to,
							  ubuf ? ubuf + done :
								 NULL,
							  nowait);
				folio_put(folio);
				if (err)
					return err;
			} else {
				if (!miss.on) {
					miss.on = true;
					miss.index = idx;
					miss.pool = pool;
					miss.off = done;
					miss.len = 0;
				}
				miss.len += n;
				miss.end = idx + 1;
			}
			done += n;
			pool += n;
			skip = 0;
			idx++;
		}
	}
	return xmfs_flush_hot_miss(iocb, to, sbi, inode, ubuf, &miss, nowait);
}

static ssize_t xmfs_file_read_ubuf_slave(struct kiocb *iocb,
					 struct iov_iter *to)
{
	struct file *file = iocb->ki_filp;
	struct inode *inode = file_inode(file);
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	struct xmfs_inode_info *xmfs_inode = XMFS_I(inode);
	pgoff_t index;
	pgoff_t end_index;
	unsigned long offset;
	int err = 0;
	int nr_exts;
	unsigned int max_exts;
	ssize_t retval = 0;
	loff_t *ppos = &iocb->ki_pos;
	loff_t file_size = i_size_read(inode);
	size_t len = iov_iter_count(to);
	loff_t end_pos;
	struct xmfs_read_extent *exts;
	bool nowait = iocb->ki_flags & IOCB_NOWAIT;
	gfp_t gfp = nowait ? GFP_NOWAIT | __GFP_NOWARN : GFP_KERNEL;

	/*
	 * A read at or past EOF is 0 bytes. Returning end_pos - pos when
	 * that difference is negative turns the offset into an errno:
	 * pread(16, offset 24) on a 0-byte file becomes -24, which is
	 * EMFILE, and SQLite reports it as disk I/O error (10).
	 */
	if (*ppos >= file_size || !len)
		return 0;

	end_pos = min_t(loff_t, *ppos + len, file_size);
	index = *ppos >> PAGE_SHIFT;
	offset = *ppos & ~PAGE_MASK;
	end_index = (end_pos + PAGE_SIZE - 1) >> PAGE_SHIFT;
	max_exts = end_index - index + 1;

	exts = kvmalloc(array_size(max_exts, sizeof(*exts)), gfp);
	if (!exts)
		return nowait ? -EAGAIN : -ENOMEM;

	nr_exts = xmfs_collect_read_extents(xmfs_inode, index, end_index, exts,
					    max_exts);
	if (nr_exts < 0) {
		kvfree(exts);
		return nr_exts;
	}
	for (int i = 0; i < nr_exts; i++)
		retval += (ssize_t)exts[i].nr_pages << PAGE_SHIFT;

	retval = min_t(ssize_t, retval, end_pos - *ppos);
	if (nr_exts > 0 && retval > 0) {
		unsigned int skip = offset;
		bool cover = sbi->always_hot &&
			     xmfs_extents_cover(exts, nr_exts, index, end_index,
						retval, skip);
		unsigned int hits = 0;
		bool ubuf = iter_is_ubuf(to);
		bool from_pool = false;

		exts[0].start_offset += offset;
		/*
		 * ubuf can move a lot of bytes in one call. Count folio
		 * hits first: none means one pool read plus a background
		 * fill, any hit means those pages are copied from the
		 * folio so a dirty page is not replaced by the pool.
		 */
		if (cover)
			hits = xmfs_count_hot_pages(inode, exts, nr_exts,
						    retval, skip);
		if (cover && ubuf && !hits)
			from_pool = true;
		if (cover && !from_pool) {
			err = xmfs_read_hot(iocb, to, sbi, inode, exts, nr_exts,
					    retval, skip);
		} else if (ubuf) {
			if (nowait)
				err = xmfs_read_ubuf_nowait(sbi, to->ubuf, exts,
							    nr_exts, retval);
			else
				err = xmfs_urma_read_ubuf(sbi, to->ubuf, exts,
							  nr_exts, retval);
		} else {
			err = xmfs_read_bvec(iocb, to, sbi, exts, nr_exts,
					     retval);
		}
		if (!err && sbi->always_hot && (from_pool || !cover)) {
			int i;

			for (i = 0; i < nr_exts; i++)
				xmfs_queue_hot_fill(inode, exts[i].start_index,
						    exts[i].start_index +
							    exts[i].nr_pages);
		}
	}
	kvfree(exts);
	if (err)
		return err;
	iocb->ki_pos += retval;
	file_accessed(file);
	return retval;
}

static ssize_t xmfs_file_splice_read(struct file *in, loff_t *ppos,
				     struct pipe_inode_info *pipe, size_t len,
				     unsigned int flags)
{
	struct inode *inode = file_inode(in);
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	struct xmfs_inode_info *xmfs_inode = XMFS_I(inode);
	struct address_space *mapping = inode->i_mapping;
	struct folio *folio = NULL;
	size_t total_spliced = 0, used, npages, n, part;
	loff_t isize;
	int error = 0;

	used = pipe_occupancy(pipe->head, pipe->tail);
	npages = max_t(ssize_t, pipe->max_usage - used, 0);
	len = min_t(size_t, len, (npages * PAGE_SIZE));

	do {
		if (*ppos >= i_size_read(inode))
			break;

		folio = filemap_get_folio(inode->i_mapping, *ppos / PAGE_SIZE);
		if (!IS_ERR(folio)) {
			bool uptodate;

			folio_lock(folio);
			uptodate = folio_test_uptodate(folio);
			folio_unlock(folio);
			if (!uptodate) {
				folio_put(folio);
				folio = NULL;
			}
		} else {
			folio = NULL;
		}

		/*
		 * i_size must be checked after we know the pages are Uptodate.
		 *
		 * Checking i_size after the check allows us to calculate
		 * the correct value for "nr", which means the zero-filled
		 * part of the page is not copied back to userspace (unless
		 * another truncate extends the file - this is desired though).
		 */
		isize = i_size_read(inode);
		if (unlikely(*ppos >= isize))
			break;
		part = min_t(loff_t, isize - *ppos, len);

		if (folio) {
			/*
			 * If users can be writing to this page using arbitrary
			 * virtual addresses, take care about potential aliasing
			 * before reading the page on the kernel side.
			 */
			if (mapping_writably_mapped(mapping))
				flush_dcache_folio(folio);
			folio_mark_accessed(folio);
			if (sbi->always_hot)
				xmfs_hold_hot_folio(inode, folio);
			/*
			 * Ok, we have the page, and it's up-to-date, so we can
			 * now splice it into the pipe.
			 */
			n = splice_folio_into_pipe(pipe, folio, *ppos, part);
			folio_put(folio);
			folio = NULL;
		} else {
			unsigned long mapped_offset =
				(unsigned long)xa_load(&xmfs_inode->shared_pages,
						       *ppos / PAGE_SIZE);
			if (!mapped_offset) {
				n = splice_zeropage_into_pipe(pipe, *ppos,
							      part);
			} else {
				folio = __filemap_get_folio(inode->i_mapping,
							    *ppos / PAGE_SIZE,
							    FGP_LOCK | FGP_WRITE |
								    FGP_CREAT,
							    inode->i_mapping->gfp_mask);
				if (IS_ERR(folio)) {
					xmfs_info(sbi->sb,
						  "splice cannot get the folio");
					error = PTR_ERR(folio);
					folio = NULL;
					break;
				}
				void *kaddr =
					kmap_local_page(folio_file_page(folio,
									*ppos / PAGE_SIZE));
				error = get_data_and_copy(sbi, mapped_offset,
							  kaddr, PAGE_SIZE,
							  NULL, 0);
				if (unlikely(error)) {
					xmfs_error(sbi->sb,
						   "hardware memory error when reading data during splice read");
					folio_unlock(folio);
					folio_put(folio);
					folio = NULL;
					break;
				}
				kunmap_local(kaddr);
				folio_mark_uptodate(folio);
				if (sbi->always_hot)
					xmfs_hold_hot_folio(inode, folio);
				n = splice_folio_into_pipe(pipe, folio, *ppos,
							   part);
				folio_unlock(folio);
				folio_put(folio);
				folio = NULL;
			}
		}

		if (!n)
			break;
		len -= n;
		total_spliced += n;
		*ppos += n;
		in->f_ra.prev_pos = *ppos;
		if (pipe_full(pipe->head, pipe->tail, pipe->max_usage))
			break;

	} while (len);

	if (folio)
		folio_put(folio);

	file_accessed(in);
	return total_spliced ? total_spliced : error;
}

static ssize_t xmfs_file_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct file *file = iocb->ki_filp;
	struct inode *inode = file_inode(file);
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);

	/*
	 * pread is a ubuf iter. io_uring READ_FIXED is a bvec iter: the
	 * pages stay pinned until the kiocb completes. Both read published
	 * shared_pages. The folio loop below stays for everything else.
	 */
	if (iter_is_ubuf(to) || iov_iter_is_bvec(to))
		return xmfs_file_read_ubuf_slave(iocb, to);

	/*
	 * readv and splice stay on the worker. The folio loop can sleep in
	 * replay and page-cache fills.
	 */
	if (iocb->ki_flags & IOCB_NOWAIT)
		return -EAGAIN;

	struct xmfs_inode_info *xmfs_inode = XMFS_I(inode);
	pgoff_t index;
	pgoff_t hot_fill = (pgoff_t)-1;
	pgoff_t hot_end = 0;
	unsigned long offset;
	int error = 0;
	ssize_t retval = 0;
	loff_t *ppos = &iocb->ki_pos;

	/*
	 * Do not replay on read. Lookup/readdir still catch up last_update.
	 * Pin keeps shared_pages across drop_caches, and own UPDATEs are
	 * already mapped at publish.
	 */
	index = *ppos >> PAGE_SHIFT;
	offset = *ppos & ~PAGE_MASK;

	for (;;) {
		struct folio *folio = NULL;
		struct page *page = NULL;
		pgoff_t end_index;
		unsigned long nr, ret;
		loff_t i_size = i_size_read(inode);

		end_index = i_size >> PAGE_SHIFT;
		if (index > end_index)
			break;
		if (index == end_index) {
			nr = i_size & ~PAGE_MASK;
			if (nr <= offset)
				break;
		} else {
			nr = PAGE_SIZE;
		}
		nr -= offset;

		folio = filemap_get_folio(inode->i_mapping, index);
		if (!IS_ERR(folio)) {
			bool uptodate;

			folio_lock(folio);
			uptodate = folio_test_uptodate(folio);
			folio_unlock(folio);
			if (!uptodate) {
				folio_put(folio);
				folio = NULL;
			}
		} else {
			folio = NULL;
		}
		if (IS_ERR(folio))
			folio = NULL;

		if (folio) {
			if (hot_fill != (pgoff_t)-1) {
				xmfs_queue_hot_fill(inode, hot_fill, hot_end);
				hot_fill = (pgoff_t)-1;
			}
			if (sbi->always_hot)
				xmfs_hold_hot_folio(inode, folio);
			page = folio_page(folio, 0);
			ret = copy_page_to_iter(page, offset, nr, to);
			folio_put(folio);
		} else {
			/*
			 * Copy to user tends to be so well optimized, but
			 * clear_user() not so much, that it is noticeably
			 * faster to copy the zero page instead of clearing.
			 */
			unsigned long mapped_offset =
				(unsigned long)xa_load(&xmfs_inode->shared_pages,
						       index);
			if (!mapped_offset) {
				if (hot_fill != (pgoff_t)-1) {
					xmfs_queue_hot_fill(inode, hot_fill,
							    hot_end);
					hot_fill = (pgoff_t)-1;
				}
				ret = copy_page_to_iter(ZERO_PAGE(0), offset,
							nr, to);
			} else {
				void *data;

				data = get_data(sbi, mapped_offset + offset,
						nr);
				if (IS_ERR_OR_NULL(data)) {
					error = PTR_ERR(data);
					break;
				}
				ret = _copy_to_iter(data, nr, to);
				put_data(sbi, data);
				if (sbi->always_hot && ret) {
					if (hot_fill == (pgoff_t)-1)
						hot_fill = index;
					hot_end = index + 1;
				}
			}
		}

		retval += ret;
		offset += ret;
		index += offset >> PAGE_SHIFT;
		offset &= ~PAGE_MASK;

		if (!iov_iter_count(to))
			break;
		if (ret < nr) {
			error = -EFAULT;
			break;
		}
	}

	if (hot_fill != (pgoff_t)-1)
		xmfs_queue_hot_fill(inode, hot_fill, hot_end);

	*ppos = ((loff_t)index << PAGE_SHIFT) + offset;
	file_accessed(file);
	return retval ? retval : error;
}

#ifdef CONFIG_XMFS_FS_URMA
static ssize_t xmfs_file_write_iter_slave(struct kiocb *iocb,
					  struct iov_iter *from)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct xmfs_inode_info *xmfs_inode = XMFS_I(inode);
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	struct xmfs_write_work *ww;
	unsigned long start_index = iocb->ki_pos / PAGE_SIZE;
	unsigned long end_index;
	ssize_t ret;

	ret = generic_write_checks(iocb, from);
	if (ret <= 0)
		return ret;

	end_index = (iov_iter_count(from) + iocb->ki_pos + PAGE_SIZE - 1) /
		    PAGE_SIZE;

	inode_lock(inode);

	ret = generic_perform_write(iocb, from);

	ww = kmalloc(sizeof(*ww), GFP_KERNEL);
	if (!ww) {
		inode_unlock(inode);
		return ret;
	}

	ww->inode = inode;
	ww->index = start_index;
	ww->end_index = end_index;
	ww->size = inode->i_size;
	ihold(inode);
	INIT_WORK(&ww->work, xmfs_write_worker);
	if (xmfs_inode->write_wq)
		queue_work(xmfs_inode->write_wq, &ww->work);
	else
		queue_work(sbi->prefetch_wq, &ww->work);

	inode_unlock(inode);

	return ret;
}

static ssize_t xmfs_file_write_ubuf_slave(struct kiocb *iocb,
					  struct iov_iter *from)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	struct xmfs_rw_msg *grant;
	unsigned long start_index = iocb->ki_pos / PAGE_SIZE;
	unsigned long end_index;
	unsigned long page_num;
	unsigned long pages_remaining;
	unsigned long logical_page_cursor;
	loff_t total_size;
	size_t total_bytes;
	size_t data_byte_cursor = 0;
	bool locked = false;
	int err;
	ssize_t ret;

	ret = generic_write_checks(iocb, from);
	if (ret <= 0)
		return ret;

	end_index = (iov_iter_count(from) + iocb->ki_pos + PAGE_SIZE - 1) /
		    PAGE_SIZE;
	page_num = end_index - start_index;
	pages_remaining = page_num;
	logical_page_cursor = start_index;
	total_size = iocb->ki_pos + iov_iter_count(from);
	total_bytes = iov_iter_count(from);

	/*
	 * A single grant covers at most XMFS_MAX_DATA_EXTENTS data trunks;
	 * loop requesting further batches until [start_index, end_index) is
	 * fully covered. See design/phase1/alloc_noncontig.md §3.4/§3.6.
	 */
	while (pages_remaining > 0) {
		struct xmfs_rw_msg req = {};
		struct xmfs_grant_wait gw;
		unsigned long batch_start;
		size_t batch_bytes;
		size_t extent_byte_cursor = 0;
		size_t write_lens[XMFS_MAX_DATA_EXTENTS] = {};
		unsigned int e, p;
		void __user *ubuf;

		req.ops = XMFS_UPDATE;
		req.i_ino = inode->i_ino;
		req.data_pages = pages_remaining;
		req.log_entries = 1;
		req.size = total_size;
		req.type = MSG_RW_REQUEST;
		req.slave_id = sbi->id;
		req.spill = xmfs_should_spill(sbi, pages_remaining);
		req.request_id = xmfs_next_request_id(sbi);

		err = xmfs_prep_slave_update_extents(sbi, &req);
		if (err) {
			if (!locked)
				return err;
			ret = data_byte_cursor ? (ssize_t)data_byte_cursor :
						 err;
			break;
		}
		req.local_free_pages = xmfs_local_free_pages(sbi);

		/*
		 * Local pages are already reserved. Host is told only after
		 * the bytes are stored, by the commit below.
		 */
		if (req.extent_count) {
			memset(&gw.grant, 0, sizeof(gw.grant));
			gw.grant.type = MSG_RW_GRANT;
			gw.grant.extent_count = req.extent_count;
			gw.grant.allocated_pages = req.allocated_pages;
			gw.grant.remaining_pages = req.remaining_pages;
			gw.grant.target_node = sbi->id;
			memcpy(gw.grant.extents, req.extents,
			       sizeof(gw.grant.extents));
			grant = &gw.grant;
		} else if (!sbi->id) {
			xmfs_host_handle_urma_request(sbi, 0, &req, &gw.grant);
			grant = &gw.grant;
			if (grant->type != MSG_RW_ERROR && !grant->extent_count)
				err = xmfs_finish_data_grant(sbi, &req, grant);
		} else {
			init_completion(&gw.done);
			xa_store(&sbi->urma_cfg.grant_waits, req.request_id, &gw,
				 GFP_KERNEL);
			err = xmfs_send_request(sbi, &req, &gw, 0);
			if (err) {
				if (!locked)
					return err;
				ret = data_byte_cursor ? (ssize_t)data_byte_cursor :
							 err;
				break;
			}
			grant = &gw.grant;
			if (grant->type != MSG_RW_ERROR && !grant->extent_count)
				err = xmfs_finish_data_grant(sbi, &req, grant);
		}
		if (grant->type == MSG_RW_ERROR || err) {
			if (!locked)
				return err ? err : -ENOSPC;
			ret = data_byte_cursor ? (ssize_t)data_byte_cursor :
						 -ENOSPC;
			break;
		}

		if (!locked) {
			inode_lock(inode);
			locked = true;
		}

		batch_start = logical_page_cursor;
		batch_bytes = (size_t)grant->allocated_pages * PAGE_SIZE -
			      (size_t)(iocb->ki_pos +
				       (loff_t)data_byte_cursor -
				       (loff_t)logical_page_cursor * PAGE_SIZE);
		if (batch_bytes > total_bytes - data_byte_cursor)
			batch_bytes = total_bytes - data_byte_cursor;

		for (e = 0; e < grant->extent_count; e++) {
			size_t write_len = (size_t)grant->extents[e].pages *
					    PAGE_SIZE;

			if (write_len > batch_bytes - extent_byte_cursor)
				write_len = batch_bytes - extent_byte_cursor;
			write_lens[e] = write_len;

			for (p = 0; p < grant->extents[e].pages; p++) {
				unsigned long packed = xmfs_pack_addr(
					grant->extents[e].node_id,
					grant->extents[e].addr +
					(unsigned long)p * PAGE_SIZE);
				void *old = xa_store(&(XMFS_I(inode)->shared_pages),
							    logical_page_cursor + p,
							    (void *)packed, GFP_KERNEL);

				if (!xa_err(old)) {
					xmfs_note_local_page(inode,
							     logical_page_cursor + p,
							     packed);
					xmfs_mark_page_dead(sbi, (unsigned long)old);
					xmfs_mark_page_live(sbi, packed);
				}
			}
			logical_page_cursor += grant->extents[e].pages;
			extent_byte_cursor += write_len;
		}

		if (!grant->allocated_pages) {
			ret = data_byte_cursor ? (ssize_t)data_byte_cursor :
						 -ENOSPC;
			break;
		}

		ubuf = from->ubuf + data_byte_cursor;
		err = xmfs_urma_write_ubuf_extents(sbi, ubuf, grant->extents,
						 write_lens, grant->extent_count);
		if (err) {
			ret = data_byte_cursor ? (ssize_t)data_byte_cursor :
						 err;
			break;
		}

		err = xmfs_slave_commit_grant(sbi, inode, grant, NULL, write_lens,
					      batch_start, total_size);
		if (err) {
			ret = data_byte_cursor ? (ssize_t)data_byte_cursor :
						 err;
			break;
		}

		data_byte_cursor += batch_bytes;
		pages_remaining = grant->remaining_pages;
	}

	if (!locked)
		return (ssize_t)data_byte_cursor;

	if (data_byte_cursor > 0) {
		iocb->ki_pos += data_byte_cursor;
		if (i_size_read(inode) < iocb->ki_pos)
			i_size_write(inode, iocb->ki_pos);
		ret = (ssize_t)data_byte_cursor;
	}
	inode_unlock(inode);

	return ret;
}
#endif

static loff_t xmfs_seek_block(struct file *file, loff_t offset, int whence)
{
	struct inode *inode = file->f_mapping->host;
	struct xmfs_inode_info *xmfs_inode = XMFS_I(inode);
	loff_t maxbytes = inode->i_sb->s_maxbytes;
	pgoff_t pgofs;
	loff_t data_ofs = offset;
	loff_t isize;

	inode_lock_shared(inode);

	isize = i_size_read(inode);

	if (offset >= isize) {
		inode_unlock_shared(inode);
		return -ENXIO;
	}

	pgofs = (pgoff_t)(offset >> PAGE_SHIFT);
	unsigned long i;
	void *ptr;

	if (whence == SEEK_DATA) {
		bool found = false;

		xa_for_each_start(&xmfs_inode->shared_pages, i, ptr, pgofs) {
			if (i == pgofs)
				data_ofs = offset;
			else
				data_ofs = (loff_t)i << PAGE_SHIFT;
			found = true;
			break;
		}
		if (!found) {
			inode_unlock_shared(inode);
			return -ENXIO;
		}
	} else if (whence == SEEK_HOLE) {
		unsigned long expected = pgofs;
		bool in_hole = true;

		xa_for_each_start(&xmfs_inode->shared_pages, i, ptr, pgofs) {
			if (i > expected)
				break;
			in_hole = false;
			expected++;
		}
		if (in_hole)
			data_ofs = offset;
		else
			data_ofs = (loff_t)expected << PAGE_SHIFT;
		if (data_ofs > isize)
			data_ofs = isize;
	} else {
		inode_unlock_shared(inode);
		return -EINVAL;
	}
	inode_unlock_shared(inode);
	return vfs_setpos(file, data_ofs, maxbytes);
}

static loff_t xmfs_file_llseek(struct file *file, loff_t offset, int whence)
{
	loff_t size = i_size_read(file->f_mapping->host);

	switch (whence) {
	case SEEK_END:
	case SEEK_CUR:
	case SEEK_SET:
		return generic_file_llseek(file, offset, whence);
	case SEEK_DATA:
	case SEEK_HOLE:
		if (offset < 0 || offset >= size)
			return -ENXIO;
		return xmfs_seek_block(file, offset, whence);
	}

	return -EINVAL;
}

/*
 * Fill a locked folio for a shared mapping. An uptodate folio already
 * holds write() or mmap data that close-to-open has not published yet;
 * reloading the pool (or zeroing) would wipe the WAL index.
 */
static int xmfs_fault_fill_folio(struct xmfs_sb_info *sbi,
				 struct xmfs_inode_info *xmfs_inode,
				 struct folio *folio, pgoff_t index)
{
	unsigned long mapped_offset;
	void *kaddr;
	int err = 0;

	if (folio_test_uptodate(folio))
		return 0;

	kaddr = kmap_local_page(folio_file_page(folio, index));
	mapped_offset =
		(unsigned long)xa_load(&xmfs_inode->shared_pages, index);
	if (mapped_offset)
		err = get_data_and_copy(sbi, mapped_offset, kaddr, PAGE_SIZE,
					NULL, 0);
	else
		memset(kaddr, 0, PAGE_SIZE);
	kunmap_local(kaddr);
	if (!err)
		folio_mark_uptodate(folio);
	return err;
}

static vm_fault_t xmfs_fault(struct vm_fault *vmf)
{
	struct inode *inode = file_inode(vmf->vma->vm_file);
	struct xmfs_inode_info *xmfs_inode = XMFS_I(inode);
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	vm_fault_t ret = 0;
	unsigned long offset = vmf->pgoff << PAGE_SHIFT;
	pgoff_t index = vmf->pgoff;
	int err;

	if (offset >= i_size_read(inode))
		return VM_FAULT_SIGBUS;

	filemap_invalidate_lock_shared(inode->i_mapping);

	struct folio *folio = __filemap_get_folio(inode->i_mapping, index,
						  FGP_CREAT | FGP_FOR_MMAP,
						  vmf->gfp_mask);
	if (IS_ERR(folio)) {
		filemap_invalidate_unlock_shared(inode->i_mapping);
		return vmf_error(PTR_ERR(folio));
	}

	folio_lock(folio);

	err = xmfs_fault_fill_folio(sbi, xmfs_inode, folio, index);
	if (unlikely(err)) {
		folio_unlock(folio);
		folio_put(folio);
		filemap_invalidate_unlock_shared(inode->i_mapping);
		return VM_FAULT_SIGBUS;
	}

	vmf->page = folio_file_page(folio, index);
	filemap_invalidate_unlock_shared(inode->i_mapping);
	ret |= VM_FAULT_LOCKED;
	return ret;
}

static vm_fault_t xmfs_slave_fault(struct vm_fault *vmf)
{
	struct inode *inode = file_inode(vmf->vma->vm_file);
	struct xmfs_inode_info *xmfs_inode = XMFS_I(inode);
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	vm_fault_t ret = 0;
	unsigned long offset = vmf->pgoff << PAGE_SHIFT;
	pgoff_t index = vmf->pgoff;
	struct page_freq *page_freq;
	int err;

	if (offset >= i_size_read(inode)) {
		xmfs_info(sbi->sb, "offset is larger than size");
		return VM_FAULT_SIGBUS;
	}
	if (!sbi->always_hot) {
		page_freq = (struct page_freq *)xa_load(&xmfs_inode->page_freq,
							index);
		if (!page_freq) {
			page_freq =
				kzalloc(sizeof(struct page_freq), GFP_KERNEL);
			if (!page_freq) {
				xmfs_info(sbi->sb, "fault page freq no");
				return VM_FAULT_SIGBUS;
			}
			void *store_ret = xa_store(&xmfs_inode->page_freq,
						   index, (void *)page_freq,
						   GFP_KERNEL);
			if (xa_err(store_ret)) {
				kfree(page_freq);
				xmfs_error(sbi->sb,
					   "cannot store shared pages for page %lu",
					   index);
			}
		}
		page_freq->in_cache = true;
		page_freq->never_in_cache = false;
	}
	filemap_invalidate_lock_shared(inode->i_mapping);
	struct folio *folio = __filemap_get_folio(inode->i_mapping, index,
						  FGP_CREAT | FGP_FOR_MMAP,
						  vmf->gfp_mask);
	if (IS_ERR(folio)) {
		filemap_invalidate_unlock_shared(inode->i_mapping);
		xmfs_info(sbi->sb, "fault oom %ld %d", PTR_ERR(folio),
			  vmf_error(PTR_ERR(folio)));
		return vmf_error(PTR_ERR(folio));
	}
	folio_lock(folio);

	err = xmfs_fault_fill_folio(sbi, xmfs_inode, folio, index);
	if (unlikely(err))
		xmfs_error(sbi->sb,
			   "hardware memory error when reading data during slave page fault");

	vmf->page = folio_file_page(folio, index);
	filemap_invalidate_unlock_shared(inode->i_mapping);
	if (!sbi->always_hot)
		page_freq->already_in_cache = true;

	ret |= VM_FAULT_LOCKED;
	return ret;
}

static vm_fault_t xmfs_map_pages(struct vm_fault *vmf, pgoff_t start_pgoff,
				 pgoff_t end_pgoff)
{
	vm_fault_t ret = filemap_map_pages(vmf, start_pgoff, end_pgoff);
	return ret;
}

static vm_fault_t xmfs_mkwrite(struct vm_fault *vmf)
{
	vm_fault_t ret = filemap_page_mkwrite(vmf);
	return ret;
}

static const struct vm_operations_struct xmfs_file_vm_ops = {
	.fault		= xmfs_fault,
	.map_pages	= xmfs_map_pages,
	.page_mkwrite	= xmfs_mkwrite,
};

static const struct vm_operations_struct xmfs_slave_file_vm_ops = {
	.fault		= xmfs_slave_fault,
	.map_pages	= xmfs_map_pages,
	.page_mkwrite	= xmfs_mkwrite,
};

static int xmfs_file_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct xmfs_sb_info *sbi = XMFS_SB(file_inode(file)->i_sb);

	file_accessed(file);
	if (sbi->id)
		vma->vm_ops = &xmfs_slave_file_vm_ops;
	else
		vma->vm_ops = &xmfs_file_vm_ops;

	return 0;
}

static int xmfs_request_update_grant(struct xmfs_sb_info *sbi,
				     struct inode *inode,
				     unsigned long data_pages,
				     struct xmfs_rw_msg *grant)
{
	struct xmfs_rw_msg req = {};
	struct xmfs_grant_wait gw;
	int err = 0;

	req.ops = XMFS_UPDATE;
	req.i_ino = inode->i_ino;
	req.data_pages = data_pages;
	req.log_entries = 1;
	req.size = i_size_read(inode);
	req.type = MSG_RW_REQUEST;
	req.slave_id = sbi->id;
	req.spill = xmfs_should_spill(sbi, data_pages);
	req.request_id = xmfs_next_request_id(sbi);
	memset(grant, 0, sizeof(*grant));

	err = xmfs_prep_slave_update_extents(sbi, &req);
	if (err)
		return err;
	req.local_free_pages = xmfs_local_free_pages(sbi);

	/*
	 * Local pages are already reserved. The caller stores the bytes
	 * and then commits the log. Asking Host now would only publish an
	 * empty slot.
	 */
	if (req.extent_count) {
		grant->type = MSG_RW_GRANT;
		grant->extent_count = req.extent_count;
		grant->allocated_pages = req.allocated_pages;
		grant->remaining_pages = req.remaining_pages;
		grant->target_node = sbi->id;
		memcpy(grant->extents, req.extents, sizeof(grant->extents));
		return 0;
	}

	if (!sbi->id) {
		xmfs_host_handle_urma_request(sbi, 0, &req, grant);
		if (grant->type != MSG_RW_ERROR && !grant->extent_count)
			err = xmfs_finish_data_grant(sbi, &req, grant);
	} else {
		init_completion(&gw.done);
		xa_store(&sbi->urma_cfg.grant_waits, req.request_id, &gw,
			 GFP_KERNEL);
		err = xmfs_send_request(sbi, &req, &gw, 0);
		if (err)
			return err;
		*grant = gw.grant;
		if (grant->type != MSG_RW_ERROR && !grant->extent_count)
			err = xmfs_finish_data_grant(sbi, &req, grant);
	}
	if (grant->type == MSG_RW_ERROR || err)
		return err ? err : -ENOSPC;
	if (!grant->extent_count)
		return -ENOSPC;
	return 0;
}

static int xmfs_publish_run(struct inode *inode, struct folio **folios,
			    unsigned int nr_folios);

/*
 * Single page publish, used when reclaim calls ->writepage directly. Reclaim
 * is the only caller left once ->writepages exists, and it hands us one page
 * at a time, so a one page grant is all we can do here. This is the safety
 * net for "dirty page about to be reclaimed", see close_to_open.md §5.6.
 */
static int xmfs_publish_writepage(struct page *page,
				  struct writeback_control *wbc)
{
	struct folio *folio = page_folio(page);
	struct inode *inode = folio->mapping->host;
	int err;

	if (!(inode->i_sb->s_flags & SB_ACTIVE)) {
		folio_unlock(folio);
		return 0;
	}

	err = xmfs_publish_run(inode, &folio, 1);
	if (err)
		folio_redirty_for_writepage(wbc, folio);
	folio_unlock(folio);
	return err;
}

static int xmfs_slave_writepage(struct page *page,
				struct writeback_control *wbc)
{
	struct address_space *mapping = page->mapping;
	struct inode *inode = mapping->host;
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	struct xmfs_inode_info *xmfs_inode = XMFS_I(inode);
	struct xmfs_rw_msg grant = {};
	unsigned long mapped_offset;
	void *old_ret;
	char *kaddr;
	int err;

	if (!(inode->i_sb->s_flags & SB_ACTIVE)) {
		unlock_page(page);
		return 0;
	}

	err = xmfs_request_update_grant(sbi, inode, 1, &grant);
	if (err) {
		if (!(inode->i_sb->s_flags & SB_ACTIVE)) {
			unlock_page(page);
			return 0;
		}
		redirty_page_for_writepage(wbc, page);
		unlock_page(page);
		return err;
	}

	mapped_offset = xmfs_pack_addr(grant.extents[0].node_id,
				       grant.extents[0].addr);
	kaddr = kmap_local_page(page);
	xmfs_data_write(sbi, mapped_offset, kaddr, PAGE_SIZE);
	kunmap_local(kaddr);

	err = xmfs_publish_commit_logs(inode, &grant, page->index,
				       i_size_read(inode));
	if (err) {
		redirty_page_for_writepage(wbc, page);
		unlock_page(page);
		return err;
	}

	old_ret = xa_store(&xmfs_inode->shared_pages, page->index,
			   (void *)mapped_offset, GFP_KERNEL);
	if (xa_err(old_ret))
		xmfs_error(sbi->sb,
			   "slave writepage cannot store shared pages for page %ld",
			   page->index);
	else {
		xmfs_note_local_page(inode, page->index, mapped_offset);
		xmfs_mark_page_dead(sbi, (unsigned long)old_ret);
		xmfs_mark_page_live(sbi, mapped_offset);
	}
	unlock_page(page);
	return 0;
}

static int xmfs_writepage(struct page *page, struct writeback_control *wbc)
{
	struct address_space *mapping = page->mapping;
	struct inode *inode = mapping->host;
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	struct xmfs_rw_msg grant = {};
	struct xmfs_log xm_log = {};
	unsigned long data_offset;
	unsigned long xmlt_addr;
	void *old_ret;
	char *kaddr;
	int err;

	if (!xmfs_remote_writer(sbi)) {
		unlock_page(page);
		return -EOPNOTSUPP;
	}

	/*
	 * Close-to-open publishes through the same path on host and slave.
	 * xmfs_slave_writepage is only the non-CTO slave fallback, and it
	 * needs a URMA grant.
	 */
	if (xmfs_cto_enabled(sbi) && !XMFS_I(inode)->fallocate)
		return xmfs_publish_writepage(page, wbc);

	if (sbi->id != 0)
		return xmfs_slave_writepage(page, wbc);

	if (inode_is_locked(inode)) {
		redirty_page_for_writepage(wbc, page);
		unlock_page(page);
		return 0;
	}
	if (!inode || !XMFS_I(inode) || !sbi->kaddr) {
		xmfs_info(sbi->sb, "no inode now for write page");
		unlock_page(page);
		return -EINVAL;
	}
	if (XMFS_I(inode)->die) {
		xmfs_info(sbi->sb,
			  "inode logs have been interrupted before writepage");
		unlock_page(page);
		return -EINVAL;
	}
	if (XMFS_I(inode)->fallocate &&
	    page->index > XMFS_I(inode)->data_size / PAGE_SIZE) {
		xmfs_error(sbi->sb,
			   "writepage do not support write more than fallocate size");
		unlock_page(page);
		return -EOPNOTSUPP;
	}

	if (XMFS_I(inode)->fallocate) {
		data_offset =
			xmfs_get_data_offset_fallocate(inode, sbi, page);
	} else {
		err = xmfs_request_update_grant(sbi, inode, 1, &grant);
		if (err) {
			redirty_page_for_writepage(wbc, page);
			unlock_page(page);
			return err;
		}
		data_offset = xmfs_pack_addr(grant.extents[0].node_id,
					     grant.extents[0].addr);
		kaddr = kmap_local_page(page);
		xmfs_data_write(sbi, data_offset, kaddr, PAGE_SIZE);
		kunmap_local(kaddr);
	}

	xm_log.index = page->index;
	xm_log.end_index = xm_log.index + 1;
	xm_log.ops = XMFS_UPDATE;
	xm_log.i_ino = inode->i_ino;
	xm_log.p_ino = 0;
	xm_log.size = min_t(loff_t, i_size_read(inode),
			    (loff_t)(page->index + 1) * PAGE_SIZE);
	xm_log.offset = xm_log.index * PAGE_SIZE;
	xm_log.writer_id = sbi->id;
	xm_log.data_offset = data_offset;
	xm_log.version = grant.version;

	old_ret = xa_store(&(XMFS_I(inode)->shared_pages), page->index,
			   (void *)data_offset, GFP_KERNEL);
	if (xa_err(old_ret))
		xmfs_error(sbi->sb, "wb cannot store shared pages for page %ld",
			   page->index);
	else
		xmfs_note_local_page(inode, page->index, data_offset);
	xmfs_mark_page_dead(sbi, (unsigned long)old_ret);
	xmfs_mark_page_live(sbi, data_offset);

	if (XMFS_I(inode)->fallocate) {
		xmlt_addr = xmfs_add_log_v3(&xm_log, sbi, 0, inode->i_ino,
					    true);
		if ((long)xmlt_addr < 0) {
			xmfs_info(sbi->sb, "writepage wrong");
			XMFS_I(inode)->die = true;
			unlock_page(page);
			return -EINVAL;
		}
	} else if (xmfs_publish_commit_logs(inode, &grant, page->index,
					   xm_log.size)) {
		xmfs_info(sbi->sb, "writepage wrong");
		unlock_page(page);
		return -EINVAL;
	}
	unlock_page(page);
	return 0;
}

/*
 * Close-to-open publish (design/phase3/close_to_open.md §5.2).
 *
 * One outer loop only: each grant has a size cap (XMFS_MAX_DATA_EXTENTS),
 * so we request, write that batch's data + logs, then ask again until the
 * contiguous dirty run is done. Same shape as xmfs_write_worker().
 */
static int xmfs_publish_commit_logs(struct inode *inode,
				    struct xmfs_rw_msg *grant,
				    unsigned long start_index, loff_t size)
{
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	struct xmfs_rw_msg req = {}, reply = {};
	struct xmfs_grant_wait gw;
	int err = 0;

	if (!grant->extent_count)
		return 0;

	XMFS_I(inode)->pending_size = size;
	XMFS_I(inode)->size_pending = true;

	req.ops = XMFS_UPDATE;
	req.commit = 1;
	req.file_index = start_index;
	req.i_ino = inode->i_ino;
	req.size = size;
	req.extent_count = grant->extent_count;
	req.allocated_pages = grant->allocated_pages;
	req.remaining_pages = grant->remaining_pages;
	req.log_entries = grant->extent_count;
	req.slave_id = sbi->id;
	req.type = MSG_RW_REQUEST;
	req.request_id = xmfs_next_request_id(sbi);
	memcpy(req.extents, grant->extents, sizeof(req.extents));

	if (!sbi->id) {
		xmfs_host_handle_urma_request(sbi, 0, &req, &reply);
	} else if (sbi->mode == XMFS_SHARED_MEM_MODE) {
		/*
		 * Bytes are already in the extents. Host publishes the log
		 * on its own; this call returns once the request is queued.
		 */
		err = xmfs_mbox_post_commit(sbi, &req);
		if (err)
			XMFS_I(inode)->die = true;
		return err;
	}
	if (sbi->id) {
		init_completion(&gw.done);
		xa_store(&sbi->urma_cfg.grant_waits, req.request_id, &gw,
			 GFP_KERNEL);
		err = xmfs_send_request(sbi, &req, &gw, 0);
		if (err) {
			XMFS_I(inode)->die = true;
			return err;
		}
		reply = gw.grant;
	}
	if (reply.type == MSG_RW_ERROR) {
		XMFS_I(inode)->die = true;
		return -EIO;
	}
	grant->version = reply.version;
	grant->log_trunk_addr = reply.log_trunk_addr;
	grant->log_slot_start = reply.log_slot_start;
	grant->log_slot_count = reply.log_slot_count;
	return 0;
}

/*
 * Folios in [folios, folios+nr_folios) are contiguous and already claimed
 * (writeback bit set). Loop on grant only.
 */
static int xmfs_publish_run(struct inode *inode, struct folio **folios,
			    unsigned int nr_folios)
{
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	struct xmfs_inode_info *xmfs_inode = XMFS_I(inode);
	unsigned long pages_remaining = 0;
	unsigned long folio_i = 0;
	loff_t size = i_size_read(inode);
	unsigned int f;
	int err;

	for (f = 0; f < nr_folios; f++)
		pages_remaining += folio_nr_pages(folios[f]);

	/*
	 * Order-0 only (same as write_worker): one folio == one page, so
	 * folio_i advances in lockstep with allocated_pages.
	 */
	while (pages_remaining > 0) {
		struct xmfs_rw_msg grant = {};
		unsigned long batch_start = folio_index(folios[folio_i]);
		unsigned int nr_pages, p, extent_cursor = 0;
		unsigned int page_in_extent = 0;
		unsigned int ec, pin, pp;

		err = xmfs_request_update_grant(sbi, inode, pages_remaining,
						&grant);
		if (err)
			return err;
		nr_pages = grant.allocated_pages;
		if (!nr_pages || nr_pages > pages_remaining)
			return nr_pages ? -EIO : -ENOSPC;

#ifdef CONFIG_XMFS_FS_URMA
		if (sbi->mode == XMFS_URMA_MODE) {
			size_t write_lens[XMFS_MAX_DATA_EXTENTS] = {};
			u32 *slots;
			void *buf;
			unsigned int e;

			slots = vzalloc(sizeof(*slots) * nr_pages);
			if (!slots)
				return -ENOMEM;
			buf = urma_pool_acquire_nslots(&sbi->urma_cfg.pool,
						       nr_pages, slots);
			if (!buf) {
				vfree(slots);
				return -ENOMEM;
			}

			for (p = 0; p < nr_pages; p++, folio_i++) {
				struct folio *folio = folios[folio_i];
				unsigned long addr;
				char *kaddr;
				void *old;

				while (extent_cursor < grant.extent_count &&
				       page_in_extent >=
					grant.extents[extent_cursor].pages) {
					extent_cursor++;
					page_in_extent = 0;
				}
				if (extent_cursor >= grant.extent_count) {
					urma_pool_release_nslots(
						&sbi->urma_cfg.pool, nr_pages,
						slots);
					vfree(slots);
					return -EIO;
				}
				addr = xmfs_pack_addr(
					grant.extents[extent_cursor].node_id,
					grant.extents[extent_cursor].addr +
					(unsigned long)page_in_extent *
						PAGE_SIZE);
				page_in_extent++;

				kaddr = kmap_local_page(folio_page(folio, 0));
				memcpy(buf + (size_t)p * PAGE_SIZE, kaddr,
				       PAGE_SIZE);
				kunmap_local(kaddr);

				old = xa_store(&xmfs_inode->shared_pages,
					       batch_start + p, (void *)addr,
					       GFP_KERNEL);
				if (!xa_err(old)) {
					xmfs_note_local_page(inode, batch_start + p,
							     addr);
					xmfs_mark_page_dead(sbi,
							    (unsigned long)old);
					xmfs_mark_page_live(sbi, addr);
					xmfs_maybe_seal_trunk(
						sbi, addr,
						grant.version + extent_cursor);
				}
			}
			for (e = 0; e < grant.extent_count; e++)
				write_lens[e] =
					(size_t)grant.extents[e].pages *
					PAGE_SIZE;

			if (sbi->id)
				err = xmfs_slave_commit_grant(sbi, inode,
							      &grant, buf,
							      write_lens,
							      batch_start,
							      size);
			else {
				err = xmfs_urma_write_buf_extents(
					sbi, buf, grant.extents, write_lens,
					grant.extent_count);
				if (!err)
					err = xmfs_publish_commit_logs(
						inode, &grant, batch_start,
						size);
			}
			urma_pool_release_nslots(&sbi->urma_cfg.pool, nr_pages,
						 slots);
			vfree(slots);
			if (err)
				return err;
			pages_remaining -= nr_pages;
			continue;
		}
#endif
		/* Shared-mem / LD-ST: copy each page straight into the pool. */
		for (p = 0; p < nr_pages; p++, folio_i++) {
			struct folio *folio = folios[folio_i];
			unsigned long addr;
			char *kaddr;
			void *old;

			while (extent_cursor < grant.extent_count &&
			       page_in_extent >=
				       grant.extents[extent_cursor].pages) {
				extent_cursor++;
				page_in_extent = 0;
			}
			if (extent_cursor >= grant.extent_count)
				return -EIO;
			addr = xmfs_pack_addr(
				grant.extents[extent_cursor].node_id,
				grant.extents[extent_cursor].addr +
					(unsigned long)page_in_extent *
						PAGE_SIZE);
			page_in_extent++;

			kaddr = kmap_local_page(folio_page(folio, 0));
			xmfs_data_write(sbi, addr, kaddr, PAGE_SIZE);
			kunmap_local(kaddr);

			old = xa_store(&xmfs_inode->shared_pages,
				       batch_start + p, (void *)addr,
				       GFP_KERNEL);
			if (!xa_err(old)) {
				xmfs_note_local_page(inode, batch_start + p, addr);
				xmfs_mark_page_dead(sbi, (unsigned long)old);
				xmfs_mark_page_live(sbi, addr);
				xmfs_maybe_seal_trunk(
					sbi, addr,
					grant.version + extent_cursor);
			}
		}
		err = xmfs_publish_commit_logs(inode, &grant, batch_start,
					       size);
		if (err)
			return err;
		ec = 0;
		pin = 0;
		for (pp = 0; pp < nr_pages; pp++) {
			unsigned long seal_addr;

			while (ec < grant.extent_count &&
			       pin >= grant.extents[ec].pages) {
				ec++;
				pin = 0;
			}
			if (ec >= grant.extent_count)
				break;
			seal_addr = xmfs_pack_addr(
				grant.extents[ec].node_id,
				grant.extents[ec].addr +
					(unsigned long)pin * PAGE_SIZE);
			xmfs_maybe_seal_trunk(sbi, seal_addr,
					      grant.version + ec);
			pin++;
		}
		pages_remaining -= nr_pages;
	}
	return 0;
}

static bool xmfs_publish_claim_folio(struct folio *folio,
				     struct address_space *mapping)
{
	folio_lock(folio);
	if (folio->mapping != mapping || !folio_test_dirty(folio))
		goto out_unlock;
	if (folio_test_writeback(folio)) {
		folio_unlock(folio);
		folio_wait_writeback(folio);
		folio_lock(folio);
		if (folio->mapping != mapping || !folio_test_dirty(folio))
			goto out_unlock;
	}
	if (!folio_clear_dirty_for_io(folio))
		goto out_unlock;
	folio_start_writeback(folio);
	folio_unlock(folio);
	return true;
out_unlock:
	folio_unlock(folio);
	return false;
}

static void xmfs_publish_end_folios(struct folio **folios, unsigned int nr,
				    int err)
{
	unsigned int i;

	for (i = 0; i < nr; i++) {
		if (err) {
			folio_lock(folios[i]);
			if (folios[i]->mapping)
				filemap_dirty_folio(folios[i]->mapping,
						    folios[i]);
			folio_unlock(folios[i]);
		}
		folio_end_writeback(folios[i]);
	}
}

/*
 * Contiguous claimed folios share one grant loop. A gap starts a new
 * run (cannot pack discontinuous indexes into one UPDATE range).
 */
static int xmfs_publish_folios(struct inode *inode, struct folio **folios,
			       unsigned int nr)
{
	unsigned int i = 0;
	int err = 0;

	while (i < nr) {
		unsigned int first = i;
		pgoff_t next = folio_index(folios[i]) +
			       folio_nr_pages(folios[i]);
		int ret;

		i++;
		while (i < nr && folio_index(folios[i]) == next) {
			next += folio_nr_pages(folios[i]);
			i++;
		}
		ret = xmfs_publish_run(inode, folios + first, i - first);
		xmfs_publish_end_folios(folios + first, i - first, ret);
		if (ret && !err)
			err = ret;
	}
	return err;
}

/*
 * Gather every dirty folio in [index, end] into one array, claim them,
 * then publish. filemap_get_folios_tag() only returns PAGEVEC_SIZE at a
 * time, so we have to drain it ourselves; publishing inside that loop
 * would slice a sequential write into many tiny grants.
 */
static int xmfs_collect_dirty_folios(struct address_space *mapping,
				     pgoff_t index, pgoff_t end,
				     struct folio ***out, unsigned int *out_nr)
{
	struct folio_batch fbatch;
	struct folio **folios = NULL;
	unsigned int nr = 0, cap = 0;
	int err = 0;

	folio_batch_init(&fbatch);
	while (index <= end &&
	       filemap_get_folios_tag(mapping, &index, end,
				      PAGECACHE_TAG_DIRTY, &fbatch)) {
		unsigned int n = folio_batch_count(&fbatch);
		unsigned int i;

		if (nr + n > cap) {
			unsigned int ncap = max(cap * 2, nr + n);
			struct folio **nf;

			ncap = max(ncap, 64U);
			nf = kvcalloc(ncap, sizeof(*nf), GFP_KERNEL);
			if (!nf) {
				err = -ENOMEM;
				folio_batch_release(&fbatch);
				break;
			}
			if (folios) {
				memcpy(nf, folios, nr * sizeof(*nf));
				kvfree(folios);
			}
			folios = nf;
			cap = ncap;
		}
		for (i = 0; i < n; i++) {
			folio_get(fbatch.folios[i]);
			folios[nr++] = fbatch.folios[i];
		}
		folio_batch_release(&fbatch);
	}
	if (err) {
		while (nr)
			folio_put(folios[--nr]);
		kvfree(folios);
		return err;
	}
	*out = folios;
	*out_nr = nr;
	return 0;
}

static int xmfs_writepage_cb(struct folio *folio,
			     struct writeback_control *wbc, void *data)
{
	return xmfs_writepage(&folio->page, wbc);
}

static int xmfs_writepages(struct address_space *mapping,
			   struct writeback_control *wbc)
{
	struct inode *inode = mapping->host;
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	struct folio **folios = NULL;
	struct folio **ready = NULL;
	unsigned int nr = 0, nr_ready = 0, i;
	pgoff_t index, end;
	int err = 0;

	if (!xmfs_remote_writer(sbi))
		return -EOPNOTSUPP;

	if (!xmfs_cto_enabled(sbi))
		return write_cache_pages(mapping, wbc, xmfs_writepage_cb, NULL);

	/* The fallocate hack places its own pages, see close_to_open.md §1. */
	if (XMFS_I(inode)->fallocate)
		return 0;
	if (!mapping_tagged(mapping, PAGECACHE_TAG_DIRTY))
		return 0;
	if (!(inode->i_sb->s_flags & SB_ACTIVE))
		return 0;
	if (XMFS_I(inode)->die) {
		xmfs_info(sbi->sb,
			  "inode logs have been interrupted before publish");
		return -EINVAL;
	}
	if (wbc->range_cyclic) {
		index = 0;
		end = (pgoff_t)-1;
	} else {
		index = wbc->range_start >> PAGE_SHIFT;
		end = wbc->range_end >> PAGE_SHIFT;
	}
	if (xmfs_quiesce_wait(sbi))
		return -EINTR;

	err = xmfs_collect_dirty_folios(mapping, index, end, &folios, &nr);
	if (err || !nr)
		goto out;

	ready = kvcalloc(nr, sizeof(*ready), GFP_KERNEL);
	if (!ready) {
		err = -ENOMEM;
		goto out_put;
	}
	for (i = 0; i < nr; i++) {
		if (xmfs_publish_claim_folio(folios[i], mapping))
			ready[nr_ready++] = folios[i];
	}
	if (nr_ready)
		err = xmfs_publish_folios(inode, ready, nr_ready);
	kvfree(ready);
out_put:
	for (i = 0; i < nr; i++)
		folio_put(folios[i]);
	kvfree(folios);
out:
	if (err) {
		xmfs_info(inode->i_sb,
			  "posix writepages err %d ino %lu nlink %u",
			  err, inode->i_ino, inode->i_nlink);
		mapping_set_error(mapping, err);
	}
	return err;
}


static int xmfs_release(struct inode *inode, struct file *file)
{
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	int publish_err = 0;

	/*
	 * Full page-cache CTO: close publishes dirty folios via writepages
	 * (grant + pool copy + UPDATE logs).
	 */
	if (xmfs_cto_enabled(sbi) && (file->f_mode & FMODE_WRITE) &&
	    !XMFS_I(inode)->fallocate)
		publish_err = filemap_write_and_wait(inode->i_mapping);
	if (publish_err)
		xmfs_info(inode->i_sb,
			  "posix release err %d ino %lu nlink %u size %lld",
			  publish_err, inode->i_ino, inode->i_nlink,
			  i_size_read(inode));

	if (XMFS_I(inode)->tmp) {
		struct xmfs_log xm_log = { 0 };
		unsigned long xmlt_addr;

		if (inode->__i_nlink > 1)
			xm_log.index = -1;
		else
			xm_log.index = 0;
		xm_log.end_index = -1;
		xm_log.ops = XMFS_DELETE;
		xm_log.data_offset = 0;
		memcpy(xm_log.name, file->f_path.dentry->d_name.name,
		       min(strlen(file->f_path.dentry->d_name.name),
			   255UL));
		xm_log.p_ino = parent_ino(file->f_path.dentry);

		struct xmfs_sb_index *xmsi;

		spin_lock(&sbi->space_lock);
		xmsi = get_xmsi(sbi);
		if (!xmsi) {
			spin_unlock(&sbi->space_lock);
			return -EINVAL;
		}
		int logcount = 1;

		if (logcount + xmsi->used_trunk_count > sbi->max_chunk) {
			sbi->full = true;
			spin_unlock(&sbi->space_lock);
			put_xmsi(sbi, xmsi);
			return -ENOSPC;
		}
		if (XMFS_I(inode)->die) {
			xmfs_info(sbi->sb,
				  "inode logs have been interrupted before close tmpfile");
			spin_unlock(&sbi->space_lock);
			put_xmsi(sbi, xmsi);
			return -EINVAL;
		}
		spin_unlock(&sbi->space_lock);
		put_xmsi(sbi, xmsi);
		xmlt_addr = xmfs_add_log_v3(&xm_log, sbi,
					    min(strlen(file->f_path.dentry->d_name.name),
						255UL),
					    inode->i_ino, true);
		if (xmlt_addr < 0) {
			XMFS_I(inode)->die = true;
			return -EINVAL;
		}
	}
	return publish_err;
}

long xmfs_common_fallocate(struct inode *inode, int mode, loff_t offset,
			   loff_t len)
{
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);

	if (xmfs_quiesce_wait(sbi))
		return -EINTR;
	/* per-FS log: data_size/data_start now in inode_info */
	while (XMFS_I(inode)->fallocate && XMFS_I(inode)->data_size != 0) {
		struct xmfs_log_trunk *xmlt_local =
			get_log_trunk_meta(sbi, XMFS_I(inode)->log_start);

		if (!xmlt_local) {
			xmfs_error(sbi->sb,
				   "hardware memory error when reading xm log trunk during fallocate.");
			break;
		}
		XMFS_I(inode)->fallocate = true;
		/* data_start from inode_info */
		/* data_size from inode_info */
		put_log_trunk(sbi, xmlt_local);
		return 0;
	}
	struct xmfs_sb_index *xmsi = get_xmsi(sbi);

	if (!xmsi)
		return 0;
	long first_slot = -1, slot;
	int ti;
	unsigned long num_trunks =
		(len + sbi->trunk_size - 1) / sbi->trunk_size;
	if (xmsi->used_trunk_count + num_trunks > sbi->max_chunk) {
		xmfs_info(sbi->sb, "fallocate more space %lu %lu than total",
			  (unsigned long)len, num_trunks);
		put_xmsi(sbi, xmsi);
		return -ENOSPC;
	}
	XMFS_I(inode)->fallocate = true;
	for (ti = 0; ti < (int)num_trunks; ti++) {
		slot = xmfs_alloc_and_mark_slot(xmsi, sbi, 'd');
		if (slot < 0) {
			put_xmsi(sbi, xmsi);
			return -ENOSPC;
		}
		if (first_slot < 0)
			first_slot = slot;
	}
	XMFS_I(inode)->data_start =
		sbi->data_area_offset + first_slot * sbi->trunk_size;
	XMFS_I(inode)->data_size = len;
	XMFS_I(inode)->data_start = XMFS_I(inode)->data_start;
	XMFS_I(inode)->data_size = XMFS_I(inode)->data_size;
	xmsi->data_current = sbi->data_area_offset +
			     first_slot * sbi->trunk_size +
			     num_trunks * sbi->trunk_size;
	xmsi->data_count = 0;

	put_xmsi(sbi, xmsi);

	return 0;
}

static long xmfs_file_fallocate(struct file *file, int mode, loff_t offset,
				loff_t len)
{
	if ((mode & FALLOC_FL_KEEP_SIZE) == 0 || offset != 0)
		return -EOPNOTSUPP;

	struct inode *inode = file_inode(file);

	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);

	if (xmfs_quiesce_wait(sbi))
		return -EINTR;
	if (!sbi->debug)
		return -EOPNOTSUPP;

	spin_lock(&sbi->space_lock);
	long err = xmfs_common_fallocate(inode, mode, offset, len);

	spin_unlock(&sbi->space_lock);
	return err;
}

static const struct address_space_operations xmfs_aops = {
	.writepage	= xmfs_writepage,
	.writepages	= xmfs_writepages,
	.write_begin	= xmfs_write_begin,
	.write_end	= xmfs_write_end,
	.dirty_folio	= filemap_dirty_folio,
};

static int xmfs_fsync(struct file *file, loff_t start, loff_t end,
		      int datasync)
{
	int err;

	/*
	 * Close-to-open leaves write() data dirty in the page cache.
	 * SQLite commits with fsync while the fd stays open, so this has
	 * to publish [start, end] through ->writepages. fdatasync uses
	 * the same path: the UPDATE log carries the size.
	 */
	(void)datasync;
	err = file_write_and_wait_range(file, start, end);

	return err;
}

static int xmfs_file_open(struct inode *inode, struct file *file)
{
	/*
	 * io_uring issues the first attempt with IOCB_NOWAIT. Without
	 * these flags that attempt never enters xmfs and always queues
	 * an io-wq worker.
	 */
	file->f_mode |= FMODE_NOWAIT | FMODE_BUF_WASYNC;
	return generic_file_open(inode, file);
}

static const struct file_operations xmfs_file_operations = {
	.open		= xmfs_file_open,
	.release	= xmfs_release,
	.read_iter	= xmfs_file_read_iter,
	.write_iter	= xmfs_file_write_iter,
	.splice_read	= xmfs_file_splice_read,
	.splice_write	= iter_file_splice_write,
	.mmap		= xmfs_file_mmap,
	.fsync		= xmfs_fsync,
	.llseek		= xmfs_file_llseek,
	.fallocate	= xmfs_file_fallocate,
};

static const struct inode_operations xmfs_file_inode_operations = {
	.getattr	= xmfs_getattr,
	.setattr	= xmfs_setattr,
	.listxattr	= xmfs_listxattr,
	.update_time	= xmfs_update_time,
};

void xmfs_init_file_mapping(struct inode *inode)
{
	inode->i_mapping->a_ops = &xmfs_aops;
}

void xmfs_init_file_inode(struct inode *inode)
{
	inode->i_op = &xmfs_file_inode_operations;
	xmfs_init_file_mapping(inode);
	inode->i_fop = &xmfs_file_operations;
}
