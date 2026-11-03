// SPDX-License-Identifier: GPL-2.0-only
/*
 * XMFS: Log Structured Filesystem for UB
 * Copyright (C) 2024. Huawei Technologies Co., Ltd
 *
 * This program can be distributed under the terms of the GNU GPL.
 * See the file COPYING.
 */

#include "xmfs_i.h"

#include <linux/pagemap.h>

static void xmfs_put_link(void *arg)
{
	folio_put(arg);
}

static void xmfs_put_page(void *arg)
{
	put_page(arg);
}

/*
 * The creator keeps the target in its own page cache via page_symlink().
 * The peer instantiates the inode from the inode table, which only has the
 * link's name, so it has to read the second XMFS_SYMLINK log (inline name,
 * or a data page for a long target).
 */
static int xmfs_symlink_copy_target(struct xmfs_sb_info *sbi,
				    const struct xmfs_log *ulog, char *dst,
				    size_t dst_sz, size_t *out_len)
{
	size_t n;
	void *data;

	if (!ulog->end_index) {
		n = strnlen(ulog->name, sizeof(ulog->name));
		if (!n || n >= dst_sz)
			return -EIO;
		memcpy(dst, ulog->name, n);
		dst[n] = '\0';
		*out_len = n;
		return 0;
	}

	n = ulog->index;
	if (!n || n > dst_sz)
		return -EIO;
	data = get_data(sbi, ulog->end_index, n);
	if (IS_ERR_OR_NULL(data))
		return data ? PTR_ERR(data) : -EIO;
	memcpy(dst, data, n);
	put_data(sbi, data);
	if (dst[n - 1] != '\0') {
		if (n == dst_sz)
			return -EIO;
		dst[n] = '\0';
		*out_len = n;
	} else {
		*out_len = strnlen(dst, n);
	}
	return 0;
}

static bool xmfs_symlink_log_is_target(const struct xmfs_log *log,
				       unsigned long ino)
{
	return log->ops == XMFS_SYMLINK && log->i_ino == ino &&
	       (log->index || log->end_index);
}

static int xmfs_symlink_find_log(struct xmfs_sb_info *sbi, unsigned long ino,
				 unsigned long hint, struct xmfs_log *out,
				 unsigned long *addr_out)
{
	struct xmfs_sb_index *xmsi;
	unsigned long trunk_offset;

	if (hint) {
		struct xmfs_log *ulog = get_log(sbi, hint);

		if (ulog && xmfs_symlink_log_is_target(ulog, ino)) {
			*out = *ulog;
			*addr_out = hint;
			put_log(sbi, ulog);
			return 0;
		}
		if (ulog)
			put_log(sbi, ulog);
	}

	xmsi = get_xmsi(sbi);
	if (!xmsi)
		return -EIO;
	trunk_offset = xmsi->log_start;
	put_xmsi(sbi, xmsi);

	down_read(&sbi->chain_rwsem);
	while (trunk_offset) {
		struct xmfs_log_trunk *xmlt;
		unsigned long next, i;

		xmlt = get_log_trunk(sbi, trunk_offset);
		if (!xmlt)
			break;
		next = xmlt->next_trunk;
		for (i = 0; i < xmlt->used && i < MAX_LOG_PER_TRUNK; i++) {
			if (!xmfs_symlink_log_is_target(&xmlt->log[i], ino))
				continue;
			*out = xmlt->log[i];
			*addr_out = trunk_offset +
				    offsetof(struct xmfs_log_trunk, log[0]) +
				    i * sizeof(struct xmfs_log);
			put_log_trunk(sbi, xmlt);
			up_read(&sbi->chain_rwsem);
			return 0;
		}
		put_log_trunk(sbi, xmlt);
		trunk_offset = next;
	}
	up_read(&sbi->chain_rwsem);
	return -ENOENT;
}

int xmfs_symlink_read_target(struct inode *inode, char *dst, size_t dst_sz,
			     size_t *out_len)
{
	struct xmfs_sb_info *sbi = XMFS_SB(inode->i_sb);
	struct xmfs_log ulog;
	unsigned long addr = 0;
	int err;

	err = xmfs_symlink_find_log(sbi, inode->i_ino, XMFS_I(inode)->symname,
				    &ulog, &addr);
	if (err)
		return err;
	err = xmfs_symlink_copy_target(sbi, &ulog, dst, dst_sz, out_len);
	if (err)
		return err;
	XMFS_I(inode)->symname = addr;
	if (*out_len > i_size_read(inode))
		i_size_write(inode, *out_len);
	return 0;
}

static const char *xmfs_get_link(struct dentry *dentry, struct inode *inode,
				 struct delayed_call *done)
{
	struct folio *folio = filemap_get_folio(inode->i_mapping, 0);
	struct page *page;
	char *kaddr;
	size_t len = 0;
	int err;

	/*
	 * Creator: page_symlink() left an uptodate folio. Do not re-read
	 * the log over it.
	 */
	if (!IS_ERR(folio) && folio_test_uptodate(folio)) {
		set_delayed_call(done, xmfs_put_link, folio);
		return folio_address(folio);
	}
	if (!IS_ERR(folio))
		folio_put(folio);

	/* RCU walk cannot scan the log. */
	if (!dentry)
		return ERR_PTR(-ECHILD);

	page = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!page)
		return ERR_PTR(-ENOMEM);
	kaddr = kmap_local_page(page);
	err = xmfs_symlink_read_target(inode, kaddr, PAGE_SIZE, &len);
	kunmap_local(kaddr);
	if (err) {
		__free_page(page);
		return ERR_PTR(err);
	}
	set_delayed_call(done, xmfs_put_page, page);
	return page_address(page);
}

static const struct inode_operations xmfs_symlink_inode_operations = {
	.setattr	= xmfs_setattr,
	.getattr	= xmfs_getattr,
	.get_link	= xmfs_get_link,
	.listxattr	= xmfs_listxattr,
	.update_time	= xmfs_update_time,
};

void xmfs_init_symlink_mapping(struct inode *inode)
{
	xmfs_init_file_mapping(inode);
}

void xmfs_init_symlink_operations(struct inode *inode)
{
	inode->i_op = &xmfs_symlink_inode_operations;
}
