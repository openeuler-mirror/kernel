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

#include <linux/file.h>
#include <linux/kernel.h>
#include <linux/slab.h>

static int xmfs_revalidate(struct dentry *dentry, unsigned int flags)
{
	struct xmfs_sb_info *sbi = XMFS_SB(dentry->d_sb);
	struct xmfs_sb_index *xmsi;
	int ret;

	/*
	 * A negative dentry cached after a raced/missed lookup must not
	 * stick just because last_update already matches the tip — that
	 * yields intermittent ENOENT for files that exist in the inode
	 * table. Always force a fresh lookup for negatives.
	 */
	if (d_really_is_negative(dentry))
		return 0;

	xmsi = get_xmsi(sbi);
	if (!xmsi) {
		xmfs_error(sbi->sb,
			   "hardware memory error when reading superblock during revalidate");
		return -EIO;
	}
	ret = (xmsi->last_update == sbi->last_update);
	put_xmsi(sbi, xmsi);
	return ret;
}

static const struct dentry_operations xmfs_dentry_operations = {
	.d_delete	= always_delete_dentry,
	.d_revalidate	= xmfs_revalidate,
};

static int xmfs_iterate(struct file *file, struct dir_context *ctx)
{
	struct xmfs_sb_info *sbi = XMFS_SB(file->f_inode->i_sb);
	struct inode *dir = file->f_inode;
	struct xmfs_inode_table *tbl;
	unsigned long max_entries, i __maybe_unused;

	if (!dir_emit_dots(file, ctx))
		return 0;

	struct xmfs_sb_index *xmsi = get_xmsi(sbi);

	if (xmsi) {
		if (xmsi->last_update != sbi->last_update)
			xmfs_replay_new_entries(sbi, NULL, xmsi->last_update);
		put_xmsi(sbi, xmsi);
	}

	if (sbi->mode == XMFS_SHARED_MEM_MODE || sbi->mode == XMFS_HYBRID_MODE) {
		tbl = (struct xmfs_inode_table *)(sbi->kaddr +
						  INODE_TABLE_OFFSET);
	} else {
		tbl = (struct xmfs_inode_table *)get_meta(sbi,
							  INODE_TABLE_OFFSET,
							  INODE_TABLE_SIZE);
	}

	if (!tbl || tbl->magic != XMFS_INODE_TABLE_MAGIC) {
		xmfs_info(sbi->sb, "posix readdir err ino %lu tbl %p",
			  dir->i_ino, tbl);
		if (tbl && sbi->mode == XMFS_URMA_MODE)
			put_meta(sbi, tbl);
		return 0;
	}

	if (ctx->pos - 2 >= tbl->count)
		return 0;
	max_entries =
		(INODE_TABLE_SIZE - 4096) / sizeof(struct xmfs_inode_entry);
	for (; ctx->pos - 2 < tbl->count && ctx->pos - 2 < max_entries;
	     ctx->pos++) {
		struct xmfs_inode_entry *e = &tbl->entries[ctx->pos - 2];
		unsigned char d_type;

		if (e->i_ino == 0 || e->p_ino != dir->i_ino)
			continue;

		if (S_ISREG(e->mode))
			d_type = DT_REG;
		else if (S_ISDIR(e->mode))
			d_type = DT_DIR;
		else if (S_ISLNK(e->mode))
			d_type = DT_LNK;
		else if (S_ISCHR(e->mode))
			d_type = DT_CHR;
		else if (S_ISBLK(e->mode))
			d_type = DT_BLK;
		else if (S_ISFIFO(e->mode))
			d_type = DT_FIFO;
		else if (S_ISSOCK(e->mode))
			d_type = DT_SOCK;
		else
			d_type = DT_UNKNOWN;

		if (!dir_emit(ctx, e->name, strlen(e->name), e->i_ino, d_type))
			break;
	}

	if (sbi->mode == XMFS_URMA_MODE)
		put_meta(sbi, tbl);
	return 0;
}

static const struct file_operations xmfs_dir_operations = {
	.iterate_shared	= xmfs_iterate,
	.open		= dcache_dir_open,
	.release	= dcache_dir_close,
	.llseek		= dcache_dir_lseek,
	.read		= generic_read_dir,
	.fsync		= noop_fsync,
};

void xmfs_init_dir_file(struct inode *inode)
{
	inode->i_fop = &xmfs_dir_operations;
}

void xmfs_init_dentry_operations(struct super_block *sb)
{
	sb->s_d_op = &xmfs_dentry_operations;
}
