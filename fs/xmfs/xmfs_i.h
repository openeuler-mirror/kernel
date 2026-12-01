/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * XMFS: Log Structured Filesystem for UB
 * Copyright (C) 2024. Huawei Technologies Co., Ltd
 *
 * This program can be distributed under the terms of the GNU GPL.
 * See the file COPYING.
 */
#ifndef _XMFS_H
#define _XMFS_H

#include <linux/atomic.h>
#include <linux/bits.h>
#include <linux/fs.h>
#include <linux/xarray.h>
#include <linux/spinlock.h>
#include <linux/mm.h>
#include <linux/ratelimit.h>
#include <linux/xattr.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>

#include <linux/pgtable.h>
#include <linux/atomic.h>
#include <linux/libnvdimm.h>

#ifdef CONFIG_XMFS_FS_URMA
#include <ub/urma/ubcore_types.h>
#include <ub/urma/ubcore_uapi.h>
#include <ub/urma/ubcore_api.h>
#endif

/* #define PER_FS 1 */

#define XMFS_MAGIC 0x53464D58

#define TOTAL_SIZE (8UL << 30)
#define DATA_ALIGN_KB 4UL

#ifdef PER_FS
#define MAX_LOG_PER_TRUNK 18724
#else
#define MAX_LOG_PER_TRUNK 6096
#endif

#define ALIGN_TO_MB(size) \
	(((size) + (2 * 1024 * 1024 - 1)) & ~(2 * 1024 * 1024 - 1))

#define ALIGN_TO_2MB_LOWER(size) ((size) & ~(2 * 1024 * 1024 - 1))

/* sb is 4MB, supports up to ~8TB */
#define SB_OFFSET 0
#define SB_SIZE (4UL << 20)

/* mount msg is 2MB */
#define MOUNT_MSG_OFFSET (SB_OFFSET + SB_SIZE)
#define MOUNT_MSG_SIZE (1UL << 21)

/* msg ring is 2MB */
#define MSG_RING_OFFSET (MOUNT_MSG_OFFSET + MOUNT_MSG_SIZE)
#define MSG_RING_SIZE (1 << 21)

/*
 * Load/store control mailbox. Lives in the reserved message ring and is
 * unused by URMA mounts. Slot state is a compact array so the host scan
 * does not touch the message bodies.
 */
#define XMFS_MBOX_MAGIC 0x584D424Fu
#define XMFS_MBOX_VERSION 2
#define XMFS_MBOX_STRIDE 1024
#define XMFS_MBOX_HDR_RESERVE 16384
#define XMFS_MBOX_MAX 2048
/*
 * Nodes 0..7. Each node has one slot for every other node in this range,
 * used only for a remote data allocation. The area sits at the end of the
 * message ring so it does not move when slots= changes.
 */
#define XMFS_ALLOC_NODES 8
#define XMFS_ALLOC_STRIDE 512
#define XMFS_ALLOC_PER_NODE (XMFS_ALLOC_NODES - 1)
#define XMFS_ALLOC_SLOTS (XMFS_ALLOC_NODES * XMFS_ALLOC_PER_NODE)
#define XMFS_ALLOC_AREA (XMFS_ALLOC_SLOTS * XMFS_ALLOC_STRIDE)
#define XMFS_MBOX_USABLE \
	((MSG_RING_SIZE - XMFS_MBOX_HDR_RESERVE - XMFS_ALLOC_AREA) / \
	 XMFS_MBOX_STRIDE)

enum xmfs_mbox_state {
	XMFS_MBOX_EMPTY = 0,
	XMFS_MBOX_CLAIMED,
	XMFS_MBOX_READY,
	XMFS_MBOX_PROCESSING,
	XMFS_MBOX_DONE,
	XMFS_MBOX_ERROR,
};

#define INODE_TABLE_OFFSET (MSG_RING_OFFSET + MSG_RING_SIZE)
/* 64MB. Header table and the data area start after this. */
#define INODE_TABLE_SIZE (64UL << 20)
#define XMFS_INODE_TABLE_MAGIC 0x494E4F44UL

/*
 * Header table holds one "struct xmfs_data_trunk_header" per data trunk,
 * kept out of the data trunks themselves so that a trunk's data pages are
 * fully contiguous (see design/phase1/header_table.md, D6). Its size
 * depends on the mount size, so unlike the offsets above it cannot be a
 * compile-time constant; only the starting offset is fixed here. The
 * actual size/data area offset are computed at mount time and cached in
 * "struct xmfs_sb_info" (header_table_size / data_area_offset).
 */
#define HEADER_TABLE_OFFSET (INODE_TABLE_OFFSET + INODE_TABLE_SIZE)

/* XMFS trunk is 2MB */
#define XMFS_DEFAULT_CHUNK_SIZE (1UL << 21)

/* Every page of a trunk is data now that headers live in HEADER_TABLE. */
#define XMFS_TRUNK_DATA_PAGES 512
/* Trunks kept for the host log; the rest is split into per-node portions. */
#define XMFS_LOG_RESERVE_TRUNKS 2

/* XMFS data align is 64KB */
#define XMFS_DATA_SHIFT 16

/* XMFS log ops */
#define XMFS_CREATE BIT(0)
#define XMFS_DELETE BIT(1)
#define XMFS_UPDATE BIT(2)
#define XMFS_LINK BIT(3)
#define XMFS_MKDIR BIT(4)
#define XMFS_RENAME BIT(5)
#define XMFS_SETATTR BIT(6)
#define XMFS_SYMLINK BIT(7)
#define XMFS_XATTR BIT(8)
#define XMFS_ROOT BIT(9)
#define XMFS_GC BIT(10)
#define XMFS_ABORT BIT(11)

#define RENAME_HOLD BIT(4)

#define XMFS_DATA_TRUNK_MAGIC 0x44415441UL
#define XMFS_GC_INTERVAL_DEFAULT 5
#define XMFS_GC_BATCH 51200
#define XMFS_BITMAP_CAPACITY (SB_SIZE - offsetof(struct xmfs_sb_index, bitmap))

enum xmfs_rw_msg_type {
	MSG_RW_REQUEST = 1,
	MSG_RW_GRANT,
	MSG_RW_COMPLETE,
	MSG_RW_ERROR,
	MSG_RW_ALLOC_REQUEST,
	MSG_RW_ALLOC_GRANT,
	MSG_PEER_JOIN,
};

struct xmfs_data_trunk_header {
	unsigned long magic;
	atomic_long_t live_page_count;
	unsigned int total_page_count;
	unsigned long last_modify_version;
};

struct xmfs_gc_ctl {
	spinlock_t gc_lock; /* protects gc_running/gc_cursor/need_replay */
	wait_queue_head_t wait;
	unsigned long gc_cursor;
	unsigned long gc_batch;
	bool gc_running;
	bool need_replay;
};

/*
 * Data trunks may be non-contiguous after GC, so a single grant carries an
 * explicit list of extents instead of assuming a "first/second segment"
 * layout. See fs/xmfs/design/phase1/alloc_noncontig.md.
 */
#define XMFS_MAX_DATA_EXTENTS 8
#define XMFS_MAX_NODES 64
#define XMFS_JETTY_COUNT 5
#define XMFS_REPLAY_HOLE_WAIT_MAX 500
#define XMFS_ADDR_NODE_SHIFT 56
#define XMFS_ADDR_OFFSET_MASK ((1UL << 56) - 1)
#define XMFS_POOL_LOCAL BIT(0)
#define XMFS_SPILL_THRESHOLD_PAGES XMFS_TRUNK_DATA_PAGES
#define XMFS_URMA_STAGING_SIZE 21474836480ULL

static inline unsigned long xmfs_pack_addr(u32 node_id, unsigned long off)
{
	return ((unsigned long)node_id << XMFS_ADDR_NODE_SHIFT) |
	       (off & XMFS_ADDR_OFFSET_MASK);
}

static inline u32 xmfs_addr_node(unsigned long packed)
{
	return packed >> XMFS_ADDR_NODE_SHIFT;
}

static inline unsigned long xmfs_addr_offset(unsigned long packed)
{
	return packed & XMFS_ADDR_OFFSET_MASK;
}

struct xmfs_data_extent {
	unsigned long addr;	/* offset of this extent's first data page in that node's pool */
	unsigned int pages;	/* number of contiguous data pages in this extent */
	unsigned int node_id;
};

struct xmfs_pool_member {
	u32 node_id;
	u32 flags;
	u64 size;
	u64 data_area_offset;
	u64 header_table_offset;
	u64 header_table_size;
	void *kaddr;
};

struct xmfs_pool_pub {
	u32 node_id;
	u32 flags;
	u64 pool_size;
	u64 pool_va;
	u64 pool_token_id;
	u64 header_table_offset;
	u64 header_table_size;
	u64 data_area_offset;
	u64 eid_subnet_prefix;
	u64 eid_interface_id;
	u32 data_jetty_ids[XMFS_JETTY_COUNT];
	u32 send_jetty_id;
	u32 send_token_id;
	u32 recv_token_id;
	u64 send_va;
	u64 recv_va;
};

struct xmfs_rw_msg {
	enum xmfs_rw_msg_type type;
	int magic;
	int slave_id;
	unsigned long request_id;
	unsigned int ops;
	unsigned long data_pages;
	unsigned long log_entries;
	umode_t mode;
	unsigned long p_ino;
	unsigned long i_ino;
	char name[256];
	loff_t size;
	unsigned long log_trunk_addr;
	int log_slot_start;
	int log_slot_count;
	unsigned int extent_count;
	unsigned int allocated_pages;
	unsigned int remaining_pages;
	unsigned int spill;
	unsigned int target_node;
	unsigned int local_free_pages;
	/*
	 * commit=1: data bytes are already stored in extents[]. Host writes
	 * the log records and only then publishes used/last_update.
	 * commit=0 on UPDATE/XATTR/long symlink: hand out addresses only.
	 * file_index is the first file page covered by extents[0].
	 */
	unsigned int commit;
	unsigned long file_index;
	struct xmfs_data_extent extents[XMFS_MAX_DATA_EXTENTS];
	unsigned long assigned_ino;
	int status;
	unsigned long version;
};

struct xmfs_mbox_hdr {
	u32 magic;
	u32 version;
	u32 slot_count;
	u32 per_node;
	u32 stride;
	u32 cursor;
	u32 held[XMFS_MAX_NODES];
	u32 state[XMFS_MBOX_MAX];
};

struct xmfs_mbox_slot {
	u32 writer_id;
	u32 pad;
	u64 request_id;
	struct xmfs_rw_msg msg;
};

/* One incoming allocation from exactly one other node. */
struct xmfs_alloc_slot {
	u32 state;
	u32 from_id;
	u32 pages;
	u32 extent_count;
	u32 allocated_pages;
	u32 remaining_pages;
	u32 result;
	struct xmfs_data_extent extents[XMFS_MAX_DATA_EXTENTS];
};

struct xmfs_notify_msg {
	int slave_id;
	unsigned long request_id;
	int msg_type;
	int _pad[5];
};

extern const struct xattr_handler *xmfs_host_xattr_handlers[];
extern const struct xattr_handler *xmfs_slave_xattr_handlers[];

enum xmfs_msg_type {
	MSG_STOP_READ = 1,
	MSG_READ,
};

enum xmfs_mode {
	XMFS_SHARED_MEM_MODE,
	XMFS_URMA_MODE,
	XMFS_HYBRID_MODE,
};

enum xmfs_param {
	Opt_host,
	Opt_replay,
	Opt_addr,
	Opt_size,
	Opt_freq,
	Opt_log,
	Opt_debug,
	Opt_always_hot,
	Opt_fallocate,
	Opt_mode,
	Opt_slots,
	Opt_cto,
#ifdef CONFIG_XMFS_FS_URMA
	Opt_urma_va,
	Opt_urma_eid_subnet_prefix,
	Opt_urma_eid_interface_id,
	Opt_urma_jetty_id,
	Opt_urma_token_id,
	Opt_urma_dev,
#endif
};

/* 4KB */
struct xmfs_msg_queue {
	unsigned short len;
	unsigned short type;
	unsigned long addr;
	char pad[4072];
};

struct xmfs_fs_context {
	bool host;
	bool replay;
	unsigned long addr;
	unsigned long size;
	unsigned long fallocate_size;
	int freq;
	int log_size;
	int mode;
	int slots;
	bool debug;
	bool always_hot;
	bool cto;
#ifdef CONFIG_XMFS_FS_URMA
	u64 urma_va;
	u64 urma_eid_subnet_prefix;
	u64 urma_eid_interface_id;
	u32 urma_jetty_id;
	u32 urma_token_id;
	char dev_name[100];
#endif
};

#ifdef PER_FS
struct xmfs_sb_index {
	unsigned long count;
	unsigned long log_start;
	unsigned long log_current;
	unsigned long data_current;
	unsigned long data_count;
	unsigned long last_update;
	char pad[4048];
};

struct xmfs_log {
	unsigned long index;
	unsigned long end_index;
	unsigned long data_offset;
	loff_t size;
	unsigned int ops;
	umode_t mode;
	char name[256];
	unsigned long p_ino;
	unsigned long i_ino;
	unsigned long offset;
	unsigned long version;
	unsigned long writer_id;
};

struct xmfs_log_trunk {
	unsigned long used;
	unsigned long next_trunk;
	unsigned long version_base;
	unsigned long version_max;
	char pad[1192];
	struct xmfs_log log[MAX_LOG_PER_TRUNK];
};

#else
struct xmfs_sb_index {
	unsigned long magic;
	/* High-water mark: next slot index to allocate. */
	unsigned long count;
	/* Actual number of used trunks (bitmap != 'u'). */
	unsigned long used_trunk_count;
	/* Log of start inode. */
	unsigned long log_start;
	/* Log of last inode. */
	unsigned long log_current;
	/* Current address of data. */
	unsigned long data_current;
	/* Number of 4 KiB data blocks in the current trunk. */
	unsigned long data_count;
	/* Timestamp. */
	unsigned long last_update;
	/* Filesystem ID. */
	__kernel_fsid_t fsid;
	int log_size;
	unsigned long len;
	int bitmap_size;
	/* Authoritative free data pages reported by each pool owner. */
	unsigned long node_free_pages[XMFS_MAX_NODES];
	/*
	 * Shared-memory portions of the one pmem. Trunks below
	 * XMFS_LOG_RESERVE_TRUNKS stay with the host log. slice_cursor is
	 * the next data trunk not yet handed to a node. slice_off/len are
	 * that node's absolute range inside the unified mapping.
	 */
	unsigned long slice_cursor;
	unsigned long slice_off[XMFS_MAX_NODES];
	unsigned long slice_len[XMFS_MAX_NODES];
	char bitmap[];
};

struct xmfs_log {
	unsigned long index;
	unsigned long end_index;
	unsigned long data_offset;
	loff_t size;
	unsigned int ops;
	umode_t mode;
	char name[256];
	unsigned long p_ino;
	unsigned long i_ino;
	unsigned long offset;
	unsigned long version;
	unsigned long writer_id;
}; /* 336 */

struct xmfs_xattr {
	unsigned long size;
	unsigned long name_size;
	char *name;
	char value[];
};

#define MAX_LOG (4096 / (sizeof(struct xmfs_log)))

struct xmfs_log_trunk {
	unsigned long used;
	unsigned long next_trunk;
	unsigned long version_base;
	unsigned long version_max;
	struct xmfs_log log[];
};
#endif

#define XMLT_INDEX_SIZE (offsetof(struct xmfs_log_trunk, log[0]))

enum xmfs_urma_ops {
	XMFS_URMA_READ,
	XMFS_URMA_WRITE,
	XMFS_URMA_CAS,
	XMFS_URMA_SEND,
};

struct xmfs_urma_msg {
	enum xmfs_urma_ops ops;
	u64 offset;
	u64 len;
	void *local_addr;
	void *write_buffer;
	int wr_cnt;
	int slot;
	u64 cas_cmp_data;
	u64 cas_swap_data;
};

struct xmfs_urma_pool {
	void *base;
	size_t total_size;
	size_t slot_size;
	u32 nr_slots;
	u32 free_slots;
	unsigned long *bitmap;
	spinlock_t lock; /* protects bitmap/free_slots */
	wait_queue_head_t waitq;
};

struct urma_info {
	u64 urma_remote_va;
	u64 urma_send_va;
	u64 urma_recv_va;
	u64 urma_eid_subnet_prefix;
	u64 urma_eid_interface_id;
	u32 urma_jetty_id;
	u32 urma_token_id;
	u32 urma_send_token_id;
	u32 urma_recv_token_id;
};

struct xmfs_grant_wait {
	struct completion done;
	struct xmfs_rw_msg grant;
};

struct xmfs_pending_grant {
	struct list_head list;
	unsigned int ops;
	unsigned long i_ino;
	unsigned long log_trunk_addr;
	int log_slot_start;
	int log_slot_count;
	/* Bit i set => slot log_slot_start+i has been replayed or host-filled. */
	unsigned long slots_done;
	unsigned int extent_count;
	struct xmfs_data_extent extents[XMFS_MAX_DATA_EXTENTS];
	loff_t size;
	unsigned long version;
};

#ifdef CONFIG_XMFS_FS_URMA

#define XMFS_POLLER_COUNT 2
#define XMFS_POLLER_DELAY_MIN 4
#define XMFS_POLLER_BACKOFF_SPIN_MAX 32
#define XMFS_POLLER_DELAY_MAX 1000
#define XMFS_WRS_POLL_US 20

struct xmfs_urma_ctl {
	struct ubcore_client ubc_client;
	int ubc_index;
	struct ubcore_device *ubc_dev;
	struct ubcore_jetty *jetty[XMFS_JETTY_COUNT];
	u32 jetty_rr;
	struct ubcore_jetty *send_jetty;
	struct ubcore_jfc *jfc[XMFS_POLLER_COUNT];
	struct task_struct *poller[XMFS_POLLER_COUNT];
	struct task_struct *send_poller;
	struct task_struct *recv_poller;
	struct ubcore_jfc *send_jfc;
	struct ubcore_jfc *recv_jfc;
	struct ubcore_jfr *jfr;
	struct ubcore_jfr *send_jfr;
	struct ubcore_target_seg *local_seg;
	struct ubcore_target_seg *staging_seg;
	struct ubcore_target_seg *send_seg;
	struct ubcore_target_seg *recv_seg;
	struct ubcore_tjetty *send_tjettys[XMFS_MAX_NODES];
	struct ubcore_tjetty *data_tjettys[XMFS_MAX_NODES][XMFS_JETTY_COUNT];
	struct ubcore_target_seg *data_segs[XMFS_MAX_NODES];
	u64 peer_va[XMFS_MAX_NODES];
	struct ubcore_target_seg *remote_seg;
	struct xmfs_urma_pool pool;
	struct xmfs_urma_pool send_pool;
	struct xarray grant_waits;
	struct urma_info own_info;
	struct urma_info send_info;
	void *urma_local_va;
	void *recv_buf;
	void *send_buf;
};

#define XMFS_URMA_DEFAULT_WR_SIZE 104857600 /* 100 MiB */
#else
struct xmfs_urma_ctl {
	struct xmfs_urma_pool pool;
	struct xmfs_urma_pool send_pool;
	struct xarray grant_waits;
	struct urma_info own_info;
	struct urma_info send_info;
	int ubc_index;
	void *urma_local_va;
};
#endif

struct xmfs_inode_entry {
	unsigned long i_ino;
	unsigned long p_ino;
	umode_t mode;
	unsigned int nlink;
	loff_t size;
	struct timespec64 ctime;
	struct timespec64 mtime;
	struct timespec64 atime;
	char name[256];
};

/*
 * change_seq counts table mutations. change_ring[seq % XMFS_ITABLE_RING]
 * is the entry index that mutation wrote. A reader keeps a local copy and
 * refetches only those slots. note_lock serializes the publishers; the
 * table is shared by every mount of this pool, so a per-mount spinlock
 * cannot cover it.
 */
#define XMFS_ITABLE_RING 32

struct xmfs_inode_table {
	unsigned long magic;
	unsigned long count;
	unsigned long change_seq;
	unsigned int note_lock;
	unsigned int note_pad;
	unsigned long change_ring[XMFS_ITABLE_RING];
	struct xmfs_inode_entry entries[];
};

#define XMFS_ITABLE_HDR offsetof(struct xmfs_inode_table, entries)

struct xmfs_sb_info {
	int magic;
	int id;
	struct super_block *sb;
	void *kaddr;
	phys_addr_t start;
	unsigned long len;
	struct task_struct *thread;
	struct file *dax_filp;
	struct dax_device *dax_dev;
	struct bdev_handle *handlep;
	unsigned long used_ino;
	unsigned long max_chunk;
	unsigned long header_table_offset;
	unsigned long header_table_size;
	unsigned long data_area_offset;
	struct xmfs_pool_member members[XMFS_MAX_NODES];
	unsigned int nr_members;
	unsigned long local_data_current;
	unsigned long local_data_count;
	unsigned long local_used_trunks;
	char *local_bitmap;
	unsigned long slice_base;
	unsigned long slice_nr;
	unsigned long slice_off;
	unsigned long slice_len;
	unsigned long peer_free_pages[XMFS_MAX_NODES];
	dev_t dev;
	int freq;
	int log_size;
	bool debug;
	bool always_hot;
	bool cto;
	unsigned long trunk_size;
	int mode;
	struct xarray pinned_inodes;
	char dev_name[100];

	/* Ratelimit XMFS diagnostics. */
	struct ratelimit_state s_error_ratelimit_state;
	struct ratelimit_state s_warning_ratelimit_state;
	struct ratelimit_state s_msg_ratelimit_state;
	atomic_t s_error_count;
	atomic_t s_warning_count;
	atomic_t s_msg_count;

	/* host uses */
	spinlock_t space_lock; /* protects xmsi bitmap/cursors and log trunks */
	struct rw_semaphore chain_rwsem;
	spinlock_t version_lock; /* protects last_update */
	struct mutex replay_lock; /* serializes xmfs_replay_new_entries() */
	struct mutex itable_lock; /* serializes itable_cache refresh */
	struct task_struct *itable_owner;
	int itable_depth;
	struct xmfs_inode_table *itable_cache;
	unsigned long itable_seen_seq;
	bool itable_valid;
	unsigned long itable_full;
	unsigned long itable_delta;
	unsigned long itable_hit;
	unsigned long itable_bytes;
	bool full;
	unsigned long log_current;
	unsigned long fallocate_size;
	bool during_replay;
	struct xmfs_gc_ctl gc_ctl;
	struct list_head pending_grants;
	spinlock_t pending_grant_lock; /* protects pending_grants */
	struct task_struct *host_worker;
	int max_slave_id;
	struct task_struct *gc_thread;
	unsigned long gc_interval;
	int mount_slave;

	/* slave uses */
	int stop_cnt;
	unsigned long addr;
	unsigned long last_update;
	unsigned long log_start;
	unsigned long last_replayed_slot;
	/* Replay-hole wait count; one increment per replay return on empty slot. */
	unsigned long skip_no_ops;
	atomic_long_t rw_request_id;

	/* urma related */
	struct xmfs_urma_ctl urma_cfg;

	struct workqueue_struct *prefetch_wq;
	struct workqueue_struct *send_wq;

	/* Load/store mailbox. Idle unless mode is shared memory and slots > 0. */
	struct xmfs_mbox_hdr *mbox_hdr;
	struct task_struct *mbox_thread;
	wait_queue_head_t mbox_wq;
	spinlock_t mbox_lock; /* protects mbox_owned */
	DECLARE_BITMAP(mbox_owned, XMFS_MBOX_MAX);
	u32 mbox_slots;
	u32 mbox_per_node;
	u32 mbox_cursor;
	u32 mbox_epoch;
	bool mbox_dead;
	/* UPDATE commits posted by a slave and not yet reaped. */
	atomic_t mbox_bg;
};

static inline struct xmfs_sb_info *XMFS_SB(struct super_block *sb)
{
	return sb->s_fs_info;
}

/* Slave writes are allowed on URMA, and on load/store once the mailbox is up. */
static inline bool xmfs_remote_writer(struct xmfs_sb_info *sbi)
{
	if (!sbi->id)
		return true;
	if (sbi->mode == XMFS_SHARED_MEM_MODE)
		return sbi->mbox_slots != 0;
	return IS_ENABLED(CONFIG_XMFS_FS_URMA);
}

/*
 * Trunk index for a data offset, and the header table entry for that
 * index. See design/phase1/header_table.md (D6, option B) for why headers
 * live in an independent HEADER_TABLE region rather than the trunk itself.
 */
static inline bool xmfs_addr_is_local(struct xmfs_sb_info *sbi,
				      unsigned long packed)
{
	return xmfs_addr_node(packed) == (u32)sbi->id;
}

/*
 * SHARED_MEM is one shared mapping: every packed addr is LD/ST, even if
 * node_id is not ours. URMA_MODE only LD/ST the local pool.
 *
 * Exception: with remote_seg imported, node-0 addresses are Host metadata /
 * Host pool - never local - even while Slave still has id==0 during mount
 * (before it claims a slot). Otherwise mnt_msg_write('T') memcpy's into the
 * Slave's private vzalloc and Host never sees the mount handshake.
 */
static inline bool xmfs_addr_use_ldst(struct xmfs_sb_info *sbi,
				      unsigned long packed)
{
	if (sbi->mode == XMFS_SHARED_MEM_MODE)
		return true;
#ifdef CONFIG_XMFS_FS_URMA
	if (sbi->mode == XMFS_URMA_MODE && sbi->urma_cfg.remote_seg &&
	    xmfs_addr_node(packed) == 0)
		return false;
#endif
	return xmfs_addr_is_local(sbi, packed);
}

/*
 * Close-to-open (F3): write() only dirties the page cache, the grant, pool
 * write and log entry all happen at publish time. The mount option keeps the
 * original write-through path available as a benchmark baseline.
 */
static inline bool xmfs_cto_enabled(struct xmfs_sb_info *sbi)
{
	return sbi->cto;
}

static inline unsigned long xmfs_node_limit(struct xmfs_sb_info *sbi, u32 node)
{
	if (node < XMFS_MAX_NODES && sbi->members[node].size)
		return sbi->members[node].size;
	return sbi->len;
}

static inline unsigned long xmfs_next_request_id(struct xmfs_sb_info *sbi)
{
	return (unsigned long)atomic_long_inc_return(&sbi->rw_request_id);
}

static inline unsigned long
xmfs_trunk_index(struct xmfs_sb_info *sbi, unsigned long data_offset)
{
	unsigned long off = xmfs_addr_offset(data_offset);

	return (off - sbi->data_area_offset) / sbi->trunk_size;
}

/**
 * xmfs_trunk_header - look up a data-trunk header in this node's HEADER_TABLE
 * @sbi: filesystem private info
 * @trunk_index: index within this node's data area
 *
 * D6 moved headers out of the first page of each trunk into a separate
 * HEADER_TABLE array. Data trunks are therefore contiguous 512-page
 * extents with no in-trunk page skip.
 *
 * This helper indexes sbi->kaddr (the local pool). For a remote node's
 * header, callers must use that member's mapping (Phase 3); mark_page_*
 * already no-ops when the packed addr is not local.
 */
static inline struct xmfs_data_trunk_header *
xmfs_trunk_header(struct xmfs_sb_info *sbi, unsigned long trunk_index)
{
	return (struct xmfs_data_trunk_header *)(sbi->kaddr +
		sbi->header_table_offset +
		trunk_index * sizeof(struct xmfs_data_trunk_header));
}

void xmfs_init_log_ratelimits(struct xmfs_sb_info *sbi);

__printf(5, 6) void __xmfs_error(struct super_block *sb, const char *function,
				 unsigned int line, int error, const char *fmt,
				 ...);
__printf(5, 6) void __xmfs_error_inode(struct inode *inode,
				       const char *function, unsigned int line,
				       int error, const char *fmt, ...);
__printf(5, 6) void __xmfs_error_file(struct file *file, const char *function,
				      unsigned int line, int error,
				      const char *fmt, ...);
__printf(4, 5) void __xmfs_warning(struct super_block *sb, const char *function,
				   unsigned int line, const char *fmt, ...);
__printf(4, 5) void __xmfs_warning_inode(const struct inode *inode,
					 const char *function,
					 unsigned int line, const char *fmt,
					 ...);
__printf(2, 3) void __xmfs_msg(struct super_block *sb, const char *fmt, ...);

#ifdef CONFIG_PRINTK
#define xmfs_error(sb, fmt, ...) \
	__xmfs_error((sb), __func__, __LINE__, 0, (fmt), ##__VA_ARGS__)
#define xmfs_error_err(sb, err, fmt, ...) \
	__xmfs_error((sb), __func__, __LINE__, (err), (fmt), ##__VA_ARGS__)
#define xmfs_error_inode(inode, fmt, ...) \
	__xmfs_error_inode((inode), __func__, __LINE__, 0, (fmt), ##__VA_ARGS__)
#define xmfs_error_inode_err(inode, err, fmt, ...)                    \
	__xmfs_error_inode((inode), __func__, __LINE__, (err), (fmt), \
			   ##__VA_ARGS__)
#define xmfs_error_file(file, fmt, ...) \
	__xmfs_error_file((file), __func__, __LINE__, 0, (fmt), ##__VA_ARGS__)
#define xmfs_warning(sb, fmt, ...) \
	__xmfs_warning((sb), __func__, __LINE__, (fmt), ##__VA_ARGS__)
#define xmfs_warning_inode(inode, fmt, ...) \
	__xmfs_warning_inode((inode), __func__, __LINE__, (fmt), ##__VA_ARGS__)
#define xmfs_msg(sb, fmt, ...) \
	__xmfs_msg((sb), (fmt), ##__VA_ARGS__)
#else
#define xmfs_error(sb, fmt, ...) no_printk((fmt), ##__VA_ARGS__)
#define xmfs_error_err(sb, err, fmt, ...) no_printk((fmt), ##__VA_ARGS__)
#define xmfs_error_inode(inode, fmt, ...) no_printk((fmt), ##__VA_ARGS__)
#define xmfs_error_inode_err(inode, err, fmt, ...) \
	no_printk((fmt), ##__VA_ARGS__)
#define xmfs_error_file(file, fmt, ...) no_printk((fmt), ##__VA_ARGS__)
#define xmfs_warning(sb, fmt, ...) no_printk((fmt), ##__VA_ARGS__)
#define xmfs_warning_inode(inode, fmt, ...) no_printk((fmt), ##__VA_ARGS__)
#define xmfs_msg(sb, fmt, ...) no_printk((fmt), ##__VA_ARGS__)
#endif

#define xmfs_info(sb, fmt, ...) \
	xmfs_msg((sb), KERN_INFO fmt, ##__VA_ARGS__)

struct mount_msg_info {
	atomic_t id;
	atomic_t host_mount;
	/* 'D' for done, 'C' for unmount, 'T' for during mount. */
	char msg[256];
	/* Each slave writes its last_update here. */
	unsigned long slave_versions[64];
	struct urma_info urma_infos[64];
	struct urma_info send_infos[64];
	struct xmfs_pool_pub pubs[64];
};

struct page_freq {
	atomic_t read_count;
	bool in_cache;
	bool never_in_cache;
	bool already_in_cache;
};

struct xmfs_cache_work {
	struct work_struct work;
	struct inode *inode;
	pgoff_t index;
	pgoff_t end_index;
};

struct xmfs_write_work {
	struct work_struct work;
	struct inode *inode;
	pgoff_t index;
	pgoff_t end_index;
	size_t size;
};

struct xmfs_send_work {
	struct work_struct work;
	struct xmfs_rw_msg grant;
	struct xmfs_sb_info *sbi;
};

struct xmfs_inode_info {
	unsigned long i_ino;
	struct inode vfs_inode;
	/* Inode log start address. */
	unsigned long log_start;
	/* Log trunk where the last replay ends. */
	unsigned long log_replay;
	/* Symlink name address. */
	unsigned long symname;
	struct xarray shared_pages;
	/*
	 * Latest extent this mount stored for an index, ahead of the log.
	 * Replay of our own older UPDATE must not put the page back.
	 */
	struct xarray local_pages;
	/* Extra ref held while always_hot, so reclaim cannot drop the folio. */
	struct xarray hot_folios;
	struct simple_xattrs xattrs;
	struct timespec64 btime;
#ifdef CONFIG_XMFS_FS_URMA
	struct ubcore_jfs_wr *wr;
	void *write_buffer;
	int wr_cnt;
	int *slots;
#endif
	struct xarray page_freq;
	/*
	 * Write cursor for the batch of extents currently granted to this
	 * inode. Consumed page-by-page by xmfs_get_data_offset_nolock() as
	 * generic_perform_write() walks the file range; refilled by the
	 * writer whenever a new grant batch is requested.
	 */
	unsigned int write_extent_count;
	unsigned int write_extent_cursor;
	unsigned int write_page_in_extent;
	struct xmfs_data_extent write_extents[XMFS_MAX_DATA_EXTENTS];
	unsigned long data_start;
	unsigned long data_size;
	bool leaf;
	bool tmp;
	bool die;
	bool fallocate;
	bool pinned;
	/* Size posted to the log and not yet visible in the inode table. */
	bool size_pending;
	loff_t pending_size;
	unsigned long inode_table_slot;
	struct workqueue_struct *write_wq;
};

struct xmfs_read_extent {
	pgoff_t start_index;
	unsigned long start_offset;
	unsigned int nr_pages;
};

struct host_mount_args {
	struct xmfs_sb_info *sbi;
	int id;
};

void xmfs_init_file_inode(struct inode *inode);
void xmfs_init_file_mapping(struct inode *inode);
void xmfs_init_dir_inode(struct inode *inode, bool host);
void xmfs_init_dir_file(struct inode *inode);
void xmfs_init_dentry_operations(struct super_block *sb);
void xmfs_init_symlink_mapping(struct inode *inode);
void xmfs_init_symlink_operations(struct inode *inode);
int xmfs_symlink_read_target(struct inode *inode, char *dst, size_t dst_sz,
			     size_t *out_len);
void xmfs_init_special_inode_operations(struct inode *inode);
int xmfs_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
		 struct iattr *attr);
int xmfs_getattr(struct mnt_idmap *idmap, const struct path *path,
		 struct kstat *stat, u32 request_mask, unsigned int flags);
int xmfs_slave_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
		       struct iattr *attr);
int xmfs_slave_getattr(struct mnt_idmap *idmap, const struct path *path,
		       struct kstat *stat, u32 request_mask,
		       unsigned int flags);
int xmfs_update_time(struct inode *inode, int flags);
struct inode *xmfs_get_root(struct super_block *sb, int host_id);
int xmfs_send_req_wait_reply(struct xmfs_sb_info *sbi, int type);
void arch_invalidate_pmem(void *addr, size_t size);
void xmfs_mark_page_dead(struct xmfs_sb_info *sbi, unsigned long data_offset);
void xmfs_mark_page_live(struct xmfs_sb_info *sbi, unsigned long data_offset);
void xmfs_shrink_shared_pages(struct xmfs_sb_info *sbi, struct inode *inode,
			      loff_t new_size, bool retire);
void xmfs_pin_hot_folio(struct inode *inode, struct folio *folio);
void xmfs_unpin_hot_folio(struct inode *inode, unsigned long index);
void xmfs_unpin_hot_folios(struct inode *inode, unsigned long start);
void xmfs_inode_refresh_size_from_table(struct xmfs_sb_info *sbi,
					struct inode *inode);
void xmfs_maybe_seal_trunk(struct xmfs_sb_info *sbi, unsigned long data_offset,
			   unsigned long version);
void xmfs_pending_grant_add(struct xmfs_sb_info *sbi,
			    struct xmfs_rw_msg *grant);
void xmfs_pending_grant_remove(struct xmfs_sb_info *sbi,
			       unsigned long log_trunk_addr, int slot);
bool xmfs_host_fill_empty_slot(struct xmfs_sb_info *sbi,
			       unsigned long log_trunk_addr, int slot,
			       unsigned long fallback_version);

struct xmfs_data_reserve_result {
	unsigned int extent_count;
	unsigned int allocated_pages;
	unsigned int remaining_pages;
	unsigned int _pad;
	struct xmfs_data_extent extents[XMFS_MAX_DATA_EXTENTS];
};

unsigned long xmfs_add_log_v3(struct xmfs_log *xm_log, struct xmfs_sb_info *sbi,
			      size_t namelen, unsigned long ino,
			      bool update_version);
long xmfs_find_free_slot(struct xmfs_sb_index *xmsi, struct xmfs_sb_info *sbi);
long xmfs_alloc_and_mark_slot(struct xmfs_sb_index *xmsi,
			      struct xmfs_sb_info *sbi, char type);
int xmfs_gc_thread_fn(void *data);
int xmfs_gc_thread_slave_fn(void *data);
int xmfs_quiesce_wait(struct xmfs_sb_info *sbi);
int xmfs_host_worker_fn(void *data);
void xmfs_host_process_ring(struct xmfs_sb_info *sbi);
int xmfs_slave_request_write(struct xmfs_sb_info *sbi, struct xmfs_rw_msg *req);
int xmfs_slave_wait_grant(struct xmfs_sb_info *sbi, struct xmfs_rw_msg *grant,
			  unsigned long grant_slot, unsigned long request_id);
void xmfs_slave_send_complete(struct xmfs_sb_info *sbi,
			      unsigned long request_id, loff_t comp_size,
			      struct xmfs_rw_msg *orig_req,
			      struct xmfs_rw_msg *grant);
int xmfs_pmem_write(struct xmfs_sb_info *sbi, unsigned long offset,
		    const void *buf, unsigned long size);
int xmfs_pmem_write_multi_pages(struct xmfs_sb_info *sbi, unsigned long offset,
				struct page **pages, unsigned long page_num);
int xmfs_pmem_read_multi_pages(struct xmfs_sb_info *sbi, unsigned long *offsets,
			       struct page **pages, unsigned long page_num);
int xmfs_pmem_read(struct xmfs_sb_info *sbi, unsigned long offset, void *buf,
		   unsigned long size);
int xmfs_pmem_cas(struct xmfs_sb_info *sbi, unsigned long offset,
		  u64 old_val, u64 new_val);
int xmfs_import_jetty(struct xmfs_sb_info *sbi, struct urma_info info,
		      int index, bool is_send);
int xmfs_import_peer(struct xmfs_sb_info *sbi, const struct xmfs_pool_pub *pub);
int xmfs_urma_register_pool_seg(struct xmfs_sb_info *sbi);
void xmfs_fill_pool_pub(struct xmfs_sb_info *sbi, struct xmfs_pool_pub *pub);
int xmfs_claim_data_slice(struct xmfs_sb_info *sbi);
int xmfs_reserve_local_data(struct xmfs_sb_info *sbi, unsigned long page_count,
			    struct xmfs_data_reserve_result *result);
unsigned long xmfs_local_free_pages(struct xmfs_sb_info *sbi);
void xmfs_host_set_node_free_pages(struct xmfs_sb_info *sbi, int node,
				   unsigned long free_pages);
int xmfs_publish_local_free_pages(struct xmfs_sb_info *sbi);
bool xmfs_should_spill(struct xmfs_sb_info *sbi, unsigned long need);
int xmfs_request_remote_alloc(struct xmfs_sb_info *sbi, u32 target,
			      unsigned long pages, struct xmfs_rw_msg *grant);
int xmfs_send_request(struct xmfs_sb_info *sbi, struct xmfs_rw_msg *req,
		      struct xmfs_grant_wait *gw, int id);
int xmfs_mbox_send_request(struct xmfs_sb_info *sbi, struct xmfs_rw_msg *req,
			   struct xmfs_grant_wait *gw, int id);
int xmfs_mbox_post_commit(struct xmfs_sb_info *sbi, struct xmfs_rw_msg *req);
int xmfs_mbox_request_alloc(struct xmfs_sb_info *sbi, u32 target,
			    unsigned long pages, struct xmfs_rw_msg *grant);
int xmfs_mbox_publish(struct xmfs_sb_info *sbi);
int xmfs_mbox_start(struct xmfs_sb_info *sbi);
void xmfs_mbox_stop(struct xmfs_sb_info *sbi);
#ifdef CONFIG_XMFS_FS_URMA
int xmfs_urma_send_write_pages(struct xmfs_sb_info *sbi,
			       struct ubcore_jfs_wr *wr);
int xmfs_urma_write_buf_extents(struct xmfs_sb_info *sbi, void *buf,
				const struct xmfs_data_extent *extents,
				const size_t *write_lens,
				unsigned int extent_count);
int xmfs_urma_write_logs(struct xmfs_sb_info *sbi, unsigned long log_base,
			 int slot_start, const struct xmfs_log *logs,
			 unsigned int count);
#endif
#ifdef CONFIG_XMFS_FS_URMA
void *urma_pool_acquire_nslots(struct xmfs_urma_pool *pool, int nr, u32 *slots);
void *urma_pool_acquire_nslots_nowait(struct xmfs_urma_pool *pool, int nr,
				      u32 *slots);
void urma_pool_release_nslots(struct xmfs_urma_pool *pool, int nr,
			      const u32 *slots);
#endif
int xmfs_urma_read_ubuf(struct xmfs_sb_info *sbi, void __user *buf,
			struct xmfs_read_extent *exts, int ext_cnt,
			size_t size);
int xmfs_urma_post_read(struct xmfs_sb_info *sbi, void *dst, size_t len,
			unsigned long packed, void (*done)(void *data, int err),
			void *data, bool nowait);
void xmfs_prefetch_worker(struct work_struct *work);

static inline int xmfs_data_write(struct xmfs_sb_info *sbi,
				  unsigned long offset, const void *buf,
				  unsigned long size)
{
	unsigned long off = xmfs_addr_offset(offset);

	if (xmfs_addr_use_ldst(sbi, offset)) {
		memcpy(sbi->kaddr + off, buf, size);
		return 0;
	}
	return xmfs_pmem_write(sbi, offset, buf, size);
}

static inline int xmfs_data_read(struct xmfs_sb_info *sbi, unsigned long offset,
				 void *buf, unsigned long size)
{
	unsigned long off = xmfs_addr_offset(offset);

	if (xmfs_addr_use_ldst(sbi, offset)) {
		memcpy(buf, sbi->kaddr + off, size);
		return 0;
	}
	return xmfs_pmem_read(sbi, offset, buf, size);
}

int xmfs_gc_main(struct xmfs_sb_info *sbi);
int xmfs_inode_eq(struct inode *inode, void *_ino);
int xmfs_inode_set(struct inode *inode, void *_ino);
unsigned int xmfs_inode_table_sync_nlink(struct xmfs_inode_table *tbl,
					 unsigned long ino);
bool xmfs_inode_table_dir_empty(struct xmfs_inode_table *tbl,
				unsigned long ino);
unsigned int xmfs_inode_table_dir_nlink(struct xmfs_inode_table *tbl,
					unsigned long ino);
bool xmfs_dir_set_nlink(struct xmfs_sb_info *sbi, struct inode *dir);
bool xmfs_inode_table_remove(struct xmfs_inode_table *tbl, unsigned long ino,
			     unsigned long p_ino, const char *name);
int xmfs_inode_table_rename(struct xmfs_inode_table *tbl, unsigned long ino,
			    unsigned long old_pino, const char *old_name,
			    unsigned long new_pino, const char *new_name,
			    bool noreplace, unsigned long *victim_ino,
			    unsigned int *victim_nlink);
void xmfs_inode_table_add_entry(struct xmfs_inode_table *tbl,
				struct inode *inode, struct inode *dir,
				struct dentry *dentry, umode_t mode,
				unsigned int nlink, loff_t size);
void xmfs_itable_note(struct xmfs_inode_table *tbl, unsigned long idx);
struct xmfs_inode_table *xmfs_inode_table_get(struct xmfs_sb_info *sbi);
void xmfs_inode_table_put(struct xmfs_sb_info *sbi);
void xmfs_replay_plays_gc(struct xmfs_sb_info *sbi);
void xmfs_clear_inode_bits(struct xmfs_sb_info *sbi, unsigned long ino);
ssize_t xmfs_listxattr(struct dentry *dentry, char *buffer, size_t size);
int xmfs_initxattrs(struct inode *inode, const struct xattr *xattr_array,
		    void *fs_info);
int xmfs_replay_new_entries(struct xmfs_sb_info *sbi, struct dentry *dentry,
			    unsigned long last_update);
ssize_t xmfs_simple_xattr_list(struct inode *inode,
			       struct simple_xattrs *xattrs, char *buffer,
			       size_t size);
int xmfs_xattr_list_one(char **buffer, ssize_t *remaining_size,
			const char *name);
int xmfs_simple_xattr_get(struct simple_xattrs *xattrs, const char *name,
			  void *buffer, size_t size);
struct simple_xattr *xmfs_simple_xattr_set(struct simple_xattrs *xattrs,
					   const char *name, const void *value,
					   size_t size, int flags);
struct simple_xattr *xmfs_simple_xattr_alloc(const void *value, size_t size);
void xmfs_simple_xattrs_init(struct simple_xattrs *xattrs);
void xmfs_simple_xattrs_free(struct simple_xattrs *xattrs, size_t *freed_space);
size_t xmfs_simple_xattr_space(const char *name, size_t size);
void xmfs_simple_xattr_free(struct simple_xattr *xattr);
long xmfs_common_fallocate(struct inode *inode, int mode, loff_t offset,
			   loff_t len);
int xmfs_urma_register(struct xmfs_sb_info *sbi, struct xmfs_fs_context *ctx);
void xmfs_urma_stop_pollers(struct xmfs_sb_info *sbi);
void xmfs_urma_unregister(struct xmfs_sb_info *sbi);
int xmfs_urma_import(struct xmfs_sb_info *sbi, struct xmfs_fs_context *ctx);
void xmfs_urma_unimport(struct xmfs_sb_info *sbi);
int xmfs_urma_send(struct xmfs_sb_info *sbi, struct xmfs_urma_msg *msg);
void xmfs_host_handle_urma_request(struct xmfs_sb_info *sbi, int slave_i,
				   struct xmfs_rw_msg *req,
				   struct xmfs_rw_msg *grant);
#ifdef CONFIG_XMFS_FS_URMA
int xmfs_urma_fill_write_page(struct xmfs_sb_info *sbi,
			      struct ubcore_jfs_wr *wr,
			      struct xmfs_urma_msg *msg, int slot);
#endif
int xmfs_urma_write_ubuf(struct xmfs_sb_info *sbi, void __user *buf,
			 size_t size, unsigned long offset);
int xmfs_urma_write_ubuf_extents(struct xmfs_sb_info *sbi, void __user *buf,
				 const struct xmfs_data_extent *extents,
				 const size_t *write_lens,
				 unsigned int extent_count);


static inline struct xmfs_inode_info *XMFS_I(struct inode *inode)
{
	return container_of(inode, struct xmfs_inode_info, vfs_inode);
}

/* Remember an extent this mount published before its log is visible. */
static inline void xmfs_note_local_page(struct inode *inode, unsigned long index,
					unsigned long addr)
{
	if (!inode || !addr)
		return;
	xa_store(&XMFS_I(inode)->local_pages, index, (void *)addr, GFP_KERNEL);
}

static inline int local_update_log_and_data(struct xmfs_sb_info *sbi,
					    unsigned long offset,
					    unsigned long size)
{
	switch (sbi->mode) {
	case XMFS_SHARED_MEM_MODE:
	case XMFS_HYBRID_MODE:
		return 0;
	case XMFS_URMA_MODE:
		return xmfs_pmem_read(sbi, offset, sbi->urma_cfg.urma_local_va,
				      size);
	default:
		return -EINVAL;
	}
}

static inline bool xmfs_meta_use_ldst(struct xmfs_sb_info *sbi)
{
	if (sbi->mode == XMFS_SHARED_MEM_MODE ||
	    sbi->mode == XMFS_HYBRID_MODE)
		return true;
#ifdef CONFIG_XMFS_FS_URMA
	/*
	 * Slave mount imports Host's pool into remote_seg before it has an
	 * id (>0). Treat that as "metadata lives on Host", same as after
	 * id assignment. Otherwise early get_*_and_copy() reaches
	 * copy_mc_to_kernel(sbi->kaddr + ...) with a NULL/empty local
	 * pool (loop device) and returns a fake "hardware memory error".
	 */
	if (sbi->mode == XMFS_URMA_MODE && sbi->urma_cfg.remote_seg)
		return false;
#endif
	return sbi->id == 0;
}

static inline int get_meta_and_copy(struct xmfs_sb_info *sbi,
				    unsigned long offset, void *addr,
				    unsigned long size, void *local_addr,
				    unsigned long local_offset)
{
	if (!addr)
		return -EINVAL;
	if (xmfs_meta_use_ldst(sbi)) {
		if (!sbi->kaddr)
			return -EINVAL;
		if (offset > xmfs_node_limit(sbi, 0) - size)
			return -EINVAL;
		return copy_mc_to_kernel(addr, sbi->kaddr + offset, size);
	}
	if (offset > xmfs_node_limit(sbi, 0) - size)
		return -EINVAL;

	switch (sbi->mode) {
	case XMFS_URMA_MODE:
#ifdef CONFIG_XMFS_FS_URMA
		if (!local_addr) {
			int err;
			struct xmfs_urma_msg msg;
			unsigned int nr_pages =
				DIV_ROUND_UP(size, PAGE_SIZE);
			u32 *slots;
			void *bounce;

			/*
			 * URMA READ dst must sit inside the registered
			 * staging segment. Caller buffers (kmalloc) are not.
			 */
			slots = kcalloc(nr_pages, sizeof(*slots), GFP_KERNEL);
			if (!slots)
				return -ENOMEM;
			bounce = urma_pool_acquire_nslots(&sbi->urma_cfg.pool,
							  nr_pages, slots);
			if (!bounce) {
				kfree(slots);
				return -ENOMEM;
			}
			memset(&msg, 0, sizeof(msg));
			msg.ops = XMFS_URMA_READ;
			msg.offset = offset;
			msg.len = size;
			msg.local_addr = bounce;
			err = xmfs_urma_send(sbi, &msg);
			if (!err)
				memcpy(addr, bounce, size);
			urma_pool_release_nslots(&sbi->urma_cfg.pool, nr_pages,
						 slots);
			kfree(slots);
			return err;
		}
		return copy_mc_to_kernel(addr,
					 local_addr + offset - local_offset,
					 size);
#else
		return -EOPNOTSUPP;
#endif
	default:
		return -EINVAL;
	}
}

static inline int get_data_and_copy(struct xmfs_sb_info *sbi,
				    unsigned long offset, void *addr,
				    unsigned long size, void *local_addr,
				    unsigned long local_offset)
{
	int err;
	struct xmfs_urma_msg msg;
	unsigned long off = xmfs_addr_offset(offset);
	u32 node = xmfs_addr_node(offset);
	unsigned long limit = xmfs_node_limit(sbi, node);

	if (!addr)
		return -EINVAL;
	if (!limit || off >= limit || size > limit - off)
		return -EINVAL;

	if (xmfs_addr_use_ldst(sbi, offset))
		return copy_mc_to_kernel(addr, sbi->kaddr + off, size);
	if (sbi->mode != XMFS_URMA_MODE && sbi->mode != XMFS_HYBRID_MODE)
		return -EINVAL;
	if (local_addr)
		return copy_mc_to_kernel(addr,
					 local_addr + off - local_offset,
					 size);
	msg.ops = XMFS_URMA_READ;
	msg.offset = offset;
	msg.len = size;
	msg.local_addr = addr;
	err = xmfs_urma_send(sbi, &msg);
	return err;
}

static inline void *get_meta(struct xmfs_sb_info *sbi, unsigned long offset,
			     unsigned long size)
{
	if (xmfs_meta_use_ldst(sbi)) {
		if (!sbi->kaddr)
			return NULL;
		if (offset > xmfs_node_limit(sbi, 0) - size)
			return NULL;
		return sbi->kaddr + offset;
	}
	if (offset > xmfs_node_limit(sbi, 0) - size)
		return NULL;

	switch (sbi->mode) {
	case XMFS_URMA_MODE: {
#ifdef CONFIG_XMFS_FS_URMA
		struct xmfs_urma_msg msg;
		int err = 0;
		unsigned int nr_pages = DIV_ROUND_UP(size, PAGE_SIZE);
		u32 *slots;
		void *bounce;
		void *result;

		result = vmalloc(size);
		if (!result)
			return NULL;
		slots = kcalloc(nr_pages, sizeof(*slots), GFP_KERNEL);
		if (!slots) {
			vfree(result);
			return NULL;
		}
		bounce = urma_pool_acquire_nslots(&sbi->urma_cfg.pool, nr_pages,
						 slots);
		if (!bounce) {
			kfree(slots);
			vfree(result);
			return NULL;
		}
		memset(&msg, 0, sizeof(msg));
		msg.ops = XMFS_URMA_READ;
		msg.offset = offset;
		msg.len = size;
		msg.local_addr = bounce;
		err = xmfs_urma_send(sbi, &msg);
		if (!err)
			memcpy(result, bounce, size);
		urma_pool_release_nslots(&sbi->urma_cfg.pool, nr_pages, slots);
		kfree(slots);
		if (err) {
			/*
			 * -11 is -EAGAIN: xmfs_urma_send_and_wait_jetty()
			 * turns a wait timeout (return 0) or URMA_ERROR
			 * into -EAGAIN. The wait line just above has the
			 * offset and length.
			 */
			xmfs_info(sbi->sb,
				  "posix get_meta err %d off %lu len %lu caller %pS",
				  err, offset, size,
				  __builtin_return_address(0));
			vfree(result);
			return NULL;
		}
		return result;
#else
		return NULL;
#endif
	}
	default:
		return NULL;
	}
}

static inline void put_meta(struct xmfs_sb_info *sbi, void *local_addr)
{
	/*
	 * Mirror put_data(): Host URMA (and HYBRID) use LD/ST, so get_meta()
	 * returns a pointer into sbi->kaddr. Blindly vfree()'ing that on
	 * mode==URMA panics in xmfs_finalize_host_mount -> xmfs_add_log_v3
	 * -> put_xmsi. Only bounce buffers from the remote-meta path are
	 * vmalloc'd and need freeing.
	 */
	if (sbi->mode == XMFS_SHARED_MEM_MODE)
		return;
	if (local_addr && sbi->kaddr && local_addr >= sbi->kaddr &&
	    local_addr < sbi->kaddr + sbi->len)
		return;
	vfree(local_addr);
}

static inline void *get_data(struct xmfs_sb_info *sbi, unsigned long offset,
			     unsigned long size)
{
	struct xmfs_urma_msg msg;
	int err = 0;
	void *local_addr;
	unsigned long off = xmfs_addr_offset(offset);

	if (xmfs_addr_use_ldst(sbi, offset))
		return sbi->kaddr + off;
	if (sbi->mode != XMFS_URMA_MODE && sbi->mode != XMFS_HYBRID_MODE)
		return NULL;

	local_addr = vmalloc(size);
	if (!local_addr)
		return local_addr;
	msg.ops = XMFS_URMA_READ;
	msg.offset = offset;
	msg.len = size;
	msg.local_addr = local_addr;
	err = xmfs_urma_send(sbi, &msg);
	if (err) {
		xmfs_info(sbi->sb,
			  "posix get_data err %d off %lu len %lu caller %pS",
			  err, offset, size, __builtin_return_address(0));
		vfree(local_addr);
		local_addr = NULL;
	}
	return local_addr;
}

static inline void put_data(struct xmfs_sb_info *sbi, void *local_addr)
{
	if (sbi->mode == XMFS_SHARED_MEM_MODE)
		return;
	if (local_addr && local_addr >= sbi->kaddr &&
	    local_addr < sbi->kaddr + sbi->len)
		return;
	vfree(local_addr);
}

static inline struct xmfs_sb_index *get_xmsi(struct xmfs_sb_info *sbi)
{
	return (struct xmfs_sb_index *)get_meta(sbi, SB_OFFSET,
						sizeof(struct xmfs_sb_index));
}

static inline void put_xmsi(struct xmfs_sb_info *sbi, void *local_buf)
{
	put_meta(sbi, local_buf);
}

static inline int get_xmsi_and_copy(struct xmfs_sb_info *sbi,
				    struct xmfs_sb_index *xmsi)
{
	return get_meta_and_copy(sbi, SB_OFFSET, xmsi,
				 sizeof(struct xmfs_sb_index), NULL, 0);
}

static inline struct xmfs_log *get_log(struct xmfs_sb_info *sbi,
				       unsigned long offset)
{
	return (struct xmfs_log *)get_meta(sbi, offset,
					   sizeof(struct xmfs_log));
}

static inline void put_log(struct xmfs_sb_info *sbi, void *local_buf)
{
	put_meta(sbi, local_buf);
}

static inline int get_log_and_copy(struct xmfs_sb_info *sbi,
				   unsigned long offset, struct xmfs_log *log)
{
	return get_meta_and_copy(sbi, offset, log, sizeof(struct xmfs_log),
				 NULL, 0);
}

static inline struct xmfs_log_trunk *get_log_trunk(struct xmfs_sb_info *sbi,
						   unsigned long offset)
{
	return (struct xmfs_log_trunk *)get_meta(sbi, offset, 2097152);
}

static inline struct xmfs_log_trunk *
get_log_trunk_meta(struct xmfs_sb_info *sbi, unsigned long offset)
{
	return (struct xmfs_log_trunk *)get_meta(sbi, offset,
						 sizeof(struct xmfs_log_trunk));
}

static inline struct xmfs_log_trunk *
get_log_trunk_data(struct xmfs_sb_info *sbi, unsigned long offset,
		   unsigned long idx)
{
	return (struct xmfs_log_trunk *)get_meta(sbi, offset,
						 sizeof(struct xmfs_log_trunk) +
						 idx * sizeof(struct xmfs_log));
}

static inline void put_log_trunk(struct xmfs_sb_info *sbi, void *local_buf)
{
	put_meta(sbi, local_buf);
}

static inline int get_log_trunk_and_copy(struct xmfs_sb_info *sbi,
					 unsigned long offset,
					 struct xmfs_log_trunk *xmlt,
					 bool get_full_trunk)
{
	if (get_full_trunk)
		return get_meta_and_copy(sbi, offset, xmlt, sbi->trunk_size,
					 NULL, 0);
	return get_meta_and_copy(sbi, offset, xmlt,
				 sizeof(struct xmfs_log_trunk), NULL, 0);
}

static inline struct mount_msg_info *get_mnt_msg(struct xmfs_sb_info *sbi)
{
	return (struct mount_msg_info *)get_meta(sbi, MOUNT_MSG_OFFSET,
						 sizeof(struct mount_msg_info));
}

static inline void put_mnt_msg(struct xmfs_sb_info *sbi, void *local_buf)
{
	put_meta(sbi, local_buf);
}

static inline int get_mnt_msg_and_copy(struct xmfs_sb_info *sbi,
				       struct mount_msg_info *mm_info)
{
	return get_meta_and_copy(sbi, MOUNT_MSG_OFFSET, mm_info,
				 sizeof(struct mount_msg_info), NULL, 0);
}

static inline int mnt_msg_write(struct xmfs_sb_info *sbi, int id, char c)
{
	switch (sbi->mode) {
	case XMFS_SHARED_MEM_MODE:
	case XMFS_HYBRID_MODE: {
		struct mount_msg_info *mm_info = sbi->kaddr + MOUNT_MSG_OFFSET;

		return mm_info->msg[id] = c;
	}
	case XMFS_URMA_MODE:
		return xmfs_pmem_write(sbi,
				       MOUNT_MSG_OFFSET +
					       offsetof(struct mount_msg_info,
							msg) +
					       id,
				       &c, 1) ?
			       -1 :
			       c;
	default:
		return -1;
	}
}

static inline int xmfs_cas(struct xmfs_sb_info *sbi, int old, int new)
{
	switch (sbi->mode) {
	case XMFS_SHARED_MEM_MODE:
	case XMFS_HYBRID_MODE: {
		struct mount_msg_info *mm_info = sbi->kaddr + MOUNT_MSG_OFFSET;

		return atomic_cmpxchg(&mm_info->id, old, new);
	}
	case XMFS_URMA_MODE: {
		int ret = xmfs_pmem_cas(sbi,
					MOUNT_MSG_OFFSET +
						offsetof(struct mount_msg_info,
							 id),
					(u64)old, (u64)new);

		return (ret == 0) ? old : 0;
	}
	default:
		return 0;
	}
}

static inline int xmfs_atomic_read(struct xmfs_sb_info *sbi,
				   struct mount_msg_info *mm_info)
{
	return atomic_read(&mm_info->id);
}

#endif
