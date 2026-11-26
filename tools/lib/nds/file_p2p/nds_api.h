/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __NDS_API_H__
#define __NDS_API_H__

#include <stdint.h>
#include <sys/types.h>
#include <time.h>	/* struct timespec for nds_io_getevents */

/*
 * NDS — userspace API for NPU HBM ↔ NVMe P2P I/O (GDS-like, async).
 *
 * Typical usage:
 *
 *   1. Initialize NDS, then register each filesystem as it becomes available:
 *        struct nds_init_param ip = { 0 };
 *        int fds[] = { file_fd };
 *        struct nds_fs_desc fs = {
 *            .fs_fd = fds,
 *            .fs_fd_cnt = 1,
 *        };
 *        nds_init(&ip);
 *        assert(ip.version == P2P_UAPI_VERSION);
 *        nds_register_fs(&fs);
 *      Call nds_register_fs() again to add filesystems after initialization.
 *      Each device fd learns its NPU from the first buffer used with that fd.
 *
 *   2. (Optional) Register one or more HBM / CMB ranges:
 *        struct nds_mem_desc mem = { .ranges = ranges, .nr = nr };
 *        nds_register_mem(&mem);
 *      Later I/Os that use those VAs set NDS_IO_F_REGISTERED_MEM; the kernel
 *      translates the vectors using the process-wide registration table.
 *
 *   3. Create an I/O context and submit work (Linux-AIO style):
 *        struct nds_io_ctx *ctx;
 *        nds_io_new_ctx(&(struct nds_io_ctx_param){ .max_io_cnt = N }, &ctx);
 *        struct nds_io_vec iov = {
 *            .buf_addr = ...,
 *            .buf_len  = ...,
 *        };
 *
 *        struct nds_io_cb cb = {
 *            .opcode   = NDS_IO_OP_PREAD,
 *            .obj      = { .fd = file_fd },
 *            .offset   = ...,
 *            .iov      = &iov,
 *            .iov_cnt  = 1,
 *            .rw_flags = 0,          // or NDS_IO_F_REGISTERED_MEM
 *            .host_pid = 0,          // must be 0 with REGISTERED_MEM
 *            .user_data = cookie,    // echoed in completion events
 *        };
 *        nds_io_submit(ctx, 1, &cb);
 *        nds_io_getevents(ctx, 1, 1, events, NULL);
 *
 *   4. Tear down: destroy ctx → unregister mem → nds_exit().
 *
 * Conventions:
 *   - All functions return 0 / positive count on success, or -errno on failure.
 *   - I/O is async only (no synchronous pread/pwrite helpers).
 *   - Targets are open file or block-device FDs. Paths are not accepted.
 *   - The file offset and the address and length of each merged physical
 *     segment must align to the device logical block size. A regular-file
 *     write also needs filesystem-block alignment. One logical I/O is limited
 *     to P2P_MAX_IO_BYTES.
 *   - reserved fields must be zero.
 */

#define NDS_IO_MAX_IO_CNT 1024u
#define NDS_IO_MAX_IOV 65536u

#define NDS_MEM_MAX_RANGES 8192u

struct nds_io_ctx;

struct nds_init_param {
	uint32_t flags;			/* must be 0 */
	uint32_t reserved1;		/* must be 0 */
	uint32_t version;		/* output: kernel UAPI version on success */
	uint32_t reserved2;		/* must be 0 */
	uint64_t reserved3[4];		/* must be zero when unused */
};

/* File, directory or block-device fds for filesystem and queue validation. */
struct nds_fs_desc {
	int32_t *fs_fd;
	uint32_t fs_fd_cnt;
	uint32_t reserved;
};

struct nds_mem_range {
	uint64_t addr;
	uint64_t size;
};

struct nds_mem_desc {
	const struct nds_mem_range *ranges;
	uint32_t nr;
	uint32_t flags;			/* must be 0 */
	uint64_t reserved[4];		/* must be zero */
};

/* max_io_cnt: accepts 1..NDS_IO_MAX_IO_CNT as a queue-size hint but does
 * not enforce an outstanding-I/O budget in the library. flags and reserved
 * must be zero.
 */
struct nds_io_ctx_param {
	uint32_t max_io_cnt;
	uint32_t flags;
	uint64_t reserved;
};

/* I/O target: an open file or block-device fd. */
struct nds_io_obj {
	uint64_t reserved;          /* must be zero */
	union {
		uint64_t _data;
		int32_t fd;		/* open file / block-device fd */
	};
};

#define NDS_IO_OP_PREAD  0u	/* read one or more buffers */
#define NDS_IO_OP_PWRITE 1u /* write one or more buffers */

/* Buffer was previously registered with nds_register_mem(). */
#define NDS_IO_F_REGISTERED_MEM (1u << 0)
#define NDS_IO_F_MASK           NDS_IO_F_REGISTERED_MEM

struct nds_io_vec {
	uint64_t buf_addr;
	uint32_t buf_len;
	uint32_t reserved;		/* must be zero; layout matches p2p_iov */
};

/*
 * One async I/O request. Fill an array of these and pass to nds_io_submit().
 *
 * iov / iov_cnt describe the HBM (or CMB) VA windows for this transfer.
 * With NDS_IO_F_REGISTERED_MEM, iov[0] selects a region previously passed to
 * nds_register_mem(); the kernel requires every vector to fit that
 * range. Otherwise buffers are one-shot.
 *
 * offset is the byte offset in obj.fd; the kernel maps it to the underlying
 * blocks (no FIEMAP / fallocate step in userspace). Filesystem alignment and
 * CPU-access fallbacks report errors in completion events. A short transfer
 * reports its actual byte count. Callers must exclusively manage files and
 * keep mappings stable through I/O.
 */
struct nds_io_cb {
	uint32_t opcode;		/* NDS_IO_OP_* */
	uint32_t rw_flags;		/* NDS_IO_F_* bitmask */
	struct nds_io_obj obj;
	uint64_t offset;		/* byte offset in the target object */
	uint64_t user_data;		/* opaque cookie, returned in events */
	const struct nds_io_vec *iov;
	uint32_t iov_cnt;
	/*
	 * For one-shot I/O, use 0 or the PID of the calling process.
	 * Must be 0 when NDS_IO_F_REGISTERED_MEM is set.
	 */
	int32_t host_pid;
	uint64_t reserved[2];		/* must be zero */
};

/* One completion. Layout matches kernel struct p2p_io_event (48B).
 * res is the transferred byte count (including a short count) or -errno;
 * reserved must be zero. Compare a nonnegative res with the iov total to
 * detect a short transfer.
 */
struct nds_io_event {
	uint64_t user_data;
	int64_t res;
	uint64_t reserved[4];
};

/*
 * Process-wide initialization and teardown via /dev/p2p_device.
 * Call nds_init() once from one thread; it is not thread-safe or re-entrant.
 * Do not call nds_exit() concurrently with any NDS operation.
 */
int nds_init(struct nds_init_param *param);
int nds_exit(void);

int nds_register_fs(const struct nds_fs_desc *desc);
int nds_unregister_fs(const struct nds_fs_desc *desc);

/*
 * Register ranges in one or more calls. One registered I/O may use any
 * registered ranges. Each vector must fit in one range. An unregistered
 * address or a vector that crosses a range boundary returns -ERANGE.
 *
 * Supply 1..NDS_MEM_MAX_RANGES per call. Flags and reserved fields must be zero.
 * Ranges may be unsorted. Empty or overlapping input ranges return -EINVAL.
 * Overlap with an existing registration returns -EEXIST.
 * Unregister any subset of exact (addr, size) pairs in any order. The kernel
 * waits for I/O using those ranges before releasing them. Keep allocations
 * live until unregister or nds_exit returns.
 */
int nds_register_mem(const struct nds_mem_desc *desc);
int nds_unregister_mem(const struct nds_mem_desc *desc);

/*
 * Create / destroy a per-queue I/O context. Destroy closes the fd, waits for
 * outstanding I/O and frees @ctx. The caller owns the pointer until destroy;
 * double destroy (or any use after destroy) is undefined behavior. Do not call
 * nds_io_getevents concurrently with destroy on the same ctx: the caller must
 * stop all other uses of the context before destroy.
 */
int nds_io_new_ctx(const struct nds_io_ctx_param *param,
		   struct nds_io_ctx **ctx);
int nds_io_destroy_ctx(struct nds_io_ctx *ctx);

/*
 * Submit nr control blocks. Returns the number accepted, or -errno.
 *
 * Each iocb is one logical I/O: its iov[] is scatter-gather on a single
 * obj.fd / offset and completes as one event (user_data). Different iocbs
 * may target different files; the library submits the valid prefix as
 * independent IOCTL_SUBMIT_IO items without cross-iocb merging.
 *
 * Fail-stop like Linux io_submit: on a mid-batch failure return the count
 * of iocbs already accepted (positive); the failed iocb's errno is not
 * returned. If nothing was accepted, return -errno. Accepted I/Os are not
 * rolled back — reap them with nds_io_getevents().
 */
int nds_io_submit(struct nds_io_ctx *ctx, int nr,
		  const struct nds_io_cb *iocb);

/*
 * Wait for at least min_nr completions, up to nr.
 * timeout NULL = wait forever; {0,0} = non-blocking.
 * On success returns the number of events filled (>= 0); on failure -errno.
 * Returns all ready events immediately when every accepted, unreaped request
 * has completed, even if that count is less than min_nr. When no I/Os are
 * outstanding, this includes an immediate 0 return even if min_nr > 0.
 * Must not run concurrently with nds_io_destroy_ctx on the same ctx.
 */
int nds_io_getevents(struct nds_io_ctx *ctx, int min_nr,
		     int nr, struct nds_io_event *events,
		     struct timespec *timeout);

#endif
