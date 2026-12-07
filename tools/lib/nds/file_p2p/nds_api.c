// SPDX-License-Identifier: GPL-2.0
/*
 * NDS — a GDS-aligned userspace API for NPU HBM ↔ NVMe P2P I/O.
 *
 * NDS does not link against file_p2p_api; it shares p2p_common with file_p2p
 * for device open / topo / FIEMAP only. The two userspace APIs evolve
 * independently on top of the same kernel UAPI (linux/nds_p2p.h).
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
#include <stddef.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <time.h>
#include <limits.h>
#include <stdint.h>

#include <linux/fiemap.h>

#include "nds_api_internal.h"
#include "nds_write_fb.h"
#include <linux/nds_p2p.h>
#include "p2p_common.h"

#define NS_PER_SEC UINT64_C(1000000000)

_Static_assert(sizeof(struct nds_io_vec) == sizeof(struct p2p_iov),
	       "nds_io_vec must match p2p_iov for zero-copy submission");
_Static_assert(NDS_IO_MAX_IO_CNT <= P2P_MAX_IO_NR,
	       "NDS submit size must fit the kernel batch ioctl");
_Static_assert(_Alignof(struct nds_io_vec) == _Alignof(struct p2p_iov),
	       "nds_io_vec alignment must match p2p_iov");
_Static_assert(offsetof(struct nds_io_vec, buf_addr) ==
		       offsetof(struct p2p_iov, addr) &&
	       offsetof(struct nds_io_vec, buf_len) ==
		       offsetof(struct p2p_iov, size) &&
	       offsetof(struct nds_io_vec, reserved) ==
		       offsetof(struct p2p_iov, reserved),
	       "nds_io_vec field layout must match p2p_iov");
_Static_assert(sizeof(struct nds_io_event) == sizeof(struct p2p_io_event),
	       "nds_io_event must match p2p_io_event for zero-copy getevents");
_Static_assert(sizeof(struct nds_io_event) == 48,
	       "nds_io_event / p2p_io_event are user_data + res + reserved[4]");
_Static_assert(offsetof(struct nds_io_event, user_data) ==
		       offsetof(struct p2p_io_event, user_data) &&
	       offsetof(struct nds_io_event, res) ==
		       offsetof(struct p2p_io_event, res) &&
	       offsetof(struct nds_io_event, reserved) ==
		       offsetof(struct p2p_io_event, reserved),
	       "nds_io_event field layout must match p2p_io_event");
_Static_assert(sizeof(struct nds_mem_range) == sizeof(struct p2p_mem_range) &&
	       offsetof(struct nds_mem_range, addr) ==
		       offsetof(struct p2p_mem_range, addr) &&
	       offsetof(struct nds_mem_range, size) ==
		       offsetof(struct p2p_mem_range, size),
	       "nds_mem_range must match p2p_mem_range for zero-copy registration");
_Static_assert(NDS_MEM_MAX_RANGES <= P2P_MEM_MAX_RANGES,
	       "NDS group size must fit the kernel registration ioctl");

struct nds_state {
	int book_fd;   /* per-fd VA table for nds_register_mem / nds_unregister_mem */
	int topo_fd;   /* filesystem topology ownership */
	uint32_t version;
	struct nds_wfb_config wfb_config;
};

static struct nds_state g_state = {
	.book_fd = -1,
	.topo_fd = -1,
};

static int is_init(void)
{
	return g_state.book_fd >= 0 && g_state.topo_fd >= 0;
}

static int topo_fd_to_devt(int32_t topo_fd, dev_t *dev_id)
{
	struct stat st;

	if (fstat(topo_fd, &st) < 0)
		return -errno;
	if (S_ISBLK(st.st_mode))
		*dev_id = st.st_rdev;
	else if (S_ISREG(st.st_mode))
		*dev_id = st.st_dev;
	else
		return -EINVAL;
	return 0;
}

/* ------------------------------------------------------------------ */
/* Public NDS API                                                     */
/* ------------------------------------------------------------------ */

int nds_init(struct nds_init_param *param)
{
	uint32_t version;
	uint32_t topo_version;
	int ret;

	/* Not thread-safe: see nds_api.h. Concurrent init is undefined. */
	if (!param || param->flags || param->reserved1 || param->reserved2 || is_init() ||
	    param->reserved3[0] || param->reserved3[1] || param->reserved3[2] ||
	    param->reserved3[3])
		return -EINVAL;

	/* Keep memory registration and topology ownership on separate fds. */
	g_state.book_fd = p2p_open_dev();
	if (g_state.book_fd < 0)
		return g_state.book_fd;
	ret = p2p_check_uapi(g_state.book_fd, &version);
	if (ret)
		goto close_book;

	g_state.topo_fd = p2p_open_dev();
	if (g_state.topo_fd < 0) {
		ret = g_state.topo_fd;
		goto close_book;
	}
	ret = p2p_check_uapi(g_state.topo_fd, &topo_version);
	if (ret)
		goto close_topo;
	if (topo_version != version) {
		ret = -EPROTONOSUPPORT;
		goto close_topo;
	}

	if (version == NDS_WRITE_FB_UAPI_VERSION) {
		ret = nds_wfb_configure(&g_state.wfb_config);
		if (ret)
			goto close_topo;
	}
	g_state.version = version;
	param->version = version;
	return 0;

close_topo:
	close(g_state.topo_fd);
	g_state.topo_fd = -1;
close_book:
	close(g_state.book_fd);
	g_state.book_fd = -1;
	return ret;
}

int nds_register_fs(const struct nds_fs_desc *desc)
{
	dev_t dev_id = 0;
	uint32_t i;
	int ret;

	if (!desc || !desc->fs_fd || !desc->fs_fd_cnt || desc->reserved)
		return -EINVAL;

	/* Register every supplied topology for the lifetime of topo_fd. */
	for (i = 0; i < desc->fs_fd_cnt; i++) {
		ret = topo_fd_to_devt(desc->fs_fd[i], &dev_id);
		if (!ret)
			ret = p2p_add_topo(g_state.topo_fd, dev_id);
		if (ret) {
			fprintf(stderr, "nds: add topology for fd %d failed %d\n",
				desc->fs_fd[i], ret);
			if (i) {
				const struct nds_fs_desc done = {
					.fs_fd = desc->fs_fd,
					.fs_fd_cnt = i,
				};

				nds_unregister_fs(&done);
			}
			return ret;
		}
	}
	return 0;
}

int nds_unregister_fs(const struct nds_fs_desc *desc)
{
	uint32_t i;
	int ret;

	if (!desc || !desc->fs_fd || !desc->fs_fd_cnt || desc->reserved)
		return -EINVAL;

	for (i = 0; i < desc->fs_fd_cnt; i++) {
		ret = p2p_del_topo_fd(g_state.topo_fd, desc->fs_fd[i]);
		if (ret) {
			fprintf(stderr, "nds: delete topology for fd %d failed %d\n",
				desc->fs_fd[i], ret);
			if (i) {
				const struct nds_fs_desc done = {
					.fs_fd = desc->fs_fd,
					.fs_fd_cnt = i,
				};

				nds_register_fs(&done);
			}
			return ret;
		}
	}
	return 0;
}

int nds_exit(void)
{
	/* Closing book_fd revokes and unpins all remaining registered ranges in kernel. */
	close(g_state.topo_fd);
	g_state.topo_fd = -1;
	close(g_state.book_fd);
	g_state.book_fd = -1;
	g_state.version = 0;
	return 0;
}

static int nds_mem_desc_valid(const struct nds_mem_desc *desc)
{
	return desc && desc->ranges && desc->nr && desc->nr <= NDS_MEM_MAX_RANGES &&
	       !desc->flags && !desc->reserved[0] && !desc->reserved[1] &&
	       !desc->reserved[2] && !desc->reserved[3];
}

int nds_register_mem(const struct nds_mem_desc *desc)
{
	struct p2p_mem_register_param p = { 0 };

	if (!nds_mem_desc_valid(desc))
		return -EINVAL;
	if (g_state.book_fd < 0)
		return -EINVAL;

	p.ranges = (uint64_t)(uintptr_t)desc->ranges;
	p.nr = desc->nr;
	if (ioctl(g_state.book_fd, IOCTL_REGISTER_MEM, &p) < 0) {
		int ret = -errno;

		fprintf(stderr,
			"nds: register memory addr=0x%llx size=%llu ranges=%u failed %d\n",
			(unsigned long long)desc->ranges[0].addr,
			(unsigned long long)desc->ranges[0].size, desc->nr, ret);
		return ret;
	}
	return 0;
}

int nds_unregister_mem(const struct nds_mem_desc *desc)
{
	struct p2p_mem_unregister_param p = { 0 };

	if (!nds_mem_desc_valid(desc))
		return -EINVAL;
	if (g_state.book_fd < 0)
		return -EINVAL;

	p.ranges = (uint64_t)(uintptr_t)desc->ranges;
	p.nr = desc->nr;
	if (ioctl(g_state.book_fd, IOCTL_UNREGISTER_MEM, &p) < 0) {
		int ret = -errno;

		fprintf(stderr,
			"nds: unregister memory addr=0x%llx size=%llu ranges=%u failed %d\n",
			(unsigned long long)desc->ranges[0].addr,
			(unsigned long long)desc->ranges[0].size, desc->nr, ret);
		return ret;
	}
	return 0;
}

int nds_io_new_ctx(const struct nds_io_ctx_param *param, struct nds_io_ctx **ctx)
{
	struct nds_io_ctx *c;
	int fd, err;

	if (!param || !ctx)
		return -EINVAL;
	if (!param->max_io_cnt || param->max_io_cnt > NDS_IO_MAX_IO_CNT ||
	    param->flags || param->reserved)
		return -EINVAL;

	c = calloc(1, sizeof(*c));
	if (!c)
		return -ENOMEM;

	fd = p2p_open_dev();
	if (fd < 0) {
		free(c);
		return fd;
	}
	err = pthread_mutex_init(&c->wfb_init_lock, NULL);
	if (err) {
		close(fd);
		free(c);
		return -err;
	}
	atomic_init(&c->kern_inflight, 0);
	atomic_init(&c->wfb, 0);
	c->p2p_fd = fd;
	c->config = &g_state.wfb_config;
	*ctx = c;
	return 0;
}

int nds_io_destroy_ctx(struct nds_io_ctx *ctx)
{
	struct nds_wfb *wfb;
	int err, last_err;

	if (!ctx)
		return -EINVAL;
	/*
	 * Catches a closed-but-not-yet-freed ctx. A second destroy after
	 * free() is still use-after-free (caller bug / UB).
	 */
	if (ctx->p2p_fd < 0)
		return -EINVAL;

	wfb = (struct nds_wfb *)(uintptr_t)atomic_load(&ctx->wfb);
	err = nds_wfb_stop(wfb);

	/* Full-fd quiesce before close; not exposed as a public NDS API. */
	if (ioctl(ctx->p2p_fd, IOCTL_DRAIN_IO) < 0) {
		last_err = -errno;
		if (!err)
			err = last_err;
		fprintf(stderr, "nds: destroy_ctx drain failed %d\n", last_err);
	}
	if (close(ctx->p2p_fd) < 0) {
		last_err = -errno;
		if (!err)
			err = last_err;
		fprintf(stderr, "nds: destroy_ctx close failed %d\n", last_err);
	}
	last_err = nds_wfb_free(wfb);
	pthread_mutex_destroy(&ctx->wfb_init_lock);
	free(ctx);
	return err ? err : last_err;
}

static int validate_nds_iov(const struct nds_io_cb *cb, unsigned long *io_size)
{
	unsigned long size = 0;
	uint32_t i;

	if (!cb->iov || !cb->iov_cnt || cb->iov_cnt > NDS_IO_MAX_IOV)
		return -EINVAL;
	for (i = 0; i < cb->iov_cnt; i++) {
		if (!cb->iov[i].buf_len || cb->iov[i].reserved)
			return -EINVAL;
		if (cb->iov[i].buf_len > ULONG_MAX - size)
			return -EOVERFLOW;
		size += cb->iov[i].buf_len;
	}
	*io_size = size;
	return 0;
}

static inline bool nds_use_write_fallback(const struct nds_io_cb *cb, const struct stat *st)
{
	return g_state.version == NDS_WRITE_FB_UAPI_VERSION &&
	       cb->opcode == NDS_IO_OP_PWRITE && S_ISREG(st->st_mode);
}

/* Validate and classify each entry before submitting its run. */
static int nds_classify_iocb(const struct nds_io_cb *cb, struct stat *st,
			     unsigned long *io_size, bool *fallback)
{
	int err;

	if (cb->reserved[0] || cb->reserved[1] || cb->obj.reserved || cb->obj.fd < 0)
		return -EINVAL;
	if (cb->opcode > NDS_IO_OP_PWRITE || (cb->rw_flags & ~NDS_IO_F_MASK))
		return -EOPNOTSUPP;
	err = validate_nds_iov(cb, io_size);
	if (err)
		return err;
	if (cb->offset > ULONG_MAX || *io_size > ULONG_MAX - (unsigned long)cb->offset)
		return -EOVERFLOW;
	if (cb->host_pid < 0)
		return -EINVAL;

	if (fstat(cb->obj.fd, st) < 0)
		return -errno;

	*fallback = nds_use_write_fallback(cb, st);
	if (!*fallback && (cb->rw_flags & NDS_IO_F_REGISTERED_MEM) && cb->host_pid)
		return -EINVAL;
	return 0;
}

static int nds_iocb_to_io_param(const struct nds_io_cb *cb, const struct stat *st,
				unsigned long io_size, struct p2p_io_param *io,
				struct fiemap **exts_out)
{
	struct fiemap *exts = NULL;
	int file_fd = cb->obj.fd;
	unsigned long long total_size = 0;
	unsigned int ext_num = 0;
	int err;

	err = p2p_prepare_io_extents(file_fd, st,
				     cb->opcode == NDS_IO_OP_PWRITE ? P2P_IO_WRITE : P2P_IO_READ,
				     cb->offset, io_size, &exts, &ext_num, &total_size);
	if (err) {
		fprintf(stderr, "nds: prepare extents failed, errno: %d\n", err);
		return err;
	}
	if (!ext_num || total_size < io_size) {
		fprintf(stderr, "nds: extent size %llu < IOV size %lu\n", total_size, io_size);
		free(exts);
		return -ENODATA;
	}

	memset(io, 0, sizeof(*io));
	io->op = (cb->opcode == NDS_IO_OP_PWRITE) ? P2P_IO_WRITE : P2P_IO_READ;
	io->file_fd = file_fd;
	io->user_data = cb->user_data;
	io->iov = (uint64_t)(uintptr_t)cb->iov;
	io->iov_nr = cb->iov_cnt;
	io->ext_nr = ext_num;
	io->extents = (uint64_t)(uintptr_t)exts->fm_extents;

	if (cb->rw_flags & NDS_IO_F_REGISTERED_MEM) {
		io->flags = P2P_IO_F_REGISTERED_MEM;
		io->host_pid = 0;
		io->mem_fd = g_state.book_fd;
	} else {
		io->flags = 0;
		io->host_pid = cb->host_pid ? cb->host_pid : getpid();
	}

	*exts_out = exts;
	return 0;
}

static int submit_p2p_run(struct nds_io_ctx *ctx, struct p2p_io_param *items,
			  struct fiemap **exts, int nr)
{
	struct p2p_io_batch_param batch = {
		.nr = nr,
		.items = (uintptr_t)items,
	};
	int i, ret;

	ret = ioctl(ctx->p2p_fd, IOCTL_SUBMIT_IO, &batch);
	if (ret > 0) {
		atomic_fetch_add(&ctx->kern_inflight, ret);
	} else {
		ret = ret < 0 ? -errno : -EIO;
		fprintf(stderr, "nds: submit ioctl failed %d\n", ret);
	}
	for (i = 0; i < nr; i++)
		free(exts[i]);
	return ret;
}

int nds_io_submit(struct nds_io_ctx *ctx, int nr, const struct nds_io_cb *iocb)
{
	struct p2p_io_param *items = NULL;
	struct fiemap **exts = NULL;
	int accepted = 0, p2p_nr = 0, err = 0;

	if (!ctx || !iocb || nr < 0 || (unsigned int)nr > NDS_IO_MAX_IO_CNT)
		return -EINVAL;

	while (accepted + p2p_nr < nr) {
		const struct nds_io_cb *cb = &iocb[accepted + p2p_nr];
		unsigned long io_size;
		struct stat st;
		bool fallback = false;

		err = nds_classify_iocb(cb, &st, &io_size, &fallback);
		if (err)
			break;
		if (fallback) {
			if (p2p_nr) {
				err = submit_p2p_run(ctx, items, exts, p2p_nr);
				if (err > 0)
					accepted += err;
				if (err != p2p_nr)
					goto out;
				p2p_nr = 0;
			}
			err = nds_wfb_submit(ctx, cb, io_size);
			if (err)
				break;
			accepted++;
			continue;
		}

		if (!items) {
			items = calloc(nr, sizeof(*items));
			exts = calloc(nr, sizeof(*exts));
			if (!items || !exts) {
				err = -ENOMEM;
				break;
			}
		}
		err = nds_iocb_to_io_param(cb, &st, io_size, &items[p2p_nr], &exts[p2p_nr]);
		if (err)
			break;
		p2p_nr++;
	}
	if (p2p_nr) {
		err = submit_p2p_run(ctx, items, exts, p2p_nr);
		if (err > 0)
			accepted += err;
	}

out:
	free(exts);
	free(items);
	return accepted ? accepted : err;
}

static int get_p2p_events(struct nds_io_ctx *ctx, int min_nr, int nr,
			  struct nds_io_event *events, int64_t timeout_ns)
{
	/* nds_io_event is binary-identical to p2p_io_event. */
	struct p2p_getevents_param param = {
		.min_nr = min_nr,
		.max_nr = nr,
		.timeout_ns = timeout_ns,
		.events = (uintptr_t)events,
	};
	int ret = ioctl(ctx->p2p_fd, IOCTL_GET_IO_EVENTS, &param);

	if (ret < 0) {
		ret = -errno;
		fprintf(stderr, "nds: getevents ioctl failed %d\n", ret);
	} else if (ret) {
		/* A reaper can return before submit publishes its count. */
		atomic_fetch_sub(&ctx->kern_inflight, ret);
	}
	return ret;
}

static uint64_t monotonic_ns(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * NS_PER_SEC + now.tv_nsec;
}

static int64_t remaining_ns(uint64_t deadline)
{
	uint64_t now;

	if (!deadline)
		return -1;
	now = monotonic_ns();
	return now < deadline ? (int64_t)(deadline - now) : 0;
}

int nds_io_getevents(struct nds_io_ctx *ctx, int min_nr, int nr, struct nds_io_event *events,
		     struct timespec *timeout)
{
	int64_t timeout_ns = -1;
	uint64_t deadline = 0;
	struct timespec end, *end_ptr = NULL;
	struct nds_wfb *wfb;
	int got = 0, ret = 0;

	if (!ctx || min_nr < 0 || nr < 0 || min_nr > nr)
		return -EINVAL;
	if (!nr)
		return 0;
	if (!events)
		return -EINVAL;
	if (timeout) {
		if (timeout->tv_sec < 0 || timeout->tv_nsec < 0 ||
		    (uint64_t)timeout->tv_nsec >= NS_PER_SEC ||
		    (uint64_t)timeout->tv_sec >
			    (INT64_MAX - (uint64_t)timeout->tv_nsec) / NS_PER_SEC)
			return -EINVAL;
		timeout_ns = (uint64_t)timeout->tv_sec * NS_PER_SEC + timeout->tv_nsec;
	}

	wfb = (struct nds_wfb *)(uintptr_t)atomic_load(&ctx->wfb);
	if (!nds_wfb_busy(wfb))
		return get_p2p_events(ctx, min_nr, nr, events, timeout_ns);

	if (timeout) {
		deadline = monotonic_ns() + timeout_ns;
		end = (struct timespec) {
			.tv_sec = deadline / NS_PER_SEC,
			.tv_nsec = deadline % NS_PER_SEC,
		};
		end_ptr = &end;
	}

	while (got < nr) {
		int need = got < min_nr ? min_nr - got : 0;
		int64_t slice = (int64_t)ctx->config->poll_us * 1000;
		int64_t left;

		if (atomic_load(&ctx->kern_inflight) <= 0) {
			ret = nds_wfb_getevents(wfb, need, nr - got, events + got, end_ptr);
			break;
		}
		if (!nds_wfb_busy(wfb)) {
			ret = get_p2p_events(ctx, need, nr - got, events + got,
					     remaining_ns(deadline));
			break;
		}

		got += nds_wfb_getevents(wfb, 0, nr - got, events + got, NULL);
		if (got == nr)
			return got;
		ret = get_p2p_events(ctx, 0, nr - got, events + got, 0);
		if (ret < 0)
			break;
		got += ret;
		left = remaining_ns(deadline);
		if (got >= min_nr || !left)
			return got;
		if (!nds_wfb_busy(wfb) || atomic_load(&ctx->kern_inflight) <= 0)
			continue;

		if (left >= 0 && left < slice)
			slice = left;
		ret = get_p2p_events(ctx, 1, nr - got, events + got, slice);
		if (ret < 0)
			break;
		got += ret;
		if (got == nr)
			return got;
	}
	return ret < 0 ? (got ? got : ret) : got + ret;
}
