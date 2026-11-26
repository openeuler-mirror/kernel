// SPDX-License-Identifier: GPL-2.0
/*
 * NDS — a GDS-aligned userspace API for NPU HBM ↔ NVMe P2P I/O.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
#include <stddef.h>
#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <time.h>
#include <stdint.h>

#include "nds_api_internal.h"
#include <linux/p2p_dev_uapi.h>

#define P2P_DEV_PATH "/dev/p2p_device"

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
	       "NDS range count must fit the kernel registration ioctl");

static struct nds_state {
	int book_fd;
} g_state = {
	.book_fd = -1,
};

static int is_init(void)
{
	return g_state.book_fd >= 0;
}

static int p2p_open_dev(uint32_t *version_out)
{
	struct p2p_device_info info = { 0 };
	int dev_fd;
	int err;

	dev_fd = open(P2P_DEV_PATH, O_RDWR | O_CLOEXEC);
	if (dev_fd < 0) {
		err = errno == ENOENT ? -ENODEV : -errno;
		fprintf(stderr, "open %s failed, errno: %d\n", P2P_DEV_PATH, err);
		return err;
	}

	if (ioctl(dev_fd, IOCTL_GET_INFO, &info) < 0) {
		err = errno == ENOTTY ? -EPROTONOSUPPORT : -errno;
		goto close_fd;
	}
	if (info.version != P2P_UAPI_VERSION) {
		fprintf(stderr, "%s: UAPI version %u.%u does not match expected %u.%u\n",
			P2P_DEV_PATH, (info.version >> 8) & 0xffU, info.version & 0xffU,
			P2P_UAPI_VERSION_MAJOR, P2P_UAPI_VERSION_MINOR);
		err = -EPROTONOSUPPORT;
		goto close_fd;
	}
	if (version_out)
		*version_out = info.version;
	return dev_fd;

close_fd:
	close(dev_fd);
	return err;
}

/* ------------------------------------------------------------------ */
/* Public NDS API                                                     */
/* ------------------------------------------------------------------ */

int nds_init(struct nds_init_param *param)
{
	/* Not thread-safe: see nds_api.h. Concurrent init is undefined. */
	if (!param || param->flags || param->reserved1 || param->reserved2 ||
	    is_init() || param->reserved3[0] || param->reserved3[1] ||
	    param->reserved3[2] || param->reserved3[3])
		return -EINVAL;

	g_state.book_fd = p2p_open_dev(&param->version);
	if (g_state.book_fd < 0)
		return g_state.book_fd;
	return 0;
}

int nds_register_fs(const struct nds_fs_desc *desc)
{
	uint32_t i;

	if (!desc || !desc->fs_fd || !desc->fs_fd_cnt || desc->reserved)
		return -EINVAL;
	for (i = 0; i < desc->fs_fd_cnt; i++) {
		struct p2p_check_fd_param check = { .fd = desc->fs_fd[i] };

		if (ioctl(g_state.book_fd, IOCTL_CHECK_FD, &check) < 0)
			return -errno;
	}
	return 0;
}

int nds_unregister_fs(const struct nds_fs_desc *desc)
{
	(void)desc;
	return 0;
}

int nds_exit(void)
{
	if (is_init()) {
		close(g_state.book_fd);
		g_state.book_fd = -1;
	}
	return 0;
}

static int nds_mem_desc_valid(const struct nds_mem_desc *desc)
{
	return desc && desc->ranges && desc->nr &&
	       desc->nr <= NDS_MEM_MAX_RANGES && !desc->flags &&
	       !desc->reserved[0] && !desc->reserved[1] &&
	       !desc->reserved[2] && !desc->reserved[3];
}

int nds_register_mem(const struct nds_mem_desc *desc)
{
	struct p2p_mem_register_param param = { 0 };

	if (!is_init() || !nds_mem_desc_valid(desc))
		return -EINVAL;
	param.ranges = (uint64_t)(uintptr_t)desc->ranges;
	param.nr = desc->nr;
	if (ioctl(g_state.book_fd, IOCTL_REGISTER_MEM, &param) < 0)
		return -errno;
	return 0;
}

int nds_unregister_mem(const struct nds_mem_desc *desc)
{
	struct p2p_mem_unregister_param param = { 0 };

	if (!is_init() || !nds_mem_desc_valid(desc))
		return -EINVAL;
	param.ranges = (uint64_t)(uintptr_t)desc->ranges;
	param.nr = desc->nr;
	if (ioctl(g_state.book_fd, IOCTL_UNREGISTER_MEM, &param) < 0)
		return -errno;
	return 0;
}

int nds_io_new_ctx(const struct nds_io_ctx_param *param, struct nds_io_ctx **ctx)
{
	struct nds_io_ctx *c;
	int fd;

	if (!param || !ctx)
		return -EINVAL;
	if (!param->max_io_cnt || param->max_io_cnt > NDS_IO_MAX_IO_CNT ||
	    param->flags ||
	    param->reserved)
		return -EINVAL;

	c = calloc(1, sizeof(*c));
	if (!c)
		return -ENOMEM;

	fd = p2p_open_dev(NULL);
	if (fd < 0) {
		free(c);
		return fd;
	}
	c->p2p_fd = fd;
	*ctx = c;
	return 0;
}

int nds_io_destroy_ctx(struct nds_io_ctx *ctx)
{
	int close_err = 0;

	if (!ctx)
		return -EINVAL;
	/*
	 * Catches a closed-but-not-yet-freed ctx. A second destroy after
	 * free() is still use-after-free (caller bug / UB).
	 */
	if (ctx->p2p_fd < 0)
		return -EINVAL;

	/* The final close waits for outstanding I/O and releases its events. */
	if (close(ctx->p2p_fd) < 0) {
		close_err = -errno;
		fprintf(stderr, "nds: destroy_ctx close failed %d\n", close_err);
	}
	ctx->p2p_fd = -1;
	free(ctx);
	return close_err;
}

static int nds_iocb_to_io_param(const struct nds_io_cb *cb, int file_fd, struct p2p_io_param *io)
{
	if (cb->opcode > NDS_IO_OP_PWRITE || (cb->rw_flags & ~NDS_IO_F_MASK))
		return -EOPNOTSUPP;

	if (!cb->iov || !cb->iov_cnt || cb->iov_cnt > NDS_IO_MAX_IOV)
		return -EINVAL;

	if (cb->rw_flags & NDS_IO_F_REGISTERED_MEM) {
		if (cb->host_pid)
			return -EINVAL;
	} else if (cb->host_pid < 0) {
		return -EINVAL;
	}

	memset(io, 0, sizeof(*io));
	io->op = (cb->opcode == NDS_IO_OP_PWRITE) ? P2P_IO_WRITE : P2P_IO_READ;
	io->file_fd = file_fd;
	io->user_data = cb->user_data;
	io->offset = cb->offset;
	io->iov = (uint64_t)(uintptr_t)cb->iov;
	io->iov_nr = cb->iov_cnt;

	if (cb->rw_flags & NDS_IO_F_REGISTERED_MEM) {
		io->flags = P2P_IO_F_REGISTERED_MEM;
		io->host_pid = 0;
		io->mem_fd = g_state.book_fd;
	} else {
		io->flags = 0;
		io->host_pid = cb->host_pid ? cb->host_pid : getpid();
		io->mem_fd = -1;
	}

	return 0;
}

static int nds_build_one_iocb(const struct nds_io_cb *cb, struct p2p_io_param *param)
{
	int file_fd = cb->obj.fd;
	int ret;

	if (cb->reserved[0] || cb->reserved[1] || cb->obj.reserved ||
	    file_fd < 0)
		return -EINVAL;

	ret = nds_iocb_to_io_param(cb, file_fd, param);
	if (ret)
		fprintf(stderr, "nds: translate iocb failed %d\n", ret);
	return ret;
}

int nds_io_submit(struct nds_io_ctx *ctx, int nr,
		  const struct nds_io_cb *iocb)
{
	struct p2p_io_batch_param batch = { 0 };
	struct p2p_io_param *items;
	unsigned int built = 0;
	int build_err = 0;
	int ret;

	if (!ctx || !iocb)
		return -EINVAL;
	if (nr < 0)
		return -EINVAL;
	if (!nr)
		return 0;
	if ((unsigned int)nr > NDS_IO_MAX_IO_CNT)
		return -EINVAL;

	items = calloc((size_t)nr, sizeof(*items));
	if (!items)
		return -ENOMEM;

	/*
	 * Build the valid prefix in iocb order, then submit its independent
	 * requests through one ioctl. Translation and kernel acceptance are
	 * both fail-stop: return the accepted prefix, or -errno if item zero
	 * fails.
	 */
	while (built < (unsigned int)nr) {
		build_err = nds_build_one_iocb(&iocb[built], &items[built]);
		if (build_err)
			break;
		built++;
	}
	if (!built) {
		ret = build_err;
		goto out;
	}

	batch.nr = built;
	batch.items = (uint64_t)(uintptr_t)items;
	ret = ioctl(ctx->p2p_fd, IOCTL_SUBMIT_IO, &batch);
	if (ret < 0) {
		ret = -errno;
		fprintf(stderr, "nds: submit ioctl failed %d\n", ret);
	} else if (!ret) {
		ret = -EIO;
	}

out:
	free(items);
	return ret;
}

int nds_io_getevents(struct nds_io_ctx *ctx, int min_nr,
		     int nr, struct nds_io_event *events,
		     struct timespec *timeout)
{
	struct p2p_getevents_param param = { 0 };
	int ret;

	if (!ctx)
		return -EINVAL;
	if (min_nr < 0 || nr < 0 || min_nr > nr)
		return -EINVAL;
	if (!nr)
		return 0;
	if (!events)
		return -EINVAL;

	/*
	 * nds_io_event is binary-identical to p2p_io_event (48B); pass the
	 * caller's buffer straight to the ioctl — no intermediate copy.
	 */
	param.min_nr = min_nr;
	param.max_nr = nr;
	if (timeout) {
		if (timeout->tv_sec < 0 || timeout->tv_nsec < 0 ||
		    timeout->tv_nsec >= 1000000000L ||
		    (uint64_t)timeout->tv_sec >
		    (uint64_t)(INT64_MAX - timeout->tv_nsec) /
		    UINT64_C(1000000000))
			return -EINVAL;
		param.timeout_ns = (__s64)timeout->tv_sec * 1000000000LL +
				   timeout->tv_nsec;
	} else {
		param.timeout_ns = -1;
	}
	param.events = (uint64_t)(uintptr_t)events;

	ret = ioctl(ctx->p2p_fd, IOCTL_GET_IO_EVENTS, &param);
	if (ret < 0) {
		ret = -errno;
		fprintf(stderr, "nds: getevents ioctl failed %d\n", ret);
		return ret;
	}
	return ret;
}
