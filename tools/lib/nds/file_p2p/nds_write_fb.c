// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/aio_abi.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "nds_acl.h"
#include "nds_write_fb.h"

struct wfb_request {
	struct wfb_request *prev, *next;
	uint64_t user_data, offset, len;
	/* Bytes assigned to chunks, including the current copy. */
	uint64_t staged;
	uint32_t cur_iov, cur_off;
	/* Chunks assigned to the request and not yet retired. */
	uint32_t chunks;
	int64_t error;
	int fd;
	/* The request is still on the pending queue. */
	bool staging;
	struct nds_io_vec iov[];
};

struct wfb_queue {
	struct wfb_request *head, *tail;
};

enum wfb_chunk_state { WFB_FREE, WFB_D2H, WFB_AIO };

struct wfb_chunk {
	struct wfb_chunk *next;
	struct wfb_request *request;
	void *host;
	enum wfb_chunk_state state;
	struct iocb aio;
};

struct nds_wfb {
	pthread_mutex_t lock;
	pthread_cond_t d2h_cond, reap_cond, cq_cond;
	pthread_t d2h_thread, reap_thread;
	bool stop, started, submitting;
	int startup_error, reap_error, reset_error;
	struct wfb_copy copy;
	aio_context_t aio;
	void *pool;
	struct wfb_chunk *chunks, *free_chunks;
	struct io_event *aio_events;
	uint32_t nr_chunks, chunk_size;
	struct wfb_seg *segments;
	size_t segment_capacity;
	/* Counts of chunks accepted by the kernel and events read from AIO. */
	uint64_t submitted, reaped;
	struct wfb_queue pending, active, cq;
	/* Accepted requests whose completion has not been consumed. */
	atomic_uint_fast64_t outstanding;
};

static atomic_bool wfb_debug;

static int env_size(const char *name, size_t *value)
{
	const char *str = getenv(name);
	unsigned long long num;
	unsigned int shift = 0;
	char *end;

	if (!str)
		return 0;
	errno = 0;
	num = strtoull(str, &end, 10);
	if (errno || !isdigit((unsigned char)*str) || !num)
		goto invalid;
	if (*end) {
		if (end[1])
			goto invalid;
		switch (toupper((unsigned char)*end)) {
		case 'K':
			shift = 10;
			break;
		case 'M':
			shift = 20;
			break;
		case 'G':
			shift = 30;
			break;
		default:
			goto invalid;
		}
	}
	if (num > (SIZE_MAX >> shift))
		goto invalid;
	*value = (size_t)num << shift;
	return 0;

invalid:
	fprintf(stderr, "nds: invalid %s\n", name);
	return -EINVAL;
}

int nds_wfb_configure(struct nds_wfb_config *config)
{
	size_t buf = 64U << 20, chunk = 1U << 20;
	const char *backend = getenv("NDS_LIB_ENV_WRITE_FB_D2H");
	const char *poll = getenv("NDS_LIB_ENV_WRITE_FB_POLL_US");
	const char *debug = getenv("NDS_LIB_ENV_WRITE_FB_DEBUG");
	unsigned long poll_us = 200;

	if (env_size("NDS_LIB_ENV_WRITE_FB_BUF_SIZE", &buf) ||
	    env_size("NDS_LIB_ENV_WRITE_FB_CHUNK_SIZE", &chunk))
		return -EINVAL;
	if (chunk % 4096 || chunk > (1U << 30) || buf % chunk || buf / chunk < 2 ||
	    buf / chunk > INT_MAX) {
		fprintf(stderr, "nds: invalid write fallback pool or chunk size\n");
		return -EINVAL;
	}
	if (backend && strcmp(backend, "thread") && strcmp(backend, "host")) {
		fprintf(stderr, "nds: invalid NDS_LIB_ENV_WRITE_FB_D2H\n");
		return -EINVAL;
	}
	if (poll) {
		char *end;

		poll_us = strtoul(poll, &end, 10);
		if (!isdigit((unsigned char)*poll) || *end || poll_us < 10 || poll_us > 10000) {
			fprintf(stderr, "nds: invalid NDS_LIB_ENV_WRITE_FB_POLL_US\n");
			return -EINVAL;
		}
	}
	*config = (struct nds_wfb_config) {
		.buf_size = buf,
		.chunk_size = chunk,
		.poll_us = poll_us,
		.host = backend && !strcmp(backend, "host"),
	};
	atomic_store(&wfb_debug, debug && !strcmp(debug, "1"));
	return 0;
}

static void queue_push(struct wfb_queue *queue, struct wfb_request *req)
{
	req->prev = queue->tail;
	req->next = NULL;
	if (queue->tail)
		queue->tail->next = req;
	else
		queue->head = req;
	queue->tail = req;
}

static void queue_remove(struct wfb_queue *queue, struct wfb_request *req)
{
	if (req->prev)
		req->prev->next = req->next;
	else
		queue->head = req->next;
	if (req->next)
		req->next->prev = req->prev;
	else
		queue->tail = req->prev;
}

static void complete_request(struct nds_wfb *wfb, struct wfb_request *req)
{
	queue_remove(&wfb->active, req);
	close(req->fd);
	queue_push(&wfb->cq, req);
	pthread_cond_broadcast(&wfb->cq_cond);
}

static void finish_staging(struct nds_wfb *wfb, struct wfb_request *req)
{
	req->staging = false;
	queue_remove(&wfb->pending, req);
	queue_push(&wfb->active, req);
	if (!req->chunks)
		complete_request(wfb, req);
}

static void finish_chunk(struct nds_wfb *wfb, struct wfb_chunk *chunk, int64_t err)
{
	struct wfb_request *req = chunk->request;

	if (!req->error)
		req->error = err;
	chunk->state = WFB_FREE;
	chunk->next = wfb->free_chunks;
	wfb->free_chunks = chunk;
	req->chunks--;
	if (!req->staging && !req->chunks)
		complete_request(wfb, req);
	pthread_cond_signal(&wfb->d2h_cond);
}

static int stage_chunk(struct nds_wfb *wfb, struct wfb_request *req,
		       struct wfb_chunk *chunk, uint32_t len)
{
	uint32_t left = len;
	size_t nr = 0;

	while (left) {
		const struct nds_io_vec *iov = &req->iov[req->cur_iov];
		uint32_t take = iov->buf_len - req->cur_off;

		if (nr == wfb->segment_capacity) {
			size_t capacity = nr ? nr * 2 : 4;
			struct wfb_seg *segments = realloc(wfb->segments,
							   capacity * sizeof(*segments));

			if (!segments)
				return -ENOMEM;
			wfb->segments = segments;
			wfb->segment_capacity = capacity;
		}
		if (take > left)
			take = left;
		wfb->segments[nr++] = (struct wfb_seg) {
			.src = iov->buf_addr + req->cur_off, .len = take,
		};
		left -= take;
		req->cur_off += take;
		if (req->cur_off == iov->buf_len) {
			req->cur_iov++;
			req->cur_off = 0;
		}
	}
	return nds_acl_copy(&wfb->copy, chunk->host, wfb->segments, nr);
}

/* Called with the lock held. Report submission failures to the request. */
static int submit_chunk(struct nds_wfb *wfb, struct wfb_chunk *chunk)
{
	struct iocb *iocb = &chunk->aio;
	int ret;

	if (wfb->reap_error)
		return wfb->reap_error;
	chunk->state = WFB_AIO;
	wfb->submitting = true;
	pthread_mutex_unlock(&wfb->lock);
	ret = syscall(SYS_io_submit, wfb->aio, 1L, &iocb);
	if (ret < 0)
		ret = -errno;
	pthread_mutex_lock(&wfb->lock);
	wfb->submitting = false;
	if (ret == 1)
		wfb->submitted++;
	pthread_cond_signal(&wfb->reap_cond);
	return ret == 1 ? 0 : ret ? ret : -EIO;
}

static int block_worker_signals(void)
{
	sigset_t blocked;

	sigfillset(&blocked);
	/* Exclude synchronous fault, trap, and seccomp signals. */
	sigdelset(&blocked, SIGBUS);
	sigdelset(&blocked, SIGFPE);
	sigdelset(&blocked, SIGILL);
	sigdelset(&blocked, SIGSEGV);
	sigdelset(&blocked, SIGSYS);
	sigdelset(&blocked, SIGTRAP);
	return -pthread_sigmask(SIG_BLOCK, &blocked, NULL);
}

/* Called with the lock held. */
static void worker_started(struct nds_wfb *wfb, int err)
{
	wfb->startup_error = err;
	wfb->started = true;
	pthread_cond_signal(&wfb->cq_cond);
}

static void *d2h_worker(void *arg)
{
	struct nds_wfb *wfb = arg;
	int startup_error = block_worker_signals();

	if (!startup_error)
		startup_error = nds_acl_bind(&wfb->copy);
	pthread_mutex_lock(&wfb->lock);
	worker_started(wfb, startup_error);
	while (!wfb->stop && !startup_error) {
		struct wfb_request *req = wfb->pending.head;
		struct wfb_chunk *chunk = wfb->free_chunks;
		uint64_t len, offset;
		int err;

		if (!req || (!chunk && !req->error && !wfb->reap_error)) {
			pthread_cond_wait(&wfb->d2h_cond, &wfb->lock);
			continue;
		}
		if (!req->error)
			req->error = wfb->reap_error;
		if (req->error) {
			finish_staging(wfb, req);
			continue;
		}

		len = req->len - req->staged;
		if (len > wfb->chunk_size)
			len = wfb->chunk_size;
		offset = req->offset + req->staged;
		req->staged += len;
		req->chunks++;
		if (req->staged == req->len)
			finish_staging(wfb, req);

		wfb->free_chunks = chunk->next;
		chunk->request = req;
		chunk->state = WFB_D2H;
		chunk->aio = (struct iocb) {
			.aio_data = (uintptr_t)chunk,
			.aio_lio_opcode = IOCB_CMD_PWRITE,
			.aio_fildes = req->fd,
			.aio_buf = (uintptr_t)chunk->host,
			.aio_nbytes = len,
			.aio_offset = offset,
		};
		pthread_mutex_unlock(&wfb->lock);
		err = stage_chunk(wfb, req, chunk, len);
		pthread_mutex_lock(&wfb->lock);
		if (!err)
			err = req->error;
		if (!err)
			err = submit_chunk(wfb, chunk);
		if (err)
			finish_chunk(wfb, chunk, err);
	}
	pthread_mutex_unlock(&wfb->lock);
	if (!startup_error)
		wfb->reset_error = nds_acl_unbind(&wfb->copy);
	return NULL;
}

static int destroy_aio(struct nds_wfb *wfb)
{
	if (syscall(SYS_io_destroy, wfb->aio) < 0) {
		int err = -errno;

		fprintf(stderr, "nds: fallback io_destroy failed %d\n", err);
		return err;
	}
	wfb->aio = 0;
	return 0;
}

static void reap_failure(struct nds_wfb *wfb, int err)
{
	uint32_t i;

	fprintf(stderr, "nds: fallback io_getevents failed %d\n", err);
	wfb->reap_error = err;
	while (wfb->submitting)
		pthread_cond_wait(&wfb->reap_cond, &wfb->lock);
	/* io_destroy waits for the kernel to stop using outstanding buffers. */
	destroy_aio(wfb);
	for (i = 0; i < wfb->nr_chunks; i++)
		if (wfb->chunks[i].state == WFB_AIO)
			finish_chunk(wfb, &wfb->chunks[i], err);
	pthread_cond_signal(&wfb->d2h_cond);
}

static void *reap_worker(void *arg)
{
	struct nds_wfb *wfb = arg;
	int startup_error = block_worker_signals();

	pthread_mutex_lock(&wfb->lock);
	worker_started(wfb, startup_error);
	while (!wfb->stop && !startup_error) {
		int nr, i;
		long max;

		if (wfb->submitted == wfb->reaped) {
			pthread_cond_wait(&wfb->reap_cond, &wfb->lock);
			continue;
		}

		/* Keep the reaped count within the published submissions. */
		max = wfb->submitted - wfb->reaped;
		pthread_mutex_unlock(&wfb->lock);
		nr = syscall(SYS_io_getevents, wfb->aio, 1L, max, wfb->aio_events, NULL);
		if (nr < 0)
			nr = -errno;
		pthread_mutex_lock(&wfb->lock);
		if (nr < 0) {
			reap_failure(wfb, nr);
			break;
		}
		for (i = 0; i < nr; i++) {
			const struct io_event *event = &wfb->aio_events[i];
			struct wfb_chunk *chunk = (void *)(uintptr_t)event->data;
			int64_t err = event->res;

			if (err >= 0)
				err = (uint64_t)err == chunk->aio.aio_nbytes ? 0 : -EIO;
			finish_chunk(wfb, chunk, err);
		}
		wfb->reaped += nr;
	}
	pthread_mutex_unlock(&wfb->lock);
	return NULL;
}

static int join_worker(pthread_t thread, const char *name)
{
	bool debug = atomic_load(&wfb_debug);
	int err;

	if (debug)
		fprintf(stderr, "nds: joining fallback %s thread\n", name);
	err = pthread_join(thread, NULL);
	if (debug)
		fprintf(stderr, "nds: joined fallback %s thread, status %d\n", name, err);
	return -err;
}

static void stop_workers(struct nds_wfb *wfb)
{
	pthread_mutex_lock(&wfb->lock);
	wfb->stop = true;
	pthread_cond_broadcast(&wfb->d2h_cond);
	pthread_cond_broadcast(&wfb->reap_cond);
	pthread_mutex_unlock(&wfb->lock);
}

static int init_conds(struct nds_wfb *wfb)
{
	pthread_condattr_t attr;
	int err;

	err = pthread_cond_init(&wfb->d2h_cond, NULL);
	if (err)
		return -err;
	err = pthread_cond_init(&wfb->reap_cond, NULL);
	if (err)
		goto destroy_d2h;
	err = pthread_condattr_init(&attr);
	if (err)
		goto destroy_reap;
	err = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
	if (!err)
		err = pthread_cond_init(&wfb->cq_cond, &attr);
	pthread_condattr_destroy(&attr);
	if (!err)
		return 0;

destroy_reap:
	pthread_cond_destroy(&wfb->reap_cond);
destroy_d2h:
	pthread_cond_destroy(&wfb->d2h_cond);
	return -err;
}

int nds_wfb_free(struct nds_wfb *wfb)
{
	int err = 0;

	if (!wfb)
		return 0;
	if (wfb->aio)
		err = destroy_aio(wfb);
	free(wfb->pool);
	pthread_cond_destroy(&wfb->cq_cond);
	pthread_cond_destroy(&wfb->reap_cond);
	pthread_cond_destroy(&wfb->d2h_cond);
	pthread_mutex_destroy(&wfb->lock);
	free(wfb->copy.batch);
	free(wfb->segments);
	free(wfb->aio_events);
	free(wfb->chunks);
	free(wfb);
	return err;
}

static int start_worker(struct nds_wfb *wfb, pthread_t *thread, void *(*worker)(void *),
			const char *name)
{
	int err;

	pthread_mutex_lock(&wfb->lock);
	wfb->started = false;
	err = -pthread_create(thread, NULL, worker, wfb);
	if (err) {
		pthread_mutex_unlock(&wfb->lock);
		return err;
	}
	while (!wfb->started)
		pthread_cond_wait(&wfb->cq_cond, &wfb->lock);
	err = wfb->startup_error;
	pthread_mutex_unlock(&wfb->lock);
	if (err)
		join_worker(*thread, name);
	return err;
}

static int create_wfb(struct nds_wfb **out, const struct nds_wfb_config *config,
		      const struct wfb_copy *copy)
{
	struct nds_wfb *wfb = calloc(1, sizeof(*wfb));
	uint32_t i;
	int err;

	if (!wfb)
		return -ENOMEM;
	err = -pthread_mutex_init(&wfb->lock, NULL);
	if (err)
		goto free_wfb;
	err = init_conds(wfb);
	if (err)
		goto destroy_lock;

	wfb->copy = *copy;
	wfb->chunk_size = config->chunk_size;
	wfb->nr_chunks = config->buf_size / config->chunk_size;
	atomic_init(&wfb->outstanding, 0);
	wfb->chunks = calloc(wfb->nr_chunks, sizeof(*wfb->chunks));
	wfb->aio_events = calloc(wfb->nr_chunks, sizeof(*wfb->aio_events));
	if (!wfb->chunks || !wfb->aio_events) {
		err = -ENOMEM;
		goto release;
	}
	/*
	 * Direct I/O needs normal Linux pages. On A2, aclrtMallocHost maps
	 * PFNMAP/VM_IO memory that direct I/O rejects with EFAULT.
	 */
	err = -posix_memalign(&wfb->pool, 4096, config->buf_size);
	if (err)
		goto release;
	for (i = wfb->nr_chunks; i > 0; i--) {
		struct wfb_chunk *chunk = &wfb->chunks[i - 1];

		chunk->host = (char *)wfb->pool + (size_t)(i - 1) * wfb->chunk_size;
		chunk->next = wfb->free_chunks;
		wfb->free_chunks = chunk;
	}
	if (syscall(SYS_io_setup, wfb->nr_chunks, &wfb->aio) < 0) {
		err = -errno;
		goto release;
	}

	err = start_worker(wfb, &wfb->d2h_thread, d2h_worker, "D2H");
	if (err)
		goto release;
	err = start_worker(wfb, &wfb->reap_thread, reap_worker, "AIO reaper");
	if (err) {
		stop_workers(wfb);
		join_worker(wfb->d2h_thread, "D2H");
		goto release;
	}
	*out = wfb;
	return 0;

release:
	nds_wfb_free(wfb);
	return err;
destroy_lock:
	pthread_mutex_destroy(&wfb->lock);
free_wfb:
	free(wfb);
	return err;
}

static int prepare_request(const struct nds_io_cb *cb, uint64_t len, struct wfb_request **out)
{
	size_t iov_bytes = cb->iov_cnt * sizeof(*cb->iov);
	struct wfb_request *req = calloc(1, sizeof(*req) + iov_bytes);
	int err;

	if (!req)
		return -ENOMEM;
	/* Keep the file alive even if the caller closes or reuses its fd. */
	req->fd = fcntl(cb->obj.fd, F_DUPFD_CLOEXEC, 0);
	if (req->fd < 0) {
		err = -errno;
		goto free_request;
	}

	if (fallocate(req->fd, 0, cb->offset, len) < 0) {
		err = -errno;
		close(req->fd);
		goto free_request;
	}

	req->user_data = cb->user_data;
	req->offset = cb->offset;
	req->len = len;
	req->staging = true;
	memcpy(req->iov, cb->iov, iov_bytes);
	*out = req;
	return 0;

free_request:
	free(req);
	return err;
}

static int validate_write(const struct nds_io_cb *cb, uint64_t len)
{
	int flags = fcntl(cb->obj.fd, F_GETFL);
	uint32_t i;

	if (flags < 0)
		return -errno;
	if ((flags & O_ACCMODE) == O_RDONLY)
		return -EBADF;
	/* Linux positional AIO honors O_APPEND and would ignore cb->offset. */
	if (!(flags & O_DIRECT) || (flags & O_APPEND) || cb->offset % 512 ||
	    (cb->host_pid && cb->host_pid != getpid()))
		return -EINVAL;
	/* The common unsigned range check does not bound signed file offsets. */
	if (cb->offset > INT64_MAX || len > INT64_MAX - cb->offset)
		return -EOVERFLOW;
	for (i = 0; i < cb->iov_cnt; i++) {
		uint64_t addr = cb->iov[i].buf_addr;
		uint32_t bytes = cb->iov[i].buf_len;

		if (!addr || addr % 512 || bytes % 512)
			return -EINVAL;
		if (addr > UINTPTR_MAX || bytes - 1 > UINTPTR_MAX - addr)
			return -EOVERFLOW;
	}
	return 0;
}

int nds_wfb_submit(struct nds_io_ctx *ctx, const struct nds_io_cb *cb, uint64_t len)
{
	const struct nds_wfb_config *config = ctx->config;
	struct wfb_copy copy = { 0 };
	struct nds_wfb *wfb;
	struct wfb_request *req = NULL;
	bool initialize;
	int err;

	err = validate_write(cb, len);
	if (err)
		return err;
	if (!config->host) {
		err = nds_acl_load(&copy);
		if (err)
			return err;
	}

	wfb = (struct nds_wfb *)(uintptr_t)atomic_load(&ctx->wfb);
	initialize = !wfb;
	if (initialize) {
		pthread_mutex_lock(&ctx->wfb_init_lock);
		wfb = (struct nds_wfb *)(uintptr_t)atomic_load(&ctx->wfb);
	}
	if (wfb && wfb->copy.device != copy.device) {
		fprintf(stderr, "nds: fallback write uses NPU %d, context is bound to NPU %d\n",
			copy.device, wfb->copy.device);
		err = -EXDEV;
		goto unlock;
	}
	err = prepare_request(cb, len, &req);
	if (err)
		goto unlock;
	if (!wfb) {
		err = create_wfb(&wfb, config, &copy);
		if (err) {
			close(req->fd);
			free(req);
			goto unlock;
		}
	}

	pthread_mutex_lock(&wfb->lock);
	queue_push(&wfb->pending, req);
	atomic_fetch_add(&wfb->outstanding, 1);
	pthread_cond_signal(&wfb->d2h_cond);
	pthread_mutex_unlock(&wfb->lock);
	if (initialize)
		atomic_store(&ctx->wfb, (uintptr_t)wfb);

unlock:
	if (initialize)
		pthread_mutex_unlock(&ctx->wfb_init_lock);
	return err;
}

bool nds_wfb_busy(const struct nds_wfb *wfb)
{
	return wfb && atomic_load(&wfb->outstanding);
}

static int pop_events(struct nds_wfb *wfb, int max, struct nds_io_event *events)
{
	int nr = 0;

	while (nr < max && wfb->cq.head) {
		struct wfb_request *req = wfb->cq.head;

		queue_remove(&wfb->cq, req);
		if (events)
			events[nr] = (struct nds_io_event) {
				.user_data = req->user_data,
				.res = req->error ? req->error : (int64_t)req->len,
			};
		free(req);
		nr++;
	}
	atomic_fetch_sub(&wfb->outstanding, nr);
	return nr;
}

int nds_wfb_getevents(struct nds_wfb *wfb, int min_nr, int nr,
		      struct nds_io_event *events, const struct timespec *deadline)
{
	int got, err = 0;

	pthread_mutex_lock(&wfb->lock);
	got = pop_events(wfb, nr, events);
	while (got < min_nr && nds_wfb_busy(wfb) && !err) {
		if (deadline)
			err = pthread_cond_timedwait(&wfb->cq_cond, &wfb->lock, deadline);
		else
			err = pthread_cond_wait(&wfb->cq_cond, &wfb->lock);
		got += pop_events(wfb, nr - got, events + got);
	}
	pthread_mutex_unlock(&wfb->lock);
	return got || err == ETIMEDOUT ? got : -err;
}

int nds_wfb_stop(struct nds_wfb *wfb)
{
	int d2h_err, reap_err;

	if (!wfb)
		return 0;
	pthread_mutex_lock(&wfb->lock);
	while (nds_wfb_busy(wfb)) {
		pop_events(wfb, INT_MAX, NULL);
		if (nds_wfb_busy(wfb) && !wfb->cq.head)
			pthread_cond_wait(&wfb->cq_cond, &wfb->lock);
	}
	pthread_mutex_unlock(&wfb->lock);

	stop_workers(wfb);
	d2h_err = join_worker(wfb->d2h_thread, "D2H");
	reap_err = join_worker(wfb->reap_thread, "AIO reaper");
	if (wfb->reap_error)
		return wfb->reap_error;
	if (wfb->reset_error)
		return wfb->reset_error;
	return d2h_err ? d2h_err : reap_err;
}
