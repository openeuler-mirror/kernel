// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 *
 * Description: ubcore session implementation
 * Author: Wang Hang
 * Create: 2025-04-11
 * Note:
 * History: 2025-04-11: Create file
 */

#include <linux/completion.h>
#include <linux/jiffies.h>
#include <linux/list.h>
#include <linux/slab.h>
#include <linux/xarray.h>

#include "ubcore_session.h"

struct ubcore_session {
	struct ubcore_device *dev;
	union ubcore_eid peer;
	uint32_t id;
	uint32_t type;
	uint32_t capacity;
	uint32_t len;
	unsigned long deadline;
	struct completion done;
	int result;
	uint8_t data[];
};

/*
 * Only pending sessions are indexed. Non-owners must finish all accesses
 * (including complete()) under the array lock. The owner takes the same
 * lock before reading the result or freeing the session.
 */
static DEFINE_XARRAY_FLAGS(sessions, XA_FLAGS_LOCK_IRQ);
static uint32_t next_id;

struct ubcore_session *ubcore_session_create(struct ubcore_device *dev,
					     const union ubcore_eid *peer,
					     uint32_t type, uint32_t capacity,
					     uint32_t timeout)
{
	struct ubcore_session *s;
	unsigned long flags;
	int ret;

	s = kzalloc(struct_size(s, data, capacity), GFP_KERNEL);
	if (!s)
		return ERR_PTR(-ENOMEM);

	s->dev = dev;
	s->peer = *peer;
	s->type = type;
	s->capacity = capacity;
	if (!timeout || timeout > UBCORE_CONN_MAX_TIMEOUT)
		timeout = UBCORE_CONN_MAX_TIMEOUT;
	init_completion(&s->done);

	xa_lock_irqsave(&sessions, flags);
	/* Removal uses list_del_init() before taking this lock in shutdown.
	 * If we still see the device listed, shutdown will see our insertion.
	 */
	if (list_empty(&dev->list_node)) {
		ret = -ESHUTDOWN;
	} else {
		s->id = ++next_id;
		s->deadline = jiffies + msecs_to_jiffies(timeout);
		/* Never drop the lock between the shutdown check and insertion. */
		ret = __xa_insert(&sessions, s->id, s, GFP_NOWAIT);
	}
	xa_unlock_irqrestore(&sessions, flags);
	if (ret) {
		kfree(s);
		return ERR_PTR(ret);
	}
	return s;
}

uint32_t ubcore_session_get_id(const struct ubcore_session *session)
{
	return session->id;
}

static void finish_locked(struct ubcore_session *s, int result)
{
	__xa_erase(&sessions, s->id);
	s->result = result;
	complete(&s->done);
}

int ubcore_session_complete(struct ubcore_device *dev, uint32_t id,
			    const union ubcore_eid *peer,
			    uint32_t type, int result, const void *data,
			    uint32_t size)
{
	struct ubcore_session *s;
	unsigned long flags;
	int ret = 0;

	xa_lock_irqsave(&sessions, flags);
	s = xa_load(&sessions, id);
	if (!s) {
		ret = -ENOENT;
	} else if (time_after_eq(jiffies, s->deadline)) {
		finish_locked(s, -ETIMEDOUT);
		ret = -ETIMEDOUT;
	} else if (type != s->type || (size && !data)) {
		ret = -EINVAL;
	} else if (dev != s->dev ||
		   (peer && memcmp(peer->raw, s->peer.raw, sizeof(peer->raw)))) {
		ret = -EACCES;
	} else {
		s->len = size;
		if (size)
			memcpy(s->data, data, min(size, s->capacity));
		finish_locked(s, result);
	}
	xa_unlock_irqrestore(&sessions, flags);
	return ret;
}

/* An ID may have been reused since this session completed. */
static bool detach_pending(struct ubcore_session *s)
{
	return xa_cmpxchg_irq(&sessions, s->id, s, NULL, GFP_NOWAIT) == s;
}

int ubcore_session_wait(struct ubcore_session *session, void *out, uint32_t *len)
{
	unsigned long now = jiffies;
	uint32_t copied;
	int ret;

	if (time_before(now, session->deadline))
		wait_for_completion_timeout(&session->done,
					    session->deadline - now);

	/* A response may have won just as the wait timed out. */
	ret = detach_pending(session) ? -ETIMEDOUT : session->result;
	copied = min(session->len, session->capacity);
	if (copied)
		memcpy(out, session->data, copied);
	if (len)
		*len = session->len;
	kfree(session);
	return ret;
}

void ubcore_session_cancel(struct ubcore_session *session)
{
	detach_pending(session);
	kfree(session);
}

void ubcore_session_shutdown(struct ubcore_device *dev)
{
	const unsigned int batch_size = 64;
	struct ubcore_session *s;
	unsigned long flags;
	unsigned long index;
	unsigned int count = 0;

	xa_lock_irqsave(&sessions, flags);
	xa_for_each(&sessions, index, s) {
		if (s->dev == dev)
			finish_locked(s, -ESHUTDOWN);

		if (++count == batch_size) {
			xa_unlock_irqrestore(&sessions, flags);
			cond_resched();
			xa_lock_irqsave(&sessions, flags);
			count = 0;
		}
	}
	xa_unlock_irqrestore(&sessions, flags);
}
