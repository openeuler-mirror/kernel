/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 *
 * Description: ubcore session header
 * Author: Wang Hang
 * Create: 2025-04-11
 * Note:
 * History: 2025-04-11: create file
 */

#ifndef NET_UBCORE_SESSION_H
#define NET_UBCORE_SESSION_H

#include <ub/urma/ubcore_types.h>

#define UBCORE_CONN_DEFAULT_TIMEOUT 30000 /* default conn timeout 30s */
#define UBCORE_CONN_MAX_TIMEOUT 60000 /* maximum timeout 60s */

struct ubcore_session;

/*
 * Creation starts the timeout or returns ERR_PTR on failure.
 * Type is an opaque response key. Timeout is in milliseconds.
 * The caller must keep dev alive until wait or cancel frees the session.
 */
struct ubcore_session *ubcore_session_create(struct ubcore_device *dev,
					     const union ubcore_eid *peer,
					     uint32_t type, uint32_t capacity,
					     uint32_t timeout);

uint32_t ubcore_session_get_id(const struct ubcore_session *session);

/*
 * Cancel on send failure; otherwise wait. Copy at most capacity bytes to out,
 * even on error. If supplied, len receives the full size before truncation.
 */
int ubcore_session_wait(struct ubcore_session *session, void *out, uint32_t *len);
void ubcore_session_cancel(struct ubcore_session *session);

/* Only local loopback responses may pass NULL as peer. */
int ubcore_session_complete(struct ubcore_device *dev, uint32_t id,
			    const union ubcore_eid *peer,
			    uint32_t type, int result, const void *data,
			    uint32_t size);

/* Wake pending waiters after dev has been removed from the device list. */
void ubcore_session_shutdown(struct ubcore_device *dev);

#endif
