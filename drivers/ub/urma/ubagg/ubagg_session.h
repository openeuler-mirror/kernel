/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 *
 * Description: ubagg session header
 * Author: Chen Chongyu
 * Create: 2026-05-13
 * Note:
 * History: 2026-05-13: create file
 */

#ifndef NET_UBAGG_SESSION_H
#define NET_UBAGG_SESSION_H

#include <ub/urma/ubcore_types.h>

struct ubagg_session;
struct ubagg_device;

/*
 * Creation starts the timeout or returns ERR_PTR on failure.
 * The caller must keep dev alive until wait or cancel frees the session.
 */
struct ubagg_session *ubagg_session_create(struct ubagg_device *dev,
					   const union ubcore_eid *peer,
					   uint32_t type, uint32_t size);

uint32_t ubagg_session_get_id(const struct ubagg_session *session);

/* Cancel on send failure; otherwise wait. Only a successful wait writes size bytes to out. */
int ubagg_session_wait(struct ubagg_session *session, void *out);
void ubagg_session_cancel(struct ubagg_session *session);

/* Only local loopback responses may pass NULL as peer. */
int ubagg_session_complete(uint32_t id, const union ubcore_eid *peer,
			   uint32_t type, int result, const void *data,
			   uint32_t size);

/* Wake pending waiters after dev has been removed from the device list. */
void ubagg_session_shutdown(struct ubagg_device *dev);

#endif
