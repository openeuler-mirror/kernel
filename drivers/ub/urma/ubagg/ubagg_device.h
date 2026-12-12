/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 *
 * Description: ubagg device helper header file
 */

#ifndef UBAGG_DEVICE_H
#define UBAGG_DEVICE_H

#include <ub/urma/ubcore_types.h>

struct ubagg_device;
struct ubagg_topo_agg_dev;

int ubagg_create_device(const char *name, const struct ubagg_topo_agg_dev *topo);
int ubagg_delete_device(const union ubcore_eid *eid);
void ubagg_clear_devices(void);

/* Each successful lookup returns a reference owned by the caller. */
struct ubagg_device *ubagg_get_device_by_name(const char *dev_name);
struct ubagg_device *ubagg_get_device_by_eid(const union ubcore_eid *eid);
void ubagg_put_device(struct ubagg_device *dev);

bool ubagg_device_exists(const struct ubagg_device *dev);

#endif /* UBAGG_DEVICE_H */
