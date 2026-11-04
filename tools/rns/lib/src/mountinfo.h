/* SPDX-License-Identifier: GPL-2.0 */
#ifndef RNS_API_MOUNTINFO_INTERNAL_H
#define RNS_API_MOUNTINFO_INTERNAL_H
#include <stddef.h>
#include "rns.h"

struct rns_api_mounts {
	struct rns_mount *entries;
	size_t count;
};

int rns_api_mounts_prepare(int workspace_fd, struct rns_api_mounts *mounts);
void rns_api_mounts_release(struct rns_api_mounts *mounts);
#endif
