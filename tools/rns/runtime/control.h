/* SPDX-License-Identifier: GPL-2.0 */
#ifndef RNS_RUNTIME_CONTROL_H
#define RNS_RUNTIME_CONTROL_H
#include <stddef.h>
#include <stdint.h>
#include "rns.h"

int rns_admin_setup(int fd, const struct rns_config *config, int storage,
		    int map, const int *links, size_t count, uint64_t *generation);
int rns_admin_adopt(int fd, uint64_t generation, int map, const int *links,
		    size_t count);
int rns_admin_stop(int fd, uint64_t generation, struct rns_save_and_stop *reply);
int rns_admin_query(int fd, struct rns_setup *reply, struct rns_config **config);
#endif
