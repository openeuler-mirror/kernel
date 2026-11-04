/* SPDX-License-Identifier: GPL-2.0 */
#ifndef RNS_RUNTIME_CONFIG_H
#define RNS_RUNTIME_CONFIG_H
#include <stddef.h>
#include "rns.h"

#define RNS_CONFIG_PATH "/etc/rns/rns.conf"

int rns_config_parse(const char *text, size_t bytes, struct rns_config **out,
		     size_t *error_line);
int rns_config_read(struct rns_config **out, size_t *error_line);
int rns_config_read_start(struct rns_config **out);
int rns_open_trusted(const char *path, int flags);
int rns_storage_open(const char *path);
#endif
