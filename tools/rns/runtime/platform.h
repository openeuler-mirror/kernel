/* SPDX-License-Identifier: GPL-2.0 */
#ifndef RNS_RUNTIME_PLATFORM_H
#define RNS_RUNTIME_PLATFORM_H
#include <stdint.h>
#include <sys/types.h>
#include "control.h"

#define RNS_PACKAGE "/usr/lib/rns/current"
#define RNS_RUN "/run/rns"
#define RNS_SOCKET RNS_RUN "/control"
#define RNS_PINS "/sys/fs/bpf/rns"
#define RNS_RPC_VERSION 1U

struct rns_rpc {
	uint32_t version, action;
};

struct rns_rpc_result {
	uint32_t version;
	int32_t error;
	uint32_t saved, unloaded, areas, reserved;
};

int rns_bundle_verify(char build_id[65]);
int rns_module_matches(const char *build_id);
int rns_device_open(void);
int rns_device_settle(void);
int rns_prepare_run(void);
int rns_action_lock(void);
int rns_peer_authorize(int socket);
int rns_unload(void);
int rns_spawn_manager(int stop_only, struct rns_rpc_result *reply);
int rns_stop_rpc(struct rns_rpc_result *reply);
int rns_stop_rpc_for_pid(struct rns_rpc_result *reply, pid_t expected);
int rns_publish_service_pid(void);
void rns_print_stop(const struct rns_rpc_result *reply);
#endif
