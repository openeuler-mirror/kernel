/* SPDX-License-Identifier: GPL-2.0 */
#ifndef NDS_API_INTERNAL_H_
#define NDS_API_INTERNAL_H_

#include <pthread.h>
#include <stdatomic.h>

#include "nds_api.h"

struct nds_wfb;
struct nds_wfb_config;

/* Private layout shared by the library bindings and white-box tests. */
struct nds_io_ctx {
	int p2p_fd;
	atomic_llong kern_inflight;
	const struct nds_wfb_config *config;
	atomic_uintptr_t wfb;
	pthread_mutex_t wfb_init_lock;
};

#endif
