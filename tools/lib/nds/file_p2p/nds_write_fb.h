/* SPDX-License-Identifier: GPL-2.0 */
#ifndef NDS_WRITE_FB_H_
#define NDS_WRITE_FB_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nds_api_internal.h"

#define NDS_WRITE_FB_UAPI_VERSION 0x0001

struct nds_wfb_config {
	size_t buf_size;
	uint32_t chunk_size;
	uint32_t poll_us;
	bool host;
};

/* Keep these helpers private in libnds and the Python module. */
#pragma GCC visibility push(hidden)
int nds_wfb_configure(struct nds_wfb_config *config);
int nds_wfb_submit(struct nds_io_ctx *ctx, const struct nds_io_cb *cb, uint64_t len);
bool nds_wfb_busy(const struct nds_wfb *wfb);
int nds_wfb_getevents(struct nds_wfb *wfb, int min_nr, int nr,
		      struct nds_io_event *events, const struct timespec *deadline);
int nds_wfb_stop(struct nds_wfb *wfb);
int nds_wfb_free(struct nds_wfb *wfb);

#pragma GCC visibility pop

#endif
