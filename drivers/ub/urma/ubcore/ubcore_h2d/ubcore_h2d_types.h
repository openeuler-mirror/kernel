/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D internal types
 * Author: Xu Chao
 * Create: 2026-11-06
 * Note: internal to the ubcore_h2d directory, do not include elsewhere
 * History: 2026-11-06: Create file
 */

#ifndef UBCORE_H2D_TYPES_H
#define UBCORE_H2D_TYPES_H

#include <linux/kref.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/types.h>

#include <ub/urma/ubcore_types.h>

#include "ubcore_h2d.h"
#include "ubcm/ub_mad.h"
#include "ubcm/ub_mad_priv.h"

/* devid of an h2d context which is not bound to a peer npu yet */
#define UBCORE_H2D_DEVID_INVALID 0xFFFFFFFFU

/*
 * sge size of the h2d agent jetty: covers the ubmad msg header, the hdp base
 * header and either a full UBCORE_H2D_MAX_REQ_LEN request or a full inline
 * response.
 */
#define UBCORE_H2D_SGE_SIZE 8192U

/* jfs / jfr depth of the h2d agent: query-like traffic, low volume */
#define UBCORE_H2D_JFS_DEPTH 64U
#define UBCORE_H2D_JFR_DEPTH 128U

/* max hdp data bytes (after the base header) carried in one ubmad message */
#define UBCORE_H2D_HDP_MAX_DATA_LEN \
	(UBCORE_H2D_SGE_SIZE - (uint32_t)sizeof(struct ubmad_msg) - \
	(uint32_t)sizeof(struct ubcore_h2d_hdp_base_header))

/* max inline bytes of the response data area (after resp_meta) */
#define UBCORE_H2D_INLINE_RESP_DATA_LEN \
	(UBCORE_H2D_HDP_MAX_DATA_LEN - \
	(uint32_t)sizeof(struct ubcore_h2d_hdp_resp_meta))

/*
 * Per ubcore_device h2d context, created by the ubcore client add callback
 * and kept in g_ubcore_h2d_ctx_list (ubcore_h2d_main.c).
 *
 * Lifetime: the kref is taken by every lookup (registry / devid / recv path);
 * the agent is only unregistered when the last reference is dropped, so that
 * in-flight senders and queued recv works can always reach their context.
 * The ubmad recv handler must never use agent->usr_ctx, always look the
 * context up from the registry by device instead.
 */
struct ubcore_h2d_context {
	struct list_head node;		/* g_ubcore_h2d_ctx_list */
	struct kref kref;

	struct ubcore_device *ub_dev;	/* use_cnt ref held by the context */
	struct ubmad_agent *agent;

	/* host side: binding to the peer npu, set by ubcore_h2d_bind_context */
	uint32_t devid;
	union ubcore_eid peer_eid;
	bool peer_valid;		/* devid / peer_eid valid */
};

/*
 * Per ubcore_session data of one sync send. Allocated with kzalloc and freed
 * by kfree through the ubcore_session ref release (free_cb = NULL).
 */
struct ubcore_h2d_session_data {
	struct ubcore_device *dev;	/* local dev the request was sent through */
	uint32_t msn;			/* == ubcore_session_get_id() */
	uint16_t resp_msg_type;		/* expected hdp msg type of the response */
	uint16_t reserved;
	uint32_t status;		/* UBCORE_H2D_STATUS_*, ETIMEDOUT until
					 * a valid response arrives */
	void *resp;			/* caller buffer for the response data area */
	uint32_t resp_cap;		/* byte capacity of resp */
	uint32_t resp_len;		/* copied bytes of the response data area */
};

/*
 * Write context of the huge (write-mode) data channel, ubcore_h2d_write.c.
 * Part 2: remote write target negotiated by the NOTIFY_RW exchange.
 */
struct ubcore_h2d_write_ctx {
	uint64_t remote_addr;		/* TODO(Part 2): remote va of the host seg */
	uint32_t remote_len;		/* TODO(Part 2): length of the host seg */
	uint32_t reserved;
};

/* ubcore_h2d_main.c */
struct ubcore_h2d_context *ubcore_h2d_lookup_context_by_dev(struct ubcore_device *dev);

/* ubcore_h2d_agent.c */
int ubcore_h2d_agent_init(struct ubcore_h2d_context *ctx);
void ubcore_h2d_agent_release(struct ubcore_h2d_context *ctx);
int ubcore_h2d_post_hdp(struct ubcore_h2d_context *ctx, const union ubcore_eid *dst_eid,
			uint32_t ubmad_msg_type, uint16_t hdp_msg_type, uint32_t msn,
			uint16_t cap, uint16_t flag, const void *data, uint32_t data_len);

/* ubcore_h2d_comm.c */
int ubcore_h2d_comm_init(void);
void ubcore_h2d_comm_uninit(void);
int ubcore_h2d_comm_handle_request(struct ubcore_h2d_context *ctx,
				   const union ubcore_eid *src_eid,
				   const void *payload, uint32_t payload_len);
int ubcore_h2d_comm_handle_response(struct ubcore_h2d_context *ctx,
				    const void *payload, uint32_t payload_len);
int ubcore_h2d_send_response(struct ubcore_h2d_context *ctx, const union ubcore_eid *dst_eid,
			     uint16_t hdp_msg_type, uint32_t msn, uint16_t flag,
			     uint32_t status, const void *data, uint32_t data_len);
uint32_t ubcore_h2d_errno_to_status(int err);
int ubcore_h2d_sync_send(struct ubcore_h2d_context *ctx, uint16_t hdp_msg_type,
			 uint16_t cap, uint16_t flag, const void *data, uint32_t data_len,
			 void *resp, uint32_t resp_cap, uint32_t *resp_len);

/* ubcore_h2d_query.c */
int ubcore_h2d_query_register_opt(void);
void ubcore_h2d_query_unregister_opt(void);

/* ubcore_h2d_write.c */
int ubcore_h2d_write_respond(struct ubcore_h2d_context *ctx,
			     const struct ubcore_h2d_hdp_base_header *req_hdr,
			     const union ubcore_eid *src_eid,
			     const void *data, uint32_t data_len);

#endif /* UBCORE_H2D_TYPES_H */
