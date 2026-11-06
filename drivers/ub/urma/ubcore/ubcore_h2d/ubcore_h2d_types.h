/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D internal types
 * Author: Xu Chao
 * Create: 2026-11-06
 * Note: included by ubcore_h2d.h, do not include elsewhere directly
 * History: 2026-11-06: Create file
 * History: 2026-11-06: Move the interface declarations to ubcore_h2d.h
 * History: 2026-11-06: Add the ubcore_h2d_route type and the npu count macro
 * History: 2026-11-07: Host all structs, included by ubcore_h2d.h
 * History: 2026-11-09: Make the write gate per context
 */

#ifndef UBCORE_H2D_TYPES_H
#define UBCORE_H2D_TYPES_H

#include <linux/atomic.h>
#include <linux/kref.h>
#include <linux/list.h>
#include <linux/types.h>

#include <ub/urma/ubcore_types.h>

#include "ubcore_h2d_hdp_msg.h"
#include "ubcm/ub_mad.h"
#include "ubcm/ub_mad_priv.h"

/* sge size of the h2d agent jetty: covers the ubmad msg header, the hdp
 * base header and a full request / inline response */
#define UBCORE_H2D_SGE_SIZE 8192U

/* jfs / jfr depth of the h2d agent: query-like traffic, low volume */
#define UBCORE_H2D_JFS_DEPTH 64U
#define UBCORE_H2D_JFR_DEPTH 128U

/* max npu count of the h2d route table (ubcore_h2d_main.c) */
#define UBCORE_H2D_MAX_NPU_CNT 16U

/* max hdp data bytes (after the base header) carried in one ubmad message */
#define UBCORE_H2D_HDP_MAX_DATA_LEN \
	(UBCORE_H2D_SGE_SIZE - (uint32_t)sizeof(struct ubmad_msg) - \
	(uint32_t)sizeof(struct ubcore_h2d_hdp_base_header))

/* max inline bytes of the response data area (after resp_meta) */
#define UBCORE_H2D_INLINE_RESP_DATA_LEN \
	(UBCORE_H2D_HDP_MAX_DATA_LEN - \
	(uint32_t)sizeof(struct ubcore_h2d_hdp_resp_meta))

/*
 * Write gate of one h2d context: at most one write is in flight per ctx.
 * msn / dst_eid are valid only while the gate is held.
 */
struct ubcore_h2d_write_gate {
	atomic_t held;			/* 0: free, 1: held */
	uint32_t msn;			/* msn of the in-flight write */
	union ubcore_eid dst_eid;	/* dst eid of the in-flight write */
};

/*
 * Per ubcore_device h2d context. Every lookup takes a kref; the agent is
 * unregistered only when the last reference drops, so in-flight senders
 * and queued recv works always reach their context. The ubmad recv handler
 * must look the ctx up by device, never use agent->usr_ctx.
 */
struct ubcore_h2d_context {
	struct list_head node;		/* g_ubcore_h2d_ctx_list */
	struct kref kref;

	struct ubcore_device *ub_dev;	/* use_cnt ref held by the context */
	struct ubmad_agent *agent;

	struct ubcore_h2d_write_gate write_gate;	/* per ctx write gate */
};

/*
 * Handler of one hdp request msg type, dispatched by the agent layer.
 * Return 0 when the request is completed (the response was sent by the
 * handler); a negative errno means not handled and no response sent: the
 * agent layer then replies with an error response.
 */
struct ubcore_h2d_opt {
	enum ubcore_h2d_hdp_msg_type msg_type;
	uint32_t min_len;
	uint32_t max_len;

	int (*handler)(struct ubcore_h2d_context *ctx,
		       const struct ubcore_h2d_hdp_base_header *hdr,
		       const union ubcore_eid *src_eid,
		       const void *payload, uint32_t payload_len);
};

/*
 * Route of one npu id: the local ubcore_device serving the npu plus the
 * local / remote eids of the h2d link. Slots with valid == false are free
 * entries of g_ubcore_h2d_route_table (ubcore_h2d_main.c), indexed by
 * npu id.
 */
struct ubcore_h2d_route {
	struct ubcore_device *ub_dev;	/* local dev bound to the npu */
	union ubcore_eid local_eid;	/* local side of the h2d link */
	union ubcore_eid remote_eid;	/* npu side of the h2d link */
	bool valid;			/* slot in use */
};

/* Per ubcore_session data of one sync send, freed by kfree on the last ref */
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

#endif /* UBCORE_H2D_TYPES_H */
