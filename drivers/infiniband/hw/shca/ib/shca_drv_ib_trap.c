// SPDX-License-Identifier: GPL-2.0-only

#include <linux/types.h>
#include <linux/timer.h>
#include <linux/rwlock_types.h>
#include <linux/jiffies.h>
#include <linux/byteorder/generic.h>

#include <rdma/ib_mad.h>
#include <rdma/rdma_netlink.h>
#include <rdma/ib_verbs.h>

#include "shca_drv_ib.h"
#include "shca_types.h"
#include "shca_ifc_fw.h"
#include "shca_drv_log.h"

#define TRAP_OK  0
#define TRAP_ERR -1

#define TRAP_MAD_LEN (IB_MGMT_MAD_HDR + IB_MGMT_MAD_DATA)

#define IB_TRAP_BASE_VERSION  1
#define IB_TRAP_CLASS_VERSION 1
#define IB_TRAP_RMPP_VERSION  0
#define IB_TRAP_SMI_CLASS     0x01
#define IB_TRAP_METHOD_TRAP   0x05
#define IB_TRAP_ATTR_NOTICE   (0x0002)

#define IB_TRAP_PRODUCER_TYPE    0x0001
#define IB_TRAP_NOTICE_TYPE_INFO 0x84

#define TRAP_LINK_INTEGRITY_THRESHOLD  ((U16)129)
#define TRAP_BUFFER_OVERRUN_THRESHOLD  ((U16)130)
#define TRAP_LOCAL_CHANGES             ((U16)144)
#define TRAP_SYSCHANGES_CHANGES        ((U16)145)
#define TRAP_BAD_MKEY                  ((U16)256)
#define TRAP_BAD_PKEY                  ((U16)257)
#define TRAP_BAD_QKEY                  ((U16)258)

#define TRAP_DELAY_MIN 1000
#define TRAP_DELAY(delay) (jiffies + delay)
#define TRAP_TRIGGER (jiffies)

#define TRAP_INVALID_SM_LID 0

#define TRAP_300_LEVEL_WARN                    (0X01)
#define TRAP_300_LEVEL_ERROR                   (0X02)

static ULong g_lock_flags;

enum trap_status {
	TRAP_STATUS_REPRESS,
	TRAP_STATUS_OPEN,
};

struct trap_send_ctx {
	rwlock_t lock;
	struct timer_list timer;
	struct shca_ib_event_work event_work;
	enum shca_trap_num trap_num;
	struct trap_port *trap_port;
	U64 trid;
	U32 subnetTimeOut;
	enum trap_status status;
	U8 mad[TRAP_MAD_LEN];
};

struct trap_port {
	struct ib_device *ib_dev;
	struct ib_mad_agent *agent;
	struct shca_ib_port *shca_port;
	struct trap_device *trap_dev;
	U32 port_num;
	U32 remote_qpn;
	U32 pkey_index;
	S32 timeout;
	S32 retries;
	struct trap_send_ctx send_ctx[SHCA_TRAP_NUM_MAX];
};

struct trap_device {
	struct shca_ib_dev *shca_dev;
	struct workqueue_struct *trap_workqueue;
	U32 num_ports;
	struct trap_port ports[];
};

struct trap_packet {
	struct ib_mad_send_buf *send_buf;
	struct ib_mad_recv_wc *recv_wc;
	struct ib_ah *ah;
	struct trap_port *trap_port;
};

struct trap_ib_mad {
	uint8_t base_ver;
	uint8_t mgmt_class;
	uint8_t class_ver;
	uint8_t method;
	__be16 status;
	__be16 class_spec;
	__be64 trans_id;
	__be16 attr_id;
	__be16 resv;
	__be32 attr_mod;
} __packed;

union trap_ib_gid {
	uint8_t raw[16];
	struct _ib_gid_unicast {
		__be64 prefix;
		__be64 interface_id;
	} __packed unicast;
	struct _ib_gid_multicast {
		uint8_t header[2];
		uint8_t raw_group_id[14];
	} __packed multicast;
	struct _ib_gid_ip_multicast {
		uint8_t header[2];
		__be16 signature;
		__be16 p_key;
		uint8_t group_id[10];
	} __packed ip_multicast;
} __packed;

struct trap_notice_attr {
	uint8_t generic_type;
	union _notice_g_or_v {
		struct _notice_generic {
			uint8_t prod_type_msb;
			__be16 prod_type_lsb;
			__be16 trap_num;
		} __packed generic;
		struct _notice_vend {
			uint8_t vend_id_msb;
			__be16 vend_id_lsb;
			__be16 dev_id;
		} __packed vend;
	} g_or_v;
	__be16 issuer_lid;
	__be16 toggle_count;
	union _data_details {
		struct _raw_data {
			uint8_t details[53];
		} __packed raw_data;
		struct _ntc_64_67 {
			uint8_t res[6];
			union trap_ib_gid gid;
		} __packed ntc_64_67;
		struct _ntc_128 {
			__be16 sw_lid;
		} __packed ntc_128;
		struct _ntc_129_131 {
			__be16 pad;
			__be16 lid;
			uint8_t port_num;
		} __packed ntc_129_131;
		struct _ntc_144 {
			__be16 pad1;
			__be16 lid;
			uint8_t pad2;
			uint8_t local_changes;
			__be32 new_cap_mask;
			__be16 change_flgs;
			__be16 cap_mask2;
			uint8_t port_info_ext_changes;
		} __packed ntc_144;
		struct _ntc_145 {
			__be16 pad1;
			__be16 lid;
			__be16 pad2;
			__be64 new_sys_guid;
		} __packed ntc_145;
		struct _ntc_256 {
			__be16 pad1;
			__be16 lid;
			__be16 dr_slid;
			uint8_t method;
			uint8_t pad2;
			__be16 attr_id;
			__be32 attr_mod;
			__be64 mkey;
			uint8_t pad3;
			uint8_t dr_trunc_hop;
			uint8_t dr_rtn_path[29];
		} __packed ntc_256;
		struct _ntc_257_258 {
			__be16 pad1;
			__be16 lid1;
			__be16 lid2;
			__be32 key;
			__be32 qp1;
			__be32 qp2;
			union trap_ib_gid gid1;
			union trap_ib_gid gid2;
		} __packed ntc_257_258;
		struct _ntc_259 {
			__be16 data_valid;
			__be16 lid1;
			__be16 lid2;
			__be16 pkey;
			__be32 sl_qp1;
			__be32 qp2;
			union trap_ib_gid gid1;
			union trap_ib_gid gid2;
			__be16 sw_lid;
			uint8_t port_no;
		} __packed ntc_259;
		struct _ntc_bkey_259 {
			__be16 lidaddr;
			uint8_t method;
			uint8_t reserved;
			__be16 attribute_id;
			__be32 attribute_modifier;
			__be32 qp;
			__be64 bkey;
			union trap_ib_gid gid;
		} __packed ntc_bkey_259;
		struct _ntc_temperature_300 {
			__be32 current_temp;
			__be32 temp_threshold;
			__be32 trap_level;
		} __packed ntc_temperature_300;
		struct _ntc_cckey_0 {
			__be16 slid;
			uint8_t method;
			uint8_t resv0;
			__be16 attribute_id;
			__be16 resv1;
			__be32 attribute_modifier;
			__be32 qp;
			__be64 cc_key;
			union trap_ib_gid source_gid;
			uint8_t padding[13];
		} __packed ntc_cckey_0;
	} data_details;
	uint8_t issuer_lid_hbit;
	union trap_ib_gid issuer_gid;
} __packed;

struct trap_pkt {
	struct trap_ib_mad header;
	__be64 m_key;
	U8 reserved[32];
	struct trap_notice_attr notice;
} __packed;

#define SET_TRAP_NUM_TO_PKT(num, pkt) (((struct trap_pkt *)(pkt))->notice.g_or_v.generic.trap_num = num)

S8 *g_trap_num_str[SHCA_TRAP_NUM_MAX] = {
	[SHCA_TRAP_NUM_129] = "129",
	[SHCA_TRAP_NUM_130] = "130",
	[SHCA_TRAP_NUM_144] = "144",
	[SHCA_TRAP_NUM_145] = "145",
	[SHCA_TRAP_NUM_256] = "256",
	[SHCA_TRAP_NUM_257] = "257",
	[SHCA_TRAP_NUM_258] = "258",
	[SHCA_TRAP_NUM_300] = "300",
};

#define TRAP_NUM_STR(trap_num) g_trap_num_str[trap_num]

struct trap_port *trapDevPortGet(struct trap_device *dev, U32 portIdx)
{
	if (!dev || portIdx >= dev->num_ports)
		return NULL;
	return &dev->ports[portIdx];
}

STATIC void updata_trap_pkt_local_lid(struct shca_ib_dev *shca_dev, U8 *data, U32 lid)
{
	struct trap_pkt *pkt = (struct trap_pkt *)data;

	struct trap_notice_attr *notice = &pkt->notice;

	U16 trap_num = be16_to_cpu(notice->g_or_v.generic.trap_num);
	__be16 local_lid = cpu_to_be16((U16)lid);

	switch (trap_num) {
	case TRAP_LINK_INTEGRITY_THRESHOLD:
	case TRAP_BUFFER_OVERRUN_THRESHOLD:
		notice->data_details.ntc_129_131.lid = local_lid;
		break;
	case TRAP_LOCAL_CHANGES:
		notice->data_details.ntc_144.lid = local_lid;
		break;
	case TRAP_BAD_MKEY:
		notice->data_details.ntc_256.lid = local_lid;
		break;
	case TRAP_SYSCHANGES_CHANGES:
		notice->data_details.ntc_145.lid = local_lid;
		break;
	case TRAP_BAD_PKEY:
	case TRAP_BAD_QKEY:
		break;

	default:
		LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev), "invalid trap num, %u\n", trap_num);
		break;
	}

	notice->issuer_lid = local_lid;
}

STATIC void shca_ib_trap_send(struct work_struct *work)
{
	S32 ret;

	struct shca_ib_event_work *event_work =
			container_of(work, struct shca_ib_event_work, work);

	struct trap_send_ctx *send_ctx = (struct trap_send_ctx *)event_work->param;

	struct trap_port *trap_port = send_ctx->trap_port;

	struct shca_ib_dev *shca_dev = to_dev(trap_port->ib_dev);
	struct shca_ib_port *shca_port = NULL;

	U32 port_num = trap_port->port_num;

	U32 delay = send_ctx->subnetTimeOut > TRAP_DELAY_MIN
			? send_ctx->subnetTimeOut
			: TRAP_DELAY_MIN;

	struct trap_packet *packet = NULL;

	struct ib_mad_agent *agent       = NULL;
	struct ib_ah *ah                 = NULL;
	struct ib_mad_send_buf *send_buf = NULL;

	struct rdma_ah_attr ah_attr;

	U8 trap_mad[TRAP_MAD_LEN] = {0};
	enum trap_status trap_status = TRAP_STATUS_REPRESS;
	U32 local_lid = 0;
	U32 sm_lid = 0;
	U32 port_state = 0;

	trap_port = send_ctx->trap_port;
	if (trap_port == NULL) {
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev), "[trap] trap_port is NULL\n");
		goto err;
	}

	agent = trap_port->agent;
	if (agent == NULL) {
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev), "[trap] agent is NULL\n");
		goto err;
	}

	port_num = trap_port->port_num;
	shca_port = trap_port->shca_port;

	read_lock_irqsave(&send_ctx->lock, g_lock_flags);
	trap_status = send_ctx->status;
	local_lid = shca_port->local_lid;
	sm_lid = shca_port->sm_lid;
	port_state = shca_port->port_state;
	memcpy(trap_mad, send_ctx->mad, TRAP_MAD_LEN);
	read_unlock_irqrestore(&send_ctx->lock, g_lock_flags);

	if (trap_status == TRAP_STATUS_REPRESS || sm_lid == TRAP_INVALID_SM_LID || port_state != SHCA_PORT_STATE_ACTIVE) {
		write_lock_irqsave(&send_ctx->lock, g_lock_flags);
		send_ctx->status = TRAP_STATUS_REPRESS;
		send_ctx->trid = 0;
		send_ctx->subnetTimeOut = 0;
		memset(send_ctx->mad, 0, TRAP_MAD_LEN);
		write_unlock_irqrestore(&send_ctx->lock, g_lock_flags);
		LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev),
			"[trap] Trap has been repress, trap_num: %s, trap_state: %u, smlid: %u, port_state: %u\n",
			TRAP_NUM_STR(send_ctx->trap_num), trap_status, sm_lid, port_state);
		goto err;
	}

	updata_trap_pkt_local_lid(shca_dev, trap_mad, local_lid);

	LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev), "[trap] send trap, trap_num: [%s], trid: [%llu], "
		"sm_lid: [%u], local_lid: [%u], delay: [%u], port_state: [%u]\n",
		TRAP_NUM_STR(send_ctx->trap_num), send_ctx->trid, sm_lid,
		local_lid, delay, port_state);

	memset(&ah_attr, 0, sizeof(ah_attr));
	ah_attr.type = rdma_ah_find_type(agent->device, port_num);
	rdma_ah_set_dlid(&ah_attr, sm_lid);
	rdma_ah_set_port_num(&ah_attr, port_num);
	ah = rdma_create_user_ah(agent->qp->pd, &ah_attr, NULL);
	if (IS_ERR(ah)) {
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev), "[trap] ah create fail err %ld\n", PTR_ERR(ah));
		ah = NULL;
		goto err;
	}

	packet = kzalloc(sizeof(*packet), GFP_KERNEL);
	if (packet == NULL) {
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev), "[trap] packet is NULL\n");
		goto err;
	}

	send_buf = ib_create_send_mad(agent, trap_port->remote_qpn, trap_port->pkey_index, 0, IB_MGMT_MAD_HDR,
					IB_MGMT_MAD_DATA, GFP_KERNEL, IB_MGMT_BASE_VERSION);
	if (IS_ERR(send_buf)) {
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev), "[trap] send_buf create fail err %ld\n", PTR_ERR(send_buf));
		send_buf = NULL;
		goto err;
	}
	send_buf->ah         = ah;
	send_buf->timeout_ms = trap_port->timeout;
	send_buf->retries    = trap_port->retries;
	send_buf->context[0] = packet;
	memcpy(send_buf->mad, trap_mad, TRAP_MAD_LEN);

	packet->trap_port = trap_port;
	packet->send_buf  = send_buf;
	packet->ah        = ah;

	ret = ib_post_send_mad(send_buf, NULL);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev), "[trap] post send fail, ret: %d\n", ret);
		goto err;
	}

	mod_timer(&send_ctx->timer, TRAP_DELAY(delay));

	return;

err:
	if (ah) {
#if defined(HAVE_RDMA_DESTROY_AH_HAS_PARAM_RDMA_DESTROY_AH_FLAGS)
		rdma_destroy_ah(ah, RDMA_DESTROY_AH_SLEEPABLE);
#else
		rdma_destroy_ah(ah);
#endif
	}

	if (send_buf)
		ib_free_send_mad(packet->send_buf);

	kfree(packet);
}

#if defined(SHCA_HAVE_TIMER_SETUP)
STATIC void shca_ib_trap_timer_cb(struct timer_list *t)
{
	struct trap_send_ctx *send_ctx = from_timer(send_ctx, t, timer);
#else
STATIC void shca_ib_trap_timer_cb(ULong arg)
{
	struct trap_send_ctx *send_ctx = (struct trap_send_ctx *)arg;
#endif
	struct shca_ib_event_work *event_work = &send_ctx->event_work;

	struct workqueue_struct *trap_wq = send_ctx->trap_port->trap_dev->trap_workqueue;

	if (trap_wq)
		queue_work(trap_wq, &event_work->work);
}

STATIC void send_handler(struct ib_mad_agent *agent,
			 struct ib_mad_send_wc *send_wc)
{
	struct trap_packet *packet = NULL;

	(void)(agent);
	packet = send_wc->send_buf->context[0];

#if defined(HAVE_RDMA_DESTROY_AH_HAS_PARAM_RDMA_DESTROY_AH_FLAGS)
	rdma_destroy_ah(packet->ah, RDMA_DESTROY_AH_SLEEPABLE);
#else
	rdma_destroy_ah(packet->ah);
#endif
	ib_free_send_mad(packet->send_buf);

	kfree(packet);
}

STATIC void recv_handler(struct ib_mad_agent *agent,
			 struct ib_mad_send_buf *send_buf,
			 struct ib_mad_recv_wc *mad_recv_wc)
{
	(void)(agent);
	(void)(send_buf);
	(void)(mad_recv_wc);
}

S32 shca_ib_trap_init(struct shca_ib_dev *shca_dev)
{
	struct ib_device *ib_dev = &shca_dev->ib_dev;

	struct trap_device *trap_dev = NULL;
	struct trap_port *trap_port  = NULL;
	struct trap_send_ctx *send_ctx = NULL;
	struct shca_ib_event_work *event_work = NULL;

	struct ib_mad_reg_req req = {
		.mgmt_class         = IB_TRAP_SMI_CLASS,
		.mgmt_class_version = IB_TRAP_CLASS_VERSION,
	};

	S32 i, j, num_ports, port_num;
	S32 ret = TRAP_OK;

	num_ports = shca_dev->num_ports;
	if (!num_ports) {
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev),
			"[trap] trap dev create fail, dev num_ports is %d\n",
			num_ports);
		ret = TRAP_ERR;
		goto free;
	}

	LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev),
		 "[trap] trap_dev init, trap_port nums: %d\n", num_ports);

	trap_dev = kzalloc(struct_size(trap_dev, ports, num_ports), GFP_KERNEL);
	if (!trap_dev) {
		ret = TRAP_ERR;
		goto free;
	}

	trap_dev->shca_dev = shca_dev;

	trap_dev->num_ports = num_ports;

	for (i = 0; i < num_ports; ++i) {
		port_num = i + 1;

		if (!rdma_cap_ib_mad(ib_dev, port_num))
			continue;

		trap_port = &trap_dev->ports[i];

		trap_port->ib_dev   = ib_dev;
		trap_port->trap_dev = trap_dev;
		trap_port->port_num = port_num;
		trap_port->shca_port = &shca_dev->port[i];

		trap_port->agent = ib_register_mad_agent(ib_dev, port_num, IB_QPT_SMI, &req, IB_TRAP_RMPP_VERSION,
							send_handler, recv_handler, trap_port, 0);
		if (IS_ERR(trap_port->agent)) {
			ret              = PTR_ERR(trap_port->agent);
			trap_port->agent = NULL;
			LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev),
			"[trap] trap ib_register_mad_agent failed. ret:%d i is %d\n",
			ret, i);
			goto free_agent;
		}
		for (j = 0; j < SHCA_TRAP_NUM_MAX; ++j) {
			send_ctx = &trap_port->send_ctx[j];
			rwlock_init(&send_ctx->lock);
			send_ctx->trap_port = trap_port;
			send_ctx->trap_num = j;
		#if defined(SHCA_HAVE_TIMER_SETUP)
		timer_setup(&send_ctx->timer, shca_ib_trap_timer_cb, 0);
		#else
		setup_timer(&send_ctx->timer, shca_ib_trap_timer_cb, (ULong)send_ctx);
		#endif
			event_work = &send_ctx->event_work;
			INIT_WORK(&event_work->work, shca_ib_trap_send);
			event_work->param = (void *)send_ctx;
		}
	}

	trap_dev->trap_workqueue = alloc_ordered_workqueue("shca_trap_wq", 0);
	if (trap_dev->trap_workqueue == NULL) {
		ret = TRAP_ERR;
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev), "[trap] trap workqueue alloc failed. ret:%d\n", ret);
		goto free;
	}

	mutex_lock(&shca_dev->trap_mutex);
	shca_dev->trap_dev = trap_dev;
	mutex_unlock(&shca_dev->trap_mutex);

	return ret;
free_agent:
	for (i = 0; i < (S32)(trap_dev->num_ports); i++) {
		trap_port = trap_dev->ports + i;
		if (trap_port->agent) {
			ib_unregister_mad_agent(trap_port->agent);
			for (j = 0; j < SHCA_TRAP_NUM_MAX; ++j) {
				send_ctx = &trap_port->send_ctx[j];
				del_timer_sync(&send_ctx->timer);
			}
		}
	}
free:
	kfree(trap_dev);
	return ret;
}

VOID shca_ib_trap_cleanup(struct shca_ib_dev *shca_dev)
{
	struct trap_device *trap_dev = NULL;
	struct trap_port *trap_port  = NULL;
	struct ib_mad_agent *agent = NULL;
	struct trap_send_ctx *send_ctx = NULL;
	U32 i, j;

	LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev), "[trap] cleanup trap_dev\n");

	mutex_lock(&shca_dev->trap_mutex);

	trap_dev = shca_dev->trap_dev;
	if (trap_dev == NULL) {
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev), "[trap] cleanup trap_dev fail, trap_dev is NULL\n");
		goto end;
	}

	for (i = 0; i < trap_dev->num_ports; i++) {
		trap_port = trap_dev->ports + i;
		agent     = trap_port->agent;
		if (agent)
			ib_unregister_mad_agent(agent);

		for (j = 0; j < SHCA_TRAP_NUM_MAX; ++j) {
			send_ctx = &trap_port->send_ctx[j];
			del_timer_sync(&send_ctx->timer);
		}

	}

	if (trap_dev->trap_workqueue)
		destroy_workqueue(trap_dev->trap_workqueue);

	kfree(trap_dev);
	shca_dev->trap_dev = NULL;

end:
	mutex_unlock(&shca_dev->trap_mutex);
}

STATIC struct trap_send_ctx *get_send_ctx(struct trap_device *trap_dev, U32 port_num, enum shca_trap_num trap_num)
{
	struct trap_send_ctx *ctx = NULL;
	U32 port_idx = port_num - 1;

	if (port_idx >= trap_dev->num_ports || trap_num >= SHCA_TRAP_NUM_MAX)
		goto end;

	ctx = &trap_dev->ports[port_idx].send_ctx[trap_num];
end:
	return ctx;
}

STATIC U64 get_trid_from_mad(U8 *mad)
{
	U64 trid = 0;
	struct trap_ib_mad *header = (struct trap_ib_mad *)mad;

	trid = be64_to_cpu(header->trans_id);
	return trid;
}

STATIC VOID trap_event_send_handle(struct trap_device *trap_dev, struct shca_trap_eq_info *trap_info)
{
	struct shca_ib_dev *shca_dev = trap_dev->shca_dev;

	struct shca_ib_port *shca_port = NULL;
	struct trap_port *trap_port = NULL;

	struct trap_send_ctx *send_ctx = NULL;

	U8 mad[TRAP_MAD_LEN] = {};
	enum trap_status status;

	U32 local_lid = 0;
	U32 sm_lid = 0;
	U32 port_state;

	U32 port_num = trap_info->port_num;
	enum shca_trap_num trap_num = trap_info->trap_num;
	U64 eq_trid = trap_info->trid;
	U32 subnetTimeOut = trap_info->subnetTimeOut;
	U64 mad_trid = 0;

	send_ctx = get_send_ctx(trap_dev, port_num, trap_num);
	if (send_ctx == NULL) {
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev), "[trap] send_ctx get faild, port_num: %u, trap_num: %d\n",
					port_num, trap_num);
		goto end;
	}

	trap_port = send_ctx->trap_port;
	shca_port = trap_port->shca_port;

	LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev), "[trap] recv trap eqe, port_num: %u, trap_num: %s, trid: %llu\n",
					port_num, TRAP_NUM_STR(trap_num), eq_trid);

	read_lock_irqsave(&send_ctx->lock, g_lock_flags);
	status = send_ctx->status;
	read_unlock_irqrestore(&send_ctx->lock, g_lock_flags);

	if (status == TRAP_STATUS_OPEN) {
		LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev), "[trap] current a trap being send\n");
		goto end;
	} else {
		read_lock_irqsave(&shca_port->lock, g_lock_flags);
		port_state = shca_port->port_state;
		local_lid = shca_port->local_lid;
		sm_lid = shca_port->sm_lid;
		read_unlock_irqrestore(&shca_port->lock, g_lock_flags);
		if (port_state != SHCA_PORT_STATE_ACTIVE) {
			LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev),
			 "[trap] invalid port_state, port_state: %u\n",
			 port_state);
			goto end;
		}
		if (sm_lid == TRAP_INVALID_SM_LID) {
			LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev),
			 "[trap] invalid sm_lid, local_lid: %u smlid: %u\n",
			 local_lid, sm_lid);
			goto end;
		}
	}

	shca_ib_query_trap(shca_dev, port_num, trap_num, mad, TRAP_MAD_LEN);
	mad_trid = get_trid_from_mad(mad);
	if (eq_trid != mad_trid) {
		LOG_DEV_WARN(DEV_BDF(shca_dev->core_dev),
			"[trap] mad_trid Not equal to eq_trid, eq_trid: %llu, mad_trid: %llu\n",
			eq_trid, mad_trid);
	}

	write_lock_irqsave(&send_ctx->lock, g_lock_flags);
	send_ctx->status = TRAP_STATUS_OPEN;
	send_ctx->trid = mad_trid;
	send_ctx->subnetTimeOut = subnetTimeOut;
	memcpy(send_ctx->mad, mad, TRAP_MAD_LEN);
	write_unlock_irqrestore(&send_ctx->lock, g_lock_flags);

	mod_timer(&send_ctx->timer, TRAP_TRIGGER);

end:
	return;
}

STATIC VOID trap_event_repress_handle(struct trap_device *trap_dev, struct shca_trap_eq_info *trap_info)
{
	struct shca_ib_dev *shca_dev = trap_dev->shca_dev;

	struct trap_send_ctx *send_ctx = NULL;

	U32 port_num = trap_info->port_num;
	enum shca_trap_num trap_num = trap_info->trap_num;

	send_ctx = get_send_ctx(trap_dev, port_num, trap_num);
	if (send_ctx == NULL) {
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev),
			"[trap] send_ctx get faild, port_num: %u, trap_num: %d\n",
			port_num, trap_num);
		goto end;
	}

	LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev),
	"[trap] recv trap repress, port_num: %u, trap_num: %s, trid: %llu\n",
	port_num, TRAP_NUM_STR(trap_num), send_ctx->trid);

	write_lock_irqsave(&send_ctx->lock, g_lock_flags);
	send_ctx->status = TRAP_STATUS_REPRESS;
	send_ctx->trid = 0;
	write_unlock_irqrestore(&send_ctx->lock, g_lock_flags);

end:
	return;
}

VOID shca_ib_trap_event_handle(struct shca_ib_dev *shca_dev, struct shca_drv_core_eqe *eqe)
{
	struct trap_device *trap_dev = NULL;
	struct shca_trap_eq_info *trap_info = NULL;

	mutex_lock(&shca_dev->trap_mutex);

	trap_dev = shca_dev->trap_dev;
	if (trap_dev == NULL) {
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev), "[trap] trap_dev get faild\n");
		goto end;
	}

	trap_info = (struct shca_trap_eq_info *)eqe->data.pad;

	switch (eqe->sub_type) {
	case SHCA_TRAP_SUBTYPE_SEND:
		trap_event_send_handle(trap_dev, trap_info);
		break;

	case SHCA_TRAP_SUBTYPE_REPRESS:
		trap_event_repress_handle(trap_dev, trap_info);
		break;

	default:
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev), "[trap] invalid eqe sub type, type: %d\n", eqe->sub_type);
		break;
	}

end:
	mutex_unlock(&shca_dev->trap_mutex);
}

STATIC enum shca_trap_num trap_num_convert(U16 num)
{
	enum shca_trap_num trap_num;

	switch (num) {
	case 129:
		trap_num = SHCA_TRAP_NUM_129;
		break;
	case 130:
		trap_num = SHCA_TRAP_NUM_130;
		break;
	case 144:
		trap_num = SHCA_TRAP_NUM_144;
		break;
	case 145:
		trap_num = SHCA_TRAP_NUM_145;
		break;
	case 256:
		trap_num = SHCA_TRAP_NUM_256;
		break;
	case 257:
		trap_num = SHCA_TRAP_NUM_257;
		break;
	case 258:
		trap_num = SHCA_TRAP_NUM_258;
		break;
	case 300:
		trap_num = SHCA_TRAP_NUM_300;
		break;
	default:
		trap_num = SHCA_TRAP_NUM_MAX;
		break;
	}

	return trap_num;
}

VOID shca_ib_trap_repress_handle(struct shca_ib_dev *shca_dev, U32 port_num,
				 const void *in_mad)
{
	struct trap_device *trap_dev   = NULL;
	struct trap_send_ctx *send_ctx = NULL;

	struct trap_pkt *pkt              = NULL;
	struct trap_notice_attr *notice = NULL;
	U16 num;
	U64 recv_trid;
	enum shca_trap_num trap_num;

	mutex_lock(&shca_dev->trap_mutex);

	trap_dev = shca_dev->trap_dev;
	if (trap_dev == NULL) {
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev), "[trap] trap_dev get faild\n");
		goto end;
	}

	pkt       = (struct trap_pkt *)in_mad;
	notice    = &pkt->notice;
	num       = be16_to_cpu(notice->g_or_v.generic.trap_num);
	trap_num  = trap_num_convert(num);
	recv_trid = be64_to_cpu(pkt->header.trans_id);

	send_ctx = get_send_ctx(trap_dev, port_num, trap_num);
	if (send_ctx == NULL) {
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev),
			"[trap] send_ctx get faild, port_num: %u, trap_num: %d\n",
			port_num, trap_num);
		goto end;
	}

	LOG_DEV_DEBUG(
	DEV_BDF(shca_dev->core_dev),
	"[trap] recv trap repress, port_num: %u, trap_num: %s, trid: %llu\n",
	port_num, TRAP_NUM_STR(trap_num), recv_trid);

	if (recv_trid == send_ctx->trid) {
		write_lock_irqsave(&send_ctx->lock, g_lock_flags);
		send_ctx->status = TRAP_STATUS_REPRESS;
		send_ctx->trid = 0;
		write_unlock_irqrestore(&send_ctx->lock, g_lock_flags);
	} else {
		LOG_DEV_WARN(
			DEV_BDF(shca_dev->core_dev),
			"[trap] recv trap unknown repress, trap_num: %s, trid: %llu, recv_trid: %llu\n",
			TRAP_NUM_STR(trap_num), send_ctx->trid, recv_trid);
	}

end:
	mutex_unlock(&shca_dev->trap_mutex);
}
