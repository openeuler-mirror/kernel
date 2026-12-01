// SPDX-License-Identifier: GPL-2.0-only

#include "shca_driver.h"
#include "shca_types.h"
#include "shca_drv_log.h"
#include "shca_ifc.h"
#include "shca_drv_core_eq.h"
#include "shca_drv_core_fw.h"

struct drv_core_event_nb {
	struct drv_core_nb nb;
	void *ctx;
};

STATIC S32 drv_core_any_notifier(struct notifier_block *nb, ULong type,
								 void *data);
STATIC S32 drv_core_temp_warn(struct notifier_block *nb, ULong type,
							  void *data);
STATIC S32 drv_core_pcie_core(struct notifier_block *nb, ULong type,
							  void *data);
STATIC S32 drv_core_forward_event(struct notifier_block *nb, ULong event,
								  void *data);
STATIC S32 drv_core_fw_monitor(struct notifier_block *nb, ULong type,
							   void *data);

STATIC struct drv_core_nb g_events_nbs_ref[] = {
	{{.notifier_call = drv_core_any_notifier, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_ANY},

	{{.notifier_call = drv_core_temp_warn, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_TEMP_WARN},

	{{.notifier_call = drv_core_pcie_core, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_GENERAL},

	{{.notifier_call = drv_core_fw_monitor, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_MONITOR_SW},

	{{.notifier_call = drv_core_fw_monitor, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_MONITOR_HW},

	{{.notifier_call = drv_core_forward_event, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_PORT_CHANGE},

	{{.notifier_call = drv_core_forward_event, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_GENERAL},

	{{.notifier_call = drv_core_forward_event, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_TRAP},

	{{.notifier_call = drv_core_forward_event, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_COMM_EST},

	{{.notifier_call = drv_core_forward_event, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_LAST_WQE},

	{{.notifier_call = drv_core_forward_event, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_WQ_CATAS_ERROR},

	{{.notifier_call = drv_core_forward_event, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_WQ_INVAL_REQ_ERROR},

	{{.notifier_call = drv_core_forward_event, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_WQ_ACCESS_ERROR},

	{{.notifier_call = drv_core_forward_event, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_LOAD_QPC_ERR},

	{{.notifier_call = drv_core_forward_event, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_QPC_CFG_ERR},

	{{.notifier_call = drv_core_forward_event, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_DMA_WQE_READ_ERR},

	{{.notifier_call = drv_core_forward_event, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_RESPCACHE_READ_ERR},

	{{.notifier_call = drv_core_forward_event, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_SQ_WQE_INFO_ERR},

	{{.notifier_call = drv_core_forward_event, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_SQ_RETRY_INFO_ERR},

	{{.notifier_call = drv_core_forward_event, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_LOAD_CONTEXT_ERR},

	{{.notifier_call = drv_core_forward_event, .next = NULL, .priority = 0},
	 .event_type = SHCA_EVENT_TYPE_SRQ_RQ_LIMIT},
};

struct drv_core_events {
	struct shca_core_dev *dev;
	struct workqueue_struct *wq;
	struct drv_core_event_nb notifiers[ARRAY_SIZE(g_events_nbs_ref)];
	struct atomic_notifier_head fw_nh;
	struct work_struct pcie_core_work;
};

STATIC S32 drv_core_any_notifier(struct notifier_block *nb, ULong type,
								 void *data)
{
	struct shca_drv_core_eqe *eqe = data;
	struct drv_core_event_nb *event_nb = shca_nb_cof(nb, struct drv_core_event_nb, nb);
	struct drv_core_events *events = event_nb->ctx;
	struct shca_core_dev *dev = events->dev;

	(void)type;

	switch (eqe->type) {
	case SHCA_EVENT_TYPE_CQ_ERR:
		CMR_LOG_ERROR(DEV_BDF(dev), "eqe type %s, timestamp:%u cqn:%#x, syndrome:%d\n",
				drv_core_eqe_type_str(eqe->type), eqe->data.cq_err.timestamp,
				eqe->data.cq_err.cqn, eqe->data.cq_err.syndrome);
		break;
	case SHCA_EVENT_TYPE_COMM_EST:
		CMR_LOG_DEBUG(DEV_BDF(dev), "eqe type %s, timestamp:%u type:%d, qpn:%#x\n",
			drv_core_eqe_type_str(eqe->type), eqe->data.qp_srq.timestamp,
			eqe->data.qp_srq.type, eqe->data.qp_srq.qp_srq_n);
		break;
	case SHCA_EVENT_TYPE_LAST_WQE:
	case SHCA_EVENT_TYPE_SRQ_RQ_LIMIT:
		CMR_LOG_DEBUG(DEV_BDF(dev), "eqe type %s, timestamp:%u type:%d, qpn:%#x\n",
				drv_core_eqe_type_str(eqe->type), eqe->data.qp_srq.timestamp,
				eqe->data.qp_srq.type, eqe->data.qp_srq.qp_srq_n);
		break;
	case SHCA_EVENT_TYPE_WQ_CATAS_ERROR:
	case SHCA_EVENT_TYPE_WQ_INVAL_REQ_ERROR:
	case SHCA_EVENT_TYPE_WQ_ACCESS_ERROR:
	case SHCA_EVENT_TYPE_DMA_WQE_READ_ERR:
	case SHCA_EVENT_TYPE_RESPCACHE_READ_ERR:
	case SHCA_EVENT_TYPE_SQ_WQE_INFO_ERR:
	case SHCA_EVENT_TYPE_SQ_RETRY_INFO_ERR:
	case SHCA_EVENT_TYPE_LOAD_CONTEXT_ERR:
	case SHCA_EVENT_TYPE_LOAD_QPC_ERR:
	case SHCA_EVENT_TYPE_QPC_CFG_ERR:
		CMR_LOG_ERROR(DEV_BDF(dev), "eqe type %s, timestamp:%u type:%d, qpn:%#x\n",
				drv_core_eqe_type_str(eqe->type), eqe->data.qp_srq.timestamp,
				eqe->data.qp_srq.type, eqe->data.qp_srq.qp_srq_n);
		break;
	case SHCA_EVENT_TYPE_DB_CONGESTION:
		CMR_LOG_WARN(DEV_BDF(dev), "eqe type %s, timestamp:%u level:%d, type:%d\n",
				drv_core_eqe_type_str(eqe->type),
				eqe->data.fwb_congestion.timestamp,
				eqe->data.fwb_congestion.congestion_level,
				eqe->data.fwb_congestion.congestion_type);
		break;
	case SHCA_EVENT_TYPE_CMD:
		CMR_LOG_DEBUG(DEV_BDF(dev), "cmd timestamp:%u cmd_done_id:%#x\n",
				eqe->data.cmd.timestamp, eqe->data.cmd.cmd_done_id);
		break;
	default:
		CMR_LOG_DEBUG(DEV_BDF(dev), "Async eqe type %s, subtype (%d) intr %d\n",
				 drv_core_eqe_type_str(eqe->type), eqe->sub_type, eqe->intr);
		break;
	}
	return NOTIFY_OK;
}

STATIC INLINE const S8 *drv_core_temp_type_str(U8 type)
{
	switch (type) {
	case SHCA_SOC_TEMP_WARN_SUBTYPE_WARN:
		return "HCA Temperature Warn";
	case SHCA_SOC_TEMP_WARN_SUBTYPE_WARN_OFF:
		return "HCA Temperature Warn Off";
	case SHCA_SOC_TEMP_WARN_SUBTYPE_ERR:
		return "HCA Temperature Over Threshold";
	default:
		return "HCA Temperature Unrecognized Type";
	}
}

STATIC S32 drv_core_temp_warn(struct notifier_block *nb, ULong type, void *data)
{
	struct drv_core_event_nb *event_nb =
		shca_nb_cof(nb, struct drv_core_event_nb, nb);
	struct drv_core_events *events = event_nb->ctx;
	struct shca_drv_core_eqe *eqe  = data;
	struct shca_core_dev *dev = events->dev;
	(void)type;

#ifdef SHCA_SUPPORT_DEBUG
	switch (eqe->sub_type) {
	case SHCA_SOC_TEMP_WARN_SUBTYPE_WARN:
		LOG_DEV_WARN(DEV_BDF(dev), "%s (%d) threshold_temp is %u, current_temp is %d\n",
			drv_core_temp_type_str(eqe->sub_type), eqe->sub_type,
			eqe->data.temp_warn.threshold_temp, eqe->data.temp_warn.current_temp);
		break;
	case SHCA_SOC_TEMP_WARN_SUBTYPE_WARN_OFF:
		LOG_DEV_INFO(DEV_BDF(dev), "%s (%d) threshold_temp is %u, current_temp is %d\n",
			drv_core_temp_type_str(eqe->sub_type), eqe->sub_type,
			eqe->data.temp_warn.threshold_temp, eqe->data.temp_warn.current_temp);
		break;
	case SHCA_SOC_TEMP_WARN_SUBTYPE_ERR:
		drv_core_received_soc_high_temp(dev);
		LOG_DEV_ERROR(DEV_BDF(dev), "%s (%d) threshold_temp is %u, current_temp is %d\n",
			drv_core_temp_type_str(eqe->sub_type), eqe->sub_type,
			eqe->data.temp_warn.threshold_temp, eqe->data.temp_warn.current_temp);
		break;
	default:
		LOG_DEV_WARN(DEV_BDF(dev), "%s (%d) threshold_temp is %u, current_temp is %d\n",
			drv_core_temp_type_str(eqe->sub_type), eqe->sub_type,
			eqe->data.temp_warn.threshold_temp, eqe->data.temp_warn.current_temp);
		break;
	}
#endif

	shca_core_dev_warn(dev->dev, "%s (%d) threshold_temp is %u, current_temp is %d\n",
		drv_core_temp_type_str(eqe->sub_type), eqe->sub_type,
		eqe->data.temp_warn.threshold_temp, eqe->data.temp_warn.current_temp);

	return NOTIFY_OK;
}

enum {
	SHCA_PCI_POWER_COULD_NOT_BE_READ	 = 0x0,
	SHCA_PCI_POWER_SUFFICIENT_REPORTED	 = 0x1,
	SHCA_PCI_POWER_INSUFFICIENT_REPORTED = 0x2,
};

STATIC void drv_core_pcie_event(struct work_struct *work)
{
	(void)work;
}

STATIC S32 drv_core_fw_monitor(struct notifier_block *nb, ULong type,
							   void *data)
{
	S32 i;
	struct shca_drv_core_eqe *eqe = data;
	struct drv_core_event_nb *event_nb = shca_nb_cof(nb, struct drv_core_event_nb, nb);
	struct drv_core_events *events = event_nb->ctx;
	struct shca_core_dev *dev = events->dev;

	(void)type;

	CMR_LOG_INFO(DEV_BDF(dev), "type %s health monitor errcode %#x regCnt %#x\n",
			 drv_core_eqe_type_str(eqe->type),
			 eqe->data.health_monitor.err_code,
			 eqe->data.health_monitor.reg_cnt);

	for (i = 0; i < SHCA_HEALTH_MONITOR_STATUS_MAX; ++i) {
		CMR_LOG_INFO(DEV_BDF(dev), "err status index %#x, status %#x\n", i,
				 eqe->data.health_monitor.reg_status[i]);
	}

	return NOTIFY_OK;
}

STATIC S32 drv_core_pcie_core(struct notifier_block *nb, ULong type, void *data)
{
	S32 ret = NOTIFY_OK;
	struct drv_core_event_nb *event_nb =
		shca_nb_cof(nb, struct drv_core_event_nb, nb);
	struct drv_core_events *events = event_nb->ctx;
	struct shca_drv_core_eqe *eqe  = data;

	(void)type;
	switch (eqe->sub_type) {
	case SHCA_GENERAL_SUBTYPE_PCI_POWER_CHANGE_EVENT:
		queue_work(events->wq, &events->pcie_core_work);
		break;
	default:
		ret = NOTIFY_DONE;
		break;
	}

	return ret;
}

STATIC S32 drv_core_forward_event(struct notifier_block *nb, ULong event,
								  void *data)
{
	struct shca_drv_core_eqe *eqe = data;
	struct drv_core_event_nb *event_nb =
		shca_nb_cof(nb, struct drv_core_event_nb, nb);
	struct drv_core_events *events = event_nb->ctx;
	struct shca_core_dev *dev = events->dev;

	CMR_LOG_DEBUG(DEV_BDF(dev), "Async eqe type %s, subtype (%d) intr %d forward to interfaces\n",
			 drv_core_eqe_type_str(eqe->type), eqe->sub_type, eqe->intr);

	atomic_notifier_call_chain(&events->fw_nh, event, data);
	return NOTIFY_OK;
}

S32 drv_core_events_init(struct shca_core_dev *dev)
{
	S32 ret = 0;
	struct drv_core_events *events;

	events = kzalloc(sizeof(*events), GFP_KERNEL);
	if (!events) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev), "events alloc error %lu, ret (%d)\n", sizeof(*events), ret);
		goto end;
	}

	ATOMIC_INIT_NOTIFIER_HEAD(&events->fw_nh);
	events->dev		 = dev;
	dev->priv.events = events;
	events->wq		 = create_singlethread_workqueue("drv_core_events");
	if (!events->wq) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev), "events wq create err, ret (%d)\n", ret);
		kfree(events);
		events = NULL;
		goto end;
	}
	INIT_WORK(&events->pcie_core_work, drv_core_pcie_event);

end:
	return ret;
}

void drv_core_events_cleanup(struct shca_core_dev *dev)
{
	destroy_workqueue(dev->priv.events->wq);
	kfree(dev->priv.events);
	dev->priv.events = NULL;
}

void drv_core_events_start(struct shca_core_dev *dev)
{
	S32 i;
	struct drv_core_events *events = dev->priv.events;

	for (i = 0; i < (S32)ARRAY_SIZE(g_events_nbs_ref); i++) {
		events->notifiers[i].nb	 = g_events_nbs_ref[i];
		events->notifiers[i].ctx = events;
		shca_drv_core_eq_notifier_register(dev, &events->notifiers[i].nb);
	}
}

void drv_core_events_stop(struct shca_core_dev *dev)
{
	S32 i;
	struct drv_core_events *events = dev->priv.events;

	for (i = ARRAY_SIZE(g_events_nbs_ref) - 1; i >= 0; i--)
		shca_drv_core_eq_notifier_unregister(dev, &events->notifiers[i].nb);

	flush_workqueue(events->wq);
}

S32 shca_drv_core_notifier_register(struct shca_core_dev *dev,
									struct notifier_block *nb)
{
	struct drv_core_events *events = dev->priv.events;

	return atomic_notifier_chain_register(&events->fw_nh, nb);
}
EXPORT_SYMBOL(shca_drv_core_notifier_register);

S32 shca_drv_core_notifier_unregister(struct shca_core_dev *dev,
									  struct notifier_block *nb)
{
	struct drv_core_events *events = dev->priv.events;

	return atomic_notifier_chain_unregister(&events->fw_nh, nb);
}
EXPORT_SYMBOL(shca_drv_core_notifier_unregister);

S32 drv_core_notifier_call_chain(struct drv_core_events *events, U32 event,
								 void *data)
{
	return atomic_notifier_call_chain(&events->fw_nh, event, data);
}
