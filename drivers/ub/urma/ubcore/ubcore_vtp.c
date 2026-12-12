// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2023-2025. All rights reserved.
 *
 * Description: ubcore vtp implementation
 * Author: Yan Fangfang
 * Create: 2023-07-14
 * Note:
 * History: 2023-07-14: Create file
 */

#include <linux/slab.h>
#include <ub/urma/ubcore_uapi.h>
#include "ubcore_connect_adapter.h"
#include "ubcore_msg.h"
#include "ubcore_log.h"
#include "ubcore_hash_table.h"
#include "ubcore_priv.h"
#include "ubcore_workqueue.h"
#include "ubcore_msg.h"
#include "ubcore_vtp.h"

#define UBCORE_SYNC_VTPN_MAX_WAIT_TIMES (30 * 1000 / 20)
#define UBCORE_SYNC_REUSE_VTPN_ONE_TIME 20
#define UBCORE_VTPS_ERROR 3

enum ubcore_vtp_task_type { UBCORE_TASK_DESTROY_VTP };

static LIST_HEAD(g_vtp_work_list);
static DEFINE_SPINLOCK(g_vtp_work_lock);

static LIST_HEAD(g_async_disconnect_vtp_work_list);
static DEFINE_SPINLOCK(g_async_disconnect_vtp_work_lock);

struct ubcore_vtp_work {
	struct list_head node; /* add to g_vtp_work_list */
	struct delayed_work delay_work;
	struct ubcore_device *dev;
	struct ubcore_vtpn *vtpn;
	enum ubcore_vtp_task_type type;
	uint32_t retry_times;
};

struct ubcore_vtpn_wait_cb_node_imp {
	struct list_head node;
	struct list_head node_global;
	struct ubcore_vtpn_cb_para para;
	struct ubcore_wait_vtpn_resp_work *wait_work;
};

#define DESTROY_VTP_INI_INTERVAL 3000 /* 3s */
#define DESTROY_VTP_MAX_RETRY_TIMES 9

static struct ubcore_vtpn *ubcore_find_get_vtpn(struct ubcore_device *dev,
						struct ubcore_vtp_param *param);
static int ubcore_free_vtpn(struct ubcore_vtpn *vtpn);
static void ubcore_hash_table_rmv_vtpn(struct ubcore_device *dev,
				       struct ubcore_vtpn *vtpn);

static void ubcore_add_async_disconnect_vtp_work_list(
	struct ubcore_vtpn_wait_cb_node_imp *vtp_work);
static void ubcore_del_async_disconnect_vtp_work_list(
	struct ubcore_vtpn_wait_cb_node_imp *vtp_work);

void ubcore_add_async_wait_list(struct ubcore_vtpn *vtpn,
				struct ubcore_vtpn_cb_para *para,
				struct ubcore_wait_vtpn_resp_work *wait_work)
{
	struct ubcore_vtpn_wait_cb_node_imp *new_node;

	if (vtpn == NULL || para == NULL) {
		ubcore_log_err_rl("invalid parameter");
		return;
	}

	new_node = kzalloc(sizeof(struct ubcore_vtpn_wait_cb_node_imp),
			   GFP_ATOMIC);
	if (new_node == NULL)
		return;

	new_node->para.type = para->type;
	new_node->para.tjetty = para->tjetty;
	new_node->para.jetty = para->jetty;
	new_node->para.import_cb = para->import_cb;
	new_node->para.bind_cb = para->bind_cb;
	new_node->para.unimport_cb = para->unimport_cb;
	new_node->para.unbind_cb = para->unbind_cb;
	new_node->wait_work = wait_work;
	if (para->type == UBCORE_IMPORT_JETTY_VTPN ||
	    para->type == UBCORE_BIND_JETTY_VTPN) {
		list_add_tail(&new_node->node, &vtpn->list);
		INIT_LIST_HEAD(&new_node->node_global);
	} else {
		list_add_tail(&new_node->node, &vtpn->disconnect_list);
		ubcore_add_async_disconnect_vtp_work_list(new_node);
	}
}

/*
 * Unlink and free the wait nodes on @head, which is either vtpn->list or
 * vtpn->disconnect_list. The unimport/unbind callbacks are failed with
 * ECONNREFUSED; import/bind waiters are only unlinked because their caller
 * reports the failure itself. wait_work is owned by the caller and is not
 * freed here. The caller must hold vtpn->state_lock.
 */
static void ubcore_del_async_wait_list(struct ubcore_vtpn *vtpn,
				       struct list_head *head)
{
	struct ubcore_vtpn_wait_cb_node_imp *wait_node, *next;
	struct ubcore_unimport_cb *unimport_cb;
	struct ubcore_unbind_cb *unbind_cb;

	if (vtpn == NULL) {
		ubcore_log_err_rl("invalid parameter");
		return;
	}

	list_for_each_entry_safe(wait_node, next, head, node) {
		if (wait_node->para.type == UBCORE_UNIMPORT_JETTY_VTPN) {
			if (wait_node->para.unimport_cb != NULL) {
				unimport_cb = wait_node->para.unimport_cb;
				unimport_cb->callback(ECONNREFUSED,
						      unimport_cb->user_arg);
				kfree(wait_node->para.unimport_cb);
				wait_node->para.unimport_cb = NULL;
			}
		}
		if (wait_node->para.type == UBCORE_UNBIND_JETTY_VTPN) {
			if (wait_node->para.unbind_cb != NULL) {
				unbind_cb = wait_node->para.unbind_cb;
				unbind_cb->callback(ECONNREFUSED,
						    unbind_cb->user_arg);
				kfree(wait_node->para.unbind_cb);
				wait_node->para.unbind_cb = NULL;
			}
		}
		ubcore_del_async_disconnect_vtp_work_list(wait_node);
		list_del(&wait_node->node);
		kfree(wait_node);
	}
}

static void ubcore_add_async_disconnect_vtp_work_list(
	struct ubcore_vtpn_wait_cb_node_imp *vtp_work)
{
	spin_lock(&g_async_disconnect_vtp_work_lock);
	list_add_tail(&vtp_work->node_global,
		      &g_async_disconnect_vtp_work_list);
	spin_unlock(&g_async_disconnect_vtp_work_lock);
}

static void ubcore_del_async_disconnect_vtp_work_list(
	struct ubcore_vtpn_wait_cb_node_imp *vtp_work)
{
	spin_lock(&g_async_disconnect_vtp_work_lock);
	list_del_init(&vtp_work->node_global);
	spin_unlock(&g_async_disconnect_vtp_work_lock);
}

static void
ubcore_flush_dev_async_disconnect_vtp_work(struct ubcore_device *dev)
{
	struct ubcore_vtpn_wait_cb_node_imp *entry = NULL;
	struct ubcore_vtpn_wait_cb_node_imp *next = NULL;

	spin_lock(&g_async_disconnect_vtp_work_lock);
	list_for_each_entry_safe(entry, next, &g_async_disconnect_vtp_work_list,
				 node_global) {
		if (entry != NULL && entry->wait_work != NULL &&
		    entry->wait_work->dev == dev)
			ubcore_modify_delay_work(UBCORE_DISCONNECT_VTP_ASYNC_WQ,
						 &entry->wait_work->delay_work,
						 0);
	}
	spin_unlock(&g_async_disconnect_vtp_work_lock);
}

void ubcore_add_vtp_work_list(struct ubcore_vtp_work *vtp_work)
{
	spin_lock(&g_vtp_work_lock);
	list_add_tail(&vtp_work->node, &g_vtp_work_list);
	spin_unlock(&g_vtp_work_lock);
}

void ubcore_del_vtp_work_list(struct ubcore_vtp_work *vtp_work)
{
	spin_lock(&g_vtp_work_lock);
	list_del(&vtp_work->node);
	spin_unlock(&g_vtp_work_lock);
}

void ubcore_flush_dev_vtp_work(struct ubcore_device *dev)
{
	struct ubcore_vtp_work *entry = NULL;
	struct ubcore_vtp_work *next = NULL;

	spin_lock(&g_vtp_work_lock);
	list_for_each_entry_safe(entry, next, &g_vtp_work_list, node) {
		if (entry != NULL && entry->dev == dev)
			ubcore_modify_delay_work(UBCORE_VTP_TASK_WQ,
						 &entry->delay_work, 0);
	}
	spin_unlock(&g_vtp_work_lock);

	ubcore_flush_dev_async_disconnect_vtp_work(dev);
}

static int ubcore_handle_create_vtp_resp(struct ubcore_device *dev,
					 struct ubcore_resp *resp,
					 void *user_arg)
{
	struct ubcore_create_vtp_resp *vtp_resp = NULL;
	struct ubcore_vtpn *vtpn = (struct ubcore_vtpn *)user_arg;

	if (resp == NULL || resp->len < sizeof(struct ubcore_create_vtp_resp)) {
		ubcore_log_err_rl("invalid ubcore_create_vtp_resp len");
		return (int)UBCORE_MSG_RESP_FAIL;
	}

	if (vtpn == NULL) {
		ubcore_log_err_rl("invalid user_arg, vtpn == NULL");
		return (int)UBCORE_MSG_RESP_FAIL;
	}

	vtp_resp = (struct ubcore_create_vtp_resp *)resp->data;

	switch (vtp_resp->ret) {
	case UBCORE_MSG_RESP_FAIL:
		ubcore_log_err_rl("failed to create vtp: response error.\n");
		break;
	case UBCORE_MSG_RESP_IN_PROGRESS:
		ubcore_log_err_rl(
			"failed: try to del vtp which is being created. Try again later.\n");
		break;
	case UBCORE_MSG_RESP_RC_JETTY_ALREADY_BIND:
		ubcore_log_err_rl(
			"failed: rc jetty already bind by other jetty.\n");
		break;
	case UBCORE_MSG_RESP_LIMIT_RATE:
		ubcore_log_err_rl(
			"failed: the current link setup speed has reached the maximum value.\n");
		break;
	case UBCORE_MSG_RESP_SUCCESS:
		/* mue may return a new vtpn */
		vtpn->vtpn = vtp_resp->vtpn;
		break;
	default:
		ubcore_log_err_rl(
			"unknown the state of vtp reply to create. state: %d\n",
			vtp_resp->ret);
		break;
	}

	return vtp_resp->ret;
}

static int ubcore_send_create_vtp_req(struct ubcore_device *dev,
				      struct ubcore_vtp_param *p,
				      struct ubcore_vtpn *vtpn)
{
	uint32_t data_len = (uint32_t)sizeof(struct ubcore_create_vtp_req);
	struct ubcore_create_vtp_req *create;
	struct ubcore_req *req;

	req = kzalloc(sizeof(struct ubcore_req) + data_len, GFP_KERNEL);
	if (req == NULL)
		return -ENOMEM;
	req->opcode = UBCORE_MSG_CREATE_VTP;
	req->len = data_len;

	create = (struct ubcore_create_vtp_req *)req->data;
	create->vtpn = vtpn->vtpn;
	create->trans_mode = p->trans_mode;
	create->local_eid = p->local_eid;
	create->peer_eid = p->peer_eid;
	create->eid_index = p->eid_index;
	create->local_jetty = p->local_jetty;
	create->peer_jetty = p->peer_jetty;
	(void)strscpy(create->dev_name, dev->dev_name, UBCORE_MAX_DEV_NAME);
	create->virtualization = dev->attr.virtualization;

	kfree(req);
	return 0;
}

static void ubcore_handle_vtpn_wait_list(struct ubcore_vtpn *vtpn,
					 struct ubcore_device *dev,
					 int vtp_state, int status)
{
	struct ubcore_vtpn_wait_cb_node_imp *wait_node, *next;
	struct ubcore_vtpn_cb_para *para;
	struct ubcore_wait_vtpn_resp_work *wait_work;
	struct ubcore_import_cb *import_cb;
	struct ubcore_bind_cb *bind_cb;

	vtpn->state = vtp_state;

	list_for_each_entry_safe(wait_node, next, &vtpn->list, node) {
		ubcore_del_async_disconnect_vtp_work_list(wait_node);

		para = &wait_node->para;
		wait_work = wait_node->wait_work;

		if (wait_work != NULL && status != ETIMEDOUT) {
			cancel_delayed_work_sync(&wait_work->delay_work);
			kfree(wait_work);
		}

		if (para->type == UBCORE_IMPORT_JETTY_VTPN) {
			import_cb = para->import_cb;
			import_cb->callback(para->tjetty, status,
					    import_cb->user_arg);
			kfree(para->import_cb);
			para->import_cb = NULL;
		} else {
			bind_cb = para->bind_cb;
			bind_cb->callback(para->jetty, para->tjetty, status,
					  bind_cb->user_arg);
			kfree(para->bind_cb);
			para->bind_cb = NULL;
		}

		if (status != 0) {
			if (para->type == UBCORE_IMPORT_JETTY_VTPN) {
				mutex_destroy(&para->tjetty->lock);
				(void)dev->ops->unimport_jetty(para->tjetty);
			} else {
				(void)dev->ops->unbind_jetty(para->jetty);
				atomic_dec(&para->jetty->use_cnt);
				atomic_dec(&para->tjetty->use_cnt);
			}
			atomic_dec(&vtpn->use_cnt);
		}

		list_del(&wait_node->node);
		kfree(wait_node);
	}
}

void ubcore_wait_connect_vtp_resp_intime(struct ubcore_msg_session *s,
					 struct ubcore_device *dev,
					 struct ubcore_resp *resp)
{
	struct ubcore_vtp_param param = { 0 };
	struct ubcore_create_vtp_req *create;
	struct ubcore_vtpn *vtpn;
	struct ubcore_req *req;
	int ret;

	ubcore_log_info_rl("Success to wait connect vtp resp intime.\n");
	if (s->req == NULL)
		return;
	req = s->req;
	create = (struct ubcore_create_vtp_req *)req->data;
	param.trans_mode = create->trans_mode;
	param.local_eid = create->local_eid;
	param.peer_eid = create->peer_eid;
	param.local_jetty = create->local_jetty;
	param.peer_jetty = create->peer_jetty;

	vtpn = ubcore_find_get_vtpn(dev, &param);
	if (vtpn == NULL) {
		ubcore_log_err_rl("Failed to find vtpn, seid : " EID_FMT
			       ", deid : " EID_FMT ".\n",
			       EID_ARGS(param.local_eid),
			       EID_ARGS(param.peer_eid));
		return;
	}

	mutex_lock(&vtpn->state_lock);
	if (vtpn->state != UBCORE_VTPS_RESET) {
		mutex_unlock(&vtpn->state_lock);
		ubcore_vtpn_kref_put(vtpn);
		return;
	}

	ret = ubcore_handle_create_vtp_resp(dev, resp, vtpn);
	if (ret != 0) {
		ubcore_handle_vtpn_wait_list(vtpn, dev, UBCORE_VTPS_ERROR,
					     ECONNREFUSED);
		ubcore_hash_table_rmv_vtpn(dev, vtpn);
		mutex_unlock(&vtpn->state_lock);
		ubcore_vtpn_kref_put(vtpn);
		(void)ubcore_free_vtpn(vtpn);
	} else {
		ubcore_handle_vtpn_wait_list(vtpn, dev, UBCORE_VTPS_READY, 0);
		mutex_unlock(&vtpn->state_lock);
		ubcore_vtpn_kref_put(vtpn);
	}
}

static void ubcore_wait_connect_vtp_resp_timeout_inner(
	struct ubcore_vtp_param *param, struct ubcore_device *dev,
	struct ubcore_wait_vtpn_resp_work *wait_work)
{
	struct ubcore_vtpn *vtpn;

	if (param == NULL || dev == NULL) {
		ubcore_log_err_rl("dev or param is null.\n");
		return;
	}

	vtpn = ubcore_find_get_vtpn(dev, param);
	if (vtpn == NULL) {
		ubcore_log_err_rl("Failed to find vtpn.\n");
		return;
	}

	mutex_lock(&vtpn->state_lock);
	if (vtpn->state != UBCORE_VTPS_RESET) {
		mutex_unlock(&vtpn->state_lock);
		ubcore_vtpn_kref_put(vtpn);
		return;
	}

	ubcore_handle_vtpn_wait_list(vtpn, dev, UBCORE_VTPS_ERROR, ETIMEDOUT);
	if (atomic_read(&vtpn->use_cnt) == 0) {
		ubcore_hash_table_rmv_vtpn(dev, vtpn);
		mutex_unlock(&vtpn->state_lock);
		ubcore_vtpn_kref_put(vtpn);
		(void)ubcore_free_vtpn(vtpn);
	} else {
		mutex_unlock(&vtpn->state_lock);
		ubcore_vtpn_kref_put(vtpn);
	}
}

static void ubcore_wait_connect_vtp_resp_timeout(struct work_struct *work)
{
	struct ubcore_wait_vtpn_resp_work *wait_work;
	struct ubcore_msg_session *s;

	ubcore_log_info_rl("Failed to wait connect vtp resp, time out.\n");
	wait_work = container_of(work, struct ubcore_wait_vtpn_resp_work,
				 delay_work.work);

	s = ubcore_find_msg_session(wait_work->msg_id);
	if (s == NULL) {
		ubcore_log_err_rl("Failed to find msg session.\n");
		return;
	}

	if (!ubcore_set_session_finish(s)) {
		ubcore_log_err_rl("Failed to trylock and modify state.\n");
		(void)kref_put(&s->kref, ubcore_free_msg_session);
		return;
	}

	ubcore_wait_connect_vtp_resp_timeout_inner(&wait_work->param,
						   wait_work->dev, wait_work);
	kfree(s->req);
	s->req = NULL;
	(void)kref_put(&s->kref, ubcore_free_msg_session);
	ubcore_destroy_msg_session(s);
	kfree(wait_work);
}

static struct ubcore_wait_vtpn_resp_work *
ubcore_queue_wait_connect_vtp_resp_task(struct ubcore_device *dev,
					struct ubcore_vtp_param *param,
					int timeout)
{
	struct ubcore_wait_vtpn_resp_work *wait_work;
	int ret;

	wait_work =
		kzalloc(sizeof(struct ubcore_wait_vtpn_resp_work), GFP_KERNEL);
	if (wait_work == NULL)
		return NULL;

	wait_work->dev = dev;
	wait_work->s = NULL;
	wait_work->param.trans_mode = param->trans_mode;
	wait_work->param.local_eid = param->local_eid;
	wait_work->param.peer_eid = param->peer_eid;
	wait_work->param.local_jetty = param->local_jetty;
	wait_work->param.peer_jetty = param->peer_jetty;
	wait_work->param.eid_index = param->eid_index;
	wait_work->vtpn = NULL;
	wait_work->msg_id = 0;
	if (timeout <= 0 || timeout > UBCORE_TYPICAL_TIMEOUT)
		wait_work->timeout = UBCORE_TYPICAL_TIMEOUT;
	else
		wait_work->timeout = timeout;

	INIT_DELAYED_WORK(&wait_work->delay_work,
			  ubcore_wait_connect_vtp_resp_timeout);
	ret = ubcore_queue_delayed_work(UBCORE_CONNECT_VTP_ASYNC_WQ,
					&wait_work->delay_work,
					msecs_to_jiffies(wait_work->timeout));
	if (ret != 0) {
		ubcore_log_err_rl("Failed to queue wait connect vtp resp work.\n");
		kfree(wait_work);
		return NULL;
	}
	return wait_work;
}

static struct ubcore_msg_session *
ubcore_create_async_connect_vtp_req(struct ubcore_device *dev,
				    struct ubcore_vtp_param *p,
				    struct ubcore_vtpn *vtpn)
{
	uint32_t data_len = (uint32_t)sizeof(struct ubcore_create_vtp_req);
	struct ubcore_create_vtp_req *create;
	struct ubcore_req *req;
	struct ubcore_msg_session *s;

	req = kzalloc(sizeof(struct ubcore_req) + data_len, GFP_KERNEL);
	if (req == NULL)
		return NULL;
	req->opcode = UBCORE_MSG_CREATE_VTP;
	req->len = data_len;

	create = (struct ubcore_create_vtp_req *)req->data;
	create->vtpn = vtpn->vtpn;
	create->trans_mode = p->trans_mode;
	create->local_eid = p->local_eid;
	create->peer_eid = p->peer_eid;
	create->eid_index = p->eid_index;
	create->local_jetty = p->local_jetty;
	create->peer_jetty = p->peer_jetty;
	(void)strscpy(create->dev_name, dev->dev_name, UBCORE_MAX_DEV_NAME);
	create->virtualization = dev->attr.virtualization;

	s = ubcore_create_ue2mue_session(req, vtpn);
	if (s == NULL)
		kfree(req);
	return s;
}

static int ubcore_handle_del_vtp_resp(struct ubcore_device *dev,
				      struct ubcore_resp *resp, void *user_arg)
{
	struct ubcore_destroy_vtp_resp *vtp_resp = NULL;

	if (resp == NULL ||
	    resp->len < sizeof(struct ubcore_destroy_vtp_resp)) {
		ubcore_log_err_rl("invalid parameter");
		return (int)UBCORE_MSG_RESP_FAIL;
	}

	vtp_resp = (struct ubcore_destroy_vtp_resp *)resp->data;
	switch (vtp_resp->ret) {
	case UBCORE_MSG_RESP_SUCCESS:
		break;
	case UBCORE_MSG_RESP_FAIL:
		ubcore_log_err_rl("failed to destroy vtp: response error");
		break;
	case UBCORE_MSG_RESP_IN_PROGRESS:
		ubcore_log_err_rl(
			"failed: try to del vtp which is being deleted. Try again later.\n");
		break;
	/* the status of the delete vtp reply is unknown */
	case UBCORE_MSG_RESP_RC_JETTY_ALREADY_BIND:
	case UBCORE_MSG_RESP_LIMIT_RATE:
	default:
		ubcore_log_err_rl("failed: the state of vtp reply to del is:%d.\n",
			       vtp_resp->ret);
		break;
	}

	return (int)vtp_resp->ret;
}

static int ubcore_send_del_vtp_req(struct ubcore_vtpn *vtpn)
{
	uint32_t data_len = (uint32_t)sizeof(struct ubcore_create_vtp_req);
	struct ubcore_create_vtp_req *destroy;
	struct ubcore_req *req;

	req = kzalloc(sizeof(struct ubcore_req) + data_len, GFP_KERNEL);
	if (req == NULL)
		return -ENOMEM;
	req->opcode = UBCORE_MSG_DESTROY_VTP;
	req->len = data_len;

	destroy = (struct ubcore_create_vtp_req *)req->data;
	destroy->vtpn = vtpn->vtpn;
	destroy->trans_mode = vtpn->trans_mode;
	destroy->local_eid = vtpn->local_eid;
	destroy->peer_eid = vtpn->peer_eid;
	destroy->eid_index = vtpn->eid_index;
	destroy->local_jetty = vtpn->local_jetty;
	destroy->peer_jetty = vtpn->peer_jetty;
	(void)strscpy(destroy->dev_name, vtpn->ub_dev->dev_name,
		      UBCORE_MAX_DEV_NAME);
	destroy->virtualization = vtpn->ub_dev->attr.virtualization;

	kfree(req);
	return 0;
}

static void ubcore_handle_disconnect_vtpn_wait_list(struct ubcore_vtpn *vtpn,
						    int status, int vtp_state)
{
	struct ubcore_vtpn_wait_cb_node_imp *wait_node, *next;
	struct ubcore_vtpn_cb_para *para;
	struct ubcore_wait_vtpn_resp_work *wait_work;
	struct ubcore_unimport_cb *unimport_cb;
	struct ubcore_unbind_cb *unbind_cb;

	vtpn->state = vtp_state;
	list_for_each_entry_safe(wait_node, next, &vtpn->disconnect_list,
				 node) {
		ubcore_del_async_disconnect_vtp_work_list(wait_node);

		para = &wait_node->para;
		wait_work = wait_node->wait_work;

		if (wait_work != NULL && status != ETIMEDOUT) {
			cancel_delayed_work_sync(&wait_work->delay_work);
			kfree(wait_work);
		}

		if (para->type == UBCORE_UNIMPORT_JETTY_VTPN) {
			if (para->unimport_cb != NULL) {
				unimport_cb = para->unimport_cb;
				unimport_cb->callback(status,
						      unimport_cb->user_arg);
				kfree(para->unimport_cb);
				para->unimport_cb = NULL;
			}
		} else {
			if (para->unbind_cb != NULL) {
				unbind_cb = para->unbind_cb;
				unbind_cb->callback(status,
						    unbind_cb->user_arg);
				kfree(para->unbind_cb);
				para->unbind_cb = NULL;
			}
		}

		list_del(&wait_node->node);
		kfree(wait_node);
	}
}

void ubcore_wait_disconnect_vtp_resp_intime(struct ubcore_msg_session *s,
					    struct ubcore_device *dev,
					    struct ubcore_resp *resp)
{
	struct ubcore_vtpn *vtpn;
	int ret;

	ubcore_log_info_rl("Success to wait disconnect vtp resp intime.\n");
	vtpn = s->vtpn;
	if (vtpn == NULL) {
		ubcore_log_err_rl("vtpn is null.\n");
		return;
	}

	mutex_lock(&vtpn->state_lock);
	if (vtpn->state == UBCORE_VTPS_ERROR) {
		mutex_unlock(&vtpn->state_lock);
		return;
	}

	ret = ubcore_handle_del_vtp_resp(dev, resp, vtpn);
	if (ret != 0)
		ubcore_handle_disconnect_vtpn_wait_list(vtpn, ECONNREFUSED,
							UBCORE_VTPS_ERROR);
	else
		ubcore_handle_disconnect_vtpn_wait_list(vtpn, 0,
							UBCORE_VTPS_ERROR);
	mutex_unlock(&vtpn->state_lock);

	if (atomic_read(&vtpn->use_cnt) == 0) {
		ubcore_log_info_rl("vtpn use_cnt is 0, destroy vtpn, vtpn: %u.\n",
				vtpn->vtpn);
		if (ret == 0 || ret == -ENOENT ||
		    ubcore_queue_destroy_vtp_task(dev, vtpn, 0) != 0)
			(void)ubcore_free_vtpn(vtpn);
	}
}

static void ubcore_wait_disconnect_vtp_resp_timeout_inner(
	struct ubcore_vtpn *vtpn, struct ubcore_device *dev,
	struct ubcore_wait_vtpn_resp_work *wait_work)
{
	if (vtpn == NULL || dev == NULL) {
		ubcore_log_err_rl("vtpn or dev is null.\n");
		return;
	}

	mutex_lock(&vtpn->state_lock);
	if (vtpn->state == UBCORE_VTPS_ERROR) {
		mutex_unlock(&vtpn->state_lock);
		return;
	}
	ubcore_handle_disconnect_vtpn_wait_list(vtpn, ETIMEDOUT,
						UBCORE_VTPS_ERROR);
	mutex_unlock(&vtpn->state_lock);

	if (atomic_read(&vtpn->use_cnt) == 0) {
		if (ubcore_queue_destroy_vtp_task(dev, vtpn, 0) != 0)
			(void)ubcore_free_vtpn(vtpn);
	}
}

static void ubcore_wait_disconnect_vtp_resp_timeout(struct work_struct *work)
{
	struct ubcore_wait_vtpn_resp_work *wait_work;
	struct ubcore_msg_session *s;

	ubcore_log_info_rl("Failed to wait disconnect vtp resp, time out.\n");
	wait_work = container_of(work, struct ubcore_wait_vtpn_resp_work,
				 delay_work.work);

	s = ubcore_find_msg_session(wait_work->msg_id);
	if (s == NULL) {
		ubcore_log_err_rl("Failed to find msg session.\n");
		return;
	}

	if (!ubcore_set_session_finish(s)) {
		ubcore_log_err_rl("Failed to trylock and modify state.\n");
		(void)kref_put(&s->kref, ubcore_free_msg_session);
		return;
	}

	ubcore_wait_disconnect_vtp_resp_timeout_inner(
		wait_work->vtpn, wait_work->dev, wait_work);
	kfree(s->req);
	s->req = NULL;
	(void)kref_put(&s->kref, ubcore_free_msg_session);
	ubcore_destroy_msg_session(s);
	kfree(wait_work);
}

static struct ubcore_wait_vtpn_resp_work *
ubcore_queue_wait_disconnect_vtp_resp_task(struct ubcore_device *dev,
					   struct ubcore_vtpn *vtpn,
					   int timeout)
{
	struct ubcore_wait_vtpn_resp_work *wait_work;
	int ret;

	wait_work =
		kzalloc(sizeof(struct ubcore_wait_vtpn_resp_work), GFP_KERNEL);
	if (wait_work == NULL)
		return NULL;

	wait_work->dev = dev;
	wait_work->s = NULL;
	wait_work->param.trans_mode = vtpn->trans_mode;
	wait_work->param.local_eid = vtpn->local_eid;
	wait_work->param.peer_eid = vtpn->peer_eid;
	wait_work->param.local_jetty = vtpn->local_jetty;
	wait_work->param.peer_jetty = vtpn->peer_jetty;
	wait_work->param.eid_index = vtpn->eid_index;
	wait_work->vtpn = vtpn;
	wait_work->msg_id = 0;
	if (timeout <= 0 || timeout > UBCORE_DESTROY_TIMEOUT)
		wait_work->timeout = UBCORE_DESTROY_TIMEOUT;
	else
		wait_work->timeout = timeout;

	INIT_DELAYED_WORK(&wait_work->delay_work,
			  ubcore_wait_disconnect_vtp_resp_timeout);
	ret = ubcore_queue_delayed_work(UBCORE_DISCONNECT_VTP_ASYNC_WQ,
					&wait_work->delay_work,
					msecs_to_jiffies(wait_work->timeout));
	if (ret != 0) {
		ubcore_log_err_rl(
			"Failed to queue wait disconnect vtp resp work.\n");
		kfree(wait_work);
		return NULL;
	}
	return wait_work;
}

static struct ubcore_msg_session *
ubcore_create_async_disconnect_vtp_req(struct ubcore_vtpn *vtpn)
{
	uint32_t data_len = (uint32_t)sizeof(struct ubcore_create_vtp_req);
	struct ubcore_create_vtp_req *destroy;
	struct ubcore_req *req;
	struct ubcore_msg_session *s;

	req = kzalloc(sizeof(struct ubcore_req) + data_len, GFP_KERNEL);
	if (req == NULL)
		return NULL;
	req->opcode = UBCORE_MSG_DESTROY_VTP;
	req->len = data_len;

	destroy = (struct ubcore_create_vtp_req *)req->data;
	destroy->vtpn = vtpn->vtpn;
	destroy->trans_mode = vtpn->trans_mode;
	destroy->local_eid = vtpn->local_eid;
	destroy->peer_eid = vtpn->peer_eid;
	destroy->eid_index = vtpn->eid_index;
	destroy->local_jetty = vtpn->local_jetty;
	destroy->peer_jetty = vtpn->peer_jetty;
	(void)strscpy(destroy->dev_name, vtpn->ub_dev->dev_name,
		      UBCORE_MAX_DEV_NAME);
	destroy->virtualization = vtpn->ub_dev->attr.virtualization;

	s = ubcore_create_ue2mue_session(req, vtpn);
	if (s == NULL)
		kfree(req);
	return s;
}

static struct ubcore_vtpn *ubcore_alloc_vtpn(struct ubcore_device *dev,
					     struct ubcore_vtp_param *param)
{
	struct ubcore_vtpn *vtpn;

	if (dev->ops == NULL || dev->ops->alloc_vtpn == NULL)
		return ERR_PTR(-EINVAL);

	vtpn = dev->ops->alloc_vtpn(dev);
	if (IS_ERR_OR_NULL(vtpn)) {
		ubcore_log_err_rl("failed to alloc vtpn!, dev_name:%s",
			       dev->dev_name);
		return UBCORE_CHECK_RETURN_ERR_PTR(vtpn, UBCORE_DRV_ERRNO);
	}

	vtpn->ub_dev = dev;
	atomic_set(&vtpn->use_cnt, 0);
	kref_init(&vtpn->ref_cnt);
	init_completion(&vtpn->comp);
	vtpn->trans_mode = param->trans_mode;
	vtpn->local_eid = param->local_eid;
	vtpn->peer_eid = param->peer_eid;
	vtpn->eid_index = param->eid_index;
	vtpn->local_jetty = param->local_jetty;
	vtpn->peer_jetty = param->peer_jetty;
	vtpn->state = UBCORE_VTPS_RESET;
	mutex_init(&vtpn->state_lock);
	INIT_LIST_HEAD(&vtpn->list);
	INIT_LIST_HEAD(&vtpn->disconnect_list);
	return vtpn;
}

static void ubcore_fill_vtpn_config(struct ubcore_vtpn *vtpn,
	struct ubcore_vtp_param *param,
	struct ubcore_active_tp_cfg *active_tp_cfg,
	struct ubcore_udata *udata)
{
	vtpn->trans_mode = param->trans_mode;
	vtpn->local_eid = param->local_eid;
	vtpn->peer_eid = param->peer_eid;
	vtpn->eid_index = param->eid_index;
	vtpn->local_jetty = param->local_jetty;
	vtpn->peer_jetty = param->peer_jetty;
	if (active_tp_cfg != NULL) {
		vtpn->peer_tp_handle = active_tp_cfg->peer_tp_handle.value;
		vtpn->tag = active_tp_cfg->tag;
	}
	if (udata != NULL)
		vtpn->uspace = true;
}

static struct ubcore_vtpn *
	ubcore_create_vtpn(struct ubcore_device *dev,
	struct ubcore_vtp_param *param,
	struct ubcore_active_tp_cfg *active_tp_cfg,
	struct ubcore_udata *udata)
{
	struct ubcore_vtpn *vtpn;

	vtpn = kcalloc(1, sizeof(struct ubcore_vtpn), GFP_KERNEL);
	if (IS_ERR_OR_NULL(vtpn))
		return NULL;

	vtpn->ub_dev = dev;
	atomic_set(&vtpn->use_cnt, 0);
	kref_init(&vtpn->ref_cnt);
	init_completion(&vtpn->comp);
	vtpn->trans_mode = param->trans_mode;
	vtpn->local_eid = param->local_eid;
	vtpn->peer_eid = param->peer_eid;
	vtpn->eid_index = param->eid_index;
	vtpn->local_jetty = param->local_jetty;
	vtpn->peer_jetty = param->peer_jetty;
	vtpn->state = UBCORE_VTPS_RESET;
	mutex_init(&vtpn->state_lock);
	INIT_LIST_HEAD(&vtpn->list);
	INIT_LIST_HEAD(&vtpn->disconnect_list);
	if (active_tp_cfg != NULL) {
		vtpn->vtpn = (uint32_t)active_tp_cfg->tp_handle.bs.tpid;
		vtpn->tp_handle = active_tp_cfg->tp_handle.value;
		vtpn->peer_tp_handle = active_tp_cfg->peer_tp_handle.value;
		vtpn->tag = active_tp_cfg->tag;
	}
	if (udata != NULL)
		vtpn->uspace = true;

	return vtpn;
}

static void ubcore_vtpn_kref_release(struct kref *ref_cnt)
{
	struct ubcore_vtpn *vtpn =
		container_of(ref_cnt, struct ubcore_vtpn, ref_cnt);

	complete(&vtpn->comp);
}

void ubcore_vtpn_kref_put(struct ubcore_vtpn *vtpn)
{
	(void)kref_put(&vtpn->ref_cnt, ubcore_vtpn_kref_release);
}

void ubcore_vtpn_get(void *obj)
{
	struct ubcore_vtpn *vtpn = obj;

	kref_get(&vtpn->ref_cnt);
}

static void ubcore_vtp_kref_release(struct kref *ref_cnt)
{
	struct ubcore_vtp *vtp =
		container_of(ref_cnt, struct ubcore_vtp, ref_cnt);
	struct ubcore_device *ub_dev = vtp->ub_dev;

	/* pseudo vtp */
	if (vtp->cfg.vtpn == UINT_MAX) {
		kfree(vtp);
		return;
	}
	if (ub_dev == NULL || ub_dev->ops == NULL ||
	    ub_dev->ops->destroy_vtp == NULL)
		return;
	ub_dev->ops->destroy_vtp(vtp);
}

void ubcore_vtp_kref_put(struct ubcore_vtp *vtp)
{
	ubcore_log_debug_rl("put vtpn:%u, dev:%s,, refcnt to: %u", vtp->cfg.vtpn,
			 vtp->ub_dev->dev_name, kref_read(&vtp->ref_cnt) - 1);
	(void)kref_put(&vtp->ref_cnt, ubcore_vtp_kref_release);
}

void ubcore_vtp_get(void *obj)
{
	struct ubcore_vtp *vtp = obj;

	ubcore_log_debug_rl("get vtpn:%u, dev:%s,, refcnt to: %u", vtp->cfg.vtpn,
			 vtp->ub_dev->dev_name, kref_read(&vtp->ref_cnt) + 1);
	kref_get(&vtp->ref_cnt);
}

static int ubcore_free_vtpn(struct ubcore_vtpn *vtpn)
{
	struct ubcore_device *dev = vtpn->ub_dev;

	if (dev == NULL || dev->ops == NULL || dev->ops->free_vtpn == NULL) {
		ubcore_log_err_rl(
			"dev == NULL || dev->ops == NULL || dev->ops->free_vtpn == NULL");
		return -EINVAL;
	}

	if (atomic_read(&vtpn->use_cnt) > 0) {
		ubcore_log_info_rl("vtpn in use, vtpn id = %u, vtpn use_cnt = %d",
				vtpn->vtpn, atomic_read(&vtpn->use_cnt));
		return 0;
	}

	ubcore_vtpn_kref_put(vtpn);
	wait_for_completion(&vtpn->comp);
	mutex_destroy(&vtpn->state_lock);

	if (vtpn->tp_handle != 0) {
		(void)ubcore_delete_tpid_priv(vtpn->ub_dev, vtpn->vtpn);
		kfree(vtpn);
		return 0;
	}
	return dev->ops->free_vtpn(vtpn);
}

static int ubcore_free_vtpn_ctrlplane(struct ubcore_vtpn *vtpn)
{
	if (atomic_read(&vtpn->use_cnt) > 0) {
		ubcore_log_info_rl("vtpn in use, vtpn id = %u, vtpn use_cnt = %d",
				vtpn->vtpn, atomic_read(&vtpn->use_cnt));
		return 0;
	}

	ubcore_vtpn_kref_put(vtpn);
	wait_for_completion(&vtpn->comp);
	mutex_destroy(&vtpn->state_lock);

	if (vtpn->tp_handle == 0)
		ubcore_log_err_rl("Invalid tp_handle.\n");
	else
		(void)ubcore_delete_tpid_priv(vtpn->ub_dev, vtpn->vtpn);

	kfree(vtpn);
	return 0;
}

static struct ubcore_hash_table *
ubcore_get_vtpn_ht(struct ubcore_device *dev,
		   enum ubcore_transport_mode trans_mode)
{
	if (trans_mode == UBCORE_TP_RM)
		return &dev->ht[UBCORE_HT_RM_VTPN];

	if (trans_mode == UBCORE_TP_RC)
		return &dev->ht[UBCORE_HT_RC_VTPN];

	if (trans_mode == UBCORE_TP_UM)
		return &dev->ht[UBCORE_HT_UM_VTPN];

	return NULL;
}

static struct ubcore_vtpn *ubcore_find_get_vtpn(struct ubcore_device *dev,
						struct ubcore_vtp_param *param)
{
	struct ubcore_hash_table *ht;
	uint32_t hash;

	ht = ubcore_get_vtpn_ht(dev, param->trans_mode);
	if (ht == NULL)
		return NULL;

	hash = ubcore_get_vtpn_hash(ht, &param->local_eid);
	return ubcore_hash_table_lookup_get(ht, hash, &param->local_eid);
}

static int ubcore_find_add_vtpn(struct ubcore_device *dev,
				struct ubcore_vtpn *new_vtpn,
				struct ubcore_vtpn **exist_vtpn,
				struct ubcore_vtp_param *p)
{
	struct ubcore_hash_table *ht;
	uint32_t hash;

	ht = ubcore_get_vtpn_ht(dev, new_vtpn->trans_mode);
	if (ht == NULL || ht->head == NULL) {
		ubcore_log_err_rl("hash table's head equals NULL");
		return -EINVAL;
	}
	hash = ubcore_get_vtpn_hash(ht, &new_vtpn->local_eid);

	spin_lock(&ht->lock);
	*exist_vtpn = ubcore_hash_table_lookup_nolock_get(ht, hash,
							  &new_vtpn->local_eid);
	if (*exist_vtpn != NULL) {
		spin_unlock(&ht->lock);
		return -EEXIST;
	}
	ubcore_hash_table_add_nolock(ht, &new_vtpn->hnode, hash);
	spin_unlock(&ht->lock);
	return 0;
}

static void ubcore_hash_table_rmv_vtpn(struct ubcore_device *dev,
				       struct ubcore_vtpn *vtpn)
{
	struct ubcore_hash_table *ht;

	ht = ubcore_get_vtpn_ht(dev, vtpn->trans_mode);
	if (ht == NULL)
		return;
	ubcore_hash_table_remove(ht, &vtpn->hnode);
}

static struct ubcore_vtpn *ubcore_reuse_vtpn(struct ubcore_device *dev,
					     struct ubcore_vtpn *vtpn)
{
	int i = 0;

	mutex_lock(&vtpn->state_lock);
	if (vtpn->state == UBCORE_VTPS_READY) {
		atomic_inc(&vtpn->use_cnt);
		mutex_unlock(&vtpn->state_lock);
		ubcore_log_info_rl("Success to reuse vtpn:%u", vtpn->vtpn);
		ubcore_vtpn_kref_put(vtpn);
		return vtpn;
	}

	for (i = 0; i < UBCORE_SYNC_VTPN_MAX_WAIT_TIMES; i++) {
		if (vtpn->state == UBCORE_VTPS_READY) {
			atomic_inc(&vtpn->use_cnt);
			mutex_unlock(&vtpn->state_lock);
			ubcore_log_info_rl("Success to reuse vtpn:%u", vtpn->vtpn);
			ubcore_vtpn_kref_put(vtpn);
			return vtpn;
		} else if (vtpn->state == UBCORE_VTPS_RESET) {
			mutex_unlock(&vtpn->state_lock);
			msleep(UBCORE_SYNC_REUSE_VTPN_ONE_TIME);
			mutex_lock(&vtpn->state_lock);
		} else if (vtpn->state == UBCORE_VTPS_WAIT_DESTROY) {
			break;
		}
	}
	ubcore_log_err_rl("failed to reuse vtpn:%u, use_cnt:%d", vtpn->vtpn,
			atomic_read(&vtpn->use_cnt));
	mutex_unlock(&vtpn->state_lock);
	ubcore_vtpn_kref_put(vtpn);
	return NULL;
}

struct ubcore_vtpn *ubcore_connect_vtp(struct ubcore_device *dev,
				       struct ubcore_vtp_param *param)
{
	struct ubcore_vtpn *exist_vtpn = NULL;
	struct ubcore_vtpn *vtpn;
	int ret;

	if (dev == NULL || param == NULL) {
		ubcore_log_err_rl("Invalid param");
		return ERR_PTR(-EINVAL);
	}

	// 1. try to reuse vtpn
	vtpn = ubcore_find_get_vtpn(dev, param);
	if (vtpn != NULL)
		return ubcore_reuse_vtpn(dev, vtpn);

	// 2. alloc new vtpn
	vtpn = ubcore_alloc_vtpn(dev, param);
	if (IS_ERR_OR_NULL(vtpn)) {
		ubcore_log_err_rl("failed to alloc vtpn!");
		return vtpn;
	}

	// 3. add vtpn to hashtable
	ret = ubcore_find_add_vtpn(dev, vtpn, &exist_vtpn, param);
	if (ret == -EEXIST && exist_vtpn != NULL) {
		exist_vtpn =
			ubcore_reuse_vtpn(dev, exist_vtpn); // reuse immediately
		(void)ubcore_free_vtpn(vtpn);
		return exist_vtpn;
	} else if (ret != 0) {
		(void)ubcore_free_vtpn(vtpn);
		return NULL;
	}

	// 4. Send connecting msg
	mutex_lock(&vtpn->state_lock);
	ret = ubcore_send_create_vtp_req(dev, param, vtpn);
	if (ret == 0) {
		atomic_inc(&vtpn->use_cnt);
		vtpn->state = UBCORE_VTPS_READY;
	} else {
		vtpn->state = UBCORE_VTPS_WAIT_DESTROY;
	}
	mutex_unlock(&vtpn->state_lock);

	// 5. failed roll back
	if (ret != 0) {
		ubcore_log_err_rl("failed to send create vtp req, vtpn:%u",
			       vtpn->vtpn);
		ubcore_hash_table_rmv_vtpn(dev, vtpn);
		(void)ubcore_free_vtpn(vtpn);
		return ERR_PTR(ret);
	}

	ubcore_log_info_rl("connect vtpn:%u, trans_mode:%u", vtpn->vtpn,
			vtpn->trans_mode);
	return vtpn;
}

static int ubcore_active_tp_vtpn(struct ubcore_device *dev,
			    struct ubcore_active_tp_cfg *active_tp_cfg,
			    struct ubcore_vtpn *vtpn)
{
	uint64_t start, duration;
	int ret;

	if (dev->ops == NULL || dev->ops->active_tp == NULL ||
	    dev->ops->deactive_tp == NULL) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}

	UBCORE_PERF_TRACE_BEGIN(PERF_UB_ACTIVE_TP);
	start = ktime_get_ns();
	ret = dev->ops->active_tp(dev, active_tp_cfg);
	duration = (ktime_get_ns() - start) / UBCORE_NS_TO_MS;
	UBCORE_PERF_TRACE_END(PERF_UB_ACTIVE_TP);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to active tp, ret: %d, dev_name: %s.\n",
			       ret, dev->dev_name);
		return ret;
	}

	vtpn->vtpn = (uint32_t)active_tp_cfg->tp_handle.bs.tpid;

	if (duration > UBCORE_DRV_TP_THRESHOLD_MS)
		ubcore_log_warn_rl("[DRV_WARN]active_tp init consumes: %llu.\n",
				   duration);
	return 0;
}

struct ubcore_vtpn *
ubcore_find_get_vtpn_ctrlplane(struct ubcore_device *dev,
			       struct ubcore_active_tp_cfg *active_tp_cfg)
{
	struct ubcore_hash_table *ht = &dev->ht[UBCORE_HT_CP_VTPN];
	uint32_t hash;

	hash = ubcore_get_vtpn_hash(ht, &active_tp_cfg->tp_handle.value);
	return ubcore_hash_table_lookup_get(ht, hash,
					    &active_tp_cfg->tp_handle.value);
}

static int ubcore_find_add_vtpn_ctrlplane(struct ubcore_device *dev,
					  struct ubcore_vtpn *new_vtpn,
					  struct ubcore_vtpn **exist_vtpn)
{
	struct ubcore_hash_table *ht = &dev->ht[UBCORE_HT_CP_VTPN];
	uint32_t hash;

	hash = ubcore_get_vtpn_hash(ht, &new_vtpn->tp_handle);

	spin_lock(&ht->lock);
	*exist_vtpn = ubcore_hash_table_lookup_nolock_get(ht, hash,
							  &new_vtpn->tp_handle);
	if (*exist_vtpn != NULL) {
		spin_unlock(&ht->lock);
		return -EEXIST;
	}
	ubcore_hash_table_add_nolock(ht, &new_vtpn->hnode, hash);
	spin_unlock(&ht->lock);
	return 0;
}

static void ubcore_hash_table_rmv_vtpn_ctrlplane(struct ubcore_device *dev,
						 struct ubcore_vtpn *vtpn)
{
	struct ubcore_hash_table *ht = &dev->ht[UBCORE_HT_CP_VTPN];

	ubcore_hash_table_remove(ht, &vtpn->hnode);
}

/*
 * Find an existing vtpn in the VTPN table by tp_handle and take a kref on
 * it. Paired with ubcore_put_vtpn_for_tpid().
 * Used by uburma at import_jetty_ex time to locate the vtpn created during
 * uburma_cmd_get_tp_list.
 */
struct ubcore_vtpn *ubcore_find_get_vtpn_by_tp_handle(struct ubcore_device *dev,
						      uint64_t tp_handle)
{
	struct ubcore_active_tp_cfg active_tp_cfg = { 0 };

	active_tp_cfg.tp_handle.value = tp_handle;
	return ubcore_find_get_vtpn_ctrlplane(dev, &active_tp_cfg);
}
EXPORT_SYMBOL(ubcore_find_get_vtpn_by_tp_handle);

/* put a kref taken by ubcore_find_get_vtpn_by_tp_handle(). The vtpn itself
   is not freed here; final release in ubcore_delete_vtpn_for_tpid(). */
void ubcore_put_vtpn_for_tpid(struct ubcore_vtpn *vtpn)
{
	if (vtpn == NULL)
		return;
	ubcore_vtpn_kref_put(vtpn);
}
EXPORT_SYMBOL(ubcore_put_vtpn_for_tpid);

// free_tpid_uobj to free vtpn.
int ubcore_delete_vtpn_for_tpid(struct ubcore_vtpn *vtpn)
{
	if (vtpn == NULL)
		return -EINVAL;

	mutex_lock(&vtpn->state_lock);
	if (atomic_dec_return(&vtpn->use_cnt) > 0) {
		ubcore_log_info_rl("[uobj_delete_vtpn] vtpn in use, vtpn id = %u, vtpn use_cnt = %d",
				vtpn->vtpn, atomic_read(&vtpn->use_cnt));
		mutex_unlock(&vtpn->state_lock);
		return 0;
	}

	ubcore_hash_table_rmv_vtpn_ctrlplane(vtpn->ub_dev, vtpn);
	mutex_unlock(&vtpn->state_lock);

	(void)ubcore_free_vtpn_ctrlplane(vtpn);

	return 0;
}
EXPORT_SYMBOL(ubcore_delete_vtpn_for_tpid);

/*	Free the vtpn (and its tpid) keyed by tp_handle.
 *	this failed import:
 *   - not found in the hash table (never created / already freed): no-op;
 *   - UBCORE_VTPS_READY: activated by another tjetty via reuse, skip;
 *   - RESET (never activated) or WAIT_DESTROY (activation failed): free.
 */
void ubcore_import_rollback_to_free_vtpn(struct ubcore_device *dev, uint64_t tp_handle)
{
	struct ubcore_vtpn *vtpn;
	bool can_free;

	if (dev == NULL || tp_handle == 0)
		return;

	vtpn = ubcore_find_get_vtpn_by_tp_handle(dev, tp_handle);
	if (vtpn == NULL) {
		ubcore_log_warn_rl(
			"vtpn not found in rollback, maybe compat or reuse tpid, tp_handle: %llu.\n",
				tp_handle);
		return;
	}

	mutex_lock(&vtpn->state_lock);
	can_free = (vtpn->state != UBCORE_VTPS_READY);
	mutex_unlock(&vtpn->state_lock);

	ubcore_put_vtpn_for_tpid(vtpn);

	if (can_free)
		(void)ubcore_delete_vtpn_for_tpid(vtpn);
}

// Allocate a vtpn keyed by tp_handle, used by uburma_cmd_get_tp_list.
struct ubcore_vtpn *ubcore_create_add_vtpn_for_tpid(struct ubcore_device *dev,
						  uint64_t tp_handle)
{
	struct ubcore_active_tp_cfg active_tp_cfg = { 0 };
	struct ubcore_vtp_param vtp_param = { 0 };
	struct ubcore_vtpn *exist_vtpn = NULL;
	struct ubcore_vtpn *vtpn;
	int ret;

	active_tp_cfg.tp_handle.value = tp_handle;

	/* tp_handle is create from ubcore_get_tp_list, each process must be
		a newly created tpid, and there is no concurrency.*/
	vtpn = ubcore_create_vtpn(dev, &vtp_param, &active_tp_cfg, NULL);
	if (vtpn == NULL) {
		ubcore_log_err_rl("failed to alloc vtpn for tpid.\n");
		(void)ubcore_delete_tpid_priv(dev, active_tp_cfg.tp_handle.bs.tpid);
		return NULL;
	}

	ret = ubcore_find_add_vtpn_ctrlplane(dev, vtpn, &exist_vtpn);
	if (ret != 0) {
		/* Each tpid is unique; finding a duplicate is bug. */
		ubcore_log_err_rl("VTPN already exists in HT for tp_handle: %llu.\n",
				  tp_handle);
		/* ubcore_free_vtpn_ctrlplane deletes the tpid and frees vtpn. */
		(void)ubcore_free_vtpn_ctrlplane(vtpn);
		// kref_put but exist_vtpn will not be free. leak.
		ubcore_vtpn_kref_put(exist_vtpn);
		return NULL;
	}

	atomic_inc(&vtpn->use_cnt);
	return vtpn;
}

struct ubcore_vtpn *
	ubcore_connect_vtp_ctrlplane(struct ubcore_device *dev,
	struct ubcore_vtp_param *param,
	struct ubcore_active_tp_cfg *active_tp_cfg,
	struct ubcore_udata *udata)
{
	struct ubcore_vtpn *vtpn;
	int ret;
	union ubcore_modify_tpid_cfg cfg = {
		.active_cfg = active_tp_cfg,
	};

	// 1. find get vtpn, must be created in ubcore_get_tp_list.
	vtpn = ubcore_find_get_vtpn_ctrlplane(dev, active_tp_cfg);
	if (vtpn == NULL) {
		ubcore_log_err_rl("VTPN not found in ht table.\n");
		return NULL;
	}

	mutex_lock(&vtpn->state_lock);
	// READY: an active vtpn, reuse directly.
	if (vtpn->state == UBCORE_VTPS_READY) {
		ubcore_log_info_rl("Success to reuse vtpn:%u", vtpn->vtpn);
		atomic_inc(&vtpn->use_cnt);
		mutex_unlock(&vtpn->state_lock);
		ubcore_vtpn_kref_put(vtpn);
		return vtpn;
	}

	// WAIT_DESTROY
	if (vtpn->state == UBCORE_VTPS_WAIT_DESTROY) {
		ubcore_log_err_rl("vtpn:%u in WAIT_DESTROY state, cannot connect.\n",
			       vtpn->vtpn);
		mutex_unlock(&vtpn->state_lock);
		ubcore_vtpn_kref_put(vtpn);
		return ERR_PTR(-EAGAIN);
	}

	/*	vtpn will be created in ubcore_get_tp_list.
		some fields are not set. If reuse, there's no need to change its value
		simply fill in the field when it becomes active for the first time
	*/
	ubcore_fill_vtpn_config(vtpn, param, active_tp_cfg, udata);

	/*	2. active tp (state == RESET here)
		This interface is only used by tp-aware users, for whom the vtpn is
		created and use_cnt is incremented to 1 in ubcore_get_tp_list() or
		ubcore_create_tpid() (via ubcore_create_add_vtpn_for_tpid()).
		First import: do not inc use_cnt again; it was already accounted for
		at creation. On reuse (READY) below, use_cnt is incremented.
	*/
	ret = ubcore_modify_tpid(dev, UBCORE_TPID_STATE_RTS, &cfg);
	if (ret == 0) {
		vtpn->state = UBCORE_VTPS_READY;
	} else {
		vtpn->state = UBCORE_VTPS_WAIT_DESTROY;
	}
	mutex_unlock(&vtpn->state_lock);

	// 3. failed roll back.
	if (ret != 0) {
		ubcore_log_err_rl("failed to active tp, vtpn:%u", vtpn->vtpn);
		ubcore_vtpn_kref_put(vtpn);
		return ERR_PTR(ret);
	}

	ubcore_vtpn_kref_put(vtpn);

	ubcore_log_info_rl("connect vtpn:%u, trans_mode:%u, l_eid " EID_FMT
		", p_eid "EID_FMT", tphdl %llu, ptphdl %llu, tx_psn %u, rx_psn %u.\n",
		vtpn->vtpn, vtpn->trans_mode, EID_ARGS(param->local_eid),
		EID_ARGS(param->peer_eid), active_tp_cfg->tp_handle.value,
		active_tp_cfg->peer_tp_handle.value, active_tp_cfg->tp_attr.tx_psn,
		active_tp_cfg->tp_attr.rx_psn);
	return vtpn;
}

struct ubcore_vtpn *
	ubcore_get_vtpn(struct ubcore_device *dev,
	struct ubcore_vtp_param *param,
	struct ubcore_active_tp_cfg *active_tp_cfg,
	struct ubcore_udata *udata)
{
	struct ubcore_vtpn *vtpn;

	vtpn = ubcore_create_vtpn(dev, param, active_tp_cfg, udata);
	if (IS_ERR_OR_NULL(vtpn)) {
		ubcore_log_err_rl("failed to alloc vtpn.\n");
		return vtpn;
	}

	vtpn->state = UBCORE_VTPS_READY;
	vtpn->vtpn = (uint32_t)active_tp_cfg->tp_handle.bs.tpid;
	vtpn->tpid_reuse = active_tp_cfg->tpid_reuse;
	return vtpn;
}

struct ubcore_vtpn *
	ubcore_connect_rm_svrtp_ctrlplane(struct ubcore_device *dev,
	struct ubcore_vtp_param *param,
	struct ubcore_active_tp_cfg *active_tp_cfg,
	struct ubcore_share_tp_cfg *stp_cfg,
	struct ubcore_udata *udata)
{
	struct ubcore_rm_tp_info *info_ext = NULL;
	struct ubcore_vtpn *exist_vtpn = NULL;
	struct ubcore_rm_tp_key key = {0};
	struct ubcore_vtpn *vtpn;
	uint32_t hash;
	int ret;

	// 1. try to reuse vtpn
	vtpn = ubcore_find_get_vtpn_ctrlplane(dev, active_tp_cfg);
	if (vtpn != NULL)
		return ubcore_reuse_vtpn(dev, vtpn);

	// 2. alloc new vtpn
	vtpn = ubcore_create_vtpn(dev, param, active_tp_cfg, udata);
	if (IS_ERR_OR_NULL(vtpn)) {
		ubcore_log_err_rl("failed to alloc vtpn.\n");
		return vtpn;
	}

	// 3. add vtpn to hashtable
	ret = ubcore_find_add_vtpn_ctrlplane(dev, vtpn, &exist_vtpn);
	if (ret == -EEXIST && exist_vtpn != NULL) {
		exist_vtpn =
			ubcore_reuse_vtpn(dev, exist_vtpn); // reuse immediately
		(void)ubcore_free_vtpn_ctrlplane(vtpn);
		return exist_vtpn;
	} else if (ret != 0) {
		(void)ubcore_free_vtpn_ctrlplane(vtpn);
		return NULL;
	}

	key.local_eid = param->local_eid;
	key.peer_eid = param->peer_eid;
	key.stag = stp_cfg->stag;
	key.dtag = stp_cfg->dtag;
	hash = ubcore_get_rm_tp_hash(&key);

	info_ext = ubcore_hash_table_lookup(&dev->ht[UBCORE_HT_RM_TP_ID],
							hash, &key);
	if (info_ext == NULL) {
		ubcore_log_err_rl("failed to find rm share tp_info");
		return NULL;
	}
	// 4. active tp
	mutex_lock(&vtpn->state_lock);

	mutex_lock(&info_ext->lock);
	if (atomic_read(&info_ext->tp_state) == RM_STP_CREATED) {
		ret = ubcore_active_tp_vtpn(dev, active_tp_cfg, vtpn);
		if (ret == 0)
			atomic_set(&info_ext->tp_state, RM_STP_ACTIVE);
		else
			atomic_set(&info_ext->tp_state, RM_STP_ERROR);
	} else if (atomic_read(&info_ext->tp_state) != RM_STP_ACTIVE)
		ret = -RM_STP_ERROR;
	mutex_unlock(&info_ext->lock);
	vtpn->vtpn = (uint32_t)active_tp_cfg->tp_handle.bs.tpid;

	if (ret == 0) {
		atomic_inc(&vtpn->use_cnt);
		vtpn->state = UBCORE_VTPS_READY;
	} else {
		vtpn->state = UBCORE_VTPS_WAIT_DESTROY;
	}
	mutex_unlock(&vtpn->state_lock);

	// 5. failed roll back
	if (ret != 0) {
		ubcore_log_err_rl("failed to active tp, vtpn:%u", vtpn->vtpn);
		ubcore_hash_table_rmv_vtpn_ctrlplane(dev, vtpn);
		(void)ubcore_free_vtpn_ctrlplane(vtpn);
		return ERR_PTR(ret);
	}

	ubcore_log_info_rl("connect vtpn:%u, trans_mode:%u, l_eid " EID_FMT
		", p_eid "EID_FMT", tphdl %llu, ptphdl %llu, tx_psn %u, rx_psn %u.\n",
		vtpn->vtpn, vtpn->trans_mode, EID_ARGS(param->local_eid),
		EID_ARGS(param->peer_eid), active_tp_cfg->tp_handle.value,
		active_tp_cfg->peer_tp_handle.value, active_tp_cfg->tp_attr.tx_psn,
		active_tp_cfg->tp_attr.rx_psn);
	return vtpn;
}

struct ubcore_vtpn *
	ubcore_connect_rc_vtp_ctrlplane(struct ubcore_device *dev,
	struct ubcore_vtp_param *param,
	struct ubcore_active_tp_cfg *active_tp_cfg,
	struct ubcore_udata *udata)
{
	struct ubcore_vtpn *vtpn;
	int ret;
	union ubcore_modify_tpid_cfg cfg = {
		.active_cfg = active_tp_cfg,
	};

	// 1. find get vtpn, must be created in uburma_cmd_get_tp_list.
	vtpn = ubcore_find_get_vtpn_ctrlplane(dev, active_tp_cfg);
	if (vtpn == NULL) {
		ubcore_log_err_rl("VTPN not found in ht table.\n");
		return NULL;
	}

	mutex_lock(&vtpn->state_lock);
	// READY: an active vtpn, reuse directly.
	if (vtpn->state == UBCORE_VTPS_READY) {
		ubcore_log_info_rl("Success to reuse vtpn:%u", vtpn->vtpn);
		atomic_inc(&vtpn->use_cnt);
		mutex_unlock(&vtpn->state_lock);
		ubcore_vtpn_kref_put(vtpn);
		return vtpn;
	}

	// WAIT_DESTROY
	if (vtpn->state == UBCORE_VTPS_WAIT_DESTROY) {
		ubcore_log_err_rl("vtpn:%u in WAIT_DESTROY state, cannot connect.\n",
			       vtpn->vtpn);
		mutex_unlock(&vtpn->state_lock);
		ubcore_vtpn_kref_put(vtpn);
		return ERR_PTR(-EAGAIN);
	}

	/*	vtpn will be created in ubcore_get_tp_list.
		some fields are not set. If reuse, there's no need to change its value
		simply fill in the field when it becomes active for the first time
	*/
	ubcore_fill_vtpn_config(vtpn, param, active_tp_cfg, udata);

	// 2. active tp (state == RESET here)
	// similar to connect_vtp_ctrlplane
	ret = ubcore_modify_tpid(dev, UBCORE_TPID_STATE_RTS, &cfg);
	if (ret == 0) {
		vtpn->vtpn = (uint32_t)active_tp_cfg->tp_handle.bs.tpid;
		vtpn->state = UBCORE_VTPS_READY;
	} else {
		vtpn->state = UBCORE_VTPS_WAIT_DESTROY;
	}
	mutex_unlock(&vtpn->state_lock);

	// 3. failed roll back.
	if (ret != 0) {
		ubcore_log_err_rl("failed to active tp, vtpn:%u", vtpn->vtpn);
		ubcore_vtpn_kref_put(vtpn);
		return ERR_PTR(ret);
	}

	ubcore_vtpn_kref_put(vtpn);

	ubcore_log_info_rl("connect vtpn:%u, trans_mode:%u, l_eid " EID_FMT
		", p_eid "EID_FMT", tphdl %llu, ptphdl %llu, tx_psn %u, rx_psn %u.\n",
		vtpn->vtpn, vtpn->trans_mode, EID_ARGS(param->local_eid),
		EID_ARGS(param->peer_eid), active_tp_cfg->tp_handle.value,
		active_tp_cfg->peer_tp_handle.value, active_tp_cfg->tp_attr.tx_psn,
		active_tp_cfg->tp_attr.rx_psn);
	return vtpn;
}

struct ubcore_vtpn *
	ubcore_connect_rc_tpid(struct ubcore_device *dev,
	struct ubcore_vtp_param *param,
	struct ubcore_active_tp_cfg *active_tp_cfg,
	struct ubcore_udata *udata)
{
	enum ubcore_tpid_reuse_state reuse_state;
	union ubcore_modify_tpid_cfg modify_tpid_cfg = {
		.active_cfg = active_tp_cfg,
	};
	struct ubcore_vtpn *vtpn;
	struct ubcore_tpid_reuse *tpid_reuse;
	int ret;
	tpid_reuse = (struct ubcore_tpid_reuse *)active_tp_cfg->tpid_reuse;

	if (!active_tp_cfg->tpid_reuse)
		return ubcore_connect_rc_vtp_ctrlplane(dev, param, active_tp_cfg, udata);

	mutex_lock(&tpid_reuse->lock);
	reuse_state = tpid_reuse->reuse_state;
	if (reuse_state == UBCORE_TPID_REUSE_RESET) {
		ret = ubcore_modify_tpid(dev, UBCORE_TPID_STATE_RTS, &modify_tpid_cfg);
		if (ret != 0) {
			ubcore_log_err_rl("Failed to modify tpid:%u to RTS, ret:%d.\n",
					(uint32_t)active_tp_cfg->tp_handle.bs.tpid, ret);
			mutex_unlock(&tpid_reuse->lock);
			return ERR_PTR(ret);
		}
	}
	mutex_unlock(&tpid_reuse->lock);

	vtpn = ubcore_get_vtpn(dev, param, active_tp_cfg, udata);
	if (IS_ERR_OR_NULL(vtpn)) {
		(void)ubcore_modify_tpid(dev, UBCORE_TPID_STATE_ERR, &modify_tpid_cfg);
		ubcore_log_err_rl("Failed to get vtpn for tjetty.\n");
		return vtpn ? (void *)vtpn : ERR_PTR(-ECONNREFUSED);
	}

	mutex_lock(&vtpn->state_lock);
	vtpn->tpid_reuse = tpid_reuse;
	mutex_unlock(&vtpn->state_lock);

	ubcore_log_info_rl("connect vtpn:%u, trans_mode:%u, l_eid " EID_FMT
		", p_eid "EID_FMT", tphdl %llu, ptphdl %llu, tx_psn %u, rx_psn %u.\n",
		vtpn->vtpn, vtpn->trans_mode, EID_ARGS(param->local_eid),
		EID_ARGS(param->peer_eid), active_tp_cfg->tp_handle.value,
		active_tp_cfg->peer_tp_handle.value, active_tp_cfg->tp_attr.tx_psn,
		active_tp_cfg->tp_attr.rx_psn);
	return vtpn;
}

static struct ubcore_vtpn *
ubcore_reuse_vtpn_async(struct ubcore_device *dev, struct ubcore_vtpn *vtpn,
			struct ubcore_vtpn_cb_para *para)
{
	mutex_lock(&vtpn->state_lock);
	if (vtpn->state == UBCORE_VTPS_READY) {
		atomic_inc(&vtpn->use_cnt);
		para->tjetty->vtpn = vtpn;

		if (para->type == UBCORE_IMPORT_JETTY_VTPN) {
			para->import_cb->callback(para->tjetty, 0,
						  para->import_cb->user_arg);
			kfree(para->import_cb);
			para->import_cb = NULL;
		}
		if (para->type == UBCORE_BIND_JETTY_VTPN) {
			para->bind_cb->callback(para->jetty, para->tjetty, 0,
						para->bind_cb->user_arg);
			kfree(para->bind_cb);
			para->bind_cb = NULL;
		}

		mutex_unlock(&vtpn->state_lock);
		ubcore_log_info_rl("Success to reuse ready vtpn:%u", vtpn->vtpn);
		ubcore_vtpn_kref_put(vtpn);
		return vtpn;
	}

	if (vtpn->state == UBCORE_VTPS_RESET) {
		atomic_inc(&vtpn->use_cnt);
		ubcore_add_async_wait_list(vtpn, para, NULL);
		mutex_unlock(&vtpn->state_lock);

		ubcore_log_info_rl("Success to reuse reset vtpn:%u, use_cnt:%d",
				vtpn->vtpn, atomic_read(&vtpn->use_cnt));
		ubcore_vtpn_kref_put(vtpn);
		return vtpn;
	}

	ubcore_log_err_rl("Unknown states, vtpn:%u, state:%d", vtpn->vtpn,
		       (int)vtpn->state);
	mutex_unlock(&vtpn->state_lock);

	ubcore_vtpn_kref_put(vtpn);
	return NULL;
}

struct ubcore_vtpn *ubcore_connect_vtp_async(struct ubcore_device *dev,
					     struct ubcore_vtp_param *param,
					     int timeout,
					     struct ubcore_vtpn_cb_para *para)
{
	struct ubcore_vtpn *exist_vtpn = NULL;
	struct ubcore_vtpn *vtpn;
	struct ubcore_msg_session *s;
	struct ubcore_wait_vtpn_resp_work *wait_work;
	int ret;

	if (dev == NULL || param == NULL || para == NULL) {
		ubcore_log_err_rl("Invalid param");
		return ERR_PTR(-EINVAL);
	}

	// 1. try to reuse vtpn
	vtpn = ubcore_find_get_vtpn(dev, param);
	if (vtpn != NULL)
		return ubcore_reuse_vtpn_async(dev, vtpn, para);

	// 2. alloc new vtpn
	vtpn = ubcore_alloc_vtpn(dev, param);
	if (IS_ERR_OR_NULL(vtpn)) {
		ubcore_log_err_rl("failed to alloc vtpn!");
		return vtpn;
	}

	// 3. add vtpn to hashtable
	ret = ubcore_find_add_vtpn(dev, vtpn, &exist_vtpn, param);
	if (ret == -EEXIST && exist_vtpn != NULL) {
		exist_vtpn = ubcore_reuse_vtpn_async(dev, exist_vtpn,
						     para); // reuse immediately
		(void)ubcore_free_vtpn(vtpn);
		return exist_vtpn;
	} else if (ret != 0) {
		(void)ubcore_free_vtpn(vtpn);
		return NULL;
	}

	// 4. Send connecting msg and do not wait resp
	mutex_lock(&vtpn->state_lock);
	atomic_inc(&vtpn->use_cnt);
	wait_work =
		ubcore_queue_wait_connect_vtp_resp_task(dev, param, timeout);
	if (wait_work == NULL) {
		ubcore_log_err_rl(
			"failed to queue wait connect vtp resp task, vtpn:%u",
			vtpn->vtpn);
		goto ERR_WQ_WORK;
	}

	s = ubcore_create_async_connect_vtp_req(dev, param, vtpn);
	if (s == NULL) {
		ubcore_log_err_rl(
			"failed to create connect vtp req and session, vtpn:%u",
			vtpn->vtpn);
		goto ERR_SESSION;
	}
	wait_work->s = s;
	wait_work->msg_id = s->req->msg_id;
	ubcore_add_async_wait_list(vtpn, para, wait_work);
	mutex_unlock(&vtpn->state_lock);

	ret = ubcore_send_req(dev, s->req);
	if (ret != 0) {
		ubcore_log_err_rl(
			"Failed to send req, msg_id = %u, opcode = %u.\n",
			s->req->msg_id, (uint16_t)s->req->opcode);
		if (!ubcore_set_session_finish(s)) {
			ubcore_log_err_rl(
				"Failed to lock session or session state is finish, msg_id = %u, opcode = %u.\n",
				s->req->msg_id, (uint16_t)s->req->opcode);
			(void)kref_put(&s->kref, ubcore_free_msg_session);
			return vtpn;
		}
		kfree(s->req);
		(void)kref_put(&s->kref, ubcore_free_msg_session);
		ubcore_destroy_msg_session(s);

		mutex_lock(&vtpn->state_lock);
		ubcore_del_async_wait_list(vtpn, &vtpn->list);
		goto ERR_SESSION;
	}

	ubcore_log_info_rl("connect asynchronously vtpn:%u, trans_mode:%u",
			vtpn->vtpn, vtpn->trans_mode);
	(void)kref_put(&s->kref, ubcore_free_msg_session);
	return vtpn;

ERR_SESSION:
	cancel_delayed_work_sync(&wait_work->delay_work);
	if (wait_work != NULL)
		kfree(wait_work);
ERR_WQ_WORK:
	atomic_dec(&vtpn->use_cnt);
	vtpn->state = UBCORE_VTPS_WAIT_DESTROY;
	ubcore_hash_table_rmv_vtpn(dev, vtpn);
	mutex_unlock(&vtpn->state_lock);
	(void)ubcore_free_vtpn(vtpn);
	return NULL;
}

int ubcore_disconnect_vtp(struct ubcore_vtpn *vtpn)
{
	struct ubcore_device *dev;
	uint64_t tp_handle;
	int ret = 0;

	if (vtpn == NULL || vtpn->ub_dev == NULL)
		return -EINVAL;

	tp_handle = vtpn->tp_handle;
	dev = vtpn->ub_dev;
	mutex_lock(&vtpn->state_lock);
	if (atomic_dec_return(&vtpn->use_cnt) > 0) {
		ubcore_log_info_rl("vtpn in use, vtpn id = %u, vtpn use_cnt = %d",
				vtpn->vtpn, atomic_read(&vtpn->use_cnt));
		mutex_unlock(&vtpn->state_lock);
		return 0;
	}
	if (tp_handle == 0)
		ubcore_hash_table_rmv_vtpn(dev, vtpn);
	else
		ubcore_hash_table_rmv_vtpn_ctrlplane(dev, vtpn);

	if (atomic_read(&vtpn->use_cnt) > 0) {
		mutex_unlock(&vtpn->state_lock);
		return 0;
	}

	if (vtpn->state == UBCORE_VTPS_READY) {
		if (tp_handle != 0)
			ret = ubcore_adapter_layer_disconnect(vtpn);
		else
			ret = ubcore_send_del_vtp_req(vtpn);
		vtpn->state = UBCORE_VTPS_WAIT_DESTROY;
	} else {
		ubcore_log_info_rl("vtp in deleted state, vtpn:%u, state%u",
				vtpn->vtpn, vtpn->state);
	}
	ubcore_log_info_rl("disconnect vtpn:%u, ret:%d, vtp_state:%u",
			   vtpn->vtpn, ret, vtpn->state);
	mutex_unlock(&vtpn->state_lock);

	if (atomic_read(&vtpn->use_cnt) == 0) {
		if (ret == 0 || ret == -ENOENT ||
		    (vtpn->tp_handle == 0 &&
		     ubcore_queue_destroy_vtp_task(dev, vtpn, 0) != 0)) {
			if (tp_handle != 0)
				(void)ubcore_free_vtpn_ctrlplane(vtpn);
			else
				(void)ubcore_free_vtpn(vtpn);
		}
	}

	return (tp_handle != 0) ? ret : 0;
}

int ubcore_disconnect_rm_svtp(struct ubcore_tjetty *tjetty)
{
	struct ubcore_vtpn *vtpn = tjetty->vtpn;
	struct ubcore_device *dev;
	uint64_t tp_handle;
	int ret = 0;

	if (vtpn == NULL || vtpn->ub_dev == NULL)
		return -EINVAL;

	tp_handle = vtpn->tp_handle;
	dev = vtpn->ub_dev;
	mutex_lock(&vtpn->state_lock);
	if (atomic_dec_return(&vtpn->use_cnt) > 0) {
		ubcore_log_info_rl("vtpn in use, vtpn id = %u, vtpn use_cnt = %d",
				vtpn->vtpn, atomic_read(&vtpn->use_cnt));
		mutex_unlock(&vtpn->state_lock);
		/* dec refcnt of rm stp */
		ubcore_adapter_layer_rm_stp_disconnect(tjetty);
		return 0;
	}
	if (tp_handle == 0)
		ubcore_hash_table_rmv_vtpn(dev, vtpn);
	else
		ubcore_hash_table_rmv_vtpn_ctrlplane(dev, vtpn);

	if (atomic_read(&vtpn->use_cnt) > 0) {
		mutex_unlock(&vtpn->state_lock);
		return 0;
	}

	if (vtpn->state == UBCORE_VTPS_READY) {
		if (tp_handle != 0)
			ret = ubcore_adapter_layer_rm_stp_disconnect(tjetty);
		else
			ret = ubcore_send_del_vtp_req(vtpn);
		vtpn->state = UBCORE_VTPS_WAIT_DESTROY;
	} else {
		ubcore_log_info_rl("vtp in deleted state, vtpn:%u, state%u",
				vtpn->vtpn, vtpn->state);
	}
	ubcore_log_info_rl("disconnect vtpn:%u, ret:%d, vtp_state:%u",
				vtpn->vtpn, ret, vtpn->state);
	mutex_unlock(&vtpn->state_lock);

	if (atomic_read(&vtpn->use_cnt) == 0) {
		if (ret == 0 || ret == -ENOENT ||
			(vtpn->tp_handle == 0 &&
				ubcore_queue_destroy_vtp_task(dev, vtpn, 0) != 0)) {
			if (tp_handle != 0)
				(void)ubcore_free_vtpn_ctrlplane(vtpn);
			else
				(void)ubcore_free_vtpn(vtpn);
		}
	}

	return (tp_handle != 0) ? ret : 0;
}

int ubcore_disconnect_vtp_async(struct ubcore_vtpn *vtpn, int timeout,
				struct ubcore_vtpn_cb_para *para)
{
	struct ubcore_device *dev;
	struct ubcore_unimport_cb *unimport_cb;
	struct ubcore_unbind_cb *unbind_cb;
	struct ubcore_msg_session *s;
	struct ubcore_wait_vtpn_resp_work *wait_work;
	int ret;

	if (vtpn == NULL || vtpn->ub_dev == NULL || para == NULL)
		return -EINVAL;

	dev = vtpn->ub_dev;
	mutex_lock(&vtpn->state_lock);
	if (atomic_dec_return(&vtpn->use_cnt) > 0) {
		ubcore_log_info_rl("vtpn in use, vtpn id = %u, vtpn use_cnt = %d",
				vtpn->vtpn, atomic_read(&vtpn->use_cnt));

		if (para->unimport_cb != NULL) {
			unimport_cb = para->unimport_cb;
			unimport_cb->callback(0, unimport_cb->user_arg);
			kfree(unimport_cb);
		}

		if (para->unbind_cb != NULL) {
			unbind_cb = para->unbind_cb;
			unbind_cb->callback(0, unbind_cb->user_arg);
			kfree(unbind_cb);
		}
		mutex_unlock(&vtpn->state_lock);
		return 0;
	}

	if (atomic_read(&vtpn->use_cnt) > 0) {
		mutex_unlock(&vtpn->state_lock);
		return 0;
	}

	ubcore_hash_table_rmv_vtpn(dev, vtpn);
	if (vtpn->state == UBCORE_VTPS_READY) {
		vtpn->state = UBCORE_VTPS_WAIT_DESTROY;
		wait_work = ubcore_queue_wait_disconnect_vtp_resp_task(
			dev, vtpn, timeout);
		if (wait_work == NULL) {
			ubcore_log_err_rl(
				"failed to queue wait disconnect vtp resp task, vtpn:%u",
				vtpn->vtpn);
			goto ERR_WQ_WORK;
		}

		s = ubcore_create_async_disconnect_vtp_req(vtpn);
		if (s == NULL) {
			ubcore_log_err_rl(
				"failed to create disconnect vtp req and session, vtpn:%u",
				vtpn->vtpn);
			goto ERR_SESSION;
		}
		wait_work->s = s;
		wait_work->msg_id = s->req->msg_id;
		ubcore_add_async_wait_list(vtpn, para, wait_work);
		mutex_unlock(&vtpn->state_lock);

		ret = ubcore_send_req(dev, s->req);
		if (ret != 0) {
			ubcore_log_err_rl(
				"Failed to send req, msg_id = %u, opcode = %u.\n",
				s->req->msg_id, (uint16_t)s->req->opcode);
			if (!ubcore_set_session_finish(s)) {
				ubcore_log_err_rl(
					"Failed to trylock_and_modify_state, msg_id = %u, opcode = %u.\n",
					s->req->msg_id,
					(uint16_t)s->req->opcode);
				(void)kref_put(&s->kref,
					       ubcore_free_msg_session);
				return 0;
			}
			kfree(s->req);
			(void)kref_put(&s->kref, ubcore_free_msg_session);
			ubcore_destroy_msg_session(s);

			mutex_lock(&vtpn->state_lock);
			/* the wait node points to wait_work, drop it before
			 * ERR_SESSION frees wait_work
			 */
			ubcore_del_async_wait_list(vtpn, &vtpn->disconnect_list);
			goto ERR_SESSION;
		}

		(void)kref_put(&s->kref, ubcore_free_msg_session);
	} else {
		ubcore_log_info_rl("vtp in deleted state, vtpn:%u, state%u",
				vtpn->vtpn, vtpn->state);
		mutex_unlock(&vtpn->state_lock);
	}

	return 0;

ERR_SESSION:
	cancel_delayed_work_sync(&wait_work->delay_work);
	if (wait_work != NULL)
		kfree(wait_work);
ERR_WQ_WORK:
	mutex_unlock(&vtpn->state_lock);
	if (atomic_read(&vtpn->use_cnt) == 0) {
		if (ubcore_queue_destroy_vtp_task(dev, vtpn, 0) != 0)
			(void)ubcore_free_vtpn(vtpn);
	}
	return 0;
}

int ubcore_process_vtp_status_nofity(struct ubcore_device *dev,
				     struct ubcore_vtp_status_notify *msg)
{
	struct ubcore_vtp_param param;
	struct ubcore_vtpn *vtpn;

	if (msg->status != UBCORE_VTPS_DELETED)
		return 0;

	ubcore_log_info_rl("notify vtpn:%u, trans_mode:%u, seid :" EID_FMT
			", deid:" EID_FMT " ",
			msg->vtpn, msg->trans_mode, EID_ARGS(msg->local_eid),
			EID_ARGS(msg->peer_eid));

	memset(&param, 0, sizeof(param));
	param.trans_mode = msg->trans_mode;
	param.local_eid = msg->local_eid;
	param.local_jetty = msg->local_jetty_id;
	param.peer_eid = msg->peer_eid;
	param.peer_jetty = msg->peer_jetty_id;

	vtpn = ubcore_find_get_vtpn(dev, &param);
	if (!vtpn)
		return 0;

	mutex_lock(&vtpn->state_lock);
	if (vtpn->vtpn != msg->vtpn) {
		ubcore_log_warn_rl("ubcore vtpn:%u, msg vtpn%u not equal",
				vtpn->vtpn, msg->vtpn);
		mutex_unlock(&vtpn->state_lock);
		ubcore_vtpn_kref_put(vtpn);
		return 0;
	}

	ubcore_handle_vtpn_wait_list(vtpn, dev, UBCORE_VTPS_ERROR,
				     ECONNREFUSED);
	mutex_unlock(&vtpn->state_lock);

	ubcore_hash_table_rmv_vtpn(dev, vtpn);

	ubcore_log_info_rl("vtpn:%u, trans to delete state", vtpn->vtpn);
	ubcore_vtpn_kref_put(vtpn);
	return 0;
}

static int ubcore_find_add_vtp(struct ubcore_device *dev,
			       enum ubcore_transport_mode mode,
			       struct ubcore_vtp *vtp)
{
	struct ubcore_hash_table *ht = NULL;
	uint32_t hash;

	switch (mode) {
	case UBCORE_TP_RM:
		ht = &dev->ht[UBCORE_HT_RM_VTP];
		hash = ubcore_get_vtp_hash(&vtp->cfg.local_eid);
		break;
	case UBCORE_TP_RC:
		ht = &dev->ht[UBCORE_HT_RC_VTP];
		hash = ubcore_get_rc_vtp_hash(&vtp->cfg.peer_eid);
		break;
	case UBCORE_TP_UM:
		ht = &dev->ht[UBCORE_HT_UM_VTP];
		hash = ubcore_get_vtp_hash(&vtp->cfg.local_eid);
		break;
	default:
		ubcore_log_err_rl("unknown mode");
		return -EINVAL;
	}
	spin_lock(&ht->lock);
	if (ht->head == NULL) {
		spin_unlock(&ht->lock);
		return -1;
	}
	/* Old entry with the same key exists */
	if (ubcore_hash_table_lookup_nolock(
		    ht, hash, ubcore_ht_key(ht, &vtp->hnode)) != NULL) {
		spin_unlock(&ht->lock);
		ubcore_log_warn_rl("find vtp vtpn:%u hash :%u", vtp->cfg.vtpn,
				hash);
		return -1;
	}
	ubcore_hash_table_add_nolock(ht, &vtp->hnode, hash);
	ubcore_vtp_get(vtp);
	spin_unlock(&ht->lock);

	return 0;
}

static void ubcore_vtp_map_attr(struct ubcore_vtp *vtp,
				struct ubcore_vtp_cfg *cfg)
{
	vtp->cfg.ue_idx = cfg->ue_idx;
	vtp->cfg.local_jetty = cfg->local_jetty;
	vtp->cfg.local_eid = cfg->local_eid;
	vtp->cfg.peer_eid = cfg->peer_eid;
	vtp->cfg.peer_jetty = cfg->peer_jetty;
	vtp->cfg.flag = cfg->flag;
	vtp->cfg.trans_mode = cfg->trans_mode;
}

struct ubcore_vtp *ubcore_create_and_map_vtp(struct ubcore_device *dev,
					     struct ubcore_vtp_cfg *cfg)
{
	struct ubcore_vtp *vtp;
	int ret;

	if (dev->ops == NULL || dev->ops->create_vtp == NULL)
		return ERR_PTR(-EINVAL);

	vtp = dev->ops->create_vtp(dev, cfg, NULL);
	if (IS_ERR_OR_NULL(vtp)) {
		ubcore_log_err_rl("Failed to create vtp");
		if (vtp == NULL)
			return ERR_PTR(-ENOEXEC);
		return vtp;
	}
	kref_init(&vtp->ref_cnt);
	vtp->ub_dev = dev;
	ubcore_vtp_map_attr(vtp, cfg);

	ret = ubcore_find_add_vtp(dev, cfg->trans_mode, vtp);
	if (ret != 0) {
		ubcore_vtp_kref_put(vtp);
		vtp = NULL;
		ubcore_log_err_rl("Failed to add vtp to the vtp table");
		return ERR_PTR(-ENOEXEC);
	}

	return vtp;
}

static void ubcore_remove_vtp(struct ubcore_device *dev,
			      enum ubcore_transport_mode mode,
			      struct ubcore_vtp *vtp)
{
	struct ubcore_hash_table *ht = NULL;
	struct ubcore_vtp *find_vtp = NULL;
	uint32_t hash;

	switch (mode) {
	case UBCORE_TP_RM:
		ht = &dev->ht[UBCORE_HT_RM_VTP];
		hash = ubcore_get_vtp_hash(&vtp->cfg.local_eid);
		break;
	case UBCORE_TP_RC:
		ht = &dev->ht[UBCORE_HT_RC_VTP];
		hash = ubcore_get_rc_vtp_hash(&vtp->cfg.peer_eid);
		break;
	case UBCORE_TP_UM:
		ht = &dev->ht[UBCORE_HT_UM_VTP];
		hash = ubcore_get_vtp_hash(&vtp->cfg.local_eid);
		break;
	default:
		ubcore_log_err_rl("unknown mode");
		return;
	}
	spin_lock(&ht->lock);
	find_vtp = ubcore_hash_table_lookup_nolock(
		ht, hash, ubcore_ht_key(ht, &vtp->hnode));
	if (find_vtp == NULL) {
		spin_unlock(&ht->lock);
		ubcore_log_warn_rl("vtp:%d no find", vtp->cfg.vtpn);
		return;
	}
	ubcore_hash_table_remove_nolock(ht, &find_vtp->hnode);
	/* Pair with kref get in ubcore_find_add_vtp */
	ubcore_vtp_kref_put(find_vtp);
	spin_unlock(&ht->lock);
}

int ubcore_unmap_vtp(struct ubcore_vtp *vtp)
{
	struct ubcore_device *dev = NULL;
	struct ubcore_vtp_cfg cfg;
	int ret = 0;

	if (vtp == NULL)
		return -EINVAL;

	dev = vtp->ub_dev;
	if (dev == NULL || dev->ops == NULL || dev->ops->destroy_vtp == NULL)
		return -EINVAL;

	cfg = vtp->cfg;

	ubcore_remove_vtp(dev, cfg.trans_mode, vtp);

	return ret;
}

int ubcore_check_and_unmap_vtp(struct ubcore_vtp *vtp, uint32_t role)
{
	struct ubcore_device *dev = NULL;
	struct ubcore_vtp *new_vtp = NULL;
	struct ubcore_vtp_cfg cfg;
	int ret = 0;

	if (vtp == NULL || vtp->ub_dev == NULL || vtp->ub_dev->ops == NULL ||
	    vtp->ub_dev->ops->destroy_vtp == NULL)
		return -EINVAL;

	dev = vtp->ub_dev;

	if (vtp->role != UBCORE_VTP_DUPLEX)
		return ubcore_unmap_vtp(vtp);

	cfg = vtp->cfg;

	if (role == UBCORE_VTP_INITIATOR) {
		// delete original vtp, create pseudo vtp
		new_vtp = kcalloc(1, sizeof(struct ubcore_vtp), GFP_KERNEL);
		if (new_vtp == NULL)
			return -ENOMEM;

		new_vtp->ub_dev = dev;
		new_vtp->role = UBCORE_VTP_TARGET;
		new_vtp->eid_idx = vtp->eid_idx;
		new_vtp->upi = vtp->upi;
		new_vtp->share_mode = vtp->share_mode;
		ubcore_vtp_map_attr(new_vtp, &vtp->cfg);
		new_vtp->cfg.vtpn = UINT_MAX;
		kref_init(&new_vtp->ref_cnt);

		ubcore_remove_vtp(dev, cfg.trans_mode, vtp);

		ret = ubcore_find_add_vtp(dev, new_vtp->cfg.trans_mode,
					  new_vtp);
		ubcore_vtp_kref_put(new_vtp);
		if (ret != 0) {
			ubcore_log_err_rl(
				"Failed to add new vtp to the vtp table");
			return -1;
		}
	} else {
		vtp->role = UBCORE_VTP_INITIATOR;
	}

	return ret;
}

struct ubcore_vtp *ubcore_find_vtp(struct ubcore_device *dev,
				   enum ubcore_transport_mode mode,
				   union ubcore_eid *local_eid,
				   union ubcore_eid *peer_eid)
{
	struct ubcore_vtp *vtp_entry;

	switch (mode) {
	case UBCORE_TP_RM:
		vtp_entry = ubcore_hash_table_lookup(
			&dev->ht[UBCORE_HT_RM_VTP],
			ubcore_get_vtp_hash(local_eid), local_eid);
		break;
	case UBCORE_TP_RC:
		vtp_entry = ubcore_hash_table_lookup(
			&dev->ht[UBCORE_HT_RC_VTP],
			ubcore_get_rc_vtp_hash(peer_eid), peer_eid);
		break;
	case UBCORE_TP_UM:
		vtp_entry = ubcore_hash_table_lookup(
			&dev->ht[UBCORE_HT_UM_VTP],
			ubcore_get_vtp_hash(local_eid), local_eid);
		break;
	default:
		ubcore_log_err_rl("unknown mode %u", mode);
		vtp_entry = NULL;
	}
	return vtp_entry;
}

struct ubcore_vtp *ubcore_find_get_vtp(struct ubcore_device *dev,
				       enum ubcore_transport_mode mode,
				       union ubcore_eid *local_eid,
				       union ubcore_eid *peer_eid)
{
	struct ubcore_vtp *vtp_entry;

	switch (mode) {
	case UBCORE_TP_RM:
		vtp_entry = ubcore_hash_table_lookup_get(
			&dev->ht[UBCORE_HT_RM_VTP],
			ubcore_get_vtp_hash(local_eid), local_eid);
		break;
	case UBCORE_TP_RC:
		vtp_entry = ubcore_hash_table_lookup_get(
			&dev->ht[UBCORE_HT_RC_VTP],
			ubcore_get_rc_vtp_hash(peer_eid), peer_eid);
		break;
	case UBCORE_TP_UM:
		vtp_entry = ubcore_hash_table_lookup_get(
			&dev->ht[UBCORE_HT_UM_VTP],
			ubcore_get_vtp_hash(local_eid), local_eid);
		break;
	default:
		ubcore_log_err_rl("unknown mode");
		vtp_entry = NULL;
	}
	return vtp_entry;
}

int ubcore_set_vtp_param(struct ubcore_device *dev, struct ubcore_jetty *jetty,
			 struct ubcore_tjetty_cfg *cfg,
			 struct ubcore_vtp_param *vtp_param)
{
	uint32_t eid_index = cfg->eid_index;

	spin_lock(&dev->eid_table.lock);
	if (eid_index >= dev->eid_table.eid_cnt ||
	    IS_ERR_OR_NULL(dev->eid_table.eid_entries) ||
	    dev->eid_table.eid_entries[eid_index].valid == false) {
		spin_unlock(&dev->eid_table.lock);
		ubcore_log_err_rl("Invalid parameter, eid_index: %u, eid_cnt: %u.\n",
			       eid_index, dev->eid_table.eid_cnt);
		return -EINVAL;
	}
	/*
	 * RM/UM VTP for userspace app: get local eid from ucontext
	 * RM/UM VTP for kernel app: how to get local eid ?
	 * RC VTP: get eid from jetty
	 */
	vtp_param->local_eid = dev->eid_table.eid_entries[eid_index].eid;
	spin_unlock(&dev->eid_table.lock);

	vtp_param->trans_mode = cfg->trans_mode;

	if (is_create_rc_shared_tp(cfg->trans_mode, cfg->flag.bs.order_type,
				   cfg->flag.bs.share_tp))
		vtp_param->trans_mode = UBCORE_TP_RM;

	vtp_param->peer_eid = cfg->id.eid;
	if (jetty != NULL)
		vtp_param->local_jetty = jetty->jetty_id.id;
	else
		vtp_param->local_jetty = 0;

	vtp_param->peer_jetty = cfg->id.id;
	vtp_param->eid_index = cfg->eid_index;
	return 0;
}

uint32_t ubcore_get_all_vtp_cnt(struct ubcore_hash_table *ht,
				struct ubcore_device *dev,
				uint32_t target_uvs_id)
{
	struct ubcore_vtp *vtp;
	uint32_t cnt = 0;
	uint32_t i = 0;

	spin_lock(&ht->lock);
	if (ht->head == NULL) {
		spin_unlock(&ht->lock);
		return cnt;
	}

	for (; i < ht->p.size; i++) {
		hlist_for_each_entry(vtp, &ht->head[i], hnode) {
			++cnt;
		}
	}

	spin_unlock(&ht->lock);
	return cnt;
}

static void ubcore_delay_destroy_vtp(struct work_struct *work)
{
	struct ubcore_vtp_work *vtp_work;
	int ret;

	vtp_work = container_of(work, struct ubcore_vtp_work, delay_work.work);
	ubcore_del_vtp_work_list(vtp_work);

	// To handle dev unregistering
	if (!ubcore_check_dev_is_exist(vtp_work->dev->dev_name)) {
		ubcore_log_warn_rl("dev %s not exist\n", vtp_work->dev->dev_name);
		(void)ubcore_free_vtpn(vtp_work->vtpn);
		goto free_work;
	}

	ret = ubcore_send_del_vtp_req(vtp_work->vtpn);

	vtp_work->retry_times++;
	ubcore_log_info_rl("Retry to destroy vtpn:%u, retry_time:%u, ret:%d",
			vtp_work->vtpn->vtpn, vtp_work->retry_times, ret);

	if (ret == 0 || ret == -ENOENT ||
	    ubcore_queue_destroy_vtp_task(vtp_work->dev, vtp_work->vtpn,
					  vtp_work->retry_times) != 0)
		(void)ubcore_free_vtpn(vtp_work->vtpn);

free_work:
	ubcore_put_device(vtp_work->dev);
	kfree(vtp_work);
}

int ubcore_queue_destroy_vtp_task(struct ubcore_device *dev,
				  struct ubcore_vtpn *vtpn,
				  uint32_t retry_times)
{
	struct ubcore_vtp_work *vtp_work;
	uint32_t timeout;
	int ret;

	if (retry_times >= DESTROY_VTP_MAX_RETRY_TIMES)
		return -EINVAL;

	vtp_work = kzalloc(sizeof(struct ubcore_vtp_work), GFP_KERNEL);
	if (vtp_work == NULL)
		return -ENOMEM;

	vtp_work->dev = ubcore_find_device_with_name(
		dev->dev_name); // to prevent dev unregistering
	if (vtp_work->dev == NULL) {
		kfree(vtp_work);
		return -EINVAL;
	}

	vtp_work->vtpn = vtpn;
	vtp_work->type = UBCORE_TASK_DESTROY_VTP;
	vtp_work->retry_times = retry_times;
	INIT_DELAYED_WORK(&vtp_work->delay_work, ubcore_delay_destroy_vtp);

	timeout = (1 << retry_times) * DESTROY_VTP_INI_INTERVAL;

	ubcore_log_info_rl(
		"queue delay work to destroy vtpn:%u, dev:%s, retry_time:%u",
		vtp_work->vtpn->vtpn, dev->dev_name, retry_times);

	ret = ubcore_queue_delayed_work(UBCORE_VTP_TASK_WQ,
					&vtp_work->delay_work,
					msecs_to_jiffies(timeout));
	if (ret != 0) {
		ubcore_log_warn_rl("Fail to queue destroy vtp work");
		ubcore_put_device(vtp_work->dev);
		kfree(vtp_work);
		return ret;
	}

	ubcore_add_vtp_work_list(vtp_work);
	return 0;
}

struct ubcore_vtp **ubcore_get_all_vtp(struct ubcore_hash_table *ht,
				       struct ubcore_device *dev,
				       uint32_t target_uvs_id,
				       uint32_t *dev_vtp_cnt)
{
	struct ubcore_vtp **vtp_entry;
	struct ubcore_vtp *vtp;
	uint32_t i = 0, j = 0;

	*dev_vtp_cnt = ubcore_get_all_vtp_cnt(ht, dev, target_uvs_id);
	if (*dev_vtp_cnt == 0)
		return NULL;

	vtp_entry = kcalloc(
		1, (*dev_vtp_cnt) * (uint32_t)sizeof(struct ubcore_vtp *),
		GFP_KERNEL);
	if (vtp_entry == NULL)
		return NULL;

	spin_lock(&ht->lock);
	if (ht->head == NULL) {
		spin_unlock(&ht->lock);
		kfree(vtp_entry);
		return NULL;
	}

	for (; i < ht->p.size; i++) {
		hlist_for_each_entry(vtp, &ht->head[i], hnode) {
			vtp_entry[j++] = vtp;
		}
	}

	spin_unlock(&ht->lock);
	return vtp_entry;
}
