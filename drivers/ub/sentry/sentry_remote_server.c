// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025. All rights reserved.
 *
 * Description: Server module, used for reporting panic or reboot msg to the
 *              userspace and forward ack msg to the client
 * Author: sxt1001
 * Create: 2025-03-18
 */

#include <acpi/button.h>
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/mm.h>
#include <linux/kthread.h>
#include <linux/ratelimit.h>
#include <linux/sched.h>
#include <linux/delay.h>
#include <linux/workqueue.h>
#include <linux/kallsyms.h>
#include <linux/string.h>

#include "smh_message.h"
#include "sentry_remote_reporter.h"
#include "sentry_report_comm.h"

#undef pr_fmt
#define pr_fmt(fmt) "[sentry][remote server]: " fmt

#define RECV_THREAD_MILLISECONDS 10
#define URMA_ACK_RETRY_NUM     10

struct sentry_remote_context sentry_remote_ctx;
DEFINE_SPINLOCK(sentry_buf_lock);

static DEFINE_MUTEX(sentry_msg_info_mutex);

/**
 * send_msg_to_userspace_and_ack - Send message to userspace and wait for acknowledgment
 * @msg: Message to send
 * @comm_type: Communication type (URMA or UVB)
 * @random_id: Random identifier for message tracking
 * @ack_type: Type of acknowledgment expected
 *
 * Return: 0 on success, negative error code on failure
 *
 * This function sends a message to userspace, waits for acknowledgment, and
 * sends acknowledgment back to the remote node.
 */
int send_msg_to_userspace_and_ack(struct sentry_msg_helper_msg *msg,
				  enum SENTRY_REMOTE_COMM_TYPE comm_type,
				  uint32_t random_id, enum sentry_msg_helper_msg_type ack_type)
{
	int ret;
	/*
	 * Round up so any positive timeout_time runs at least one send/ack
	 * round. Integer division rounds down: for timeout_time in [1,999]
	 * (< MILLISECONDS_OF_EACH_MDELAY == 1000) times was 0, so the
	 * "for (i = 0; i < times; i++)" body never ran and the remote
	 * panic/reboot event was never forwarded to userspace. timeout_time
	 * comes from the peer's binary_msg->timeout_ms, which a peer can
	 * configure to any value in [0, MAX_TIMEOUT] (only the upper bound is
	 * checked). timeout_time == 0 still gives 0 rounds.
	 */
	int times = (msg->timeout_time + MILLISECONDS_OF_EACH_MDELAY - 1) /
		    MILLISECONDS_OF_EACH_MDELAY;
	int i, j, urma_ack_success_num = 0;
	int sleep_time;
	union ubcore_eid dst_ubcore_eid;

	if (str_to_eid(msg->helper_msg_info.remote_info.eid, &dst_ubcore_eid) < 0) {
		pr_err("%s: invalid dst eid [%s]\n",
				__func__, msg->helper_msg_info.remote_info.eid);
		return -EINVAL;
	}

	/* Wait for acknowledgment from userspace */
	for (i = 0; i < times; i++) {
		uint64_t cur_time = ktime_get_ns();

		ret = smh_message_send(msg, true);
		if (ret == -EINVAL) {
			pr_err("%s: Failed to send remote msg to userspace, ret is %d\n",
				__func__, ret);
			return ret;
		}

		if (ret && (ret == -ENOMEM || ret == -EAGAIN)) {
			pr_err("%s: Failed to send remote msg to userspace for the %d-th time, ret is %d\n",
				__func__, i, ret);
			/*
			 * smh_message_send may fail transiently.
			 * Retry after a delay instead of aborting.
			 */
			msleep_interruptible(MILLISECONDS_OF_EACH_MDELAY);
			continue;
		}

		ret = smh_message_get_ack(msg);
		if (!ret) {
			sleep_time = MILLISECONDS_OF_EACH_MDELAY -
					(int)((ktime_get_ns() - cur_time) / NSEC_PER_MSEC);
			if (sleep_time > 0)
				msleep_interruptible(sleep_time);
			continue;
		}

		/* Get acknowledgment success, send acknowledgment message */
		struct sentry_binary_msg binary_ack = {0};

		binary_ack.type = ack_type;
		binary_ack.cna = msg->helper_msg_info.remote_info.cna;
		binary_ack.eid = dst_ubcore_eid;
		binary_ack.res = msg->res;

		if (comm_type == COMM_TYPE_URMA) {
			pr_info("Start to send urma ack msg to %s\n",
					msg->helper_msg_info.remote_info.eid);
			/* Retry URMA acknowledgment sending */
			for (j = 0; j < URMA_ACK_RETRY_NUM; j++) {
				ret = urma_send(&binary_ack,
						msg->helper_msg_info.remote_info.eid, -1);
				if (ret == COMM_PARM_NOT_SET || ret == -ENODEV) {
					pr_err("%s: urma_send ack failed, ret is %d, skip sending ack msg\n",
						__func__, ret);
					break;
				}
				if (ret == URMA_ACK_SUCCESS)
					urma_ack_success_num++;
				msleep_interruptible(MILLISECONDS_OF_EACH_MDELAY);
			}
		} else {
			pr_info("Start to send uvb ack msg to %u\n",
					msg->helper_msg_info.remote_info.cna);
			/* UVB is a reliable protocol, no need to resend */
			ret = uvb_send(&binary_ack,
				msg->helper_msg_info.remote_info.cna, false);
		}

		if ((comm_type == COMM_TYPE_URMA && urma_ack_success_num == 0)
			|| (comm_type == COMM_TYPE_UVB && ret <= 0)) {
			pr_warn("Failed to send %s ack message to client (cna:%u, eid:%s)\n",
				comm_type == COMM_TYPE_URMA ? "urma" : "uvb",
				msg->helper_msg_info.remote_info.cna,
				msg->helper_msg_info.remote_info.eid);
			return -EFAULT;
		}
		pr_info("send %s ack message to client (cna:%u, eid:%s) success\n",
			comm_type == COMM_TYPE_URMA ? "urma" : "uvb",
			msg->helper_msg_info.remote_info.cna,
			msg->helper_msg_info.remote_info.eid);
		return 0;
	}

	return -ETIMEDOUT;
}

/**
 * get_ack_type - Get acknowledgment type for given event type
 * @event_type: Event type to get acknowledgment for
 *
 * Return: Corresponding acknowledgment type
 */
enum sentry_msg_helper_msg_type get_ack_type(enum sentry_msg_helper_msg_type event_type)
{
	enum sentry_msg_helper_msg_type ack_type;

	switch (event_type) {
	case SMH_MESSAGE_PANIC:
		ack_type = SMH_MESSAGE_PANIC_ACK;
		break;
	case SMH_MESSAGE_KERNEL_REBOOT:
		ack_type = SMH_MESSAGE_KERNEL_REBOOT_ACK;
		break;
	default:
		pr_warn("Invalid event type!\n");
		ack_type = SMH_MESSAGE_UNKNOWN;
	}

	return ack_type;
}

/**
 * process_remote_event_msg - Process remote event message via workqueue
 * @work: Pointer to work_struct embedded in child_thread_process_data
 *
 * This work handler processes incoming remote event messages, sends them to
 * userspace, waits for acknowledgment, and sends acknowledgment back to the
 * remote node. After processing, it clears the work_pending flag and frees
 * the allocated data.
 */
static void process_remote_event_msg(struct work_struct *work)
{
	int ret = 0;

	enum sentry_msg_helper_msg_type ack_type;
	struct child_thread_process_data *child_data =
		container_of(work, struct child_thread_process_data, work);

	ack_type = get_ack_type(child_data->msg->type);
	if (ack_type == SMH_MESSAGE_UNKNOWN) {
		pr_err("%s: get unknown msg type, msg from %s\n",
			__func__, child_data->msg->helper_msg_info.remote_info.eid);
		goto cleanup;
	}

	ret = send_msg_to_userspace_and_ack(child_data->msg, child_data->comm_type,
					child_data->random_id, ack_type);

cleanup:
	/*
	 * Clear work_pending so that future messages with a new random_id
	 * from this node can be queued again. This must be done under the
	 * mutex to maintain consistency with node_msg_info state.
	 */
	mutex_lock(&sentry_msg_info_mutex);
	sentry_remote_ctx.node_msg_info[child_data->node_idx].work_pending = false;
	mutex_unlock(&sentry_msg_info_mutex);

	kfree(child_data->msg);
	kfree(child_data);
}

/**
 * write_ack_msg_buf - Write acknowledgment message to shared buffer
 * @msg: Acknowledgment message
 * @comm_type: Communication type (URMA or UVB)
 *
 * This function writes an acknowledgment message to a shared buffer for
 * inter-process communication, ensuring thread-safe access.
 */
void write_ack_msg_buf(const struct sentry_msg_helper_msg *msg,
		       enum SENTRY_REMOTE_COMM_TYPE comm_type)
{
	if (atomic_inc_return(&sentry_remote_ctx.remote_event_ack_received) == 1) {
		pr_info("Receive ack message from %s: [%d_%u_%s_%lu]. Start to update buf\n",
			comm_type == COMM_TYPE_URMA ? "URMA" : "UVB",
			msg->type,
			msg->helper_msg_info.remote_info.cna,
			msg->helper_msg_info.remote_info.eid,
			msg->res);

		spin_lock(&sentry_buf_lock);
		memcpy(&sentry_remote_ctx.remote_event_ack_msg_buf, msg,
		       sizeof(sentry_remote_ctx.remote_event_ack_msg_buf));
		spin_unlock(&sentry_buf_lock);
		atomic_set(&sentry_remote_ctx.remote_event_ack_done, 1);
	}
}

/**
 * convert_binary_to_smh_msg - Convert a raw binary message to an SMH helper message
 * @binary_msg: Pointer to the incoming binary message structure
 * @smh_msg: Pointer to the output SMH helper message structure to fill
 * @random_id: Pointer to store extracted random ID for certain message types
 *
 * Return: 0 on success, negative error code on failure:
 *         -EINVAL if any input pointer is NULL or message type is unsupported or msg
 *         data is invalid (eg. timeout is not within a limited range).
 */
int convert_binary_to_smh_msg(const struct sentry_binary_msg *binary_msg,
			 struct sentry_msg_helper_msg *smh_msg,
			 uint32_t *random_id)
{
	if (!binary_msg || !smh_msg || !random_id)
		return -EINVAL;

	smh_msg->type = binary_msg->type;
	smh_msg->helper_msg_info.remote_info.cna = binary_msg->cna;

	int ret = ubcore_eid_to_str_full(&binary_msg->eid,
			smh_msg->helper_msg_info.remote_info.eid,
			EID_MAX_LEN);
	if (ret) {
		pr_err("%s: covert ubcore eid to string failed\n", __func__);
		return -EINVAL;
	}

	switch (binary_msg->type) {
	case SMH_MESSAGE_PANIC:
	case SMH_MESSAGE_KERNEL_REBOOT:
		if (binary_msg->timeout_ms > MAX_TIMEOUT) {
			pr_err("%s: timeout_ms %u out of range [0, %u]\n",
			       __func__, binary_msg->timeout_ms, MAX_TIMEOUT);
			return -EINVAL;
		}
		smh_msg->timeout_time = binary_msg->timeout_ms;
		*random_id = binary_msg->random_id;
		break;
	case SMH_MESSAGE_PANIC_ACK:
	case SMH_MESSAGE_KERNEL_REBOOT_ACK:
		smh_msg->res = binary_msg->res;
		break;
	default:
		pr_err("%s: invalid msg type\n", __func__);
		return -EINVAL;
	}
	return 0;
}


/**
 * create_kworker_to_process_msg - Schedule work to process incoming message
 * @event_msg: Raw event message string
 * @comm_type: Communication type (URMA or UVB)
 *
 * Return: 0 on success, negative error code on failure
 *
 * This function schedules a work item on the sentry-specific workqueue to
 * process incoming remote messages. Duplicate messages from the same node
 * with the same random_id are skipped — if a work item is already pending
 * or executing for a given node's current random_id, the redundant message
 * is discarded. This prevents accumulation of duplicate work items when the
 * client retries messages while waiting for acknowledgment.
 */
int create_kworker_to_process_msg(const struct sentry_binary_msg *event_msg,
				  enum SENTRY_REMOTE_COMM_TYPE comm_type)
{
	int ret;
	struct sentry_msg_helper_msg msg = {0};
	uint32_t random_id;
	struct child_thread_process_data *child_data;
	int i, node_idx = -1, die_idx = -1;
	union ubcore_eid dst_eid;

	/*
	 * Fast-path drop: once sentry_remote_server_cleanup() has torn the
	 * workqueue down there is nothing to queue against. This is only an
	 * optimization — it is a racy read of the global pointer, so passing
	 * it does not prove the workqueue is still valid by the time
	 * queue_work() runs. The authoritative protection is the mutex-guarded
	 * snapshot at the queue_work() site below, which is what actually
	 * prevents queue_work(NULL, ...) and use-after-free on a destroyed
	 * workqueue when an in-flight cis callback (dispatched outside its RCU
	 * read-side lock) reaches here after unregister returned.
	 */
	if (!sentry_remote_ctx.sentry_msg_wq) {
		pr_warn("%s: sentry_msg_wq is null, dropping %s message\n",
			__func__, comm_type == COMM_TYPE_URMA ? "urma" : "uvb");
		return -ENODEV;
	}

	ret = convert_binary_to_smh_msg(event_msg, &msg, &random_id);
	if (ret) {
		pr_err("%s: convert %s binary data: to smh msg failed\n",
		       __func__, comm_type == COMM_TYPE_URMA ? "urma" : "uvb");
		return -EINVAL;
	}

	if (msg.type != SMH_MESSAGE_PANIC && msg.type != SMH_MESSAGE_KERNEL_REBOOT) {
		/* Write acknowledgment message to shared memory */
		write_ack_msg_buf(&msg, comm_type);
		return 0;
	}

	/* Resolve node index for dedup check */
	if (str_to_eid(msg.helper_msg_info.remote_info.eid, &dst_eid) < 0) {
		pr_err("%s: invalid dst eid [%s] for dedup lookup\n",
		       __func__, msg.helper_msg_info.remote_info.eid);
		return -EINVAL;
	}

	if (comm_type == COMM_TYPE_URMA) {
		match_index_by_remote_ub_eid(dst_eid, &node_idx, &die_idx);
	} else if (comm_type == COMM_TYPE_UVB) {
		for (i = 0; i < g_server_cna_valid_num; i++) {
			if (msg.helper_msg_info.remote_info.cna == g_server_cna_array[i]) {
				node_idx = i;
				break;
			}
		}
	}
	if (node_idx < 0) {
		pr_err("Invalid cna: %u or eid: %s of msg, stop to send to userspace\n",
		       msg.helper_msg_info.remote_info.cna,
		       msg.helper_msg_info.remote_info.eid);
		return -EINVAL;
	}

	/*
	 * Dedup check: if a work item with the same random_id is already
	 * pending or executing for this node, skip creating a new one.
	 * The existing work will process the message; the client is just
	 * retrying because it hasn't received the ack yet.
	 */
	mutex_lock(&sentry_msg_info_mutex);
	if (sentry_remote_ctx.node_msg_info[node_idx].random_id == random_id &&
	    sentry_remote_ctx.node_msg_info[node_idx].work_pending) {
		pr_info("%s: duplicate msg from eid:%s, skip\n",
			__func__, msg.helper_msg_info.remote_info.eid);
		mutex_unlock(&sentry_msg_info_mutex);
		return 0;
	}

	/*
	 * Mark work_pending before queueing so that the dedup check sees it
	 * immediately. If queue_work fails, roll back the flag.
	 */
	sentry_remote_ctx.node_msg_info[node_idx].work_pending = true;

	if (sentry_remote_ctx.node_msg_info[node_idx].random_id != random_id) {
		pr_info("Get new message from cna: %u, eid: %s\n",
			msg.helper_msg_info.remote_info.cna,
			msg.helper_msg_info.remote_info.eid);
		sentry_remote_ctx.node_msg_info[node_idx].start_send_time = ktime_get_ns();
		sentry_remote_ctx.node_msg_info[node_idx].msgid = smh_get_new_msg_id();
		sentry_remote_ctx.node_msg_info[node_idx].random_id = random_id;
	}
	msg.start_send_time = sentry_remote_ctx.node_msg_info[node_idx].start_send_time;
	msg.msgid = sentry_remote_ctx.node_msg_info[node_idx].msgid;

	if (check_msg_is_timeout(&msg)) {
		/*
		 * msg timeout, userspace app read msg must failed,
		 * so there's no need to send it out
		 */
		sentry_remote_ctx.node_msg_info[node_idx].work_pending = false;
		mutex_unlock(&sentry_msg_info_mutex);
		pr_warn("%s: %llu is timeout (from %s) and will no longer be sent to the userspace\n",
				__func__, msg.msgid, msg.helper_msg_info.remote_info.eid);
		return -ETIMEDOUT;
	}

	child_data = kzalloc(sizeof(*child_data), GFP_KERNEL);
	if (!child_data) {
		sentry_remote_ctx.node_msg_info[node_idx].work_pending = false;
		mutex_unlock(&sentry_msg_info_mutex);
		pr_err("Failed to allocate memory for child_data\n");
		return -ENOMEM;
	}

	child_data->msg = kzalloc(sizeof(*child_data->msg), GFP_KERNEL);
	if (!child_data->msg) {
		sentry_remote_ctx.node_msg_info[node_idx].work_pending = false;
		mutex_unlock(&sentry_msg_info_mutex);
		kfree(child_data);
		pr_err("Failed to allocate memory for child_data->msg\n");
		return -ENOMEM;
	}

	/* Update child data */
	memcpy(child_data->msg, &msg, sizeof(*child_data->msg));
	child_data->random_id = random_id;
	child_data->comm_type = comm_type;
	child_data->node_idx = node_idx;
	INIT_WORK(&child_data->work, process_remote_event_msg);

	/*
	 * Snapshot sentry_msg_wq under sentry_msg_info_mutex and queue against
	 * the snapshot. sentry_remote_server_cleanup() clears sentry_msg_wq to
	 * NULL (and only afterward destroys the workqueue) under this same
	 * mutex, so while we hold it the pointer cannot be torn down beneath
	 * us. This closes the window between the entry NULL check above and
	 * this queue_work() call — which previously re-read the global pointer
	 * and could observe NULL (or freed memory) when an in-flight cis
	 * callback was delayed past destroy_workqueue() by mutex contention or
	 * scheduling. An in-flight callback now either queues cleanly against a
	 * still-valid workqueue or drops here; it never reaches
	 * queue_work(NULL, ...) nor a use-after-free.
	 */
	if (!sentry_remote_ctx.sentry_msg_wq) {
		sentry_remote_ctx.node_msg_info[node_idx].work_pending = false;
		mutex_unlock(&sentry_msg_info_mutex);
		kfree(child_data->msg);
		kfree(child_data);
		pr_warn("%s: sentry_msg_wq torn down, dropping %s message\n",
			__func__, comm_type == COMM_TYPE_URMA ? "urma" : "uvb");
		return -ENODEV;
	}

	if (!queue_work(sentry_remote_ctx.sentry_msg_wq, &child_data->work)) {
		sentry_remote_ctx.node_msg_info[node_idx].work_pending = false;
		mutex_unlock(&sentry_msg_info_mutex);
		kfree(child_data->msg);
		kfree(child_data);
		pr_err("Failed to queue work to process msg from %s\n",
			msg.helper_msg_info.remote_info.eid);
		return -EBUSY;
	}
	mutex_unlock(&sentry_msg_info_mutex);
	return 0;
}

/**
 * process_urma_data - Process URMA data in kernel thread
 * @data: Thread data (unused)
 *
 * Return: 0.
 *
 * This function runs in a kernel thread to receive and process URMA messages,
 * scheduling work items for message processing.
 */
static int process_urma_data(void *data)
{
	int ret = 0;
	int recv_msg_nodes = 0;
	struct sentry_binary_msg *binary_msg_array = NULL;
	int i;

	/*
	 * This kthread is torn down via kthread_stop() in
	 * sentry_remote_server_cleanup(), which dereferences the stored
	 * urma_receiver_thread pointer. A kthread that returns on its own frees
	 * its task_struct, leaving that pointer dangling; kthread_stop() on the
	 * freed task is a use-after-free and can hang forever in
	 * wait_for_completion(&kthread->exited). The thread must therefore never
	 * bail out on a transient error -- it stays alive until kthread_stop() is
	 * requested, i.e. until kthread_should_stop() becomes true.
	 */

	/* Allocate the receive buffer once, retrying under memory pressure. */
	while (!kthread_should_stop()) {
		binary_msg_array = kmalloc_array(MAX_NODE_NUM * MAX_DIE_NUM,
				sizeof(struct sentry_binary_msg), GFP_KERNEL);
		if (binary_msg_array)
			break;
		/*
		 * The buffer allocation can persistently fail under memory
		 * pressure. Rate-limit the log so a stuck allocation stays
		 * observable without flooding: the loop sleeps only
		 * RECV_THREAD_MILLISECONDS (10 ms) between attempts (~100 Hz).
		 */
		pr_err_ratelimited("urma recv buffer kmalloc_array failed, retrying\n");
		msleep_interruptible(RECV_THREAD_MILLISECONDS);
	}

	while (!kthread_should_stop()) {
		/* Listen for URMA messages */
		recv_msg_nodes = urma_recv(binary_msg_array, MAX_NODE_NUM * MAX_DIE_NUM);
		if (recv_msg_nodes <= 0) {
			/*
			 * Prevent processes from entering the D state if reboot event
			 * occurs on the current node
			 */
			msleep_interruptible(RECV_THREAD_MILLISECONDS);
			continue;
		}

		pr_info("urma messages are received, the number of nodes that are successfully received is %d\n",
			recv_msg_nodes);

		for (i = 0; i < recv_msg_nodes; i++) {
			ret = create_kworker_to_process_msg(&binary_msg_array[i], COMM_TYPE_URMA);
			if (ret == -ENOMEM) {
				/*
				 * Transient allocation failure for a single message: the
				 * client retries on its own timeout. Drop the rest of this
				 * batch and keep polling rather than killing the thread.
				 */
				pr_err_ratelimited("create_kworker_to_process_msg OOM, drop batch\n");
				break;
			}
		}

		/*
		 * Prevent processes from entering the D state if reboot event
		 * occurs on the current node
		 */
		msleep_interruptible(RECV_THREAD_MILLISECONDS);
	}

	kfree(binary_msg_array);
	pr_info("Urma receiver thread stopped!\n");
	return 0;
}

/**
 * cis_ubios_remote_msg_cb - UVB remote message callback
 * @cis_msg: CIS message from UVB
 *
 * Return: 0 on success, negative error code on failure
 *
 * This function serves as the callback for UVB remote messages,
 * processing incoming messages through the appropriate mechanism.
 */
int cis_ubios_remote_msg_cb(struct cis_message *cis_msg)
{
	int ret;
	struct sentry_binary_msg event_msg;

	if (!cis_msg || !cis_msg->input) {
		pr_err("%s: invalid param, cis_msg or input is null\n", __func__);
		return -EINVAL;
	}

	if (cis_msg->input_size != sizeof(struct sentry_binary_msg)) {
		pr_err("%s: invalid input size: %d, expect %lu\n",
			__func__, cis_msg->input_size, sizeof(struct sentry_binary_msg));
		return -EINVAL;
	}

	memcpy(&event_msg, cis_msg->input, sizeof(struct sentry_binary_msg));
	pr_info("uvb get msg: type=%u cna=%u\n", event_msg.type, event_msg.cna);
	ret = create_kworker_to_process_msg(&event_msg, COMM_TYPE_UVB);
	return ret;
}

/**
 * sentry_panic_reporter_init - Initialize sentry panic reporter module
 *
 * Return: 0 on success, negative error code on failure
 */
int sentry_panic_reporter_init(void)
{
	int i;

	atomic_set(&sentry_remote_ctx.remote_event_ack_received, 0);
	atomic_set(&sentry_remote_ctx.remote_event_ack_done, 0);

	for (i = 0; i < MAX_NODE_NUM; i++) {
		sentry_remote_ctx.node_msg_info[i].work_pending = false;
		sentry_remote_ctx.node_msg_info[i].random_id = 0;
	}

	/*
	 * Create a dedicated unbound workqueue for sentry message processing.
	 * WQ_UNBOUND allows work to run on any CPU (not pinned to the
	 * submitting CPU), which is appropriate for long-running work items.
	 * max_active = MAX_NODE_NUM limits concurrency to at most one work
	 * per node, matching the dedup guarantee.
	 */
	sentry_remote_ctx.sentry_msg_wq = alloc_workqueue("sentry_msg",
			WQ_UNBOUND, MAX_NODE_NUM);
	if (!sentry_remote_ctx.sentry_msg_wq) {
		pr_err("Failed to create sentry message workqueue\n");
		return -ENOMEM;
	}

	sentry_remote_ctx.urma_receiver_thread = kthread_run(process_urma_data, NULL, "sentry_urma_kthread");
	if (IS_ERR(sentry_remote_ctx.urma_receiver_thread)) {
		pr_err("Failed to create kernel urma receiver thread.\n");
		destroy_workqueue(sentry_remote_ctx.sentry_msg_wq);
		sentry_remote_ctx.sentry_msg_wq = NULL;
		return PTR_ERR(sentry_remote_ctx.urma_receiver_thread);
	}

	pr_info("Create kernel urma receiver thread success.\n");
	return 0;
}

/**
 * sentry_remote_server_cleanup - Cleanup sentry remote server sources
 *
 * This function unregisters the UVB CIS callback first (so no new messages
 * arrive via cis_ubios_remote_msg_cb), then stops the URMA receiver thread
 * (so no new messages arrive via the URMA polling loop), and finally drains
 * and destroys the sentry workqueue. Each of these sources can enqueue work
 * items onto sentry_msg_wq, so all of them must be shut down before the
 * workqueue is freed to prevent queue_work(NULL, ...) NULL dereferences.
 *
 * The cis framework dispatches its callback outside the RCU read-side lock,
 * so unregister_local_cis_func()'s synchronize_rcu() does not wait for an
 * already-running callback. Such an in-flight callback can therefore still
 * be inside create_kworker_to_process_msg() when this function reaches the
 * workqueue teardown. To make the teardown safe against that in-flight path,
 * sentry_msg_wq is cleared to NULL under sentry_msg_info_mutex (the same lock
 * create_kworker_to_process_msg() snapshots the pointer under and holds
 * across queue_work()) before destroy_workqueue() is called.
 */
void sentry_remote_server_cleanup(void)
{
	int i;
	struct workqueue_struct *wq;

	/*
	 * Unregister the UVB CIS callback first so no new messages arrive via
	 * cis_ubios_remote_msg_cb. unregister_local_cis_func() uses
	 * list_del_rcu + synchronize_rcu(), so after it returns no new
	 * callbacks will fire. This must happen before the workqueue is
	 * destroyed: the callback path enqueues work via
	 * create_kworker_to_process_msg -> queue_work(sentry_msg_wq, ...),
	 * and queue_work on a NULL wq is a NULL pointer dereference.
	 */
	if (sentry_remote_ctx.is_uvb_cis_func_registered) {
		unregister_local_cis_func(UBIOS_CALL_ID_PANIC_CALL, UBIOS_USER_ID_UB_DEVICE);
		sentry_remote_ctx.is_uvb_cis_func_registered = false;
		pr_info("UVB CIS function unregistered\n");
	}

	/* Stop URMA receiver first so no new work items are queued */
	if (sentry_remote_ctx.urma_receiver_thread) {
		kthread_stop(sentry_remote_ctx.urma_receiver_thread);
		sentry_remote_ctx.urma_receiver_thread = NULL;
		pr_info("Kernel urma receiver thread stopped\n");
	}

	/*
	 * Clear sentry_msg_wq under sentry_msg_info_mutex before destroying
	 * the workqueue. create_kworker_to_process_msg() snapshots the pointer
	 * under the same mutex and holds it across queue_work(), so by the time
	 * we acquire the mutex here any in-flight cis callback that already
	 * passed its entry check has finished queueing (its work is now pending
	 * and will be drained by destroy_workqueue below), and any callback that
	 * arrives later observes NULL and drops. destroy_workqueue is called
	 * after the mutex is released so it cannot deadlock against the work
	 * handler process_remote_event_msg, which also takes this mutex.
	 */
	mutex_lock(&sentry_msg_info_mutex);
	wq = sentry_remote_ctx.sentry_msg_wq;
	sentry_remote_ctx.sentry_msg_wq = NULL;
	mutex_unlock(&sentry_msg_info_mutex);
	if (wq) {
		destroy_workqueue(wq);
		pr_info("Sentry message workqueue destroyed\n");
	}

	/* Reset node_msg_info state for potential module re-loading */
	for (i = 0; i < MAX_NODE_NUM; i++) {
		sentry_remote_ctx.node_msg_info[i].work_pending = false;
		sentry_remote_ctx.node_msg_info[i].random_id = 0;
		sentry_remote_ctx.node_msg_info[i].start_send_time = 0;
		sentry_remote_ctx.node_msg_info[i].msgid = 0;
	}
}
