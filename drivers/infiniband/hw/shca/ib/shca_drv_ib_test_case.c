// SPDX-License-Identifier: GPL-2.0-only

#ifdef SHCA_SUPPORT_KIB_TEST
#include <linux/slab.h>
#include <linux/debugfs.h>
#include "shca_drv_log.h"
#include "shca_drv_ib_test.h"

enum {
	TEST_FLOW_UD_SND,
	TEST_FLOW_UD_SND_WITH_IMM,
	TEST_FLOW_UC_WRITE_WITH_IMM,
	TEST_FLOW_UC_WRITE,
	TEST_FLOW_UC_SND,
	TEST_FLOW_UC_SND_WITH_IMM,
	TEST_FLOW_RC_SND,
	TEST_FLOW_RC_READ,
	TEST_FLOW_RC_WRITE,
	TEST_FLOW_RC_WRITE_WITH_IMM,
	TEST_FLOW_ATOMIC_CMP_AND_SWAP,
	TEST_FLOW_ATOMIC_FETCH_AND_ADD,
	TEST_FLOW_MAX_CASE,
};

static S8 *g_case_name[TEST_FLOW_MAX_CASE] = {
	"ud_snd",
	"ud_snd_with_imm",
	"uc_wr_with_imm",
	"uc_wr",
	"uc_snd",
	"uc_snd_with_imm",
	"rc_snd",
	"rc_rd",
	"rc_wr",
	"rc_wr_with_imm",
	"atomic_cas",
	"atomic_faa",
};

static void drv_ib_test_common(struct shca_test_case_info *case_info,
								S32 wr_opcode, S32 type, S32 case_type, S32 len)
{
	S32 ret = 0;

	ret = ib_test_init_device(&case_info->ibdev->ib_dev);
	if (ret) {
		LOG_DEV_ERROR(NULL, "init device error  %d\n ", ret);
		goto end;
	}

	ret = ib_test_data_buf(len);
	if (ret) {
		LOG_DEV_ERROR(NULL, "init buf error  %d\n ", ret);
		goto free_rsc;
	}

	ret = ib_test_create_pd();
	if (ret) {
		LOG_DEV_ERROR(NULL, "alloc pd error  %d\n ", ret);
		goto free_data;
	}

	ret = ib_test_create_cq(32);
	if (ret) {
		LOG_DEV_ERROR(NULL, "alloc cq error  %d\n ", ret);
		goto free_data;
	}

	ret = ib_test_create_qp(16, 1, type, 0);
	if (ret) {
		LOG_DEV_ERROR(NULL, "alloc cq error  %d\n ", ret);
		goto free_data;
	}

	ret = ib_test_modify_qp_rst2rts(1);
	if (ret) {
		LOG_DEV_ERROR(NULL, "modify qp error	%d\n ", ret);
		goto free_data;
	}

	if ((type == IB_QPT_UD) ||
		(type == IB_QPT_RESERVED3) ||
		(type == IB_QPT_RESERVED4)) {
		ret = ib_test_create_ah();
		if (ret) {
			LOG_DEV_ERROR(NULL, "alloc ah error  %d\n ", ret);
			goto free_data;
		}
	}

	ret =  ib_test_alloc_map_sge(1, len, 0);
	if (ret) {
		LOG_DEV_ERROR(NULL, "init buf error  %d\n ", ret);
		goto free_data;
	}

	g_get_cqe = 0;
	g_post_wqe = 0;
	g_get_scqe = 0;

	ret = ib_test_sge_post_recv();
	if (ret) {
		LOG_DEV_ERROR(NULL, "post recv qp error  %d\n ", ret);
		goto free_sge;
	}

	ret = (S32)ib_test_char_write(case_type, 0, wr_opcode);
	if (ret) {
		LOG_DEV_ERROR(NULL, "post send qp error  %d\n ", ret);
		goto free_sge;
	}

	wait_for_completion(&case_info->free);

free_sge:
	ib_test_free_map_sge();
free_data:
	ib_test_free_data_buf();
free_rsc:
	ib_test_remove_device(&case_info->ibdev->ib_dev, NULL);

end:
	case_info->in_test = 0;
}

void drv_ib_ud_snd(struct shca_test_case_info *case_info)
{
	drv_ib_test_common(case_info, IB_WR_SEND, IB_QPT_UD, 0, 4096);
	LOG_DEV_DEBUG(NULL, "ud send okkk\n");
}

void drv_ib_ud_snd_with_imm(struct shca_test_case_info *case_info)
{
	drv_ib_test_common(case_info, IB_WR_SEND_WITH_IMM, IB_QPT_UD, 4, 4096);
	LOG_DEV_DEBUG(NULL, "ud send imm okkk\n");
}

void drv_ib_uc_wr_with_imm(struct shca_test_case_info *case_info)
{
	drv_ib_test_common(case_info, IB_WR_RDMA_WRITE_WITH_IMM, IB_QPT_UC, 4, 4096);
	LOG_DEV_DEBUG(NULL, "uc write imm okkk\n");
}

void drv_ib_uc_wr(struct shca_test_case_info *case_info)
{
	drv_ib_test_common(case_info, IB_WR_RDMA_WRITE, IB_QPT_UC, 1, 4096);
	LOG_DEV_DEBUG(NULL, "uc write okkk\n");
}

void drv_ib_uc_snd(struct shca_test_case_info *case_info)
{
	drv_ib_test_common(case_info, IB_WR_SEND, IB_QPT_UC, 0, 4096);
	LOG_DEV_DEBUG(NULL, "uc send okkk\n");
}

void drv_ib_uc_snd_with_imm(struct shca_test_case_info *case_info)
{
	drv_ib_test_common(case_info, IB_WR_SEND_WITH_IMM, IB_QPT_UC, 4, 4096);
	LOG_DEV_DEBUG(NULL, "uc send imm okkk\n");
}

void drv_ib_rc_snd(struct shca_test_case_info *case_info)
{
	drv_ib_test_common(case_info, IB_WR_SEND, IB_QPT_RC, 0, 4096);
	LOG_DEV_DEBUG(NULL, "rc send okkk\n");
}

void drv_ib_rc_rd(struct shca_test_case_info *case_info)
{
	drv_ib_test_common(case_info, IB_WR_RDMA_READ, IB_QPT_RC, 1, 4096);
	LOG_DEV_DEBUG(NULL, "rc rdma read okkk\n");
}

void drv_ib_rc_wr(struct shca_test_case_info *case_info)
{
	drv_ib_test_common(case_info, IB_WR_RDMA_WRITE, IB_QPT_RC, 1, 4096);
	LOG_DEV_DEBUG(NULL, "rc rdma write okkk\n");
}

void drv_ib_rc_wr_with_imm(struct shca_test_case_info *case_info)
{
	drv_ib_test_common(case_info, IB_WR_RDMA_WRITE_WITH_IMM, IB_QPT_RC, 4, 4096);
	LOG_DEV_DEBUG(NULL, "rc send imm okkk\n");
}

void drv_ib_atomic_cas(struct shca_test_case_info *case_info)
{

}

void drv_ib_atomic_faa(struct shca_test_case_info *case_info)
{

}

static test_func case_group_func[TEST_FLOW_MAX_CASE] = {
	drv_ib_ud_snd,
	drv_ib_ud_snd_with_imm,
	drv_ib_uc_wr_with_imm,
	drv_ib_uc_wr,
	drv_ib_uc_snd,
	drv_ib_uc_snd_with_imm,
	drv_ib_rc_snd,
	drv_ib_rc_rd,
	drv_ib_rc_wr,
	drv_ib_rc_wr_with_imm,
	drv_ib_atomic_cas,
	drv_ib_atomic_faa,
};

struct shca_test_case_info *shca_drv_ib_in_test_case_get(
									struct shca_test_case_info *base)
{
	S32 i = 0;
	struct shca_test_case_info *tmp = NULL;

	for (; i < TEST_FLOW_MAX_CASE; i++) {
		tmp = base + i;
		if (tmp->in_test)
			break;
	}

	if (i == TEST_FLOW_MAX_CASE) {
		tmp = NULL;
		LOG_DEV_DEBUG(NULL, "have no case in test\n");
	}

	return tmp;
}

struct file *debugfs;

STATIC ssize_t drv_ib_test_case_handle(struct file *filp,
									S8 __user *buf,
									size_t count, loff_t *pos)
{
	ssize_t ret = 0;
	S8 out_buf[32];
	struct shca_test_case_info *tmp;
	struct shca_test_case_info *test_case;

	if (*pos != 0) {
		ret = 0;
		goto end;
	}
	debugfs = filp;

	test_case = filp->private_data;

	tmp = shca_drv_ib_in_test_case_get(test_case->ibdev->test_priv);
	if (tmp) {
		LOG_DEV_WARN(NULL, "has test case in running, retry later Idx %d\n", tmp->index);
		goto end;
	}

	if (test_case->ibdev && test_case->index < TEST_FLOW_MAX_CASE) {
		test_case->in_test = 1;
		case_group_func[test_case->index](test_case);
	}

	ret = simple_read_from_buffer(buf, count, pos, out_buf, ret);
	if (ret != 0)
		LOG_DEV_WARN(NULL, "simple read error %zu\n", ret);

end:
	return ret;
}

STATIC const struct file_operations test_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.read	= drv_ib_test_case_handle,
};

S32 shca_drv_ib_test_init(struct shca_ib_dev *ibdev)
{
	S32 i = 0;
	S32 ret = 0;
	struct shca_test_case_info *test_case = NULL;
	struct dentry *case_file[TEST_FLOW_MAX_CASE];

	ibdev->test_priv = kzalloc(sizeof(*ibdev->test_priv) * TEST_FLOW_MAX_CASE,
					GFP_KERNEL);
	if (!ibdev->test_priv) {
		LOG_DEV_ERROR(NULL, "test priv case malloc error sz %lu, nfile %d\n",
				sizeof(*ibdev->test_priv), TEST_FLOW_MAX_CASE);
		ret = -ENOMEM;
		goto end;
	}

	memset(case_file, 0, sizeof(case_file));

	ibdev->test_dbgfs = shca_debugfs_create_dir("test_case", shca_drv_debugfs_get_dev_root(ibdev->core_dev));
	if (IS_ERR_OR_NULL(ibdev->test_dbgfs))
		LOG_DEV_ERROR(NULL, "test dbgfs create error.");

	for (i = 0; i < TEST_FLOW_MAX_CASE; i++) {
		test_case = &ibdev->test_priv[i];
		test_case->index = i;
		test_case->ibdev = ibdev;

		init_completion(&test_case->free);

		if (IS_ERR_OR_NULL(ibdev->test_dbgfs))
			goto end;
		case_file[i] = shca_debugfs_create_file(g_case_name[i], 0400,
								ibdev->test_dbgfs,
								&ibdev->test_priv[i], &test_fops);
		if (IS_ERR_OR_NULL(case_file[i])) {
			LOG_DEV_ERROR(NULL, "dbgfs file create error %s\n", g_case_name[i]);
			goto destroy;
		}
	}

end:
	return ret;
destroy:
	for (i -= 1; i >= 0; i--)
		debugfs_remove(case_file[i]);

	kfree(ibdev->test_priv);
	goto end;
}

void shca_drv_ib_test_uninit(struct shca_ib_dev *ibdev)
{
	kfree(ibdev->test_priv);

	debugfs_remove_recursive(ibdev->test_dbgfs);
}
#endif
