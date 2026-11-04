# SPDX-License-Identifier: GPL-2.0
#
# Makefile for the Linux kernel UB device drivers.
#
ccflags-y += -I$(src)

ifeq ($(MIRROR_ENABLE), enable)
	ccflags-y += -DMIRROR_ENABLE
endif

ubcore-objs := \
ubcore_perf.o \
ubcore_workqueue.o \
ubcore_main.o \
ubcore_hash_table.o \
ubcore_tp.o \
ubcore_tp_table.o \
ubcore_cgroup.o \
net/ubcore_comm.o \
ubcore_cdev_file.o \
ubcore_connect_adapter.o \
ubcore_log.o \
net/ubcore_cm.o \
net/ubcore_session.o \
ubcore_jetty.o \
ubcore_device.o \
ubcore_uvs_cmd.o \
ubcore_cmd_tlv.o \
ubcore_genl.o \
ubcore_genl_admin.o \
ubcore_vtp.o \
ubcore_msg.o \
ubcore_netlink.o \
ubcore_dp.o \
ubcore_segment.o \
ubcm/ub_mad.o \
ubcm/ub_cm.o \
ubcm/ubmad_datapath.o \
ubcore_umem.o \
ubmgr/ubmgr.o \
ubmgr/ubmgr_ping.o \
ubcore_dmac.o \
ubcore_eid_trie.o \
ubcore_host_trie.o \
ubcore_host_info.o \
ubcore_main_ue_eid.o \
ubcore_h2d/ubcore_h2d_main.o \
ubcore_h2d/ubcore_h2d_comm.o \
ubcore_h2d/ubcore_h2d_agent.o \
ubcore_h2d/ubcore_h2d_write.o \
ubcore_h2d/ubcore_h2d_query.o

obj-$(CONFIG_UB_URMA) += ubcore.o
