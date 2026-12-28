/* alloc_device has param ib_dev */
#define HAVE_ALLOC_DEVICE_HAS_PARAM_IBDEV 1

/* amd_iommu_get_num_iommus is available in amd-iommu.h */
#define HAVE_AMD_IOMMU_GET_NUM_IOMMUS 1

/* amd_iommu_init_device is available in amd-iommu.h */
/* #undef HAVE_AMD_IOMMU_INIT_DEVICE */

/* amd_iommu_snp_disable is available in amd-iommu.h */
#define HAVE_AMD_SNP_DISABLE 1

/* amd_iommu_init_hardware is available in amd-iommu.h */
/* #undef HAVE_AND_IOMMU_INT_HARDWARE */

/* class_create get 1 param */
#define HAVE_CLASS_CREATE_GET_1_PARAM 1

/* compiler.h macro fallthrough defined */
#define HAVE_COMPILER_H_DEFINED_FALLTHROUGH 1

/* struct ib_device_ops create_qp has param ibqp */
#define HAVE_CREATE_QP_HAS_PARAM_IBQP 1

/* DEFINE_SEMAPHORE has 2 params defined */
#define HAVE_DEFINE_SEMAPHORE_2_PARAM 1

/* ib_device_attr has param max_pi_fast_reg_page_list_len */
#define HAVE_DEVICE_ATTR_HAS_PARAM_MAX_PI_FAST_REG_PAGE_LIST_LEN 1

/* ib_device_attr has param max_pi_fast_reg_page_list_len */
#define HAVE_DEVICE_ATTR_HAS_PARAM_MAX_SGL_RD 1

/* struct ib_device has use_cq_dim */
/* #undef HAVE_DEVICE_HAS_USE_CQ_DIM */

/* struct device has iommu and iommu_group members */
#define HAVE_DEVICE_IOMMU_MEMBERS 1

/* struct ib_device_ops alloc_mr has param udata */
/* #undef HAVE_DEVICE_OPS_ALLOC_MR_HAS_PARAM_UDATA */

/* struct ib_device_ops alloc_pd has param ibpd */
#define HAVE_DEVICE_OPS_ALLOC_PD_HAS_PARAM_IBPD 1

/* struct ib_device_ops alloc_ucontext with ib_ucontext */
#define HAVE_DEVICE_OPS_ALLOC_UCONTEXT_HAS_PARA_UCTX 1

/* struct ib_device_ops create_ah has param flags */
/* #undef HAVE_DEVICE_OPS_CREATE_AH_HAS_PARAM_FLAGS */

/* struct ib_device_ops create_ah has param ib_ah */
#define HAVE_DEVICE_OPS_CREATE_AH_HAS_PARAM_IBAH 1

/* create cq has attrs */
/* #undef HAVE_DEVICE_OPS_CREATE_CQ_HAS_ATTRS */

/* struct ib_device_ops create_cq has param ibcq */
#define HAVE_DEVICE_OPS_CREATE_CQ_HAS_PARAM_IBCQ 1

/* struct ib_device_ops create_srq has param ib_srq */
#define HAVE_DEVICE_OPS_CREATE_SRQ_HAS_PARAM_IBSRQ 1

/* struct ib_device dealloc_pd has param udata */
#define HAVE_DEVICE_OPS_DEALLOC_PD_HAS_PARAM_UDATA 1

/* struct ib_device_ops dealloc_pd return int */
#define HAVE_DEVICE_OPS_DEALLOC_PD_RETURN_INT 1

/* struct ib_device dereg_mr has param udata */
#define HAVE_DEVICE_OPS_DEREG_MR_HAS_PARAM_UDATA 1

/* struct ib_device_ops destroy_ah return int */
#define HAVE_DEVICE_OPS_DESTORY_AH_RETURN_INT 1

/* struct ib_device destroy_cq has param udata */
#define HAVE_DEVICE_OPS_DESTORY_CQ_HAS_PARAM_UDATA 1

/* struct ib_device destroy_cq has return int */
#define HAVE_DEVICE_OPS_DESTORY_CQ_RETURN_INT 1

/* struct ib_device destroy_qp has param udata */
#define HAVE_DEVICE_OPS_DESTORY_QP_HAS_PARAM_UDATA 1

/* struct ib_device destroy_srq has param udata */
#define HAVE_DEVICE_OPS_DESTORY_SRQ_HAS_PARAM_UDATA 1

/* struct ib_device destroy_srq has return int */
#define HAVE_DEVICE_OPS_DESTORY_SRQ_RETURN_INT 1

/* struct ib_device_ops process_mad has in_mad_size */
/* #undef HAVE_DEVICE_OPS_PROCESS_MAD_HAS_IN_MAD_SIZE */

/* dev_to_iommu_device() function is available */
#define HAVE_DEV_TO_IOMMU_DEVICE 1

/* linux/scatterlist.h has for_each_sgtable_dma_sg */
#define HAVE_FOR_EACH_SGTABLE_DMA_SG 1

/* fsnotify_modify param is struct dentry */
/* #undef HAVE_FSNOTIFY_MODIFY_PARAM_IS_STRUCT_DENTRY */

/* fsnotify_modify param is struct file */
#define HAVE_FSNOTIFY_MODIFY_PARAM_IS_STRUCT_FILE 1

/* struct file_operation has fsync and fsync has 4 params */
#define HAVE_FSYNC_HAS_4_PARAMS 1

/* linux/ftrace.h has struct ftrace_regs is defined */
#define HAVE_FTRACE_REGS_STRUCT 1

/* struct ib_device dealloc_ucontext return int */
/* #undef HAVE_IB_DEALLOC_UCONTEXT_RETURN_INT */

/* struct ib_device_attr has kernel_cap_flags */
#define HAVE_IB_DEVICE_ATTR_HAS_KERNEL_CAP_FLAGS 1

/* struct ib_device has uverbs_ex_cmd_mask */
/* #undef HAVE_IB_DEVICE_HAS_UVERBS_EX_CMD_MASK */

/* rdma/ib_verbs.h has struct ib_device_ops */
#define HAVE_IB_DEVICE_OPS 1

/* struct ib_device_ops param port num is u32 */
#define HAVE_IB_DEVICE_OPS_U32_PORT_NUM 1

/* struct ib_device_ops has groups */
#define HAVE_IB_DEVOPS_HAS_DEVICE_GROUP 1

/* struct ib_device has groups */
#define HAVE_IB_DEV_HAS_GROUP 1

/* ib_modify_qp_is_ok has param rdma_link_layer */
/* #undef HAVE_IB_MODIFY_QP_IS_OK_HAS_PARAM_RDMA_LINK_LAYER */

/* struct ib_port_attr has phys_mtu */
#define HAVE_IB_PORT_ATTR_HAS_PHYS_MTU 1

/* struct ib_port_attr has port_cap_flags2 */
#define HAVE_IB_PORT_ATTR_HAS_PORT_CAP_FLAGS2 1

/* rdma/ib_verbs.h has ib_port_immutable_read */
#define HAVE_IB_PORT_IMMUTABLE_READ 1

/* rdma/ib_verbs.h has IB_QP_RMPN_XRQN */
/* #undef HAVE_IB_QP_RMPN_XRQN */

/* ib_rate has IB_RATE_50_GBPS IB_RATE_400_GBPS */
#define HAVE_IB_RATE_50_400_GBPS 1

/* ib_umem_get has 5 parameters */
/* #undef HAVE_IB_UMEM_GET_HAS_5_PARAMS */

/* ib_umem_get_peer with struct ib_device */
#define HAVE_IB_UMEM_GET_PEER 1

/* ib_umem_get_peer with struct ib_device */
#define HAVE_IB_UMEM_GET_PEER_WITH_IB_DEVICE 1

/* ib_umem_get_peer with struct ib_udata */
/* #undef HAVE_IB_UMEM_GET_PEER_WITH_IB_UDATA */

/* ib_umem_get with ib_udata */
#define HAVE_IB_UMEM_GET_WITH_IB_DEVICE 1

/* ib_umem_get with ib_udata */
/* #undef HAVE_IB_UMEM_GET_WITH_IB_UCONTEXT */

/* ib_umem_get with ib_udata */
/* #undef HAVE_IB_UMEM_GET_WITH_IB_UDATA */

/* ib_umem_get with ib_udata with dmasync */
/* #undef HAVE_IB_UMEM_GET_WITH_IB_UDATA_WITH_DMASYNC */

/* Define to 1 if you have the <inttypes.h> header file. */
#define HAVE_INTTYPES_H 1

/* iommu_aux_attach_device is available in linux/iommu.h */
/* #undef HAVE_IOMMU_AUX_ATTACH_DEVICE */

/* Define if kernel exports iommu_dev_has_feature() */
/* #undef HAVE_IOMMU_DEV_HAS_FEATURE */

/* struct irq_2_irte is defined in kernel headers */
/* #undef HAVE_KERNEL_IRQ_2_IRTE */

/* kernel_write defined */
#define HAVE_KERNEL_WRITE 1

/* linux/stdarg.h exists */
#define HAVE_LINUX_STDARG_H 1

/* numa_mem_id defined */
#define HAVE_NUMA_MEM_ID 1

/* struct ftrace_regs is opaque */
/* #undef HAVE_OPAQUE_FTRACE_REGS */

/* pci-dma-compat.h has dma_map_sgtable */
/* #undef HAVE_PCI_MAP_SINGLE */

/* rdma_block_iter_dma_address is defined */
#define HAVE_RDMA_BLOCK_ITER_DMA_ADDRESS 1

/* ib_rate has IB_RATE_50_GBPS IB_RATE_400_GBPS */
#define HAVE_RDMA_DESTROY_AH_HAS_PARAM_RDMA_DESTROY_AH_FLAGS 1

/* rdma/ib_verbs.h has rdma_device_to_drv_device */
/* #undef HAVE_RDMA_DEVICE_TO_DRV_DEVICE */

/* rdma/restrack.h has rdma_restrack_no_track */
#define HAVE_RDMA_RESTRACK_NO_TRACK 1

/* has rdma set device sysfs group interface */
/* #undef HAVE_RDMA_SET_DEVICE_SYSFS_GROUP */

/* rdma_udata_to_drv_context is defined */
#define HAVE_RDMA_UDATA_TO_DRV_CONTEXT 1

/* rdma_umem_for_each_dma_block is defined */
#define HAVE_RDMA_UMEM_FOR_EACH_DMA_BLOCK 1

/* ib_umem_num_dma_blocks is defined */
#define HAVE_RDMA_UMEM_NUM_DMA_BLOCKS 1

/* rdma/ib_verbs.h has rdma_user_mmap_io */
#define HAVE_RDMA_USER_MMAP_IO 1

/* register_device has name */
#define HAVE_REGISTER_DEVICE_HAS_NAME 1

/* register_device has name */
/* #undef HAVE_REGISTER_DEVICE_HAS_NAME_TWO_PARAM */

/* if set_memory_uc exists */
/* #undef HAVE_SET_MEMORY_UC_IN_CACHEFLUSH */

/* Define to 1 if you have the <stdint.h> header file. */
#define HAVE_STDINT_H 1

/* Define to 1 if you have the <stdio.h> header file. */
#define HAVE_STDIO_H 1

/* Define to 1 if you have the <stdlib.h> header file. */
#define HAVE_STDLIB_H 1

/* Define to 1 if you have the <strings.h> header file. */
#define HAVE_STRINGS_H 1

/* Define to 1 if you have the <string.h> header file. */
#define HAVE_STRING_H 1

/* struct iommu_device is defined in <linux/iommu.h> */
#define HAVE_STRUCT_IOMMU_DEVICE 1

/* Define to 1 if you have the <sys/stat.h> header file. */
#define HAVE_SYS_STAT_H 1

/* Define to 1 if you have the <sys/types.h> header file. */
#define HAVE_SYS_TYPES_H 1

/* time64_to_tm defined */
#define HAVE_TIME64_TO_TM 1

/* Define to 1 if you have the <unistd.h> header file. */
#define HAVE_UNISTD_H 1

/* rdma/uverbs_ioctl.h has uverbs_finalize_uobj_create */
#define HAVE_UVERBS_FINALIZE_UOBJ_CREATE 1

/* vfs_write defined */
/* #undef HAVE_VFS_WRITE */

/* Name of package */

/* Define to the address where bug reports for this package should be sent. */

/* Define to the full name of this package. */

/* Define to the full name and version of this package. */

/* Define to the one symbol short name of this package. */

/* Define to the home page for this package. */

/* Define to the version of this package. */

/* bitmap_free is defined */
#define SHCA_HAVE_BITMAP_FREE 1

/* bitmap_kzalloc is defined */
#define SHCA_HAVE_BITMAP_KZALLOC 1

/* bitmap_zalloc_node is defined */
#define SHCA_HAVE_BITMAP_ZALLOC_NODE 1

/* bus_find_device get const */
#define SHCA_HAVE_BUS_FIND_DEVICE_GET_CONST 1

/* bus_type remove function return void */
#define SHCA_HAVE_BUS_TYPE_REMOVE_RETURN_VOID 1

/* devlink.h has devlink_alloc get 3 params */
#define SHCA_HAVE_DEVLINK_ALLOC_GET_3_PARAMS 1

/* devlink.h has devlink_register get 1 params */
#define SHCA_HAVE_DEVLINK_REGISTER_GET_1_PARAMS 1

/* pm_domain.h has dev_pm_domain_attach */
#define SHCA_HAVE_DEV_PM_DOMAIN_ATTACH 1

/* get_pid_task is exported by the kernel */
#define SHCA_HAVE_GET_PID_TASK_EXPORTED 1

/* get_task_pid is exported by the kernel */
#define SHCA_HAVE_GET_TASK_PID_EXPORTED 1

/* ida_alloc_max is defined */
#define SHCA_HAVE_IDA_ALLOC_MAX 1

/* idr.h has ida_free */
#define SHCA_HAVE_IDA_FREE 1

/* include/linux/irq_poll.h exists */
#define SHCA_HAVE_IRQ_POLL_H 1

/* irq_set_affinity_and_hint is defined */
#define SHCA_HAVE_IRQ_UPDATE_AFFINITY_HINT 1

/* linux/kobject.h kobj_type has default_groups member */
#define SHCA_HAVE_KOBJ_TYPE_DEFAULT_GROUPS 1

/* linux/device/bus.h exists */
#define SHCA_HAVE_LINUX_DEVICE_BUS_H 1

/* memalloc_noio_save is defined */
#define SHCA_HAVE_MEMALLOC_NOIO_SAVE 1

/* mmu interval notifier defined */
#define SHCA_HAVE_MMU_INTERVAL_NOTIFIER 1

/* pci_dev_id is available */
#define SHCA_HAVE_PCI_DEV_ID 1

/* pci_enable_atomic_ops_to_root is defined */
#define SHCA_HAVE_PCI_ENABLE_ATOMIC_OPS_TO_ROOT 1

/* struct proc_ops is defined */
#define SHCA_HAVE_PROC_OPS_STRUCT 1

/* __put_task_struct is exported by the kernel */
#define SHCA_HAVE_PUT_TASK_STRUCT_EXPORTED 1

/* rdma/iter.h exists */
/* #undef SHCA_HAVE_RDMA_ITER_H */

/* linux/scatterlist.h has sg_append_table */
#define SHCA_HAVE_SG_APPEND_TABLE 1

/* sysfs_emit is defined */
#define SHCA_HAVE_SYSFS_EMIT 1

/* interrupt.h has tasklet_setup */
#define SHCA_HAVE_TASKLET_SETUP 1

/* timer_setup is defined */
#define SHCA_HAVE_TIMER_SETUP 1

/* uevent of struct bus_type has const */
#define SHCA_HAVE_UEVENT_BUS_TYPE_HAS_COUNT 1

/* xa_array is defined */
#define SHCA_HAVE_XARRAY 1

/* xa_find_after is defined */
#define SHCA_HAVE_XA_FIND_AFTER 1

/* xa_for_each_range is defined */
#define SHCA_HAVE_XA_FOR_EACH_RANGE 1

/* The size of `unsigned long long', as computed by sizeof. */
#define SIZEOF_UNSIGNED_LONG_LONG 8

/* Define to 1 if all of the C90 standard headers exist (not just the ones
   required in a freestanding environment). This macro is provided for
   backward compatibility; new code need not use it. */
#define STDC_HEADERS 1

/* Version number of package */

/* Make sure LINUX_BACKPORT macro is defined for all external users */
#ifndef LINUX_BACKPORT
#define LINUX_BACKPORT(__sym) backport_ ##__sym
#endif

