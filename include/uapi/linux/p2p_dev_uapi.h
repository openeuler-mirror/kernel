/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef P2P_DEV_UAPI_H_
#define P2P_DEV_UAPI_H_

#include <linux/types.h>

/*
 * UAPI v0.10: PCI P2PDMA + asynchronous VFS I/O.
 *
 * All clients open /dev/p2p_device. An fd learns its provider from the first
 * registered or one-shot buffer. Later buffers on that fd must use the same
 * provider. No request or device-node name carries a PCI device id.
 */
/* GET_INFO uses bits 15:8 for major and bits 7:0 for minor. */
#define P2P_UAPI_VERSION_MAJOR 0U
#define P2P_UAPI_VERSION_MINOR 10U
#define P2P_UAPI_VERSION ((P2P_UAPI_VERSION_MAJOR << 8) | P2P_UAPI_VERSION_MINOR)

struct p2p_iov {
	__u64 addr;               /* HBM addr */
	__u32 size;
	__u32 reserved;           /* must be zero */
};

#define P2P_IO_F_REGISTERED_MEM (1U << 0)
#define P2P_IO_F_MASK P2P_IO_F_REGISTERED_MEM

#define P2P_IO_READ 0U
#define P2P_IO_WRITE 1U

/* One logical I/O moves at most this many bytes (the kernel MAX_RW_COUNT). */
#define P2P_MAX_IO_BYTES 0x7ffff000U

/*
 * Fixed-size request; iov is a userspace pointer. One batch item is one
 * logical I/O at byte offset @offset in @file_fd, covering all iov segments
 * and completing as one event carrying user_data. The event result is the
 * actual transferred byte count, including a count shorter than the iov total,
 * or a negative errno.
 */
struct p2p_io_param {
	unsigned int op;          /* P2P_IO_READ / P2P_IO_WRITE */
	unsigned int flags;       /* P2P_IO_F_* */
	int file_fd;              /* regular file or block device; no O_APPEND */
	int host_pid;             /* caller TGID for one-shot; 0 if registered */
	__s32 mem_fd;             /* ignored unless P2P_IO_F_REGISTERED_MEM is set */
	__u32 mem_reserved;       /* must be zero */
	__u64 user_data;          /* echo'd in the completion event */
	__u64 offset;             /* byte offset in file_fd */
	__u64 iov;                /* userspace pointer to struct p2p_iov[] */
	unsigned int iov_nr;
	unsigned int reserved;    /* must be zero */
	__u64 reserved2[3];       /* must be zero */
};

#define P2P_MAX_IO_NR 1024U

/*
 * Submit independent p2p_io_param records in array order. The ioctl stops at
 * the first item that cannot be accepted and returns the accepted prefix, or
 * a negative errno when the first item fails. Each accepted item produces one
 * completion event. The ioctl may sleep in the filesystem.
 */
struct p2p_io_batch_param {
	__u64 items;              /* userspace pointer to p2p_io_param[] */
	__u32 nr;
	__u32 reserved;
};

struct p2p_io_event {
	__u64 user_data;
	__s64 res;                /* transferred bytes, including short I/O, or -errno */
	__u64 reserved[4];
};

struct p2p_getevents_param {
	__s32 min_nr;
	__s32 max_nr;
	__s64 timeout_ns;       /* <0 infinite, 0 nonblock, >0 relative */
	__u64 events;           /* userspace pointer to struct p2p_io_event[] */
};

struct p2p_mem_range {
	__u64 addr;
	__u64 size;
};

#define P2P_MEM_MAX_RANGES 8192U
#define P2P_MEM_MAX_TOTAL_RANGES 65536U

/*
 * Add non-overlapping VA ranges to the fd's table. Input overlap is -EINVAL,
 * existing overlap is -EEXIST, and exceeding the per-fd limit is -E2BIG.
 * The update is atomic. Only the opener's thread group can change the table.
 */
struct p2p_mem_register_param {
	__u64 ranges;             /* userspace pointer to struct p2p_mem_range[] */
	__u32 nr;                 /* 1..P2P_MEM_MAX_RANGES */
	__u32 flags;              /* must be zero */
	__u64 reserved[4];        /* must be zero */
};

/*
 * Remove exact registered ranges and wait for their users before unpinning.
 * A missing start is -ENOENT. A size mismatch or duplicate range is -EINVAL.
 * The update is atomic.
 */
struct p2p_mem_unregister_param {
	__u64 ranges;             /* userspace pointer to struct p2p_mem_range[] */
	__u32 nr;                 /* 1..P2P_MEM_MAX_RANGES */
	__u32 flags;              /* must be zero */
	__u64 reserved[4];        /* must be zero */
};

/* Validate a file, directory or block-device fd's filesystem and P2PDMA queue. */
struct p2p_check_fd_param {
	__s32 fd;
	__u32 flags;              /* must be zero */
	__u64 reserved;           /* must be zero */
};

/* Output only. Feature flags and reserved fields are zero. */
struct p2p_device_info {
	__u32 version;            /* major in bits 15:8, minor in bits 7:0; upper bits zero */
	__u32 flags;
	__u64 reserved[3];
};

#define IOCTL_GET_INFO _IOR('k', 1, struct p2p_device_info)
#define IOCTL_CHECK_FD _IOW('k', 2, struct p2p_check_fd_param)
#define IOCTL_REGISTER_MEM _IOW('k', 3, struct p2p_mem_register_param)
#define IOCTL_UNREGISTER_MEM _IOW('k', 4, struct p2p_mem_unregister_param)
#define IOCTL_SUBMIT_IO _IOWR('k', 5, struct p2p_io_batch_param)
#define IOCTL_GET_IO_EVENTS _IOWR('k', 6, struct p2p_getevents_param)

#endif
