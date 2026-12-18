.. SPDX-License-Identifier: GPL-2.0

========================
NPU Direct Storage (NDS)
========================

Introduction
============

NPU Direct Storage (NDS) moves data between NPU HBM and NVMe storage
without a copy through host memory. The data path uses PCI
peer-to-peer DMA (P2PDMA). The NVMe controller reads from and writes to
HBM directly.

NDS provides the asynchronous I/O APIs to implement the data movement and
supports NPU memory registration to accelerate the address translation.

The kernel module is ``p2p_dev``. The userspace library is ``libnds``.

Design
======

It uses the kernel PCI P2PDMA framework and the VFS direct-I/O path. It has
three core designs:

1. **Asynchronous I/O API, to use the full SSD bandwidth.**
   The application submits many I/Os with one call and collects the
   completions later. One open instance of ``/dev/p2p_device`` can hold up to
   1024 I/Os that are not harvested.
2. **Many IOVs in one iocb, to support the KVCache load natively.**
   One ``struct nds_io_cb`` has 1 to 65536 ``struct nds_io_vec``. Each vector is
   one HBM buffer. All vectors of one iocb are one logical I/O. The module
   merges adjacent physical segments, and the block layer merges adjacent
   requests. Thus the SSD gets large requests.
3. **Registered buffers, to decrease the cost of the VA-to-PA translation of
   the NPU memory.**
   The process registers HBM ranges one time. The kernel caches the
   translation. A registered I/O does not call the NPU driver.

Constraints
===========

CANN HDK
--------

The CANN HDK driver must export ``hal_kernel_p2p_get_pages()`` and
``hal_kernel_p2p_put_pages()``. The minimum release with these symbols
is 25.3.RC1.

File systems
------------

Supported targets are:

* ext4 files
* XFS files, except realtime files
* raw block devices

NDS rejects other file systems with ``-EOPNOTSUPP``.

Reads from a hole or an unwritten extent fail, typically with
``-EFAULT``. Write data to the range before you read it. Ext4 with
``data=journal``, file encryption, and verity are not supported.

Do not open the target file with ``O_APPEND``. NDS uses explicit
offsets.

NDS issues direct I/O. The file or block device must support direct
I/O. The file descriptor itself does not need ``O_DIRECT``; the driver
sets the direct-I/O flag on each request.

Block devices
-------------

Supported block devices are:

* NVMe namespaces and partitions with a logical block size of at
  least 512 bytes
* linear LVM or dm-stripe volumes made from those devices
* RAID0, RAID1, and RAID10 arrays made from those devices

The block queue must support P2PDMA. All devices below a stacked
device must support P2PDMA. For a RAID0 array, all member devices must
have the same size.

These devices are not supported:

* T10 protection information (PI) or any integrity profile
* device-mapper targets that do not pass P2PDMA, such as dm-crypt

Check that the namespace has no integrity profile:

.. code-block:: none

   ls /sys/block/nvme0n1/integrity 2>/dev/null

An existing directory means that protection information is active.
The device is not supported in that state.

Alignment and I/O size
----------------------

The file offset, each HBM buffer address, each vector length, and each
merged physical segment must align to the device logical block size.
The device logical block size must be at least 512 bytes. A request
that does not align fails with ``-EINVAL``.

A regular file write must also align to the file system block size.

One logical I/O moves at most ``0x7ffff000`` bytes. One vector is at
most 2 GiB. One logical I/O has at most 65536 vectors.

The submission ioctl returns ``-EAGAIN`` when the first item finds the
queue full. If a later item finds the queue full, the ioctl returns the
accepted prefix. Harvest events and retry.

One memory registration call accepts 1 to 8192 ranges. One device file
holds at most 65536 registered ranges.

Data readiness
--------------

The caller must ensure that the target file range has already been
written before submitting an ``NDS_IO_OP_PREAD``. Reading a hole or an
unwritten extent fails with ``-EFAULT``.

Building and loading
====================

Build the module with the kernel:

.. code-block:: none

   make modules
   sudo make modules_install
   sudo modprobe p2p_dev

For a development build against a prepared kernel tree:

.. code-block:: none

   make -C /lib/modules/$(uname -r)/build M=$PWD/drivers/nds modules
   sudo insmod drivers/nds/p2p_dev.ko

Build the userspace library and the Python module:

.. code-block:: none

   make -C tools/lib/nds
   make -C tools/lib/nds binding

The library is ``tools/lib/nds/file_p2p/libnds.so.0.10``. Add
``tools/lib/nds/file_p2p`` to ``PYTHONPATH`` to import the Python
module.

Check the device node and the module messages:

.. code-block:: none

   ls -l /dev/p2p_device
   dmesg | grep '^p2p:'

Successful load prints the number of providers and the device major
number. The first use of an HBM window also prints the mapped window:

.. code-block:: none

   p2p: found 1 PCI P2PDMA provider(s), HBM in BAR 4
   p2p: driver inserted done, major 240
   p2p: 0000:xx:00.0: added peer-to-peer DMA memory 0x...-0x... alignment 0x...
   p2p: 0000:xx:00.0: HBM window [0x..., 0x...) is ready

Module parameters
-----------------

==================  =======  ===========================================
Parameter           Default  Description
==================  =======  ===========================================
``hbm_bar``         4        PCI BAR of the NPU that holds HBM
``pagemap_align``   0        Pagemap alignment: 0, 4096, 2 MiB or 1 GiB
==================  =======  ===========================================

``hbm_bar`` selects the BAR at module load. The default is BAR 4. An
invalid BAR number fails module load with ``-EINVAL``.

``pagemap_align`` sets the vmemmap alignment for approved NPU HBM BARs.
The value 0 selects the maximum alignment that the hardware supports.
Other valid values are 4096, 2097152, and 1073741824. Any other value
fails module load with ``-EINVAL``. A valid value above the maximum
fails on first use with ``-EOPNOTSUPP``. A device other than an
approved Huawei NPU with HBM in BAR 4 uses base pages.

Debugging
=========

Debug files are in ``/sys/kernel/debug/p2p_device/`` when
``CONFIG_DEBUG_FS`` is enabled and debugfs is mounted:

``summary`` (mode 0600)
    Per-CPU I/O counters for reads and writes. Write any data to the
    file to reset the cumulative counters.

``memory`` (mode 0400)
    Registered memory tables, with owner PID, range count, span, and
    the virtual and aligned address of each segment.

The driver logs with the ``p2p:`` prefix. A failed request also logs
the operation, the file, the length, and the error. The driver rate
limits these messages.

NDS interface
=============

Call model:

.. code-block:: none

   nds_init()
     nds_register_fs()
     nds_register_mem()
     nds_io_new_ctx()
       nds_io_submit()
       nds_io_getevents()
     nds_io_destroy_ctx()
     nds_unregister_mem()
     nds_exit()

All functions return 0 or a positive count on success. They return a
negative errno on failure. All reserved fields must be zero.

The UAPI version is 0.10 (``P2P_UAPI_VERSION`` value ``0x000a``).
``nds_init()`` returns this value in ``nds_init_param.version``. The
library rejects a different kernel version with ``-EPROTONOSUPPORT``.
Build the kernel module and the library from the same source revision.
The version check cannot detect every memory-ioctl mismatch.

NDS library
-----------

The header is ``tools/lib/nds/file_p2p/nds_api.h``.

``int nds_init(struct nds_init_param *param)``
    Open ``/dev/p2p_device`` and check the UAPI version. Call it once
    before other NDS calls. It is not thread-safe and not re-entrant.
    ``flags`` and reserved fields must be zero.

``int nds_exit(void)``
    Close the device file. Destroy all I/O contexts before this call.

``int nds_register_fs(const struct nds_fs_desc *desc)``
    Validate one or more file, directory, or block-device descriptors.
    The library stores no state. Call it again for each new target. It
    is thread-safe after initialization. Submission repeats all checks.

``int nds_unregister_fs(const struct nds_fs_desc *desc)``
    Compatibility no-op. It always returns 0.

``int nds_register_mem(const struct nds_mem_desc *desc)``
    Add HBM ranges to the process registration table. Ranges can be
    unsorted. Input ranges must not overlap. ``flags`` and all reserved
    fields must be zero.

``int nds_unregister_mem(const struct nds_mem_desc *desc)``
    Remove exact ``(addr, size)`` pairs in any order. The call waits
    for I/O that uses the removed ranges before it returns. ``flags``
    and all reserved fields must be zero.

``int nds_io_new_ctx(const struct nds_io_ctx_param *param, struct nds_io_ctx **ctx)``
    Open a new I/O context. ``max_io_cnt`` accepts 1 to 1024 as a hint,
    but the kernel queue size is fixed. ``flags`` and reserved fields
    must be zero.

``int nds_io_destroy_ctx(struct nds_io_ctx *ctx)``
    Stop new submissions, wait for accepted I/O, and close the context.
    Do not call it while another thread uses the same context.

``int nds_io_submit(struct nds_io_ctx *ctx, int nr, const struct nds_io_cb *iocb)``
    Submit 1 to 1024 control blocks. Each control block is one logical
    I/O and produces one completion event. The return value is the
    number of accepted control blocks. If none were accepted, it is a
    negative errno; if a later control block is rejected, the count is
    positive and the rejected item's error is not returned. Reap the
    accepted I/Os. The library builds the whole batch first. If one
    control block is malformed, it returns that error and submits none.

``int nds_io_getevents(struct nds_io_ctx *ctx, int min_nr, int nr, struct nds_io_event *events, struct timespec *timeout)``
    Harvest up to ``nr`` events. ``timeout`` NULL waits forever,
    ``{0, 0}`` does not block. The call returns early when all accepted
    I/O is complete, even if fewer than ``min_nr`` events are ready.
    When no I/O is outstanding, it returns 0 immediately, even if
    ``min_nr`` is greater than 0.

Each ``nds_io_cb`` has these fields:

``opcode``
    ``NDS_IO_OP_PREAD`` or ``NDS_IO_OP_PWRITE``.

``rw_flags``
    ``0`` for one-shot memory, or ``NDS_IO_F_REGISTERED_MEM``.

``obj.fd``
    Open file or block-device descriptor. NDS does not accept paths.

``offset``
    Byte offset in the target.

``iov`` and ``iov_cnt``
    Array of HBM vectors. Each vector is an address and a length.

``user_data``
    Opaque value that the completion event returns.

``host_pid``
    Zero for registered memory. For one-shot I/O through the C
    library, leave it zero; the library fills in the caller PID. A raw
    UAPI caller must set the thread group ID from ``getpid()``.

Each completion event has ``user_data`` and ``res``. A nonnegative
``res`` is the number of bytes transferred, including a short
transfer. A negative ``res`` is ``-errno``. Compare a nonnegative
``res`` with the total vector length. A zero result on a positive-length
read is a short read at end of file.

Examples
========

C example
---------

This example reads a 1 MiB block into registered HBM. It assumes
that ``hbm`` comes from an NPU allocation such as ``aclrtMalloc()``.

.. code-block:: c

   #define _GNU_SOURCE
   #include <fcntl.h>
   #include <stdint.h>
   #include <string.h>
   #include <unistd.h>
   #include <acl/acl.h>
   #include <linux/p2p_dev_uapi.h>
   #include "nds_api.h"

   #define BUF_SIZE (1U << 20)

   int main(void)
   {
           struct nds_init_param init = { 0 };
           struct nds_io_ctx *ctx = NULL;
           struct nds_io_event event;
           struct nds_io_vec iov = { 0 };
           struct nds_io_cb cb = { 0 };
           struct nds_mem_range range;
           struct nds_mem_desc mem;
           struct nds_fs_desc fs;
           int32_t fs_fd[1];
           void *hbm = NULL;
           int fd, ret;

           aclInit(NULL);
           aclrtSetDevice(0);
           if (aclrtMalloc(&hbm, BUF_SIZE, ACL_MEM_MALLOC_HUGE_FIRST))
                   return 1;

           fd = open("/mnt/nvme/data.bin", O_RDWR | O_DIRECT);
           if (fd < 0)
                   return 1;

           ret = nds_init(&init);
           if (ret || init.version != P2P_UAPI_VERSION)
                   return 1;

           fs_fd[0] = fd;
           fs.fs_fd = fs_fd;
           fs.fs_fd_cnt = 1;
           fs.reserved = 0;
           if (nds_register_fs(&fs))
                   return 1;

           range.addr = (uint64_t)(uintptr_t)hbm;
           range.size = BUF_SIZE;
           mem.ranges = &range;
           mem.nr = 1;
           mem.flags = 0;
           memset(mem.reserved, 0, sizeof(mem.reserved));
           if (nds_register_mem(&mem))
                   return 1;

           ret = nds_io_new_ctx(
                   &(struct nds_io_ctx_param){ .max_io_cnt = 64 }, &ctx);
           if (ret)
                   return 1;

           iov.buf_addr = range.addr;
           iov.buf_len = BUF_SIZE;
           cb.opcode = NDS_IO_OP_PREAD;
           cb.rw_flags = NDS_IO_F_REGISTERED_MEM;
           cb.obj.fd = fd;
           cb.offset = 0;
           cb.iov = &iov;
           cb.iov_cnt = 1;
           cb.host_pid = 0;
           cb.user_data = 0x1234;

           if (nds_io_submit(ctx, 1, &cb) != 1)
                   return 1;
           if (nds_io_getevents(ctx, 1, 1, &event, NULL) != 1)
                   return 1;
           if (event.user_data != 0x1234 || event.res != BUF_SIZE)
                   return 1;

           nds_io_destroy_ctx(ctx);
           nds_unregister_mem(&mem);
           nds_unregister_fs(&fs);
           nds_exit();
           close(fd);
           aclrtFree(hbm);
           aclrtResetDevice(0);
           aclFinalize();
           return 0;
   }

For one-shot memory, clear ``NDS_IO_F_REGISTERED_MEM``. The C library
fills ``host_pid`` with the caller PID when the field is zero.

Build the example against the library and the UAPI header:

.. code-block:: none

   cc -O2 -Wall -I tools/lib/nds/file_p2p -I tools/include/uapi \
      example.c -L tools/lib/nds/file_p2p -lnds -o example
   LD_LIBRARY_PATH=tools/lib/nds/file_p2p ./example

Link the program with the ACL runtime as described by the CANN
documentation.

References
==========

* ``Documentation/driver-api/pci/p2pdma.rst``
* ``include/uapi/linux/p2p_dev_uapi.h``
* ``tools/lib/nds/file_p2p/nds_api.h``
