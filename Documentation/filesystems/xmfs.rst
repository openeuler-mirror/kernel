.. SPDX-License-Identifier: GPL-2.0

====
XMFS
====

XMFS is a log-structured filesystem. The pool is a byte range of shared
memory. A host mount lays the filesystem out and is the only writer when
URMA is compiled out. Further mounts of the same pool are slaves.

The pool is reached in one of two ways:

- Load/store (``mode=0``). Every mount maps the same physical range and
  reads and writes it with ordinary loads and stores.
- URMA (``mode=1``). Metadata and file data move through the URMA
  transport. This requires ``CONFIG_XMFS_FS_URMA``.

``CONFIG_XMFS_FS_URMA`` defaults to y. Turning it off builds the
single-writer load/store filesystem: the only accepted mode is 0, and a
slave write returns ``-EOPNOTSUPP``.

Modes
=====

``mode`` is a mount option. The default is 0.

===============  =========================================================
mode             behaviour
===============  =========================================================
0                Shared memory, load/store. One pool, one physical range.
1                URMA. Needs ``CONFIG_XMFS_FS_URMA``.
2                Hybrid. The host mount rejects this mode.
===============  =========================================================

Mount
=====

XMFS does not use the block-device mount path. The source string selects
the backing:

- ``/dev/pmem*`` maps persistent memory.
- ``/dev/obmm*`` maps an OBMM range given by ``addr``.
- ``/dev/loop*`` allocates a private vmalloc pool. A loop slave has no
  shared backing, so it is accepted only in URMA mode.

Boolean options take ``=1`` or ``=0``. ``host`` alone is rejected;
pass ``host=1``.

host=1
    Create or take over the host role (node id 0).

size=
    Pool length in bytes. A shared-memory slave adopts the host length
    when the two differ.

addr=
    Physical address of the pool. With a pmem source this maps that
    address instead of the block device.

mode=
    0, 1, or 2. See above.

cto / nocto
    Close-to-open publish. On by default. ``write`` dirties the page
    cache; the log record is published from writeback, including the
    writeback on close.

replay=1
    Host remount of an existing pool. Keeps the log instead of
    formatting it.

log=
    Log chunk size in bytes. The default chunk is 2 MiB.

hot=1
    Skip the slave page-cache monitor.

With ``CONFIG_XMFS_FS_URMA`` the following options are also accepted.
A URMA slave must copy the host EID; both halves zero is rejected.

- ``urma_dev_name``
- ``urma_va``
- ``urma_eid_subnet_prefix``
- ``urma_eid_interface_id``
- ``urma_jetty_id``
- ``urma_token_id``

Shared-memory example. The namespace must already be in fsdax mode so
the kernel can attach a DAX device::

	mount -t xmfs -o host=1,size=268435456 /dev/pmem0 /mnt/host
	mount -t xmfs -o size=268435456 /dev/pmem0 /mnt/slave

A raw pmem namespace has no DAX device, and the block-device mount
fails. Map the namespace resource instead. ``addr`` and ``size`` are the
physical address and length from the region (the ``resource`` and
``size`` files under the nvdimm region). Both mounts use the same pair::

	mount -t xmfs -o host=1,addr=6442450944,size=268435456 \
		/dev/pmem0 /mnt/host
	mount -t xmfs -o addr=6442450944,size=268435456 \
		/dev/pmem0 /mnt/slave

The source path is still required, and it must contain ``/dev/pmem``.

Load/store mode
===============

Host and slave map one range. The host (id 0) owns the log.

The host can create, unlink, link, mkdir, rename, symlink, read, write,
and set attributes and xattrs. Rename accepts a plain rename and
``RENAME_NOREPLACE``, including replacing an existing name. A symlink
target of 255 bytes or less is stored in the log record. A longer target
is stored in a data page and named by that record. The target must fit
in one page.

A slave can look up, readdir, read, readlink, and follow symlinks.
Without ``slots=`` it cannot create, unlink, link, mkdir, rename,
symlink, truncate, or write. ``slots=N`` on the host mount publishes N
shared-memory request slots (default off, maximum 2032). Each node may
hold at most ``N/4`` of them. Slave mounts inherit N. This path is
selected by ``mode=0`` and does not change a ``mode=1`` URMA mount.
Those calls return ``-EOPNOTSUPP`` before any log record is written.
Positive dentries are revalidated against the host log tip, so a later
lookup sees a host rename.

URMA mode
=========

URMA keeps the same log and the same host/slave mount roles, and adds a
second writer path. A slave metadata operation (create, unlink, link,
mkdir, rename, symlink, setattr, xattr) asks the host for a grant, then
writes the log record into the granted slot. Slave file writes publish
through the same grant path instead of failing with ``-EOPNOTSUPP``.

Each node has its own pool. The host publishes its pool and control
jetty; a slave imports that jetty and the peer pools. A loop slave is
supported only in this mode, because a loop pool is private memory.
``mode=1`` is rejected when ``CONFIG_XMFS_FS_URMA`` is off.

Limits
======

- One writer in load/store mode. URMA is what allows a slave to write.
- Shared-memory mounts must cover the same physical bytes. A loop device
  does not.
- The pmem block-device mount needs a DAX-capable namespace (fsdax).
  A raw namespace needs ``addr``.
- The host mount rejects hybrid mode.
- ``RENAME_EXCHANGE`` is not implemented.
- Directory ``fsync`` is a no-op. File ``fsync`` writes back the range.
- A symlink target longer than a page is ``-ENAMETOOLONG``.
- A slave rename whose old and new names do not fit in 256 bytes,
  including their terminators, is ``-ENAMETOOLONG``.
