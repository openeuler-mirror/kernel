<!-- SPDX-License-Identifier: GPL-2.0 -->

# RNS task-attributed file history

RNS records supported filesystem changes made by explicitly attributed tasks
and undoes those changes at application checkpoints. Applications define their
workspace, session and work boundaries. The kernel does not infer requests
from prompts, messages or filenames.

The kernel module sources are in `fs/rns/`. The module
builds as `rns.ko` and exposes
`/dev/rns`. Matching BPF programs are in `tools/rns/bpf/`. The C SDK, loader and
management tools are in `tools/rns/lib/` and `tools/rns/runtime/`,
with packaging and deployment entry points in `tools/rns/`. The BPF programs, SDK and
management tools are each delivered in a separate patch. The source
baseline is <https://github.com/infer-os/agentns-main>.

## Supported scope

The supported deployment has one active workspace with concurrent sessions,
using ext4 or XFS on x86-64 or arm64. Btrfs is outside this delivery's scope.
RNS maintains file history; it does not checkpoint process memory, registers,
application conversations, remote services or external databases.

For NFS workspaces, RNS captures `unlink` and `rmdir` on a fixed
NFSv4.1 or newer client mount view that remains
available for replay. RNS keeps `.rns-trash` inside that mounted view. Use TCP
over IPv4 in the initial network namespace, a nonzero export FSID, and
persistent file handles that fit the existing RNS handle slot. Keep the server
endpoint fixed and do not migrate the export. The export must allow RNS to
maintain a root-owned `.rns-trash` directory at the mounted view root and
preserve removed inodes with hard links.

For regular files, RNS also records creation, synchronous writes, appends
and truncation. It uses only resident, up-to-date client pages for the old
bytes. It does not issue an extra OPEN or READ to fill a cache miss. If
old data is missing or known to be stale, the native operation proceeds,
but the turn is incomplete and restore returns `EIO`. This also applies
when an atomic OPEN may have truncated an existing file on the server
before the client could observe its previous size and contents.

Ordinary NFS rename uses the same inverse as ext4 and XFS. When replacing a
non-directory, RNS retains the old target with a hard link. If NFS skipped
the target lookup, preserving it may require a metadata LOOKUP first. RNS
does not hold an extra reference to the live file name across rename.

NFS may rename an open file to `.nfs*` on unlink or replacement. A writable descriptor alone
does not invalidate the deletion. RNS uses a retained link to the same inode
to undo captured writes by attributed tasks through the old descriptor,
leaving temporary name cleanup to NFS. Other NFS operations run natively
without rollback coverage. Recovery is not guaranteed if an unattributed
process, another client or the server modifies the same inode. Offline
discard of corrupt NFS history is not supported.

Supported ext4 and XFS operations include synchronous writes, appends, truncation including `O_TRUNC`,
file and directory creation, named FIFO creation, unlink, rmdir, ordinary
rename and replacement through rename. Native permissions remain effective.
Linux AIO and io_uring execute normally. RNS does not capture or roll back their
changes, and using these interfaces does not mark history incomplete. Applications
must use supported operations for changes they expect RNS to restore.
Managed `RENAME_EXCHANGE` and `RENAME_WHITEOUT` return `EOPNOTSUPP` before
modification, subject to native validation order.

Changes through mmap, independent chmod/chown or timestamp operations, and
application-created hard links or symbolic links have no rollback coverage.
These native operations are not universally blocked. Internal inode-retention
hard links can change ctime and link counts; restoring every such transition
is outside the interface. Recorded parent-directory timestamps are restored
for supported operations.

Procfs, sysfs, debugfs and tracefs are excluded by filesystem identity,
including through bind mounts. RNS leaves their native file operations in
place. An ext4 directory named `proc` or `sys` is not excluded by that name.
Configured exclusions remain effective during restoration. Unmanaged writes
and independent modifications to shared files do not acquire rollback
isolation. The overlap diagnostic does not detect every external conflict.

## Build and deployment contract

`CONFIG_RNS` is module-only and selected as `m` by the x86-64 and arm64
openEuler default configurations. Its dependencies include BPF LSM, module
BTF, path security hooks, kprobes and dynamic ftrace argument/register support.
BPF LSM brings its BPF syscall, JIT and event dependencies. Kprobes resolve the
exact native truncate entry during hook initialization; capture uses a sleepable
wrapper before the native inode lock.
BPF LSM must also be active in the running kernel's LSM list.

Build against the exact kernel that will run the module. The driver uses that
source tree's native mount and BPF program definitions. A matching release string
or vermagic alone does not establish compatibility. Source identity and required
hook generation need Python 3, in addition to ordinary kernel build tools.
Driver object compilation does not read `vmlinux` or require bpftool. Building
the separate BPF programs under tools/rns still requires bpftool.

For example, from the kernel source directory on an arm64 build host:

```sh
BUILD=/absolute/path/to/kernel-build
make O="$BUILD" ARCH=arm64 openeuler_defconfig
make O="$BUILD" ARCH=arm64 -j"$(nproc)"
```

For x86-64, use `ARCH=x86_64`. Confirm that `CONFIG_RNS=m` survives dependency
resolution. Keep the full `vmlinux` with BTF in the output directory for the
companion BPF build and packaging, and use the matching boot image and modules.

The device ABI and BPF attribution structures are kept with the driver in
`include/rns.h` and `include/rns_bpf.h`. They are not installed by the kernel's
`headers_install` target. Direct userspace callers and the BPF build
must use these exact headers. No ABI field or ioctl number is changed by the
driver-local placement.

The BPF source in `tools/rns/bpf/` defines the complete required
attachment contract. The build derives the hook header from that source.
The matching BPF object must supply every required program and
attachment. SETUP/READY verifies the links before admitting managed work.

`gen_build_id.py` hashes the module and companion sources collected from
their fixed source directories, excluding generated headers and build outputs.
Source-tree-relative names keep checkout and
output paths out of the identity. The module exposes this identity through
its version metadata. The bundle packager computes the same source identity
and verifies the actual module version before publishing its manifest. The
manifest also binds the module bytes, BPF object, tools, base BTF, release,
machine architecture and page size. If signing is required, sign before
hashing and packaging the final module. A loader refusal does not establish
READY.

Build the matching tools with Clang's BPF backend, libbpf development
files, libelf, zlib, bpftool, a native C compiler and binutils:

```sh
TOOLS=/absolute/path/to/rns-tools-build
make -C tools/rns KDIR="$BUILD" OUTPUT="$TOOLS" all bundle
sudo make -C tools/rns KDIR="$BUILD" OUTPUT="$TOOLS" install
```

`DESTDIR` supports installation into a staging directory. Installation does
not start the service or replace the kernel. Existing configuration is retained.
The packager hashes the driver sources and verifies the actual module's version
before creating the manifest, which binds each delivered binary and target BTF.

Installed entry points include `rnsctl`, `rnsd` and `rns-probe`; applications
include `rns_api.h` and link `librns` with pthread support. Management tools own
configuration parsing, bundle verification, BPF loading and adoption. Their
source stays outside the driver. An unaccompanied `insmod rns.ko` does not
enable capture.

After preparing the configured device group and storage permissions:

```sh
sudo rnsctl check-config
sudo rnsctl start
sudo rnsctl status
sudo /usr/lib/rns/current/rns-probe
```

## Configuration and lifecycle

The management tools use `/etc/rns/rns.conf`, for example:

```ini
config_version=1
memory_limit_mb=2048
storage_root=/var/lib/rns
device_group=rns
log_level=info
# exclude_path=/absolute/path
```

Version 1 is required. The memory limit is a positive number of MiB; an empty
device group selects root-only access. Levels are error, warn, info and debug.
The management parser accepts `key=value`, blank lines and whole-line comments,
without shell expansion. Unknown and repeated scalar keys are errors. The
configuration is limited to 65536 bytes; at most 16 absolute exclusion paths
and 8192 packed bytes including terminators are accepted.

The runtime validates root ownership and mode 0600 for configuration, mode
0700 for storage, and non-writable visible ancestors. Successful SETUP fixes
an immutable configuration snapshot for the instance. Changes take effect
after a successful stop/start; adoption and stop use the running snapshot.
CREATE may extend exclusions but cannot cancel global exclusions.

The runtime becomes EMPTY (0), CONFIGURED (1), then READY (2). SETUP must
establish configuration, management ownership, attribution maps and the
complete BPF link contract before READY. If the owner exits, retained history
remains while new managed modifications are restricted. Adoption verifies the
original generation and configuration; a PID file alone is insufficient.

## Objects and task attribution

A workspace identifies an area, a session identifies a chain, and an event
identifies a turn of file changes. Checkpoints seal events. Restoration uses
a separate caller-generated 128-bit request ID. The SDK derives identities
from workspace/session strings; callers must keep their spelling stable.
The workspace is an identity and preparation location, not a capture pathname
boundary: attributed tasks may modify non-excluded files outside it.

CREATE prepares an area/session and registers a lifecycle task. It does not
attach business tasks. Lifecycle-task exit or explicit EXIT ends activity
without deleting history. DEL is a separate administrative discard operation.

Each actual TID has one effective attribution. Different threads of a process
may belong to different sessions. Attaching one thread does not relabel its
siblings or already admitted operations. A thread-group attach covers the
threads existing at that time, not a recursive tree or future request queue.
Per-thread attribution does not guarantee independent termination of live
thread groups containing multiple sessions.

The event selector has two meanings:

- Nonzero fixes the task to that event.
- Zero follows the chain's current event, for foreground work intentionally
  managed across checkpoint changes.

Background work must bind the actual worker TID to the nonzero event that
produced it. Carry that event with queued work. Do not replace it with the
event current when the worker eventually executes. A checkpoint does not
move a fixed worker to a new event, and sealed events may receive late records.
Fork propagation fixes children to the effective event at creation. Creation
and restore draining share admission handoff so admitted children are counted.

Existing thread-pool workers do not inherit merely because a listener or
requester is attributed. Unix stream connect propagation is a connection
boundary, not a per-message identity. Explicitly attach actual workers at
queue, connection-reuse and service work boundaries. `target_tid=0` means the
calling thread and is distinct from the event-zero convention.

Automatic IPC propagation uses the lifecycle Agent's effective UID recorded
at activation. For an ordinary Agent, both the connecting worker and the
listener must have that UID. Later credential changes cannot expand the
worker's propagation scope. A root Agent in the initial user namespace with
effective CAP_SYS_ADMIN may propagate across users, including through a
worker that has dropped privileges.

RNS checks this scope before reading, consuming or allocating the listener's
attribution. Outside the scope, it skips propagation, preserves the listener's
existing attribution and leaves native IPC behavior unchanged. This policy
does not grant credentials to workers: RESTORE still checks the actual caller.

## Capture, checkpoints and persistence

BPF consumes attribution requests and invokes the driver's kfuncs. File
methods are wrapped where sleepable capture must obtain preimages. Permission
checks alone do not establish that a filesystem operation completed.

Writes retain old bytes and original size as needed. Unlink and replacement
retain original inodes through private hard links on the source filesystem.
Inode identity and old contents are separate recovery materials; this is not
a full-file snapshot. Mandatory capture allocation failure rejects the
managed modification. Short writes and failed operations with partial effects
are recorded according to actual effects.

CKPT seals the current event and prepares its successor, returning the sealed
ID. Explicit empty checkpoints remain visible. CKPT is not a directory copy,
a background-work completion barrier, or necessarily a disk save.

`memory_limit_mb` bounds RNS-owned data and metadata allocations, including
reservations and a fixed reclaim workspace. The existing configuration and disk
format are unchanged. The default data share is three quarters of the total;
metadata receives the remainder. Small configurations reserve at least the
reclaim workspace plus 128 KiB for metadata, reducing the data share. The
workspace is reserved within the metadata share and cannot be used by business
allocations. Linux page cache, existing task objects and ordinary kernel I/O
bookkeeping are outside this RNS allocation quota.

A dedicated kernel thread selects completed records, saves and confirms them,
installs their disk references, and frees their resident data. It also unloads
eligible sealed metadata. The thread can save completed records in an open
event; checkpointing is not required for data reclaim. Foreground CKPT and file
operations do not perform active eviction. Permanent disk references and indexes
remain ordinary metadata; their storage is prepared before publication rather
than allocated from the reclaim workspace.

Before a supported synchronous write or truncation, RNS reserves the complete
required preimage charge. If that single request exceeds the entire data quota,
it returns `ENOMEM` without performing the native modification. If the request
fits but current free data quota is insufficient, the caller waits interruptibly
for background reclaim. It retains no RNS prewrite reservation, event gate or
capture lock while waiting and rechecks attribution and the required range before
admission. A signal interrupts the wait; control-state changes invalidate old
admission attempts. Metadata shortage and physical allocation failure return
`ENOMEM` directly. Storage errors during reclaim remain storage errors and do
not discard the original history.

A previous reclaim error does not reject a new request whose complete preimage
already fits the available data quota. Requests that still need reclaim receive
the actual error and notify the worker to retry. Existing waiters retain failures
from their own error generation; accepting a new request does not fabricate a
successful reclaim or clear the last-error diagnostics.

If a new RESTORE cannot prepare its control resources before task termination
or replay begins, it rejects that attempt and releases its temporary freeze and
request ownership. There is no accepted request to QUERY or CONTINUE; the caller
can retry START with the same request ID after reclaim makes metadata available.
Failures after execution begins retain the original progress for CONTINUE.

The read-only `/sys/module/rns/parameters/memory_status` reports DATA, META and
workspace limits, actual charges, outstanding reservations, waiting writers,
reclaim errors and progress. META used/reserved exclude the separately reported
workspace; together they fit the metadata share. Allocation charges include
allocator size classes or vmalloc pages, and quota is returned after physical
release. A quota controls RNS allocations; it cannot guarantee that Linux has
physical memory available for every admitted allocation.

Storage contains an area manifest and per-chain event files:

```text
storage_root/area_id/manifest
storage_root/area_id/events/chain_id/event_id.rns
```

Records have versioned fixed-width encoding, explicit byte order and integrity
checks. Pointers and native structure padding are not the disk format. Readers
validate identity, lengths, confirmed ranges and integrity independently of
filenames. Cold history does not need permanently resident per-event objects.

Spill confirms stable records before replacing resident materials with disk
references. Late records append to their fixed event. Consumption and physical
reclamation are separate: inverse operations require confirmed consumption
before history disappears. Files and retention links are reclaimed after
readers, producers and continuation references finish. Cleanup failures remain
retryable while other reclaimable events proceed; unconsumed history is not
automatically deleted to free space.

Normal restart reads confirmed STOPPED storage. It does not restore old task
identities or automatically roll back business files. Arbitrary power-loss
recovery and cross-restart continuation of incomplete restores are outside
this interface.

## Application SDK

Include `rns_api.h` and link with `-lrns -pthread`. Public functions return
zero on success, or -1 with errno on failure. They prepare and validate ioctl
inputs; their structures are not aliases of device structures.

| Function | Purpose |
| --- | --- |
| `rns_create` | Prepare workspace/session and lifecycle registration |
| `rns_attach` | Bind a TID or existing thread group to an event |
| `rns_detach` | Remove attribution without discarding history |
| `rns_cur_event` | Query the current event without creating or binding one |
| `rns_ckpt` | Seal a turn and return its ID |
| `rns_list` | Read one area or exact-session history view |
| `rns_restore` | Start, query or continue an explicitly identified restore |
| `rns_exit` | End session activity while retaining history |
| `rns_del` | Administratively discard area history |
| `rns_del_corrupt` | Explicitly discard eligible corrupt STOP history without replay |

For an immediately executed worker, query the current event and explicitly
bind the actual TID before its managed I/O:

```c
#define _GNU_SOURCE
#include <rns_api.h>
#include <errno.h>
#include <stdint.h>
#include <unistd.h>

int bind_worker(const char *workspace, const char *session)
{
	uint64_t event;

	if (rns_cur_event(workspace, session, &event))
		return -1;
	if (!event) {
		errno = ENOENT;
		return -1;
	}
	return rns_attach(workspace, session, gettid(),
			  RNS_API_TASK_THREAD, event);
}
```

The lifecycle task must remain alive. For queued work, pass the originating
event with the work item instead of querying the current event at execution.

## Restoration

Restoring to event E preserves E and undoes later selected changes. A baseline
target of zero undoes selected retained history. The default scope cascades
within an area; SESSION_ONLY selects one session and adds no shared-file
isolation. Replay follows original global reverse operation order rather than
grouping by session or disk-commit generation.

Use an unmanaged restore controller. Registered background tasks of affected
sessions are stopped even if their originating turn is retained. Independently
registered unaffected processes remain outside that plan. Capture attribution
and termination registration are distinct: ordinary following ATTACH does not
itself register a background task for termination. The caller and its ancestors
are protected.

START establishes the request ID, original target and scope. QUERY observes
without advancing. CONTINUE resumes the same ID with START-only fields cleared.
The SDK does not silently retry or choose another request. Phases are:

1. DRAIN: terminate registered tasks and drain admitted operations.
2. REPLAY: execute inverses while retaining sub-operation progress.
3. COMMIT: confirm consumption and publish history state.
4. DONE: required confirmation and cleanup have completed.

Termination and inflight draining share a five-second wait budget per call,
not a replay timeout. Timeout preserves request, phase and materials. Later
task exit does not resume automatically; explicit CONTINUE is required.

After partial failure retain the ID and inspect only output groups marked in
`valid_fields`. Successful QUERY means the query was answered, not that restore
finished. Retained operation errors and transport/copy errors are separate.
Task reports are cumulative: each successfully signalled and exited process is
reported once; QUERY does not consume the report. Output capacity limits
reporting, not processing.

A failed area restore retains its workspace admission gate until DONE or
administrative DEL of the area. QUERY or removal of the immediate fault does
not reopen it. Ordinary DEL rejects active replay or other users that prevent
exclusive cleanup; an idle retained failed request does not itself prevent
DEL. A successful DEL retires the whole area and its restore requests
without replay.

Excluded unrelated work retains native behavior. Consumed fixed events are not
recreated or rebound by later writes.

### Discarding corrupt STOP history

If a corrupt round header prevents an area saved by STOP from loading, an
administrator can explicitly discard its history once the runtime is ready:

```sh
sudo rnsctl del --discard-corrupt-history /absolute/workspace
```

This operation requires CAP_SYS_ADMIN, an unloaded area, a valid STOP state and
manifest, and exactly one corrupt round header listed in that manifest. The
kernel uses the manifest's committed bounds and verifies record headers,
indices and history link routes before removing the links. It refuses cleanup
if it cannot establish link ownership. This discards all retained checkpoints
and backups for the area without modifying workspace files, replaying events
or retaining an archive.

The SDK entry point is `rns_del_corrupt(workspace)`; direct ioctl callers set
`RNS_DEL_CORRUPT` in the DEL flags. This is separate from ordinary DEL of a
loaded area. An error can leave cleanup incomplete;
address the error and retry with the same option and workspace. Do not attempt
to repair the corrupt header during cleanup. Only a successful return confirms
deletion; an absent area is not a success receipt. After success, use CREATE and
ATTACH to start capturing new work and rebuild checkpoint selections from a
fresh LIST instead of reusing old IDs.

## Stop and diagnostics

Call EXIT for every workspace session and stop background work before
stopping the service. An active session makes STOP return EBUSY before
saving begins; the instance remains ready so callers can finish EXIT.
EXIT can leave deferred cleanup pending for an empty session. If STOP
encounters that cleanup, it returns EAGAIN and the kernel reports
"session exit cleanup is pending; retry stop". Retry STOP explicitly after
cleanup completes. Saving and unloading remain incomplete until that
retry succeeds. Other missing-chain errors retain their original errno.
The runtime saves history, releases resources and attempts ordinary
module removal. Saving and unloading are independent confirmations. An idle
wrapped descriptor can retain module references after saving; its final close
releases those references so ordinary `rmmod rns` can succeed. Inflight I/O must
drain first.

An incomplete restore causes normal stop to return EBUSY with the instance
and request retained. Before retrying stop, continue to DONE or use ordinary
DEL if an administrator explicitly chooses to discard the area's history.
Killing the controller is not cancellation. A save error is not successful
saving. If the caller stops trying to save and unloads, unsaved changes have
no restoration guarantee, including later unsaved modifications of previously
saved files.

SAVE_AND_STOP reports idle, draining, saving, saved or failed, with retained
error information. Kernel SAVED does not unload the module. The
runtime performs module removal. Absence of a module does not prove a previous
save succeeded; retain the original stop receipt. Runtime ownership denotes
the management descriptor, not the querying caller's privileges.

The deployment probe exercises managed write, checkpoint, restore
and deletion, printing `RNS_M7_PROBE=0` on success. It is an operational
diagnostic rather than a complete filesystem acceptance suite. Normal kernel
signature and authorization rules remain effective.

## Device ABI

Use `fs/rns/include/rns.h`; do not duplicate structure layouts or
command numbers. The ioctl magic is `0x52`, ABI version 1:

| Command | Number | Purpose |
| --- | --- | --- |
| CREATE | 0x01 | Prepare area/session and lifecycle registration |
| ATTACH | 0x02 | Attribute a TID or existing thread group |
| DETACH | 0x03 | Remove attribution while retaining history |
| CUREVENT | 0x04 | Query current event |
| CKPT | 0x05 | Seal the current event |
| LIST | 0x06 | Read consistent area or session history |
| RESTORE | 0x07 | Start, query or continue inverse replay |
| EXIT | 0x08 | End activity while retaining history |
| DEL | 0x09 | Administratively discard area history; `RNS_DEL_CORRUPT` selects explicit corrupt STOP history cleanup |
| SETUP | 0x0a | Configure, install map, ready, query or adopt |
| SAVE_AND_STOP | 0x0b | Request, query, cancel or resume saving |

Inputs use fixed-width integers and aligned 64-bit user addresses. Zero
reserved and unused fields. SDK structures are not aliases of ioctl
structures. An output-copy error does not prove absence of side effects.
LIST, SETUP and SAVE_AND_STOP responses require `response_valid`; RESTORE
uses its validity mask.

The one-shot `areas_cap` and `killed_buf_cap` result arrays are limited to
`RNS_REPORT_MAX` entries per ioctl. Larger capacities return `E2BIG` before
allocation or operation. This bounds kernel memory even for privileged callers
with malformed requests. The limit applies only to copied status rows: STOP
still processes every area, and RESTORE still processes all selected tasks.
`areas_count` and `killed_count` report the total; when the total exceeds the
requested capacity, only the first `areas_cap` or `killed_buf_cap` rows fit.

LIST begins with zero version and offset. Continue with returned version and
cursor, clearing `response_valid` before each request. Pages contain at most
1024 entries. Concurrent history change returns EAGAIN and requires the caller
to decide whether to start another view.

SETUP actions are CONFIG (1), MAP (2), READY (3), QUERY (4), ADOPT (5). SETUP
requires administrative privilege; management actions verify ownership and
generation. SAVE_AND_STOP actions are REQUEST (1), QUERY (2), CANCEL (3).
REQUEST explicitly continues an errored save; cancellation checks ownership,
generation and state. Ordinary SDK descriptor close is neither EXIT nor DEL.

During STOP, when both the workspace file and history storage are on ext4,
RNS can batch ordinary overwrites in the same checkpoint. Each batch is
limited to 32 records and 512 KiB of encoded data. Other operations remain
on the single-record path.

If a batch header may have been written when STOP fails, a repeat REQUEST
confirms the same candidate. CANCEL and DEL also confirm it before thawing
or deleting history; a confirmation error prevents either from proceeding.
This does not extend the recovery guarantees for sudden power loss.

## Driver structure

`rns_main.c` validates requests and coordinates lifecycle. `rns_tcc.c` owns
areas, chains, attribution and admission. `rns_capture.c` and `rns_runtime.c`
own capture, completion and runtime hook validation. `rns_path.c` and
`rns_budget.c` manage object identity and resident history accounting.
`rns_cr.c` implements checkpoints and inverse replay; `rns_persist.c` handles
confirmed disk records and reclamation. All link into the single `rns` module.

Development test carriers, fault wrappers, machine-specific records and the
userspace implementation are not driver runtime components.
