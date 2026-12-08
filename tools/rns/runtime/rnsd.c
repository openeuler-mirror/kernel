// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/magic.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>
#include "util.h"
#include "config.h"
#include "platform.h"
#include "rns_runtime_hooks.h"

#define HOOK_NAME(name, target, type, sleep) name,
static const char *const hooks[] = { RNS_REQUIRED_HOOKS(HOOK_NAME) };
#undef HOOK_NAME
#define HOOKS ARRAY_SIZE(hooks)

struct runtime {
	struct bpf_object *object;
	struct bpf_link *links[HOOKS];
	struct rns_config *config;
	int fds[HOOKS], seed, device, lock, socket, signal, directory;
	bool removed[HOOKS], seed_removed;
	bool pins_created, loaded, started, idle;
	uint64_t generation;
};

static unsigned int verbosity = RNS_LOG_INFO;

static int bpf_log(enum libbpf_print_level level, const char *format, va_list args)
{
	if (level == LIBBPF_DEBUG && verbosity != RNS_LOG_DEBUG)
		return 0;
	if (level == LIBBPF_INFO && verbosity < RNS_LOG_INFO)
		return 0;
	/* Preserve complete verifier diagnostics. */
	return vdprintf(STDERR_FILENO, format, args);
}

static int pin_path(char *path, size_t bytes, size_t index)
{
	int count = snprintf(path, bytes, RNS_PINS "/link-%zu", index);

	if (count < 0 || (size_t)count >= bytes) {
		errno = EOVERFLOW;
		return -1;
	}
	return 0;
}

static int object_same(int original, const char *path, bool map)
{
	union { struct bpf_map_info map; struct bpf_link_info link; } a = {}, b = {};
	uint32_t size = map ? sizeof(a.map) : sizeof(a.link);
	int fd = bpf_obj_get(path), ret, error;

	if (fd < 0)
		return -1;
	ret = bpf_obj_get_info_by_fd(original, &a, &size);
	size = map ? sizeof(b.map) : sizeof(b.link);
	if (!ret)
		ret = bpf_obj_get_info_by_fd(fd, &b, &size);
	if (!ret && (map ? a.map.id != b.map.id : a.link.id != b.link.id)) {
		errno = ESTALE;
		ret = -1;
	}
	error = errno;
	close(fd);
	errno = error;
	return ret;
}

static int pins_validate(bool allow_missing);

static int unpin(struct runtime *runtime)
{
	char path[128];

	/* Verify every owned pin before removing any; never traverse other pins. */
	if (pins_validate(true))
		return -1;
	if (!runtime->seed_removed &&
	    object_same(runtime->seed, RNS_PINS "/seed", true)) {
		if (errno != ENOENT)
			return -1;
		runtime->seed_removed = true;
	}
	for (size_t i = 0; i < HOOKS; i++) {
		if (runtime->removed[i])
			continue;
		if (pin_path(path, sizeof(path), i))
			return -1;
		if (object_same(runtime->fds[i], path, false)) {
			if (errno != ENOENT)
				return -1;
			runtime->removed[i] = true;
		}
	}
	for (size_t i = 0; i < HOOKS; i++) {
		if (runtime->removed[i])
			continue;
		pin_path(path, sizeof(path), i);
		if (unlink(path) && errno != ENOENT)
			return -1;
		runtime->removed[i] = true;
	}
	if (!runtime->seed_removed && unlink(RNS_PINS "/seed") && errno != ENOENT)
		return -1;
	runtime->seed_removed = true;
	if (rmdir(RNS_PINS) && errno != ENOENT)
		return -1;
	return 0;
}

static void resources_close(struct runtime *runtime)
{
	for (size_t i = 0; i < HOOKS; i++) {
		if (runtime->links[i])
			bpf_link__destroy(runtime->links[i]);
		else if (runtime->fds[i] >= 0)
			close(runtime->fds[i]);
		runtime->fds[i] = -1;
		runtime->links[i] = NULL;
	}
	if (runtime->object)
		bpf_object__close(runtime->object);
	else if (runtime->seed >= 0)
		close(runtime->seed);
	runtime->object = NULL;
	runtime->seed = -1;
	if (runtime->device >= 0)
		close(runtime->device);
	runtime->device = -1;
}

static int configure_device(struct runtime *runtime)
{
	const char *group = (const char *)runtime->config->data + runtime->config->storage_bytes;
	struct group *entry = NULL;

	if (*group) {
		entry = getgrnam(group);
		if (!entry) {
			errno = ENOENT;
			return -1;
		}
	}
	/* misc's add event carries 0600 and must finish before this grant. */
	if (rns_device_settle() ||
	    fchown(runtime->device, 0, entry ? entry->gr_gid : 0) ||
	    fchmod(runtime->device, entry ? 0660 : 0600))
		return -1;
	return 0;
}

static int load_bpf(struct runtime *runtime)
{
	struct bpf_program *program;
	struct bpf_map *map;
	struct statfs filesystem;
	char path[128];
	size_t programs = 0;
	int ret;

	if (statfs("/sys/fs/bpf", &filesystem) || filesystem.f_type != BPF_FS_MAGIC) {
		errno = ENODEV;
		return -1;
	}
	if (mkdir(RNS_PINS, 0700))
		return -1;
	runtime->pins_created = true;
	runtime->object = bpf_object__open_file(RNS_PACKAGE "/rns.bpf.o", NULL);
	ret = libbpf_get_error(runtime->object);
	if (ret) {
		runtime->object = NULL;
		errno = -ret;
		return -1;
	}
	ret = bpf_object__load(runtime->object);
	if (ret) {
		errno = -ret;
		fprintf(stderr, "BPF load failed: %s (see verifier diagnostics)\n",
			strerror(errno));
		return -1;
	}
	bpf_object__for_each_program(program, runtime->object)
		programs++;
	if (programs != HOOKS) {
		errno = ELIBBAD;
		return -1;
	}
	map = bpf_object__find_map_by_name(runtime->object, "rns_seed_map");
	if (!map) {
		errno = ELIBBAD;
		return -1;
	}
	runtime->seed = bpf_map__fd(map);
	if (bpf_obj_pin(runtime->seed, RNS_PINS "/seed"))
		return -1;
	for (size_t i = 0; i < HOOKS; i++) {
		program = bpf_object__find_program_by_name(runtime->object, hooks[i]);
		if (!program) {
			errno = ELIBBAD;
			return -1;
		}
		runtime->links[i] = bpf_program__attach(program);
		ret = libbpf_get_error(runtime->links[i]);
		if (ret) {
			runtime->links[i] = NULL;
			errno = -ret;
			fprintf(stderr, "BPF attach %s failed: %s\n", hooks[i], strerror(errno));
			return -1;
		}
		runtime->fds[i] = bpf_link__fd(runtime->links[i]);
		if (pin_path(path, sizeof(path), i) || bpf_obj_pin(runtime->fds[i], path))
			return -1;
	}
	return 0;
}

/**
 * pins_validate - validate the private pin directory under a native bpffs root
 * @allow_missing: accept an absent private child while retaining bpffs checks
 * Return: Zero or -1/errno. Native bpffs may have a root-owned
 * sticky 1777 root; its root-owned private child cannot be replaced by peers.
 */
static int pins_validate(bool allow_missing)
{
	struct stat status;
	struct statfs filesystem;
	int anchor, parent = -1, fd = -1, error, ret = -1;

	anchor = rns_open_trusted("/sys/fs", O_RDONLY | O_DIRECTORY);
	if (anchor < 0) {
		if (errno == ENOENT)
			errno = ENODEV;
		return -1;
	}
	parent = openat(anchor, "bpf", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (parent < 0) {
		if (errno == ENOENT)
			errno = ENODEV;
		goto out;
	}
	if (fstat(parent, &status) || fstatfs(parent, &filesystem))
		goto out;
	if (filesystem.f_type != BPF_FS_MAGIC || status.st_uid ||
	    ((status.st_mode & 0022) && !(status.st_mode & S_ISVTX))) {
		errno = EPERM;
		goto out;
	}
	fd = openat(parent, "rns", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0) {
		if (allow_missing && errno == ENOENT)
			ret = 0;
		goto out;
	}
	if (fstat(fd, &status))
		goto out;
	if (status.st_uid || status.st_gid || (status.st_mode & 07777) != 0700)
		errno = EPERM;
	else
		ret = 0;
out:
	error = errno;
	if (parent >= 0)
		close(parent);
	close(anchor);
	errno = error;
	if (fd >= 0)
		close(fd);
	return ret;
}

/*
 * Remove the pins of a setup that was killed before READY. Callers hold the
 * instance lock and the kernel reports no runtime, so no manager owns them.
 * Only this runtime's names are removed; any other entry keeps the directory.
 */
static int stale_pins_remove(void)
{
	char path[128];

	if (access(RNS_PINS, F_OK))
		return errno == ENOENT ? 0 : -1;
	if (pins_validate(false))
		return -1;
	for (size_t i = 0; i < HOOKS; i++) {
		if (pin_path(path, sizeof(path), i) || (unlink(path) && errno != ENOENT))
			return -1;
	}
	if (unlink(RNS_PINS "/seed") && errno != ENOENT)
		return -1;
	return rmdir(RNS_PINS);
}

static int adopt_bpf(struct runtime *runtime)
{
	char path[128];

	if (pins_validate(true))
		return -1;
	runtime->seed = bpf_obj_get(RNS_PINS "/seed");
	if (runtime->seed < 0) {
		if (errno != ENOENT)
			return -1;
		runtime->seed = -1;
	}
	runtime->seed_removed = runtime->seed < 0;
	for (size_t i = 0; i < HOOKS; i++) {
		if (pin_path(path, sizeof(path), i))
			return -1;
		runtime->fds[i] = bpf_obj_get(path);
		if (runtime->fds[i] < 0) {
			if (errno != ENOENT)
				return -1;
			runtime->fds[i] = -1;
		}
		runtime->removed[i] = runtime->fds[i] < 0;
	}
	/* The kernel validates its retained objects when a userspace pin is gone. */
	return rns_admin_adopt(runtime->device, runtime->generation, runtime->seed,
			       runtime->fds, HOOKS);
}

static int start(struct runtime *runtime, bool stop_only)
{
	static const char busy_msg[] =
		"History saved; old RNS module busy. Close open /dev/rns descriptors and retry.\n";
	struct rns_setup query;
	struct rns_config *pending = NULL;
	char build_id[65];
	int module, storage = -1, ret = -1, error;

	if (rns_bundle_verify(build_id))
		return -1;

load_runtime:
	if (rns_module_matches(build_id)) {
		if (errno != ENOENT || stop_only)
			return -1;
		/* Parse before loading or changing any capture objects. */
		if (rns_config_read_start(&runtime->config))
			return -1;
		module = rns_open_trusted(RNS_PACKAGE "/rns.ko", O_RDONLY);
		if (module < 0)
			return -1;
		ret = syscall(SYS_finit_module, module, "", 0);
		error = errno;
		close(module);
		errno = error;
		if (ret)
			return -1;
		ret = -1;
		runtime->loaded = true;
		if (rns_module_matches(build_id))
			return -1;
	}
	runtime->device = rns_device_open();
	if (runtime->device < 0 || rns_admin_query(runtime->device, &query, &pending))
		return -1;
	if (query.runtime_flags & RNS_RUNTIME_OWNER) {
		errno = EBUSY;
		goto out;
	}
	if (query.runtime_flags & RNS_RUNTIME_STARTED) {
		struct rns_save_and_stop stop = {
			.action = RNS_STOP_QUERY, .generation = query.generation_out,
		};

		if (!pending) {
			errno = EPROTO;
			goto out;
		}
		free(runtime->config);
		runtime->config = pending;
		pending = NULL;
		runtime->generation = query.generation_out;
		if (!stop_only) {
			if (rns_config_read_start(&pending))
				goto out;
			if (pending->bytes != runtime->config->bytes ||
			    memcmp(pending, runtime->config, pending->bytes)) {
				errno = EBUSY;
				goto out;
			}
		}
		verbosity = runtime->config->log_level;
		if (ioctl(runtime->device, RNS_SAVE_AND_STOP, &stop) || !stop.response_valid)
			goto out;
		if (!stop_only && stop.state_out == RNS_STOP_SAVED && pins_validate(false)) {
			if (errno != ENOENT)
				goto out;
			/*
			 * STOP already saved history and removed its pins.
			 * Finish ordinary teardown before loading a fresh runtime.
			 */
			resources_close(runtime);
			free(runtime->config);
			runtime->config = NULL;
			free(pending);
			pending = NULL;
			runtime->generation = 0;
			if (rns_unload()) {
				error = errno;
				if (error == EAGAIN || error == EBUSY)
					fputs(busy_msg, stderr);
				errno = error;
				goto out;
			}
			runtime->loaded = false;
			goto load_runtime;
		}
		ret = adopt_bpf(runtime);
		if (!ret) {
			runtime->started = true;
			if (!stop_only && (!rns_admin_query(runtime->device, &query, NULL) ?
			    query.state_out != RNS_STATE_READY : true)) {
				errno = EAGAIN;
				ret = -1;
			}
		}
		goto out;
	}
	if (stale_pins_remove())
		goto out;
	if (stop_only) {
		/* Setup never completed, so there is no history to save. */
		runtime->idle = true;
		ret = 0;
		goto out;
	}
	if (!runtime->config && rns_config_read_start(&runtime->config))
		goto out;
	verbosity = runtime->config->log_level;
	storage = rns_storage_open((const char *)runtime->config->data);
	if (storage < 0 || configure_device(runtime) || load_bpf(runtime))
		goto out;
	ret = rns_admin_setup(runtime->device, runtime->config, storage, runtime->seed,
			      runtime->fds, HOOKS, &runtime->generation);
	if (!ret) {
		runtime->started = true;
	} else {
		error = errno;
		if (!rns_admin_query(runtime->device, &query, NULL) &&
		    (query.runtime_flags & RNS_RUNTIME_STARTED))
			runtime->started = true;
		errno = error;
	}
out:
	error = errno;
	free(pending);
	if (storage >= 0)
		close(storage);
	errno = error;
	return ret;
}

static int save(struct runtime *runtime, struct rns_rpc_result *reply)
{
	struct rns_save_and_stop result;
	int ret, error;

	*reply = (struct rns_rpc_result) { .version = RNS_RPC_VERSION };
	ret = rns_admin_stop(runtime->device, runtime->generation, &result);
	error = errno;
	if (result.response_valid)
		reply->areas = result.areas_count;
	if (ret || !result.response_valid || result.state_out != RNS_STOP_SAVED) {
		reply->error = ret ? error : EPROTO;
		return -1;
	}
	reply->saved = 1;
	if (unpin(runtime)) {
		reply->error = errno;
		return -1;
	}
	resources_close(runtime);
	ret = rns_unload();
	reply->unloaded = !ret;
	reply->error = ret ? errno : 0;
	return ret;
}

/* Unload a module whose setup never completed; it holds no history. */
static int idle_stop(struct runtime *runtime, struct rns_rpc_result *reply)
{
	int ret;

	*reply = (struct rns_rpc_result) { .version = RNS_RPC_VERSION, .saved = 1 };
	resources_close(runtime);
	ret = rns_unload();
	reply->unloaded = !ret;
	reply->error = ret ? errno : 0;
	return ret;
}

static int listen_control(struct runtime *runtime)
{
	struct sockaddr_un address = { .sun_family = AF_UNIX, .sun_path = RNS_SOCKET };
	int fd;
	FILE *pidfile;

	/* The flock establishes ownership before stale endpoint replacement. */
	if (unlink(RNS_SOCKET) && errno != ENOENT)
		return -1;
	fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	runtime->socket = fd;
	if (bind(fd, (struct sockaddr *)&address, sizeof(address)) ||
	    chmod(RNS_SOCKET, 0600) || listen(fd, 8))
		return -1;
	fd = openat(runtime->directory, "pid", O_WRONLY | O_CREAT | O_TRUNC |
		    O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0)
		return -1;
	pidfile = fdopen(fd, "w");
	if (!pidfile) {
		close(fd);
		return -1;
	}
	int ret = fprintf(pidfile, "%d\n", getpid()) < 0 ? -1 : 0;

	if (fclose(pidfile))
		ret = -1;
	return ret;
}

static void startup_pins_remove(struct runtime *runtime)
{
	char path[128];

	/* A new, exclusively created directory has no pre-existing objects. */
	if (!runtime->pins_created || runtime->started)
		return;
	for (size_t i = 0; i < HOOKS; i++) {
		pin_path(path, sizeof(path), i);
		if (runtime->fds[i] >= 0 && !object_same(runtime->fds[i], path, false))
			unlink(path);
	}
	if (runtime->seed >= 0 && !object_same(runtime->seed, RNS_PINS "/seed", true))
		unlink(RNS_PINS "/seed");
	rmdir(RNS_PINS);
}

static void serve(struct runtime *runtime)
{
	struct pollfd fds[] = {
		{ .fd = runtime->socket, .events = POLLIN },
		{ .fd = runtime->signal, .events = POLLIN },
	};
	struct rns_rpc_result reply;

	for (;;) {
		if (poll(fds, 2, -1) < 0) {
			if (errno == EINTR)
				continue;
			/* Retain the holder instead of tearing down on an I/O fault. */
			pause();
			continue;
		}
		if (fds[1].revents & POLLIN) {
			struct signalfd_siginfo signal;

			if (read(runtime->signal, &signal, sizeof(signal)) == sizeof(signal)) {
				int ret = save(runtime, &reply);

				if (!ret || runtime->device < 0)
					return;
			}
		}
		if (fds[0].revents & POLLIN) {
			struct rns_rpc request;
			int peer, client = accept4(runtime->socket, NULL, NULL, SOCK_CLOEXEC);
			int ret = -1;

			if (client < 0)
				continue;
			peer = rns_peer_authorize(client);
			reply = (struct rns_rpc_result) {
				.version = RNS_RPC_VERSION, .error = EPERM,
			};
			if (peer >= 0) {
				/* A local authorized peer cannot block accepting forever. */
				struct pollfd input = { .fd = client, .events = POLLIN };

				if (poll(&input, 1, 5000) == 1 &&
				    recv(client, &request, sizeof(request),
					 MSG_TRUNC) == sizeof(request) &&
				    request.version == RNS_RPC_VERSION && request.action == 1)
					ret = save(runtime, &reply);
				else
					reply.error = EPROTO;
				close(peer);
			}
			send(client, &reply, sizeof(reply), MSG_NOSIGNAL);
			close(client);
			if (!ret || (reply.saved && runtime->device < 0))
				return;
		}
	}
}

static void startup_reply(const struct rns_rpc_result *reply)
{
	ssize_t bytes;

	do {
		bytes = write(3, reply, sizeof(*reply));
	} while (bytes < 0 && errno == EINTR);
	if (bytes != (ssize_t)sizeof(*reply))
		fprintf(stderr, "runtime reply: %s\n",
			strerror(bytes < 0 ? errno : EIO));
	close(3);
}

/**
 * main - retain one real capture runtime until a confirmed complete stop
 * @argc: internal invocation length
 * @argv: fixed start/stop operation; fd 3 carries the parent's result
 * Return: Zero only for completed management, never a partially ready instance.
 */
int main(int argc, char **argv)
{
	struct runtime runtime = { .seed = -1, .device = -1, .lock = -1,
		.socket = -1, .signal = -1, .directory = -1 };
	struct rns_rpc_result reply = { .version = RNS_RPC_VERSION };
	sigset_t mask;
	bool stop_only;
	int ret = -1, nullfd;

	for (size_t i = 0; i < HOOKS; i++)
		runtime.fds[i] = -1;
	if (argc != 2 || (strcmp(argv[1], "--start") && strcmp(argv[1], "--stop")))
		return 2;
	stop_only = !strcmp(argv[1], "--stop");
	umask(0077);
	if (setsid() < 0)
		goto failed;
	sigemptyset(&mask);
	sigaddset(&mask, SIGTERM);
	sigaddset(&mask, SIGINT);
	if (sigprocmask(SIG_BLOCK, &mask, NULL))
		goto failed;
	signal(SIGPIPE, SIG_IGN);
	runtime.signal = signalfd(-1, &mask, SFD_CLOEXEC);
	runtime.directory = rns_prepare_run();
	if (runtime.signal < 0 || runtime.directory < 0)
		goto failed;
	runtime.lock = openat(runtime.directory, "instance", O_RDWR | O_CREAT |
			      O_CLOEXEC | O_NOFOLLOW, 0600);
	if (runtime.lock < 0 || flock(runtime.lock, LOCK_EX | LOCK_NB))
		goto failed;
	libbpf_set_print(bpf_log);
	if (start(&runtime, stop_only) || listen_control(&runtime))
		goto failed;
	if (stop_only) {
		ret = runtime.idle ? idle_stop(&runtime, &reply) : save(&runtime, &reply);
		startup_reply(&reply);
		if (!ret || runtime.device < 0)
			goto out;
	} else {
		reply.error = 0;
		startup_reply(&reply);
	}
	nullfd = open("/dev/null", O_RDWR | O_CLOEXEC);
	if (nullfd >= 0) {
		dup2(nullfd, 0);
		dup2(nullfd, 1);
		dup2(nullfd, 2);
		if (nullfd > 2)
			close(nullfd);
	}
	serve(&runtime);
	ret = 0;
	goto out;
failed:
	reply.error = errno ?: EIO;
	fprintf(stderr, "runtime setup: %s\n", strerror(reply.error));
	startup_reply(&reply);
	startup_pins_remove(&runtime);
out:
	resources_close(&runtime);
	if (runtime.socket >= 0) {
		close(runtime.socket);
		unlink(RNS_SOCKET);
		unlinkat(runtime.directory, "pid", 0);
	}
	if (runtime.loaded && !runtime.started && rns_unload())
		ret = -1;
	if (runtime.signal >= 0)
		close(runtime.signal);
	if (runtime.lock >= 0)
		close(runtime.lock);
	if (runtime.directory >= 0)
		close(runtime.directory);
	free(runtime.config);
	return ret ? 1 : 0;
}
