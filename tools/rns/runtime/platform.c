// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "util.h"
#include "config.h"
#include "platform.h"

#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif

/**
 * rns_wait_child - reap the exact child and require a successful normal exit
 * @child: owned child PID, never read from a persistent PID file
 * Return: Zero or -1/errno.
 */
static int rns_wait_child(pid_t child)
{
	int status;
	pid_t ret;

	do {
		ret = waitpid(child, &status, 0);
	} while (ret < 0 && errno == EINTR);
	if (ret < 0)
		return -1;
	if (!WIFEXITED(status) || WEXITSTATUS(status)) {
		errno = EIO;
		return -1;
	}
	return 0;
}

static int hash_fd(int fd, char hash[65])
{
	char line[128];
	int pipefd[2], error, ret = -1;
	ssize_t used = 0, bytes;
	pid_t child;

	if (pipe2(pipefd, O_CLOEXEC))
		return -1;
	child = fork();
	if (!child) {
		if (dup2(fd, 0) < 0 || dup2(pipefd[1], 1) < 0)
			_exit(127);
		execl("/usr/bin/sha256sum", "sha256sum", (char *)NULL);
		_exit(127);
	}
	close(pipefd[1]);
	if (child < 0)
		goto out;
	while (used < (ssize_t)sizeof(line) - 1) {
		bytes = read(pipefd[0], line + used, sizeof(line) - 1 - used);
		if (bytes < 0 && errno == EINTR)
			continue;
		if (bytes <= 0)
			break;
		used += bytes;
	}
	if (rns_wait_child(child))
		goto out;
	if (used < 66 || line[64] != ' ') {
		errno = EPROTO;
		goto out;
	}
	for (int i = 0; i < 64; i++) {
		if (!((line[i] >= '0' && line[i] <= '9') ||
		      (line[i] >= 'a' && line[i] <= 'f'))) {
			errno = EPROTO;
			goto out;
		}
	}
	memcpy(hash, line, 64);
	hash[64] = 0;
	ret = 0;
out:
	error = errno;
	close(pipefd[0]);
	errno = error;
	return ret;
}

static int hash_path(const char *path, char hash[65], bool trusted)
{
	int fd = trusted ? rns_open_trusted(path, O_RDONLY) :
		open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	int ret, error;

	if (fd < 0)
		return -1;
	ret = hash_fd(fd, hash);
	error = errno;
	close(fd);
	errno = error;
	return ret;
}

/**
 * rns_bundle_verify - verify one installed component set against the live kernel
 * @build_id: output source identity, also embedded in MODULE_VERSION
 * Return: Zero or -1/errno; no loading, compilation or configuration effects.
 */
int rns_bundle_verify(char build_id[65])
{
	static const char *const files[] = {
		"rns.ko", "rns.bpf.o", "rnsctl", "rnsd", "rns-probe",
		"librns.a", "librns.so",
	};
	struct utsname system;
	char line[PATH_MAX + 128], actual[65], path[PATH_MAX];
	unsigned int seen = 0;
	int fd, ret = -1, error;
	FILE *stream;

	fd = rns_open_trusted(RNS_PACKAGE "/manifest", O_RDONLY);
	if (fd < 0)
		return -1;
	stream = fdopen(fd, "r");
	if (!stream) {
		close(fd);
		return -1;
	}
	if (uname(&system))
		goto out;
	while (fgets(line, sizeof(line), stream)) {
		char *value = strchr(line, '=');
		unsigned int bit = 0;

		if (!value || !strchr(value, '\n'))
			goto invalid;
		*value++ = 0;
		value[strcspn(value, "\n")] = 0;
		if (!strcmp(line, "format")) {
			bit = 1;
			if (strcmp(value, "1"))
				goto invalid;
		} else if (!strcmp(line, "release")) {
			bit = 2;
			if (strcmp(value, system.release))
				goto invalid;
		} else if (!strcmp(line, "machine")) {
			bit = 4;
			if (strcmp(value, system.machine))
				goto invalid;
		} else if (!strcmp(line, "page_size")) {
			char expected[32];

			bit = 8;
			snprintf(expected, sizeof(expected), "%ld", sysconf(_SC_PAGESIZE));
			if (strcmp(value, expected))
				goto invalid;
		} else if (!strcmp(line, "build_id")) {
			bit = 16;
			if (strlen(value) != 64 || strspn(value, "0123456789abcdef") != 64)
				goto invalid;
			memcpy(build_id, value, 65);
		} else if (!strcmp(line, "btf_sha256")) {
			bit = 32;
			if (hash_path("/sys/kernel/btf/vmlinux", actual, false))
				goto out;
			if (strcmp(actual, value))
				goto invalid;
		} else {
			for (size_t i = 0; i < ARRAY_SIZE(files); i++) {
				if (strncmp(line, "sha256.", 7) || strcmp(line + 7, files[i]))
					continue;
				bit = 1U << (i + 6);
				snprintf(path, sizeof(path), RNS_PACKAGE "/%s", files[i]);
				if (hash_path(path, actual, true))
					goto out;
				if (strcmp(actual, value))
					goto invalid;
				break;
			}
		}
		if (!bit || (seen & bit))
			goto invalid;
		seen |= bit;
	}
	if (ferror(stream))
		goto out;
	if (seen != (1U << 13) - 1)
		goto invalid;
	ret = 0;
	goto out;
invalid:
	errno = ELIBBAD;
out:
	error = errno;
	fclose(stream);
	errno = error;
	return ret;
}

/**
 * rns_module_matches - compare the actually loaded module's source identity
 * @build_id: verified installed identity
 * Return: Zero or -1/errno, including ENOENT when no module is loaded.
 */
int rns_module_matches(const char *build_id)
{
	char actual[80];
	int fd = open("/sys/module/rns/version", O_RDONLY | O_CLOEXEC);
	ssize_t bytes;

	if (fd < 0)
		return -1;
	bytes = read(fd, actual, sizeof(actual) - 1);
	close(fd);
	if (bytes < 0)
		return -1;
	actual[bytes] = 0;
	actual[strcspn(actual, "\n")] = 0;
	if (strcmp(actual, build_id)) {
		errno = ELIBBAD;
		return -1;
	}
	return 0;
}

/**
 * rns_device_open - open and verify the native management device
 * Return: Owned descriptor or -1/errno. The ioctl remains the authority check.
 */
int rns_device_open(void)
{
	struct stat status;
	unsigned int major_id, minor_id;
	FILE *identity;
	int fd = open(RNS_DEV_PATH, O_RDWR | O_CLOEXEC | O_NOFOLLOW);

	if (fd < 0)
		return -1;
	if (fstat(fd, &status) || !S_ISCHR(status.st_mode)) {
		int error = errno ?: ENODEV;

		close(fd);
		errno = error;
		return -1;
	}
	identity = fopen("/sys/class/misc/rns/dev", "re");
	if (!identity) {
		close(fd);
		return -1;
	}
	int matched = fscanf(identity, "%u:%u", &major_id, &minor_id) == 2 &&
		status.st_rdev == makedev(major_id, minor_id);

	fclose(identity);
	if (!matched) {
		close(fd);
		errno = ENODEV;
		return -1;
	}
	return fd;
}

/**
 * rns_device_settle - finish initial udev permissions before applying config
 * Return: Zero after the bounded queue drain, or -1/errno before setup.
 */
int rns_device_settle(void)
{
	char *const args[] = { "udevadm", "settle", "--timeout=10", NULL };
	char *const environment[] = { "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", NULL };
	struct stat status;
	int program, error;
	pid_t child;

	/* Minimal systems without udev have no second device permission writer. */
	if (lstat("/run/udev/control", &status))
		return errno == ENOENT ? 0 : -1;
	if (!S_ISSOCK(status.st_mode) || status.st_uid) {
		errno = EPERM;
		return -1;
	}
	program = rns_open_trusted("/usr/bin/udevadm", O_RDONLY | O_NONBLOCK);
	if (program < 0)
		return -1;
	child = fork();
	if (!child) {
		sigset_t mask;

		sigemptyset(&mask);
		if (!sigprocmask(SIG_SETMASK, &mask, NULL))
			fexecve(program, args, environment);
		_exit(127);
	}
	error = errno;
	close(program);
	errno = error;
	if (child < 0)
		return -1;
	return rns_wait_child(child);
}

/**
 * rns_prepare_run - prepare only the protected RNS management directory
 * Return: Owned trusted directory descriptor or -1/errno.
 */
int rns_prepare_run(void)
{
	struct stat status;
	int fd;

	if (mkdir(RNS_RUN, 0700) && errno != EEXIST)
		return -1;
	fd = rns_open_trusted(RNS_RUN, O_RDONLY | O_DIRECTORY);
	if (fd < 0)
		return -1;
	if (fstat(fd, &status) || status.st_gid || (status.st_mode & 07777) != 0700) {
		close(fd);
		errno = EACCES;
		return -1;
	}
	return fd;
}

/**
 * rns_action_lock - serialize version publication with administrative mutation
 * Return: Owned CLOEXEC lock descriptor or -1/errno. An installer-owned fd 9
 * is borrowed only when it is the very same verified native lock inode.
 */
int rns_action_lock(void)
{
	struct stat actual, inherited;
	int directory = rns_prepare_run(), fd, error;

	if (directory < 0)
		return -1;
	fd = openat(directory, "management", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
	error = errno;
	close(directory);
	errno = error;
	if (fd < 0)
		return -1;
	if (fstat(fd, &actual) || !S_ISREG(actual.st_mode) || actual.st_uid ||
	    actual.st_gid || (actual.st_mode & 07777) != 0600) {
		errno = EACCES;
		goto failed;
	}
	if (fd != 9 && !fstat(9, &inherited) && actual.st_dev == inherited.st_dev &&
	    actual.st_ino == inherited.st_ino) {
		close(fd);
		fd = fcntl(9, F_DUPFD_CLOEXEC, 10);
		if (fd < 0)
			return -1;
	}
	if (!flock(fd, LOCK_EX))
		return fd;
failed:
	error = errno;
	close(fd);
	errno = error;
	return -1;
}

/**
 * rns_peer_authorize - require a live host administrative peer
 * @socket: connected local peer; no request-supplied PID is accepted
 * Return: Owned peer pidfd or -1/errno; caller holds it through the action.
 */
int rns_peer_authorize(int socket)
{
	struct ucred cred;
	struct stat ours, theirs;
	socklen_t bytes = sizeof(cred);
	char path[80], text[8192];
	unsigned long long caps = 0;
	int peer = -1, fd, error;
	ssize_t length;
	struct pollfd pollfd;

	if (getsockopt(socket, SOL_SOCKET, SO_PEERCRED, &cred, &bytes) || cred.uid)
		goto denied;
	bytes = sizeof(peer);
	if (getsockopt(socket, SOL_SOCKET, SO_PEERPIDFD, &peer, &bytes))
		return -1;
	fcntl(peer, F_SETFD, FD_CLOEXEC);
	pollfd = (struct pollfd) { .fd = peer, .events = POLLIN };
	if (poll(&pollfd, 1, 0) != 0)
		goto denied;
	snprintf(path, sizeof(path), "/proc/%d/status", cred.pid);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		goto denied;
	length = read(fd, text, sizeof(text) - 1);
	close(fd);
	if (length <= 0 || length == sizeof(text) - 1)
		goto denied;
	text[length] = 0;
	char *entry = strstr(text, "\nCapEff:\t");

	if (!entry || sscanf(entry, "\nCapEff:\t%llx", &caps) != 1 || !(caps & (1ULL << 21)))
		goto denied;
	snprintf(path, sizeof(path), "/proc/%d/ns/user", cred.pid);
	if (stat(path, &theirs) || stat("/proc/self/ns/user", &ours) ||
	    theirs.st_dev != ours.st_dev || theirs.st_ino != ours.st_ino ||
	    poll(&pollfd, 1, 0) != 0)
		goto denied;
	return peer;
denied:
	error = EPERM;
	if (peer >= 0)
		close(peer);
	errno = error;
	return -1;
}

static int rns_module_present(void)
{
	struct stat status;

	if (stat("/sys/module", &status))
		return -1;
	if (!S_ISDIR(status.st_mode)) {
		errno = ENOTDIR;
		return -1;
	}
	if (!stat("/sys/module/rns", &status))
		return 1;
	return errno == ENOENT ? 0 : -1;
}

/**
 * rns_unload - attempt ordinary removal after confirmed save and holder release
 * Return: Zero or -1/errno; EBUSY is retained, never force removal.
 */
int rns_unload(void)
{
	const struct timespec pause = { .tv_nsec = 50000000 };
	int error, ret;

	/* Native BPF frees run after RCU/work callbacks, outside the holder. */
	for (unsigned int attempt = 0; attempt < 100; attempt++) {
		ret = syscall(SYS_delete_module, "rns", O_NONBLOCK);
		error = errno;
		if (!ret || error == ENOENT) {
			ret = rns_module_present();
			if (!ret)
				return 0;
			error = ret < 0 ? errno : EBUSY;
		}
		if ((error != EAGAIN && error != EBUSY) || attempt == 99) {
			errno = error;
			return -1;
		}
		nanosleep(&pause, NULL);
	}
	errno = EBUSY;
	return -1;
}

/**
 * rns_print_stop - print distinct save and unload results
 * @reply: confirmed command result
 */
void rns_print_stop(const struct rns_rpc_result *reply)
{
	printf("{\"saved\":%u,\"unloaded\":%u,\"areas\":%u,\"error\":%d}\n",
	       reply->saved, reply->unloaded, reply->areas, reply->error);
}

/**
 * rpc_failure - publish a transport failure without unconfirmed result fields
 * @reply: caller-owned result
 * @error: positive transport or protocol errno
 * Return: -1 with the same errno as the result.
 */
static int rpc_failure(struct rns_rpc_result *reply, int error)
{
	*reply = (struct rns_rpc_result) {
		.version = RNS_RPC_VERSION, .error = error,
	};
	errno = error;
	return -1;
}

/**
 * rns_spawn_manager - start the fixed installed manager and wait for its reply
 * @stop_only: reclaim original resources only to complete an explicit stop
 * @reply: initialized actual setup or save result
 * Return: Zero or -1/errno. Startup has no timeout that could kill a saver.
 */
int rns_spawn_manager(int stop_only, struct rns_rpc_result *reply)
{
	struct rns_rpc_result response;
	int pipes[2], error;
	pid_t child;
	ssize_t bytes;

	*reply = (struct rns_rpc_result) { .version = RNS_RPC_VERSION };
	if (pipe2(pipes, O_CLOEXEC))
		return rpc_failure(reply, errno);
	child = fork();
	if (!child) {
		close(pipes[0]);
		if (pipes[1] != 3) {
			if (dup2(pipes[1], 3) < 0)
				_exit(127);
			close(pipes[1]);
		}
		fcntl(3, F_SETFD, 0);
		/* Administrative installer locks must never become runtime holders. */
		close(8);
		close(9);
		execl(RNS_PACKAGE "/rnsd", "rnsd", stop_only ? "--stop" : "--start",
		      (char *)NULL);
		_exit(127);
	}
	close(pipes[1]);
	if (child < 0) {
		error = errno;
		close(pipes[0]);
		return rpc_failure(reply, error);
	}
	do {
		bytes = read(pipes[0], &response, sizeof(response));
	} while (bytes < 0 && errno == EINTR);
	close(pipes[0]);
	if (bytes != sizeof(response) || response.version != RNS_RPC_VERSION ||
	    response.reserved || response.error < 0) {
		rns_wait_child(child);
		return rpc_failure(reply, EPROTO);
	}
	*reply = response;
	if (reply->error || stop_only) {
		/* Failed starts finish cleanup; failed saves keep their holder. */
		if (!reply->error || !stop_only)
			rns_wait_child(child);
		errno = reply->error;
		return reply->error ? -1 : 0;
	}
	return 0;
}

static int stop_rpc(struct rns_rpc_result *reply, pid_t expected)
{
	struct rns_rpc_result response;
	struct sockaddr_un address = { .sun_family = AF_UNIX, .sun_path = RNS_SOCKET };
	struct rns_rpc request = { .version = RNS_RPC_VERSION, .action = 1 };
	int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0), error;

	if (fd < 0)
		return rpc_failure(reply, errno);
	if (connect(fd, (struct sockaddr *)&address, sizeof(address)))
		goto out;
	if (expected) {
		struct ucred peer;
		socklen_t bytes = sizeof(peer);

		if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &bytes))
			goto out;
		if (bytes != sizeof(peer) || peer.pid <= 0)
			goto protocol;
		if (peer.pid != expected) {
			close(fd);
			return 1;
		}
	}
	if (send(fd, &request, sizeof(request), MSG_NOSIGNAL) != sizeof(request) ||
	    recv(fd, &response, sizeof(response), MSG_TRUNC) != sizeof(response))
		goto protocol;
	if (response.version != RNS_RPC_VERSION || response.reserved || response.error < 0)
		goto protocol;
	error = response.error;
	close(fd);
	*reply = response;
	errno = error;
	return error ? -1 : 0;
protocol:
	errno = EPROTO;
out:
	error = errno;
	close(fd);
	return rpc_failure(reply, error);
}

/**
 * rns_stop_rpc - ask the original holder to save without sending a PID signal
 * @reply: actual save/unload result
 * Return: Zero or -1/errno; an unavailable holder can be explicitly reclaimed.
 */
int rns_stop_rpc(struct rns_rpc_result *reply)
{
	return stop_rpc(reply, 0);
}

/**
 * rns_stop_rpc_for_pid - stop only the holder selected by the service manager
 * @reply: actual save/unload result when the selected holder answers
 * @expected: positive MAINPID supplied for this service's stop operation
 * Return: Zero on save/unload success, one when a different holder owns the
 * connected endpoint, or -1/errno. A replaced holder receives no request.
 */
int rns_stop_rpc_for_pid(struct rns_rpc_result *reply, pid_t expected)
{
	if (expected <= 0)
		return rpc_failure(reply, EINVAL);
	return stop_rpc(reply, expected);
}

/**
 * rns_publish_service_pid - publish this service's actual management peer
 * Return: Zero or -1/errno. The caller holds the administrative action lock
 * after confirmed startup. The ordinary runtime PID file is never changed.
 */
int rns_publish_service_pid(void)
{
	struct sockaddr_un address = { .sun_family = AF_UNIX, .sun_path = RNS_SOCKET };
	struct ucred peer;
	struct stat status;
	socklen_t bytes = sizeof(peer);
	char text[32];
	int directory, socket_fd = -1, fd = -1, ret = -1, error, count;
	ssize_t written;

	directory = rns_prepare_run();
	if (directory < 0)
		return -1;
	socket_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (socket_fd < 0 || connect(socket_fd, (struct sockaddr *)&address, sizeof(address)) ||
	    getsockopt(socket_fd, SOL_SOCKET, SO_PEERCRED, &peer, &bytes))
		goto out;
	if (bytes != sizeof(peer) || peer.pid <= 0 || peer.uid) {
		errno = EPROTO;
		goto out;
	}
	fd = openat(directory, "service-pid", O_WRONLY | O_CREAT | O_NOFOLLOW |
		    O_NONBLOCK | O_CLOEXEC, 0600);
	if (fd < 0 || fstat(fd, &status))
		goto out;
	if (!S_ISREG(status.st_mode) || status.st_uid || status.st_gid ||
	    status.st_nlink != 1 || (status.st_mode & 07777) != 0600) {
		errno = EACCES;
		goto out;
	}
	if (ftruncate(fd, 0))
		goto out;
	count = snprintf(text, sizeof(text), "%d\n", peer.pid);
	do {
		written = write(fd, text, count);
	} while (written < 0 && errno == EINTR);
	if (written != count) {
		if (written >= 0)
			errno = EIO;
		goto out;
	}
	ret = 0;
out:
	error = errno;
	if (fd >= 0 && close(fd) && !ret) {
		error = errno;
		ret = -1;
	}
	if (socket_fd >= 0)
		close(socket_fd);
	close(directory);
	errno = error;
	return ret;
}
