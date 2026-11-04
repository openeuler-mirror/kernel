// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <rns_api.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/**
 * main - run one isolated deployment probe with independent byte verification
 * Return: Zero only after rollback and cleanup of this probe's owned area.
 */
int main(void)
{
	static const char original[] = "before";
	static const char changed[] = "after!";
	char directory[] = "/var/tmp/rns-probe-XXXXXX", file[256] = {}, actual[6];
	struct rns_api_restore_target target = {
		.action = RNS_API_RESTORE_START, .kind = RNS_API_RESTORE_EVENT,
	};
	struct rns_api_restore_result result = { 0 };
	bool created = false;
	const char *phase = "prepare";
	int fd = -1, status, error = 0;
	pid_t child;

	if (!mkdtemp(directory))
		return 1;
	if (snprintf(file, sizeof(file), "%s/value", directory) >= (int)sizeof(file)) {
		error = ENAMETOOLONG;
		goto out;
	}
	fd = open(file, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (fd < 0 || write(fd, original, sizeof(actual)) != sizeof(actual)) {
		error = errno ?: EIO;
		goto out;
	}
	phase = "create";
	if (rns_create(directory, NULL, NULL)) {
		error = errno;
		goto out;
	}
	created = true;
	phase = "managed child";
	child = fork();
	if (!child) {
		if (rns_attach(directory, NULL, 0, RNS_API_TASK_THREAD, 0)) {
			fprintf(stderr, "probe attach: %s\n", strerror(errno));
			_exit(1);
		}
		if (pwrite(fd, changed, sizeof(actual), 0) != sizeof(actual)) {
			fprintf(stderr, "probe write: %s\n", strerror(errno));
			_exit(1);
		}
		_exit(0);
	}
	if (child < 0 || waitpid(child, &status, 0) != child ||
	    !WIFEXITED(status) || WEXITSTATUS(status)) {
		error = EIO;
		goto out;
	}
	phase = "checkpoint";
	if (rns_ckpt(directory, NULL, "deployment probe", NULL)) {
		error = errno;
		goto out;
	}
	if (getrandom(target.request_id, sizeof(target.request_id), 0) !=
	    sizeof(target.request_id)) {
		error = errno ?: EIO;
		goto out;
	}
	phase = "restore";
	if (rns_restore(directory, NULL, &target, RNS_API_RESTORE_SESSION_ONLY, &result)) {
		error = errno;
		goto out;
	}
	phase = "verify";
	if (!(result.valid_fields & RNS_API_VALID_PHASE) ||
	    result.phase != RNS_API_RESTORE_DONE ||
	    pread(fd, actual, sizeof(actual), 0) != sizeof(actual) ||
	    memcmp(actual, original, sizeof(actual))) {
		error = EIO;
		goto out;
	}
out:
	if (created && rns_del(directory) && !error)
		error = errno;
	if (fd >= 0)
		close(fd);
	if (*file && unlink(file) && errno != ENOENT && !error)
		error = errno;
	if (rmdir(directory) && !error)
		error = errno;
	if (error)
		fprintf(stderr, "rns-probe %s: %s; area=%s\n", phase, strerror(error), directory);
	else
		puts("RNS_M7_PROBE=0");
	return error ? 1 : 0;
}
