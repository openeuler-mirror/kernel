// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <rns_api.h>
#include "config.h"
#include "platform.h"

#define RNS_RUNNING_CONFIG_FORMAT "running configuration: memory_limit_mb=%llu storage_root=%s device_group=%s log_level=%u excludes=%u\n"
#define RNS_STATUS_FORMAT "{\"loaded\":true,\"generation\":%llu,\"state\":%u,\"owner\":%s,\"stop_state\":%u,\"stop_error\":%d,\"stop_errno\":%u,\"pending_config_differs_or_invalid\":%s"
#define RNS_DISCARD_FORMAT "{\"operation\":\"del\",\"completed\":%s,\"errno\":%d,\"workspace\":"
#define RNS_DISCARD_CORRUPT_OPTION "--discard-corrupt-history"
#define RNS_ALREADY_STOPPED_JSON "{\"saved\":\"unknown\",\"unloaded\":1,\"already_stopped\":true,\"areas\":0,\"error\":0}"

static int check_config(void)
{
	struct rns_config *config;
	size_t line;
	int fd, ret = -1, error;
	const char *group, *storage;

	if (rns_config_read(&config, &line)) {
		error = errno;
		if (line)
			fprintf(stderr, "check-config: configuration '%s' at line %zu: %s\n",
				RNS_CONFIG_PATH, line, strerror(error));
		else
			fprintf(stderr, "check-config: cannot read configuration '%s': %s\n",
				RNS_CONFIG_PATH, strerror(error));
		errno = error;
		return -1;
	}
	storage = (const char *)config->data;
	group = storage + config->storage_bytes;
	if (*group && !getgrnam(group)) {
		error = ENOENT;
		fprintf(stderr, "check-config: cannot resolve device_group '%s': %s\n",
			group, strerror(error));
		goto out;
	}
	fd = rns_storage_open(storage);
	if (fd < 0) {
		error = errno;
		fprintf(stderr, "check-config: cannot open storage_root '%s': %s\n",
			storage, strerror(error));
		goto out;
	}
	close(fd);
	puts("configuration valid (pending next start)");
	ret = 0;
	error = errno;
out:
	free(config);
	errno = error;
	return ret;
}

/**
 * print_json_string - emit a quoted JSON string
 * @text: NUL-terminated configuration text
 */
static void print_json_string(const char *text)
{
	const unsigned char *byte = (const unsigned char *)text;

	putchar('"');
	for (; *byte; byte++) {
		if (*byte == '"' || *byte == '\\') {
			putchar('\\');
			putchar(*byte);
		} else if (*byte < 0x20) {
			printf("\\u%04x", *byte);
		} else {
			putchar(*byte);
		}
	}
	putchar('"');
}

/**
 * print_configuration - emit the current configuration in the requested format
 * @config: queried configuration, or NULL when no configuration is available
 * @human: retain the human-oriented configuration lines
 */
static void print_configuration(const struct rns_config *config, bool human)
{
	const char *storage, *group, *path;
	unsigned int i;

	if (!config) {
		if (!human)
			fputs(",\"configuration\":null", stdout);
		return;
	}
	storage = (const char *)config->data;
	group = storage + config->storage_bytes;
	path = group + config->group_bytes;
	if (human) {
		printf(RNS_RUNNING_CONFIG_FORMAT,
		       (unsigned long long)config->memory_limit_mb, storage,
		       group, config->log_level, config->excl_count);
		for (i = 0; i < config->excl_count; i++) {
			printf("running exclude_path=%s\n", path);
			path += strlen(path) + 1;
		}
		return;
	}
	printf(",\"configuration\":{\"memory_limit_mb\":%llu,\"storage_root\":",
	       (unsigned long long)config->memory_limit_mb);
	print_json_string(storage);
	fputs(",\"device_group\":", stdout);
	print_json_string(group);
	printf(",\"log_level\":%u,\"exclude_paths\":[", config->log_level);
	for (i = 0; i < config->excl_count; i++) {
		if (i)
			putchar(',');
		print_json_string(path);
		path += strlen(path) + 1;
	}
	fputs("]}", stdout);
}

static int status(bool human)
{
	struct rns_setup state;
	struct rns_config *config = NULL, *pending = NULL;
	struct rns_save_and_stop stop;
	size_t line;
	int fd = rns_device_open(), ret = -1, error;
	unsigned int stop_errno;
	bool differs = false;

	if (fd < 0) {
		if (errno == ENOENT) {
			if (!access("/sys/module/rns", F_OK)) {
				errno = ENOENT;
			} else if (errno == ENOENT) {
				fputs("{\"loaded\":false,\"saved\":\"unknown\"",
				      stdout);
				print_configuration(NULL, human);
				puts("}");
				return 0;
			}
		}
		return -1;
	}
	if (rns_admin_query(fd, &state, &config))
		goto out;
	stop = (struct rns_save_and_stop) {
		.action = RNS_STOP_QUERY, .generation = state.generation_out,
	};
	if ((state.runtime_flags & RNS_RUNTIME_STARTED) &&
	    ioctl(fd, RNS_SAVE_AND_STOP, &stop))
		goto out;
	if (config) {
		if (rns_config_read(&pending, &line))
			differs = true;
		else
			differs = config->bytes != pending->bytes ||
				memcmp(config, pending, config->bytes);
	}
	stop_errno = stop.error_out < 0 ? -(int64_t)stop.error_out : stop.error_out;
	printf(RNS_STATUS_FORMAT,
	       (unsigned long long)state.generation_out, state.state_out,
	       state.runtime_flags & RNS_RUNTIME_OWNER ? "true" : "false",
	       stop.state_out, stop.error_out, stop_errno,
	       differs ? "true" : "false");
	if (human)
		puts("}");
	print_configuration(config, human);
	if (!human)
		puts("}");
	ret = 0;
out:
	error = errno;
	close(fd);
	free(config);
	free(pending);
	errno = error;
	return ret;
}

/**
 * discard_area - synchronously discard one workspace area's history
 * @workspace: explicit workspace identity, passed unchanged to the SDK
 * @corrupt: explicitly select offline discard of damaged STOP history
 *
 * ESRCH reports an absent area, not confirmation of an earlier cleanup.
 * Return: Zero only when deletion completes; failures are never retried here.
 */
static int discard_area(const char *workspace, bool corrupt)
{
	int ret = corrupt ? rns_del_corrupt(workspace) : rns_del(workspace);
	int error = ret ? errno : 0;

	printf(RNS_DISCARD_FORMAT,
	       ret ? "false" : "true", error);
	print_json_string(workspace);
	puts("}");
	if (error == ESRCH)
		fputs("del: area absent; previous cleanup is unconfirmed\n", stderr);
	errno = error;
	return ret;
}

static int stop(void)
{
	struct rns_rpc_result reply = { .version = RNS_RPC_VERSION };
	struct rns_setup state;
	struct rns_save_and_stop query;
	int fd, ret, error;

	/* The native query independently enforces management authority. */
	fd = rns_device_open();
	if (fd < 0) {
		if (errno == ENOENT && access("/sys/module/rns", F_OK) &&
		    errno == ENOENT) {
			puts(RNS_ALREADY_STOPPED_JSON);
			return 0;
		}
		return -1;
	}
	ret = rns_admin_query(fd, &state, NULL);
	query = (struct rns_save_and_stop) {
		.action = RNS_STOP_QUERY, .generation = state.generation_out,
	};
	if (!ret && (state.runtime_flags & RNS_RUNTIME_STARTED))
		ret = ioctl(fd, RNS_SAVE_AND_STOP, &query);
	error = errno;
	close(fd);
	errno = error;
	if (ret)
		return -1;
	if (query.response_valid && query.state_out == RNS_STOP_SAVED &&
	    !(state.runtime_flags & RNS_RUNTIME_OWNER) && access(RNS_PINS, F_OK) &&
	    errno == ENOENT) {
		reply.saved = 1;
		reply.areas = query.areas_count;
		ret = rns_unload();
		reply.unloaded = !ret;
		reply.error = ret ? errno : 0;
	} else {
		ret = rns_stop_rpc(&reply);
		if (ret && (errno == ENOENT || errno == ECONNREFUSED))
			ret = rns_spawn_manager(1, &reply);
	}
	error = errno;
	rns_print_stop(&reply);
	errno = error;
	return ret;
}

static int start(void)
{
	struct rns_setup state;
	struct rns_config *running = NULL, *pending = NULL;
	struct rns_rpc_result reply;
	char build_id[65];
	int fd, ret = -1, error;

	if (rns_bundle_verify(build_id))
		return -1;
	fd = rns_device_open();
	if (fd >= 0) {
		ret = rns_admin_query(fd, &state, &running);
		error = errno;
		close(fd);
		errno = error;
		if (ret)
			goto out;
		if (state.runtime_flags & RNS_RUNTIME_OWNER) {
			ret = -1;
			if (rns_module_matches(build_id) || !running ||
			    rns_config_read_start(&pending))
				goto out;
			if (state.state_out != RNS_STATE_READY ||
			    running->bytes != pending->bytes ||
			    memcmp(running, pending, running->bytes)) {
				errno = EBUSY;
				ret = -1;
			} else {
				puts("same runtime already ready");
				ret = 0;
			}
			goto out;
		}
	} else if (errno != ENOENT) {
		return -1;
	}
	ret = rns_spawn_manager(0, &reply);
out:
	error = errno;
	free(running);
	free(pending);
	errno = error;
	return ret;
}

/* ExecStop can run after its old manager exited and a new CLI start completed. */
static int stop_service_holder(const char *mainpid)
{
	struct rns_rpc_result reply = { .version = RNS_RPC_VERSION };
	long expected;
	int ret, error;

	if (!*mainpid) {
		puts("{\"service_stop\":\"skipped\",\"reason\":\"manager_exited\"}");
		return 0;
	}
	if (strspn(mainpid, "0123456789") != strlen(mainpid))
		goto invalid;
	errno = 0;
	expected = strtol(mainpid, NULL, 10);
	if (errno || expected <= 0 || expected > INT_MAX)
		goto invalid;
	ret = rns_stop_rpc_for_pid(&reply, (pid_t)expected);
	if (ret == 1) {
		puts("{\"service_stop\":\"skipped\",\"reason\":\"manager_replaced\"}");
		return 0;
	}
	error = errno;
	rns_print_stop(&reply);
	errno = error;
	return ret;
invalid:
	errno = EINVAL;
	return -1;
}

/**
 * main - expose administrative actions and explicit area deletion
 * @argc: action and optional status display mode
 * @argv: action arguments; status accepts --human, del requires a workspace
 * Return: Zero on confirmed completion; nonzero preserves the failing phase.
 */
int main(int argc, char **argv)
{
	const char *delete_workspace = NULL;
	int ret;
	int lock = -1;
	bool human = argc == 3 && !strcmp(argv[1], "status") &&
		!strcmp(argv[2], "--human");
	bool deleting = argc >= 2 && !strcmp(argv[1], "del");
	bool discard_corrupt = deleting && argc >= 3 &&
		!strcmp(argv[2], RNS_DISCARD_CORRUPT_OPTION);
	bool service = argc == 3 && !strcmp(argv[1], "--service-stop");
	bool service_start = argc == 2 && !strcmp(argv[1], "--service-start");

	if (deleting) {
		if (discard_corrupt) {
			if (argc == 4 && *argv[3] &&
			    strcmp(argv[3], RNS_DISCARD_CORRUPT_OPTION))
				delete_workspace = argv[3];
		} else if (argc == 3 && *argv[2]) {
			delete_workspace = argv[2];
		}
	}
	if ((argc != 2 && !human && !delete_workspace && !service) ||
	    (deleting && !delete_workspace)) {
		fprintf(stderr, "usage: rnsctl check-config|start|status|stop\n"
				"       rnsctl status --human\n"
				"       rnsctl del WORKSPACE\n"
				"       rnsctl del " RNS_DISCARD_CORRUPT_OPTION " WORKSPACE\n");
		return 2;
	}
	if (!strcmp(argv[1], "start") || !strcmp(argv[1], "stop") || service || service_start) {
		lock = rns_action_lock();
		if (lock < 0) {
			fprintf(stderr, "management lock: %s\n", strerror(errno));
			return 1;
		}
	}
	if (service) {
		ret = stop_service_holder(argv[2]);
	} else if (!strcmp(argv[1], "check-config")) {
		/* check_config prints its own diagnostic with the failing object. */
		return check_config() ? 1 : 0;
	} else if (!strcmp(argv[1], "status")) {
		ret = status(human);
	} else if (!strcmp(argv[1], "stop")) {
		ret = stop();
	} else if (!strcmp(argv[1], "start") || service_start) {
		ret = start();
	} else if (delete_workspace) {
		ret = discard_area(delete_workspace, discard_corrupt);
	} else {
		fprintf(stderr, "unknown action: %s\n", argv[1]);
		return 2;
	}
	if (!ret && service_start)
		ret = rns_publish_service_pid();
	if (ret) {
		int error = errno;

		if (!strcmp(argv[1], "status") && !human)
			printf("{\"query_errno\":%d}\n", error);
		fprintf(stderr, "%s: %s\n", argv[1], strerror(error));
	}
	if (lock >= 0)
		close(lock);
	return ret ? 1 : 0;
}
