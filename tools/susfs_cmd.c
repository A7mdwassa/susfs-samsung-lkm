// SPDX-License-Identifier: GPL-2.0-only
// susfs-cmd -- the SUSFS writes that have no /proc node.
//
// The module answers a supercall carried on reboot(2):
//   syscall(SYS_reboot, 0xDEADBEEF, 0xFAFAFAFA, cmd, &payload);
// and writes the result into payload.err (0 = done, otherwise an errno-style negative).
//
// Every command here is one the kernel actually implements; the ones the WebUI can drive
// through /proc (paths, maps, hidden modules, mount prefixes, logging, AVC spoofing) are not
// repeated here -- bin/susfs-ctl owns those.
//
// The payload structs are declared locally instead of including kernel/susfs_abi.h: that header
// pulls kernel-internal headers (linux/bitops.h, linux/utsname.h) which a userspace tool cannot
// use. Field order and sizes must stay identical to the kernel side, so they are spelled out
// with fixed widths.

#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#define KSU_INSTALL_MAGIC1 0xDEADBEEFU
#define SUSFS_MAGIC        0xFAFAFAFAU

#define CMD_ADD_SUS_KSTAT               0x55570
#define CMD_SET_UNAME                   0x55590
#define CMD_SET_CMDLINE_OR_BOOTCONFIG   0x555b0
#define CMD_ADD_OPEN_REDIRECT           0x555c0
#define CMD_HIDE_SUS_MNTS_FOR_NON_SU_PROCS 0x55561

#define SUSFS_MAX_LEN_PATHNAME 256
#define UTS_LEN                65
#define CMDLINE_LEN            8192

// Layout mirrors kernel/susfs_abi.h. The static assertions below pin the sizes that header
// produces: if either side changes shape, this file stops compiling instead of emitting a
// payload the kernel would misread.
struct abi_uname {
	char release[UTS_LEN];
	char version[UTS_LEN];
	int err;
};

struct abi_cmdline {
	char value[CMDLINE_LEN];
	int err;
};

struct abi_redirect {
	char target_pathname[SUSFS_MAX_LEN_PATHNAME];
	char redirected_pathname[SUSFS_MAX_LEN_PATHNAME];
	int uid_scheme;
	int err;
};

struct abi_hide_mnts {
	_Bool enabled;
	int err;
};

_Static_assert(sizeof(struct abi_uname) == 136, "st_susfs_uname is 65+65+4");
_Static_assert(__builtin_offsetof(struct abi_uname, err) == 132, "err follows both name fields");
_Static_assert(sizeof(struct abi_cmdline) == 8196, "st_susfs_spoof_cmdline_or_bootconfig is 8192+4");
_Static_assert(sizeof(struct abi_redirect) == 520, "st_susfs_open_redirect is 256+256+4+4");
_Static_assert(__builtin_offsetof(struct abi_redirect, uid_scheme) == 512, "uid_scheme follows the two paths");
_Static_assert(sizeof(struct abi_hide_mnts) == 8, "bool + padding + int");

// -1 on a syscall the kernel did not take at all, otherwise the payload's own err.
static int issue(unsigned long command, void *payload)
{
	if (syscall(SYS_reboot, (unsigned long)KSU_INSTALL_MAGIC1,
		    (unsigned long)SUSFS_MAGIC, command, payload) != 0)
		return -1;
	return 0;
}

static int report(const char *verb, int err)
{
	if (err == 0) {
		printf("{\"requestId\":\"%s\",\"ok\":true,\"protocol\":1,\"data\":{\"verified\":true}}\n", verb);
		return 0;
	}
	// The panel validates \`protocol\` and wants the error as an object; a bare errno reads as a
	// protocol error and hides the reason.
	printf("{\"requestId\":\"%s\",\"ok\":false,\"protocol\":1,"
	       "\"error\":{\"code\":\"%s\",\"retryable\":false,\"detail\":\"%s\"}}\n",
	       verb, err == -1 ? "UNSUPPORTED" : "IO_ERROR", strerror(err < 0 ? -err : err));
	return 1;
}

static int too_long(const char *value, size_t limit)
{
	return strlen(value) >= limit;	// the kernel wants room for the terminator
}

static int do_uname(int argc, char **argv)
{
	struct abi_uname payload;

	if (argc < 3 || (strcmp(argv[2], "set") != 0 && strcmp(argv[2], "reset") != 0)) {
		fprintf(stderr, "usage: susfs-cmd uname set <release> [version] | uname reset\n");
		return 2;
	}
	memset(&payload, 0, sizeof(payload));
	if (strcmp(argv[2], "reset") == 0) {
		// "default" is the kernel's own word for "copy the running uname", so a reset is a
		// set to it; an empty string is rejected with -EINVAL by the kernel.
		strcpy(payload.release, "default");
		strcpy(payload.version, "default");
	} else {
		const char *release = argc > 3 ? argv[3] : "";
		const char *version = argc > 4 ? argv[4] : release;

		if (!*release) {
			fprintf(stderr, "susfs-cmd: uname set needs a release string\n");
			return 2;
		}
		if (too_long(release, UTS_LEN) || too_long(version, UTS_LEN)) {
			fprintf(stderr, "susfs-cmd: release/version longer than %d bytes\n", UTS_LEN - 1);
			return 2;
		}
		strcpy(payload.release, release);
		strcpy(payload.version, version);
	}
	issue(CMD_SET_UNAME, &payload);
	return report("uname", payload.err);
}

static int do_cmdline(int argc, char **argv)
{
	struct abi_cmdline *payload;
	int err;

	if (argc != 4 || strcmp(argv[2], "set") != 0) {
		fprintf(stderr, "usage: susfs-cmd cmdline set <string>\n");
		return 2;
	}
	if (!*argv[3]) {
		fprintf(stderr, "susfs-cmd: empty string; the ABI has no way to clear it\n");
		return 2;
	}
	if (too_long(argv[3], CMDLINE_LEN)) {
		fprintf(stderr, "susfs-cmd: value longer than %d bytes\n", CMDLINE_LEN - 1);
		return 2;
	}
	// 8 KiB payload: heap, not stack, so this stays usable from a watchdog or a hook.
	payload = calloc(1, sizeof(*payload));
	if (!payload) {
		fprintf(stderr, "susfs-cmd: out of memory\n");
		return 2;
	}
	strcpy(payload->value, argv[3]);
	issue(CMD_SET_CMDLINE_OR_BOOTCONFIG, payload);
	err = payload->err;
	free(payload);
	return report("cmdline", err);
}

static int do_redirect(int argc, char **argv)
{
	struct abi_redirect payload;
	char *end;
	long scheme;

	if (argc != 6 || strcmp(argv[2], "add") != 0) {
		fprintf(stderr, "usage: susfs-cmd redirect add <target> <redirected> <uid_scheme 0|1>\n");
		return 2;
	}
	scheme = strtol(argv[5], &end, 10);
	if (*end || (scheme != 0 && scheme != 1)) {
		fprintf(stderr, "susfs-cmd: uid_scheme must be 0 or 1\n");
		return 2;
	}
	if (argv[3][0] != '/' || argv[4][0] != '/') {
		fprintf(stderr, "susfs-cmd: both paths must be absolute\n");
		return 2;
	}
	if (too_long(argv[3], SUSFS_MAX_LEN_PATHNAME) || too_long(argv[4], SUSFS_MAX_LEN_PATHNAME)) {
		fprintf(stderr, "susfs-cmd: path longer than %d bytes\n", SUSFS_MAX_LEN_PATHNAME - 1);
		return 2;
	}
	memset(&payload, 0, sizeof(payload));
	strcpy(payload.target_pathname, argv[3]);
	strcpy(payload.redirected_pathname, argv[4]);
	payload.uid_scheme = (int)scheme;
	issue(CMD_ADD_OPEN_REDIRECT, &payload);
	return report("redirect", payload.err);
}

static int do_hide_mounts(int argc, char **argv)
{
	struct abi_hide_mnts payload;

	if (argc != 3 || (strcmp(argv[2], "on") != 0 && strcmp(argv[2], "off") != 0)) {
		fprintf(stderr, "usage: susfs-cmd hide-mounts on|off\n");
		return 2;
	}
	memset(&payload, 0, sizeof(payload));
	payload.enabled = strcmp(argv[2], "on") == 0;
	issue(CMD_HIDE_SUS_MNTS_FOR_NON_SU_PROCS, &payload);
	return report("hide-mounts", payload.err);
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr,
			"usage: susfs-cmd <uname|cmdline|redirect|hide-mounts> ...\n"
			"  uname set <release> [version]    fake uname(2) release/version\n"
			"  uname reset                      back to the running kernel's values\n"
			"  cmdline set <string>             fake /proc/cmdline (no clear in this ABI)\n"
			"  redirect add <target> <redirected> <uid_scheme>\n"
			"  hide-mounts on|off               hide module mounts from non-su processes\n");
		return 2;
	}
	if (strcmp(argv[1], "uname") == 0)
		return do_uname(argc, argv);
	if (strcmp(argv[1], "cmdline") == 0)
		return do_cmdline(argc, argv);
	if (strcmp(argv[1], "redirect") == 0)
		return do_redirect(argc, argv);
	if (strcmp(argv[1], "hide-mounts") == 0)
		return do_hide_mounts(argc, argv);
	fprintf(stderr, "susfs-cmd: unknown command '%s'\n", argv[1]);
	return 2;
}
