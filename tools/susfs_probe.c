// SPDX-License-Identifier: GPL-2.0-only
// Independent probes. Existing/unknown implementations are never stacked.
//
//   (no arguments)   does something already answer the SUSFS supercalls on this kernel
//   --status-json    what does the ko we just loaded say about itself, as JSON
//   --statx <path>   the mount id the kernel reports for a path (STATX_MNT_ID)
//
// bionic only declares statx() under __USE_GNU.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

// Overridable so the reader can be exercised against a captured node off-device.
#ifndef STATUS_PATH
#define STATUS_PATH "/proc/susfs_status"
#endif

// Same meanings the wire probe has always returned.
#define WIRE_PRESENT 0
#define WIRE_ABSENT 10
#define WIRE_UNKNOWN 12

struct text_reply { char text[16]; int err; };

// owner_nonce comes from userspace, so escape it rather than emit broken JSON.
static void json_value(const char *s)
{
    putchar('"');
    for (; *s; ++s) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') {
            putchar('\\');
            putchar(c);
        } else if (c < 0x20) {
            printf("\\u%04x", c);
        } else {
            putchar(c);
        }
    }
    putchar('"');
}

// Per probe the node answers two RKP questions; -1 means this kernel exposes no query,
// which is not the same answer as 0.
#define MAX_RKP_PROBES 8

struct rkp_probe {
    char name[64];
    char addr[32];
    long ro;
    long kdp;
};

static int status_json(void)
{
    char line[512];
    char version[64] = "", variant[64] = "", implementation[64] = "", route[64] = "";
    char last_denied[128] = "", owner[256] = "", rkp_query[128] = "";
    struct rkp_probe rkp[MAX_RKP_PROBES];
    int n_rkp = 0, i;
    long total = -1, armed = -1, denied = -1;
    int first_layer = 1;
    FILE *f;

    // sus_path answers ENOENT to a caller that may not see the node, so "cannot open"
    // says nothing about whether the module is loaded.
    if (geteuid() != 0) {
        puts("{\"resource\":\"susfs_status\",\"present\":false,\"reason\":"
             "\"not root - the node answers ENOENT to non-root callers\"}");
        return WIRE_UNKNOWN;
    }
    f = fopen(STATUS_PATH, "re");
    if (!f) {
        printf("{\"resource\":\"susfs_status\",\"present\":false,\"errno\":");
        json_value(strerror(errno));
        if (errno == ENOENT)
            printf(",\"reason\":\"node absent, or hidden from this caller\"");
        puts("}");
        return errno == ENOENT ? WIRE_ABSENT : WIRE_UNKNOWN;
    }
    printf("{\"resource\":\"susfs_status\",\"present\":true,\"layers\":[");

    // The layer rows come after the scalars; emit them as read, in the node's own order.
    while (fgets(line, sizeof(line), f)) {
        char *nl = strchr(line, '\n');
        char *eq;

        if (nl)
            *nl = '\0';
        if (!strncmp(line, "layer ", 6)) {
            char *name = line + 6;
            char *state = strrchr(name, ' ');

            if (!state)
                continue;
            *state++ = '\0';
            if (!first_layer)
                putchar(',');
            first_layer = 0;
            printf("{\"name\":");
            json_value(name);
            printf(",\"up\":%s}", strcmp(state, "up") ? "false" : "true");
            continue;
        }
        // rkp_query= and one rkp_<name>=<addr> ro=<n> kdp=<n> row per probe, collected here
        // and emitted with the rest of the scalars.
        if (!strncmp(line, "rkp_query=", 10)) {
            snprintf(rkp_query, sizeof(rkp_query), "%.*s", (int)sizeof(rkp_query) - 1, line + 10);
            continue;
        }
        if (!strncmp(line, "rkp_", 4) && n_rkp < MAX_RKP_PROBES) {
            struct rkp_probe *p = &rkp[n_rkp];
            char *eq2 = strchr(line, '=');
            char *ro_p, *kdp_p, *sp;

            if (!eq2)
                continue;
            // Read the trailing fields before the delimiters become terminators.
            ro_p = strstr(eq2, " ro=");
            kdp_p = strstr(eq2, " kdp=");
            sp = strchr(eq2 + 1, ' ');
            *eq2 = '\0';
            if (sp)
                *sp = '\0';
            snprintf(p->name, sizeof(p->name), "%.*s", (int)sizeof(p->name) - 1, line + 4);
            snprintf(p->addr, sizeof(p->addr), "%.*s", (int)sizeof(p->addr) - 1, eq2 + 1);
            p->ro = ro_p ? strtol(ro_p + 4, NULL, 10) : -1;
            p->kdp = kdp_p ? strtol(kdp_p + 5, NULL, 10) : -1;
            n_rkp++;
            continue;
        }
        eq = strchr(line, '=');
        if (!eq)
            continue;
        *eq++ = '\0';
        if (!strcmp(line, "susfs_version")) snprintf(version, sizeof(version), "%s", eq);
        else if (!strcmp(line, "susfs_variant")) snprintf(variant, sizeof(variant), "%s", eq);
        else if (!strcmp(line, "susfs_implementation")) snprintf(implementation, sizeof(implementation), "%s", eq);
        else if (!strcmp(line, "route")) snprintf(route, sizeof(route), "%s", eq);
        // total= and armed= share a line, as do denied= and last_denied=; splitting at the
        // first '=' would leave the second field inside the value.
        else if (!strcmp(line, "total")) {
            char *am = strstr(eq, " armed=");

            total = strtol(eq, NULL, 10);
            if (am)
                armed = strtol(am + 7, NULL, 10);
        }
        else if (!strcmp(line, "denied")) {
            char *ld = strstr(eq, " last_denied=");

            denied = strtol(eq, NULL, 10);
            if (ld)
                snprintf(last_denied, sizeof(last_denied), "%.*s", (int)sizeof(last_denied) - 1, ld + 13);
        }
        else if (!strcmp(line, "owner")) snprintf(owner, sizeof(owner), "%s", eq);
    }
    fclose(f);

    printf("],\"susfs_version\":");
    json_value(version);
    printf(",\"susfs_variant\":");
    json_value(variant);
    printf(",\"implementation\":");
    json_value(implementation);
    printf(",\"route\":");
    json_value(route);
    printf(",\"total\":%ld,\"armed\":%ld,\"denied\":%ld,\"last_denied\":", total, armed, denied);
    json_value(last_denied);
    printf(",\"owner\":");
    json_value(owner);
    printf(",\"rkp\":{\"query\":");
    json_value(rkp_query);
    printf(",\"probes\":[");
    for (i = 0; i < n_rkp; i++) {
        if (i)
            putchar(',');
        printf("{\"name\":");
        json_value(rkp[i].name);
        printf(",\"addr\":");
        json_value(rkp[i].addr);
        printf(",\"ro\":%ld,\"kdp\":%ld}", rkp[i].ro, rkp[i].kdp);
    }
    printf("]}");
    puts("}");
    return WIRE_PRESENT;
}

static int wire_probe(void)
{
    const unsigned commands[] = {0x555e1, 0x555e3};

    if (geteuid() != 0) return WIRE_UNKNOWN;
    for (unsigned i = 0; i < sizeof(commands) / sizeof(commands[0]); ++i) {
        struct text_reply reply = { .text = {0}, .err = 126 };
        errno = 0;
        long result = syscall(SYS_reboot, 0xdeadbeefU, 0xfafafafaU, commands[i], &reply);

        if (reply.err != 126 || reply.text[0] != '\0') {
            puts("Existing SUSFS control interface detected (not a compatibility guarantee).");
            return WIRE_PRESENT;
        }
        // Reboot(2) must reject this magic with -EINVAL (or -ENOSYS). Success means something
        // else consumed the call; any other errno is a denial.  Both are "cannot tell".
        if (result != -1 || (errno != EINVAL && errno != ENOSYS)) return WIRE_UNKNOWN;
    }
    puts("No responding SUSFS version/variant interface.");
    return WIRE_ABSENT;
}

#ifndef STATX_MNT_ID
#define STATX_MNT_ID 0x1000U
#endif

// The whole point of the statx face: an app reads stx_mnt_id and compares it with a
// /proc/self/mountinfo line.  Print both halves of that comparison for one path so a
// device run says whether the kernel's own answer is already 0 (a mount the table does
// not list) or a real id that the module then has to match.
static int statx_mnt_id(const char *path)
{
    struct statx stx;

    memset(&stx, 0, sizeof(stx));
    if (statx(AT_FDCWD, path, 0, STATX_BASIC_STATS | STATX_MNT_ID, &stx) < 0) {
        printf("statx %s: %s\n", path, strerror(errno));
        return 1;
    }
    printf("path=%s mnt_id=%llu dev=%u:%u ino=%llu\n", path,
           (unsigned long long)stx.stx_mnt_id, (unsigned)stx.stx_dev_major,
           (unsigned)stx.stx_dev_minor, (unsigned long long)stx.stx_ino);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--status-json"))
        return status_json();
    if (argc > 2 && !strcmp(argv[1], "--statx"))
        return statx_mnt_id(argv[2]);
    return wire_probe();
}
