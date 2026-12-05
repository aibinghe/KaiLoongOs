/*
 * fluxsbx-linux-landlock.c — Zero-dependency Linux Landlock LSM sandbox wrapper.
 *
 * Provides kernel-enforced filesystem allowlisting (ABI v1..v4), TCP network
 * restriction (ABI v4), PR_SET_NO_NEW_PRIVS, and RLIMIT_NPROC/RLIMIT_FSIZE caps
 * without requiring unprivileged user namespaces (works on Ubuntu 24.04+ AppArmor).
 *
 * Build on Linux:
 *   cc -O2 -Wall -Wextra -o fluxsbx-linux-landlock fluxsbx-linux-landlock.c
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_add_rule
#define __NR_landlock_add_rule 445
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif

#define FLUX_LANDLOCK_CREATE_RULESET_VERSION (1U << 0)
#define FLUX_LANDLOCK_RULE_PATH_BENEATH 1
#define FLUX_LANDLOCK_RULE_NET_PORT 2

/* ABI v1..v3 filesystem access rights (<linux/landlock.h>) */
#define FLUX_FS_EXECUTE     (1ULL << 0)
#define FLUX_FS_WRITE_FILE  (1ULL << 1)
#define FLUX_FS_READ_FILE   (1ULL << 2)
#define FLUX_FS_READ_DIR    (1ULL << 3)
#define FLUX_FS_REMOVE_DIR  (1ULL << 4)
#define FLUX_FS_REMOVE_FILE (1ULL << 5)
#define FLUX_FS_MAKE_CHAR   (1ULL << 6)
#define FLUX_FS_MAKE_DIR    (1ULL << 7)
#define FLUX_FS_MAKE_REG    (1ULL << 8)
#define FLUX_FS_MAKE_SOCK   (1ULL << 9)
#define FLUX_FS_MAKE_FIFO   (1ULL << 10)
#define FLUX_FS_MAKE_BLOCK  (1ULL << 11)
#define FLUX_FS_MAKE_SYM    (1ULL << 12)
#define FLUX_FS_REFER       (1ULL << 13) /* ABI v2 */
#define FLUX_FS_TRUNCATE    (1ULL << 14) /* ABI v3 */

/* ABI v4 network access rights (<linux/landlock.h>) */
#define FLUX_NET_BIND_TCP    (1ULL << 0)
#define FLUX_NET_CONNECT_TCP (1ULL << 1)

#define FLUX_FS_FILE_ONLY_MASK \
    (FLUX_FS_EXECUTE | FLUX_FS_WRITE_FILE | FLUX_FS_READ_FILE | FLUX_FS_TRUNCATE)

#define FLUX_FS_RO_MASK \
    (FLUX_FS_EXECUTE | FLUX_FS_READ_FILE | FLUX_FS_READ_DIR)

#define FLUX_FS_RW_MASK \
    (FLUX_FS_RO_MASK | FLUX_FS_WRITE_FILE | FLUX_FS_REMOVE_DIR | FLUX_FS_REMOVE_FILE | \
     FLUX_FS_MAKE_DIR | FLUX_FS_MAKE_REG | FLUX_FS_MAKE_SOCK | FLUX_FS_MAKE_FIFO | \
     FLUX_FS_MAKE_SYM | FLUX_FS_REFER | FLUX_FS_TRUNCATE)

#define FLUX_MAX_PATH_RULES 512
#define FLUX_MAX_PORT_RULES 64

struct flux_landlock_ruleset_attr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
};

struct flux_landlock_path_beneath_attr {
    uint64_t allowed_access;
    int32_t parent_fd;
} __attribute__((packed));

struct flux_landlock_net_port_attr {
    uint64_t allowed_access;
    uint64_t port;
};

struct flux_path_rule {
    const char *path;
    int writable;
};

static long ll_create_ruleset(const struct flux_landlock_ruleset_attr *attr, size_t size, uint32_t flags) {
    return syscall(__NR_landlock_create_ruleset, attr, size, flags);
}

static long ll_add_rule(int ruleset_fd, uint32_t rule_type, const void *rule_attr, uint32_t flags) {
    return syscall(__NR_landlock_add_rule, ruleset_fd, rule_type, rule_attr, flags);
}

static long ll_restrict_self(int ruleset_fd, uint32_t flags) {
    return syscall(__NR_landlock_restrict_self, ruleset_fd, flags);
}

static int parse_u64(const char *str, uint64_t *out) {
    char *end = NULL;
    unsigned long long val;
    if (!str || *str == '\0' || *str == '-') return -1;
    errno = 0;
    val = strtoull(str, &end, 10);
    if (errno != 0 || !end || *end != '\0') return -1;
    *out = (uint64_t)val;
    return 0;
}

static int apply_rlimit_capped(int resource, uint64_t requested) {
    struct rlimit cur;
    struct rlimit next;
    rlim_t target = (rlim_t)requested;
    if (getrlimit(resource, &cur) != 0) return -1;
    if (cur.rlim_max != RLIM_INFINITY && target > cur.rlim_max) {
        target = cur.rlim_max;
    }
    next.rlim_cur = target;
    next.rlim_max = target;
    return setrlimit(resource, &next);
}

static uint64_t handled_fs_for_abi(int abi) {
    uint64_t mask = FLUX_FS_EXECUTE | FLUX_FS_WRITE_FILE | FLUX_FS_READ_FILE | FLUX_FS_READ_DIR |
                    FLUX_FS_REMOVE_DIR | FLUX_FS_REMOVE_FILE | FLUX_FS_MAKE_CHAR | FLUX_FS_MAKE_DIR |
                    FLUX_FS_MAKE_REG | FLUX_FS_MAKE_SOCK | FLUX_FS_MAKE_FIFO | FLUX_FS_MAKE_BLOCK |
                    FLUX_FS_MAKE_SYM;
    if (abi >= 2) mask |= FLUX_FS_REFER;
    if (abi >= 3) mask |= FLUX_FS_TRUNCATE;
    return mask;
}

static int add_path_rule(int ruleset_fd, const char *path, uint64_t access_mask, uint64_t handled_fs) {
    struct stat st;
    struct flux_landlock_path_beneath_attr attr;
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return 0; /* Optional root does not exist on this host */
        }
        fprintf(stderr, "fluxsbx-linux-landlock: open(%s): %s\n", path, strerror(errno));
        return -1;
    }
    if (fstat(fd, &st) != 0) {
        fprintf(stderr, "fluxsbx-linux-landlock: fstat(%s): %s\n", path, strerror(errno));
        close(fd);
        return -1;
    }
    uint64_t allowed = access_mask & handled_fs;
    if (!S_ISDIR(st.st_mode)) {
        allowed &= FLUX_FS_FILE_ONLY_MASK;
    }
    if (allowed != 0) {
        attr.allowed_access = allowed;
        attr.parent_fd = fd;
        if (ll_add_rule(ruleset_fd, FLUX_LANDLOCK_RULE_PATH_BENEATH, &attr, 0) != 0) {
            fprintf(stderr, "fluxsbx-linux-landlock: add_rule(%s): %s\n", path, strerror(errno));
            close(fd);
            return -1;
        }
    }
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    struct flux_path_rule path_rules[FLUX_MAX_PATH_RULES];
    size_t path_count = 0;
    uint16_t allowed_ports[FLUX_MAX_PORT_RULES];
    size_t port_count = 0;
    int probe_only = 0;
    int deny_net = 0;
    int allow_local_bind = 0;
    uint64_t max_procs = 0;
    uint64_t max_fsize = 0;
    int cmd_index = -1;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "--") == 0) {
            cmd_index = i + 1;
            break;
        } else if (strcmp(arg, "--probe") == 0) {
            probe_only = 1;
        } else if (strcmp(arg, "--deny-net") == 0) {
            deny_net = 1;
        } else if (strcmp(arg, "--allow-local-bind") == 0) {
            allow_local_bind = 1;
        } else if ((strcmp(arg, "--ro") == 0 || strcmp(arg, "--rw") == 0) && i + 1 < argc) {
            if (path_count >= FLUX_MAX_PATH_RULES) {
                fprintf(stderr, "fluxsbx-linux-landlock: too many path rules (max %d)\n", FLUX_MAX_PATH_RULES);
                return 2;
            }
            path_rules[path_count].path = argv[++i];
            path_rules[path_count].writable = (arg[2] == 'w');
            path_count++;
        } else if (strcmp(arg, "--allow-tcp-port") == 0 && i + 1 < argc) {
            uint64_t port = 0;
            if (port_count >= FLUX_MAX_PORT_RULES || parse_u64(argv[++i], &port) != 0 || port < 1 || port > 65535) {
                fprintf(stderr, "fluxsbx-linux-landlock: invalid --allow-tcp-port value\n");
                return 2;
            }
            allowed_ports[port_count++] = (uint16_t)port;
        } else if (strcmp(arg, "--max-procs") == 0 && i + 1 < argc) {
            if (parse_u64(argv[++i], &max_procs) != 0 || max_procs == 0) {
                fprintf(stderr, "fluxsbx-linux-landlock: invalid --max-procs value\n");
                return 2;
            }
        } else if (strcmp(arg, "--max-fsize") == 0 && i + 1 < argc) {
            if (parse_u64(argv[++i], &max_fsize) != 0 || max_fsize == 0) {
                fprintf(stderr, "fluxsbx-linux-landlock: invalid --max-fsize value\n");
                return 2;
            }
        } else {
            fprintf(stderr, "fluxsbx-linux-landlock: unknown or incomplete option: %s\n", arg);
            return 2;
        }
    }

    long abi_res = ll_create_ruleset(NULL, 0, FLUX_LANDLOCK_CREATE_RULESET_VERSION);
    if (probe_only) {
        if (abi_res < 1) {
            fprintf(stderr, "fluxsbx-linux-landlock: Landlock unsupported (%s)\n", strerror(errno));
            return 1;
        }
        printf("abi=%ld\n", abi_res);
        return 0;
    }

    if (cmd_index < 0 || cmd_index >= argc) {
        fprintf(stderr, "fluxsbx-linux-landlock: missing command after --\n");
        return 2;
    }
    if (abi_res < 1) {
        fprintf(stderr, "fluxsbx-linux-landlock: kernel Landlock unavailable (%s)\n", strerror(errno));
        return 126;
    }

    int abi = (int)abi_res;
    struct flux_landlock_ruleset_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.handled_access_fs = handled_fs_for_abi(abi);
    if (deny_net && abi >= 4) {
        attr.handled_access_net = FLUX_NET_CONNECT_TCP | (allow_local_bind ? 0ULL : FLUX_NET_BIND_TCP);
    }

    size_t attr_size = (abi >= 4)
        ? sizeof(attr)
        : offsetof(struct flux_landlock_ruleset_attr, handled_access_net);

    int ruleset_fd = (int)ll_create_ruleset(&attr, attr_size, 0);
    if (ruleset_fd < 0) {
        fprintf(stderr, "fluxsbx-linux-landlock: landlock_create_ruleset failed: %s\n", strerror(errno));
        return 126;
    }

    for (size_t i = 0; i < path_count; i++) {
        uint64_t mask = path_rules[i].writable ? FLUX_FS_RW_MASK : FLUX_FS_RO_MASK;
        if (add_path_rule(ruleset_fd, path_rules[i].path, mask, attr.handled_access_fs) != 0) {
            close(ruleset_fd);
            return 126;
        }
    }

    if (deny_net && abi >= 4) {
        for (size_t i = 0; i < port_count; i++) {
            struct flux_landlock_net_port_attr net_attr;
            net_attr.allowed_access = FLUX_NET_CONNECT_TCP;
            net_attr.port = allowed_ports[i];
            if (ll_add_rule(ruleset_fd, FLUX_LANDLOCK_RULE_NET_PORT, &net_attr, 0) != 0) {
                fprintf(stderr, "fluxsbx-linux-landlock: add net port rule %u failed: %s\n",
                        (unsigned)allowed_ports[i], strerror(errno));
                close(ruleset_fd);
                return 126;
            }
        }
    }

    if (max_procs > 0 && apply_rlimit_capped(RLIMIT_NPROC, max_procs) != 0) {
        fprintf(stderr, "fluxsbx-linux-landlock: warning: setrlimit(RLIMIT_NPROC): %s\n", strerror(errno));
    }
    if (max_fsize > 0 && apply_rlimit_capped(RLIMIT_FSIZE, max_fsize) != 0) {
        fprintf(stderr, "fluxsbx-linux-landlock: warning: setrlimit(RLIMIT_FSIZE): %s\n", strerror(errno));
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        fprintf(stderr, "fluxsbx-linux-landlock: prctl(PR_SET_NO_NEW_PRIVS) failed: %s\n", strerror(errno));
        close(ruleset_fd);
        return 126;
    }

    if (ll_restrict_self(ruleset_fd, 0) != 0) {
        fprintf(stderr, "fluxsbx-linux-landlock: landlock_restrict_self failed: %s\n", strerror(errno));
        close(ruleset_fd);
        return 126;
    }
    close(ruleset_fd);

    execvp(argv[cmd_index], &argv[cmd_index]);
    fprintf(stderr, "fluxsbx-linux-landlock: execvp(%s) failed: %s\n", argv[cmd_index], strerror(errno));
    return (errno == ENOENT) ? 127 : 126;
}
