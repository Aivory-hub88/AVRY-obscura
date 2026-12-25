/* Sandbox launcher for obscura (Linux, Landlock).
 *
 * Installed as `obscura`, with the real browser next to it as `obscura-browser`.
 * A page can navigate itself to file://, so checking the requested URL is not
 * enough: the limits have to hold for the whole process.
 *
 * The browser gets:
 *   - an environment without the caller's secrets,
 *   - read access to the system files it needs, and
 *   - read/write access to its working directory, only when that is a tenant's
 *     browsing workspace. file:// keeps working there.
 * Everything else on disk is out of reach. The network is not restricted.
 * If the sandbox cannot be set up, the browser does not start.
 *
 * Build: gcc -O2 -Wall -Wextra -Werror -o obscura launcher.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/landlock.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef TENANT_ROOT
#define TENANT_ROOT "/home/ubuntu/.zeroclaw-cerveau/tenant-workspaces/"
#endif

#define READ (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR)
#define EXEC (READ | LANDLOCK_ACCESS_FS_EXECUTE)
#define TRUNCATE (1ULL << 14) /* ABI 3; missing from older headers */
#define ON_FILES (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_EXECUTE | TRUNCATE)
#define ALL_V1 ((1ULL << 13) - 1)
#define DEVICES (LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_BLOCK)

static void die(const char *what) {
    fprintf(stderr, "obscura launcher: %s: %s\n", what, strerror(errno));
    exit(126);
}

static void allow(int ruleset, const char *path, __u64 access, int required) {
    struct landlock_path_beneath_attr rule = {.parent_fd = open(path, O_PATH | O_CLOEXEC)};
    struct stat st;
    if (rule.parent_fd < 0) {
        if (required) die(path);
        return;
    }
    if (fstat(rule.parent_fd, &st)) die(path);
    rule.allowed_access = S_ISDIR(st.st_mode) ? access : access & ON_FILES;
    if (syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH, &rule, 0)) die(path);
    close(rule.parent_fd);
}

/* <TENANT_ROOT><tenant>/browsing, or a folder inside it. `dir` is already resolved. */
static int is_tenant_workspace(const char *dir) {
    if (strncmp(dir, TENANT_ROOT, strlen(TENANT_ROOT))) return 0;
    const char *tenant = dir + strlen(TENANT_ROOT), *rest = strchr(tenant, '/');
    if (!rest || rest == tenant) return 0;
    return !strncmp(rest, "/browsing", 9) && (rest[9] == '\0' || rest[9] == '/');
}

static int keep_env(const char *entry) {
    static const char *names[] = {"PATH=", "HOME=", "LANG=", "LC_ALL=", "TZ=", "RUST_LOG="};
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (!strncmp(entry, names[i], strlen(names[i]))) return 1;
    return 0;
}

int main(int argc, char **argv, char **envp) {
    (void)argc;
    char browser[PATH_MAX], cwd[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", browser, sizeof browser - 1);
    if (n < 0) die("own path");
    browser[n] = '\0';
    char *name = strrchr(browser, '/') + 1;
    if ((size_t)snprintf(name, sizeof browser - (name - browser), "obscura-browser") >= sizeof browser - (name - browser)) die("own path");

    long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 1) die("Landlock is not available");
    __u64 write = ALL_V1 & ~DEVICES & ~LANDLOCK_ACCESS_FS_EXECUTE;
    struct landlock_ruleset_attr attr = {.handled_access_fs = ALL_V1};
    if (abi >= 3) {
        attr.handled_access_fs |= TRUNCATE;
        write |= TRUNCATE;
    }
    int ruleset = syscall(SYS_landlock_create_ruleset, &attr, sizeof attr, 0);
    if (ruleset < 0) die("create ruleset");

    allow(ruleset, browser, EXEC, 1);
    allow(ruleset, "/usr/lib", EXEC, 1);
    allow(ruleset, "/usr/lib64", EXEC, 0);
    static const char *readable[] = {
        "/usr/share/fonts", "/usr/share/zoneinfo", "/usr/share/ca-certificates",
        "/etc/ld.so.cache", "/etc/resolv.conf", "/etc/nsswitch.conf", "/etc/hosts", "/etc/host.conf",
        "/etc/gai.conf", "/etc/localtime", "/etc/fonts", "/etc/ssl/certs", "/etc/ca-certificates",
        "/run/systemd/resolve", "/dev/urandom", "/dev/random",
        "/proc/self", "/proc/meminfo", "/proc/cpuinfo", "/proc/stat", "/proc/sys/vm",
        "/sys/devices/system/cpu", "/sys/fs/cgroup",
    };
    for (size_t i = 0; i < sizeof readable / sizeof *readable; i++) allow(ruleset, readable[i], READ, 0);
    allow(ruleset, "/dev/null", READ | LANDLOCK_ACCESS_FS_WRITE_FILE | (write & TRUNCATE), 1);
    if (getcwd(cwd, sizeof cwd) && is_tenant_workspace(cwd)) allow(ruleset, cwd, write, 1);
    else if (chdir("/")) die("chdir");

    /* Files the caller left open would stay readable through /proc/self/fd. */
    if (syscall(SYS_close_range, 3U, ~0U, 1U << 2 /* CLOEXEC */)) die("close_range");
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) die("no_new_privs");
    if (syscall(SYS_landlock_restrict_self, ruleset, 0)) die("restrict");

    size_t kept = 0;
    for (char **e = envp; *e; e++)
        if (keep_env(*e)) envp[kept++] = *e;
    envp[kept] = NULL;

    execve(browser, argv, envp);
    die("start browser");
}
