/* Trusted one-shot Linux launcher, not a service. No mounts, namespaces or installs.
 * Requires Linux UAPI headers with Landlock ABI 3 and cgroup-v2 delegation.
 * Threat model: hostile document/parser JS, trusted immutable Node/staged code.
 * Same selected Node may re-exec at kernel level; Node permission is mandatory.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <elf.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <sys/sysmacros.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <linux/magic.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if !defined(LANDLOCK_ACCESS_FS_REFER) || !defined(LANDLOCK_ACCESS_FS_TRUNCATE)
#error Linux headers with Landlock ABI 3 are required; no weak fallback.
#endif
#if defined(__x86_64__)
#define NATIVE_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define NATIVE_ARCH AUDIT_ARCH_AARCH64
#else
#error Only native Linux x86_64 and aarch64 are supported.
#endif

static volatile sig_atomic_t stopped;
static void stop_signal(int sig) { (void)sig; stopped = 1; }
static uint64_t now_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts)) _exit(75);
  return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}
static int number(const char *s, uint64_t min, uint64_t max, uint64_t *out) {
  char *end = NULL; unsigned long long n;
  if (!s || !*s || *s == '-' || *s == '+') return -1;
  errno = 0; n = strtoull(s, &end, 10);
  if (errno || !end || *end || n < min || n > max) return -1;
  *out = (uint64_t)n; return 0;
}
static int canonical(const char *p, int directory, int private_path) {
  char real[PATH_MAX]; struct stat st;
  if (!p || p[0] != '/' || !strcmp(p, "/") || !realpath(p, real) || strcmp(p, real) || lstat(p, &st)) return -1;
  if (directory ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode)) return -1;
  if (private_path && (st.st_uid != getuid() || (st.st_mode & (directory ? 0077 : 0022)))) return -1;
  return 0;
}
static int child_of(const char *file, const char *dir) {
  size_t n = strlen(dir); return !strncmp(file, dir, n) && file[n] == '/';
}
static int suffix(const char *s, const char *end) {
  size_t n = strlen(s), k = strlen(end); return n >= k && !strcmp(s + n - k, end);
}
static int system_path(const char *p) {
  const char *roots[] = { "/lib", "/lib64", "/usr/lib", "/usr/lib64" };
  char real[PATH_MAX]; struct stat st; size_t i;
  int allowed = !strcmp(p, "/etc/ld.so.cache") || !strcmp(p, "/dev/null") || !strcmp(p, "/dev/urandom");
  for (i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) if (!strcmp(p, roots[i]) || child_of(p, roots[i])) allowed = 1;
  if (!allowed || !realpath(p, real) || strcmp(real, p) || lstat(p, &st) || st.st_uid != 0) return -1;
  if (!S_ISCHR(st.st_mode) && (st.st_mode & 0022)) return -1;
  if ((!strcmp(p, "/dev/null") || !strcmp(p, "/dev/urandom")) && !S_ISCHR(st.st_mode)) return -1;
  if (S_ISCHR(st.st_mode) && !((!strcmp(p, "/dev/null") && major(st.st_rdev) == 1 && minor(st.st_rdev) == 3) ||
      (!strcmp(p, "/dev/urandom") && major(st.st_rdev) == 1 && minor(st.st_rdev) == 9))) return -1;
  return 0;
}
static int write_at(int dir, const char *name, const char *value) {
  int fd = openat(dir, name, O_WRONLY | O_CLOEXEC | O_NOFOLLOW); size_t len = strlen(value);
  if (fd < 0) return -1;
  ssize_t count = write(fd, value, len); int result = count == (ssize_t)len ? 0 : -1;
  if (close(fd)) result = -1;
  return result;
}
static int read_at(int dir, const char *name, char *buf, size_t size) {
  int fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return -1;
  ssize_t n = read(fd, buf, size - 1); int saved = errno;
  if (close(fd) || n < 0) { errno = saved; return -1; }
  buf[n] = 0; return 0;
}
static int scalar(int dir, const char *name, uint64_t *out) {
  char b[256], *e;
  if (read_at(dir, name, b, sizeof(b))) return -1;
  e = strchr(b, '\n'); if (e) *e = 0;
  return number(b, 0, UINT64_MAX, out);
}
static int keyed(int dir, const char *file, const char *key, uint64_t *out) {
  char b[4096], *line, *save = NULL; size_t n = strlen(key);
  if (read_at(dir, file, b, sizeof(b))) return -1;
  for (line = strtok_r(b, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
    if (!strncmp(line, key, n) && line[n] == ' ') return number(line + n + 1, 0, UINT64_MAX, out);
  }
  return -1;
}
static int limit_value(int resource, uint64_t value) {
  struct rlimit r = { (rlim_t)value, (rlim_t)value }; return setrlimit(resource, &r);
}
static int landlock_rule(int ruleset, const char *file, uint64_t access) {
  int fd = open(file, O_PATH | O_CLOEXEC); struct stat st;
  if (fd < 0) return -1;
  if (fstat(fd, &st)) { close(fd); return -1; }
  if (!S_ISDIR(st.st_mode)) access &= LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_TRUNCATE;
  struct landlock_path_beneath_attr rule = { .allowed_access = access, .parent_fd = fd };
  int result = (int)syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH, &rule, 0);
  close(fd); return result;
}
/* Decode only ELF64 little-endian PT_INTERP; never run readelf/ldd/target code. */
static int node_interpreter(const char *node, char **libs, int count, char *interpreter) {
  int fd = open(node, O_RDONLY | O_CLOEXEC | O_NOFOLLOW), found = 0, result = -1;
  struct stat st; Elf64_Ehdr header; interpreter[0] = 0;
  if (fd < 0) return -1;
  if (fstat(fd, &st) || pread(fd, &header, sizeof(header), 0) != (ssize_t)sizeof(header) ||
      memcmp(header.e_ident, ELFMAG, SELFMAG) || header.e_ident[EI_CLASS] != ELFCLASS64 ||
      header.e_ident[EI_DATA] != ELFDATA2LSB || header.e_ident[EI_VERSION] != EV_CURRENT ||
      header.e_version != EV_CURRENT || header.e_ehsize != sizeof(header) ||
      (header.e_type != ET_EXEC && header.e_type != ET_DYN) ||
#if defined(__x86_64__)
      header.e_machine != EM_X86_64 ||
#else
      header.e_machine != EM_AARCH64 ||
#endif
      !header.e_phnum || header.e_phnum > 128 || header.e_phentsize != sizeof(Elf64_Phdr) ||
      header.e_phoff > 65536 || header.e_phoff + (uint64_t)header.e_phnum * sizeof(Elf64_Phdr) > 65536 ||
      header.e_phoff + (uint64_t)header.e_phnum * sizeof(Elf64_Phdr) > (uint64_t)st.st_size) goto done;
  for (unsigned int i = 0; i < header.e_phnum; i++) {
    Elf64_Phdr ph;
    if (pread(fd, &ph, sizeof(ph), (off_t)(header.e_phoff + i * sizeof(ph))) != (ssize_t)sizeof(ph)) goto done;
    if (ph.p_type != PT_INTERP) continue;
    if (found++ || ph.p_filesz < 2 || ph.p_filesz > PATH_MAX || ph.p_offset > 65536 ||
        ph.p_offset + ph.p_filesz > 65536 || ph.p_offset + ph.p_filesz > (uint64_t)st.st_size) goto done;
    char raw[PATH_MAX];
    if (pread(fd, raw, (size_t)ph.p_filesz, (off_t)ph.p_offset) != (ssize_t)ph.p_filesz ||
        raw[ph.p_filesz - 1] || strlen(raw) != ph.p_filesz - 1 || raw[0] != '/' || !realpath(raw, interpreter)) goto done;
    int allowed = 0;
    for (int j = 0; j < count; j++) if (child_of(interpreter, libs[j])) allowed = 1;
    const char *name = strrchr(interpreter, '/');
    if (!allowed || !name || strncmp(name + 1, "ld-linux", 8) || !strstr(name + 1, ".so") ||
        system_path(interpreter) || canonical(interpreter, 0, 0)) goto done;
  }
  result = 0; /* static ELF has no interpreter and receives no extra execute rule */
done:
  close(fd); return result;
}
static int landlock(const char *node, const char *interpreter, const char *code, const char *input, const char *temp, char **libs, int count) {
  uint64_t read = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
  uint64_t write = read | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE |
    LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
    LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REFER;
  struct landlock_ruleset_attr attr = { .handled_access_fs = (UINT64_C(1) << 15) - 1 };
  int fd = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0), i;
  if (fd < 0) return -1;
  if (landlock_rule(fd, code, read) || landlock_rule(fd, input, read) || landlock_rule(fd, temp, write) ||
      landlock_rule(fd, node, LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE)) { close(fd); return -1; }
  for (i = 0; i < count; i++) if (landlock_rule(fd, libs[i], read)) { close(fd); return -1; }
  if (*interpreter && landlock_rule(fd, interpreter, LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE)) { close(fd); return -1; }
  int result = (int)syscall(SYS_landlock_restrict_self, fd, 0); close(fd); return result;
}

#define DENY_NR(n, e) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (n), 0, 1), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (e))
static int seccomp_filter(pid_t pid) {
  /* Necessary pthread flags only, NO namespaces, vfork, CLONE_PARENT or process clone.
   * clone3's pointer arguments cannot be inspected safely by classic BPF; ENOSYS
   * intentionally requests libc's clone fallback. Kernel/Node combinations which
   * cannot start under this policy fail closed rather than loosening the filter.
   */
  const uint32_t required = CLONE_VM | CLONE_SIGHAND | CLONE_THREAD;
  const uint32_t allowed = required | CLONE_FS | CLONE_FILES | CLONE_SYSVSEM |
    CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
  struct sock_filter filter[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NATIVE_ARCH, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#if defined(__x86_64__)
    /* x32 shares audit architecture; reject its separate syscall number space. */
    BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000U, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
    DENY_NR(SYS_socket, EPERM), DENY_NR(SYS_socketpair, EPERM), DENY_NR(SYS_connect, EPERM),
    DENY_NR(SYS_bind, EPERM), DENY_NR(SYS_listen, EPERM), DENY_NR(SYS_accept, EPERM),
    DENY_NR(SYS_accept4, EPERM), DENY_NR(SYS_sendto, EPERM), DENY_NR(SYS_sendmsg, EPERM),
    DENY_NR(SYS_sendmmsg, EPERM), DENY_NR(SYS_recvfrom, EPERM), DENY_NR(SYS_recvmsg, EPERM), DENY_NR(SYS_recvmmsg, EPERM),
    DENY_NR(SYS_setsockopt, EPERM), DENY_NR(SYS_getsockopt, EPERM), DENY_NR(SYS_shutdown, EPERM),
#ifdef SYS_fork
    DENY_NR(SYS_fork, EPERM),
#endif
#ifdef SYS_vfork
    DENY_NR(SYS_vfork, EPERM),
#endif
#ifdef SYS_clone3
    DENY_NR(SYS_clone3, ENOSYS),
#endif
    DENY_NR(SYS_execveat, EPERM), /* execve only: Landlock allows selected Node, never arbitrary binaries. */
    DENY_NR(SYS_ptrace, EPERM), DENY_NR(SYS_process_vm_readv, EPERM), DENY_NR(SYS_process_vm_writev, EPERM),
    DENY_NR(SYS_unshare, EPERM), DENY_NR(SYS_setns, EPERM), DENY_NR(SYS_mount, EPERM), DENY_NR(SYS_umount2, EPERM),
    DENY_NR(SYS_pivot_root, EPERM), DENY_NR(SYS_chroot, EPERM), DENY_NR(SYS_bpf, EPERM),
    DENY_NR(SYS_perf_event_open, EPERM), DENY_NR(SYS_userfaultfd, EPERM), DENY_NR(SYS_open_by_handle_at, EPERM),
    DENY_NR(SYS_io_uring_setup, EPERM), DENY_NR(SYS_io_uring_enter, EPERM), DENY_NR(SYS_io_uring_register, EPERM),
    DENY_NR(SYS_kill, EPERM), DENY_NR(SYS_tkill, EPERM), DENY_NR(SYS_rt_sigqueueinfo, EPERM),
    DENY_NR(SYS_rt_tgsigqueueinfo, EPERM), DENY_NR(SYS_pidfd_getfd, EPERM), DENY_NR(SYS_pidfd_send_signal, EPERM),
    DENY_NR(SYS_setpgid, EPERM), DENY_NR(SYS_setsid, EPERM),
    /* Prevent modification of another same-UID host process via prlimit64. */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_prlimit64, 0, 5),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 2, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)pid, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    /* tgkill is needed by pthread/abort, but cannot address the supervisor/host. */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_tgkill, 0, 4),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)pid, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 11),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
    BPF_STMT(BPF_ALU | BPF_AND | BPF_K, ~allowed),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
    BPF_STMT(BPF_ALU | BPF_AND | BPF_K, required),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, required, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
  };
  struct sock_fprog program = { .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])), .filter = filter };
  return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program);
}
static int validate_args(char **a, int count, const char *code, const char *input, const char *temp) {
  char expect[PATH_MAX + 64]; uint64_t heap;
  if (count != 11 || strcmp(a[0], "--preserve-symlinks-main") || strcmp(a[1], "--permission") ||
      strcmp(a[2], "--disable-warning=ExperimentalWarning") || strncmp(a[3], "--max-old-space-size=", 21) ||
      number(a[3] + 21, 64, 512, &heap)) return -1;
  if (snprintf(expect, sizeof(expect), "--allow-fs-read=%s", code) >= (int)sizeof(expect) || strcmp(a[4], expect)) return -1;
  if (snprintf(expect, sizeof(expect), "--allow-fs-read=%s", input) >= (int)sizeof(expect) || strcmp(a[5], expect)) return -1;
  if (snprintf(expect, sizeof(expect), "--allow-fs-write=%s", temp) >= (int)sizeof(expect) || strcmp(a[6], expect)) return -1;
  if (!child_of(a[7], code) || strchr(a[7] + strlen(code) + 1, '/') ||
      !(suffix(a[7], "/parser.ts") || suffix(a[7], "/parser.js") || suffix(a[7], "/parser.mjs")) || strcmp(a[8], "--extract")) return -1;
  if (snprintf(expect, sizeof(expect), "%s/document.blob", input) >= (int)sizeof(expect) || strcmp(a[9], expect)) return -1;
  if (!*a[10] || strlen(a[10]) > 1024 || *a[10] == '-' || strchr(a[10], '/') || strchr(a[10], '\\')) return -1;
  return 0;
}
static void child_failure(int fd) { int e = errno ? errno : EPERM; ssize_t ignored = write(fd, &e, sizeof(e)); (void)ignored; _exit(75); }
static int no_capabilities(void) {
  struct __user_cap_header_struct header = { .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
  struct __user_cap_data_struct data[2]; memset(data, 0, sizeof(data));
  if (syscall(SYS_capget, &header, data)) return -1;
  for (int i = 0; i < 2; i++) if (data[i].effective || data[i].permitted || data[i].inheritable) return -1;
  return 0;
}
static int process_rss(pid_t pid, uint64_t *out) {
  char name[64], line[256]; snprintf(name, sizeof(name), "/proc/%ld/status", (long)pid);
  FILE *file = fopen(name, "re");
  if (!file) return errno == ENOENT ? 1 : -1;
  while (fgets(line, sizeof(line), file)) {
    unsigned long long kb;
    if (sscanf(line, "VmRSS: %llu kB", &kb) == 1) { *out = (uint64_t)kb * 1024; fclose(file); return 0; }
  }
  fclose(file); return 1; /* zombie/exec transition: final wait4 retains peak RSS */
}
static int close_unneeded(int keep1, int keep2) {
  struct rlimit lim;
  if (getrlimit(RLIMIT_NOFILE, &lim) || lim.rlim_cur > 1048576) return -1;
  for (int fd = 3; (rlim_t)fd < lim.rlim_cur; fd++) if (fd != keep1 && fd != keep2) close(fd);
  return 0;
}
int main(int argc, char **argv) {
  /* Fixed positional protocol, no shell/JSON parser or child-controlled environment. */
  uint64_t memory, rss, cpu, wall, nofile, fsize, lib_count;
  if (argc < 16 || getuid() == 0 || getuid() != geteuid() || getgid() != getegid() || no_capabilities() ||
      number(argv[7], 64 * 1024 * 1024, UINT64_C(4096) * 1024 * 1024, &memory) ||
      number(argv[8], 32 * 1024 * 1024, UINT64_C(2048) * 1024 * 1024, &rss) ||
      number(argv[9], 10, 120000, &cpu) || number(argv[10], 1, 120000, &wall) ||
      number(argv[11], 32, 4096, &nofile) || number(argv[12], 1, 32 * 1024 * 1024, &fsize) ||
      number(argv[13], 1, 32, &lib_count)) return 75;
  int split = 14 + (int)lib_count;
  if (argc != split + 12 || strcmp(argv[split], "--") || canonical(argv[3], 0, 1) ||
      canonical(argv[4], 1, 1) || canonical(argv[5], 1, 1) || canonical(argv[6], 1, 1) ||
      !child_of(argv[3], argv[4]) || validate_args(argv + split + 1, argc - split - 1, argv[4], argv[5], argv[6])) return 75;
  for (int i = 0; i < (int)lib_count; i++) if (system_path(argv[14 + i])) return 75;
  char interpreter[PATH_MAX];
  if (node_interpreter(argv[3], argv + 14, (int)lib_count, interpreter)) return 75;
  if (strncmp(argv[1], "/sys/fs/cgroup/", 15) || !strstr(argv[1], "/ekg-parser-")) return 75;
  int group = open(argv[1], O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW), metrics = -1;
  struct statfs fsinfo;
  if (group < 0 || fstatfs(group, &fsinfo) || fsinfo.f_type != CGROUP2_SUPER_MAGIC) { if (group >= 0) close(group); return 75; }
  /* Re-check exact controls, including controllers missing due to incomplete delegation. */
  uint64_t v, initial_oom = 0; char quota[128];
  if (scalar(group, "memory.max", &v) || v != memory || scalar(group, "memory.swap.max", &v) || v ||
      scalar(group, "memory.oom.group", &v) || v != 1 || scalar(group, "pids.max", &v) || v != 32 ||
      read_at(group, "cpu.max", quota, sizeof(quota)) || strcmp(quota, "100000 100000\n") ||
      keyed(group, "memory.events", "oom_kill", &initial_oom)) { close(group); return 75; }
  int killfd = openat(group, "cgroup.kill", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
  if (killfd < 0) { close(group); return 75; }
  metrics = open(argv[2], O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (metrics < 0) { close(killfd); close(group); return 75; }
  int abi = (int)syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
  int gate[2] = {-1,-1}, statuspipe[2] = {-1,-1}, status = 0, result = 1;
  pid_t child = -1; const char *reason = "NEEDS_NATIVE_ISOLATOR";
  uint64_t start = now_ms(), peak_memory = 0, peak_tasks = 0, cpu_usage = 0, oom = initial_oom, peak_rss = 0;
  struct rusage usage; memset(&usage, 0, sizeof(usage));
  struct sigaction handler; memset(&handler, 0, sizeof(handler)); handler.sa_handler = stop_signal;
  sigemptyset(&handler.sa_mask);
  if (abi < 3 || sigaction(SIGTERM, &handler, NULL) || sigaction(SIGINT, &handler, NULL) ||
      pipe2(gate, O_CLOEXEC) || pipe2(statuspipe, O_CLOEXEC) || fcntl(statuspipe[0], F_SETFL, O_NONBLOCK) < 0) goto finish;
  pid_t supervisor = getpid();
  child = fork();
  if (child < 0) goto finish;
  if (!child) {
    close(gate[1]); close(statuspipe[0]);
    /* Close host FDs BEFORE exec. Only stdin/null, stdout/stderr pipes and status/gate remain. */
    if (close_unneeded(gate[0], statuspipe[1])) child_failure(statuspipe[1]);
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != supervisor || setpgid(0, 0)) child_failure(statuspipe[1]);
    char byte; if (read(gate[0], &byte, 1) != 1 || byte != 'G') child_failure(statuspipe[1]); close(gate[0]);
    if (limit_value(RLIMIT_CORE, 0) || limit_value(RLIMIT_CPU, (cpu + 999) / 1000) ||
        limit_value(RLIMIT_FSIZE, fsize) || limit_value(RLIMIT_NOFILE, nofile) ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_DUMPABLE, 0) ||
        landlock(argv[3], interpreter, argv[4], argv[5], argv[6], argv + 14, (int)lib_count) || seccomp_filter(getpid()) || chdir(argv[6])) child_failure(statuspipe[1]);
    char tmp[PATH_MAX + 16], tmp2[PATH_MAX + 16], tmp3[PATH_MAX + 16];
    if (snprintf(tmp, sizeof(tmp), "TMPDIR=%s", argv[6]) >= (int)sizeof(tmp) ||
        snprintf(tmp2, sizeof(tmp2), "TMP=%s", argv[6]) >= (int)sizeof(tmp2) ||
        snprintf(tmp3, sizeof(tmp3), "TEMP=%s", argv[6]) >= (int)sizeof(tmp3)) child_failure(statuspipe[1]);
    char *environment[] = { tmp, tmp2, tmp3, "LANG=C.UTF-8", "TZ=UTC", "UV_THREADPOOL_SIZE=4", NULL };
    char *node_args[13]; node_args[0] = argv[3];
    for (int i = 0; i < 11; i++) node_args[i + 1] = argv[split + 1 + i];
    node_args[12] = NULL;
    execve(argv[3], node_args, environment); child_failure(statuspipe[1]);
  }
  close(gate[0]); gate[0] = -1; close(statuspipe[1]); statuspipe[1] = -1;
  char pidtext[32]; snprintf(pidtext, sizeof(pidtext), "%ld", (long)child);
  /* No user-controlled code exists in child until parent registers PID, verifies it and releases gate. */
  if (write_at(group, "cgroup.procs", pidtext)) goto finish;
  char procs[128]; if (read_at(group, "cgroup.procs", procs, sizeof(procs))) goto finish;
  char expected[40]; snprintf(expected, sizeof(expected), "%ld\n", (long)child);
  if (strcmp(procs, expected)) goto finish;
  if (write(gate[1], "G", 1) != 1) goto finish;
  close(gate[1]); gate[1] = -1; reason = "complete";
  for (;;) {
    uint64_t current = 0, tasks = 0, usec = 0;
    if (scalar(group, "memory.current", &current) || scalar(group, "pids.current", &tasks) ||
        keyed(group, "cpu.stat", "usage_usec", &usec) || keyed(group, "memory.events", "oom_kill", &oom)) { reason = "NEEDS_NATIVE_ISOLATOR"; break; }
    if (current > peak_memory) peak_memory = current;
    if (tasks > peak_tasks) peak_tasks = tasks;
    cpu_usage = usec / 1000;
    int error = 0; ssize_t n = read(statuspipe[0], &error, sizeof(error));
    if (n > 0) { reason = "NEEDS_NATIVE_ISOLATOR"; break; }
    pid_t done = wait4(child, &status, WNOHANG, &usage);
    if (done == child) { child = -1; if (oom > initial_oom) reason = "PARSE_MEMORY_LIMIT"; else if (!WIFEXITED(status) || WEXITSTATUS(status)) reason = WIFSIGNALED(status) && WTERMSIG(status) == SIGXCPU ? "PARSE_CPU_LIMIT" : "PARSE_PROCESS_FAILED"; break; }
    if (done < 0) { reason = "NEEDS_NATIVE_ISOLATOR"; break; }
    if (oom > initial_oom) { reason = "PARSE_MEMORY_LIMIT"; break; }
    if (cpu_usage >= cpu) { reason = "PARSE_CPU_LIMIT"; break; }
    uint64_t current_rss = 0;
    int rss_status = process_rss(child, &current_rss); /* trusted supervisor reads proc; child has NO proc grant */
    if (rss_status < 0) { reason = "NEEDS_NATIVE_ISOLATOR"; break; }
    if (current_rss > peak_rss) peak_rss = current_rss;
    if (peak_rss > rss) { reason = "PARSE_RSS_LIMIT"; break; }
    if (stopped || now_ms() - start >= wall) { reason = "PARSE_TIMEOUT"; break; }
    struct timespec pause = { 0, 10000000 }; nanosleep(&pause, NULL);
  }
finish:
  /* Both cgroup.kill (subtree) and process group/child (pre-registration failures). */
  if (write(killfd, "1", 1) != 1) reason = "NEEDS_NATIVE_ISOLATOR";
  if (child > 0) {
    if (kill(-child, SIGKILL) && errno != ESRCH) { /* child may not have setpgid yet */ }
    if (kill(child, SIGKILL) && errno != ESRCH) reason = "NEEDS_NATIVE_ISOLATOR";
    uint64_t reap_deadline = now_ms() + 2000; int reaped = 0;
    while (now_ms() < reap_deadline) {
      pid_t ended = wait4(child, &status, WNOHANG, &usage);
      if (ended == child || (ended < 0 && errno == ECHILD)) { reaped = 1; break; }
      if (ended < 0 && errno != EINTR) break;
      struct timespec delay = {0, 10000000}; nanosleep(&delay, NULL);
    }
    if (!reaped) reason = "NEEDS_NATIVE_ISOLATOR"; /* Unknown teardown is never success. */
  }
  if ((uint64_t)usage.ru_maxrss * 1024 > peak_rss) peak_rss = (uint64_t)usage.ru_maxrss * 1024;
  if (peak_rss > rss && !strcmp(reason, "complete")) reason = "PARSE_RSS_LIMIT";
  uint64_t final_value;
  if (!scalar(group, "memory.peak", &final_value) && final_value > peak_memory) peak_memory = final_value;
  if (!scalar(group, "pids.peak", &final_value) && final_value > peak_tasks) peak_tasks = final_value;
  if (!keyed(group, "cpu.stat", "usage_usec", &final_value)) cpu_usage = final_value / 1000;
  if (!keyed(group, "memory.events", "oom_kill", &final_value) && final_value > initial_oom && strcmp(reason, "NEEDS_NATIVE_ISOLATOR")) reason = "PARSE_MEMORY_LIMIT";
  if (cpu_usage >= cpu && !strcmp(reason, "complete")) reason = "PARSE_CPU_LIMIT";
  /* Wait boundedly for killed tasks to leave before caller rmdir; no claimed cleanup success on timeout. */
  for (int i = 0; i < 200; i++) {
    uint64_t populated = 1; if (keyed(group, "cgroup.events", "populated", &populated)) { reason = "NEEDS_NATIVE_ISOLATOR"; break; }
    if (!populated) break;
    if (i == 199) reason = "NEEDS_NATIVE_ISOLATOR";
    struct timespec pause = {0, 10000000}; nanosleep(&pause, NULL);
  }
  char document[2048];
  int length = snprintf(document, sizeof(document),
    "{\"schema\":\"ekg-linux-native-metrics/v1\",\"provider\":\"linux-landlock-seccomp-cgroup/v1\",\"reason\":\"%s\",\"landlock_abi\":%d,"
    "\"peak_rss_bytes\":%llu,\"peak_cgroup_memory_bytes\":%llu,\"peak_task_count\":%llu,\"cpu_usage_ms\":%llu,\"wall_ms\":%llu,"
    "\"memory_enforcement\":\"cgroup-v2-memory.max-swap.max=0\",\"rss_enforcement\":\"observed-not-hard\","
    "\"network\":\"seccomp-deny-socket-io\",\"subtree\":\"cgroup-v2-kill\","
    "\"process_creation\":\"thread-only-clone-node-permission-no-worker-no-spawn\","
    "\"exec_policy\":\"landlock-node-and-exact-loader-readable-elf-not-exec-isolation\"}\n",
    reason, abi, (unsigned long long)peak_rss, (unsigned long long)peak_memory, (unsigned long long)peak_tasks,
    (unsigned long long)cpu_usage, (unsigned long long)(now_ms() - start));
  if (length > 0 && length < (int)sizeof(document) && write(metrics, document, (size_t)length) == length && !fsync(metrics)) result = !strcmp(reason, "complete") ? 0 : 1;
  for (int i = 0; i < 2; i++) { if (gate[i] >= 0) close(gate[i]); if (statuspipe[i] >= 0) close(statuspipe[i]); }
  close(metrics); close(killfd); close(group); return result;
}
