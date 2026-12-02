#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_send_signal
#define SYS_pidfd_send_signal 424
#endif
#ifndef PR_SET_PTRACER
#define PR_SET_PTRACER 0x59616d61
#endif

#define CHECK(x) do { if (!(x)) { \
  fprintf(stderr, "FAIL line=%d expr=%s errno=%d\n", __LINE__, #x, errno); \
  return 1; \
} } while (0)

typedef int (*query)(void);

static volatile sig_atomic_t usr1_count, trap_count, chld_count;
static int fail_reaper_mask;
static pid_t main_tid;
static int (*real_sigmask)(int, const sigset_t *, sigset_t *);
static int (*real_join)(pthread_t, void **);
static volatile int pause_join;
static int join_ready_fd = -1, join_release_fd = -1;
static int fake_api;
static int init_trap_notify_fd = -1;
static int init_trap_release_fd = -1;
static int init_fork_prepare_fd = -1;
static int unload_fork_prepare_read_fd = -1;
static int unload_fork_prepare_write_fd = -1;
static int unload_fork_mapping_fd = -1;
static query unload_fork_mapping;

static void close_unload_fork_prepare_pipe(void) {
  if (unload_fork_prepare_read_fd >= 0)
    close(unload_fork_prepare_read_fd);
  if (unload_fork_prepare_write_fd >= 0)
    close(unload_fork_prepare_write_fd);
  unload_fork_prepare_read_fd = -1;
  unload_fork_prepare_write_fd = -1;
  unload_fork_mapping_fd = -1;
  unload_fork_mapping = NULL;
}

int pthread_join(pthread_t thread, void **result) {
  int joined = real_join(thread, result);
  if (!joined && __atomic_exchange_n(&pause_join, 0, __ATOMIC_ACQ_REL)) {
    char marker = 'J';
    if (write(join_ready_fd, &marker, 1) != 1) _exit(41);
    ssize_t n;
    do { n = read(join_release_fd, &marker, 1); } while (n < 0 && errno == EINTR);
    if (n != 1) _exit(42);
  }
  return joined;
}

static void init_fork_prepare(void) {
  if (init_fork_prepare_fd >= 0) {
    const char marker = 'S';
    (void)write(init_fork_prepare_fd, &marker, 1);
  }
}

static void unload_fork_prepare(void) {
  if (unload_fork_prepare_write_fd >= 0) {
    const char marker = 'S';
    (void)write(unload_fork_prepare_write_fd, &marker, 1);
  }
}

static void unload_fork_child(void) {
  const char marker = unload_fork_mapping && unload_fork_mapping() ? 'M' : 'N';
  if (unload_fork_mapping_fd >= 0 &&
      write(unload_fork_mapping_fd, &marker, 1) != 1)
    _exit(44);
}

int android_get_device_api_level(void) {
  typedef int (*api_query)(void);
  api_query actual = (api_query)dlsym(RTLD_NEXT, "android_get_device_api_level");
  return fake_api ? fake_api : actual ? actual() : 0;
}

/* Fault only the runtime's libc call, not pthread_create's own signal-mask
 * bookkeeping in the caller. A process-wide seccomp fault conflates the two. */
int pthread_sigmask(int how, const sigset_t *set, sigset_t *old) {
  if (fail_reaper_mask && syscall(SYS_gettid) != main_tid && how == SIG_SETMASK)
    return EPERM;
  if (init_trap_notify_fd >= 0 && set && how == SIG_SETMASK) {
    sigset_t trap_mask = *set;
    sigdelset(&trap_mask, SIGSYS);
    return real_sigmask(how, &trap_mask, old);
  }
  return real_sigmask(how, set, old);
}

static void handled(int sig) {
  if (sig == SIGUSR1) ++usr1_count;
  if (sig == SIGTRAP) ++trap_count;
  if (sig == SIGCHLD) {
    ++chld_count;
    while (waitpid(-1, NULL, WNOHANG) > 0) {}
  }
}

static int deny(long nr, long arg) {
  struct sock_filter filter[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned)nr, 0, 3),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned)arg, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
  };
  if (arg < 0)
    filter[3] = (struct sock_filter)BPF_STMT(BPF_JMP | BPF_JA, 0);
  struct sock_fprog program = { sizeof(filter) / sizeof(filter[0]), filter };
  return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
         prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program);
}

static int trap_pidfd(void) {
  struct sock_filter filter[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_pidfd_open, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_pidfd_send_signal, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
  };
  struct sock_fprog program = { sizeof(filter) / sizeof(filter[0]), filter };
  return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
         prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program);
}

/* Hold the watchdog's raw clone after it has taken its FD transaction lock.
 * Returning from SIGSYS makes that test clone fail, so this mode exercises the
 * failure/unlock path while a concurrent fork is waiting in atfork prepare. */
static int trap_watchdog_clone(void) {
  struct sock_filter filter[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 3),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 4096, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
  };
  struct sock_fprog program = { sizeof(filter) / sizeof(filter[0]), filter };
  return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
         prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program);
}

static void init_clone_trap(int sig, siginfo_t *info, void *context) {
  (void)sig;
  (void)info;
  const char marker = 'T';
  char release;
  if (init_trap_notify_fd >= 0)
    (void)write(init_trap_notify_fd, &marker, 1);
  if (init_trap_release_fd >= 0)
    while (read(init_trap_release_fd, &release, 1) < 0 && errno == EINTR) {}
  ((ucontext_t *)context)->uc_mcontext.regs[0] = (unsigned long)-EPERM;
}

/* Android may omit /proc/PID/task/TID/children. Count PPid via proc status,
 * including zombies, across all creator threads in the host thread group. */
static int children(void) {
  DIR *dir = opendir("/proc");
  if (!dir) return -1;
  struct dirent *ent;
  int count = 0, saw_self = 0;
  while ((ent = readdir(dir))) {
    if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
    char path[128];
    snprintf(path, sizeof(path), "/proc/%.20s/status", ent->d_name);
    FILE *f = fopen(path, "r");
    if (!f) continue;
    if (atoi(ent->d_name) == getpid()) saw_self = 1;
    char line[256];
    int parent;
    while (fgets(line, sizeof(line), f)) {
      if (sscanf(line, "PPid: %d", &parent) == 1 && parent == getpid()) ++count;
    }
    fclose(f);
  }
  closedir(dir);
  return saw_self ? count : -1;
}

static int fd_count(void) {
  DIR *dir = opendir("/proc/self/fd");
  if (!dir) return -1;
  int count = 0;
  struct dirent *ent;
  while ((ent = readdir(dir))) {
    if (ent->d_name[0] == '.' || atoi(ent->d_name) == dirfd(dir)) continue;
    char path[128], target[512];
    snprintf(path, sizeof(path), "/proc/self/fd/%.20s", ent->d_name);
    ssize_t n = readlink(path, target, sizeof(target) - 1);
    if (n >= 0) target[n] = 0;
    else target[0] = 0;
    /* bionic's systrace fd is lazily opened by pthread_create and is not
     * owned by this runtime. It may change descriptor number across fork. */
    if (!strcmp(target, "/sys/kernel/tracing/trace_marker") ||
        !strcmp(target, "/sys/kernel/debug/tracing/trace_marker")) continue;
    ++count;
  }
  closedir(dir);
  return count;
}

static void dump_fds(const char *phase) {
  DIR *dir = opendir("/proc/self/fd");
  if (!dir) { fprintf(stderr, "FD_SCAN phase=%s errno=%d\n", phase, errno); return; }
  struct dirent *ent;
  fprintf(stderr, "FD_SCAN phase=%s pid=%d\n", phase, getpid());
  while ((ent = readdir(dir))) {
    if (ent->d_name[0] == '.' || atoi(ent->d_name) == dirfd(dir)) continue;
    char path[128], target[512];
    snprintf(path, sizeof(path), "/proc/self/fd/%.20s", ent->d_name);
    ssize_t n = readlink(path, target, sizeof(target) - 1);
    if (n >= 0) target[n] = 0;
    else snprintf(target, sizeof(target), "readlink-error=%d", errno);
    fprintf(stderr, "FD phase=%s number=%s target=%s\n", phase, ent->d_name, target);
  }
  closedir(dir);
}

static query symbol(void *lib, const char *name) {
  return (query)dlsym(lib, name);
}

struct unload_fork_args {
  volatile int start;
  int expected_fds;
  int result;
};

struct unload_close_args {
  void *handle;
  int result;
};

static void *fork_during_dlclose(void *opaque) {
  struct unload_fork_args *args = (struct unload_fork_args *)opaque;
  while (!__atomic_load_n(&args->start, __ATOMIC_ACQUIRE)) usleep(1000);
  pid_t child = fork();
  if (child == 0) {
    _exit(fd_count() == args->expected_fds ? 0 : 31);
  }
  if (child < 0) { args->result = errno; return NULL; }
  int status;
  pid_t waited;
  do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  args->result = waited == child && WIFEXITED(status) ? WEXITSTATUS(status) : 32;
  return NULL;
}

static void *close_during_fork(void *opaque) {
  struct unload_close_args *args = (struct unload_close_args *)opaque;
  args->result = dlclose(args->handle);
  return NULL;
}

static int await(query state, int expected) {
  for (int i = 0; i < 400; ++i) {
    int value = state();
    if (value == expected) return 1;
    if (value != 1 && value != 2) {
      fprintf(stderr, "STATE expected=%d actual=%d\n", expected, value);
      return 0;
    }
    usleep(5000);
  }
  fprintf(stderr, "STATE timeout expected=%d actual=%d\n", expected, state());
  return 0;
}

static int no_children(void) {
  for (int i = 0; i < 400; ++i) {
    if (!children()) return 1;
    usleep(5000);
  }
  return 0;
}

static int run_unload_fork_window(void **library, const char *path, query *state,
                                  int baseline_fds, query mapping) {
  int ready[2], release[2];
  CHECK(!pipe(ready) && !pipe(release));
  struct sigaction default_action = {0}, saved_action;
  sigemptyset(&default_action.sa_mask);
  default_action.sa_handler = SIG_DFL;
  CHECK(!sigaction(SIGCHLD, &default_action, &saved_action));

  join_ready_fd = ready[1];
  join_release_fd = release[0];
  __atomic_store_n(&pause_join, 1, __ATOMIC_RELEASE);
  struct unload_close_args close_args = {*library, -1};
  pthread_t closer;
  CHECK(!pthread_create(&closer, NULL, close_during_fork, &close_args));
  char marker;
  CHECK(read(ready[0], &marker, 1) == 1 && marker == 'J');

  /* Race fork's atfork handlers against dlclose's FD teardown and callback
   * deregistration. The child must inherit only the four test-pipe FDs. */
  unload_fork_mapping = mapping;
  struct unload_fork_args fork_args = {0, baseline_fds + 4, -1};
  pthread_t forker;
  CHECK(!pthread_create(&forker, NULL, fork_during_dlclose, &fork_args));
  __atomic_store_n(&fork_args.start, 1, __ATOMIC_RELEASE);
  /* Registered before the DSO, so this runs after its prepare hook. Keep
   * dlclose paused until fork has acquired the DSO's FD lock. */
  CHECK(read(unload_fork_prepare_read_fd, &marker, 1) == 1 && marker == 'S');
  marker = 'R';
  CHECK(write(release[1], &marker, 1) == 1);
  CHECK(!pthread_join(closer, NULL));
  CHECK(!pthread_join(forker, NULL));
  CHECK(read(unload_fork_prepare_read_fd, &marker, 1) == 1 && marker == 'M');
  CHECK(close_args.result == 0);
  CHECK(fork_args.result == 0);
  *library = NULL;
  join_ready_fd = join_release_fd = -1;
  close(ready[0]); close(ready[1]); close(release[0]); close(release[1]);
  close_unload_fork_prepare_pipe();

  *library = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  CHECK(*library);
  *state = symbol(*library, "fixture_state");
  CHECK(*state && await(*state, 2));
  CHECK(!sigaction(SIGCHLD, &saved_action, NULL));
  printf("UNLOAD_FORK_WINDOW concurrent_fork=1 child_fds=baseline parent_reload=monitoring\n");
  return 0;
}

#define INIT_WINDOW_ROUNDS 20

struct init_load_message {
  void *handle;
  query state;
  int state_before_fork;
};

struct init_loader_args {
  const char *path;
  int ready_fd;
  int release_fd;
};

static void *init_loader(void *opaque) {
  struct init_loader_args *args = (struct init_loader_args *)opaque;
  for (int round = 0; round != INIT_WINDOW_ROUNDS; ++round) {
    struct init_load_message message = {0};
    message.handle = dlopen(args->path, RTLD_NOW | RTLD_LOCAL);
    if (message.handle) {
      message.state = symbol(message.handle, "fixture_state");
      message.state_before_fork = message.state ? message.state() : -1;
    }
    if (write(args->ready_fd, &message, sizeof(message)) != sizeof(message))
      return NULL;
    char release;
    if (read(args->release_fd, &release, 1) != 1)
      return NULL;
    if (message.handle && dlclose(message.handle))
      return NULL;
    if (write(args->ready_fd, &release, 1) != 1)
      return NULL;
    if (round + 1 != INIT_WINDOW_ROUNDS && read(args->release_fd, &release, 1) != 1)
      return NULL;
  }
  return NULL;
}

struct init_fork_args {
  void *handle;
  int baseline_fds;
  int state_before_fork;
  int result_fd;
};

struct init_child_result {
  int child_code;
  int child_baseline_fds;
  int child_fds;
  int state_before_fork;
};

struct init_parent_result {
  int wait_ok;
  int wait_errno;
  int child_status;
};

static void *fork_during_init(void *opaque) {
  struct init_fork_args *args = (struct init_fork_args *)opaque;
  sigset_t block, saved;
  sigemptyset(&block);
  sigaddset(&block, SIGCHLD);
  if (pthread_sigmask(SIG_BLOCK, &block, &saved))
    return NULL;
  int child_baseline_fds = args->baseline_fds;
  pid_t child = fork();
  if (child == 0) {
    struct init_child_result result = {0, child_baseline_fds, -1,
                                       args->state_before_fork};
    if (args->state_before_fork != 1)
      result.child_code = 21;
    if (!result.child_code && dlclose(args->handle))
      result.child_code = 22;
    result.child_fds = fd_count();
    if (!result.child_code && result.child_fds != result.child_baseline_fds) {
      dump_fds("init-child-final");
      result.child_code = 23;
    }
    (void)write(args->result_fd, &result, sizeof(result));
    _exit(result.child_code);
  }

  struct init_parent_result parent = {0, 0, 0};
  if (child < 0) {
    parent.wait_errno = errno;
  } else {
    int status;
    pid_t waited;
    do {
      waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited == child) {
      parent.wait_ok = 1;
      parent.child_status = status;
    } else {
      parent.wait_errno = errno;
    }
  }
  int mask_error = pthread_sigmask(SIG_SETMASK, &saved, NULL);
  if (mask_error && !parent.wait_errno)
    parent.wait_errno = mask_error;
  if (mask_error)
    parent.wait_ok = 0;
  (void)write(args->result_fd, &parent, sizeof(parent));
  return NULL;
}

static int run_fork_init_unload(const char *path, int baseline_fds) {
  /* All helper pthreads inherit this mask, so no host handler can steal the
   * ordinary fork child's status from its creator's waitpid. */
  sigset_t block, saved;
  sigemptyset(&block);
  sigaddset(&block, SIGCHLD);
  CHECK(!pthread_sigmask(SIG_BLOCK, &block, &saved));
  int ready[2], release[2], trap_notify[2], trap_release[2];
  CHECK(!pipe(ready) && !pipe(release) && !pipe(trap_notify) && !pipe(trap_release));

  struct sigaction trap_action = {0}, old_trap_action;
  sigemptyset(&trap_action.sa_mask);
  trap_action.sa_sigaction = init_clone_trap;
  trap_action.sa_flags = SA_SIGINFO;
  CHECK(!sigaction(SIGSYS, &trap_action, &old_trap_action));
  init_trap_notify_fd = trap_notify[1];
  init_trap_release_fd = trap_release[0];
  CHECK(!trap_watchdog_clone());

  struct init_loader_args loader_args = {path, ready[1], release[0]};
  pthread_t loader_thread;
  CHECK(!pthread_create(&loader_thread, NULL, init_loader, &loader_args));

  int init_hits = 0;
  int monitor_samples = 0;
  for (int round = 0; round != INIT_WINDOW_ROUNDS; ++round) {
    struct init_load_message message;
    CHECK(read(ready[0], &message, sizeof(message)) == sizeof(message));
    CHECK(message.handle && message.state);
    if (message.state_before_fork == 1)
      ++init_hits;
    else if (message.state_before_fork == 2)
      ++monitor_samples;
    else
      CHECK(0 && "unexpected state before fork");

    char marker;
    CHECK(read(trap_notify[0], &marker, 1) == 1 && marker == 'T');
    CHECK(message.state() == 1);
    int started[2], result[2];
    CHECK(!pipe(started) && !pipe(result));
    init_fork_prepare_fd = started[1];
    /* Registered after this round's DSO callback, hence runs before it.
     * These callbacks live in the loader, which remains loaded throughout. */
    CHECK(!pthread_atfork(init_fork_prepare, NULL, NULL));
    struct init_fork_args fork_args = {
      message.handle, baseline_fds + 12, message.state_before_fork, result[1]
    };
    pthread_t fork_thread;
    CHECK(!pthread_create(&fork_thread, NULL, fork_during_init, &fork_args));
    char started_marker;
    CHECK(read(started[0], &started_marker, 1) == 1 && started_marker == 'S');

    /* A completed child before release means fork did not wait for the FD
     * transaction; it is a failed synchronization test, not coverage. */
    struct pollfd pending = {result[0], POLLIN, 0};
    CHECK(poll(&pending, 1, 50) == 0);
    const char release_marker = 'R';
    CHECK(write(trap_release[1], &release_marker, 1) == 1);

    struct init_child_result child_result;
    struct init_parent_result parent_result;
    CHECK(read(result[0], &child_result, sizeof(child_result)) == sizeof(child_result));
    CHECK(read(result[0], &parent_result, sizeof(parent_result)) == sizeof(parent_result));
    CHECK(!pthread_join(fork_thread, NULL));
    init_fork_prepare_fd = -1;
    CHECK(child_result.child_code == 0 &&
          child_result.child_fds == child_result.child_baseline_fds);
    CHECK(parent_result.wait_ok && WIFEXITED(parent_result.child_status) &&
          WEXITSTATUS(parent_result.child_status) == 0);
    printf("FORK_INIT_ROUND round=%d state=%d child_fd_baseline=%d child_fd_final=%d wait_errno=%d\n",
           round + 1, child_result.state_before_fork, child_result.child_baseline_fds,
           child_result.child_fds, parent_result.wait_errno);

    CHECK(write(release[1], &release_marker, 1) == 1);
    char closed;
    CHECK(read(ready[0], &closed, 1) == 1);
    close(started[0]); close(started[1]); close(result[0]); close(result[1]);
    CHECK(fd_count() == baseline_fds + 8);
    if (round + 1 != INIT_WINDOW_ROUNDS)
      CHECK(write(release[1], &release_marker, 1) == 1);
  }
  CHECK(!pthread_join(loader_thread, NULL));
  CHECK(init_hits == INIT_WINDOW_ROUNDS);
  close(ready[0]); close(ready[1]); close(release[0]); close(release[1]);
  close(trap_notify[0]); close(trap_notify[1]);
  close(trap_release[0]); close(trap_release[1]);
  init_trap_notify_fd = -1;
  init_trap_release_fd = -1;
  CHECK(!sigaction(SIGSYS, &old_trap_action, NULL));
  CHECK(!pthread_sigmask(SIG_SETMASK, &saved, NULL));
  CHECK(no_children() && fd_count() == baseline_fds);
  printf("FORK_INIT rounds=%d init_window=%d normal_monitor=%d child_dlclose=%d child_fd_baselines=recorded child_fds=baseline fork_wait=SIGCHLD-blocked\n",
         INIT_WINDOW_ROUNDS, init_hits, monitor_samples, INIT_WINDOW_ROUNDS);
  return 0;
}

static int scenario(const char *mode, const char *first, const char *second) {
  main_tid = (pid_t)syscall(SYS_gettid);
  real_sigmask = (int (*)(int, const sigset_t *, sigset_t *))dlsym(RTLD_NEXT, "pthread_sigmask");
  CHECK(real_sigmask);
  real_join = (int (*)(pthread_t, void **))dlsym(RTLD_NEXT, "pthread_join");
  CHECK(real_join);
  int capable = syscall(SYS_pidfd_open, getpid(), 0);
  if (capable >= 0) close(capable);
  printf("CAPABILITY pidfd=%d errno=%d\n", capable >= 0, errno);
  fflush(stdout);
  int unsupported = capable < 0;
  int kill_mode = !strcmp(mode, "kill-monitor");
  int monitor_fault = kill_mode || !strcmp(mode, "degrade-monitor");
  int both_waits = !strcmp(mode, "wait-both-denied");
  int wait_fault = both_waits || !strcmp(mode, "wait4-denied");
  int denied = !strcmp(mode, "denied") || !strcmp(mode, "denied-kill") || wait_fault;
  struct sigaction action = {0}, old_action, after_action;
  sigemptyset(&action.sa_mask);
  action.sa_handler = handled;
  action.sa_flags = SA_RESTART;
  CHECK(!sigaction(SIGCHLD, &action, &old_action));
  CHECK(!sigaction(SIGUSR1, &action, NULL));
  CHECK(!sigaction(SIGTRAP, &action, NULL));
  if (!strcmp(mode, "nocldwait")) {
    action.sa_flags |= SA_NOCLDWAIT;
    CHECK(!sigaction(SIGCHLD, &action, NULL));
  }
  sigset_t before, after, block;
  sigemptyset(&block);
  sigaddset(&block, SIGUSR2);
  CHECK(!pthread_sigmask(SIG_BLOCK, &block, NULL));
  CHECK(!pthread_sigmask(SIG_BLOCK, NULL, &before));
  CHECK(!sigaction(SIGCHLD, NULL, &old_action));
  /* Only this test host opts into Yama authorization. Production never does. */
  if (!strcmp(mode, "monitor") || !strcmp(mode, "multi") ||
      !strcmp(mode, "killed") || !strcmp(mode, "signals") ||
      !strcmp(mode, "reload") || !strcmp(mode, "nocldwait") ||
      !strcmp(mode, "credentials") || !strcmp(mode, "parent-exit") ||
      !strcmp(mode, "fork-unload") || !strcmp(mode, "fork-init-unload") ||
      !strcmp(mode, "unload-fork-window") ||
      !strcmp(mode, "job-control") || monitor_fault) {
    int authorized = prctl(PR_SET_PTRACER, -1UL, 0, 0, 0);
    CHECK(!authorized || errno == EINVAL); /* kernel without Yama */
  }
  if (denied) CHECK(!deny(SYS_ptrace, -1));
  if (monitor_fault) CHECK(!deny(SYS_ptrace, 0x4207));
  if (!strcmp(mode, "mask-fail")) fail_reaper_mask = 1;
  if (!strcmp(mode, "pidfd-fail")) CHECK(!deny(SYS_pidfd_open, -1));
  if (!strcmp(mode, "clone-fail")) CHECK(!deny(SYS_clone, 4096));
  if (!strcmp(mode, "name-fail")) CHECK(!deny(SYS_prctl, PR_SET_NAME));
  if (wait_fault) CHECK(!deny(SYS_wait4, -1));
  if (both_waits) CHECK(!deny(SYS_waitid, -1));
  if (!strcmp(mode, "old-api-trap") || !strcmp(mode, "api30-trap")) {
    fake_api = !strcmp(mode, "api30-trap") ? 30 : 29;
    CHECK(!trap_pidfd());
  }
  if (!strcmp(mode, "unload-fork-window")) {
    int prepare[2];
    CHECK(!pipe(prepare));
    unload_fork_prepare_read_fd = prepare[0];
    unload_fork_prepare_write_fd = prepare[1];
    unload_fork_mapping_fd = prepare[1];
    /* The DSO registers later, so its prepare/child callbacks bracket these. */
    CHECK(!pthread_atfork(unload_fork_prepare, NULL, unload_fork_child));
  }
  int baseline_fds = fd_count();
  dump_fds("baseline");
  if (!strcmp(mode, "policy-conflict")) {
    const char *paths[] = {first, second};
    for (unsigned i = 0; i != sizeof(paths) / sizeof(paths[0]); ++i) {
      void *conflict = dlopen(paths[i], RTLD_NOW | RTLD_LOCAL);
      CHECK(conflict);
      query conflict_state = symbol(conflict, "fixture_state");
      query conflict_guard = symbol(conflict, "fixture_guard");
      CHECK(conflict_state && conflict_state() == 4);
      CHECK(conflict_guard && conflict_guard() == 0);
      CHECK(no_children());
      CHECK(fd_count() == baseline_fds);
      CHECK(!dlclose(conflict));
      CHECK(fd_count() == baseline_fds);
    }
    printf("POLICY_CONFLICT link_orders=2 mixed=1 state=4 guard=0 children=0 fds=baseline\n");
    return 0;
  }
  if (!strcmp(mode, "fork-control")) {
    sigset_t blocked, saved;
    sigemptyset(&blocked); sigaddset(&blocked, SIGCHLD);
    CHECK(!pthread_sigmask(SIG_BLOCK, &blocked, &saved));
    pid_t plain = fork();
    CHECK(plain >= 0);
    if (!plain) _exit(0);
    int ws;
    CHECK(waitpid(plain, &ws, 0) == plain && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    CHECK(!pthread_sigmask(SIG_SETMASK, &saved, NULL));
    dump_fds("plain-fork");
    printf("CONTROL baseline=%d after=%d\n", baseline_fds, fd_count());
    return 0;
  }
  if (!strcmp(mode, "fork-init-unload")) {
    CHECK(!unsupported); /* Missing pidfd cannot count as window coverage. */
    CHECK(!run_fork_init_unload(first, baseline_fds));
    return 0;
  }
  void *lib = dlopen(first, RTLD_NOW | RTLD_LOCAL);
  CHECK(lib);
  query state = symbol(lib, "fixture_state"), error = symbol(lib, "fixture_error");
  query mapping = symbol(lib, "fixture_mapping");
  query childfd = symbol(lib, "fixture_pidfd"), probe = symbol(lib, "fixture_probe");
  CHECK(state && error && mapping && childfd && probe && probe() == 33);
  int setup_fail = unsupported || !strcmp(mode, "pidfd-fail") ||
      !strcmp(mode, "mask-fail") || !strcmp(mode, "clone-fail") ||
      !strcmp(mode, "name-fail") || !strcmp(mode, "old-api-trap") ||
      !strcmp(mode, "api30-trap");
  if (setup_fail) {
    CHECK(await(state, 4));
    CHECK(no_children());
    printf("UNAVAILABLE mode=%s\n", mode);
  } else if (both_waits) {
    CHECK(await(state, 7));
    CHECK(symbol(lib, "fixture_reap_error")() == -EPERM);
    CHECK(symbol(lib, "fixture_reap_state")() == 3);
    /* Let the already-created watchdog child run through any late stop or
     * detach store before checking the terminal reaper state again. */
    usleep(100000);
    CHECK(state() == 7);
    CHECK(symbol(lib, "fixture_reap_state")() == 3);
    printf("REAP denied=both errno=%d state=7\n", symbol(lib, "fixture_reap_error")());
  } else if (denied || !strcmp(mode, "degrade-monitor")) {
    if (!await(state, 3)) {
      fprintf(stderr, "REAP_DETAIL state=%d errno=%d result=%d\n", state(),
              symbol(lib, "fixture_reap_error")(), symbol(lib, "fixture_reap_state")());
      CHECK(0);
    }
    CHECK(error() == -EPERM);
    CHECK(no_children());
    if (wait_fault) {
      CHECK(symbol(lib, "fixture_reap_error")() == -EPERM);
      CHECK(symbol(lib, "fixture_reap_state")() == 1);
      printf("REAP wait4=EPERM waitid=success\n");
    }
    printf("DEGRADED errno=%d reaped=1\n", error());
  } else if (kill_mode) {
    usleep(2000000);
    CHECK(0 && "explicit kill policy did not signal host");
  } else if (!strcmp(mode, "default")) {
    /* A distro may permit child attach without any Yama authorization. */
    for (int i = 0; i < 400 && state() == 1; ++i) usleep(5000);
    CHECK(state() == 2 || state() == 3);
  } else {
    CHECK(await(state, 2));
    CHECK(children() == 1);
    if (!strcmp(mode, "job-control")) {
      int observed[2];
      CHECK(!pipe(observed));
      pid_t helper = fork();
      CHECK(helper >= 0);
      if (!helper) {
        close(observed[0]);
        pid_t parent = getppid();
        char path[80];
        snprintf(path, sizeof(path), "/proc/%d/status", parent);
        usleep(200000);
        int stopped = 0, resumed = 0;
        kill(parent, SIGSTOP);
        for (int i = 0; i < 200; ++i) {
          FILE *f = fopen(path, "r");
          char line[256], state_char = 0;
          if (f) {
            while (fgets(line, sizeof(line), f))
              if (sscanf(line, "State: %c", &state_char) == 1) break;
            fclose(f);
          }
          if (state_char == 'T' || state_char == 't') ++stopped;
          else stopped = 0;
          if (stopped == 10) break; /* stopped for at least 50 ms */
          usleep(5000);
        }
        kill(parent, SIGCONT); /* always release even if observation failed */
        for (int i = 0; i < 200; ++i) {
          FILE *f = fopen(path, "r");
          char line[256], state_char = 0;
          if (f) {
            while (fgets(line, sizeof(line), f))
              if (sscanf(line, "State: %c", &state_char) == 1) break;
            fclose(f);
          }
          if (state_char == 'R' || state_char == 'S') { resumed = 1; break; }
          usleep(5000);
        }
        char ok = stopped == 10 && resumed;
        if (write(observed[1], &ok, 1) != 1) _exit(13);
        _exit(ok ? 0 : 14);
      }
      close(observed[1]);
      char ok = 0;
      CHECK(read(observed[0], &ok, 1) == 1 && ok);
      close(observed[0]);
      usleep(100000);
      CHECK(state() == 2);
      printf("JOB_CONTROL stop_observed=1 continue_observed=1 monitoring=2\n");
      chld_count = 0; /* helper is an ordinary host child */
    }
    if (!strcmp(mode, "fork-unload")) {
      int ready[2], release[2];
      CHECK(!pipe(ready) && !pipe(release));
      pid_t sibling = fork();
      CHECK(sibling >= 0);
      if (!sibling) {
        close(ready[0]); close(release[1]);
        if (dlclose(lib)) _exit(11);
        char byte = 'R';
        if (write(ready[1], &byte, 1) != 1 || read(release[0], &byte, 1) != 1) _exit(12);
        _exit(0);
      }
      close(ready[1]); close(release[0]);
      dump_fds("after-fork");
      char byte;
      CHECK(read(ready[0], &byte, 1) == 1);
      CHECK(state() == 2); /* child's dtor must not stop the parent */
      CHECK(!dlclose(lib));
      lib = dlopen(first, RTLD_NOW | RTLD_LOCAL);
      CHECK(lib);
      state = symbol(lib, "fixture_state");
      CHECK(await(state, 2)); /* child is still alive but released socket refs */
      CHECK(write(release[1], &byte, 1) == 1);
      close(ready[0]); close(release[1]);
      usleep(100000);
      chld_count = 0;
      printf("FORK_UNLOAD child_refs=released parent_reload=monitoring\n");
    }
    if (!strcmp(mode, "unload-fork-window"))
      CHECK(!run_unload_fork_window(&lib, first, &state, baseline_fds, mapping));
    if (!strcmp(mode, "parent-exit")) {
      printf("PARENT_EXIT monitoring=1\n");
      _exit(0); /* intentionally bypass all dtors */
    }
    if (!strcmp(mode, "multi")) {
      void *other = dlopen(second, RTLD_NOW | RTLD_LOCAL);
      CHECK(other);
      query other_state = symbol(other, "fixture_state");
      CHECK(other_state && other_state() == 6);
      CHECK(symbol(other, "fixture_probe")() == 33);
      usleep(300000);
      CHECK(state() == 2 && children() == 1);
      CHECK(!dlclose(other));
    }
    if (!strcmp(mode, "killed")) {
      int stale = dup(childfd());
      CHECK(stale >= 0);
      CHECK(!syscall(SYS_pidfd_send_signal, stale, SIGKILL, NULL, 0));
      CHECK(await(state, 5));
      CHECK(no_children());
      /* A reaped instance fd stays dead even while unrelated children live. */
      struct sigaction none = {0};
      none.sa_handler = SIG_DFL;
      sigemptyset(&none.sa_mask);
      CHECK(!sigaction(SIGCHLD, &none, NULL));
      pid_t sentinel = fork();
      CHECK(sentinel >= 0);
      if (!sentinel) { usleep(400000); _exit(23); }
      errno = 0;
      CHECK(syscall(SYS_pidfd_send_signal, stale, SIGKILL, NULL, 0) == -1 && errno == ESRCH);
      int ws;
      CHECK(waitpid(sentinel, &ws, 0) == sentinel && WIFEXITED(ws) && WEXITSTATUS(ws) == 23);
      close(stale);
      CHECK(!sigaction(SIGCHLD, &old_action, NULL));
      printf("IDENTITY stale_pidfd=ESRCH unrelated_child=23\n");
    }
    if (!strcmp(mode, "credentials")) {
      for (int i = 0; i < 10; ++i) {
        CHECK(!setresuid(getuid(), getuid(), getuid()));
        CHECK(!setresgid(getgid(), getgid(), getgid()));
      }
      CHECK(state() == 2);
      printf("CREDENTIALS setresuid=10 setresgid=10\n");
    }
    if (!strcmp(mode, "signals")) {
      for (int i = 0; i < 20; ++i) {
        CHECK(!kill(getpid(), SIGUSR1));
        CHECK(!kill(getpid(), SIGTRAP));
        usleep(10000);
      }
      CHECK(usr1_count == 20 && trap_count == 20 && state() == 2);
    }
  }
  CHECK(!pthread_sigmask(SIG_BLOCK, NULL, &after));
  for (int sig = 1; sig < NSIG; ++sig)
    CHECK(sigismember(&before, sig) == sigismember(&after, sig));
  CHECK(!sigaction(SIGCHLD, NULL, &after_action));
  CHECK(old_action.sa_handler == after_action.sa_handler &&
        old_action.sa_flags == after_action.sa_flags);
  CHECK(chld_count == 0);
  CHECK(!dlclose(lib));
  if (!strcmp(mode, "unload-fork-window"))
    close_unload_fork_prepare_pipe();
  if (!both_waits) CHECK(no_children());
  int final_fds = fd_count();
  int expected_fd_delta = !strcmp(mode, "unload-fork-window") ? -2 : 0;
  dump_fds("final");
  fprintf(stderr, "FD_COUNTS baseline=%d final=%d expected_delta=%d errno=%d\n",
          baseline_fds, final_fds, expected_fd_delta, errno);
  CHECK(baseline_fds >= 0 && final_fds >= 0 &&
        final_fds == baseline_fds + expected_fd_delta);
  if (!strcmp(mode, "reload")) {
    for (int i = 0; i < 20; ++i) {
      lib = dlopen(first, RTLD_NOW | RTLD_LOCAL);
      CHECK(lib);
      CHECK(symbol(lib, "fixture_probe")() == 33);
      /* Race dtor with thread creation/pidfd publication, without a sleep. */
      CHECK(!dlclose(lib));
    }
    CHECK(no_children() && fd_count() == baseline_fds);
  }
  printf("PASS mode=%s signal_mask=unchanged sigchld=unchanged children=%s fds=expected expected_delta=%d\n",
         mode, both_waits ? "policy-denied" : "0", expected_fd_delta);
  fflush(stdout);
  return 0;
}

int main(int argc, char **argv) {
  if (argc != 4) return 64;
  setbuf(stdout, NULL);
  setbuf(stderr, NULL);
  CHECK(!prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0));
  pid_t child = fork();
  CHECK(child >= 0);
  if (!child) _exit(scenario(argv[1], argv[2], argv[3]));
  int ws;
  CHECK(waitpid(child, &ws, 0) == child);
  if (!strcmp(argv[1], "parent-exit") || !strcmp(argv[1], "wait-both-denied")) {
    int adopted = 0, done = 0;
    for (int i = 0; i < 400; ++i) {
      int orphan_status;
      pid_t orphan = waitpid(-1, &orphan_status, __WALL | WNOHANG);
      if (orphan > 0) {
        CHECK(WIFEXITED(orphan_status) && WEXITSTATUS(orphan_status) == 0);
        ++adopted;
      } else if (orphan < 0 && errno == ECHILD) { done = 1; break; }
      usleep(5000);
    }
    CHECK(done);
    printf("ORPHAN reaped=%d children=0\n", adopted);
  }
  int capable = syscall(SYS_pidfd_open, getpid(), 0);
  if (capable >= 0) close(capable);
  int expect_kill = !strcmp(argv[1], "kill-monitor") && capable >= 0;
  printf("RESULT mode=%s signal=%d exit=%d expect_kill=%d\n", argv[1],
         WIFSIGNALED(ws) ? WTERMSIG(ws) : 0, WIFEXITED(ws) ? WEXITSTATUS(ws) : -1,
         expect_kill);
  return expect_kill ? !(WIFSIGNALED(ws) && WTERMSIG(ws) == SIGKILL)
                     : !(WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
}
