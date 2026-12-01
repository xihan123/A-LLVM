#include <dlfcn.h>
#include <asm/ptrace.h>
#include <elf.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

static long long now_ns(void) {
  struct timespec now;
  if (clock_gettime(CLOCK_MONOTONIC, &now))
    abort();
  return (long long)now.tv_sec * 1000000000LL + now.tv_nsec;
}

static int load(const char *path, int jni, int observed) {
  long long start = now_ns();
  void *library = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  long long done = now_ns();
  if (!library) {
    fprintf(stderr, "DLOPEN_ERROR %s\n", dlerror());
    return 2;
  }
  int (*probe)(int) = (int (*)(int))dlsym(library, "main_entry_probe");
  if (!probe)
    return 3;
  if (jni) {
    int (*onload)(void *, void *) =
        (int (*)(void *, void *))dlsym(library, "JNI_OnLoad");
    if (!onload || onload(NULL, NULL) != 0x00010006)
      return 4;
    printf("JNI version=0x00010006\n");
  }
  long long *enter = dlsym(library, "fixture_enter_ns");
  long long *pre = dlsym(library, "fixture_pre_ns");
  long long *app = dlsym(library, "fixture_app_ns");
  int *libc_ok = dlsym(library, "fixture_observer_ok");
  if (observed && (!pre || !enter || !app || !libc_ok || !*libc_ok ||
                   !(*pre >= start && *enter >= *pre && *app >= *enter && done >= *app)))
    return 5;
  long long business = now_ns();
  int value = probe(5);
  printf("BUSINESS pid=%d value=%d\n", getpid(), value);
  printf("TIMING bracket=%d dlopen_ns=%lld to_ctor_upper_ns=%lld "
         "window_ns=%lld order_ok=%d libc_ok=%d\n", observed, done - start,
         observed ? *app - start : -1, observed ? *app - *enter : -1,
         observed && business >= *app, observed ? *libc_ok : 0);
  if (observed)
    printf("PHASES pid=%d load_ns=%lld probe_ns=%lld detect_window_ns=%lld "
           "post_ns=%lld total_ns=%lld\n", getpid(), *pre - start,
           *enter - *pre, *app - *enter, done - *app, done - start);
  fflush(stdout);
  /* The injected detached monitor may still execute code in this DSO. */
  return value == 33 ? 0 : 6;
}

int main(int argc, char **argv) {
  if (argc != 5 && argc != 6)
    return 64;
  int traced = argc == 6;
  int fallback = traced && !strcmp(argv[5], "trace-fallback");
  setbuf(stdout, NULL);
  pid_t child = fork();
  if (child < 0)
    return 65;
  if (!child) {
    if (setpgid(0, 0))
      _exit(66);
    if (traced) {
      if (ptrace(PTRACE_TRACEME, 0, NULL, NULL)) {
        perror("TRACER_ERROR");
        _exit(77);
      }
      raise(SIGSTOP);
    }
    if (!strcmp(argv[1], "exec")) {
      execl(argv[2], argv[2], (char *)NULL);
      perror("exec");
      _exit(67);
    }
    _exit(load(argv[2], atoi(argv[3]), atoi(argv[4])));
  }
  long long deadline = now_ns() + 10000000000LL;
  int status = 0, timed_out = 0, attached = 0;
  for (;;) {
    pid_t result = waitpid(child, &status, WNOHANG | WUNTRACED);
    if (result == child) {
      if (WIFEXITED(status) || WIFSIGNALED(status))
        break;
      if (WIFSTOPPED(status) && traced) {
        int signal = WSTOPSIG(status), deliver = 0;
        if (!attached) {
          if (ptrace(PTRACE_SETOPTIONS, child, NULL,
                     (void *)(PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL)))
            goto trace_error;
          attached = 1;
          printf("TRACER attached child=%d\n", child);
        } else if (signal == (SIGTRAP | 0x80)) {
          struct user_pt_regs regs;
          struct iovec data = {&regs, sizeof(regs)};
          if (ptrace(PTRACE_GETREGSET, child, (void *)NT_PRSTATUS, &data))
            goto trace_error;
          if (regs.regs[8] == 129 &&
              regs.regs[0] == (unsigned long long)child && regs.regs[1] == 9)
            printf("RAW_KILL caller=%d target=%llu signal=%llu\n", child,
                   (unsigned long long)regs.regs[0],
                   (unsigned long long)regs.regs[1]);
          /* Replace only this child's kill(pid,9) with kill(pid,0).
             The next syscall must demonstrate the detector's real fallback. */
          if (fallback && regs.regs[8] == 129 &&
              regs.regs[0] == (unsigned long long)child && regs.regs[1] == 9) {
            regs.regs[1] = 0;
            if (ptrace(PTRACE_SETREGSET, child, (void *)NT_PRSTATUS, &data))
              goto trace_error;
            printf("FAULT_INJECT kill_signal=9 replacement=0 child=%d\n", child);
          }
          if (regs.regs[8] == 94)
            printf("RAW_EXIT_GROUP caller=%d code=%llu\n", child,
                   (unsigned long long)regs.regs[0]);
        } else if (signal != SIGSTOP && signal != SIGTRAP) {
          deliver = signal;
        }
        if (ptrace(PTRACE_SYSCALL, child, NULL, (void *)(long)deliver))
          goto trace_error;
      }
    }
    if (result < 0 && errno != EINTR) {
      kill(-child, SIGKILL);
      return 68;
    }
    if (now_ns() >= deadline) {
      timed_out = 1;
      kill(child, SIGKILL);
      if (waitpid(child, &status, 0) != child)
        return 69;
      break;
    }
    usleep(1000);
  }
  /* Confine cleanup to this run's process group, including anti-debug forks. */
  kill(-child, SIGKILL);
  int signal = WIFSIGNALED(status) ? WTERMSIG(status) : 0;
  int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  printf("RESULT child=%d signal=%d exit=%d timeout=%d\n",
         child, signal, code, timed_out);
  return timed_out ? 124 : signal ? 128 + signal : code;

trace_error:
  perror("TRACER_ERROR");
  kill(-child, SIGKILL);
  waitpid(child, &status, 0);
  return 78;
}
