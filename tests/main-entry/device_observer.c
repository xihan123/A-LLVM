#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

extern long long fixture_enter_ns;
extern long long fixture_pre_ns;
extern int fixture_observer_ok;
extern int fixture_origin_pid;

long long fixture_now_ns(void) {
  struct timespec now;
  if (clock_gettime(CLOCK_MONOTONIC, &now))
    abort();
  return (long long)now.tv_sec * 1000000000LL + now.tv_nsec;
}

int fixture_libc_ready(void) {
  char *memory = malloc(32);
  if (!memory)
    return 0;
  int ok = snprintf(memory, 32, "%s", "libc-ready") == 10 &&
           strcmp(memory, "libc-ready") == 0 && getenv("PATH") != NULL &&
           pthread_self() != 0;
  free(memory);
  return ok;
}

/* Bracket the unmodified detector (104) before the application ctor (105). */
__attribute__((constructor(103))) static void fixture_pre_ctor(void) {
  fixture_pre_ns = fixture_now_ns();
  fixture_origin_pid = getpid();
  fixture_observer_ok = fixture_libc_ready();
  fixture_enter_ns = fixture_now_ns();
}
