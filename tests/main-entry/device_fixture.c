#include <stdio.h>
#include <unistd.h>

long long fixture_now_ns(void);
int fixture_libc_ready(void);
long long fixture_pre_ns, fixture_enter_ns, fixture_app_ns;
int fixture_observer_ok;
int fixture_origin_pid;
static int initialized;

__attribute__((constructor(105))) static void application_ctor(void) {
  fixture_app_ns = fixture_now_ns();
  initialized = fixture_libc_ready() ? 11 : -100;
  printf("APP_CTOR pid=%d libc_ok=%d\n", getpid(), initialized == 11);
  printf("APP_ORIGIN pid=%d ppid=%d origin=%d\n", getpid(), getppid(),
         fixture_origin_pid);
  fflush(stdout);
}

int main_entry_probe(int value) {
  return value * 3 + 7 + initialized;
}

#ifdef FIXTURE_JNI
int JNI_OnLoad(void *vm, void *reserved) {
  (void)vm;
  (void)reserved;
  return initialized == 11 ? 0x00010006 : -1;
}
#endif

#ifdef FIXTURE_MAIN
int main(void) {
  int value = main_entry_probe(5);
  printf("BUSINESS pid=%d value=%d\n", getpid(), value);
  fflush(stdout);
  return value == 33 ? 0 : 3;
}
#endif
