#include <stdio.h>
#include <unistd.h>

__attribute__((constructor(103))) static void minimal_pre_ctor(void) {
  printf("MIN_PRE_CTOR pid=%d\n", getpid());
  fflush(stdout);
}

__attribute__((constructor(105))) static void minimal_app_ctor(void) {
  printf("MIN_APP_CTOR pid=%d\n", getpid());
  fflush(stdout);
}

int main_entry_probe(int value) {
  return value * 3 + 18;
}

#ifdef MINIMAL_MAIN
int main(void) {
  printf("MIN_MAIN pid=%d\n", getpid());
  fflush(stdout);
  return main_entry_probe(5) == 33 ? 0 : 3;
}
#endif
