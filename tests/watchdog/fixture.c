#include <unistd.h>

static int ctor_count;
static pid_t origin;

__attribute__((constructor(103))) static void before(void) {
  origin = getpid();
}

__attribute__((constructor(105))) static void after(void) {
  ++ctor_count;
}

int fixture_probe(void) {
  return getpid() == origin && ctor_count == 1 ? 33 : -1;
}
