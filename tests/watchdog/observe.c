#include <stdint.h>

/* Linked as a separate, unprotected TU so it observes the injected runtime. */
extern int __ndkp_watchdog_setup;
extern int __ndkp_watchdog_guard;
extern int *__ndkp_watchdog_status;
extern int64_t __ndkp_watchdog_child;

int fixture_guard(void) {
  return __atomic_load_n(&__ndkp_watchdog_guard, __ATOMIC_ACQUIRE);
}

int fixture_mapping(void) {
  return __atomic_load_n(&__ndkp_watchdog_status, __ATOMIC_ACQUIRE) != 0;
}

int fixture_state(void) {
  int *shared = __atomic_load_n(&__ndkp_watchdog_status, __ATOMIC_ACQUIRE);
  return shared ? __atomic_load_n(shared + 1, __ATOMIC_ACQUIRE)
                : __atomic_load_n(&__ndkp_watchdog_setup, __ATOMIC_ACQUIRE);
}

int fixture_error(void) {
  int *shared = __atomic_load_n(&__ndkp_watchdog_status, __ATOMIC_ACQUIRE);
  return shared ? __atomic_load_n(shared + 2, __ATOMIC_ACQUIRE) : 0;
}

int fixture_pidfd(void) {
  return (int)__atomic_load_n(&__ndkp_watchdog_child, __ATOMIC_ACQUIRE);
}

int fixture_reap_error(void) {
  int *shared = __atomic_load_n(&__ndkp_watchdog_status, __ATOMIC_ACQUIRE);
  return shared ? __atomic_load_n(shared + 3, __ATOMIC_ACQUIRE) : 0;
}

int fixture_reap_state(void) {
  int *shared = __atomic_load_n(&__ndkp_watchdog_status, __ATOMIC_ACQUIRE);
  return shared ? __atomic_load_n(shared + 4, __ATOMIC_ACQUIRE) : 0;
}
