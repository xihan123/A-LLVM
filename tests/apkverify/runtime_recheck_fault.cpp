// Test-only read callback fault: the physical APK and its stat never change.
#include <cstdint>
#include <cstddef>
#ifdef TEST_RECHECK_MODULE
#include "apkverify_runtime.h"
#include <cstdio>
namespace {
struct Reads {
  uint64_t calls = 0, bytes = 0, faults = 0, offset = 0;
  int fds[128]{}, count = 0, target = -1;
  bool fault = false;
};
Reads& reads() { static Reads r; return r; }
}
bool ndkp_test_apk_read(int fd, uint64_t offset, void* out, size_t length) {
  auto& r = reads(); ++r.calls; r.bytes += length;
  int i = 0; while (i < r.count && r.fds[i] != fd) ++i;
  if (i == r.count && r.count < 128) r.fds[r.count++] = fd;
  if (r.fault && fd == r.target && r.offset >= offset && r.offset - offset < length) {
    static_cast<uint8_t*>(out)[r.offset - offset] ^= 1; ++r.faults;
    if (r.faults == 1) {
      puts("controlled-read-fault callback-byte-flipped"); fflush(stdout);
    }
  }
  return true;
}
extern "C" __attribute__((visibility("default"))) void probe_reset(bool fault, uint64_t offset) {
  uint8_t cert[32]; int target = ndkp_verified_apk(cert, nullptr);
  reads() = Reads{}; reads().fault = fault; reads().offset = offset; reads().target = target;
}
extern "C" __attribute__((visibility("default"))) bool probe_cached() {
  uint8_t cert[32]; return ndkp_verified_apk(cert, nullptr) >= 0;
}
extern "C" __attribute__((visibility("default"))) void probe_force() {
#ifdef TEST_LEGACY_RECHECK
  probe_cached();
#else
  ndkp_recheck_apk();
#endif
}
extern "C" __attribute__((visibility("default"))) uint64_t probe_metric(int field) {
  auto& r = reads();
  return field == 0 ? r.calls : field == 1 ? r.bytes : field == 2 ? uint64_t(r.count) : r.faults;
}
#else
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dlfcn.h>
double now() { timespec t{}; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000.0 + t.tv_nsec / 1e6; }
int main(int argc, char** argv) {
  if (argc != 5) return 2;
  double start = now(); void* library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (!library) { fprintf(stderr, "%s\n", dlerror()); return 3; }
  double loaded = now() - start;
  auto reset = reinterpret_cast<void(*)(bool, uint64_t)>(dlsym(library, "probe_reset"));
  auto cached = reinterpret_cast<bool(*)()>(dlsym(library, "probe_cached"));
  auto force = reinterpret_cast<void(*)()>(dlsym(library, "probe_force"));
  auto metric = reinterpret_cast<uint64_t(*)(int)>(dlsym(library, "probe_metric"));
  if (!reset || !cached || !force || !metric) return 4;
  const uint64_t offset = strtoull(argv[2], nullptr, 10);
  const unsigned expected = unsigned(strtoul(argv[3], nullptr, 10));
  auto report = [&](const char* stage, double ms) {
    printf("{\"stage\":\"%s\",\"calls\":%llu,\"bytes\":%llu,\"fds\":%llu,\"faults\":%llu,\"ms\":%.3f}\n",
           stage, (unsigned long long)metric(0), (unsigned long long)metric(1),
           (unsigned long long)metric(2), (unsigned long long)metric(3), ms); fflush(stdout);
  };
  report("constructor", loaded);
  if (metric(2) != (expected ? expected : unsigned(strtoul(argv[4], nullptr, 10)))) return 5;
  reset(false, offset); start = now();
  for (unsigned i = 0; i < 100; ++i) if (!cached()) return 6;
  report("cached", now() - start); if (metric(0)) return 7;
  start = now(); force(); report("clean-recheck", now() - start);
  if (metric(2) != expected || (metric(0) != 0) != (expected != 0)) return 8;
  reset(true, offset); start = now();
  for (unsigned i = 0; i < 100; ++i) if (!cached()) return 9;
  report("fault-enabled-cached", now() - start); if (metric(0)) return 10;
  puts("controlled-read-fault force-recheck=attempt"); fflush(stdout);
  force(); report("fault-recheck-accepted", 0);
  return expected ? 11 : 0;
}
#endif
