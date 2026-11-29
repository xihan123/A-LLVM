#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <dlfcn.h>
#include <elf.h>
#include <limits>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>
#include "cse_region.h"

static int (*constructorCheckpoint)(int);
static pthread_barrier_t start;
extern "C" __attribute__((visibility("default"))) int image_constructor_checkpoint(int value) {
  return constructorCheckpoint(value);
}
static void* recheck_thread(void*) {
  pthread_barrier_wait(&start);
  for (unsigned i = 0; i < 128; ++i)
    if (constructorCheckpoint(5) != 22) return reinterpret_cast<void*>(uintptr_t(1));
  return nullptr;
}

// Make a foreign DSO advertise a one-byte PT_LOAD covering the target blob.
// This is a probe for the old exact-owner contract: no target bytes are moved
// and the modified PHDR is never used after the recheck call (the expected
// result is the runtime's fail-closed exit 127).
static bool overlapForeignPhdr(void* foreignFunction, uintptr_t targetBlob) {
  Dl_info info{};
  if (!dladdr(foreignFunction, &info) || !info.dli_fbase || !targetBlob) return false;
  const uintptr_t base = reinterpret_cast<uintptr_t>(info.dli_fbase);
  if (targetBlob < base) return false;
  auto* eh = reinterpret_cast<Elf64_Ehdr*>(base);
  if (eh->e_phentsize != sizeof(Elf64_Phdr) || !eh->e_phoff || !eh->e_phnum || eh->e_phnum > 1024) return false;
  auto* headers = reinterpret_cast<Elf64_Phdr*>(base + eh->e_phoff);
  Elf64_Phdr* chosen = nullptr;
  for (unsigned i = 0; i < eh->e_phnum; ++i) {
    if (headers[i].p_type != PT_LOAD && headers[i].p_type != PT_DYNAMIC) {
      chosen = &headers[i];
      break;
    }
  }
  if (!chosen) return false;
  const size_t page = size_t(sysconf(_SC_PAGESIZE));
  if (!page || (page & (page - 1))) return false;
  const uintptr_t entry = reinterpret_cast<uintptr_t>(chosen);
  const uintptr_t first = entry & ~(page - 1);
  const uintptr_t last = (entry + sizeof *chosen + page - 1) & ~(page - 1);
  if (last <= first || last - first > std::numeric_limits<size_t>::max()) return false;
  if (mprotect(reinterpret_cast<void*>(first), size_t(last - first), PROT_READ | PROT_WRITE)) return false;
  chosen->p_type = PT_LOAD;
  chosen->p_flags = PF_R;
  chosen->p_offset = 0;
  chosen->p_vaddr = targetBlob - base;
  chosen->p_paddr = chosen->p_vaddr;
  chosen->p_filesz = 1;
  chosen->p_memsz = 1;
  chosen->p_align = 1;
  // The forged PHDR remains live during the recheck; restore page permissions
  // before invoking the target image checkpoint.
  return !mprotect(reinterpret_cast<void*>(first), size_t(last - first), PROT_READ);
}

int main(int argc, char** argv) {
  if (argc < 4 || argc > 6) return 2;
  void* first = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (!first) return 3;
  auto checkpoint = reinterpret_cast<int (*)(int)>(dlsym(first, "checkpoint"));
  if (!checkpoint || checkpoint(5) != 22) return 4;
  if (!std::strcmp(argv[3], "constructor-concurrency")) {
    constructorCheckpoint = checkpoint;
    pthread_t thread;
    if (pthread_barrier_init(&start, nullptr, 2) || pthread_create(&thread, nullptr, recheck_thread, nullptr)) return 9;
    pthread_barrier_wait(&start);
    for (unsigned i = 0; i < 16; ++i) {
      // dlopen holds the Android loader lock while this DSO's ctor calls back.
      void* callback = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
      if (!callback) { std::fprintf(stderr, "%s\n", dlerror()); return 10; }
      if (dlclose(callback)) return 10;
    }
    void* result = nullptr;
    if (pthread_join(thread, &result) || result || pthread_barrier_destroy(&start)) return 11;
    return 0;
  }
  void* second = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
  if (!second) return 3;
  auto other = reinterpret_cast<int (*)(int)>(dlsym(second, "checkpoint"));
  auto identity = reinterpret_cast<void (*)(const void*)>(dlsym(first, "image_identity_check"));
  if (!checkpoint || !other || !identity || checkpoint(5) != 22 || other(5) != 22) return 4;
  if (!std::strcmp(argv[3], "foreign-phdr-overlap")) {
    if (argc != 6) return 2;
    // Select the higher-base DSO as target so targetBlob-base is representable
    // in the foreign PHDR. The two offsets are supplied by the ELF fixture
    // parser because O0/O2 may place the descriptor at different RVAs.
    Dl_info firstInfo{}, secondInfo{};
    if (!dladdr(reinterpret_cast<void*>(checkpoint), &firstInfo) || !dladdr(reinterpret_cast<void*>(other), &secondInfo) ||
        !firstInfo.dli_fbase || !secondInfo.dli_fbase) return 12;
    const bool firstTarget = reinterpret_cast<uintptr_t>(firstInfo.dli_fbase) >
                             reinterpret_cast<uintptr_t>(secondInfo.dli_fbase);
    void* targetFunction = firstTarget ? reinterpret_cast<void*>(checkpoint) : reinterpret_cast<void*>(other);
    void* foreignFunction = firstTarget ? reinterpret_cast<void*>(other) : reinterpret_cast<void*>(checkpoint);
    const char* offsetText = firstTarget ? argv[4] : argv[5];
    const uintptr_t targetBase = reinterpret_cast<uintptr_t>(firstTarget ? firstInfo.dli_fbase : secondInfo.dli_fbase);
    const uintptr_t targetBlob = targetBase + std::strtoull(offsetText, nullptr, 16);
    auto targetIdentity = reinterpret_cast<void (*)(const void*)>(
        dlsym(firstTarget ? first : second, "image_identity_check"));
    if (!targetIdentity || !overlapForeignPhdr(foreignFunction, targetBlob)) return 13;
    targetIdentity(targetFunction);
    return 14;
  }
  if (!std::strcmp(argv[3], "foreign-registration")) {
    if (argc != 5) return 2;
    auto registration = reinterpret_cast<void (*)(const ndkp_cse::ModuleV1*)>(dlsym(first, "image_register_check"));
    Dl_info info{};
    if (!registration || !dladdr(reinterpret_cast<void*>(other), &info) || !info.dli_fbase) return 12;
    const uintptr_t address = reinterpret_cast<uintptr_t>(info.dli_fbase) + std::strtoull(argv[4], nullptr, 16);
    registration(reinterpret_cast<const ndkp_cse::ModuleV1*>(address));
    return 13;
  }
  if (!std::strcmp(argv[3], "foreign")) identity(reinterpret_cast<void*>(other));
  if (!std::strcmp(argv[3], "foreign-mutation")) {
    const size_t page = size_t(sysconf(_SC_PAGESIZE));
    void* address = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(other) & ~(page - 1));
    if (mprotect(address, page, PROT_READ | PROT_WRITE | PROT_EXEC)) return 5;
    // The checkpoint only measures its own DSO; this unrelated RWX page is allowed.
    if (checkpoint(5) != 22) return 6;
  }
  if (std::strcmp(argv[3], "foreign-mutation") && other(6) != 25) return 7;
  if (checkpoint(6) != 25) return 8;
  return 0;
}
