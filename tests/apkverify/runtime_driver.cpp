#include <dlfcn.h>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {
struct MapLine {
  uintptr_t start = 0, end = 0;
  unsigned long long inode = 0;
  unsigned deviceMajor = 0, deviceMinor = 0;
  char path[4096]{};
};
bool parseMapLine(char* line, MapLine& item) {
  unsigned long long start = 0, end = 0, offset = 0;
  char perms[5]{}; int pathStart = 0;
  if (std::sscanf(line, "%llx-%llx %4s %llx %x:%x %llu %n", &start, &end, perms, &offset,
      &item.deviceMajor, &item.deviceMinor, &item.inode, &pathStart) != 7 ||
      pathStart <= 0 || std::strlen(line + pathStart) >= sizeof item.path) return false;
  item.start = uintptr_t(start); item.end = uintptr_t(end);
  std::strcpy(item.path, line + pathStart);
  const size_t pathLength = std::strlen(item.path);
  if (pathLength && item.path[pathLength - 1] == '\n') item.path[pathLength - 1] = '\0';
  return true;
}
bool mapLine(uintptr_t address, MapLine& owner, unsigned& count) {
  FILE* maps = std::fopen("/proc/self/maps", "r");
  if (!maps) return false;
  bool found = false, ok = true; count = 0;
  char line[8192];
  while (std::fgets(line, sizeof line, maps)) {
    MapLine item{};
    if (!parseMapLine(line, item)) { ok = false; break; }
    if (address >= item.start && address < item.end) {
      if (found) { ok = false; break; }
      owner = item; found = true;
    }
  }
  ok = ok && !std::ferror(maps) && found;
  std::fclose(maps);
  if (!ok || !owner.inode) return ok;
  maps = std::fopen("/proc/self/maps", "r");
  if (!maps) return false;
  while (std::fgets(line, sizeof line, maps)) {
    MapLine item{};
    if (!parseMapLine(line, item)) { ok = false; break; }
    if (item.inode == owner.inode && item.deviceMajor == owner.deviceMajor &&
        item.deviceMinor == owner.deviceMinor && std::strcmp(item.path, owner.path) == 0) ++count;
  }
  ok = ok && !std::ferror(maps);
  std::fclose(maps); return ok;
}
bool replaceAnchorMapping(void* library) {
  auto anchor = reinterpret_cast<uintptr_t(*)()>(dlsym(library, "ndkp_test_anchor_address"));
  if (!anchor) return false;
  const uintptr_t address = anchor();
  const long page = sysconf(_SC_PAGESIZE);
  if (page <= 0) return false;
  const uintptr_t start = address & ~uintptr_t(page - 1);
  void* saved = mmap(nullptr, size_t(page), PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (saved == MAP_FAILED) return false;
  std::memcpy(saved, reinterpret_cast<void*>(start), size_t(page));
  void* replacement = mmap(reinterpret_cast<void*>(start), size_t(page), PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
  if (replacement == MAP_FAILED) { munmap(saved, size_t(page)); return false; }
  std::memcpy(replacement, saved, size_t(page));
  munmap(saved, size_t(page));
  return mprotect(replacement, size_t(page), PROT_READ | PROT_EXEC) == 0;
}
bool splitAnchorMapping(void* library, void*& lockedPage, size_t& pageSize) {
  auto anchor = reinterpret_cast<uintptr_t(*)()>(dlsym(library, "ndkp_test_anchor_address"));
  if (!anchor) return false;
  MapLine owner{}; unsigned before = 0;
  if (!mapLine(anchor(), owner, before)) return false;
  const long page = sysconf(_SC_PAGESIZE);
  if (page <= 0 || owner.end - owner.start <= uintptr_t(page) * 2) return false;
  pageSize = size_t(page);
  for (uintptr_t candidate = owner.start + uintptr_t(page);
       candidate + uintptr_t(page) < owner.end; candidate += uintptr_t(page)) {
    if (mlock(reinterpret_cast<void*>(candidate), pageSize)) continue;
    MapLine current{}; unsigned after = 0;
    if (mapLine(anchor(), current, after) && after > before) {
      lockedPage = reinterpret_cast<void*>(candidate); return true;
    }
    munlock(reinterpret_cast<void*>(candidate), pageSize);
  }
  return false;
}
}

int main(int argc, char** argv) {
  if (argc < 2) return 2;
  void* library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (!library) { fprintf(stderr, "%s\n", dlerror()); return 3; }
  auto check = reinterpret_cast<bool(*)()>(dlsym(library, "check_verified"));
  if (!check || !check()) return 4;
  void* lockedPage = nullptr; size_t lockedPageSize = 0;
  if (argc > 2 && std::strcmp(argv[2], "replace") == 0) {
    if (argc != 5 || rename(argv[3], argv[4])) return 5;
  } else if (argc > 2 && std::strcmp(argv[2], "change") == 0) {
    int fd = open(argv[3], O_RDWR); unsigned char byte;
    off_t end = fd < 0 ? -1 : lseek(fd, -1, SEEK_END);
    if (end < 0 || pread(fd, &byte, 1, end) != 1) return 6;
    byte ^= 1;
    if (pwrite(fd, &byte, 1, end) != 1 || fsync(fd)) return 7;
    close(fd);
  } else if (argc > 2 && std::strcmp(argv[2], "host") == 0) {
    void* host = dlopen(argv[3], RTLD_NOW | RTLD_LOCAL);
    auto other = host ? reinterpret_cast<bool(*)()>(dlsym(host, "check_verified")) : nullptr;
    if (!other || !other()) return 8;
  } else if (argc > 2 && std::strcmp(argv[2], "add") == 0) {
    if (link(argv[3], argv[4])) return 10;
  } else if (argc > 2 && std::strcmp(argv[2], "move-parent-recheck") == 0) {
    if ((argc != 5 && argc != 6) || rename(argv[3], argv[4]) ||
        (argc == 6 && rename(argv[5], argv[3]))) return 11;
  } else if (argc == 3 && std::strcmp(argv[2], "map-replace-recheck") == 0) {
    if (!replaceAnchorMapping(library)) return 13;
  } else if (argc == 3 && std::strcmp(argv[2], "vma-split-recheck") == 0) {
    if (!splitAnchorMapping(library, lockedPage, lockedPageSize)) return 14;
  }
  std::atomic<bool> ok{true}; std::vector<std::thread> threads;
  for (unsigned i = 0; i < 16; ++i) threads.emplace_back([&] {
    for (unsigned j = 0; j < 16; ++j) if (!check()) ok = false;
  });
  for (auto& thread : threads) thread.join();
  if (!ok || !check()) return 9;
  if (argc > 2 && (std::strcmp(argv[2], "recheck") == 0 ||
                   std::strcmp(argv[2], "move-parent-recheck") == 0 ||
                   std::strcmp(argv[2], "map-replace-recheck") == 0 ||
                   std::strcmp(argv[2], "vma-split-recheck") == 0)) {
    if (std::strcmp(argv[2], "move-parent-recheck") == 0) {
      puts("cached-source-unchanged force-recheck=attempt"); fflush(stdout);
    }
    auto recheck = reinterpret_cast<bool(*)()>(dlsym(library, "check_reverified"));
    if (!recheck || !recheck()) return 12;
  }
  if (lockedPage && munlock(lockedPage, lockedPageSize)) return 15;
  dlclose(library); puts("verified"); return 0;
}
