// SPDX-License-Identifier: Apache-2.0
// Bootstrap only: compile without obfuscation or LTO, once per protected DSO.
#include "apkverify.h"
#include "apkverify_runtime.h"
#include "apkcert.h"
#include "apkverify_policy.h" // Generated public certificate fingerprint, never a private key.
#include <android/api-level.h>
#include <algorithm>
#include <cstdint>
#include <pthread.h>
#include <string>
#include <vector>
#include <zlib.h>

namespace {
using namespace stringarmor::apkcert;
using Raw = stringarmor::apkio::Raw;
using Posix = stringarmor::apkio::Posix;
[[noreturn]] void fail() { for (;;) Raw::call(__NR_exit_group, 127); }
bool identity(const struct stat& a, const struct stat& b) {
  return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_size == b.st_size &&
         a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec &&
         a.st_ctim.tv_sec == b.st_ctim.tv_sec && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}
bool readFile(void* opaque, uint64_t offset, void* out, size_t length) {
  return readAt<Raw>(*static_cast<int*>(opaque), offset, out, length);
}
struct File { int fd; std::string path; struct stat stat; uint64_t signedContentEnd = 0; };
struct State {
  std::vector<File> files;
  int source = -1;
  Mapping mapping{};
  uint64_t anchorFileOffset = 0;
  File extracted{-1, {}, {}};
  File directory{-1, {}, {}};
  ~State() {
    for (const auto& f : files) Raw::close(f.fd);
    if (extracted.fd >= 0) Raw::close(extracted.fd);
    if (directory.fd >= 0) Raw::close(directory.fd);
  }
};
pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
thread_local bool entering;
State& state() { static State s; return s; }

bool sameAnchorMapping(const Mapping& a, const Mapping& b, uintptr_t anchor) {
  uint64_t aOffset = 0, bOffset = 0;
  return a.inode == b.inode && a.devMajor == b.devMajor && a.devMinor == b.devMinor &&
      std::memcmp(a.perms, b.perms, sizeof a.perms) == 0 &&
      std::strcmp(a.path, b.path) == 0 &&
      mappingFileOffset(a, anchor, aOffset) && mappingFileOffset(b, anchor, bOffset) &&
      aOffset == bOffset;
}
bool executableAnchor(const Mapping& mapping) {
  return mapping.perms[0] == 'r' && mapping.perms[1] != 'w' && mapping.perms[2] == 'x';
}
void checkAnchorMapping(const State& s) {
  const uintptr_t anchor = reinterpret_cast<uintptr_t>(&ndkp_verified_apk);
  Mapping raw{}, posix{};
  if (!inspectMaps<Raw>(anchor, &raw) || !inspectMaps<Posix>(anchor, &posix) ||
      !sameAnchorMapping(raw, posix, anchor) || !sameAnchorMapping(raw, s.mapping, anchor) ||
      !executableAnchor(raw)) fail();
}

const char* libraryPrefix() {
#if defined(__aarch64__)
  return "lib/arm64-v8a/";
#elif defined(__arm__)
  return "lib/armeabi-v7a/";
#elif defined(__x86_64__)
  return "lib/x86_64/";
#elif defined(__i386__)
  return "lib/x86/";
#else
  return "";
#endif
}

bool elfAnchor(int fd, uint64_t fileSize, uint64_t base, uint64_t size, uint64_t anchorOffset) {
  if (base > fileSize || size > fileSize - base || anchorOffset >= size || size < 16) return false;
  uint8_t header[64]{};
  if (!readAt<Raw>(fd, base, header, 16) || std::memcmp(header, "\x7f" "ELF", 4) ||
      header[5] != 1 || header[6] != 1 || (header[4] != 1 && header[4] != 2)) return false;
  const bool is64 = header[4] == 2;
  const uint16_t headerSize = is64 ? 64 : 52;
  if (size < headerSize || !readAt<Raw>(fd, base, header, headerSize)) return false;
#if defined(__aarch64__)
  constexpr uint16_t machine = 183; constexpr bool want64 = true;
#elif defined(__arm__)
  constexpr uint16_t machine = 40; constexpr bool want64 = false;
#elif defined(__x86_64__)
  constexpr uint16_t machine = 62; constexpr bool want64 = true;
#elif defined(__i386__)
  constexpr uint16_t machine = 3; constexpr bool want64 = false;
#else
  return false;
#endif
  if (is64 != want64 || le16(header + 16) != 3 || le16(header + 18) != machine ||
      le32(header + 20) != 1) return false;
  const uint64_t phoff = is64 ? le64(header + 32) : le32(header + 28);
  const uint16_t ehsize = le16(header + (is64 ? 52 : 40));
  const uint16_t phentsize = le16(header + (is64 ? 54 : 42));
  const uint16_t phnum = le16(header + (is64 ? 56 : 44));
  const uint16_t expectedPhdrSize = is64 ? 56 : 32;
  if (ehsize != headerSize || phentsize != expectedPhdrSize || !phnum || phnum > 1024 ||
      phoff > size || uint64_t(phentsize) * phnum > size - phoff) return false;
  uint8_t phdr[56];
  for (uint16_t i = 0; i < phnum; ++i) {
    const uint64_t at = base + phoff + uint64_t(i) * phentsize;
    if (!readAt<Raw>(fd, at, phdr, expectedPhdrSize)) return false;
    if (le32(phdr) != 1) continue;
    const uint32_t flags = is64 ? le32(phdr + 4) : le32(phdr + 24);
    const uint64_t offset = is64 ? le64(phdr + 8) : le32(phdr + 4);
    const uint64_t filesz = is64 ? le64(phdr + 32) : le32(phdr + 16);
    const uint64_t memsz = is64 ? le64(phdr + 40) : le32(phdr + 20);
    if (filesz > memsz || offset > size || filesz > size - offset) return false;
    if ((flags & 5) == 5 && anchorOffset >= offset && anchorOffset - offset < filesz) return true;
  }
  return false;
}

void unchanged(const File& file) {
  struct stat current{};
  if (Raw::stat(file.fd, &current) || !identity(file.stat, current)) fail();
}
void unchangedSource(const File& file) {
  unchanged(file);
  int raw = Raw::open(file.path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  int posix = Posix::open(file.path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  struct stat a{}, b{};
  bool ok = raw >= 0 && posix >= 0 && !Raw::stat(raw, &a) && !Posix::stat(posix, &b) &&
      identity(file.stat, a) && identity(file.stat, b);
  if (raw >= 0) Raw::close(raw);
  if (posix >= 0) Posix::close(posix);
  if (!ok) fail();
}
// Android may extract either STORED or raw-DEFLATE entries. Compare bounded chunks
// against the signed archive before trusting the extracted library's origin.
void checkExtracted(State& s) {
  char root[PATH_MAX], entry[PATH_MAX]; const char* relative;
  if (!extractedLibraryPaths(s.mapping.path, root, entry, relative)) fail();
  if (s.extracted.fd < 0) {
    int fd = Raw::open(s.mapping.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    struct stat st{};
    if (fd < 0 || Raw::stat(fd, &st) || !S_ISREG(st.st_mode) || !mappedIdentity(s.mapping, st)) fail();
    s.extracted = {fd, s.mapping.path, st};
  }
  unchangedSource(s.extracted);
  const int fd = s.extracted.fd;
  ZipLibrary item{}; bool found = false;
  const File& apk = s.files[0];
  if (!zipHasLibrary<Raw>(apk.fd, apk.stat.st_size, entry, found, &item,
                          apk.signedContentEnd) || !found ||
      item.size != uint64_t(s.extracted.stat.st_size)) fail();
  uint8_t input[32768], output[32768], actual[32768];
  uint64_t consumed = 0, produced = 0;
  z_stream stream{};
  if (item.method == 8 && inflateInit2(&stream, -MAX_WBITS) != Z_OK) fail();
  int status = Z_OK;
  do {
    if (stream.avail_in == 0 && consumed < item.compressed) {
      size_t n = size_t(std::min<uint64_t>(sizeof input, item.compressed - consumed));
      if (!readAt<Raw>(apk.fd, item.offset + consumed, input, n)) fail();
      consumed += n; stream.next_in = input; stream.avail_in = unsigned(n);
    }
    size_t n;
    if (item.method == 8) {
      stream.next_out = output; stream.avail_out = sizeof output;
      status = inflate(&stream, Z_NO_FLUSH); n = sizeof output - stream.avail_out;
      if ((status != Z_OK && status != Z_STREAM_END) || (status != Z_STREAM_END && !n && !stream.avail_in && consumed == item.compressed)) fail();
    } else {
      n = stream.avail_in; std::memcpy(output, input, n); stream.avail_in = 0;
    }
    if (n > item.size - produced || !readAt<Raw>(fd, produced, actual, n) || std::memcmp(actual, output, n)) fail();
    produced += n;
  } while (item.method == 8 ? status != Z_STREAM_END : consumed < item.compressed);
  if (produced != item.size || consumed != item.compressed || stream.avail_in) fail();
  if (item.method == 8) inflateEnd(&stream);
  if (!elfAnchor(fd, uint64_t(s.extracted.stat.st_size), 0, item.size, s.anchorFileOffset)) fail();
  unchangedSource(s.extracted);
}

File checked(int fd, const std::string& path) {
  struct stat before{}, after{}, other{};
  int check = Posix::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  bool ok = fd >= 0 && check >= 0 && Raw::stat(fd, &before) == 0 && Posix::stat(check, &other) == 0 &&
      S_ISREG(before.st_mode) && before.st_size > 0 && identity(before, other);
  if (check >= 0) Posix::close(check);
  ndkp_apkverify::Result result{}; ndkp_apkverify::Error error;
  const int api = android_get_device_api_level();
  if (api < 26) fail();
  if (!ok || !ndkp_apkverify::verify(readFile, &fd, uint64_t(before.st_size), ndkp_expected_certificate,
      unsigned(api), result, error) || Raw::stat(fd, &after) || !identity(before, after)) fail();
  File file{fd, path, after, result.signedContentEnd}; unchangedSource(file);
  return file;
}
// Recognize only Android's package-private installation directory, never a shared APK folder.
bool installedRoot(const std::string& path, std::string& root) {
  const char* suffix = nullptr;
  if (path.compare(0, 10, "/data/app/") == 0) suffix = path.c_str() + 10;
  else if (path.compare(0, 12, "/mnt/expand/") == 0) {
    const char* end = std::strchr(path.c_str() + 12, '/');
    if (end && end != path.c_str() + 12 && std::strncmp(end, "/app/", 5) == 0) suffix = end + 5;
  }
  if (!suffix) return false;
  const char* slash = std::strchr(suffix, '/');
  if (!slash || slash == suffix) fail();
  if (std::strncmp(suffix, "~~", 2) == 0) {
    const char* next = std::strchr(slash + 1, '/');
    if (!next || next == slash + 1) fail(); slash = next;
  }
  if (std::strchr(slash + 1, '/') || !endsWith(slash + 1, ".apk")) fail();
  root.assign(path.c_str(), size_t(slash - path.c_str())); return true;
}
void initialize(State& s) {
  const uintptr_t anchor = reinterpret_cast<uintptr_t>(&ndkp_verified_apk);
  Mapping other{};
  if (!inspectMaps<Raw>(anchor, &s.mapping) || !inspectMaps<Posix>(anchor, &other) ||
      !cleanAbsolutePath(s.mapping.path) || !s.mapping.inode ||
      !sameAnchorMapping(s.mapping, other, anchor) || !executableAnchor(s.mapping) ||
      !mappingFileOffset(s.mapping, anchor, s.anchorFileOffset)) fail();
  bool direct = endsWith(s.mapping.path, ".apk");
  int source = direct ? Raw::open(s.mapping.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
                      : openExtractedLibraryApk<Raw>(s.mapping);
  if (source < 0) fail();
  char path[PATH_MAX]{};
  if (direct) std::strcpy(path, s.mapping.path);
  else {
    char proc[64]; std::snprintf(proc, sizeof proc, "/proc/self/fd/%d", source);
    long n = Raw::result(Raw::call(__NR_readlinkat, AT_FDCWD, reinterpret_cast<long>(proc),
                                 reinterpret_cast<long>(path), sizeof(path) - 1));
    if (n <= 0 || n >= long(sizeof(path) - 1)) fail(); path[n] = 0;
  }
  if (!cleanAbsolutePath(path)) fail();
  s.files.push_back(checked(source, path));
  if (direct && !mappedIdentity(s.mapping, s.files[0].stat)) fail();
  if (direct) {
    ZipLibrary item{}; bool found = false;
    const char* prefix = libraryPrefix();
    if (!*prefix || !zipHasLibrary<Raw>(s.files[0].fd, s.files[0].stat.st_size, nullptr,
        found, &item, s.files[0].signedContentEnd, s.anchorFileOffset, prefix) ||
        !found || item.method != 0 || item.offset > s.anchorFileOffset ||
        !elfAnchor(s.files[0].fd, s.files[0].stat.st_size, item.offset, item.size,
                   s.anchorFileOffset - item.offset)) fail();
  } else checkExtracted(s);
  std::string root;
  if (installedRoot(path, root)) {
    int dirfd = Raw::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    int retained = Raw::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    struct stat snapshot{}, enumerated{};
    if (retained < 0 || Raw::stat(retained, &snapshot) || Raw::stat(dirfd, &enumerated) || !identity(snapshot, enumerated)) fail();
    s.directory = {retained, root, snapshot};
    if (dirfd < 0) fail(); auto* dir = Raw::directory(dirfd);
    bool base = false; size_t count = 0;
    for (;;) {
      errno = 0; const dirent* e = Raw::next(dir);
      if (!e) { if (errno) fail(); break; }
      if (!endsWith(e->d_name, ".apk")) continue;
      if (++count > 128) fail();
      base |= std::strcmp(e->d_name, "base.apk") == 0;
      std::string sibling = root + "/" + e->d_name;
      if (sibling == path) continue;
      int fd = Raw::openat(dirfd, e->d_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
      s.files.push_back(checked(fd, sibling));
    }
    Raw::finish(dir);
    if (!base || count != s.files.size()) fail();
    unchanged(s.directory);
  }
  // Recheck every snapshot after the entire set is verified before publishing any state.
  for (const auto& f : s.files) {
    unchangedSource(f);
  }
  if (s.extracted.fd >= 0) unchangedSource(s.extracted);
  if (s.directory.fd >= 0) unchangedSource(s.directory);
  checkAnchorMapping(s);
  s.source = source;
}
int verified(uint8_t certificate[32], struct stat* output, bool recheck) {
  if (entering || !certificate) fail();
  entering = true;
  if (pthread_mutex_lock(&mutex)) fail();
  State& s = state(); if (s.source < 0) initialize(s);
  for (const auto& f : s.files) {
    unchanged(f);
  }
  if (s.extracted.fd >= 0) unchanged(s.extracted);
  if (s.directory.fd >= 0) unchanged(s.directory);
  if (recheck) {
    checkAnchorMapping(s);
    if (s.directory.fd >= 0) unchangedSource(s.directory);
    for (const auto& f : s.files) unchangedSource(f);
    for (const auto& f : s.files) checked(f.fd, f.path);
    if (s.extracted.fd >= 0) checkExtracted(s);
    // Do not publish success if any origin changed while the entire set was scanned.
    for (const auto& f : s.files) unchangedSource(f);
    if (s.extracted.fd >= 0) unchangedSource(s.extracted);
    if (s.directory.fd >= 0) unchangedSource(s.directory);
    checkAnchorMapping(s);
  }
  if (output) *output = s.files[0].stat;
  std::memcpy(certificate, ndkp_expected_certificate, 32);
  int fd = s.source;
  if (pthread_mutex_unlock(&mutex)) fail();
  entering = false; return fd;
}
}
extern "C" int ndkp_verified_apk(uint8_t certificate[32], struct stat* output) {
  return verified(certificate, output, false);
}
extern "C" void ndkp_recheck_apk() {
  uint8_t certificate[32]; verified(certificate, nullptr, true);
}
#if defined(NDKP_APK_VERIFY) && defined(NDKP_APK_RECHECK_INTERVAL_SEC) && NDKP_APK_RECHECK_INTERVAL_SEC > 0
static_assert(NDKP_APK_RECHECK_INTERVAL_SEC >= 5 && NDKP_APK_RECHECK_INTERVAL_SEC <= 86400,
              "NDKP_APK_RECHECK_INTERVAL_SEC must be 5..86400");
#include <errno.h>
#include <time.h>
static void* ndkp_periodic_apk_recheck_thread(void*) {
  for (;;) {
    struct timespec ts{NDKP_APK_RECHECK_INTERVAL_SEC, 0};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
    ndkp_recheck_apk();
  }
  return nullptr;
}
static void startPeriodicApkRecheck() {
  pthread_t thread{};
  if (pthread_create(&thread, nullptr, ndkp_periodic_apk_recheck_thread, nullptr) != 0) fail();
  pthread_detach(thread);
}
#endif
// Covers native-only selections and executes before any application constructors.
__attribute__((constructor(101))) static void verifyBeforeUse() {
  uint8_t certificate[32]; ndkp_verified_apk(certificate, nullptr);
#if defined(NDKP_APK_VERIFY) && defined(NDKP_APK_RECHECK_INTERVAL_SEC) && NDKP_APK_RECHECK_INTERVAL_SEC > 0
  startPeriodicApkRecheck();
#endif
}
