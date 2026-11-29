// Independent oracle and allocation runner; SIZE_ONLY leaves just the measured auth entry.
#include "cse_crypto.h"
extern "C" __attribute__((noinline)) void measured_auth(const uint8_t key[32], const uint8_t nonce[12],
    const uint8_t* aad, size_t an, const uint8_t* data, size_t n, uint8_t tag[16]) {
  ndkp_cse::auth(key, nonce, aad, an, data, n, tag);
}
#if !defined(NDKP_CRYPTO_SIZE_ONLY)
#include <cstdio>
#include <csignal>
#include <new>
static size_t allocations, allocated_bytes;
__attribute__((noinline)) void* operator new(size_t n) {
  void* p = std::malloc(n ? n : 1);
  if (!p) throw std::bad_alloc();
  ++allocations; allocated_bytes += n; return p;
}
__attribute__((noinline)) void operator delete(void* p) noexcept { std::free(p); }
__attribute__((noinline)) void operator delete(void* p, size_t) noexcept { std::free(p); }
static void print_hex(const uint8_t* p, size_t n) {
  for (size_t i = 0; i < n; ++i) std::printf("%02x", p[i]);
}
int main(int argc, char** argv) {
  uint8_t key[32] = {}, nonce[12] = {}, tag[16];
  if (argc == 3) {
    if (std::signal(SIGABRT, [](int) { std::_Exit(77); }) == SIG_ERR) return 4;
    measured_auth(key, nonce, nullptr, size_t(std::strtoull(argv[1], nullptr, 10)),
                  nullptr, size_t(std::strtoull(argv[2], nullptr, 10)), tag);
    return 2;
  }
  if (argc != 1) return 1;
  size_t an, n; unsigned seed;
  while (std::scanf("%zu %zu %u", &an, &n, &seed) == 3) {
    std::vector<uint8_t> aad(an), data(n);
    for (unsigned i = 0; i < 32; ++i) key[i] = uint8_t(i * 7 + seed * 23);
    for (unsigned i = 0; i < 12; ++i) nonce[i] = uint8_t(i + seed * 19);
    for (size_t i = 0; i < an; ++i) aad[i] = uint8_t(i * 31 + seed * 11);
    for (size_t i = 0; i < n; ++i) data[i] = uint8_t(i * 29 + seed * 17);
    const size_t before_calls = allocations, before_bytes = allocated_bytes;
    measured_auth(key, nonce, an ? aad.data() : nullptr, an, n ? data.data() : nullptr, n, tag);
    const size_t auth_calls = allocations - before_calls, auth_bytes = allocated_bytes - before_bytes;
    uint8_t primitive[16]; ndkp_cse::poly1305(key, n ? data.data() : nullptr, n, primitive);
    std::printf("{\"aad\":%zu,\"data\":%zu,\"seed\":%u,\"authAllocations\":%zu,\"authAllocatedBytes\":%zu,\"tag\":\"",
                an, n, seed, auth_calls, auth_bytes);
    print_hex(tag, sizeof tag); std::printf("\",\"primitiveTag\":\"");
    print_hex(primitive, sizeof primitive); std::puts("\"}");
  }
}
#endif
