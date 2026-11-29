#include "sha256.h"
#include <chrono>
#include <cstdio>
#include <cstring>
#include <vector>

int main() {
  using namespace stringarmor::sha2;
  const uint8_t abc[3] = {'a', 'b', 'c'};
  const uint8_t expected[32] = {
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
    0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
    0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
  };
  uint8_t actual[32], portable[32], sensitive[32];
  sha256(abc, sizeof abc, actual);
  if (std::memcmp(actual, expected, sizeof actual)) return 1;
  std::vector<uint8_t> data(4 * 1024 * 1024 + 8);
  for (size_t i = 0; i < data.size(); ++i) data[i] = uint8_t(i * 71 + (i >> 8));
  for (unsigned offset = 0; offset < 8; ++offset) {
    for (size_t length = 0; length <= 257; ++length) {
      sha256(data.data() + offset, length, actual);
      detail::sha256_impl(data.data() + offset, length, portable, false);
      if (std::memcmp(actual, portable, sizeof actual)) return 2;
      sha256_sensitive(data.data() + offset, length, sensitive);
      if (std::memcmp(actual, sensitive, sizeof actual)) return 4;
      const detail::Sha256Parts parts = {{data.data() + offset, nullptr, nullptr}, {length, 0, 0}};
      detail::sha256_impl<true, true>(&parts, length, sensitive, false);
      if (std::memcmp(actual, sensitive, sizeof actual)) return 5;
    }
  }
  for (size_t a : {size_t(0), size_t(1), size_t(55), size_t(56), size_t(63), size_t(64), size_t(129)}) {
    for (size_t b : {size_t(0), size_t(1), size_t(55), size_t(56), size_t(63), size_t(64), size_t(129)}) {
      for (size_t c : {size_t(0), size_t(1), size_t(55), size_t(56), size_t(63), size_t(64), size_t(129)}) {
        const uint8_t* p = data.data() + 1;
        const detail::Sha256Parts parts = {{a ? p : nullptr, b ? p + a : nullptr, c ? p + a + b : nullptr}, {a, b, c}};
        sha256(p, a + b + c, actual);
        sha256_sensitive_parts(parts, a + b + c, sensitive);
        if (std::memcmp(actual, sensitive, sizeof actual)) return 6;
        detail::sha256_impl<true, true>(&parts, a + b + c, portable, false);
        if (std::memcmp(actual, portable, sizeof actual)) return 7;
      }
    }
  }
  sha256(nullptr, 0, actual);
  sha256_sensitive(nullptr, 0, sensitive);
  if (std::memcmp(actual, sensitive, sizeof actual)) return 8;
  for (uint64_t fileOffset : {uint64_t(0), uint64_t(39), uint64_t(40), uint64_t(47), uint64_t(48),
       uint64_t(57), uint64_t(58), uint64_t(63), uint64_t(64), UINT64_MAX - 1, UINT64_MAX}) {
    for (size_t length : {size_t(0), size_t(1), size_t(55), size_t(56), size_t(63), size_t(64), size_t(65), size_t(129)}) {
      uint8_t canonical[129];
      const uint8_t* p = length ? data.data() + 1 : nullptr;
      for (size_t j = 0; j < length; ++j) canonical[j] = p[j];
      for (size_t absolute = 40; absolute < 64; ++absolute)
        if ((absolute < 48 || absolute >= 58) && absolute >= fileOffset && absolute - fileOffset < length)
          canonical[absolute - fileOffset] = 0;
      sha256(canonical, length, actual);
      sha256_rx(p, length, fileOffset, portable);
      if (std::memcmp(actual, portable, sizeof actual)) return 9;
      const detail::Sha256Rx rx = {p, fileOffset};
      detail::sha256_impl<false, false, true>(&rx, length, portable, false);
      if (std::memcmp(actual, portable, sizeof actual)) return 10;
    }
  }
  const auto start = std::chrono::steady_clock::now();
  sha256(data.data() + 1, data.size() - 8, actual);
  const auto middle = std::chrono::steady_clock::now();
  detail::sha256_impl(data.data() + 1, data.size() - 8, portable, false);
  const auto end = std::chrono::steady_clock::now();
  if (std::memcmp(actual, portable, sizeof actual)) return 3;
  std::printf("SHA256 hardware=%d selected_us=%lld portable_us=%lld: ordinary/sensitive vectors/alignment/padding/segments/RX OK\n",
      int(sha256_acceleration_available()),
      (long long)std::chrono::duration_cast<std::chrono::microseconds>(middle - start).count(),
      (long long)std::chrono::duration_cast<std::chrono::microseconds>(end - middle).count());
}
