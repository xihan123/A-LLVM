/*
 * Copyright 2026 StringArmor
 * SPDX-License-Identifier: Apache-2.0
 *
 * Minimal FIPS 180-4 SHA-256, header-only. Used by the optional signing-cert binding
 * (STRINGARMOR_CERT_BIND) to hash the app's signing certificate at runtime so the digest
 * can be folded into the payload pepper. Computing the digest natively (from the raw cert
 * DER bytes) rather than in Java keeps the only hookable surface the raw-cert JNI calls —
 * faking a whole certificate that hashes to the build-time value is infeasible.
 *
 * One-shot; processes the message in 64-byte blocks so no large buffer is needed (a signing
 * cert is ~1 KB). Verified against the standard vector SHA256("abc") in the host self-test.
 */
#ifndef STRINGARMOR_SHA256_H
#define STRINGARMOR_SHA256_H

#include <stddef.h>
#include <stdint.h>
#if defined(__ANDROID__) && defined(__aarch64__)
#include <arm_neon.h>
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif

namespace stringarmor {
namespace sha2 {

inline uint32_t ror(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

namespace detail {
inline void wipe_state(void* p, size_t n) {
    volatile uint8_t* v = static_cast<volatile uint8_t*>(p);
    while (n--) *v++ = 0;
}
#if defined(__ANDROID__) && defined(__aarch64__)
// Keep optional instructions behind a runtime HWCAP check and a target boundary.
template <bool Sensitive = false>
__attribute__((target("sha2"), noinline))
inline void compress_sha2(uint32_t h[8], const uint8_t* p, const uint32_t k[64]) {
    uint32x4_t abcd = vld1q_u32(h), efgh = vld1q_u32(h + 4);
    const uint32x4_t saved_abcd = abcd, saved_efgh = efgh;
    uint32x4_t w[4];
    for (unsigned i = 0; i < 4; ++i)
        w[i] = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + i * 16)));
    for (unsigned round = 0; round < 16; ++round) {
        const unsigned i = round & 3;
        const uint32x4_t wk = vaddq_u32(w[i], vld1q_u32(k + round * 4));
        const uint32x4_t previous_abcd = abcd;
        abcd = vsha256hq_u32(abcd, efgh, wk);
        efgh = vsha256h2q_u32(efgh, previous_abcd, wk);
        if (round < 12) {
            w[i] = vsha256su0q_u32(w[i], w[(i + 1) & 3]);
            w[i] = vsha256su1q_u32(w[i], w[(i + 2) & 3], w[(i + 3) & 3]);
        }
    }
    vst1q_u32(h, vaddq_u32(abcd, saved_abcd));
    vst1q_u32(h + 4, vaddq_u32(efgh, saved_efgh));
    if (Sensitive) wipe_state(w, sizeof w);
}
#endif
inline const uint32_t* sha256_k() {
    static const uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
    };
    return K;
}
template <bool Sensitive>
inline void compress_portable(uint32_t h[8], const uint8_t* p, const uint32_t k[64]) {
    uint32_t w[64];
    for (int t = 0; t < 16; ++t) {
        w[t] = (static_cast<uint32_t>(p[t * 4]) << 24) | (static_cast<uint32_t>(p[t * 4 + 1]) << 16) |
               (static_cast<uint32_t>(p[t * 4 + 2]) << 8) | static_cast<uint32_t>(p[t * 4 + 3]);
    }
    for (int t = 16; t < 64; ++t) {
        const uint32_t s0 = ror(w[t - 15], 7) ^ ror(w[t - 15], 18) ^ (w[t - 15] >> 3);
        const uint32_t s1 = ror(w[t - 2], 17) ^ ror(w[t - 2], 19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16] + s0 + w[t - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int t = 0; t < 64; ++t) {
        const uint32_t S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25);
        const uint32_t ch = (e & f) ^ ((~e) & g);
        const uint32_t t1 = hh + S1 + ch + k[t] + w[t];
        const uint32_t S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    if (Sensitive) wipe_state(w, sizeof w);
}
struct Sha256Parts {
    const uint8_t* data[3];
    size_t size[3];
};
struct Sha256Rx {
    const volatile uint8_t* data;
    uint64_t fileOffset;
};
template <bool Sensitive = false, bool Segmented = false, bool Rx = false>
inline void sha256_impl(const void* input, size_t len, uint8_t out[32], bool accelerated) {
    (void)accelerated;

    uint32_t h[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                     0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};

    const uint32_t* K = sha256_k();
    auto processBlock = [&](const uint8_t* p) {
#if defined(__ANDROID__) && defined(__aarch64__)
        if (accelerated) {
            compress_sha2<Sensitive>(h, p, K);
            return;
        }
#endif
        compress_portable<Sensitive>(h, p, K);
    };

    size_t i = 0;
    const uint8_t* msg = static_cast<const uint8_t*>(input);
    if (!Segmented && !Rx)
        for (; i + 64 <= len; i += 64) processBlock(msg + i);

    uint8_t block[64] = {0};
    size_t rem = 0;
    if (Rx) {
        const Sha256Rx& rx = *static_cast<const Sha256Rx*>(input);
        size_t remaining = len;
        while (remaining) {
            const size_t take = remaining < 64 ? remaining : 64;
            for (size_t j = 0; j < take; ++j) block[j] = rx.data[i + j];
            // Strip changes only these ELF file-header fields, all in the first block.
            if (i == 0 && rx.fileOffset < 64) {
                for (size_t absolute = 40; absolute < 64; ++absolute)
                    if ((absolute < 48 || absolute >= 58) && absolute >= rx.fileOffset &&
                        absolute - rx.fileOffset < take)
                        block[absolute - rx.fileOffset] = 0;
            }
            remaining -= take; i += take;
            if (take < 64) { rem = take; break; }
            processBlock(block);
        }
        for (size_t j = rem; j < 64; ++j) block[j] = j == rem ? 0x80 : 0;
    } else if (Segmented) {
        const Sha256Parts& parts = *static_cast<const Sha256Parts*>(input);
        for (unsigned part = 0; part < 3; ++part) {
            const uint8_t* p = parts.data[part];
            size_t n = parts.size[part];
            if (!n) continue;
            if (rem) {
                const size_t take = n < 64 - rem ? n : 64 - rem;
                for (size_t j = 0; j < take; ++j) block[rem + j] = p[j];
                rem += take; p += take; n -= take;
                if (rem < 64) continue;
                processBlock(block); rem = 0;
            }
            while (n >= 64) { processBlock(p); p += 64; n -= 64; }
            for (size_t j = 0; j < n; ++j) block[j] = p[j];
            rem = n;
        }
        for (size_t j = rem; j < 64; ++j) block[j] = j == rem ? 0x80 : 0;
    } else {
        rem = len - i;
        for (size_t j = 0; j < rem; ++j) block[j] = msg[i + j];
    }
    if (!Segmented && !Rx) block[rem] = 0x80;
    const uint64_t bitlen = static_cast<uint64_t>(len) * 8;
    if (rem >= 56) {
        processBlock(block);
        for (int j = 0; j < 64; ++j) block[j] = 0;
    }
    for (int j = 0; j < 8; ++j) block[56 + j] = static_cast<uint8_t>(bitlen >> (56 - 8 * j));
    processBlock(block);

    for (int j = 0; j < 8; ++j) {
        out[j * 4]     = static_cast<uint8_t>(h[j] >> 24);
        out[j * 4 + 1] = static_cast<uint8_t>(h[j] >> 16);
        out[j * 4 + 2] = static_cast<uint8_t>(h[j] >> 8);
        out[j * 4 + 3] = static_cast<uint8_t>(h[j]);
    }
    if (Sensitive) {
        wipe_state(h, sizeof h);
        wipe_state(block, sizeof block);
    }
}
}  // namespace detail

inline bool sha256_acceleration_available() {
#if defined(__ANDROID__) && defined(__aarch64__)
    return (getauxval(AT_HWCAP) & HWCAP_SHA2) != 0;
#else
    return false;
#endif
}

// Writes the same FIPS 180-4 digest on CPUs with and without SHA2 instructions.
#if defined(NDKP_CSE_VMP)
// shortcut: keep SHA native until inlined VM SHA passes differential tests.
__attribute__((noinline))
#endif
inline void sha256(const uint8_t* msg, size_t len, uint8_t out[32]) {
    detail::sha256_impl(msg, len, out, sha256_acceleration_available());
}

#if defined(NDKP_CSE_VMP)
__attribute__((noinline))
#endif
inline void sha256_rx(const volatile uint8_t* source, size_t len, uint64_t fileOffset, uint8_t out[32]) {
    const detail::Sha256Rx rx = {source, fileOffset};
    detail::sha256_impl<false, false, true>(&rx, len, out, sha256_acceleration_available());
}

// HMAC owns key-derived working arrays; public digests keep the ordinary path.
#if defined(NDKP_CSE_VMP)
__attribute__((noinline))
#endif
inline void sha256_sensitive_parts(const detail::Sha256Parts& parts, size_t len, uint8_t out[32]) {
    detail::sha256_impl<true, true>(&parts, len, out, sha256_acceleration_available());
}

#if defined(NDKP_CSE_VMP)
__attribute__((noinline))
#endif
inline void sha256_sensitive(const uint8_t* msg, size_t len, uint8_t out[32]) {
    const detail::Sha256Parts parts = {{msg, nullptr, nullptr}, {len, 0, 0}};
    sha256_sensitive_parts(parts, len, out);
}


// RFC 2104 / FIPS 198-1 HMAC-SHA256. Keys longer than the 64-byte block are hashed
// first, shorter keys are zero-padded. Both pad passes reuse the segmented one-shot
// core, so no streaming state and no scratch buffer are needed. Used by the optional
// HMAC self-check (-irobf-selfcheck-hmac): the build-time tag and the load-time
// recomputation both call this, so they only agree when blob and key are unchanged.
// Verified against RFC 4231 test vector 2 in the host self-test (tests/anti-tamper).
#if defined(NDKP_CSE_VMP)
__attribute__((noinline))
#endif
inline void hmac_sha256(const uint8_t* key, size_t kn, const uint8_t* msg, size_t n, uint8_t out[32]) {
    uint8_t k[64] = {0}, ipad[64], opad[64], inner[32];
    if (kn > 64) {
        sha256_sensitive(key, kn, k);
    } else {
        for (size_t i = 0; i < kn; ++i) k[i] = key[i];
    }
    for (unsigned i = 0; i < 64; ++i) {
        ipad[i] = static_cast<uint8_t>(k[i] ^ 0x36);
        opad[i] = static_cast<uint8_t>(k[i] ^ 0x5c);
    }
    const detail::Sha256Parts in = {{ipad, msg, nullptr}, {64, n, 0}};
    sha256_sensitive_parts(in, 64 + n, inner);
    const detail::Sha256Parts ou = {{opad, inner, nullptr}, {64, 32, 0}};
    sha256_sensitive_parts(ou, 64 + 32, out);
    detail::wipe_state(k, sizeof k);
    detail::wipe_state(ipad, sizeof ipad);
    detail::wipe_state(opad, sizeof opad);
    detail::wipe_state(inner, sizeof inner);
}
}  // namespace sha2
}  // namespace stringarmor

#endif  // STRINGARMOR_SHA256_H
