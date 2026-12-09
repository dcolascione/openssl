/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "mlx_prime.h"
#include "internal/cryptlib.h"

#if OSSL_MLX_HAS_IFMA
# include <immintrin.h>

# ifdef __clang__
#  pragma clang attribute push(__attribute__((target("avx2,avxifma"))), apply_to = function)
# else
#  pragma GCC push_options
#  pragma GCC target("avx2,avxifma")
# endif

# include "mlx_sieve_tiles.h"

/* Fold eight base-2^32 digits at a time for four independent divisors. */
static inline __m256i fold_group(const MLX_SIEVE_GROUP *group,
    const __m256i digits[], int nwords)
{
    const __m256i low = _mm256_set1_epi64x(UINT32_MAX);
    __m256i power[9], acc = _mm256_setzero_si256();

    for (int j = 0; j < 9; j++)
        power[j] = _mm256_cvtepu32_epi64(
            _mm_loadu_si128((const __m128i *)group->powers[j]));
    for (int i = nwords - 8; i >= 0; i -= 8) {
        __m256i a = digits[i], b = _mm256_setzero_si256();

        for (int j = 1; j < 8; j += 2)
            a = _mm256_madd52lo_avx_epu64(a, digits[i + j], power[j - 1]);
        for (int j = 2; j < 8; j += 2)
            b = _mm256_madd52lo_avx_epu64(b, digits[i + j], power[j - 1]);
        a = _mm256_madd52lo_avx_epu64(a, acc & low, power[7]);
        b = _mm256_madd52lo_avx_epu64(b, _mm256_srli_epi64(acc, 32), power[8]);
        acc = a + b;
    }
    return acc;
}

void ossl_mlx_fold_ifma(const MLX_SIEVE_GROUP *groups, const uint32_t words[],
    int nwords, uint64_t sums[])
{
    __m256i digits[48];

    for (int i = 0; i < nwords; i++)
        digits[i] = _mm256_set1_epi64x(words[i]);
    for (int g = 0; g < MLX_SIEVE_CHUNK / 4; g++)
        _mm256_storeu_si256((__m256i *)(sums + 4 * g), fold_group(groups + g, digits, nwords));
    OPENSSL_cleanse(digits, sizeof(digits));
}

/* Compute the first index i for which origin + 2*i is divisible by p. */
static inline __m256i first_strikes(const MLX_SIEVE_GROUP *group, __m256i acc)
{
    const __m256i zero = _mm256_setzero_si256();
    __m256i p = _mm256_cvtepu32_epi64(_mm_loadu_si128((const __m128i *)group->prime));
    __m256i radix = _mm256_cvtepu32_epi64(_mm_loadu_si128((const __m128i *)group->powers[0]));
    __m256i inv = _mm256_srli_epi64(_mm256_loadu_si256((const __m256i *)group->reciprocal), 12);
    __m256i t, q, r, distance, index;

    /* Fold once more to get t < 2^45. With inv = floor(2^52/p), the
     * approximate quotient leaves 0 <= r < 2*p, including exact multiples. */
    t = _mm256_madd52lo_avx_epu64(acc & _mm256_set1_epi64x(UINT32_MAX),
        _mm256_srli_epi64(acc, 32), radix);
    q = _mm256_madd52hi_avx_epu64(zero, t, inv);
    r = t - _mm256_madd52lo_avx_epu64(zero, q, p);

    /* 2*p-r is congruent to -origin. Make it even, halve, and reduce
     * once. All indices and divisors fit in the low 32 bits of each lane. */
    distance = p + p - r;
    distance += p & (zero - (distance & _mm256_set1_epi64x(1)));
    index = _mm256_srli_epi64(distance, 1);
    return _mm256_min_epu32(index, index - p);
}

void ossl_mlx_sieve_ifma(const MLX_SIEVE_GROUP *groups, size_t ngroups,
    const uint32_t words[], int nwords, unsigned char excluded[], int dense_marks)
{
    const __m256i limit = _mm256_set1_epi64x(MLX_PRIME_WINDOW);
    __m256i digits[48];
    uint64_t index[4];
    size_t g = 0;

    for (int i = 0; i < nwords; i++)
        digits[i] = _mm256_set1_epi64x(words[i]);
    if (dense_marks) {
        MLX_DENSE_GROUP dense[MLX_DENSE_GROUPS];
        __m256i next[MLX_DENSE_GROUPS];

        for (; g < MLX_DENSE_GROUPS; g++) {
            mlx_dense_group_init(dense + g, groups[g].prime);
            next[g] = first_strikes(groups + g, fold_group(groups + g, digits, nwords));
        }
        for (int t = 0; t < MLX_MARK_TILES; t++)
            mlx_store_tile(excluded + 64 * t, mlx_next_dense_tile(dense, next));
        OPENSSL_cleanse(next, sizeof(next));
    }
    for (; g < ngroups; g++) {
        __m256i first = first_strikes(groups + g, fold_group(groups + g, digits, nwords));
        __m256i hit = _mm256_cmpgt_epi64(limit, first);
        unsigned int mask = _mm256_movemask_pd(_mm256_castsi256_pd(hit));

        if (mask == 0)
            continue;
        _mm256_storeu_si256((__m256i *)index, first);
        do {
            int lane = __builtin_ctz(mask);

            for (unsigned int i = (unsigned int)index[lane]; i < MLX_PRIME_WINDOW;
                 i += groups[g].prime[lane])
                excluded[i] = 1;
            mask &= mask - 1;
        } while (mask != 0);
    }
    OPENSSL_cleanse(index, sizeof(index));
    OPENSSL_cleanse(digits, sizeof(digits));
}

#define MAX_LIMBS MLX_RADIX52_LIMBS
#include "crypto/mlx_mont.h"

static inline void euler2_x4(const uint64_t words[4][MAX_LIMBS],
    unsigned char passed[4], uint64_t mont[4][MAX_LIMBS], int bits, int limbs)
{
    uint64_t flags[4];
    SCRATCH scratch;
    NUMBER n, one = { 0 }, x, minus_one;
    VEC inv = splat(1), diff = splat(0), negative;

    for (int i = 0; i < limbs; i++)
        n[i] = _mm256_set_epi64x(words[3][i], words[2][i], words[1][i], words[0][i]);

    /* Lift 2^bits-n into the Montgomery domain using the spare radix bits. */
    one[limbs - 1] = splat(UINT64_C(1) << (bits % WIDTH));
    subtract(one, one, n, limbs);
    for (int i = bits; i < limbs * WIDTH; i++)
        double_if(one, n, splat(1), limbs, &scratch);
    for (int i = 0; i < 6; i++) {
        VEC prod = _mm256_madd52lo_avx_epu64(splat(0), inv, n[0]);
        inv = _mm256_madd52lo_avx_epu64(splat(0), inv, splat(2) - prod);
    }
    for (int i = 0; i < limbs; i++)
        x[i] = one[i];
    double_if(x, n, splat(1), limbs, &scratch);
    for (int i = bits - 2; i >= 1; i--) {
        VEC bit = _mm256_srlv_epi64(n[i / WIDTH], splat(i % WIDTH)) & splat(1);
        square_and_double(x, n, splat(0) - inv, bit, limbs, &scratch);
    }
    /*
     * R = 2^(52*limbs) > 2^16*n. If x < 3*n, REDC(x^2) is less
     * than n + 9*n^2/R. Even doubling that stays below 3*n.
     * Two conditional subtractions give the canonical residue.
     */
    reduce_once(x, n, limbs, &scratch);
    reduce_once(x, n, limbs, &scratch);
    if (mont != NULL) {
        uint64_t column[4];

        for (int i = 0; i < limbs; i++) {
            _mm256_storeu_si256((VEC *)column, x[i]);
            for (int lane = 0; lane < 4; lane++)
                mont[lane][i] = column[lane];
        }
        OPENSSL_cleanse(column, sizeof(column));
    }
    subtract(minus_one, n, one, limbs);
    negative = splat(0) - ((_mm256_srli_epi64(n[0], 1)
                               ^ _mm256_srli_epi64(n[0], 2)) & splat(1));
    for (int i = 0; i < limbs; i++)
        diff |= x[i] ^ ((minus_one[i] & negative) | (one[i] & ~negative));
    _mm256_storeu_si256((VEC *)flags, diff);
    for (int lane = 0; lane < 4; lane++)
        passed[lane] = flags[lane] == 0;
    OPENSSL_cleanse(n, sizeof(n));
    OPENSSL_cleanse(one, sizeof(one));
    OPENSSL_cleanse(x, sizeof(x));
    OPENSSL_cleanse(minus_one, sizeof(minus_one));
    OPENSSL_cleanse(&scratch, sizeof(scratch));
}

void ossl_mlx_euler2_x4(const uint64_t words[4][MAX_LIMBS],
    unsigned char passed[4], uint64_t mont[4][MAX_LIMBS], int bits)
{
    if (bits == 1024)
        euler2_x4(words, passed, mont, 1024, 20);
    else
        euler2_x4(words, passed, mont, 1536, 30);
}

# ifdef __clang__
#  pragma clang attribute pop
# else
#  pragma GCC pop_options
# endif
#else

void ossl_mlx_sieve_ifma(const MLX_SIEVE_GROUP *groups, size_t ngroups,
    const uint32_t words[], int nwords, unsigned char excluded[], int dense_marks)
{
}

void ossl_mlx_fold_ifma(const MLX_SIEVE_GROUP *groups, const uint32_t words[],
    int nwords, uint64_t sums[])
{
}

void ossl_mlx_euler2_x4(const uint64_t words[4][MLX_RADIX52_LIMBS],
    unsigned char passed[4], uint64_t mont[4][MLX_RADIX52_LIMBS], int bits)
{
    /* The caller selects scalar primality testing on these targets. */
}
#endif
