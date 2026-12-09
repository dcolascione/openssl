/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_PROV_MLX_SIEVE_TILES_H
# define OSSL_PROV_MLX_SIEVE_TILES_H

# include <immintrin.h>
# include "mlx_prime.h"

# define MLX_DENSE_GROUPS 4
# define MLX_MARK_TILES (MLX_PRIME_WINDOW / 64)

/* Four divisors contribute independent 64-bit hit patterns to each tile. */
typedef struct {
    __m256i pattern, step, prime;
} MLX_DENSE_GROUP;

static inline void mlx_dense_group_init(MLX_DENSE_GROUP *group, const uint32_t primes[4])
{
    uint64_t pattern[4] = { 0 }, step[4];

    for (int j = 0; j < 4; j++) {
        for (unsigned int i = 0; i < 64; i += primes[j])
            pattern[j] |= UINT64_C(1) << i;
        step[j] = 64 % primes[j];
    }
    group->pattern = _mm256_loadu_si256((const __m256i *)pattern);
    group->step = _mm256_loadu_si256((const __m256i *)step);
    group->prime = _mm256_cvtepu32_epi64(_mm_loadu_si128((const __m128i *)primes));
}

static inline __m256i mlx_next_dense_tile(const MLX_DENSE_GROUP groups[MLX_DENSE_GROUPS],
    __m256i next[MLX_DENSE_GROUPS])
{
    __m256i marks = _mm256_setzero_si256();

    for (int g = 0; g < MLX_DENSE_GROUPS; g++) {
        marks |= _mm256_sllv_epi64(groups[g].pattern, next[g]);
        next[g] -= groups[g].step;
        next[g] += _mm256_cmpgt_epi64(_mm256_setzero_si256(), next[g]) & groups[g].prime;
    }
    return marks;
}

/* Merge four divisor lanes and expand their 64 bits to 64 one-byte flags. */
static inline void mlx_store_tile(unsigned char out[64], __m256i marks)
{
    const __m256i bytes = _mm256_set_epi64x(INT64_C(0x0303030303030303),
        INT64_C(0x0202020202020202), INT64_C(0x0101010101010101), 0);
    const __m256i bits = _mm256_set1_epi64x(UINT64_C(0x8040201008040201));
    const __m256i ones = _mm256_set1_epi8(1);
    __m256i x = marks | _mm256_permute4x64_epi64(marks, 0x4e);
    __m256i lo, hi;

    x |= _mm256_shuffle_epi32(x, 0x4e);
    lo = _mm256_shuffle_epi8(x, bytes);
    hi = _mm256_shuffle_epi8(x, _mm256_add_epi8(bytes, _mm256_set1_epi8(4)));
    _mm256_storeu_si256((__m256i *)out, _mm256_min_epu8(lo & bits, ones));
    _mm256_storeu_si256((__m256i *)(out + 32), _mm256_min_epu8(hi & bits, ones));
}

#endif
