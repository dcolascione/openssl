/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "internal/cryptlib.h"
#include "crypto/mlx_modexp.h"
#include "prov/mlx_kem.h"

#if OSSL_MLX_HAS_IFMA
# include <immintrin.h>
# ifdef __clang__
#  pragma clang attribute push(__attribute__((target("avx2,avxifma"))), apply_to = function)
# else
#  pragma GCC push_options
#  pragma GCC target("avx2,avxifma")
# endif
# define MAX_LIMBS 60
# include "crypto/mlx_mont.h"

static void unpack(NUMBER out, const unsigned char wire[][MLX_RSA_BYTES], unsigned int count)
{
    unsigned char le[2][392] = { { 0 } };

    for (unsigned int lane = 0; lane < count; lane++)
        for (int i = 0; i < MLX_RSA_BYTES; i++)
            le[lane][i] = wire[lane][MLX_RSA_BYTES - 1 - i];
    for (int i = 0; i < MAX_LIMBS; i++) {
        uint64_t l, r;
        int bit = WIDTH * i;

        memcpy(&l, le[0] + bit / 8, sizeof(l));
        memcpy(&r, le[count - 1] + bit / 8, sizeof(r));
        out[i] = _mm256_set_epi64x(r, l, r, l);
        out[i] = _mm256_srlv_epi64(out[i], splat(bit % 8)) & splat(MASK);
    }
    OPENSSL_cleanse(le, sizeof(le));
}

static void pack(unsigned char *left, unsigned char *right, const NUMBER v,
    int first, unsigned int count)
{
    unsigned char le[2][390];
    unsigned char *wire[2] = { left, right };

    for (int i = 0; i < MAX_LIMBS; i += 2) {
        uint64_t lo[4], hi[4];

        _mm256_storeu_si256((VEC *)lo, v[i] | _mm256_slli_epi64(v[i + 1], 52));
        _mm256_storeu_si256((VEC *)hi, _mm256_srli_epi64(v[i + 1], 12));
        for (unsigned int lane = 0; lane < count; lane++) {
            unsigned char *p = le[lane] + 13 * (i / 2);

            memcpy(p, lo + first + lane, 8);
            memcpy(p + 8, hi + first + lane, 5);
        }
    }
    for (unsigned int lane = 0; lane < count; lane++)
        for (int i = 0; i < MLX_RSA_BYTES; i++)
            wire[lane][i] = le[lane][MLX_RSA_BYTES - 1 - i];
    OPENSSL_cleanse(le, sizeof(le));
}

static void redc(NUMBER out, const NUMBER n, VEC n0, SCRATCH *s)
{
    VEC *t = s->product, carry = splat(0);

    for (int i = 0; i < MAX_LIMBS; i += 4)
        reduce_four(t + i, n, n0, MAX_LIMBS);
    for (int i = 0; i < MAX_LIMBS; i++) {
        VEC v = t[MAX_LIMBS + i] + carry;

        out[i] = v & splat(MASK);
        carry = _mm256_srli_epi64(v, WIDTH);
    }
    reduce_once(out, n, MAX_LIMBS, s);
}

/* R = 2^3120. For a uniform residue x, z = x / 2^2080 is uniform as
 * well, since n is odd. Two REDCs give x^3 / R^2 = z^3. During the
 * first REDC the other two lanes recover z = (x * 2^1040) / R. */
static void scaled_cube(unsigned int count, const unsigned char mod[][MLX_RSA_BYTES],
    const unsigned char sample[][MLX_RSA_BYTES], unsigned char z[][MLX_RSA_BYTES],
    unsigned char *ct)
{
    NUMBER n, x, acc;
    SCRATCH s;
    VEC inv = splat(1), *t = s.product;

    unpack(n, mod, count);
    unpack(x, sample, count);
    for (int i = 0; i < 6; i++) {
        VEC nx = _mm256_madd52lo_avx_epu64(splat(0), n[0], inv);

        inv = _mm256_madd52lo_avx_epu64(splat(0), inv, splat(2) - nx);
    }
    inv = splat(0) - inv;
    memset(t, 0, sizeof(s.product));
    for (int i = 0; i < MAX_LIMBS; i++)
        for (int j = i + 1; j < MAX_LIMBS; j++)
            add_product(t + i + j, x[i], x[j]);
    for (int i = 0; i < 2 * MAX_LIMBS; i++)
        t[i] += t[i];
    for (int i = 0; i < MAX_LIMBS; i++)
        add_product(t + 2 * i, x[i], x[i]);
    for (int i = 0; i < 2 * MAX_LIMBS; i++) {
        VEC digit = (i >= 20 && i < 20 + MAX_LIMBS) ? x[i - 20] : splat(0);

        t[i] = _mm256_blend_epi32(t[i], digit, 0xf0);
    }
    redc(acc, n, inv, &s);
    pack(z[0], count == 2 ? z[1] : NULL, acc, 2, count);
    memset(t, 0, sizeof(s.product));
    for (int i = 0; i < MAX_LIMBS; i++)
        for (int j = 0; j < MAX_LIMBS; j++)
            add_product(t + i + j, acc[i], x[j]);
    redc(acc, n, inv, &s);
    pack(ct, ct + MLX_RSA_BYTES, acc, 0, count);
    OPENSSL_cleanse(&s, sizeof(s));
    OPENSSL_cleanse(x, sizeof(x));
    OPENSSL_cleanse(acc, sizeof(acc));
}
# ifdef __clang__
#  pragma clang attribute pop
# else
#  pragma GCC pop_options
# endif
#endif

int ossl_mlx_scaled_cube(unsigned int count, const unsigned char n[][MLX_RSA_BYTES],
    const unsigned char x[][MLX_RSA_BYTES], unsigned char z[][MLX_RSA_BYTES],
    unsigned char *ct)
{
#if OSSL_MLX_HAS_IFMA
    if ((count == 1 || count == 2) && ossl_mlx_ifma_capable()) {
        scaled_cube(count, n, x, z, ct);
        return 1;
    }
#endif
    return 0;
}
