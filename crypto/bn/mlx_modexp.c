/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "crypto/bn.h"
#include "internal/cryptlib.h"
#include "crypto/mlx_modexp.h"
#include <openssl/bn.h>

/* Thirteen little-endian bytes encode two radix-52 digits. */
static void bytes_to_lane(MLX_LANE out, const unsigned char buf[130])
{
    for (int i = 0; i < 20; i++) {
        unsigned int bit = i * 52;
        uint64_t v = 0;

        for (int j = 0; j < 7; j++)
            v |= (uint64_t)buf[bit / 8 + j] << (8 * j);
        out[i] = (v >> (bit % 8)) & ((UINT64_C(1) << 52) - 1);
    }
}

int ossl_mlx_bn_to_lane(MLX_LANE out, const BIGNUM *bn)
{
    unsigned char buf[130] = { 0 };
    int ok = BN_bn2lebinpad(bn, buf, 128) == 128;

    bytes_to_lane(out, buf);
    OPENSSL_cleanse(buf, sizeof(buf));
    return ok;
}

int ossl_mlx_fixed_bn_to_lane(MLX_LANE out, const BIGNUM *bn)
{
    unsigned char buf[130] = { 0 };
    const BN_ULONG *words = bn_get_words(bn);

    if (bn_get_top(bn) != 128 / BN_BYTES)
        return 0;
    for (size_t i = 0; i < 128; i++)
        buf[i] = (unsigned char)(words[i / BN_BYTES] >> (8 * (i % BN_BYTES)));
    bytes_to_lane(out, buf);
    OPENSSL_cleanse(buf, sizeof(buf));
    return 1;
}

static int lane_to_bn(BIGNUM *bn, const MLX_LANE in, int fixed)
{
    unsigned char buf[128];
    int ok;

    for (unsigned int i = 0; i < sizeof(buf); i++) {
        unsigned int limb = (i * 8) / 52, shift = (i * 8) % 52;
        uint64_t v = in[limb] >> shift;

        if (shift == 48)
            v |= in[limb + 1] << 4;
        buf[sizeof(buf) - 1 - i] = (unsigned char)v;
    }
    ok = fixed ? ossl_bn_import_fixed(bn, buf, sizeof(buf))
               : BN_bin2bn(buf, sizeof(buf), bn) != NULL;
    OPENSSL_cleanse(buf, sizeof(buf));
    return ok;
}

int ossl_mlx_lane_to_bn(BIGNUM *bn, const MLX_LANE in)
{
    return lane_to_bn(bn, in, 0);
}

int ossl_mlx_lane_to_fixed_bn(BIGNUM *bn, const MLX_LANE in)
{
    return lane_to_bn(bn, in, 1);
}

int ossl_mlx_ifma_capable(void)
{
#if defined(OSSL_MLX_MSAN_IFMA)
    return __builtin_cpu_supports("avxifma");
#elif OSSL_MLX_HAS_IFMA
    return (OPENSSL_ia32cap_P[2] & (1U << 5)) != 0
        && (OPENSSL_ia32cap_P[5] & (1U << 23)) != 0;
#else
    return 0;
#endif
}

#if OSSL_MLX_HAS_IFMA
# include <immintrin.h>
# ifdef __clang__
#  pragma clang attribute push(__attribute__((target("avx2,avxifma"))), apply_to = function)
# else
#  pragma GCC push_options
#  pragma GCC target("avx2,avxifma")
# endif
# define MAX_LIMBS 20
# include "crypto/mlx_mont.h"

# include "mlx_power4.h"

static inline void square(NUMBER a, MODEXP *m)
{
    square_and_double(a, m->n, m->n0, splat(0), 20, &m->scratch);
}

static int default_mr4(const MLX_LANE base[4], const MLX_LANE exp[4],
    const MLX_LANE mod[4], const int twos[4])
{
    MODEXP m;

    return miller_rabin4(&m, base, exp, mod, twos);
}

static void modexp4(MLX_LANE out[4], const MLX_LANE base[4],
    const MLX_LANE exp[4], const MLX_LANE mod[4])
{
    MODEXP m;

    power4(&m, base, exp, mod);
    memset(m.win, 0, sizeof(NUMBER));
    m.win[0] = splat(1);
    multiply(m.acc, m.acc, m.win, &m);
    reduce_once(m.acc, m.n, 20, &m.scratch);
    for (int j = 0; j < 20; j++) {
        uint64_t words[4];

        _mm256_storeu_si256((VEC *)words, m.acc[j]);
        for (int k = 0; k < 4; k++)
            out[k][j] = words[k];
        OPENSSL_cleanse(words, sizeof(words));
    }
    OPENSSL_cleanse(&m, sizeof(m));
}
# ifdef __clang__
#  pragma clang attribute pop
# else
#  pragma GCC pop_options
# endif
#endif

int ossl_mlx_ifma_modexp4_1024_ct(MLX_LANE out[4], const MLX_LANE base[4],
    const MLX_LANE exp[4], const MLX_LANE mod[4])
{
#if OSSL_MLX_HAS_IFMA
    if (ossl_mlx_ifma_capable()) {
        modexp4(out, base, exp, mod);
        return 1;
    }
#endif
    return 0;
}

/* Called only after the runtime capability check in prime generation. */
int ossl_mlx_ifma_mr4(const MLX_LANE base[4], const MLX_LANE exp[4],
    const MLX_LANE mod[4], const int twos[4])
{
#if OSSL_MLX_HAS_IFMA
    return default_mr4(base, exp, mod, twos);
#else
    return 0;
#endif
}
