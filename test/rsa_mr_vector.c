/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Licensed under the Apache License 2.0, available in LICENSE.
 */
#include <stddef.h>
#include <string.h>
#include <openssl/crypto.h>
#include "rsa_mr_bench.h"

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
# include "../crypto/bn/mlx_power4.h"

_Static_assert(offsetof(MODEXP, n) == 0 && offsetof(MODEXP, acc) == 1280
        && offsetof(MODEXP, scratch) + offsetof(SCRATCH, product) == 14720
        && offsetof(MODEXP, n0) == 16000, "perlasm MR layout");

/* The replay runs on one pinned thread. */
static rsa_mr_square_fn run_square;
static void *square_arg;

static inline void square(NUMBER a, MODEXP *m)
{
    if (run_square != NULL)
        run_square(square_arg, m);
    else
        multiply(a, a, a, m);
}

int rsa_mr_variant(const MLX_LANE base[4], const MLX_LANE exp[4],
    const MLX_LANE mod[4], const int twos[4], rsa_mr_square_fn fn, void *arg,
    MLX_LANE residues[4])
{
    MODEXP m;

    run_square = fn;
    square_arg = arg;
    if (residues == NULL)
        return miller_rabin4(&m, base, exp, mod, twos);
    power4(&m, base, exp, mod);
    reduce_once(m.acc, m.n, 20, &m.scratch);
    for (int i = 0; i < 20; i++)
        for (int j = 0; j < 4; j++)
            residues[j][i] = (uint64_t)m.acc[i][j];
    OPENSSL_cleanse(&m, sizeof(m));
    return 0;
}
# ifdef __clang__
#  pragma clang attribute pop
# else
#  pragma GCC pop_options
# endif
#else
int rsa_mr_variant(const MLX_LANE base[4], const MLX_LANE exp[4],
    const MLX_LANE mod[4], const int twos[4], rsa_mr_square_fn fn, void *arg,
    MLX_LANE residues[4])
{
    return -1;
}
#endif
