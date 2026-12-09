/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Licensed under the Apache License 2.0, available in LICENSE.
 */
#include "mlx_prime.h"

#if defined(MLX_BRAID_ASM) && OSSL_MLX_HAS_IFMA
# include <immintrin.h>
# include <openssl/crypto.h>
# include "mlx_braid_local.h"
# ifdef __clang__
#  pragma clang attribute push(__attribute__((target("avx2,avxifma"))), apply_to = function)
# else
#  pragma GCC push_options
#  pragma GCC target("avx2,avxifma")
# endif
# define MAX_LIMBS 20
# include "crypto/mlx_mont.h"
# include "../../../crypto/bn/mlx_power4.h"

typedef void (*mr_step_fn)(const STEP_PLAN *);
void ossl_mlx_mr_base_solo(const STEP_PLAN *p);
void ossl_mlx_mr_base_euler(const STEP_PLAN *p);
void ossl_mlx_mr_fast_solo(const STEP_PLAN *p);
void ossl_mlx_mr_fast_euler(const STEP_PLAN *p);

typedef struct {
    MODEXP mont;
    STEP_PLAN plan;
    SCALAR side;
    mr_step_fn solo, euler;
    int remaining;
} BRAIDED_MR;

_Static_assert(offsetof(MODEXP, n) == 0 && offsetof(MODEXP, acc) == 1280
        && offsetof(MODEXP, scratch) + offsetof(SCRATCH, product) == 14720
        && offsetof(MODEXP, n0) == 16000, "MR assembly offsets");

static inline void square(NUMBER a, MODEXP *m)
{
    BRAIDED_MR *b = (BRAIDED_MR *)m;

    if (b->remaining > 0) {
        int bit = b->remaining--;

        b->plan.scalar_mask[0] = 0 - ((b->side.n[bit / 64] >> (bit % 64)) & 1);
        b->euler(&b->plan);
    } else {
        b->solo(&b->plan);
    }
}

static int run(const MLX_LANE base[4], const MLX_LANE exp[4], const MLX_LANE mod[4],
    const int twos[4], const MLX_PRIME1024 side, mr_step_fn solo, mr_step_fn euler)
{
    BRAIDED_MR b;
    WORDS1024 target;
    int mask;

    b.plan.v[0] = &b.mont;
    b.solo = solo;
    b.euler = euler;
    b.remaining = 0;
    if (side != NULL) {
        memcpy(b.side.n, side, sizeof(b.side.n));
        b.side.n0 = inverse(side[0]);
        prepare(b.side.x, target, side, 0);
        b.plan.s[0] = &b.side;
        b.remaining = STEPS;
    }
    mask = miller_rabin4(&b.mont, base, exp, mod, twos);
    if (side != NULL) {
        /* Even an exponent with no strong-test tail executes 1,024 squares. */
        mask |= (CRYPTO_memcmp(b.side.x, target, sizeof(target)) == 0) << 4;
        OPENSSL_cleanse(&b.side, sizeof(b.side));
        OPENSSL_cleanse(target, sizeof(target));
        OPENSSL_cleanse(&b.plan, sizeof(b.plan));
    }
    return mask;
}

int ossl_mlx_mr_base(const MLX_LANE base[4], const MLX_LANE exp[4],
    const MLX_LANE mod[4], const int twos[4], const MLX_PRIME1024 side)
{
    return run(base, exp, mod, twos, side, ossl_mlx_mr_base_solo, ossl_mlx_mr_base_euler);
}

int ossl_mlx_mr_tiled(const MLX_LANE base[4], const MLX_LANE exp[4],
    const MLX_LANE mod[4], const int twos[4], const MLX_PRIME1024 side)
{
    return run(base, exp, mod, twos, side, ossl_mlx_mr_fast_solo, ossl_mlx_mr_fast_euler);
}
# ifdef __clang__
#  pragma clang attribute pop
# else
#  pragma GCC pop_options
# endif
#endif
