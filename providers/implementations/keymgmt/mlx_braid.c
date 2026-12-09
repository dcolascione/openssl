/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Licensed under the Apache License 2.0, available in LICENSE.
 */
#include "mlx_prime.h"
#if defined(MLX_BRAID_ASM) && OSSL_MLX_HAS_IFMA
# include <cpuid.h>
# include "internal/cryptlib.h"
# include "mlx_braid_local.h"

void ossl_mlx_braid_step_base(const STEP_PLAN *);
void ossl_mlx_braid_step_tiled(const STEP_PLAN *);

static unsigned int screen(const MLX_PRIME1024 n[5], void (*step)(const STEP_PLAN *))
{
    VECTOR v;
    SCALAR s;
    STEP_PLAN plan;
    WORDS1024 first, target[5];
    unsigned int passed = 0;

    for (int i = 0; i < 4; i++) {
        prepare(first, target[i], n[i], 16);
        for (int j = 0; j < DIGITS; j++) {
            v.x[j][i] = digit(first, j);
            v.n[j][i] = digit(n[i], j);
        }
        v.n0[i] = inverse(n[i][0]) & MASK52;
    }
    memcpy(s.n, n[4], sizeof(s.n));
    s.n0 = inverse(s.n[0]);
    prepare(s.x, target[4], s.n, 0);
    plan.v[0] = &v;
    plan.s[0] = &s;
    /* Bit 1023 initializes the residue to two. Bits 1022..1 complete
     * the Euler exponent (n-1)/2 for each independent odd modulus. */
    for (int bit = STEPS; bit >= 1; bit--) {
        for (int i = 0; i < 4; i++)
            plan.vector_mask[0][i] = 0 - ((n[i][bit / 64] >> (bit % 64)) & 1);
        plan.scalar_mask[0] = 0 - ((n[4][bit / 64] >> (bit % 64)) & 1);
        step(&plan);
    }
    for (int i = 0; i < 4; i++) {
        vector_result(first, &v, i);
        if (CRYPTO_memcmp(first, target[i], sizeof(first)) == 0)
            passed |= 1U << i;
    }
    if (CRYPTO_memcmp(s.x, target[4], sizeof(s.x)) == 0)
        passed |= 1U << 4;
    OPENSSL_cleanse(&v, sizeof(v));
    OPENSSL_cleanse(&s, sizeof(s));
    OPENSSL_cleanse(&plan, sizeof(plan));
    OPENSSL_cleanse(first, sizeof(first));
    OPENSSL_cleanse(target, sizeof(target));
    return passed;
}

static unsigned int base(const MLX_PRIME1024 n[5])
{
    return screen(n, ossl_mlx_braid_step_base);
}

static unsigned int tiled(const MLX_PRIME1024 n[5])
{
    return screen(n, ossl_mlx_braid_step_tiled);
}
#endif

const MLX_BRAID *ossl_mlx_prime_braid(void)
{
#if defined(MLX_BRAID_ASM) && OSSL_MLX_HAS_IFMA
    static const MLX_BRAID p_core = { tiled, ossl_mlx_mr_tiled, 0 };
    static const MLX_BRAID e_core = { base, ossl_mlx_mr_base, 1 };
    unsigned int a, b, c, d;
    const unsigned int required = (1U << 8) | (1U << 19); /* BMI2 and ADX */

    /* Select on the executing core at each factor batch. Migration changes
     * the preferred schedule, while both kernels implement the same screen. */
    if (ossl_mlx_ifma_capable() && (OPENSSL_ia32cap_P[2] & required) == required
        && (OPENSSL_ia32cap_P[0] & (1U << 30))
        && __get_cpuid(1, &a, &b, &c, &d) && (a & 0x0fff0ff0) == 0x000b06d0
        && __get_cpuid_count(0x1a, 0, &a, &b, &c, &d)) {
        if ((a >> 24) == 0x40)
            return &p_core;
        if ((a >> 24) == 0x20)
            return &e_core;
    }
#endif
    return NULL;
}