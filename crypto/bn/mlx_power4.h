/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Licensed under the Apache License 2.0, available in LICENSE.
 */

/* Shared by the provider and the MR benchmark. The including translation
 * unit supplies the Montgomery square for this four-lane exponentiation. */
typedef struct {
    NUMBER n, exp, acc, win, one, table[16];
    SCRATCH scratch;
    VEC n0;
} MODEXP;

static void multiply(NUMBER out, const NUMBER a, const NUMBER b, MODEXP *m)
{
    VEC *t = m->scratch.product;
    VEC carry = splat(0);

    memset(t, 0, sizeof(m->scratch.product));
    for (int i = 0; i < 20; i += 4)
        add_four_rows(t + i, t + i, a + i, b, 20);
    for (int i = 0; i < 20; i += 4)
        reduce_four(t + i, m->n, m->n0, 20);
    for (int j = 0; j < 20; j++) {
        VEC x = t[20 + j] + carry;

        out[j] = x & splat(MASK);
        carry = _mm256_srli_epi64(x, WIDTH);
    }
}

static inline void square(NUMBER a, MODEXP *m);

static void transpose(NUMBER dst, const MLX_LANE src[4])
{
    for (int j = 0; j < 20; j++)
        dst[j] = _mm256_set_epi64x(src[3][j], src[2][j], src[1][j], src[0][j]);
}

static void power4(MODEXP *m, const MLX_LANE base[4], const MLX_LANE exp[4],
    const MLX_LANE mod[4])
{
    VEC inv = splat(1);

    transpose(m->n, mod);
    transpose(m->exp, exp);
    for (int i = 0; i < 6; i++) {
        VEC product = _mm256_madd52lo_avx_epu64(splat(0), inv, m->n[0]);
        inv = _mm256_madd52lo_avx_epu64(splat(0), inv, splat(2) - product);
    }
    m->n0 = splat(0) - inv;
    memset(m->one, 0, sizeof(m->one));
    m->one[19] = splat(UINT64_C(1) << 36);
    subtract(m->one, m->one, m->n, 20);
    for (int i = 0; i < 16; i++)
        double_if(m->one, m->n, splat(1), 20, &m->scratch);
    memcpy(m->table[0], m->one, sizeof(NUMBER));

    /* (2^65)^16 = R. Four Montgomery squares turn 2^65 R into R^2. */
    memcpy(m->acc, m->one, sizeof(NUMBER));
    for (int i = 0; i < 65; i++)
        double_if(m->acc, m->n, splat(1), 20, &m->scratch);
    for (int i = 0; i < 4; i++)
        square(m->acc, m);
    transpose(m->win, base);
    multiply(m->table[1], m->win, m->acc, m);
    for (int k = 2; k < 16; k++)
        multiply(m->table[k], m->table[k - 1], m->table[1], m);

    for (int w = 255; w >= 0; w--) {
        VEC idx = _mm256_srlv_epi64(m->exp[w / 13], splat(4 * (w % 13))) & splat(15);

        memset(m->win, 0, sizeof(NUMBER));
        for (int k = 0; k < 16; k++) {
            VEC mask = _mm256_cmpeq_epi64(idx, splat(k));

            for (int j = 0; j < 20; j++)
                m->win[j] |= m->table[k][j] & mask;
        }
        if (w == 255) {
            memcpy(m->acc, m->win, sizeof(NUMBER));
        } else {
            for (int i = 0; i < 4; i++)
                square(m->acc, m);
            multiply(m->acc, m->acc, m->win, m);
        }
    }
}

static VEC equal4(const NUMBER a, const NUMBER b)
{
    VEC diff = splat(0);

    for (int i = 0; i < 20; i++)
        diff |= a[i] ^ b[i];
    return _mm256_cmpeq_epi64(diff, splat(0));
}

static int miller_rabin4(MODEXP *m, const MLX_LANE base[4], const MLX_LANE exp[4],
    const MLX_LANE mod[4], const int twos[4])
{
    VEC pass, limits;
    int max_twos = twos[0];
    int ok;

    power4(m, base, exp, mod);
    subtract(m->win, m->n, m->one, 20);
    reduce_once(m->acc, m->n, 20, &m->scratch);
    pass = equal4(m->acc, m->one) | equal4(m->acc, m->win);
    limits = _mm256_set_epi64x(twos[3], twos[2], twos[1], twos[0]);
    for (int lane = 1; lane < 4; lane++)
        if (twos[lane] > max_twos)
            max_twos = twos[lane];
    for (int i = 1; i < max_twos; i++) {
        square(m->acc, m);
        reduce_once(m->acc, m->n, 20, &m->scratch);
        pass |= _mm256_cmpgt_epi64(limits, splat(i)) & equal4(m->acc, m->win);
    }
    ok = _mm256_movemask_pd(_mm256_castsi256_pd(pass));
    OPENSSL_cleanse(m, sizeof(*m));
    return ok;
}
