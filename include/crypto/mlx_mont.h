/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/* Included under the AVX-IFMA target pragma with MAX_LIMBS set by the caller. */
#define WIDTH 52
#define MASK ((UINT64_C(1) << WIDTH) - 1)
typedef __m256i VEC;
typedef VEC NUMBER[MAX_LIMBS];

typedef struct {
    NUMBER reduced;
    NUMBER twice;
    VEC product[2 * MAX_LIMBS];
} SCRATCH;

static inline VEC splat(uint64_t x)
{
    return _mm256_set1_epi64x(x);
}

static inline VEC subtract(NUMBER out, const NUMBER a, const NUMBER b, int limbs)
{
    VEC borrow = splat(0);

    for (int i = 0; i < limbs; i++) {
        VEC delta = a[i] - b[i] - borrow;

        borrow = _mm256_srli_epi64(delta, 63);
        out[i] = delta & splat(MASK);
    }
    return borrow;
}

/* Conditionally subtract n from a normalized radix-52 value. */
static inline void reduce_once(NUMBER x, const NUMBER n, int limbs, SCRATCH *s)
{
    VEC *reduced = s->reduced;
    VEC keep = splat(0) - subtract(reduced, x, n, limbs);

    for (int i = 0; i < limbs; i++)
        x[i] = (x[i] & keep) | (reduced[i] & ~keep);
}

static inline void double_if(NUMBER x, const NUMBER n, VEC bit, int limbs, SCRATCH *s)
{
    VEC *twice = s->twice;
    VEC carry = splat(0);
    VEC take = splat(0) - bit;

    for (int i = 0; i < limbs; i++) {
        VEC next = x[i] + x[i] + carry;

        carry = _mm256_srli_epi64(next, WIDTH);
        twice[i] = next & splat(MASK);
    }
    reduce_once(twice, n, limbs, s);
    for (int i = 0; i < limbs; i++)
        x[i] = (twice[i] & take) | (x[i] & ~take);
}

static inline void add_product(VEC *lo, VEC a, VEC b)
{
    lo[0] = _mm256_madd52lo_avx_epu64(lo[0], a, b);
    lo[1] = _mm256_madd52hi_avx_epu64(lo[1], a, b);
}

/* q*n[0] supplies exactly the low digit needed to round column[0] up to
 * a multiple of 2^52. Its carry can be computed independently of q. */
static inline VEC cancel_column(VEC *column, const NUMBER n, VEC n0, int limbs)
{
    VEC q = _mm256_madd52lo_avx_epu64(splat(0), column[0], n0);
    VEC carry = _mm256_srli_epi64(column[0] + splat(MASK), WIDTH);

    column[1] = _mm256_madd52hi_avx_epu64(column[1] + carry, q, n[0]);
    for (int j = 1; j < limbs; j++)
        add_product(column + j, q, n[j]);
    return q;
}

/* Stream four rows through a column at a time. The first four columns
 * may already contain the corner terms from Montgomery reduction. */
static inline void add_four_rows(VEC *t, const VEC first[4], const VEC rows[4],
    const VEC *digits, int count)
{
    VEC a = first[0], b = first[1], c = first[2], d = first[3];
    VEC q0 = rows[0], q1 = rows[1], q2 = rows[2], q3 = rows[3];

    for (int j = 0; j < count; j++) {
        VEC digit = digits[j], e = t[j + 4];

        t[j] = _mm256_madd52lo_avx_epu64(a, q0, digit);
        a = _mm256_madd52hi_avx_epu64(b, q0, digit);
        a = _mm256_madd52lo_avx_epu64(a, q1, digit);
        b = _mm256_madd52hi_avx_epu64(c, q1, digit);
        b = _mm256_madd52lo_avx_epu64(b, q2, digit);
        c = _mm256_madd52hi_avx_epu64(d, q2, digit);
        c = _mm256_madd52lo_avx_epu64(c, q3, digit);
        d = _mm256_madd52hi_avx_epu64(e, q3, digit);
    }
    t[count] = a;
    t[count + 1] = b;
    t[count + 2] = c;
    t[count + 3] = d;
}

static inline void reduce_four(VEC *t, const NUMBER n, VEC n0, int limbs)
{
    VEC corner[8], q[4];

    for (int i = 0; i < 8; i++)
        corner[i] = t[i];
    for (int i = 0; i < 4; i++)
        q[i] = cancel_column(corner + i, n, n0, 4);
    add_four_rows(t + 4, corner + 4, q, n + 4, limbs - 4);
}

/* Later rows start above these two columns. Double their off-diagonal
 * terms and complete them with the diagonal square. */
static inline void finish_diagonal(VEC t[2], VEC digit)
{
    t[0] += t[0];
    t[1] += t[1];
    add_product(t, digit, digit);
}

static inline void square_and_double(NUMBER x, const NUMBER n, VEC n0,
    VEC bit, int limbs, SCRATCH *s)
{
    VEC *t = s->product;
    VEC carry = splat(0);

    memset(t, 0, 2 * limbs * sizeof(*t));
#ifdef OSSL_MLX_BENCH_FULL_SQUARE
    /* Benchmark control: the full multiplication grid with identical REDC. */
    for (int i = 0; i < limbs; i++)
        for (int j = 0; j < limbs; j++)
            add_product(&t[i + j], x[i], x[j]);
#else
    /* Each cross-product occurs twice. Sum it once, then double the columns.
     * Including reduction, each column collects fewer than 4*limbs 52-bit
     * terms before carry propagation. */
    int row = 0;

    for (; row + 4 <= limbs; row += 4) {
        VEC *t_row = &t[2 * row];

        for (int i = 0; i < 4; i++)
            for (int j = i + 1; j < 4; j++)
                add_product(t_row + i + j, x[row + i], x[row + j]);
        add_four_rows(t_row + 4, t_row + 4, x + row, x + row + 4, limbs - row - 4);
        for (int i = 0; i < 4; i++)
            finish_diagonal(t_row + 2 * i, x[row + i]);
    }
    for (; row < limbs; row++) {
        for (int j = row + 1; j < limbs; j++)
            add_product(&t[row + j], x[row], x[j]);
        finish_diagonal(&t[2 * row], x[row]);
    }
#endif

    int i = 0;

    for (; i + 4 <= limbs; i += 4)
        reduce_four(t + i, n, n0, limbs);
    for (; i < limbs; i++)
        cancel_column(t + i, n, n0, limbs);
    for (int i = 0; i < limbs; i++) {
        VEC column = t[limbs + i];
        VEC word = column + (column & (splat(0) - bit)) + carry;

        x[i] = word & splat(MASK);
        carry = _mm256_srli_epi64(word, WIDTH);
    }
}
