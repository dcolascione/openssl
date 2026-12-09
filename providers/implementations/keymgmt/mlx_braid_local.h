/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Licensed under the Apache License 2.0, available in LICENSE.
 */
#ifndef OSSL_MLX_BRAID_LOCAL_H
# define OSSL_MLX_BRAID_LOCAL_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define MASK52 ((UINT64_C(1) << 52) - 1)
enum { WORDS = 16, DIGITS = 20, STEPS = 1022 };
typedef uint64_t WORDS1024[WORDS];
typedef struct {
    _Alignas(64) uint64_t x[DIGITS][4];
    _Alignas(64) uint64_t n[DIGITS][4];
    _Alignas(64) uint64_t n0[4];
    _Alignas(64) uint64_t product[2 * DIGITS][4];
} VECTOR;
typedef struct {
    _Alignas(64) WORDS1024 x;
    WORDS1024 n;
    uint64_t n0, product[33], rowcarry[16];
} SCALAR;
typedef struct {
    void *v[2]; /* The vector body addresses a VECTOR or a MODEXP. */
    SCALAR *s[5];
    uint64_t scalar_mask[5], vector_mask[2][4];
} STEP_PLAN;

_Static_assert(offsetof(VECTOR, n) == 640 && offsetof(VECTOR, n0) == 1280
        && offsetof(VECTOR, product) == 1344, "vector layout");
_Static_assert(offsetof(SCALAR, n) == 128 && offsetof(SCALAR, n0) == 256
        && offsetof(SCALAR, product) == 264 && offsetof(SCALAR, rowcarry) == 528
        && sizeof(SCALAR) == 704, "scalar layout and 64-byte array stride");
_Static_assert(offsetof(STEP_PLAN, s) == 16 && offsetof(STEP_PLAN, scalar_mask) == 56
        && offsetof(STEP_PLAN, vector_mask) == 96, "step layout");
static inline uint64_t scalar_subtract(WORDS1024 out, const WORDS1024 a, const WORDS1024 b)
{
    uint64_t borrow = 0;
    for (int i = 0; i < WORDS; i++) {
        __uint128_t w = (__uint128_t)a[i] - b[i] - borrow;
        out[i] = (uint64_t)w;
        borrow = w >> 127;
    }
    return borrow;
}

static inline void dbl(WORDS1024 x, const WORDS1024 n)
{
    WORDS1024 reduced;
    uint64_t carry = 0;
    for (int i = 0; i < WORDS; i++) {
        uint64_t w = x[i];
        x[i] = (w << 1) | carry;
        carry = w >> 63;
    }
    if (scalar_subtract(reduced, x, n) <= carry)
        memcpy(x, reduced, sizeof(reduced));
}

static inline uint64_t digit(const WORDS1024 x, int j)
{
    unsigned int word = 52 * j / 64, bit = 52 * j % 64;
    uint64_t value = x[word] >> bit;
    if (bit && word + 1 < WORDS)
        value |= x[word + 1] << (64 - bit);
    return value & MASK52;
}

static inline void unpack(WORDS1024 out, const uint64_t digits[DIGITS])
{
    memset(out, 0, sizeof(WORDS1024));
    for (int j = 0; j < DIGITS; j++) {
        unsigned int word = 52 * j / 64, bit = 52 * j % 64;
        out[word] |= digits[j] << bit;
        if (bit && word + 1 < WORDS)
            out[word + 1] |= digits[j] >> (64 - bit);
    }
}

static inline uint64_t inverse(uint64_t n)
{
    uint64_t inv = 1;
    for (int i = 0; i < 6; i++)
        inv *= 2 - inv * n;
    return 0 - inv;
}

/* R >= 2^1024 and n > 2^1023. Starting at 2^1024-n gives 1 in the
 * scalar Montgomery domain. Sixteen doubles reach the vector domain. */
static inline void prepare(WORDS1024 x, WORDS1024 target, const WORDS1024 n, int extra)
{
    for (int i = 0; i < WORDS; i++)
        x[i] = ~n[i];
    x[0]++;
    for (int i = 0; i < extra; i++)
        dbl(x, n);
    if (((n[0] >> 1) ^ (n[0] >> 2)) & 1)
        scalar_subtract(target, n, x);
    else
        memcpy(target, x, sizeof(WORDS1024));
    dbl(x, n);
}

static inline void vector_result(WORDS1024 out, const VECTOR *v, int lane)
{
    uint64_t d[DIGITS], tmp[DIGITS];
    for (int j = 0; j < DIGITS; j++)
        d[j] = v->x[j][lane];
    for (int rep = 0; rep < 2; rep++) {
        uint64_t borrow = 0;
        for (int j = 0; j < DIGITS; j++) {
            uint64_t w = d[j] - v->n[j][lane] - borrow;
            borrow = w >> 63;
            tmp[j] = w & MASK52;
        }
        if (!borrow)
            memcpy(d, tmp, sizeof(d));
    }
    unpack(out, d);
}

#endif