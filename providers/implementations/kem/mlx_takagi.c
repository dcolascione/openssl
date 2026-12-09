/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/bn.h>
#include "crypto/bn.h"
#include "crypto/mlx_modexp.h"
#include "internal/constant_time.h"
#include "prov/mlx_kem.h"
#include "../keymgmt/mlx_pool.h"
#include "../keymgmt/mlx_record.h"
#include "internal/mlx_diagnostics.h"

#define FACTOR_BYTES (MLX_RSA_BYTES / 3)

typedef struct {
    const MLX_KEY *hybrid;
    MLX_TAKAGI_VIEW math;
    const unsigned char *wire;
    unsigned char safe[MLX_RSA_BYTES];
    unsigned int valid;
    int evp;
    BN_CTX *ctx;
    BIGNUM *unblind, *cp2, *cp, *cq, *a, *mq;
} TAKAGI_OP;

static int blind_snapshot(MLX_TAKAGI_KEY *k, BN_MONT_CTX *mont, BIGNUM *a,
    BIGNUM *ai, BN_CTX *ctx)
{
    int words = 3 * MLX_FACTOR_WORDS;
    BIGNUM cached_a = mlx_bn_view(k->blind_a, words);
    BIGNUM cached_ai = mlx_bn_view(k->blind_ai, words);

    if (k->blind_uses >= 32) {
        if (!ossl_mlx_blind_generate(a, ai, &mont->N, mont, ctx))
            return 0;
#ifdef OSSL_MLX_DIAGNOSTICS
        if (k->blind_uses == UINT_MAX)
            ossl_mlx_diag.setups++;
        else
            ossl_mlx_diag.refreshes++;
#endif
        memcpy(k->blind_a, a->d, sizeof(k->blind_a));
        memcpy(k->blind_ai, ai->d, sizeof(k->blind_ai));
        k->blind_uses = 1;
        return 1;
    }
    if (k->blind_uses != 0
        && (!ossl_mlx_mont_mul(&cached_a, &cached_a, &cached_a, mont, ctx)
            || !ossl_mlx_mont_mul(&cached_ai, &cached_ai, &cached_ai, mont, ctx))) {
        k->blind_uses = UINT_MAX;
        return 0;
    }
    k->blind_uses++;
    return BN_copy(a, &cached_a) != NULL && BN_copy(ai, &cached_ai) != NULL;
}

int mlx_takagi_blind(MLX_TAKAGI_KEY *k, BN_MONT_CTX *mont, BIGNUM *c, BIGNUM *snapshot,
    BN_CTX *ctx, int evp)
{
    BIGNUM *a = BN_CTX_get(ctx);
    void *idle = NULL;
    int ok;

    if (a == NULL)
        return 0;
#ifdef OSSL_MLX_DIAGNOSTICS
    if (ossl_mlx_diag.inspect_dummy)
        ossl_mlx_diag.dummy_seen += bn_get_top(c) == MLX_RSA_BYTES / BN_BYTES
            && ossl_bn_is_word_fixed_top(c, 2);
#endif
    if (k->blinding_lock != NULL) {
        if (!CRYPTO_THREAD_write_lock(k->blinding_lock))
            return 0;
        ok = blind_snapshot(k, mont, a, snapshot, ctx);
        CRYPTO_THREAD_unlock(k->blinding_lock);
    } else if (!evp) {
        ok = blind_snapshot(k, mont, a, snapshot, ctx);
    } else if (CRYPTO_atomic_cmp_exch_ptr(&k->evp_mask_owner, &idle, k, NULL, NULL)) {
        /* Public EVP callers can overlap on an unpromoted key. */
        void *owner = k;
        ok = blind_snapshot(k, mont, a, snapshot, ctx);
        if (!CRYPTO_atomic_cmp_exch_ptr(&k->evp_mask_owner, &owner, NULL, NULL, NULL))
            return 0;
    } else {
        ok = ossl_mlx_blind_generate(a, snapshot, &mont->N, mont, ctx);
    }
    return ok && ossl_mlx_mont_mul(c, c, a, mont, ctx);
}

/* Horner in radix 2^(8*width). Each digit is below twice the modulus. */
static int reduce(BIGNUM *r, const BIGNUM *x, size_t bytes, size_t width,
    const BIGNUM *mod, BN_MONT_CTX *mont, BN_CTX *ctx)
{
    unsigned char buf[4 * FACTOR_BYTES] = { 0 };
    size_t total = ((bytes + width - 1) / width) * width;
    BIGNUM *digit, *zero;
    int ok = 0;

    BN_CTX_start(ctx);
    digit = BN_CTX_get(ctx);
    zero = BN_CTX_get(ctx);
    if (zero == NULL || !ossl_bn_export_fixed(x, buf + total - bytes, bytes))
        goto end;
    for (size_t i = 0; i < total; i += width) {
        if (!ossl_bn_import_fixed(digit, buf + i, width)
            || !bn_mod_add_fixed_top(digit, digit, zero, mod))
            goto end;
        if (i == 0) {
            if (BN_copy(r, digit) == NULL)
                goto end;
        } else if (!ossl_mlx_to_mont(r, r, mont, ctx)
                   || !bn_mod_add_fixed_top(r, r, digit, mod)) {
            goto end;
        }
    }
    ok = 1;
end:
    OPENSSL_cleanse(buf, sizeof(buf));
    BN_CTX_end(ctx);
    return ok;
}

static int prepare(TAKAGI_OP *op)
{
    MLX_TAKAGI_KEY *k = op->hybrid->takagi;
    BN_CTX *ctx;
    BIGNUM *c;
    unsigned int zero;

    if (k == NULL
        || (op->ctx = BN_CTX_secure_new_ex(op->hybrid->libctx)) == NULL)
        return 0;
    mlx_record_view(&op->math, k);
    ctx = op->ctx;
    BN_CTX_start(ctx);
    op->unblind = BN_CTX_get(ctx);
    op->cp2 = BN_CTX_get(ctx);
    op->cp = BN_CTX_get(ctx);
    op->cq = BN_CTX_get(ctx);
    op->a = BN_CTX_get(ctx);
    op->mq = BN_CTX_get(ctx);
    c = BN_CTX_get(ctx);
    if (c == NULL || !ossl_mlx_rsa_range_mask(op->wire, &op->math.n.N, &op->valid))
        return 0;
    for (size_t i = 0; i < sizeof(op->safe); i++)
        op->safe[i] = constant_time_select_8(op->valid, op->wire[i],
            i == sizeof(op->safe) - 1 ? 2 : 0);
    if (!ossl_bn_import_fixed(c, op->safe, sizeof(op->safe))
        || !mlx_takagi_blind(k, &op->math.n, c, op->unblind, ctx, op->evp)
        || !reduce(op->cp2, c, MLX_RSA_BYTES, 2 * FACTOR_BYTES, &op->math.p2.N, &op->math.p2, ctx)
        || !reduce(op->cp, op->cp2, 2 * FACTOR_BYTES, FACTOR_BYTES, &op->math.p.N, &op->math.p, ctx)
        || !reduce(op->cq, c, MLX_RSA_BYTES, FACTOR_BYTES, &op->math.q.N, &op->math.q, ctx))
        return 0;
#if defined(OSSL_MLX_DIAGNOSTICS) && defined(OPENSSL_CONSTANT_TIME_VALIDATION)
    if (ossl_mlx_diag.taint_plaintext) {
        MLX_CT_SECRET(bn_get_words(op->cp2), 2 * FACTOR_BYTES);
        MLX_CT_SECRET(bn_get_words(op->cp), FACTOR_BYTES);
        MLX_CT_SECRET(bn_get_words(op->cq), FACTOR_BYTES);
        MLX_CT_SECRET(bn_get_words(op->unblind), MLX_RSA_BYTES);
    }
#endif
    zero = ossl_bn_is_word_fixed_top(op->cp, 0);
    bn_get_words(op->cp)[0] |= zero;
    op->valid &= constant_time_is_zero(zero);
    return 1;
}

static int powers(TAKAGI_OP *op, size_t count)
{
    MLX_LANE base[4], exp[4], mod[4], out[4];
    int ok = 0;

    if (!ossl_mlx_ifma_capable()) {
        for (size_t i = 0; i < count; i++) {
            MLX_TAKAGI_VIEW *v = &op[i].math;

            if (!ossl_bn_mod_exp_prime1024_fixed(op[i].a, op[i].cp, &v->dp,
                    &v->p.N, op[i].ctx, &v->p)
                || !ossl_bn_mod_exp_prime1024_fixed(op[i].mq, op[i].cq, &v->dq,
                    &v->q.N, op[i].ctx, &v->q))
                return 0;
        }
        return 1;
    }
    for (size_t i = 0; i < 2; i++) {
        TAKAGI_OP *v = &op[i % count];
        size_t j = 2 * i;

        if (!ossl_mlx_fixed_bn_to_lane(base[j], v->cp) || !ossl_mlx_fixed_bn_to_lane(base[j + 1], v->cq)
            || !ossl_mlx_fixed_bn_to_lane(exp[j], &v->math.dp) || !ossl_mlx_fixed_bn_to_lane(exp[j + 1], &v->math.dq)
            || !ossl_mlx_fixed_bn_to_lane(mod[j], &v->math.p.N) || !ossl_mlx_fixed_bn_to_lane(mod[j + 1], &v->math.q.N))
            goto end;
    }
    if (!ossl_mlx_ifma_modexp4_1024_ct(out, base, exp, mod))
        goto end;
    for (size_t i = 0; i < count; i++)
        if (!ossl_mlx_lane_to_fixed_bn(op[i].a, out[2 * i])
            || !ossl_mlx_lane_to_fixed_bn(op[i].mq, out[2 * i + 1]))
            goto end;
    ok = 1;
end:
    OPENSSL_cleanse(base, sizeof(base));
    OPENSSL_cleanse(exp, sizeof(exp));
    OPENSSL_cleanse(mod, sizeof(mod));
    OPENSSL_cleanse(out, sizeof(out));
    return ok;
}

static uint32_t digit32(const BIGNUM *x, size_t i)
{
    return (uint32_t)(bn_get_words(x)[i / (BN_BITS2 / 32)] >> (32 * (i % (BN_BITS2 / 32))));
}

/* The low W digits determine the exact quotient below 2^(32*W) because
 * p is odd. Each step cancels one low digit of t. */
static int lift_quotient(BIGNUM *out, const BIGNUM *t, const BIGNUM *p)
{
    enum { W = FACTOR_BYTES / 4 };
    uint32_t work[W], factor[W], inv = 1;
    unsigned char bytes[FACTOR_BYTES];
    int ok;

    for (size_t i = 0; i < W; i++)
        factor[i] = digit32(p, i);
    for (size_t i = 0; i < W; i++)
        work[i] = digit32(t, i);
    for (int i = 0; i < 5; i++)
        inv *= 2u - factor[0] * inv;
    for (size_t i = 0; i < W; i++) {
        uint32_t qi = inv * work[i];
        uint64_t carry = 0;

        for (size_t j = 0; j < 4; j++)
            bytes[sizeof(bytes) - 1 - (4 * i + j)] = (unsigned char)(qi >> (8 * j));
        for (size_t j = 0; j < W - i; j++) {
            uint64_t prod = (uint64_t)qi * factor[j] + carry;
            uint64_t diff = (uint64_t)work[i + j] - (uint32_t)prod;

            work[i + j] = (uint32_t)diff;
            carry = (prod >> 32) + (diff >> 63);
        }
    }
    ok = ossl_bn_import_fixed(out, bytes, sizeof(bytes));
    OPENSSL_cleanse(work, sizeof(work));
    OPENSSL_cleanse(factor, sizeof(factor));
    OPENSSL_cleanse(bytes, sizeof(bytes));
    return ok;
}

static int cube(BIGNUM *r, const BIGNUM *x, BN_MONT_CTX *mont, BN_CTX *ctx)
{
    return ossl_mlx_to_mont(r, x, mont, ctx)
        && ossl_mlx_mont_mul(r, r, r, mont, ctx)
        && ossl_mlx_mont_mul(r, r, x, mont, ctx);
}

static int finish(TAKAGI_OP *op, unsigned char out[32])
{
    const MLX_KEY *hybrid = op->hybrid;
    const MLX_TAKAGI_KEY *k = hybrid->takagi;
    BN_CTX *ctx = op->ctx;
    BIGNUM *m0 = BN_CTX_get(ctx), *t = BN_CTX_get(ctx), *m = BN_CTX_get(ctx);
    BIGNUM *a_mont = BN_CTX_get(ctx), *tmp = BN_CTX_get(ctx);
    unsigned char block[4 + MLX_RSA_BYTES] = { 0, 0, 0, 1 };
    unsigned char real[32], fallback[32];
#ifndef NDEBUG
    unsigned char check[MLX_RSA_BYTES];
#endif
    int ok = 0;

    if (tmp == NULL || !ossl_mlx_to_mont(a_mont, op->a, &op->math.p, ctx)
        || !ossl_mlx_mont_mul(m0, a_mont, op->cp, &op->math.p, ctx)
        || !cube(tmp, m0, &op->math.p2, ctx)
        || !bn_mod_sub_fixed_top(t, op->cp2, tmp, &op->math.p2.N)
        || !lift_quotient(tmp, t, &op->math.p.N)
        || !ossl_mlx_mont_mul(t, a_mont, tmp, &op->math.p, ctx)
        || !ossl_mlx_to_mont(tmp, t, &op->math.p, ctx)
        || !ossl_mlx_mont_mul(t, tmp, &op->math.inv_e, &op->math.p, ctx)
        || !ossl_bn_mul_normal_fixed_top(tmp, t, &op->math.p.N)
        || !bn_mod_add_fixed_top(m, tmp, m0, &op->math.p2.N)
        || !reduce(tmp, m, 2 * FACTOR_BYTES, FACTOR_BYTES, &op->math.q.N, &op->math.q, ctx)
        || !bn_mod_sub_fixed_top(t, op->mq, tmp, &op->math.q.N)
        || !ossl_mlx_to_mont(tmp, t, &op->math.q, ctx)
        || !ossl_mlx_mont_mul(t, tmp, &op->math.inv_p2, &op->math.q, ctx)
        || !ossl_bn_mul_normal_fixed_top(tmp, t, &op->math.p2.N)
        || !bn_mod_add_fixed_top(t, tmp, m, &op->math.n.N)
        || !ossl_mlx_mont_mul(m, t, op->unblind, &op->math.n, ctx))
        goto end;
#ifdef OSSL_MLX_DIAGNOSTICS
# ifdef OPENSSL_CONSTANT_TIME_VALIDATION
    if (ossl_mlx_diag.taint_plaintext)
        MLX_CT_SECRET(bn_get_words(m), MLX_RSA_BYTES);
# endif
# ifndef NDEBUG
    if (ossl_mlx_diag.inject_fault) {
        bn_get_words(m)[0] ^= 1;
        ossl_mlx_diag.inject_fault = 0;
    }
# endif
#endif
#ifndef NDEBUG
    if (!cube(tmp, m, &op->math.n, ctx) || !ossl_bn_export_fixed(tmp, check, sizeof(check)))
        goto end;
    op->valid &= constant_time_is_zero(CRYPTO_memcmp(check, op->safe, sizeof(check)));
#endif
    if (!ossl_bn_export_fixed(m, block + 4, MLX_RSA_BYTES)
        || !EVP_Q_digest(hybrid->libctx, "SHA256", hybrid->propq, block, sizeof(block), real, NULL)
        || !ossl_mlx_rsa_fallback(hybrid, k->s_reject, op->wire, fallback))
        goto end;
    for (size_t j = 0; j < sizeof(real); j++)
        out[j] = constant_time_select_8(op->valid, real[j], fallback[j]);
    ok = 1;
end:
#ifndef NDEBUG
    OPENSSL_cleanse(check, sizeof(check));
#endif
    OPENSSL_cleanse(block, sizeof(block));
    OPENSSL_cleanse(real, sizeof(real));
    OPENSSL_cleanse(fallback, sizeof(fallback));
    return ok;
}

static int decap(TAKAGI_OP op[], size_t count, unsigned char *lo, unsigned char *ro)
{
    unsigned char secret[2][32];
    int ok = 0;

    for (size_t i = 0; i < count; i++)
        if (!prepare(&op[i]))
            goto end;
    if (!powers(op, count))
        goto end;
#if defined(OSSL_MLX_DIAGNOSTICS) && defined(OPENSSL_CONSTANT_TIME_VALIDATION)
    if (ossl_mlx_diag.taint_plaintext) {
        for (size_t i = 0; i < count; i++) {
#ifdef OSSL_MLX_MSAN_IFMA
            /* Verify shadow propagation through the native IFMA intrinsics. */
            if (__msan_test_shadow(bn_get_words(op[i].a), FACTOR_BYTES) < 0
                || __msan_test_shadow(bn_get_words(op[i].mq), FACTOR_BYTES) < 0)
                goto end;
#endif
            MLX_CT_SECRET(bn_get_words(op[i].a), FACTOR_BYTES);
            MLX_CT_SECRET(bn_get_words(op[i].mq), FACTOR_BYTES);
        }
    }
#endif
    for (size_t i = 0; i < count; i++)
        if (!finish(&op[i], secret[i]))
            goto end;
    memcpy(lo, secret[0], sizeof(secret[0]));
    if (count == 2)
        memcpy(ro, secret[1], sizeof(secret[1]));
    ok = 1;
end:
    for (size_t i = 0; i < count; i++) {
        if (op[i].ctx != NULL)
            BN_CTX_end(op[i].ctx);
        BN_CTX_free(op[i].ctx);
        OPENSSL_cleanse(&op[i].math, sizeof(op[i].math));
    }
    OPENSSL_cleanse(secret, sizeof(secret));
    return ok;
}

int mlx_takagi_decap_one(const MLX_KEY *key, const unsigned char *ct,
    size_t len, unsigned char out[32])
{
    TAKAGI_OP op = { .hybrid = key, .wire = ct, .evp = key->pool != NULL };

    uint64_t start = key->pool != NULL ? mlx_pool_decap_start(key->pool) : 0;
    int ok = len == MLX_RSA_BYTES && decap(&op, 1, out, NULL);

    if (key->pool != NULL)
        mlx_pool_decap_end(key->pool, 1, start);
    return ok;
}

int mlx_takagi_decap_evp(const MLX_KEY *key, const unsigned char *ct,
    size_t len, unsigned char out[32])
{
    TAKAGI_OP op = { .hybrid = key, .wire = ct, .evp = 1 };

    return len == MLX_RSA_BYTES && decap(&op, 1, out, NULL);
}

int mlx_takagi_decap_pair(const MLX_KEY *left, const unsigned char *lc,
    size_t llen, unsigned char lo[32], const MLX_KEY *right,
    const unsigned char *rc, size_t rlen, unsigned char ro[32])
{
    int evp = left->n_mod == 2;
    TAKAGI_OP op[2] = {
        { .hybrid = left, .wire = lc, .evp = evp },
        { .hybrid = right, .wire = rc, .evp = evp }
    };

    uint64_t start = left->pool != NULL ? mlx_pool_decap_start(left->pool) : 0;
    int ok = llen == MLX_RSA_BYTES && rlen == MLX_RSA_BYTES && decap(op, 2, lo, ro);

    if (left->pool != NULL)
        mlx_pool_decap_end(left->pool, 2, start);
    return ok;
}
