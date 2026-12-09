/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/bn.h>
#include <openssl/rand.h>
#include "crypto/bn.h"
#include "crypto/rsa.h"
#include "prov/mlx_kem.h"
#include "mlx_prime.h"
#include "mlx_backend.h"
#include "mlx_record.h"

void mlx_takagi_key_free(MLX_TAKAGI_KEY *k)
{
    if (k == NULL)
        return;
    if (k->blinding_lock != NULL) {
        int remaining;

        if (!CRYPTO_DOWN_REF(&k->references, &remaining) || remaining > 0)
            return;
        CRYPTO_FREE_REF(&k->references);
    }
    CRYPTO_THREAD_lock_free(k->blinding_lock);
    mlx_record_release(k);
}

int mlx_takagi_key_share(MLX_TAKAGI_KEY *k)
{
    if (k->blinding_lock != NULL)
        return 1;
    if ((k->blinding_lock = CRYPTO_THREAD_lock_new()) == NULL)
        return 0;
    if (!CRYPTO_NEW_REF(&k->references, 1)) {
        CRYPTO_THREAD_lock_free(k->blinding_lock);
        k->blinding_lock = NULL;
        return 0;
    }
    return 1;
}

int mlx_takagi_key_up_ref(MLX_TAKAGI_KEY *k)
{
    int refs;

    return k->blinding_lock != NULL && CRYPTO_UP_REF(&k->references, &refs);
}

EVP_PKEY *mlx_takagi_public_pkey(const MLX_KEY *hybrid, MLX_TAKAGI_KEY *key)
{
    BIGNUM n = mlx_bn_view(key->params.n, 3 * MLX_FACTOR_WORDS);

    return ossl_mlx_rsa_public_from_n(hybrid, &n);
}

MLX_TAKAGI_KEY *mlx_takagi_key_dup(const MLX_TAKAGI_KEY *src)
{
    return mlx_record_dup(NULL, src);
}

static int prepare_mont(BN_MONT_CTX *mont, const BIGNUM *mod, BN_ULONG *rr,
    BN_ULONG *n0, BN_CTX *ctx)
{
    if (!BN_MONT_CTX_set(mont, mod, ctx)
        || !bn_copy_words(rr, &mont->RR, mod->top))
        return 0;
    memcpy(n0, mont->n0, 64 / CHAR_BIT);
    return 1;
}

static int assemble_key(MLX_TAKAGI_KEY *key, BIGNUM *p, BIGNUM *q,
    BN_MONT_CTX *mont, BN_CTX *ctx, OSSL_LIB_CTX *libctx)
{
    MLX_TAKAGI_PARAMS *m = &key->params;
    const int w = MLX_FACTOR_WORDS;
    BIGNUM *p2, *n, *t, *u;
    int ok;

    BN_CTX_start(ctx);
    p2 = BN_CTX_get(ctx);
    n = BN_CTX_get(ctx);
    t = BN_CTX_get(ctx);
    u = BN_CTX_get(ctx);
    if (u == NULL) {
        BN_CTX_end(ctx);
        return 0;
    }
    BN_set_flags(n, BN_FLG_CONSTTIME);
    BN_set_flags(p, BN_FLG_CONSTTIME);
    BN_set_flags(q, BN_FLG_CONSTTIME);
    BN_set_flags(p2, BN_FLG_CONSTTIME);
    ok = BN_sqr(p2, p, ctx) && BN_mul(n, p2, q, ctx)
        && bn_copy_words(m->p, p, w) && bn_copy_words(m->q, q, w)
        && bn_copy_words(m->p2, p2, 2 * w) && bn_copy_words(m->n, n, 3 * w)
        && BN_lshift1(t, p) && BN_sub_word(t, 4) && BN_div_word(t, 3) == 0
        && bn_copy_words(m->dp, t, w)
        && BN_lshift1(t, q) && BN_sub_word(t, 1) && BN_div_word(t, 3) == 0
        && bn_copy_words(m->dq, t, w)
        && BN_copy(t, p) && BN_add_word(t, 1) && BN_div_word(t, 3) == 0
        && bn_copy_words(m->inv_e, t, w)
        && BN_nnmod(t, p2, q, ctx) && BN_mod_inverse(u, t, q, ctx)
        && bn_copy_words(m->inv_p2, u, w)
        && prepare_mont(mont, p, m->rr_p, m->n0[1], ctx)
        && prepare_mont(mont, q, m->rr_q, m->n0[2], ctx)
        && prepare_mont(mont, p2, m->rr_p2, m->n0[3], ctx)
        && prepare_mont(mont, n, m->rr_n, m->n0[0], ctx)
        && RAND_priv_bytes_ex(libctx, key->s_reject, sizeof(key->s_reject), 256) > 0
        && ossl_mlx_blind_generate(t, u, n, mont, ctx)
        && bn_copy_words(key->blind_a, t, 3 * w) && bn_copy_words(key->blind_ai, u, 3 * w);
    BN_CTX_end(ctx);
    return ok;
}

size_t mlx_key_batch_width(void)
{
    return ossl_mlx_ifma_capable() ? 2 : 1;
}

static int generate_batch(const MLX_KEY *template, MLX_PRIME_STAGE *stage,
    MLX_RECORD_STORE *records, MLX_TAKAGI_KEY **out, size_t count,
    const MLX_ATOMIC_INT *shutting_down)
{
    BN_MONT_CTX *mont = NULL;
    BIGNUM *factors[4];
    BN_CTX *ctx;
    int ok = 0;

    if (out == NULL || count == 0 || count > mlx_key_batch_width())
        return 0;
    memset(out, 0, count * sizeof(*out));
    if (template == NULL || (shutting_down != NULL && mlx_atomic_load(shutting_down))
        || (ctx = BN_CTX_secure_new_ex(template->libctx)) == NULL)
        return 0;
    BN_CTX_start(ctx);
    if ((mont = BN_MONT_CTX_new()) == NULL)
        goto end;
    for (size_t i = 0; i < 2 * count; ++i)
        if ((factors[i] = BN_CTX_get(ctx)) == NULL)
            goto end;
    if (!ossl_mlx_generate_takagi_factors(factors, 2 * count, template->libctx,
            ctx, shutting_down, stage))
        goto end;
    for (size_t i = 0; i < count; i++) {
        out[i] = mlx_record_new(records);
        ok = out[i] != NULL && assemble_key(out[i], factors[2 * i], factors[2 * i + 1],
            mont, ctx, template->libctx);
        if (!ok)
            break;
    }
end:
    BN_MONT_CTX_free(mont);
    if (!ok) {
        for (size_t i = 0; i < count; i++) {
            mlx_takagi_key_free(out[i]);
            out[i] = NULL;
        }
    }
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return ok;
}

int mlx_generate_pool_batch(void *ctx, MLX_TAKAGI_KEY **out, size_t count,
    const MLX_ATOMIC_INT *shutting_down)
{
    MLX_CPU_GENERATOR *cpu = ctx;

    return generate_batch(&cpu->key, cpu->stage.lock != NULL ? &cpu->stage : NULL,
        cpu->records, out, count, shutting_down);
}

int mlx_generate_batch(void *ctx, MLX_TAKAGI_KEY **out, size_t count,
    const MLX_ATOMIC_INT *shutting_down)
{
    return generate_batch(ctx, NULL, NULL, out, count, shutting_down);
}

int mlx_takagi_generate(MLX_KEY *hybrid)
{
    if (!mlx_generate_batch(hybrid, &hybrid->takagi, 1, NULL))
        return 0;
    hybrid->xkey = mlx_takagi_public_pkey(hybrid, hybrid->takagi);
    return hybrid->xkey != NULL;
}
