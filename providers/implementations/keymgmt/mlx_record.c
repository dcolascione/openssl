/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "mlx_record.h"
#include "mlx_backend.h"

#define BLOCK_SLOTS 4

typedef struct mlx_record_block_st MLX_RECORD_BLOCK;

struct mlx_record_block_st {
    MLX_RECORD_STORE *store;
    MLX_RECORD_BLOCK *next;
    unsigned int free_mask;
    MLX_TAKAGI_KEY records[];
};

struct mlx_record_store_st {
    CRYPTO_RWLOCK *lock;
    MLX_RECORD_BLOCK *blocks;
    unsigned int slots, closed;
};

MLX_RECORD_STORE *mlx_record_store_new(size_t max_keys)
{
    MLX_RECORD_STORE *s = OPENSSL_zalloc(sizeof(*s));

    if (s == NULL)
        return NULL;
    if ((s->lock = CRYPTO_THREAD_lock_new()) == NULL) {
        OPENSSL_free(s);
        return NULL;
    }
    s->slots = max_keys < BLOCK_SLOTS ? (unsigned int)max_keys : BLOCK_SLOTS;
    return s;
}

static void store_free(MLX_RECORD_STORE *s)
{
    CRYPTO_THREAD_lock_free(s->lock);
    OPENSSL_free(s);
}

/* A checked-out record can own the last block after pool shutdown. */
void mlx_record_store_close(MLX_RECORD_STORE *s)
{
    int empty;

    if (s == NULL || !CRYPTO_THREAD_write_lock(s->lock))
        return;
    s->closed = 1;
    empty = s->blocks == NULL;
    CRYPTO_THREAD_unlock(s->lock);
    if (empty)
        store_free(s);
}

MLX_TAKAGI_KEY *mlx_record_new(MLX_RECORD_STORE *s)
{
    MLX_RECORD_BLOCK *b;
    MLX_TAKAGI_KEY *r = NULL;
    unsigned int slot;

    if (s == NULL)
        return OPENSSL_secure_zalloc(sizeof(*r));
    if (!CRYPTO_THREAD_write_lock(s->lock))
        return NULL;
    for (b = s->blocks; b != NULL && b->free_mask == 0; b = b->next)
        continue;
    if (b == NULL) {
        b = OPENSSL_secure_zalloc(sizeof(*b) + s->slots * sizeof(*r));
        if (b == NULL)
            goto end;
        b->store = s;
        b->free_mask = (1U << s->slots) - 1;
        b->next = s->blocks;
        s->blocks = b;
    }
#if defined(__GNUC__) || defined(__clang__)
    slot = (unsigned int)__builtin_ctz(b->free_mask);
#else
    for (slot = 0; (b->free_mask & (1U << slot)) == 0; ++slot)
        continue;
#endif
    b->free_mask &= ~(1U << slot);
    r = &b->records[slot];
    r->block = b;
end:
    CRYPTO_THREAD_unlock(s->lock);
    return r;
}

void mlx_record_release(MLX_TAKAGI_KEY *r)
{
    MLX_RECORD_BLOCK *b = r->block, **link;
    MLX_RECORD_STORE *s;
    unsigned int slot;
    int last = 0;

    if (b == NULL) {
        OPENSSL_secure_clear_free(r, sizeof(*r));
        return;
    }
    s = b->store;
    slot = (unsigned int)(r - b->records);
    OPENSSL_cleanse(r, sizeof(*r));
    if (!CRYPTO_THREAD_write_lock(s->lock))
        return;
    b->free_mask |= 1U << slot;
    if (b->free_mask == (1U << s->slots) - 1) {
        for (link = &s->blocks; *link != b; link = &(*link)->next)
            continue;
        *link = b->next;
        OPENSSL_secure_free(b);
        last = s->closed && s->blocks == NULL;
    }
    CRYPTO_THREAD_unlock(s->lock);
    if (last)
        store_free(s);
}

MLX_TAKAGI_KEY *mlx_record_dup(MLX_RECORD_STORE *s, const MLX_TAKAGI_KEY *src)
{
    MLX_TAKAGI_KEY *dst = mlx_record_new(s);

    if (dst != NULL) {
        dst->params = src->params;
        memcpy(dst->s_reject, src->s_reject, sizeof(dst->s_reject));
        dst->blind_uses = UINT_MAX;
    }
    return dst;
}

static BN_MONT_CTX mont_view(BN_ULONG *n, BN_ULONG *rr, const BN_ULONG *n0, int words)
{
    BN_MONT_CTX mont = { 0 };

    mont.N = mlx_bn_view(n, words);
    mont.RR = mlx_bn_view(rr, words);
    mont.ri = words * BN_BITS2;
    memcpy(mont.n0, n0, 64 / CHAR_BIT);
    return mont;
}

void mlx_record_view(MLX_TAKAGI_VIEW *v, MLX_TAKAGI_KEY *k)
{
    MLX_TAKAGI_PARAMS *m = &k->params;

    v->n = mont_view(m->n, m->rr_n, m->n0[0], 3 * MLX_FACTOR_WORDS);
    v->p = mont_view(m->p, m->rr_p, m->n0[1], MLX_FACTOR_WORDS);
    v->q = mont_view(m->q, m->rr_q, m->n0[2], MLX_FACTOR_WORDS);
    v->p2 = mont_view(m->p2, m->rr_p2, m->n0[3], 2 * MLX_FACTOR_WORDS);
    v->dp = mlx_bn_view(m->dp, MLX_FACTOR_WORDS);
    v->dq = mlx_bn_view(m->dq, MLX_FACTOR_WORDS);
    v->inv_e = mlx_bn_view(m->inv_e, MLX_FACTOR_WORDS);
    v->inv_p2 = mlx_bn_view(m->inv_p2, MLX_FACTOR_WORDS);
}
