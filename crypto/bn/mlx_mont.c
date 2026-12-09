/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "bn_local.h"
#include "internal/mlx_diagnostics.h"
#include "internal/constant_time.h"

#ifdef OSSL_MLX_DIAGNOSTICS
_Thread_local OSSL_MLX_DIAGNOSTICS_STATE ossl_mlx_diag;
# ifdef OPENSSL_CONSTANT_TIME_VALIDATION
void ossl_mlx_classify_mont(BN_MONT_CTX *mont, int secret)
{
    size_t bytes = mont->N.top * sizeof(BN_ULONG);

    if (secret) {
        MLX_CT_SECRET(mont->N.d, bytes);
        MLX_CT_SECRET(mont->RR.d, bytes);
        MLX_CT_SECRET(mont->n0, sizeof(mont->n0));
    } else {
        MLX_CT_PUBLIC(mont->N.d, bytes);
        MLX_CT_PUBLIC(mont->RR.d, bytes);
        MLX_CT_PUBLIC(mont->n0, sizeof(mont->n0));
    }
}
# endif
#endif

/* Takagi operands have a public width. Keep the assembly fast path when
 * available and use nonrecursive products for the portable implementation. */
int ossl_mlx_mont_prepare(BN_MONT_CTX *mont)
{
    return bn_set_top_fixed(&mont->RR, mont->N.top);
}

int ossl_mlx_mont_mul(BIGNUM *r, const BIGNUM *a, const BIGNUM *b,
    BN_MONT_CTX *mont, BN_CTX *ctx)
{
    int num = mont->N.top, ok = 0;
    BIGNUM *product;

    if (num < 1 || num > BN_SOFT_LIMIT || a->top > num || b->top > num)
        return 0;
#ifdef OPENSSL_BN_ASM_MONT
    if (bn_wexpand(r, num) == NULL)
        return 0;
    if (a->top == num && b->top == num
        && bn_mul_mont(r->d, a->d, b->d, mont->N.d, mont->n0, num)) {
        r->top = num;
        r->neg = 0;
        r->flags |= BN_FLG_FIXED_TOP;
        return 1;
    }
#endif
    BN_CTX_start(ctx);
    product = BN_CTX_get(ctx);
    if (product == NULL)
        goto end;
    if (a == b && a->top > 0) {
        BIGNUM *scratch = BN_CTX_get(ctx);

        if (scratch == NULL || bn_wexpand(scratch, 2 * num) == NULL
            || bn_wexpand(product, 2 * num) == NULL)
            goto end;
        bn_sqr_normal(product->d, a->d, a->top, scratch->d);
        product->top = 2 * a->top;
        product->neg = 0;
        product->flags |= BN_FLG_FIXED_TOP;
    } else if (!ossl_bn_mul_normal_fixed_top(product, a, b)) {
        goto end;
    }
    ok = bn_from_mont_fixed_top(r, product, mont, ctx);
end:
    BN_CTX_end(ctx);
    return ok;
}

int ossl_mlx_to_mont(BIGNUM *r, const BIGNUM *a, BN_MONT_CTX *mont, BN_CTX *ctx)
{
    return ossl_mlx_mont_mul(r, a, &mont->RR, mont, ctx);
}

/* Return (r^3 R, r^-1 R) modulo n, both padded to the public width. */
int ossl_mlx_blind_generate(BIGNUM *a, BIGNUM *ai, const BIGNUM *n,
    BN_MONT_CTX *mont, BN_CTX *ctx)
{
    BIGNUM *r;
    int retry, ok = 0;
    MLX_BEGIN(start);

    BN_CTX_start(ctx);
    r = BN_CTX_get(ctx);
    if (r == NULL)
        goto end;
    for (int i = 0; i < 32; i++) {
        if (!BN_priv_rand_range_ex(r, n, 128, ctx))
            break;
        if (int_bn_mod_inverse(ai, r, n, ctx, &retry) != NULL) {
            ok = bn_set_top_fixed(r, n->top) && bn_set_top_fixed(ai, n->top)
                && ossl_mlx_to_mont(ai, ai, mont, ctx)
                && ossl_mlx_to_mont(r, r, mont, ctx)
                && ossl_mlx_mont_mul(a, r, r, mont, ctx)
                && ossl_mlx_mont_mul(a, a, r, mont, ctx);
            break;
        }
        if (!retry)
            break;
    }
end:
    BN_CTX_end(ctx);
    MLX_END(start, blind_ns);
    return ok;
}
