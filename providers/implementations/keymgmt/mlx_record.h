/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_MLX_RECORD_H
# define OSSL_MLX_RECORD_H

# include "../../../crypto/bn/bn_local.h"
# include "../include/prov/mlx_kem.h"

typedef struct {
    BN_MONT_CTX p, q, p2, n;
    BIGNUM dp, dq, inv_e, inv_p2;
} MLX_TAKAGI_VIEW;

/* These descriptors borrow fixed-width limbs for the duration of a call. */
static ossl_inline BIGNUM mlx_bn_view(BN_ULONG *d, int words)
{
    BIGNUM bn = { d, words, words, 0,
        BN_FLG_STATIC_DATA | BN_FLG_CONSTTIME | BN_FLG_FIXED_TOP };

    return bn;
}

void mlx_record_view(MLX_TAKAGI_VIEW *v, MLX_TAKAGI_KEY *k);

#endif
