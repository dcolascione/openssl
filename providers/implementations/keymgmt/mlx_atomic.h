/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_PROV_MLX_ATOMIC_H
# define OSSL_PROV_MLX_ATOMIC_H

# include <openssl/crypto.h>
# include "internal/tsan_assist.h"

# ifndef TSAN_REQUIRES_LOCKING
typedef TSAN_QUALIFIER int MLX_ATOMIC_INT;

static ossl_inline int mlx_atomic_init(MLX_ATOMIC_INT *v)
{
    tsan_store(v, 0);
    return 1;
}

#  define mlx_atomic_free(v) ((void)(v))
#  define mlx_atomic_load(v) tsan_load(v)
#  define mlx_atomic_store(v, n) tsan_store((v), (n))
#  define mlx_atomic_add(v, n) ((void)tsan_add((v), (n)))
# else
typedef struct {
    int value;
    CRYPTO_RWLOCK *lock;
} MLX_ATOMIC_INT;

static ossl_inline int mlx_atomic_init(MLX_ATOMIC_INT *v)
{
    v->value = 0;
    v->lock = CRYPTO_THREAD_lock_new();
    return v->lock != NULL;
}

static ossl_inline int mlx_atomic_load(const MLX_ATOMIC_INT *v)
{
    int value;

    if (!CRYPTO_atomic_load_int((int *)&v->value, &value, v->lock))
        return 1;
    return value;
}

static ossl_inline void mlx_atomic_add(MLX_ATOMIC_INT *v, int n)
{
    int result;

    CRYPTO_atomic_add(&v->value, n, &result, v->lock);
}

#  define mlx_atomic_free(v) CRYPTO_THREAD_lock_free((v)->lock)
#  define mlx_atomic_store(v, n) ((void)CRYPTO_atomic_store_int(&(v)->value, (n), (v)->lock))
# endif

#endif
