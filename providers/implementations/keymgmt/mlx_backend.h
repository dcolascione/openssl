/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_PROV_MLX_BACKEND_H
# define OSSL_PROV_MLX_BACKEND_H

# include "mlx_prime.h"
# include "../include/prov/mlx_kem.h"

typedef struct mlx_record_store_st MLX_RECORD_STORE;
MLX_RECORD_STORE *mlx_record_store_new(size_t max_keys);
void mlx_record_store_close(MLX_RECORD_STORE *store);
MLX_TAKAGI_KEY *mlx_record_new(MLX_RECORD_STORE *store);
MLX_TAKAGI_KEY *mlx_record_dup(MLX_RECORD_STORE *store, const MLX_TAKAGI_KEY *key);
void mlx_record_release(MLX_TAKAGI_KEY *key);

typedef struct {
    MLX_KEY key;
    MLX_PRIME_STAGE stage;
    MLX_RECORD_STORE *records;
} MLX_CPU_GENERATOR;

int mlx_generate_pool_batch(void *ctx, MLX_TAKAGI_KEY **out, size_t count,
    const MLX_ATOMIC_INT *shutting_down);
size_t mlx_key_batch_width(void);
/* ctx supplies the MLX_KEY libctx and propq. A batch publishes all its keys
 * together. A NULL shutdown flag selects synchronous generation. */
int mlx_generate_batch(void *ctx, MLX_TAKAGI_KEY **out, size_t count,
    const MLX_ATOMIC_INT *shutting_down);

#endif
