/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_PROV_MLX_EPOCH_H
#define OSSL_PROV_MLX_EPOCH_H
#include "../include/prov/mlx_kem.h"

#define MLX_DEFAULT_FRAME_KEYS 16

typedef enum { MLX_MODE_1 = 1, MLX_MODE_4 = 4, MLX_MODE_8 = 8 } MLX_POOL_MODE;

typedef struct {
    MLX_TAKAGI_KEY **keys;
    uint32_t frame_keys, filled_count, next_cell, capacity;
    MLX_POOL_MODE mode;
} MLX_EPOCH_FRAME;

typedef struct {
    MLX_TAKAGI_KEY *left, *right;
    MLX_TAKAGI_KEY *retired[16];
    unsigned int retired_count;
} MLX_CHECKOUT;

typedef struct {
    double decap_util, queue_ratio, keygen_util, decap_rate, keygen_rate;
} MLX_FRAME_LOAD;

int mlx_epoch_init(MLX_EPOCH_FRAME *frame, uint32_t frame_keys);
void mlx_epoch_clear(MLX_EPOCH_FRAME *frame);
int mlx_epoch_activate(MLX_EPOCH_FRAME *frame, MLX_POOL_MODE mode);
int mlx_epoch_checkout(MLX_EPOCH_FRAME *frame, MLX_CHECKOUT *out);
void mlx_checkout_release_retired(MLX_CHECKOUT *out);
MLX_POOL_MODE mlx_epoch_choose_mode(uint32_t frame_keys, MLX_POOL_MODE previous,
    unsigned int ready_before_pop, const MLX_FRAME_LOAD *load);

#endif
