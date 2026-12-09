/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <stdint.h>
#include <string.h>
#include "mlx_epoch.h"

int mlx_epoch_init(MLX_EPOCH_FRAME *f, uint32_t n)
{
    if ((n != 8 && (n == 0 || n % 16 != 0)) || n > UINT32_MAX / 4
        || SIZE_MAX / n < sizeof(*f->keys))
        return 0;
    memset(f, 0, sizeof(*f));
    f->keys = OPENSSL_zalloc((size_t)n * sizeof(*f->keys));
    if (f->keys == NULL)
        return 0;
    f->frame_keys = n;
    return 1;
}

void mlx_epoch_clear(MLX_EPOCH_FRAME *f)
{
    for (uint32_t i = 0; i < f->filled_count; i++)
        mlx_takagi_key_free(f->keys[i]);
    OPENSSL_free(f->keys);
    memset(f, 0, sizeof(*f));
}

int mlx_epoch_activate(MLX_EPOCH_FRAME *f, MLX_POOL_MODE mode)
{
    if (f->capacity != 0 || f->filled_count == 0)
        return 0;
    if (mode == MLX_MODE_1)
        f->capacity = f->frame_keys;
    else if ((mode == MLX_MODE_4 || mode == MLX_MODE_8)
             && f->filled_count == f->frame_keys && f->frame_keys >= 2u * mode)
        f->capacity = f->frame_keys / 2 * mode;
    else
        return 0;
    f->mode = mode;
    return 1;
}

MLX_POOL_MODE mlx_epoch_choose_mode(uint32_t n, MLX_POOL_MODE prev,
    unsigned int ready, const MLX_FRAME_LOAD *load)
{
    MLX_POOL_MODE max_mode = n == 8 ? MLX_MODE_4 : MLX_MODE_8;

    if (prev > max_mode)
        prev = max_mode;
    if (load->decap_util > 0.75 || load->queue_ratio > 0.25
        || (ready == 0 && load->keygen_util < 0.50)) {
        if (load->decap_rate <= 0.85 * load->keygen_rate)
            return MLX_MODE_1;
        return prev;
    }
    if (ready == 0)
        return prev == MLX_MODE_1 ? MLX_MODE_4 : max_mode;
    if (ready >= 2)
        return prev == MLX_MODE_8 ? MLX_MODE_4 : MLX_MODE_1;
    return prev;
}

/* The consumer serializes checkout under the pool lock. The caller drops
 * any detached tile references after unlocking and owns both result keys. */
int mlx_epoch_checkout(MLX_EPOCH_FRAME *f, MLX_CHECKOUT *out)
{
    uint32_t i = f->next_cell, dim = f->mode;
    uint32_t local, start, row, col, half;
    MLX_TAKAGI_KEY *left, *right;

    memset(out, 0, sizeof(*out));
    if (i >= f->capacity)
        return 0;
    if (dim == MLX_MODE_1) {
        if (i >= f->filled_count)
            return 0;
        out->left = f->keys[i];
        f->keys[i] = NULL;
    } else {
        half = f->frame_keys / 2;
        local = i % (dim * dim);
        start = (i / (dim * dim)) * dim;
        row = local % dim;
        col = (row + local / dim) % dim;
        left = f->keys[start + row];
        right = f->keys[half + start + col];
        /* Each diagonal introduces two keys still exclusively owned by the frame. */
        if (local < dim && (!mlx_takagi_key_share(left) || !mlx_takagi_key_share(right)))
            return 0;
        if (!mlx_takagi_key_up_ref(left))
            return 0;
        if (!mlx_takagi_key_up_ref(right)) {
            mlx_takagi_key_free(left);
            return 0;
        }
        out->left = left;
        out->right = right;
        if (local + 1 == dim * dim) {
            for (uint32_t j = start; j < start + dim; j++) {
                out->retired[out->retired_count++] = f->keys[j];
                out->retired[out->retired_count++] = f->keys[half + j];
                f->keys[j] = f->keys[half + j] = NULL;
            }
        }
    }
    f->next_cell++;
    return 1;
}

void mlx_checkout_release_retired(MLX_CHECKOUT *out)
{
    while (out->retired_count != 0)
        mlx_takagi_key_free(out->retired[--out->retired_count]);
}
