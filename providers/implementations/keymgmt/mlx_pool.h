/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_PROV_MLX_POOL_H
#define OSSL_PROV_MLX_POOL_H

#include "mlx_atomic.h"
#include <openssl/mlx_pool.h>
#include "../include/prov/mlx_kem.h"

typedef struct mlx_pool_st MLX_POOL;

enum { MLX_WIRE_1MOD = 1, MLX_WIRE_2MOD = 2 };

typedef struct {
    size_t free_slots, batch_width, active_decaps, waiters;
    size_t outstanding;
    int can_reserve;
    int urgent, single_rush, stopping;
} MLX_POOL_DEMAND;

typedef struct {
    size_t count;
    uint64_t start_ns;
} MLX_RESERVATION;

/* A backend owns each reservation until exactly one publish or abort. */
typedef struct {
    MLX_POOL *pool;
    void (*query)(MLX_POOL *, MLX_POOL_DEMAND *);
    size_t (*reserve)(MLX_POOL *, size_t wanted, MLX_RESERVATION *reservation);
    void (*publish)(MLX_POOL *, MLX_TAKAGI_KEY **, size_t count, MLX_RESERVATION reservation);
    void (*abort)(MLX_POOL *, MLX_RESERVATION reservation, int fatal);
} MLX_POOL_SINK;

typedef struct mlx_key_backend_st {
    size_t batch_width;
    int (*generate_batch)(void *ctx, MLX_TAKAGI_KEY **out, size_t count,
        const MLX_ATOMIC_INT *shutting_down);
    /* Asynchronous backends own their execution threads. stop joins them
     * and returns all outstanding reservations before returning. */
    int (*start)(void *ctx, const MLX_POOL_SINK *sink);
    void (*notify)(void *ctx);
    void (*stop)(void *ctx);
} MLX_KEY_BACKEND;

typedef struct mlx_pool_stats_st {
    size_t max_keys, fresh, grid_n, grid_cap, shell, pos;
    size_t reserve, high_water, peak_keys, in_flight, waiters, active_decaps;
    size_t workers, eff_cpus, generating, reserved;
    size_t pipeline_batches;
    unsigned int reusing, veto;
    uint64_t generated, wakeups, decaps_seen, one_mod, two_mod, veto_one_mod;
    uint64_t gen_ns, decap_1mod_ns, decap_2mod_ns, eff_wait_ns;
    double gen_rate, decap_rate;
} MLX_POOL_STATS;

/* Budget for one precomputed 3072-bit key, including its grid/ring slots. */
#define MLX_POOL_KEY_BYTES (MLX_POOL_MIN_MEMORY_BYTES / 2)

MLX_POOL *mlx_pool_new(OSSL_LIB_CTX *libctx, const char *propq,
    const MLX_POOL_CONFIG *cfg);
MLX_POOL *mlx_pool_new_ex(OSSL_LIB_CTX *libctx, const char *propq,
    const MLX_POOL_CONFIG *cfg, const MLX_KEY_BACKEND *backend, void *backend_ctx,
    size_t workers, uint64_t (*clock_ns)(void *), void *clock_ctx);
const MLX_POOL_CONFIG *mlx_pool_get0_config(const MLX_POOL *pool);
int mlx_pool_up_ref(MLX_POOL *pool);
void mlx_pool_shutdown(MLX_POOL *pool);
void mlx_pool_free(MLX_POOL *pool);

/* Each successful checkout owns its returned keys and one pool reference. */
int mlx_pool_checkout(MLX_POOL *pool, MLX_TAKAGI_KEY **left, MLX_TAKAGI_KEY **right);
void mlx_pool_release(MLX_POOL *pool);
uint64_t mlx_pool_decap_start(MLX_POOL *pool);
void mlx_pool_decap_end(MLX_POOL *pool, unsigned int n_mod, uint64_t start);
void mlx_pool_get_stats(MLX_POOL *pool, MLX_POOL_STATS *stats);

/* Wake waiters after an injected monotonic clock advances. */
void mlx_pool_notify(MLX_POOL *pool);

#endif
