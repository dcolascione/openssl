/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef _GNU_SOURCE
# define _GNU_SOURCE
#endif
#ifdef __linux__
# include <sched.h>
#endif
#include <pthread.h>
#include "testutil.h"
#include "internal/time.h"
#include "providers/implementations/keymgmt/mlx_pool.h"

#ifdef HAVE_C11_ATOMICS
typedef struct {
    MLX_POOL *pool;
    atomic_uint_fast64_t now;
    atomic_uint permits, next_id, first_width;
    unsigned int keys_per_tick;
    atomic_int fail_next;
} FIXTURE;

typedef struct {
    MLX_POOL *pool;
    MLX_TAKAGI_KEY *left, *right;
    int mode;
} LEASE;

static uint64_t test_clock(void *arg)
{
    FIXTURE *f = arg;

    return atomic_load(&f->now);
}

/* One worker and explicit permits give each publication a deterministic ID. */
static int generate(void *arg, MLX_TAKAGI_KEY **out, size_t count,
    const MLX_ATOMIC_INT *stop)
{
    FIXTURE *f = arg;
    size_t i;
    unsigned int initial = 0;

    atomic_compare_exchange_strong(&f->first_width, &initial, (unsigned int)count);
    while (!mlx_atomic_load(stop)) {
        unsigned int permits = atomic_load(&f->permits);

        if (permits < count) {
            OSSL_sleep(1);
            continue;
        }
        if (atomic_compare_exchange_weak(&f->permits, &permits, permits - (unsigned int)count))
            break;
    }
    if (mlx_atomic_load(stop))
        return 0;
    for (i = 0; i < count; ++i) {
        unsigned int id = 1 + atomic_fetch_add(&f->next_id, 1);

        if ((out[i] = OPENSSL_zalloc(sizeof(*out[i]))) == NULL)
            return 0;

        out[i]->s_reject[0] = (unsigned char)id;
        if (id % f->keys_per_tick == 0)
            atomic_fetch_add(&f->now, OSSL_TIME_MS);
        if (atomic_exchange(&f->fail_next, 0))
            return 0;
    }
    return 1;
}

static int fixture_init_workers(FIXTURE *f, MLX_POOL_CONFIG *cfg, size_t width,
    unsigned int permits, size_t workers, uint64_t (*clock_ns)(void *))
{
    MLX_KEY_BACKEND backend = { width, generate };

    atomic_init(&f->now, 0);
    f->keys_per_tick = 1;
    atomic_init(&f->permits, permits);
    atomic_init(&f->next_id, 0);
    atomic_init(&f->first_width, 0);
    atomic_init(&f->fail_next, 0);
    f->pool = mlx_pool_new_ex(NULL, NULL, cfg, &backend, f, workers, clock_ns, f);
    return TEST_ptr(f->pool);
}

static int fixture_init(FIXTURE *f, MLX_POOL_CONFIG *cfg, size_t width,
    unsigned int permits)
{
    return fixture_init_workers(f, cfg, width, permits, 1, test_clock);
}

static void advance(FIXTURE *f, unsigned int ms)
{
    atomic_fetch_add(&f->now, ms * OSSL_TIME_MS);
    mlx_pool_notify(f->pool);
}

static int take(MLX_POOL *p, LEASE *lease)
{
    lease->pool = p;
    lease->mode = mlx_pool_checkout(p, &lease->left, &lease->right);
    return lease->mode;
}

static void drop(LEASE *lease)
{
    mlx_takagi_key_free(lease->left);
    mlx_takagi_key_free(lease->right);
    if (lease->mode != 0)
        mlx_pool_release(lease->pool);
    memset(lease, 0, sizeof(*lease));
}

static int checkout_is(MLX_POOL *p, int mode)
{
    LEASE lease = { 0 };
    int ok = TEST_int_eq(take(p, &lease), mode);

    if (ok && mode == MLX_WIRE_1MOD)
        ok = TEST_ptr_null(lease.right) && TEST_ptr_null(lease.left->blinding_lock);
    drop(&lease);
    return ok;
}

/* SIZE_MAX marks an unconstrained field. */
static int await_state(MLX_POOL *p, size_t fresh, size_t n, size_t waiters)
{
    MLX_POOL_STATS s;
    unsigned int i;

    for (i = 0; i < 3000; ++i) {
        mlx_pool_get_stats(p, &s);
        if (!TEST_size_t_le(s.fresh + 2 * s.grid_n + s.reserved, s.max_keys))
            return 0;
        if ((fresh == SIZE_MAX || s.fresh == fresh)
            && (n == SIZE_MAX || s.grid_n == n)
            && (waiters == SIZE_MAX || s.waiters == waiters))
            return 1;
        OSSL_sleep(1);
    }
    TEST_error("Timed out with fresh=%zu n=%zu waiters=%zu", s.fresh, s.grid_n, s.waiters);
    return 0;
}

static int test_pure_and_idle(int idx)
{
    MLX_POOL_CONFIG cfg = MLX_POOL_CONFIG_DEFAULT;
    FIXTURE f;
    MLX_POOL_STATS before, after;
    size_t i;
    int ok = 0;

    cfg.max_uses = idx == 0 ? 1 : idx == 1 ? 2 : 0;
    cfg.max_pfs_latency_ms = idx == 2 ? UINT64_MAX : 0;
    if (idx == 1)
        cfg.max_memory_bytes = 64 * 1024;
    if (!fixture_init(&f, &cfg, 2, 1024))
        return 0;
    mlx_pool_get_stats(f.pool, &before);
    if (!TEST_size_t_eq(before.workers, 0) || !TEST_size_t_eq(before.reserve, 0))
        goto end;
    for (i = 0; i < 256; ++i) {
        if (!checkout_is(f.pool, MLX_WIRE_1MOD))
            goto end;
    }
    for (i = 0; i < 3000; ++i) {
        mlx_pool_get_stats(f.pool, &before);
        if (before.fresh + 2 > before.max_keys && before.generating == 0)
            break;
        OSSL_sleep(1);
    }
    if (!TEST_size_t_lt(i, 3000) || !TEST_uint_eq(atomic_load(&f.first_width), 1))
        goto end;
    if (idx == 1)
        OSSL_sleep(1000);
    mlx_pool_get_stats(f.pool, &after);
    ok = TEST_uint64_t_eq(before.wakeups, after.wakeups)
        && TEST_uint64_t_eq(after.two_mod, 0) && TEST_size_t_eq(after.grid_n, 0)
        && TEST_size_t_le(after.peak_keys * MLX_POOL_KEY_BYTES, cfg.max_memory_bytes);
end:
    mlx_pool_free(f.pool);
    return ok;
}

/* Exercise the configured use cap, the memory cap, and TTL-only reuse. */
static int test_grid_rollover(int scenario)
{
    MLX_POOL_CONFIG cfg = MLX_POOL_CONFIG_DEFAULT;
    FIXTURE f;
    MLX_POOL_STATS s;
    LEASE first = { 0 }, other = { 0 }, *lease;
    unsigned int cells[4][4] = { { 0 } };
    unsigned int dim = scenario == 3 ? 3 : 4;
    unsigned int i, j, l, r;
    int ok = 0;

    cfg.max_memory_bytes = 13 * MLX_POOL_KEY_BYTES;
    cfg.max_key_ttl_ms = 100;
    if (scenario == 2)
        cfg.max_uses = 0;
    if (scenario == 3)
        cfg.max_uses = 3;
    if (!fixture_init(&f, &cfg, 1, 5))
        return 0;
    if (!checkout_is(f.pool, MLX_WIRE_1MOD) || !await_state(f.pool, 4, 0, 0))
        goto end;
    for (i = 0; i < dim * dim; ++i) {
        /* Publish the next diagonal while the preceding shell is draining. */
        if (i == 2 || (dim == 4 && i == 5)) {
            atomic_fetch_add(&f.permits, 2);
            if (!await_state(f.pool, 2, i == 2 ? 2 : 3, 0))
                goto end;
        }
        lease = i == 0 ? &first : &other;
        if (!TEST_int_eq(take(f.pool, lease), MLX_WIRE_2MOD))
            goto end;
        l = lease->left->s_reject[0];
        r = lease->right->s_reject[0];
        if (!TEST_uint_ge(l, 2) || !TEST_uint_le(l, 8) || !TEST_uint_eq(l % 2, 0)
            || !TEST_uint_ge(r, 3) || !TEST_uint_le(r, 9) || !TEST_uint_eq(r % 2, 1)
            || !TEST_ptr(lease->left->blinding_lock) || !TEST_ptr(lease->right->blinding_lock))
            goto end;
        l = (l - 2) / 2;
        r = (r - 3) / 2;
        if (!TEST_uint_eq(cells[l][r]++, 0))
            goto end;
        if ((i == 0 || i == 1 || i == 4 || i == 9) && !TEST_uint_eq(l, r))
            goto end;
        mlx_pool_get_stats(f.pool, &s);
        if (i == 2 || i == 3 || (dim == 4 && i >= 5 && i < 9)) {
            if (!TEST_size_t_eq(s.fresh, 2) || !TEST_uint_eq(s.reusing, 1))
                goto end;
        }
        if (lease == &other)
            drop(&other);
    }
    for (i = 0; i < dim; ++i) {
        for (j = 0; j < dim; ++j)
            if (!TEST_uint_eq(cells[i][j], 1))
                goto end;
    }
    if (!TEST_size_t_eq(s.grid_n, dim) || !TEST_size_t_eq(s.grid_n, s.grid_cap)
        || !TEST_size_t_ge(s.max_keys - 2 * s.grid_n, s.reserve + 1))
        goto end;
    if (scenario == 1) {
        advance(&f, 101);
        if (!await_state(f.pool, 0, 0, 0))
            goto end;
    }
    atomic_fetch_add(&f.permits, 1);
    if (!checkout_is(f.pool, MLX_WIRE_1MOD))
        goto end;
    mlx_pool_shutdown(f.pool);
    ok = TEST_uint_eq(first.left->s_reject[0], 2)
        && TEST_uint_eq(first.right->s_reject[0], 3);
end:
    drop(&first);
    drop(&other);
    mlx_pool_free(f.pool);
    return ok;
}

static int test_recovery(void)
{
    MLX_POOL_CONFIG cfg = MLX_POOL_CONFIG_DEFAULT;
    FIXTURE f;
    MLX_POOL_STATS s;
    int ok = 0;

    cfg.max_memory_bytes = 16 * MLX_POOL_KEY_BYTES;
    if (!fixture_init(&f, &cfg, 1, 5))
        return 0;
    if (!checkout_is(f.pool, MLX_WIRE_1MOD) || !await_state(f.pool, 4, 0, 0)
        || !checkout_is(f.pool, MLX_WIRE_2MOD) || !checkout_is(f.pool, MLX_WIRE_2MOD))
        goto end;
    mlx_pool_get_stats(f.pool, &s);
    atomic_fetch_add(&f.permits, s.high_water - 1);
    if (!await_state(f.pool, s.high_water - 1, 2, 0)
        || !checkout_is(f.pool, MLX_WIRE_2MOD)
        || !await_state(f.pool, s.high_water - 1, 2, 0))
        goto end;
    atomic_fetch_add(&f.permits, 1);
    if (!await_state(f.pool, s.high_water, 0, 0))
        goto end;
    mlx_pool_get_stats(f.pool, &s);
    ok = TEST_size_t_eq(s.reserve, 4) && checkout_is(f.pool, MLX_WIRE_1MOD);
end:
    mlx_pool_free(f.pool);
    return ok;
}

typedef struct {
    LEASE lease;
    atomic_int done;
} REQUEST;

static void *run_request(void *arg)
{
    REQUEST *req = arg;

    take(req->lease.pool, &req->lease);
    atomic_store(&req->done, 1);
    return NULL;
}

/* Refill, burst overflow, deadline expiry, and a scalar Flight-2 floor. */
static int test_gate(int scenario)
{
    MLX_POOL_CONFIG cfg = MLX_POOL_CONFIG_DEFAULT;
    FIXTURE f;
    REQUEST req = { 0 };
    MLX_POOL_STATS s;
    pthread_t thread;
    uint64_t start;
    unsigned int i;
    int started = 0, expected = MLX_WIRE_2MOD, ok = 0;

    cfg.max_memory_bytes = 16 * MLX_POOL_KEY_BYTES;
    cfg.max_pfs_latency_ms = scenario == 3 ? 0 : 1;
    if (!fixture_init(&f, &cfg, 1, 5))
        return 0;
    if (!checkout_is(f.pool, MLX_WIRE_1MOD) || !await_state(f.pool, 4, 0, 0))
        goto end;
    if (scenario == 3) {
        start = mlx_pool_decap_start(f.pool);
        advance(&f, 2);
        mlx_pool_decap_end(f.pool, MLX_WIRE_1MOD, start);
        start = mlx_pool_decap_start(f.pool);
        advance(&f, 6);
        mlx_pool_decap_end(f.pool, MLX_WIRE_2MOD, start);
        mlx_pool_get_stats(f.pool, &s);
        ok = TEST_uint64_t_eq(s.eff_wait_ns, 0) && checkout_is(f.pool, MLX_WIRE_2MOD);
        goto end;
    }
    req.lease.pool = f.pool;
    if (!TEST_int_eq(pthread_create(&thread, NULL, run_request, &req), 0))
        goto end;
    started = 1;
    if (!await_state(f.pool, 4, 0, 1))
        goto end;
    switch (scenario) {
    case 0:
        atomic_fetch_add(&f.permits, 1);
        expected = MLX_WIRE_1MOD;
        break;
    case 1:
        if (!checkout_is(f.pool, MLX_WIRE_2MOD))
            goto end;
        break;
    case 2:
        advance(&f, 2);
        break;
    }
    for (i = 0; i < 3000 && !atomic_load(&req.done); ++i)
        OSSL_sleep(1);
    if (!TEST_int_eq(atomic_load(&req.done), 1)
        || !TEST_int_eq(req.lease.mode, expected))
        goto end;
    mlx_pool_get_stats(f.pool, &s);
    ok = TEST_size_t_eq(s.reserve, 4);
end:
    mlx_pool_shutdown(f.pool);
    if (started)
        pthread_join(thread, NULL);
    drop(&req.lease);
    mlx_pool_free(f.pool);
    return ok;
}

static int test_veto(void)
{
    MLX_POOL_CONFIG cfg = MLX_POOL_CONFIG_DEFAULT;
    FIXTURE f;
    MLX_POOL_STATS s;
    LEASE held[10] = { { 0 } };
    size_t i;
    int ok = 0;

    cfg.max_memory_bytes = 13 * MLX_POOL_KEY_BYTES;
    if (!fixture_init(&f, &cfg, 1, 5))
        return 0;
    if (!TEST_int_eq(take(f.pool, &held[0]), MLX_WIRE_1MOD)
        || !await_state(f.pool, 4, 0, 0))
        goto end;
    for (i = 1; i < 10; ++i) {
        if (i == 5) {
            atomic_fetch_add(&f.permits, 2);
            if (!await_state(f.pool, 2, 2, 0))
                goto end;
        }
        if (!TEST_int_eq(take(f.pool, &held[i]), MLX_WIRE_2MOD))
            goto end;
    }
    for (i = 0; i < 4; ++i) {
        uint64_t start = mlx_pool_decap_start(f.pool);

        advance(&f, 25);
        mlx_pool_decap_end(f.pool, MLX_WIRE_2MOD, start);
    }
    mlx_pool_get_stats(f.pool, &s);
    if (!TEST_uint_eq(s.veto, 1)
        || !TEST_size_t_eq(s.grid_n, 0))
        goto end;
    atomic_fetch_add(&f.permits, 2);
    ok = await_state(f.pool, 2, 0, 0) && checkout_is(f.pool, MLX_WIRE_1MOD);
end:
    for (i = 0; i < 10; ++i)
        drop(&held[i]);
    mlx_pool_free(f.pool);
    return ok;
}

static int test_expiry_during_generation(void)
{
    MLX_POOL_CONFIG cfg = MLX_POOL_CONFIG_DEFAULT;
    FIXTURE f;
    LEASE held = { 0 };
    int ok = 0;

    cfg.max_key_ttl_ms = 10;
    if (!fixture_init(&f, &cfg, 1, 3))
        return 0;
    if (!checkout_is(f.pool, MLX_WIRE_1MOD) || !await_state(f.pool, 2, 0, 0)
        || !TEST_int_eq(take(f.pool, &held), MLX_WIRE_2MOD))
        goto end;
    advance(&f, 11);
    ok = await_state(f.pool, 0, 0, 0) && TEST_uint_eq(held.left->s_reject[0], 2);
end:
    drop(&held);
    mlx_pool_free(f.pool);
    return ok;
}

static int test_native_timers(void)
{
    MLX_POOL_CONFIG cfg = MLX_POOL_CONFIG_DEFAULT;
    FIXTURE f;
    REQUEST req = { 0 };
    pthread_t thread;
    OSSL_TIME start;
    uint64_t elapsed;
    unsigned int i;
    int started = 0, ok = 0;

    cfg.max_pfs_latency_ms = 100;
    cfg.max_key_ttl_ms = 50;
    if (!fixture_init_workers(&f, &cfg, 1, 5, 1, NULL))
        return 0;
    if (!checkout_is(f.pool, MLX_WIRE_1MOD) || !await_state(f.pool, 4, 0, 0))
        goto end;
    start = ossl_time_now();
    req.lease.pool = f.pool;
    if (!TEST_int_eq(pthread_create(&thread, NULL, run_request, &req), 0))
        goto end;
    started = 1;
    for (i = 0; i < 3000 && !atomic_load(&req.done); ++i)
        OSSL_sleep(1);
    elapsed = ossl_time2ms(ossl_time_subtract(ossl_time_now(), start));
    if (!TEST_int_eq(atomic_load(&req.done), 1) || !TEST_int_eq(req.lease.mode, MLX_WIRE_2MOD)
        || !TEST_uint64_t_ge(elapsed, cfg.max_pfs_latency_ms))
        goto end;
    ok = await_state(f.pool, 2, 0, 0) && TEST_uint_eq(req.lease.left->s_reject[0], 2);
end:
    mlx_pool_shutdown(f.pool);
    if (started)
        pthread_join(thread, NULL);
    drop(&req.lease);
    mlx_pool_free(f.pool);
    return ok;
}

/* Four completions per tick model several workers finishing in one clock tick. */
static int test_aggregate_rates(void)
{
    MLX_POOL_CONFIG cfg = MLX_POOL_CONFIG_DEFAULT;
    FIXTURE f;
    MLX_POOL_STATS s;
    uint64_t starts[4];
    unsigned int i, j;
    int ok = 0;

    cfg.max_uses = 1;
    if (!fixture_init(&f, &cfg, 1, 65))
        return 0;
    f.keys_per_tick = 4;
    if (!checkout_is(f.pool, MLX_WIRE_1MOD) || !await_state(f.pool, 64, 0, 0))
        goto end;
    for (i = 0; i < 128; ++i) {
        for (j = 0; j < 4; ++j)
            starts[j] = mlx_pool_decap_start(f.pool);
        advance(&f, 1);
        for (j = 0; j < 4; ++j)
            mlx_pool_decap_end(f.pool, 1, starts[j]);
    }
    mlx_pool_get_stats(f.pool, &s);
    if (!TEST_double_gt(s.gen_rate, 3000) || !TEST_double_lt(s.gen_rate, 5000)
        || !TEST_double_gt(s.decap_rate, 3000) || !TEST_double_lt(s.decap_rate, 5000)
        || !TEST_uint64_t_eq(s.decap_1mod_ns, OSSL_TIME_MS))
        goto end;
    advance(&f, 1000);
    starts[0] = mlx_pool_decap_start(f.pool);
    advance(&f, 1);
    mlx_pool_decap_end(f.pool, 1, starts[0]);
    mlx_pool_get_stats(f.pool, &s);
    ok = TEST_uint_eq(s.veto, 0)
        && TEST_uint64_t_eq(s.decap_1mod_ns, OSSL_TIME_MS);
end:
    mlx_pool_free(f.pool);
    return ok;
}

static int await_generating(MLX_POOL *p, size_t generating)
{
    MLX_POOL_STATS s;

    for (unsigned int i = 0; i < 3000; ++i) {
        mlx_pool_get_stats(p, &s);
        if (s.generating == generating)
            return 1;
        OSSL_sleep(1);
    }
    return TEST_size_t_eq(s.generating, generating);
}

static int test_worker_feedback(void)
{
    MLX_POOL_CONFIG cfg = MLX_POOL_CONFIG_DEFAULT;
    FIXTURE f;
    MLX_POOL_STATS s;
    uint64_t start;
    unsigned int i;
    int ok = 0;

    cfg.max_memory_bytes = 16 * MLX_POOL_KEY_BYTES;
    cfg.max_uses = 1;
    if (!fixture_init_workers(&f, &cfg, 1, 64, 4, test_clock))
        return 0;
    if (!checkout_is(f.pool, MLX_WIRE_1MOD) || !await_state(f.pool, 16, 0, 0))
        goto end;
    atomic_store(&f.permits, 0);
    mlx_pool_get_stats(f.pool, &s);
    start = mlx_pool_decap_start(f.pool);
    for (i = 0; i < 16; ++i) {
        if (!checkout_is(f.pool, MLX_WIRE_1MOD))
            goto end_decap;
        if (i == 7 && !await_generating(f.pool, s.eff_cpus > 4 ? 4 : s.eff_cpus - 1))
            goto end_decap;
    }
    ok = await_generating(f.pool, 4);
end_decap:
    mlx_pool_decap_end(f.pool, 1, start);
end:
    mlx_pool_free(f.pool);
    return ok;
}

#if defined(__linux__) && defined(CPU_COUNT)
static int test_first_checkout_affinity(void)
{
    MLX_POOL_CONFIG cfg = MLX_POOL_CONFIG_DEFAULT;
    MLX_POOL_STATS stats;
    FIXTURE f;
    cpu_set_t saved, one;
    int cpu, ok;

    if (sched_getaffinity(0, sizeof(saved), &saved) < 0)
        return 0;
    if (CPU_COUNT(&saved) < 2)
        return TEST_skip("Need two available CPUs to narrow the startup mask");
    if (!fixture_init_workers(&f, &cfg, 1, 1, 0, test_clock))
        return 0;
    CPU_ZERO(&one);
    for (cpu = 0; !CPU_ISSET(cpu, &saved); ++cpu)
        continue;
    CPU_SET(cpu, &one);
    ok = sched_setaffinity(0, sizeof(one), &one) == 0
        && checkout_is(f.pool, MLX_WIRE_1MOD);
    mlx_pool_get_stats(f.pool, &stats);
    ok = (sched_setaffinity(0, sizeof(saved), &saved) == 0) && ok
        && TEST_size_t_eq(stats.eff_cpus, 1) && TEST_size_t_eq(stats.workers, 1);
    mlx_pool_free(f.pool);
    return ok;
}
#endif

typedef struct {
    MLX_POOL_SINK sink;
    pthread_t thread;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    size_t width, depth, peak_batches, peak_reserved;
    uint64_t sequence;
    atomic_uint_fast64_t now;
    int stop;
} ASYNC_FIXTURE;

static uint64_t async_clock(void *arg)
{
    ASYNC_FIXTURE *a = arg;

    return atomic_load(&a->now);
}

static void *submit_batches(void *arg)
{
    ASYNC_FIXTURE *a = arg;
    MLX_TAKAGI_KEY *keys[64];

    pthread_mutex_lock(&a->lock);
    while (!a->stop) {
        MLX_POOL_DEMAND d;
        uint64_t seq = a->sequence;
        MLX_RESERVATION grants[4];
        size_t batches = 0, reserved = 0;

        pthread_mutex_unlock(&a->lock);
        a->sink.query(a->sink.pool, &d);
        while (!d.stopping && batches < a->depth) {
            size_t n = a->sink.reserve(a->sink.pool, a->width, &grants[batches]);

            if (n == 0)
                break;
            ++batches;
            reserved += n;
        }
        if (a->peak_batches < batches)
            a->peak_batches = batches;
        if (a->peak_reserved < reserved)
            a->peak_reserved = reserved;
        for (size_t i = 0; i < batches; i++) {
            size_t n = grants[i].count, count = 0;

            /* A batch takes three ticks; the device completes at most one per tick. */
            if (i == 0)
                atomic_fetch_add(&a->now, (batches > 3 ? batches : 3) * OSSL_TIME_MS);

            while (count < n && (keys[count] = OPENSSL_zalloc(sizeof(*keys[count]))) != NULL)
                count++;
            if (count == 0)
                a->sink.abort(a->sink.pool, grants[i], 1);
            else
                a->sink.publish(a->sink.pool, keys, count, grants[i]);
        }
        pthread_mutex_lock(&a->lock);
        while (!a->stop && batches == 0 && seq == a->sequence)
            pthread_cond_wait(&a->cond, &a->lock);
    }
    pthread_mutex_unlock(&a->lock);
    return NULL;
}

static int start_async(void *arg, const MLX_POOL_SINK *sink)
{
    ASYNC_FIXTURE *a = arg;

    a->sink = *sink;
    return pthread_create(&a->thread, NULL, submit_batches, a) == 0;
}

static void notify_async(void *arg)
{
    ASYNC_FIXTURE *a = arg;

    pthread_mutex_lock(&a->lock);
    ++a->sequence;
    pthread_cond_signal(&a->cond);
    pthread_mutex_unlock(&a->lock);
}

static void stop_async(void *arg)
{
    ASYNC_FIXTURE *a = arg;

    pthread_mutex_lock(&a->lock);
    a->stop = 1;
    pthread_cond_signal(&a->cond);
    pthread_mutex_unlock(&a->lock);
    pthread_join(a->thread, NULL);
}

static int test_async_width(int idx)
{
    static const size_t widths[] = { 1, 2, 4, 16, 64 };
    ASYNC_FIXTURE a = { .lock = PTHREAD_MUTEX_INITIALIZER, .cond = PTHREAD_COND_INITIALIZER };
    MLX_POOL_CONFIG cfg = MLX_POOL_CONFIG_DEFAULT;
    MLX_KEY_BACKEND backend = { idx == 10 ? 32 : widths[idx % 5], NULL,
        start_async, notify_async, stop_async };
    MLX_POOL *p;
    MLX_POOL_STATS s;
    int ok;

    a.width = backend.batch_width;
    a.depth = idx == 10 ? 4 : 1;
    if (idx == 10) {
        cfg.max_uses = 1;
        cfg.max_memory_bytes = 8192 * MLX_POOL_KEY_BYTES;
    }
    if (idx < 5)
        cfg.max_memory_bytes = 9 * MLX_POOL_KEY_BYTES;
    p = mlx_pool_new_ex(NULL, NULL, &cfg, &backend, &a, 1, async_clock, &a);
    ok = TEST_ptr(p) && checkout_is(p, MLX_WIRE_1MOD);
    for (int i = 0; ok && i < 128; i++) {
        LEASE lease = { 0 };

        ok = TEST_int_gt(take(p, &lease), 0);
        drop(&lease);
        mlx_pool_get_stats(p, &s);
        ok = ok && TEST_size_t_le(s.fresh + 2 * s.grid_n + s.reserved, s.max_keys)
            && (idx >= 5 || (TEST_size_t_eq(s.grid_cap, 0) && TEST_uint64_t_eq(s.two_mod, 0)));
    }
    if (ok && idx == 10) {
        /* After the first checkout the final partial batch leaves one slot. */
        ok = await_state(p, 8191, 0, 0);
        mlx_pool_get_stats(p, &s);
    }
    mlx_pool_free(p);
    if (idx == 10)
        ok = ok && TEST_size_t_eq(a.peak_batches, 4) && TEST_size_t_eq(a.peak_reserved, 128)
            && TEST_size_t_ge(s.pipeline_batches, 3) && TEST_size_t_le(s.pipeline_batches, 4);
    pthread_cond_destroy(&a.cond);
    pthread_mutex_destroy(&a.lock);
    return ok;
}

static int test_backend_failure(void)
{
    MLX_POOL_CONFIG cfg = MLX_POOL_CONFIG_DEFAULT;
    FIXTURE f;
    LEASE lease = { 0 };
    int ok;

    if (!fixture_init(&f, &cfg, 2, 4))
        return 0;
    atomic_store(&f.fail_next, 1);
    ok = TEST_int_eq(take(f.pool, &lease), 0);
    ERR_clear_error();
    drop(&lease);
    ok = ok && TEST_int_eq(take(f.pool, &lease), 0);
    ERR_clear_error();
    drop(&lease);
    mlx_pool_free(f.pool);
    return ok;
}

int setup_mlx_pool_controller_tests(void)
{
    ADD_ALL_TESTS(test_pure_and_idle, 3);
    ADD_ALL_TESTS(test_grid_rollover, 4);
    ADD_TEST(test_recovery);
    ADD_ALL_TESTS(test_gate, 4);
    ADD_TEST(test_veto);
    ADD_TEST(test_expiry_during_generation);
    ADD_TEST(test_native_timers);
    ADD_TEST(test_aggregate_rates);
    ADD_TEST(test_worker_feedback);
#if defined(__linux__) && defined(CPU_COUNT)
    ADD_TEST(test_first_checkout_affinity);
#endif
    ADD_ALL_TESTS(test_async_width, 11);
    ADD_TEST(test_backend_failure);
    return 1;
}
#else
static int test_controller(void)
{
    return TEST_skip("The deterministic clock fixture needs C11 atomics");
}

int setup_mlx_pool_controller_tests(void)
{
    ADD_TEST(test_controller);
    return 1;
}
#endif
