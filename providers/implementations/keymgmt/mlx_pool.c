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
#include <time.h>
#include <openssl/err.h>
#include "internal/thread_arch.h"
#include "mlx_backend.h"
#include "mlx_pool.h"

#if defined(__linux__)
# include <sched.h>
#endif
#if defined(OPENSSL_SYS_UNIX)
# include <unistd.h>
#endif
#if !defined(OPENSSL_NO_THREAD_POOL) && !defined(OPENSSL_THREADS_NONE)
# define MLX_POOL_THREADS
#endif

typedef struct {
    double elapsed_ns, units;
    uint64_t last_ns;
} MLX_RATE;

struct mlx_pool_st {
    MLX_POOL_CONFIG cfg;
    MLX_KEY_BACKEND backend;
    MLX_POOL_SINK sink;
    int backend_starting, backend_started, notify_pending;
    void *backend_ctx;
    MLX_CPU_GENERATOR cpu_ctx;
    uint64_t (*clock_ns)(void *);
    void *clock_ctx;
    CRYPTO_REF_COUNT references;
    MLX_ATOMIC_INT shutting_down;
    MLX_ATOMIC_INT active_decaps;
#ifdef MLX_POOL_THREADS
    CRYPTO_MUTEX *lock;
    CRYPTO_CONDVAR *prod_cond, *cons_cond, *expiry_cond;
    CRYPTO_THREAD *expiry_thread;
    CRYPTO_THREAD *threads[8];
#else
    CRYPTO_RWLOCK *lock;
#endif
    MLX_POOL_STATS s;
    size_t max_workers, eff_cpus, eff_batch, max_reserve, initial_diags;
    uint64_t grid_generation;
    int warmed;
    size_t head, retiring;
    MLX_TAKAGI_KEY **ring;
    /* Left keys occupy the first grid_cap slots, right keys the second half. */
    MLX_TAKAGI_KEY **grid;
    uint64_t ttl_ns, latency_ns, created_ns;
    MLX_RATE generation;
    double sample_latency_ns, sample_busy_ns, base_latency_ns;
    size_t sample_batches, probe_windows;
    uint64_t window_start, busy_start, busy_ns, last_decap_end, veto_until;
    uint64_t completions;
    int window_open;
    int latency_miss, pure, failed, joined;
};

static uint64_t monotonic_ns(void *unused)
{
#if defined(CLOCK_MONOTONIC)
    struct timespec t;

    if (clock_gettime(CLOCK_MONOTONIC, &t) == 0)
        return (uint64_t)t.tv_sec * OSSL_TIME_SECOND + t.tv_nsec;
#elif defined(OPENSSL_THREADS_WINNT) && !defined(OPENSSL_THREADS_WINNT_LEGACY)
    return (uint64_t)GetTickCount64() * OSSL_TIME_MS;
#endif
    return ossl_time2ticks(ossl_time_now());
}

static size_t effective_cpus(void)
{
    size_t cpus = 1;
#if defined(__linux__) && defined(CPU_COUNT)
    cpu_set_t cpuset;

    if (sched_getaffinity(0, sizeof(cpuset), &cpuset) == 0)
        cpus = CPU_COUNT(&cpuset);
#elif defined(_SC_NPROCESSORS_ONLN)
    long online = sysconf(_SC_NPROCESSORS_ONLN);

    if (online > 0)
        cpus = (size_t)online;
#elif defined(OPENSSL_THREADS_WINNT)
    DWORD_PTR process, system;

    if (GetProcessAffinityMask(GetCurrentProcess(), &process, &system)) {
        for (cpus = 0; process != 0; process &= process - 1)
            ++cpus;
    }
#endif
    return cpus == 0 ? 1 : cpus;
}

#ifdef MLX_POOL_THREADS
static uint64_t add_ns(uint64_t a, uint64_t b)
{
    return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}
#endif

static uint64_t ms_to_ns(uint64_t ms)
{
    return ms > UINT64_MAX / OSSL_TIME_MS ? UINT64_MAX : ms * OSSL_TIME_MS;
}

static uint64_t update_ns(uint64_t old, uint64_t sample)
{
    if (old == 0)
        return sample;
    return sample >= old ? old + (sample - old) / 8 : old - (old - sample) / 8;
}

/* Weight elapsed time and output together, including quiet intervals. */
static double update_rate(MLX_RATE *rate, uint64_t start, uint64_t end, size_t units)
{
    uint64_t previous = rate->units == 0 ? start : rate->last_ns;
    double elapsed = end > previous ? (double)(end - previous) : 0;

    if (rate->units == 0) {
        rate->elapsed_ns = elapsed * 8;
        rate->units = (double)units * 8;
    } else {
        rate->elapsed_ns = rate->elapsed_ns * 0.875 + elapsed;
        rate->units = rate->units * 0.875 + (double)units;
    }
    if (end > rate->last_ns)
        rate->last_ns = end;
    return rate->elapsed_ns == 0 ? 0 : rate->units * OSSL_TIME_SECOND / rate->elapsed_ns;
}

#ifdef MLX_POOL_THREADS
# ifdef OSSL_CONDVAR_HAS_MONOTONIC
#  define timed_cond_new ossl_crypto_condvar_new_monotonic
# else
#  define timed_cond_new ossl_crypto_condvar_new
# endif
# define pool_lock(p) ossl_crypto_mutex_lock((p)->lock)
# define pool_unlock(p) ossl_crypto_mutex_unlock((p)->lock)
# define wake_producers(p) ossl_crypto_condvar_broadcast((p)->prod_cond)
# define wake_consumers(p) ossl_crypto_condvar_broadcast((p)->cons_cond)
#else
# define pool_lock(p) CRYPTO_THREAD_write_lock((p)->lock)
# define pool_unlock(p) CRYPTO_THREAD_unlock((p)->lock)
# define wake_producers(p) ((void)0)
# define wake_consumers(p) ((void)0)
#endif

static uint64_t pool_now(MLX_POOL *p)
{
    return p->clock_ns(p->clock_ctx);
}

static void set_reserve(MLX_POOL *p, size_t reserve)
{
    size_t available = p->s.max_keys - 2 * p->s.grid_n;
    size_t margin = (available - reserve - p->eff_batch + 1) / 2;

    p->s.reserve = reserve;
    p->s.high_water = reserve + (margin == 0 ? 1 : margin);
}


static int veto_active(MLX_POOL *p)
{
    if (p->s.veto && mlx_atomic_load(&p->active_decaps) == 0
        && pool_now(p) - p->last_decap_end >= 500 * OSSL_TIME_MS)
        p->s.veto = 0;
    return p->s.veto;
}

#ifdef MLX_POOL_THREADS
static size_t headroom(MLX_POOL *p)
{
    return p->s.max_keys - p->s.fresh - 2 * p->s.grid_n
        - p->retiring - p->s.reserved;
}

static MLX_TAKAGI_KEY *fresh_pop(MLX_POOL *p)
{
    MLX_TAKAGI_KEY *key = p->ring[p->head];

    p->ring[p->head] = NULL;
    p->head = (p->head + 1) % p->s.max_keys;
    --p->s.fresh;
    return key;
}
#endif

static void update_gen_stats(MLX_POOL *p, size_t count, uint64_t start)
{
    uint64_t now = pool_now(p);
    size_t owned = p->s.fresh + 2 * p->s.grid_n + p->retiring;

    p->s.gen_rate = update_rate(&p->generation, start, now, count);
    p->s.gen_ns = (uint64_t)(p->generation.elapsed_ns / p->generation.units);
    p->s.generated += count;
    if (p->s.peak_keys < owned)
        p->s.peak_keys = owned;
}

#ifdef MLX_POOL_THREADS
/* Wait with the pool lock held. Injected clocks notify on advancement. */
static void wait_until(MLX_POOL *p, CRYPTO_CONDVAR *cv, uint64_t deadline)
{
    uint64_t now = pool_now(p);

    if (deadline <= now && deadline != UINT64_MAX)
        return;
    if (deadline == UINT64_MAX || p->clock_ns != monotonic_ns) {
        ossl_crypto_condvar_wait(cv, p->lock);
    } else {
#ifdef OSSL_CONDVAR_HAS_MONOTONIC
        ossl_crypto_condvar_wait_timeout(cv, p->lock, ossl_ticks2time(deadline));
#else
        OSSL_TIME wall_deadline = ossl_time_add(ossl_time_now(),
            ossl_ticks2time(deadline - now));

        ossl_crypto_condvar_wait_timeout(cv, p->lock, wall_deadline);
#endif
    }
}

static size_t desired_workers(MLX_POOL *p)
{
    size_t active = mlx_atomic_load(&p->active_decaps);

    if (p->s.fresh <= p->s.reserve || p->s.waiters != 0 || active == 0)
        return p->max_workers;
    if (active >= p->eff_cpus)
        return 0;
    return p->eff_cpus - active < p->max_workers ? p->eff_cpus - active : p->max_workers;
}

static size_t batch_count(MLX_POOL *p)
{
    size_t slots = headroom(p);

    if (p->failed || mlx_atomic_load(&p->shutting_down) || slots == 0
        || (p->backend.start == NULL && p->s.generating >= desired_workers(p)))
        return 0;
    if (p->backend.start != NULL && p->s.generating >= p->s.pipeline_batches)
        return 0;
    if (p->s.fresh == 0 && p->s.waiters != 0)
        return 1;
    if (slots < p->eff_batch)
        return p->s.waiters && p->s.fresh < 2 && p->s.reserved == 0 ? slots : 0;
    return p->eff_batch;
}

static void maybe_wake_producers(MLX_POOL *p)
{
    if (p->backend_started && p->backend.notify != NULL && !p->notify_pending) {
        p->notify_pending = 1;
        ossl_crypto_condvar_signal(p->expiry_cond);
    }
    if (p->s.generating < p->s.workers && batch_count(p) != 0)
        wake_producers(p);
}

static uint64_t grid_expiry(MLX_POOL *p)
{
    return p->s.grid_n == 0 ? UINT64_MAX : add_ns(p->created_ns, p->ttl_ns);
}

/* Detached keys still occupy slots until their pool references are released. */
static void retire_grid(MLX_POOL *p, int clean)
{
    MLX_TAKAGI_KEY **keys = p->grid;
    size_t n = p->s.grid_n, i;

    p->retiring += 2 * n;
    p->grid = NULL;
    p->s.grid_n = p->s.pos = p->s.reusing = 0;
    p->s.shell = 1;
    if (clean && p->latency_miss && p->s.reserve < p->max_reserve)
        set_reserve(p, p->s.reserve + 2);
    else if (clean && !p->latency_miss && p->s.reserve > 4)
        set_reserve(p, p->s.reserve - 2);
    else
        set_reserve(p, p->s.reserve);
    p->latency_miss = 0;
    ossl_crypto_condvar_signal(p->expiry_cond);
    wake_consumers(p);
    pool_unlock(p);
    for (i = 0; i < n; ++i) {
        mlx_takagi_key_free(keys[i]);
        mlx_takagi_key_free(keys[p->s.grid_cap + i]);
    }
    OPENSSL_free(keys);
    pool_lock(p);
    p->retiring -= 2 * n;
    maybe_wake_producers(p);
}

/* Called at checkout and by producers, including while consumers are idle. */
static int retire_if_needed(MLX_POOL *p, uint64_t now, int at_checkout)
{
    int veto;

    if (p->s.grid_n == 0)
        return 0;
    veto = veto_active(p);
    if (p->s.fresh < p->s.high_water && now < grid_expiry(p) && !veto
        && !(at_checkout && p->s.grid_n == p->s.grid_cap
            && p->s.shell == p->s.grid_n))
        return 0;
    retire_grid(p, !veto);
    return 1;
}

/* The expiry alarm remains available while every producer is in prime search. */
static CRYPTO_THREAD_RETVAL expiry_timer(void *arg)
{
    MLX_POOL *p = arg;

    pool_lock(p);
    while (!mlx_atomic_load(&p->shutting_down)) {
        uint64_t deadline = grid_expiry(p);

        if (p->notify_pending) {
            p->notify_pending = 0;
            pool_unlock(p);
            p->backend.notify(p->backend_ctx);
            pool_lock(p);
            continue;
        }

        if (p->s.grid_n != 0 && pool_now(p) >= deadline)
            retire_grid(p, 1);
        else
            wait_until(p, p->expiry_cond, deadline);
    }
    pool_unlock(p);
    return 0;
}

static void query_demand(MLX_POOL *p, MLX_POOL_DEMAND *d)
{
    pool_lock(p);
    d->free_slots = headroom(p);
    d->batch_width = p->eff_batch;
    d->active_decaps = mlx_atomic_load(&p->active_decaps);
    d->waiters = p->s.waiters;
    d->outstanding = p->s.reserved;
    d->can_reserve = batch_count(p) != 0;
    d->urgent = p->s.fresh <= p->s.reserve || p->s.waiters != 0;
    d->single_rush = p->s.fresh == 0 && p->s.waiters != 0;
    d->stopping = p->failed || mlx_atomic_load(&p->shutting_down);
    pool_unlock(p);
}

static size_t reserve_locked(MLX_POOL *p, size_t wanted)
{
    size_t count = batch_count(p);

    if (count == 1 && p->s.fresh == 0 && p->s.waiters != 0 && wanted > 1)
        count = headroom(p) < p->eff_batch ? headroom(p) : p->eff_batch;
    if (count > wanted)
        count = wanted;
    if (count == 0)
        return 0;
    if (p->s.generating++ == 0)
        p->generation.last_ns = pool_now(p);
    p->s.reserved += count;
    if (p->s.peak_keys < p->s.max_keys - headroom(p))
        p->s.peak_keys = p->s.max_keys - headroom(p);
    return count;
}

static size_t reserve_slots(MLX_POOL *p, size_t wanted, MLX_RESERVATION *reservation)
{
    size_t count;

    pool_lock(p);
    count = reserve_locked(p, wanted);
    reservation->count = count;
    reservation->start_ns = pool_now(p);
    pool_unlock(p);
    return count;
}

/* The output rate times unloaded batch latency estimates the useful depth.
 * Probe an extra batch periodically to discover additional bandwidth. */
static void tune_pipeline(MLX_POOL *p, MLX_RESERVATION r, uint64_t now)
{
    size_t limit = p->s.max_keys / p->eff_batch;
    size_t depth = p->s.pipeline_batches, target;
    double latency, bdp;

    if (now <= r.start_ns || r.count != p->eff_batch)
        return;
    latency = (double)(now - r.start_ns);
    p->sample_latency_ns += latency;
    p->sample_busy_ns += now - p->generation.last_ns;
    if (++p->sample_batches < 4 * depth)
        return;
    latency = p->sample_latency_ns / p->sample_batches;
    if (depth == 1 || p->base_latency_ns == 0 || latency < p->base_latency_ns)
        p->base_latency_ns = latency;
    if (p->sample_busy_ns > 0) {
        bdp = p->sample_batches * p->base_latency_ns / p->sample_busy_ns;
        target = bdp >= limit ? limit : (size_t)(bdp + 0.5);
        if (target == 0)
            target = 1;
        if (target >= depth && depth < limit && ++p->probe_windows >= 2) {
            target = depth + 1;
            p->probe_windows = 0;
        }
        if (target > depth + 1)
            target = depth + 1;
        p->s.pipeline_batches = target;
    }
    p->sample_batches = 0;
    p->sample_busy_ns = p->sample_latency_ns = 0;
}

static void finish_slots(MLX_POOL *p, MLX_TAKAGI_KEY **keys, size_t count,
    MLX_RESERVATION reservation, int fatal)
{
    pool_lock(p);
    if (reservation.count != 0) {
        --p->s.generating;
        p->s.reserved -= reservation.count;
    }
    p->failed |= fatal;
    if (count != 0 && !p->failed && !mlx_atomic_load(&p->shutting_down)) {
        for (size_t i = 0; i < count; i++) {
            p->ring[(p->head + p->s.fresh++) % p->s.max_keys] = keys[i];
            keys[i] = NULL;
        }
        if (p->backend.start != NULL && count == reservation.count)
            tune_pipeline(p, reservation, pool_now(p));
        update_gen_stats(p, count, p->generation.last_ns);
        if (p->s.grid_n == 0 && p->s.reserved == 0 && headroom(p) < p->eff_batch)
            p->warmed = 1;
    } else {
        for (size_t i = 0; i < count; i++) {
            mlx_takagi_key_free(keys[i]);
            keys[i] = NULL;
        }
    }
    if (!mlx_atomic_load(&p->shutting_down))
        retire_if_needed(p, pool_now(p), 0);
    wake_consumers(p);
    maybe_wake_producers(p);
    pool_unlock(p);
}

static void publish_keys(MLX_POOL *p, MLX_TAKAGI_KEY **keys, size_t count,
    MLX_RESERVATION reservation)
{
    finish_slots(p, keys, count, reservation, 0);
}

static void abort_slots(MLX_POOL *p, MLX_RESERVATION reservation, int fatal)
{
    finish_slots(p, NULL, 0, reservation, fatal);
}

static CRYPTO_THREAD_RETVAL producer(void *arg)
{
    MLX_POOL *p = arg;
    MLX_TAKAGI_KEY **batch = NULL;
    size_t count, i;
    int ok;

    pool_lock(p);
    while (!mlx_atomic_load(&p->shutting_down)) {
        if (retire_if_needed(p, pool_now(p), 0))
            continue;
        count = batch_count(p);
        if (count == 0) {
            wait_until(p, p->prod_cond, UINT64_MAX);
            ++p->s.wakeups;
            continue;
        }
        if (batch == NULL && (batch = OPENSSL_zalloc(p->eff_batch * sizeof(*batch))) == NULL) {
            p->failed = 1;
            wake_consumers(p);
            continue;
        }
        count = reserve_locked(p, count);
        pool_unlock(p);
        ok = p->backend.generate_batch(p->backend_ctx, batch, count,
            &p->shutting_down);
        if (ok)
            publish_keys(p, batch, count, (MLX_RESERVATION){ count, 0 });
        else {
            for (i = 0; i < count; i++) {
                mlx_takagi_key_free(batch[i]);
                batch[i] = NULL;
            }
            abort_slots(p, (MLX_RESERVATION){ count, 0 }, 1);
        }
        pool_lock(p);
    }
    pool_unlock(p);
    OPENSSL_free(batch);
    return 0;
}

static int start_workers(MLX_POOL *p)
{
    size_t i;

    while (p->backend_starting && !mlx_atomic_load(&p->shutting_down))
        ossl_crypto_condvar_wait(p->cons_cond, p->lock);
    if (p->failed || mlx_atomic_load(&p->shutting_down))
        return 0;
    if (p->backend_started)
        return 1;
    if (p->s.workers == 0) {
        if (p->backend.generate_batch == mlx_generate_pool_batch && p->cpu_ctx.records == NULL
            && (p->cpu_ctx.records = mlx_record_store_new(p->s.max_keys)) == NULL)
            return 0;
        if (p->backend.generate_batch == mlx_generate_pool_batch
            && p->cpu_ctx.stage.lock == NULL
            && (p->cpu_ctx.stage.lock = CRYPTO_THREAD_lock_new()) == NULL)
            return 0;
        p->s.eff_cpus = p->eff_cpus = effective_cpus();
        if (p->max_workers == 0)
            p->max_workers = p->eff_cpus < 2 ? 1
                : p->eff_cpus >= 16 ? 8 : p->eff_cpus / 2;
        if (p->backend.start != NULL) {
            int ok;

            p->sink = (MLX_POOL_SINK){ p, query_demand, reserve_slots,
                                      publish_keys, abort_slots };
            p->backend_starting = 1;
            pool_unlock(p);
            ok = p->backend.start(p->backend_ctx, &p->sink);
            pool_lock(p);
            p->backend_starting = 0;
            p->backend_started = ok;
            if (ok && !mlx_atomic_load(&p->shutting_down)) {
                p->expiry_thread = ossl_crypto_thread_native_start(expiry_timer, p, 1);
                ok = p->expiry_thread != NULL;
            }
            p->failed |= !ok;
            wake_consumers(p);
            return ok;
        }
        for (i = 0; i < p->max_workers; ++i) {
            p->threads[i] = ossl_crypto_thread_native_start(producer, p, 1);
            if (p->threads[i] == NULL)
                break;
            ++p->s.workers;
        }
    }
    return p->s.workers != 0;
}
#endif

static int valid_backend(const MLX_KEY_BACKEND *backend)
{
    if (backend == NULL)
        return 1;
    if (backend->batch_width == 0)
        return 0;
    if (backend->generate_batch != NULL)
        return backend->start == NULL && backend->notify == NULL && backend->stop == NULL;
#ifdef MLX_POOL_THREADS
    return backend->start != NULL && backend->notify != NULL && backend->stop != NULL;
#else
    return 0;
#endif
}

MLX_POOL *mlx_pool_new_ex(OSSL_LIB_CTX *libctx, const char *propq,
    const MLX_POOL_CONFIG *cfg, const MLX_KEY_BACKEND *backend, void *backend_ctx,
    size_t workers, uint64_t (*clock_ns)(void *), void *clock_ctx)
{
    static const MLX_POOL_CONFIG defaults = MLX_POOL_CONFIG_DEFAULT;
    MLX_POOL *p;
    size_t half;

    if (cfg == NULL)
        cfg = &defaults;
    if (cfg->max_memory_bytes / MLX_POOL_KEY_BYTES < 2 || workers > 8
        || !valid_backend(backend)) {
        ERR_raise(ERR_LIB_CRYPTO, ERR_R_PASSED_INVALID_ARGUMENT);
        return NULL;
    }
    if ((p = OPENSSL_zalloc(sizeof(*p))) == NULL)
        return NULL;
    if (!CRYPTO_NEW_REF(&p->references, 1)) {
        OPENSSL_free(p);
        return NULL;
    }
    if (!mlx_atomic_init(&p->shutting_down) || !mlx_atomic_init(&p->active_decaps))
        goto err;
    p->clock_ns = clock_ns != NULL ? clock_ns : monotonic_ns;
    p->clock_ctx = clock_ctx;
    p->cpu_ctx.key.libctx = libctx;
    if (propq != NULL && (p->cpu_ctx.key.propq = OPENSSL_strdup(propq)) == NULL)
        goto err;
    if (backend == NULL) {
        p->backend.batch_width = mlx_key_batch_width();
        p->backend.generate_batch = mlx_generate_pool_batch;
        p->backend_ctx = &p->cpu_ctx;
    } else {
        p->backend = *backend;
        p->backend_ctx = backend_ctx;
    }
    p->cfg = *cfg;
    p->s.pipeline_batches = 1;
    p->s.max_keys = cfg->max_memory_bytes / MLX_POOL_KEY_BYTES;
    half = p->s.max_keys / 2;
    p->max_workers = workers;
    p->pure = cfg->max_uses == 1 || cfg->max_uses == 2
        || cfg->max_pfs_latency_ms == UINT64_MAX;
    p->ttl_ns = ms_to_ns(cfg->max_key_ttl_ms);
    p->latency_ns = ms_to_ns(cfg->max_pfs_latency_ms);
    p->eff_batch = p->s.max_keys / 4;
    if (p->eff_batch == 0)
        p->eff_batch = 1;
    if (p->eff_batch > p->backend.batch_width)
        p->eff_batch = p->backend.batch_width;
    p->max_reserve = (p->s.max_keys / 4) & ~(size_t)1;
    if (p->max_reserve < 4)
        p->max_reserve = 4;
    if (p->s.max_keys > p->max_reserve + p->eff_batch)
        p->s.grid_cap = (p->s.max_keys - p->max_reserve - p->eff_batch) / 2;
    if (cfg->max_uses && p->s.grid_cap > cfg->max_uses)
        p->s.grid_cap = cfg->max_uses;
    if (p->s.grid_cap < 3)
        p->pure = 1;
    p->s.shell = 1;
#ifdef MLX_POOL_THREADS
    if ((p->lock = ossl_crypto_mutex_new()) == NULL
        || (p->prod_cond = ossl_crypto_condvar_new()) == NULL
        || (p->expiry_cond = timed_cond_new()) == NULL
        || (p->cons_cond = timed_cond_new()) == NULL)
        goto err;
#else
    p->pure = 1;
    if ((p->lock = CRYPTO_THREAD_lock_new()) == NULL)
        goto err;
#endif
    if (p->pure) {
        p->s.grid_cap = p->max_reserve = 0;
        p->eff_batch = p->backend.batch_width < half ? p->backend.batch_width : half;
        set_reserve(p, 0);
    } else {
        size_t initial = p->eff_batch < 2 ? 4 : 2 * p->eff_batch;

        set_reserve(p, initial < p->max_reserve ? initial : p->max_reserve);
    }
    if ((p->ring = OPENSSL_zalloc(p->s.max_keys * sizeof(*p->ring))) == NULL)
        goto err;
    return p;
err:
    mlx_atomic_free(&p->active_decaps);
    mlx_atomic_free(&p->shutting_down);
    CRYPTO_FREE_REF(&p->references);
    OPENSSL_free(p->cpu_ctx.key.propq);
#ifdef MLX_POOL_THREADS
    ossl_crypto_condvar_free(&p->expiry_cond);
    ossl_crypto_condvar_free(&p->prod_cond);
    ossl_crypto_condvar_free(&p->cons_cond);
    ossl_crypto_mutex_free(&p->lock);
#else
    CRYPTO_THREAD_lock_free(p->lock);
#endif
    OPENSSL_free(p);
    return NULL;
}

MLX_POOL *mlx_pool_new(OSSL_LIB_CTX *libctx, const char *propq,
    const MLX_POOL_CONFIG *cfg)
{
    return mlx_pool_new_ex(libctx, propq, cfg, NULL, NULL, 0, NULL, NULL);
}

const MLX_POOL_CONFIG *mlx_pool_get0_config(const MLX_POOL *p)
{
    return &p->cfg;
}

int mlx_pool_up_ref(MLX_POOL *p)
{
    int refs;

    return p != NULL && CRYPTO_UP_REF(&p->references, &refs);
}

void mlx_pool_shutdown(MLX_POOL *p)
{
    if (p == NULL)
        return;
    pool_lock(p);
#ifdef MLX_POOL_THREADS
    if (!mlx_atomic_load(&p->shutting_down)) {
        size_t i, n = p->s.workers;

        mlx_atomic_store(&p->shutting_down, 1);
        while (p->backend_starting)
            ossl_crypto_condvar_wait(p->cons_cond, p->lock);

        wake_producers(p);
        ossl_crypto_condvar_signal(p->expiry_cond);
        wake_consumers(p);
        pool_unlock(p);
        for (i = 0; i < n; ++i) {
            ossl_crypto_thread_native_join(p->threads[i], NULL);
            ossl_crypto_thread_native_clean(p->threads[i]);
        }
        if (p->expiry_thread != NULL) {
            ossl_crypto_thread_native_join(p->expiry_thread, NULL);
            ossl_crypto_thread_native_clean(p->expiry_thread);
        }
        if (p->backend_started)
            p->backend.stop(p->backend_ctx);
        pool_lock(p);
        p->s.workers = 0;
        ossl_mlx_prime_stage_cleanup(&p->cpu_ctx.stage);
        while (p->s.fresh != 0)
            mlx_takagi_key_free(fresh_pop(p));
        if (p->grid != NULL)
            retire_grid(p, 0);
        p->joined = 1;
        wake_consumers(p);
    } else {
        while (!p->joined)
            ossl_crypto_condvar_wait(p->cons_cond, p->lock);
    }
#else
    mlx_atomic_store(&p->shutting_down, 1);
#endif
    pool_unlock(p);
}

void mlx_pool_free(MLX_POOL *p)
{
    int refs;

    if (p == NULL || !CRYPTO_DOWN_REF(&p->references, &refs) || refs != 0)
        return;
    mlx_pool_shutdown(p);
#ifdef MLX_POOL_THREADS
    ossl_crypto_condvar_free(&p->expiry_cond);
    ossl_crypto_condvar_free(&p->prod_cond);
    ossl_crypto_condvar_free(&p->cons_cond);
    ossl_crypto_mutex_free(&p->lock);
#else
    CRYPTO_THREAD_lock_free(p->lock);
#endif
    mlx_atomic_free(&p->active_decaps);
    mlx_atomic_free(&p->shutting_down);
    mlx_record_store_close(p->cpu_ctx.records);
    OPENSSL_free(p->ring);
    OPENSSL_free(p->cpu_ctx.key.propq);
    CRYPTO_FREE_REF(&p->references);
    OPENSSL_free(p);
}

#ifdef MLX_POOL_THREADS
static void consumer_wait(MLX_POOL *p, uint64_t deadline)
{
    ++p->s.waiters;
    maybe_wake_producers(p);
    wait_until(p, p->cons_cond, deadline);
    --p->s.waiters;
}

/* Take both handshake references before making the grid cell visible. */
static int take_cell(MLX_TAKAGI_KEY *l, MLX_TAKAGI_KEY *r,
    MLX_TAKAGI_KEY **left, MLX_TAKAGI_KEY **right)
{
    if (!mlx_takagi_key_up_ref(l))
        return 0;
    if (!mlx_takagi_key_up_ref(r)) {
        mlx_takagi_key_free(l);
        return 0;
    }
    *left = l;
    *right = r;
    return 1;
}

static int grow_grid(MLX_POOL *p, MLX_TAKAGI_KEY **left, MLX_TAKAGI_KEY **right)
{
    MLX_TAKAGI_KEY *l = fresh_pop(p), *r = fresh_pop(p);
    size_t k = p->s.grid_n;

    if (!mlx_takagi_key_share(l) || !mlx_takagi_key_share(r)
        || !take_cell(l, r, left, right)) {
        mlx_takagi_key_free(l);
        mlx_takagi_key_free(r);
        if (k == 0) {
            OPENSSL_free(p->grid);
            p->grid = NULL;
        }
        return 0;
    }
    p->grid[k] = l;
    p->grid[p->s.grid_cap + k] = r;
    ++p->s.grid_n;
    set_reserve(p, p->s.reserve);
    if (p->s.grid_n >= p->initial_diags)
        p->s.reusing = 1;
    if (k == 0)
        ossl_crypto_condvar_signal(p->expiry_cond);
    return MLX_WIRE_2MOD;
}

static int next_off_diagonal(MLX_POOL *p, MLX_TAKAGI_KEY **left,
    MLX_TAKAGI_KEY **right)
{
    size_t s = p->s.shell, pos = p->s.pos;
    size_t l = pos < s ? s : pos - s;
    size_t r = pos < s ? pos : s;

    if (!take_cell(p->grid[l], p->grid[p->s.grid_cap + r], left, right))
        return 0;
    if (++p->s.pos == 2 * s) {
        ++p->s.shell;
        p->s.pos = 0;
    }
    return MLX_WIRE_2MOD;
}

static int checkout_locked(MLX_POOL *p, MLX_TAKAGI_KEY **left,
    MLX_TAKAGI_KEY **right, uint64_t start)
{
    uint64_t deadline = add_ns(start, p->latency_ns), now;
    uint64_t stalled_grid = 0, stall_start = 0;

    if (mlx_atomic_load(&p->shutting_down) || !start_workers(p))
        return 0;
    while (!p->failed && !mlx_atomic_load(&p->shutting_down)) {
        now = pool_now(p);
        if (retire_if_needed(p, now, 1))
            continue;
        if (p->s.grid_n == 0 && (p->pure || veto_active(p)
                || p->s.fresh > p->s.reserve || p->s.fresh < 2
                || (p->s.one_mod + p->s.two_mod == 0 && p->s.waiters == 0))) {
            if (p->s.fresh != 0 && (p->pure || veto_active(p)
                    || p->s.fresh >= 2 || p->s.waiters == 0)) {
                if (veto_active(p))
                    ++p->s.veto_one_mod;
                *left = fresh_pop(p);
                return MLX_WIRE_1MOD;
            }
            if (p->failed)
                return 0;
            consumer_wait(p, UINT64_MAX);
            continue;
        }
        if (p->s.grid_n == 0) {
            /* Division keeps the queue estimate representable for long waits. */
            if (now < deadline && p->s.generated != 0
                && p->s.gen_ns <= (deadline - now)
                    / (p->s.reserve - p->s.fresh + p->s.waiters + 1)) {
                consumer_wait(p, deadline);
                continue;
            }
            if (p->expiry_thread == NULL
                && (p->expiry_thread = ossl_crypto_thread_native_start(expiry_timer, p, 1)) == NULL)
                return 0;
            if ((p->grid = OPENSSL_zalloc(2 * p->s.grid_cap * sizeof(*p->grid))) == NULL)
                return 0;
            p->created_ns = now;
            ++p->grid_generation;
            p->initial_diags = p->s.fresh / 2;
            if (p->initial_diags > p->s.grid_cap)
                p->initial_diags = p->s.grid_cap;
            wake_consumers(p);
        }
        if ((!p->s.reusing && p->s.grid_n < p->s.grid_cap && p->s.fresh >= 2)
            || (p->s.shell >= p->s.grid_n && p->s.grid_n < p->s.grid_cap)) {
            if (p->s.fresh < 2) {
                if (p->failed)
                    return 0;
                if (p->warmed && stalled_grid != p->grid_generation) {
                    stalled_grid = p->grid_generation;
                    stall_start = now;
                }
                consumer_wait(p, grid_expiry(p));
                if (p->s.grid_n && stalled_grid == p->grid_generation
                    && pool_now(p) - stall_start > p->latency_ns)
                    p->latency_miss = 1;
                continue;
            }
            return grow_grid(p, left, right);
        }
        p->s.reusing = 1;
        return next_off_diagonal(p, left, right);
    }
    return 0;
}
#endif

int mlx_pool_checkout(MLX_POOL *p, MLX_TAKAGI_KEY **left, MLX_TAKAGI_KEY **right)
{
    int mode;
    uint64_t start;

    if (left == NULL || right == NULL || !mlx_pool_up_ref(p))
        return 0;
    *left = *right = NULL;
    start = pool_now(p);
    pool_lock(p);
#ifdef MLX_POOL_THREADS
    mode = checkout_locked(p, left, right, start);
#else
    {

        mode = !mlx_atomic_load(&p->shutting_down)
            && p->backend.generate_batch(p->backend_ctx, left, 1, &p->shutting_down);
        if (mode == MLX_WIRE_1MOD)
            update_gen_stats(p, 1, start);
    }
#endif
    if (mode != 0) {
        ++p->s.in_flight;
        if (mode == MLX_WIRE_1MOD)
            ++p->s.one_mod;
        else
            ++p->s.two_mod;
#ifdef MLX_POOL_THREADS
        maybe_wake_producers(p);
#endif
    }
    pool_unlock(p);
    if (!mode) {
        mlx_pool_free(p);
        ERR_raise(ERR_LIB_CRYPTO, ERR_R_OPERATION_FAIL);
    }
    return mode;
}

void mlx_pool_release(MLX_POOL *p)
{
    if (p == NULL)
        return;
    pool_lock(p);
    --p->s.in_flight;
    pool_unlock(p);
    mlx_pool_free(p);
}

uint64_t mlx_pool_decap_start(MLX_POOL *p)
{
    uint64_t now;

    if (p == NULL)
        return 0;
    pool_lock(p);
    now = pool_now(p);
    if (mlx_atomic_load(&p->active_decaps) == 0) {
        if (!p->window_open || now - p->last_decap_end >= 500 * OSSL_TIME_MS) {
            veto_active(p);
            p->window_start = now;
            p->busy_ns = p->completions = 0;
            p->window_open = 1;
        }
        p->busy_start = now;
    }
    mlx_atomic_add(&p->active_decaps, 1);
#ifdef MLX_POOL_THREADS
    if (p->backend_started)
        maybe_wake_producers(p);
#endif
    pool_unlock(p);
    return now;
}

void mlx_pool_decap_end(MLX_POOL *p, unsigned int n_mod, uint64_t start)
{
    uint64_t now, elapsed, *cost;
    int active, old_veto;

    if (p == NULL)
        return;
    pool_lock(p);
    now = pool_now(p);
    mlx_atomic_add(&p->active_decaps, -1);
    active = mlx_atomic_load(&p->active_decaps);
    if (active == 0) {
        p->last_decap_end = now;
        p->busy_ns += now - p->busy_start;
    }
    cost = n_mod == MLX_WIRE_2MOD ? &p->s.decap_2mod_ns : &p->s.decap_1mod_ns;
    *cost = update_ns(*cost, now > start ? now - start : 1);
    ++p->s.decaps_seen;
    ++p->completions;
    elapsed = now - p->window_start;
    old_veto = p->s.veto;
    if ((elapsed >= 100 * OSSL_TIME_MS && p->completions >= 4)
        || elapsed >= OSSL_TIME_SECOND) {
        double busy, ratio = 1;

        if (active != 0) {
            p->busy_ns += now - p->busy_start;
            p->busy_start = now;
        }
        busy = (double)p->busy_ns / elapsed;
        p->s.decap_rate = (double)p->completions * OSSL_TIME_SECOND / elapsed;
        if (p->s.decap_1mod_ns && p->s.decap_2mod_ns > p->s.decap_1mod_ns)
            ratio = (double)p->s.decap_1mod_ns / p->s.decap_2mod_ns;
        if (!old_veto && p->completions >= 4 && busy >= 0.70
            && p->s.decap_rate < 0.85 * p->s.gen_rate) {
            p->s.veto = 1;
            p->veto_until = now > UINT64_MAX - 500 * OSSL_TIME_MS
                ? UINT64_MAX : now + 500 * OSSL_TIME_MS;
        } else if (old_veto && now >= p->veto_until
                && (busy < 0.50 || (p->s.gen_rate > 0
                                    && p->s.decap_rate * ratio > 1.05 * p->s.gen_rate))) {
            p->s.veto = 0;
        }
        p->window_start = now;
        p->busy_ns = p->completions = 0;
    }
#ifdef MLX_POOL_THREADS
    if (p->s.veto != old_veto) {
        if (p->s.veto && p->s.grid_n != 0)
            retire_grid(p, 0);
        wake_consumers(p);
    }
    maybe_wake_producers(p);
#endif
    pool_unlock(p);
}

void mlx_pool_get_stats(MLX_POOL *p, MLX_POOL_STATS *stats)
{
    pool_lock(p);
    *stats = p->s;
    stats->active_decaps = mlx_atomic_load(&p->active_decaps);
    stats->veto = veto_active(p);
    stats->eff_wait_ns = p->latency_ns;
    pool_unlock(p);
}

void mlx_pool_notify(MLX_POOL *p)
{
    pool_lock(p);
    wake_consumers(p);
    wake_producers(p);
#ifdef MLX_POOL_THREADS
    ossl_crypto_condvar_signal(p->expiry_cond);
#endif
    pool_unlock(p);
}
