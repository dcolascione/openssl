/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef _GNU_SOURCE
# define _GNU_SOURCE
#endif
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>
#include <openssl/err.h>
#include "crypto/evp.h"
#include "providers/implementations/keymgmt/mlx_pool.h"

int rsa_pool_bench(const char *mode, int rate, int count);
int rsa_bench_share_refill(int workers, void (*counting)(int), uint64_t *first_ns);

static uint64_t tick(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        abort();
    return UINT64_C(1000000000) * ts.tv_sec + ts.tv_nsec;
}

static void sleep_until(uint64_t ns)
{
    struct timespec t = { ns / 1000000000, ns % 1000000000 };
    int ret;

    do {
        ret = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, NULL);
    } while (ret == EINTR);
    if (ret != 0)
        abort();
}

/* perf acknowledges each transition before the next workload phase starts. */
static uint64_t user_start_ns, user_elapsed_ns;

static uint64_t user_ns(void)
{
    struct rusage usage;

    if (getrusage(RUSAGE_SELF, &usage) != 0)
        abort();
    return (uint64_t)usage.ru_utime.tv_sec * UINT64_C(1000000000)
        + (uint64_t)usage.ru_utime.tv_usec * 1000;
}

static void counting(int on)
{
    const char *ctl = getenv("RSA_POOL_PERF_CTL"), *ack = getenv("RSA_POOL_PERF_ACK");
    const char *cmd = on ? "enable\n" : "disable\n";
    char ch;

    if (on)
        user_start_ns = user_ns();
    else
        user_elapsed_ns += user_ns() - user_start_ns;
    if (ctl == NULL && ack == NULL)
        return;
    if (ctl == NULL || ack == NULL || write(atoi(ctl), cmd, strlen(cmd)) != (ssize_t)strlen(cmd))
        abort();
    do {
        if (read(atoi(ack), &ch, 1) != 1)
            abort();
    } while (ch != '\n');
}

static int compare_ns(const void *lhs, const void *rhs)
{
    uint64_t a = *(const uint64_t *)lhs, b = *(const uint64_t *)rhs;

    return (a > b) - (a < b);
}

static double quantile_us(const uint64_t *sorted, int n, int pct)
{
    return sorted[((uint64_t)n * pct + 99) / 100 - 1] / 1000.0;
}

/* Use the same provider parameter key and keygen operation as libssl, with
 * an explicit worker count for the pinned 1-core and 4-core trials. */
static EVP_PKEY *bench_template(const MLX_POOL_CONFIG *cfg, size_t workers)
{
    EVP_PKEY_CTX *gen = EVP_PKEY_CTX_new_from_name(NULL, "RSA3072MLKEM768", NULL);
    EVP_PKEY *params = NULL;
    MLX_KEY *key;

    if (gen != NULL && EVP_PKEY_paramgen_init(gen) > 0
        && EVP_PKEY_generate(gen, &params) > 0) {
        key = params->keydata;
        key->n_mod = 0;
        key->pool = mlx_pool_new_ex(NULL, NULL, cfg, NULL, NULL, workers, NULL, NULL);
        if (key->pool == NULL) {
            EVP_PKEY_free(params);
            params = NULL;
        }
    }
    EVP_PKEY_CTX_free(gen);
    return params;
}

static size_t client_share(EVP_PKEY *params, EVP_PKEY **key, unsigned char **wire)
{
    EVP_PKEY_CTX *gen = EVP_PKEY_CTX_new_from_pkey(NULL, params, NULL);
    size_t len = 0;

    if (gen != NULL && EVP_PKEY_keygen_init(gen) > 0 && EVP_PKEY_generate(gen, key) > 0)
        len = EVP_PKEY_get1_encoded_public_key(*key, wire);
    EVP_PKEY_CTX_free(gen);
    return len;
}

static int generate_share(EVP_PKEY *params, uint64_t *ready)
{
    EVP_PKEY *key = NULL;
    unsigned char *wire = NULL;
    int ok = client_share(params, &key, &wire) == 1568;

    if (ready != NULL && ok) {
        *ready = tick();
        counting(0);
    }
    OPENSSL_free(wire);
    EVP_PKEY_free(key);
    return ok;
}

static int pfs_bench(int cold, int barrier, int count)
{
    MLX_POOL_CONFIG cfg = MLX_POOL_CONFIG_DEFAULT;
    EVP_PKEY *params = NULL;
    uint64_t *times = NULL;
    uint64_t total = 0, start = 0;
    int ok = 0, enabled = 0;
    cpu_set_t cpus;
    size_t workers;

    if (sched_getaffinity(0, sizeof(cpus), &cpus) != 0)
        return 0;
    workers = CPU_COUNT(&cpus);
    if (workers == 0 || workers > 8)
        return 0;
    cfg.max_uses = 1;
    if (cold && (times = OPENSSL_malloc_array(count, sizeof(*times))) == NULL)
        goto end;
    if (barrier && !cold && count % 8 != 0)
        goto end;
    for (int i = 0; i < count; i += barrier && !cold ? 8 : 1) {
        uint64_t first_ns;

        if ((!cold && i == 0) || (cold && !barrier)) {
            counting(1);
            enabled = 1;
            start = tick();
        }
        if (barrier) {
            if (!rsa_bench_share_refill((int)workers, cold ? counting : NULL, &first_ns))
                goto end;
        } else {
            if ((params == NULL && (params = bench_template(&cfg, workers)) == NULL)
                || !generate_share(params, cold ? &first_ns : NULL))
                goto end;
            if (cold) {
                enabled = 0;
                first_ns -= start;
                EVP_PKEY_free(params);
                params = NULL;
            }
        }
        if (cold) {
            times[i] = first_ns;
            total += first_ns;
        }
    }
    if (!cold) {
        total = tick() - start;
        counting(0);
        enabled = 0;
    }
    printf("elapsed_ns=%" PRIu64 " keys_s=%.2f workers=%zu",
        total, (double)count * 1e9 / total, workers);
    if (cold) {
        qsort(times, count, sizeof(*times), compare_ns);
        printf(" checkout_mean_us=%.3f checkout_p95_us=%.3f",
            (double)total / (1000 * (double)count), quantile_us(times, count, 95));
    }
    printf(" user_ns=%" PRIu64 "\n", user_elapsed_ns);
    ok = 1;
end:
    if (enabled)
        counting(0);
    OPENSSL_free(times);
    EVP_PKEY_free(params);
    return ok;
}

typedef struct {
    EVP_PKEY *client;
    unsigned char ct[1856], expected[97];
    size_t ct_len, secret_len;
    uint64_t first_ns, second_ns, ready_at;
    int shape;
} JOB;

typedef struct {
    JOB *jobs;
    pthread_cond_t available, done;
    pthread_mutex_t lock;
    size_t posted, taken, finished;
    int failed, stop;
} RUN;

static int server_reply(JOB *job, const unsigned char *wire, size_t len)
{
    EVP_PKEY_CTX *gen = EVP_PKEY_CTX_new_from_name(NULL, "RSA3072MLKEM768", NULL);
    EVP_PKEY_CTX *enc = NULL;
    EVP_PKEY *server = NULL;
    int ok;

    job->ct_len = sizeof(job->ct);
    job->secret_len = sizeof(job->expected);
    ok = gen != NULL && EVP_PKEY_paramgen_init(gen) > 0
        && EVP_PKEY_generate(gen, &server) > 0
        && EVP_PKEY_set1_encoded_public_key(server, wire, len)
        && (enc = EVP_PKEY_CTX_new_from_pkey(NULL, server, NULL)) != NULL
        && EVP_PKEY_encapsulate_init(enc, NULL) > 0
        && EVP_PKEY_encapsulate(enc, job->ct, &job->ct_len, job->expected, &job->secret_len) > 0;
    EVP_PKEY_CTX_free(enc);
    EVP_PKEY_free(server);
    EVP_PKEY_CTX_free(gen);
    return ok;
}

static void *consume(void *arg)
{
    RUN *run = arg;
    unsigned char out[97];

    for (;;) {
        EVP_PKEY_CTX *dec;
        size_t len = sizeof(out);
        uint64_t start;
        JOB *job;
        int ok;

        pthread_mutex_lock(&run->lock);
        while (run->taken == run->posted && !run->stop)
            pthread_cond_wait(&run->available, &run->lock);
        if (run->taken == run->posted) {
            pthread_mutex_unlock(&run->lock);
            return NULL;
        }
        job = &run->jobs[run->taken++];
        pthread_mutex_unlock(&run->lock);

        sleep_until(job->ready_at);
        start = tick();
        dec = EVP_PKEY_CTX_new_from_pkey(NULL, job->client, NULL);
        ok = dec != NULL && EVP_PKEY_decapsulate_init(dec, NULL) > 0
            && EVP_PKEY_decapsulate(dec, out, &len, job->ct, job->ct_len) > 0;
        job->second_ns = tick() - start;
        ok = ok && len == job->secret_len && CRYPTO_memcmp(out, job->expected, len) == 0;
        EVP_PKEY_CTX_free(dec);
        EVP_PKEY_free(job->client);
        job->client = NULL;
        OPENSSL_cleanse(out, sizeof(out));
        pthread_mutex_lock(&run->lock);
        run->failed |= !ok;
        ++run->finished;
        pthread_cond_signal(&run->done);
        pthread_mutex_unlock(&run->lock);
    }
}

static int pin(unsigned int lo, unsigned int hi)
{
    cpu_set_t set;

    CPU_ZERO(&set);
    for (unsigned int i = lo; i <= hi; i++)
        CPU_SET(i, &set);
    return sched_setaffinity(0, sizeof(set), &set) == 0;
}

static int filled(MLX_POOL *pool, MLX_POOL_STATS *s)
{
    uint64_t deadline = tick() + UINT64_C(120000000000);

    for (;;) {
        mlx_pool_get_stats(pool, s);
        if (s->grid_n == 0 && s->generating == 0 && s->max_keys - s->fresh <= 1)
            return 1;
        if (tick() >= deadline)
            return 0;
        sleep_until(tick() + 5000000);
    }
}

/* The central arrival thread performs Flight 1; the worker queue holds the
 * same key references across a 10 ms RTT and releases them after Flight 2. */
static int mixed_bench(int veto, int rate, int count)
{
    MLX_POOL_CONFIG cfg = MLX_POOL_CONFIG_DEFAULT;
    RUN run = { .available = PTHREAD_COND_INITIALIZER, .done = PTHREAD_COND_INITIALIZER,
                .lock = PTHREAD_MUTEX_INITIALIZER };
    pthread_t threads[4];
    EVP_PKEY *params = NULL;
    MLX_POOL *pool;
    unsigned char *wire = NULL;
    uint64_t *first = NULL, *second = NULL, elapsed, next, start, idle_wakes;
    MLX_POOL_STATS stats, before;
    int nthreads = veto ? 1 : 4, started = 0, ok = 0, enabled = 0;
    unsigned int shapes[3][2] = { { 0 } };
    cpu_set_t inherited;

    if (sched_getaffinity(0, sizeof(inherited), &inherited) != 0)
        return 0;
    if (veto)
        cfg.max_memory_bytes = 128 * 1024;
    cfg.max_uses = 8;
    run.jobs = OPENSSL_calloc(count, sizeof(*run.jobs));
    first = OPENSSL_malloc_array(count, sizeof(*first));
    second = OPENSSL_malloc_array(count, sizeof(*second));
    if (run.jobs == NULL || first == NULL || second == NULL
        || (params = bench_template(&cfg, 4)) == NULL)
        goto end;
    pool = ((MLX_KEY *)params->keydata)->pool;
    /* Producer threads inherit this mask on the first checkout. */
    if (!(veto ? pin(0, 3) : pin(4, 7)) || !generate_share(params, NULL)
        || !filled(pool, &before) || !(veto ? pin(4, 4) : pin(0, 3)))
        goto end;
    for (; started < nthreads; ++started)
        if (pthread_create(&threads[started], NULL, consume, &run) != 0)
            goto end;
    if (veto && !pin(0, 3))
        goto end;
    counting(1);
    enabled = 1;
    next = start = tick();
    for (int i = 0; i < count; i++) {
        int phase = veto ? 1 : i < count / 8 ? 0 : i < count - count / 8 ? 1 : 2;
        int arrival_rate = phase == 1 ? rate : 25;
        JOB *job = &run.jobs[i];
        uint64_t t;
        size_t len;

        sleep_until(next);
        t = tick();
        len = client_share(params, &job->client, &wire);
        job->first_ns = tick() - t;
        if ((len != 1568 && len != 1952) || !server_reply(job, wire, len))
            goto end;
        OPENSSL_free(wire);
        wire = NULL;
        job->shape = len == 1568 ? MLX_WIRE_1MOD : MLX_WIRE_2MOD;
        job->ready_at = tick() + UINT64_C(10000000);
        ++shapes[phase][job->shape - 1];
        pthread_mutex_lock(&run.lock);
        ++run.posted;
        pthread_cond_signal(&run.available);
        pthread_mutex_unlock(&run.lock);
        /* Each phase starts with a fresh arrival schedule. */
        if (!veto && i + 1 == count - count / 8)
            next = tick();
        next += 1000000000 / (unsigned int)arrival_rate;
    }
    pthread_mutex_lock(&run.lock);
    while (run.finished != run.posted)
        pthread_cond_wait(&run.done, &run.lock);
    pthread_mutex_unlock(&run.lock);
    elapsed = tick() - start;
    counting(0);
    enabled = 0;
    if (run.failed || !filled(pool, &before))
        goto end;
    sleep_until(tick() + UINT64_C(1000000000));
    mlx_pool_get_stats(pool, &stats);
    idle_wakes = stats.wakeups - before.wakeups;
    for (int i = 0; i < count; i++) {
        first[i] = run.jobs[i].first_ns;
        second[i] = run.jobs[i].second_ns;
    }
    qsort(first, count, sizeof(*first), compare_ns);
    qsort(second, count, sizeof(*second), compare_ns);
    printf("elapsed_ns=%" PRIu64 " checkout_p50_us=%.3f checkout_p95_us=%.3f"
           " checkout_p99_us=%.3f decap_p50_us=%.3f decap_p95_us=%.3f"
           " one_mod=%" PRIu64 " two_mod=%" PRIu64 " veto_one_mod=%" PRIu64
           " peak_key_bytes=%zu idle_wakeups=%" PRIu64
           " warm_1=%u warm_2=%u burst_1=%u burst_2=%u calm_1=%u calm_2=%u user_ns=%" PRIu64 "\n",
        elapsed, quantile_us(first, count, 50), quantile_us(first, count, 95),
        quantile_us(first, count, 99), quantile_us(second, count, 50), quantile_us(second, count, 95),
        stats.one_mod - 1, stats.two_mod, stats.veto_one_mod, stats.peak_keys * MLX_POOL_KEY_BYTES,
        idle_wakes, shapes[0][0], shapes[0][1], shapes[1][0], shapes[1][1], shapes[2][0], shapes[2][1], user_elapsed_ns);
    ok = 1;
end:
    if (enabled)
        counting(0);
    pthread_mutex_lock(&run.lock);
    run.stop = 1;
    pthread_cond_broadcast(&run.available);
    pthread_mutex_unlock(&run.lock);
    for (int i = 0; i < started; i++)
        if (pthread_join(threads[i], NULL) != 0)
            abort();
    if (run.jobs != NULL) {
        for (int i = 0; i < count; i++)
            EVP_PKEY_free(run.jobs[i].client);
        OPENSSL_clear_free(run.jobs, (size_t)count * sizeof(*run.jobs));
    }
    OPENSSL_free(wire);
    EVP_PKEY_free(params);
    pthread_cond_destroy(&run.done);
    pthread_cond_destroy(&run.available);
    pthread_mutex_destroy(&run.lock);
    OPENSSL_free(second);
    OPENSSL_free(first);
    return sched_setaffinity(0, sizeof(inherited), &inherited) == 0 && ok;
}

int rsa_pool_bench(const char *mode, int rate, int count)
{
    int ok;

    if (strcmp(mode, "pool-cold") == 0 || strcmp(mode, "pool-stream") == 0
        || strcmp(mode, "pool-barrier-cold") == 0 || strcmp(mode, "pool-barrier-stream") == 0)
        ok = pfs_bench(strstr(mode, "-cold") != NULL, strstr(mode, "-barrier") != NULL, count);
    else
        ok = mixed_bench(strcmp(mode, "pool-veto") == 0, rate, count);
    if (!ok)
        ERR_print_errors_fp(stderr);
    return ok;
}
