/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <pthread.h>
#include "testutil.h"
#include "providers/implementations/keymgmt/mlx_pool.h"
#include "providers/implementations/keymgmt/mlx_backend.h"

int setup_mlx_pool_controller_tests(void);

typedef struct {
    MLX_POOL *pool;
    unsigned char expected[32];
    MLX_ATOMIC_INT completed, pairs, failed;
} STRESS;

static void *consumer(void *arg)
{
    STRESS *run = arg;
    unsigned char ct[MLX_RSA_BYTES] = { 0 }, a[32], b[32];

    ct[sizeof(ct) - 1] = 8;
    for (unsigned int i = 0; i < 1250 && !mlx_atomic_load(&run->failed); i++) {
        MLX_KEY left = { 0 }, right = { 0 };
        int mode = mlx_pool_checkout(run->pool, &left.takagi, &right.takagi);
        int ok;
        uint64_t start;

        if (mode == 0) {
            mlx_atomic_store(&run->failed, 1);
            break;
        }
        start = mlx_pool_decap_start(run->pool);
        if (mode == MLX_WIRE_2MOD) {
            ok = mlx_takagi_decap_pair(&left, ct, sizeof(ct), a, &right, ct, sizeof(ct), b)
                && CRYPTO_memcmp(run->expected, b, sizeof(b)) == 0;
            mlx_atomic_add(&run->pairs, 1);
        } else {
            ok = mlx_takagi_decap_one(&left, ct, sizeof(ct), a);
        }
        mlx_pool_decap_end(run->pool, mode, start);
        mlx_takagi_key_free(left.takagi);
        mlx_takagi_key_free(right.takagi);
        mlx_pool_release(run->pool);
        if (!ok || CRYPTO_memcmp(run->expected, a, sizeof(a)) != 0)
            mlx_atomic_store(&run->failed, 1);
        mlx_atomic_add(&run->completed, 1);
    }
    OPENSSL_thread_stop();
    return NULL;
}

static int test_concurrent_pool(void)
{
    STRESS run = { 0 };
    unsigned char block[4 + MLX_RSA_BYTES] = { 0, 0, 0, 1 };
    MLX_POOL_CONFIG cfg = MLX_POOL_CONFIG_DEFAULT;
    MLX_POOL_STATS stats;
    pthread_t threads[8];
    size_t started = 0;
    int ok = 0;

    cfg.max_key_ttl_ms = 150;
    cfg.max_memory_bytes = 128 * 1024;
    block[sizeof(block) - 1] = 2;
    if (!mlx_atomic_init(&run.failed) || !mlx_atomic_init(&run.pairs)
        || !mlx_atomic_init(&run.completed)
        || !EVP_Q_digest(NULL, "SHA256", NULL, block, sizeof(block), run.expected, NULL)
        || (run.pool = mlx_pool_new_ex(NULL, NULL, &cfg, NULL, NULL, 4, NULL, NULL)) == NULL)
        goto end;
    while (started < 8 && pthread_create(&threads[started], NULL, consumer, &run) == 0)
        started++;
    while (started != 0)
        pthread_join(threads[--started], NULL);
    mlx_pool_get_stats(run.pool, &stats);
    ok = TEST_uint_eq(mlx_atomic_load(&run.failed), 0)
        && TEST_uint_eq(mlx_atomic_load(&run.completed), 10000)
        && TEST_size_t_le(stats.peak_keys, stats.max_keys)
        && TEST_size_t_eq(stats.in_flight, 0)
        && TEST_size_t_eq(stats.active_decaps, 0);
    TEST_info("%d paired checkouts across %d completed decapsulations",
        mlx_atomic_load(&run.pairs), mlx_atomic_load(&run.completed));
    mlx_pool_shutdown(run.pool);
    mlx_pool_free(run.pool);
end:
    mlx_atomic_free(&run.completed);
    mlx_atomic_free(&run.pairs);
    mlx_atomic_free(&run.failed);
    return ok;
}

static int test_record_reuse(void)
{
    MLX_RECORD_STORE *store = mlx_record_store_new(4);
    MLX_KEY source = { 0 }, held = { 0 };
    MLX_TAKAGI_KEY *keys[8] = { NULL };
    uintptr_t released;
    unsigned char ct[MLX_RSA_BYTES] = { 0 }, expected[32], actual[32];
    int ok = 0;

    if (store == NULL || !mlx_generate_batch(&source, &source.takagi, 1, NULL))
        goto end;
    for (size_t i = 0; i < 8; ++i) {
        keys[i] = mlx_record_dup(store, source.takagi);
        if (!TEST_ptr(keys[i]))
            goto end;
    }
    released = (uintptr_t)keys[1];
    mlx_takagi_key_free(keys[1]);
    keys[1] = mlx_record_dup(store, source.takagi);
    if (!TEST_true((uintptr_t)keys[1] == released))
        goto end;
    mlx_record_store_close(store);
    store = NULL;
    held.takagi = keys[1];
    ct[MLX_RSA_BYTES - 1] = 8;
    ok = mlx_takagi_decap_one(&source, ct, sizeof(ct), expected)
        && mlx_takagi_decap_one(&held, ct, sizeof(ct), actual)
        && TEST_mem_eq(actual, sizeof(actual), expected, sizeof(expected));
end:
    for (size_t i = 0; i < 8; ++i)
        mlx_takagi_key_free(keys[i]);
    mlx_record_store_close(store);
    mlx_takagi_key_free(source.takagi);
    return ok;
}

/* Rotate a known prime through all five lanes. The remaining inputs are
 * 2^1024-1, which fails the Euler test (2 has order 1024 modulo it). */
static int test_prime_braid(void)
{
    const MLX_BRAID *braid = ossl_mlx_prime_braid();
    MLX_PRIME1024 n[5];
    MLX_LANE base[4] = { { 0 } }, exp[4], mod[4];
    const int twos[4] = { 1, 1, 1, 1 };
    BIGNUM *v = NULL;
    BIGNUM *p;
    int ok = 1;

    if (braid == NULL)
        return TEST_skip("Lunar Lake prime braid unavailable");
    if (!TEST_ptr(p = BN_get_rfc2409_prime_1024(NULL)))
        return 0;
    ok = TEST_ptr(v = BN_new());
    for (int i = 0; ok && i < 5; i++) {
        memset(n, 0xff, sizeof(n));
        ok = TEST_int_eq(BN_bn2lebinpad(p, (unsigned char *)n[i], sizeof(n[i])),
                 sizeof(n[i]))
            && TEST_uint_eq(braid->screen(n), 1U << i);
        for (int j = 0; ok && j < 4; j++) {
            base[j][0] = 3;
            ok = TEST_ptr(BN_lebin2bn((unsigned char *)n[j], sizeof(n[j]), v))
                && TEST_true(ossl_mlx_bn_to_lane(mod[j], v))
                && TEST_true(BN_rshift1(v, v))
                && TEST_true(ossl_mlx_bn_to_lane(exp[j], v));
        }
        if (ok)
            ok = TEST_int_eq(braid->mr(base, exp, mod, twos, NULL), (1 << i) & 15)
                && TEST_int_eq(braid->mr(base, exp, mod, twos, n[4]), 1 << i);
    }
    BN_free(v);
    BN_free(p);
    return ok;
}

int setup_tests(void)
{
    ADD_TEST(test_prime_braid);
    ADD_TEST(test_concurrent_pool);
    ADD_TEST(test_record_reuse);
    return setup_mlx_pool_controller_tests();
}
