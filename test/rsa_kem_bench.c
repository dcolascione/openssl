/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * Configure once for the driver and libcrypto:
 *   ./Configure no-shared no-module -O3 -march=native -fPIC -fvisibility=hidden \
 *       -fno-semantic-interposition -g
 *   make test/rsa_kem_bench
 *   taskset -c 0-3 test/rsa_kem_bench pool stock 4 40
 */

#include "internal/deprecated.h"
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include "providers/implementations/keymgmt/mlx_prime.h"
#include "crypto/evp.h"
#include "internal/mlx_diagnostics.h"
#include "providers/implementations/include/prov/mlx_kem.h"
#include <openssl/rand.h>

int rsa_pool_bench(const char *mode, int rate, int count);
int rsa_bench_share_refill(int workers, void (*counting)(int), uint64_t *first_ns);

#define POOL_SIZE 8

static uint64_t now_ns(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        abort();
    return UINT64_C(1000000000) * ts.tv_sec + ts.tv_nsec;
}

/* All kernels see the same sequence of odd candidates from short windows. */
static int kernel(int bits, int count)
{
    uint64_t words[4][MLX_RADIX52_LIMBS] = { { 0 } };
    uint64_t state = 7122937721, start = 0;
    unsigned char passed[4];
    int limbs;
    uint64_t low;

    if ((bits != 1024 && bits != 1536) || !ossl_mlx_ifma_capable())
        return 0;
    limbs = (bits + 51) / 52;
    for (int j = 0; j < limbs; j++) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        for (int lane = 0; lane < 4; lane++)
            words[lane][j] = state & ((UINT64_C(1) << 52) - 1);
    }
    for (int lane = 0; lane < 4; lane++) {
        words[lane][limbs - 1] &= (UINT64_C(1) << (bits % 52)) - 1;
        words[lane][limbs - 1] |= UINT64_C(7) << (bits % 52 - 3);
    }
    low = words[0][0] & ~UINT64_C(0xffff);

    for (int i = -32; i < count; i++) {
        if (i == 0)
            start = now_ns();
        for (int lane = 0; lane < 4; lane++)
            words[lane][0] = low + 8 * ((unsigned int)i % 4096) + 2 * lane + 1;
        ossl_mlx_euler2_x4(words, passed, NULL, bits);
    }
    printf("%.2f ns/four\n", (double)(now_ns() - start) / count);
    return 1;
}

typedef struct {
    OSSL_LIB_CTX *ctx;
    pthread_mutex_t lock;
    unsigned int next, ready;
    uint64_t first, full;
    void (*counting)(int);
    EVP_PKEY *keys[POOL_SIZE];
    unsigned char *shares[POOL_SIZE];
} POOL;

static void *fill(void *arg)
{
    POOL *pool = arg;

    for (;;) {
        unsigned int slot;

        pthread_mutex_lock(&pool->lock);
        slot = pool->next++;
        pthread_mutex_unlock(&pool->lock);
        if (slot >= POOL_SIZE)
            break;
        pool->keys[slot] = EVP_PKEY_Q_keygen(pool->ctx, NULL, "RSA3072MLKEM768");
        if (pool->keys[slot] == NULL
            || EVP_PKEY_get1_encoded_public_key(pool->keys[slot], &pool->shares[slot]) != 1568) {
            ERR_print_errors_fp(stderr);
            break;
        }
        pthread_mutex_lock(&pool->lock);
        if (++pool->ready == 1) {
            pool->first = now_ns();
            if (pool->counting != NULL)
                pool->counting(0);
        }
        if (pool->ready == POOL_SIZE)
            pool->full = now_ns();
        pthread_mutex_unlock(&pool->lock);
    }
    return NULL;
}

static int refill(OSSL_LIB_CTX *ctx, int workers, int trial,
    void (*counting)(int), uint64_t *first_ns)
{
    POOL pool = { .ctx = ctx, .lock = PTHREAD_MUTEX_INITIALIZER,
                  .counting = counting };
    pthread_t threads[POOL_SIZE];
    int started = 0;
    uint64_t start;

    if (counting != NULL)
        counting(1);
    start = now_ns();

    for (; started < workers; started++)
        if (pthread_create(&threads[started], NULL, fill, &pool) != 0)
            break;
    for (int i = 0; i < started; i++)
        if (pthread_join(threads[i], NULL) != 0)
            abort();
    pthread_mutex_destroy(&pool.lock);
    for (int i = 0; i < POOL_SIZE; i++) {
        EVP_PKEY_free(pool.keys[i]);
        OPENSSL_free(pool.shares[i]);
    }
    if (counting != NULL && pool.ready == 0)
        counting(0);
    if (first_ns != NULL)
        *first_ns = pool.first - start;
    if (started != workers || pool.ready != POOL_SIZE)
        return 0;
    if (trial >= 0)
        printf("%d %.3f %.3f %.3f\n", trial, (pool.first - start) * 1e-6,
            (pool.full - start) * 1e-6, (pool.full - start) * 1e-6 / POOL_SIZE);
    return 1;
}

int rsa_bench_share_refill(int workers, void (*counting)(int), uint64_t *first_ns)
{
    return refill(NULL, workers, -1, counting, first_ns);
}

static OSSL_PROVIDER *load_backend(OSSL_LIB_CTX *ctx, char *mode)
{
    OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string("rsa-kem-keygen", mode, strlen(mode) + 1),
        OSSL_PARAM_END
    };

    return OSSL_PROVIDER_load_ex(ctx, "default", params);
}

static int pool_bench(char *mode, int workers, int trials)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    OSSL_PROVIDER *provider = NULL;
    int ok = 0;

    if (ctx == NULL || (provider = load_backend(ctx, mode)) == NULL)
        goto end;
    puts("trial first_ms full_ms ms_per_key");
    for (int trial = -1; trial < trials; trial++)
        if (!refill(ctx, workers, trial, NULL, NULL))
            goto end;
    ok = 1;
end:
    OSSL_PROVIDER_unload(provider);
    OSSL_LIB_CTX_free(ctx);
    return ok;
}

static int modexp_bench(int count)
{
    MLX_LANE base[4], exp[4], mod[4], out[4];
    uint64_t start = 0;

    if (!ossl_mlx_ifma_capable()
        || RAND_bytes((unsigned char *)base, sizeof(base)) <= 0
        || RAND_bytes((unsigned char *)exp, sizeof(exp)) <= 0
        || RAND_bytes((unsigned char *)mod, sizeof(mod)) <= 0)
        return 0;
    for (int k = 0; k < 4; k++) {
        for (int j = 0; j < 20; j++) {
            uint64_t mask = (UINT64_C(1) << (j == 19 ? 36 : 52)) - 1;
            base[k][j] &= mask;
            exp[k][j] &= mask;
            mod[k][j] &= mask;
        }
        mod[k][0] |= 1;
        mod[k][19] |= UINT64_C(1) << 35;
    }
    for (int i = -16; i < count; i++) {
        if (i == 0)
            start = now_ns();
        if (!ossl_mlx_ifma_modexp4_1024_ct(out, base, exp, mod))
            return 0;
    }
    printf("%.3f us/four\n", (now_ns() - start) * 1e-3 / count);
    return 1;
}

static int stage_bench(char *mode, int count)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    OSSL_PROVIDER *prov = NULL;
    uint64_t total = 0;
#ifdef OSSL_MLX_DIAGNOSTICS
    uint64_t assembly;
#endif
    double scale = 1e-6 / count;
    int ok = 0;

    if (!ossl_mlx_ifma_capable() || ctx == NULL || (prov = load_backend(ctx, mode)) == NULL)
        goto end;
    for (int i = -1; i < count; i++) {
        unsigned char *pub = NULL;
        EVP_PKEY *key;
        size_t len;
        uint64_t start = now_ns();

#ifdef OSSL_MLX_DIAGNOSTICS
        ossl_mlx_diag.timing = i >= 0;
#endif
        key = EVP_PKEY_Q_keygen(ctx, NULL, "RSA3072MLKEM768");
        len = key == NULL ? 0 : EVP_PKEY_get1_encoded_public_key(key, &pub);
        if (i >= 0)
            total += now_ns() - start;
        OPENSSL_free(pub);
        EVP_PKEY_free(key);
        if (len != 1568)
            goto end;
    }
#ifdef OSSL_MLX_DIAGNOSTICS
    if (!ossl_mlx_diag.sieve_ns || !ossl_mlx_diag.euler_ns || !ossl_mlx_diag.mr_ns
        || total < ossl_mlx_diag.rsa_ns)
        goto end;
    assembly = ossl_mlx_diag.rsa_ns - ossl_mlx_diag.sieve_ns - ossl_mlx_diag.euler_ns - ossl_mlx_diag.mr_ns;
    puts("keys sieve_ms euler_ms mr_ms assembly_setup_other_ms mlkem_encode_ms total_ms");
    printf("%d %.4f %.4f %.4f %.4f %.4f %.4f\n", count,
        ossl_mlx_diag.sieve_ns * scale, ossl_mlx_diag.euler_ns * scale, ossl_mlx_diag.mr_ns * scale, assembly * scale,
        (total - ossl_mlx_diag.rsa_ns) * scale, total * scale);
#else
    puts("keys total_ms");
    printf("%d %.4f\n", count, total * scale);
#endif
    ok = 1;
end:
    OSSL_PROVIDER_unload(prov);
#ifdef OSSL_MLX_DIAGNOSTICS
    ossl_mlx_diag.timing = 0;
#endif
    OSSL_LIB_CTX_free(ctx);
    return ok;
}

typedef struct {
    EVP_PKEY *key[POOL_SIZE];
    unsigned char ct[POOL_SIZE][MLX_RSA_BYTES], ref[POOL_SIZE][32];
    uint64_t first, warm, paired;
    unsigned int setups;
    int count, ok;
} DECAP_BATCH;

static void *decap_worker(void *arg)
{
    DECAP_BATCH *batch = arg;
    unsigned char left[32], right[32];

#ifdef OSSL_MLX_DIAGNOSTICS
    ossl_mlx_diag.setups = 0;
#endif
    /* Finish every cold measurement before using a neighbour as a pair. */
    for (int i = 0; i < batch->count; i++) {
        uint64_t t = now_ns();
        int ok = mlx_takagi_decap_one(batch->key[i]->keydata, batch->ct[i], MLX_RSA_BYTES, left);

        batch->first += now_ns() - t;
        if (!ok || CRYPTO_memcmp(left, batch->ref[i], 32) != 0)
            return NULL;
    }
    for (int i = 0; i < batch->count; i++) {
        int j = (i + 1) % POOL_SIZE;
        uint64_t t = now_ns();
        int ok = mlx_takagi_decap_one(batch->key[i]->keydata, batch->ct[i], MLX_RSA_BYTES, left);

        batch->warm += now_ns() - t;
        if (!ok || CRYPTO_memcmp(left, batch->ref[i], 32) != 0)
            return NULL;
        t = now_ns();
        ok = mlx_takagi_decap_pair(batch->key[i]->keydata, batch->ct[i], MLX_RSA_BYTES, left,
            batch->key[j]->keydata, batch->ct[j], MLX_RSA_BYTES, right);
        batch->paired += now_ns() - t;
        if (!ok || CRYPTO_memcmp(left, batch->ref[i], 32) != 0
            || CRYPTO_memcmp(right, batch->ref[j], 32) != 0)
            return NULL;
    }
#ifdef OSSL_MLX_DIAGNOSTICS
    batch->setups = ossl_mlx_diag.setups;
#endif
    batch->ok = 1;
    return NULL;
}

static int takagi_encap_new(EVP_PKEY **key, unsigned char ct[MLX_RSA_BYTES],
    unsigned char secret[32])
{
    MLX_KEY *k;
    EVP_PKEY_CTX *enc;
    int ok;

    *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA3072MLKEM768");
    if (*key == NULL)
        return 0;
    k = (*key)->keydata;
    if (k->takagi == NULL
        || (enc = EVP_PKEY_CTX_new_from_pkey(k->libctx, k->xkey, NULL)) == NULL)
        return 0;
    ok = ossl_mlx_rsa_kem(k, enc, secret, ct, NULL);
    EVP_PKEY_CTX_free(enc);
    return ok;
}

/* Keep both keys warm for the entire measured batch. */
static int takagi_pair_bench(int count, int refresh_interval)
{
    EVP_PKEY *keys[2] = { NULL, NULL };
    unsigned char ct[2][MLX_RSA_BYTES], ref[2][32], out[2][32];
    uint64_t start = 0, elapsed;
    clock_t cpu_start = 0, cpu_end;
    int ok = 0;

    for (int k = 0; k < 2; k++)
        if (!takagi_encap_new(&keys[k], ct[k], ref[k]))
            goto end;
    for (int i = -1; i < count; i++) {
        if (i == 0) {
#ifdef OSSL_MLX_DIAGNOSTICS
            ossl_mlx_diag.blind_ns = 0;
            ossl_mlx_diag.refreshes = 0;
            ossl_mlx_diag.timing = 1;
#endif
            cpu_start = clock();
            start = now_ns();
        }
        /* Align forced refreshes with the two keys' ordinary 32-use cycle.
         * The untimed warmup consumed the first mask use on each key. */
        if (refresh_interval && i >= 0 && (i & (refresh_interval - 1)) == refresh_interval - 1) {
            for (int k = 0; k < 2; k++) {
                MLX_KEY *key = keys[k]->keydata;
                key->takagi->blind_uses = 32;
            }
        }
        if (!mlx_takagi_decap_pair(keys[0]->keydata, ct[0], MLX_RSA_BYTES, out[0],
                keys[1]->keydata, ct[1], MLX_RSA_BYTES, out[1])
            || CRYPTO_memcmp(ref, out, sizeof(ref)) != 0)
            goto end;
    }
    elapsed = now_ns() - start;
    cpu_end = clock();
    printf("%.3f us/pair\n", elapsed * 1e-3 / count);
    if (cpu_start != (clock_t)-1 && cpu_end != (clock_t)-1)
        printf("%.3f CPU us/pair\n", (double)(cpu_end - cpu_start)
            * 1e6 / CLOCKS_PER_SEC / count);
#ifdef OSSL_MLX_DIAGNOSTICS
    printf("%u mask refreshes, %.3f us/pair generating masks\n",
        ossl_mlx_diag.refreshes, ossl_mlx_diag.blind_ns * 1e-3 / count);
#endif
    ok = 1;
end:
    EVP_PKEY_free(keys[0]);
#ifdef OSSL_MLX_DIAGNOSTICS
    ossl_mlx_diag.timing = 0;
#endif
    EVP_PKEY_free(keys[1]);
    return ok;
}

static int takagi_decap_bench(int count)
{
    DECAP_BATCH batch = { 0 };
    uint64_t first = 0, warm = 0, pair = 0;
    unsigned int setups = 0;
    double scale = 1e-3 / count;
    int ok = 0;

    for (int i = -POOL_SIZE; i < count; i += POOL_SIZE) {
        pthread_t consumer;

        memset(&batch, 0, sizeof(batch));
        batch.count = count - i < POOL_SIZE ? count - i : POOL_SIZE;
        for (int j = 0; j < POOL_SIZE; j++)
            if (!takagi_encap_new(&batch.key[j], batch.ct[j], batch.ref[j]))
                goto end;
        if (pthread_create(&consumer, NULL, decap_worker, &batch) != 0)
            goto end;
        if (pthread_join(consumer, NULL) != 0)
            abort();
        if (!batch.ok || batch.setups != 0)
            goto end;
        if (i >= 0) {
            first += batch.first;
            warm += batch.warm;
            pair += batch.paired;
            setups += batch.setups;
        }
        for (int j = 0; j < POOL_SIZE; j++) {
            EVP_PKEY_free(batch.key[j]);
            batch.key[j] = NULL;
        }
    }
    puts("calls first_us warm_us pair_us pair_us_per_key");
    printf("%d %.3f %.3f %.3f %.3f\n", count, first * scale, warm * scale,
        pair * scale, pair * scale / 2);
#ifdef OSSL_MLX_DIAGNOSTICS
    printf("consumer_setups %u\n", setups);
#endif
    ok = 1;
end:
    for (int j = 0; j < POOL_SIZE; j++)
        EVP_PKEY_free(batch.key[j]);
    return ok;
}

static int positive(const char *s)
{
    char *end;
    long value;

    errno = 0;
    value = strtol(s, &end, 10);
    return errno == 0 && end != s && *end == '\0' && value > 0 && value <= INT_MAX
        ? (int)value : 0;
}

int main(int argc, char **argv)
{
    int count, workers;

    if (argc == 3 && (count = positive(argv[2])) != 0) {
        if (strcmp(argv[1], "pool-cold") == 0 || strcmp(argv[1], "pool-stream") == 0
            || strcmp(argv[1], "pool-barrier-cold") == 0 || strcmp(argv[1], "pool-barrier-stream") == 0)
            return !rsa_pool_bench(argv[1], 0, count);
        if (strcmp(argv[1], "takagi-pair") == 0)
            return !takagi_pair_bench(count, 0);
        if (strcmp(argv[1], "takagi-decap") == 0)
            return !takagi_decap_bench(count);
        if (strcmp(argv[1], "modexp") == 0)
            return !modexp_bench(count);
    }
    if (argc == 4 && (strcmp(argv[1], "pool-burst") == 0 || strcmp(argv[1], "pool-veto") == 0)
        && (workers = positive(argv[2])) != 0 && (count = positive(argv[3])) != 0)
        return !rsa_pool_bench(argv[1], workers, count);
    if (argc == 4 && strcmp(argv[1], "takagi-pair-refresh") == 0
        && (count = positive(argv[3])) != 0
        && (strcmp(argv[2], "16") == 0 || strcmp(argv[2], "4") == 0))
        return !takagi_pair_bench(count, positive(argv[2]));
    if (argc == 4 && strcmp(argv[1], "stages") == 0
        && (strcmp(argv[2], "stock") == 0 || strcmp(argv[2], "takagi-p2q") == 0)
        && (count = positive(argv[3])) != 0)
        return !stage_bench(argv[2], count);
    if (argc == 4 && strcmp(argv[1], "kernel") == 0
        && (count = positive(argv[3])) != 0)
        return !kernel(positive(argv[2]), count);
    if (argc == 5 && strcmp(argv[1], "pool") == 0
        && (strcmp(argv[2], "stock") == 0 || strcmp(argv[2], "takagi-p2q") == 0)
        && (workers = positive(argv[3])) != 0 && workers <= POOL_SIZE
        && (count = positive(argv[4])) != 0)
        return !pool_bench(argv[2], workers, count);
    fprintf(stderr, "usage: %s modexp|takagi-decap|takagi-pair <calls>\n"
                    "       %s kernel <1024|1536> <calls>\n"
                    "       %s stages <stock|takagi-p2q> <keys>\n       %s pool <stock|takagi-p2q> <workers> <trials>\n", argv[0], argv[0], argv[0], argv[0]);
    return 1;
}
