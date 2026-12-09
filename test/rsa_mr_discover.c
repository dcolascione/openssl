/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Licensed under the Apache License 2.0, available in LICENSE.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include "rsa_mr_bench.h"
#include "../providers/implementations/keymgmt/mlx_prime.h"

int __real_RAND_priv_bytes_ex(OSSL_LIB_CTX *, unsigned char *, size_t, unsigned int);
int __real_BN_priv_rand_range_ex(BIGNUM *, const BIGNUM *, unsigned int, BN_CTX *);
const MLX_BRAID *__real_ossl_mlx_prime_braid(void);
int __real_ossl_mlx_ifma_mr4(const MLX_LANE [4], const MLX_LANE [4], const MLX_LANE [4],
    const int [4]);
int __wrap_RAND_priv_bytes_ex(OSSL_LIB_CTX *, unsigned char *, size_t, unsigned int);
int __wrap_BN_priv_rand_range_ex(BIGNUM *, const BIGNUM *, unsigned int, BN_CTX *);
const MLX_BRAID *__wrap_ossl_mlx_prime_braid(void);
int __wrap_ossl_mlx_ifma_mr4(const MLX_LANE [4], const MLX_LANE [4], const MLX_LANE [4],
    const int [4]);

/* Only the single-threaded discovery replay overrides window draws.
 * Witnesses draw from the library DRBG throughout. */
static MLX_PRIME1024 *origins;
static size_t draws, available;
static int running, in_witness, solo, side_screens, side_hits;
static MLX_BRAID choice;
static const MLX_BRAID *native;

int __wrap_RAND_priv_bytes_ex(OSSL_LIB_CTX *libctx, unsigned char *buf, size_t len,
    unsigned int strength)
{
    int ok = __real_RAND_priv_bytes_ex(libctx, buf, len, strength);
    if (ok > 0 && running && !in_witness && len == sizeof(*origins)) {
        if (draws == available)
            return 0;
        memcpy(buf, origins[draws++], len);
    }
    return ok;
}

int __wrap_BN_priv_rand_range_ex(BIGNUM *r, const BIGNUM *range, unsigned int strength,
    BN_CTX *ctx)
{
    int ok;
    in_witness = 1;
    ok = __real_BN_priv_rand_range_ex(r, range, strength, ctx);
    in_witness = 0;
    return ok;
}

const MLX_BRAID *__wrap_ossl_mlx_prime_braid(void)
{
    return running ? &choice : __real_ossl_mlx_prime_braid();
}

int __wrap_ossl_mlx_ifma_mr4(const MLX_LANE base[4], const MLX_LANE exp[4],
    const MLX_LANE mod[4], const int twos[4])
{
    if (solo)
        return native->mr(base, exp, mod, twos, NULL);
    return __real_ossl_mlx_ifma_mr4(base, exp, mod, twos);
}

static int counted_mr(const MLX_LANE base[4], const MLX_LANE exp[4],
    const MLX_LANE mod[4], const int twos[4], const MLX_PRIME1024 side)
{
    int mask = native->mr(base, exp, mod, twos, side);
    side_screens += side != NULL;
    side_hits += (mask >> 4) & 1;
    return mask;
}

static uint64_t nanos(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &t) != 0)
        abort();
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

int rsa_mr_discover(const char *path, const char *mode, int count, int verify)
{
    MLX_PRIME_STAGE stage = { 0 };
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM **found = NULL, *origin = BN_new(), *delta = BN_new();
    FILE *fp = fopen(path, "rb");
    uint16_t *offsets = NULL;
    int ok = 0, extras = 0;
    long size;
    uint64_t begin, elapsed;

    native = __real_ossl_mlx_prime_braid();
    if (ctx == NULL || origin == NULL || delta == NULL || fp == NULL || native == NULL
        || count <= 0 || count % 4 != 0 || fseek(fp, 0, SEEK_END) != 0)
        goto end;
    size = ftell(fp);
    if (size < 0 || (size_t)size % sizeof(*origins) || fseek(fp, 0, SEEK_SET) != 0)
        goto end;
    available = (size_t)size / sizeof(*origins);
    if ((size_t)count > available || (origins = calloc(available, sizeof(*origins))) == NULL
        || fread(origins, sizeof(*origins), available, fp) != available
        || (found = calloc(count, sizeof(*found))) == NULL
        || (offsets = calloc(available, sizeof(*offsets))) == NULL
        || (stage.lock = CRYPTO_THREAD_lock_new()) == NULL)
        goto end;
    choice = *native;
    if (strcmp(mode, "hitch") == 0) {
        choice.mr = counted_mr;
    } else {
        choice.mr = NULL;
        solo = strcmp(mode, "asm") == 0;
        if (!solo && strcmp(mode, "stock") != 0)
            goto end;
    }
    for (int i = 0; i < count; i++)
        if ((found[i] = BN_new()) == NULL)
            goto end;

    running = 1;
    begin = nanos();
    for (int i = 0; i < count; i += 4)
        if (!ossl_mlx_generate_takagi_factors(&found[i], 4, NULL, ctx, NULL, &stage))
            goto end;
    elapsed = nanos() - begin;
    running = 0;
    for (int i = 0; i < count; i++) {
        size_t j;
        for (j = 0; j < draws; j++) {
            if (BN_lebin2bn((unsigned char *)origins[j], sizeof(*origins), origin) == NULL
                || !BN_sub(delta, found[i], origin))
                goto end;
            if (!BN_is_negative(delta) && !BN_is_odd(delta)
                && BN_get_word(delta) < 2 * MLX_PRIME_WINDOW) {
                if (offsets[j] || (verify && BN_check_prime(found[i], ctx, NULL) != 1))
                    goto end;
                offsets[j] = 1 + (uint16_t)(BN_get_word(delta) / 2);
                extras += j >= (size_t)count;
                break;
            }
        }
        if (j == draws)
            goto end;
    }
    printf("%llu,%zu,%d,%d,%d\n", (unsigned long long)elapsed,
        draws, extras, side_screens, side_hits);
    for (size_t j = 0; j < available; j++)
        printf("%04x", (unsigned int)offsets[j]);
    putchar('\n');
    ok = 1;
end:
    if (!ok)
        fprintf(stderr, "provider discovery failed after %zu window draws\n", draws);
    ossl_mlx_prime_stage_cleanup(&stage);
    if (found != NULL)
        for (int i = 0; i < count; i++)
            BN_free(found[i]);
    BN_free(origin);
    BN_free(delta);
    BN_CTX_free(ctx);
    if (fp != NULL)
        fclose(fp);
    free(found);
    free(offsets);
    free(origins);
    origins = NULL;
    return !ok;
}
