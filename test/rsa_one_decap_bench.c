/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>
#include "crypto/evp.h"
#include "crypto/mlx_modexp.h"
#include "crypto/bn/rsaz_exp.h"
#include "providers/implementations/include/prov/mlx_kem.h"

enum { NKEYS = 4, BLOCKS = 18, MASK_PERIOD = 32 };

typedef struct {
    EVP_PKEY *key;
    unsigned char ct[MLX_RSA_BYTES], secret[32];
} SAMPLE;

typedef struct {
    BIGNUM *out;
    const BIGNUM *base, *exp;
    BN_MONT_CTX *mont;
    BN_CTX *ctx;
} POWER;

static POWER pending;
static int use_rsaz;
static unsigned int quartets, pairs;

int __real_ossl_mlx_ifma_capable(void);
int __real_ossl_bn_mod_exp_prime1024_fixed(BIGNUM *, const BIGNUM *,
    const BIGNUM *, const BIGNUM *, BN_CTX *, BN_MONT_CTX *);
int __real_ossl_mlx_ifma_modexp4_1024_ct(MLX_LANE [4], const MLX_LANE [4],
    const MLX_LANE [4], const MLX_LANE [4]);

int __wrap_ossl_mlx_ifma_capable(void)
{
    return use_rsaz ? 0 : __real_ossl_mlx_ifma_capable();
}

int __wrap_ossl_mlx_ifma_modexp4_1024_ct(MLX_LANE out[4], const MLX_LANE base[4],
    const MLX_LANE exp[4], const MLX_LANE mod[4])
{
    quartets++;
    return __real_ossl_mlx_ifma_modexp4_1024_ct(out, base, exp, mod);
}

/* Single-key Takagi calls its two fixed-width powers consecutively. Keep
 * the first call's operands until the second supplies the other modulus.
 * Both outputs are consumed after this pair returns to the decapsulator. */
int __wrap_ossl_bn_mod_exp_prime1024_fixed(BIGNUM *out, const BIGNUM *base,
    const BIGNUM *exp, const BIGNUM *mod, BN_CTX *ctx, BN_MONT_CTX *mont)
{
    POWER first;

    if (!use_rsaz)
        return __real_ossl_bn_mod_exp_prime1024_fixed(out, base, exp, mod, ctx, mont);
    if (mont == NULL || mod != &mont->N || bn_get_top(base) != MLX_FACTOR_WORDS
        || bn_get_top(exp) != MLX_FACTOR_WORDS || bn_get_top(mod) != MLX_FACTOR_WORDS
        || !bn_set_top_fixed(out, MLX_FACTOR_WORDS))
        return 0;
    if (pending.out == NULL) {
        pending = (POWER){ out, base, exp, mont, ctx };
        return 1;
    }
    first = pending;
    pending = (POWER){ 0 };
    if (first.ctx != ctx)
        return 0;
    pairs++;
    return ossl_rsaz_mod_exp_avx512_x2(bn_get_words(first.out), bn_get_words(first.base),
        bn_get_words(first.exp), bn_get_words(&first.mont->N), bn_get_words(&first.mont->RR),
        first.mont->n0[0], bn_get_words(out), bn_get_words(base), bn_get_words(exp),
        bn_get_words(mod), bn_get_words(&mont->RR), mont->n0[0], 1024);
}

static int make_sample(SAMPLE *sample)
{
    MLX_KEY *key;
    EVP_PKEY_CTX *enc;
    int ok;

    sample->key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA3072MLKEM768");
    if (sample->key == NULL)
        return 0;
    key = sample->key->keydata;
    if (key->takagi == NULL
        || (enc = EVP_PKEY_CTX_new_from_pkey(key->libctx, key->xkey, NULL)) == NULL)
        return 0;
    ok = ossl_mlx_rsa_kem(key, enc, sample->secret, sample->ct, NULL);
    EVP_PKEY_CTX_free(enc);
    return ok;
}

static int decap(const SAMPLE *sample, const unsigned char ct[MLX_RSA_BYTES],
    int rsaz, unsigned char out[32])
{
    int ok;

    use_rsaz = rsaz;
    ok = mlx_takagi_decap_one(sample->key->keydata, ct, MLX_RSA_BYTES, out);
    use_rsaz = 0;
    return ok && pending.out == NULL;
}

static uint64_t now(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        abort();
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + ts.tv_nsec;
}

static int measure(const SAMPLE keys[NKEYS], int rsaz, unsigned int count, uint64_t *ns)
{
    unsigned char out[32];
    unsigned int q = quartets, p = pairs;
    uint64_t start = now();

    for (unsigned int i = 0; i < count; i++) {
        const SAMPLE *s = &keys[i % NKEYS];
        if (!decap(s, s->ct, rsaz, out) || CRYPTO_memcmp(out, s->secret, sizeof(out)))
            return 0;
    }
    *ns = now() - start;
    OPENSSL_cleanse(out, sizeof(out));
    return quartets - q == (rsaz ? 0 : count) && pairs - p == (rsaz ? count : 0);
}

int main(int argc, char **argv)
{
    SAMPLE keys[NKEYS] = { 0 };
    unsigned char invalid[MLX_RSA_BYTES] = { 0 }, out[2][32];
    int ok = 0;
    uint32_t rng = 21861;
    uint64_t ns[2];
    char *end;
    long count;

    if (argc != 2 || (count = strtol(argv[1], &end, 10)) <= 0 || *end
        || count > 1000000 || count % (NKEYS * MASK_PERIOD) != 0) {
        fprintf(stderr, "usage: %s calls-per-method-per-block (multiple of 128)\n", argv[0]);
        return 1;
    }
    if (!__real_ossl_mlx_ifma_capable() || !ossl_rsaz_avxifma_eligible()
        || ossl_rsaz_avx512ifma_eligible())
        return 77;
    for (int k = 0; k < NKEYS; k++)
        if (!make_sample(&keys[k]) || !decap(&keys[k], invalid, 0, out[0])
            || !decap(&keys[k], invalid, 1, out[1]) || CRYPTO_memcmp(out[0], out[1], 32))
            goto end;
    if (!measure(keys, 0, NKEYS, &ns[0]) || !measure(keys, 1, NKEYS, &ns[1]))
        goto end;

    puts("block\tfirst\tcalls\tours_ns\trsaz_ns");
    for (int block = 0; block < BLOCKS; block += 2) {
        rng = rng * UINT32_C(1664525) + UINT32_C(1013904223);
        for (int j = 0; j < 2; j++) {
            int first = (int)(rng >> 31) ^ j;
            if (!measure(keys, first, count, &ns[first])
                || !measure(keys, !first, count, &ns[!first]))
                goto end;
            printf("%d\t%s\t%ld\t%llu\t%llu\n", block + j, first ? "rsaz" : "ours",
                   count, (unsigned long long)ns[0], (unsigned long long)ns[1]);
        }
    }
    ok = 1;
end:
    if (!ok)
        fprintf(stderr, "single-RSA decapsulation or exponent dispatch check failed\n");
    for (int k = 0; k < NKEYS; k++)
        EVP_PKEY_free(keys[k].key);
    OPENSSL_cleanse(keys, sizeof(keys));
    OPENSSL_cleanse(out, sizeof(out));
    return !ok;
}
