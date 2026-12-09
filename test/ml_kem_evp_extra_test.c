/*
 * Copyright 2015-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "internal/deprecated.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/conf.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/param_build.h>
#include <openssl/proverr.h>
#include <openssl/rand.h>
#include <crypto/ml_kem.h>
#include "crypto/bn.h"
#include "crypto/evp.h"
#include "../crypto/rsa/rsa_local.h"
#include "../providers/implementations/include/prov/mlx_kem.h"
#include "../providers/implementations/keymgmt/mlx_prime.h"
#include "../providers/implementations/keymgmt/mlx_epoch.h"
#include "../providers/implementations/keymgmt/mlx_record.h"
#include "testutil.h"
#include "threadstest.h"
#include "internal/mlx_diagnostics.h"
#include "internal/constant_time.h"
#include "crypto/sparse_array.h"

static OSSL_LIB_CTX *testctx = NULL;

typedef enum OPTION_choice {
    OPT_ERR = -1,
    OPT_EOF = 0,
    OPT_CONFIG_FILE,
    OPT_TEST_RAND,
    OPT_TEST_ENUM
} OPTION_CHOICE;

const OPTIONS *test_get_options(void)
{
    static const OPTIONS options[] = {
        OPT_TEST_OPTIONS_DEFAULT_USAGE,
        { "test-rand", OPT_TEST_RAND, '-', "Test non-derandomised ML-KEM" },
        { NULL }
    };
    return options;
}

static uint8_t gen_seed[64] = {
    0x7c, 0x99, 0x35, 0xa0, 0xb0, 0x76, 0x94, 0xaa, 0x0c, 0x6d, 0x10, 0xe4,
    0xdb, 0x6b, 0x1a, 0xdd, 0x2f, 0xd8, 0x1a, 0x25, 0xcc, 0xb1, 0x48, 0x03,
    0x2d, 0xcd, 0x73, 0x99, 0x36, 0x73, 0x7f, 0x2d, 0x86, 0x26, 0xed, 0x79,
    0xd4, 0x51, 0x14, 0x08, 0x00, 0xe0, 0x3b, 0x59, 0xb9, 0x56, 0xf8, 0x21,
    0x0e, 0x55, 0x60, 0x67, 0x40, 0x7d, 0x13, 0xdc, 0x90, 0xfa, 0x9e, 0x8b,
    0x87, 0x2b, 0xfb, 0x8f
};
static uint8_t enc_seed[32] = {
    0x14, 0x7c, 0x03, 0xf7, 0xa5, 0xbe, 0xbb, 0xa4, 0x06, 0xc8, 0xfa, 0xe1,
    0x87, 0x4d, 0x7f, 0x13, 0xc8, 0x0e, 0xfe, 0x79, 0xa3, 0xa9, 0xa8, 0x74,
    0xcc, 0x09, 0xfe, 0x76, 0xf6, 0x99, 0x76, 0x15
};
static uint8_t dec_seed[32] = {
    0x4e, 0x6f, 0x74, 0x20, 0x74, 0x68, 0x65, 0x20, 0x64, 0x72, 0x6f, 0x69,
    0x64, 0x73, 0x20, 0x79, 0x6f, 0x75, 0x27, 0x72, 0x65, 0x20, 0x6c, 0x6f,
    0x6f, 0x6b, 0x69, 0x6e, 0x67, 0x20, 0x66, 0x6f
};
static uint8_t expected_rho[3][32] = {
    { 0x7e, 0xfb, 0x9e, 0x40, 0xc3, 0xbf, 0x0f, 0xf0, 0x43, 0x29, 0x86, 0xae,
        0x4b, 0xc1, 0xa2, 0x42, 0xce, 0x99, 0x21, 0xaa, 0x9e, 0x22, 0x44, 0x88,
        0x19, 0x58, 0x5d, 0xea, 0x30, 0x8e, 0xb0, 0x39 },
    { 0x16, 0x2e, 0xc0, 0x98, 0xa9, 0x00, 0xb1, 0x2d, 0xd8, 0xfa, 0xbb, 0xfb,
        0x3f, 0xe8, 0xcb, 0x1d, 0xc4, 0xe8, 0x31, 0x5f, 0x2a, 0xf0, 0xd3, 0x2f,
        0x00, 0x17, 0xae, 0x13, 0x6e, 0x19, 0xf0, 0x28 },
    { 0x29, 0xb4, 0xf9, 0xf8, 0xcf, 0xba, 0xdf, 0x2e, 0x41, 0x86, 0x9a, 0xbf,
        0xba, 0xd1, 0x07, 0x38, 0xad, 0x04, 0xcc, 0x75, 0x2b, 0xc2, 0x0c, 0x39,
        0x47, 0x46, 0x85, 0x0e, 0x0c, 0x48, 0x47, 0xdb }
};
static uint8_t expected_ctext_sha256[3][32] = {
    { 0xbc, 0x29, 0xd7, 0xdf, 0x8b, 0xc5, 0x46, 0x5d, 0x98, 0x06, 0x01, 0xd8,
        0x00, 0x25, 0x97, 0x93, 0xe2, 0x60, 0x38, 0x25, 0xa5, 0x72, 0xda, 0x6c,
        0xd1, 0x98, 0xa5, 0x12, 0xcc, 0x6d, 0x1a, 0x34 },
    { 0x36, 0x82, 0x9a, 0x2f, 0x35, 0xcb, 0xf4, 0xde, 0xb6, 0x2c, 0x0a, 0x12,
        0xa1, 0x5c, 0x22, 0xda, 0xe9, 0xf8, 0xd2, 0xc2, 0x52, 0x56, 0x6f, 0xc2,
        0x4f, 0x88, 0xab, 0xe8, 0x05, 0xcb, 0x57, 0x5e },
    { 0x50, 0x81, 0x36, 0xa1, 0x3f, 0x8a, 0x79, 0x20, 0xe3, 0x43, 0x44, 0x98,
        0xc6, 0x97, 0x5c, 0xbb, 0xab, 0x45, 0x7d, 0x80, 0x93, 0x09, 0xeb, 0x2f,
        0x92, 0x45, 0x3e, 0x74, 0x09, 0x73, 0x82, 0x10 }
};
static uint8_t expected_shared_secret[3][32] = {
    { 0x31, 0x98, 0x39, 0xe8, 0x2a, 0xb6, 0xb2, 0x22, 0xde, 0x7b, 0x61, 0x9e,
        0x80, 0xda, 0x83, 0x91, 0x52, 0x2b, 0xbb, 0x37, 0x67, 0x70, 0x18, 0x49,
        0x4a, 0x47, 0x42, 0xc5, 0x3f, 0x9a, 0xbf, 0xdf },
    { 0xe7, 0x18, 0x4a, 0x09, 0x75, 0xee, 0x34, 0x70, 0x87, 0x8d, 0x2d, 0x15,
        0x9e, 0xc8, 0x31, 0x29, 0xc8, 0xae, 0xc2, 0x53, 0xd4, 0xee, 0x17, 0xb4,
        0x81, 0x03, 0x11, 0xd1, 0x98, 0xcd, 0x03, 0x68 },
    { 0x48, 0x9d, 0xd1, 0xe9, 0xc2, 0xbe, 0x4a, 0xf3, 0x48, 0x2b, 0xdb, 0x35,
        0xbb, 0x26, 0xce, 0x76, 0x0e, 0x6e, 0x41, 0x4d, 0xa6, 0xec, 0xbe, 0x48,
        0x99, 0x85, 0x74, 0x8a, 0x82, 0x5f, 0x1c, 0xd6 },
};

static int test_ml_kem(void)
{
    EVP_PKEY *akey, *bkey = NULL;
    int res = 0;
    size_t publen;
    unsigned char *rawpub = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    unsigned char *wrpkey = NULL, *agenkey = NULL, *bgenkey = NULL;
    size_t wrpkeylen, agenkeylen, bgenkeylen, i;

    /* Generate Alice's key */
    akey = EVP_PKEY_Q_keygen(testctx, NULL, "ML-KEM-768");
    if (!TEST_ptr(akey))
        goto err;

    /* Get the raw public key */
    publen = EVP_PKEY_get1_encoded_public_key(akey, &rawpub);
    if (!TEST_size_t_gt(publen, 0))
        goto err;

    /* Create Bob's key and populate it with Alice's public key data */
    bkey = EVP_PKEY_new();
    if (!TEST_ptr(bkey))
        goto err;

    if (!TEST_int_gt(EVP_PKEY_copy_parameters(bkey, akey), 0))
        goto err;

    /* Bob's empty key is not equal to Alice's */
    if (!TEST_false(EVP_PKEY_eq(akey, bkey))
        || !TEST_false(EVP_PKEY_eq(bkey, akey)))
        goto err;

    if (!TEST_true(EVP_PKEY_set1_encoded_public_key(bkey, rawpub, publen)))
        goto err;

    /* Bob's copy of Alice's public key makes the two equal */
    if (!TEST_true(EVP_PKEY_eq(akey, bkey))
        || !TEST_true(EVP_PKEY_eq(bkey, akey)))
        goto err;

    /* Encapsulate Bob's key */
    ctx = EVP_PKEY_CTX_new_from_pkey(testctx, bkey, NULL);
    if (!TEST_ptr(ctx))
        goto err;

    if (!TEST_int_gt(EVP_PKEY_encapsulate_init(ctx, NULL), 0))
        goto err;

    if (!TEST_int_gt(EVP_PKEY_encapsulate(ctx, NULL, &wrpkeylen, NULL,
                         &bgenkeylen),
            0))
        goto err;

    if (!TEST_size_t_gt(wrpkeylen, 0) || !TEST_size_t_gt(bgenkeylen, 0))
        goto err;

    wrpkey = OPENSSL_zalloc(wrpkeylen);
    bgenkey = OPENSSL_zalloc(bgenkeylen);
    if (!TEST_ptr(wrpkey) || !TEST_ptr(bgenkey))
        goto err;

    if (!TEST_int_gt(EVP_PKEY_encapsulate(ctx, wrpkey, &wrpkeylen, bgenkey,
                         &bgenkeylen),
            0))
        goto err;

    EVP_PKEY_CTX_free(ctx);

    /* Alice now decapsulates Bob's key */
    ctx = EVP_PKEY_CTX_new_from_pkey(testctx, akey, NULL);
    if (!TEST_ptr(ctx))
        goto err;

    if (!TEST_int_gt(EVP_PKEY_decapsulate_init(ctx, NULL), 0))
        goto err;

    if (!TEST_int_gt(EVP_PKEY_decapsulate(ctx, NULL, &agenkeylen, wrpkey,
                         wrpkeylen),
            0))
        goto err;

    if (!TEST_size_t_gt(agenkeylen, 0))
        goto err;

    agenkey = OPENSSL_zalloc(agenkeylen);
    if (!TEST_ptr(agenkey))
        goto err;

    if (!TEST_int_gt(EVP_PKEY_decapsulate(ctx, agenkey, &agenkeylen, wrpkey,
                         wrpkeylen),
            0))
        goto err;

    /* Hopefully we ended up with a shared key */
    if (!TEST_mem_eq(agenkey, agenkeylen, bgenkey, bgenkeylen))
        goto err;

    /* Verify we generated a non-zero shared key */
    for (i = 0; i < agenkeylen; i++)
        if (agenkey[i] != 0)
            break;
    if (!TEST_size_t_ne(i, agenkeylen))
        goto err;

    res = 1;
err:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(akey);
    EVP_PKEY_free(bkey);
    OPENSSL_free(rawpub);
    OPENSSL_free(wrpkey);
    OPENSSL_free(agenkey);
    OPENSSL_free(bgenkey);
    return res;
}

static int test_non_derandomised_ml_kem(void)
{
    static const int alg[3] = {
        EVP_PKEY_ML_KEM_512,
        EVP_PKEY_ML_KEM_768,
        EVP_PKEY_ML_KEM_1024
    };
    EVP_RAND_CTX *privctx;
    EVP_RAND_CTX *pubctx;
    EVP_MD *sha256;
    int i, ret = 0;

    if (!TEST_ptr(privctx = RAND_get0_private(NULL))
        || !TEST_ptr(pubctx = RAND_get0_public(NULL)))
        return 0;

    if (!TEST_ptr(sha256 = EVP_MD_fetch(NULL, "sha256", NULL)))
        return 0;

    for (i = 0; i < (int)OSSL_NELEM(alg); ++i) {
        const ML_KEM_VINFO *v;
        OSSL_PARAM params[3], *p;
        uint8_t hash[32];
        EVP_PKEY *akey = NULL, *bkey = NULL;
        size_t publen;
        unsigned char *rawpub = NULL;
        EVP_PKEY_CTX *ctx = NULL;
        unsigned char *wrpkey = NULL, *agenkey = NULL, *bgenkey = NULL;
        size_t wrpkeylen, agenkeylen, bgenkeylen;
        unsigned int strength = 256;
        unsigned char c;
        int res = -1;

        if ((v = ossl_ml_kem_get_vinfo(alg[i])) == NULL)
            goto done;

        /* Configure the private RNG to output just the keygen seed */
        p = params;
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY,
            gen_seed, sizeof(gen_seed));
        *p++ = OSSL_PARAM_construct_uint(OSSL_RAND_PARAM_STRENGTH, &strength);
        *p = OSSL_PARAM_construct_end();
        if (!TEST_true(EVP_RAND_CTX_set_params(privctx, params)))
            goto done;

        res = -2;
        /* Generate Alice's key */
        akey = EVP_PKEY_Q_keygen(testctx, NULL, v->algorithm_name);
        if (!TEST_ptr(akey))
            goto done;

        /* Check that no more entropy is available! */
        if (!TEST_int_le(RAND_priv_bytes(&c, 1), 0))
            goto done;

        /* Get the raw public key */
        publen = EVP_PKEY_get1_encoded_public_key(akey, &rawpub);
        if (!TEST_size_t_eq(publen, v->pubkey_bytes))
            goto done;

        res = -3;
        /* Check that we got the expected 'rho' value in the ciphertext */
        if (!TEST_mem_eq(rawpub + v->vector_bytes, ML_KEM_RANDOM_BYTES,
                expected_rho[i], ML_KEM_RANDOM_BYTES))
            goto done;

        res = -4;
        /* Create Bob's key and populate it with Alice's public key data */
        bkey = EVP_PKEY_new();
        if (!TEST_ptr(bkey))
            goto done;
        if (!TEST_int_gt(EVP_PKEY_copy_parameters(bkey, akey), 0))
            goto done;
        if (!TEST_true(EVP_PKEY_set1_encoded_public_key(bkey, rawpub, publen)))
            goto done;

        /* Configure the public RNG to output just the encap seed */
        p = params;
        *p = OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY,
            enc_seed, sizeof(enc_seed));
        if (!TEST_true(EVP_RAND_CTX_set_params(pubctx, params)))
            goto done;

        /* Encapsulate Bob's key */
        res = -5;
        ctx = EVP_PKEY_CTX_new_from_pkey(testctx, bkey, NULL);
        if (!TEST_ptr(ctx))
            goto done;
        if (!TEST_int_gt(EVP_PKEY_encapsulate_init(ctx, NULL), 0))
            goto done;
        if (!TEST_int_gt(EVP_PKEY_encapsulate(ctx, NULL, &wrpkeylen, NULL,
                             &bgenkeylen),
                0))
            goto done;
        if (!TEST_size_t_eq(wrpkeylen, v->ctext_bytes)
            || !TEST_size_t_eq(bgenkeylen, ML_KEM_SHARED_SECRET_BYTES))
            goto done;
        wrpkey = OPENSSL_zalloc(wrpkeylen);
        bgenkey = OPENSSL_zalloc(bgenkeylen);
        if (!TEST_ptr(wrpkey) || !TEST_ptr(bgenkey))
            goto done;
        if (!TEST_true(EVP_PKEY_encapsulate(ctx, wrpkey, &wrpkeylen, bgenkey,
                &bgenkeylen)))
            goto done;
        EVP_PKEY_CTX_free(ctx);
        ctx = NULL;
        /* Check that no more public entropy is available! */
        if (!TEST_int_le(RAND_bytes(&c, 1), 0))
            goto done;

        res = -6;
        /* Check the ciphertext hash */
        if (!TEST_true(EVP_Digest(wrpkey, v->ctext_bytes,
                hash, NULL, sha256, NULL))
            || !TEST_mem_eq(hash, sizeof(hash),
                expected_ctext_sha256[i],
                sizeof(expected_ctext_sha256[i])))
            goto done;
        /* Check for the expected shared secret */
        if (!TEST_mem_eq(bgenkey, bgenkeylen,
                expected_shared_secret[i], ML_KEM_SHARED_SECRET_BYTES))
            goto done;

        /*
         * Alice now decapsulates Bob's key.  Decap should not need a seed if
         * the ciphertext length is good.
         */
        res = -7;
        ctx = EVP_PKEY_CTX_new_from_pkey(testctx, akey, NULL);
        if (!TEST_ptr(ctx))
            goto done;
        if (!TEST_int_gt(EVP_PKEY_decapsulate_init(ctx, NULL), 0))
            goto done;
        if (!TEST_true(EVP_PKEY_decapsulate(ctx, NULL, &agenkeylen, wrpkey,
                wrpkeylen)))
            goto done;
        if (!TEST_size_t_eq(agenkeylen, ML_KEM_SHARED_SECRET_BYTES))
            goto done;
        agenkey = OPENSSL_zalloc(agenkeylen);
        if (!TEST_ptr(agenkey))
            goto done;
        if (!TEST_true(EVP_PKEY_decapsulate(ctx, agenkey, &agenkeylen, wrpkey,
                wrpkeylen)))
            goto done;
        /* Hopefully we ended up with a shared key */
        if (!TEST_mem_eq(agenkey, agenkeylen, bgenkey, bgenkeylen))
            goto done;

        res = -8;
        /* Now a quick negative test by zeroing the ciphertext */
        memset(wrpkey, 0, v->ctext_bytes);
        if (!TEST_true(EVP_PKEY_decapsulate(ctx, agenkey, &agenkeylen, wrpkey,
                wrpkeylen)))
            goto done;
        if (!TEST_mem_ne(agenkey, agenkeylen, bgenkey, bgenkeylen))
            goto done;

        res = -9;
        /* Configure decap entropy for a bad ciphertext length */
        p = params;
        *p = OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY,
            dec_seed, sizeof(dec_seed));
        if (!TEST_true(EVP_RAND_CTX_set_params(pubctx, params)))
            goto done;

        /* This time decap should fail, and return the decap entropy */
        if (!TEST_false(EVP_PKEY_decapsulate(ctx, agenkey, &agenkeylen, wrpkey,
                wrpkeylen - 1)))
            goto done;
        if (!TEST_mem_eq(agenkey, agenkeylen, dec_seed, sizeof(dec_seed)))
            goto done;

        res = 0;

    done:
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(akey);
        EVP_PKEY_free(bkey);
        OPENSSL_free(rawpub);
        OPENSSL_free(wrpkey);
        OPENSSL_free(agenkey);
        OPENSSL_free(bgenkey);
        if (res != 0)
            ret = res;
    }

    EVP_MD_free(sha256);
    return ret == 0;
}

static int test_ml_kem_from_data_propq(void)
{
    int ret = 0;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[3];

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, gen_seed, sizeof(gen_seed));
    params[1] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_PROPERTIES, "fips=no", 0);
    params[2] = OSSL_PARAM_construct_end();

    ret = TEST_ptr(ctx = EVP_PKEY_CTX_new_from_name(testctx, "ML-KEM-768", NULL))
        && TEST_int_eq(EVP_PKEY_fromdata_init(ctx), 1)
        && TEST_int_eq(EVP_PKEY_fromdata(ctx, &pkey, OSSL_KEYMGMT_SELECT_KEYPAIR, params), 1);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

#ifndef OPENSSL_NO_EC
static const char *mlx_kem_algs[] = {
#ifndef OPENSSL_NO_ECX
    "MLKEM512X25519",
    "X25519MLKEM768",
#endif
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
};
#endif

/*
 * Test that mlx_kem_dup() with partial selection (public-only) does not
 * corrupt the original key. Before the fix, the default branch of the
 * switch in mlx_kem_dup() would call mlx_kem_key_free() on a shallow copy
 * without nulling mkey/xkey first, causing a double-free when the original
 * key was later freed.
 */
#ifndef OPENSSL_NO_EC
static int test_mlx_kem_dup_partial_selection(int idx)
{
    const char *alg = mlx_kem_algs[idx];
    EVP_PKEY_CTX *genctx = NULL;
    EVP_PKEY_CTX *encctx = NULL;
    EVP_PKEY *keypair = NULL;
    EVP_PKEY *dest = NULL;
    size_t wrpkeylen = 0, genkeylen = 0;
    int ret = 0;

    /* Generate an MLX KEM keypair */
    if (!TEST_ptr(genctx = EVP_PKEY_CTX_new_from_name(testctx, alg, NULL))
        || !TEST_int_eq(EVP_PKEY_keygen_init(genctx), 1)
        || !TEST_int_eq(EVP_PKEY_keygen(genctx, &keypair), 1))
        goto err;

    /*
     * Attempt a partial copy (public-key only). EVP_PKEY_PUBLIC_KEY includes
     * OSSL_KEYMGMT_SELECT_PUBLIC_KEY (0x02) but not private, so
     * selection & OSSL_KEYMGMT_SELECT_KEYPAIR == 0x02 which hits the default
     * branch in mlx_kem_dup(). This should fail gracefully without corrupting
     * the source key.
     */
    if (!TEST_ptr(dest = EVP_PKEY_new()))
        goto err;
    /* Expected to fail — partial duplication is not supported for MLX KEM */
    evp_keymgmt_util_copy(dest, keypair, EVP_PKEY_PUBLIC_KEY);
    ERR_clear_error();

    /*
     * Verify the original keypair is still intact by performing an
     * encapsulate operation. If the partial copy corrupted the key
     * (double-freed mkey/xkey), this would crash or trigger ASan.
     */
    if (!TEST_ptr(encctx = EVP_PKEY_CTX_new_from_pkey(testctx, keypair, NULL))
        || !TEST_int_gt(EVP_PKEY_encapsulate_init(encctx, NULL), 0)
        || !TEST_int_gt(EVP_PKEY_encapsulate(encctx, NULL, &wrpkeylen,
                            NULL, &genkeylen),
            0)
        || !TEST_size_t_gt(wrpkeylen, 0)
        || !TEST_size_t_gt(genkeylen, 0))
        goto err;

    ret = 1;
err:
    EVP_PKEY_CTX_free(encctx);
    EVP_PKEY_free(dest);
    EVP_PKEY_free(keypair);
    EVP_PKEY_CTX_free(genctx);
    return ret;
}

/*
 * The property query and the public key of an MLX key can be set only
 * until the key has a public key.  Afterwards both are refused with
 * PROV_R_KEY_IMMUTABLE_ONCE_SET.
 */
static int mlx_set_params_must_fail(EVP_KEYMGMT *keymgmt, void *keydata,
    const OSSL_PARAM params[])
{
    int ret = TEST_false(evp_keymgmt_set_params(keymgmt, keydata, params))
        && TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            PROV_R_KEY_IMMUTABLE_ONCE_SET);

    ERR_clear_error();
    return ret;
}

static int test_mlx_kem_set_params_immutable(int idx)
{
    const char *alg = mlx_kem_algs[idx];
    EVP_PKEY *keypair = NULL;
    EVP_KEYMGMT *keymgmt = NULL;
    void *keydata = NULL;
    unsigned char *pub = NULL;
    size_t publen = 0;
    OSSL_PARAM propq_params[2], pub_params[2];
    char propq[] = "fips=no";
    int ret = 0;

    /* A source of public key bytes of the right size */
    if (!TEST_ptr(keypair = EVP_PKEY_Q_keygen(testctx, NULL, alg))
        || !TEST_size_t_gt(publen = EVP_PKEY_get1_encoded_public_key(keypair,
                               &pub),
            0))
        goto err;

    propq_params[0] = OSSL_PARAM_construct_utf8_string(
        OSSL_PKEY_PARAM_PROPERTIES, propq, 0);
    propq_params[1] = OSSL_PARAM_construct_end();
    pub_params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, pub, publen);
    pub_params[1] = OSSL_PARAM_construct_end();

    /* An empty key accepts the property query, then the public key */
    if (!TEST_ptr(keymgmt = EVP_KEYMGMT_fetch(testctx, alg, NULL))
        || !TEST_ptr(keydata = evp_keymgmt_newdata(keymgmt, NULL))
        || !TEST_true(evp_keymgmt_set_params(keymgmt, keydata, propq_params))
        || !TEST_true(evp_keymgmt_set_params(keymgmt, keydata, pub_params)))
        goto err;

    /* Once it has a public key, neither can be set again */
    if (!mlx_set_params_must_fail(keymgmt, keydata, propq_params)
        || !mlx_set_params_must_fail(keymgmt, keydata, pub_params))
        goto err;

    ret = 1;
err:
    if (keymgmt != NULL)
        evp_keymgmt_freedata(keymgmt, keydata);
    EVP_KEYMGMT_free(keymgmt);
    OPENSSL_free(pub);
    EVP_PKEY_free(keypair);
    return ret;
}
#endif /* OPENSSL_NO_EC */

/*
 * Test that ML-KEM keys are immutable once key material is set.
 *
 * Part 1 — keymgmt import dispatch (ml_kem_import):
 *   Sub-case A: public-key-only first import succeeds; re-import of the
 *               same public key and any keypair import must fail with
 *               PROV_R_KEY_IMMUTABLE_ONCE_SET.
 *   Sub-case B: full keypair first import succeeds; re-import of the
 *               keypair and public-key-only import must fail with
 *               PROV_R_KEY_IMMUTABLE_ONCE_SET.
 *
 * Part 2 — EVP_PKEY_set1_encoded_public_key (ml_kem_set_params):
 *   The second call on a key that already has a public component must
 *   also fail with PROV_R_KEY_IMMUTABLE_ONCE_SET..
 */
static int test_ml_kem_key_immutable(void)
{
    int ret = 0;
    EVP_PKEY *akey = NULL, *bkey = NULL;
    EVP_KEYMGMT *keymgmt = NULL;
    void *keydata = NULL;
    uint8_t *rawpub = NULL, *rawprv = NULL;
    size_t publen = 0, prvlen = 0;
    OSSL_PARAM pub_params[2], keypair_params[3];

    /* Generate a key pair and extract the raw public and private key bytes. */
    if (!TEST_ptr(akey = EVP_PKEY_Q_keygen(testctx, NULL, "ML-KEM-768")))
        goto end;
    if (!TEST_int_eq(EVP_PKEY_get_raw_public_key(akey, NULL, &publen), 1)
        || !TEST_ptr(rawpub = OPENSSL_malloc(publen))
        || !TEST_int_eq(EVP_PKEY_get_raw_public_key(akey, rawpub, &publen), 1))
        goto end;
    if (!TEST_int_eq(EVP_PKEY_get_raw_private_key(akey, NULL, &prvlen), 1)
        || !TEST_ptr(rawprv = OPENSSL_malloc(prvlen))
        || !TEST_int_eq(EVP_PKEY_get_raw_private_key(akey, rawprv, &prvlen), 1))
        goto end;

    pub_params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_PUB_KEY, rawpub, publen);
    pub_params[1] = OSSL_PARAM_construct_end();

    keypair_params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_PRIV_KEY, rawprv, prvlen);
    keypair_params[1] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_PUB_KEY, rawpub, publen);
    keypair_params[2] = OSSL_PARAM_construct_end();

    if (!TEST_ptr(keymgmt = EVP_KEYMGMT_fetch(testctx, "ML-KEM-768", NULL)))
        goto end;

    /* --- Part 1A: public-key-only import then re-import --- */
    if (!TEST_ptr(keydata = evp_keymgmt_newdata(keymgmt, NULL)))
        goto end;

    if (!TEST_true(evp_keymgmt_import(keymgmt, keydata,
            OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
            pub_params)))
        goto end;

    /* Re-import of the same public key must fail */
    if (!TEST_false(evp_keymgmt_import(keymgmt, keydata,
            OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
            pub_params)))
        goto end;
    if (!TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            PROV_R_KEY_IMMUTABLE_ONCE_SET))
        goto end;
    ERR_clear_error();

    /* Import of a full keypair into a public-key-only key must also fail */
    if (!TEST_false(evp_keymgmt_import(keymgmt, keydata,
            OSSL_KEYMGMT_SELECT_KEYPAIR,
            keypair_params)))
        goto end;
    if (!TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            PROV_R_KEY_IMMUTABLE_ONCE_SET))
        goto end;
    ERR_clear_error();

    evp_keymgmt_freedata(keymgmt, keydata);
    keydata = NULL;

    /* --- Part 1B: full keypair import then re-import --- */
    if (!TEST_ptr(keydata = evp_keymgmt_newdata(keymgmt, NULL)))
        goto end;

    if (!TEST_true(evp_keymgmt_import(keymgmt, keydata,
            OSSL_KEYMGMT_SELECT_KEYPAIR,
            keypair_params)))
        goto end;

    /* Re-import of the same keypair must fail */
    if (!TEST_false(evp_keymgmt_import(keymgmt, keydata,
            OSSL_KEYMGMT_SELECT_KEYPAIR,
            keypair_params)))
        goto end;
    if (!TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            PROV_R_KEY_IMMUTABLE_ONCE_SET))
        goto end;
    ERR_clear_error();

    /* Import of a public-key-only into a full keypair must also fail */
    if (!TEST_false(evp_keymgmt_import(keymgmt, keydata,
            OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
            pub_params)))
        goto end;
    if (!TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            PROV_R_KEY_IMMUTABLE_ONCE_SET))
        goto end;
    ERR_clear_error();

    evp_keymgmt_freedata(keymgmt, keydata);
    keydata = NULL;

    /* --- Part 2: EVP_PKEY_set1_encoded_public_key immutability --- */

    /*
     * Create an empty typed key (algorithm set, no key material) by
     * copying parameters from the generated key.
     */
    if (!TEST_ptr(bkey = EVP_PKEY_new())
        || !TEST_int_gt(EVP_PKEY_copy_parameters(bkey, akey), 0))
        goto end;

    /* First call must succeed: the key is still embryonic */
    if (!TEST_int_eq(EVP_PKEY_set1_encoded_public_key(bkey, rawpub, publen), 1))
        goto end;

    /* Second call must fail: the key now has a public component */
    if (!TEST_int_eq(EVP_PKEY_set1_encoded_public_key(bkey, rawpub, publen), 0))
        goto end;
    if (!TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            PROV_R_KEY_IMMUTABLE_ONCE_SET))
        goto end;
    ERR_clear_error();

    ret = 1;
end:
    if (keymgmt != NULL)
        evp_keymgmt_freedata(keymgmt, keydata);
    EVP_KEYMGMT_free(keymgmt);
    EVP_PKEY_free(akey);
    EVP_PKEY_free(bkey);
    OPENSSL_free(rawpub);
    OPENSSL_free(rawprv);
    return ret;
}

static int test_modexp4(void)
{
    MLX_LANE a[4], e[4], n[4], out[4], reference[4];
    BN_CTX *ctx;
    BIGNUM *base, *exp, *mod, *res;
    int ok = 0;

    if (!ossl_mlx_ifma_capable())
        return TEST_skip("AVX-IFMA unavailable");
    if (!TEST_ptr(ctx = BN_CTX_new()))
        return 0;
    BN_CTX_start(ctx);
    base = BN_CTX_get(ctx);
    exp = BN_CTX_get(ctx);
    mod = BN_CTX_get(ctx);
    res = BN_CTX_get(ctx);
    if (!TEST_ptr(res))
        goto end;
    for (int trial = -9; trial < 1000; trial++) {
        for (int k = 0; k < 4; k++) {
            if (!BN_rand(mod, 1024, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ODD)
                || !BN_rand(base, 1024, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY)
                || !BN_rand(exp, 1024, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY))
                goto end;
            if (trial == -9) {
                /*
                 * For lane 0, base = modulus = 2^1024 - 1. Montgomery
                 * multiplication returns a positive multiple of the modulus
                 * below twice its value, so the redundant representation of
                 * zero feeds all 1,020 squares with saturated input limbs.
                 * Neighbouring odd moduli exercise nonzero residues.
                 */
                BN_zero(base);
                if (!BN_set_bit(base, 1024) || !BN_sub_word(base, 1)
                    || BN_copy(mod, base) == NULL || !BN_sub_word(mod, 2 * k)
                    || BN_copy(exp, base) == NULL)
                    goto end;
            } else if (trial < 0) {
                switch ((trial + 8 + k) % 8) {
                case 0: BN_zero(base); break;
                case 1: if (!BN_one(base)) goto end; break;
                case 2: if (!BN_copy(base, mod) || !BN_sub_word(base, 1)) goto end; break;
                case 3: BN_zero(exp); break;
                case 4: if (!BN_one(exp)) goto end; break;
                case 5: if (!BN_copy(exp, mod) || !BN_sub_word(exp, 1)) goto end; break;
                case 6:
                    BN_zero(exp);
                    if (!BN_set_bit(exp, 1023) || !BN_set_bit(exp, 52))
                        goto end;
                    break;
                case 7:
                    BN_zero(exp);
                    if (!BN_set_bit(exp, 1024) || !BN_sub_word(exp, 1))
                        goto end;
                }
            }
            if (!ossl_mlx_bn_to_lane(a[k], base) || !ossl_mlx_bn_to_lane(e[k], exp)
                || !ossl_mlx_bn_to_lane(n[k], mod)
                || !BN_mod_exp_mont_consttime(res, base, exp, mod, ctx, NULL)
                || !ossl_mlx_bn_to_lane(reference[k], res))
                goto end;
        }
        if (!TEST_true(ossl_mlx_ifma_modexp4_1024_ct(out, a, e, n))
            || !TEST_mem_eq(out, sizeof(out), reference, sizeof(reference)))
            goto end;
    }
    ok = 1;
end:
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return ok;
}

/* Three passing lanes must not hide a witness in any position. */
static int test_mr4_witness(void)
{
    MLX_LANE base[4] = { { 1 }, { 1 }, { 1 }, { 1 } }, exp[4], mod[4];
    BIGNUM *n = NULL, *d = NULL;
    const int twos[4] = { 9, 7, 5, 3 };
    int ok = 0;

    if (!ossl_mlx_ifma_capable())
        return TEST_skip("AVX-IFMA unavailable");
    /* For odd s, n = 2^1024 - 2^s + 1 is divisible by 3 and v2(n-1) = s. */
    if (!TEST_ptr(n = BN_new()) || !TEST_ptr(d = BN_new()))
        goto end;
    for (int k = 0; k < 4; k++) {
        BN_zero(n);
        if (!BN_set_bit(n, 1024) || !BN_sub_word(n, (1U << twos[k]) - 1)
            || !BN_rshift(d, n, twos[k])
            || !ossl_mlx_bn_to_lane(exp[k], d) || !ossl_mlx_bn_to_lane(mod[k], n))
            goto end;
    }
    if (!TEST_int_eq(ossl_mlx_ifma_mr4(base, exp, mod, twos), 15))
        goto end;
    for (int k = 0; k < 4; k++) {
        base[k][0] = 3;
        if (!TEST_int_eq(ossl_mlx_ifma_mr4(base, exp, mod, twos), 15 ^ (1 << k)))
            goto end;
        base[k][0] = 1;
    }
    ok = 1;
end:
    BN_free(d);
    BN_free(n);
    return ok;
}

static int scalar_modexp(BIGNUM *out, const BIGNUM *base, const BIGNUM *exp,
    const BIGNUM *mod, BN_CTX *ctx, BN_MONT_CTX *mont)
{
    return BN_mod_exp_mont(out, base, exp, mod, ctx, mont);
}

static int test_rsa_crt3(void)
{
    RSA *rsa = NULL;
    BN_CTX *ctx = NULL;
    BIGNUM *e = NULL;
    const RSA_METHOD *original;
    BIGNUM *saved_d, *input, *fast, *ref;
    RSA_METHOD scalar;
    RSA_PRIME_INFO *third;
    int ok = 0;

    if (!ossl_mlx_ifma_capable())
        return TEST_skip("requires AVX-IFMA");
    if (!TEST_ptr(rsa = RSA_new()) || !TEST_ptr(ctx = BN_CTX_new())
        || !TEST_ptr(e = BN_new()) || !TEST_true(BN_set_word(e, MLX_RSA_E))
        || !TEST_true(RSA_generate_multi_prime_key(rsa, 3072, 3, e, NULL)))
        goto free_key;
    original = rsa->meth;
    saved_d = rsa->d;
    scalar = *original;
    third = sk_RSA_PRIME_INFO_value(rsa->prime_infos, 0);
    if (!TEST_ptr(third))
        goto free_key;

    scalar.bn_mod_exp = scalar_modexp;
    /* A failed CRT verification must not be repaired by the full exponent. */
    rsa->d = (BIGNUM *)BN_value_one();
    BN_CTX_start(ctx);
    input = BN_CTX_get(ctx);
    fast = BN_CTX_get(ctx);
    ref = BN_CTX_get(ctx);
    if (ref == NULL)
        goto end;
    for (int i = 0; i < 70; i++) {
        if (i == 0)
            BN_zero(input);
        else if (i == 1) {
            if (!BN_one(input)) goto end;
        } else if (i == 2) {
            if (!BN_copy(input, rsa->n) || !BN_sub_word(input, 1)) goto end;
        } else if (i < 6) {
            const BIGNUM *factor = i == 3 ? rsa->p : i == 4 ? rsa->q : third->r;
            if (!BN_lshift1(input, factor)) goto end;
        } else if (!BN_rand_range(input, rsa->n)) {
            goto end;
        }
        if (!original->rsa_mod_exp(fast, input, rsa, ctx))
            goto end;
        rsa->meth = &scalar;
        if (!scalar.rsa_mod_exp(ref, input, rsa, ctx) || !TEST_BN_eq(ref, fast))
            goto end;
        rsa->meth = original;
    }
    ok = 1;
end:
    rsa->meth = original;
    rsa->d = saved_d;
    BN_CTX_end(ctx);
free_key:
    BN_free(e);
    BN_CTX_free(ctx);
    RSA_free(rsa);
    return ok;
}

/* Lane zero ends the lazy Euler loop at 2*n + (R mod n) at both widths. */
static int test_rsa_euler_residue(int idx)
{
    const int bits = idx == 0 ? 1024 : 1536, limbs = (bits + 51) / 52;
    const unsigned int gap = idx == 0 ? 105 : 4977;
    const uint64_t mask = (UINT64_C(1) << 52) - 1;
    uint64_t words[4][MLX_RADIX52_LIMBS] = { { 0 } };
    uint64_t result[4][MLX_RADIX52_LIMBS];
    unsigned char passed[4];
    BN_CTX *ctx;
    BIGNUM *n, *exponent, *ref, *actual;
    int ok = 0;

    if (!ossl_mlx_ifma_capable())
        return TEST_skip("AVX-IFMA unavailable");
    if (!TEST_ptr(ctx = BN_CTX_new()))
        return 0;
    BN_CTX_start(ctx);
    n = BN_CTX_get(ctx);
    exponent = BN_CTX_get(ctx);
    ref = BN_CTX_get(ctx);
    actual = BN_CTX_get(ctx);
    if (!TEST_ptr(actual))
        goto end;
    for (int lane = 0; lane < 4; lane++) {
        for (int j = 0; j < limbs; j++)
            words[lane][j] = mask;
        words[lane][0] -= gap + 2 * lane - 1;
        words[lane][limbs - 1] = (UINT64_C(1) << (bits % 52)) - 1;
    }
    ossl_mlx_euler2_x4(words, passed, result, bits);
    for (int lane = 0; lane < 4; lane++) {
        unsigned int delta = gap + 2 * lane;
        int negative = (delta & 7) == 3 || (delta & 7) == 5;

        BN_zero(n);
        if (!TEST_true(BN_set_bit(n, bits)) || !TEST_true(BN_sub_word(n, delta))
            || !TEST_true(BN_rshift1(exponent, n))
            || !TEST_true(BN_mod_exp_mont_word(ref, 2, exponent, n, ctx, NULL))
            || !TEST_ptr(BN_copy(actual, n)) || !TEST_true(BN_sub_word(actual, 1))
            || !TEST_int_eq(passed[lane], negative ? BN_cmp(ref, actual) == 0 : BN_is_one(ref))
            || !TEST_true(BN_lshift(ref, ref, 52 * limbs))
            || !TEST_true(BN_nnmod(ref, ref, n, ctx)))
            goto end;
        BN_zero(actual);
        for (int j = 0; j < limbs; j++) {
            if (!TEST_true(result[lane][j] <= mask))
                goto end;
            for (int k = 0; k < 52; k++)
                if (((result[lane][j] >> k) & 1) != 0
                    && !TEST_true(BN_set_bit(actual, 52 * j + k)))
                    goto end;
        }
        if (!TEST_BN_eq(actual, ref))
            goto end;
    }
    ok = 1;
end:
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return ok;
}

static int check_rsa_mlkem_factors(const EVP_PKEY *key,
    const BIGNUM *modulus, BN_CTX *ctx)
{
    static const char *const names[] = {
        OSSL_PKEY_PARAM_RSA_FACTOR1, OSSL_PKEY_PARAM_RSA_FACTOR2
    };
    const MLX_KEY *hybrid = key->keydata;
    EVP_PKEY_CTX *check = EVP_PKEY_CTX_new_from_pkey(hybrid->libctx,
        hybrid->xkey, hybrid->propq);
    BIGNUM *factors[2] = { NULL }, *product = BN_new(), *delta = BN_new();
    BIGNUM *limit = BN_new();
    int ret = 0;

    if (!TEST_ptr(product) || !TEST_ptr(delta) || !TEST_ptr(limit)
        || !TEST_true(BN_one(product))
        || !TEST_true(BN_set_bit(limit, 1536 - 100)))
        goto end;
    for (int i = 0; i < 2; i++) {
        if (!TEST_true(EVP_PKEY_get_bn_param(hybrid->xkey, names[i], &factors[i]))
            || !TEST_int_eq(BN_num_bits(factors[i]), 1536)
            || !TEST_true(BN_mul(product, product, factors[i], ctx)))
            goto end;
        for (int j = 0; j < i; j++) {
            if (!TEST_true(BN_sub(delta, factors[i], factors[j]))
                || !TEST_int_gt(BN_ucmp(delta, limit), 0))
                goto end;
        }
    }
    ret = TEST_BN_eq(product, modulus) && TEST_ptr(check)
        && TEST_int_eq(EVP_PKEY_check(check), 1);
end:
    EVP_PKEY_CTX_free(check);
    for (int i = 0; i < 2; i++)
        BN_clear_free(factors[i]);
    BN_clear_free(delta);
    BN_free(limit);
    BN_clear_free(product);
    return ret;
}

static int wrong_rsa_plaintext(int flen, const unsigned char *from,
    unsigned char *to, RSA *rsa, int padding)
{
    memset(to, 0, MLX_RSA_BYTES);
    to[MLX_RSA_BYTES - 1] = 3;
    return MLX_RSA_BYTES;
}

static int dummy_decrypt_calls;

static int decrypt_expected_dummy(int flen, const unsigned char *from,
    unsigned char *to, RSA *rsa, int padding)
{
    static const unsigned char dummy[MLX_RSA_BYTES] = { 0x40 };

    if (!TEST_int_eq(padding, RSA_NO_PADDING)
        || !TEST_mem_eq(from, flen, dummy, sizeof(dummy)))
        return -1;
    dummy_decrypt_calls++;
    return RSA_PKCS1_OpenSSL()->rsa_priv_dec(flen, from, to, rsa, padding);
}

static int check_rsa_rejection(EVP_PKEY *key, EVP_PKEY *dup, EVP_PKEY_CTX *dec,
    unsigned char *ct, size_t ctlen, const unsigned char ml_secret[32])
{
    const MLX_KEY *pair = key->keydata;
    RSA *rsa = pair->xkey->keydata;
    const RSA_METHOD *saved = rsa->meth;
    RSA_METHOD probe = *saved;
    EVP_PKEY *fresh = NULL;
    const MLX_KEY *fresh_pair;
    const RSA *fresh_rsa, *dup_rsa;
    EVP_PKEY_CTX *dupctx = NULL;
    EVP_MD *shake = EVP_MD_fetch(pair->libctx, "SHAKE256", NULL);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    uint8_t input[32 + MLX_RSA_BYTES], expected[7][32], actual[64];
    size_t slen = sizeof(actual);
    unsigned char *rsa_ct = ct + 1088;
    int ok = 0;

    if (!TEST_ptr(shake) || !TEST_ptr(md)
        || !TEST_ptr(dupctx = EVP_PKEY_CTX_new_from_pkey(pair->libctx, dup, NULL))
        || !TEST_int_gt(EVP_PKEY_decapsulate_init(dupctx, NULL), 0))
        goto end;
    dup_rsa = ((const MLX_KEY *)dup->keydata)->xkey->keydata;
    if (!TEST_ptr_null(dup_rsa->shared_blinding)
        || !TEST_ptr_ne(dup_rsa->blindings_sa, rsa->blindings_sa)
        || !TEST_size_t_eq(ossl_sa_num(dup_rsa->blindings_sa), 0)
        || !TEST_mem_eq(dup_rsa->s_reject, sizeof(dup_rsa->s_reject),
            rsa->s_reject, sizeof(rsa->s_reject)))
        goto end;
    if (!TEST_ptr(fresh = EVP_PKEY_Q_keygen(pair->libctx, pair->propq, "RSA3072MLKEM768")))
        goto end;
    fresh_pair = fresh->keydata;
    fresh_rsa = fresh_pair->xkey->keydata;
    if (!TEST_mem_ne(rsa->s_reject, sizeof(rsa->s_reject),
            fresh_rsa->s_reject, sizeof(fresh_rsa->s_reject)))
        goto end;
    memcpy(input, rsa->s_reject, sizeof(rsa->s_reject));
#ifdef NDEBUG
    const size_t first_case = 1;
#else
    const size_t first_case = 0;
#endif
    for (size_t i = first_case; i < OSSL_NELEM(expected); i++) {
        dummy_decrypt_calls = 0;
        probe.rsa_priv_dec = i == 0 ? wrong_rsa_plaintext : decrypt_expected_dummy;
        rsa->meth = &probe;
        switch (i) {
        case 0:
            /* A plausible in-range plaintext fails the final cube check. */
            break;
        case 1:
            memset(rsa_ct, 0, MLX_RSA_BYTES);
            break;
        case 2:
            if (!TEST_int_eq(BN_bn2binpad(rsa->p, rsa_ct, MLX_RSA_BYTES), MLX_RSA_BYTES))
                goto end;
            break;
        case 3:
            if (!TEST_int_eq(BN_bn2binpad(rsa->n, rsa_ct, MLX_RSA_BYTES), MLX_RSA_BYTES))
                goto end;
            break;
        case 4:
            memset(rsa_ct, 0xff, MLX_RSA_BYTES);
            break;
        case 5:
            memset(rsa_ct, 0, MLX_RSA_BYTES);
            rsa_ct[MLX_RSA_BYTES - 1] = 1;
            break;
        case 6:
            if (!TEST_int_eq(BN_bn2binpad(rsa->n, rsa_ct, MLX_RSA_BYTES), MLX_RSA_BYTES))
                goto end;
            rsa_ct[MLX_RSA_BYTES - 1]--;
            break;
        }
        memcpy(input + sizeof(rsa->s_reject), rsa_ct, MLX_RSA_BYTES);
        ERR_clear_error();
        if (!TEST_true(EVP_DigestInit_ex(md, shake, NULL))
            || !TEST_true(EVP_DigestUpdate(md, input, sizeof(input)))
            || !TEST_true(EVP_DigestFinalXOF(md, expected[i], sizeof(expected[i])))
            || !TEST_int_gt(EVP_PKEY_decapsulate(dec, actual, &slen, ct, ctlen), 0)
            || !TEST_int_eq(dummy_decrypt_calls, i == 0 ? 0 : 1)
            || !TEST_ulong_eq(ERR_peek_error(), 0)
            || !TEST_size_t_eq(slen, sizeof(actual))
            || !TEST_mem_eq(expected[i], sizeof(expected[i]), actual, 32)
            || !TEST_mem_eq(ml_secret, 32, actual + 32, 32))
            goto end;
        for (size_t j = first_case; j < i; j++)
            if (!TEST_mem_ne(expected[j], sizeof(expected[j]), actual, 32))
                goto end;
        rsa->meth = saved;
        if (i != 0
            && (!TEST_int_gt(EVP_PKEY_decapsulate(dupctx, actual, &slen, ct, ctlen), 0)
                || !TEST_mem_eq(expected[i], sizeof(expected[i]), actual, 32)))
            goto end;
    }
    ok = 1;
end:
    rsa->meth = saved;
    EVP_MD_CTX_free(md);
    EVP_MD_free(shake);
    EVP_PKEY_CTX_free(dupctx);
    EVP_PKEY_free(fresh);
    OPENSSL_cleanse(input, sizeof(input));
    OPENSSL_cleanse(expected, sizeof(expected));
    OPENSSL_cleanse(actual, sizeof(actual));
    return ok;
}

/* Build the server share with independent RSA and ML-KEM operations. */
static int test_rsa_mlkem_wire_format(void)
{
    /* KDF3-SHA256 for z = 2, encoded as a 384-byte big-endian integer. */
    static const unsigned char rsa_secret[32] = {
        0xf6, 0xdc, 0x45, 0xfb, 0x27, 0xe5, 0x23, 0x14,
        0x5a, 0x06, 0x7f, 0x96, 0xe7, 0xbc, 0x4f, 0xb6,
        0x2d, 0xa7, 0xb9, 0x58, 0xb8, 0x22, 0x2d, 0xdb,
        0xb4, 0x02, 0xd9, 0xae, 0x44, 0x8e, 0x97, 0xc6
    };
    unsigned char ct[384 + 1088], secret[64], ml_secret[32], *pub = NULL;
    unsigned char *rsa_ct = ct + 1088;
    size_t ctlen = sizeof(ct) - 384, slen = sizeof(secret), mlen = sizeof(ml_secret);
    EVP_PKEY *key = NULL, *mlkey = NULL, *dup = NULL;
    EVP_PKEY_CTX *enc = NULL, *dec = NULL;
    BN_CTX *bnctx = NULL;
    BIGNUM *n = NULL, *e = NULL, *c = NULL;
    int ret = 0;

    OSSL_LIB_CTX *clientctx = NULL;
    OSSL_PROVIDER *clientprov = NULL;
    char method[] = "stock";
    OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string("rsa-kem-keygen", method, sizeof(method)),
        OSSL_PARAM_END
    };

    if (!TEST_ptr(clientctx = OSSL_LIB_CTX_new())
        || !TEST_ptr(clientprov = OSSL_PROVIDER_load_ex(clientctx, "default",
                         params))
        || !TEST_ptr(key = EVP_PKEY_Q_keygen(clientctx, NULL, "RSA3072MLKEM768"))
        || !TEST_size_t_eq(EVP_PKEY_get1_encoded_public_key(key, &pub), 384 + 1184)
        || !TEST_ptr(n = BN_bin2bn(pub + 1184, 384, NULL))
        || !TEST_int_eq(BN_num_bits(n), 3072)
        || !TEST_ptr(e = BN_new())
        || !TEST_true(BN_set_word(e, 3))
        || !TEST_ptr(c = BN_new())
        || !TEST_ptr(bnctx = BN_CTX_new_ex(testctx))
        || !check_rsa_mlkem_factors(key, n, bnctx)
        || !TEST_true(BN_mod_exp_mont_word(c, 2, e, n, bnctx, NULL))
        || !TEST_int_eq(BN_bn2binpad(c, rsa_ct, 384), 384)
        || !TEST_ptr(mlkey = EVP_PKEY_new_raw_public_key_ex(testctx, "ML-KEM-768",
                         NULL, pub, 1184))
        || !TEST_ptr(enc = EVP_PKEY_CTX_new_from_pkey(testctx, mlkey, NULL))
        || !TEST_int_gt(EVP_PKEY_encapsulate_init(enc, NULL), 0)
        || !TEST_int_gt(EVP_PKEY_encapsulate(enc, ct, &ctlen, ml_secret, &mlen), 0)
        || !TEST_ptr(dec = EVP_PKEY_CTX_new_from_pkey(testctx, key, NULL))
        || !TEST_int_gt(EVP_PKEY_decapsulate_init(dec, NULL), 0)
        || !TEST_int_gt(EVP_PKEY_decapsulate(dec, secret, &slen, ct, sizeof(ct)), 0)
        || !TEST_size_t_eq(slen, sizeof(secret))
        || !TEST_mem_eq(secret, 32, rsa_secret, sizeof(rsa_secret))
        || !TEST_mem_eq(secret + 32, 32, ml_secret, mlen)
        || !TEST_int_le(EVP_PKEY_decapsulate(dec, secret, &slen, ct, sizeof(ct) - 1), 0))
        goto end;

    if (!TEST_ptr(dup = EVP_PKEY_dup(key))
        || !check_rsa_rejection(key, dup, dec, ct, sizeof(ct), ml_secret))
        goto end;

    /* Exercise the copy after the source's blinding cache has been freed. */
    EVP_PKEY_CTX_free(dec);
    EVP_PKEY_free(key);
    key = NULL;
    dec = EVP_PKEY_CTX_new_from_pkey(clientctx, dup, NULL);
    slen = sizeof(secret);
    ret = TEST_ptr(dec)
        && TEST_int_eq(BN_bn2binpad(c, rsa_ct, MLX_RSA_BYTES), MLX_RSA_BYTES)
        && TEST_int_gt(EVP_PKEY_decapsulate_init(dec, NULL), 0)
        && TEST_int_gt(EVP_PKEY_decapsulate(dec, secret, &slen, ct, sizeof(ct)), 0)
        && TEST_size_t_eq(slen, sizeof(secret))
        && TEST_mem_eq(secret, 32, rsa_secret, sizeof(rsa_secret))
        && TEST_mem_eq(secret + 32, 32, ml_secret, mlen);
end:
    ERR_clear_error();
    BN_CTX_free(bnctx);
    BN_free(c);
    BN_free(e);
    BN_free(n);
    EVP_PKEY_CTX_free(enc);
    EVP_PKEY_CTX_free(dec);
    EVP_PKEY_free(mlkey);
    EVP_PKEY_free(dup);
    EVP_PKEY_free(key);
    OPENSSL_free(pub);
    OSSL_PROVIDER_unload(clientprov);
    OSSL_LIB_CTX_free(clientctx);
    return ret;
}

/* Independent sender for both chosen plaintexts and uniform random units mod p. */
static int takagi_vector(const MLX_KEY *key, const BIGNUM *chosen, BN_CTX *ctx,
    unsigned char wire[MLX_RSA_BYTES], unsigned char secret[32])
{
    MLX_TAKAGI_VIEW math;
    unsigned char block[4 + MLX_RSA_BYTES] = { 0, 0, 0, 1 };
    BIGNUM *z, *limit, *c;
    int ok = 0;

    mlx_record_view(&math, key->takagi);
    BN_CTX_start(ctx);
    z = BN_CTX_get(ctx);
    limit = BN_CTX_get(ctx);
    c = BN_CTX_get(ctx);
    if (c == NULL || BN_copy(limit, &math.n.N) == NULL || !BN_sub_word(limit, 3))
        goto end;
    if (chosen != NULL) {
        if (BN_copy(z, chosen) == NULL)
            goto end;
    } else {
        do {
            if (!BN_priv_rand_range_ex(z, limit, 128, ctx) || !BN_add_word(z, 2)
                || !BN_nnmod(c, z, &math.p.N, ctx))
                goto end;
        } while (BN_is_zero(c));
    }
    ok = BN_bn2binpad(z, block + 4, MLX_RSA_BYTES) == MLX_RSA_BYTES
        && EVP_Q_digest(key->libctx, "SHA256", NULL, block, sizeof(block), secret, NULL)
        && BN_mod_sqr(c, z, &math.n.N, ctx) && BN_mod_mul(c, c, z, &math.n.N, ctx)
        && BN_bn2binpad(c, wire, MLX_RSA_BYTES) == MLX_RSA_BYTES;
end:
    BN_CTX_end(ctx);
    OPENSSL_cleanse(block, sizeof(block));
    return ok;
}

static int takagi_reject_digest(const MLX_KEY *key, const unsigned char *wire,
    unsigned char out[32])
{
    unsigned char input[32 + MLX_RSA_BYTES];
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_MD *md = EVP_MD_fetch(key->libctx, "SHAKE256", NULL);
    int ok;

    memcpy(input, key->takagi->s_reject, 32);
    memcpy(input + 32, wire, MLX_RSA_BYTES);
    ok = ctx != NULL && md != NULL && EVP_DigestInit_ex(ctx, md, NULL)
        && EVP_DigestUpdate(ctx, input, sizeof(input)) && EVP_DigestFinalXOF(ctx, out, 32);
    EVP_MD_free(md);
    EVP_MD_CTX_free(ctx);
    OPENSSL_cleanse(input, sizeof(input));
    return ok;
}

static int test_rsa_scaled_cube(void)
{
    unsigned char mod[2][MLX_RSA_BYTES], x[2][MLX_RSA_BYTES], z[2][MLX_RSA_BYTES];
    unsigned char expected_z[2][MLX_RSA_BYTES], ct[2 * MLX_RSA_BYTES], expected_ct[sizeof(ct)];
    BN_CTX *ctx = NULL;
    BIGNUM *n, *base, *scaled, *cube, *scale, *three;
    int ok = 0;

    if (!ossl_mlx_ifma_capable())
        return TEST_skip("AVX-IFMA unavailable");
    if (!TEST_ptr(ctx = BN_CTX_new_ex(testctx)))
        return 0;
    BN_CTX_start(ctx);
    n = BN_CTX_get(ctx);
    base = BN_CTX_get(ctx);
    scaled = BN_CTX_get(ctx);
    cube = BN_CTX_get(ctx);
    scale = BN_CTX_get(ctx);
    three = BN_CTX_get(ctx);
    if (!TEST_ptr(three) || !TEST_true(BN_set_bit(scale, 2080))
        || !TEST_true(BN_set_word(three, 3)))
        goto end;
    for (int trial = 0; trial < 256; trial++) {
        for (int i = 0; i < 2; i++) {
            if (!TEST_true(RAND_bytes_ex(testctx, mod[i], sizeof(mod[i]), 128)))
                goto end;
            if (trial < 8)
                memset(mod[i], i == 0 ? 0xff : 0, sizeof(mod[i]));
            mod[i][0] |= 0x80;
            mod[i][MLX_RSA_BYTES - 1] |= 1;
            if (!TEST_ptr(BN_bin2bn(mod[i], MLX_RSA_BYTES, n)))
                goto end;
            if (trial < 8) {
                unsigned int edge = (trial + i) % 8;

                if (!TEST_true(BN_set_word(base, edge % 4)))
                    goto end;
                if (edge >= 4 && (!TEST_true(BN_add_word(base, 1))
                        || !TEST_true(BN_sub(base, n, base))))
                    goto end;
            } else if (!TEST_true(BN_priv_rand_range_ex(base, n, 128, ctx))) {
                goto end;
            }
            if (!TEST_true(BN_mod_mul(scaled, base, scale, n, ctx))
                || !TEST_true(BN_mod_exp(cube, base, three, n, ctx))
                || !TEST_int_eq(BN_bn2binpad(scaled, x[i], MLX_RSA_BYTES), MLX_RSA_BYTES)
                || !TEST_int_eq(BN_bn2binpad(base, expected_z[i], MLX_RSA_BYTES), MLX_RSA_BYTES)
                || !TEST_int_eq(BN_bn2binpad(cube, expected_ct + i * MLX_RSA_BYTES,
                        MLX_RSA_BYTES), MLX_RSA_BYTES))
                goto end;
        }
        for (unsigned int count = 1; count <= 2; count++) {
            size_t len = count * MLX_RSA_BYTES;
            static const unsigned char zero[MLX_RSA_BYTES] = { 0 };

            memset(z, 0, sizeof(z));
            memset(ct, 0, sizeof(ct));
            if (!TEST_true(ossl_mlx_scaled_cube(count, mod, x, z, ct))
                || !TEST_mem_eq(z, len, expected_z, len)
                || !TEST_mem_eq(ct, len, expected_ct, len)
                || (count == 1
                    && (!TEST_mem_eq(z[1], sizeof(z[1]), zero, sizeof(zero))
                        || !TEST_mem_eq(ct + len, sizeof(zero), zero, sizeof(zero)))))
                goto end;
        }
    }
    ok = 1;
end:
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return ok;
}

static int test_rsa_mlkem_wire_modulus(void)
{
    MLX_KEY hybrid = { 0 };
    unsigned char wire[MLX_RSA_BYTES];
    EVP_PKEY *pub;
    EVP_PKEY_CTX *check;
    int ok;

    hybrid.libctx = testctx;
    /* 2^3072 - 1 has the required wire shape and is divisible by three. */
    memset(wire, 0xff, sizeof(wire));
    pub = ossl_mlx_rsa_decode_public(&hybrid, wire);
    check = pub != NULL ? EVP_PKEY_CTX_new_from_pkey(testctx, pub, NULL) : NULL;
    ok = TEST_ptr(pub) && TEST_ptr(check) && TEST_int_eq(EVP_PKEY_public_check(check), 0);
    EVP_PKEY_CTX_free(check);
    ERR_clear_error();
    EVP_PKEY_free(pub);

    wire[0] = 0x7f;
    pub = ossl_mlx_rsa_decode_public(&hybrid, wire);
    ok &= TEST_ptr_null(pub);
    EVP_PKEY_free(pub);

    wire[0] = 0xff;
    wire[sizeof(wire) - 1] &= ~1u;
    pub = ossl_mlx_rsa_decode_public(&hybrid, wire);
    ok &= TEST_ptr_null(pub);
    EVP_PKEY_free(pub);
    ERR_clear_error();
    return ok;
}

static int test_rsa_mlkem_two_moduli(void)
{
    const char *name = "RSA3072MLKEM768";
    EVP_PKEY *key = NULL, *one = NULL, *server = NULL, *copy = NULL;
    EVP_PKEY_CTX *params = NULL, *enc = NULL, *dec = NULL, *dec_one = NULL;
    unsigned char *pub = NULL, ct[1856], bad[sizeof(ct)], zero[MLX_RSA_BYTES] = { 0 };
    unsigned char secrets[97], result[97], expected[97], fallback[2][32];
    size_t slen = 0, clen = 0;
    MLX_KEY *left, *right;
    int ok = 0;

    if (!TEST_ptr(key = EVP_PKEY_Q_keygen(testctx, NULL, name))
        || !TEST_ptr(one = EVP_PKEY_Q_keygen(testctx, NULL, name)))
        goto end;
    /* Fix the shape independently of the producer timing used in TLS tests. */
    left = key->keydata;
    right = one->keydata;
    if (!TEST_ptr(left->xkey_right = EVP_PKEY_dup(right->xkey))
        || !TEST_ptr(left->takagi_right = mlx_takagi_key_dup(right->takagi)))
        goto end;
    left->n_mod = 2;
    if (!TEST_ptr(copy = EVP_PKEY_dup(key))
        || !TEST_int_eq(EVP_PKEY_eq(key, copy), 1)
        || !TEST_size_t_eq(EVP_PKEY_get1_encoded_public_key(key, &pub), 1952)
        || !TEST_int_eq(EVP_PKEY_get_size(one), sizeof(ct))
        || !TEST_ptr(params = EVP_PKEY_CTX_new_from_name(testctx, name, NULL))
        || !TEST_int_gt(EVP_PKEY_paramgen_init(params), 0)
        || !TEST_int_gt(EVP_PKEY_generate(params, &server), 0)
        || !TEST_false(EVP_PKEY_set1_encoded_public_key(server, pub, 1951))
        || !TEST_false(EVP_PKEY_set1_encoded_public_key(server, pub, 1569)))
        goto end;
    memcpy(bad, pub + 1568, MLX_RSA_BYTES);
    memcpy(pub + 1568, pub + 1184, MLX_RSA_BYTES);
    if (!TEST_false(EVP_PKEY_set1_encoded_public_key(server, pub, 1952)))
        goto end;
    memcpy(pub + 1568, bad, MLX_RSA_BYTES);
    if (!TEST_true(EVP_PKEY_set1_encoded_public_key(server, pub, 1952))
        || !TEST_ptr(enc = EVP_PKEY_CTX_new_from_pkey(testctx, server, NULL))
        || !TEST_int_gt(EVP_PKEY_encapsulate_init(enc, NULL), 0)
        || !TEST_int_gt(EVP_PKEY_encapsulate(enc, NULL, &clen, NULL, &slen), 0)
        || !TEST_size_t_eq(clen, sizeof(ct)) || !TEST_size_t_eq(slen, sizeof(secrets))
        || !TEST_int_gt(EVP_PKEY_encapsulate(enc, ct, &clen, secrets, &slen), 0)
        || !TEST_int_eq(secrets[0], 2)
        || !TEST_mem_ne(secrets + 1, 32, secrets + 33, 32)
        || !TEST_ptr(dec = EVP_PKEY_CTX_new_from_pkey(testctx, copy, NULL))
        || !TEST_ptr(dec_one = EVP_PKEY_CTX_new_from_pkey(testctx, one, NULL))
        || !TEST_int_gt(EVP_PKEY_decapsulate_init(dec, NULL), 0)
        || !TEST_int_gt(EVP_PKEY_decapsulate_init(dec_one, NULL), 0)
        || !TEST_int_le(EVP_PKEY_decapsulate(dec_one, NULL, &slen, ct, sizeof(ct)), 0)
        || !TEST_int_le(EVP_PKEY_decapsulate(dec, NULL, &slen, ct, 1472), 0)
        || !TEST_int_le(EVP_PKEY_decapsulate(dec, result, &slen, ct, 1855), 0)
        || !TEST_true(takagi_reject_digest(left, zero, fallback[0]))
        || !TEST_true(takagi_reject_digest(right, zero, fallback[1])))
        goto end;
    ERR_clear_error();

    for (unsigned int mask = 0; mask < 4; mask++) {
        memcpy(bad, ct, sizeof(ct));
        memcpy(expected, secrets, sizeof(expected));
        for (unsigned int i = 0; i < 2; i++) {
            if ((mask & (1u << i)) != 0) {
                memset(bad + 1088 + i * MLX_RSA_BYTES, 0, MLX_RSA_BYTES);
                memcpy(expected + 1 + 32 * i, fallback[i], 32);
            }
        }
        for (int repeat = 0; repeat < 2; repeat++) {
            slen = sizeof(result);
            if (!TEST_int_gt(EVP_PKEY_decapsulate(dec, result, &slen, bad, sizeof(bad)), 0)
                || !TEST_mem_eq(result, slen, expected, sizeof(expected))
                || !TEST_ulong_eq(ERR_peek_error(), 0))
                goto end;
        }
    }
    ok = 1;
end:
    EVP_PKEY_CTX_free(params);
    EVP_PKEY_CTX_free(enc);
    EVP_PKEY_CTX_free(dec);
    EVP_PKEY_CTX_free(dec_one);
    EVP_PKEY_free(server);
    EVP_PKEY_free(copy);
    EVP_PKEY_free(one);
    EVP_PKEY_free(key);
    OPENSSL_free(pub);
    return ok;
}

#ifdef OSSL_MLX_DIAGNOSTICS
static int test_takagi_short_blinding(void)
{
    BN_CTX *ctx = BN_CTX_new();
    BN_MONT_CTX *mont = BN_MONT_CTX_new();
    MLX_TAKAGI_KEY key = { 0 };
    BIGNUM *n, *a, *ai, *c, *snapshot, *value;
    unsigned char padded[MLX_RSA_BYTES] = { 0 };
    int ok = 0;

    if (ctx == NULL || mont == NULL)
        goto end;
    BN_CTX_start(ctx);
    n = BN_CTX_get(ctx);
    a = BN_CTX_get(ctx);
    ai = BN_CTX_get(ctx);
    c = BN_CTX_get(ctx);
    snapshot = BN_CTX_get(ctx);
    value = BN_CTX_get(ctx);
    /* R mod n = 2^2944 + 1. The Montgomery encoding of 2 has
     * exactly 47 64-bit limbs, even though n occupies 48. */
    if (value == NULL || !BN_set_bit(n, 3072) || !BN_set_bit(value, 2944)
        || !BN_sub(n, n, value) || !BN_sub_word(n, 1) || !BN_MONT_CTX_set(mont, n, ctx)
        || !BN_set_word(value, 2) || !BN_to_montgomery(a, value, mont, ctx)
        || !TEST_int_eq(bn_get_top(a), (2946 + BN_BITS2 - 1) / BN_BITS2)
        || !BN_mod_inverse(ai, value, n, ctx) || !BN_to_montgomery(ai, ai, mont, ctx)
        || !bn_set_top_fixed(a, bn_get_top(n)) || !bn_set_top_fixed(ai, bn_get_top(n)))
        goto done;
    if (!bn_copy_words(key.blind_a, a, 3 * MLX_FACTOR_WORDS)
        || !bn_copy_words(key.blind_ai, ai, 3 * MLX_FACTOR_WORDS))
        goto done;
    padded[sizeof(padded) - 1] = 2;
    for (int i = 0; i < 2; i++) {
        if (!ossl_bn_import_fixed(c, padded, sizeof(padded))
            || !TEST_true(mlx_takagi_blind(&key, mont, c, snapshot, ctx, 0))
            || !TEST_int_eq(bn_get_top(c), 3072 / BN_BITS2)
            || !TEST_true(ossl_bn_is_word_fixed_top(c, i == 0 ? 4 : 8))
            || !bn_mul_mont_fixed_top(c, c, snapshot, mont, ctx)
            || !TEST_int_eq(bn_get_top(c), 3072 / BN_BITS2)
            || !TEST_true(ossl_bn_is_word_fixed_top(c, 2)))
            goto done;
    }
    ok = 1;
done:
    BN_CTX_end(ctx);
end:
    OPENSSL_cleanse(&key, sizeof(key));
    BN_MONT_CTX_free(mont);
    BN_CTX_free(ctx);
    return ok;
}
#endif

#if defined(OPENSSL_CONSTANT_TIME_VALIDATION) && defined(OSSL_MLX_DIAGNOSTICS)
static void classify_takagi_key(MLX_TAKAGI_KEY *k, int secret)
{
#define CLASSIFY(field) do {                                      \
    if (secret)                                                   \
        MLX_CT_SECRET(k->field, sizeof(k->field));                \
    else                                                          \
        MLX_CT_PUBLIC(k->field, sizeof(k->field));                \
} while (0)

    CLASSIFY(params.p);
    CLASSIFY(params.q);
    CLASSIFY(params.p2);
    CLASSIFY(params.dp);
    CLASSIFY(params.dq);
    CLASSIFY(params.inv_e);
    CLASSIFY(params.inv_p2);
    CLASSIFY(params.rr_p);
    CLASSIFY(params.rr_q);
    CLASSIFY(params.rr_p2);
    CLASSIFY(params.n0[1]);
    CLASSIFY(params.n0[2]);
    CLASSIFY(params.n0[3]);
    CLASSIFY(blind_a);
    CLASSIFY(blind_ai);
    CLASSIFY(s_reject);
#undef CLASSIFY
}

static int test_rsa_scalar_encap_taint(void)
{
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(testctx, NULL, "RSA3072MLKEM768");
    unsigned char ct[MLX_RSA_BYTES], sent[32], received[32];
    int ok;

    if (!TEST_ptr(pkey))
        return 0;
    ossl_mlx_diag.taint_plaintext = 1;
    ok = ossl_mlx_rsa_kem(pkey->keydata, NULL, sent, ct, NULL);
    ossl_mlx_diag.taint_plaintext = 0;
    MLX_CT_PUBLIC(ct, sizeof(ct));
    MLX_CT_PUBLIC(sent, sizeof(sent));
    ok = TEST_true(ok)
        && TEST_true(mlx_takagi_decap_evp(pkey->keydata, ct, sizeof(ct), received))
        && TEST_mem_eq(sent, sizeof(sent), received, sizeof(received));
    EVP_PKEY_free(pkey);
    return ok;
}

static int test_takagi_taint(void)
{
    MLX_TAKAGI_VIEW math;
    EVP_PKEY *src = EVP_PKEY_Q_keygen(testctx, NULL, "RSA3072MLKEM768");
    EVP_PKEY *peer = EVP_PKEY_Q_keygen(testctx, NULL, "RSA3072MLKEM768");
    MLX_KEY *key, *other;
    unsigned char wire[8][MLX_RSA_BYTES] = { { 0 } };
    unsigned char left[32], right[32];
    BIGNUM *v = BN_new();
    int ok = 0;

    if (src == NULL || peer == NULL || v == NULL)
        goto end;
    key = src->keydata;
    other = peer->keydata;
    TEST_info("Takagi single and paired taint backend: %s",
        ossl_mlx_ifma_capable() ? "AVX-IFMA" : "scalar");
    wire[0][MLX_RSA_BYTES - 1] = 8;
    wire[3][MLX_RSA_BYTES - 1] = 1;
    mlx_record_view(&math, key->takagi);
    if (!BN_lshift1(v, &math.p.N)
        || BN_bn2binpad(v, wire[1], MLX_RSA_BYTES) != MLX_RSA_BYTES
        || BN_bn2binpad(&math.n.N, wire[5], MLX_RSA_BYTES) != MLX_RSA_BYTES
        || BN_copy(v, &math.n.N) == NULL || !BN_sub_word(v, 1)
        || BN_bn2binpad(v, wire[4], MLX_RSA_BYTES) != MLX_RSA_BYTES)
        goto end;
    memset(wire[6], 0xff, MLX_RSA_BYTES);
    memcpy(wire[7], wire[0], MLX_RSA_BYTES);
    classify_takagi_key(key->takagi, 1);
    classify_takagi_key(other->takagi, 1);
    ossl_mlx_diag.taint_plaintext = 1;
    for (size_t i = 0; i < OSSL_NELEM(wire); i++) {
        ossl_mlx_diag.inject_fault = i == 7;
        if (!mlx_takagi_decap_one(key, wire[i], MLX_RSA_BYTES, left))
            goto done;
        ossl_mlx_diag.inject_fault = i == 7;
        if (!mlx_takagi_decap_pair(key, wire[i], MLX_RSA_BYTES, left,
                other, wire[(i + 1) % OSSL_NELEM(wire)], MLX_RSA_BYTES, right))
            goto done;
    }
    ok = 1;
done:
    ossl_mlx_diag.inject_fault = ossl_mlx_diag.taint_plaintext = 0;
    classify_takagi_key(key->takagi, 0);
    classify_takagi_key(other->takagi, 0);
end:
    BN_clear_free(v);
    EVP_PKEY_free(src);
    EVP_PKEY_free(peer);
    return ok;
}
#endif

static int test_takagi_grid_promotion(void)
{
    MLX_EPOCH_FRAME f;
    MLX_CHECKOUT checkout;
    int ok = 0;

    for (int shared = 0; shared <= 1; shared++) {
        if (!mlx_epoch_init(&f, 8))
            return 0;
        while (f.filled_count < f.frame_keys) {
            MLX_TAKAGI_KEY *k = OPENSSL_zalloc(sizeof(*k));

            if (k == NULL)
                goto end;
            f.keys[f.filled_count++] = k;
        }
        if (!mlx_epoch_activate(&f, shared ? MLX_MODE_4 : MLX_MODE_1))
            goto end;
        for (uint32_t i = 0; i < f.capacity; i++) {
            if (!TEST_true(mlx_epoch_checkout(&f, &checkout)))
                goto end;
            if (shared)
                ok = TEST_ptr(checkout.left->blinding_lock) && TEST_ptr(checkout.right->blinding_lock);
            else
                ok = TEST_ptr_null(checkout.left->blinding_lock) && TEST_ptr_null(checkout.right);
            mlx_checkout_release_retired(&checkout);
            mlx_takagi_key_free(checkout.left);
            mlx_takagi_key_free(checkout.right);
            if (!ok)
                goto end;
        }
        mlx_epoch_clear(&f);
    }
    return 1;
end:
    mlx_epoch_clear(&f);
    return 0;
}

static int test_takagi_edges(void)
{
    MLX_TAKAGI_VIEW math;
    EVP_PKEY *src = NULL, *dup = NULL;
    MLX_KEY *key, *copy;
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *z = BN_new(), *v = BN_new();
    unsigned char ct[MLX_RSA_BYTES], expected[32], result[32], invalid[5][32];
    int ok = 0;

    if (!TEST_ptr(v) || !TEST_ptr(z) || !TEST_ptr(ctx)
        || !TEST_ptr(src = EVP_PKEY_Q_keygen(testctx, NULL, "RSA3072MLKEM768")))
        goto end;
    key = src->keydata;
    if (!TEST_ptr(key->takagi))
        goto end;
    mlx_record_view(&math, key->takagi);
    if (!TEST_uint_eq(key->takagi->blind_uses, 0)
        || !TEST_ptr_null(key->takagi->blinding_lock)
        || !TEST_int_eq(BN_num_bits(&math.n.N), 3072)
        || !TEST_ulong_eq(BN_mod_word(&math.p.N, 3), 2)
        || !TEST_ulong_eq(BN_mod_word(&math.q.N, 3), 2))
        goto end;
    for (int i = 0; i < 38; i++) {
        if (i < 2) {
            if (!BN_set_word(v, i))
                goto end;
        } else if (i < 4) {
            if (BN_copy(v, &math.n.N) == NULL || !BN_sub_word(v, i == 2))
                goto end;
        } else if (i > 4) {
            if (!BN_priv_rand_range_ex(v, &math.q.N, 128, ctx)
                || !BN_add_word(v, 1) || !BN_mul(v, v, &math.p.N, ctx))
                goto end;
        }
        if (i == 4)
            memset(ct, 0xff, sizeof(ct));
        else if (!TEST_int_eq(BN_bn2binpad(v, ct, sizeof(ct)), sizeof(ct)))
            goto end;
#ifdef OSSL_MLX_DIAGNOSTICS
        ossl_mlx_diag.dummy_seen = 0;
        ossl_mlx_diag.inspect_dummy = i < 5;
#endif
        if (!TEST_true(takagi_reject_digest(key, ct, expected))
            || !TEST_true(mlx_takagi_decap_one(key, ct, sizeof(ct), result))
            || !TEST_mem_eq(result, 32, expected, 32)
            || !TEST_true(mlx_takagi_decap_one(key, ct, sizeof(ct), result))
            || !TEST_mem_eq(result, 32, expected, 32))
            goto end;
#ifdef OSSL_MLX_DIAGNOSTICS
        if (!TEST_int_eq(ossl_mlx_diag.dummy_seen, i < 5 ? 2 : 0))
            goto end;
        ossl_mlx_diag.inspect_dummy = 0;
#endif
        if (i < 5) {
            for (int j = 0; j < i; j++)
                if (!TEST_mem_ne(invalid[j], 32, expected, 32))
                    goto end;
            memcpy(invalid[i], expected, 32);
        }
    }
    for (int i = 0; i < 33; i++) {
        if (i == 0) {
            if (!BN_set_word(z, 2))
                goto end;
        } else if (!BN_priv_rand_range_ex(z, &math.p.N, 128, ctx)
                   || !BN_mod_add(z, z, BN_value_one(), &math.p.N, ctx)
                   || !BN_mul(z, BN_is_zero(z) ? BN_value_one() : z, &math.q.N, ctx)) {
            goto end;
        }
        if (!TEST_true(takagi_vector(key, z, ctx, ct, expected))
            || !TEST_true(mlx_takagi_decap_one(key, ct, sizeof(ct), result))
            || !TEST_mem_eq(result, 32, expected, 32))
            goto end;
    }
#if defined(OSSL_MLX_DIAGNOSTICS) && !defined(NDEBUG)
    ossl_mlx_diag.inject_fault = 1;
    if (!TEST_true(takagi_reject_digest(key, ct, expected))
        || !TEST_true(mlx_takagi_decap_one(key, ct, sizeof(ct), result))
        || !TEST_int_eq(ossl_mlx_diag.inject_fault, 0) || !TEST_mem_eq(result, 32, expected, 32))
        goto end;
#endif
    memset(ct, 0xff, sizeof(ct));
    if (!TEST_ptr(dup = EVP_PKEY_dup(src)))
        goto end;
    copy = dup->keydata;
    if (!TEST_ptr(copy->takagi) || !TEST_uint_eq(copy->takagi->blind_uses, UINT_MAX)
        || !TEST_ptr_null(copy->takagi->blinding_lock)
        || !TEST_ptr_ne(copy->takagi->params.p, key->takagi->params.p)
        || !TEST_mem_eq(copy->takagi->s_reject, 32, key->takagi->s_reject, 32))
        goto end;
    EVP_PKEY_free(src);
    src = NULL;
#ifdef OSSL_MLX_DIAGNOSTICS
    ossl_mlx_diag.setups = 0;
    ossl_mlx_diag.refreshes = 0;
#endif
    if (!TEST_false(mlx_takagi_decap_one(copy, ct, sizeof(ct) - 1, result)))
        goto end;
    for (int i = 0; i < 65; i++)
        if (!TEST_true(mlx_takagi_decap_one(copy, ct, sizeof(ct), result))
            || !TEST_mem_eq(result, 32, invalid[4], 32))
            goto end;
#ifdef OSSL_MLX_DIAGNOSTICS
    if (!TEST_int_eq(ossl_mlx_diag.setups, 1) || !TEST_uint_eq(ossl_mlx_diag.refreshes, 2))
        goto end;
#endif
    ok = TEST_uint_eq(copy->takagi->blind_uses, 1) && TEST_ptr_null(copy->takagi->blinding_lock);
end:
#ifdef OSSL_MLX_DIAGNOSTICS
    ossl_mlx_diag.inject_fault = ossl_mlx_diag.inspect_dummy = 0;
#endif
    EVP_PKEY_free(src);
    EVP_PKEY_free(dup);
    BN_free(v);
    BN_clear_free(z);
    BN_CTX_free(ctx);
    return ok;
}

static int test_takagi_differential(void)
{
    BN_CTX *ctx = BN_CTX_secure_new_ex(testctx);
    EVP_PKEY *keys[2] = { NULL, NULL };
    unsigned char wire[2][MLX_RSA_BYTES], ref[2][32], out[2][32];
    int ok = 0;

    if (!TEST_ptr(ctx))
        goto end;
    for (int trial = 0; trial < 500; trial++) {
        for (int j = 0; j < 2; j++) {
            EVP_PKEY_free(keys[j]);
            keys[j] = EVP_PKEY_Q_keygen(testctx, NULL, "RSA3072MLKEM768");
            if (!TEST_ptr(keys[j])
                || !TEST_true(takagi_vector(keys[j]->keydata, NULL, ctx, wire[j], ref[j]))
                || !TEST_true(mlx_takagi_decap_one(keys[j]->keydata, wire[j], sizeof(wire[j]), out[j]))
                || !TEST_mem_eq(out[j], 32, ref[j], 32))
                goto end;
        }
        if (!TEST_true(mlx_takagi_decap_pair(keys[0]->keydata, wire[0], sizeof(wire[0]), out[0],
                keys[1]->keydata, wire[1], sizeof(wire[1]), out[1]))
            || !TEST_mem_eq(out[0], 32, ref[0], 32)
            || !TEST_mem_eq(out[1], 32, ref[1], 32))
            goto end;
    }
    ok = 1;
end:
    EVP_PKEY_free(keys[0]);
    EVP_PKEY_free(keys[1]);
    BN_CTX_free(ctx);
    return ok;
}

static struct {
    MLX_KEY *keys[2];
    unsigned char ct[2][MLX_RSA_BYTES], ref[2][32];
    int ok[4];
    int evp;
} takagi_handoff;

static void takagi_worker(int id)
{
    unsigned char out[2][32];
    int a = id & 1, b = 1 - a;

#ifdef OSSL_MLX_DIAGNOSTICS
    ossl_mlx_diag.setups = 0;
#endif
    for (int n = 0; n < 512; n++) {
        if (takagi_handoff.evp) {
            if (!mlx_takagi_decap_evp(takagi_handoff.keys[a], takagi_handoff.ct[a], MLX_RSA_BYTES, out[a]))
                return;
        } else if (n & 1) {
            if (!mlx_takagi_decap_pair(takagi_handoff.keys[a], takagi_handoff.ct[a], MLX_RSA_BYTES, out[a],
                    takagi_handoff.keys[b], takagi_handoff.ct[b], MLX_RSA_BYTES, out[b])
                || CRYPTO_memcmp(out[b], takagi_handoff.ref[b], 32) != 0)
                return;
        } else if (!mlx_takagi_decap_one(takagi_handoff.keys[a], takagi_handoff.ct[a], MLX_RSA_BYTES, out[a])) {
            return;
        }
        if (CRYPTO_memcmp(out[a], takagi_handoff.ref[a], 32) != 0)
            return;
    }
#ifdef OSSL_MLX_DIAGNOSTICS
    if (ossl_mlx_diag.setups != 0)
        return;
#endif
    takagi_handoff.ok[id] = 1;
}

static void worker0(void) { takagi_worker(0); }
static void worker1(void) { takagi_worker(1); }
static void worker2(void) { takagi_worker(2); }
static void worker3(void) { takagi_worker(3); }

static int test_takagi_handoff(int evp)
{
    void (*const workers[])(void) = { worker0, worker1, worker2, worker3 };
    EVP_PKEY *keys[2] = { NULL, NULL };
    BN_CTX *ctx = BN_CTX_new();
    thread_t threads[4];
    int started = 0, ok = 0;

    if (!TEST_ptr(ctx))
        goto end;
    memset(&takagi_handoff, 0, sizeof(takagi_handoff));
    takagi_handoff.evp = evp;
    for (int j = 0; j < 2; j++) {
        if (!TEST_ptr(keys[j] = EVP_PKEY_Q_keygen(testctx, NULL, "RSA3072MLKEM768")))
            goto end;
        takagi_handoff.keys[j] = keys[j]->keydata;
        if (!evp && !TEST_true(mlx_takagi_key_share(takagi_handoff.keys[j]->takagi)))
            goto end;
        if (!TEST_true(takagi_vector(takagi_handoff.keys[j], NULL, ctx, takagi_handoff.ct[j], takagi_handoff.ref[j])))
            goto end;
    }
    while (started < 4 && run_thread(&threads[started], workers[started]))
        started++;
    ok = TEST_int_eq(started, 4);
    for (int i = 0; i < started; i++) {
        if (!wait_for_thread(threads[i]))
            abort();
        ok &= TEST_true(takagi_handoff.ok[i]);
    }
end:
    EVP_PKEY_free(keys[0]);
    EVP_PKEY_free(keys[1]);
    BN_CTX_free(ctx);
    return ok;
}

/* Enumerate the inverse relation independently at a size allowing all inputs. */
static unsigned int small_power(unsigned int x, unsigned int e, unsigned int n)
{
    unsigned int r = 1;

    for (; e != 0; e >>= 1) {
        if (e & 1)
            r = r * x % n;
        x = x * x % n;
    }
    return r;
}

static int test_takagi_small(void)
{
    enum { P = 17, Q = 23, P2 = P * P, N = P2 * Q };
    unsigned int roots[N] = { 0 };

    /* With q = 19 even the units have collisions for e = 3. */
    if (!TEST_uint_eq(small_power(2, 3, 5491), small_power(2 + 3 * P2, 3, 5491)))
        return 0;
    for (unsigned int z = 2; z <= N - 2; z++)
        if (z % P != 0)
            roots[small_power(z, 3, N)] = z;
    for (unsigned int c = 0; c <= N; c++) {
        unsigned int a = small_power(c % P, 10, P), m0 = a * c % P;
        unsigned int t = (P2 + c % P2 - small_power(m0, 3, P2)) % P2;
        unsigned int m2 = m0 + P * ((t / P) * 6 * a % P);
        unsigned int mq = small_power(c % Q, 15, Q);
        unsigned int m = m2 + P2 * ((mq + Q - m2 % Q) * 16 % Q);

        if (c < 2 || c >= N - 1 || c % P == 0) {
            if (c < N && !TEST_uint_eq(roots[c], 0))
                return 0;
        } else if (!TEST_uint_ne(roots[c], 0) || !TEST_uint_eq(t % P, 0)
                   || !TEST_uint_eq(m, roots[c]) || !TEST_uint_eq(small_power(m, 3, N), c)) {
            return 0;
        }
    }
    return 1;
}

int setup_tests(void)
{
    int test_rand = 0;
    OPTION_CHOICE o;

    while ((o = opt_next()) != OPT_EOF) {
        switch (o) {
        case OPT_TEST_RAND:
            test_rand = 1;
            break;
        case OPT_TEST_CASES:
            break;
        default:
            return 0;
        }
    }

    if (test_rand != 0) {
        /* Cargo-culted from test/rand_test.c, this may need changes */
        if (!TEST_true(RAND_set_DRBG_type(NULL, "TEST-RAND", "fips=no",
                NULL, NULL)))
            return 0;
        ADD_TEST(test_non_derandomised_ml_kem);
        return 1;
    }

    ADD_TEST(test_ml_kem);
    ADD_TEST(test_ml_kem_from_data_propq);
    ADD_TEST(test_ml_kem_key_immutable);
    ADD_TEST(test_modexp4);
    ADD_TEST(test_mr4_witness);
    ADD_TEST(test_takagi_small);
#ifdef OSSL_MLX_DIAGNOSTICS
    ADD_TEST(test_takagi_short_blinding);
# ifdef OPENSSL_CONSTANT_TIME_VALIDATION
    ADD_TEST(test_rsa_scalar_encap_taint);
    ADD_TEST(test_takagi_taint);
# endif
#endif
    ADD_TEST(test_takagi_edges);
    ADD_TEST(test_takagi_grid_promotion);
    ADD_ALL_TESTS(test_takagi_handoff, 2);
    ADD_TEST(test_takagi_differential);
    ADD_ALL_TESTS(test_rsa_euler_residue, 2);
    ADD_TEST(test_rsa_crt3);
    ADD_TEST(test_rsa_mlkem_wire_format);
    ADD_TEST(test_rsa_scaled_cube);
    ADD_TEST(test_rsa_mlkem_wire_modulus);
    ADD_TEST(test_rsa_mlkem_two_moduli);
#ifndef OPENSSL_NO_EC
    ADD_ALL_TESTS(test_mlx_kem_dup_partial_selection, OSSL_NELEM(mlx_kem_algs));
    ADD_ALL_TESTS(test_mlx_kem_set_params_immutable, OSSL_NELEM(mlx_kem_algs));
#endif
    return 1;
}
