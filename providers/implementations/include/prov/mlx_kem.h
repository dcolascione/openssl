/*
 * Copyright 2024-2025 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_MLX_KEM_H
#define OSSL_MLX_KEM_H
#pragma once

#include <openssl/evp.h>
#include <openssl/ml_kem.h>
#include <crypto/ml_kem.h>
#include <crypto/ecx.h>
#include "internal/refcount.h"

typedef struct mlx_vinfo_st {
    const char *algorithm_name;
    const char *group_name;
    size_t pubkey_bytes;
    size_t prvkey_bytes;
    size_t shsec_bytes;
    int ml_kem_slot;
    int ml_kem_variant;
} MLX_VINFO;

#define MLX_FACTOR_WORDS (1024 / BN_BITS2)
typedef struct {
    BN_ULONG n[3 * MLX_FACTOR_WORDS], p[MLX_FACTOR_WORDS], q[MLX_FACTOR_WORDS];
    BN_ULONG p2[2 * MLX_FACTOR_WORDS];
    BN_ULONG dp[MLX_FACTOR_WORDS], dq[MLX_FACTOR_WORDS];
    BN_ULONG inv_e[MLX_FACTOR_WORDS], inv_p2[MLX_FACTOR_WORDS];
    BN_ULONG rr_n[3 * MLX_FACTOR_WORDS], rr_p[MLX_FACTOR_WORDS], rr_q[MLX_FACTOR_WORDS];
    BN_ULONG rr_p2[2 * MLX_FACTOR_WORDS];
    BN_ULONG n0[4][64 / BN_BITS2];
} MLX_TAKAGI_PARAMS;

typedef struct mlx_takagi_key_st {
    MLX_TAKAGI_PARAMS params;
    BN_ULONG blind_a[3 * MLX_FACTOR_WORDS], blind_ai[3 * MLX_FACTOR_WORDS];
    unsigned char s_reject[32];
    struct mlx_record_block_st *block;
    CRYPTO_RWLOCK *blinding_lock;
    void *evp_mask_owner;
    CRYPTO_REF_COUNT references;
    unsigned int blind_uses;
} MLX_TAKAGI_KEY;

typedef struct mlx_pool_st MLX_POOL;

typedef struct mlx_key_st {
    OSSL_LIB_CTX *libctx;
    char *propq;
    const ML_KEM_VINFO *minfo;
    const MLX_VINFO *xinfo;
    EVP_PKEY *mkey;
    EVP_PKEY *xkey;
    MLX_TAKAGI_KEY *takagi;
    EVP_PKEY *xkey_right;
    MLX_TAKAGI_KEY *takagi_right;
    MLX_POOL *pool;
    unsigned int n_mod;
    unsigned int state;
} MLX_KEY;

/* RSA3072MLKEM768 uses fixed-width RSA public keys and ciphertexts. */
#define MLX_RSA_BYTES 384
#define MLX_RSA_E 3
#define mlx_is_rsa(key) (strcmp((key)->xinfo->algorithm_name, "RSA") == 0)
#define mlx_public_xbytes(key) ((key)->n_mod * (key)->xinfo->pubkey_bytes)
#ifndef FIPS_MODULE
void mlx_takagi_key_free(MLX_TAKAGI_KEY *key);
MLX_TAKAGI_KEY *mlx_takagi_key_dup(const MLX_TAKAGI_KEY *key);
EVP_PKEY *mlx_takagi_public_pkey(const MLX_KEY *hybrid, MLX_TAKAGI_KEY *key);
int mlx_takagi_generate(MLX_KEY *hybrid);
/* Promote under exclusive ownership, before publishing to multiple owners. */
int mlx_takagi_key_share(MLX_TAKAGI_KEY *key);
int mlx_takagi_key_up_ref(MLX_TAKAGI_KEY *key);
int mlx_takagi_blind(MLX_TAKAGI_KEY *key, BN_MONT_CTX *mont, BIGNUM *c, BIGNUM *snapshot, BN_CTX *ctx,
    int evp);
int mlx_takagi_decap_evp(const MLX_KEY *key, const unsigned char *ct,
    size_t len, unsigned char out[32]);
int mlx_takagi_decap_one(const MLX_KEY *key, const unsigned char *ct,
    size_t len, unsigned char out[32]);
int mlx_takagi_decap_pair(const MLX_KEY *left, const unsigned char *lc,
    size_t llen, unsigned char lo[32], const MLX_KEY *right,
    const unsigned char *rc, size_t rlen, unsigned char ro[32]);
int ossl_mlx_rsa_fallback(const MLX_KEY *key, const unsigned char seed[32],
    const unsigned char *ct, unsigned char out[32]);
unsigned int ossl_mlx_rsa_range_mask(const unsigned char *ct, const BIGNUM *n,
    unsigned int *mask);
int ossl_mlx_rsa_init_rejection(EVP_PKEY *pkey, void *provctx);
EVP_PKEY *ossl_mlx_rsa_public_from_n(const MLX_KEY *key, const BIGNUM *n);
EVP_PKEY *ossl_mlx_rsa_decode_public(const MLX_KEY *key, const unsigned char *in);
int ossl_mlx_rsa_encode_public(EVP_PKEY *rsa, unsigned char *out);
/* For each lane, z = x / 2^2080 mod n and ct = z^3 mod n. */
int ossl_mlx_scaled_cube(unsigned int count, const unsigned char n[][MLX_RSA_BYTES],
    const unsigned char x[][MLX_RSA_BYTES], unsigned char z[][MLX_RSA_BYTES],
    unsigned char *ct);
int ossl_mlx_rsa_encap_ifma(const MLX_KEY *key, unsigned char *secret, unsigned char *ct);
int ossl_mlx_rsa_kem(const MLX_KEY *key, EVP_PKEY_CTX *ctx, unsigned char *secret,
    unsigned char *ctout, const unsigned char *ctin);
#endif

#define MLX_HAVE_NOKEYS 0
#define MLX_HAVE_PUBKEY 1
#define MLX_HAVE_PRVKEY 2

/* Both key parts have whatever the ML-KEM component has */
#define mlx_kem_have_pubkey(key) ((key)->state > 0)
#define mlx_kem_have_prvkey(key) ((key)->state > 1)

#endif
