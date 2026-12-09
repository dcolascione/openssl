/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/param_build.h>
#include <openssl/proverr.h>
#include <openssl/rsa.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include "crypto/bn.h"
#include "crypto/evp.h"
#include "crypto/rsa/rsa_local.h"
#include "internal/constant_time.h"
#include "internal/mlx_diagnostics.h"
#include "prov/mlx_kem.h"

/* The RSA public share is the big-endian modulus, with e fixed at 3. */
EVP_PKEY *ossl_mlx_rsa_public_from_n(const MLX_KEY *key, const BIGNUM *n)
{
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *rsa = NULL;
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;

    if (bld == NULL || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n)
        || !OSSL_PARAM_BLD_push_uint(bld, OSSL_PKEY_PARAM_RSA_E, MLX_RSA_E)
        || (params = OSSL_PARAM_BLD_to_param(bld)) == NULL
        || (ctx = EVP_PKEY_CTX_new_from_name(key->libctx, "RSA", key->propq)) == NULL
        || EVP_PKEY_fromdata_init(ctx) <= 0
        || EVP_PKEY_fromdata(ctx, &rsa, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
        EVP_PKEY_free(rsa);
        rsa = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    return rsa;
}

EVP_PKEY *ossl_mlx_rsa_decode_public(const MLX_KEY *key, const unsigned char *in)
{
    BIGNUM *n;
    EVP_PKEY *rsa;

    if ((in[0] & 0x80) == 0 || (in[MLX_RSA_BYTES - 1] & 1) == 0) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
        return NULL;
    }
    n = BN_bin2bn(in, MLX_RSA_BYTES, NULL);
    if (n == NULL)
        return NULL;
    rsa = ossl_mlx_rsa_public_from_n(key, n);
    BN_free(n);
    return rsa;
}

int ossl_mlx_rsa_encode_public(EVP_PKEY *rsa, unsigned char *out)
{
    BIGNUM *n = NULL;
    int ok = EVP_PKEY_get_bn_param(rsa, OSSL_PKEY_PARAM_RSA_N, &n)
        && BN_bn2binpad(n, out, MLX_RSA_BYTES) == MLX_RSA_BYTES;

    BN_free(n);
    return ok;
}

int ossl_mlx_rsa_init_rejection(EVP_PKEY *pkey, void *provctx)
{
    const OSSL_PROVIDER *owner = EVP_PKEY_get0_provider(pkey);
    RSA *rsa;

    /* Only our provider owns an RSA with this private layout. */
    if (owner == NULL || OSSL_PROVIDER_get0_provider_ctx(owner) != provctx) {
        ERR_raise(ERR_LIB_PROV, PROV_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE);
        return 0;
    }
    rsa = pkey->keydata;
    if (RAND_priv_bytes_ex(rsa->libctx, rsa->s_reject, sizeof(rsa->s_reject), 256) <= 0)
        return 0;
    rsa->hybrid_kem_private = 1;
    return 1;
}

int ossl_mlx_rsa_fallback(const MLX_KEY *key, const unsigned char seed[32],
    const unsigned char *ct, unsigned char out[32])
{
    EVP_MD *shake = EVP_MD_fetch(key->libctx, "SHAKE256", key->propq);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    int ok = shake != NULL && md != NULL
        && EVP_DigestInit_ex(md, shake, NULL)
        && EVP_DigestUpdate(md, seed, 32)
        && EVP_DigestUpdate(md, ct, MLX_RSA_BYTES)
        && EVP_DigestFinalXOF(md, out, 32);

    EVP_MD_CTX_free(md);
    EVP_MD_free(shake);
    return ok;
}

/* Horner reduction in radix R = 2^bits(p). Each ciphertext digit is
 * public and below 2*p. Adding zero performs one masked subtraction. */
static int rsa_kem_check_p(RSA *rsa, const unsigned char *ct, unsigned int *mask,
    BN_CTX *ctx)
{
    const int bits = BN_num_bits(rsa->p);
    BIGNUM *digit, *residue, *zero, *factor = BN_new();
    BN_MONT_CTX *mont;
    int ok = 0;

    BN_CTX_start(ctx);
    digit = BN_CTX_get(ctx);
    residue = BN_CTX_get(ctx);
    zero = BN_CTX_get(ctx);
    if (zero == NULL || factor == NULL || (bits != 1024 && bits != 1536))
        goto end;
    BN_with_flags(factor, rsa->p, BN_FLG_CONSTTIME);
    mont = BN_MONT_CTX_set_locked(&rsa->_method_mod_p, rsa->lock, factor, ctx);
    if (mont == NULL)
        goto end;
    for (int off = 0; off < MLX_RSA_BYTES; off += bits / 8) {
        if (BN_bin2bn(ct + off, bits / 8, digit) == NULL
            || !bn_mod_add_fixed_top(digit, digit, zero, rsa->p)
            || !bn_to_mont_fixed_top(residue, residue, mont, ctx)
            || !bn_mod_add_fixed_top(residue, residue, digit, rsa->p))
            goto end;
    }
    *mask = constant_time_is_zero(ossl_bn_is_word_fixed_top(residue, 0));
    ok = 1;
end:
    BN_free(factor);
    BN_CTX_end(ctx);
    return ok;
}

#ifndef NDEBUG
/* Check the unblinded result by cubing it modulo n at the public modulus
 * width. A leading sentinel keeps the import width independent of z. */
static int rsa_kem_check_cube(RSA *rsa, const unsigned char *z, const unsigned char *ct,
    unsigned int *mask, BN_CTX *ctx)
{
    unsigned char buf[1 + MLX_RSA_BYTES] = { 1 };
    BIGNUM *base, *square;
    BN_MONT_CTX *mont;
    int ok = 0;

    BN_CTX_start(ctx);
    base = BN_CTX_get(ctx);
    square = BN_CTX_get(ctx);
    mont = BN_MONT_CTX_set_locked(&rsa->_method_mod_n, rsa->lock, rsa->n, ctx);
    memcpy(buf + 1, z, MLX_RSA_BYTES);
    if (square != NULL && mont != NULL
        && BN_bin2bn(buf, sizeof(buf), base) != NULL
        && ossl_bn_mask_bits_fixed_top(base, MLX_RSA_BYTES * 8)
        && bn_to_mont_fixed_top(square, base, mont, ctx)
        && bn_mul_mont_fixed_top(square, square, square, mont, ctx)
        && bn_mul_mont_fixed_top(square, square, base, mont, ctx)
        && BN_bn2binpad(square, buf, MLX_RSA_BYTES) == MLX_RSA_BYTES) {
        *mask = constant_time_is_zero(CRYPTO_memcmp(buf, ct, MLX_RSA_BYTES));
        ok = 1;
    }
    OPENSSL_cleanse(buf, sizeof(buf));
    BN_CTX_end(ctx);
    return ok;
}

#endif

/* All-ones mask when a < b, from the borrow of a fixed-width subtraction. */
static unsigned int rsa_kem_lt(const unsigned char *a, const unsigned char *b)
{
    unsigned int borrow = 0;

    for (size_t i = MLX_RSA_BYTES; i-- > 0;)
        borrow = constant_time_lt(a[i], b[i] + borrow) & 1;
    return 0u - borrow;
}

unsigned int ossl_mlx_rsa_range_mask(const unsigned char *ct, const BIGNUM *n,
    unsigned int *mask)
{
    static const unsigned char one[MLX_RSA_BYTES] = { [MLX_RSA_BYTES - 1] = 1 };
    unsigned char upper[MLX_RSA_BYTES];

    if (BN_bn2binpad(n, upper, sizeof(upper)) != MLX_RSA_BYTES)
        return 0;
    upper[sizeof(upper) - 1]--;
    *mask = rsa_kem_lt(one, ct) & rsa_kem_lt(ct, upper);
    return 1;
}

static int rsa_kem_decap(const MLX_KEY *key, EVP_PKEY_CTX *op,
    unsigned char *secret, const unsigned char *ct)
{
    RSA *rsa = key->xkey->keydata;
    BN_CTX *ctx = BN_CTX_secure_new_ex(key->libctx);
    static const unsigned char one[MLX_RSA_BYTES] = { [MLX_RSA_BYTES - 1] = 1 };
    unsigned char upper[MLX_RSA_BYTES];
    unsigned char block[4 + MLX_RSA_BYTES] = { 0, 0, 0, 1 };
    unsigned char input[MLX_RSA_BYTES], real[32], fallback[32];
    unsigned int range_ok, coprime_p_ok, valid;
    size_t len = MLX_RSA_BYTES;
    int ok = 0;

    if (ctx == NULL)
        return 0;
    if (BN_bn2binpad(rsa->n, upper, sizeof(upper)) != MLX_RSA_BYTES
        || !ossl_mlx_rsa_fallback(key, rsa->s_reject, ct, fallback)
        || !rsa_kem_check_p(rsa, ct, &coprime_p_ok, ctx))
        goto end;

    /* n is odd, so subtracting one touches only its low byte. */
    upper[MLX_RSA_BYTES - 1]--;
    range_ok = rsa_kem_lt(one, ct) & rsa_kem_lt(ct, upper);
    valid = range_ok & coprime_p_ok;
    /* The dummy 2^3070 is full width, below n, and coprime to every odd p. */
    for (size_t i = 0; i < sizeof(input); i++)
        input[i] = constant_time_select_8(valid, ct[i], i == 0 ? 0x40 : 0);
    if (EVP_PKEY_decrypt_init(op) <= 0
        || EVP_PKEY_CTX_set_rsa_padding(op, RSA_NO_PADDING) <= 0
        || EVP_PKEY_decrypt(op, block + 4, &len, input, sizeof(input)) <= 0
        || len != MLX_RSA_BYTES
        || !EVP_Q_digest(key->libctx, "SHA256", key->propq, block, sizeof(block), real, NULL))
        goto end;

#ifndef NDEBUG
    {
        unsigned int reenc_ok;

        if (!rsa_kem_check_cube(rsa, block + 4, ct, &reenc_ok, ctx))
            goto end;
        valid &= reenc_ok;
    }
#endif
    for (size_t i = 0; i < sizeof(real); i++)
        secret[i] = constant_time_select_8(valid, real[i], fallback[i]);
    ok = 1;
end:
    OPENSSL_cleanse(input, sizeof(input));
    OPENSSL_cleanse(block, sizeof(block));
    OPENSSL_cleanse(real, sizeof(real));
    OPENSSL_cleanse(fallback, sizeof(fallback));
    BN_CTX_free(ctx);
    return ok;
}

/* RFC 9690 Appendix A. With a 32-byte secret KDF3 needs one SHA-256 block. */
int ossl_mlx_rsa_kem(const MLX_KEY *key, EVP_PKEY_CTX *ctx, unsigned char *secret,
    unsigned char *ctout, const unsigned char *ctin)
{
    unsigned char block[4 + MLX_RSA_BYTES] = { 0, 0, 0, 1 };
    unsigned char *zbytes = block + 4;
    unsigned char upper[MLX_RSA_BYTES];
    static const unsigned char one[MLX_RSA_BYTES] = { [MLX_RSA_BYTES - 1] = 1 };
    BN_CTX *bnctx;
    BN_MONT_CTX *mont;
    BIGNUM *n = NULL, *z, *cube;
    int ok = 0;

    if (ctout == NULL)
        return rsa_kem_decap(key, ctx, secret, ctin);

    bnctx = BN_CTX_secure_new_ex(key->libctx);
    if (bnctx == NULL)
        return 0;
    BN_CTX_start(bnctx);
    z = BN_CTX_get(bnctx);
    cube = BN_CTX_get(bnctx);
    mont = BN_MONT_CTX_new();
    if (cube == NULL || mont == NULL
        || !EVP_PKEY_get_bn_param(key->xkey, OSSL_PKEY_PARAM_RSA_N, &n)
        || BN_num_bits(n) != 8 * MLX_RSA_BYTES || !BN_is_odd(n)
        || BN_bn2binpad(n, upper, sizeof(upper)) != sizeof(upper)
        || !BN_MONT_CTX_set(mont, n, bnctx) || !ossl_mlx_mont_prepare(mont))
        goto end;
    upper[sizeof(upper) - 1]--;

    /* Sample independently per modulus. Only the accept/reject bit is public. */
    for (unsigned int i = 0; i < 256; i++) {
        unsigned int valid;

        if (RAND_priv_bytes_ex(key->libctx, zbytes, MLX_RSA_BYTES, 128) <= 0)
            goto end;
#if defined(OSSL_MLX_DIAGNOSTICS) && defined(OPENSSL_CONSTANT_TIME_VALIDATION)
        if (ossl_mlx_diag.taint_plaintext)
            MLX_CT_SECRET(zbytes, MLX_RSA_BYTES);
#endif
        valid = rsa_kem_lt(one, zbytes) & rsa_kem_lt(zbytes, upper);
#if defined(OSSL_MLX_DIAGNOSTICS) && defined(OPENSSL_CONSTANT_TIME_VALIDATION)
        MLX_CT_PUBLIC(&valid, sizeof(valid));
#endif
        if (valid == 0)
            continue;
        if (!ossl_bn_import_fixed(z, zbytes, MLX_RSA_BYTES)
            || !ossl_mlx_to_mont(cube, z, mont, bnctx)
            || !ossl_mlx_mont_mul(cube, cube, cube, mont, bnctx)
            || !ossl_mlx_mont_mul(cube, cube, z, mont, bnctx)
            || !ossl_bn_export_fixed(cube, ctout, MLX_RSA_BYTES))
            goto end;
        ok = EVP_Q_digest(key->libctx, "SHA256", key->propq, block, sizeof(block),
            secret, NULL);
        goto end;
    }
    ERR_raise(ERR_LIB_PROV, PROV_R_GENERATE_ERROR);
end:
    BN_MONT_CTX_free(mont);
    BN_free(n);
    BN_CTX_end(bnctx);
    BN_CTX_free(bnctx);
    OPENSSL_cleanse(block, sizeof(block));
    return ok;
}

int ossl_mlx_rsa_encap_ifma(const MLX_KEY *key, unsigned char *secret, unsigned char *ct)
{
    static const unsigned char one[MLX_RSA_BYTES] = { [MLX_RSA_BYTES - 1] = 1 };
    unsigned char n[2][MLX_RSA_BYTES], upper[2][MLX_RSA_BYTES];
    unsigned char x[2][MLX_RSA_BYTES], z[2][MLX_RSA_BYTES];
    unsigned char block[4 + MLX_RSA_BYTES] = { 0, 0, 0, 1 };
    unsigned int valid, draws = 0;
    const unsigned int count = key->n_mod;
    int ok = 0;

    if (count != 1 && count != 2)
        return 0;
    if (!ossl_mlx_rsa_encode_public(key->xkey, n[0])
        || (count == 2 && !ossl_mlx_rsa_encode_public(key->xkey_right, n[1])))
        goto end;
    memcpy(upper, n, count * MLX_RSA_BYTES);
    for (unsigned int i = 0; i < count; i++)
        upper[i][MLX_RSA_BYTES - 1]--;

    do {
        for (unsigned int i = 0; i < count; i++) {
            /* Separate DRBG draws give independent residues for the two moduli. */
            do {
                if (++draws > 512) {
                    ERR_raise(ERR_LIB_PROV, PROV_R_GENERATE_ERROR);
                    goto end;
                }
                if (RAND_priv_bytes_ex(key->libctx, x[i], sizeof(x[i]), 128) <= 0)
                    goto end;
            } while (rsa_kem_lt(x[i], n[i]) == 0);
        }
        if (!ossl_mlx_scaled_cube(count, n, x, z, ct))
            goto end;
        valid = ~0u;
        for (unsigned int i = 0; i < count; i++)
            valid &= rsa_kem_lt(one, z[i]) & rsa_kem_lt(z[i], upper[i]);
    } while (valid == 0);
    for (unsigned int i = 0; i < count; i++) {
        memcpy(block + 4, z[i], MLX_RSA_BYTES);
        if (!EVP_Q_digest(key->libctx, "SHA256", key->propq, block, sizeof(block),
                secret + 32 * i, NULL))
            goto end;
    }
    ok = 1;
end:
    if (!ok)
        OPENSSL_cleanse(secret, count * 32);
    OPENSSL_cleanse(block, sizeof(block));
    OPENSSL_cleanse(x, sizeof(x));
    OPENSSL_cleanse(z, sizeof(z));
    return ok;
}