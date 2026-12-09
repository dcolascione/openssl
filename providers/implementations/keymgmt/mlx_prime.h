/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_PROV_MLX_PRIME_H
# define OSSL_PROV_MLX_PRIME_H

# include "mlx_atomic.h"
# include <openssl/e_os2.h>
# include <openssl/types.h>
# include "crypto/mlx_modexp.h"

# define MLX_RADIX52_LIMBS 30
# define MLX_PRIME_WINDOW 8192

# define MLX_SIEVE_CHUNK 64
typedef struct {
    uint32_t powers[9][4];
    uint32_t prime[4];
    uint64_t reciprocal[4];
} MLX_SIEVE_GROUP;
typedef void (*mlx_sieve_mark_fn)(size_t chunk, const uint64_t sums[],
    unsigned char excluded[]);

typedef uint64_t MLX_PRIME1024[16];
typedef struct {
    unsigned int (*screen)(const MLX_PRIME1024 n[5]);
    int (*mr)(const MLX_LANE base[4], const MLX_LANE exp[4],
        const MLX_LANE mod[4], const int twos[4], const MLX_PRIME1024 side);
    int short_sieve;
} MLX_BRAID;

const MLX_BRAID *ossl_mlx_prime_braid(void);
int ossl_mlx_mr_base(const MLX_LANE base[4], const MLX_LANE exp[4],
    const MLX_LANE mod[4], const int twos[4], const MLX_PRIME1024 side);
int ossl_mlx_mr_tiled(const MLX_LANE base[4], const MLX_LANE exp[4],
    const MLX_LANE mod[4], const int twos[4], const MLX_PRIME1024 side);

typedef struct mlx_prime_work_st MLX_PRIME_WORK;
typedef struct {
    CRYPTO_RWLOCK *lock;
    MLX_PRIME_WORK *idle;
    BIGNUM *pending[4];
    size_t count;
} MLX_PRIME_STAGE;

void ossl_mlx_prime_stage_cleanup(MLX_PRIME_STAGE *stage);
int ossl_mlx_generate_takagi_factors(BIGNUM *factors[], size_t count,
    OSSL_LIB_CTX *libctx, BN_CTX *ctx, const MLX_ATOMIC_INT *shutting_down,
    MLX_PRIME_STAGE *stage);
void ossl_mlx_sieve_ifma(const MLX_SIEVE_GROUP *groups, size_t ngroups,
    const uint32_t words[], int nwords, unsigned char excluded[], int dense_marks);
void ossl_mlx_fold_ifma(const MLX_SIEVE_GROUP *groups, const uint32_t words[],
    int nwords, uint64_t sums[]);
int ossl_mlx_sieve_mixed_marks(const BIGNUM *origin, unsigned char excluded[], int bits);
int ossl_mlx_sieve_precomputed(const BIGNUM *origin, unsigned char excluded[],
    int bits, mlx_sieve_mark_fn mark_chunk);
int ossl_mlx_sieve(const BIGNUM *origin, unsigned char excluded[MLX_PRIME_WINDOW],
    int bits);

void ossl_mlx_euler2_x4(const uint64_t words[4][MLX_RADIX52_LIMBS],
    unsigned char passed[4], uint64_t mont[4][MLX_RADIX52_LIMBS], int bits);

#endif
