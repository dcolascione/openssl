/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Licensed under the Apache License 2.0, available in LICENSE.
 */
#ifndef OSSL_TEST_RSA_MR_BENCH_H
# define OSSL_TEST_RSA_MR_BENCH_H

# include "crypto/mlx_modexp.h"

int rsa_mr_discover(const char *path, const char *mode, int count, int verify);
typedef void (*rsa_mr_square_fn)(void *arg, void *mont);
int rsa_mr_variant(const MLX_LANE base[4], const MLX_LANE exp[4],
    const MLX_LANE mod[4], const int twos[4], rsa_mr_square_fn fn, void *arg,
    MLX_LANE residues[4]);

#endif
