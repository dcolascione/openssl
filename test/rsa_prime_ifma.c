/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/* Adapt the benchmark's GMP values to the provider's four-lane kernel. */
#include <stdlib.h>
#include <gmp.h>
#include <openssl/crypto.h>
#include "providers/implementations/keymgmt/mlx_prime.h"

void rsa_bench_euler2_x4(mpz_t candidates[4], unsigned char passed[4],
    mpz_t mont_results[4], int bits)
{
    uint64_t words[4][MLX_RADIX52_LIMBS] = { { 0 } };
    uint64_t mont[4][MLX_RADIX52_LIMBS];
    int limbs = (bits + 51) / 52;

    if (!ossl_mlx_ifma_capable() || (bits != 1024 && bits != 1536))
        abort();
    for (int lane = 0; lane < 4; lane++) {
        if (mpz_sizeinbase(candidates[lane], 2) != (size_t)bits
            || mpz_even_p(candidates[lane]))
            abort();
        mpz_export(words[lane], NULL, -1, sizeof(uint64_t), 0, 12, candidates[lane]);
    }
    ossl_mlx_euler2_x4(words, passed, mont_results == NULL ? NULL : mont, bits);
    if (mont_results != NULL)
        for (int lane = 0; lane < 4; lane++)
            mpz_import(mont_results[lane], limbs, -1, sizeof(uint64_t), 0, 12, mont[lane]);
    OPENSSL_cleanse(words, sizeof(words));
    OPENSSL_cleanse(mont, sizeof(mont));
}
