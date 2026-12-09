/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_CRYPTO_MLX_MODEXP_H
# define OSSL_CRYPTO_MLX_MODEXP_H
# include <openssl/e_os2.h>
# include <openssl/types.h>
/* MSan disables handwritten assembly. An explicitly IFMA-targeted validation
 * build can still instrument and execute the C intrinsics on the host. */
# if defined(OPENSSL_CONSTANT_TIME_VALIDATION) && defined(OPENSSL_NO_ASM) \
    && defined(__clang__) && defined(__AVXIFMA__) && defined(__x86_64__)
#  if __has_feature(memory_sanitizer)
#   define OSSL_MLX_MSAN_IFMA
#  endif
# endif
# if defined(__x86_64__) && defined(OPENSSL_CPUID_OBJ) && !defined(OPENSSL_NO_ASM) \
    && ((defined(__clang__) && __clang_major__ >= 16) \
        || (!defined(__clang__) && defined(__GNUC__) && __GNUC__ >= 13))
#  define OSSL_MLX_HAS_IFMA 1
# elif defined(OSSL_MLX_MSAN_IFMA)
#  define OSSL_MLX_HAS_IFMA 1
# else
#  define OSSL_MLX_HAS_IFMA 0
# endif

typedef uint64_t MLX_LANE[20];
int ossl_mlx_ifma_capable(void);
/* Each lane holds an odd 1024-bit modulus and unsigned 1024-bit inputs. */
int ossl_mlx_ifma_modexp4_1024_ct(MLX_LANE out[4], const MLX_LANE base[4],
    const MLX_LANE exp[4], const MLX_LANE mod[4]);
int ossl_mlx_ifma_mr4(const MLX_LANE base[4], const MLX_LANE exp[4],
    const MLX_LANE mod[4], const int twos[4]);
int ossl_mlx_bn_to_lane(MLX_LANE out, const BIGNUM *bn);
int ossl_mlx_fixed_bn_to_lane(MLX_LANE out, const BIGNUM *bn);
int ossl_mlx_lane_to_bn(BIGNUM *bn, const MLX_LANE in);
int ossl_mlx_lane_to_fixed_bn(BIGNUM *bn, const MLX_LANE in);

#endif
