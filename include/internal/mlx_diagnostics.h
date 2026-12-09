/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_INTERNAL_MLX_DIAGNOSTICS_H
# define OSSL_INTERNAL_MLX_DIAGNOSTICS_H

# ifdef OSSL_MLX_DIAGNOSTICS
#  include <stdint.h>
#  include <openssl/types.h>

#  include <time.h>

#  if defined(OPENSSL_CONSTANT_TIME_VALIDATION) && defined(__clang__)
#   if __has_feature(memory_sanitizer)
#    include <sanitizer/msan_interface.h>
#    define MLX_CT_SECRET(p, n) __msan_poison(p, n)
#    define MLX_CT_PUBLIC(p, n) __msan_unpoison(p, n)
#   endif
#  endif
#  if defined(OPENSSL_CONSTANT_TIME_VALIDATION)
void ossl_mlx_classify_mont(BN_MONT_CTX *mont, int secret);
#  endif
#  ifndef MLX_CT_SECRET
#   define MLX_CT_SECRET(p, n) CONSTTIME_SECRET(p, n)
#   define MLX_CT_PUBLIC(p, n) CONSTTIME_DECLASSIFY(p, n)
#  endif

typedef struct {
    uint64_t rsa_ns, blind_ns, sieve_ns, euler_ns, mr_ns;
    unsigned int setups, refreshes, dummy_seen;
    int inspect_dummy, inject_fault, timing, taint_plaintext;
} OSSL_MLX_DIAGNOSTICS_STATE;

extern _Thread_local OSSL_MLX_DIAGNOSTICS_STATE ossl_mlx_diag;

static inline uint64_t ossl_mlx_tick(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return UINT64_C(1000000000) * t.tv_sec + t.tv_nsec;
}

#  define MLX_BEGIN(name) uint64_t name = ossl_mlx_diag.timing ? ossl_mlx_tick() : 0
#  define MLX_END(name, field) do { \
        if (ossl_mlx_diag.timing) \
            ossl_mlx_diag.field += ossl_mlx_tick() - (name); \
    } while (0)
# else
#  define MLX_BEGIN(name) ((void)0)
#  define MLX_END(name, field) ((void)0)
# endif
#endif
