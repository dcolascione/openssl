/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OPENSSL_MLX_POOL_H
# define OPENSSL_MLX_POOL_H
# pragma once

# include <stddef.h>
# include <openssl/e_os2.h>

typedef struct mlx_pool_config_st {
    uint32_t max_uses;           /* 0 limits reuse by lifetime; 1 and 2 use each key once */
    uint64_t max_key_ttl_ms;
    size_t max_memory_bytes;
    uint64_t max_pfs_latency_ms; /* UINT64_MAX always waits for a fresh key */
} MLX_POOL_CONFIG;

# define MLX_POOL_MIN_MEMORY_BYTES 8192u
# define MLX_POOL_CONFIG_DEFAULT { 8, 30000, 512 * 1024, 0 }

# define OSSL_MLX_POOL_MAX_USES           "mlx-pool-max-uses"
# define OSSL_MLX_POOL_MAX_KEY_TTL_MS     "mlx-pool-max-key-ttl-ms"
# define OSSL_MLX_POOL_MAX_MEMORY_BYTES   "mlx-pool-max-memory-bytes"
# define OSSL_MLX_POOL_MAX_PFS_LATENCY_MS "mlx-pool-max-pfs-latency-ms"

#endif
