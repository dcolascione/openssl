/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/rand.h>
#include "crypto/bn.h"
#include "crypto/rsa.h"
#include "prov/mlx_kem.h"
#include "mlx_prime.h"
#include "internal/mlx_diagnostics.h"
#include "providers/implementations/keymgmt/mlx_prime_gaps.h"

#define MAX_BYTES (MLX_RSA_BYTES / 2)
#define MASK52 ((UINT64_C(1) << 52) - 1)

/* Mark positions i for which (origin + 2*i) has the unwanted residue. */
static void mark(unsigned char excluded[MLX_PRIME_WINDOW], unsigned int p,
    unsigned int distance)
{
    unsigned int i;

    if (distance == p)
        distance = 0;
    i = (distance & 1 ? distance + p : distance) / 2;

    for (; i < MLX_PRIME_WINDOW; i += p)
        excluded[i] = 1;
}

/* For B=2^32 and divisor p, powers[j] holds B^(j+1) mod p.
 * Each fold appends eight digits and replaces B^j with its residue.
 * All nine products are below 2^52 and their sum fits in 56 bits. */
static void fold_scalar(const MLX_SIEVE_GROUP *groups, const uint32_t words[],
    int nwords, uint64_t sums[])
{
    for (int g = 0; g < MLX_SIEVE_CHUNK / 4; g++) {
        for (int lane = 0; lane < 4; lane++) {
            uint64_t acc = 0;

            for (int i = nwords - 8; i >= 0; i -= 8) {
                uint64_t next = words[i]
                    + (uint64_t)(uint32_t)acc * groups[g].powers[7][lane]
                    + (acc >> 32) * groups[g].powers[8][lane];

                for (int j = 1; j < 8; j++)
                    next += (uint64_t)words[i + j] * groups[g].powers[j - 1][lane];
                acc = next;
            }
            sums[4 * g + lane] = acc;
        }
    }
}

static void mark_group(const MLX_SIEVE_GROUP *g, const uint64_t sums[],
    unsigned char excluded[])
{
    for (int j = 0; j < 4; j++) {
        unsigned int p = g->prime[j], r;

#if defined(__SIZEOF_INT128__)
        /* floor(2^64/p) gives the quotient exactly or one too small. */
        uint64_t q = ((__uint128_t)sums[j] * g->reciprocal[j]) >> 64;

        r = (unsigned int)(sums[j] - q * p);
        if (r >= p)
            r -= p;
#else
        r = (unsigned int)(sums[j] % p);
#endif
        mark(excluded, p, p - r);
    }
}

enum sieve_marking {
    SCALAR_MARKS, VECTOR_BYTE_MARKS, VECTOR_SHORT_MARKS, VECTOR_MIXED_MARKS
};

static int sieve(const BIGNUM *origin, unsigned char excluded[], int bits,
    mlx_sieve_mark_fn mark_chunk, enum sieve_marking marking)
{
    const int nwords = bits / 32, vector = ossl_mlx_ifma_capable();
    const BN_ULONG *w = bn_get_words(origin);
    const BN_ULONG rem = BN_mod_word(origin, MLX_RSA_E);
    uint32_t words[MAX_BYTES / 4];
    uint64_t sums[MLX_SIEVE_CHUNK];
    const size_t groups_per_chunk = MLX_SIEVE_CHUNK / 4;
    const size_t ngroups = sizeof(sieve_groups) / sizeof(sieve_groups[0]);

    if (rem == (BN_ULONG)-1)
        return 0;
    if (!vector || marking != VECTOR_MIXED_MARKS)
        memset(excluded, 0, MLX_PRIME_WINDOW);
    for (int i = 0; i < nwords; i++)
        words[i] = (uint32_t)(w[i / (BN_BITS2 / 32)] >> (i % (BN_BITS2 / 32) * 32));
    if (vector && marking != SCALAR_MARKS) {
        size_t count = marking == VECTOR_SHORT_MARKS ? MLX_SHORT_SIEVE_GROUPS : ngroups;

        ossl_mlx_sieve_ifma(sieve_groups, count, words, nwords, excluded,
            marking == VECTOR_MIXED_MARKS);
        goto end;
    }
    for (size_t g = 0; g < ngroups; g += groups_per_chunk) {
        if (vector)
            ossl_mlx_fold_ifma(sieve_groups + g, words, nwords, sums);
        else
            fold_scalar(sieve_groups + g, words, nwords, sums);
        if (mark_chunk != NULL)
            mark_chunk(g / groups_per_chunk, sums, excluded);
        else
            for (size_t j = 0; j < groups_per_chunk; j++)
                mark_group(sieve_groups + g + j, sums + 4 * j, excluded);
    }
    OPENSSL_cleanse(sums, sizeof(sums));
end:
    mark(excluded, MLX_RSA_E, (MLX_RSA_E + 1 - (unsigned int)rem) % MLX_RSA_E);
    OPENSSL_cleanse(words, sizeof(words));
    return 1;
}

int ossl_mlx_sieve_precomputed(const BIGNUM *origin, unsigned char excluded[],
    int bits, mlx_sieve_mark_fn mark_chunk)
{
    return sieve(origin, excluded, bits, mark_chunk, SCALAR_MARKS);
}

int ossl_mlx_sieve_mixed_marks(const BIGNUM *origin, unsigned char excluded[], int bits)
{
    return sieve(origin, excluded, bits, NULL, VECTOR_MIXED_MARKS);
}

int ossl_mlx_sieve(const BIGNUM *origin, unsigned char excluded[MLX_PRIME_WINDOW], int bits)
{
    return sieve(origin, excluded, bits, NULL, VECTOR_BYTE_MARKS);
}

/* A lane represents origin + offset in little-endian radix 2^52. */
static void pack_lane(uint64_t lane[MLX_RADIX52_LIMBS],
    const unsigned char *origin, unsigned int offset, int bits)
{
    uint64_t carry = offset;

    for (int bit = 0; bit < bits; bit += 52) {
        uint64_t w = 0;

        for (int j = 0; j < 7; j++)
            w |= (uint64_t)origin[bit / 8 + j] << (8 * j);
        w = ((w >> (bit % 8)) & MASK52) + carry;
        lane[bit / 52] = w & MASK52;
        carry = w >> 52;
    }
}

static int stopping(const MLX_ATOMIC_INT *shutting_down)
{
    return shutting_down != NULL
        && mlx_atomic_load(shutting_down);
}

/* The braid runs on little-endian x86-64. draw_window checked the upper
 * endpoint, so adding any surviving offset fits in sixteen words. */
static void candidate_at(MLX_PRIME1024 out, const unsigned char *seed, unsigned int offset)
{
    uint64_t carry = offset;

    memcpy(out, seed, sizeof(MLX_PRIME1024));
    for (size_t i = 0; carry && i < 16; i++) {
        out[i] += carry;
        carry = out[i] < carry;
    }
}

/* A checked-out work item owns five independent random origins. Saving it
 * between pool batches preserves partially searched windows and every hit. */
typedef struct {
    unsigned char seed[128], live[MLX_PRIME_WINDOW / 8];
    unsigned int pos;
} PRIME_WINDOW;

struct mlx_prime_work_st {
    PRIME_WINDOW lane[5];
    MLX_PRIME1024 input[5];
    unsigned int hits;
    MLX_PRIME_WORK *next;
};

/* Consume one survivor from a window that has already been sieved. */
static int take_live(MLX_PRIME_WORK *work, int lane)
{
    PRIME_WINDOW *w = &work->lane[lane];

    while (w->pos < MLX_PRIME_WINDOW) {
        unsigned int pos = w->pos++;

        if (w->live[pos / 8] & (1U << (pos % 8))) {
            candidate_at(work->input[lane], w->seed, 2 * pos);
            return 1;
        }
    }
    return 0;
}

/* Assign equal numbers of independent witnesses to two or four candidates.
 * Each candidate has its own modulus and its own factorization of p - 1. */
static int vector_mr(BIGNUM *const candidates[], size_t count, int rounds,
    BN_CTX *ctx, const MLX_ATOMIC_INT *shutting_down, unsigned int *survivors,
    const MLX_BRAID *braid, MLX_PRIME_WORK *work)
{
    MLX_LANE base[4], exp[4], mod[4];
    BIGNUM *d, *a, *range[4];
    int twos[4], ok = 0, witnesses_per_call = 4 / (int)count;
    unsigned int passed = (1U << count) - 1;

    BN_CTX_start(ctx);
    d = BN_CTX_get(ctx);
    a = BN_CTX_get(ctx);
    for (size_t i = 0; i < count; i++) {
        const BIGNUM *p = candidates[i];
        int s = 1;

        while (!BN_is_bit_set(p, s))
            s++;
        twos[i] = s;
        range[i] = BN_CTX_get(ctx);
        if (range[i] == NULL || !BN_rshift(d, p, s)
            || BN_copy(range[i], p) == NULL || !BN_sub_word(range[i], 3)
            || !ossl_mlx_bn_to_lane(exp[i], d) || !ossl_mlx_bn_to_lane(mod[i], p))
            goto end;
    }
    for (size_t i = count; i < 4; i++) {
        memcpy(exp[i], exp[i % count], sizeof(MLX_LANE));
        memcpy(mod[i], mod[i % count], sizeof(MLX_LANE));
        twos[i] = twos[i % count];
    }
    for (int r = 0; r < rounds && passed != 0; r += witnesses_per_call) {
        int mask;

        if (stopping(shutting_down))
            goto end;
        for (size_t lane = 0; lane < 4; lane++) {
            if (!BN_priv_rand_range_ex(a, range[lane % count], 128, ctx)
                || !BN_add_word(a, 2) || !ossl_mlx_bn_to_lane(base[lane], a))
                goto end;
        }
        if (braid != NULL && braid->mr != NULL) {
            int lane = 0;
            const uint64_t *side = NULL;

            /* A pending hit owns its input until next_braided collects it. */
            if (work != NULL) {
                while (lane < 5 && ((work->hits & (1U << lane)) || !take_live(work, lane)))
                    lane++;
                if (lane < 5)
                    side = work->input[lane];
            }
            mask = braid->mr(base, exp, mod, twos, side);
            if (side != NULL && (mask & 16))
                work->hits |= 1U << lane;
        } else {
            mask = ossl_mlx_ifma_mr4(base, exp, mod, twos);
        }
        for (size_t lane = 0; lane < 4; lane++)
            if ((mask & (1 << lane)) == 0)
                passed &= ~(1U << (lane % count));
    }
    *survivors = passed;
    ok = 1;
end:
    BN_CTX_end(ctx);
    OPENSSL_cleanse(base, sizeof(base));
    OPENSSL_cleanse(exp, sizeof(exp));
    OPENSSL_cleanse(mod, sizeof(mod));
    OPENSSL_cleanse(twos, sizeof(twos));
    return ok;
}

static int scalar_euler(const BIGNUM *p, BN_CTX *ctx, int *passed)
{
    BIGNUM *exp, *residue;
    int ok = 0;

    BN_CTX_start(ctx);
    exp = BN_CTX_get(ctx);
    residue = BN_CTX_get(ctx);
    if (residue == NULL || !BN_rshift1(exp, p)
        || !BN_mod_exp_mont_word(residue, 2, exp, p, ctx, NULL))
        goto end;
    /* (2/p) = -1 for residues 3 and 5 modulo 8, +1 otherwise. */
    if (BN_is_bit_set(p, 1) != BN_is_bit_set(p, 2)) {
        if (!BN_add_word(residue, 1))
            goto end;
        *passed = BN_cmp(residue, p) == 0;
    } else {
        *passed = BN_is_one(residue);
    }
    ok = 1;
end:
    BN_CTX_end(ctx);
    return ok;
}

static int draw_window(BIGNUM *origin, BIGNUM *top, unsigned char *seed,
    unsigned char excluded[], const MLX_BRAID *braid,
    OSSL_LIB_CTX *libctx, const MLX_ATOMIC_INT *stop)
{
    enum { bits = 1024, bytes = bits / 8 };
    MLX_BEGIN(window_start);

    for (;;) {
        if (stopping(stop) || RAND_priv_bytes_ex(libctx, seed, bytes, 128) <= 0)
            return 0;
        seed[bytes - 1] |= 0x80;
        seed[0] |= 1;
        /* With both factors at least 0xd4 * 2^1016, p^2 q has 3072 bits. */
        if (seed[bytes - 1] < 0xd4)
            continue;
        if (BN_lebin2bn(seed, bytes, origin) == NULL || BN_copy(top, origin) == NULL
            || !BN_add_word(top, 2 * (MLX_PRIME_WINDOW - 1)))
            return 0;
        if (BN_num_bits(top) == bits)
            break;
    }
    if (!sieve(origin, excluded, bits, NULL,
            braid != NULL && braid->short_sieve ? VECTOR_SHORT_MARKS : VECTOR_BYTE_MARKS))
        return 0;
    MLX_END(window_start, sieve_ns);
    return 1;
}

/* Each successful factor consumes the rest of its independently drawn window. */
static int search_euler_survivor(BIGNUM *factor, BIGNUM *origin,
    OSSL_LIB_CTX *libctx, BN_CTX *ctx, const MLX_ATOMIC_INT *shutting_down)
{
    enum { bits = 1024, bytes = bits / 8 };
    unsigned char seed[bytes + 7] = { 0 }, excluded[MLX_PRIME_WINDOW];
    unsigned char passed[5] = { 1, 1, 1, 1, 1 };
    uint64_t lanes[4][MLX_RADIX52_LIMBS] = { { 0 } };
    MLX_PRIME1024 input[5];
    unsigned int offsets[5];
    const MLX_BRAID *braid = ossl_mlx_prime_braid();
    int vector = ossl_mlx_ifma_capable(), width = braid != NULL ? 5 : 4, ok = 0;

    for (;;) {
        if (!draw_window(origin, factor, seed, excluded, braid, libctx, shutting_down))
            goto end;

        for (int i = 0; i < MLX_PRIME_WINDOW;) {
            int used = 0;

            if (stopping(shutting_down))
                goto end;
            while (i < MLX_PRIME_WINDOW && used < width) {
                if (!excluded[i])
                    offsets[used++] = 2 * i;
                i++;
            }
            if (used == 0)
                break;
            if (vector) {
                MLX_BEGIN(euler_start);

                if (braid != NULL) {
                    unsigned int mask;

                    for (int j = 0; j < width; j++)
                        candidate_at(input[j], seed, offsets[j < used ? j : 0]);
                    mask = braid->screen(input);
                    for (int j = 0; j < used; j++)
                        passed[j] = (mask >> j) & 1;
                } else {
                    for (int j = 0; j < 4; j++)
                        pack_lane(lanes[j], seed, offsets[j < used ? j : 0], bits);
                    ossl_mlx_euler2_x4(lanes, passed, NULL, bits);
                }
                MLX_END(euler_start, euler_ns);
            }
            for (int j = 0; j < used; j++) {
                int accepted;

                if (!passed[j])
                    continue;
                if (BN_copy(factor, origin) == NULL || !BN_add_word(factor, offsets[j]))
                    goto end;
                accepted = 1;
                if (!vector) {
                    MLX_BEGIN(euler_start);

                    if (!scalar_euler(factor, ctx, &accepted))
                        goto end;
                    MLX_END(euler_start, euler_ns);
                }
                if (accepted) {
                    ok = 1;
                    goto end;
                }
            }
        }
    }
end:
    OPENSSL_cleanse(seed, sizeof(seed));
    OPENSSL_cleanse(excluded, sizeof(excluded));
    OPENSSL_cleanse(lanes, sizeof(lanes));
    OPENSSL_cleanse(input, sizeof(input));
    return ok;
}

static int mr_continue(int event, int round, BN_GENCB *cb)
{
    return !stopping(BN_GENCB_get_arg(cb));
}

static int next_braided(MLX_PRIME_WORK *work, const MLX_BRAID *braid,
    BIGNUM *factor, BIGNUM *origin, OSSL_LIB_CTX *libctx, const MLX_ATOMIC_INT *stop)
{
    unsigned char excluded[MLX_PRIME_WINDOW];
    int ok = 0;

    while (!stopping(stop)) {
        if (work->hits != 0) {
            unsigned int lane = 0;

            while (!(work->hits & (1U << lane)))
                lane++;
            work->hits &= ~(1U << lane);
            work->lane[lane].pos = MLX_PRIME_WINDOW;
            ok = BN_lebin2bn((unsigned char *)work->input[lane],
                sizeof(MLX_PRIME1024), factor) != NULL;
            break;
        }
        for (int i = 0; i < 5; i++) {
            PRIME_WINDOW *w = &work->lane[i];

            for (;;) {
                if (w->pos == MLX_PRIME_WINDOW) {
                    if (!draw_window(origin, factor, w->seed, excluded, braid, libctx, stop))
                        goto end;
                    for (size_t j = 0; j < sizeof(w->live); j++) {
                        unsigned int live = 0;

                        for (int k = 0; k < 8; k++)
                            live |= (unsigned int)!excluded[8 * j + k] << k;
                        w->live[j] = live;
                    }
                    w->pos = 0;
                }
                if (take_live(work, i))
                    break;
            }
        }
        MLX_BEGIN(euler_start);
        work->hits = braid->screen(work->input);
        MLX_END(euler_start, euler_ns);
    }
end:
    OPENSSL_cleanse(excluded, sizeof(excluded));
    return ok;
}

void ossl_mlx_prime_stage_cleanup(MLX_PRIME_STAGE *stage)
{
    while (stage->idle != NULL) {
        MLX_PRIME_WORK *work = stage->idle;

        stage->idle = work->next;
        OPENSSL_secure_clear_free(work, sizeof(*work));
    }
    while (stage->count > 0)
        BN_clear_free(stage->pending[--stage->count]);
    CRYPTO_THREAD_lock_free(stage->lock);
    stage->lock = NULL;
}

/* Fill the next MR batch from independent windows searched by all workers.
 * A worker that deposits a survivor can immediately search the next window. */
static int collect_survivors(MLX_PRIME_STAGE *stage, BIGNUM **factors,
    size_t count, BIGNUM *origin, OSSL_LIB_CTX *libctx, BN_CTX *ctx,
    const MLX_ATOMIC_INT *stop, const MLX_BRAID *braid, MLX_PRIME_WORK **checked_out)
{
    MLX_PRIME_WORK *work = NULL;
    int ok = 0;

    if (braid != NULL) {
        if (!CRYPTO_THREAD_write_lock(stage->lock))
            return 0;
        work = stage->idle;
        if (work != NULL)
            stage->idle = work->next;
        CRYPTO_THREAD_unlock(stage->lock);
        if (work == NULL) {
            if ((work = OPENSSL_secure_zalloc(sizeof(*work))) == NULL)
                return 0;
            for (int i = 0; i < 5; i++)
                work->lane[i].pos = MLX_PRIME_WINDOW;
        }
    }
    for (;;) {
        BIGNUM *candidate = BN_secure_new();
        BIGNUM *batch[4];

        if (candidate == NULL
            || !(work != NULL ? next_braided(work, braid, candidate, origin, libctx, stop)
                              : search_euler_survivor(candidate, origin, libctx, ctx, stop))
            || !CRYPTO_THREAD_write_lock(stage->lock)) {
            BN_clear_free(candidate);
            break;
        }
        stage->pending[stage->count++] = candidate;
        if (stage->count < count) {
            CRYPTO_THREAD_unlock(stage->lock);
            continue;
        }
        for (size_t i = 0; i < count; i++) {
            batch[i] = stage->pending[--stage->count];
            stage->pending[stage->count] = NULL;
        }
        CRYPTO_THREAD_unlock(stage->lock);
        for (size_t i = 0; i < count; i++) {
            BN_swap(factors[i], batch[i]);
            BN_clear_free(batch[i]);
        }
        ok = 1;
        break;
    }
    *checked_out = work;
    return ok;
}

int ossl_mlx_generate_takagi_factors(BIGNUM *factors[], size_t count,
    OSSL_LIB_CTX *libctx, BN_CTX *ctx, const MLX_ATOMIC_INT *shutting_down,
    MLX_PRIME_STAGE *stage)
{
    const MLX_BRAID *braid = ossl_mlx_prime_braid();
    MLX_PRIME_STAGE *owner = stage;
    MLX_PRIME_WORK *work = NULL;
    BN_GENCB *cb = NULL;
    BIGNUM *origin, *diff;
    unsigned int accepted = 0, all;
    int vector = ossl_mlx_ifma_capable(), ok = 0;

    if (count != 2 && count != 4)
        return 0;
    all = (1U << count) - 1;
    BN_CTX_start(ctx);
    origin = BN_CTX_get(ctx);
    diff = BN_CTX_get(ctx);
    if (diff == NULL)
        goto end;
    if (!vector && shutting_down != NULL) {
        if ((cb = BN_GENCB_new()) == NULL)
            goto end;
        BN_GENCB_set(cb, mr_continue, (void *)shutting_down);
    }
    if (stage != NULL && !collect_survivors(stage, factors, count, origin,
            libctx, ctx, shutting_down, braid, &work))
        goto end;
    while (accepted != all) {
        /* A fresh random window per factor keeps public moduli independent. */
        for (size_t i = 0; i < count; i++) {
            if (stage == NULL && (accepted & (1U << i)) == 0
                && !search_euler_survivor(factors[i], origin, libctx, ctx, shutting_down))
                goto end;
        }
        stage = NULL;
        MLX_BEGIN(mr_start);

        if (vector) {
            if (!vector_mr(factors, count, 8, ctx, shutting_down, &accepted, braid, work))
                goto end;
        } else {
            for (size_t i = 0; i < count; i++) {
                int status;

                if ((accepted & (1U << i)) != 0)
                    continue;
                if (stopping(shutting_down)
                    || !ossl_bn_miller_rabin_is_prime(factors[i], 8, ctx, cb, 0, &status))
                    goto end;
                if (status == BN_PRIMETEST_PROBABLY_PRIME)
                    accepted |= 1U << i;
            }
        }
        MLX_END(mr_start, mr_ns);
        /* Check separation within and across keys before publishing the batch. */
        for (size_t i = 1; i < count; i++) {
            for (size_t j = 0; j < i; j++) {
                int separated = ossl_rsa_check_pminusq_diff(diff, factors[i], factors[j], 2048);

                if (separated < 0)
                    goto end;
                if (!separated)
                    accepted &= ~(1U << i);
            }
        }
    }
    ok = 1;
end:
    if (work != NULL) {
        if (ok && CRYPTO_THREAD_write_lock(owner->lock)) {
            work->next = owner->idle;
            owner->idle = work;
            CRYPTO_THREAD_unlock(owner->lock);
        } else {
            OPENSSL_secure_clear_free(work, sizeof(*work));
            ok = 0;
        }
    }
    BN_GENCB_free(cb);
    BN_CTX_end(ctx);
    return ok;
}
