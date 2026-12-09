/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Licensed under the Apache License 2.0, available in LICENSE.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/bn.h>
#include "crypto/rsa.h"
#include "providers/implementations/keymgmt/mlx_prime.h"

#include "providers/implementations/keymgmt/mlx_braid_local.h"
enum { MAX_BATCH = 13 };

void step_1_0(const STEP_PLAN *plan);
void step_0_1(const STEP_PLAN *plan);
void step_2_1(const STEP_PLAN *plan);
void step_1_1(const STEP_PLAN *plan);
void step_2_3(const STEP_PLAN *plan);
void step_1_2(const STEP_PLAN *plan);
void step_2_5(const STEP_PLAN *plan);
void step_dep_1_1(const STEP_PLAN *plan);
void step_tail_1_1(const STEP_PLAN *plan);
void step_rows_1_1(const STEP_PLAN *plan);
void step_rows_0_1(const STEP_PLAN *plan);
void step_rows_2_1(const STEP_PLAN *plan);
void step_rows_1_2(const STEP_PLAN *plan);
void step_fast_1_0(const STEP_PLAN *plan);
void step_fast_0_1(const STEP_PLAN *plan);
void step_fast_1_1(const STEP_PLAN *plan);
void step_fast_2_1(const STEP_PLAN *plan);
void step_fast_2_3(const STEP_PLAN *plan);
void step_fast_1_2(const STEP_PLAN *plan);
void step_fast_2_5(const STEP_PLAN *plan);
void step_fused_0_1(const STEP_PLAN *plan);
void step_fused_1_1(const STEP_PLAN *plan);
void step_fused_2_3(const STEP_PLAN *plan);

typedef struct {
    const char *name;
    int nv, ns;
    void (*step)(const STEP_PLAN *);
} MODE;

static void serial(const STEP_PLAN *plan)
{
    step_1_0(plan);
    step_0_1(plan);
}

/* Two identical mixed bodies can share instruction-cache lines across
 * successive vector steps. The extra scalar step completes the odd pace. */
static void compact(const STEP_PLAN *plan, int ns)
{
    STEP_PLAN part;
    int half = ns / 2;
    for (int i = 0; i < 2; i++) {
        part.v[0] = plan->v[i];
        memcpy(part.vector_mask[0], plan->vector_mask[i], sizeof(part.vector_mask[0]));
        for (int j = 0; j < half; j++) {
            part.s[j] = plan->s[half * i + j];
            part.scalar_mask[j] = plan->scalar_mask[half * i + j];
        }
        if (half == 1)
            step_fast_1_1(&part);
        else
            step_fast_1_2(&part);
    }
    part.s[0] = plan->s[ns - 1];
    part.scalar_mask[0] = plan->scalar_mask[ns - 1];
    step_fast_0_1(&part);
}

static void compact23(const STEP_PLAN *plan)
{
    compact(plan, 3);
}

static void compact25(const STEP_PLAN *plan)
{
    compact(plan, 5);
}

/* Reuse one 1:1 body for the first part of a 2:1 or 1:2 step. */
static void compact_pair(const STEP_PLAN *plan, int extra_vector, int rows)
{
    STEP_PLAN part;
    (rows ? step_rows_1_1 : step_1_1)(plan);
    if (extra_vector) {
        part.v[0] = plan->v[1];
        memcpy(part.vector_mask[0], plan->vector_mask[1], sizeof(part.vector_mask[0]));
        step_1_0(&part);
    } else {
        part.s[0] = plan->s[1];
        part.scalar_mask[0] = plan->scalar_mask[1];
        (rows ? step_rows_0_1 : step_0_1)(&part);
    }
}

static void compact21(const STEP_PLAN *plan) { compact_pair(plan, 1, 0); }
static void compact12(const STEP_PLAN *plan) { compact_pair(plan, 0, 0); }
static void compact21_rows(const STEP_PLAN *plan) { compact_pair(plan, 1, 1); }
static void compact12_rows(const STEP_PLAN *plan) { compact_pair(plan, 0, 1); }

static const MODE modes[] = {
    { "stock", 1, 0, NULL }, { "vector", 1, 0, step_1_0 },
    { "scalar", 0, 1, step_0_1 }, { "serial", 1, 1, serial },
    { "2v1s", 2, 1, step_2_1 }, { "1v1s", 1, 1, step_1_1 },
    { "2v3s", 2, 3, step_2_3 }, { "1v2s", 1, 2, step_1_2 },
    { "2v5s", 2, 5, step_2_5 }, { "dependency", 1, 1, step_dep_1_1 },
    { "tail", 1, 1, step_tail_1_1 }, { "rows", 1, 1, step_rows_1_1 },
    { "new-vector", 1, 0, step_fast_1_0 }, { "new-scalar", 0, 1, step_fast_0_1 },
    { "new-1v1s", 1, 1, step_fast_1_1 }, { "new-2v1s", 2, 1, step_fast_2_1 },
    { "new-2v3s", 2, 3, step_fast_2_3 }, { "new-1v2s", 1, 2, step_fast_1_2 },
    { "new-2v5s", 2, 5, step_fast_2_5 }, { "compact-2v3s", 2, 3, compact23 },
    { "compact-2v5s", 2, 5, compact25 }, { "fused-scalar", 0, 1, step_fused_0_1 },
    { "fused-1v1s", 1, 1, step_fused_1_1 }, { "fused-2v3s", 2, 3, step_fused_2_3 },
    { "rows-2v1s", 2, 1, step_rows_2_1 }, { "rows-1v2s", 1, 2, step_rows_1_2 },
    { "compact-2v1s", 2, 1, compact21 }, { "compact-1v2s", 1, 2, compact12 },
    { "compact-row-2v1s", 2, 1, compact21_rows }, { "compact-row-1v2s", 1, 2, compact12_rows }
};
enum { NUM_MODES = sizeof(modes) / sizeof(modes[0]) };


typedef struct {
    WORDS1024 residue;
    unsigned char passed;
} RESULT;

/* A block produces nv complete quartets and ns complete scalar screens.
 * A stream switches context on its very next step after finishing bit 1. */
static void screen(const MODE *mode, const WORDS1024 input[], RESULT out[], int full_residue)
{
    VECTOR vector[2];
    SCALAR scalar[5];
    WORDS1024 target[MAX_BATCH], first;
    STEP_PLAN plan;
    int nvec = 4 * mode->nv;

    if (mode->step == NULL) {
        uint64_t words[4][MLX_RADIX52_LIMBS] = { { 0 } }, result[4][MLX_RADIX52_LIMBS];
        unsigned char passed[4];
        for (int i = 0; i < 4; i++)
            for (int j = 0; j < DIGITS; j++)
                words[i][j] = digit(input[i], j);
        ossl_mlx_euler2_x4(words, passed, full_residue ? result : NULL, 1024);
        for (int i = 0; i < 4; i++) {
            if (full_residue)
                unpack(out[i].residue, result[i]);
            out[i].passed = passed[i];
        }
        return;
    }
    for (int i = 0; i < nvec; i++) {
        VECTOR *v = &vector[i / 4];
        int lane = i % 4;
        prepare(first, target[i], input[i], 16);
        for (int j = 0; j < DIGITS; j++) {
            v->x[j][lane] = digit(first, j);
            v->n[j][lane] = digit(input[i], j);
        }
        v->n0[lane] = inverse(input[i][0]) & MASK52;
    }
    for (int j = 0; j < mode->ns; j++) {
        const uint64_t *n = input[nvec + j];
        memcpy(scalar[j].n, n, sizeof(WORDS1024));
        scalar[j].n0 = inverse(n[0]);
        prepare(scalar[j].x, target[nvec + j], n, 0);
    }
    int vi = 0, si = 0;
    for (int k = 0; k < STEPS; k++) {
        for (int j = 0; j < mode->nv; j++, vi++) {
            int group = vi / STEPS, bit = STEPS - vi % STEPS;
            plan.v[j] = &vector[group];
            for (int lane = 0; lane < 4; lane++)
                plan.vector_mask[j][lane] = 0 - ((input[4 * group + lane][bit / 64] >> (bit % 64)) & 1);
        }
        for (int j = 0; j < mode->ns; j++, si++) {
            int group = si / STEPS, bit = STEPS - si % STEPS;
            plan.s[j] = &scalar[group];
            plan.scalar_mask[j] = 0 - ((input[nvec + group][bit / 64] >> (bit % 64)) & 1);
        }
        mode->step(&plan);
    }
    for (int i = 0; i < nvec + mode->ns; i++) {
        if (i < nvec)
            vector_result(out[i].residue, &vector[i / 4], i % 4);
        else
            memcpy(out[i].residue, scalar[i - nvec].x, sizeof(WORDS1024));
        out[i].passed = memcmp(out[i].residue, target[i], sizeof(WORDS1024)) == 0;
    }
}

static uint64_t mix(uint64_t *state)
{
    uint64_t z = (*state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

static void input_at(WORDS1024 n, unsigned int index)
{
    uint64_t state = UINT64_C(0xbfa48396f30d00e3) + index / 16;
    for (int i = 0; i < WORDS; i++)
        n[i] = mix(&state);
    n[0] = (n[0] & ~UINT64_C(65535)) + 2 * (index % 16) + 1;
    n[15] |= UINT64_C(1) << 63;
}

static int check(void)
{
    enum { CHALLENGES = 91 };
    WORDS1024 in[CHALLENGES], expected[2][CHALLENGES];
    unsigned char passed[CHALLENGES];
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *n = BN_new(), *e = BN_new(), *two = BN_new(), *r = BN_new(), *t = BN_new();
    RESULT got[MAX_BATCH];
    int checks = 0, ok = 0;

    if (ctx == NULL || n == NULL || e == NULL || two == NULL || r == NULL || t == NULL
        || !BN_set_word(two, 2))
        goto end;
    for (int i = 0; i < CHALLENGES; i++) {
        input_at(in[i], 4096 + 17 * i);
        if (i < 8) {
            memset(in[i], 255, sizeof(WORDS1024));
            in[i][0] -= 2 * i;
        } else if (i < 16) {
            memset(in[i], 0, sizeof(WORDS1024));
            in[i][15] = UINT64_C(1) << 63;
            in[i][0] = 2 * i + 1;
        } else if ((i % 13) == 4) {
            if (BN_get_rfc2409_prime_1024(n) == NULL
                || BN_bn2lebinpad(n, (unsigned char *)in[i], sizeof(WORDS1024)) != sizeof(WORDS1024))
                goto end;
        }
        if (BN_lebin2bn((const unsigned char *)in[i], sizeof(WORDS1024), n) == NULL
            || !BN_rshift1(e, n) || !BN_mod_exp(r, two, e, n, ctx))
            goto end;
        if (((in[i][0] >> 1) ^ (in[i][0] >> 2)) & 1) {
            if (!BN_sub(t, n, r))
                goto end;
            passed[i] = BN_is_one(t);
        } else {
            passed[i] = BN_is_one(r);
        }
        for (int vec = 0; vec <= 1; vec++) {
            if (!BN_mod_lshift(t, r, vec ? 1040 : 1024, n, ctx)
                || BN_bn2lebinpad(t, (unsigned char *)expected[vec][i], sizeof(WORDS1024)) != sizeof(WORDS1024))
                goto end;
        }
    }
    for (int m = 0; m < NUM_MODES; m++) {
        const MODE *mode = &modes[m];
        int width = 4 * mode->nv + mode->ns;
        for (int i = 0; i < CHALLENGES; i += width) {
            int start = i + width <= CHALLENGES ? i : CHALLENGES - width;
            screen(mode, in + start, got, 1);
            for (int j = 0; j < width; j++) {
                int vec = j < 4 * mode->nv, index = start + j;
                if (got[j].passed != passed[index]
                    || memcmp(got[j].residue, expected[vec][index], sizeof(WORDS1024)) != 0) {
                    fprintf(stderr, "mismatch mode=%s input=%d lane=%d\n", mode->name, index, j);
                    goto end;
                }
                checks++;
            }
        }
    }
    printf("%d complete residues and Euler decisions matched BN_mod_exp\n", checks);
    ok = 1;
end:
    BN_free(n);
    BN_free(e);
    BN_free(two);
    BN_free(r);
    BN_free(t);
    BN_CTX_free(ctx);
    return ok;
}

static int check_diagonal(void)
{
    SCALAR s;
    STEP_PLAN plan = { 0 };
    BN_CTX *ctx = BN_CTX_new();
    BN_MONT_CTX *mont = BN_MONT_CTX_new();
    BIGNUM *n = BN_new(), *x = BN_new(), *y = BN_new();
    uint64_t state = 0x79d6901;
    WORDS1024 expected;
    int ok = 0;

    if (!ctx || !mont || !n || !x || !y)
        goto end;
    plan.s[0] = &s;
    for (int edge = 0; edge < 2; edge++) {
        memset(s.n, edge ? 0 : 0xff, sizeof(s.n));
        s.n[0] = edge ? 109 : UINT64_MAX - 108;
        s.n[15] |= UINT64_C(1) << 63;
        s.n0 = inverse(s.n[0]);
        if (!BN_lebin2bn((unsigned char *)s.n, sizeof(s.n), n) || !BN_MONT_CTX_set(mont, n, ctx))
            goto end;
        for (int trial = 0; trial < 256; trial++) {
            for (int i = 0; i < WORDS; i++)
                s.x[i] = trial < 16 ? UINT64_C(0) - ((trial >> (i % 4)) & 1) : mix(&state);
            if (!BN_lebin2bn((unsigned char *)s.x, sizeof(s.x), x) || !BN_nnmod(x, x, n, ctx))
                goto end;
            if (trial == 15 && (!BN_copy(x, n) || !BN_sub_word(x, 1)))
                goto end;
            for (int doubling = 0; doubling <= 1; doubling++) {
                plan.scalar_mask[0] = UINT64_C(0) - doubling;
                if (BN_bn2lebinpad(x, (unsigned char *)s.x, sizeof(s.x)) != sizeof(s.x)
                    || !BN_mod_mul_montgomery(y, x, x, mont, ctx)
                    || (doubling && !BN_mod_lshift1_quick(y, y, n))
                    || BN_bn2lebinpad(y, (unsigned char *)expected, sizeof(expected)) != sizeof(expected))
                    goto end;
                step_fused_0_1(&plan);
                if (memcmp(s.x, expected, sizeof(expected)) != 0)
                    goto end;
            }
        }
    }
    puts("1024 fused scalar steps matched BN Montgomery squaring and optional doubling");
    ok = 1;
end:
    BN_CTX_free(ctx);
    BN_MONT_CTX_free(mont);
    BN_free(n);
    BN_free(x);
    BN_free(y);
    return ok;
}

static uint64_t now(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        abort();
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + ts.tv_nsec;
}

/* Zero marks an exhausted window. Other values encode the first passing
 * sieve position plus one, so position zero is representable. */
typedef struct {
    size_t useful, overshoot, tail_pad, drain_pad, groups, empty;
    uint64_t drain_start;
} DISCOVERY;

static void candidate(WORDS1024 out, const WORDS1024 origin, unsigned int pos)
{
    uint64_t carry = 2 * pos;

    memcpy(out, origin, sizeof(WORDS1024));
    for (int i = 0; i < WORDS && carry; i++) {
        out[i] += carry;
        carry = out[i] < carry;
    }
}

/* Compare prefixes of the production divisor table with its native IFMA
 * code. Every group contains four odd primes in increasing order. */
static int mixed_marks;
static unsigned int sieve_limit = 1000000;
void __real_ossl_mlx_sieve_ifma(const MLX_SIEVE_GROUP *, size_t, const uint32_t [],
    int, unsigned char [], int);

void __wrap_ossl_mlx_sieve_ifma(const MLX_SIEVE_GROUP *groups, size_t ngroups,
    const uint32_t words[], int nwords, unsigned char excluded[], int dense)
{
    if (sieve_limit < 1000000) {
        size_t lo = 0, hi = ngroups;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (groups[mid].prime[3] <= sieve_limit)
                lo = mid + 1;
            else
                hi = mid;
        }
        ngroups = lo;
    }
    __real_ossl_mlx_sieve_ifma(groups, ngroups, words, nwords, excluded, dense);
}

static int sieve_window(const WORDS1024 origin, BIGNUM *bn, unsigned char excluded[])
{
    return BN_lebin2bn((const unsigned char *)origin, sizeof(WORDS1024), bn) != NULL
        && (mixed_marks ? ossl_mlx_sieve_mixed_marks : ossl_mlx_sieve)(bn, excluded, 1024);
}

static int window_search(const MODE *mode, const WORDS1024 origins[], size_t count,
    uint16_t selected[], BIGNUM *bn, DISCOVERY *stats)
{
    unsigned char excluded[MLX_PRIME_WINDOW];
    int width = 4 * mode->nv + mode->ns;
    WORDS1024 in[MAX_BATCH];
    RESULT out[MAX_BATCH];

    for (size_t w = 0; w < count; w++) {
        if (!sieve_window(origins[w], bn, excluded))
            return 0;
        for (int pos = 0; pos < MLX_PRIME_WINDOW && !selected[w];) {
            uint16_t offsets[MAX_BATCH];
            int used = 0;

            while (pos < MLX_PRIME_WINDOW && used < width) {
                if (!excluded[pos])
                    offsets[used++] = pos;
                pos++;
            }
            if (!used)
                break;
            for (int j = 0; j < width; j++)
                candidate(in[j], origins[w], offsets[j < used ? j : 0]);
            screen(mode, in, out, 0);
            stats->groups++;
            stats->tail_pad += width - used;
            stats->useful += used;
            for (int j = 0; j < used; j++) {
                if (out[j].passed) {
                    selected[w] = offsets[j] + 1;
                    stats->overshoot += used - j - 1;
                    stats->useful -= used - j - 1;
                    break;
                }
            }
        }
        stats->empty += !selected[w];
    }
    return 1;
}

typedef struct {
    size_t origin;
    unsigned int next, count;
    uint16_t offset[MLX_PRIME_WINDOW];
} LANE_WINDOW;

static int pool_search(const MODE *mode, const WORDS1024 origins[], size_t count,
    uint16_t selected[], BIGNUM *bn, DISCOVERY *stats)
{
    unsigned char excluded[MLX_PRIME_WINDOW];
    int width = 4 * mode->nv + mode->ns, ok = 0;
    LANE_WINDOW *lane = calloc(width, sizeof(*lane));
    size_t next = 0;
    WORDS1024 in[MAX_BATCH];
    RESULT out[MAX_BATCH];

    if (lane == NULL)
        return 0;
    for (;;) {
        int owner[MAX_BATCH], used = 0;

        for (int j = 0; j < width; j++) {
            LANE_WINDOW *l = &lane[j];

            while (l->next == l->count && next < count) {
                l->origin = next++;
                if (!sieve_window(origins[l->origin], bn, excluded))
                    goto end;
                l->next = l->count = 0;
                for (int i = 0; i < MLX_PRIME_WINDOW; i++)
                    if (!excluded[i])
                        l->offset[l->count++] = i;
                stats->empty += l->count == 0;
            }
            if (l->next < l->count) {
                owner[used] = j;
                candidate(in[used++], origins[l->origin], l->offset[l->next]);
            }
        }
        if (!used)
            break;
        if (used < width && !stats->drain_start)
            stats->drain_start = now();
        for (int j = used; j < width; j++)
            memcpy(in[j], in[0], sizeof(WORDS1024));
        screen(mode, in, out, 0);
        stats->groups++;
        stats->useful += used;
        stats->drain_pad += width - used;
        for (int j = 0; j < used; j++) {
            LANE_WINDOW *l = &lane[owner[j]];
            unsigned int pos = l->offset[l->next++];

            if (out[j].passed) {
                selected[l->origin] = pos + 1;
                l->next = l->count;
            } else if (l->next == l->count) {
                stats->empty++;
            }
        }
    }
    ok = 1;
end:
    free(lane);
    return ok;
}

/* Match the pool verifier's eight independent witnesses per survivor,
 * four-lane Miller–Rabin primitive, and factor-distance check. */
static int verify_group(BIGNUM *const p[], int count, BN_CTX *ctx, unsigned int *accepted)
{
    MLX_LANE base[4], exp[4], mod[4];
    int twos[4], ok = 0;
    BIGNUM *range[4], *d, *w;
    unsigned int passed = (1U << count) - 1;

    BN_CTX_start(ctx);
    d = BN_CTX_get(ctx);
    w = BN_CTX_get(ctx);
    for (int i = 0; i < count; i++) {
        int s = 1;

        while (!BN_is_bit_set(p[i], s))
            s++;
        twos[i] = s;
        range[i] = BN_CTX_get(ctx);
        if (range[i] == NULL || !BN_rshift(d, p[i], s)
            || !BN_copy(range[i], p[i]) || !BN_sub_word(range[i], 3)
            || !ossl_mlx_bn_to_lane(exp[i], d) || !ossl_mlx_bn_to_lane(mod[i], p[i]))
            goto end;
    }
    for (int j = count; j < 4; j++) {
        memcpy(mod[j], mod[j % count], sizeof(MLX_LANE));
        memcpy(exp[j], exp[j % count], sizeof(MLX_LANE));
        twos[j] = twos[j % count];
    }
    for (int r = 0; r < 8 && passed; r += 4 / count) {
        for (int j = 0; j < 4; j++)
            if (!BN_priv_rand_range_ex(w, range[j % count], 128, ctx)
                || !BN_add_word(w, 2) || !ossl_mlx_bn_to_lane(base[j], w))
                goto end;
        int mask = ossl_mlx_ifma_mr4(base, exp, mod, twos);
        for (int j = 0; j < 4; j++)
            if (!(mask & (1 << j)))
                passed &= ~(1U << (j % count));
    }
    for (int i = 1; i < count; i++) {
        for (int j = 0; j < i; j++) {
            int separated = ossl_rsa_check_pminusq_diff(d, p[i], p[j], 2048);
            if (separated < 0)
                goto end;
            if (!separated)
                passed &= ~(1U << i);
        }
    }
    *accepted = passed;
    ok = 1;
end:
    BN_CTX_end(ctx);
    return ok;
}

static int verify_found(const WORDS1024 origins[], uint16_t selected[], size_t count,
    BN_CTX *ctx, size_t *accepted)
{
    BIGNUM *p[4];
    size_t next = 0;
    int ok = 0;

    BN_CTX_start(ctx);
    for (int j = 0; j < 4; j++)
        if ((p[j] = BN_CTX_get(ctx)) == NULL)
            goto end;
    while (next < count) {
        size_t indices[4];
        int n = 0;
        unsigned int mask;
        WORDS1024 value;

        while (n < 4 && next < count) {
            if (selected[next]) {
                candidate(value, origins[next], selected[next] - 1);
                if (BN_lebin2bn((unsigned char *)value, sizeof(value), p[n]) == NULL)
                    goto end;
                indices[n++] = next;
            }
            next++;
        }
        /* The production primitive packs four, two, or one candidate. */
        if (n == 3) {
            next = indices[2];
            n = 2;
        }
        if (n && !verify_group(p, n, ctx, &mask))
            goto end;
        for (int j = 0; j < n; j++)
            if (mask & (1U << j))
                (*accepted)++;
            else
                selected[indices[j]] = 0;
    }
    ok = 1;
end:
    BN_CTX_end(ctx);
    return ok;
}

static int discover(const MODE *mode, int pool, const char *path, size_t count, int verify)
{
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *bn = BN_new();
    WORDS1024 *origins = calloc(count, sizeof(*origins)), value;
    uint16_t *selected = calloc(count, sizeof(*selected));
    FILE *f = fopen(path, "rb");
    DISCOVERY stats = { 0 };
    size_t accepted = 0;
    int ok = 0;

    if (!ctx || !bn || !origins || !selected || !f
        || fread(origins, sizeof(*origins), count, f) != count)
        goto end;
    for (size_t i = 0; i < count; i++) {
        candidate(value, origins[i], MLX_PRIME_WINDOW - 1);
        if (!(origins[i][0] & 1) || (origins[i][WORDS - 1] >> 56) < 0xd4
            || !(value[WORDS - 1] >> 63))
            goto end;
    }
    /* Warm both arithmetic stages before measuring the replay. */
    WORDS1024 warm[MAX_BATCH];
    RESULT out[MAX_BATCH];
    int width = 4 * mode->nv + mode->ns;
    for (int j = 0; j < width; j++)
        memcpy(warm[j], origins[j % count], sizeof(WORDS1024));
    screen(mode, warm, out, 0);
    {
        BIGNUM *p[4] = { bn, bn, bn, bn };
        unsigned int mask;
        if (BN_get_rfc2409_prime_1024(bn) == NULL || !verify_group(p, 4, ctx, &mask) || mask != 1)
            goto end;
    }
    uint64_t start = now();
    if (!(pool ? pool_search : window_search)(mode, origins, count, selected, bn, &stats))
        goto end;
    uint64_t searched = now();
    if (!verify_found(origins, selected, count, ctx, &accepted))
        goto end;
    uint64_t finished = now();
    if (verify) {
        for (size_t i = 0; i < count; i++) {
            if (!selected[i])
                continue;
            candidate(value, origins[i], selected[i] - 1);
            if (BN_lebin2bn((unsigned char *)value, sizeof(value), bn) == NULL
                || BN_check_prime(bn, ctx, NULL) != 1)
                goto end;
        }
    }
    printf("ns=%llu search_ns=%llu mr_ns=%llu drain_ns=%llu windows=%zu primes=%zu "
        "useful=%zu overshoot=%zu tail_pad=%zu drain_pad=%zu groups=%zu empty=%zu\n",
        (unsigned long long)(finished - start), (unsigned long long)(searched - start),
        (unsigned long long)(finished - searched),
        (unsigned long long)(stats.drain_start ? searched - stats.drain_start : 0),
        count, accepted, stats.useful, stats.overshoot, stats.tail_pad, stats.drain_pad,
        stats.groups, stats.empty);
    printf("offsets=");
    for (size_t i = 0; i < count; i++)
        printf("%04x", (unsigned int)selected[i]);
    putchar('\n');
    ok = 1;
end:
    if (f != NULL)
        fclose(f);
    BN_CTX_free(ctx);
    BN_free(bn);
    free(origins);
    free(selected);
    return ok;
}

int main(int argc, char **argv)
{
    const MODE *mode = NULL;
    WORDS1024 in[MAX_BATCH];
    RESULT out[MAX_BATCH];

    if (!ossl_mlx_ifma_capable() || !__builtin_cpu_supports("adx")
        || !__builtin_cpu_supports("bmi2"))
        return 77;
    if (argc == 2 && strcmp(argv[1], "check") == 0)
        return !(check() && check_diagonal());
    int replay = argc >= 6 && argc <= 9 && strcmp(argv[1], "discover") == 0;
    for (int i = 0; (replay || argc == 3) && i < NUM_MODES; i++)
        if (strcmp(argv[replay ? 2 : 1], modes[i].name) == 0)
            mode = &modes[i];
    if (mode == NULL) {
        fprintf(stderr, "usage: %s check | <mode> candidates | discover <mode> "
            "<window|pool> origins.bin windows [limit=N] [verify]\nmodes:", argv[0]);
        for (int i = 0; i < NUM_MODES; i++)
            fprintf(stderr, " %s", modes[i].name);
        fputc('\n', stderr);
        return 1;
    }
    char *end;
    long count = strtol(argv[replay ? 5 : 2], &end, 10);
    if (*end || count < 1 || count > 10000000)
        return 1;
    if (replay) {
        int pool = strcmp(argv[3], "pool") == 0, verify = 0;
        if (!pool && strcmp(argv[3], "window") != 0)
            return 1;
        for (int i = 6; i < argc; i++) {
            if (strcmp(argv[i], "verify") == 0) {
                verify = 1;
            } else if (strcmp(argv[i], "mixed-marks") == 0) {
                mixed_marks = 1;
            } else if (strncmp(argv[i], "limit=", 6) == 0) {
                long limit = strtol(argv[i] + 6, &end, 10);
                if (*end || limit < 1024 || limit > 1000000)
                    return 1;
                sieve_limit = (unsigned int)limit;
            } else {
                return 1;
            }
        }
        return !discover(mode, pool, argv[4], count, verify);
    }
    unsigned int width = 4 * mode->nv + mode->ns, survivors = 0;
    for (unsigned int j = 0; j < width; j++)
        input_at(in[j], 1000 + j);
    for (int i = 0; i < 4; i++)
        screen(mode, in, out, 1);
    uint64_t start = now();
    for (unsigned int i = 0; i < (unsigned int)count;) {
        const MODE *current = mode;
        if ((unsigned long)(count - i) < width)
            current = count - i >= 4 ? &modes[0] : &modes[2];
        unsigned int n = 4 * current->nv + current->ns;
        for (unsigned int j = 0; j < n; j++)
            input_at(in[j], i + j);
        screen(current, in, out, 1);
        for (unsigned int j = 0; j < n; j++)
            survivors += out[j].passed;
        i += n;
    }
    printf("ns=%llu candidates=%ld survivors=%u\n",
           (unsigned long long)(now() - start), count, survivors);
    return 0;
}
