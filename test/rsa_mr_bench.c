/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Licensed under the Apache License 2.0, available in LICENSE.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include "internal/constant_time.h"
#include "rsa_mr_bench.h"
#include "../providers/implementations/keymgmt/mlx_prime.h"
#include "../providers/implementations/keymgmt/mlx_braid_local.h"

enum { FACTORS = 20, ROUNDS = 10, SIDES = 3 * FACTORS };
enum mode { STOCK, FULL, ASM, HITCH, FIFTH, MIXED };
static const char *const names[] = { "stock", "full", "asm", "hitch", "fifth", "mixed" };

typedef struct {
    WORDS1024 base, scalar_residue;
    MLX_LANE vbase, vector_residue;
    int pass;
} WITNESS;
typedef struct {
    WORDS1024 n, d;
    MLX_LANE vn, vd;
    int twos;
    WITNESS w[ROUNDS];
} FACTOR;
typedef struct {
    const FACTOR *f;
    const WITNESS *w;
} JOB;
typedef void (*step_fn)(STEP_PLAN *);
void rsa_mr_base_solo(STEP_PLAN *p);
void rsa_mr_fast_solo(STEP_PLAN *p);
void rsa_mr_base_euler(STEP_PLAN *p);
void rsa_mr_fast_euler(STEP_PLAN *p);
void rsa_mr_base_witness(STEP_PLAN *p);
void rsa_mr_fast_witness(STEP_PLAN *p);
void step_0_1(STEP_PLAN *p);
void step_fast_0_1(STEP_PLAN *p);
int bn_mul_mont(BN_ULONG *rp, const BN_ULONG *ap, const BN_ULONG *bp,
    const BN_ULONG *np, const BN_ULONG *n0, int num);

static FACTOR factors[FACTORS];
static WORDS1024 side_mod[SIDES];
static int side_pass[SIDES];
static const MLX_BRAID *braid;
static step_fn solo, euler, witness, scalar_only;

static void fail(const char *reason)
{
    fprintf(stderr, "rsa_mr_bench: %s\n", reason);
    exit(1);
}

static void read_words(FILE *fp, WORDS1024 out)
{
    if (fread(out, sizeof(WORDS1024), 1, fp) != 1)
        fail("truncated replay integer");
}

static int read_byte(FILE *fp)
{
    int byte = fgetc(fp);
    if (byte == EOF)
        fail("truncated replay field");
    return byte;
}

static void pack(MLX_LANE out, const WORDS1024 in)
{
    for (int i = 0; i < DIGITS; i++)
        out[i] = digit(in, i);
}

static void load(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (fp == NULL)
        fail("cannot open replay corpus");
    for (int i = 0; i < FACTORS; i++) {
        FACTOR *f = &factors[i];
        read_words(fp, f->n);
        read_words(fp, f->d);
        pack(f->vn, f->n);
        pack(f->vd, f->d);
        f->twos = read_byte(fp);
        if (f->twos < 1)
            fail("invalid MR exponent");
        for (int j = 0; j < ROUNDS; j++) {
            WITNESS *w = &f->w[j];
            WORDS1024 residue;
            read_words(fp, w->base);
            read_words(fp, w->scalar_residue);
            read_words(fp, residue);
            pack(w->vbase, w->base);
            pack(w->vector_residue, residue);
            w->pass = read_byte(fp);
        }
    }
    for (int i = 0; i < SIDES; i++) {
        read_words(fp, side_mod[i]);
        side_pass[i] = read_byte(fp);
    }
    if (fgetc(fp) != EOF || ferror(fp))
        fail("bad replay corpus length");
    fclose(fp);
}

typedef struct {
    SCALAR s;
    WORDS1024 target;
    int left, done, budget;
} EULER_STATE;

typedef struct {
    SCALAR s;
    WORDS1024 table[16], minus_one, selected;
    JOB job;
    int squares, pass;
} MR_STATE;

typedef struct {
    STEP_PLAN p;
    EULER_STATE side;
    MR_STATE mr;
    int check_residue;
} RUN;

static void side_step(RUN *r, step_fn step)
{
    EULER_STATE *e = &r->side;
    if (e->left == 0) {
        memcpy(e->s.n, side_mod[e->done], sizeof(e->s.n));
        e->s.n0 = inverse(e->s.n[0]);
        prepare(e->s.x, e->target, e->s.n, 0);
        e->left = STEPS;
    }
    r->p.s[0] = &e->s;
    r->p.scalar_mask[0] = 0 - ((e->s.n[e->left / 64] >> (e->left % 64)) & 1);
    step(&r->p);
    if (--e->left == 0) {
        int pass = CRYPTO_memcmp(e->s.x, e->target, sizeof(e->s.x)) == 0;
        if (pass != side_pass[e->done])
            fail("braided Euler result disagrees with pow");
        e->done++;
    }
}

static void mont_mul(WORDS1024 out, const WORDS1024 a, const WORDS1024 b, SCALAR *s)
{
    if (!bn_mul_mont(out, a, b, s->n, &s->n0, WORDS))
        fail("scalar Montgomery multiplication unavailable");
}

static void double_mod(WORDS1024 x, const WORDS1024 n)
{
    WORDS1024 reduced;
    uint64_t high = x[WORDS - 1] >> 63;

    for (int i = WORDS - 1; i > 0; i--)
        x[i] = (x[i] << 1) | (x[i - 1] >> 63);
    x[0] <<= 1;
    uint64_t keep = value_barrier_64(0 - (scalar_subtract(reduced, x, n) & (high ^ 1)));
    for (int i = 0; i < WORDS; i++)
        x[i] = (x[i] & keep) | (reduced[i] & ~keep);
}

static void gather(MR_STATE *m, unsigned int bit)
{
    unsigned int idx = (m->job.f->d[bit / 64] >> (bit % 64)) & 15;

    memset(m->selected, 0, sizeof(m->selected));
    for (unsigned int k = 0; k < 16; k++) {
        uint64_t mask = value_barrier_64(0 - (uint64_t)(idx == k));
        for (int j = 0; j < WORDS; j++)
            m->selected[j] |= mask & m->table[k][j];
    }
}

static void begin_mr(MR_STATE *m, JOB job)
{
    WORDS1024 zero = { 0 };
    m->job = job;
    m->squares = m->pass = 0;
    memcpy(m->s.n, job.f->n, sizeof(m->s.n));
    m->s.n0 = inverse(m->s.n[0]);
    scalar_subtract(m->table[0], zero, m->s.n);
    scalar_subtract(m->minus_one, m->s.n, m->table[0]);
    memcpy(m->s.x, m->table[0], sizeof(m->s.x));
    for (int j = 0; j < 64; j++)
        double_mod(m->s.x, m->s.n);
}

static void witness_step(RUN *r)
{
    MR_STATE *m = &r->mr;
    r->p.s[0] = &m->s;
    witness(&r->p);
    m->squares++;
    if (m->squares == 4) {
        mont_mul(m->table[1], m->job.w->base, m->s.x, &m->s);
        for (int k = 2; k < 16; k++)
            mont_mul(m->table[k], m->table[k - 1], m->table[1], &m->s);
        gather(m, 1020);
        memcpy(m->s.x, m->selected, sizeof(m->s.x));
    } else if (m->squares > 4 && m->squares <= 1024 && m->squares % 4 == 0) {
        gather(m, 1024 - m->squares);
        mont_mul(m->s.x, m->s.x, m->selected, &m->s);
        if (m->squares == 1024) {
            if (r->check_residue && memcmp(m->s.x, m->job.w->scalar_residue, sizeof(m->s.x)))
                fail("fifth Montgomery residue disagrees with pow");
            m->pass = (CRYPTO_memcmp(m->s.x, m->table[0], sizeof(m->s.x)) == 0)
                    | (CRYPTO_memcmp(m->s.x, m->minus_one, sizeof(m->s.x)) == 0);
        }
    } else if (m->squares > 1024) {
        m->pass |= CRYPTO_memcmp(m->s.x, m->minus_one, sizeof(m->s.x)) == 0;
    }
}

static void run_solo(void *arg, void *mont)
{
    RUN *r = arg;
    r->p.v[0] = mont;
    solo(&r->p);
}

static void run_euler(void *arg, void *mont)
{
    RUN *r = arg;
    r->p.v[0] = mont;
    if (r->side.done < r->side.budget)
        side_step(r, euler);
    else
        solo(&r->p);
}

static void run_witness(void *arg, void *mont)
{
    RUN *r = arg;
    r->p.v[0] = mont;
    if (r->mr.squares < 1023 + r->mr.job.f->twos)
        witness_step(r);
    else
        solo(&r->p);
}

static int finish_witness(MR_STATE *m)
{
    /* The scalar factor can have a longer strong-test tail than every vector lane. */
    while (m->squares < 1023 + m->job.f->twos) {
        mont_mul(m->s.x, m->s.x, m->s.x, &m->s);
        m->pass |= CRYPTO_memcmp(m->s.x, m->minus_one, sizeof(m->s.x)) == 0;
        m->squares++;
    }
    return m->pass;
}

static void finish_sides(RUN *r)
{
    EULER_STATE *e = &r->side;
    while (e->left > 0)
        side_step(r, scalar_only);
    while (e->done < e->budget) {
        MLX_PRIME1024 n[5];
        int used = e->budget - e->done;
        if (used > 5)
            used = 5;
        for (int i = 0; i < 5; i++)
            memcpy(n[i], side_mod[e->done + (i < used ? i : 0)], sizeof(n[i]));
        unsigned int mask = braid->screen(n);
        for (int i = 0; i < used; i++)
            if ((int)((mask >> i) & 1) != side_pass[e->done + i])
                fail("library Euler result disagrees with pow");
        e->done += used;
    }
}

static void batch(RUN *r, const JOB jobs[5], int used, enum mode mode, int hitch,
    int check)
{
    MLX_LANE base[4], exp[4], mod[4], residues[4];
    int twos[4], expected = 0;
    rsa_mr_square_fn fn = NULL;

    for (int i = 0; i < 4; i++) {
        JOB j = jobs[i < used ? i : 0];
        memcpy(base[i], j.w->vbase, sizeof(MLX_LANE));
        memcpy(exp[i], j.f->vd, sizeof(MLX_LANE));
        memcpy(mod[i], j.f->vn, sizeof(MLX_LANE));
        twos[i] = j.f->twos;
        expected |= j.w->pass << i;
    }
    if (used == 5) {
        expected |= jobs[4].w->pass << 4;
        begin_mr(&r->mr, jobs[4]);
        fn = run_witness;
    } else if (mode != FULL) {
        fn = hitch ? run_euler : run_solo;
    }
    int mask = mode == STOCK ? ossl_mlx_ifma_mr4(base, exp, mod, twos)
                             : rsa_mr_variant(base, exp, mod, twos, fn, r, NULL);
    if (used == 5)
        mask |= finish_witness(&r->mr) << 4;
    if (mask != expected)
        fail("Miller-Rabin mask disagrees with pow");
    if (check && mode == STOCK) {
        int side = (twos[0] + twos[1]) % SIDES;
        if (braid->mr(base, exp, mod, twos, NULL) != expected
            || braid->mr(base, exp, mod, twos, side_mod[0]) != (expected | side_pass[0] << 4)
            || braid->mr(base, exp, mod, twos, side_mod[side]) != (expected | side_pass[side] << 4))
            fail("provider MR or side Euler mask disagrees with pow");
    }
    if (check && mode != STOCK) {
        if (used == 5)
            begin_mr(&r->mr, jobs[4]);
        rsa_mr_variant(base, exp, mod, twos, fn, r, residues);
        for (int i = 0; i < 4; i++)
            if (memcmp(residues[i], jobs[i < used ? i : 0].w->vector_residue, sizeof(MLX_LANE)))
                fail("vector Montgomery residue disagrees with pow");
    }
}

static uint64_t nanos(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &now) != 0)
        fail("clock_gettime");
    return (uint64_t)now.tv_sec * 1000000000 + now.tv_nsec;
}

static void replay(enum mode mode, int group, int rounds, int check)
{
    RUN r = { 0 };
    int quartets = 0, quintets = 0, njobs = group * rounds;
    r.check_residue = check;
    r.side.budget = FACTORS / group * ((njobs + 3) / 4);
    uint64_t start = nanos();
    for (int first = 0; first < FACTORS; first += group) {
        for (int pos = 0; pos < njobs;) {
            JOB jobs[5];
            int left = njobs - pos;
            int fifth = mode == FIFTH ? left >= 5
                      : mode == MIXED && left > 4 * ((left + 4) / 5);
            int used = fifth ? 5 : left < 4 ? left : 4;
            int hitch = (mode == HITCH || mode == MIXED) && !fifth;
            for (int k = 0; k < used; k++) {
                const FACTOR *f = &factors[first + (pos + k) % group];
                jobs[k].f = f;
                jobs[k].w = &f->w[(pos + k) / group];
            }
            batch(&r, jobs, used, mode, hitch, check);
            quintets += fifth;
            quartets += !fifth;
            pos += used;
        }
    }
    uint64_t mr_end = nanos();
    int overlap = r.side.done;
    finish_sides(&r);
    uint64_t end = nanos();
    if (!check)
        printf("%d,%d,%d,%d,%llu,%llu\n", quartets, quintets, r.side.budget,
            overlap, (unsigned long long)(mr_end - start), (unsigned long long)(end - start));
}

int main(int argc, char **argv)
{
    if ((argc == 5 || argc == 6) && strcmp(argv[1], "discover") == 0)
        return rsa_mr_discover(argv[2], argv[3], atoi(argv[4]),
            argc == 6 && strcmp(argv[5], "verify") == 0);
    if (argc != 3 && argc != 5)
        fail("usage: rsa_mr_bench CORPUS check | CORPUS MODE GROUP ROUNDS");
    braid = ossl_mlx_prime_braid();
    if (braid == NULL)
        fail("this benchmark requires AVX-IFMA, BMI2 and ADX");
    solo = braid->short_sieve ? rsa_mr_base_solo : rsa_mr_fast_solo;
    euler = braid->short_sieve ? rsa_mr_base_euler : rsa_mr_fast_euler;
    witness = braid->short_sieve ? rsa_mr_base_witness : rsa_mr_fast_witness;
    scalar_only = braid->short_sieve ? step_0_1 : step_fast_0_1;
    load(argv[1]);
    if (argc == 3 && strcmp(argv[2], "check") == 0) {
        for (int m = STOCK; m <= MIXED; m++)
            replay((enum mode)m, 4, 8, 1);
        return 0;
    }
    if (argc == 5) {
        int group = atoi(argv[3]), rounds = atoi(argv[4]);
        if ((group != 1 && group != 4 && group != 20) || rounds < 1 || rounds > ROUNDS)
            fail("unsupported group size or witness count");
        for (int m = STOCK; m <= MIXED; m++)
            if (strcmp(argv[2], names[m]) == 0) {
                replay((enum mode)m, group, rounds, 0);
                return 0;
            }
    }
    fail("unknown replay mode");
    return 1;
}
