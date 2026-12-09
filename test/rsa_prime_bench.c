/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * Single-core experiment for constructing independent RSA-3072 factors.
 * On an AVX-IFMA Linux host with GMP installed, configure OpenSSL with the
 * benchmark flags, then run make test/rsa_prime_bench.
 * Run without arguments for CRT timings or with --refill [trials] for pool timings.
 * Use --parallel [trials] to compare one and four workers on the segmented sieve.
 * Use --parallel-stock [trials] for the same refill with stock OpenSSL keygen.
 * Use --sieves [trials] for the provider and GMP sieves on identical windows.
 * Use --mark-writes [trials] to replay real window hits with AVX2 bitmap layouts.
 * To include the divisor-specific AMD64 code in that comparison, run
 *   perl providers/implementations/keymgmt/mlx_prime_gaps.pl --x86-64 > fixed.s
 * and build with -DMLX_BENCH_FIXED and the generated object at link time.
 * Use --x86-64-cmov in the generator to replace the per-prime skip branches
 * for primes at least as large as the window with conditional store addresses.
 * --x86-64-fallthrough keeps the branch and moves the rare strike out of line.
 * Use --sieve-table or --sieve-fixed with perf stat for a single method on
 * reproducible windows. --mark-locality varies block reuse in the fixed code.
 * Use --compare-checks [trials] to time arithmetic and randomized RSA checks
 * on the same keys after a one-worker Euler4 refill.
 * Use --filters [trials] for same-candidate scalar Euler, BPSW and MR comparisons.
 * Use --parallel-euler or --parallel-euler4 for pool timings with either Euler filter.
 * Pin runs to one core type, e.g. taskset -c 4-7 test/rsa_prime_bench --parallel-euler4.
 * The four-candidate CRT implementation uses 256-bit AVX-IFMA.
 */
#include <openssl/core_names.h>
#include <openssl/rsa.h>
#include "crypto/evp.h"
#include "providers/implementations/include/prov/mlx_kem.h"
#include "providers/implementations/keymgmt/mlx_prime.h"
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/params.h>
#include "providers/implementations/keymgmt/mlx_sieve_tiles.h"
#include <pthread.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <gmp.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include "crypto/bn/bn_local.h"

#define MAX_FACTOR_BITS 1536
static const int factor_bits = MAX_FACTOR_BITS, mr_rounds = 4;
static OSSL_LIB_CTX *bench_libctx;
#define BATCH 512
#define WHEEL_BOUND 997U
#define SIEVE_BOUND 1000000
#define METHODS 4
#define LANES 4
#define WHEEL_PRIMES 168 /* number of primes <= 997 */
#define RADIX_BITS 40
#define DIGITS ((MAX_FACTOR_BITS + RADIX_BITS - 1) / RADIX_BITS)
#define RADIX (UINT64_C(1) << RADIX_BITS)

static void require(int ok)
{
    if (!ok) {
        ERR_print_errors_fp(stderr);
        abort();
    }
}

static double seconds(void)
{
    struct timespec ts;

    require(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (double)ts.tv_sec + ts.tv_nsec * 1e-9;
}

/* The wheel and its CRT coefficients depend only on the public prime table. */
typedef struct {
    mpz_t modulus, lower, upper, first_lift, lift_count;
    mpz_t coeff[WHEEL_PRIMES];
    uint64_t coeff_digit[DIGITS][WHEEL_PRIMES], modulus_digit[DIGITS];
    uint64_t reciprocal[WHEEL_PRIMES];
    unsigned int prime[WHEEL_PRIMES], count, lift_bits;
} WHEEL;

static void wheel_init(WHEEL *w)
{
    mpz_t t, q;
    size_t written, k;

    mpz_inits(t, q, w->modulus, w->lower, w->upper, w->first_lift,
        w->lift_count, NULL);
    mpz_primorial_ui(w->modulus, WHEEL_BOUND);
    mpz_export(w->modulus_digit, &written, -1, sizeof(uint64_t), 0,
        64 - RADIX_BITS, w->modulus);
    mpz_set_ui(q, 1);
    w->count = 0;
    for (;;) {
        unsigned int i = w->count;

        mpz_nextprime(q, q);
        if (mpz_cmp_ui(q, WHEEL_BOUND) > 0)
            break;
        uint64_t limbs[DIGITS] = { 0 };

        require(i < WHEEL_PRIMES);
        w->prime[i] = mpz_get_ui(q);
        w->reciprocal[i] = RADIX / w->prime[i];
        mpz_init(w->coeff[i]);
        mpz_divexact_ui(w->coeff[i], w->modulus, w->prime[i]);
        mpz_export(limbs, &written, -1, sizeof(uint64_t), 0,
            64 - RADIX_BITS, w->coeff[i]);
        for (k = 0; k < DIGITS; k++)
            w->coeff_digit[k][i] = limbs[k];
        w->count++;
    }
    /* Keep the product of two generated factors at the full modulus width. */
    mpz_setbit(t, 2 * factor_bits - 1);
    mpz_sqrt(w->lower, t);
    mpz_add_ui(w->lower, w->lower, 1);
    mpz_setbit(w->upper, factor_bits);
    mpz_fdiv_q(w->first_lift, w->lower, w->modulus);
    mpz_sub_ui(t, w->upper, 1);
    mpz_fdiv_q(w->lift_count, t, w->modulus);
    mpz_sub(w->lift_count, w->lift_count, w->first_lift);
    mpz_add_ui(w->lift_count, w->lift_count, 1);
    mpz_sub_ui(t, w->lift_count, 1);
    w->lift_bits = (unsigned int)mpz_sizeinbase(t, 2);
    mpz_clears(t, q, NULL);
}

typedef struct {
    unsigned char data[8192];
    size_t used;
    EVP_CIPHER_CTX *replay;
} RANDOM_BYTES;

static unsigned char random_byte(RANDOM_BYTES *r)
{
    if (r->used == sizeof(r->data)) {
        if (r->replay != NULL) {
            static const unsigned char zeros[sizeof(r->data)];
            int bytes;

            require(EVP_EncryptUpdate(r->replay, r->data, &bytes, zeros, sizeof(zeros))
                && bytes == (int)sizeof(zeros));
        } else {
            require(RAND_priv_bytes(r->data, sizeof(r->data)) == 1);
        }
        r->used = 0;
    }
    return r->data[r->used++];
}

/* Rejection removes the bias from reducing a 16-bit draw modulo limit. */
static unsigned int random_below(RANDOM_BYTES *r, unsigned int limit)
{
    unsigned int draw, bound = 65536U - 65536U % limit;

    do {
        draw = (unsigned int)random_byte(r) << 8;
        draw |= random_byte(r);
    } while (draw >= bound);
    return draw % limit;
}

/*
 * For each wheel prime p, M/p permutes the nonzero residues modulo p.
 * Uniform independent digits d_p in [1,p) therefore give a uniform unit
 * modulo M through sum(d_p * M/p) mod M.
 */
typedef uint64_t CRT_INPUT[WHEEL_PRIMES][LANES];

static void crt_gmp(mpz_t out[LANES], const WHEEL *w, CRT_INPUT digits)
{
    unsigned int i, lane;

    for (lane = 0; lane < LANES; lane++) {
        mpz_set_ui(out[lane], 0);
        for (i = 0; i < w->count; i++)
            mpz_addmul_ui(out[lane], w->coeff[i], digits[i][lane]);
        mpz_mod(out[lane], out[lane], w->modulus);
    }
}

/*
 * Compute four independent CRT sums in radix 2^40. A digit product is
 * below 2^50 so a low IFMA multiply-add retains the whole product. The
 * 168 terms per limb fit in 64 bits without intermediate carry propagation.
 * floor(sum(d_p * floor(2^40/p)) / 2^40) underestimates the quotient by
 * at most one since sum(d_p) < 2^40. One final subtraction then suffices.
 */
static void crt_ifma(mpz_t out[LANES], const WHEEL *w, CRT_INPUT digits)
{
    const __m256i zero = _mm256_setzero_si256();
    const __m256i mask = _mm256_set1_epi64x(RADIX - 1);
    const __m256i bias = _mm256_set1_epi64x(INT64_C(1) << 60);
    const __m256i carry_bias = _mm256_srli_epi64(bias, RADIX_BITS);
    __m256i quotient = zero, carry = zero;
    uint64_t words[LANES][DIGITS];
    unsigned int i, k, lane;

    for (i = 0; i < w->count; i++) {
        __m256i v = _mm256_loadu_si256((const __m256i *)digits[i]);

        quotient = _mm256_madd52lo_avx_epu64(quotient, v,
            _mm256_set1_epi64x(w->reciprocal[i]));
    }
    quotient = _mm256_srli_epi64(quotient, RADIX_BITS);
    for (k = 0; k < DIGITS; k++) {
        __m256i sum = zero, qlimb;
        uint64_t digit[LANES];

        for (i = 0; i < w->count; i++) {
            __m256i v = _mm256_loadu_si256((const __m256i *)digits[i]);

            sum = _mm256_madd52lo_avx_epu64(sum, v,
                _mm256_set1_epi64x(w->coeff_digit[k][i]));
        }
        qlimb = _mm256_madd52lo_avx_epu64(zero, quotient,
            _mm256_set1_epi64x(w->modulus_digit[k]));
        sum = _mm256_add_epi64(_mm256_sub_epi64(sum, qlimb), carry);
        _mm256_storeu_si256((__m256i *)digit, _mm256_and_si256(sum, mask));
        /* Convert the logical shift to a signed carry, including borrows. */
        carry = _mm256_sub_epi64(
            _mm256_srli_epi64(_mm256_add_epi64(sum, bias), RADIX_BITS),
            carry_bias);
        for (lane = 0; lane < LANES; lane++)
            words[lane][k] = digit[lane];
    }
    require(_mm256_testz_si256(carry, carry));
    for (lane = 0; lane < LANES; lane++) {
        mpz_import(out[lane], DIGITS, -1, sizeof(uint64_t), 0,
            64 - RADIX_BITS, words[lane]);
        if (mpz_cmp(out[lane], w->modulus) >= 0)
            mpz_sub(out[lane], out[lane], w->modulus);
    }
}

/* Exercise residues immediately above zero and immediately below M. */
static void check_crt_edges(const WHEEL *w)
{
    CRT_INPUT digits;
    mpz_t q, inv, out[LANES], expected[LANES];
    unsigned int i, lane;

    mpz_inits(q, inv, NULL);
    for (lane = 0; lane < LANES; lane++) {
        mpz_inits(out[lane], expected[lane], NULL);
        if (lane < 2)
            mpz_set_ui(expected[lane], lane + 1);
        else
            mpz_sub_ui(expected[lane], w->modulus, lane - 1);
    }
    for (i = 0; i < w->count; i++) {
        mpz_set_ui(q, w->prime[i]);
        require(mpz_invert(inv, w->coeff[i], q) != 0);
        for (lane = 0; lane < LANES; lane++)
            digits[i][lane] = mpz_get_ui(inv)
                * mpz_fdiv_ui(expected[lane], w->prime[i]) % w->prime[i];
    }
    crt_ifma(out, w, digits);
    for (lane = 0; lane < LANES; lane++) {
        require(mpz_cmp(out[lane], expected[lane]) == 0);
        mpz_clears(out[lane], expected[lane], NULL);
    }
    mpz_clears(q, inv, NULL);
}

/* Independent uniform lifts, with rejection at the two interval endpoints. */
static void sample_lift(mpz_t lift, const WHEEL *w, RANDOM_BYTES *r)
{
    unsigned char buf[factor_bits / 8];
    size_t size = (w->lift_bits + 7) / 8, i;

    do {
        for (i = 0; i < size; i++)
            buf[i] = random_byte(r);
        buf[0] &= 0xffu >> (size * 8 - w->lift_bits);
        mpz_import(lift, size, 1, 1, 0, 0, buf);
    } while (mpz_cmp(lift, w->lift_count) >= 0);
    mpz_add(lift, lift, w->first_lift);
    mpz_mul(lift, lift, w->modulus);
}

static void wheel_candidates(mpz_t out[LANES], mpz_t ref[LANES], const WHEEL *w,
    RANDOM_BYTES *r, mpz_t lift, int reverse, double crt_time[2])
{
    CRT_INPUT digits;
    unsigned int i, lane;
    int valid, pass;
    double start;

    do {
        for (i = 0; i < w->count; i++)
            for (lane = 0; lane < LANES; lane++)
                digits[i][lane] = w->prime[i] == MLX_RSA_E ? 2
                    : 1 + random_below(r, w->prime[i] - 1);
        if (ref == NULL)
            crt_ifma(out, w, digits);
        for (pass = 0; ref != NULL && pass < 2; pass++) {
            int vector = (pass + reverse) % 2;

            start = seconds();
            if (vector)
                crt_ifma(out, w, digits);
            else
                crt_gmp(ref, w, digits);
            crt_time[vector] += seconds() - start;
        }
        valid = 1;
        for (lane = 0; lane < LANES; lane++) {
            if (ref != NULL)
                require(mpz_cmp(out[lane], ref[lane]) == 0);
            sample_lift(lift, w, r);
            mpz_add(out[lane], out[lane], lift);
            if (mpz_cmp(out[lane], w->lower) < 0 || mpz_cmp(out[lane], w->upper) >= 0)
                valid = 0;
        }
    } while (!valid);
}

static void tree_sieve(mpz_t tree[], mpz_t rem[], const mpz_t product,
    unsigned char alive[], mpz_t scratch)
{
    int i;

    for (i = BATCH - 1; i > 0; i--)
        mpz_mul(tree[i], tree[2 * i], tree[2 * i + 1]);
    mpz_mod(rem[1], product, tree[1]);
    for (i = 2; i < 2 * BATCH; i++)
        mpz_mod(rem[i], rem[i / 2], tree[i]);
    for (i = 0; i < BATCH; i++) {
        mpz_gcd(scratch, tree[BATCH + i], rem[BATCH + i]);
        alive[i] = mpz_cmp_ui(scratch, 1) == 0;
    }
}

static int miller_rabin(const BIGNUM *n, int rounds, BN_CTX *ctx)
{
    int status;

    require(ossl_bn_miller_rabin_is_prime(n, rounds, ctx, NULL, 0, &status));
    return status == BN_PRIMETEST_PROBABLY_PRIME;
}

/* The paired IFMA kernel computes the expensive first round for two moduli. */
static void test_pair(BIGNUM *n[2], BN_CTX *ctx, unsigned char result[2])
{
    BIGNUM *base[2], *d[2], *z[2], *minus_one[2], *range;
    int i, j, twos[2];

    BN_CTX_start(ctx);
    range = BN_CTX_get(ctx);
    for (i = 0; i < 2; i++) {
        base[i] = BN_CTX_get(ctx);
        d[i] = BN_CTX_get(ctx);
        z[i] = BN_CTX_get(ctx);
        minus_one[i] = BN_CTX_get(ctx);
        require(minus_one[i] != NULL && BN_copy(minus_one[i], n[i]) != NULL
            && BN_sub_word(minus_one[i], 1) && BN_copy(range, n[i]) != NULL
            && BN_sub_word(range, 3) && BN_priv_rand_range_ex(base[i], range, 0, ctx)
            && BN_add_word(base[i], 2));
        for (twos[i] = 1; !BN_is_bit_set(minus_one[i], twos[i]); twos[i]++)
            continue;
        require(BN_rshift(d[i], minus_one[i], twos[i]));
    }
    require(BN_mod_exp_mont_consttime_x2(z[0], base[0], d[0], n[0], NULL,
        z[1], base[1], d[1], n[1], NULL, ctx));
    for (i = 0; i < 2; i++) {
        int pass = BN_is_one(z[i]) || BN_cmp(z[i], minus_one[i]) == 0;

        for (j = 1; !pass && j < twos[i]; j++) {
            require(BN_mod_sqr(z[i], z[i], n[i], ctx));
            pass = BN_cmp(z[i], minus_one[i]) == 0;
        }
        result[i] = pass && miller_rabin(n[i], mr_rounds - 1, ctx);
    }
    BN_CTX_end(ctx);
}

static void classify(BIGNUM *numbers[], const unsigned char alive[],
    int paired, BN_CTX *ctx, unsigned char result[])
{
    int first = -1, i;

    memset(result, 0, BATCH);
    for (i = 0; i < BATCH; i++) {
        if (!alive[i])
            continue;
        if (!paired) {
            result[i] = miller_rabin(numbers[i], mr_rounds, ctx);
        } else if (first < 0) {
            first = i;
        } else {
            BIGNUM *n[2] = { numbers[first], numbers[i] };
            unsigned char pass[2];

            test_pair(n, ctx, pass);
            result[first] = pass[0];
            result[i] = pass[1];
            first = -1;
        }
    }
    if (first >= 0)
        result[first] = miller_rabin(numbers[first], mr_rounds, ctx);
}

static int compare_crt(void)
{
    static const char *const names[] = {
        "CRT + scalar MR", "CRT + paired MR", "CRT + tree + scalar MR",
        "CRT + tree + paired MR"
    };
    static WHEEL w;
    RANDOM_BYTES rng = { .used = sizeof(rng.data) };
    BN_CTX *ctx = BN_CTX_secure_new();
    BIGNUM *numbers[BATCH];
    mpz_t tree[2 * BATCH], rem[2 * BATCH], product, residue, lift, ref[LANES];
    unsigned char alive[BATCH], expected[BATCH], result[BATCH], buf[factor_bits / 8];
    double crt_time[2] = { 0, 0 };
    double construct = 0, screening[METHODS] = { 0 }, testing[METHODS] = { 0 };
    double start = seconds(), setup;
    unsigned long accepted = 0;
    const int batches = 32;
    int block, pass, m, i;

    require(ctx != NULL);
    wheel_init(&w);
    check_crt_edges(&w);
    for (i = 0; i < LANES; i++)
        mpz_init(ref[i]);
    mpz_inits(product, residue, lift, NULL);
    mpz_primorial_ui(product, SIEVE_BOUND);
    mpz_divexact(product, product, w.modulus);
    for (i = 0; i < 2 * BATCH; i++)
        mpz_inits(tree[i], rem[i], NULL);
    for (i = 0; i < BATCH; i++) {
        numbers[i] = BN_new();
        require(numbers[i] != NULL);
        BN_set_flags(numbers[i], BN_FLG_CONSTTIME);
    }
    setup = seconds() - start;
    for (block = 0; block < batches; block++) {
        start = seconds();
        for (i = 0; i < BATCH; i += LANES)
            wheel_candidates(&tree[BATCH + i], ref, &w, &rng, lift,
                block + i / LANES, crt_time);
        for (i = 0; i < BATCH; i++) {
            size_t bytes;

            mpz_export(buf, &bytes, 1, 1, 0, 0, tree[BATCH + i]);
            require(bytes == sizeof(buf) && BN_bin2bn(buf, bytes, numbers[i]) != NULL);
        }
        construct += seconds() - start;
        for (pass = 0; pass < METHODS; pass++) {
            m = (pass + block) % METHODS;
            start = seconds();
            if (m >= 2)
                tree_sieve(tree, rem, product, alive, residue);
            else
                memset(alive, 1, sizeof(alive));
            screening[m] += seconds() - start;
            start = seconds();
            classify(numbers, alive, m % 2, ctx, result);
            testing[m] += seconds() - start;
            if (pass == 0)
                memcpy(expected, result, sizeof(result));
            else
                require(memcmp(result, expected, sizeof(result)) == 0);
        }
        for (i = 0; i < BATCH; i++) {
            if (expected[i]) {
                require(BN_check_prime(numbers[i], ctx, NULL) == 1);
                accepted++;
            }
        }
    }
    require(accepted != 0);
    construct -= crt_time[0] + crt_time[1];
    printf("CRT reconstruction (same inputs): GMP %.3f ms/prime, AVX-IFMA %.3f ms/prime\n",
        1000 * crt_time[0] / accepted, 1000 * crt_time[1] / accepted);
    printf("%d candidates, %lu accepted primes, %.2f ms one-time setup\n",
        batches * BATCH, accepted, 1000 * setup);
    for (m = 0; m < METHODS; m++)
        printf("%s: %.2f ms/prime (%.2f construct, %.2f sieve, %.2f test)\n",
            names[m], 1000 * (construct + crt_time[m % 2] + screening[m] + testing[m]) / accepted,
            1000 * (construct + crt_time[m % 2]) / accepted, 1000 * screening[m] / accepted,
            1000 * testing[m] / accepted);
    for (i = 0; i < BATCH; i++)
        BN_clear_free(numbers[i]);
    for (i = 0; i < 2 * BATCH; i++)
        mpz_clears(tree[i], rem[i], NULL);
    for (i = 0; i < LANES; i++)
        mpz_clear(ref[i]);
    for (i = 0; i < (int)w.count; i++)
        mpz_clear(w.coeff[i]);
    mpz_clears(product, residue, lift, w.modulus, w.lower, w.upper,
        w.first_lift, w.lift_count, NULL);
    BN_CTX_free(ctx);
    return 0;
}


/* The linker substitutes only the RSA factor search in the hybrid generator. */
enum refill_method {
    STOCK, TREE_MR, TREE_BPSW, SEGMENT_MR, SEGMENT_BPSW, SEGMENT_EULER,
    SEGMENT_EULER4, METHOD_COUNT
};
#define POOL_KEYS 8
#define SEGMENT_ODDS MLX_PRIME_WINDOW

typedef struct {
    unsigned long product;
    size_t end;
} PRIME_GROUP;
static struct {
    WHEEL wheel;
    mpz_t product;
    unsigned int *primes;
    PRIME_GROUP *groups;
    size_t group_count;
    size_t prime_count;
} tables;

static _Thread_local struct {
    enum refill_method method;
    RANDOM_BYTES rng;
    mpz_t tree[2 * BATCH], rem[2 * BATCH], scratch, lift, origin;
    unsigned char alive[BATCH], marked[SEGMENT_ODDS];
    size_t cursor;
    unsigned long tested, factors;
    double sieve_time, test_time;
    int in_rsa_keygen, in_hybrid_keygen;
    unsigned long full_exps, prime_checks;
    double rsa_time, full_exp_time;
} refill;

static void setup_refill(void)
{
    unsigned char *composite = OPENSSL_zalloc(SIEVE_BOUND + 1);
    unsigned int i, j;

    require(composite != NULL);
    tables.primes = OPENSSL_malloc((SIEVE_BOUND + 1) * sizeof(*tables.primes));
    require(tables.primes != NULL);
    for (i = 2; i <= SIEVE_BOUND; i++) {
        if (composite[i])
            continue;
        if (i > 2)
            tables.primes[tables.prime_count++] = i;
        if (i <= SIEVE_BOUND / i)
            for (j = i * i; j <= SIEVE_BOUND; j += i)
                composite[j] = 1;
    }
    OPENSSL_free(composite);
    tables.groups = OPENSSL_malloc(tables.prime_count * sizeof(*tables.groups));
    require(tables.groups != NULL);
    for (size_t k = 0; k < tables.prime_count;) {
        unsigned long product = 1;

        while (k < tables.prime_count && product <= ULONG_MAX / tables.primes[k])
            product *= tables.primes[k++];
        tables.groups[tables.group_count++] = (PRIME_GROUP){ product, k };
    }
    wheel_init(&tables.wheel);
    mpz_init(tables.product);
    mpz_primorial_ui(tables.product, SIEVE_BOUND);
    mpz_divexact(tables.product, tables.product, tables.wheel.modulus);
}

static void setup_worker(void)
{
    for (size_t i = 0; i < 2 * BATCH; i++)
        mpz_inits(refill.tree[i], refill.rem[i], NULL);
    mpz_inits(refill.scratch, refill.lift, refill.origin, NULL);
    refill.rng.used = sizeof(refill.rng.data);
}

static void cleanup_worker(void)
{
    for (size_t i = 0; i < 2 * BATCH; i++)
        mpz_clears(refill.tree[i], refill.rem[i], NULL);
    mpz_clears(refill.scratch, refill.lift, refill.origin, NULL);
    OPENSSL_cleanse(&refill.rng, sizeof(refill.rng));
}

static void next_tree_block(void)
{
    size_t i;

    for (i = 0; i < BATCH; i += LANES)
        wheel_candidates(&refill.tree[BATCH + i], NULL, &tables.wheel,
            &refill.rng, refill.lift, 0, NULL);
    tree_sieve(refill.tree, refill.rem, tables.product, refill.alive, refill.scratch);
    refill.cursor = 0;
}

static void to_bn(BIGNUM *bn, const mpz_t z)
{
    unsigned char buf[factor_bits / 8];
    size_t size;

    require(mpz_sizeinbase(z, 2) == (size_t)factor_bits);
    mpz_export(buf, &size, 1, 1, 0, 0, z);
    require(BN_bin2bn(buf, size, bn) != NULL);
    OPENSSL_cleanse(buf, sizeof(buf));
}

#define FACTOR_WORDS (factor_bits / BN_BITS2)

/* Select x or 2*x mod n with a full-word mask. Input and output may alias. */
static void double_if(BN_ULONG out[], const BN_ULONG x[], const BN_ULONG n[],
    BN_ULONG bit)
{
    BN_ULONG sum[FACTOR_WORDS], reduced[FACTOR_WORDS];
    BN_ULONG carry = bn_add_words(sum, x, x, FACTOR_WORDS);
    BN_ULONG borrow = bn_sub_words(reduced, sum, n, FACTOR_WORDS);
    BN_ULONG keep_sum = 0 - (borrow & (carry ^ 1));
    BN_ULONG take = 0 - bit;

    for (int i = 0; i < FACTOR_WORDS; i++)
        out[i] = (x[i] & ~take)
            | (take & ((sum[i] & keep_sum) | (reduced[i] & ~keep_sum)));
}

/* For full-width odd n, R = 2^factor_bits gives R mod n = R-n.
 * Equal input pointers select OpenSSL's dedicated assembly squarer. */
static int euler2(const mpz_t candidate)
{
    BN_ULONG n[FACTOR_WORDS], one[MAX_FACTOR_BITS / BN_BITS2] = { 0 }, x[FACTOR_WORDS];
    BN_ULONG tmp[FACTOR_WORDS], n0 = 1, diff = 0;
    size_t words;

    mpz_export(n, &words, -1, sizeof(n[0]), 0, 0, candidate);
    require(words == (size_t)FACTOR_WORDS && (n[0] & 1) != 0
        && (n[FACTOR_WORDS - 1] >> (BN_BITS2 - 1)) != 0);
    for (int i = 0; i < 6; i++)
        n0 *= 2 - n[0] * n0;
    n0 = 0 - n0;
    bn_sub_words(one, one, n, FACTOR_WORDS);
    double_if(x, one, n, 1);
    /* (n-1)/2 is n shifted right once. Its top bit is always set. */
    for (int i = factor_bits - 2; i >= 1; i--) {
        require(bn_mul_mont(tmp, x, x, n, &n0, FACTOR_WORDS));
        double_if(x, tmp, n, (n[i / BN_BITS2] >> (i % BN_BITS2)) & 1);
    }
    /* (2/n) is negative for n = 3 or 5 mod 8. */
    BN_ULONG neg = 0 - (((n[0] >> 1) ^ (n[0] >> 2)) & 1);
    bn_sub_words(tmp, n, one, FACTOR_WORDS);
    for (int i = 0; i < FACTOR_WORDS; i++)
        diff |= x[i] ^ ((one[i] & ~neg) | (tmp[i] & neg));
    return diff == 0;
}

void rsa_bench_euler2_x4(mpz_t candidates[4], unsigned char passed[4],
    mpz_t mont_results[4], int bits);

static void check_euler2(void)
{
    mpz_t n, base, exponent, ref;
    mpz_t lanes[4], expected_mont[4], actual_mont[4];
    unsigned char expected[4], actual[4];
    unsigned char bytes[factor_bits / 8];

    mpz_inits(n, base, exponent, ref, NULL);
    mpz_set_ui(base, 2);
    for (int i = 0; i < 4; i++)
        mpz_inits(lanes[i], expected_mont[i], actual_mont[i], NULL);
    for (int i = 0; i < 128; i++) {
        require(RAND_priv_bytes(bytes, sizeof(bytes)));
        bytes[0] |= 0x80;
        bytes[sizeof(bytes) - 1] |= 1;
        mpz_import(n, sizeof(bytes), 1, 1, 0, 0, bytes);
        if ((i + i / 4) % 2 == 0)
            mpz_nextprime(n, n);
        mpz_fdiv_q_2exp(exponent, n, 1);
        mpz_powm(ref, base, exponent, n);
        mpz_mul_2exp(expected_mont[i % 4], ref, ((factor_bits + 51) / 52) * 52);
        mpz_mod(expected_mont[i % 4], expected_mont[i % 4], n);
        if (mpz_jacobi(base, n) < 0)
            mpz_sub(ref, n, ref);
        expected[i % 4] = mpz_cmp_ui(ref, 1) == 0;
        require(euler2(n) == expected[i % 4]);
        mpz_set(lanes[i % 4], n);
        if (i % 4 == 3) {
            rsa_bench_euler2_x4(lanes, actual, actual_mont, factor_bits);
            for (int lane = 0; lane < 4; lane++)
                require(mpz_cmp(actual_mont[lane], expected_mont[lane]) == 0);
            require(memcmp(actual, expected, 4) == 0);
        }
    }
    for (int i = 0; i < 4; i++)
        mpz_clears(lanes[i], expected_mont[i], actual_mont[i], NULL);
    mpz_clears(n, base, exponent, ref, NULL);
}

static int accepts_factor(BIGNUM *p, const mpz_t candidate, BN_CTX *ctx)
{
    refill.tested++;
    if (refill.method == SEGMENT_EULER && !euler2(candidate))
        return 0;
    if ((refill.method == TREE_BPSW || refill.method == SEGMENT_BPSW)
        && !mpz_probab_prime_p(candidate, 24))
        return 0;
    to_bn(p, candidate);
    return miller_rabin(p, mr_rounds, ctx);
}

/* Each factor gets an independent random interval; discard it on success. */
static void draw_segment(void)
{
    unsigned char buf[factor_bits / 8];
    size_t i;

    do {
        for (i = 0; i < sizeof(buf); i++)
            buf[i] = random_byte(&refill.rng);
        buf[0] |= 0x80;
        buf[sizeof(buf) - 1] |= 1;
        mpz_import(refill.origin, sizeof(buf), 1, 1, 0, 0, buf);
        mpz_add_ui(refill.scratch, refill.origin, 2 * (SEGMENT_ODDS - 1));
    } while (mpz_cmp(refill.origin, tables.wheel.lower) < 0
        || mpz_cmp(refill.scratch, tables.wheel.upper) >= 0);
    OPENSSL_cleanse(buf, sizeof(buf));
}

static void mark_segment(void)
{
    size_t i;
    memset(refill.marked, 0, sizeof(refill.marked));
    /* Exclude candidates congruent to 1 mod e in this odd-number window. */
    unsigned int off = (MLX_RSA_E + 1u - mpz_fdiv_ui(refill.origin, MLX_RSA_E)) % MLX_RSA_E;
    if (off & 1)
        off += MLX_RSA_E;
    for (off /= 2; off < SEGMENT_ODDS; off += MLX_RSA_E)
        refill.marked[off] = 1;
    i = 0;
    for (size_t g = 0; g < tables.group_count; g++) {
        /* One wide remainder supplies several machine-word remainders. */
        unsigned long rem = mpz_fdiv_ui(refill.origin, tables.groups[g].product);

        while (i < tables.groups[g].end) {
            unsigned int p = tables.primes[i++];
            unsigned int offset = rem % p;

            if (offset != 0)
                offset = p - offset;
            if (offset & 1)
                offset += p;
            for (offset /= 2; offset < SEGMENT_ODDS; offset += p)
                refill.marked[offset] = 1;
        }
    }
}

static void sieve_segment(void)
{
    draw_segment();
    mark_segment();
}

#ifdef MLX_BENCH_FIXED
void rsa_bench_mark_fixed(size_t block, const uint64_t sums[], unsigned char excluded[]);

/* Profile either full sieve by replaying the same benchmark-only windows. */
static void profile_sieve(int trials, int fixed)
{
    const unsigned char seed[32] = { 0 }, iv[16] = { 0 };
    unsigned char marked[SEGMENT_ODDS];
    BIGNUM *base = BN_new();

    refill.rng.replay = EVP_CIPHER_CTX_new();
    require(base != NULL && refill.rng.replay != NULL
        && EVP_EncryptInit_ex(refill.rng.replay, EVP_chacha20(), NULL, seed, iv));
    for (int i = 0; i < trials; i++) {
        draw_segment();
        to_bn(base, refill.origin);
        if (fixed)
            require(ossl_mlx_sieve_precomputed(base, marked, factor_bits, rsa_bench_mark_fixed));
        else
            require(ossl_mlx_sieve(base, marked, factor_bits));
    }
    BN_free(base);
    EVP_CIPHER_CTX_free(refill.rng.replay);
    refill.rng.replay = NULL;
}

/* Every traversal runs the same (code block, input row) pairs and strikes
 * the same bitmap. Only the number of blocks visited before reuse changes. */
static void compare_mark_locality(int trials)
{
    const size_t blocks = (tables.prime_count + MLX_SIEVE_CHUNK - 1) / MLX_SIEVE_CHUNK;
    const size_t tiles[] = { 1, 8, 64, 256, blocks };
    enum { rows = 16, sizes = sizeof(tiles) / sizeof(tiles[0]) };
    uint64_t sums[rows][MLX_SIEVE_CHUNK];
    unsigned char marked[SEGMENT_ODDS];
    double times[sizes] = { 0 };

    require(RAND_bytes((unsigned char *)sums, sizeof(sums)));
    for (int row = 0; row < rows; row++)
        for (size_t k = 0; k < MLX_SIEVE_CHUNK; k++)
            sums[row][k] &= (UINT64_C(1) << 55) - 1;
    for (int trial = 0; trial <= trials; trial++) {
        for (int pass = 0; pass < sizes; pass++) {
            int index = (trial + pass) % sizes;
            size_t tile = tiles[index];
            double start;

            memset(marked, 0, sizeof(marked));
            start = seconds();
            for (size_t first = 0; first < blocks; first += tile) {
                size_t end = first + tile < blocks ? first + tile : blocks;

                for (int row = 0; row < rows; row++)
                    for (size_t b = first; b < end; b++)
                        rsa_bench_mark_fixed(b, sums[row], marked);
            }
            if (trial != 0)
                times[index] += seconds() - start;
        }
    }
    for (int i = 0; i < sizes; i++)
        printf("%zu blocks before reuse, %.3f ms per window (marking only)\n",
            tiles[i], 1000 * times[i] / (rows * trials));
}
#endif

/* Select a destination tile and OR in every lane that targets it. */
static inline void mark_sparse_tiles(__m256i tiles[], __m256i first, const uint32_t primes[],
    unsigned int active)
{
    const __m256i one = _mm256_set1_epi64x(1), limit = _mm256_set1_epi64x(SEGMENT_ODDS);
    const __m256i p = _mm256_cvtepu32_epi64(_mm_loadu_si128((const __m128i *)primes));

    do {
        __m256i word = _mm256_srli_epi64(first, 6);
        __m256i select = _mm256_set1_epi32(2 * __builtin_ctz(active));
        unsigned int tile = _mm256_cvtsi256_si32(_mm256_permutevar8x32_epi32(word, select));
        __m256i match = _mm256_cmpeq_epi64(word, _mm256_set1_epi64x(tile));
        __m256i bit = _mm256_sllv_epi64(one, first & _mm256_set1_epi64x(63));

        tiles[tile] |= bit & match;
        first += p & match;
        active = _mm256_movemask_pd(_mm256_castsi256_pd(_mm256_cmpgt_epi64(limit, first)));
    } while (active);
}

enum mark_layout { BYTE_STORES, DENSE_TILES, ALL_TILES, MARK_LAYOUT_COUNT };

static void replay_mark_writes(enum mark_layout layout, const MLX_DENSE_GROUP dense[MLX_DENSE_GROUPS],
    const uint32_t first[], const uint32_t primes[], size_t count, unsigned int e, unsigned char out[])
{
    __m256i tiles[MLX_MARK_TILES];
    size_t i = 0;

    if (layout == BYTE_STORES) {
        memset(out, 0, SEGMENT_ODDS);
    } else {
        __m256i next[MLX_DENSE_GROUPS];

        for (int g = 0; g < MLX_DENSE_GROUPS; g++)
            next[g] = _mm256_cvtepu32_epi64(_mm_loadu_si128((const __m128i *)(first + 4 * g)));
        for (int t = 0; t < MLX_MARK_TILES; t++) {
            __m256i marks = mlx_next_dense_tile(dense, next);

            if (layout == DENSE_TILES)
                mlx_store_tile(out + 64 * t, marks);
            else
                tiles[t] = marks;
        }
        i = 4 * MLX_DENSE_GROUPS;
    }
    for (; i < count; i += 4) {
        __m256i v = _mm256_cvtepu32_epi64(_mm_loadu_si128((const __m128i *)(first + i)));
        __m256i hit = _mm256_cmpgt_epi64(_mm256_set1_epi64x(SEGMENT_ODDS), v);
        unsigned int active = _mm256_movemask_pd(_mm256_castsi256_pd(hit));

        if (!active)
            continue;
        if (layout == ALL_TILES) {
            mark_sparse_tiles(tiles, v, primes + i, active);
        } else {
            do {
                unsigned int lane = __builtin_ctz(active);

                for (unsigned int k = first[i + lane]; k < SEGMENT_ODDS; k += primes[i + lane])
                    out[k] = 1;
                active &= active - 1;
            } while (active);
        }
    }
    if (layout == ALL_TILES) {
        for (int t = 0; t < MLX_MARK_TILES; t++)
            mlx_store_tile(out + 64 * t, tiles[t]);
    }
    for (; e < SEGMENT_ODDS; e += MLX_RSA_E)
        out[e] = 1;
}

static void compare_mark_writes(int trials)
{
    static const char *names[] = { "scalar bytes", "dense SIMD + sparse bytes", "all SIMD tiles" };
    const size_t count = (tables.prime_count + 3) / 4 * 4;
    uint32_t *first = OPENSSL_malloc(count * sizeof(*first));
    uint32_t *primes = OPENSSL_malloc(count * sizeof(*primes));
    unsigned char marked[SEGMENT_ODDS];
    double times[MARK_LAYOUT_COUNT] = { 0 };
    MLX_DENSE_GROUP dense[MLX_DENSE_GROUPS];

    require(first != NULL && primes != NULL);
    for (int g = 0; g < MLX_DENSE_GROUPS; g++)
        mlx_dense_group_init(dense + g, tables.primes + 4 * g);
    for (size_t i = 0; i < count; i++)
        primes[i] = tables.primes[i < tables.prime_count ? i : tables.prime_count - 1];
    for (int t = 0; t <= trials; t++) {
        draw_segment();
        mark_segment();
        for (size_t i = 0; i < count; i++) {
            unsigned int p = primes[i];
            unsigned int r = mpz_fdiv_ui(refill.origin, p);
            unsigned int d = r ? p - r : 0;

            first[i] = (d + ((d & 1) ? p : 0)) / 2;
        }
        unsigned int e = (MLX_RSA_E + 1u - mpz_fdiv_ui(refill.origin, MLX_RSA_E)) % MLX_RSA_E;
        e = (e + ((e & 1) ? MLX_RSA_E : 0)) / 2;

        for (int pass = 0; pass < MARK_LAYOUT_COUNT; pass++) {
            int layout = (t + pass) % MARK_LAYOUT_COUNT;
            double start = seconds();

            replay_mark_writes(layout, dense, first, primes, count, e, marked);
            if (t != 0)
                times[layout] += seconds() - start;
            require(memcmp(marked, refill.marked, sizeof(marked)) == 0);
        }
    }
    for (int m = 0; m < MARK_LAYOUT_COUNT; m++)
        printf("%s %.2f us/window (%d windows, marking and byte output)\n",
            names[m], 1e6 * times[m] / trials, trials);
    OPENSSL_free(primes);
    OPENSSL_clear_free(first, count * sizeof(*first));
}

static void compare_sieves(int trials)
{
    unsigned char marked[SEGMENT_ODDS], previous[SEGMENT_ODDS], bytes[SEGMENT_ODDS];
    BIGNUM *base = BN_secure_new();
    double provider_time = 0, byte_time = 0, previous_time = 0, gmp_time = 0;
#ifdef MLX_BENCH_FIXED
    unsigned char fixed[SEGMENT_ODDS];
    double fixed_time = 0;
    const int methods = 5;
#else
    const int methods = 4;
#endif

    require(base != NULL);
    for (int i = 0; i <= trials; i++) {
        draw_segment();
        to_bn(base, refill.origin);
        for (int pass = 0; pass < methods; pass++) {
            int method = (i / 2 + (i % 2 ? methods - 1 - pass : pass)) % methods;
            double start = seconds();

#ifdef MLX_BENCH_FIXED
            if (method == 4) {
                require(ossl_mlx_sieve_precomputed(base, fixed, factor_bits, rsa_bench_mark_fixed));
                if (i != 0)
                    fixed_time += seconds() - start;
                continue;
            }
#endif
            if (method == 0) {
                require(ossl_mlx_sieve_mixed_marks(base, marked, factor_bits));
                if (i != 0)
                    provider_time += seconds() - start;
            } else if (method == 2) {
                require(ossl_mlx_sieve_precomputed(base, previous, factor_bits, NULL));
                if (i != 0)
                    previous_time += seconds() - start;
            } else if (method == 3) {
                require(ossl_mlx_sieve(base, bytes, factor_bits));
                if (i != 0)
                    byte_time += seconds() - start;
            } else {
                mark_segment();
                if (i != 0)
                    gmp_time += seconds() - start;
            }
        }
        require(memcmp(marked, refill.marked, sizeof(marked)) == 0);
        require(memcmp(marked, previous, sizeof(marked)) == 0);
        require(memcmp(marked, bytes, sizeof(marked)) == 0);
#ifdef MLX_BENCH_FIXED
        require(memcmp(fixed, marked, sizeof(marked)) == 0);
#endif
    }
    printf("%d identical %d-bit windows; mixed stores %.3f ms, byte stores %.3f ms, "
           "scalar marking %.3f ms, GMP %.3f ms per window\n",
        trials, factor_bits, 1000 * provider_time / trials, 1000 * byte_time / trials,
        1000 * previous_time / trials, 1000 * gmp_time / trials);
#ifdef MLX_BENCH_FIXED
    printf("divisor-specific machine code %.3f ms per window\n", 1000 * fixed_time / trials);
    OPENSSL_cleanse(fixed, sizeof(fixed));
#endif
    OPENSSL_cleanse(marked, sizeof(marked));
    OPENSSL_cleanse(previous, sizeof(previous));
    OPENSSL_cleanse(bytes, sizeof(bytes));
    BN_clear_free(base);
}

/* Return the earliest accepted factor in the window, including a short tail. */
static int scan_four(BIGNUM *p, BN_CTX *ctx)
{
    mpz_t candidates[4];
    unsigned char pass[4];
    int found = 0, used = 0;

    for (int lane = 0; lane < 4; lane++)
        mpz_init(candidates[lane]);
    for (int i = 0; i <= SEGMENT_ODDS; i++) {
        if (i < SEGMENT_ODDS && !refill.marked[i])
            mpz_add_ui(candidates[used++], refill.origin, 2 * i);
        if (used == 0 || (used < 4 && i < SEGMENT_ODDS))
            continue;
        for (int lane = used; lane < 4; lane++)
            mpz_set(candidates[lane], candidates[0]);
        rsa_bench_euler2_x4(candidates, pass, NULL, factor_bits);
        refill.tested += used;
        for (int lane = 0; lane < used; lane++) {
            if (pass[lane]) {
                to_bn(p, candidates[lane]);
                if ((found = miller_rabin(p, mr_rounds, ctx)))
                    break;
            }
        }
        if (found)
            break;
        used = 0;
    }
    for (int lane = 0; lane < 4; lane++)
        mpz_clear(candidates[lane]);
    return found;
}

int __real_ossl_bn_rsa_fips186_5_gen_prob_primes(BIGNUM *, BIGNUM *,
    BIGNUM *, BIGNUM *, const BIGNUM *, const BIGNUM *, const BIGNUM *, int,
    const BIGNUM *, BN_CTX *, BN_GENCB *, uint32_t);

static int bench_factor(BIGNUM *p, BIGNUM *xp, BN_CTX *ctx)
{
    if (refill.method >= SEGMENT_MR) {
        for (;;) {
            double start = seconds();

            sieve_segment();
            refill.sieve_time += seconds() - start;
            start = seconds();
            if (xp != NULL)
                to_bn(xp, refill.origin);
            if (refill.method == SEGMENT_EULER4) {
                int found = scan_four(p, ctx);

                refill.test_time += seconds() - start;
                if (found)
                    return 1;
                continue;
            }
            for (size_t i = 0; i < SEGMENT_ODDS; i++) {
                if (refill.marked[i])
                    continue;
                mpz_add_ui(refill.scratch, refill.origin, 2 * i);
                if (accepts_factor(p, refill.scratch, ctx)) {
                    refill.test_time += seconds() - start;
                    return 1;
                }
            }
            refill.test_time += seconds() - start;
        }
    }
    for (;;) {
        if (refill.cursor == BATCH)
            next_tree_block();
        size_t i = refill.cursor++;

        if (refill.alive[i] && accepts_factor(p, refill.tree[BATCH + i], ctx))
            return xp == NULL || BN_copy(xp, p) != NULL;
    }
}

int __wrap_ossl_bn_rsa_fips186_5_gen_prob_primes(BIGNUM *p, BIGNUM *xp,
    BIGNUM *p1, BIGNUM *p2, const BIGNUM *x, const BIGNUM *x1, const BIGNUM *x2,
    int bits, const BIGNUM *e, BN_CTX *ctx, BN_GENCB *cb, uint32_t c)
{
    refill.factors++;
    if (refill.method == STOCK)
        return __real_ossl_bn_rsa_fips186_5_gen_prob_primes(p, xp, p1, p2,
            x, x1, x2, bits, e, ctx, cb, c);
    require(bits == 3072 && BN_is_word(e, MLX_RSA_E) && c == 0 && xp != NULL
        && p1 == NULL && p2 == NULL && x == NULL && x1 == NULL && x2 == NULL);
    return bench_factor(p, xp, ctx);
}

int __real_BN_generate_prime_ex2(BIGNUM *, int, int, const BIGNUM *,
    const BIGNUM *, BN_GENCB *, BN_CTX *);

int __wrap_BN_generate_prime_ex2(BIGNUM *p, int bits, int safe, const BIGNUM *add,
    const BIGNUM *rem, BN_GENCB *cb, BN_CTX *ctx)
{
    if (refill.in_rsa_keygen && bits == factor_bits && !safe && add == NULL && rem == NULL) {
        refill.factors++;
        if (refill.method != STOCK)
            return bench_factor(p, NULL, ctx);
    }
    return __real_BN_generate_prime_ex2(p, bits, safe, add, rem, cb, ctx);
}

int __real_ossl_rsa_generate_multi_prime_key(RSA *, int, int, BIGNUM *,
    BN_GENCB *, uint32_t, uint32_t);

int __wrap_ossl_rsa_generate_multi_prime_key(RSA *rsa, int bits, int primes,
    BIGNUM *e, BN_GENCB *cb, uint32_t a, uint32_t b)
{
    double start = seconds();
    int ok;

    refill.in_rsa_keygen = 1;
    ok = __real_ossl_rsa_generate_multi_prime_key(rsa, bits, primes, e, cb, a, b);
    refill.in_rsa_keygen = 0;
    refill.rsa_time += seconds() - start;
    return ok;
}

int __real_BN_mod_exp(BIGNUM *, const BIGNUM *, const BIGNUM *, const BIGNUM *,
    BN_CTX *);

int __wrap_BN_mod_exp(BIGNUM *r, const BIGNUM *a, const BIGNUM *p,
    const BIGNUM *m, BN_CTX *ctx)
{
    if (refill.in_rsa_keygen && BN_num_bits(m) == 3072) {
        double start = seconds();
        int ok = __real_BN_mod_exp(r, a, p, m, ctx);

        refill.full_exp_time += seconds() - start;
        refill.full_exps++;
        return ok;
    }
    return __real_BN_mod_exp(r, a, p, m, ctx);
}

int __real_BN_check_prime(const BIGNUM *, BN_CTX *, BN_GENCB *);

int __wrap_BN_check_prime(const BIGNUM *p, BN_CTX *ctx, BN_GENCB *cb)
{
    if (refill.in_hybrid_keygen)
        refill.prime_checks++;
    return __real_BN_check_prime(p, ctx, cb);
}

static EVP_PKEY *generate_hybrid(void)
{
    unsigned long before = refill.factors;
    EVP_PKEY *key;

    refill.in_hybrid_keygen = 1;
    key = EVP_PKEY_Q_keygen(bench_libctx, NULL, "RSA3072MLKEM768");
    refill.in_hybrid_keygen = 0;

    require(key != NULL && refill.factors - before >= 2);
    return key;
}

static void check_hybrid(EVP_PKEY *key)
{
    unsigned char ct[384 + 1088], shared[64], recovered[64];
    size_t clen = sizeof(ct), slen = sizeof(shared), rlen = sizeof(recovered);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(bench_libctx, key, NULL);

    require(ctx != NULL && EVP_PKEY_encapsulate_init(ctx, NULL) > 0
        && EVP_PKEY_encapsulate(ctx, ct, &clen, shared, &slen) > 0
        && EVP_PKEY_decapsulate_init(ctx, NULL) > 0
        && EVP_PKEY_decapsulate(ctx, recovered, &rlen, ct, clen) > 0
        && slen == sizeof(shared) && rlen == slen
        && CRYPTO_memcmp(shared, recovered, slen) == 0);
    EVP_PKEY_CTX_free(ctx);
}

static void measure_refill(enum refill_method method, const unsigned char seed[32],
    int trial)
{
    static const char *const names[] = {
        "stock", "tree-MR", "tree-BPSW", "segment-MR", "segment-BPSW",
        "segment-Euler2", "segment-Euler4"
    };
    EVP_PKEY *keys[POOL_KEYS];
    unsigned char *shares[POOL_KEYS];
    unsigned char iv[16] = { 0 };
    double start = seconds(), first = 0, full;
    int i;

    refill.method = method;
    refill.cursor = BATCH;
    refill.tested = refill.factors = 0;
    refill.sieve_time = refill.test_time = 0;
    if (method != STOCK) {
        /* Replay candidate draws across test variants within this trial only. */
        refill.rng.used = sizeof(refill.rng.data);
        refill.rng.replay = EVP_CIPHER_CTX_new();
        require(refill.rng.replay != NULL
            && EVP_EncryptInit_ex(refill.rng.replay, EVP_chacha20(), NULL, seed, iv));
    }
    for (i = 0; i < POOL_KEYS; i++) {
        keys[i] = generate_hybrid();
        require(keys[i] != NULL
            && EVP_PKEY_get1_encoded_public_key(keys[i], &shares[i]) == 384 + 1184);
        if (i == 0)
            first = seconds() - start;
    }
    full = seconds() - start;
    printf("%d %s %.3f %.3f %.3f %lu\n", trial, names[method], 1000 * first,
        1000 * full, 1000 * full / POOL_KEYS, refill.tested);
    if (method >= SEGMENT_MR)
        printf("stages %d %s %lu %.3f %.3f\n", trial, names[method], refill.factors,
            1000 * refill.sieve_time, 1000 * refill.test_time);
    fflush(stdout);
    for (i = 0; i < POOL_KEYS; i++) {
        check_hybrid(keys[i]);
        EVP_PKEY_free(keys[i]);
        OPENSSL_free(shares[i]);
    }
    EVP_CIPHER_CTX_free(refill.rng.replay);
    refill.rng.replay = NULL;
    OPENSSL_cleanse(refill.rng.data, sizeof(refill.rng.data));
}

typedef struct {
    pthread_mutex_t lock;
    size_t claimed, ready;
    enum refill_method method;
    unsigned long tested, factors, full_exps, prime_checks;
    double sieve_time, test_time, rsa_time, full_exp_time;
    double first, full;
    EVP_PKEY *keys[POOL_KEYS];
    unsigned char *shares[POOL_KEYS];
} KEY_POOL;

static void *fill_pool(void *argument)
{
    KEY_POOL *pool = argument;
    size_t slot;

    setup_worker();
    refill.method = pool->method;
    for (;;) {
        require(pthread_mutex_lock(&pool->lock) == 0);
        slot = pool->claimed++;
        require(pthread_mutex_unlock(&pool->lock) == 0);
        if (slot >= POOL_KEYS)
            break;
        EVP_PKEY *key = generate_hybrid();
        unsigned char *share;

        require(key != NULL
            && EVP_PKEY_get1_encoded_public_key(key, &share) == 384 + 1184);
        require(pthread_mutex_lock(&pool->lock) == 0);
        pool->keys[pool->ready] = key;
        pool->shares[pool->ready++] = share;
        if (pool->ready == 1)
            pool->first = seconds();
        if (pool->ready == POOL_KEYS)
            pool->full = seconds();
        require(pthread_mutex_unlock(&pool->lock) == 0);
    }
    require(pthread_mutex_lock(&pool->lock) == 0);
    pool->tested += refill.tested;
    pool->factors += refill.factors;
    pool->sieve_time += refill.sieve_time;
    pool->test_time += refill.test_time;
    pool->rsa_time += refill.rsa_time;
    pool->full_exp_time += refill.full_exp_time;
    pool->full_exps += refill.full_exps;
    pool->prime_checks += refill.prime_checks;
    require(pthread_mutex_unlock(&pool->lock) == 0);
    cleanup_worker();
    return NULL;
}

/* Congruence modulo every f-1 is equivalent to congruence modulo their LCM. */
static void compare_generated_check(EVP_PKEY *key, double *algebra, double *roundtrip)
{
    static const char *const factors[] = {
        OSSL_PKEY_PARAM_RSA_FACTOR1, OSSL_PKEY_PARAM_RSA_FACTOR2
    };
    static const char *const exps[] = {
        OSSL_PKEY_PARAM_RSA_EXPONENT1, OSSL_PKEY_PARAM_RSA_EXPONENT2
    };
    EVP_PKEY *rsa = ((MLX_KEY *)key->keydata)->xkey;
    double start = seconds(), split;
    BN_CTX *ctx = BN_CTX_secure_new_ex(bench_libctx);
    BIGNUM *n, *d, *e, *f, *exp, *coeff, *order, *product, *t;
    unsigned char x[384], ciphertext[384], recovered[384];
    size_t clen = sizeof(ciphertext), rlen = sizeof(recovered);
    EVP_PKEY_CTX *pctx;

    require(ctx != NULL);
    BN_CTX_start(ctx);
    n = BN_CTX_get(ctx);
    d = BN_CTX_get(ctx);
    e = BN_CTX_get(ctx);
    f = BN_CTX_get(ctx);
    exp = BN_CTX_get(ctx);
    coeff = BN_CTX_get(ctx);
    order = BN_CTX_get(ctx);
    product = BN_CTX_get(ctx);
    t = BN_CTX_get(ctx);
    require(t != NULL
        && EVP_PKEY_get_bn_param(rsa, OSSL_PKEY_PARAM_RSA_N, &n) && BN_num_bits(n) == 3072
        && EVP_PKEY_get_bn_param(rsa, OSSL_PKEY_PARAM_RSA_E, &e) && BN_is_word(e, MLX_RSA_E)
        && EVP_PKEY_get_bn_param(rsa, OSSL_PKEY_PARAM_RSA_D, &d) && BN_one(product));
    BN_set_flags(d, BN_FLG_CONSTTIME);
    BN_set_flags(order, BN_FLG_CONSTTIME);
    for (int i = 0; i < 2; i++) {
        require(EVP_PKEY_get_bn_param(rsa, factors[i], &f) && BN_num_bits(f) == factor_bits
            && EVP_PKEY_get_bn_param(rsa, exps[i], &exp)
            && BN_sub(order, f, BN_value_one())
            && BN_mod(t, d, order, ctx) && BN_cmp(t, exp) == 0
            && BN_mod_mul(t, exp, e, order, ctx) && BN_is_one(t));
        if (i == 1) {
            /* qInv inverts q modulo p. */
            require(EVP_PKEY_get_bn_param(rsa, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, &coeff)
                && !BN_is_negative(coeff) && BN_cmp(coeff, product) < 0
                && BN_mod_mul(t, coeff, f, product, ctx) && BN_is_one(t));
        }
        require(BN_mul(product, product, f, ctx));
    }
    require(BN_cmp(product, n) == 0);
    split = seconds();
    pctx = EVP_PKEY_CTX_new_from_pkey(bench_libctx, rsa, NULL);
    require(pctx != NULL && BN_sub_word(n, 3) && BN_priv_rand_range_ex(t, n, 128, ctx)
        && BN_add_word(t, 2) && BN_bn2binpad(t, x, sizeof(x)) == (int)sizeof(x)
        && EVP_PKEY_encrypt_init(pctx) > 0
        && EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_NO_PADDING) > 0
        && EVP_PKEY_encrypt(pctx, ciphertext, &clen, x, sizeof(x)) > 0 && clen == sizeof(x)
        && EVP_PKEY_decrypt_init(pctx) > 0
        && EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_NO_PADDING) > 0
        && EVP_PKEY_decrypt(pctx, recovered, &rlen, ciphertext, clen) > 0 && rlen == sizeof(x)
        && CRYPTO_memcmp(x, recovered, sizeof(x)) == 0);
    EVP_PKEY_CTX_free(pctx);
    OPENSSL_cleanse(x, sizeof(x));
    OPENSSL_cleanse(recovered, sizeof(recovered));
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    *algebra += split - start;
    *roundtrip += seconds() - split;
}

static void parallel_refill(enum refill_method method, int workers, int trial, int compare_checks)
{
    KEY_POOL pool = { .lock = PTHREAD_MUTEX_INITIALIZER, .method = method };
    pthread_t threads[4];
    double algebra = 0, roundtrip = 0;
    double start = seconds();

    for (int i = 0; i < workers; i++)
        require(pthread_create(&threads[i], NULL, fill_pool, &pool) == 0);
    for (int i = 0; i < workers; i++)
        require(pthread_join(threads[i], NULL) == 0);
    require(pool.ready == POOL_KEYS);
    printf("%d %s-%dw %.3f %.3f %.3f %lu\n", trial,
        method == STOCK ? "stock" : method == SEGMENT_EULER ? "Euler2"
            : method == SEGMENT_EULER4 ? "Euler4" : "segment", workers,
        1000 * (pool.first - start), 1000 * (pool.full - start),
        1000 * (pool.full - start) / POOL_KEYS, pool.tested);
    /* One worker makes each stage and the batch wall time directly additive. */
    if (workers == 1 && method >= SEGMENT_MR) {
        double rsa_other = pool.rsa_time - pool.sieve_time - pool.test_time
            - pool.full_exp_time;
        double outside_rsa = (pool.full - start) - pool.rsa_time;

        printf("work %d factors=%lu sieve_ms=%.3f prime_test_ms=%.3f "
               "full_exp_ms=%.3f other_rsa_ms=%.3f outside_rsa_ms=%.3f "
               "full_exps=%lu BN_check_prime_calls=%lu\n",
            trial, pool.factors, 1000 * pool.sieve_time, 1000 * pool.test_time,
            1000 * pool.full_exp_time, 1000 * rsa_other, 1000 * outside_rsa,
            pool.full_exps, pool.prime_checks);
    }
    fflush(stdout);
    for (int i = 0; i < POOL_KEYS; i++) {
        if (compare_checks)
            compare_generated_check(pool.keys[i], &algebra, &roundtrip);
        check_hybrid(pool.keys[i]);
        OPENSSL_free(pool.shares[i]);
        EVP_PKEY_free(pool.keys[i]);
    }
    if (compare_checks)
        printf("verify %d keys=%d algebra_ms=%.3f randomized_crt_ms=%.3f\n",
            trial, POOL_KEYS, 1000 * algebra, 1000 * roundtrip);
    require(pthread_mutex_destroy(&pool.lock) == 0);
}

int main(int argc, char **argv)
{
    unsigned char seed[32];
    int trial, pass, parallel, filters, compare_checks, trials = 20;
    int profile = 0;
    enum refill_method parallel_method;
    double start;

    OSSL_PROVIDER *provider;

    if (argc == 1)
        return compare_crt();
    parallel_method = SEGMENT_MR;
    if (strcmp(argv[1], "--parallel-stock") == 0)
        parallel_method = STOCK;
    if (strcmp(argv[1], "--parallel-euler") == 0)
        parallel_method = SEGMENT_EULER;
    compare_checks = strcmp(argv[1], "--compare-checks") == 0;
    if (compare_checks || strcmp(argv[1], "--parallel-euler4") == 0)
        parallel_method = SEGMENT_EULER4;
    parallel = parallel_method != SEGMENT_MR || strcmp(argv[1], "--parallel") == 0;
    filters = strcmp(argv[1], "--filters") == 0;
#ifdef MLX_BENCH_FIXED
    profile = strcmp(argv[1], "--sieve-table") == 0 || strcmp(argv[1], "--sieve-fixed") == 0
        || strcmp(argv[1], "--mark-locality") == 0;
#endif
    if (argc > 3 || (!parallel && !filters && !profile
            && strcmp(argv[1], "--mark-writes") != 0 && strcmp(argv[1], "--sieves") != 0
            && strcmp(argv[1], "--refill") != 0)
        || (argc == 3 && (trials = atoi(argv[2])) <= 0))
        return 1;
    char keygen[] = "stock";
    OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string("rsa-kem-keygen", keygen, sizeof(keygen)),
        OSSL_PARAM_END
    };

    bench_libctx = OSSL_LIB_CTX_new();
    require(bench_libctx != NULL);
    provider = OSSL_PROVIDER_load_ex(bench_libctx, "default", params);
    require(provider != NULL);
    start = seconds();
    setup_refill();
    setup_worker();
    printf("shared setup %.3f ms; %d keys/refill; two %d-bit RSA primes\n",
        1000 * (seconds() - start), POOL_KEYS, factor_bits);
#ifdef MLX_BENCH_FIXED
    if (profile) {
        if (strcmp(argv[1], "--mark-locality") == 0)
            compare_mark_locality(trials);
        else
            profile_sieve(trials, strcmp(argv[1], "--sieve-fixed") == 0);
        goto end;
    }
#endif
    if (strcmp(argv[1], "--mark-writes") == 0) {
        compare_mark_writes(trials);
        goto end;
    }
    if (strcmp(argv[1], "--sieves") == 0) {
        compare_sieves(trials);
        goto end;
    }
    if (!parallel)
        check_euler2();
    puts("trial method first_ms full_ms ms_per_key tested_candidates");
    for (trial = 0; trial < trials; trial++) {
        if (compare_checks) {
            parallel_refill(SEGMENT_EULER4, 1, trial, 1);
            continue;
        }
        if (parallel) {
            parallel_refill(parallel_method, trial % 2 ? 4 : 1, trial, 0);
            parallel_refill(parallel_method, trial % 2 ? 1 : 4, trial, 0);
            continue;
        }
        require(RAND_priv_bytes(seed, sizeof(seed)));
        int first = filters ? SEGMENT_MR : STOCK;
        int count = METHOD_COUNT - first;
        for (pass = 0; pass < count; pass++)
            measure_refill(first + (trial + pass) % count, seed, trial);
    }
    OPENSSL_cleanse(seed, sizeof(seed));
end:
    cleanup_worker();
    for (size_t i = 0; i < tables.wheel.count; i++)
        mpz_clear(tables.wheel.coeff[i]);
    mpz_clears(tables.wheel.modulus, tables.wheel.lower, tables.wheel.upper,
        tables.wheel.first_lift, tables.wheel.lift_count, tables.product,
        NULL);
    OPENSSL_free(tables.primes);
    OPENSSL_free(tables.groups);
    OSSL_PROVIDER_unload(provider);
    OSSL_LIB_CTX_free(bench_libctx);
    return 0;
}
