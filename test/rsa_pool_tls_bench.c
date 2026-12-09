/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */
#ifndef _GNU_SOURCE
# define _GNU_SOURCE
#endif
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <openssl/err.h>
#include "ssl/ssl_local.h"
#include "crypto/evp.h"
#include "crypto/mlx_modexp.h"
#include "internal/tlsgroups.h"
#include "providers/implementations/keymgmt/mlx_pool.h"

enum { THREADS = 4, PER_THREAD = 512, READY_SAMPLES = 128 };

enum { FIXTURES = 16, SERVER_SAMPLES = 512 };
typedef struct {
    unsigned char hello[4096], share[1952];
    size_t hello_len, share_len;
} SERVER_INPUT;

typedef struct {
    SSL_CTX *client, *server;
    const char *group;
    const char *tls12_cipher;
    int verify_cert;
    SERVER_INPUT *capture;
    pthread_barrier_t start;
} TLS_BENCH;

typedef struct {
    TLS_BENCH *bench;
    int cpu;
    unsigned int singles, pairs, stock;
    int count;
    uint64_t *latency;
    int ok;
} WORKER;

static uint64_t now_ns(void)
{
    struct timespec t;

    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0)
        abort();
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static int pin_cpu(int first, int last)
{
    cpu_set_t mask;

    CPU_ZERO(&mask);
    for (int i = first; i <= last; ++i)
        CPU_SET(i, &mask);
    return sched_setaffinity(0, sizeof(mask), &mask) == 0;
}

/* External PSK selects the certificate-free TLS 1.3 handshake. Both peers
 * still require a fresh key exchange in the configured group. */
static SSL_SESSION *bench_psk(SSL *ssl)
{
    static const unsigned char cipher[] = { 0x13, 0x01 };
    static const unsigned char key[32] = { 1 };
    SSL_SESSION *s = SSL_SESSION_new();

    if (s != NULL && SSL_SESSION_set_protocol_version(s, TLS1_3_VERSION)
        && SSL_SESSION_set_cipher(s, SSL_CIPHER_find(ssl, cipher))
        && SSL_SESSION_set1_master_key(s, key, sizeof(key)))
        return s;
    SSL_SESSION_free(s);
    return NULL;
}

static int use_psk(SSL *ssl, const EVP_MD *md, const unsigned char **id,
    size_t *len, SSL_SESSION **s)
{
    *id = (const unsigned char *)"bench";
    *len = 5;
    *s = bench_psk(ssl);
    return *s != NULL;
}

static int find_psk(SSL *ssl, const unsigned char *id, size_t len, SSL_SESSION **s)
{
    if (len != 5 || memcmp(id, "bench", len) != 0)
        return 0;
    *s = bench_psk(ssl);
    return *s != NULL;
}

static int inspect_share(SSL *s, int *alert, void *arg)
{
    const unsigned char *ext;
    size_t len, share;

    if (SSL_client_hello_get0_ext(s, TLSEXT_TYPE_key_share, &ext, &len)
        && len >= 6) {
        unsigned int group = (ext[2] << 8) | ext[3];

        share = (ext[4] << 8) | ext[5];
        if (len == share + 6) {
            if (group == OSSL_TLS_GROUP_ID_RSA3072MLKEM768 && (share == 1568 || share == 1952))
                *(int *)SSL_get_app_data(s) = share == 1568 ? 1 : 2;
            else if (group == OSSL_TLS_GROUP_ID_X25519MLKEM768 && share == 1216)
                *(int *)SSL_get_app_data(s) = 3;
            else if (group == OSSL_TLS_GROUP_ID_ffdhe3072 && share == 384)
                *(int *)SSL_get_app_data(s) = 4;
            else
                goto bad;
            if (arg != NULL) {
                SERVER_INPUT *in = arg;

                memcpy(in->share, ext + 6, share);
                in->share_len = share;
            }
            return SSL_CLIENT_HELLO_SUCCESS;
        }
    }
bad:
    *alert = SSL_AD_ILLEGAL_PARAMETER;
    return SSL_CLIENT_HELLO_ERROR;
}

static int advance(SSL *s)
{
    int ret, err;

    if (SSL_is_init_finished(s))
        return 1;
    ret = SSL_do_handshake(s);
    if (ret == 1)
        return 1;
    err = SSL_get_error(s, ret);
    return err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE;
}

enum { TIME_CLIENT, TIME_SERVER, TIME_CLIENT_HELLO, TIME_CLIENT_REPLIES,
    TIME_SERVER_FIRST_FLIGHT, TIME_COUNT };

static int handshake(TLS_BENCH *b, uint64_t times[TIME_COUNT])
{
    SSL *c = SSL_new(b->client), *s = SSL_new(b->server);
    BIO *cb = NULL, *sb = NULL;
    uint64_t start;
    int shape = b->tls12_cipher != NULL ? 5 : 0, ok = 0;

    if (c == NULL || s == NULL
        || (b->verify_cert && !SSL_set1_dnsname(c, "server.example"))
        || !SSL_set_app_data(s, &shape) || !BIO_new_bio_pair(&cb, 0, &sb, 0))
        goto end;
    SSL_set_bio(c, cb, cb);
    SSL_set_bio(s, sb, sb);
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);
    if (times != NULL)
        memset(times, 0, sizeof(*times) * TIME_COUNT);
    start = times != NULL ? now_ns() : 0;
    for (int step = 0; step < 16; ++step) {
        uint64_t t = times != NULL ? now_ns() : 0;

        if (!advance(c))
            goto end;
        if (times != NULL && times[TIME_CLIENT] == 0) {
            uint64_t end = now_ns();

            if (step == 0)
                times[TIME_CLIENT_HELLO] = end - t;
            else
                times[TIME_CLIENT_REPLIES] += end - t;
            if (SSL_is_init_finished(c))
                times[TIME_CLIENT] = end - start;
        }
        if (step == 0 && b->capture != NULL) {
            char *wire;
            int len = BIO_nread0(SSL_get_rbio(s), &wire);

            if (len <= 0 || (size_t)len > sizeof(b->capture->hello)
                || BIO_ctrl_pending(SSL_get_rbio(s)) != (size_t)len)
                goto end;
            memcpy(b->capture->hello, wire, len);
            b->capture->hello_len = len;
        }
        t = times != NULL ? now_ns() : 0;
        if (!advance(s))
            goto end;
        if (times != NULL) {
            uint64_t elapsed = now_ns() - t;

            times[TIME_SERVER] += elapsed;
            if (step == 0)
                times[TIME_SERVER_FIRST_FLIGHT] = elapsed;
        }
        if (SSL_is_init_finished(c) && SSL_is_init_finished(s)) {
            const char *group = SSL_get0_group_name(c);

            if (b->tls12_cipher != NULL) {
                ok = SSL_version(c) == TLS1_2_VERSION
                    && strcmp(SSL_get_cipher_name(c), b->tls12_cipher) == 0;
                if (ok && strncmp(b->tls12_cipher, "DHE-", 4) == 0) {
                    EVP_PKEY *dh = NULL;

                    ok = SSL_get_peer_tmp_key(c, &dh) && EVP_PKEY_get_bits(dh) == 3072;
                    EVP_PKEY_free(dh);
                }
            } else {
                ok = SSL_version(c) == TLS1_3_VERSION
                    && group != NULL && strcmp(group, b->group) == 0;
            }
            ok = ok && SSL_session_reused(c) == !b->verify_cert
                && (!b->verify_cert || SSL_get_verify_result(c) == X509_V_OK);
            break;
        }
    }
end:
    SSL_free(c);
    SSL_free(s);
    if (!ok)
        ERR_print_errors_fp(stderr);
    return ok ? shape : 0;
}

static void *run_worker(void *arg)
{
    WORKER *w = arg;

    w->ok = pin_cpu(w->cpu, w->cpu);
    pthread_barrier_wait(&w->bench->start);
    pthread_barrier_wait(&w->bench->start);
    for (int i = 0; w->ok && i < w->count; ++i) {
        uint64_t start = now_ns();
        int shape = handshake(w->bench, NULL);

        w->latency[i] = now_ns() - start;

        if (shape == 1)
            ++w->singles;
        else if (shape == 2)
            ++w->pairs;
        else if (shape == 3)
            ++w->stock;
        else
            w->ok = 0;
    }
    return NULL;
}

static int compare_ns(const void *a, const void *b);

static int concurrent_handshakes(TLS_BENCH *b, unsigned int uses, int trial,
    int per_thread)
{
    pthread_t ids[THREADS];
    WORKER w[THREADS] = { 0 };
    uint64_t latency[THREADS * PER_THREAD], total = 0;
    int count = THREADS * per_thread;
    int burst = per_thread < PER_THREAD;
    unsigned int singles = 0, pairs = 0, stock = 0;
    uint64_t start, elapsed;

    if (pthread_barrier_init(&b->start, NULL, THREADS + 1) != 0)
        return 0;
    for (int i = 0; i < THREADS; ++i) {
        w[i].bench = b;
        w[i].count = per_thread;
        w[i].latency = &latency[i * per_thread];
        w[i].cpu = i;
        if (pthread_create(&ids[i], NULL, run_worker, &w[i]) != 0)
            abort();
    }
    pthread_barrier_wait(&b->start);
    start = now_ns();
    pthread_barrier_wait(&b->start);
    for (int i = 0; i < THREADS; ++i)
        pthread_join(ids[i], NULL);
    elapsed = now_ns() - start;
    pthread_barrier_destroy(&b->start);
    for (int i = 0; i < THREADS; ++i) {
        if (!w[i].ok)
            return 0;
        singles += w[i].singles;
        pairs += w[i].pairs;
        stock += w[i].stock;
    }
    qsort(latency, count, sizeof(*latency), compare_ns);
    for (int i = 0; i < count; ++i)
        total += latency[i];
    printf("%s\t%s\t%u\t%d\t%u\t%u\t%u\t%.6f\t%.2f\t%.2f\t%.2f\t%.2f\t\n",
        burst ? "warm_burst" : "throughput", b->group, uses, trial, singles, pairs,
        stock, elapsed * 1e-9, count * 1e9 / elapsed, total / (1e3 * count),
        latency[(count - 1) / 2] * 1e-3, latency[(95 * count + 99) / 100 - 1] * 1e-3);
    return uses == 0 ? stock == (unsigned int)count : uses == 1 ? pairs == 0 : burst || pairs > 0;
}

static int compare_ns(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

/* Prime the real checkout path outside the timer. A reusable off-diagonal
 * cell already owns both keys and can be served without generating a key. */
static int await_ready(MLX_POOL *pool, unsigned int uses)
{
    uint64_t deadline = now_ns() + UINT64_C(10000000000);

    while (now_ns() < deadline) {
        MLX_POOL_STATS stats;

        mlx_pool_get_stats(pool, &stats);
        if (uses == 1) {
            if (stats.generating == 0 && stats.max_keys - stats.fresh <= 1)
                return 1;
            OSSL_sleep(1);
        } else {
            MLX_TAKAGI_KEY *l = NULL, *r = NULL;

            if (stats.grid_n && stats.reusing && stats.shell < stats.grid_n
                && stats.fresh < stats.high_water && !stats.veto)
                return 1;
            if (stats.grid_n == 0 && stats.fresh < 2) {
                OSSL_sleep(1);
                continue;
            }
            if (!mlx_pool_checkout(pool, &l, &r))
                return 0;
            mlx_takagi_key_free(l);
            mlx_takagi_key_free(r);
            mlx_pool_release(pool);
        }
    }
    return 0;
}

static int ready_latency(TLS_BENCH *b, MLX_POOL *pool, unsigned int uses)
{
    uint64_t ns[READY_SAMPLES], total = 0, server_total = 0;
    int count = 0;

    for (int attempt = 0; count < READY_SAMPLES && attempt < 4 * READY_SAMPLES; ++attempt) {
        uint64_t start, elapsed, times[TIME_COUNT];
        int shape;

        if (uses != 0 && !await_ready(pool, uses))
            return 0;
        start = now_ns();
        shape = handshake(b, times);
        elapsed = now_ns() - start;
        if (shape == 0)
            return 0;
        if (shape != (uses == 0 ? 3 : uses == 1 ? 1 : 2))
            continue;
        ns[count++] = elapsed;
        total += elapsed;
        server_total += times[TIME_SERVER];
    }
    if (count != READY_SAMPLES)
        return 0;
    qsort(ns, count, sizeof(*ns), compare_ns);
    printf("ready_latency\t%s\t%u\t1\t%d\t%d\t%d\t%.6f\t%.2f\t%.2f\t%.2f\t%.2f\t%.2f\n",
        b->group, uses, uses == 1 ? count : 0, uses == 8 ? count : 0, uses == 0 ? count : 0, total * 1e-9,
        count * 1e9 / total, total / (1e3 * count), ns[(count - 1) / 2] * 1e-3,
        ns[(95 * count + 99) / 100 - 1] * 1e-3, server_total / (1e3 * count));
    return 1;
}

/* Repeat the server's public-key import on fresh wire moduli. Key checkout
 * and public encoding happen before the timer, as they do on the client. */
static int time_modulus_import(const MLX_KEY *hybrid)
{
    uint64_t samples[READY_SAMPLES], total = 0;

    for (int i = 0; i < READY_SAMPLES; ++i) {
        MLX_TAKAGI_KEY *l, *r;
        EVP_PKEY *pub;
        unsigned char wire[MLX_RSA_BYTES];
        uint64_t start;
        int ok;

        if (!mlx_pool_checkout(hybrid->pool, &l, &r))
            return 0;
        pub = mlx_takagi_public_pkey(hybrid, l);
        ok = pub != NULL && ossl_mlx_rsa_encode_public(pub, wire);
        EVP_PKEY_free(pub);
        mlx_takagi_key_free(l);
        mlx_takagi_key_free(r);
        mlx_pool_release(hybrid->pool);
        if (!ok)
            return 0;
        start = now_ns();
        pub = ossl_mlx_rsa_decode_public(hybrid, wire);
        samples[i] = now_ns() - start;
        if (pub == NULL)
            return 0;
        EVP_PKEY_free(pub);
        total += samples[i];
    }
    qsort(samples, READY_SAMPLES, sizeof(*samples), compare_ns);
    printf("modulus_import\tRSA3072MLKEM768\t1\t1\t\t\t\t%.6f\t\t%.2f\t%.2f\t%.2f\t\n",
        total * 1e-9, total / (1e3 * READY_SAMPLES), samples[(READY_SAMPLES - 1) / 2] * 1e-3,
        samples[(95 * READY_SAMPLES + 99) / 100 - 1] * 1e-3);
    return 1;
}

static int configure_bench(TLS_BENCH *b, unsigned int uses, const char *cert, const char *ca)
{
    MLX_POOL_CONFIG cfg = MLX_POOL_CONFIG_DEFAULT;
    int version = b->tls12_cipher == NULL ? TLS1_3_VERSION : TLS1_2_VERSION;

    cfg.max_uses = uses;
    b->server = SSL_CTX_new(TLS_server_method());
    b->client = SSL_CTX_new(TLS_client_method());
    if (b->server == NULL || b->client == NULL
        || !SSL_CTX_set_min_proto_version(b->client, version)
        || !SSL_CTX_set_max_proto_version(b->client, version)
        || !SSL_CTX_set1_groups_list(b->client, b->group)
        || !SSL_CTX_set1_groups_list(b->server, b->group)
        || !SSL_CTX_set_ciphersuites(b->client, "TLS_AES_128_GCM_SHA256")
        || !SSL_CTX_set_ciphersuites(b->server, "TLS_AES_128_GCM_SHA256")
        || (uses != 0 && !SSL_CTX_set_mlx_pool_config(b->client, &cfg))
        || !SSL_CTX_set_num_tickets(b->server, 0))
        return 0;
    b->verify_cert = cert != NULL;
    if (b->verify_cert) {
        if (!SSL_CTX_use_certificate_chain_file(b->server, cert)
            || !SSL_CTX_use_PrivateKey_file(b->server, cert, SSL_FILETYPE_PEM)
            || !SSL_CTX_load_verify_locations(b->client, ca, NULL))
            return 0;
        SSL_CTX_set_verify(b->client, SSL_VERIFY_PEER, NULL);
    } else {
        SSL_CTX_set_psk_use_session_callback(b->client, use_psk);
        SSL_CTX_set_psk_find_session_callback(b->server, find_psk);
    }
    if (b->tls12_cipher == NULL) {
        SSL_CTX_set_client_hello_cb(b->server, inspect_share, NULL);
    } else {
        if (!SSL_CTX_set_cipher_list(b->client, b->tls12_cipher)
            || !SSL_CTX_set_cipher_list(b->server, b->tls12_cipher))
            return 0;
        if (strncmp(b->tls12_cipher, "DHE-", 4) == 0) {
            EVP_PKEY_CTX *gen = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);
            EVP_PKEY *params = NULL;
            int ok = gen != NULL && EVP_PKEY_paramgen_init(gen) > 0
                && EVP_PKEY_CTX_set_group_name(gen, b->group) > 0
                && EVP_PKEY_generate(gen, &params) > 0
                && SSL_CTX_set0_tmp_dh_pkey(b->server, params);

            EVP_PKEY_CTX_free(gen);
            if (!ok) {
                EVP_PKEY_free(params);
                return 0;
            }
        }
    }
    return 1;
}

static int run(unsigned int uses, SERVER_INPUT *inputs, SSL_CTX **server)
{
    TLS_BENCH b = { 0 };
    MLX_POOL *pool = NULL;
    int ok = 0;

    b.group = uses == 0 ? "X25519MLKEM768" : "RSA3072MLKEM768";
    if (!configure_bench(&b, uses, NULL, NULL))
        goto end;
    if ((inputs == NULL && !pin_cpu(4, 7))
        || handshake(&b, NULL) != (uses == 0 ? 3 : 1)
        || (inputs == NULL && !pin_cpu(0, 0)))
        goto end;
    if (uses != 0)
        pool = ((MLX_KEY *)b.client->mlx_pool_template->keydata)->pool;
    if (inputs != NULL) {
        for (int i = 0, attempt = 0; i < FIXTURES; ++attempt) {
            int expected = uses == 0 ? 3 : uses == 1 ? 1 : 2;
            int shape;

            if (attempt >= 4 * FIXTURES || (uses == 8 && !await_ready(pool, uses)))
                goto end;
            b.capture = &inputs[i];
            SSL_CTX_set_client_hello_cb(b.server, inspect_share, b.capture);
            shape = handshake(&b, NULL);
            if (shape == 0)
                goto end;
            if (shape == expected)
                ++i;
        }
        SSL_CTX_set_client_hello_cb(b.server, inspect_share, NULL);
        *server = b.server;
        b.server = NULL;
        ok = 1;
        goto end;
    }
    if (uses == 1 && !time_modulus_import(b.client->mlx_pool_template->keydata))
        goto end;
    if (!ready_latency(&b, pool, uses))
        goto end;
    for (int i = 1; i <= 3; ++i)
        if (!concurrent_handshakes(&b, uses, i, PER_THREAD))
            goto end;
    for (int i = 1; i <= 3; ++i)
        if ((pool != NULL && !await_ready(pool, 1))
            || !concurrent_handshakes(&b, uses, i, 8))
            goto end;
    ok = 1;
end:
    SSL_CTX_free(b.client);
    SSL_CTX_free(b.server);
    return ok;
}

/* Each trial imports the wire key into a new provider object. RSA therefore
 * pays first-use Montgomery setup just as it does on a new connection. */
static int server_sample(SSL_CTX *sc, const SERVER_INPUT *in, const char *group,
    int expected, uint64_t *flight, uint64_t *import, uint64_t *encap)
{
    SSL *s = SSL_new(sc);
    BIO *rd = NULL, *wr = NULL;
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *gen = NULL, *op = NULL;
    unsigned char ct[1856], secret[97];
    size_t clen = sizeof(ct), slen = sizeof(secret);
    uint64_t start;
    int ret, shape = 0, ok = 0;

    if (s == NULL || !SSL_set_app_data(s, &shape)
        || (rd = BIO_new(BIO_s_mem())) == NULL || (wr = BIO_new(BIO_s_mem())) == NULL
        || BIO_write(rd, in->hello, (int)in->hello_len) != (int)in->hello_len)
        goto end;
    SSL_set_bio(s, rd, wr);
    rd = wr = NULL;
    SSL_set_accept_state(s);
    start = now_ns();
    ret = SSL_do_handshake(s);
    *flight = now_ns() - start;
    if (ret >= 0 || SSL_get_error(s, ret) != SSL_ERROR_WANT_READ
        || shape != expected || BIO_ctrl_pending(SSL_get_wbio(s)) < 1088)
        goto end;

    start = now_ns();
    if ((gen = EVP_PKEY_CTX_new_from_name(NULL, group, NULL)) == NULL
        || EVP_PKEY_paramgen_init(gen) <= 0 || EVP_PKEY_generate(gen, &key) <= 0
        || !EVP_PKEY_set1_encoded_public_key(key, in->share, in->share_len))
        goto end;
    *import = now_ns() - start;
    start = now_ns();
    if ((op = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL)) == NULL
        || EVP_PKEY_encapsulate_init(op, NULL) <= 0
        || EVP_PKEY_encapsulate(op, ct, &clen, secret, &slen) <= 0)
        goto end;
    *encap = now_ns() - start;
    ok = 1;
end:
    EVP_PKEY_CTX_free(op);
    EVP_PKEY_CTX_free(gen);
    EVP_PKEY_free(key);
    BIO_free(rd);
    BIO_free(wr);
    SSL_free(s);
    return ok;
}

static int serial_encap(MLX_KEY *key, unsigned char *ss, unsigned char *ct)
{
    MLX_KEY half = *key;

    for (unsigned int i = 0; i < key->n_mod; i++) {
        half.xkey = i == 0 ? key->xkey : key->xkey_right;
        if (!ossl_mlx_rsa_kem(&half, NULL, ss + 32 * i,
                ct + MLX_RSA_BYTES * i, NULL))
            return 0;
    }
    return 1;
}

/* The arithmetic-only rows use independent inputs sampled before timing. */
static int rsa_cost(const SERVER_INPUT *in, unsigned int count, uint64_t *setup, uint64_t *cube,
    uint64_t *serial, uint64_t *ifma, int first)
{
    EVP_PKEY *pub[2] = { NULL };
    BIGNUM *n[2] = { NULL }, *z[2] = { NULL }, *result = BN_new(), *e = BN_new();
    BN_MONT_CTX *mont[2] = { NULL };
    BN_CTX *ctx = BN_CTX_new();
    MLX_KEY key = { .n_mod = count };
    unsigned char ct[2 * MLX_RSA_BYTES], secret[64];
    uint64_t t;
    int ok = 0;

    if (ctx == NULL || result == NULL || e == NULL || !BN_set_word(e, MLX_RSA_E))
        goto end;
    for (unsigned int i = 0; i < count; ++i) {
        const unsigned char *wire = in->share + 1184 + MLX_RSA_BYTES * i;

        if ((pub[i] = ossl_mlx_rsa_decode_public(&key, wire)) == NULL
            || (n[i] = BN_bin2bn(wire, MLX_RSA_BYTES, NULL)) == NULL
            || (mont[i] = BN_MONT_CTX_new()) == NULL || (z[i] = BN_new()) == NULL
            || !BN_priv_rand_range_ex(z[i], n[i], 128, ctx))
            goto end;
    }
    t = now_ns();
    for (unsigned int i = 0; i < count; ++i)
        if (!BN_MONT_CTX_set(mont[i], n[i], ctx))
            goto end;
    *setup = now_ns() - t;
    t = now_ns();
    for (unsigned int i = 0; i < count; ++i)
        if (!BN_mod_exp_mont(result, z[i], e, n[i], ctx, mont[i]))
            goto end;
    *cube = now_ns() - t;
    key.xkey = pub[0];
    key.xkey_right = pub[1];
    for (int order = 0; order < 2; order++) {
        int use_ifma = (order + first) % 2;

        if (use_ifma && !ossl_mlx_ifma_capable())
            continue;
        t = now_ns();
        if (!(use_ifma ? ossl_mlx_rsa_encap_ifma(&key, secret, ct)
                       : serial_encap(&key, secret, ct)))
            goto end;
        *(use_ifma ? ifma : serial) = now_ns() - t;
    }
    ok = 1;
end:
    for (int i = 0; i < 2; ++i) {
        EVP_PKEY_free(pub[i]);
        BN_free(n[i]);
        BN_clear_free(z[i]);
        BN_MONT_CTX_free(mont[i]);
    }
    BN_free(e);
    BN_clear_free(result);
    BN_CTX_free(ctx);
    OPENSSL_cleanse(secret, sizeof(secret));
    return ok;
}

static int server_trials(SERVER_INPUT inputs[3][FIXTURES], SSL_CTX *servers[3], int cpu)
{
    static const char *const labels[] = { "X25519MLKEM768", "RSA-1", "RSA-2" };
    static const char *const phases[] = { "server_flight", "hybrid_import", "hybrid_encap",
        "mont_setup", "cube_prepared", "rsa_encap_serial", "rsa_encap_ifma" };
    uint64_t ns[3][7][SERVER_SAMPLES];

    if (!pin_cpu(cpu, cpu))
        return 0;
    for (int i = -FIXTURES; i < SERVER_SAMPLES; ++i) {
        int slot = i < 0 ? 0 : i;

        for (int j = 0; j < 3; ++j) {
            int k = (i + FIXTURES + j) % 3;
            const char *group = k == 0 ? labels[0] : "RSA3072MLKEM768";

            if (!server_sample(servers[k], &inputs[k][(i + FIXTURES) % FIXTURES],
                    group, k == 0 ? 3 : k,
                    &ns[k][0][slot], &ns[k][1][slot], &ns[k][2][slot]))
                return 0;
        }
    }
    for (int k = 0; k < 3; ++k) {
        if (k != 0)
            for (int i = 0; i < SERVER_SAMPLES; ++i)
                if (!rsa_cost(&inputs[k][i % FIXTURES], k, &ns[k][3][i],
                        &ns[k][4][i], &ns[k][5][i], &ns[k][6][i], i % 2))
                    return 0;

        int phases_used = k != 0 ? (ossl_mlx_ifma_capable() ? 7 : 6) : 3;

        for (int j = 0; j < phases_used; ++j) {
            uint64_t sum = 0, *values = ns[k][j];

            for (int i = 0; i < SERVER_SAMPLES; ++i)
                sum += values[i];
            qsort(values, SERVER_SAMPLES, sizeof(*values), compare_ns);
            printf("%s\t%s\t%d\t%.3f\t%.3f\t%.3f\n", labels[k], phases[j], cpu,
                sum / (1e3 * SERVER_SAMPLES), values[(SERVER_SAMPLES - 1) / 2] * 1e-3,
                values[(95 * SERVER_SAMPLES + 99) / 100 - 1] * 1e-3);
        }
    }
    return 1;
}

static int server_bench(void)
{
    static const unsigned int uses[] = { 0, 1, 8 };
    SERVER_INPUT inputs[3][FIXTURES];
    SSL_CTX *servers[3] = { NULL };
    int ok = 0;
    cpu_set_t allowed;
    int cpu = 0;

    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0)
        return 0;
    while (cpu < CPU_SETSIZE && !CPU_ISSET(cpu, &allowed))
        cpu++;
    if (cpu == CPU_SETSIZE)
        return 0;

    for (int k = 0; k < 3; ++k)
        if (!run(uses[k], inputs[k], &servers[k]))
            goto end;
    puts("group\tphase\tcpu\tmean_us\tp50_us\tp95_us");
    ok = server_trials(inputs, servers, cpu);
end:
    for (int k = 0; k < 3; ++k)
        SSL_CTX_free(servers[k]);
    return ok;
}

static void print_latency(uint64_t samples[READY_SAMPLES])
{
    uint64_t sum = 0;

    for (int i = 0; i < READY_SAMPLES; i++)
        sum += samples[i];
    qsort(samples, READY_SAMPLES, sizeof(*samples), compare_ns);
    printf("\t%.3f\t%.3f\t%.3f", sum / (1e3 * READY_SAMPLES),
        samples[(READY_SAMPLES - 1) / 2] * 1e-3,
        samples[(95 * READY_SAMPLES + 99) / 100 - 1] * 1e-3);
}

/* Client and server alternate on P0. Pool workers inherit P1-P3, and
 * each RSA trial starts with its requested key-share shape ready. */
static int client_bench(const char *cert, const char *ca)
{
    static const struct {
        const char *label, *group, *tls12_cipher;
        unsigned int uses;
        int shape, verify_cert;
    } cases[] = {
        { "X25519MLKEM768", "X25519MLKEM768", NULL, 0, 3, 0 },
        { "RSA-1", "RSA3072MLKEM768", NULL, 1, 1, 0 },
        { "RSA-2", "RSA3072MLKEM768", NULL, 8, 2, 0 },
        { "FFDHE3072", "ffdhe3072", NULL, 0, 4, 0 },
        { "RSA-1", "RSA3072MLKEM768", NULL, 1, 1, 1 },
        { "RSA-2", "RSA3072MLKEM768", NULL, 8, 2, 1 },
        { "DHE-RSA", "ffdhe3072", "DHE-RSA-AES128-GCM-SHA256", 0, 5, 1 },
        { "RSA-transport", "ffdhe3072", "AES128-GCM-SHA256", 0, 5, 1 },
    };
    enum { NCASES = OSSL_NELEM(cases), WARM = 8 };
    static const char *const columns[TIME_COUNT] = {
        "client", "server", "client_hello", "client_replies", "server_first_flight"
    };
    TLS_BENCH b[NCASES] = { 0 };
    MLX_POOL *pool[NCASES] = { NULL };
    uint64_t ns[NCASES][TIME_COUNT][READY_SAMPLES];
    int ok = 0;

    if (!pin_cpu(1, 3))
        goto end;
    for (int k = 0; k < NCASES; k++) {
        b[k].group = cases[k].group;
        b[k].tls12_cipher = cases[k].tls12_cipher;
        if (!configure_bench(&b[k], cases[k].uses, cases[k].verify_cert ? cert : NULL, ca)
            || !handshake(&b[k], NULL)) {
            fprintf(stderr, "Could not initialize %s (%s)\n", cases[k].label,
                cases[k].verify_cert ? "certificate" : "PSK");
            goto end;
        }
        if (cases[k].uses != 0)
            pool[k] = ((MLX_KEY *)b[k].client->mlx_pool_template->keydata)->pool;
    }
    if (!pin_cpu(0, 0))
        goto end;
    for (int i = -WARM; i < READY_SAMPLES; i++) {
        for (int j = 0; j < NCASES; j++) {
            /* For an even number of cases, these alternating offsets balance
             * both position and immediate predecessor across NCASES rounds. */
            int offset = (j & 1) ? (j + 1) / 2 : -(j / 2);
            int k = (i + WARM + NCASES + offset) % NCASES;
            int slot = i < 0 ? 0 : i;
            uint64_t sample[TIME_COUNT];
            int shape, attempts = 0;

            do {
                if (++attempts > 16 || (pool[k] != NULL && !await_ready(pool[k], cases[k].uses)))
                    goto end;
                shape = handshake(&b[k], sample);
                if (shape == 0)
                    goto end;
            } while (shape != cases[k].shape);
            for (int phase = 0; phase < TIME_COUNT; phase++)
                ns[k][phase][slot] = sample[phase];
        }
    }

    printf("tls\tauth\texchange\tcpu\tsamples");
    for (int phase = 0; phase < TIME_COUNT; phase++)
        printf("\t%s_mean_us\t%s_p50_us\t%s_p95_us", columns[phase], columns[phase],
            columns[phase]);
    putchar('\n');
    for (int k = 0; k < NCASES; k++) {
        printf("%s\t%s\t%s\t0\t%d", cases[k].tls12_cipher == NULL ? "1.3" : "1.2",
            cases[k].verify_cert ? "cert" : "PSK", cases[k].label, READY_SAMPLES);
        for (int phase = 0; phase < TIME_COUNT; phase++)
            print_latency(ns[k][phase]);
        putchar('\n');
    }
    ok = 1;
end:
    for (int k = 0; k < NCASES; k++) {
        SSL_CTX_free(b[k].client);
        SSL_CTX_free(b[k].server);
    }
    return ok;
}

/* Exercise the same provider operations as a pooled client share. */
static int share_profile(void)
{
    static const char *const phase[] = { "mlkem", "checkout", "rsa_public", "encode", "total" };
    uint64_t ns[4][5][READY_SAMPLES];
    TLS_BENCH b[2] = { 0 };
    MLX_POOL *pool[2];
    int ok = 0;

    if (!pin_cpu(1, 3))
        goto end;
    for (int m = 0; m < 2; m++) {
        b[m].group = "RSA3072MLKEM768";
        if (!configure_bench(&b[m], m ? 8 : 1, NULL, NULL) || !handshake(&b[m], NULL))
            goto end;
        pool[m] = ((MLX_KEY *)b[m].client->mlx_pool_template->keydata)->pool;
    }
    if (!pin_cpu(0, 0))
        goto end;
    for (int i = -8; i < READY_SAMPLES; i++) {
        static const int order[] = { 0, 1, 3, 2 };
        for (int j = 0; j < 4; j++) {
            int k = (i + 8 + order[j]) % 4, m = k % 2, slot = i < 0 ? 0 : i;
            MLX_KEY key = *(MLX_KEY *)b[m].client->mlx_pool_template->keydata;
            unsigned char wire[2][MLX_RSA_BYTES], *mpub = NULL;
            uint64_t t[5];
            int matched = 0;

            for (int retry = 0; !matched && retry < 16; retry++) {
                if (!await_ready(pool[m], m ? 8 : 1))
                    goto end;
                for (int w = 0; k >= 2 && w < 8; w++) {
                    EVP_PKEY *warm = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
                    if (warm == NULL)
                        goto end;
                    EVP_PKEY_free(warm);
                }
                t[0] = now_ns();
                key.mkey = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
                t[1] = now_ns();
                key.n_mod = mlx_pool_checkout(pool[m], &key.takagi, &key.takagi_right);
                t[2] = now_ns();
                if (key.n_mod == 0) {
                    EVP_PKEY_free(key.mkey);
                    goto end;
                }
                key.xkey = mlx_takagi_public_pkey(&key, key.takagi);
                key.xkey_right = key.n_mod == 2 ? mlx_takagi_public_pkey(&key, key.takagi_right) : NULL;
                t[3] = now_ns();
                int encoded = key.mkey != NULL && EVP_PKEY_get1_encoded_public_key(key.mkey, &mpub) == 1184
                    && key.xkey != NULL && ossl_mlx_rsa_encode_public(key.xkey, wire[0])
                    && (key.n_mod == 1 || (key.xkey_right != NULL
                        && ossl_mlx_rsa_encode_public(key.xkey_right, wire[1])));
                t[4] = now_ns();
                OPENSSL_free(mpub);
                mpub = NULL;
                EVP_PKEY_free(key.mkey);
                EVP_PKEY_free(key.xkey);
                EVP_PKEY_free(key.xkey_right);
                mlx_takagi_key_free(key.takagi);
                mlx_takagi_key_free(key.takagi_right);
                mlx_pool_release(pool[m]);
                if (!encoded)
                    goto end;
                matched = key.n_mod == (unsigned int)m + 1;
            }
            if (!matched)
                goto end;
            for (int p = 0; p < 4; p++)
                ns[k][p][slot] = t[p + 1] - t[p];
            ns[k][4][slot] = t[4] - t[0];
        }
    }
    puts("moduli\tprewarm_mlkem_calls\tphase\tmean_us\tp50_us\tp95_us");
    for (int k = 0; k < 4; k++)
        for (int p = 0; p < 5; p++) {
            printf("%d\t%d\t%s", k % 2 + 1, k >= 2 ? 8 : 0, phase[p]);
            print_latency(ns[k][p]);
            putchar('\n');
        }
    ok = 1;
end:
    for (int m = 0; m < 2; m++) {
        SSL_CTX_free(b[m].client);
        SSL_CTX_free(b[m].server);
    }
    return ok;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc == 2 && strcmp(argv[1], "--share") == 0) {
        if (share_profile())
            return EXIT_SUCCESS;
        ERR_print_errors_fp(stderr);
        return EXIT_FAILURE;
    }
    if (argc == 4 && strcmp(argv[1], "--client") == 0) {
        if (client_bench(argv[2], argv[3]))
            return EXIT_SUCCESS;
        ERR_print_errors_fp(stderr);
        return EXIT_FAILURE;
    }
    if (argc == 2 && strcmp(argv[1], "--server") == 0) {
        if (server_bench())
            return EXIT_SUCCESS;
        ERR_print_errors_fp(stderr);
        return EXIT_FAILURE;
    }
    puts("workload\tgroup\tmax_uses\ttrial\tone_mod\ttwo_mod\tstock\telapsed_s\tconnections_s\tmean_us\tp50_us\tp95_us\tserver_mean_us");
    if (!run(0, NULL, NULL) || !run(1, NULL, NULL) || !run(8, NULL, NULL)) {
        ERR_print_errors_fp(stderr);
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
