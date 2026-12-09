# The RSA3072MLKEM768 experiment

This OpenSSL branch adds an opt-in TLS 1.3 group at private-use code point
`0xFEFF`. It moves expensive RSA key generation to the client, where a pool
can prepare keys ahead of a handshake. The server draws a fresh secret
representative for each RSA modulus and cubes it with public exponent 3.
To try the group, select `RSA3072MLKEM768` as the only group on both peers
and set TLS 1.3 as the minimum protocol version.

## Key shares

The default client generates two distinct 1,024-bit primes and forms the
3,072-bit modulus `n = p²q`. It decapsulates using Takagi lifting. Each
handshake gets a fresh ML-KEM-768 key pair. The client ordinarily offers one
fresh RSA modulus. Under load it can offer an ordered pair drawn from two
disjoint sets of RSA keys. Each pair is offered once within the lifetime of
the pool, even though an individual modulus can appear in several pairs.

| TLS input | One RSA modulus | Two RSA moduli |
| --- | --- | --- |
| Client key share | ML-KEM public key (1184 bytes), then RSA modulus (384) | ML-KEM public key, then left and right moduli (384 each) |
| Server key share | ML-KEM ciphertext (1088 bytes), then RSA ciphertext (384) | ML-KEM ciphertext, then left and right RSA ciphertexts (384 each) |
| Input to TLS key schedule | RSA secret, then ML-KEM secret | Byte `0x02`, then left RSA, right RSA, and ML-KEM secrets |

Each component secret is 32 bytes. For a valid RSA ciphertext the secret is
SHA-256 of the four-byte big-endian counter 1 followed by the 384-byte
recovered representative. For a correctly sized RSA ciphertext outside
`[2, n − 2]`, or one divisible by the client's first RSA factor, decapsulation
selects a fallback derived from the per-key rejection seed and the original
ciphertext. Ordinary two-prime RSA clients use the same wire format.

## Why release builds skip RSA fault verification

We deliberately skip re-encrypting each recovered RSA representative in
release builds. The classic RSA CRT fault attack uses the raw, faulty private
operation result. Here the client hashes that result, combines it with a
fresh ML-KEM secret, and passes the combined secret into the TLS key schedule.
A fault that changes the representative gives the peers different traffic
keys and authenticated decryption fails. Re-encryption would detect that
arithmetic fault earlier, at the cost of an extra modular cube on every
decapsulation. For this experiment that diagnostic belongs in debug builds,
where we retain the check and can inject a fault to exercise it. The release
shortcut applies to this group's private RSA operations.

## Constant-time review

We reviewed RSA encapsulation and steady-state Takagi decapsulation on both
the scalar and AVX-IFMA paths, for single- and two-modulus shares.

## Pool sizing and process lifetime

The default 512 KiB budget gives the pool 128 logical slots at 4096 bytes per
slot. Generation reservations and pool-owned keys consume slots. The allocator
packs up to four records per block, and the secure heap can round a block to
the next power of two. For example, a 24 KiB budget gives six slots. Filling
all six takes two four-record blocks, which can use 32 KiB of secure heap on
a 64-bit build. Outstanding handshakes can also keep records alive after the
pool drops its references.

With thread-pool support compiled in, each active client `SSL_CTX` using the
default Takagi pool can start one to eight key-generation threads. The target
is half the effective CPU count, rounded down and clamped to that range.
Entering paired reuse can start one additional expiry thread. These private
workers are independent of the library-context `OSSL_set_max_threads()`
setting, including when it is zero. Builds without thread-pool support
generate single-use keys synchronously.

A prefork application should create its client `SSL_CTX` in each worker
after `fork()`. If the parent has already used a pool, finish or abandon
its handshakes and free their `SSL` objects and pooled client contexts
before forking. The child inherits queued RSA keys and the position in the
pair sequence, but only the calling thread survives. An inherited pool can
repeat the parent's next RSA modulus or pair, wait for a vanished producer,
or hang during teardown. Supporting an active pool across a fork would
require stopping its workers before the fork and rebuilding its inventory
before either process checks out another share.
