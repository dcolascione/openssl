# My RSA-KEM experiment

[Original OpenSSL README](README-OpenSSL.md) · [Implementation notes](README-RSA-KEM.md)

I have produced spectacular results for my RSA-KEM experiment.

**TLDR:** server cost is 15-21% LOWER than X25519+ML-KEM and 66%! lower than DHE-RSA. Client cost is complicated, but handshake latency (LNL, ex network) <1ms burst, ~4ms sustained once you go past ~1,100 handshake/s. Seems promising to me. Way faster than I expected: I wasn't expecting to beat X25519 with RSA!

To get it out of the way: yes, this thing provides perfect forward secrecy. Yes, it's RSA-based. No, not every use of RSA is vulnerable to long-term key compromise. I use the same protocol structure we use to drive hybrid PQC KEX, but I replace the classical part with RSA, then optimize the hell out of it.

Why do this? Because RSA isn't based on discrete logarithms. Recent attacks are rumored to affect DLP generally, not only for elliptic curves, but also for EC-in-a-trenchcoat things like finite-field Diffie-Hellman (like you'd use with old RSA). Discrete logarithms delenda est.

## So how does this RSA-KEM variant work?

### 1. Multi-power RSA

Instead of using `N = p * q`, we use `N = p² * q`, which means we get more modulus for the same number of p and q bits.[^power] My p and q are both 1024-bit primes; the modulus is a full 3072 bits. Literature (Takagi, et al.) suggests it's basically as hard to factor as a "real" 3072 modulus. Multi-power RSA lets us run faster because we come out way ahead finding smaller primes.

### 2. Prime pooling and batch generation

For most uses of RSA, you're generating one key at a time, which takes ~180ms in stock OpenSSL. Obviously not acceptable for a connection latency. I a) add a prime pool mechanism that decouples modulus-generation latency from connection latency[^pool], and b) made a new key generating algorithm optimized for bulk operation[^bulk], not one key at a time.

One typically does not make just one TLS connection. A browser can make dozens. Connections come in bursts, and we prepare ephemeral keypairs for KEM in advance. I use an adaptive approach that estimates the bandwidth-delay-product, as it were, of batch RSA key creation and sizes an internal queue to maximize throughput without wasting memory. When nothing is happening, we do no work.

### 3. Lighting the chip up like a Christmas tree

I have new vectorized kernels for prime discovery. We use every execution unit we can get our hands on (IFMA, scalar multiplier) in braided, unrolled loops to find tons of primes all at once.

### 4. Optional bipartite key recombination for burst mode

Key mixing under an optional 3-part hybrid KEX (`RSA_1`, `RSA_2`, ML-KEM) allows us to build a hybrid between per-connection PFS and time-period (e.g. per 30s) PFS. Totally optional, and we're still very fast in full PFS mode. Bipartite key recombination lets us take handshakes from ~280/s to ~1,100/s while staying within the "time-bounded forward secrecy" model that 0-RTT TLS modes do, except that in addition to a time bound, we have a probabilistic bound against attackers willing to crack some, but not all, ephemeral keys in a time window.

Imagine two lists of keys, L and R, each with two keys, L0, L1, and R0, R1. Normally, we'd choose `(L0, R0)` then `(L1, R1)` first. Notice how each key is used once. In bipartite combination mode, under pressure from a connection burst, we'd also use `(L0, R1)` and `(L1, R0)`, thus squeezing more handshakes out of the same number of RSA base keys. Each key *also* has a TTL; L0 is guaranteed to be wiped and forgotten forever after 30s by default. We also switch back to using single keys once the pressure abates and the key queue has a chance to fill up.

This way, we're able to position ourselves on a continuum. On one end, we have one key per connection, period, with per-connection PFS but lower burst capability. On the other end, we reuse a single KEM keypair for some time. The blast radius of a key pair compromise (which also requires an ML-KEM break!) is the one connection in the former case, and the whole 30s window in the latter case. Using two RSA keys in combination this way creates an intermediate level of security.

I may delete this whole mechanism, depending on feedback. We're already plenty fast without it, and I haven't even written the GPU kernel. Turns out even the CPU RSA kernel is much faster than I expected when I sketched out a limited key reuse facility.

(As an aside, the single-RSA 256-bit IFMA kernel in this tree beats the upstream OpenSSL one by 40% on LNL P-cores.)

## Running the benchmarks

From the repository root on Linux, build with the flags used on Lunar Lake. The TLS benchmark pins handshake workers to CPUs 0–3 and starts the pool on CPUs 4–7. Run each benchmark on an otherwise idle machine.

```sh
mkdir -p build/optimized
cd build/optimized
../../Configure no-shared no-module -O3 -march=native -fPIC -fvisibility=hidden -fno-semantic-interposition -g
make -j8
make rsa-kem-tests
make rsa-kem-tls-bench
make rsa-kem-client-bench
```

In the build directory, `rsa-kem-tls-perf.tsv` gives the warm-burst and sustained handshake timings. `rsa-kem-client-perf.tsv` gives the client and server timings for the exchange comparisons.

## FAQ

### Do we have perfect forward secrecy?

Yes, as defined by maintaining session privacy even after long-term keys are compromised. We are not secure, nor is anyone secure, against an attacker getting a memory dump of a process in the middle of a session.

### PFS... even though it's RSA-based?

Also yes.

### Is this FIPS compliant?

It's about as FIPS compliant as lithium is water-compliant. I start by using RSA exponent 3 instead of 65537 (big perf win, and safe for us because our messages are random) and escalate crimes from there.

### Is it secure?

To the best of my knowledge, assuming the security of the primitives, it should be. I've cribbed extensively from ML-KEM, including, e.g. using a dummy reject key to hide timing of vanishingly rare decrypt failures.

Of course you should take nobody's word for granted on security, not even mine. Famously, "anyone can make a cipher he himself cannot break".

The biggest security question marks are the use of multi-power RSA and the (OPTIONAL!) bipartite key mixing concept. If multi-power RSA is too exotic, we can fall back to multi-prime RSA and decrease our key generation rate to 2/3 of very fast, which is still fast.

### Isn't reusing keys ultra-bad? I hear if I reuse a CTR nonce, the sun explodes

In PFS mode, each RSA modulus is used once. In bipartite combination mode, each connection gets a unique pair of moduli, each of which can individually be used in up to `max_uses` (default 8) pairs.

Here, we're trying to compromise between each connection having unique keys and using an ephemeral keypair for a whole 30s window, or longer, as RFC 9690 contemplates. This scheme is much stricter than RFC 9690, which contemplates long-term reuse of RSA-KEM keys.

Keep in mind that you have to break both members of each pair *and* ML-KEM to decrypt the session. For RSA-KEM, reusing an ephemeral keypair doesn't cause anything bad to happen except increasing the compromise radius of a key break and creating time-limited linkability.

### Lean...

...ing tower of hacks? Why, thank you!

### Did you write this by hand?

The exposition, yes. The code, no. I just did this tonight and wouldn't have had time to hand-optimize all the vector stuff. I directed the overall design.

### What happens on pool underflow?

It depends. Once we're out of never-used keys, if we're in bipartite mode, we start reusing keys in new combinations up to the limits spelled out in `max_uses` and `key_ttl`. If we're in PFS mode, or after we deplete allowed key combinations, we block waiting for worker threads to produce more RSA keys. Ultimately, as load increases, connection rate converges to prime production rate. Normal client machines should seldom hit this situation, and because our prime generation is so fast, the consequence of doing so is that connection latency decays from excellent to merely adequate.

If we need a `_1`, `_2` key combination and have checked all our grid cells, we need to make a new batch; we don't have to wait for the whole batch: clients waiting on a prime can get the primes as they come off the assembly line, usually after around 5ms.

### Does a max `key_ttl` of 30s mean we have a latency spike every 30s?

No. We have a continuous queue of RSA keys ready to be used. The 30s timer starts ticking when each key is used. In PFS mode, there's no reuse and each key is discarded immediately upon its first and only use.

### So we drain battery continuously?

No. We stop making new primes and RSA keys when our queue fills up, and we size the queue by estimated bulk demand and observed prime creation time.

### How much memory do we use?

Default memory cap is 512KB.

### What makes this so cheap on the server?

The client generates all the RSA keys. All the server does is take the session key it's generated anyway and encrypt it under the public key the client sends as a normal part of the KEM protocol. For this RSA-KEM project, the encapsulation is just regular RSA modular exponentiation. However, because we have bipartite keys, we're able to do the two encapsulations in parallel, so the server gets its two RSA encrypt operations for the price of one.

### Why not just literal RFC 9690?

Too slow.

### Isn't it bad to give users config knobs they don't know how to use?

For a production system, yes. For a research sketch, no. Lots of famous cryptosystems, like AES, are combinations of parameterized schemes with specific parameter values, values that were in flux during standardization. The purpose of the knobs is to figure out what works.

### Wouldn't GPU or NPU kernels be faster?

Probably, possibly much. Future work. I'm encouraged that even a pure CPU implementation seems more than efficient enough to be viable.

### Should I use this in production?

**ABSOLUTELY DO NOT USE THIS IN PRODUCTION. DO NOT USE ANY CRYPTOSYSTEM, ESPECIALLY NEW, WITHOUT EXPERT REVIEW. I AM NOT AN EXPERT. THIS SHOULD GO WITHOUT SAYING BUT I MUST INCLUDE THIS NOTE ANYWAY.**

[^power]: `N = p² * q`? Is it possible to learn this... power? Not from a standards committee. Multi-prime RSA, i.e. `N = p * q * r`, has precedent and OpenSSL has OOTB support for it, but `N = p² * q` has a smaller literature, begun with Takagi describing the technique in 1998.

[^pool]: Unless the pool underflows, but if it does, on a client, you're going to hit other contention issues too.

[^bulk]: Apparently under-explored in the literature, unless you're the sort of guy who says "You know what? I'm going to make a POST QUANTUM RSA, and I'm going to do it with ONE TERABYTE keys". Fun paper, but useless for this project.