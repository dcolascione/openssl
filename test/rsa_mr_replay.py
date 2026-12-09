#! /usr/bin/env python3
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
# Licensed under the Apache License 2.0, available in LICENSE.

"""Replay the same Miller–Rabin witnesses and sieve survivors on each core."""

import argparse
import csv
import math
from pathlib import Path
import random
import secrets
import subprocess
import sys

FACTORS = 20
ROUNDS = (5, 8, 10)
MODES = ("stock", "full", "asm", "hitch", "fifth", "mixed")


def write_word(out, value):
    out.write(value.to_bytes(128, "little"))


def write_factor(out, n, edges):
    twos = ((n - 1) & -(n - 1)).bit_length() - 1
    d = (n - 1) >> twos
    write_word(out, n)
    write_word(out, d)
    out.write(bytes([twos]))
    for i in range(max(ROUNDS)):
        a = (1, n - 1, 2)[i] if edges and i < 3 else 2 + secrets.randbelow(n - 3)
        r = pow(a, d, n)
        write_word(out, a)
        write_word(out, (r << 1024) % n)
        write_word(out, (r << 1040) % n)
        passed = r in (1, n - 1)
        for _ in range(twos - 1):
            r = r * r % n
            passed |= r == n - 1
        out.write(bytes([passed]))


def sieve_product(limit):
    prime = bytearray(b"\1") * (limit + 1)
    for p in range(2, math.isqrt(limit) + 1):
        if prime[p]:
            start = p * p
            prime[start::p] = bytes((limit - start) // p + 1)
    return math.prod(p for p in range(2, limit + 1) if prime[p])


def fixtures(directory, openssl):
    sieve = sieve_product(1_000_000)
    primes = []
    while len(primes) < FACTORS:
        n = int(subprocess.check_output([openssl, "prime", "-generate", "-bits", "1024"]))
        if n % 3 == 2:
            primes.append(n)
    sides = [primes[0]]
    while len(sides) < 3 * FACTORS:
        n = secrets.randbits(1024) | (3 << 1022) | 1
        if n % 3 == 2 and math.gcd(n, sieve) == 1:
            sides.append(n)
    for verify in (False, True):
        with (directory / ("edges.bin" if verify else "primes.bin")).open("xb") as out:
            for i, prime in enumerate(primes):
                n = prime
                if verify and i % 3 != 0:
                    # An odd multiple of 5 with exactly 1..20 trailing zeroes in n-1.
                    shift = 1 + i
                    k = (secrets.randbits(1023 - shift) | (1 << (1022 - shift))) * 2 + 1
                    k += 2 * ((-pow(2, -shift, 5) - k) * 3 % 5)
                    n = (k << shift) + 1
                    assert n % 5 == 0 and n.bit_length() == 1024
                write_factor(out, n, verify)
            for n in sides:
                write_word(out, n)
                sign = -1 if n % 8 in (3, 5) else 1
                out.write(bytes([pow(2, n // 2, n) == sign % n]))


def provider_replay(args, binary):
    from rsa_braid_replay import origins

    rng = random.Random(args.seed)
    count = args.provider_windows
    if count < 4 or count % 4:
        raise ValueError("provider window count must be a positive multiple of four")
    log = args.directory / f"provider-{args.seed}.csv"
    with log.open("x", newline="") as output:
        rows = csv.writer(output)
        rows.writerow(["block", "cpu", "position", "mode", "ns", "windows", "extras",
                       "side_screens", "side_hits", "different_windows"])
        for block in range(args.blocks):
            path = args.directory / f"provider-{block:02}.bin"
            if not path.exists():
                origins(path, count + 16)
            reference = None
            cpus = args.cores.copy()
            rng.shuffle(cpus)
            for cpu in cpus:
                modes = ["stock", "asm", "hitch"]
                random.Random(args.seed + cpu + block // 3).shuffle(modes)
                shift = block % 3
                for pos, mode in enumerate(modes[shift:] + modes[:shift]):
                    cmd = ["taskset", "-c", str(cpu), binary, "discover", path, mode, str(count)]
                    if cpu == cpus[0] and pos == 0:
                        cmd.append("verify")
                    metrics, line = subprocess.check_output(cmd, text=True).splitlines()
                    offsets = [int(line[i:i + 4], 16) for i in range(0, len(line), 4)]
                    if len(offsets) * 128 != path.stat().st_size or sum(map(bool, offsets)) != count:
                        raise ValueError("incomplete provider replay")
                    if reference is None:
                        reference = offsets
                    if any(a and b and a != b for a, b in zip(reference, offsets)):
                        raise ValueError("different winning offsets in the same window")
                    # At a finite cutoff an in-flight window can exchange places
                    # with a later one. Count those differences in the results.
                    different = sum(a != b for a, b in zip(reference, offsets))
                    rows.writerow([block, cpu, pos, mode, *metrics.split(","), different])
                output.flush()
            print(f"provider cohort {block + 1}/{args.blocks}", file=sys.stderr, flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path)
    p.add_argument("--build", default="build/optimized", type=Path)
    p.add_argument("--cores", type=int, nargs="+", default=[0, 4])
    p.add_argument("--blocks", type=int, default=8)
    p.add_argument("--seed", type=int, default=4271)
    p.add_argument("--reuse", action="store_true")
    p.add_argument("--provider-windows", type=int,
                   help="time the provider discovering this many factors per cohort")
    p.add_argument("--groups", type=int, nargs="+", choices=[1, 4, 20], default=[1, 4, 20])
    args = p.parse_args()
    args.directory.mkdir(parents=True, exist_ok=True)
    binary = args.build / "test/rsa_mr_bench"
    if args.provider_windows is not None:
        provider_replay(args, binary)
        return
    if not args.reuse:
        fixtures(args.directory, args.build / "apps/openssl")
    rng = random.Random(args.seed)
    for cpu in args.cores:
        subprocess.run(["taskset", "-c", str(cpu), binary, args.directory / "edges.bin",
                        "check"], check=True)
    output = args.directory / f"timings-{args.seed}.csv"
    with output.open("x", newline="") as log:
        rows = csv.writer(log)
        rows.writerow(["block", "cpu", "group", "rounds", "mode", "quartets", "quintets",
                       "side_target", "side_in_mr", "mr_ns", "all_ns"])
        for block in range(args.blocks):
            cores = args.cores.copy()
            rng.shuffle(cores)
            for cpu in cores:
                cases = [(g, w) for g in args.groups for w in ROUNDS]
                rng.shuffle(cases)
                for group, count in cases:
                    modes = list(MODES)
                    rng.shuffle(modes)
                    for mode in modes:
                        fields = subprocess.check_output([
                            "taskset", "-c", str(cpu), binary, args.directory / "primes.bin",
                            mode, str(group), str(count)
                        ], text=True).strip().split(",")
                        rows.writerow([block, cpu, group, count, mode, *fields])
                    log.flush()
                print(f"block {block + 1}/{args.blocks}, CPU {cpu}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
