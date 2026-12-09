#!/usr/bin/env python3
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
# Licensed under the Apache License 2.0, available in LICENSE.

"""Run the RSA-KEM suite on Lunar Lake using Linux perf stat.

From a configured build directory: make rsa-kem-bench
Compare diagnostic builds: python3 test/rsa_kem_perf.py build/full-square build/diagnostic

stdout is TSV. The driver's own timed results and refill percentiles go to
stderr. Legacy workloads count the full invocation. Pool workloads enable
counters during timed trials and exclude prefill, idle checks and teardown.
eff_GHz uses summed user CPU time for all participating threads. Mixed P/E runs sum
unscaled events from the two disjoint PMUs. Repeated passes reverse build order.
"""

import argparse
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys


EVENTS = ("cycles", "instructions", "branches", "branch-misses")
ISLANDS = (("0", "0-3", "cpu_core"), ("4", "4-7", "cpu_atom"))


def workloads(core, island):
    # Arguments before the sample count, number of samples, reporting unit.
    for args, count, unit in (
        ("kernel 1024", 4096, "quartet"),
        ("kernel 1536", 4096, "quartet"),
        ("modexp", 4096, "quartet"),
        ("takagi-decap", 1000, "first+warm+pair"),
        ("takagi-pair", 8192, "pair"),
        ("takagi-pair-refresh 16", 8192, "pair"),
        ("takagi-pair-refresh 4", 8192, "pair"),
        ("stages stock", 256, "key"),
        ("stages takagi-p2q", 256, "key"),
    ):
        yield core, args, count, unit
    yield core, "pool stock 1", 40, "key"
    yield island, "pool stock 4", 40, "key"
    yield core, "pool takagi-p2q 1", 40, "key"
    yield island, "pool takagi-p2q 4", 40, "key"


def refill_summary(output, trials):
    rows = [line.split() for line in output.splitlines()[1:]]
    if len(rows) != trials:
        raise ValueError(f"expected {trials} refill trials, got {len(rows)}")
    first, full, per_key = ([float(row[i]) for row in rows] for i in (1, 2, 3))
    p95 = math.ceil(0.95 * trials) - 1
    return (f"first mean/p95 {statistics.mean(first):.3f}/{sorted(first)[p95]:.3f} ms; "
            f"batch mean/p95 {statistics.mean(full):.3f}/{sorted(full)[p95]:.3f} ms; "
            f"{statistics.mean(per_key):.3f} ms/key")


POOL_FIELDS = (
    "keys_s", "checkout_mean_us", "checkout_p50_us", "checkout_p95_us",
    "checkout_p99_us", "decap_p50_us", "decap_p95_us", "one_mod", "two_mod",
    "workers", "veto_one_mod", "peak_key_bytes", "idle_wakeups",
    "warm_1", "warm_2", "burst_1", "burst_2", "calm_1", "calm_2",
)


def pool_workloads():
    for core, island, pmu in ISLANDS:
        for cpus in (core, island):
            yield cpus, (pmu,), "pool-barrier-cold", 40, "share"
            yield cpus, (pmu,), "pool-cold", 40, "share"
            yield cpus, (pmu,), "pool-barrier-stream", 512, "share"
            yield cpus, (pmu,), "pool-stream", 512, "share"
    pmus = ("cpu_core", "cpu_atom")
    for rate in (50, 200, 500, 1500, 5000):
        yield "0-7", pmus, f"pool-burst {rate}", 256, "handshake"
    yield "0-7", pmus, "pool-veto 10000", 1024, "handshake"


def run(pass_number, build, cpus, pmus, args, count, unit):
    groups = []
    for pmu in pmus:
        group = "{" + ",".join(f"{pmu}/{event}/u" for event in EVENTS) + "}"
        groups.extend(["-e", group])
    pool = args.startswith("pool-")
    command = ["taskset", "-c", cpus, "perf", "stat", "-j", "--no-scale", *groups]
    fds = ()
    env = None
    if pool:
        ctl_r, ctl_w = os.pipe()
        ack_r, ack_w = os.pipe()
        fds = (ctl_r, ctl_w, ack_r, ack_w)
        env = dict(os.environ, RSA_POOL_PERF_CTL=str(ctl_w), RSA_POOL_PERF_ACK=str(ack_r))
        command.extend(["-D", "-1", "--control", f"fd:{ctl_r},{ack_w}"])
    command.extend(["-e", "duration_time,user_time", "--", str(build / "test/rsa_kem_bench"),
                    *args.split(), str(count)])
    try:
        result = subprocess.run(command, capture_output=True, text=True, pass_fds=fds, env=env)
    finally:
        for fd in fds:
            os.close(fd)
    if result.returncode:
        sys.exit(f"{' '.join(command)} failed ({result.returncode})\n"
                 f"{result.stdout}{result.stderr}")
    counters = {}
    for line in result.stderr.splitlines():
        if not line.lstrip().startswith("{"):
            print(line, file=sys.stderr)
            continue
        event = json.loads(line)
        if (len(pmus) == 1 and event["event"] not in ("duration_time", "user_time")
                and float(event["pcnt-running"]) < 99.9):
            sys.exit(f"{event['event']} did not count for the full run on CPUs {cpus}")
        counters[event["event"]] = float(event["counter-value"])

    cycles, insns, branches, misses = (sum(counters[f"{p}/{e}/u"] for p in pmus) for e in EVENTS)
    ns = counters["duration_time"]
    user_ns = counters["user_time"]
    refill = args.startswith("pool ")
    ops = count * 8 if refill else count
    detail = refill_summary(result.stdout, count) if refill else result.stdout.strip()
    fields = dict(item.split("=", 1) for item in detail.split()) if pool else {}
    if pool:
        ns = int(fields["elapsed_ns"])
        user_ns = int(fields["user_ns"])
    print(f"{build} CPUs {cpus} {args} {count}\n{detail}", file=sys.stderr)
    print(f"{pass_number}\t{build}\t{cpus}\t{args}\t{unit}\t{ops}\t{ns / (1000 * ops):.3f}"
          f"\t{cycles / ops:.0f}\t{cycles / user_ns:.3f}\t{insns / ops:.0f}"
          f"\t{insns / cycles:.3f}\t{branches / ops:.1f}\t{misses / ops:.2f}",
          *(fields.get(name, "") for name in POOL_FIELDS), sep="\t",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("builds", nargs="*", type=Path, default=[Path.cwd()],
                        help="configured build directories (default: current directory)")
    parser.add_argument("--repeat", type=int, default=1, help="number of full passes")
    parser.add_argument("--pool-only", action="store_true", help="run only the adaptive pool suite")
    parser.add_argument("--cpus", action="append", metavar="SET",
                        help="run entries pinned to this exact CPU set (repeatable)")
    parser.add_argument("--workload", action="append", metavar="NAME",
                        help="run this named workload (repeatable)")
    options = parser.parse_args()
    options.builds = [build.resolve() for build in options.builds]
    if options.repeat < 1:
        parser.error("--repeat must be positive")
    for build in options.builds:
        if not (build / "test/rsa_kem_bench").is_file():
            parser.error(f"missing {build}/test/rsa_kem_bench")
    runs = []
    if not options.pool_only:
        for core, island, pmu in ISLANDS:
            for cpus, args, count, unit in workloads(core, island):
                runs.append((cpus, (pmu,), args, count, unit))
    runs.extend(pool_workloads())
    runs = [run for run in runs if (not options.cpus or run[0] in options.cpus)
            and (not options.workload or run[2] in options.workload)]
    if not runs:
        parser.error("no workloads match the selected CPU sets and names")
    print("pass\tbuild\tcpus\tworkload\tunit\tops\twall_us\tuser_cycles\teff_GHz"
          "\tuser_insns\tIPC\tbranches_u\tbranch_misses_u", *POOL_FIELDS, sep="\t", flush=True)
    for i in range(options.repeat):
        order = options.builds if i % 2 == 0 else options.builds[::-1]
        for cpus, pmus, args, count, unit in runs:
            for build in order:
                run(i + 1, build, cpus, pmus, args, count, unit)


if __name__ == "__main__":
    main()
