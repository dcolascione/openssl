#!/usr/bin/env python3
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
# Licensed under the Apache License 2.0, available in LICENSE.

"""Compare prime discovery on identical, independently drawn 1024-bit windows."""

import argparse
import csv
import os
from pathlib import Path
import random
import subprocess
import tempfile

LAYOUTS = [
    ("stock", "window"), ("vector", "window"), ("1v1s", "window"),
    ("new-1v1s", "window"), ("vector", "pool"), ("1v1s", "pool"),
    ("new-1v1s", "pool"),
]
ARITHMETIC = [
    ("vector", "window"), ("1v1s", "window"), ("rows", "window"),
    ("new-1v1s", "window"), ("fused-1v1s", "window"),
    ("new-1v1s", "pool"), ("fused-1v1s", "pool"),
]
LIMITS = [16384, 65536, 131072, 262144, 524288, 786432, 1000000]
WIDTH = {"stock": 4, "vector": 4, "1v1s": 5, "rows": 5, "new-1v1s": 5, "fused-1v1s": 5}


def origins(path, count):
    if path.exists():
        if path.stat().st_size != 128 * count:
            raise ValueError(f"{path} has the wrong number of origins")
        return
    with path.open("xb") as output:
        written = 0
        while written < count:
            seed = bytearray(os.urandom(128))
            seed[0] |= 1
            seed[-1] |= 0x80
            if seed[-1] < 0xD4 or (int.from_bytes(seed, "little") + 16382).bit_length() > 1024:
                continue
            output.write(seed)
            written += 1


def replay(binary, cpu, layout, path, count, verify=False):
    mode, policy, limit = layout
    cmd = ["taskset", "-c", str(cpu), binary, "discover", mode, policy, str(path), str(count)]
    if limit != 1000000:
        cmd.append(f"limit={limit}")
    if verify:
        cmd.append("verify")
    run = subprocess.run(cmd, capture_output=True, text=True)
    if run.returncode:
        raise RuntimeError(f"{' '.join(cmd)} exited {run.returncode}\n{run.stderr}")
    metrics, positions = run.stdout.splitlines()
    stats = {k: int(v) for k, v in (item.split("=") for item in metrics.split())}
    prefix, offsets = positions.split("=")
    if prefix != "offsets" or len(offsets) != 4 * count:
        raise ValueError("incomplete window results")
    accounted = sum(stats[k] for k in ("useful", "overshoot", "tail_pad", "drain_pad"))
    if (stats["windows"] != count or accounted != WIDTH[mode] * stats["groups"]
            or stats["primes"] != sum(offsets[i:i + 4] != "0000" for i in range(0, len(offsets), 4))):
        raise ValueError(f"candidate or factor accounting failed: {stats}")
    return stats, offsets


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("directory", type=Path, help="random origin files and measured TSV output")
    parser.add_argument("--suite", choices=["layouts", "arithmetic", "depth"], default="layouts")
    parser.add_argument("--cpus", nargs="+", type=int, default=[0, 4])
    parser.add_argument("--windows", type=int, default=96, help="distinct windows per block")
    parser.add_argument("--squares", type=int, default=2, help="sets of seven position-balanced blocks")
    parser.add_argument("--order-seed", type=int, default=83052)
    parser.add_argument("--long-pool", action="store_true", help="replay the whole cohort with one drain")
    args = parser.parse_args()
    if min(args.windows, args.squares) < 1:
        parser.error("windows and squares must be positive")
    args.directory.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.order_seed)
    layouts = LAYOUTS if args.suite == "layouts" else ARITHMETIC
    configs = [(mode, policy, 1000000) for mode, policy in layouts]
    if args.suite == "depth":
        configs = [("1v1s", "window", limit) for limit in LIMITS]
    files = [args.directory / f"origins-{i:03}.bin" for i in range(len(configs) * args.squares)]
    for path in files:
        origins(path, args.windows)

    reference = {}
    useful = {}
    with tempfile.NamedTemporaryFile("w", dir=args.directory, prefix=f"{args.suite}-", suffix=".tsv",
                                     newline="", delete=False) as output:
        print(f"Timings: {output.name}", flush=True)
        writer = None

        def measure(block, position, cpu, layout, path, count):
            nonlocal writer
            stats, offsets = replay(args.binary, cpu, layout, path, count)
            identity = offsets, stats["empty"]
            if (reference.setdefault(block, identity) != identity
                    or useful.setdefault((block, layout[2]), stats["useful"]) != stats["useful"]):
                raise ValueError(f"window disagreement at block {block}, CPU {cpu}, {layout}")
            row = dict(block=block, position=position, cpu=cpu, mode=layout[0],
                       policy=layout[1], sieve_limit=layout[2], **stats)
            if writer is None:
                writer = csv.DictWriter(output, fieldnames=row, delimiter="\t")
                writer.writeheader()
            writer.writerow(row)
            output.flush()

        for square in range(args.squares):
            layouts = configs[:]
            rng.shuffle(layouts)
            shifts = list(range(len(layouts)))
            rng.shuffle(shifts)
            for index, shift in enumerate(shifts):
                block = square * len(layouts) + index
                order = layouts[shift:] + layouts[:shift]
                cpus = args.cpus[:]
                rng.shuffle(cpus)
                for cpu in cpus:
                    for pos, layout in enumerate(order):
                        measure(block, pos, cpu, layout, files[block], args.windows)
                print(f"Paired block {block + 1}/{len(files)}", flush=True)

        if args.long_pool:
            with tempfile.NamedTemporaryFile("wb", dir=args.directory, prefix="cohort-", suffix=".bin") as f:
                for path in files:
                    f.write(path.read_bytes())
                f.flush()
                reference["whole"] = ("".join(reference[b][0] for b in range(len(files))),
                                      sum(reference[b][1] for b in range(len(files))))
                for limit in {c[2] for c in configs}:
                    useful["whole", limit] = sum(useful[b, limit] for b in range(len(files)))
                for cpu in args.cpus:
                    order = configs[:]
                    rng.shuffle(order)
                    for pos, layout in enumerate(order):
                        measure("whole", pos, cpu, layout, Path(f.name), args.windows * len(files))
                    print(f"Whole cohort on CPU {cpu}", flush=True)

    for block, path in enumerate(files):
        stats, offsets = replay(args.binary, args.cpus[0], ("stock", "window", 1000000),
                                path, args.windows, verify=True)
        if ((offsets, stats["empty"]) != reference[block]
                or stats["useful"] != useful[block, 1000000]):
            raise ValueError(f"independent prime check disagreed at block {block}")
    print(f"Verified factors and per-window offsets for {len(files) * args.windows} random origins.")


if __name__ == "__main__":
    main()