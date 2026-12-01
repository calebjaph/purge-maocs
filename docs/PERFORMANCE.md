# Performance Notes

These are measured observations, not synthetic claims. Reproduce with
`scripts/bench.sh` and `cargo bench`.

## Hardware/software

- Apple M6, 12 CPU cores, 16 GiB RAM
- macOS 27.0 (build 26A425)
- arm64
- APFS, `/private/tmp` dataset
- Rust stable 1.100.1, release profile (`lto = "fat"`, `codegen-units = 1`,
  stripped symbols)

## Metadata walk benchmark

Criterion benchmark `metadata_walk_20k_files`:
100 directories × 200 files (20,000 files, 1 KiB each), 8 worker threads,
bounded queue 1024.

```
time: [69.678 ms 72.394 ms 73.961 ms]
```

This measures scanner traversal + metadata + event delivery, not filesystem
cache warmup or disk I/O. The dataset is created once per benchmark process.

## CLI analyze benchmark

Dataset: 50,000 files across 501 directories, 15-byte files, warm cache.
Command (release):

```bash
purge --profile performance analyze --path /private/tmp/purge-bench/dataset --json
```

Observed `/usr/bin/time -l`:

| Profile | Report duration | Wall time | Max RSS |
| --- | ---: | ---: | ---: |
| performance | 24 ms | 0.03 s | 10.7 MiB |
| eco | 95 ms | 0.10 s | 8.8 MiB |
| balanced | — | 0.033–0.080 s (5 runs) | — |

The first cold-cache run of the same dataset took 0.25 s and 9.5 MiB RSS. These
numbers exclude dataset creation. They are not extrapolated to real home
directories or millions of files.

## Real-home targeted scan

A default (`balanced`, non-deep) `purge scan --json` on this machine's actual
home and authorized `/Library` roots, with data/config relocated to
`/private/tmp`, completed in **3.75–4.17 s wall / 3.74–4.00 s reported** over
**478,260–478,445 entries** (150,994–151,004 directories). `/usr/bin/time -l`
reported **17.0–28.9 MiB maximum resident set size** and **10.2–22.0 MiB peak
memory footprint** across runs. The latest run produced 191 candidates:
26 SAFE (21.1 MB), 153 REVIEW (19.5 GB), 12 HIGH (12.6 GB) — HIGH grew when
Xcode/Safari/Brave were detected as running, which correctly removes them from
deep cleanup eligibility. Errors were capped at 200; most were TCC/permission
failures in application containers. This is one real observation, not a
benchmark guarantee.

## Design implications

- Worker threads are capped at 32; profiles choose 1/4, 1/2 or all CPUs.
- Bounded job/result queues provide backpressure; the classifier runs on the
  consumer thread.
- Only candidates are retained, not every scanned file. Grouping prevents
  per-file candidate explosions for caches.
- Hardlinks are counted once; sparse files are reported from allocated blocks.
- Duplicate metadata is capped by `--max-files` (default 1,000,000) to bound
  memory; hashing uses thread-local reusable buffers and only same-size groups.
- Reports/duplicate hashing are single-pass; no file content is held in memory.

## How to measure on your machine

```bash
cargo build --release
FILES=50000 DIRS=500 ./scripts/bench.sh
cargo bench --bench scan -- --sample-size 10
```

Use `/usr/bin/time -l` on macOS for maximum RSS. Do not compare warm-cache
numbers across different filesystems without noting the difference.
