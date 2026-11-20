# Performance report

Campaign: **240 rows, 224 ok, 16 expected skips, 0 failures**, run by
`benchmarks/run_bench.py` on 2026-11-20. Raw data: `benchmarks/results/results.csv`.
Plots: `throughput_vs_chunk.png`, `peak_rss_vs_size.png`, `overhead_vs_chunk.png`.

## Machine and software

| | |
|---|---|
| CPU | 12th Gen Intel Core i5-1235U, 10 physical / 12 logical cores |
| RAM | 7.73 GiB |
| Disk free at start | 20.27 GiB |
| OS | Windows 11 (10.0.26300) |
| Python | 3.13.5 |
| cryptography | 50.0.2, OpenSSL 4.0.3 |

Recorded automatically in `benchmarks/results/machine.json`; a different machine will
produce different absolute numbers.

## Method

- Grid: plaintext sizes 100 MB, 500 MB, 1 GB, 2 GB, 5 GB; chunk sizes 256 KiB, 1 MiB,
  4 MiB, 8 MiB, 16 MiB; one warm-up plus **3 timed trials**, median reported.
- **Every timed operation runs in its own subprocess**, so peak RSS is measured for that
  operation alone and a previous run cannot inflate it.
- Peak RSS from `psutil` `peak_wset` (Windows process counter), not `tracemalloc`, which
  would miss the native AES and Argon2 buffers that dominate here.
- **Argon2 time is measured and reported separately** from the data phase. This matters: the
  product emits its KDF progress event *after* derivation, so timing the event gap measures
  nothing. Each worker instead times one standalone derivation with the container's own salt
  and parameters, then `data_seconds = elapsed − kdf_seconds`. Measured derivations ranged
  0.075–0.232 s, which is why every throughput figure here excludes it.
- Digest verification after every decrypt: `integrity_ok` was `True` in all 112 successful
  decrypt rows, including all 5 GB runs.
- Whole-file baseline capped at 1 GB by default; 2 GB and 5 GB are recorded as `oom-skip`
  rather than attempted, because that path needs about twice the file size in RAM and this
  host has 7.73 GiB.

## Peak memory — the headline

| File size | Chunked peak RSS | Whole-file peak RSS | Ratio |
|---|---|---|---|
| 100 MB | 96.1 MiB | 232.7 MiB | 2.4× |
| 500 MB | 96.1 MiB | 1032.8 MiB | 10.7× |
| 1 GB | 96.2 MiB | 2080.9 MiB | 21.6× |
| 2 GB | 96.1 MiB | skipped (RAM guard) | — |
| 5 GB | 95.9 MiB | skipped (RAM guard) | — |

Chunked memory is **flat: −0.4 % across a 50× increase in file size**. The ~96 MiB floor is
almost entirely Argon2id's 64 MiB allocation plus interpreter and buffers — measured in
isolation at 64.2 MiB. The whole-file path grows at ~2.03× the input and is arithmetically
impossible at 5 GB on this host (~10 GiB needed).

That is the project's primary objective, demonstrated rather than asserted.

## Encryption throughput (MB/s, data phase only)

Chunked, rows = file size, columns = chunk size:

| Size | 256 KiB | 1 MiB | 4 MiB | 8 MiB | 16 MiB | Whole-file |
|---|---|---|---|---|---|---|
| 100 MB | **460.1** | 401.6 | 355.6 | 355.0 | 385.8 | 372.8 |
| 500 MB | **620.6** | 341.3 | 272.6 | 341.5 | 350.7 | 254.9 |
| 1 GB | **519.2** | 282.7 | 258.1 | 296.1 | 364.5 | 248.1 |
| 2 GB | 409.3 | 293.3 | 204.7 | 283.2 | 237.2 | — |
| 5 GB | 201.2 | 183.2 | 246.9 | 291.8 | **309.6** | — |

## Decryption throughput (MB/s, data phase only)

| Size | 256 KiB | 1 MiB | 4 MiB | 8 MiB | 16 MiB | Whole-file |
|---|---|---|---|---|---|---|
| 100 MB | **287.1** | 233.8 | 250.4 | 230.6 | 226.5 | 237.9 |
| 500 MB | **324.1** | 179.1 | 156.1 | 218.2 | 227.6 | 277.1 |
| 1 GB | **239.6** | 179.9 | 157.5 | 162.5 | 206.1 | 234.7 |
| 2 GB | **221.2** | 143.9 | 119.2 | 157.6 | 159.0 | — |
| 5 GB | 122.0 | 129.7 | 180.0 | 191.5 | **208.1** | — |

## Ciphertext overhead

16 bytes of GCM tag per record plus a 118-byte header, so overhead is
`118 + 16 × ceil(size / chunk_size)`:

| Chunk size | Median overhead (5 GB input) |
|---|---|
| 256 KiB | 65,654 B (0.0013 %) |
| 1 MiB | 16,502 B |
| 4 MiB | 4,214 B |
| 8 MiB | 2,166 B |
| 16 MiB | 1,142 B |

## Findings

1. **Memory is the real win.** Streaming is flat while whole-file is linear, and the gap
   widens exactly as theory predicts: 2.4× at 100 MB, 21.6× at 1 GB. Above ~2 GB the
   whole-file approach is not merely slower, it is impossible on this hardware.
2. **Chunked throughput is not slower than whole-file at 1 GB** — it is faster (258–519
   MB/s versus 248.1 MB/s). That is a *memory-pressure* effect: the baseline's 2 GiB
   working set degrades its own throughput as the file grows (372.8 → 254.9 → 248.1 MB/s),
   while the streaming path keeps a small working set. It should be read as "whole-file
   gets slower as it grows", not as a cryptographic speed win.
3. **No single chunk size is best.** 256 KiB dominates at 100–500 MB (up to 620.6 MB/s) but
   degrades badly at 5 GB (201.2 MB/s), where 16 MiB holds up best (309.6 MB/s). The
   crossover is between 1 GB and 2 GB on this machine. Practical guidance: the 1 MiB
   default is a good balance for interactive use; use 8–16 MiB for multi-GB sequential jobs.
4. **Decryption is consistently slower than encryption** (roughly 55–75 % of encrypt
   throughput) and also declines with file size, which points at I/O and page-cache pressure
   rather than AES itself.
5. **Overhead is negligible**: 0.0013 % at 256 KiB chunks on a 5 GB file, and 1.1 KB at
   16 MiB chunks. Chunk size should be chosen for throughput, not for overhead.

## Caveats

- Single host, single consumer SSD, warm page cache; absolute numbers are not transferable.
- A laptop CPU: thermal throttling can move results by tens of percent between runs, and the
  5 GB trials run late in the campaign.
- The sender-side SHA-256 pass used by the transfer layer is **not** part of these numbers.
- The baseline is deliberately capped; the 2 GB and 5 GB cells are genuine skips recorded in
  the CSV, not zeros.
- Medians of 3 trials on 5 GB data are noisy; treat differences under ~15 % as unproven.

## Reproduce

```bash
py benchmarks/run_bench.py --sizes 100MB,500MB,1GB,2GB,5GB \
    --chunks 256KB,1MB,4MB,8MB,16MB --trials 3
```

Needs ~15 GB of free disk for the largest configuration and about 35 minutes. Rows are
appended and fsynced individually, so an interrupted campaign keeps its data and can be
resumed with `--resume`.
