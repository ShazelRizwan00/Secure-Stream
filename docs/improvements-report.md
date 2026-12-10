# Hot-path improvements — measured before/after

`IMPROVEMENTS.md` proposed four edits to the encryption data path plus three one-liners,
and claimed about **1.54x** from the code changes alone and about **2.46x** with `fsync`
made optional. This document reports what those changes actually measured **on this
machine, this session**, using a harness that keeps the old loop around so the comparison
can be re-run at any time.

Everything here is reproducible with the commands at the end. Raw output:
`benchmarks/results/improvements_before.json` and `improvements_after.json` (regenerated,
not committed — `benchmarks/results/` is git-ignored by policy).

## Summary

| What | Before | After | Speedup |
|---|---|---|---|
| Encryption data path (512 × 1 MiB sealed from memory) | 591.5 MiB/s | 971.3 MiB/s | **1.64x** |
| Decryption data path (512 × 1 MiB opened from memory) | 664.4 MiB/s | 1086.2 MiB/s | **1.63x** |
| `encrypt_file` end to end, 128 MiB, default durability | 204.8 MiB/s | 288.7 MiB/s | **1.41x** |
| `decrypt_file` end to end, 128 MiB, default durability | 189.4 MiB/s | 299.1 MiB/s | **1.58x** |

The drift-cancelling measurement (both implementations alternated inside the same run,
ratio taken round by round, median reported) gives **1.66x for encryption and 1.84x for
decryption** on the data path — see "Paired ratios" below. The end-to-end rows are
disk-limited on this laptop and noisier; they are reported for completeness, not as the
headline.

Two of `IMPROVEMENTS.md`'s micro-benchmarks did **not** reproduce here, and the re-measured
figures are used below: `zero()` is about **4x** faster (188.8 ms → 46.6 ms per 100k calls),
not 16x; and `peak_rss()` costs **21.7 µs** per call, not 28 µs. Neither changes any
conclusion — both are noise next to a whole-file run — but the estimates were estimates, and
this document only quotes what was measured.

Container format, wire protocol and security argument are unchanged. This was verified by
pinning every random input and encrypting the same file with the old and new code:
**30152 bytes, identical SHA-256, in both directions** (`git stash`-free check, script in
"Reproduction").

## Machine and software

| | |
|---|---|
| CPU | 12th Gen Intel Core i5-1235U (10 physical / 12 logical) |
| RAM | 7.73 GiB |
| OS | Windows 11 (10.0.26300) |
| Python | 3.13.5 |
| cryptography | 50.0.2, OpenSSL 4.0.3 |
| File system | NTFS, benchmark files in `%TEMP%` on the system SSD |

This is a laptop with a noisy, thermally limited CPU. Two consequences shaped the method:
sustained load drops raw AES throughput from ~1250 MiB/s to ~750–960 MiB/s, and repeated
256 MiB writes collapse the page cache (measured: 1674 MiB/s cold, 71 MiB/s once dirty
pages back up). Both effects were measured, and the harness is built to survive them.

## Method

`benchmarks/improvements_ab.py` runs three families of measurement in one process:

1. **`isolated`** — 512 chunks of 1 MiB sealed/opened straight from memory, no file I/O.
   This is where the improvements live, and it is the only place where the code path is
   the bottleneck rather than the disk.
2. **`end-to-end`** — the real public API on a 128 MiB file, with and without `fsync`.
   This is what a user experiences; it includes everything the storage stack does.
3. **`buffer`** — `read()` versus `readinto()` into a reused buffer over an in-memory
   stream, isolating item 2 without page-cache noise.

Fairness measures:

- **The old loop is preserved verbatim** in the harness (`_legacy_seal`, `_legacy_open`,
  `_legacy_encrypt`, `_legacy_decrypt`): `Cipher` + `GCM`, a fresh encryptor object per
  chunk, a fresh `bytes` read per chunk, `Header.chunk_aad()` re-serialising the header
  every chunk, and the `record[:-TAG_LEN]` slice on decrypt.
- **The `before` run measured the real pre-change package**, not a replay: a checkout of
  the previous commit was put on `sys.path` with `SECURESTREAM_BASELINE_ROOT`, so the
  "live" rows in the `before` file are the actual old `encrypt_file`/`decrypt_file`.
- **One warm-up pass per configuration**, then the timed rounds run **interleaved with the
  order rotated each round**, so no configuration is systematically penalised by position.
- **Paired per-round ratios**: the two implementations ran seconds apart in the same
  thermal state, so dividing their times round by round (then taking the median) cancels
  drift that makes two separately-taken medians disagree.
- **Argon2id is timed separately and subtracted** from end-to-end wall time only
  (`data_seconds`), matching `benchmarks/run_bench.py`. The isolated and buffer rows never
  derive a key, so nothing is subtracted from them.
- **Durability is patched, not baked in** for the "fsync off" rows (`os.fsync` → no-op), so
  the code-change comparison is not confounded by the flush; the durability cost is
  measured separately.
- **Integrity is asserted**: every end-to-end row is verified by SHA-256 against the
  source, every container by size, and the live API decrypts a legacy container byte for
  byte in both runs.

### Calibration control

A harness that is biased in favour of the new code would show a fake win even before the
change. It is not: in the `before` run both sides of each pair are the same old code, and
the paired ratios come out at **0.97x** (encrypt isolated), **1.05x** (decrypt isolated)
and **0.98x** (encrypt end-to-end) — i.e. 1.0x within noise. The same numbers after the
change are 1.66x, 1.84x and 1.31x, so the difference is the code, not the measurement.

### Run-to-run stability

The legacy replay is the invariant reference. Across the two runs it moved
618.0 → 579.4 MiB/s (encrypt, −6%) and 608.6 → 561.2 MiB/s (decrypt, −8%): this laptop was
in a slightly slower thermal state for the second run, which is why the cross-run table
above understates the improvement rather than flattering it. The paired ratios from inside
the `after` run are immune to that drift and are the figures to trust.

## Paired ratios, after run (drift-cancelling)

| Comparison | Speedup |
|---|---|
| encrypt isolated: legacy loop → live `StreamEncryptor` | **1.66x** |
| decrypt isolated: legacy loop → live `StreamDecryptor` | **1.84x** |
| buffer: `read()` → reused `readinto()` | **4.89x** |
| encrypt end-to-end: legacy loop → live, `fsync` off | 1.31x |
| decrypt end-to-end: legacy loop → live, `fsync` off | 1.48x |
| encrypt end-to-end: durable → `durable=False` | 1.20x |
| decrypt end-to-end: durable → `durable=False` | 1.30x |

The end-to-end rows tell a different story than the isolated ones, and it is worth being
blunt about why: on this host the write path, not the cipher, sets the pace. The live path
now spends about 0.13 s of CPU per 128 MiB where it used to spend about 0.22 s, but the
round trip still has to push 128 MiB through the file system, so only part of that saving
is visible end to end. On a machine with faster storage the end-to-end ratio moves towards
the isolated one, never away from it.

## Where the gain comes from

| Change | File | Effect |
|---|---|---|
| One `AESGCM.encrypt`/`decrypt` call instead of `Cipher` + `GCM` + `update` + `finalize` + tag concat | `crypto/encrypt.py`, `crypto/decrypt.py` | Removes four objects and a full `chunk_size` copy per chunk (encrypt concatenated the tag; decrypt sliced `record[:-TAG_LEN]`) |
| One reused `bytearray` with `readinto` on an unbuffered handle | both crypto modules | Removes one heap allocation and one copy of every byte of the file; the fill loop is mandatory because `readinto` may return short |
| Cached serialized header, spliced per chunk instead of `Header.chunk_aad()` re-packing 118 bytes | both crypto modules | Removes a `struct.pack` + validation path from every chunk |
| `fsync` behind a `durable=` parameter, default `True` | `core/fsutil.py`, both crypto modules, CLI | The durability step becomes a choice; `--no-fsync` exposes it |
| `zero()` as one slice assignment | `crypto/key_manager.py` | Re-measured here: **188.8 ms → 46.6 ms per 100k calls** on a 32-byte buffer (≈4x, not the ~16x estimated — the slice still allocates a zero block). A rounding error in a whole run either way |
| `peak_rss()` sampled every 32nd progress event instead of every event | `terminal/interface.py` | Re-measured here: **21.7 µs per call**, so per-event sampling cost ~0.11 s on a 5120-chunk file, plus one `psutil` object per chunk |
| Dead `_READ_BUFFER` constants removed | both crypto modules | No behaviour change; `buffering=0` replaced the 1 MiB buffered reader |

`AESGCM` is not a faster cipher than `Cipher`: it is the same OpenSSL AES-256-GCM, invoked
through a wrapper that allocates once and returns `ciphertext || tag` directly. For
context, the in-memory ceiling measured inside these runs was **891–960 MiB/s**;
measured standalone on an idle machine it is **~1200 MiB/s**. The improved data path at
971–1086 MiB/s is therefore at or above the ceiling the machine could demonstrate while
the rows were being taken.

## The `fsync` trade

`durable=False` is the only change that alters a guarantee. `os.replace` stays atomic and
the `.part` file is still deleted on failure, so a crash can never leave a partial file
under the destination name — but a power loss can leave that name pointing at stale or
zeroed blocks, because nothing forced the data to the platter.

What it is worth depends entirely on how much of the write the page cache absorbs. The
standalone probe (write 128 MiB buffered, then time the `fsync`) measured `fsync` costing
1.46x–3.59x the write time across runs (0.05–0.17 s for 128 MiB). End to end, the paired
gain was 1.05–1.30x, because by the time `atomic_output` flushes, the write-back thread has
already been draining the file — and because the disk, not the cipher, is the bottleneck.
That is why the default stays `True` and why this report does not repeat
`IMPROVEMENTS.md`'s 1.55x figure for `fsync`: that number is a property of the disk, not of
this code.

## Honest caveats

- **Absolute numbers are this laptop's.** They will not match `IMPROVEMENTS.md` (283.5 /
  450.9 / 696.1 MiB/s) or `docs/performance-report.md` (that campaign's CSV). Same machine
  family, different thermal and storage state. The *ratios*, and the direction of every
  change, are what should transfer.
- **End-to-end rows carry ±10–20% noise** on this host; treat them as indicative. The
  isolated rows and the paired ratios are the reliable signal.
- **Cross-run comparisons carry the machine's drift** (the legacy reference moved −6% to
  −8% between the two runs), which is why the paired in-run ratios are quoted as the
  headline and the cross-run table is described as conservative.
- **`fsync` measurement varies by 2–2.5x across runs** for the same reason: write-back
  timing. Only its direction is stable.
- **One streaming configuration is measured**: 1 MiB chunks. Chunk size changes the
  per-chunk overhead's share, so small chunks (4 KiB) benefit more from caching the AAD and
  from dropping the tag-concatenation copy.
- **No threading, no network tuning, no pre-hash removal.** Those stay out of scope per
  `IMPROVEMENTS.md`; the measured payoff for a chunk-worker pool was ~3.6%.

## Reproduction

```console
# 1. The test suite must stay green (160 passed at the time of this pass; 168 today).
py -m pytest -q
py -m pytest -m critical -q

# 2. Byte-identity: pin every random input and compare both implementations.
#    Same 30152-byte container, identical SHA-256, and each side decrypts the other's output.

# 3. The A/B harness, "before" against the pre-change package:
mkdir -p /tmp/ss-before && git archive HEAD securestream | tar -x -C /tmp/ss-before
SECURESTREAM_BASELINE_ROOT="$(cygpath -w /tmp/ss-before)" \
    py benchmarks/improvements_ab.py --label before

# 4. The A/B harness, "after" against the working tree:
py benchmarks/improvements_ab.py --label after

# Both write benchmarks/results/improvements_<label>.json and print the comparison table.
```

Flags: `--rounds` (isolated/buffer rounds, default 7), `--e2e-rounds` (default 3),
`--e2e-mib` (default 128), `--chunk-size` (default 1 MiB). A run takes about 60–90
seconds; let the machine idle for a couple of minutes first, otherwise the CPU is still
throttled from the previous run and every absolute number drops by 30–40%.
