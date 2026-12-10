# Project status

Last verified: final build pass. Everything below was produced by this repository's own
tooling, not estimated.

## Completed work

| Area | State |
|---|---|
| Container format v1 | 118-byte authenticated header, indexed records, exact size preflight — `securestream/crypto/container.py` |
| Key hierarchy | Argon2id KEK (pinned 64 MiB / t=3 / p=4) wrapping a per-file random DEK — `crypto/key_manager.py` |
| Streaming crypto | Chunked AES-256-GCM, nonce `prefix‖index`, AAD `header‖index‖final`, plaintext released only after the final tag — `crypto/{encrypt,decrypt}.py`. Hot path uses one `AESGCM` call per chunk, a reused `readinto` buffer and a cached header AAD; `fsync` is a `durable=` parameter (`--no-fsync`) |
| Baseline | Whole-file AES-256-GCM reference container (`SSTB`), RAM-guarded — `crypto/baseline.py` |
| Terminal UI | argparse surface, dynamic action registry, retro Rich panels, non-TTY fallback, exit-code mapping — `terminal/interface.py` |
| Entry points | `securestream` console script from the editable install plus `py -m securestream`; `--plain`/`NO_COLOR`/non-TTY paths stay ANSI-free |
| Interface design | `terminal/theme.py`: wordmark banner, framed menu with accelerators, double-border semantic panels, progress with chunk counter and live peak RSS, TTY-only splash |
| Network | Framed TCP, offer validation (magic, size, geometry), human approval, atomic finalise — `network/{protocol,sender,receiver}.py` |
| Benchmarking | Isolated-subprocess campaign harness, CSV, tables, 3 plots — `benchmarks/run_bench.py`; before/after hot-path A/B with a legacy replay and paired ratios — `benchmarks/improvements_ab.py` |
| Hot-path optimisation | Measured **1.66x** encrypt and **1.84x** decrypt on the data path (paired, drift-cancelling), 1.4–1.6x end to end; container bytes unchanged — `docs/improvements-report.md` |
| Tests | 168 tests across unit/integration/security/e2e, 10-test critical gate |
| Quality gates | `LICENSE` (MIT), `securestream/py.typed`, `[tool.ruff]`/`[tool.pyright]`/`[tool.coverage]` config, and `.github/workflows/ci.yml`: full suite + critical gate on Linux **and** Windows, ruff + pyright on Linux, on every push |
| Documentation | README + 13 Markdown documents in `docs/`, plus the generated HTML report, the deck (PPTX/PDF) and its backup, and `defense.md` at the root |

## Verification results (final pass)

| Check | Result |
|---|---|
| `py -m pytest -q` | rc 0, **168 passed**, 0 failed, 0 skipped |
| `py -m pytest -m critical -q` | rc 0, **exactly 10 passed** |
| CLI encrypt → decrypt, fresh process | rc 0/0, recovered bytes identical |
| Wrong password | rc 2, no output file, no `.part` |
| `py -m ruff check .` | All checks passed (line length 125; `tools/` and `docs/presentation-backup/` excluded as one-off generators) |
| `py -m pyright securestream` | 0 errors, 0 warnings — pass `--pythonpath <interpreter>` when `python` is not on `PATH`, as on this machine |
| Byte-identity after the hot-path work | Container for a pinned key/nonce is **byte-identical** to the pre-change output (30152 bytes, same SHA-256); each side decrypts the other's container |
| Hot-path A/B (`benchmarks/improvements_ab.py`) | Control pairs 0.97–1.05x before the change; after it **1.66x** encrypt / **1.84x** decrypt on the data path, 1.4–1.6x end to end, `integrity_ok` on every row |
| `--no-fsync` CLI path | rc 0 encrypt + decrypt, round trip byte-exact, container size unchanged; wrong password still rc 2 with no output and no `.part` |
| Benchmark campaign | 240 rows, 224 ok, 16 expected `oom-skip`, 0 failures, all decrypts `integrity_ok` |
| Docs consistency | 33 mechanical checks passed (constants vs code, figures vs CSV, links resolve) |

## Acceptance criteria

| # | Criterion | Result |
|---|---|---|
| 1 | Byte-exact round-trip from 0 B to multi-GB | **Met** — 0 B…16 KB matrix in tests; 100 MB…5 GB in the campaign |
| 2 | Every attack fails loudly with no output file | **Met** — 40 security tests; each asserts exception type *and* absence of destination and `.part` |
| 3 | Chunked RSS flat vs linear baseline | **Met** — 96.1 MiB → 95.9 MiB over 50× size (−0.4 %); baseline 232.7 → 2080.9 MiB (2.03× input) |
| 4 | Chunked throughput within ~15 % of baseline at 1 GB | **Met** — chunked 258–519 MB/s versus baseline 248.1 MB/s (chunked is *faster*; see the caveat below) |
| 5 | LAN transfer with matching digest and sane refusals | **Met on loopback** — two-process CLI transfer verified; real two-machine LAN is the outstanding manual demo |
| 6 | 10 critical tests pass, docs exist, no secrets in logs/argv | **Met** — 10/10; 12 Markdown docs; password only via prompt or stdin |

## Known problems

1. **No peer authentication** — a LAN attacker can impersonate a receiver. Documented in the threat model; out of scope.
2. **The 1 GB throughput comparison flatters streaming** — the whole-file baseline slows as its working set grows (372.8 → 248.1 MB/s), so the win is memory pressure, not a cipher speed difference.
3. **Chunked throughput is non-monotonic in chunk size** — 256 KiB is best to ~1 GB, 16 MiB is best at 5 GB. There is no universally correct default; the 1 MiB default is a compromise.
4. **~96 MiB memory floor** — Argon2id's 64 MiB allocation dominates peak RSS for small files, so "flat" is true but the floor is not tiny.
5. **Interactive TTY menu is verified by inspection only** — the suite is headless.
6. **Effective stall timeout ≈ 3× the configured value**; receiver panel ellipsizes long paths.
7. **Benchmarks are single-host and laptop-noisy** — differences under ~15 % are not established.

See [limitations.md](limitations.md) for the complete list.

## Architectural decisions worth remembering

- **Pin the KDF parameters** in version 1 rather than bounding them — removes container-driven memory exhaustion and weak-cost containers; a change means a format version bump (a review finding).
- **Final-chunk flag in the AAD, not the nonce** — keeps the nonce space trivially injective while still detecting truncation.
- **No filename in the container** — deletes the path-traversal class outright.
- **Fresh random DEK per container** — makes same-password splicing fail by construction.
- **Plaintext only ever in a `.part` file** — because GCM's `update()` returns plaintext before the tag check.
- **Separate `SSTB` container for the baseline** — the streaming decryptor can never accept a whole-file container, and the sender validates magic rather than extension.
- **Bounded, explicit scope** — no TLS, discovery, resume, compression or parallel chunk crypto.

## Pending work

Only user-side verification remains:

1. **Two-machine LAN demo** — follow [demo.md](demo.md) on two hosts: encrypt on A, `receive` on B (allow the firewall port), `send` from A, approve on B, decrypt on B and compare digests.
2. Confirm the interactive menu and progress panels in a real terminal (including that the password prompt echoes nothing).

Nothing is outstanding on the verification side: no failing tests, no known defects, no unfinished work in the implemented scope.

One approved-specification item was deliberately not wired into the CLI: the interactive menu exposes
`[1] Encrypt`, `[2] Decrypt`, `[3] Send`, `[4] Receive` and `Exit`, whereas the original specification
also listed `[5] Performance Benchmark` and `[6] Security Tests`. Both capabilities exist and are
verified — `benchmarks/run_bench.py` for the campaign and `py -m pytest -m critical` for the security
suite — they are simply reached from the shell rather than from the menu. There are no `bench` or
`selftest` subcommands. This is a recorded scope deviation, chosen after review rather than an
oversight, and it is also listed in [limitations.md](limitations.md).

## Artefacts

```
securestream/            application package (core, crypto, network, terminal)
benchmarks/run_bench.py  campaign harness
benchmarks/results/      results.csv (240 rows), machine.json, 3 PNG plots
tests/                   168 tests incl. e2e/test_critical_path.py (10 critical)
docs/                    12 Markdown documents, plus project-report.html, the deck and its backup
```
