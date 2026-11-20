# Architecture

The system is deliberately small: three layers, one direction of dependency, no framework.

```
terminal/interface.py      Rich CLI, menus, panels, progress, exit codes
        │
        ├── crypto/*       container, key management, streaming encrypt/decrypt, baseline
        └── network/*      framing, sender, receiver
                    │
                  core/*    errors, progress events, filesystem helpers
```

Imports flow one way only: `terminal → {crypto, network} → core`. The crypto layer never
imports Rich and never knows how progress is rendered; the network layer imports only
`crypto.container` so it can parse an offered header and validate a size.

## Modules

| Module | Responsibility |
|---|---|
| `core/errors.py` | One exception hierarchy carrying its own `exit_code` (2 auth/format, 3 network, 4 usage, 130 interrupt) so the CLI maps failures in exactly one place. |
| `core/events.py` | `Phase`, `ProgressEvent`, `ProgressSink`, `CancelToken`. `report()` swallows renderer failures so a broken UI cannot abort crypto or mask an auth error. |
| `core/fsutil.py` | `atomic_output()`, `validate_offered_name()`, `sanitize_name()`, `unique_path()`, `free_space()`, `peak_rss()`. |
| `crypto/container.py` | The 118-byte header: build, parse, validate, AAD helpers, size preflight. Pure structure — no AES, no Argon2, no I/O. |
| `crypto/key_manager.py` | Argon2id KEK derivation, DEK generation, DEK wrap/unwrap, best-effort wiping. |
| `crypto/encrypt.py` | `StreamEncryptor` (per-chunk seal, ordering enforcement) and `encrypt_file`. |
| `crypto/decrypt.py` | `StreamDecryptor` (per-chunk open, final-sequence enforcement) and `decrypt_file`. |
| `crypto/baseline.py` | Whole-file AES-GCM reference used only for the performance comparison (`SSTB` container). |
| `network/protocol.py` | Frames, `recv_exact`, message helpers, `Timeouts`. |
| `network/sender.py` | Pre-flight validation, offer, streaming upload, result handling. |
| `network/receiver.py` | Bind/accept, offer validation, approval, atomic receive and verify. |
| `terminal/interface.py` | argparse surface, action registry, menu, panels, prompts, non-TTY fallback. |
| `terminal/theme.py` | Palette, box styles, glyph set, capability detection and render helpers; the only place that decides about colour or symbols. |
| `terminal/formatting.py` | `format_size`, shared by the theme and the command layer. |
| `__main__.py` | Two-line shim so `py -m securestream` runs the CLI. |
| `benchmarks/run_bench.py` | Campaign harness: isolated worker subprocesses, CSV, tables, plots. |

## Data flow

**Encrypt.** Validate the source, snapshot its size, generate salt/prefix/wrap nonce/DEK,
build a placeholder header to obtain the 70-byte wrap AAD, derive the KEK, wrap the DEK,
rebuild the header with the real wrapped DEK, then stream: read one chunk, seal it, write
one record. Memory stays at one chunk plus buffers; synchronous I/O is the backpressure.
Output goes to a `.part` file and is renamed only on success.

**Decrypt.** Read 118 bytes, parse and validate, run the size preflight **before** any key
derivation, derive the KEK, unwrap the DEK, then read exactly one record at a time,
authenticate and write to a `.part` file. The rename happens only after the last record
authenticates and the plaintext length matches the authenticated `original_size`.

**Send.** Validate the container (magic, size), hash it in a second pass, connect, exchange
HELLO/OFFER, wait for a decision, then stream blocks. **Receive.** Validate the offer
thoroughly before asking the human, stream into a `.part` file while hashing, verify count,
digest and header, then rename.

**Benchmark.** Each timed operation runs in its own subprocess so peak RSS is per-operation;
the parent computes throughput, verifies digests, appends CSV rows and renders tables/plots.

## Error model

Every expected failure is a `SecureStreamError` subclass with an `exit_code`; the CLI shows
a red panel (`AuthError` also shows the failing chunk index, `FormatError` the field name)
and returns that code. No traceback escapes for expected failures, and no failure path
prints a secret. `KeyboardInterrupt` returns 130 and relies on `atomic_output` to leave no
`.part` file behind.

## Deliberate non-choices

No async I/O, no thread pool for chunk crypto, no plugin system, no configuration file, no
dependency injection, no database, no resumable transfers. Each was considered and rejected
as cost without benefit at this size — see [limitations.md](limitations.md).
