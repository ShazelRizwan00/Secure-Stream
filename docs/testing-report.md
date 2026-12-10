# Testing report

## How to run

```bash
py -m pytest -q                 # full suite
py -m pytest -m critical -q     # the 10-test acceptance gate
py -m pytest tests/security -q  # tampering and network attacks only
```

All commands run on CPython 3.13.5 with pytest 9.2.0. The suite needs no network beyond
loopback and no external services. Total runtime is about 35 s, dominated by Argon2id at
~0.08 s per derivation (parameters are pinned, so tests cannot lower them).

## Results

**168 tests, exit code 0, 0 failures, 0 skips, 0 xfails.**

| File | Tests | What it proves |
|---|---:|---|
| `unit/test_container.py` | 31 | Header layout, offsets, round-trip, arithmetic, preflight, AAD construction, and every rejection field |
| `unit/test_kdf.py` | 14 | Approved KDF tuple pinned; determinism; salt/password sensitivity; wrap/unwrap; wrong KEK, nonce, AAD and tag all `AuthError` |
| `unit/test_core.py` | 25 | Atomic output (success, failure, overwrite refusal), name sanitising/validation, `unique_path`, sink isolation, cancellation, exit-code mapping |
| `unit/test_network.py` | 8 | Frame round-trip, cap enforcement, `recv_exact`, loopback send/receive |
| `unit/test_ui_render.py` | 11 | Banner shows wordmark and version, menu numbers every action with Exit last, error panels name the field or chunk index, success panels show throughput and peak RSS, plain mode emits no ANSI |
| `integration/test_roundtrip.py` | 12 | 0 B…16 KB matrix, partial tails, all 256 byte values, non-ASCII names, digests, container size identity |
| `integration/test_cli.py` | 13 | Exit codes for success, wrong password, missing input, bad chunk size, existing destination; `--password-stdin`; `--overwrite` and `--no-fsync` round trips; non-TTY refusal |
| `security/test_tamper.py` | 14 | Ciphertext flips per chunk, tag flips, truncation, dropped/appended records, swap, duplicate, same-password splice, wrong password, and `overwrite=True` leaving an existing destination intact |
| `security/test_header_attacks.py` | 14 | Ten header-field tampers split into structural `FormatError` and authenticated `AuthError`; **pre-KDF rejection proven with a patched `derive_kek` plus a control test**; `chunk_count = 0xFFFFFFFF` rejected before allocation |
| `security/test_network_attacks.py` | 12 | Hostile offers (bad header, size mismatch), oversized frame, mid-stream disconnect, silent peer, wrong protocol version, sender-side refusals, post-stream SHA-256 mismatch and header bait-and-switch |
| `security/test_paths.py` | 4 | Traversal and absolute-path offers refused; collision lands as `name (1).secure` with the original untouched |
| `e2e/test_critical_path.py` | **10** | The acceptance gate, marked `critical` |

## The gate

`py -m pytest -m critical -q` collects exactly ten tests and must stay green:

1. header round-trip plus a rejected field;
2. wrong password rejected with no output file;
3. flipped ciphertext byte raises `AuthError`;
4. empty file round-trips to 0 bytes;
5. multi-chunk file with a partial tail round-trips, digests equal;
6. `chunk_size + 1` round-trips;
7. loopback TCP transfer round-trips, digests equal, no `.part` left;
8. truncated container rejected;
9. existing destination refused without `overwrite`;
10. CLI encrypt + decrypt success path exits 0 with identical bytes.

## What every security test asserts

Failure tests do not merely check an exception type. Each one also asserts that **no
destination file exists** and that **no `.part` file remains**, so a test cannot pass while
leaking half-written plaintext.

## Defects found and fixed during the build

| Where | Defect | Resolution |
|---|---|---|
| Crypto review | KDF parameters were bounded by a range (8 MiB…1 GiB) instead of pinned, allowing container-driven memory exhaustion and weak-cost containers | Pinned to the approved 65536/3/4 tuple at parse and build; `test_header_attacks.py` proves rejection happens before derivation |
| Crypto review | `StreamDecryptor` trusted a caller-supplied `final` flag, so `finish()` could accept a shortened stream | `StreamEncryptor`/`StreamDecryptor` now enforce `final == (index == chunk_count-1)`, exact record length and full-sequence `finish()` |
| Tests | `test_paths.py` used an invalid `\e` escape, emitting `SyntaxWarning` | Converted to raw strings; verified with `-W error::SyntaxWarning` |
| Benchmark | `kdf_seconds` was derived from an event gap that measures nothing (the KDF event fires after derivation), inflating all throughput figures | Replaced with a standalone timed derivation per worker; `data_seconds = elapsed - kdf_seconds` |

## Known gaps

- Live terminal behaviour is verified by inspection only: headless render tests cover the
  banner, menu ordering, panels and ANSI-free plain output, but colour, splash timing and live
  progress redraws need a real terminal (covered by the manual demo).
- No test drives a real two-machine LAN transfer or a firewall prompt.
- `peak_rss()` has no unit test; it is exercised by the benchmark campaign.
- Timing assertions are absent by design: throughput is measured by the benchmark, not by
  the test suite.
