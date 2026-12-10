# SecureStream

**Improving the Efficiency and Security of End-to-End Encryption for Large File Transfers.**

SecureStream is a terminal application that encrypts large files with chunked AES-256-GCM,
derives keys from a password with Argon2id, and moves the resulting `.secure` containers
between computers on a local network over plain TCP.

It is an engineering project: it implements, measures and evaluates existing cryptographic
techniques. It does not invent a cipher, and it does not claim to be a replacement for
`age`, `gpg` or Tink.

> **New here? Start with [docs/USAGE.md](docs/USAGE.md)** — the numbered step-by-step guide:
> install, verify, encrypt, decrypt, LAN transfer, tests, benchmarks, and a troubleshooting
> table. The [audit report](docs/audit-report.md) records the verified run status.

## Team

Information Security final project.

| Member | Focus |
|---|---|
| Shazel Rizwan | project lead · cryptographic core |
| Hamza Basit Ali | network protocol & transfer |
| Hammad Aftab Malik | CLI & terminal interface |
| Rao Jawad-ur-Rehman | testing & security validation |
| Rao Ahmed Shehryar | benchmarking & documentation |

## Submission artifacts

| Artifact | Where |
|---|---|
| **Presentation (graded)** | **[docs/deck/index.html](docs/deck/index.html)** — a 13-slide static site; open it in a browser, no install, no network, no build step |
| Presentation PDF | [docs/SecureStream-Submission-Deck.pdf](docs/SecureStream-Submission-Deck.pdf) — 13 pages, printed from the site |
| Submission checklist | [docs/submission-checklist.md](docs/submission-checklist.md) — what is handed in and how to regenerate each piece |
| Engineering report | [docs/project-report.html](docs/project-report.html) |
| Defence deck (supporting) | `docs/securestream-deck.pptx` / `.pdf` — the earlier 14-slide technical defence, not the graded deck |

The deck's screenshots are not pasted images: `py tools/capture_cycle.py` re-runs one complete
cycle and regenerates all nine captures from the real CLI. See
[docs/deck/README.md](docs/deck/README.md).

## Headline result

Measured on this repository's own benchmark harness (median of 3 trials, data phase only):

| File size | Chunked peak RSS | Whole-file peak RSS | Chunked encrypt | Whole-file encrypt |
|---|---|---|---|---|
| 100 MB | 96.1 MiB | 232.7 MiB | 356–460 MB/s | 373 MB/s |
| 500 MB | 96.1 MiB | 1032.8 MiB | 273–621 MB/s | 255 MB/s |
| 1 GB | 96.2 MiB | 2080.9 MiB | 258–519 MB/s | 248 MB/s |
| 2 GB | 96.1 MiB | not attempted (RAM guard) | 205–409 MB/s | — |
| 5 GB | **95.9 MiB** | not attempted (RAM guard) | 183–310 MB/s | — |

Chunked encryption peaks at **95.9–96.2 MiB regardless of file size**; the whole-file
baseline grows at roughly 2× the input and was skipped above 1 GB on a 7.73 GiB host.
Full detail, method and caveats: [docs/performance-report.md](docs/performance-report.md).

## Requirements

- Python 3.13 (developed and tested on CPython 3.13.5).
- On Windows the `py` launcher is the only reliable entry point; the `python` and
  `python3` aliases may resolve to a Microsoft Store stub or an unrelated interpreter.
- Two computers on the same LAN, for the transfer features.

## Install

```bash
py -m pip install -e ".[bench,dev]"
```

That installs `cryptography`, `argon2-cffi` and `rich` at runtime, `psutil` and
`matplotlib` for benchmarking, and `pytest` for the test suite. If you only want the
application:

```bash
py -m pip install -e .
```

Verify the install:

```bash
securestream --version      # SECURESTREAM v1.0.0
py -m pytest -m critical -q            # 10 passed
```

## Command entry points

An editable install creates a `securestream` command. On this machine the interpreter's
`Scripts` directory is **not** on `PATH`, so the command resolves by full path until it is
added once:

```powershell
setx PATH "$env:PATH;C:\Users\LENOX\AppData\Local\Programs\Python\Python313\Scripts"
```

Both of these always work with no `PATH` change and no install:

```bash
securestream --version        # after install + PATH
py -m securestream --version  # from a source checkout
```

The rest of this document uses the `securestream ...` form; substitute `py -m securestream ...`
if the command is not on your `PATH`.

## Interface

An interactive terminal gets the full treatment: a block wordmark banner, a framed menu with
numbered actions and accelerator letters, double-bordered result panels in semantic colours
(green success, amber caution, red failure) with aligned key/value columns, and a progress
display carrying a spinner, bar, percentage, bytes, transfer rate, elapsed time, a live chunk
counter and peak memory.

That styling never leaks into machine-readable output. When stdout is not a TTY, when
`NO_COLOR` is set, or when `--plain` is passed, output is stable plain text with no ANSI
escapes and no animation. When the console encoding cannot carry box-drawing characters, the
same layout degrades to ASCII instead of raising. Benchmark workers never import the theme at
all, so progress redraws cannot distort a measurement.

`--plain` is a **global** flag, so it must come before the subcommand:
`securestream --plain encrypt FILE`. Placing it last (`securestream encrypt FILE --plain`)
is rejected as a usage error (exit code 4).

## Usage

```
securestream                                   # interactive menu
securestream encrypt FILE [-o OUT] [--chunk-size 1M] [--overwrite] [--no-fsync]
securestream decrypt FILE.secure [-o OUT] [--overwrite] [--no-fsync]
securestream send FILE.secure HOST PORT
securestream receive [--bind ADDR] [--port 45999] [--out DIR] [--yes]
```

Passwords are read from a terminal prompt, or from one line on standard input with
`--password-stdin` (intended for scripting and tests). A password is never accepted as a
command-line argument and never appears in output.

Exit codes: `0` success, `2` authentication or container-format failure, `3` network
failure (including a declined transfer), `4` usage error, `130` interrupted.

### Encrypt

```console
$ securestream encrypt report.pdf --chunk-size 1M
Password: ********
Repeat password: ********
+---------------------------- ENCRYPTION COMPLETE ----------------------------+
|         Source:  report.pdf                                                 |
|    Destination:  report.pdf.secure                                          |
| Plaintext Size:  24.6 MiB                                                   |
| Container Size:  24.6 MiB                                                   |
|     Chunk Size:  1.0 MiB                                                    |
|    Chunk Count:  25                                                         |
|        Elapsed:  0.312 s                                                    |
|     Throughput:  78.85 MiB/s                                                |
|       Peak RSS:  97.2 MiB                                                   |
+-----------------------------------------------------------------------------+
```

### Decrypt

```console
$ securestream decrypt report.pdf.secure -o recovered.pdf
Password: ********
+---------------------------- DECRYPTION COMPLETE ----------------------------+
|       Container:  report.pdf.secure                                         |
|          Output:  recovered.pdf                                             |
|  Recovered Size:  24.6 MiB                                                  |
|     Chunk Count:  25                                                        |
|         Elapsed:  0.402 s                                                   |
|      Throughput:  61.19 MiB/s                                               |
+-----------------------------------------------------------------------------+
```

A wrong password, a modified byte, a reordered or missing chunk, or a truncated file
produces an `ERROR` panel and exit code 2. Plaintext is written to a temporary `.part`
file and only renamed into place after the final chunk authenticates, so a failure never
leaves a partial file under the requested name and never overwrites an existing one.

`--no-fsync` skips the final `fsync` and is faster on slow storage. The rename stays
atomic, so no partial file can appear under the destination name — but a power loss can
leave that name pointing at stale or zeroed blocks. The default is durable; see
[improvements-report.md](docs/improvements-report.md) for the measured trade.

## Two-computer LAN demo

Passwords must be shared out of band (a phone call, a password manager); the network
transfer carries only the encrypted container.

**Machine B (receiver)** — start the listener first:

```console
$ securestream receive --port 45999 --out C:\incoming
```

The receiver prints nothing until a peer connects — a blank, apparently frozen terminal is
the normal state. It does not create `--out` for you if the directory is missing.

Allow the inbound TCP port through the host firewall when Windows prompts, otherwise the
sender's connection will time out (exit code 3).

**Machine A (sender)**:

```console
$ securestream encrypt C:\docs\report.pdf
$ securestream send C:\docs\report.pdf.secure 192.168.1.42 45999
+-------------------------- INCOMING TRANSFER OFFER --------------------------+
|       Peer:  192.168.1.42:52314                                             |
|        File:  report.pdf.secure                                             |
|       Bytes:  24,584,192 (24.6 MiB)                                         |
|      SHA256:  a8e6daa028b768d4...                                           |
+-----------------------------------------------------------------------------+
```

Machine B shows the offer and waits for approval. Answering `y` transfers the container;
`n` declines, the receiver exits 0 and the sender exits 3. `--yes` skips the prompt and is
a demo/test convenience only — it removes the human approval step.

When the transfer completes, the receiver verifies the byte count, the SHA-256 and the
container header before the `.part` file is renamed into place, then prints the saved path.
An existing file is never overwritten: a second transfer lands as `report (1).secure`.

Finally, decrypt on Machine B with the shared password:

```console
$ securestream decrypt C:\incoming\report.pdf.secure -o C:\docs\report.pdf
```

## Tests

```bash
py -m pytest -q                 # 168 tests
py -m pytest -m critical -q     # the 10-test acceptance gate
py -m pytest tests/security -q  # 44 tampering / network-attack tests
py -m ruff check .              # lint
py -m pyright securestream      # types (add --pythonpath <interpreter> if `python` is not on PATH)
```

All five run on every push in [.github/workflows/ci.yml](.github/workflows/ci.yml): the suite and
the critical gate on both Linux and Windows, lint and types on Linux.

The suite covers container parsing, KDF pinning, atomic output, the full round-trip matrix
(0 B to multi-chunk partial tails), CLI exit codes, loopback transfers, and a tamper matrix
including reordering, duplication, same-password splicing and truncation. Reports:
[docs/testing-report.md](docs/testing-report.md).

## Benchmarks

```bash
py benchmarks/run_bench.py --smoke
py benchmarks/run_bench.py --sizes 100MB,500MB,1GB,2GB,5GB \
    --chunks 256KB,1MB,4MB,8MB,16MB --trials 3
```

Writes `benchmarks/results/results.csv`, `machine.json` and three PNG plots, and prints
comparison tables. The whole-file baseline is capped at 1 GB by default because it needs
about twice the file size in RAM (`--allow-baseline-2gb` raises the cap). Method and
results: [docs/performance-report.md](docs/performance-report.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/USAGE.md](docs/USAGE.md) | **Start here.** Numbered step-by-step usage: prerequisites, install, PATH, encrypt, decrypt, two-machine LAN transfer, loopback test, interactive menu keystrokes, tests, benchmarks, flag and exit-code tables, troubleshooting |
| [docs/audit-report.md](docs/audit-report.md) | Independent audit: run verdict, environment, full verification log, defects found, what was not covered, and the commands to reproduce the audit |
| [docs/architecture.md](docs/architecture.md) | Modules, seams, data flow, error model |
| [docs/crypto-design.md](docs/crypto-design.md) | Key hierarchy, nonce strategy, chunk authentication |
| [docs/container-format.md](docs/container-format.md) | Byte-level `.secure` layout and validation rules |
| [docs/protocol.md](docs/protocol.md) | TCP framing, handshake, timeouts, finalisation |
| [docs/threat-model.md](docs/threat-model.md) | Assets, attacker capabilities, what is and is not protected |
| [docs/testing-report.md](docs/testing-report.md) | Test inventory and security results |
| [docs/performance-report.md](docs/performance-report.md) | Benchmark method and measured findings |
| [docs/limitations.md](docs/limitations.md) | Known limits and deliberate scope decisions |
| [docs/demo.md](docs/demo.md) | Copy-paste two-machine demo script with expected output |
| [docs/project-report.html](docs/project-report.html) | Illustrated engineering report: architecture, container map, measured benchmarks, security posture and an independent assessment |
| [docs/deck/](docs/deck/) | **The graded presentation** — 13-slide static site plus its nine real-run captures; [its README](docs/deck/README.md) explains editing and regeneration |
| [docs/submission-checklist.md](docs/submission-checklist.md) | What to hand in, where each artifact lives, and the commands that re-verify everything |
| [docs/securestream-deck.pptx](docs/securestream-deck.pptx) | 14-slide university presentation: redesigned dark-surfaces deck with native transitions and entrance effects, speaker notes on every slide |
| [docs/securestream-deck.pdf](docs/securestream-deck.pdf) | The same deck as a 14-page static PDF, for handouts and for anyone without PowerPoint |
| [docs/presentation-backup/](docs/presentation-backup/) | The previous deck and its generator, kept for comparison |

The presentation is generated, not hand-built, so its figures cannot drift from the benchmark
CSV. Slide content and layout come from `tools/build_deck.py`; the motion is applied natively
through PowerPoint because no Python library can express PowerPoint animation:

```bash
py -m pip install -e ".[deck]"
py tools/build_deck.py                                    # deck + tools/deck_animation_manifest.json
powershell -NoProfile -File tools/apply_animations.ps1    # transitions, effects, PDF export
```

The build refuses to finish if a single paragraph from
`docs/presentation-backup/securestream-deck-v1.pptx` is missing, and speaker notes must match
byte-for-byte — a redesign cannot silently drop content.

## Scope

In: chunked AES-256-GCM over a password-derived key hierarchy, Argon2id with pinned
parameters, authenticated metadata, tamper/reorder/truncation detection, atomic
reconstruction, configurable chunk sizes, direct TCP transfer with receiver approval,
benchmark harness, security test suite.

Out: TLS or peer authentication, public-key exchange, device discovery, cloud relay,
accounts, web or GUI front end, resumable transfers, compression, parallel chunk
encryption, random-access decryption.

## Security disclaimer

SecureStream protects file content and integrity for someone who knows the password. It
**does not authenticate peers**: an attacker on the LAN can impersonate a receiver,
observe transfer size and timing, or decline traffic. Read
[docs/threat-model.md](docs/threat-model.md) before relying on it for anything that
matters, and [docs/limitations.md](docs/limitations.md) for the rest.
