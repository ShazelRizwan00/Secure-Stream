# Installing SecureStream

SecureStream is a terminal program that encrypts large files with chunked AES-256-GCM
(Argon2id key derivation) and moves the resulting `.secure` containers between computers on a
local network. This bundle contains the complete source, the test suite and the presentation.

**Contents of this bundle**

```
securestream/                       the application package
tests/                              168 tests, including a 10-test critical gate
pyproject.toml                      dependencies and the console-script entry point
README.md                           what the project is, measured results, limitations
LICENSE                             MIT
docs/SecureStream-Submission-Deck.pdf   the 13-slide presentation
```

---

## 1. Requirements

| Need | Detail |
|---|---|
| Python | **3.13 or newer** (developed and tested on CPython 3.13.5) |
| pip | ships with Python; `py -m pip --version` should answer |
| Disk | ~10 MB for the code; encryption needs free space equal to the file you encrypt |
| Network | only for the LAN transfer features; nothing else touches the network |

On Windows use the **`py` launcher**. The `python` and `python3` names may resolve to a
Microsoft Store stub that refuses to run. On macOS/Linux use `python3` wherever this guide
says `py`.

---

## 2. Install

### Option A — virtual environment (recommended)

```bash
cd SecureStream
py -m venv .venv
.venv\Scripts\activate            ::  Windows
source .venv/bin/activate         #   macOS / Linux
py -m pip install -e .
```

### Option B — install for the current user, no venv

```bash
cd SecureStream
py -m pip install -e .
```

### Option C — no install at all

The package runs straight from the folder, which is useful on a locked-down machine:

```bash
cd SecureStream
py -m securestream --version
```

### For the test suite as well

```bash
py -m pip install -e ".[dev]"
```

`.[bench]` additionally installs `psutil` and `matplotlib`, which the benchmark harness needs.
You do not need it to use the program.

---

## 3. Verify the installation

```bash
py -m securestream --version      # SECURESTREAM v1.0.0
py -m pytest -m critical -q       # exactly 10 passed  (needs the [dev] extra)
py -m pytest -q                   # 168 passed
```

If `securestream` itself is not found after Option A or B, the interpreter's `Scripts`
directory is not on your `PATH`. Use `py -m securestream ...` instead — it is equivalent.

---

## 4. First run — encrypt and decrypt

```bash
py -m securestream encrypt report.pdf            # writes report.pdf.secure
py -m securestream decrypt report.pdf.secure -o restored.pdf
```

You are prompted for a password (it is not echoed). Both commands print a completion panel
with sizes, chunk count, elapsed time, throughput and peak memory.

Useful flags:

| Flag | Effect |
|---|---|
| `--chunk-size 1M` | plaintext chunk size (power of two, 4 KiB – 16 MiB; default 1 MiB) |
| `-o PATH` | destination path |
| `--overwrite` | replace an existing destination |
| `--password-stdin` | read the password from stdin instead of prompting (scripts, tests) |
| `--no-fsync` | skip the final fsync: faster, but a power cut can leave the output stale |
| `--plain` | no colour, no animation, ASCII-safe glyphs |

---

## 5. Transfer between two computers (optional)

Both machines need SecureStream installed and the same password, shared out of band.

```bash
# Machine B (receiver) — start this first
py -m securestream receive --port 45999 --out ./incoming

# Machine A (sender)
py -m securestream send report.pdf.secure 192.168.1.42 45999
```

Machine B shows an `INCOMING TRANSFER OFFER` panel (peer, name, size, SHA-256, geometry) and
asks `Accept this transfer? [y/N]`. Answer `y` to accept. The receiver verifies the byte count,
the SHA-256 and the container header before renaming the `.part` file into place.

Allow inbound TCP 45999 on the receiver, or the sender exits with code 3.

---

## 6. Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 2 | authentication or container-format failure (wrong password, tampered or truncated container) |
| 3 | network failure (refused, reset, timeout, declined) |
| 4 | usage error (bad path, existing output, bad flag) |
| 130 | interrupted with Ctrl+C |

Every failure is loud, leaves no destination file and no `.part` remnant.

---

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `Python was not found; run without arguments to install from the Microsoft Store` | use `py`, not `python` |
| `securestream: command not found` | the `Scripts` directory is not on `PATH`; use `py -m securestream` |
| `error: externally-managed-environment` (Linux) | use Option A, a virtual environment |
| `standard input is not a TTY; use --password-stdin` | you piped input; add `--password-stdin` and pipe the password |
| Sender exits 3 immediately | receiver not started, wrong port, or firewall blocking inbound 45999 |
| `This file is not a SecureStream container` | the file is not a container; the sender validates the `SSTR` magic, not the file extension |

---

## 8. Presentation

`docs/SecureStream-Submission-Deck.pdf` is the 13-slide deck: justification, tools, a use-case
diagram and one complete cycle captured from a real run — encrypt, transfer, verify, decrypt,
digest match, and a tampered container rejected at chunk 0.

A full engineering report, the byte-level format specification and the threat model are in the
project repository (`docs/`); they are not included in this bundle.
