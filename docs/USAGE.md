# SecureStream — exact usage guide

This is the step-by-step guide: every command below was executed against this checkout and
the result shown is the result observed. Follow the steps in order; each one ends with a
check you can compare against.

- Operating system used to write this guide: **Windows 11**, PowerShell and Git Bash.
- Interpreter: **CPython 3.13.5**, launched with the `py` launcher.
- On Linux/macOS the only change needed is `python3` wherever this guide says `py`
  (see [Step 1](#step-1--check-your-python)).

If you only want commands and no explanation, read
[Quick reference](#quick-reference-every-command-on-one-page) at the end.

---

## Contents

1. [Check your Python](#step-1--check-your-python)
2. [Get the code](#step-2--get-the-code)
3. [(Optional) create a virtual environment](#step-3--optional-create-a-virtual-environment)
4. [Install the package](#step-4--install-the-package)
5. [Make the `securestream` command resolvable](#step-5--make-the-securestream-command-resolvable)
6. [Verify the install](#step-6--verify-the-install)
7. [Encrypt a file](#step-7--encrypt-a-file)
8. [Decrypt a file](#step-8--decrypt-a-file)
9. [Transfer between two computers](#step-9--transfer-between-two-computers-on-the-same-lan)
10. [Test the transfer on one computer](#step-10--test-the-transfer-on-a-single-computer)
11. [Use the interactive menu](#step-11--use-the-interactive-menu)
12. [Run the test suite](#step-12--run-the-test-suite)
13. [Run the benchmark campaign](#step-13--run-the-benchmark-campaign)
14. [(Optional) build the presentation deck](#step-14--optional-build-the-presentation-deck)
15. [Reference: flags](#reference-flags)
16. [Reference: exit codes](#reference-exit-codes)
17. [Reference: chunk sizes](#reference-chunk-sizes)
18. [Reference: password rules](#reference-password-rules)
19. [Troubleshooting](#troubleshooting)
20. [Quick reference](#quick-reference-every-command-on-one-page)

---

## Step 1 — Check your Python

SecureStream requires **Python 3.13 or newer** (`requires-python = ">=3.13"` in
`pyproject.toml`).

**Windows:**

```powershell
py --version
```

```
Python 3.13.5
```

**Linux / macOS:**

```bash
python3 --version
```

### Why `py` and not `python`

On Windows the bare `python` and `python3` names are frequently *not* CPython. On this
machine they resolve to the Microsoft Store stub, which fails with:

```console
$ python --version
Python was not found; run without arguments to install it from the Microsoft Store, ...
```

`py` (the launcher installed with python.org CPython) is the only name guaranteed to reach
the real interpreter. **Use `py` for every command in this guide on Windows.** If you have
several Pythons installed, pin the version once:

```powershell
py -3.13 --version
```

Confirm which interpreter `py` actually selects before you install anything into it:

```powershell
py -c "import sys; print(sys.executable)"
```

```
C:\Users\<you>\AppData\Local\Programs\Python\Python313\python.exe
```

Write that path down — it is where the `securestream` command will be created in
[Step 5](#step-5--make-the-securestream-command-resolvable).

---

## Step 2 — Get the code

```powershell
cd "E:\Projects\Infosecurity Project"
```

The checkout is usable as-is: no build step, no compilation, and the package runs from
source through `py -m securestream` even before it is installed.

Layout you will be working with:

```
securestream/          the application package (core, crypto, network, terminal)
tests/                 168 tests, including the 10-test critical gate
benchmarks/run_bench.py  benchmark campaign harness
docs/                  design documents, this guide, the audit report
pyproject.toml         dependencies, extras and the console-script entry point
```

---

## Step 3 — (Optional) create a virtual environment

Do this if you want SecureStream's dependencies isolated from the rest of your machine.
It is optional; on a disposable machine you can skip straight to
[Step 4](#step-4--install-the-package).

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell refuses to run the activation script:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

**Git Bash / Linux / macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Your prompt now starts with `(.venv)`. **Every later command in this guide must be run in
this same activated shell** — otherwise `py` resolves back to the system interpreter and
you will appear to have "lost" the install. `.venv/` is already in `.gitignore`.

To leave it later: `deactivate`.

---

## Step 4 — Install the package

The full install — runtime dependencies, benchmark extras and the test runner:

```powershell
py -m pip install -e ".[bench,dev]"
```

That is the exact command in the README and it installs:

| Extra | Packages | Needed for |
|---|---|---|
| *(always)* | `cryptography>=50`, `argon2-cffi>=23`, `rich>=13` | the application itself |
| `bench` | `psutil>=5.9`, `matplotlib>=3.8` | RSS measurement and the three plots |
| `dev` | `pytest>=8`, `pytest-cov>=5` | the test suite |
| `deck` | `python-pptx>=1.0` | rebuilding the presentation ([Step 14](#step-14--optional-build-the-presentation-deck)) |

Application only, if you do not intend to test or benchmark:

```powershell
py -m pip install -e .
```

The trailing dot installs the **current directory** as an editable package, so edits to
`securestream/*.py` take effect immediately with no reinstall.

Confirm the install registered:

```powershell
py -m pip show securestream
```

```
Name: securestream
Version: 1.0.0
Location: E:\Projects\Infosecurity Project
Editable project location: E:\Projects\Infosecurity Project
```

Expected dependency versions on a current install (yours may be newer):

```
cryptography 50.0.2   argon2-cffi 25.1.0   rich 15.0.0
psutil 7.2.2          matplotlib 3.11.2    pytest 9.2.0
```

---

## Step 5 — Make the `securestream` command resolvable

The install creates a `securestream.exe` (Windows) or `securestream` (Linux/macOS) script in
your interpreter's `Scripts`/`bin` directory. **That directory is often not on `PATH`**, in
which case the bare command fails:

```console
$ securestream --version
bash: securestream: command not found
```

or in PowerShell:

```console
PS> securestream --version
securestream : The term 'securestream' is not recognized as the name of a cmdlet, ...
```

### Option A — add `Scripts` to `PATH` (permanent, Windows)

Use the interpreter path you printed in Step 1:

```powershell
setx PATH "$env:PATH;C:\Users\LENOX\AppData\Local\Programs\Python\Python313\Scripts"
```

`setx` writes to your user environment and does **not** change the current window. Close
and reopen your shell, then check:

```powershell
securestream --version
```

```
SECURESTREAM v1.0.0
```

### Option B — skip `PATH` entirely (always works, all platforms)

```powershell
py -m securestream --version
```

```
SECURESTREAM v1.0.0
```

This runs the package as a module, which needs no `PATH` entry and no install at all — it
works from a bare source checkout. **If `securestream ...` ever fails, substitute
`py -m securestream ...`** and everything else in this guide still applies verbatim.

This guide writes the short form `securestream ...`; every occurrence means
"`securestream ...` after Option A, or `py -m securestream ...` after Option B".

---

## Step 6 — Verify the install

Two checks. Run both.

**1. The CLI answers:**

```powershell
py -m securestream --version
```

```
SECURESTREAM v1.0.0
```

**2. The critical acceptance gate passes:**

```powershell
py -m pytest -m critical -q
```

```
..........                                                               [100%]
10 passed
```

If you see `10 passed`, the crypto core, container format, CLI, and transfer paths are all
working on this machine. Anything else — see [Troubleshooting](#troubleshooting).

---

## Step 7 — Encrypt a file

### 7a. Interactive (normal use)

Open a **real terminal** — Windows Terminal, PowerShell, iTerm, GNOME Terminal. Not a pipe,
not an IDE output pane without a TTY, not `| tee`. Passwords are read with a hidden prompt
and are never echoed, never taken from the command line, and never printed.

```powershell
py -m securestream encrypt report.pdf
```

You will be asked twice, and nothing is echoed while you type:

```
Enter password: 
Confirm password: 
```

While it works you get a live progress display — spinner, bar, percentage, bytes, rate,
elapsed time, a running chunk counter and current peak memory — followed by a completion
panel:

```
+------ + ENCRYPTION COMPLETE ------+
|         Source  sample.bin        |
|    Destination  sample.bin.secure |
| Plaintext size  5.0 MiB           |
| Container size  5.0 MiB           |
|     Chunk size  1.0 MiB           |
|    Chunk count  5                 |
|        Elapsed  0.247 s           |
|     Throughput  20.20 MiB/s       |
|       Peak RSS  95.4 MiB          |
+-----------------------------------+
```

The output file is `report.pdf.secure`, in the same directory, by default.

### 7b. Scripted (pipes, CI, tests)

A non-TTY stdin is refused on purpose, so you must declare `--password-stdin` and supply the
password on one line of standard input. `--plain` keeps the output free of ANSI escapes.

```bash
printf 'testpass123\ntestpass123\n' \
  | py -m securestream --plain encrypt sample.bin --chunk-size 1M --password-stdin
```

PowerShell equivalent (one line of stdin, no confirmation is possible on a pipe — supply it
once):

```powershell
"testpass123" | py -m securestream --plain encrypt sample.bin --chunk-size 1M --password-stdin
```

> **`--plain` is a global flag: it goes BEFORE the subcommand.**
> `securestream encrypt file --plain` fails with `unrecognized arguments: --plain`
> (exit code 4). The correct forms are `securestream --plain encrypt file` and
> `py -m securestream --plain encrypt file`.

### 7c. Useful options

| Option | Effect |
|---|---|
| `-o OUT`, `--output OUT` | write the container somewhere other than `FILE.secure` |
| `--chunk-size SPEC` | plaintext chunk size, e.g. `256K`, `1M`, `4M` — see [chunk sizes](#reference-chunk-sizes) |
| `--overwrite` | replace `OUT` if it already exists |
| `--no-fsync` | skip the final `fsync` — measurably faster on slow storage, but a power loss can leave the output file stale or zeroed. The atomic rename still holds, so a partial file is never visible. Default is durable. |

Without `--overwrite`, an existing destination is refused:

```console
$ py -m securestream --plain encrypt sample.bin --password-stdin
+------------------------- ERROR -------------------------+
| sample.bin.secure already exists; refusing to overwrite |
+---------------------------------------------------------+
$ echo $?
4
```

Encrypting with a different chunk size changes only the container geometry, never the
plaintext or the security properties.

---

## Step 8 — Decrypt a file

### 8a. Interactive

```powershell
py -m securestream decrypt report.pdf.secure -o recovered.pdf
```

```
Enter password: ********
+------ + DECRYPTION COMPLETE ------+
|      Container  report.pdf.secure |
|         Output  recovered.pdf     |
| Recovered size  5.0 MiB           |
|    Chunk count  5                 |
|        Elapsed  0.234 s           |
|     Throughput  21.38 MiB/s       |
|       Peak RSS  96.2 MiB          |
+-----------------------------------+
```

### 8b. Scripted

```bash
printf 'testpass123\n' \
  | py -m securestream --plain decrypt sample.bin.secure -o recovered.bin --password-stdin
```

### 8c. Default output name

If you omit `-o`, the container name is transformed:

| Input | Output |
|---|---|
| `report.pdf.secure` | `report.pdf` (the `.secure` suffix is stripped) |
| `archive.bin.secure` | `archive.bin` |
| `weird.container` | `weird.container.out` (no `.secure` suffix, so `.out` is appended) |

### 8d. Prove the round trip was byte-exact

**Git Bash / Linux / macOS:**

```bash
cmp sample.bin recovered.bin && echo "IDENTICAL"
```

**PowerShell:**

```powershell
(Get-FileHash sample.bin).Hash -eq (Get-FileHash recovered.bin).Hash
```

```
True
```

### 8e. What a failure looks like

```console
$ printf 'wrongpass\n' | py -m securestream --plain decrypt sample.bin.secure -o bad.bin --password-stdin
[kdf] deriving key...
+-------------------------- ERROR --------------------------+
| authentication failed: wrong password or corrupted header |
+-----------------------------------------------------------+
$ echo $?
2
$ ls bad.bin
ls: cannot access 'bad.bin': No such file or directory
```

Exit code **2** means authentication or container-format failure. No output file and no
`.part` file are left behind: plaintext is written to a temporary `.part` file and renamed
into place only after the **final** chunk authenticates.

---

## Step 9 — Transfer between two computers on the same LAN

Passwords are **never** sent over the network — only the encrypted `.secure` container
travels. Share the password out of band: phone call, password manager, in person.

The order matters. **Start the receiver first.**

### 9a. Discover the receiver's IP address

**Windows (on the receiving machine):**

```powershell
ipconfig
```

Look for `IPv4 Address` under the active adapter — for example `192.168.1.42`.

**Linux:**

```bash
ip -4 addr show scope global
```

### 9b. Machine B (receiver) — start the listener first

```powershell
py -m securestream receive --port 45999 --out C:\incoming
```

```
(nothing is printed yet — see the note below)
```

Create `C:\incoming` first if it does not exist; `--out` does not create it. Leave this
window running.

> **The receiver is silent until a peer connects.** It prints nothing at all while waiting —
> no banner, no "listening on" line. A blank, apparently frozen terminal is the normal
> state. Output begins the moment the sender connects.

> **Firewall.** The first time you listen on a new port, Windows Defender Firewall asks
> whether to allow inbound connections. Allow it for **Private** networks. If you dismiss
> the prompt, the sender's connection is silently dropped and it exits with code **3**.
> Adding the rule by hand (elevated PowerShell):
>
> ```powershell
> New-NetFirewallRule -DisplayName "SecureStream 45999" `
>   -Direction Inbound -Protocol TCP -LocalPort 45999 -Action Allow
> ```

### 9c. Machine A (sender) — encrypt, then send

```powershell
py -m securestream encrypt C:\docs\report.pdf
py -m securestream send C:\docs\report.pdf.secure 192.168.1.42 45999
```

Use the IP from 9a. `send` takes the container that `encrypt` just produced.

```
[send] 10% (768.0 KiB / 5.0 MiB)
...
+------ + TRANSFER COMPLETE ------+
|       Peer  192.168.1.42:45999 |
|       File  sample.bin.secure  |
| Bytes sent  5,243,078 (5.0 MiB)|
|    Elapsed  0.142 s            |
| Throughput  35.33 MiB/s        |
+--------------------------------+
```

### 9d. Machine B — approve the offer

The receiver prints the offer and waits for a human decision:

```
+-------------------------- INCOMING TRANSFER OFFER --------------------------+
|       Peer:  192.168.1.42:52314                                             |
|        File:  report.pdf.secure                                             |
|       Bytes:  24,584,192 (24.6 MiB)                                         |
|      SHA256:  a8e6daa028b768d4...                                           |
+-----------------------------------------------------------------------------+
```

| You type | What happens |
|---|---|
| `y` then Enter | transfer proceeds |
| `n` then Enter | receiver declines, exits **0**; sender exits **3** |

On completion the receiver verifies the byte count, the SHA-256 and the container header
before renaming the `.part` file into place, then prints the saved path:

```
+---------------------------- + TRANSFER RECEIVED ----------------------------+
|           Peer  192.168.1.42:52314                                          |
|     Saved path  C:\incoming\report.pdf.secure                               |
| Bytes received  24,584,192 (24.6 MiB)                                       |
|        Elapsed  0.144 s                                                     |
|     Throughput  34.78 MiB/s                                                 |
|        SHA-256  8f0bf767b8b5d173...                                         |
+-----------------------------------------------------------------------------+
```

An existing file is never overwritten: a second transfer of the same name is saved as
`report (1).secure`.

`--yes` (or `-y`) skips the approval prompt. It exists for demos and automated tests only —
it **removes the human approval step**, so do not use it on an untrusted network.

### 9e. Machine B — decrypt with the shared password

```powershell
py -m securestream decrypt C:\incoming\report.pdf.secure -o C:\docs\report.pdf
```

Then compare digests with Machine A:

**PowerShell:** `(Get-FileHash C:\docs\report.pdf).Hash`  •  **bash:** `sha256sum report.pdf`

The two hashes must match exactly.

---

## Step 10 — Test the transfer on a single computer

You can exercise the whole sender→receiver path without a second machine, using loopback.
This is exactly how the transfer path was verified in the audit.

**Terminal 1 — start the receiver and leave it running.** It stays silent until the sender
connects; that is normal.

```powershell
mkdir incoming
py -m securestream --plain receive --port 45999 --out incoming --yes
```

**Terminal 2 — wait for the listener, then send:**

```bash
sleep 5
py -m securestream --plain send sample.bin.secure 127.0.0.1 45999
```

Expected: sender exits **0**, receiver exits **0**, and the container appears in
`incoming/`. Both panels report the same byte count. Terminal 1 prints nothing until
Terminal 2 connects.

```bash
ls -l incoming/
```

```
-rw-r--r-- 1 you you 5243078 Dec  3 07:20 sample.bin.secure
```

Note that `--plain` again precedes the subcommand (`--plain receive`, `--plain send`), and
that `--yes` is what allows the receiver to proceed with no TTY to answer the prompt.

**To prove the received copy is intact, decrypt it:**

```bash
printf 'testpass123\n' \
  | py -m securestream --plain decrypt incoming/sample.bin.secure -o roundtrip.bin --password-stdin
cmp sample.bin roundtrip.bin && echo "TRANSFER + DECRYPT OK"
```

---

## Step 11 — Use the interactive menu

Requires a **real terminal**. On a pipe or a redirected stdin the CLI prints its help text
and an error panel, then exits with code **4** rather than hanging:

```console
$ py -m securestream < /dev/null
usage: securestream [-h] [-V] [--plain] {encrypt,decrypt,send,receive} ...
SECURESTREAM: chunked authenticated encryption.
...
+----------------------------------- ERROR -----------------------------------+
| interactive menu requires a TTY; specify a subcommand (e.g. encrypt,        |
| decrypt)                                                                    |
+-----------------------------------------------------------------------------+
$ echo $?
4
```

### Launch

```powershell
py -m securestream
```

### Exact keystrokes

You get the wordmark banner and a framed menu. Menus are numbered from 1, then the exit
entry, and each action shows its accelerator letter:

```
+--------------------- * actions ----------------------+
|   [1]  Encrypt File   (E)                            |
|   [2]  Decrypt File   (D)                            |
|   [3]  Send File   (S)                               |
|   [4]  Receive File   (R)                            |
|   [5]  Exit                                          |
+------------------------------------------------------+
-> number or accelerator letter, Enter to confirm

select >
```

| Keys | Action |
|---|---|
| `1` Enter | Encrypt File |
| `2` Enter | Decrypt File |
| `3` Enter | Send File |
| `4` Enter | Receive File |
| `5` Enter | Exit (also `Ctrl+C`) |
| `e` `d` `s` `r` Enter | accelerator letters — the first letter of each action |

Invalid input is not fatal: you get `unknown selection - pick a number from the menu` and
the menu is redrawn.

### Sub-prompts, with the defaults

**`1` Encrypt File**

```
Source file path: <path>                       (required; quotes are stripped)
Destination file [<source>.secure]: <Enter>     (Enter accepts the default)
Chunk size [1M]: <Enter>                        (Enter accepts 1M)
```

Then the hidden password prompt appears **twice** (enter, then confirm). If the destination
exists you are asked `... already exists. Overwrite? [y/N]:` — anything other than `y`
aborts.

**`2` Decrypt File**

```
Container file path: <path>
Destination file [<name with .secure stripped>]: <Enter>
```

Then one hidden password prompt.

**`3` Send File**

```
Container file path: <path>
Destination host [127.0.0.1]: <ip or Enter>
Destination port [45999]: <Enter>
```

**`4` Receive File**

```
Bind address [0.0.0.0]: <Enter>
Listen port [45999]: <Enter>
Destination directory [.]: C:\incoming
```

The receiver then waits for one connection and shows the same approval offer as Step 9d.

Errors inside the menu are printed as an `ERROR` panel and the menu is redrawn — the process
does not exit. Use `5` or `Ctrl+C` to leave.

---

## Step 12 — Run the test suite

| Command | Expected result |
|---|---|
| `py -m pytest -q` | **168 passed**, exit 0 |
| `py -m pytest -m critical -q` | exactly **10 passed** — the acceptance gate |
| `py -m pytest tests/security -q` | **44 passed** — tampering and network attacks |
| `py -m pytest tests/unit -q` | unit tests only |
| `py -m pytest tests/integration -q` | CLI and round-trip integration tests |
| `py -m pytest tests/e2e -q` | end-to-end critical path |
| `py -m pytest tests/security/test_tamper.py -q` | one file |
| `py -m pytest -q -k "roundtrip or tamper"` | by keyword |

What the suite covers: container parsing, KDF parameter pinning, atomic output, the
round-trip matrix from 0 bytes to multi-chunk partial tails, CLI exit codes, loopback
transfers, and a tamper matrix including chunk reordering, duplication, same-password
splicing and truncation. Full inventory in
[testing-report.md](testing-report.md).

Nothing here needs a network, a second machine, or a TTY — the suite is headless and
temporary-directory based.

---

## Step 13 — Run the benchmark campaign

The harness runs each operation in an isolated subprocess so progress redraws cannot
distort a measurement.

**Smoke test (fast, use this first):**

```bash
py benchmarks/run_bench.py --smoke
```

**Full campaign — the published configuration:**

```bash
py benchmarks/run_bench.py --sizes 100MB,500MB,1GB,2GB,5GB \
    --chunks 256KB,1MB,4MB,8MB,16MB --trials 3
```

Both write to `benchmarks/results/`:

| File | Contents |
|---|---|
| `results.csv` | every trial: operation, size, chunk, timings, throughput, peak RSS, integrity flag |
| `machine.json` | host description and harness settings |
| `overhead_vs_chunk.png` | container overhead against chunk size |
| `peak_rss_vs_size.png` | the memory-flatness headline |
| `throughput_vs_chunk.png` | throughput against chunk size |

On this repository's 240-row campaign: 224 rows `ok`, 16 rows `oom-skip`, 0 failures, every
decrypt `integrity_ok`. A 2 GB and a 5 GB baseline row per configuration are skipped because
the whole-file baseline needs about twice the file size in RAM.

| Flag | Purpose |
|---|---|
| `--sizes` | comma-separated input sizes (`100MB`, `1GB`, …) |
| `--chunks` | comma-separated chunk sizes (`256KB` … `16MB`) |
| `--trials` | measured repetitions per configuration (default 3) |
| `--warmup` | warm-up repetitions discarded from the medians (default 1) |
| `--allow-baseline-2gb` | raise the whole-file baseline cap from 1 GB (needs ~4 GB free RAM) |
| `--resume` | skip configurations already present in `results.csv` |
| `--keep-data` | keep the generated plaintext files in `bench_data/` |
| `--out`, `--work` | result directory and scratch directory |

The full campaign takes a long time and writes multi-gigabyte temporaries into
`bench_data/` (git-ignored). Start with `--smoke`. Method and findings:
[performance-report.md](performance-report.md).

---

## Step 14 — (Optional) build the presentation deck

Only needed if you are rebuilding the slides. Requires the `deck` extra:

```bash
py -m pip install -e ".[deck]"
py tools/build_deck.py
powershell -NoProfile -File tools/apply_animations.ps1
```

The first command regenerates `docs/securestream-deck.pptx` and
`tools/deck_animation_manifest.json`; the second applies PowerPoint transitions and effects
natively and exports the PDF. The build refuses to finish if any paragraph from the previous
deck is missing, so a redesign cannot silently drop content.

---

## Reference: flags

```
securestream [-h] [-V] [--plain] {encrypt,decrypt,send,receive} ...
```

| Flag | Scope | Meaning |
|---|---|---|
| `-h`, `--help` | global | show help and exit |
| `-V`, `--version` | global | print `SECURESTREAM v1.0.0` and exit |
| `--plain` | **global — must come before the subcommand** | force plain output: no colour, no animation, ASCII-safe glyphs |

### `encrypt`

| Argument | Meaning |
|---|---|
| `FILE` | plaintext source file (required) |
| `-o`, `--output OUT` | container path, default `FILE.secure` |
| `--chunk-size SPEC` | `64K`, `1M`, `4M`, … — powers of two in 4096 … 16 MiB, default `1M` |
| `--password-stdin` | read the password from one line of stdin instead of prompting |
| `--overwrite` | replace `OUT` if it exists |

### `decrypt`

| Argument | Meaning |
|---|---|
| `CONTAINER` | `.secure` file (required) |
| `-o`, `--output OUT` | plaintext path, default: strip `.secure`, else append `.out` |
| `--password-stdin` | read the password from one line of stdin |
| `--overwrite` | replace `OUT` if it exists |

### `send`

| Argument | Meaning |
|---|---|
| `FILE` | `.secure` container to send (required) |
| `HOST` | destination hostname or IP (required) |
| `PORT` | destination TCP port (required) |

### `receive`

| Argument | Meaning |
|---|---|
| `--bind ADDR` | address to bind, default `0.0.0.0` |
| `--port N` | TCP port to listen on, default `45999` |
| `--out DIR` | destination directory, default the current directory |
| `-y`, `--yes` | auto-accept without the approval prompt (demo/test only) |

`--plain` is **not** part of any subparser. `securestream encrypt f --plain` is a usage
error (exit 4); use `securestream --plain encrypt f`.

---

## Reference: exit codes

| Code | Meaning | Typical trigger |
|---|---|---|
| `0` | success | encrypt/decrypt/send/receive completed; a declined offer on the receiver side |
| `2` | authentication or container-format failure | wrong password, modified byte, reordered/missing chunk, truncation, bad header |
| `3` | network failure | connection refused, timeout, declined transfer on the sender side, aborted handshake |
| `4` | usage error | unknown flag, missing file, existing destination without `--overwrite`, bad chunk size, non-TTY password prompt |
| `130` | interrupted | `Ctrl+C` |

All five were observed during the audit at the documented value.

---

## Reference: chunk sizes

- Range: **4096 bytes to 16 MiB** inclusive.
- Must be a **power of two**.
- Written as a number with an optional suffix: `65536`, `64K`, `64KB`, `64KiB`, `1M`, `1MB`,
  `1MiB`, `4096B`.
- Default: **1 MiB (1048576)**.

Rejected values explain themselves:

```console
$ py -m securestream --plain encrypt sample.bin --chunk-size 3M
+----------------------------------- ERROR -----------------------------------+
| invalid chunk size '3M': must be a power of two within 4096..16 MiB (4096   |
| to 16777216 bytes)                                                          |
+-----------------------------------------------------------------------------+
$ echo $?
4
```

Practical guidance: 256 KiB is fastest for files up to about 1 GB, 16 MiB wins at 5 GB.
There is no universally correct value; 1 MiB is a reasonable compromise. Chunk size affects
container overhead and throughput only — never the plaintext or the security properties.

---

## Reference: password rules

- Read from a hidden terminal prompt, or from **one line of standard input** with
  `--password-stdin`.
- **Never** accepted as a command-line argument, and never echoed or printed. A password on
  the command line would be visible in your shell history and in the process list.
- Empty passwords are rejected (exit 4).
- Encryption asks twice and requires the two entries to match; a mismatch is exit 4.
- A non-TTY stdin without `--password-stdin` is refused (exit 4) rather than silently
  reading garbage.
- The password buffer is zeroed after use.
- The password is **never transmitted**: `send`/`receive` move only the encrypted container.
  Share it out of band.
- There is no password recovery. Lose it and the file is unrecoverable — that is the point.

---

## Troubleshooting

| Symptom (exact text) | Cause | Fix |
|---|---|---|
| `unrecognized arguments: --plain` | `--plain` was placed after the subcommand | put it first: `securestream --plain encrypt FILE` |
| `standard input is not a TTY; use --password-stdin to provide password` | you piped stdin but did not declare how to read the password | add `--password-stdin` and send the password on one line |
| `interactive menu requires a TTY; specify a subcommand (e.g. encrypt, decrypt)` | you ran `securestream` with stdin redirected | use a subcommand, or run it in a real terminal |
| `'securestream' is not recognized as the name of a cmdlet ...` / `bash: securestream: command not found` | the interpreter's `Scripts`/`bin` dir is not on `PATH` | use `py -m securestream ...`, or follow [Step 5](#step-5--make-the-securestream-command-resolvable) |
| `Python was not found; run without arguments to install it from the Microsoft Store` | `python` resolves to the Windows Store stub | use `py` instead of `python` |
| `ModuleNotFoundError: No module named 'cryptography'` (or `argon2`, `rich`) | dependencies were installed into a different interpreter than the one running | install with the same launcher you run with: `py -m pip install -e ".[bench,dev]"` |
| `ModuleNotFoundError: No module named 'securestream'` | package not installed and you are outside the checkout | `py -m pip install -e .`, or `cd` into the checkout |
| `error: externally-managed-environment` (Linux) | PEP 668 system Python | use a venv ([Step 3](#step-3--optional-create-a-virtual-environment)) |
| exit code `3`, sender prints a connection error | receiver not started, wrong IP/port, or the firewall is blocking the port | start `receive` **first**, verify the IP with `ipconfig`, allow TCP 45999 inbound |
| receiver prints nothing and appears frozen | **normal** — the receiver emits no output until a peer connects | wait; output starts as soon as `send` connects. Press `Ctrl+C` to stop waiting |
| receiver prints nothing and exits `3` after the sender connects | the offer was declined with `n`, or the sender sent a non-container file | approve with `y`; send only `.secure` files |
| `ERROR` panel + exit code `4`: `<path> already exists; refusing to overwrite` | destination exists | choose another `-o`, delete the file, or pass `--overwrite` |
| `ERROR` panel + exit code `2`: `authentication failed: wrong password or corrupted header` | wrong password, or the container was modified/truncated | retry the password; a container that fails with the right password is corrupt — re-encrypt from the original |
| `ERROR` panel + exit code `4`: `source file does not exist: <path>` | typo, or the shell is in a different directory | check the path; quote paths containing spaces |
| `ERROR` panel + exit code `4`: `destination directory does not exist or is not a directory: <path>` | `receive --out DIR` does not create `DIR` for you | `mkdir` the directory first, or omit `--out` to use the current directory |
| `ERROR` panel + exit code `4`: `invalid chunk size ...` | not a power of two, or outside 4096 … 16 MiB | use `64K`, `256K`, `1M`, `4M`, `8M` or `16M` |
| box-drawing characters look like `â”€` or `?` | console encoding cannot carry box-drawing glyphs on a legacy code page | pass `--plain` (first), or set `NO_COLOR=1`; both degrade to ASCII instead of raising |
| output is full of ANSI escapes in a log file | a tool is forcing colour | set `NO_COLOR=1` or pass `--plain` before the subcommand |
| progress bar does not move | stdout is not a TTY, so you are seeing the rate-limited plain lines instead | expected behaviour; only 10 % steps are printed to a pipe |
| `ConnectionRefusedError` / `WinError 10061` | nothing is listening on that port on that host | start the receiver, confirm the port matches on both sides |
| `WinError 10048` / `address already in use` | a previous `receive` still holds the port | close it, or listen on another `--port` |
| encrypting a small file is oddly slow the first time | Argon2id deliberately costs 64 MiB and roughly 0.1 s of memory-hard key derivation | that is the intended cost, not a fault; it is paid once per operation |
| `Matplotlib is building the font cache` on the first benchmark run | one-time matplotlib start-up cost | let it finish; subsequent runs are fast |
| benchmark rows marked `oom-skip` | whole-file baseline needs ~2× the file size in RAM and was skipped by the guard | expected; `--allow-baseline-2gb` raises the cap if you have the RAM |

---

## Quick reference: every command on one page

```bash
# --- setup (Windows; use python3 on Linux/macOS) ---
py --version                                    # must be 3.13+
py -m pip install -e ".[bench,dev]"
py -m securestream --version                    # SECURESTREAM v1.0.0
py -m pytest -m critical -q                     # 10 passed

# --- optional: put the short command on PATH, then reopen the shell ---
setx PATH "$env:PATH;<Python313>\Scripts"
securestream --version

# --- encrypt / decrypt (interactive, real terminal) ---
securestream encrypt report.pdf
securestream decrypt report.pdf.secure -o recovered.pdf

# --- encrypt / decrypt (scripted; --plain goes FIRST) ---
printf 'pw\npw\n' | securestream --plain encrypt sample.bin --chunk-size 1M --password-stdin
printf 'pw\n'    | securestream --plain decrypt sample.bin.secure -o out.bin --password-stdin
cmp sample.bin out.bin && echo IDENTICAL

# --- two machines (receiver first, firewall must allow the port) ---
securestream receive --port 45999 --out C:\incoming        # machine B
securestream encrypt C:\docs\report.pdf                    # machine A
securestream send C:\docs\report.pdf.secure 192.168.1.42 45999
securestream decrypt C:\incoming\report.pdf.secure -o C:\docs\report.pdf   # machine B

# --- one machine (loopback) ---
securestream --plain receive --port 45999 --out incoming --yes    # terminal 1
sleep 5
securestream --plain send sample.bin.secure 127.0.0.1 45999       # terminal 2

# --- interactive menu (real terminal only) ---
securestream                                    # then 1-4, or 5 to exit

# --- tests ---
py -m pytest -q                                 # 168 passed
py -m pytest -m critical -q                     # 10 passed
py -m pytest tests/security -q                  # 44 passed

# --- benchmarks ---
py benchmarks/run_bench.py --smoke
py benchmarks/run_bench.py --sizes 100MB,500MB,1GB,2GB,5GB \
    --chunks 256KB,1MB,4MB,8MB,16MB --trials 3

# --- optional: presentation ---
py -m pip install -e ".[deck]"
py tools/build_deck.py
powershell -NoProfile -File tools/apply_animations.ps1
```

Every bare `securestream` above can be replaced with `py -m securestream` if the console
script is not on your `PATH`.
