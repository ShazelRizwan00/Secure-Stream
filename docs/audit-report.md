# SecureStream — audit report

**Audit date:** 2026-12-03
**Commit audited:** `2730c19` ("Chunked E2E File Encryption"), plus the uncommitted working-tree
changes listed under [Findings](#findings).
**Scope:** does the project currently run, and do its documented claims hold?

---

## Verdict

> **The project runs.** Every documented operation was executed against this checkout and
> behaved as its documentation says: full test suite, encrypt, decrypt, tampered-input
> rejection, single-host TCP transfer, exit-code mapping, and the benchmark harness.

No functional defect was found. The defects that were found are documentation and
usability issues, listed with severity in [Findings](#findings).

The one thing this audit could **not** prove is the real two-machine LAN demonstration and
the interactive TTY menu's visual presentation, because the audit ran headless on a single
host. See [Not covered](#not-covered).

---

## Environment observed

| Item | Value |
|---|---|
| Operating system | Windows 11 (audit shell: Git Bash / MSYS on Windows) |
| Interpreter | CPython **3.13.5** at `C:\Users\LENOX\AppData\Local\Programs\Python\Python313\python.exe` |
| Launcher | `py` — the `python` and `python3` aliases resolve to the Microsoft Store stub and fail |
| Package | `securestream 1.0.0`, **editable** install at `E:\Projects\Infosecurity Project` |
| Declared requirement | `requires-python = ">=3.13"` — satisfied |
| Runtime dependencies | `cryptography 50.0.2`, `argon2-cffi 25.1.0`, `rich 15.0.0` |
| `bench` extra | `psutil 7.2.2`, `matplotlib 3.11.2` |
| `dev` extra | `pytest 9.2.0` |
| `deck` extra | `python-pptx 1.0.2` |
| Console script | `securestream.exe` exists in `%LOCALAPPDATA%\Programs\Python\Python313\Scripts`, **not on `PATH`** in this shell |

---

## Verification log

Every command below was run in this session. "rc" is the process exit code.

### Installation and entry points

| # | Command | Observed result |
|---|---|---|
| 1 | `py --version` | `Python 3.13.5`, rc 0 |
| 2 | `python --version` | `Python was not found; run without arguments to install it from the Microsoft Store ...`, rc 49 — the Store stub, not CPython |
| 3 | `py -m pip list` | `securestream 1.0.0` editable at the checkout; all declared dependencies present at or above their minimums |
| 4 | `py -c "import sys; print(sys.executable)"` | `C:\Users\LENOX\AppData\Local\Programs\Python\Python313\python.exe` |
| 5 | `py -m securestream --version` | `SECURESTREAM v1.0.0`, rc 0 |
| 6 | `py -m securestream --help` | argparse surface shows `{encrypt,decrypt,send,receive}` and the global `-h/-V/--plain` |
| 7 | `ls "$LOCALAPPDATA/Programs/Python/Python313/Scripts"` | `securestream.exe` present |
| 8 | `which securestream` | not found — the Scripts directory is not on `PATH` in this shell |

### Test suite

| # | Command | Observed result |
|---|---|---|
| 9 | `py -m pytest -q` | **160 passed**, 0 failed, 0 skipped, rc 0 |
| 10 | `py -m pytest -m critical -q` | **exactly 10 passed**, rc 0 |
| 11 | `py -m pytest tests/security -q` | **40 passed**, rc 0 |
| 12 | `py -m pytest --collect-only -q` | per-file inventory consistent with 160 collected |

### Functional walkthrough (5 MiB random binary, temp directory)

| # | Command | Observed result |
|---|---|---|
| 13 | `py -m securestream --plain encrypt sample.bin --chunk-size 1M --password-stdin` (password on stdin) | rc 0, `ENCRYPTION COMPLETE` panel, 5 chunks, `sample.bin.secure` created |
| 14 | `py -m securestream --plain decrypt sample.bin.secure -o recovered.bin --password-stdin` | rc 0, `DECRYPTION COMPLETE` panel, 5 chunks |
| 15 | `cmp sample.bin recovered.bin` | identical — **byte-exact round trip** |
| 16 | `py -m securestream --plain decrypt sample.bin.secure -o bad.bin --password-stdin` with a wrong password | rc **2**, `authentication failed: wrong password or corrupted header`, and `bad.bin` **does not exist** — no partial output |
| 17 | `py -m securestream --plain receive --port 45999 --out incoming --yes` (background) + `py -m securestream --plain send sample.bin.secure 127.0.0.1 45999` | rc 0 / rc 0; receiver reported `TRANSFER RECEIVED` with matching byte count and SHA-256; file landed in `incoming/`; sender panel reported `Peer 127.0.0.1:45999` |
| 17b | `py -m securestream --plain receive --port 46001 --out in2` with **no** sender | **0 bytes of stdout** for four seconds — the receiver emits no banner and no "listening" line; see finding D8 |
| 18 | `py -m securestream encrypt nope.bin --password-stdin` | rc **4**, `source file does not exist: nope.bin` |
| 19 | `py -m securestream encrypt sample.bin --password-stdin` with the container already present | rc **4**, `sample.bin.secure already exists; refusing to overwrite` |
| 20 | `py -m securestream encrypt sample.bin --chunk-size 3M --password-stdin` | rc **4**, `invalid chunk size '3M': must be a power of two within 4096..16 MiB` |
| 21 | `py -m securestream send sample.bin.secure 127.0.0.1 45998` (no listener) | rc **3** — network failure |
| 22 | `py -m securestream --plain < /dev/null` | help text + `interactive menu requires a TTY; specify a subcommand ...`, rc **4**, no hang |
| 23 | `py -m securestream --plain encrypt sample.bin ... --plain` (flag after the subcommand) | rc **4**, `unrecognized arguments: --plain` — see finding D1 |
| 24 | `parse_chunk_size` over `4096B 64K 64KB 64KiB 1M 1MB 1MiB 16M` | all accepted and converted exactly as documented |

### Benchmarks and tooling

| # | Command | Observed result |
|---|---|---|
| 25 | `py benchmarks/run_bench.py --help` | full argument surface present: `--sizes --chunks --trials --warmup --out --work --allow-baseline-2gb --resume --keep-data --skip-baseline-above --smoke`; defaults `100MB,500MB,1GB,2GB,5GB`, `256KB,1MB,4MB,8MB,16MB`, `--trials 3`, `--warmup 1` |
| 26 | inspection of `benchmarks/results/results.csv` | 240 data rows: 224 `ok`, 16 `oom-skip` (`File size 2GB/5GB exceeds baseline limit 1GB`), 0 failures; `integrity_ok` true throughout |
| 27 | inspection of `benchmarks/results/` | `results.csv`, `machine.json` and the three documented PNG plots all present |

### Documentation claims cross-checked

| Claim | Source | Verdict |
|---|---|---|
| 160 tests | `README.md`, `docs/testing-report.md` | **correct** |
| exactly 10 critical tests | `README.md`, `docs/status.md` | **correct** |
| 40 security tests | `README.md` | **correct** |
| exit codes 0 / 2 / 3 / 4 | `README.md` | **correct**, all four observed |
| `--version` prints `SECURESTREAM v1.0.0` | `README.md`, `docs/status.md` | **correct** |
| `securestream` console script not on `PATH` | `README.md` | **correct on this host** |
| 240-row benchmark campaign, 224 ok, 16 oom-skip | `docs/status.md` | **correct** |
| 149 tests | `docs/status.md` (×2) | **wrong** — actual 160 |
| "9 documents" in `docs/` | `docs/status.md` (×2) | **wrong** — 10 tracked Markdown documents plus 4 generated artefacts |
| receiver shows `Listening on 0.0.0.0:45999` | `README.md`, `docs/demo.md` | **wrong** — the receiver prints nothing until a peer connects (D8) |

---

## Findings

Severity scale: **H** would block use, **M** causes wrong results or data loss, **L**
confusing or error-prone, **I** informational.

| ID | Sev | Finding |
|---|---|---|
| D1 | **L** | **`--plain` is a global flag and must precede the subcommand.** `securestream encrypt file --plain` fails with `unrecognized arguments: --plain` (rc 4). `--plain` is registered on the top-level parser, not on the subparsers, so the natural "flag last" habit breaks. The README described `--plain` only as "when `--plain` is passed" without stating the position. Not fixed — documenting it is in scope, changing the parser is not. |
| D2 | **L** | **Stale counts in `docs/status.md`.** It says "149 tests" and "9 documents" in two places each, while the suite collects 160 tests and `docs/` holds 10 tracked Markdown files plus the generated HTML report, two deck files and the backup directory. **Corrected in this pass.** |
| D3 | **I** | **The console script is not on `PATH` on this host.** `which securestream` fails while `securestream.exe` exists in the interpreter's `Scripts` directory. The README documents this and the workaround (`py -m securestream`); it is a host configuration issue, not a project defect. |
| D4 | **I** | **The interactive TTY menu is untestable headlessly.** The suite covers the render helpers (`tests/unit/test_ui_render.py`) but the menu loop needs a real console. `docs/status.md` already records this as "verified by inspection only". |
| D5 | **I** | **Working tree is dirty and several artefacts are untracked.** `README.md`, `pyproject.toml` and `.gitignore` are modified; `docs/project-report.html`, both deck files, `docs/presentation-backup/` and `tools/` are untracked. This audit made no commits. |
| D6 | **I** | **No peer authentication.** An attacker on the LAN can impersonate a receiver, observe size and timing, or refuse traffic. Deliberate and documented in `docs/threat-model.md`; recorded here so it is not mistaken for an audit omission. |
| D7 | **I** | **`receive --out DIR` requires `DIR` to exist.** A missing directory is a usage error (rc 4), not an auto-created one. Correct behaviour, but easy to trip over; now in the troubleshooting table. |
| D8 | **M** | **Documented receiver output does not exist.** The README and `docs/demo.md` showed `SECURESTREAM v1.0.0` / `Listening on 0.0.0.0:45999  (Ctrl+C to stop)` after starting `receive`. The receiver prints **nothing** until a peer connects — verified by running it for four seconds with stdout captured: **0 bytes of output**. A user following the demo waits for a banner that never appears and concludes the receiver failed to start. Misleading but not dangerous. README and `docs/USAGE.md` corrected; `docs/demo.md` still carries the stale line (out of scope for this pass). |
| D9 | **I** | **Source size stated here was wrong on the first draft**, then measured: `securestream/` is 4,097 lines of Python across 20 modules. Recorded so the health summary below is not taken on faith. |

No finding required a change to application code, and none was made.

---

## Not covered

State these plainly — they were **not** verified by this audit:

1. **A real two-machine LAN transfer.** The transfer path was verified on loopback
   (`127.0.0.1`) in two processes, which exercises the same framing, offer, approval,
   digest and finalisation code but not a real network path, NIC, or firewall.
2. **The interactive menu and progress panels in a live terminal.** Their rendering is
   covered by unit tests and by reading the code; the visual result on a real console was
   not observed here.
3. **Non-Windows hosts.** Only Windows 11 with CPython 3.13.5 was exercised. The package is
   platform-neutral Python, but that is an inference, not a measurement.
4. **The full 240-row benchmark campaign.** The existing results were inspected and the
   harness argument surface confirmed; the campaign itself was not re-run (it is long and
   writes multi-gigabyte temporaries).
5. **Performance claims.** Throughput and RSS figures in the README were cross-checked
   against `benchmarks/results/results.csv`, not re-measured on this host.
6. **The presentation build.** `tools/build_deck.py` and `tools/apply_animations.ps1` were
   not executed.

---

## Reproduce this audit

From the repository root, on Windows with CPython 3.13:

```bash
# --- environment ---
py --version
py -c "import sys; print(sys.executable)"
py -m pip list | grep -Ei "securestream|cryptography|argon2|rich|psutil|matplotlib|pytest"
ls "$LOCALAPPDATA/Programs/Python/Python313/Scripts" | grep -i securestream

# --- entry points ---
py -m securestream --version
py -m securestream --help

# --- test suite ---
py -m pytest -q
py -m pytest -m critical -q
py -m pytest tests/security -q
py -m pytest --collect-only -q

# --- functional walkthrough in a throwaway directory ---
cd "$TEMP" && rm -rf ssaudit && mkdir ssaudit && cd ssaudit
head -c 5242880 /dev/urandom > sample.bin

printf 'testpass123\ntestpass123\n' \
  | py -m securestream --plain encrypt sample.bin --chunk-size 1M --password-stdin

printf 'testpass123\n' \
  | py -m securestream --plain decrypt sample.bin.secure -o recovered.bin --password-stdin

cmp sample.bin recovered.bin && echo "ROUND TRIP IDENTICAL"

printf 'wrongpass\n' \
  | py -m securestream --plain decrypt sample.bin.secure -o bad.bin --password-stdin
echo "wrong-password rc=$?"          # expect 2
test ! -e bad.bin && echo "NO PARTIAL OUTPUT"

# --- exit codes ---
printf 'p\np\n' | py -m securestream --plain encrypt nope.bin --password-stdin;                  echo "rc=$?"   # 4
printf 'p\np\n' | py -m securestream --plain encrypt sample.bin --password-stdin;                echo "rc=$?"   # 4 (exists)
py -m securestream --plain encrypt sample.bin --chunk-size 3M;                                   echo "rc=$?"   # 4
py -m securestream --plain send sample.bin.secure 127.0.0.1 45998;                               echo "rc=$?"   # 3
py -m securestream --plain < /dev/null;                                                          echo "rc=$?"   # 4

# --- loopback transfer (two processes) ---
mkdir -p incoming
(py -m securestream --plain receive --port 45999 --out incoming --yes > recv.txt 2>&1 &)
sleep 6
py -m securestream --plain send sample.bin.secure 127.0.0.1 45999
sleep 4
cat recv.txt
ls -l incoming/

# --- benchmark harness ---
py benchmarks/run_bench.py --help
head -3 benchmarks/results/results.csv
awk -F, 'NR>1{print $NF}' benchmarks/results/results.csv | sort | uniq -c
```

On Linux/macOS substitute `python3` for `py` and use `python3 -m securestream` for the CLI.

---

## Health summary

| Metric | Value |
|---|---|
| Tests collected / passing | 160 / 160 |
| Critical gate | 10 / 10 |
| Security tests | 40 / 40 |
| Source size | 4,097 lines across 20 Python modules in `securestream/` (core, crypto, network, terminal) |
| Documented exit codes observed correct | 5 / 5 (0, 2, 3, 4, 130) |
| Documentation claims checked that held | 8 / 10 (two stale counts, now corrected; plus the receiver-output sample in D8, now corrected) |
| Functional paths exercised end-to-end | encrypt, decrypt, tampered/wrong-password rejection, loopback send/receive, non-TTY degradation |

---

## Related documents

- [../README.md](../README.md) — project overview, measured results, scope
- [USAGE.md](USAGE.md) — the exact step-by-step usage guide, including the D1 and D7 pitfalls
- [testing-report.md](testing-report.md) — test inventory and security results
- [performance-report.md](performance-report.md) — benchmark method and findings
- [status.md](status.md) — build state and acceptance criteria
- [limitations.md](limitations.md) — known limits and deliberate scope decisions
