# SecureStream — project defense

This document defends the project: why we chose it, what we built, what we improved and
what those improvements measured, how it differs from existing tools, where it is honestly
weak, and what we expect to be asked. Every number in here is produced by this repository
and can be reproduced with the commands in the last section.

---

## 1. Why this project

**The problem we picked is not "encrypt a file". It is "encrypt and move a multi-gigabyte
file without lying about what you guarantee."**

Anyone can call `openssl enc` or `gpg -c`. Doing that on a 5 GB file raises the questions
that actually matter, and each one is a security question before it is a performance
question:

| Naive approach | What actually goes wrong |
|---|---|
| Read the whole file, encrypt, write | Peak memory ≈ 2× file size. A 5 GB file needs ~10 GB of RAM, so in practice it fails, or the machine swaps and the application dies mid-write |
| One AEAD tag for the whole file | Nothing can be verified until the end, so no progress is meaningful and a single flipped bit destroys the entire result |
| Chunk it, but keep one key and no framing | Chunks can be **reordered, duplicated, omitted or spliced from another file** and every individual tag still verifies |
| Chunk it, but write plaintext before the tag verifies | A failed authentication leaves **unauthenticated plaintext on disk** under the user's chosen name |
| Chunk it with `AES-CBC` + a checksum | Errors propagate across a whole 16-byte-block chain, and a checksum is not an authenticator |
| Derive the key per chunk | Argon2id at 64 MiB costs ~0.08–0.15 s per derivation, so a 5120-chunk file spends 7+ minutes deriving keys |

So the project is a **chunked authenticated container with a pinned, memory-hard KDF, plus a
transfer path for it**, built small enough that the whole security argument fits in one
sitting and instrumented well enough that its performance claims are measured rather than
asserted. It is a course project in the sense that the scope is bounded and the code is
readable; it is not a toy in the sense that the failure modes above are each handled and
each has tests that fail if the handling is removed.

## 2. What we built

### 2.1 Container format v1 (118-byte header, then records)

```
+--------+---------+----------------+---------+----------+------------+-------------+
| magic  | version | geometry + KDF | salt    | nonce    | wrap nonce | wrapped DEK |
| "SSTR" | 1 byte  | (sizes/params) | 16 B    | prefix 8 | 12 B       | 48 B        |
+--------+---------+----------------+---------+----------+------------+-------------+
                                    |                                  |
                    +---------------+------------------+               |
                    |  record 0 .. record N-1 (each:   |               |
                    |  ciphertext || 16-byte GCM tag)  |               |
                    +----------------------------------+---------------+
```

- **Key hierarchy:** password → Argon2id → 32-byte KEK → unwraps a random per-file 32-byte
  DEK (AES-256-GCM key wrap, 70-byte AAD) → DEK encrypts every chunk.
- **Per-chunk nonce:** `nonce_prefix (8 random bytes) || chunk_index (4, big-endian)`.
  Within one container the nonce is injective because the index is unique; across containers
  it is injective with overwhelming probability because the prefix is random. This is the
  standard counter-based GCM nonce discipline, made explicit.
- **Per-chunk AAD (127 bytes):** `serialized_header (118) || chunk_index (8) || final_flag (1)`.
  This is the anti-substitution machinery: a chunk cannot be moved, repeated, dropped or
  pulled from another container without breaking its own tag.
- **Ordering state machines:** sealing must happen at index 0, 1, 2 … with exactly one
  `final=True` chunk, after which nothing more can be sealed. Decryption mirrors it and
  `finish()` fails if the stream never reached the final chunk — that is the truncation
  detector, and it does not depend on trusting a length field.
- **Preflight size check before the KDF:** `header.total_size` is compared with the real
  file size *before* Argon2id runs, so a hostile 1-byte container cannot make us spend 64 MiB
  of RAM and 100 ms of CPU.
- **Atomic output:** everything is written to a `.part` file in the destination directory,
  flushed, fsynced, closed, then `os.replace`d. Any exception unlinks the temporary file.
  A destination name therefore never refers to partial or unauthenticated content.
- **KDF parameters are pinned** to exactly 65536 KiB / t=3 / p=4. A container cannot request
  its own (cheaper or more expensive) cost — the second-order attack here is a container
  that asks for 4 GiB of RAM and kills the process.

### 2.2 PLAINTEXT never escapes early

`AESGCM.decrypt` returns plaintext only after the tag verifies (it does not stream partial
plaintext out), and even the data it does return is written into the `.part` file that gets
deleted if anything later fails. Both layers matter: the first stops a corrupt chunk being
believed, the second stops a valid-but-truncated container from leaving a usable file.

### 2.3 Transfer path

`send` / `receive` over framed TCP: an offer frame (magic, name, size, geometry, SHA-256),
a validation pass on the receiver (basename only, suffix, size, chunk geometry bounds), a
human approval prompt, then framed records written through the same atomic output. The
sender hashes the container once to put the digest in the offer. `--yes` exists for demos
and tests and is documented as removing the only manual control.

### 2.4 Everything is testable

- **168 tests**: unit (container, core, KDF, network, UI), integration (round trip, CLI),
  security (header attacks, tamper, path traversal, network attacks), e2e (critical path).
- **10-test "critical" gate**: the tests that must pass before the project counts as working.
- **A benchmark campaign** (`benchmarks/run_bench.py`): 240 rows across 5 file sizes × 5
  chunk sizes in isolated subprocesses, with a whole-file baseline container (`SSTB`) as the
  comparison point, Argon2id timed separately from data throughput, and integrity verified
  after every decrypt.
- **An A/B harness for the hot path** (`benchmarks/improvements_ab.py`), described in §3.

### 2.5 What each layer defeats

| Attack | Mechanism that stops it |
|---|---|
| Bit flip in a record | GCM tag on that record → `AuthError` naming the chunk index |
| Byte flip in the header | Header is the AAD of every chunk **and** of the DEK wrap → `AuthError` before any plaintext exists |
| Chunk reordering | AAD contains the index; the state machine also refuses out-of-order calls |
| Chunk duplication | AAD index + state machine (`_next_index`) |
| Chunk omission / truncation | Final flag in the AAD + `finish()` requiring the declared final chunk |
| Splicing a chunk from another container | Header bytes (including salt/nonce prefix) are in the AAD, so the tag no longer matches |
| Cross-container DEK transplant | Wrapped DEK is authenticated against the header AAD |
| Truncated/padded file | Exact size preflight before the KDF, plus trailing-byte rejection |
| Unauthenticated plaintext on disk | Plaintext only ever enters a `.part` file that is unlinked on failure |
| Hostile file name from a peer | Basename-only validation, reserved-name and control-character rejection, `unique_path` on write |
| Container-chosen KDF cost | Version 1 pins the parameters |

## 3. The improvements we made, and what they measured

`IMPROVEMENTS.md` proposed four code changes plus three one-liners in the hot path, with
estimates. We implemented all of them, then measured them properly. Nothing changed the
container format, the protocol, or the security argument — verified byte for byte.

### 3.1 What changed

| # | Change | Why it was safe |
|---|---|---|
| 1 | One `AESGCM.encrypt`/`decrypt` call per chunk instead of `Cipher`+`GCM`+`update`+`finalize`+tag concat, and no `record[:-TAG_LEN]` slice on decrypt | Same OpenSSL AES-256-GCM, same nonce, same AAD, and `AESGCM` returns `ciphertext ‖ tag`, which is exactly the old output byte for byte |
| 2 | One reused `bytearray` + `readinto` on an unbuffered handle, filled in a loop | Removes a per-chunk allocation and a full copy of every byte; the fill loop is required because `readinto` may return short |
| 3 | `durable=` parameter on `atomic_output`, threaded through `encrypt_file`/`decrypt_file`, exposed as `--no-fsync` | Default stays durable; `os.replace` remains atomic, so the destination can never hold a partial file |
| 4 | `zero()` as one slice assignment | Same in-place zeroing, no Python-level loop |
| 5 | Serialized header cached per stream instead of `Header.chunk_aad()` re-packing 118 bytes per chunk | Identical bytes fed to the same AEAD call |
| 6 | `peak_rss()` sampled every 32nd progress event instead of every event | Display-only; the completion panel still measures it once |
| 7 | Dead `_READ_BUFFER` constants removed | No behaviour change (`buffering=0` replaced it) |

### 3.2 What it measured (this machine)

The harness keeps the **old loop verbatim** and compares it with the **live code** in the
same process, interleaved round-robin with the order rotated, reporting paired per-round
ratios so thermal drift cancels.

| Measured (paired, drift-cancelling) | Before | After |
|---|---|---|
| Encryption data path, 512 × 1 MiB sealed from memory | baseline | **1.66x** |
| Decryption data path, 512 × 1 MiB opened from memory | baseline | **1.84x** |
| `read()` → reused `readinto()` buffer | baseline | **4.89x** |
| `encrypt_file` end to end, 128 MiB | 204.8 MiB/s | 288.7 MiB/s (**1.41x**) |
| `decrypt_file` end to end, 128 MiB | 189.4 MiB/s | 299.1 MiB/s (**1.58x**) |
| `fsync` skipped (`--no-fsync`) vs durable, end to end | baseline | 1.20–1.30x |

Two things make these numbers credible rather than decorative:

- **The control is clean.** We ran the same harness against a checkout of the pre-change
  code, where both sides of every pair are the same old implementation. It reported 0.97x,
  1.05x and 0.98x — i.e. 1.0x within noise. A biased harness would have invented a win there.
- **The invariant reference did not move much.** The legacy replay measured 618.0 → 579.4
  MiB/s (encrypt) and 608.6 → 561.2 MiB/s (decrypt) across the before and after runs — a
  6–8% drift from a slightly warmer machine, which makes the cross-run ratios conservative.
  The paired ratios are taken inside one run and are immune to it, which is why they are the
  headline.

**Honest framing of the end-to-end gain:** on this laptop the storage stack, not the cipher,
sets the pace. The live path spends roughly 0.13 s of CPU per 128 MiB where it used to spend
roughly 0.22 s, but the bytes still have to go to disk, so only part of the saving shows end
to end. On faster storage the end-to-end ratio moves towards the isolated one, never away.
Full method, caveats and reproduction commands: `docs/improvements-report.md`.

### 3.3 Why the `fsync` change is the interesting one

It is the only change that trades a guarantee for speed. `durable=False` keeps the atomic
rename and the cleanup-on-failure, but skips the flush, so after a power loss the destination
name may point at stale or zeroed blocks. The default stays `True` and the flag is opt-in.

Its measured value is also the least portable number we produced: `fsync` of a 128 MiB file
cost 0.046–0.174 s across runs, end-to-end benefit 1.05–1.07x, standalone probe 1.46–3.59x.
That spread is the page cache doing its job, not the code changing. This is exactly why the
report does not repeat `IMPROVEMENTS.md`'s 1.55x figure for it.

### 3.4 What we deliberately did not do

| Rejected | Reason |
|---|---|
| Worker-pool parallelism over chunks | Measured ~3.6% once the data path was efficient, for a large increase in reading difficulty (ordering, bounded queues, error propagation) |
| Compressing before encrypting | Adds a CRIME/BREACH-style leakage channel and an extra dependency, for little gain on already-compressed media |
| Removing the sender's pre-hash | The digest is part of the offer frame; removing it is a format decision, not a one-liner |
| Peer authentication (TLS/PAKE) | Would rewrite the threat model; recorded as a known limitation instead of silently half-done |
| Container v2 with mutable KDF parameters | Pinning is the defense against attacker-chosen cost; changing it needs a version bump |
| Random-access decryption, resumable transfers | Both weaken the simple ordering/truncation argument that makes this design auditable |

## 4. How this differs from existing tools

We are not claiming to be a better GPG. The claim is narrower and defensible: **a small,
auditable implementation of one specific design, with a measured performance record and a
built-in transfer path.** The comparison is about design decisions, not about who has more
features.

| | SecureStream | GPG (OpenPGP) | age | VeraCrypt | 7-Zip / `openssl enc` |
|---|---|---|---|---|---|
| Container model | Fixed 118-byte authenticated header + fixed-size records | Packet-based, many versions/options | Header + 64 KiB STREAM chunks | Volume/partition, XTS | Archive/stream, CBC |
| Per-chunk authenticated AEAD | Yes (`AES-GCM`, AAD binds header+index+final) | Modern AEAD packets exist; classic MDC mode is not per-chunk AEAD | Yes (ChaCha20-Poly1305 per chunk) | No (XTS is not authenticated) | No (`openssl enc -aes-256-cbc` has no authenticator; 7-Zip adds checksums, not AEAD) |
| Truncation/omission detected cryptographically | Yes (final flag in AAD + `finish()`) | Depends on mode/MDC | Yes (last-chunk flag) | Not cryptographically | Only via container checksums in 7z; not in `openssl enc` |
| Password KDF | Argon2id, **pinned** 64 MiB / t=3 / p=4 | S2K (iterated, memory-light by default) | scrypt (memory-hard, good) | PBKDF2, strong but iteration-based | PBKDF2 (`-pbkdf2`) or legacy EVP_BytesToKey |
| Memory on a 5 GB file | Flat (~96 MiB, dominated by Argon2id) | Streaming-capable but option-dependent | Flat | N/A (volume-level) | Whole file or stream, no framing guarantees |
| Transfer path included | Yes (framed TCP, offer validation, receiver approval) | No | No | No | No |
| Trusted format surface | One version, one layout, one KDF setting | Large and historical | Small and modern | Large | Varies |
| Measured performance record + A/B harness in repo | Yes | No | No | No | No |

The genuine gaps against these tools, stated plainly: age has a cleaner modern design and
better recipient handling (X25519/ssh keys); GPG has a decades-old ecosystem, signatures and
key servers; VeraCrypt solves whole-disk encryption, which we do not attempt; `openssl` is
ubiquitous. What we add is the combination of *password-based memory-hard KDF*, *explicit
per-chunk framing with a documented attack table*, *atomic output guarantees*, *a transfer
path for the resulting container*, and *numbers you can re-run*.

## 5. Honest limitations

Full list in `docs/limitations.md`. The ones we would raise ourselves before an examiner does:

1. **No peer authentication.** The transfer is plain TCP; an active LAN attacker can
   impersonate a receiver or silently accept a container. Receiver approval is a usability
   control, not an identity check. Fixing it needs TLS with pinned certificates or a PAKE
   bound to the shared password.
2. **Password strength dominates everything.** Argon2id at 64 MiB / t=3 / p=4 costs roughly
   0.08–0.15 s per guess on this hardware; a weak password is still weak, and a stolen
   container can be attacked offline forever.
3. **Metadata is exposed.** Container size, chunk count, timing and peer addresses are
   visible; the transmitted name is unauthenticated (though validated as a basename).
4. **Key wiping is best effort.** `zero()` overwrites Python `bytearray`s; `cryptography` and
   `argon2-cffi` create immutable copies in C memory that Python cannot reach — and, after
   improvement #1, `AESGCM` keeps exactly one such copy per stream instead of one per chunk.
5. **Denial of service is cheap.** Every decryption attempt allocates Argon2id's 64 MiB, a
   peer can stall a transfer, and there is no rate limiting.
6. **Replay is undetectable.** A valid container can be re-sent at any time.
7. **Benchmarks are single-host and laptop-noisy.** Differences under ~15% are not
   established, and the end-to-end rows in `docs/improvements-report.md` carry that noise
   openly.
8. **Windows-first evidence.** Portable code, but all testing and benchmarking was on
   Windows 11; Linux is untested in practice.
9. **The interactive TTY menu is verified by inspection**, not by the headless suite.
10. **No compression, no resumable transfers, no random access.** Each is an explicit
    decision with a reason in the report, not an omission.

## 6. Likely questions, with answers

**Why not just use GPG or age?**
Because the project is about the design reasoning and the evidence, not about reinventing a
mail encryption ecosystem. Using GPG would have answered "can you run a command". We wanted
to demonstrate that we can specify a format, argue why each field exists, implement the
state machines that enforce it, attack our own work with 40 security tests, and measure what
it costs — which is what the assessment is actually about. §4 is the honest comparison; we
do not claim to replace those tools.

**Your chunking must break the security of GCM. How do you know it does not?**
The nonce is `8 random bytes ‖ 4-byte index`, so inside a container the nonce is injective
by construction, and across containers the prefix makes collisions negligible. What chunking
*would* break — reorder, duplication, omission, cross-file splicing — is exactly what the
127-byte AAD plus the ordering state machines plus `finish()` exist to catch. Every one of
those attacks has a test that asserts both the exception type and the absence of an output
file.

**Why is the AAD 127 bytes, and why include the whole header?**
118 (the full serialized header) + 8 (index) + 1 (final flag). Including the entire header
binds every chunk to its container: salt, nonce prefix, chunk geometry, KDF parameters and
the wrapped DEK. Without that, a chunk from a container with the same geometry could be
spliced in and would still verify. The 8-byte index closes reordering/duplication; the 1-byte
flag closes truncation. The cost is 127 bytes per chunk of input to the tag computation —
free at 1 MiB chunks, ~0.3% at 4 KiB chunks.

**Why a random per-file DEK instead of encrypting directly with the password-derived key?**
Three reasons: the expensive KDF runs once per file instead of once per chunk; the password
can be changed later by re-wrapping the DEK without touching the data; and the long-lived
key is never used as a data key, which keeps nonce lifetime bounds per file trivial.

**Why pin the KDF parameters?**
If a container chose its own parameters, a hostile container could (a) pick a cost the target
cannot afford and lock it out with 4 GiB allocations — a memory-exhaustion DoS — or (b) pick
a weak cost for a file it expects to be attacked, presenting a container that looks fine but
is cheap to brute force. Version 1 has exactly one approved setting, and the bounds elsewhere
in the code exist for a future version, not as the acceptance rule.

**How do you detect truncation if the attacker can also edit the size field?**
Two independent mechanisms. The header is authenticated (it is in the DEK-wrap AAD and every
chunk AAD), so editing the size field fails the wrap before plaintext exists. And the final
flag lives in the AAD of the last chunk, so a stream that stops early fails at `finish()`
regardless of what any length field claims. The exact-size preflight then catches padding
and physical truncation cheaply, before the KDF burns CPU.

**Does decrypting leak unauthenticated plaintext?**
`AESGCM.decrypt` verifies the tag before it returns anything — plaintext for a corrupt record
is never produced. For the multi-chunk case, plaintext for *earlier* chunks exists in memory
and in the `.part` file while later chunks are still being verified, which is why the output
path is a temporary file that is unlinked on any failure. The destination name only ever
receives a fully verified file.

**Why not parallelise chunk encryption? You had a worker pool in the proposal.**
We measured it: ~3.6% once the data path was efficient, against a large increase in the
amount that a reader or an examiner has to trust — ordered writes, bounded queues, error
propagation, cancellation. The write-up says so explicitly rather than quietly skipping it,
and the harness makes it re-testable.

**How do you know the improvements did not change the format?**
We pinned every random input (salt, nonce prefix, wrap nonce, DEK) and encrypted the same
file with the old and the new implementation: identical 30152-byte containers, identical
SHA-256. Each side also decrypts the other's container byte-exactly. Same cipher, same nonce,
same AAD — `AESGCM` is not a different construction, just a wrapper that returns
`ciphertext ‖ tag` in one buffer.

**Your "1.66x" — is that a real measurement or a number you hoped for?**
It is a measurement with a control. The same harness, run against a checkout of the pre-change
code, reported 0.97x–1.05x for the identical pairs (both sides old code) — so the harness does
not flatter the new code. It keeps the old loop verbatim, runs both implementations
interleaved with rotated order, and reports paired per-round ratios so thermal drift cancels;
the cross-run table in `docs/improvements-report.md` is even slightly conservative because the
second run happened on a warmer machine. That document states the caveats, including which
numbers are noisy and why.

**Why is the end-to-end gain smaller than the data-path gain?**
Because on this machine the disk is the bottleneck. The live path now spends roughly 0.13 s
of CPU per 128 MiB where it spent roughly 0.22 s, but 128 MiB still has to be read and
written; the file system is the reason the end-to-end figure is 1.4–1.6x while the data path
is 1.7–1.8x. We report both and do not quote the larger number as if it were what a user
sees.

**Is `--no-fsync` a security weakening?**
It is a durability change, not a confidentiality or integrity change. The rename stays atomic
and the temporary file is still deleted on failure, so no partial or unauthenticated file can
appear under the destination name. What can happen after a power loss is that the name points
at stale or zeroed blocks — garbage, not someone else's plaintext and not a partial file. The
default is durable; the flag is opt-in and documented in `README.md` and `docs/USAGE.md`.

**Why AES-GCM rather than ChaCha20-Poly1305?**
AES-GCM runs at hardware speed on any modern x86 (measured here: ~1200 MiB/s for 1 MiB
messages single-threaded). ChaCha20-Poly1305 is the right choice where AES acceleration is
absent or untrustworthy; on this target it would be slower. Both are sound for this framing.
The one GCM property that needs care — a 64 GiB lifetime limit per key — is unreachable here
because a container's index space bounds it far earlier.

**What happens at 4 GiB? At 2^32 chunks?**
The index is 4 bytes, so a chunk count is bounded by 2^32−1 chunks — about 4 PiB at 1 MiB
chunks, or 16 TiB at 4 KiB chunks — and the header rejects larger counts outright. Nothing
special happens at 4 GiB; sizes are 64-bit throughout, and the campaign exercised files up
to 5 GB with byte-exact recovery.

**What is the weakest part of this project?**
Peer authentication, and we say so first. The transfer is plain TCP, so an active LAN
attacker can impersonate a receiver; approval protects the user, not the integrity of the
exchange. Second is password strength: Argon2id raises the cost of guessing, it does not make
a weak password strong.

**What would you do next, with more time?**
In order: peer authentication (TLS with pinned certs, or a PAKE bound to the shared password);
resumable transfers and streaming output for very large files; a container v2 that allows KDF
agility with an authenticated parameter block; and a Linux/macOS benchmark campaign to check
whether the ratios carry over.

**What did you personally learn?**
That measurement discipline is most of the work. The first version of our own harness produced
a 512000000 MiB/s row and a 17% "difference" between two identical code paths — both were
bugs in the measurement, not in the code. Fixing them (per-family KDF accounting, rotated
rounds, paired ratios, a control run against the old code) is what turned the numbers from
decoration into evidence.

## 7. Evidence you can check

| Claim | How to check it |
|---|---|
| 168 tests pass | `py -m pytest -q` |
| 10 critical tests pass | `py -m pytest -m critical -q` |
| Type-clean | `py -m pyright --pythonpath <interpreter> securestream` |
| Format unchanged by the optimisation | Pinned key/nonce byte-identity check (`docs/improvements-report.md`, Reproduction) |
| Measured improvement, with control and caveats | `py benchmarks/improvements_ab.py --label after` |
| Round trip, tamper, wrong password, no `.part` left behind | CLI walkthrough in `docs/USAGE.md`; security tests in `tests/security/` |
| Attack table in §2.5 | `tests/security/test_header_attacks.py`, `test_tamper.py`, `test_paths.py`, `test_network_attacks.py` |
| Campaign throughput/memory numbers | `docs/performance-report.md`, `benchmarks/run_bench.py` |
| Limits | `docs/limitations.md` |
