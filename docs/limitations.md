# Known limitations

Grouped by what a reader is most likely to assume wrongly.

## Security limits

1. **No peer authentication.** The transfer is plain TCP. An active LAN attacker can
   impersonate a receiver, redirect a sender, or silently accept a container. Receiver
   approval is a usability control, not an identity check. Fixing this needs TLS with pinned
   certificates, or a PAKE bound to the shared password.
2. **No transport confidentiality of metadata.** Container size, chunk count, transfer
   timing and peer addresses are visible. The plaintext is not.
3. **Offline password guessing is possible** for anyone who has a container. Argon2id at
   64 MiB / t=3 / p=4 costs ~0.08 s per guess on the development machine; a weak password is
   still weak. Password strength is the dominant factor.
4. **Replay is undetectable.** A valid container can be re-sent at any time.
5. **Key wiping is best effort.** `zero()` overwrites Python `bytearray`s, but
   `cryptography` and `argon2-cffi` create immutable copies internally that Python cannot
   reach. Swap files, hibernation images and core dumps are outside our control.
6. **Denial of service is cheap.** Each decryption attempt allocates Argon2's 64 MiB, a peer
   can stall a transfer, and there is no rate limiting or connection limit.
7. **A hostile-but-valid container can still be annoying**: it can declare any chunk geometry
   within the permitted bounds, forcing many small records and therefore more CPU per byte.
8. **The name of a transferred file is unauthenticated metadata** supplied by the peer. It is
   validated as a basename, so it cannot escape the destination directory, but it need not
   describe the content.

## Design and format limits

9. **Version 1 pins the KDF parameters** to exactly 65536 KiB / 3 / 4. Hardening them (or
   supporting a different trade-off) requires a new container version — by design, since the
   alternative is honouring attacker-chosen costs.
10. **No filename, timestamps or MIME type is stored** in the container. This removes a
    traversal attack surface, and means the original name is lost unless the user supplies
    `-o` or keeps it in the file name.
11. **No compression.** Compressing before encryption would add a CRIME-style leakage channel
    and an extra dependency for little benefit on already-compressed media.
12. **No random-access decryption.** Chunks must be processed in order, which is what makes
    the ordering guarantees simple.
13. **No resumable transfers.** An interrupted transfer starts again from zero.
14. **Whole-file baseline is capped** at 1 GiB by default (2 GiB with `--allow-baseline-2gb`)
    because it needs ~2× the file size in RAM. Benchmark cells above the cap are recorded as
    `oom-skip`, not as zero.
15. **Chunk size is the user's problem.** Measured throughput is not monotonic in chunk size
    (256 KiB wins to ~1 GB, 16 MiB wins at 5 GB), so there is no universally best setting.
16. **AES-GCM's 64 GiB per-key limit** is not reachable in practice: the index space bounds a
    container at 16 TiB even at 4 KiB chunks.

## Operational limits

17. **The sender hashes the whole file before offering it** (the digest must be in the
    offer), so a transfer reads the container twice.
18. **Effective stall timeout is a small multiple of the configured value** (measured ~3×
    with a 1 s control timeout), because the receiver applies it per control exchange.
19. **Long paths are ellipsized in the receiver panel**; the file is saved to the correct
    path, but the display can look truncated.
20. **`--yes` bypasses the human approval step.** It exists for demos and tests and removes
    the only manual control over inbound transfers.
21. **Windows-first**: the code is portable and runtime-agnostic, but the development,
    testing and benchmarking evidence is all Windows 11. Linux is untested in practice, and
    the `py` launcher is required on Windows because `python`/`python3` may resolve elsewhere.
22. **No installer or packaging polish**: `py -m pip install -e .` and `securestream`
    are the supported entry points. An editable install creates the `securestream` command,
    and `py -m securestream` works from a checkout with no install at all; because the
    interpreter's `Scripts` directory is not on `PATH` here, the command resolves by full
    path until it is added.
23. **The interactive menu exposes four actions plus Exit**, not the seven entries sketched in the
    original specification. Benchmarking and the security suite are reachable from the shell
    (`py benchmarks/run_bench.py`, `py -m pytest -m critical`) but there are no `bench` or `selftest`
    subcommands and no menu entries for them. Deliberate scope deviation, recorded so it is not
    mistaken for a bug.

## Verification gaps

24. **Live terminal behaviour is verified by inspection only** — headless render tests cover the
    banner, menu ordering, panels and ANSI-free plain output, but colour, splash timing and live
    progress redraws need a real terminal (see the manual demo).
25. **No real two-machine LAN test** in the automated suite: loopback only.
26. **No unit test for `peak_rss()`**; it is exercised indirectly by the benchmark campaign.
27. **Benchmarks are single-host and noisy**: medians of 3 trials on a laptop, so differences
    under ~15 % should not be treated as real.

## Deliberate scope exclusions

No accounts, cloud relay, device discovery, web/GUI front end, public-key exchange,
multi-recipient encryption, key rotation, parallel chunk crypto, or plugin architecture.
Each was judged to add surface area without demonstrating the project's thesis: that a
chunked, authenticated, constant-memory construction is the right shape for large-file
encryption and that its costs are measurable.
