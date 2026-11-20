# Two-machine demo script

A copy-paste walkthrough. Substitute your own paths, password and addresses.

**Setup**

- Two computers on the same LAN, both with SecureStream installed
  (`py -m pip install -e ".[bench,dev]"`).
- Machine A = sender, Machine B = receiver.
- Find Machine B's address: `ipconfig` on Windows, `ip addr` on Linux. Example below uses
  `192.168.1.42`.
- Allow inbound TCP 45999 on Machine B. Windows Defender prompts on first bind; if the
  sender times out with exit code 3, this is almost always the cause.
- Share the password out of band. It never crosses the network.

## 0. Sanity check both machines

```bash
securestream --version      # SECURESTREAM v1.0.0
py -m pytest -m critical -q            # 10 passed
```

## 1. Machine A — create the container

```bash
securestream encrypt demo.bin --chunk-size 1M
```

Expected: an `ENCRYPTION COMPLETE` panel with source, destination `demo.bin.secure`,
plaintext and container size, chunk size, chunk count, elapsed, throughput and peak RSS.
Note the container path — it is what gets transferred.

```bash
# optional: prove it decrypts before sending
securestream decrypt demo.bin.secure -o check.bin
cmp demo.bin check.bin && echo "round-trip OK"
```

## 2. Machine B — start the receiver first

```bash
securestream receive --port 45999 --out ./incoming
```

Expected: `Listening on 0.0.0.0:45999  (Ctrl+C to stop)`. It accepts exactly one transfer
per invocation.

## 3. Machine A — send

```bash
securestream send demo.bin.secure 192.168.1.42 45999
```

Expected: a `SEND COMPLETE` panel with peer, bytes sent, elapsed and throughput.

## 4. Machine B — approve

The receiver prints an `INCOMING TRANSFER OFFER` panel (peer address, name, size, SHA-256,
container geometry) and prompts:

```
Accept this transfer? [y/N]
```

Answer `y` to receive. Answer `n` to decline: the receiver exits 0 and the sender exits 3.

Expected on success: the container is saved under `./incoming/`, byte count, SHA-256 and the
offered header are verified, and a `RECEIVE COMPLETE` panel shows the saved path. A second
transfer of the same name lands as `demo (1).bin.secure`; nothing is overwritten and no
`.part` file is left behind.

## 5. Machine B — decrypt and verify

```bash
securestream decrypt ./incoming/demo.bin.secure -o ./demo.bin
```

Compare against the original (by any channel: checksum, size, or eyeballing):

```bash
# Machine A
sha256sum demo.bin          # certutil -hashfile demo.bin SHA256 on Windows if sha256sum is missing
# Machine B
sha256sum ./demo.bin
```

The two digests must match.

## 6. Negative checks worth showing

| Action | Expected |
|---|---|
| Wrong password on Machine B | `ERROR` panel, exit 2, no output file |
| Flip one byte of the container, then decrypt | `AuthError` naming the chunk index, exit 2, no output file |
| Truncate the container by a byte, then decrypt | `FormatError`, exit 2, no output file |
| Try to send a plain file named `x.secure` | sender refuses, `FormatError`, exit 2 — it validates the magic, not the name |
| Try to send a non-`.secure` file | sender refuses, exit 4 |
| Decline on the receiver | sender exits 3, receiver exits 0, nothing saved |
| Stop the receiver before sending | sender exit 3 (connection refused) |

## Known demo gotchas

- Firewall prompt unanswered → sender times out, exit 3.
- `--yes` skips the approval prompt; use it only when demonstrating the happy path and say so.
- The receiver panel ellipsizes long paths; the file is still saved to the correct place.
- The receiver accepts one connection per run: start it again for a second transfer.
