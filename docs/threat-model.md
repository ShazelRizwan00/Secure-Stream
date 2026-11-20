# Threat model

## Assets

1. **File confidentiality** — the plaintext of an encrypted container.
2. **File integrity** — that a decrypted file is exactly what the encryptor wrote.
3. **Password and key material** — the user's password, the KEK and the DEK.
4. **Metadata privacy** — that the size, chunk geometry and timing of a file reveal as
   little as possible.
5. **Endpoint integrity** — that the application never writes a partial or unverified file,
   never overwrites unrelated files, and never escapes the chosen destination directory.

## Trusted

Both endpoints' computers and operating systems, the Python runtime and the
`cryptography` / `argon2-cffi` libraries, and the out-of-band channel used to share the
password. Endpoint compromise is out of scope: malware on either machine defeats any design
here.

## Attacker capabilities considered

- **Passive LAN observer**: reads all bytes on the wire.
- **Active LAN attacker**: injects, modifies, reorders, replays, drops or redirects TCP
  traffic, and can impersonate either peer.
- **Holder of a container but not the password**: has the ciphertext, the header metadata
  and unlimited offline time.
- **Hostile container author**: crafts a malicious `.secure` file to be decrypted by the
  victim.
- **Hostile peer**: connects to a receiver, sends malformed frames, lies about sizes, stalls,
  or aborts mid-transfer.

## What is protected

| Threat | Mechanism |
|---|---|
| Reading file content | AES-256-GCM under a per-file random DEK |
| Password guessing cheaply | Argon2id, 64 MiB / t=3 / p=4, pinned so a container cannot lower it |
| Bit-flips in ciphertext or tag | Per-chunk GCM tags; failure names the chunk |
| Chunk reordering, duplication, deletion | Index in both nonce and AAD; authenticated `chunk_count`; exact-size preflight |
| Truncation and padding | `original_size` and `chunk_count` are authenticated; file size must match exactly |
| Metadata tampering (sizes, geometry, salt, prefix, KDF) | Header authenticated as the wrap AAD and inside every chunk AAD |
| Splicing records between containers | Fresh random DEK per container, so no two containers share a chunk key |
| Partial or unverified plaintext on disk | Decrypt to `.part`, rename only after full authentication |
| Overwriting an existing file | `unique_path` plus `atomic_output`'s refusal to clobber |
| Path traversal via a file name | Names are never stored in the container; peer names are validated as basenames |
| Hostile KDF parameters (memory exhaustion) | Pinned tuple, validated before any derivation — proven by a test using a patched `derive_kek` |
| Malformed / oversized protocol frames | 64 KiB cap, strict typing, `recv_exact` early-EOF handling |
| Password leakage | Prompt or `--password-stdin` only; never argv, env, logs, panels or exception text |

## What is NOT protected

1. **Peer identity.** There is no TLS and no key exchange. An active LAN attacker can
   impersonate a receiver, accept a container and keep it, or redirect a sender to another
   host. Receiver approval is a usability control, not authentication.
2. **Transfer metadata.** Container size, chunk count and transfer timing are visible on the
   wire and reveal something about the plaintext. Collaboration between an observer and a
   hostile container author could confirm a guessed file.
3. **Offline password guessing.** Anyone holding a container can attack it offline at
   whatever rate their hardware allows. Argon2id raises the cost; it does not remove it.
   Password strength dominates.
4. **Replay.** A valid container can be re-delivered at any time; the receiver cannot tell a
   replay from a fresh transfer.
5. **Denial of service.** A peer can stall, abort, or flood connection attempts; Argon2id's
   64 MiB allocation per attempt is a real cost that an attacker can trigger.
6. **Metadata forgery by a peer.** A sender can claim any `.secure` name; the receiver
   sanitises it, but cannot verify that the name is related to the content.
7. **Compromised endpoints**, keyloggers, swap files, core dumps, and memory forensics.

## Residual risks accepted

- Key material may exist in immutable copies inside the crypto library that Python cannot
  wipe; `zero()` is best effort.
- The container format pins KDF parameters for version 1, so hardening them requires a
  format version bump.
- The sender hashes the whole file before offering it (an extra full read), which is a
  timing/IO cost, not a security property.

## Out-of-scope hardening, in priority order

1. Authenticate peers and protect the channel — TLS with certificate pinning, or a PAKE
   (SPAKE2/OPAQUE) bound to the password, with control messages bound to the connection.
2. Pad to size buckets and/or fixed-rate transfer to blunt length and timing leakage.
3. Add a monotonic transfer identifier so a receiver can detect replays.
