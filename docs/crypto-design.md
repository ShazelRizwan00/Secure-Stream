# Cryptographic design

The goal is confidentiality and integrity for large files on hardware with ordinary
amounts of RAM, without inventing cryptography. Everything below is a standard primitive
composed in a construction that is explicit about what it does and does not protect.

## Key hierarchy

```
password ──Argon2id(salt, 65536 KiB, t=3, p=4)──▶ KEK (32 B)
                                                  │
                            AES-256-GCM (wrap_nonce, AAD = header[0:70])
                                                  ▼
                                        wrapped DEK (48 B)  ──stored in header──▶
                                                  │
                                        unwrap ──▶ DEK (32 B, random per file)
                                                  │
                            AES-256-GCM per chunk (nonce = prefix ‖ index)
                                                  ▼
                                        ciphertext records
```

- The **DEK is random**, never derived from the password. Changing the password means
  re-encrypting the wrapped DEK, not the data.
- Because each container gets a fresh DEK and a fresh nonce prefix, two containers of the
  same file share no key material. Splicing a record from one into the other fails
  authentication rather than decrypting to something plausible.
- The **KEK** exists only in memory, only for the duration of the operation, and is
  overwritten on the way out (`zero()`), as is the DEK. See limitations for what Python
  can and cannot guarantee about that.

## Argon2id parameters

`memory_kib = 65536` (64 MiB), `time_cost = 3`, `parallelism = 4`, version 19, 16-byte salt
from `secrets`. That is the RFC 9106 second recommended set and the `argon2-cffi` default.

Version 1 of the container **pins these values**: `KdfParams.validate()` accepts exactly
this tuple and rejects anything else, at parse time, before any derivation. The reason is
two-sided. A container declaring 1 GiB of Argon2 memory is a denial-of-service primitive
against the recipient; a container declaring 8 MiB / 1 iteration would be honoured at a
weak guessing cost. Neither is acceptable, and the version field is the correct place to
change parameters later.

Measured derivation cost on the development host (12th Gen i5-1235U): **0.075–0.232 s**,
idle to loaded, with a 64 MiB peak allocation. Because that allocation is the process's
memory floor, it — not the chunk size — dominates peak RSS on small files. The benchmark
reports it separately for exactly this reason.

## Nonce strategy

Chunk nonce = `nonce_prefix(8) ‖ u32(chunk_index)`. GCM is catastrophically broken by
nonce reuse under a key, so the construction removes the possibility instead of
statistically avoiding it:

- the prefix is 8 random bytes per container, so the nonce space differs between files;
- within a container the index is a counter, so nonces are unique by construction;
- the index space (`2^32`) bounds the container at `2^32 × 4 KiB = 16 TiB` at the smallest
  permitted chunk size, far above any realistic file;
- the KEK uses a separate 12-byte `wrap_nonce` under a different key, so the two nonce
  domains never meet.

The "is this the last chunk?" flag deliberately lives in the **AAD**, not in the nonce. It
keeps the nonce space trivially injective while still making truncation detectable.

## Chunk authentication

Each record is sealed with AES-256-GCM and AAD
`header[0:118] ‖ u64(index) ‖ final_flag`, which is what makes the properties below true
rather than hoped for:

| Property | Why it holds |
|---|---|
| **Order integrity** | The index is in both the nonce and the AAD; a moved record is authenticated against the wrong position and fails. |
| **Completeness** | The final record carries `final_flag = 1`; a removed tail makes the new last record fail its flag check, and the size preflight catches the length change first. |
| **Deletion detection** | `chunk_count` and `original_size` are authenticated header fields, and the preflight enforces the exact file size. |
| **Substitution** | The full header is in every chunk's AAD, and the key is per-container. |
| **Metadata integrity** | The header is authenticated twice: as the wrap AAD and inside every chunk AAD. |
| **Truncation / padding** | `118 + original_size + 16·chunk_count` must equal the file size exactly. |

## Plaintext release

AES-GCM with `Cipher` + `modes.GCM` returns plaintext from `update()` **before** the tag is
verified at `finalize()`. That behaviour is real, it was measured during development, and it
drives the design: decrypted chunks are written only into a `.part` file in the destination
directory, and that file is renamed into place only after the last record authenticates and
the total plaintext length matches the authenticated `original_size`. A tag failure there-
fore leaves no reachable plaintext and no destination file.

## Why not a whole-file AES-GCM call

`AESGCM.encrypt` needs the entire plaintext as one buffer and returns a whole ciphertext
buffer: measured peak cost was **2.08× the input**, so a 5 GB file needs ~10 GB of RAM. The
chunked path measured flat at ~96 MiB from 100 MB to 5 GB. That trade is the project's
central result.

## What this design does not do

- No peer authentication, no transport encryption — the container is protected, the channel
  is not. See [threat-model.md](threat-model.md).
- No hiding of file size or chunk count: both are visible in the header and on the wire.
- No resistance to offline guessing beyond Argon2id and password strength.
- No key rotation, no random-access decryption, no compression.

## Review

The design and its implementation were reviewed independently by a security reviewer
against the invariants above. Two mandatory findings were raised and fixed: the KDF
parameters were initially bounded by a range instead of pinned to the approved tuple, and
the stream classes trusted a caller-supplied final flag. Both are now enforced in code and
covered by tests (`tests/security/test_header_attacks.py` proves, with a patched
`derive_kek`, that structural tampering is rejected before any key derivation).
