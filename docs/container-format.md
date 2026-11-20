# `.secure` container format — version 1

Little is left to interpretation here on purpose: every byte of an encrypted file is
specified, because the decryption side must reject anything it does not fully understand.

Implemented in `securestream/crypto/container.py`. All integers are **big-endian**.

## Header — fixed 118 bytes

| Offset | Length | Field | Notes |
|---|---|---|---|
| 0 | 4 | `magic` | ASCII `SSTR` |
| 4 | 1 | `version` | `1` |
| 5 | 1 | `flags` | reserved, must be `0` |
| 6 | 8 | `original_size` | plaintext length, `u64` |
| 14 | 4 | `chunk_size` | plaintext bytes per chunk, `u32` |
| 18 | 4 | `chunk_count` | number of records, `u32` |
| 22 | 4 | `kdf_memory_kib` | Argon2id memory, `u32` |
| 26 | 4 | `kdf_time` | Argon2id iterations, `u32` |
| 30 | 4 | `kdf_parallelism` | Argon2id lanes, `u32` |
| 34 | 16 | `salt` | Argon2id salt |
| 50 | 8 | `nonce_prefix` | per-container chunk nonce prefix |
| 58 | 12 | `wrap_nonce` | AES-GCM nonce for the DEK wrap |
| 70 | 48 | `wrapped_dek` | 32-byte DEK ciphertext ‖ 16-byte GCM tag |

There is **no filename field**. Output naming comes from `-o` or from the container's own
name, which removes the path-traversal class entirely: a container cannot name its
destination.

## Body — `chunk_count` records

Each record is `min(chunk_size, remaining_plaintext) + 16` bytes: ciphertext followed by a
16-byte GCM tag. There is no per-record length prefix — record boundaries follow from the
authenticated header, so a length field cannot be tampered with to reshape the stream.

For `original_size == 0` the container is exactly one record of 16 bytes and the whole file
is 134 bytes.

## Authenticated data

- **DEK wrap AAD:** `header[0:70]` — everything except `wrapped_dek` itself, which the tag
  already covers. Any change to sizes, chunk geometry, KDF parameters, salt, prefix or wrap
  nonce breaks the unwrap.
- **Chunk AAD:** `header[0:118] ‖ u64(chunk_index) ‖ final_flag(1 byte)` = 127 bytes.
  This binds container identity, position and completeness in a single value.
- **Chunk nonce:** `nonce_prefix(8) ‖ u32(chunk_index)` = 12 bytes. Injective by
  construction for indices `0 … 2^32-1`, so no random-nonce birthday bound exists.

## Validation, in this order

Structural checks run at parse time, **before** any Argon2 work or allocation:

1. exactly 118 bytes (shorter input is a truncated container);
2. `magic == SSTR`, `version == 1`, `flags == 0`;
3. `chunk_size` is a power of two in `4096 … 16 MiB`;
4. `kdf_memory_kib == 65536`, `kdf_time == 3`, `kdf_parallelism == 4`
   (version 1 approves exactly those values; other values are rejected, which removes
   container-driven memory exhaustion);
5. `chunk_count == max(1, ceil(original_size / chunk_size))` and `<= 2^32-1`;
6. byte-field lengths match the layout.

Then a **size preflight**: the file must be exactly
`118 + original_size + 16 * chunk_count` bytes. Short, padded or reshaped files are refused
before a single plaintext byte is produced.

## What tampering does

| Attack | Result |
|---|---|
| Flip a ciphertext or tag byte | `AuthError`, naming the chunk index |
| Reorder / duplicate / delete a record | `AuthError` (index is in the nonce and AAD) |
| Truncate the file, drop the last record, append data | `FormatError` at the preflight |
| Edit any header field | `FormatError` (structural) or `AuthError` (authenticated) |
| Splice records from a second container | `AuthError` — each container has its own random DEK |
| Wrong password | `AuthError` from the DEK unwrap |

## Baseline container (`SSTB`) — benchmark only

`securestream/crypto/baseline.py` defines a separate 114-byte header for the whole-file
comparison: `magic SSTB`, version, flags, `original_size`, three KDF fields, salt, wrap
nonce, wrapped DEK, and a per-file `file_nonce`, followed by one AES-256-GCM ciphertext of
the entire file with the header as AAD.

It exists solely to measure the conventional approach. It is never accepted by
`decrypt_file`, is never produced by the streaming path, and is rejected by the transfer
layer, which validates the `SSTR` magic rather than trusting a `.secure` suffix. Creation
and decryption are capped by a `max_bytes` guard (2 GiB default) because the whole-file path
holds the plaintext and ciphertext in memory at once.

## Versioning

`version` is the extension point. Changing the KDF parameters, the AAD construction or the
record framing requires a new version and a migration path; version 1 readers reject
anything else rather than guessing.
