# Transfer protocol — version 1

Direct TCP between two peers that the user addresses manually (`host port`). No discovery,
no relay, no accounts. Implemented in `securestream/network/`.

## Frames

A control frame is a **4-byte big-endian unsigned length** followed by that many bytes of
UTF-8 JSON containing an object with a `"type"` string.

- `PROTOCOL_VERSION = 1`
- `MAX_CONTROL_BYTES = 65536` — a larger declared length is a `ProtocolError` and the
  connection is closed without reading further.
- Truncated frames, invalid UTF-8, non-object JSON, a missing non-string `type`, or a type
  arriving out of order are all `ProtocolError`.

The data phase is **raw bytes** with no framing: the receiver reads exactly the declared
number of bytes in `min(256 KiB, remaining)` blocks, so it cannot over-read into a
following frame.

TCP is a byte stream: one `send` is not one `recv`. `recv_exact(n)` loops until it has `n`
bytes and treats an early EOF as a `ProtocolError`; writes use `sendall`.

## Sequence

```
client (sender)                                 server (receiver)
  │  HELLO {protocol: 1}          ───────────▶
  │                               ◀───────────  HELLO {protocol: 1}
  │  OFFER {name, size, sha256, header_b64} ──▶
  │                                   [validate, then ask the human]
  │                               ◀───────────  ACCEPT  |  REJECT {reason}
  │  <<< exactly `size` raw bytes >>>  ───────▶
  │                                   [count, hash, header, atomic rename]
  │                               ◀───────────  RESULT {ok, reason?}
```

`ERROR {reason}` exists for a fatal remote condition; `expect_type` raises on it.

## Receiver validation, before the user is even asked

Auto-reject (send `REJECT`, raise `FormatError`) unless **all** of these hold:

1. the offered name is a plain basename ending `.secure` — no separators, no `..`, no
   control characters, no Windows device name, ≤ 255 characters, no trailing space or dot;
2. `118 <= size <= max_bytes` (default 8 GiB);
3. `header_b64` decodes to exactly 118 bytes and `Header.parse` accepts it — this is what
   actually enforces the `SSTR` magic; a suffix check alone would not;
4. `header.total_size == size`, so the offer cannot claim a length that disagrees with the
   container's own authenticated geometry;
5. free space at the destination, with 64 MiB of headroom.

Only then does the approval callback run. Rejecting is a normal outcome: the receiver exits
0, the sender fails with `Rejected` (exit 3).

## Finalisation

The receiver streams into `atomic_output(unique_path(destination / name))`: a `.part` file
in the destination directory, renamed into place only after

- `received == size`,
- `sha256(received) == sha256(offered)`,
- the first 118 bytes actually received equal the offered header bytes.

If any check fails, or the connection drops, the `.part` file is deleted and no destination
file appears. An existing file is never overwritten — the transfer lands as `name (1).secure`.

The sender validates before connecting at all: the file must exist, be named `.secure`,
parse as an `SSTR` container, and its size must equal `header.total_size`. It computes the
SHA-256 in a separate pass (documented cost: one extra read of the file) because the digest
has to be in the offer.

## Timeouts

| Phase | Default |
|---|---|
| TCP connect | 10 s |
| Any control frame | 30 s |
| Waiting for the receiver's decision | 120 s |
| Any data-phase `recv` | 30 s idle |

Note that the effective stall detection is a small multiple of the configured control
timeout (measured ~3× with a 1 s setting), because the receiver applies it per control
exchange rather than once per connection.

## What the protocol does not provide

No authentication of either peer, no confidentiality of the ciphertext on the wire (it is
already ciphertext), no protection of size and timing metadata, no resumption after a
failure, and no protection against a peer that simply declines or floods. The container's
own authentication is what makes a tampered transfer detectable, not the transport. See
[threat-model.md](threat-model.md).
