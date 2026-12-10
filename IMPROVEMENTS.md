# SecureStream — improvements

> **Status: implemented.** Items 1–4 and the three one-liners are in the working tree, with
> the `durable=`/`--no-fsync` parameter exposed from the CLI. Measured on this machine:
> **1.66x** on the encryption data path, **1.84x** on the decryption data path
> (paired, drift-cancelling), and **1.4–1.6x** end to end. Method, numbers, caveats and the
> reproduction commands are in [docs/improvements-report.md](docs/improvements-report.md).
> The figures below are the original pre-implementation estimates and are kept as the
> record of what was claimed before it was measured.

Four small edits in the hot path, plus three one-liners. Nothing here changes the container
format, the protocol, or the security argument, and the test suite should stay green without
being touched.

- **Code changes only: about 1.54x on the encryption data path.**
- **Plus the optional `fsync` change: about 2.46x**, at the cost of power-loss durability.

Every number below was measured on this machine. Conditions are stated so you can reproduce
rather than trust them.

## Measured baseline

256 MiB file, 1 MiB chunks, median of 3 trials, cache-warm, Windows 11 / CPython 3.13.5 /
12 threads. Rows 2–5 replay the current loop faithfully with `os.fsync` disabled throughout,
so they isolate the code changes from the durability change in row 6.

| Configuration | MiB/s | vs today |
|---|---|---|
| Current `encrypt_file`, untouched | 283.5 | 1.00x |
| Loop replay, `fsync` disabled | 450.9 | 1.59x |
| \+ cached header AAD | 467.6 | 1.65x |
| \+ `readinto` reuse | 547.9 | 1.93x |
| \+ `AESGCM` call | 696.1 | 2.46x |
| \+ 2 worker threads | 716.0 | 2.53x |

Decryption follows the same shape: 367.9 MiB/s today, 436.7 with `fsync` disabled, 717.5 on
the new data path.

Two figures for context: raw AES-CTR tops out at 2131 MiB/s here, so 1992 MiB/s from `AESGCM` is
near the hardware ceiling (hence row 6 buys 3.6%); one Argon2id derivation costs 71.4 ms.

## 1. One `AESGCM` call instead of three `Cipher` objects

**Today**, `securestream/crypto/encrypt.py`, `StreamEncryptor.seal`:

```python
cipher = Cipher(algorithms.AES(bytes(self._dek)), modes.GCM(nonce))
encryptor = cipher.encryptor()
encryptor.authenticate_additional_data(aad)
ciphertext = encryptor.update(chunk) + encryptor.finalize()
return ciphertext + encryptor.tag
```

Five lines, four objects, and a final concatenation to glue the tag onto the ciphertext.
`cryptography` exposes the identical construction as one AEAD call that also returns the tag
inline and takes the associated data as an argument:

```python
return self._aead.encrypt(nonce, chunk, aad)     # ciphertext || tag, one buffer
```

Build `self._aead = AESGCM(bytes(dek))` once in `__init__` from
`cryptography.hazmat.primitives.ciphers.aead`, then delete the `Cipher`, `algorithms` and
`modes` imports. Same cipher, same 12-byte nonce, same 127-byte AAD, byte-identical output.

**Decryption** is worse: `securestream/crypto/decrypt.py` `StreamDecryptor.open` slices the
record into two pieces before decrypting:

```python
ciphertext = record[:-TAG_LEN]
tag = record[-TAG_LEN:]
...
cipher = Cipher(algorithms.AES(bytes(self._dek)), modes.GCM(nonce, tag))
decryptor = cipher.decryptor()
decryptor.authenticate_additional_data(aad)
try:
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()
except InvalidTag as err:
```

`record[:-TAG_LEN]` copies the whole chunk, so that slice is a full `chunk_size` memcpy per
chunk. The AEAD call wants ciphertext and tag *together*, which is exactly how the record
already arrives off disk, so the copy simply disappears:

```python
try:
    return self._aead.decrypt(nonce, record, aad)   # record is already ct || tag
except InvalidTag as err:
    raise AuthError(...) from err
```

Keep the `AuthError` with its `chunk_index` — the security tests assert on it.

**Gain:** 1179 → 1992 MiB/s in isolation; +27% end to end (547.9 → 696.1).
**Risk:** low. One caveat: `AESGCM(bytes(dek))` copies the key into an OpenSSL context Python
cannot zero. Building it once means one long-lived copy instead of one per chunk, so key
hygiene improves slightly — but `zero()` still cannot reach it.

## 2. One read buffer, reused

**Today**, both loops allocate a fresh `bytes` object per chunk
(`securestream/crypto/encrypt.py`):

```python
expected_len = header.chunk_plaintext_len(index)
chunk = src_file.read(expected_len)
if len(chunk) != expected_len:
```

That is one heap allocation and one copy of every byte in the file. Allocate once outside the
loop and read into it:

```python
buf = bytearray(chunk_size)
view = memoryview(buf)

for index in range(header.chunk_count):
    expected_len = header.chunk_plaintext_len(index)
    got = 0
    while got < expected_len:
        n = src_file.readinto(view[got:expected_len])
        if not n:
            raise FormatError(...)          # short read
        got += n
    out_file.write(encryptor.seal(view[:expected_len], index, final))
```

Open the file with `open(src_path, "rb", buffering=0)` so `readinto` reads straight into your
buffer instead of copying through the buffered reader. Decrypt is the same change, sized
`chunk_size + TAG_LEN`.

**Gain:** +17% (467.6 → 547.9).
**Risk:** the `while got < ...` loop is mandatory — `readinto` may legally return fewer bytes
than asked, so a single call that assumes a full read will silently truncate. The obvious
upgrade also does not exist: `os.pread`/`os.preadv` are POSIX-only and absent on Windows.

## 3. Make `fsync` a parameter, not a constant — optional, read the risk

**Today**, `securestream/core/fsutil.py`, `atomic_output`:

```python
yield handle
handle.flush()
os.fsync(handle.fileno())
handle.close()
os.replace(part, dest)
```

Give `atomic_output` a keyword argument, default `True` so nothing changes unless asked:

```python
def atomic_output(destination, *, overwrite=False, durable=True):
    ...
    handle.flush()
    if durable:
        os.fsync(handle.fileno())
```

Thread it through `encrypt_file` / `decrypt_file` and expose `--no-fsync` on the CLI.
**Gain:** 1.55x on encryption (283.5 → 438.1) and 1.19x on decryption (367.9 → 436.7).
`os.fsync` of 128 MiB costs 79 ms on its own.
**Risk:** the only item that changes a guarantee. `os.replace` stays atomic, so a failed run
can never leave a partial file under the final name. What you give up is durability — a power
loss can leave that name pointing at stale or zeroed blocks. Keep the durable default.

## 4. `zero()` as one line

**Today**, `securestream/crypto/key_manager.py`:

```python
if not isinstance(buf, bytearray):
    return
for i in range(len(buf)):
    buf[i] = 0
```

Slice assignment is the same guarantee — same bytes, same in-place mutation — without a Python
level loop:

```python
buf[:] = b"\x00" * len(buf)
```

**Gain:** 184 ms → 11.6 ms per 100k calls on a 32-byte buffer, about 16x — a rounding error in
a whole run. It is here because it is one line and deletes a loop that exists for no reason.

## Three one-liners

- `Header.chunk_aad()` calls `self.serialize()`, re-packing all 118 header bytes with
  `struct.pack` on **every chunk**. Store `self._header_bytes = header.serialize()` once in
  `StreamEncryptor`/`StreamDecryptor` and splice the index and final flag onto it: +3.7%
  (450.9 → 467.6).
- `securestream/terminal/interface.py` `tty_sink` calls `peak_rss()` on every progress event.
  At 28 µs per call that is 0.15 s of pure measurement on a 5120-chunk file, on top of one
  `psutil` object per chunk. Sample it every N events, or once per phase.
- `_READ_BUFFER = 1 MiB` in both crypto modules goes dead once item 2 sets `buffering=0`.

## If you want more

Real, but they cost complexity the items above do not:

- **Threads:** a bounded worker pool over chunks, writing results in order. Measured at
  +3.6% (696.1 → 716.0) once the path is efficient. Low payoff, high reading cost.
- **Network buffers:** socket sizing, `TCP_NODELAY` for control frames only, and a sweep for
  `_RECV_BLOCK_SIZE` / `_SEND_BLOCK_SIZE`. Affects transfer speed, not encryption.
- **Sender pre-hash:** `send_file` reads the whole container once to compute SHA-256 before
  offering it. SHA-256 at 1925 MiB/s means a 5 GB container pays about 2.66 s for an extra
  read pass. Removing it needs a format decision, so it is not a one-liner.

## Not proposed

Each is a deliberate decision recorded in `docs/limitations.md`, not an oversight:

- **Peer authentication (TLS or a PAKE).** Would need a threat-model rewrite; the transfer
  stays plain TCP with receiver approval as a usability control.
- **Parallel chunk crypto.** Kept out on evidence: +3.6% for a worker pool.
- **Compression, resumable transfers, random-access decryption.** Excluded for leakage,
  framing and ordering reasons respectively.
- **A mutable-KDF container v2.** Version 1 pins the Argon2id parameters on purpose, so a
  hostile container cannot choose its own cost.
- **Fuzzing and packaging polish** (extra classifiers, a published wheel). Fuzzing is still
  absent. CI, ruff, pyright, `LICENSE`, `py.typed` and their configuration were added after
  this file was written — see `.github/workflows/ci.yml` and `docs/status.md`.

## Reproducing the numbers

In-memory: time 512 × `AESGCM(key).encrypt(nonce, 1 MiB, 127-byte aad)` and divide. End to
end: time `encrypt_file` on a 256 MiB file at `chunk_size=1<<20`, three times, take the median.
To isolate `fsync`, monkeypatch `os.fsync` to a no-op, then restore it.
