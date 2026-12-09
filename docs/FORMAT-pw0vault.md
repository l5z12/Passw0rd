# `.pw0vault` format (v1)

Specification of Passw0rd's native encrypted vault file.

## Binary layout

```text
offset   size  field
0        8     magic "PW0VAULT"
8        2     format version, u16 LE (= 1)
10       4     header length H, u32 LE (H <= 65536)
14       H     protobuf FileHeader
14 + H   ...   concatenated ChaCha20-Poly1305 body chunks
```

### `FileHeader` (protobuf)

| Tag | Field | Constraints |
|---|---|---|
| 1 | `vault_id` (`string`) | Immutable lowercase UUIDv4 (36 chars) |
| 2 | `kdf` (`KdfParams`) | Argon2id: 32-byte salt; `[16 MiB, 1 GiB]`, `[2, 64]` passes, `[1, 16]` lanes |
| 3 | `slots` (`repeated KeySlot`) | 1–16 slots: `kind`, 12-byte `nonce`, 48-byte `wrapped`, optional `hardware` (tag 4) or `device` (tag 5) |
| 4 | `body_salt` (`bytes`) | 32 random bytes, fresh on every save |
| 5 | `chunk_size` (`uint32`) | `65536` |
| 6 | `saved_at` (`int64`) | Unix ms |
| 7 | `generation` (`uint64`) | Monotonic (`max(local, disk) + 1` on save/merge) |

## Key slots

All AEAD is ChaCha20-Poly1305 (RFC 8439); all KDF expansion is HKDF-SHA256 (RFC 5869). Every slot wraps the same 32-byte random `vault_key`:

```text
slot.wrapped = AEAD-Seal(KEK, slot.nonce, plaintext = vault_key,
                         aad = "PW0VAULT" || vault_id || u8(kind))
```

| Kind | Method | KEK (`salt = vault_id` ASCII) |
|---|---|---|
| 1 | Password | `ikm = Argon2id-v1.3(password UTF-8, kdf.salt, kdf, 32 B)` → `HKDF(ikm, info = "pw0vault/v1/slot/password")` |
| 2 | Recovery key | 32 random bytes (52 Crockford base32 chars, 13×4) → `HKDF(rk, info = "pw0vault/v1/slot/recovery")` |
| 3 | Password + YubiKey | Static 32-byte challenge padded to 64 B → HMAC-SHA1 `resp` → `HKDF(ikm \|\| SHA-256(resp), info = "pw0vault/v1/slot/password+yubikey")` |
| 4 | Password + FIDO2 PRF | PRF output (`rp_id = "passw0rd.local"`, UV required) → `HKDF(ikm \|\| SHA-256(resp), info = "pw0vault/v1/slot/password+fido2")` |
| 5 | Password + PC TPM | 32-byte `secret` sealed to a per-user TPM key authorized by `HKDF(ikm, info = "pw0vault/v1/slot/device-auth")` → `HKDF(ikm \|\| SHA-256(secret), info = "pw0vault/v1/slot/password+device")` |

Requiring hardware (kinds 3/4) or PC TPM binding (kind 5) removes the plain password slot (kind 1); the recovery key still opens the file. Changing the master password rotates `vault_key`, KDF salt, TPM key, and recovery key so prior file copies cannot open future saves.

## Body & merge

```text
header_hash = SHA-256(file[0 .. 14+H])
body_key    = HKDF(vault_key, salt = body_salt, info = "pw0vault/v1/body")
nonce_i     = u32_be(is_last ? 1 : 0) || u64_be(i)
chunk_i     = AEAD-Seal(body_key, nonce_i, plaintext_chunk_i, aad = header_hash)
```

The plaintext is a protobuf `VaultDocument` split into 65,536-byte chunks (empty plaintext = one empty chunk; non-final chunks are 65,552 bytes; final chunk ≤ 65,552 bytes). Concurrent edits merge per item/folder by newest `revision_date` using deletion tombstones so deleted entries do not reappear.
