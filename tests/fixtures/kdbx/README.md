# KDBX test databases

These databases and key files come from the test suite of
[pykeepass](https://github.com/libkeepass/pykeepass) (`tests/`). pykeepass is licensed under the
GPL-3.0, like Passw0rd. The files are unchanged.

| File | Password | Key file | Format |
|---|---|---|---|
| `test3.kdbx` | `password` | `test3.key` | KDBX 3.1, AES-256, AES-KDF |
| `test4.kdbx` | `password` | `test4.key` | KDBX 4, ChaCha20, Argon2d |
| `test4_aes.kdbx` | `password` | `test4.key` | KDBX 4, AES-256, Argon2d |
| `test4_aeskdf.kdbx` | `password` | `test4.key` | KDBX 4, AES-256, AES-KDF |
| `test4_chacha20.kdbx` | `password` | `test4.key` | KDBX 4, ChaCha20, Argon2d |
| `test4_twofish.kdbx` | `password` | `test4.key` | KDBX 4, Twofish, Argon2d |
| `test4_hex.kdbx` | `password` | `test4_hex.key` (64 hex digits) | KDBX 4, ChaCha20 |
| `test4_aes_uncompressed.kdbx` | `password` | none | KDBX 4, AES-256, no compression |
| `test4_twofish_uncompressed.kdbx` | `password` | none | KDBX 4, Twofish, no compression |
| `test4_chacha20_uncompressed.kdbx` | `password` | none | KDBX 4, ChaCha20, no compression |
| `test4_argon2id.kdbx` | `password` | none | KDBX 4, Argon2id |
| `test4_blankpass.kdbx` | empty | `test4.key` | KDBX 4, empty password |
| `test4_keyx.kdbx` | `password` | `test4_keyx.keyx` (XML v2.0) | KDBX 4 |

The tests are in `core/crates/passw0rd-kdbx/tests/fixtures.rs`.
