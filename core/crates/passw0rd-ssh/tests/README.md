Test-only keys made with Windows OpenSSH ssh-keygen (no passphrase). They protect nothing.

The KeeAgent-style keys (2026-11-19) protect nothing either:
- `pem_rsa_key`: an RSA key in PEM (`BEGIN RSA PRIVATE KEY`), made with `openssl genrsa -traditional`.
- `pem_rsa_aes128_key`, `pem_rsa_aes256_key`, `pem_rsa_des3_key`: the same key, encrypted the
  legacy PEM way (`openssl rsa -traditional -aes128 | -aes256 | -des3`), passphrase `keepass`.
- `pem_rsa_key.pub`: its public key (`ssh-keygen -y`).
- `ed25519_passphrase_key`: an OpenSSH Ed25519 key with the passphrase `keepass`, and its `.pub`.
