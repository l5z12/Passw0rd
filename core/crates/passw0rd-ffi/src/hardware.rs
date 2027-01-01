//! Hardware keys for unlocking: YubiKey HMAC-SHA1 challenge-response and FIDO2 security keys
//! (the PRF / hmac-secret extension through webauthn.dll).
//!
//! A key is asked a 32-byte challenge chosen when it was added; its answer (20 bytes from a
//! YubiKey, 32 from PRF) is what the vault's key-encryption key is derived from. FIDO2 keys get
//! a non-discoverable credential for the relying party `passw0rd.local`, created with PRF and
//! always used with user verification (the PRF output differs with and without it).

use passw0rd_crypto::{Zeroizing, b64, random_array};
use passw0rd_proto::v1::{HardwareKeyRef, HardwareKind};
use passw0rd_vault::local_unlock::{HARDWARE_FIDO2, HARDWARE_YUBIKEY, HardwareChallenge};
use passw0rd_vault::{Result, VaultError};
use passw0rd_win::webauthn::{
    self, Attachment, COSE_ES256, COSE_RS256, Credential, GetAssertion, MakeCredential,
    UserVerification,
};

/// The relying party of Passw0rd's own security-key credentials.
pub(crate) const RP_ID: &str = "passw0rd.local";
const TIMEOUT_MS: u32 = 120_000;

fn failed(e: impl std::fmt::Display) -> VaultError {
    VaultError::Invalid(e.to_string())
}

fn client_data(kind: &str) -> Result<Vec<u8>> {
    let challenge = b64::encode_url_unpadded(&random_array::<32>()?);
    Ok(format!(
        r#"{{"type":"{kind}","challenge":"{challenge}","origin":"https://{RP_ID}","crossOrigin":false}}"#
    )
    .into_bytes())
}

/// The key's answer to a stored challenge.
pub(crate) fn respond(ch: &HardwareChallenge, hwnd: u64) -> Result<Zeroizing<Vec<u8>>> {
    match ch.kind {
        HARDWARE_YUBIKEY => {
            if ch.challenge.len() != 32 || !(1..=2).contains(&ch.yubikey_slot) {
                return Err(VaultError::Corrupt("hardware key record"));
            }
            passw0rd_win::yubikey::hmac_sha1(ch.yubikey_serial, ch.yubikey_slot, &ch.challenge)
                .map(|r| Zeroizing::new(r.to_vec()))
                .map_err(failed)
        }
        HARDWARE_FIDO2 => {
            if ch.credential_id.is_empty() {
                return Err(VaultError::Corrupt("hardware key record"));
            }
            let input: [u8; 32] = ch
                .challenge
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::Corrupt("hardware key record"))?;
            let data = client_data("webauthn.get")?;
            let allow = [Credential {
                id: &ch.credential_id,
                transports: 0,
            }];
            let a = webauthn::get_assertion(
                isize::try_from(hwnd).unwrap_or(0),
                &GetAssertion {
                    rp_id: if ch.rp_id.is_empty() {
                        RP_ID
                    } else {
                        &ch.rp_id
                    },
                    client_data_json: &data,
                    allow_credentials: &allow,
                    app_id: None,
                    user_verification: UserVerification::Required,
                    timeout_ms: TIMEOUT_MS,
                    prf: Some(&input),
                },
            )
            .map_err(failed)?;
            a.prf
                .filter(|p| p.len() == webauthn::PRF_OUTPUT_LEN)
                .ok_or_else(|| {
                    VaultError::Invalid(
                        "this security key did not return a PRF result (it needs the hmac-secret extension)"
                            .into(),
                    )
                })
        }
        _ => Err(VaultError::Corrupt("hardware key record")),
    }
}

/// Sets a key up: a fresh challenge (and, for FIDO2, a new credential), and the key's answer.
pub(crate) fn enroll(
    key: &HardwareKeyRef,
    hwnd: u64,
) -> Result<(HardwareChallenge, Zeroizing<Vec<u8>>)> {
    let challenge = random_array::<32>()?.to_vec();
    let ch = match HardwareKind::try_from(key.kind).unwrap_or(HardwareKind::Yubikey) {
        HardwareKind::Yubikey => {
            if !(1..=2).contains(&key.slot) {
                return Err(VaultError::Invalid("choose YubiKey slot 1 or 2".into()));
            }
            // Remember the serial so a second connected key is told apart later.
            let serial = if key.serial != 0 {
                key.serial
            } else {
                passw0rd_win::yubikey::list()
                    .ok()
                    .filter(|l| l.len() == 1)
                    .and_then(|l| l.first().map(|k| k.serial))
                    .unwrap_or(0)
            };
            HardwareChallenge {
                kind: HARDWARE_YUBIKEY,
                challenge,
                yubikey_serial: serial,
                yubikey_slot: key.slot,
                ..HardwareChallenge::default()
            }
        }
        HardwareKind::Fido2 => {
            let data = client_data("webauthn.create")?;
            let user_id = random_array::<16>()?;
            let att = webauthn::make_credential(
                isize::try_from(hwnd).unwrap_or(0),
                &MakeCredential {
                    rp_id: RP_ID,
                    rp_name: "Passw0rd",
                    user_id: &user_id,
                    user_name: "Passw0rd vault key",
                    user_display_name: "Passw0rd vault key",
                    client_data_json: &data,
                    algorithms: &[COSE_ES256, COSE_RS256],
                    exclude_credentials: &[],
                    attachment: Attachment::Any,
                    resident_key: false,
                    user_verification: UserVerification::Required,
                    timeout_ms: TIMEOUT_MS,
                    prf: true,
                },
            )
            .map_err(failed)?;
            HardwareChallenge {
                kind: HARDWARE_FIDO2,
                challenge,
                credential_id: att.credential_id,
                rp_id: RP_ID.into(),
                ..HardwareChallenge::default()
            }
        }
    };
    let response = respond(&ch, hwnd)?;
    Ok((ch, response))
}

/// The proto kind of a stored challenge.
pub(crate) fn kind_of(ch: &HardwareChallenge) -> HardwareKind {
    if ch.kind == HARDWARE_FIDO2 {
        HardwareKind::Fido2
    } else {
        HardwareKind::Yubikey
    }
}
