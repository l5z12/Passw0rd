//! Security settings signed with Windows Hello (system.proto: SignSettingsRequest). The shell
//! keeps its settings in a JSON file that any program running as the user can edit; with this,
//! weakening auto-lock, clipboard clearing or capture protection there takes the user's Hello
//! check, and a file changed without it is noticed at the next start.

use std::collections::HashMap;

use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{
    ErrorCode, SettingsCheck, SettingsSignature, SettingsTrust, SignSettingsRequest,
    VerifySettingsRequest,
};
use passw0rd_win::hello;

use crate::core::{SecureDesktopFlags, SecureDesktopPolicy, State};
use crate::dispatch::{Failure, fail};

const PREFIX: &[u8] = b"passw0rd-settings-v1\0";

/// Extracts the global and per-vault secure-desktop policy from the canonical `ProtectedText`
/// bytes signed/verified by Windows Hello. Defaults match `AppSettings`
/// (`SecureDesktopPassword=False`, `SecureDesktopUnlock=True`, `SecureDesktopVerify=True`,
/// `SecureDesktopRecoveryKey=False`).
pub(crate) fn parse_secure_desktop_policy(data: &[u8]) -> SecureDesktopPolicy {
    let Ok(text) = std::str::from_utf8(data) else {
        return SecureDesktopPolicy::default();
    };
    let mut master = false;
    let mut unlock = true;
    let mut verify = true;
    let mut recovery = false;
    let mut vaults = HashMap::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k == "VaultSecureDesktop" {
            if let Some((bits, key)) = v.split_once(':')
                && bits.len() == 4
                && !key.is_empty()
            {
                let b = bits.as_bytes();
                let enabled = b[0] == b'1';
                let flags = SecureDesktopFlags {
                    unlock: enabled && b[1] == b'1',
                    verify: enabled && b[2] == b'1',
                    recovery_key: enabled && b[3] == b'1',
                };
                vaults.insert(key.to_uppercase(), flags);
            }
            continue;
        }
        let on = v.eq_ignore_ascii_case("true");
        match k {
            "SecureDesktopPassword" => master = on,
            "SecureDesktopUnlock" => unlock = on,
            "SecureDesktopVerify" => verify = on,
            "SecureDesktopRecoveryKey" => recovery = on,
            _ => {}
        }
    }
    SecureDesktopPolicy {
        global: SecureDesktopFlags {
            unlock: master && unlock,
            verify: master && verify,
            recovery_key: master && recovery,
        },
        vaults,
    }
}

/// What the Hello key signs: a fixed prefix, so a settings signature is never valid for anything
/// else signed with Hello keys (and the other way round).
fn message(data: &[u8]) -> Vec<u8> {
    [PREFIX, data].concat()
}

/// Whether settings can be signed: Some(true) with Hello set up, Some(false) without it, None if
/// Windows can't tell (then nothing counts as signed).
fn hello_set_up(state: &State) -> Option<bool> {
    if !state.uses_hello() {
        return Some(false);
    }
    hello::is_supported().ok()
}

pub(crate) fn sign(state: &State, r: &SignSettingsRequest) -> Result<R, Failure> {
    if hello_set_up(state) != Some(true) {
        return Err(fail(
            ErrorCode::Unsupported,
            "Windows Hello isn't set up, so the settings can't be signed",
        ));
    }
    let message = message(&r.data);
    let signature = {
        let _one_at_a_time = crate::core::hello_prompt();
        hello::sign_with(hello::SETTINGS_CREDENTIAL_NAME, &message)?
    };
    // The key may have been created just now; check the signature before the shell keeps it.
    let key = hello::public_key(hello::SETTINGS_CREDENTIAL_NAME)?.ok_or_else(|| {
        fail(
            ErrorCode::Internal,
            "Windows Hello's key for settings is missing",
        )
    })?;
    if !passw0rd_crypto::rsa::verify_pkcs1_sha256(&key, &message, &signature) {
        return Err(fail(
            ErrorCode::AuthenticationFailed,
            "Windows Hello's signature didn't verify",
        ));
    }
    state.set_secure_desktop_policy(parse_secure_desktop_policy(&r.data));
    Ok(R::SettingsSignature(SettingsSignature {
        signature: signature.to_vec(),
    }))
}

/// Checks without any prompt (the public key is read from Windows).
pub(crate) fn verify(state: &State, r: &VerifySettingsRequest) -> R {
    let trust = match hello_set_up(state) {
        Some(false) => SettingsTrust::NoHello,
        None => SettingsTrust::Invalid,
        Some(true) => match hello::public_key(hello::SETTINGS_CREDENTIAL_NAME) {
            Ok(Some(key))
                if passw0rd_crypto::rsa::verify_pkcs1_sha256(
                    &key,
                    &message(&r.data),
                    &r.signature,
                ) =>
            {
                SettingsTrust::Signed
            }
            _ => SettingsTrust::Invalid,
        },
    };
    if matches!(trust, SettingsTrust::Signed | SettingsTrust::NoHello) {
        state.set_secure_desktop_policy(parse_secure_desktop_policy(&r.data));
    }
    R::SettingsCheck(SettingsCheck {
        trust: trust as i32,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn test_runs_take_settings_as_they_are() {
        let dir = std::env::temp_dir().join(format!("p0-settings-{}", std::process::id()));
        let state = State::for_tests(&dir);
        let R::SettingsCheck(check) = verify(
            &state,
            &VerifySettingsRequest {
                data: b"AutoLockMinutes=0\n".to_vec(),
                signature: Vec::new(),
            },
        ) else {
            panic!()
        };
        assert_eq!(check.trust, SettingsTrust::NoHello as i32);
        assert!(
            sign(
                &state,
                &SignSettingsRequest {
                    data: b"x".to_vec()
                }
            )
            .is_err()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn signed_text_is_prefixed() {
        assert_eq!(message(b"a=1\n"), b"passw0rd-settings-v1\0a=1\n");
    }

    #[test]
    fn parses_secure_desktop_sub_settings() {
        let off = parse_secure_desktop_policy(b"SecureDesktopPassword=False\n");
        assert_eq!(off.for_vault(None), SecureDesktopFlags::default());

        let on = parse_secure_desktop_policy(b"SecureDesktopPassword=True\n");
        assert_eq!(
            on.for_vault(None),
            SecureDesktopFlags {
                unlock: true,
                verify: true,
                recovery_key: false,
            }
        );

        let custom = parse_secure_desktop_policy(
            b"SecureDesktopPassword=True\nSecureDesktopUnlock=False\nSecureDesktopRecoveryKey=True\n\
              VaultSecureDesktop=0110:C:\\VAULTS\\DEV.PW0VAULT\n\
              VaultSecureDesktop=1101:BITWARDEN:USER-1\n",
        );
        assert_eq!(
            custom.for_vault(Some("C:\\vaults\\other.pw0vault")),
            SecureDesktopFlags {
                unlock: false,
                verify: true,
                recovery_key: true,
            }
        );
        assert_eq!(
            custom.for_vault(Some("c:\\vaults\\dev.pw0vault")),
            SecureDesktopFlags::default()
        );
        assert_eq!(
            custom.for_vault(Some("bitwarden:user-1")),
            SecureDesktopFlags {
                unlock: true,
                verify: false,
                recovery_key: true,
            }
        );
    }
}
