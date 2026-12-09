//! Website icons: downloaded from the icons service only when the shell asks (the user turned
//! icons on), decoded by `passw0rd_tools::icon`, and cached under the app data folder. Cache
//! files are named by a hash of the domain and sealed with DPAPI, so the cache does not list the
//! sites in the user's vaults.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use passw0rd_bitwarden::public;
use passw0rd_crypto::sha256;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{GetIconsRequest, IconList, WebsiteIcon};
use passw0rd_tools::icon;
use passw0rd_vault::local_unlock::DeviceProtector;

use crate::core::State;
use crate::dispatch::Failure;
use crate::vaults::{Dpapi, lock_account};

const DEFAULT_SERVICE: &str = "https://icons.bitwarden.net";
const MAX_DOMAINS: usize = 100;
/// Icons are fetched again after this long; misses too.
const FRESH: Duration = Duration::from_secs(30 * 24 * 60 * 60);

fn block<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Handle::current().block_on(f)
}

fn cache_file(dir: &Path, domain: &str) -> PathBuf {
    let h = sha256(format!("passw0rd-icon:{domain}").as_bytes());
    let name: String = h[..16].iter().map(|b| format!("{b:02x}")).collect();
    dir.join(format!("{name}.bin"))
}

/// Some(Some(bitmap)): cached icon; Some(None): cached miss; None: not cached or stale.
fn cached(dir: &Path, domain: &str) -> Option<Option<Vec<u8>>> {
    let path = cache_file(dir, domain);
    let meta = std::fs::metadata(&path).ok()?;
    let age = SystemTime::now()
        .duration_since(meta.modified().ok()?)
        .unwrap_or_default();
    if age > FRESH {
        return None;
    }
    let sealed = std::fs::read(&path).ok()?;
    let plain = Dpapi.unprotect(&sealed).ok()?;
    if plain.is_empty() {
        return Some(None);
    }
    (plain.len() == icon::SIZE * icon::SIZE * 4).then(|| Some(plain.to_vec()))
}

fn store(dir: &Path, domain: &str, bitmap: Option<&[u8]>) {
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    if let Ok(sealed) = Dpapi.protect(bitmap.unwrap_or_default()) {
        let _ = passw0rd_vault::session::write_atomic(&cache_file(dir, domain), &sealed);
    }
}

fn valid(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.contains('.')
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

pub(crate) fn get(state: &State, r: &GetIconsRequest) -> Result<R, Failure> {
    let (dir, service) = {
        let v = state.vaults();
        let service = v
            .account(&r.vault_id)
            .map(|a| lock_account(&a).environment().icons.to_string())
            .unwrap_or_else(|| DEFAULT_SERVICE.to_owned());
        (v.data_dir.join("icons"), service)
    };
    let mut icons = Vec::new();
    for domain in r.domains.iter().take(MAX_DOMAINS) {
        let domain = domain.trim().to_lowercase();
        if !valid(&domain) {
            continue;
        }
        let bitmap = match cached(&dir, &domain) {
            Some(hit) => hit,
            None if r.cached_only => continue,
            None => {
                let decoded = block(public::icon(&service, &domain))
                    .ok()
                    .flatten()
                    .and_then(|bytes| icon::decode(&bytes));
                store(&dir, &domain, decoded.as_deref());
                decoded
            }
        };
        if let Some(bgra) = bitmap {
            icons.push(WebsiteIcon {
                domain,
                size: icon::SIZE as u32,
                bgra,
            });
        }
    }
    Ok(R::IconList(IconList { icons }))
}

pub(crate) fn clear(state: &State) -> Result<R, Failure> {
    let dir = state.vaults().data_dir.join("icons");
    let _ = std::fs::remove_dir_all(dir);
    Ok(R::Ok(passw0rd_proto::v1::Ok {}))
}
