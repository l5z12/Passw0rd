//! Approving login requests from the account's other devices (see [`crate::auth_request`]).
//!
//! The public keys of the requests last shown are kept with the unlocked account, so an
//! approval encrypts the user key to the key whose fingerprint phrase the user compared, even if
//! the server answers differently later.

use super::{Account, Handle};
use crate::auth_request::{self, Incoming};
use crate::{BwError, Result};

impl Account {
    fn remember_shown_requests(&mut self, requests: &[Incoming]) -> Result<()> {
        let u = self.unlocked_mut()?;
        u.login_requests = requests.iter().map(|r| (r.id.clone(), r.clone())).collect();
        Ok(())
    }
}

/// A request that [`login_requests`] returned and that is not answered yet, as it was shown, with
/// the account's email (for a confirmation prompt).
pub fn shown_login_request<H: Handle>(h: &H, id: &str) -> Result<(String, Incoming)> {
    h.with(|a| {
        let request = a.unlocked()?.login_requests.get(id).cloned();
        let request = request.ok_or_else(no_longer_shown)?;
        Ok((a.email().to_owned(), request))
    })
}

fn no_longer_shown() -> BwError {
    BwError::Invalid("that login request is no longer shown; check again".into())
}

/// The account's pending login requests, newest first (requires the account to be unlocked).
pub async fn login_requests<H: Handle>(h: &H) -> Result<Vec<Incoming>> {
    let requests = pending_login_requests(h).await?;
    h.with(|a| a.remember_shown_requests(&requests))?;
    Ok(requests)
}

/// Like [`login_requests`], but the requests already shown are kept as they were shown: for
/// checking whether one is still pending while the user looks at it.
pub async fn pending_login_requests<H: Handle>(h: &H) -> Result<Vec<Incoming>> {
    let (api, email) = h.with(|a| {
        a.unlocked()?;
        Ok((a.api(), a.email().to_owned()))
    })?;
    auth_request::pending(&api, &email).await
}

/// Approves (sends the user key, encrypted to the request's key) or denies a request that
/// [`login_requests`] returned.
pub async fn answer_login_request<H: Handle>(h: &H, id: &str, approve: bool) -> Result<()> {
    let (api, body) = h.with(|a| {
        let u = a.unlocked()?;
        let request = u.login_requests.get(id).ok_or_else(no_longer_shown)?;
        let body = auth_request::answer_body(
            &u.keys.user_key,
            &request.public_key,
            &a.api.device.identifier,
            approve,
        )?;
        Ok((a.api(), body))
    })?;
    auth_request::respond(&api, id, &body).await?;
    h.with(|a| {
        if let Ok(u) = a.unlocked_mut() {
            u.login_requests.remove(id);
        }
        Ok(())
    })
}
