//! Request handlers for Bitwarden Send: the account's own Sends, and links shared by others.
//!
//! A Send link carries its key, so links never pass through the shell: the core copies them to
//! the clipboard itself, and an opened link stays in the core (a receipt) until its file is saved.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use passw0rd_bitwarden::account::{self as ops, SendFile};
use passw0rd_bitwarden::send::{self, Opened};
use passw0rd_bitwarden::{BwError, Result as BwResult};
use passw0rd_crypto::Zeroizing;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{
    CopySendLinkRequest, ErrorCode, OpenSendLinkRequest, ReceivedSend, SaveReceivedSendFileRequest,
    SaveSendRequest, SendList, SendSaved, SendType,
};

use crate::core::State;
use crate::dispatch::{Failure, copy, fail, invalid};
use crate::secure_input;
use crate::vaults::{SharedAccount, lock_account};

/// Opened links are forgotten after this long.
pub(crate) const RECEIPT_TIMEOUT: Duration = Duration::from_secs(15 * 60);

pub(crate) struct Receipt {
    opened: Instant,
    receipt: Arc<send::Receipt>,
}

impl Receipt {
    pub(crate) fn expired(&self) -> bool {
        self.opened.elapsed() > RECEIPT_TIMEOUT
    }
}

fn block<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Handle::current().block_on(f)
}

pub(crate) fn list(account: &SharedAccount) -> Result<R, Failure> {
    let a = lock_account(account);
    Ok(R::SendList(SendList {
        sends: a.sends()?,
        policy: Some(a.send_policy()),
    }))
}

pub(crate) fn get(account: &SharedAccount, send_id: &str) -> Result<R, Failure> {
    Ok(R::SendDetail(lock_account(account).send_detail(send_id)?))
}

fn read_file(path: &str) -> BwResult<SendFile> {
    let path = PathBuf::from(path);
    let size = std::fs::metadata(&path)?.len();
    if size > send::MAX_FILE_SIZE {
        return Err(BwError::Invalid("a file Send is limited to 500 MB".into()));
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(SendFile {
        name,
        data: Zeroizing::new(std::fs::read(&path)?),
    })
}

pub(crate) fn save(account: &SharedAccount, r: SaveSendRequest) -> Result<R, Failure> {
    let draft = r.send.ok_or_else(|| invalid("missing Send"))?;
    let password = match &draft.password {
        Some(p) => Some(Zeroizing::new(
            secure_input::text(Some(p))
                .map_err(invalid)?
                .as_bytes()
                .to_vec(),
        )),
        None => None,
    };
    let is_new_file = draft.id.is_empty() && SendType::try_from(draft.r#type) == Ok(SendType::File);
    let file = if is_new_file {
        if draft.file_path.is_empty() {
            return Err(invalid("choose the file to send"));
        }
        Some(read_file(&draft.file_path)?)
    } else {
        None
    };
    let summary = block(ops::save_send(account.as_ref(), draft, password, file))?;
    Ok(R::SendSaved(SendSaved {
        send: Some(summary),
    }))
}

pub(crate) fn delete(account: &SharedAccount, send_id: &str) -> Result<(), Failure> {
    Ok(block(ops::delete_send(account.as_ref(), send_id))?)
}

pub(crate) fn remove_password(account: &SharedAccount, send_id: &str) -> Result<R, Failure> {
    let summary = block(ops::remove_send_password(account.as_ref(), send_id))?;
    Ok(R::SendSaved(SendSaved {
        send: Some(summary),
    }))
}

pub(crate) fn copy_link(account: &SharedAccount, r: &CopySendLinkRequest) -> Result<(), Failure> {
    let link = lock_account(account).send_link(&r.send_id)?;
    copy(&link, r.hwnd, true, r.clear_after_seconds)
}

pub(crate) fn open_link(state: &Arc<State>, r: &OpenSendLinkRequest) -> Result<R, Failure> {
    let link = send::parse_link(&r.link)?;
    let password = match &r.password {
        Some(p) => Some(secure_input::text(Some(p)).map_err(invalid)?),
        None => None,
    };
    let opened = block(send::open(link, password.as_ref().map(|p| p.as_bytes())))?;
    let (mut content, receipt) = match opened {
        Opened::PasswordRequired { wrong } => {
            return Ok(R::ReceivedSend(ReceivedSend {
                password_required: true,
                wrong_password: wrong,
                ..ReceivedSend::default()
            }));
        }
        Opened::Send { content, receipt } => (*content, receipt),
    };
    if receipt.file_id.is_some() {
        let id = passw0rd_crypto::uuid_v4().map_err(BwError::from)?;
        let mut v = state.vaults();
        v.receipts.retain(|_, r| !r.expired());
        v.receipts.insert(
            id.clone(),
            Receipt {
                opened: Instant::now(),
                receipt: Arc::from(receipt),
            },
        );
        content.receipt_id = id;
    }
    Ok(R::ReceivedSend(content))
}

pub(crate) fn save_received_file(
    state: &Arc<State>,
    r: &SaveReceivedSendFileRequest,
) -> Result<(), Failure> {
    let receipt = {
        let mut v = state.vaults();
        v.receipts.retain(|_, r| !r.expired());
        v.receipts
            .get(&r.receipt_id)
            .map(|r| Arc::clone(&r.receipt))
            .ok_or_else(|| {
                fail(
                    ErrorCode::NotFound,
                    "the Send is no longer open; open the link again",
                )
            })?
    };
    let data = block(send::download(&receipt))?;
    std::fs::write(PathBuf::from(&r.path), &*data).map_err(BwError::from)?;
    Ok(())
}
