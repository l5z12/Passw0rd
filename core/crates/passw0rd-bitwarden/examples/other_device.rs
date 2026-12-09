//! Test helper: "another device" for the login-with-device UI tests, on a local test server.
//!
//!   cargo run -p passw0rd-bitwarden --example other_device -- approve <server> <email> <password> <phrase>
//!     logs in, waits (up to 60 s) for a login request with that fingerprint phrase, approves it.
//!   cargo run -p passw0rd-bitwarden --example other_device -- request <server> <email> <password>
//!     logs in once (so the server knows the device), asks to log in with device, prints
//!     `fingerprint: <phrase>`, and waits (up to 90 s) for the answer; exits 0 when approved.
//!
//! Used by the UI tests. Only localhost servers are accepted: never point it at a real server.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use passw0rd_bitwarden::account::{self, Account};
use passw0rd_bitwarden::api::DeviceInfo;
use passw0rd_bitwarden::env::Environment;
use passw0rd_bitwarden::login::{PendingLogin, Step};
use passw0rd_bitwarden::store::Store;
use passw0rd_bitwarden::{BwError, Result};
use passw0rd_crypto::Zeroizing;
use passw0rd_vault::local_unlock::DeviceProtector;

struct Plain;

impl DeviceProtector for Plain {
    fn protect(&self, data: &[u8]) -> passw0rd_vault::Result<Vec<u8>> {
        Ok(data.to_vec())
    }
    fn unprotect(&self, data: &[u8]) -> passw0rd_vault::Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(data.to_vec()))
    }
}

fn local_env(server: &str) -> Result<Environment> {
    let url = url::Url::parse(server).map_err(|_| BwError::Invalid("bad server URL".into()))?;
    if !matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")) {
        return Err(BwError::Invalid(
            "this helper only talks to local test servers".into(),
        ));
    }
    Environment::self_hosted(server)
}

async fn login(
    env: &Environment,
    store: &Arc<Store>,
    device: &DeviceInfo,
    email: &str,
    password: &str,
) -> Result<Account> {
    let (_, step) = PendingLogin::begin(
        env.clone(),
        device.clone(),
        Arc::clone(store),
        email,
        password.as_bytes(),
    )
    .await?;
    match step {
        Step::Done(a) => Ok(*a),
        other => Err(BwError::Server(format!("the helper login needs {other:?}"))),
    }
}

async fn approve(env: &Environment, store: &Arc<Store>, args: &[String]) -> Result<()> {
    let [email, password, phrase] = args else {
        return Err(BwError::Invalid(
            "approve <email> <password> <phrase>".into(),
        ));
    };
    let device = DeviceInfo::new(passw0rd_crypto::uuid_v4()?);
    let h = Mutex::new(login(env, store, &device, email, password).await?);
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(60) {
        let requests = account::login_requests(&h).await?;
        if let Some(r) = requests.iter().find(|r| r.fingerprint.join("-") == *phrase) {
            account::answer_login_request(&h, &r.id, true).await?;
            println!("approved");
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Err(BwError::Invalid(
        "no request with that phrase arrived".into(),
    ))
}

async fn request(env: &Environment, store: &Arc<Store>, args: &[String]) -> Result<()> {
    let [email, password] = args else {
        return Err(BwError::Invalid("request <email> <password>".into()));
    };
    let device = DeviceInfo::new(passw0rd_crypto::uuid_v4()?);
    login(env, store, &device, email, password)
        .await?
        .forget()?;
    let (mut pending, step) =
        PendingLogin::begin_with_device(env.clone(), device, Arc::clone(store), email).await?;
    let Step::Approval(phrase) = step else {
        return Err(BwError::Protocol("expected to wait for approval".into()));
    };
    println!("fingerprint: {}", phrase.join("-"));
    let started = Instant::now();
    let step = tokio::time::timeout(
        Duration::from_secs(90),
        pending.wait_for_approval(|| started.elapsed() > Duration::from_secs(90)),
    )
    .await
    .map_err(|_| BwError::Invalid("not answered in time".into()))??;
    match step {
        Step::Done(_) => {
            println!("approved");
            Ok(())
        }
        other => Err(BwError::Server(format!("after approval: {other:?}"))),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(command), Some(server)) = (args.first(), args.get(1)) else {
        eprintln!("usage: other_device approve|request <server-url> ...");
        return ExitCode::from(2);
    };
    let Ok(rt) = tokio::runtime::Runtime::new() else {
        return ExitCode::FAILURE;
    };
    let dir = std::env::temp_dir().join(format!(
        "p0-other-device-{}",
        passw0rd_crypto::uuid_v4().unwrap_or_default()
    ));
    let store = Arc::new(Store::new(dir.clone(), Arc::new(Plain)));
    let result = rt.block_on(async {
        let env = local_env(server)?;
        match command.as_str() {
            "approve" => approve(&env, &store, &args[2..]).await,
            "request" => request(&env, &store, &args[2..]).await,
            _ => Err(BwError::Invalid("approve or request".into())),
        }
    });
    let _ = std::fs::remove_dir_all(dir);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("other device: {e}");
            ExitCode::FAILURE
        }
    }
}
