//! Single sign-on through the C ABI: the browser step, setting a new member's master password
//! from secure input, a later SSO login that comes back locked, and cancelling. Needs a test
//! server with SSO (Vaultwarden and the mock identity provider of tests/e2e):
//!   PASSW0RD_E2E_SERVER=http://localhost:18080 cargo test -p passw0rd-ffi --test sso_flow -- --include-ignored
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

mod common;

use common::{TempDir, call, expect_error, free_input, init, typed};
use passw0rd_proto::v1::request::Op;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{
    BitwardenCancelLoginRequest, BitwardenEnvironment, BitwardenLoginContinueRequest,
    BitwardenLoginResult, BitwardenRegion, BitwardenSsoLoginRequest, ErrorCode, SecureInputRef,
    SetPasswordAnswer, UnlockVaultRequest, bitwarden_login_continue_request as answer,
    bitwarden_login_result::Step, unlock_vault_request,
};
use serde_json::json;

const PASSWORD: &str = "correct horse battery staple";

fn oidc() -> String {
    std::env::var("PASSW0RD_E2E_OIDC").unwrap_or_else(|_| "http://localhost:18090".into())
}

fn location(r: &reqwest::Response) -> String {
    assert!(
        r.status().is_redirection(),
        "expected a redirect, got {}",
        r.status()
    );
    r.headers()["location"].to_str().unwrap().to_owned()
}

/// Plays the browser on another thread: the identity server, the mock identity provider (signed
/// in as `email`), and back to the core's loopback listener.
fn browser(url: String, email: String) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let http = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            let r = http.get(&url).send().await.unwrap();
            let cookies: Vec<String> = r
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|c| c.to_str().ok()?.split(';').next().map(str::to_owned))
                .collect();
            let idp = location(&r).replace("http://oidc:8080", &oidc());
            let claims = json!({ "email": email, "email_verified": true });
            let r = http
                .post(&idp)
                .form(&[
                    ("username", email.as_str()),
                    ("claims", &claims.to_string()),
                ])
                .send()
                .await
                .unwrap();
            let r = http
                .get(location(&r))
                .header("cookie", cookies.join("; "))
                .send()
                .await
                .unwrap();
            let page = http.get(location(&r)).send().await.unwrap();
            assert!(page.status().is_success());
        });
    })
}

fn login_result(op: Op) -> BitwardenLoginResult {
    match call(op) {
        R::BitwardenLogin(r) => r,
        other => panic!("expected a login step, got {other:?}"),
    }
}

fn proceed(login_id: &str, a: answer::Answer) -> Op {
    Op::BitwardenLoginContinue(BitwardenLoginContinueRequest {
        login_id: login_id.to_owned(),
        answer: Some(a),
    })
}

/// Starts SSO; `None` if the server has no SSO set up.
fn start(env: &BitwardenEnvironment, email: &str) -> Option<(String, String)> {
    let r = call(Op::BitwardenSsoLogin(BitwardenSsoLoginRequest {
        environment: Some(env.clone()),
        identifier: String::new(),
        email: email.to_owned(),
    }));
    let R::BitwardenLogin(r) = r else {
        eprintln!("single sign-on not available: {r:?}");
        return None;
    };
    let Some(Step::Sso(c)) = r.step else {
        panic!("expected the browser step, got {:?}", r.step);
    };
    Some((r.login_id, c.url))
}

#[test]
#[ignore = "needs a test server: set PASSW0RD_E2E_SERVER"]
fn single_sign_on_over_the_abi() {
    let server = std::env::var("PASSW0RD_E2E_SERVER").expect("PASSW0RD_E2E_SERVER");
    let env = BitwardenEnvironment {
        region: BitwardenRegion::SelfHosted as i32,
        base_url: server,
        ..Default::default()
    };
    let email = format!("{}@example.com", passw0rd_crypto::uuid_v4().unwrap());
    let dir = TempDir::new("sso");
    init(&dir.0.join("data"));

    // A new member: the browser, then a master password from secure input.
    let Some((id, url)) = start(&env, &email) else {
        eprintln!("skipped: the server has no single sign-on set up");
        return;
    };
    let b = browser(url, email.clone());
    let r = login_result(proceed(&id, answer::Answer::WaitForSso(true)));
    b.join().unwrap();
    let Some(Step::SetPassword(c)) = r.step else {
        panic!("expected to set a master password, got {:?}", r.step);
    };
    assert!(c.policy.is_some());
    let set = |text: &str| {
        let pw = typed(text);
        let op = proceed(
            &id,
            answer::Answer::SetPassword(SetPasswordAnswer {
                password: Some(SecureInputRef { id: pw }),
                hint: String::new(),
            }),
        );
        (pw, op)
    };
    let (pw, op) = set("short");
    assert_eq!(expect_error(op), ErrorCode::InvalidArgument);
    free_input(pw);
    let (pw, op) = set(PASSWORD);
    let r = login_result(op);
    free_input(pw);
    let Some(Step::Vault(vault)) = r.step else {
        panic!("expected a finished login, got {:?}", r.step);
    };
    assert!(vault.unlocked);
    assert_eq!(vault.account_email, email);

    // The next SSO login comes back locked; the master password unlocks.
    let (id, url) = start(&env, &email).unwrap();
    let b = browser(url, email.clone());
    let r = login_result(proceed(&id, answer::Answer::WaitForSso(true)));
    b.join().unwrap();
    let Some(Step::Vault(vault)) = r.step else {
        panic!("expected a finished login, got {:?}", r.step);
    };
    assert!(!vault.unlocked);
    let pw = typed(PASSWORD);
    let R::Vault(info) = call(Op::UnlockVault(UnlockVaultRequest {
        vault_id: vault.id.clone(),
        method: Some(unlock_vault_request::Method::Password(SecureInputRef {
            id: pw,
        })),
        ..Default::default()
    })) else {
        panic!("unlock failed")
    };
    free_input(pw);
    assert!(info.unlocked);

    // Cancelling while the browser is open.
    let (id, _) = start(&env, &email).unwrap();
    let waiting = {
        let id = id.clone();
        std::thread::spawn(move || call(proceed(&id, answer::Answer::WaitForSso(true))))
    };
    std::thread::sleep(std::time::Duration::from_millis(500));
    let _ = call(Op::BitwardenCancelLogin(BitwardenCancelLoginRequest {
        login_id: id,
    }));
    match waiting.join().unwrap() {
        R::Error(e) => assert_eq!(e.code, ErrorCode::Cancelled as i32, "{e:?}"),
        other => panic!("expected the wait to end, got {other:?}"),
    }
    assert_eq!(passw0rd_core::p0_shutdown(), 0);
}
