//! A Bitwarden account through the C ABI, as the shell drives it. Needs a test server:
//!   PASSW0RD_E2E_SERVER=http://localhost:18080 cargo test -p passw0rd-ffi --test bitwarden_flow -- --include-ignored
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use common::{TempDir, call, expect_error, free_input, init, typed};
use passw0rd_core::p0_shutdown;
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::request::Op;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{
    AnswerLoginRequestRequest, BitwardenAccountRequest, BitwardenCancelLoginRequest,
    BitwardenDeviceLoginRequest, BitwardenEnvironment, BitwardenLoginContinueRequest,
    BitwardenLoginRequest, BitwardenLogoutRequest, BitwardenRegion, ConvertVaultRequest,
    CreateLocalVaultRequest, DeleteSendRequest, ErrorCode, ExportFormat, ExportRequest,
    GetItemRequest, GetSendRequest, Item, ListItemsRequest, ListLoginRequestsRequest,
    ListSendsRequest, ListVaultsRequest, LockVaultRequest, Login, OpenSendLinkRequest,
    RemoveSendPasswordRequest, SaveItemRequest, SaveSendRequest, SecureInputRef, SendDraft,
    SendType, SetPinRequest, SyncVaultRequest, TransferItemsRequest, UnlockVaultRequest,
    VaultFormat, VaultKind, bitwarden_login_continue_request, bitwarden_login_result,
    unlock_vault_request,
};

/// Runs a request on another thread and fails the test if it doesn't answer in time, so a
/// deadlocked core fails instead of hanging the run.
fn within(seconds: u64, what: &str, op: Op) -> R {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(call(op));
    });
    match rx.recv_timeout(std::time::Duration::from_secs(seconds)) {
        Ok(result) => result,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("{what} didn't answer in {seconds} s (a deadlocked core?)")
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!("{what} failed"),
    }
}

const PASSWORD: &str = "correct horse battery staple";

fn input(id: u64) -> Option<SecureInputRef> {
    Some(SecureInputRef { id })
}

fn list_count(vault_id: &str) -> usize {
    let R::ItemList(list) = call(Op::ListItems(ListItemsRequest {
        vault_id: vault_id.into(),
        ..Default::default()
    })) else {
        panic!("list failed")
    };
    list.items.len()
}

fn unlock_with_password(vault_id: &str) {
    let pw = typed(PASSWORD);
    let R::Vault(v) = call(Op::UnlockVault(UnlockVaultRequest {
        vault_id: vault_id.into(),
        method: Some(unlock_vault_request::Method::Password(SecureInputRef {
            id: pw,
        })),
        hwnd: 0,
        ..Default::default()
    })) else {
        panic!("unlock failed")
    };
    free_input(pw);
    assert!(v.unlocked);
}

#[test]
#[ignore = "needs a test server: set PASSW0RD_E2E_SERVER"]
fn bitwarden_account_over_the_abi() {
    let server = std::env::var("PASSW0RD_E2E_SERVER").expect("PASSW0RD_E2E_SERVER");
    let email = format!("{}@example.com", passw0rd_crypto::uuid_v4().unwrap());
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let env = passw0rd_bitwarden::env::Environment::self_hosted(&server).unwrap();
        let api = passw0rd_bitwarden::api::Api::new(
            env,
            passw0rd_bitwarden::api::DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap()),
        )
        .unwrap();
        passw0rd_bitwarden::auth::register(
            &api,
            &email,
            PASSWORD.as_bytes(),
            passw0rd_crypto::bitwarden::Kdf::Pbkdf2 {
                iterations: 600_000,
            },
        )
        .await
        .unwrap();
    });

    let dir = TempDir::new("bw");
    let data = dir.0.join("data");
    init(&data);
    let environment = Some(BitwardenEnvironment {
        region: BitwardenRegion::SelfHosted as i32,
        base_url: server.clone(),
        ..Default::default()
    });

    // A wrong password is refused with the server's message.
    let wrong = typed("not the password");
    let code = expect_error(Op::BitwardenLogin(BitwardenLoginRequest {
        environment: environment.clone(),
        email: email.clone(),
        password: input(wrong),
        label: String::new(),
    }));
    free_input(wrong);
    assert_eq!(code, ErrorCode::Server);

    // Log in.
    let pw = typed(PASSWORD);
    let R::BitwardenLogin(result) = call(Op::BitwardenLogin(BitwardenLoginRequest {
        environment,
        email: email.clone(),
        password: input(pw),
        label: String::new(),
    })) else {
        panic!("login failed")
    };
    free_input(pw);
    let Some(bitwarden_login_result::Step::Vault(vault)) = result.step else {
        panic!("expected a finished login, got {:?}", result.step)
    };
    assert_eq!(vault.kind, VaultKind::Bitwarden as i32);
    assert!(vault.unlocked);
    assert_eq!(vault.account_email, email);
    let id = vault.id.clone();

    // Items.
    let R::ItemSaved(saved) = call(Op::SaveItem(SaveItemRequest {
        vault_id: id.clone(),
        item: Some(Item {
            name: "Server item".into(),
            data: Some(Data::Login(Login {
                username: "u".into(),
                password: "server-secret".into(),
                ..Login::default()
            })),
            ..Item::default()
        }),
        keep_blank_secrets: false,
    })) else {
        panic!("save failed")
    };
    let item_id = saved.item.unwrap().id;
    assert_eq!(list_count(&id), 1);
    let R::ItemDetail(detail) = call(Op::GetItem(GetItemRequest {
        vault_id: id.clone(),
        item_id: item_id.clone(),
        include_secrets: true,
    })) else {
        panic!()
    };
    let Some(Data::Login(l)) = detail.item.unwrap().data else {
        panic!()
    };
    assert_eq!(l.password, "server-secret");
    assert!(detail.permissions.unwrap().edit);

    // Sync on demand.
    assert!(matches!(
        call(Op::SyncVault(SyncVaultRequest {
            vault_id: id.clone()
        })),
        R::Vault(_)
    ));

    // Copy an item to another vault, and export it. Both once deadlocked the core for accounts:
    // the registry lock taken in an `if let` scrutinee was taken again inside its body.
    let pw = typed("a long enough password");
    let R::CreatedVault(created) = call(Op::CreateLocalVault(CreateLocalVaultRequest {
        path: dir.0.join("copy.pw0vault").display().to_string(),
        name: "Copy".into(),
        password: input(pw),
        format: VaultFormat::Pw0vault as i32,
        ..Default::default()
    })) else {
        panic!("create failed")
    };
    free_input(pw);
    let local = created.vault.unwrap().id;
    let R::TransferResult(t) = within(
        30,
        "copy to another vault",
        Op::TransferItems(TransferItemsRequest {
            source_vault_id: id.clone(),
            item_ids: vec![item_id.clone()],
            target_vault_id: local.clone(),
            r#move: false,
            ..Default::default()
        }),
    ) else {
        panic!("copy failed")
    };
    assert_eq!(t.items, 1, "{:?}", t.warnings);
    assert_eq!(list_count(&local), 1);
    let export = dir.0.join("one-item.json");
    let R::ExportResult(e) = within(
        30,
        "export",
        Op::Export(ExportRequest {
            vault_id: id.clone(),
            item_ids: vec![item_id.clone()],
            path: export.display().to_string(),
            format: ExportFormat::BitwardenJson as i32,
            ..Default::default()
        }),
    ) else {
        panic!("export failed")
    };
    assert_eq!(e.items, 1);
    assert!(
        std::fs::read_to_string(&export)
            .unwrap()
            .contains("server-secret")
    );

    // Convert the Bitwarden personal vault into a local .pw0vault file.
    let conv_pw = typed("converted local password");
    let R::ConvertVault(converted) = within(
        30,
        "convert Bitwarden to .pw0vault",
        Op::ConvertVault(ConvertVaultRequest {
            source_vault_id: id.clone(),
            path: dir.0.join("bw-converted.pw0vault").display().to_string(),
            name: "From Bitwarden".into(),
            format: VaultFormat::Pw0vault as i32,
            password: input(conv_pw),
            ..Default::default()
        }),
    ) else {
        panic!("convert failed")
    };
    free_input(conv_pw);
    assert_eq!(converted.items, 1, "{:?}", converted.warnings);
    assert_eq!(converted.recovery_key.len(), 64);
    let converted_id = converted.vault.unwrap().id;
    assert_eq!(list_count(&converted_id), 1);
    let R::ItemList(converted_list) = call(Op::ListItems(ListItemsRequest {
        vault_id: converted_id.clone(),
        ..Default::default()
    })) else {
        panic!("list converted items failed")
    };
    assert_eq!(converted_list.items[0].name, "Server item");
    let R::ItemDetail(converted_detail) = call(Op::GetItem(GetItemRequest {
        vault_id: converted_id,
        item_id: converted_list.items[0].id.clone(),
        include_secrets: true,
    })) else {
        panic!("get converted item failed")
    };
    let converted_item = converted_detail.item.unwrap();
    assert_eq!(converted_item.name, "Server item");
    let Some(Data::Login(converted_login)) = converted_item.data else {
        panic!("expected converted login")
    };
    assert_eq!(converted_login.username, "u");
    assert_eq!(converted_login.password, "server-secret");

    // Send: create (the password typed into secure input), read back, remove the password, delete.
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let send_password = typed("open sesame");
    let R::SendSaved(saved) = call(Op::SaveSend(SaveSendRequest {
        vault_id: id.clone(),
        send: Some(SendDraft {
            r#type: SendType::Text as i32,
            name: "Wi-Fi".into(),
            text: "hunter2".into(),
            deletion_date: now + 86_400_000,
            password: input(send_password),
            ..SendDraft::default()
        }),
    })) else {
        panic!("save Send")
    };
    free_input(send_password);
    let send = saved.send.unwrap();
    assert!(send.has_password);
    let R::SendList(sends) = call(Op::ListSends(ListSendsRequest {
        vault_id: id.clone(),
    })) else {
        panic!()
    };
    assert_eq!(sends.sends.len(), 1);
    assert!(!sends.policy.unwrap().disabled);
    let R::SendDetail(detail) = call(Op::GetSend(GetSendRequest {
        vault_id: id.clone(),
        send_id: send.id.clone(),
    })) else {
        panic!()
    };
    assert_eq!(detail.text, "hunter2");
    let R::SendSaved(saved) = call(Op::RemoveSendPassword(RemoveSendPasswordRequest {
        vault_id: id.clone(),
        send_id: send.id.clone(),
    })) else {
        panic!()
    };
    assert!(!saved.send.unwrap().has_password);
    call(Op::DeleteSend(DeleteSendRequest {
        vault_id: id.clone(),
        send_id: send.id.clone(),
    }));
    let R::SendList(sends) = call(Op::ListSends(ListSendsRequest {
        vault_id: id.clone(),
    })) else {
        panic!()
    };
    assert!(sends.sends.is_empty());
    assert_eq!(
        expect_error(Op::OpenSendLink(OpenSendLinkRequest {
            link: "https://example.org/no-send-here".into(),
            password: None,
        })),
        ErrorCode::InvalidArgument
    );

    // Lock, unlock (password), lock, unlock (PIN).
    call(Op::LockVault(LockVaultRequest {
        vault_id: id.clone(),
    }));
    assert_eq!(
        expect_error(Op::ListItems(ListItemsRequest {
            vault_id: id.clone(),
            ..Default::default()
        })),
        ErrorCode::Locked
    );
    unlock_with_password(&id);
    assert_eq!(list_count(&id), 1);
    let pin = typed("4826");
    assert!(matches!(
        call(Op::SetPin(SetPinRequest {
            vault_id: id.clone(),
            pin: input(pin),
            persist: true,
        })),
        R::Vault(v) if v.pin_enabled
    ));
    call(Op::LockVault(LockVaultRequest {
        vault_id: id.clone(),
    }));
    let R::Vault(v) = call(Op::UnlockVault(UnlockVaultRequest {
        vault_id: id.clone(),
        method: Some(unlock_vault_request::Method::Pin(SecureInputRef {
            id: pin,
        })),
        hwnd: 0,
        ..Default::default()
    })) else {
        panic!("PIN unlock failed")
    };
    free_input(pin);
    assert!(v.unlocked);
    assert_eq!(list_count(&id), 1);

    // Account details.
    let R::BitwardenAccount(details) = call(Op::BitwardenAccount(BitwardenAccountRequest {
        vault_id: id.clone(),
    })) else {
        panic!()
    };
    assert_eq!(details.fingerprint.len(), 5);
    assert_eq!(details.email, email);

    // Restart: the account is remembered (locked) and unlocks from the cache.
    assert_eq!(p0_shutdown(), 0);
    init(&data);
    let R::VaultList(list) = call(Op::ListVaults(ListVaultsRequest {})) else {
        panic!()
    };
    let remembered = list.vaults.iter().find(|v| v.id == id).expect("remembered");
    assert!(!remembered.unlocked);
    assert!(remembered.pin_enabled);
    unlock_with_password(&id);
    assert_eq!(list_count(&id), 1);

    // Log out: gone from the list and from disk.
    assert!(matches!(
        call(Op::BitwardenLogout(BitwardenLogoutRequest {
            vault_id: id.clone()
        })),
        R::Ok(_)
    ));
    let R::VaultList(list) = call(Op::ListVaults(ListVaultsRequest {})) else {
        panic!()
    };
    assert!(list.vaults.iter().all(|v| v.id != id));
    let accounts = data.join("bitwarden").join("accounts");
    assert_eq!(std::fs::read_dir(accounts).unwrap().count(), 0);

    // Login with device. Device A (another client, here the Rust crate) is logged in; this
    // device has logged in before, so it may ask.
    let store = std::sync::Arc::new(passw0rd_bitwarden::store::Store::new(
        dir.0.join("device-a"),
        std::sync::Arc::new(Plain),
    ));
    let device_a = rt.block_on(async {
        let (_, step) = passw0rd_bitwarden::login::PendingLogin::begin(
            passw0rd_bitwarden::env::Environment::self_hosted(&server).unwrap(),
            passw0rd_bitwarden::api::DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap()),
            std::sync::Arc::clone(&store),
            &email,
            PASSWORD.as_bytes(),
        )
        .await
        .unwrap();
        let passw0rd_bitwarden::login::Step::Done(a) = step else {
            panic!("device A could not log in")
        };
        std::sync::Mutex::new(*a)
    });
    let device_login = |environment: Option<BitwardenEnvironment>| {
        let R::BitwardenLogin(result) =
            call(Op::BitwardenDeviceLogin(BitwardenDeviceLoginRequest {
                environment,
                email: email.clone(),
            }))
        else {
            panic!("login with device failed")
        };
        let Some(bitwarden_login_result::Step::DeviceApproval(challenge)) = result.step else {
            panic!("expected to wait for approval, got {:?}", result.step)
        };
        assert_eq!(challenge.fingerprint.len(), 5);
        (result.login_id, challenge.fingerprint)
    };
    let wait = |login_id: String| {
        std::thread::spawn(move || {
            call(Op::BitwardenLoginContinue(BitwardenLoginContinueRequest {
                login_id,
                answer: Some(bitwarden_login_continue_request::Answer::WaitForApproval(
                    true,
                )),
            }))
        })
    };

    // Cancelled while waiting: the wait ends without logging in.
    let (login_id, _) = device_login(environment_of(&server));
    let waiting = wait(login_id.clone());
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(matches!(
        call(Op::BitwardenCancelLogin(BitwardenCancelLoginRequest {
            login_id
        })),
        R::Ok(_)
    ));
    let R::Error(e) = waiting.join().unwrap() else {
        panic!("a cancelled wait must fail")
    };
    assert_eq!(e.code, ErrorCode::Cancelled as i32);

    // Approved by device A: logged in and unlocked, without the master password.
    let (login_id, phrase) = device_login(environment_of(&server));
    let waiting = wait(login_id);
    rt.block_on(async {
        let requests = passw0rd_bitwarden::account::login_requests(&device_a)
            .await
            .unwrap();
        let request = requests
            .iter()
            .find(|r| r.fingerprint == phrase)
            .expect("device A lists the request with the same fingerprint");
        passw0rd_bitwarden::account::answer_login_request(&device_a, &request.id, true)
            .await
            .unwrap();
    });
    let R::BitwardenLogin(result) = waiting.join().unwrap() else {
        panic!("the approved login failed")
    };
    let Some(bitwarden_login_result::Step::Vault(vault)) = result.step else {
        panic!("expected a finished login, got {:?}", result.step)
    };
    assert!(vault.unlocked);
    assert_eq!(vault.id, id);
    assert_eq!(list_count(&id), 1);

    // The other way round: this device approves device A's next login.
    let device_a_info = device_a.lock().unwrap().api().device.clone();
    let mut asking = rt.block_on(async {
        let (pending, step) = passw0rd_bitwarden::login::PendingLogin::begin_with_device(
            passw0rd_bitwarden::env::Environment::self_hosted(&server).unwrap(),
            device_a_info,
            std::sync::Arc::clone(&store),
            &email,
        )
        .await
        .unwrap();
        let passw0rd_bitwarden::login::Step::Approval(phrase) = step else {
            panic!("expected to wait for approval")
        };
        (pending, phrase)
    });
    let pending = |check_only: bool| {
        let R::LoginRequestList(list) = call(Op::ListLoginRequests(ListLoginRequestsRequest {
            vault_id: id.clone(),
            check_only,
        })) else {
            panic!("listing login requests failed")
        };
        list
    };
    let list = pending(false);
    let request = list
        .requests
        .iter()
        .find(|r| r.fingerprint == asking.1)
        .expect("this device lists device A's request");
    assert!(request.created > 0);
    assert!(request.expires > request.created);
    // Checking while the request is shown lists it too.
    assert!(pending(true).requests.iter().any(|r| r.id == request.id));
    assert!(matches!(
        call(Op::AnswerLoginRequest(AnswerLoginRequestRequest {
            vault_id: id.clone(),
            request_id: request.id.clone(),
            approve: true,
            // Tests run without Windows Hello (InitConfig), so no prompt needs a window.
            hwnd: 0,
        })),
        R::Ok(_)
    ));
    let step = rt.block_on(asking.0.wait_for_approval(|| false)).unwrap();
    assert!(matches!(step, passw0rd_bitwarden::login::Step::Done(_)));
    // Answered: no longer pending (another device's open dialog closes on this).
    assert!(pending(true).requests.iter().all(|r| r.id != request.id));

    assert!(matches!(
        call(Op::BitwardenLogout(BitwardenLogoutRequest {
            vault_id: id.clone()
        })),
        R::Ok(_)
    ));
    assert_eq!(p0_shutdown(), 0);
}

fn environment_of(server: &str) -> Option<BitwardenEnvironment> {
    Some(BitwardenEnvironment {
        region: BitwardenRegion::SelfHosted as i32,
        base_url: server.to_owned(),
        ..Default::default()
    })
}

/// Device A's account store, unprotected (test only).
struct Plain;

impl passw0rd_vault::local_unlock::DeviceProtector for Plain {
    fn protect(&self, data: &[u8]) -> passw0rd_vault::Result<Vec<u8>> {
        Ok(data.to_vec())
    }
    fn unprotect(
        &self,
        data: &[u8],
    ) -> passw0rd_vault::Result<passw0rd_crypto::Zeroizing<Vec<u8>>> {
        Ok(passw0rd_crypto::Zeroizing::new(data.to_vec()))
    }
}
