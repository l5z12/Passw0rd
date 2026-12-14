use std::collections::HashSet;

use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::{Item, Login, LoginUri};
use passw0rd_tools::health::{analyze_with_progress, missing_two_factor_with_progress};

fn login(id: &str, password: &str, url: &str, changed: i64) -> Item {
    Item {
        id: id.into(),
        name: id.into(),
        data: Some(Data::Login(Login {
            username: "alice".into(),
            password: password.into(),
            password_revision_date: changed,
            uris: vec![LoginUri {
                uri: url.into(),
                r#match: 0,
            }],
            ..Login::default()
        })),
        ..Item::default()
    }
}

#[test]
fn progress_callbacks_report_login_counts() {
    let now = 1_800_000_000_000;
    let mut deleted = login("del", "password", "https://del.example", now);
    deleted.deleted_date = now;
    let items = vec![
        login("a", "password1", "https://a.example", now),
        deleted,
        Item {
            id: "note".into(),
            name: "Note".into(),
            ..Item::default()
        },
        login(
            "b",
            "correct-Horse-battery-staple-42!",
            "https://github.com",
            now,
        ),
    ];

    let mut analyze_steps = Vec::new();
    let _ = analyze_with_progress(&items, now, |done, total| {
        analyze_steps.push((done, total));
    });
    assert_eq!(analyze_steps, vec![(0, 2), (1, 2), (2, 2)]);

    let domains: HashSet<String> = ["github.com".into()].into_iter().collect();
    let mut two_factor_steps = Vec::new();
    let missing = missing_two_factor_with_progress(&items, &domains, |done, total| {
        two_factor_steps.push((done, total));
    });
    assert_eq!(missing, vec![("b".into(), "github.com".into())]);
    assert_eq!(two_factor_steps, vec![(0, 2), (1, 2), (2, 2)]);
}

#[test]
fn parallel_analyze_preserves_order_and_progress() {
    let now = 1_800_000_000_000;
    let items: Vec<Item> = (0..16)
        .map(|i| {
            let pw = if i % 2 == 0 {
                "password1"
            } else {
                "correct-Horse-battery-staple-42!"
            };
            login(&format!("item-{i:02}"), pw, "https://example.com", now)
        })
        .collect();
    let mut steps = Vec::new();
    let findings = analyze_with_progress(&items, now, |done, total| {
        steps.push((done, total));
    });
    assert_eq!(steps.len(), 17);
    assert_eq!(steps.first(), Some(&(0, 16)));
    assert_eq!(steps.last(), Some(&(16, 16)));
    let ids: Vec<&str> = findings.iter().map(|f| f.item_id.as_str()).collect();
    assert_eq!(
        ids,
        (0..16).map(|i| format!("item-{i:02}")).collect::<Vec<_>>()
    );
}
