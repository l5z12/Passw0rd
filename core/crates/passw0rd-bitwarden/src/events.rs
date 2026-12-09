//! Organization event logs: what a member did with an organization's items on this device
//! (opened, revealed or copied a secret), for organizations that use event logs. Events are
//! queued in memory and uploaded to the events service (`/collect`) in batches, like Bitwarden's
//! clients do every minute.

use passw0rd_proto::v1::{CustomFieldType, FieldKind, FieldRef, Item};
use reqwest::Method;
use serde_json::{Value, json};

use crate::BwError;
use crate::api::Api;
use crate::env::endpoint;

/// Event type numbers (Bitwarden `EventType`).
pub mod kind {
    pub const VIEWED: u16 = 1107;
    pub const PASSWORD_SHOWN: u16 = 1108;
    pub const HIDDEN_FIELD_SHOWN: u16 = 1109;
    pub const CARD_CODE_SHOWN: u16 = 1110;
    pub const PASSWORD_COPIED: u16 = 1111;
    pub const HIDDEN_FIELD_COPIED: u16 = 1112;
    pub const CARD_CODE_COPIED: u16 = 1113;
    pub const CARD_NUMBER_SHOWN: u16 = 1117;
    pub const AUTOFILLED: u16 = 1114;
    pub const TOTP_SEED_SHOWN: u16 = 1118;
}

/// Bitwarden's clients send at most this many events per request.
const BATCH: usize = 100;
/// Events kept while the server cannot be reached; the oldest are dropped beyond this.
pub const MAX_PENDING: usize = 2_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientEvent {
    pub kind: u16,
    pub cipher_id: String,
    pub organization_id: String,
    /// ISO 8601 (UTC).
    pub date: String,
}

impl ClientEvent {
    fn to_json(&self) -> Value {
        json!({
            "type": self.kind,
            "cipherId": self.cipher_id,
            "organizationId": self.organization_id,
            "date": self.date,
        })
    }
}

fn hidden_custom_field(item: &Item, index: u32) -> bool {
    item.fields
        .get(index as usize)
        .is_some_and(|f| f.r#type == CustomFieldType::Hidden as i32)
}

/// The event for showing a field's value, if Bitwarden logs one for it.
#[must_use]
pub fn for_reveal(item: &Item, field: &FieldRef) -> Option<u16> {
    match FieldKind::try_from(field.kind).ok()? {
        FieldKind::Password => Some(kind::PASSWORD_SHOWN),
        FieldKind::CardCode => Some(kind::CARD_CODE_SHOWN),
        FieldKind::CardNumber => Some(kind::CARD_NUMBER_SHOWN),
        FieldKind::TotpSecret => Some(kind::TOTP_SEED_SHOWN),
        FieldKind::CustomField if hidden_custom_field(item, field.index) => {
            Some(kind::HIDDEN_FIELD_SHOWN)
        }
        _ => None,
    }
}

/// The event for copying a field's value, if Bitwarden logs one for it.
#[must_use]
pub fn for_copy(item: &Item, field: &FieldRef) -> Option<u16> {
    match FieldKind::try_from(field.kind).ok()? {
        FieldKind::Password => Some(kind::PASSWORD_COPIED),
        FieldKind::CardCode => Some(kind::CARD_CODE_COPIED),
        FieldKind::CustomField if hidden_custom_field(item, field.index) => {
            Some(kind::HIDDEN_FIELD_COPIED)
        }
        _ => None,
    }
}

/// Uploads events in batches. On failure, returns the events not yet accepted.
pub async fn upload(
    api: &Api,
    events: Vec<ClientEvent>,
) -> std::result::Result<(), (BwError, Vec<ClientEvent>)> {
    let url = endpoint(&api.env.events, "/collect");
    let mut rest = events;
    while !rest.is_empty() {
        let tail = rest.split_off(rest.len().min(BATCH));
        let body = Value::Array(rest.iter().map(ClientEvent::to_json).collect());
        if let Err(e) = api.request_url(Method::POST, &url, Some(&body)).await {
            rest.extend(tail);
            return Err((e, rest));
        }
        rest = tail;
    }
    Ok(())
}

/// Whether the organization keeps event logs (from the `/sync` profile).
#[must_use]
pub fn organization_uses_events(sync: &Value, organization_id: &str) -> bool {
    sync.get("profile")
        .and_then(|p| p.get("organizations"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|o| {
            o.get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| id.eq_ignore_ascii_case(organization_id))
        })
        .and_then(|o| o.get("useEvents"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// The current time for an event.
#[must_use]
pub fn now() -> String {
    crate::time::format(passw0rd_vault::now_ms())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use passw0rd_proto::v1::CustomField;

    #[test]
    fn which_fields_are_logged() {
        let item = Item {
            fields: vec![
                CustomField {
                    name: "plain".into(),
                    r#type: CustomFieldType::Text as i32,
                    ..CustomField::default()
                },
                CustomField {
                    name: "secret".into(),
                    r#type: CustomFieldType::Hidden as i32,
                    ..CustomField::default()
                },
            ],
            ..Item::default()
        };
        let f = |k: FieldKind, index: u32| FieldRef {
            kind: k as i32,
            index,
        };
        assert_eq!(for_reveal(&item, &f(FieldKind::Password, 0)), Some(1108));
        assert_eq!(for_copy(&item, &f(FieldKind::Password, 0)), Some(1111));
        assert_eq!(for_reveal(&item, &f(FieldKind::CustomField, 1)), Some(1109));
        assert_eq!(for_copy(&item, &f(FieldKind::CustomField, 1)), Some(1112));
        assert_eq!(for_reveal(&item, &f(FieldKind::CustomField, 0)), None);
        assert_eq!(for_copy(&item, &f(FieldKind::Username, 0)), None);
        assert_eq!(for_reveal(&item, &f(FieldKind::CardNumber, 0)), Some(1117));
        assert_eq!(for_copy(&item, &f(FieldKind::CardNumber, 0)), None);
    }

    #[test]
    fn organizations_opt_in() {
        let sync = crate::json::normalize(json!({ "Profile": { "Organizations": [
            { "Id": "A", "UseEvents": true }, { "Id": "B", "UseEvents": false }, { "Id": "C" }
        ]}}));
        assert!(organization_uses_events(&sync, "a"));
        assert!(!organization_uses_events(&sync, "B"));
        assert!(!organization_uses_events(&sync, "C"));
        assert!(!organization_uses_events(&sync, "D"));
    }
}
