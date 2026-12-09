//! Organization policies that limit what the account may do on this device.
//!
//! `/sync` lists the policies of every organization the user belongs to. A policy applies when it
//! is enabled, the organization uses policies, the membership is accepted or confirmed, and the
//! user's role is not exempt (owners and admins are exempt from most policies, as in Bitwarden's
//! clients).

use passw0rd_proto::v1::{
    AccountPolicy, GeneratorPolicy, ItemType, PassphraseOptions, PasswordOptions, SendPolicy,
};
use serde_json::Value;

use crate::json::str_field;

/// Policy type numbers (Bitwarden `PolicyType`).
pub mod kind {
    pub const MASTER_PASSWORD: i64 = 1;
    pub const PASSWORD_GENERATOR: i64 = 2;
    pub const PERSONAL_OWNERSHIP: i64 = 5;
    pub const DISABLE_SEND: i64 = 6;
    pub const SEND_OPTIONS: i64 = 7;
    pub const MAXIMUM_VAULT_TIMEOUT: i64 = 9;
    pub const DISABLE_PERSONAL_VAULT_EXPORT: i64 = 10;
    pub const REMOVE_UNLOCK_WITH_PIN: i64 = 14;
    pub const RESTRICTED_ITEM_TYPES: i64 = 15;
}

/// Membership roles (Bitwarden `OrganizationUserType`).
const ROLE_OWNER: i64 = 0;
const ROLE_ADMIN: i64 = 1;
/// Membership status: accepted (1) and confirmed (2) members are bound by policies.
const STATUS_ACCEPTED: i64 = 1;

#[derive(Debug, Clone)]
pub struct Policy {
    pub organization_id: String,
    pub kind: i64,
    pub data: Value,
}

/// The policies that apply to this user.
#[derive(Debug, Clone, Default)]
pub struct Policies {
    list: Vec<Policy>,
}

/// Whether a member with `role` is bound by a policy of `kind`.
fn binds(kind: i64, role: i64) -> bool {
    match kind {
        // Everyone, owners included.
        kind::PASSWORD_GENERATOR | kind::REMOVE_UNLOCK_WITH_PIN | kind::RESTRICTED_ITEM_TYPES => {
            true
        }
        // Owners only are exempt.
        kind::MAXIMUM_VAULT_TIMEOUT => role != ROLE_OWNER,
        _ => role != ROLE_OWNER && role != ROLE_ADMIN,
    }
}

impl Policies {
    /// Reads the policies of a `/sync` response that bind this user.
    #[must_use]
    pub fn from_sync(sync: &Value) -> Self {
        let orgs: Vec<&Value> = sync
            .get("profile")
            .and_then(|p| p.get("organizations"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .collect();
        let membership = |org_id: &str| {
            orgs.iter()
                .find(|o| str_field(o, "id").is_some_and(|id| id.eq_ignore_ascii_case(org_id)))
        };
        let list = sync
            .get("policies")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|p| {
                if p.get("enabled").and_then(Value::as_bool) != Some(true) {
                    return None;
                }
                let organization_id = str_field(p, "organizationId")?;
                let kind = p.get("type").and_then(Value::as_i64)?;
                let org = membership(organization_id)?;
                let flag =
                    |k: &str, default: bool| org.get(k).and_then(Value::as_bool).unwrap_or(default);
                let status = org.get("status").and_then(Value::as_i64).unwrap_or(2);
                let role = org.get("type").and_then(Value::as_i64).unwrap_or(2);
                (flag("enabled", true)
                    && flag("usePolicies", true)
                    && status >= STATUS_ACCEPTED
                    && binds(kind, role))
                .then(|| Policy {
                    organization_id: organization_id.to_owned(),
                    kind,
                    data: p.get("data").cloned().unwrap_or(Value::Null),
                })
            })
            .collect();
        Self { list }
    }

    pub fn of(&self, kind: i64) -> impl Iterator<Item = &Policy> {
        self.list.iter().filter(move |p| p.kind == kind)
    }

    #[must_use]
    pub fn any(&self, kind: i64) -> bool {
        self.of(kind).next().is_some()
    }

    /// True when any policy of `kind` sets the boolean `field` in its data.
    #[must_use]
    pub fn any_flag(&self, kind: i64, field: &str) -> bool {
        self.of(kind)
            .any(|p| p.data.get(field).and_then(Value::as_bool) == Some(true))
    }

    #[must_use]
    pub fn send(&self) -> SendPolicy {
        SendPolicy {
            disabled: self.any(kind::DISABLE_SEND),
            hide_email_disabled: self.any_flag(kind::SEND_OPTIONS, "disableHideEmail"),
        }
    }

    /// The strictest generator settings across password generator policies: the largest
    /// minimums, any requirement set by one policy, and "password" over any other required type.
    #[must_use]
    pub fn generator(&self) -> Option<GeneratorPolicy> {
        let mut found = false;
        let mut g = GeneratorPolicy::default();
        for p in self.of(kind::PASSWORD_GENERATOR) {
            found = true;
            let d = &p.data;
            let num = |k: &str| {
                d.get(k)
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                    .unwrap_or(0)
            };
            let flag = |k: &str| d.get(k).and_then(Value::as_bool).unwrap_or(false);
            g.min_length = g.min_length.max(num("minLength"));
            g.min_numbers = g.min_numbers.max(num("minNumbers"));
            g.min_special = g.min_special.max(num("minSpecial"));
            g.min_words = g.min_words.max(num("minNumberWords"));
            g.use_upper |= flag("useUpper");
            g.use_lower |= flag("useLower");
            g.use_numbers |= flag("useNumbers");
            g.use_special |= flag("useSpecial");
            g.capitalize |= flag("capitalize");
            g.include_number |= flag("includeNumber");
            let kind = str_field(d, "overridePasswordType")
                .or_else(|| str_field(d, "defaultType"))
                .filter(|t| *t == "password" || *t == "passphrase");
            if g.override_type != "password"
                && let Some(t) = kind
            {
                t.clone_into(&mut g.override_type);
            }
        }
        found.then_some(g)
    }

    /// The shortest maximum vault timeout (minutes), and whether any policy logs out on it.
    #[must_use]
    pub fn vault_timeout(&self) -> Option<(u32, bool)> {
        self.of(kind::MAXIMUM_VAULT_TIMEOUT)
            .filter_map(|p| {
                let minutes = p
                    .data
                    .get("minutes")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())?;
                let logout =
                    str_field(&p.data, "action").is_some_and(|a| a.eq_ignore_ascii_case("logOut"));
                Some((minutes, logout))
            })
            .reduce(|(m1, l1), (m2, l2)| (m1.min(m2), l1 || l2))
    }

    /// Item types hidden by "restricted item types" policies, with the organizations that
    /// restrict each.
    #[must_use]
    pub fn restricted_types(&self) -> RestrictedTypes {
        let mut by_type: Vec<(i32, Vec<String>)> = Vec::new();
        for p in self.of(kind::RESTRICTED_ITEM_TYPES) {
            // The data is the list itself; older shapes wrap it; no data means cards.
            let list = p
                .data
                .as_array()
                .or_else(|| p.data.get("restrictedTypes").and_then(Value::as_array));
            let types: Vec<i32> = match list {
                Some(l) => l
                    .iter()
                    .filter_map(|t| t.as_i64().and_then(|n| i32::try_from(n).ok()))
                    .collect(),
                None => vec![ItemType::Card as i32],
            };
            for t in types {
                match by_type.iter_mut().find(|(k, _)| *k == t) {
                    Some((_, orgs)) => orgs.push(p.organization_id.clone()),
                    None => by_type.push((t, vec![p.organization_id.clone()])),
                }
            }
        }
        RestrictedTypes { by_type }
    }

    /// The effective summary for the shell.
    #[must_use]
    pub fn summary(&self) -> AccountPolicy {
        let send = self.send();
        let (max_minutes, logs_out) = self.vault_timeout().unwrap_or((0, false));
        let mut restricted: Vec<i32> = self
            .restricted_types()
            .by_type
            .iter()
            .map(|(t, _)| *t)
            .collect();
        restricted.sort_unstable();
        AccountPolicy {
            generator: self.generator(),
            max_vault_timeout_minutes: max_minutes,
            vault_timeout_logs_out: logs_out,
            pin_disabled: self.any(kind::REMOVE_UNLOCK_WITH_PIN),
            personal_ownership: self.any(kind::PERSONAL_OWNERSHIP),
            restricted_types: restricted,
            personal_export_disabled: self.any(kind::DISABLE_PERSONAL_VAULT_EXPORT),
            send_disabled: send.disabled,
            send_hide_email_disabled: send.hide_email_disabled,
        }
    }
}

/// Item types that organizations hide (Bitwarden "remove card item type").
#[derive(Debug, Clone, Default)]
pub struct RestrictedTypes {
    /// Item type → the organizations whose policy restricts it.
    by_type: Vec<(i32, Vec<String>)>,
}

impl RestrictedTypes {
    /// An item of `item_type` owned by `organization_id` (empty: the user's own vault) is hidden
    /// and cannot be created: in the own vault when any organization restricts the type, in an
    /// organization when that organization restricts it.
    #[must_use]
    pub fn hides(&self, item_type: i32, organization_id: &str) -> bool {
        self.by_type
            .iter()
            .find(|(t, _)| *t == item_type)
            .is_some_and(|(_, orgs)| {
                organization_id.is_empty()
                    || orgs.iter().any(|o| o.eq_ignore_ascii_case(organization_id))
            })
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_type.is_empty()
    }
}

/// Raises generator options to a policy's minimums.
pub fn apply_to_password(p: &GeneratorPolicy, o: &mut PasswordOptions) {
    o.length = o.length.max(p.min_length);
    o.uppercase |= p.use_upper;
    o.lowercase |= p.use_lower;
    o.numbers |= p.use_numbers || p.min_numbers > 0;
    o.special |= p.use_special || p.min_special > 0;
    o.min_numbers = o.min_numbers.max(p.min_numbers);
    o.min_special = o.min_special.max(p.min_special);
}

pub fn apply_to_passphrase(p: &GeneratorPolicy, o: &mut PassphraseOptions) {
    o.words = o.words.max(p.min_words);
    o.capitalize |= p.capitalize;
    o.include_number |= p.include_number;
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sync(role: i64, status: i64, policies: Value) -> Value {
        crate::json::normalize(json!({
            "Profile": {"Organizations": [
                {"Id": "ORG", "Type": role, "Status": status, "Enabled": true, "UsePolicies": true}
            ]},
            "Policies": policies,
        }))
    }

    #[test]
    fn who_is_bound() {
        let ps = json!([
            {"OrganizationId": "org", "Type": 6, "Enabled": true, "Data": null},
            {"OrganizationId": "org", "Type": 7, "Enabled": true, "Data": {"DisableHideEmail": true}},
            {"OrganizationId": "org", "Type": 14, "Enabled": true},
            {"OrganizationId": "other", "Type": 9, "Enabled": true},
            {"OrganizationId": "org", "Type": 10, "Enabled": false},
        ]);
        let user = Policies::from_sync(&sync(2, 2, ps.clone()));
        assert!(user.send().disabled);
        assert!(user.send().hide_email_disabled);
        assert!(user.any(kind::REMOVE_UNLOCK_WITH_PIN));
        // Not a member of "other"; disabled policies never apply.
        assert!(!user.any(kind::MAXIMUM_VAULT_TIMEOUT));
        assert!(!user.any(kind::DISABLE_PERSONAL_VAULT_EXPORT));

        let admin = Policies::from_sync(&sync(1, 2, ps.clone()));
        assert!(!admin.send().disabled);
        assert!(admin.any(kind::REMOVE_UNLOCK_WITH_PIN));

        // Invited (not yet accepted) members are not bound.
        let invited = Policies::from_sync(&sync(2, 0, ps));
        assert!(!invited.send().disabled);
    }

    /// A user in two organizations (A and B), both confirmed members.
    fn two_orgs(policies: Value) -> Policies {
        Policies::from_sync(&crate::json::normalize(json!({
            "Profile": {"Organizations": [
                {"Id": "A", "Type": 2, "Status": 2, "Enabled": true, "UsePolicies": true},
                {"Id": "B", "Type": 2, "Status": 2, "Enabled": true, "UsePolicies": true}
            ]},
            "Policies": policies,
        })))
    }

    #[test]
    fn generator_policies_take_the_strictest_values() {
        let p = two_orgs(json!([
            {"OrganizationId": "A", "Type": 2, "Enabled": true, "Data": {
                "MinLength": 16, "UseUpper": true, "MinNumbers": 2, "OverridePasswordType": "passphrase",
                "MinNumberWords": 4}},
            {"OrganizationId": "B", "Type": 2, "Enabled": true, "Data": {
                "MinLength": 12, "UseSpecial": true, "MinSpecial": 1, "OverridePasswordType": "password",
                "MinNumberWords": 6, "Capitalize": true}},
        ]));
        let g = p.generator().unwrap();
        assert_eq!(g.min_length, 16);
        assert_eq!(g.min_numbers, 2);
        assert_eq!(g.min_special, 1);
        assert_eq!(g.min_words, 6);
        assert!(g.use_upper && g.use_special && g.capitalize && !g.use_lower);
        // "password" wins over any other required type.
        assert_eq!(g.override_type, "password");

        let mut o = PasswordOptions {
            length: 10,
            lowercase: true,
            ..PasswordOptions::default()
        };
        apply_to_password(&g, &mut o);
        assert_eq!(o.length, 16);
        assert!(o.uppercase && o.lowercase && o.numbers && o.special);
        assert_eq!((o.min_numbers, o.min_special), (2, 1));
        let mut w = PassphraseOptions {
            words: 3,
            ..PassphraseOptions::default()
        };
        apply_to_passphrase(&g, &mut w);
        assert_eq!(w.words, 6);
        assert!(w.capitalize && !w.include_number);

        assert!(two_orgs(json!([])).generator().is_none());
    }

    #[test]
    fn vault_timeout_and_summary() {
        let p = two_orgs(json!([
            {"OrganizationId": "A", "Type": 9, "Enabled": true, "Data": {"Minutes": 60, "Action": "lock"}},
            {"OrganizationId": "B", "Type": 9, "Enabled": true, "Data": {"Minutes": 240, "Action": "logOut"}},
            {"OrganizationId": "A", "Type": 5, "Enabled": true},
            {"OrganizationId": "B", "Type": 14, "Enabled": true},
            {"OrganizationId": "B", "Type": 10, "Enabled": true},
        ]));
        assert_eq!(p.vault_timeout(), Some((60, true)));
        let s = p.summary();
        assert_eq!(s.max_vault_timeout_minutes, 60);
        assert!(s.vault_timeout_logs_out);
        assert!(s.personal_ownership && s.pin_disabled && s.personal_export_disabled);
        assert!(s.generator.is_none() && !s.send_disabled);
        assert!(s.restricted_types.is_empty());
    }

    #[test]
    fn restricted_item_types() {
        let card = ItemType::Card as i32;
        let identity = ItemType::Identity as i32;
        // No data: cards. Organization A restricts them, B does not.
        let p = two_orgs(json!([
            {"OrganizationId": "A", "Type": 15, "Enabled": true, "Data": null},
        ]));
        let r = p.restricted_types();
        assert!(
            r.hides(card, ""),
            "own vault: hidden when any organization restricts"
        );
        assert!(r.hides(card, "a"), "the restricting organization's items");
        assert!(!r.hides(card, "B"), "an organization without the policy");
        assert!(!r.hides(identity, ""));
        assert_eq!(p.summary().restricted_types, vec![card]);

        // Data as the list itself.
        let p = two_orgs(json!([
            {"OrganizationId": "B", "Type": 15, "Enabled": true, "Data": [4, 3]},
        ]));
        let r = p.restricted_types();
        assert!(r.hides(identity, "") && r.hides(identity, "B") && !r.hides(identity, "A"));
        assert_eq!(p.summary().restricted_types, vec![card, identity]);
    }
}
