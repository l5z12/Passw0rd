//! JSON helpers. Bitwarden servers mix naming styles: the API answers in camelCase, the identity
//! server's custom fields are PascalCase, OAuth fields are snake_case, and Vaultwarden differs in
//! places. Incoming documents are normalized with the same camelCase rule .NET uses, so one set
//! of `#[serde(rename_all = "camelCase")]` models reads them all.

use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::{BwError, Result};

/// .NET's `JsonNamingPolicy.CamelCase`: lowercases the leading run of capitals, keeping the last
/// capital of an acronym that starts a word ("SSHKey" → "sshKey", "SSN" → "ssn").
#[must_use]
pub fn camel(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    if chars.first().is_none_or(|c| !c.is_uppercase()) {
        return key.to_owned();
    }
    let mut out = chars.clone();
    for i in 0..chars.len() {
        if i == 1 && !chars[i].is_uppercase() {
            break;
        }
        let has_next = i + 1 < chars.len();
        if i > 0 && has_next && !chars[i + 1].is_uppercase() {
            if chars[i + 1] == ' ' {
                out[i] = chars[i].to_ascii_lowercase();
            }
            break;
        }
        out[i] = chars[i].to_lowercase().next().unwrap_or(chars[i]);
    }
    out.into_iter().collect()
}

/// Recursively renames object keys with [`camel`].
#[must_use]
pub fn normalize(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (camel(&k), normalize(v)))
                .collect::<Map<String, Value>>(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(normalize).collect()),
        other => other,
    }
}

/// Deserializes an already-normalized value.
pub fn from_value<T: DeserializeOwned>(value: Value, what: &str) -> Result<T> {
    serde_json::from_value(value).map_err(|e| BwError::Protocol(format!("{what}: {e}")))
}

/// Parses a response body and normalizes it. An empty body is `null`.
pub fn parse_body(body: &[u8]) -> Result<Value> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(Value::Null);
    }
    serde_json::from_slice::<Value>(body)
        .map(normalize)
        .map_err(|e| BwError::Protocol(format!("invalid JSON: {e}")))
}

/// `value[key]` as a non-empty string.
#[must_use]
pub fn str_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// The human-readable error message in a Bitwarden error body, if any.
#[must_use]
pub fn error_message(body: &Value) -> Option<String> {
    // {"errorModel": {"message": ...}} (identity), {"message": ..., "validationErrors": {...}} (API).
    if let Some(m) = body.get("errorModel").and_then(|e| str_field(e, "message")) {
        return Some(m.to_owned());
    }
    if let Some(errors) = body.get("validationErrors").and_then(Value::as_object) {
        let details: Vec<&str> = errors
            .values()
            .filter_map(Value::as_array)
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if !details.is_empty() {
            return Some(details.join(" "));
        }
    }
    str_field(body, "message")
        .or_else(|| str_field(body, "error_description"))
        .or_else(|| str_field(body, "error"))
        .map(str::to_owned)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn camel_matches_dotnet() {
        for (input, want) in [
            ("Key", "key"),
            ("PrivateKey", "privateKey"),
            ("SSHKey", "sshKey"),
            ("SSN", "ssn"),
            ("TwoFactorProviders2", "twoFactorProviders2"),
            ("access_token", "access_token"),
            ("sshKey", "sshKey"),
            ("URL", "url"),
            ("ID", "id"),
            ("", ""),
            ("0", "0"),
        ] {
            assert_eq!(camel(input), want, "{input}");
        }
    }

    #[test]
    fn error_messages() {
        let v = parse_body(br#"{"ErrorModel":{"Message":"Username or password is incorrect."},"error":"invalid_grant"}"#).unwrap();
        assert_eq!(
            error_message(&v).as_deref(),
            Some("Username or password is incorrect.")
        );
        let v = parse_body(
            br#"{"message":"The model state is invalid.","validationErrors":{"Name":["The Name field is required."]}}"#,
        )
        .unwrap();
        assert_eq!(
            error_message(&v).as_deref(),
            Some("The Name field is required.")
        );
        assert_eq!(parse_body(b" ").unwrap(), Value::Null);
    }
}
