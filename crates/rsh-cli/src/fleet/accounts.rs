//! Honey account passwords of a persona.
//!
//! The API serves them to a key with `deception.manage` and writes `[redacted]` for every other
//! one (`Persona::redact`). A definition compared through such a key must not show a difference
//! for a value nobody can see, and a replacement must never send the marker back, which would
//! overwrite the real password. A definition that leaves a password out keeps the API's one.

use serde_json::{Map, Value};

/// What the API writes in place of a password the key may not see.
pub const REDACTED: &str = "[redacted]";

fn accounts(spec: &Map<String, Value>) -> Option<&Vec<Value>> {
    spec.get("accounts").and_then(Value::as_array)
}

fn accounts_mut(spec: &mut Map<String, Value>) -> Option<&mut Vec<Value>> {
    spec.get_mut("accounts").and_then(Value::as_array_mut)
}

/// What names an account: its user name and domain.
fn identity(account: &Value) -> (Option<&str>, Option<&str>) {
    (
        account.get("username").and_then(Value::as_str),
        account.get("domain").and_then(Value::as_str),
    )
}

/// Whether any account of `spec` carries the redaction marker.
pub fn has_redacted(spec: &Map<String, Value>) -> bool {
    accounts(spec).is_some_and(|list| {
        list.iter()
            .any(|a| a.get("password").and_then(Value::as_str) == Some(REDACTED))
    })
}

/// Gives each declared account that leaves `password` out the password the API holds for the
/// same user name and domain. An explicit `password: null` is kept: it removes the password.
pub fn keep_undeclared(declared: &mut Map<String, Value>, actual: &Map<String, Value>) {
    let Some(have) = accounts(actual) else {
        return;
    };
    let Some(list) = accounts_mut(declared) else {
        return;
    };
    for account in list {
        if account.get("password").is_some() {
            continue;
        }
        let password = have
            .iter()
            .find(|h| identity(h) == identity(account))
            .and_then(|h| h.get("password"))
            .filter(|p| !p.is_null())
            .cloned();
        if let (Some(password), Some(object)) = (password, account.as_object_mut()) {
            object.insert("password".to_owned(), password);
        }
    }
}

/// Removes from both sides every password the key cannot see (accounts are matched by
/// position, as lists are compared). Returns how many were hidden.
pub fn hide_redacted(declared: &mut Map<String, Value>, actual: &mut Map<String, Value>) -> usize {
    let mut hidden = Vec::new();
    if let Some(list) = accounts_mut(actual) {
        for (i, account) in list.iter_mut().enumerate() {
            if account.get("password").and_then(Value::as_str) == Some(REDACTED)
                && let Some(object) = account.as_object_mut()
            {
                object.remove("password");
                hidden.push(i);
            }
        }
    }
    if let Some(list) = accounts_mut(declared) {
        for i in &hidden {
            if let Some(object) = list.get_mut(*i).and_then(Value::as_object_mut) {
                object.remove("password");
            }
        }
    }
    hidden.len()
}

/// The `accounts` of a change as a plan prints them: passwords are never written out. A
/// password of `to` that differs from the API's for the same account reads `(new password)`.
pub fn mask(from: Option<&Value>, to: &Value) -> (Option<Value>, Value) {
    let old: &[Value] = from.and_then(Value::as_array).map_or(&[], Vec::as_slice);
    let replace = |list: &Value, against: Option<&[Value]>| -> Value {
        let Some(list) = list.as_array() else {
            return list.clone();
        };
        Value::Array(
            list.iter()
                .map(|account| {
                    let mut account = account.clone();
                    let marker = match account.get("password") {
                        Some(Value::String(p)) => {
                            let same = against.is_some_and(|old| {
                                old.iter().any(|o| {
                                    identity(o) == identity(&account)
                                        && o.get("password").and_then(Value::as_str) == Some(p)
                                })
                            });
                            Some(if against.is_none() || same {
                                "(password)"
                            } else {
                                "(new password)"
                            })
                        }
                        _ => None,
                    };
                    if let (Some(marker), Some(object)) = (marker, account.as_object_mut()) {
                        object.insert("password".to_owned(), marker.into());
                    }
                    account
                })
                .collect(),
        )
    };
    (from.map(|f| replace(f, None)), replace(to, Some(old)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap_or_default()
    }

    #[test]
    fn redacted_passwords_are_not_compared() {
        let mut declared = map(json!({"accounts": [
            {"username": "svc", "password": "S3cret!"},
            {"username": "bob"},
        ]}));
        let mut actual = map(json!({"accounts": [
            {"username": "svc", "password": REDACTED},
            {"username": "bob", "password": REDACTED},
        ]}));
        assert!(has_redacted(&actual));
        keep_undeclared(&mut declared, &actual);
        assert!(
            has_redacted(&declared),
            "bob's password is only known as hidden"
        );
        assert_eq!(hide_redacted(&mut declared, &mut actual), 2);
        assert_eq!(declared, actual);
    }

    #[test]
    fn undeclared_passwords_are_kept_and_null_removes() {
        let actual = map(json!({"accounts": [
            {"username": "svc", "domain": "A", "password": "one"},
            {"username": "svc", "domain": "B", "password": "two"},
            {"username": "old", "password": "three"},
        ]}));
        let mut declared = map(json!({"accounts": [
            {"username": "svc", "domain": "B"},
            {"username": "svc", "domain": "A", "password": null},
            {"username": "new"},
        ]}));
        keep_undeclared(&mut declared, &actual);
        assert_eq!(
            Value::Object(declared),
            json!({"accounts": [
                {"username": "svc", "domain": "B", "password": "two"},
                {"username": "svc", "domain": "A", "password": null},
                {"username": "new"},
            ]})
        );
    }

    #[test]
    fn a_plan_never_prints_a_password() {
        let from = json!([{"username": "a", "password": "old-secret"},
                          {"username": "b", "password": "kept-secret"}]);
        let to = json!([{"username": "a", "password": "new-secret"},
                        {"username": "b", "password": "kept-secret"}]);
        let (f, t) = mask(Some(&from), &to);
        let shown = format!("{f:?} {t}");
        assert!(!shown.contains("secret"), "{shown}");
        assert_eq!(t[0]["password"], "(new password)");
        assert_eq!(t[1]["password"], "(password)");
    }
}
