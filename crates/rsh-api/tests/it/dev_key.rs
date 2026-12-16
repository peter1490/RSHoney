//! The development API key (`rsh_api::dev`): refused outside development; otherwise an
//! ordinary key (hashed, audited, usable, revocable) whose token exists only in an owner-only
//! file.

use super::common::{self, Harness};

use std::path::PathBuf;
use std::time::Duration;

use http::StatusCode;
use rsh_api::dev::{DevKey, DevKeyError, mint_dev_key};

/// A fresh directory under the system's temporary directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "rsh-api-devkey-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn key(dir: &Dir, roles: &[&str]) -> DevKey {
    DevKey {
        path: dir.0.join("dev-api-key"),
        roles: roles.iter().map(|r| (*r).to_owned()).collect(),
        lifetime: Duration::from_secs(7 * 86_400),
    }
}

#[tokio::test]
async fn refused_outside_development() {
    let h = Harness::new().await;
    let dir = Dir::new("refused");
    let k = key(&dir, &["viewer"]);
    let before = h.audit.records().len();
    let e = mint_dev_key(&h.app, false, &k).await.unwrap_err();
    assert!(matches!(e, DevKeyError::NotDevelopment), "{e}");
    assert!(!k.path.exists());
    assert_eq!(
        std::fs::read_dir(&dir.0).unwrap().count(),
        0,
        "no stray file"
    );
    assert_eq!(h.audit.records().len(), before, "nothing audited");
    // Unknown or missing roles are refused before anything is written.
    for roles in [&[][..], &["root"][..]] {
        let e = mint_dev_key(&h.app, true, &key(&dir, roles))
            .await
            .unwrap_err();
        assert!(matches!(e, DevKeyError::Roles(_)), "{e}");
    }
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
    // A directory that does not exist: refused, nothing stored.
    let mut gone = key(&dir, &["viewer"]);
    gone.path = dir.0.join("missing").join("key");
    let e = mint_dev_key(&h.app, true, &gone).await.unwrap_err();
    assert!(matches!(e, DevKeyError::File { .. }), "{e}");
    assert_eq!(h.audit.records().len(), before);
}

#[tokio::test]
async fn an_ordinary_key_whose_token_is_only_in_the_file() {
    let h = Harness::new().await;
    let dir = Dir::new("minted");
    let k = key(&dir, &["viewer"]);
    let id = mint_dev_key(&h.app, true, &k).await.unwrap();
    let token = std::fs::read_to_string(&k.path).unwrap();
    let token = token.trim();
    assert!(token.starts_with("rshk"), "an API key token");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&k.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "owner-only");
    }
    assert_eq!(
        std::fs::read_dir(&dir.0).unwrap().count(),
        1,
        "no temporary file left"
    );
    // It authenticates, with the roles asked for and nothing more.
    let r = h.get("/api/v1/auth/whoami", token).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(!r.text().contains(token));
    let ada = h.token("ada", &["admin"]);
    let r = h.get(&format!("/api/v1/admin/api-keys/{id}"), &ada).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["owner"], "system:dev");
    assert_eq!(r.json["roles"], serde_json::json!(["viewer"]));
    assert!(!r.text().contains(token));
    let r = h.get("/api/v1/admin/api-keys", token).await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "a viewer key manages nothing"
    );
    // Audited once, as the development start-up, without the token.
    let recs = h.audit.records();
    let minted: Vec<_> = recs
        .iter()
        .filter(|r| r.action == "mintDevApiKey")
        .collect();
    assert_eq!(minted.len(), 1);
    assert_eq!(minted[0].actor.id, "system:dev");
    assert!(!format!("{recs:?}").contains(token));
    // Minting again replaces the file with a new key; the first one still works until revoked.
    let id2 = mint_dev_key(&h.app, true, &k).await.unwrap();
    assert_ne!(id, id2);
    let token2 = std::fs::read_to_string(&k.path).unwrap();
    assert_ne!(token2.trim(), token);
    let r = h.get("/api/v1/auth/whoami", token2.trim()).await;
    assert_eq!(r.status, StatusCode::OK);
    let _ = common::START;
}
