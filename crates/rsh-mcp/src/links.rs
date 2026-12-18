//! Console links. The only URLs a result ever holds are built here: the operator's console
//! base URL, a configured relative template, and a validated identifier in place of `{id}`.

use reqwest::Url;

use crate::config::{ConsoleSettings, Settings};

/// Kind of console page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    /// A session (`{id}` is a validated `SessionId`).
    Session,
    /// An actor (`{id}` is a validated `ActorId`).
    Actor,
    /// A vulnerability (`{id}` is a validated vulnerability identifier).
    Vulnerability,
    /// Sessions of an address (`{id}` is a canonical IP address).
    Address,
}

/// Builds console links, or nothing when no console is configured.
#[derive(Clone, Debug, Default)]
pub struct Links {
    console: Option<(Url, ConsoleSettings)>,
}

impl Links {
    /// From the checked settings.
    pub fn new(settings: &Settings) -> Self {
        Self {
            console: settings
                .console_base
                .clone()
                .zip(settings.config.console.clone()),
        }
    }

    /// The link to `page` for `id`, which the caller has validated for that page kind.
    pub fn link(&self, page: Page, id: &str) -> Option<String> {
        let (base, c) = self.console.as_ref()?;
        let template = match page {
            Page::Session => &c.session_path,
            Page::Actor => &c.actor_path,
            Page::Vulnerability => &c.vulnerability_path,
            Page::Address => &c.address_path,
        };
        // Identifiers are validated, but encode anything outside a conservative set anyway.
        let encoded: String = id
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':') {
                    char::from(b).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect();
        let rel = template.replacen("{id}", &encoded, 1);
        let url = base.join(&rel).ok()?;
        // The link must stay on the console origin and under its base path.
        (url.origin() == base.origin() && url.path().starts_with(base.path()))
            .then(|| url.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn links_stay_on_the_console() {
        let mut c = Config::with_api_url("https://api.example/");
        c.console = Some(ConsoleSettings {
            base_url: "https://console.example/rsh/".into(),
            session_path: "sessions/{id}".into(),
            actor_path: "actors/{id}".into(),
            vulnerability_path: "exploits/{id}".into(),
            address_path: "sessions?q=source.ip:{id}".into(),
        });
        let s = c.validate().ok();
        let links = s.as_ref().map(Links::new).unwrap_or_default();
        assert_eq!(
            links
                .link(Page::Actor, "act_01kc2v4m5d8y7q3w9e6r2t1y0v")
                .as_deref(),
            Some("https://console.example/rsh/actors/act_01kc2v4m5d8y7q3w9e6r2t1y0v")
        );
        assert_eq!(
            links.link(Page::Address, "2001:db8::1").as_deref(),
            Some("https://console.example/rsh/sessions?q=source.ip:2001:db8::1")
        );
        assert_eq!(
            links.link(Page::Session, "//evil.example/x").as_deref(),
            Some("https://console.example/rsh/sessions/%2F%2Fevil.example%2Fx")
        );
        assert_eq!(Links::default().link(Page::Actor, "x"), None);
    }
}
