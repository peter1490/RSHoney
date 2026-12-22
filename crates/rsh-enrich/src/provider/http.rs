//! A generic HTTP-JSON provider driven by a declarative mapping.
//!
//! A reputation service or the organisation's threat-intelligence platform is added by
//! configuration: a URL template with an `{ip}` placeholder, an optional authentication
//! header, and JSON pointers from the response to the normalised [`ProviderFacts`] fields.
//!
//! What leaves the platform is the address and nothing else: the request carries the URL
//! built from the template, `Accept`, the configured authentication header, and for `POST`
//! a body built from a template whose only variable is `{ip}`. No `User-Agent`, no cookies,
//! no redirects, no system proxy, no referrer. Configuration text that would be sent is
//! checked against [`PrivacyConfig::forbidden_terms`] (organisation names, decoy
//! identifiers) and refused if it contains one.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

use super::{
    Classification, PrivacyConfig, Provider, ProviderAnswer, ProviderError, ProviderFacts,
};
use crate::lists::ListClass;

/// HTTP method of a provider request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    #[default]
    Get,
    Post,
}

/// A secret value; never printed.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    /// Wraps a secret.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The secret value.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// Authentication header sent with every request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthHeader {
    /// Header name, for example `Authorization` or `Key`.
    pub header: String,
    /// Header value given directly.
    #[serde(default)]
    pub value: Option<Secret>,
    /// Name of an environment variable holding the header value (read at construction).
    #[serde(default)]
    pub value_env: Option<String>,
}

fn default_one() -> f64 {
    1.0
}

/// JSON pointers (RFC 6901) from a response to normalised fields.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FieldMapping {
    /// When set, the answer is "not found" unless this field exists and is truthy.
    pub found: Option<String>,
    pub classification: Option<String>,
    /// Provider verdict text (lower case) → normalised classification. Without an entry,
    /// only `malicious`, `suspicious`, `benign` and `unknown` are recognised.
    pub classification_values: BTreeMap<String, Classification>,
    /// An array of strings, or a single string.
    pub tags: Option<String>,
    /// RFC 3339 text, `YYYY-MM-DD`, `YYYY-MM-DD HH:MM:SS`, or Unix seconds/milliseconds.
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub confidence: Option<String>,
    /// The provider's confidence scale: 100 for percentages. Results are clamped to [0, 1].
    #[serde(default = "default_one")]
    pub confidence_scale: f64,
    pub reference: Option<String>,
    /// Builds the reference locally when the response has none, `{ip}` substituted. Never
    /// sent anywhere.
    pub reference_template: Option<String>,
    /// Tag (case-insensitive) → class.
    pub tag_classes: BTreeMap<String, ListClass>,
    /// Pointer to a truthy field → class.
    pub flag_classes: BTreeMap<String, ListClass>,
}

fn default_accept() -> Option<String> {
    Some("application/json".into())
}
fn default_not_found() -> Vec<u16> {
    vec![404]
}
fn default_max_response() -> usize {
    1024 * 1024
}
fn default_connect_timeout_ms() -> u64 {
    2_000
}

/// Configuration of a [`HttpJsonProvider`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HttpProviderConfig {
    pub name: String,
    /// URL with exactly one `{ip}` placeholder and no other braces.
    pub url_template: String,
    #[serde(default)]
    pub method: HttpMethod,
    /// `POST` body with `{ip}` placeholders.
    #[serde(default)]
    pub body_template: Option<String>,
    /// `Content-Type` of a `POST` body.
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub auth: Option<AuthHeader>,
    #[serde(default = "default_accept")]
    pub accept: Option<String>,
    /// Statuses meaning "the provider knows nothing about this address".
    #[serde(default = "default_not_found")]
    pub not_found_status: Vec<u16>,
    #[serde(default = "default_max_response")]
    pub max_response_bytes: usize,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Allow `http://` URLs (tests, or a platform on a trusted network). Off by default.
    #[serde(default)]
    pub allow_plain_http: bool,
    /// Egress proxy for provider traffic. The system proxy is never used implicitly.
    #[serde(default)]
    pub proxy: Option<String>,
    pub mapping: FieldMapping,
}

/// A provider queried over HTTP(S) with a JSON response.
pub struct HttpJsonProvider {
    config: HttpProviderConfig,
    client: reqwest::Client,
    method: reqwest::Method,
    headers: HeaderMap,
}

impl std::fmt::Debug for HttpJsonProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpJsonProvider")
            .field("name", &self.config.name)
            .finish_non_exhaustive()
    }
}

fn cfg_err(msg: impl Into<String>) -> ProviderError {
    ProviderError::Config(msg.into())
}

fn tls_config() -> Result<rustls::ClientConfig, ProviderError> {
    use rustls_platform_verifier::BuilderVerifierExt;
    // The ring backend keeps the build pure Rust (no OpenSSL, no C toolchain for aws-lc), as
    // in the rest of the workspace. rustls deprecates it only for lacking post-quantum key
    // exchange, which reputation lookups do not need.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| cfg_err(format!("TLS: {e}")))?
        .with_platform_verifier()
        .map_err(|e| cfg_err(format!("TLS: {e}")))?
        .with_no_client_auth();
    Ok(config)
}

fn check_pointer(name: &str, p: &Option<String>) -> Result<(), ProviderError> {
    match p {
        Some(p) if !p.is_empty() && !p.starts_with('/') => Err(cfg_err(format!(
            "mapping.{name}: JSON pointer {p:?} must be empty or start with '/'"
        ))),
        _ => Ok(()),
    }
}

impl HttpJsonProvider {
    /// Validates the configuration against `privacy` and builds the HTTP client.
    pub fn new(config: HttpProviderConfig, privacy: &PrivacyConfig) -> Result<Self, ProviderError> {
        if config.name.trim().is_empty() {
            return Err(cfg_err("provider name is empty"));
        }
        // URL: exactly one {ip}, no other placeholder.
        let t = &config.url_template;
        if t.matches("{ip}").count() != 1 {
            return Err(cfg_err("url_template must contain exactly one {ip}"));
        }
        if t.replace("{ip}", "").contains(['{', '}']) {
            return Err(cfg_err(
                "url_template may contain no placeholder other than {ip}",
            ));
        }
        let sample = reqwest::Url::parse(&t.replace("{ip}", "192.0.2.1"))
            .map_err(|e| cfg_err(format!("url_template: {e}")))?;
        match sample.scheme() {
            "https" => {}
            "http" if config.allow_plain_http => {}
            other => return Err(cfg_err(format!("url scheme {other:?} not allowed"))),
        }
        if !sample.username().is_empty() || sample.password().is_some() {
            return Err(cfg_err("credentials belong in `auth`, not in the URL"));
        }
        let method = match config.method {
            HttpMethod::Get => {
                if config.body_template.is_some() {
                    return Err(cfg_err("body_template requires method POST"));
                }
                reqwest::Method::GET
            }
            HttpMethod::Post => {
                match &config.body_template {
                    Some(b) if b.contains("{ip}") => {}
                    _ => return Err(cfg_err("POST requires a body_template containing {ip}")),
                }
                reqwest::Method::POST
            }
        };
        for (name, p) in [
            ("found", &config.mapping.found),
            ("classification", &config.mapping.classification),
            ("tags", &config.mapping.tags),
            ("first_seen", &config.mapping.first_seen),
            ("last_seen", &config.mapping.last_seen),
            ("confidence", &config.mapping.confidence),
            ("reference", &config.mapping.reference),
        ] {
            check_pointer(name, p)?;
        }
        for p in config.mapping.flag_classes.keys() {
            check_pointer("flag_classes", &Some(p.clone()))?;
        }
        if !config.mapping.confidence_scale.is_finite() || config.mapping.confidence_scale <= 0.0 {
            return Err(cfg_err("mapping.confidence_scale must be positive"));
        }

        // Everything that is sent, except the secret itself, is checked for forbidden terms.
        let mut sent: Vec<(&str, String)> = vec![("url_template", config.url_template.clone())];
        if let Some(b) = &config.body_template {
            sent.push(("body_template", b.clone()));
        }
        if let Some(a) = &config.accept {
            sent.push(("accept", a.clone()));
        }
        if let Some(c) = &config.content_type {
            sent.push(("content_type", c.clone()));
        }
        if let Some(a) = &config.auth {
            sent.push(("auth.header", a.header.clone()));
        }
        if let Some(p) = &config.proxy {
            sent.push(("proxy", p.clone()));
        }
        for (field, text) in &sent {
            if let Some(term) = privacy.violation(text) {
                return Err(cfg_err(format!(
                    "{field} of provider {:?} contains the forbidden term {term:?}",
                    config.name
                )));
            }
        }

        let mut headers = HeaderMap::new();
        if let Some(a) = &config.accept {
            headers.insert(
                reqwest::header::ACCEPT,
                HeaderValue::from_str(a).map_err(|e| cfg_err(format!("accept: {e}")))?,
            );
        }
        if config.method == HttpMethod::Post {
            let ct = config.content_type.as_deref().unwrap_or("application/json");
            headers.insert(
                reqwest::header::CONTENT_TYPE,
                HeaderValue::from_str(ct).map_err(|e| cfg_err(format!("content_type: {e}")))?,
            );
        }
        if let Some(a) = &config.auth {
            let value = match (&a.value, &a.value_env) {
                (Some(v), _) => v.expose().to_owned(),
                (None, Some(var)) => std::env::var(var)
                    .map_err(|_| cfg_err(format!("auth.value_env: {var} is not set")))?,
                (None, None) => return Err(cfg_err("auth needs value or value_env")),
            };
            let name = HeaderName::from_bytes(a.header.as_bytes())
                .map_err(|e| cfg_err(format!("auth.header: {e}")))?;
            let mut value = HeaderValue::from_str(&value)
                .map_err(|_| cfg_err("auth value is not a valid header value"))?;
            value.set_sensitive(true);
            headers.insert(name, value);
        }

        let mut builder = reqwest::Client::builder()
            .tls_backend_preconfigured(tls_config()?)
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .http1_only()
            .connect_timeout(Duration::from_millis(config.connect_timeout_ms.max(1)))
            .pool_idle_timeout(Duration::from_secs(30));
        builder = match &config.proxy {
            Some(p) => builder.proxy(
                reqwest::Proxy::all(p.as_str()).map_err(|e| cfg_err(format!("proxy: {e}")))?,
            ),
            None => builder.no_proxy(),
        };
        let client = builder
            .build()
            .map_err(|e| cfg_err(format!("HTTP client: {e}")))?;
        Ok(Self {
            config,
            client,
            method,
            headers,
        })
    }

    /// The configuration.
    pub fn config(&self) -> &HttpProviderConfig {
        &self.config
    }

    async fn fetch(&self, ip: IpAddr) -> Result<ProviderAnswer, ProviderError> {
        let ip_text = ip.to_canonical().to_string();
        let url = self.config.url_template.replace("{ip}", &ip_text);
        let mut req = self
            .client
            .request(self.method.clone(), url)
            .headers(self.headers.clone());
        if let Some(body) = &self.config.body_template {
            req = req.body(body.replace("{ip}", &ip_text));
        }
        let mut resp = req.send().await.map_err(|e| {
            if e.is_timeout() {
                ProviderError::Timeout
            } else {
                ProviderError::Transport(crate::listfmt::shorten(&e.to_string(), 200))
            }
        })?;
        let status = resp.status().as_u16();
        if self.config.not_found_status.contains(&status) {
            return Ok(ProviderAnswer::NotFound);
        }
        if !resp.status().is_success() {
            return Err(ProviderError::Http { status });
        }
        let max = self.config.max_response_bytes;
        if let Some(len) = resp.content_length()
            && len > u64::try_from(max).unwrap_or(u64::MAX)
        {
            return Err(ProviderError::TooLarge(max));
        }
        let mut body: Vec<u8> = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| ProviderError::Transport(crate::listfmt::shorten(&e.to_string(), 200)))?
        {
            if body.len().saturating_add(chunk.len()) > max {
                return Err(ProviderError::TooLarge(max));
            }
            body.extend_from_slice(&chunk);
        }
        let value: Value = serde_json::from_slice(&body)
            .map_err(|e| ProviderError::Malformed(crate::listfmt::shorten(&e.to_string(), 200)))?;
        Ok(map_response(&self.config.mapping, &value, ip))
    }
}

impl Provider for HttpJsonProvider {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn lookup(&self, ip: IpAddr) -> BoxFuture<'_, Result<ProviderAnswer, ProviderError>> {
        Box::pin(self.fetch(ip))
    }
}

fn pointer<'a>(v: &'a Value, p: &Option<String>) -> Option<&'a Value> {
    v.pointer(p.as_deref()?)
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::Bool(true)) => true,
    }
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.is_empty() => Some(crate::listfmt::shorten(s, 256)),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Parses a provider timestamp: RFC 3339, `YYYY-MM-DD`, `YYYY-MM-DD HH:MM:SS`, or Unix
/// seconds (milliseconds when larger than 10^11), as number or numeric text. A year before 0
/// (which the date forms accept with a sign) is refused: RFC 3339 cannot write it, and every
/// document holding one would fail to serialise.
pub fn parse_timestamp(v: &Value) -> Option<OffsetDateTime> {
    any_timestamp(v).filter(|t| (0..=9999).contains(&t.year()))
}

fn any_timestamp(v: &Value) -> Option<OffsetDateTime> {
    use time::format_description::well_known::Rfc3339;
    use time::macros::format_description;
    let from_number = |f: f64| -> Option<OffsetDateTime> {
        if !f.is_finite() || f < 0.0 {
            return None;
        }
        let secs = if f > 1e11 { f / 1000.0 } else { f };
        // Clamped by `from_unix`; the cast saturates.
        Some(crate::timeutil::from_unix(secs as i64))
    };
    match v {
        Value::Number(n) => n.as_f64().and_then(from_number),
        Value::String(s) => {
            let s = s.trim();
            if s.len() > 64 {
                return None;
            }
            if let Ok(t) = OffsetDateTime::parse(s, &Rfc3339) {
                return Some(t);
            }
            if let Ok(t) = time::PrimitiveDateTime::parse(
                s,
                format_description!("[year]-[month]-[day] [hour]:[minute]:[second]"),
            ) {
                return Some(t.assume_utc());
            }
            if let Ok(d) = time::Date::parse(s, format_description!("[year]-[month]-[day]")) {
                return Some(d.midnight().assume_utc());
            }
            s.parse::<f64>().ok().and_then(from_number)
        }
        _ => None,
    }
}

/// Applies a mapping to a JSON response.
pub fn map_response(m: &FieldMapping, v: &Value, ip: IpAddr) -> ProviderAnswer {
    if m.found.is_some() && !truthy(pointer(v, &m.found)) {
        return ProviderAnswer::NotFound;
    }
    let mut facts = ProviderFacts::default();

    if let Some(raw) = pointer(v, &m.classification).and_then(text) {
        let key = raw.to_lowercase();
        facts.classification = m
            .classification_values
            .get(&key)
            .copied()
            .or(match key.as_str() {
                "malicious" => Some(Classification::Malicious),
                "suspicious" => Some(Classification::Suspicious),
                "benign" => Some(Classification::Benign),
                "unknown" => Some(Classification::Unknown),
                _ => None,
            });
        facts.raw_classification = Some(raw);
    }

    match pointer(v, &m.tags) {
        Some(Value::Array(items)) => {
            facts.tags = items.iter().filter_map(text).take(64).collect();
        }
        Some(other) => facts.tags.extend(text(other)),
        None => {}
    }
    facts.tags.dedup();

    facts.first_seen = pointer(v, &m.first_seen).and_then(parse_timestamp);
    facts.last_seen = pointer(v, &m.last_seen).and_then(parse_timestamp);

    facts.confidence = pointer(v, &m.confidence)
        .and_then(|c| match c {
            Value::Number(n) => n.as_f64(),
            Value::String(s) => s.trim().parse::<f64>().ok(),
            _ => None,
        })
        .filter(|f| f.is_finite())
        .map(|f| (f / m.confidence_scale).clamp(0.0, 1.0));

    facts.reference = pointer(v, &m.reference)
        .and_then(|r| match r {
            Value::String(s) if !s.is_empty() => Some(crate::listfmt::shorten(s, 2048)),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .or_else(|| {
            m.reference_template
                .as_ref()
                .map(|t| t.replace("{ip}", &ip.to_canonical().to_string()))
        });

    for tag in &facts.tags {
        let lower = tag.to_lowercase();
        for (t, class) in &m.tag_classes {
            if t.to_lowercase() == lower && !facts.classes.contains(class) {
                facts.classes.push(*class);
            }
        }
    }
    for (p, class) in &m.flag_classes {
        if truthy(v.pointer(p)) && !facts.classes.contains(class) {
            facts.classes.push(*class);
        }
    }
    ProviderAnswer::Found { facts }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ip() -> IpAddr {
        "203.0.113.57".parse().expect("ip")
    }

    fn mapping() -> FieldMapping {
        FieldMapping {
            found: Some("/data/seen".into()),
            classification: Some("/data/verdict".into()),
            classification_values: [("bad".to_string(), Classification::Malicious)].into(),
            tags: Some("/data/tags".into()),
            first_seen: Some("/data/first".into()),
            last_seen: Some("/data/last".into()),
            confidence: Some("/data/score".into()),
            confidence_scale: 100.0,
            reference: None,
            reference_template: Some("https://intel.example/ip/{ip}".into()),
            tag_classes: [("TOR".to_string(), ListClass::Tor)].into(),
            flag_classes: [("/data/vpn".to_string(), ListClass::Vpn)].into(),
        }
    }

    #[test]
    fn maps_fields() {
        let v = json!({"data": {
            "seen": true, "verdict": "BAD", "tags": ["tor", "scanner", 7],
            "first": "2026-01-02", "last": 1_767_312_000_000u64, "score": "85", "vpn": 1
        }});
        let ProviderAnswer::Found { facts } = map_response(&mapping(), &v, ip()) else {
            panic!("expected found");
        };
        assert_eq!(facts.classification, Some(Classification::Malicious));
        assert_eq!(facts.raw_classification.as_deref(), Some("BAD"));
        assert_eq!(facts.tags, vec!["tor", "scanner", "7"]);
        assert_eq!(
            facts.first_seen.map(|t| t.unix_timestamp()),
            Some(1_767_312_000)
        );
        assert_eq!(
            facts.last_seen.map(|t| t.unix_timestamp()),
            Some(1_767_312_000)
        );
        assert_eq!(facts.confidence, Some(0.85));
        assert_eq!(
            facts.reference.as_deref(),
            Some("https://intel.example/ip/203.0.113.57")
        );
        assert_eq!(facts.classes, vec![ListClass::Tor, ListClass::Vpn]);
    }

    #[test]
    fn found_pointer_and_odd_values() {
        let m = mapping();
        assert_eq!(
            map_response(&m, &json!({"data": {"seen": false}}), ip()),
            ProviderAnswer::NotFound
        );
        assert_eq!(
            map_response(&m, &json!([1, 2]), ip()),
            ProviderAnswer::NotFound
        );
        let v = json!({"data": {"seen": "yes", "score": 1e300, "tags": "single", "first": "garbage", "last": -5}});
        let ProviderAnswer::Found { facts } = map_response(&m, &v, ip()) else {
            panic!("expected found");
        };
        assert_eq!(facts.confidence, Some(1.0));
        assert_eq!(facts.tags, vec!["single"]);
        assert_eq!(facts.first_seen, None);
        assert_eq!(facts.last_seen, None);
    }

    #[test]
    fn timestamps() {
        assert_eq!(
            parse_timestamp(&json!("2026-12-14T03:12:44Z")).map(|t| t.unix_timestamp()),
            Some(1_797_217_964)
        );
        assert_eq!(
            parse_timestamp(&json!("2026-12-14 03:12:44")).map(|t| t.unix_timestamp()),
            Some(1_797_217_964)
        );
        assert!(parse_timestamp(&json!(f64::MAX)).is_some());
        // Whatever is accepted can be written out again.
        for text in [
            "-0001-01-01",
            "-9999-12-31 23:59:59",
            "+9999-12-31",
            "0000-01-01",
            "0000-01-01T00:00:00+23:59",
            "9999-12-31T23:59:59-23:59",
        ] {
            let facts = ProviderFacts {
                first_seen: parse_timestamp(&json!(text)),
                ..ProviderFacts::default()
            };
            let written = serde_json::to_string(&facts).expect(text);
            let back: ProviderFacts = serde_json::from_str(&written).expect(text);
            assert_eq!(back.first_seen, facts.first_seen, "{text}");
        }
        assert!(parse_timestamp(&json!({"a": 1})).is_none());
    }

    #[test]
    fn privacy_terms() {
        let p = PrivacyConfig {
            forbidden_terms: vec!["Example Org".into(), "dcy_".into(), " ".into()],
        };
        assert_eq!(p.violation("https://x/?q=EXAMPLE org"), Some("Example Org"));
        assert_eq!(p.violation("https://x/{ip}"), None);
        assert!(format!("{:?}", Secret::new("hunter2")).contains("redacted"));
    }
}
