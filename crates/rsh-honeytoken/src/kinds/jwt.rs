//! JSON web tokens signed with a decoy key (HS256/384/512).
//!
//! The envelope lives in the `jti` claim (any text format the product uses for it); header
//! and claims, their order and literal values come from the descriptor. Recognition needs no
//! JWT-specific code: the scanner base64url-decodes the payload segment and finds the `jti`
//! carrier in the JSON. `iat`/`nbf` fall at a deterministic offset inside the placement's
//! issue week and `exp = iat + lifetime`, so re-minting gives the same token.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha384, Sha512};

use crate::envelope::{SECONDS_PER_WEEK, Tier};
use crate::error::{HoneytokenError, Result};
use crate::kind::{AssembleContext, Assembled, Carrier, CarrierDomain, TokenKind, check_ident};
use crate::spec::FormatSpec;
use crate::types::KindClass;

/// Label of the derived signing key (see `Minter::kind_secret`).
pub const JWT_SIGNING_LABEL: &str = "jwt-signing";

/// HMAC algorithm of the signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JwtAlgorithm {
    /// HMAC-SHA-256.
    HS256,
    /// HMAC-SHA-384.
    HS384,
    /// HMAC-SHA-512.
    HS512,
}

impl JwtAlgorithm {
    fn name(self) -> &'static str {
        match self {
            JwtAlgorithm::HS256 => "HS256",
            JwtAlgorithm::HS384 => "HS384",
            JwtAlgorithm::HS512 => "HS512",
        }
    }

    fn sign(self, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        fn run<M: Mac + KeyInit>(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
            let mut m = <M as KeyInit>::new_from_slice(key)
                .map_err(|_| HoneytokenError::Internal("HMAC rejected key".into()))?;
            m.update(data);
            Ok(m.finalize().into_bytes().to_vec())
        }
        match self {
            JwtAlgorithm::HS256 => run::<Hmac<Sha256>>(key, data),
            JwtAlgorithm::HS384 => run::<Hmac<Sha384>>(key, data),
            JwtAlgorithm::HS512 => run::<Hmac<Sha512>>(key, data),
        }
    }
}

/// Generated claim values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimSource {
    /// The envelope carrier (string).
    Jti,
    /// Issue time (number).
    IssuedAt,
    /// Not-before time, equal to the issue time (number).
    NotBefore,
    /// Issue time plus `lifetime_secs` (number).
    Expiry,
}

/// One JSON member: a literal `value` or a generated one (`from`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JsonField {
    /// Member name.
    pub name: String,
    /// Literal value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    /// Generated value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<ClaimSource>,
}

impl JsonField {
    /// A literal member.
    pub fn literal(name: &str, value: serde_json::Value) -> Self {
        Self {
            name: name.to_owned(),
            value: Some(value),
            from: None,
        }
    }

    /// A generated member.
    pub fn generated(name: &str, from: ClaimSource) -> Self {
        Self {
            name: name.to_owned(),
            value: None,
            from: Some(from),
        }
    }
}

/// Descriptor of a JWT kind.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JwtSpec {
    /// Kind id.
    pub id: String,
    /// Format of the `jti` claim (the carrier).
    pub jti: FormatSpec,
    /// Force the carrier's tier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti_tier: Option<Tier>,
    /// Signature algorithm.
    pub algorithm: JwtAlgorithm,
    /// Header members in order; must contain `alg` equal to the algorithm.
    pub header: Vec<JsonField>,
    /// Claims in order; exactly one must be generated from `jti`.
    pub claims: Vec<JsonField>,
    /// `exp − iat`.
    pub lifetime_secs: u64,
    /// The decoy application's signing secret (UTF-8). When absent, a per-kind key is derived
    /// from the platform key (`Minter::kind_secret(kind, key, "jwt-signing", 32)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_secret: Option<String>,
}

/// The JWT kind.
#[derive(Debug)]
pub struct JwtKind {
    spec: JwtSpec,
    carriers: Vec<Carrier>,
}

impl JwtKind {
    /// Validates the descriptor.
    pub fn new(spec: &JwtSpec) -> Result<Self> {
        check_ident("kind id", &spec.id)?;
        let err = |m: &str| {
            Err(HoneytokenError::Descriptor(format!(
                "jwt `{}`: {m}",
                spec.id
            )))
        };
        let alg_ok = spec.header.iter().any(|f| {
            f.name == "alg"
                && f.value.as_ref().and_then(|v| v.as_str()) == Some(spec.algorithm.name())
        });
        if !alg_ok {
            return err("header must contain `alg` equal to the algorithm");
        }
        if spec
            .header
            .iter()
            .any(|f| f.value.is_none() || f.from.is_some())
        {
            return err("header members must be literal");
        }
        for fields in [&spec.header, &spec.claims] {
            for (i, f) in fields.iter().enumerate() {
                if f.value.is_some() == f.from.is_some() {
                    return err(&format!(
                        "member `{}` needs exactly one of value/from",
                        f.name
                    ));
                }
                if fields.iter().skip(i + 1).any(|o| o.name == f.name) {
                    return err(&format!("member `{}` repeated", f.name));
                }
            }
        }
        if spec
            .claims
            .iter()
            .filter(|f| f.from == Some(ClaimSource::Jti))
            .count()
            != 1
        {
            return err("exactly one claim must come from `jti`");
        }
        if spec.lifetime_secs > 100 * 365 * 86_400 {
            return err("lifetime too long");
        }
        let format = spec.jti.build()?;
        Ok(Self {
            spec: spec.clone(),
            carriers: vec![Carrier {
                role: "jti".into(),
                domain: CarrierDomain::Text(format),
                tier: spec.jti_tier,
                free_text: true,
            }],
        })
    }
}

fn compact(fields: &[JsonField], jti: &str, iat: u64, exp: u64) -> Result<String> {
    let mut out = String::from("{");
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let name =
            serde_json::to_string(&f.name).map_err(|e| HoneytokenError::Internal(e.to_string()))?;
        let value = match (&f.value, f.from) {
            (Some(v), _) => serde_json::to_string(v),
            (None, Some(ClaimSource::Jti)) => serde_json::to_string(jti),
            (None, Some(ClaimSource::IssuedAt | ClaimSource::NotBefore)) => {
                serde_json::to_string(&iat)
            }
            (None, Some(ClaimSource::Expiry)) => serde_json::to_string(&exp),
            (None, None) => Ok("null".to_owned()),
        }
        .map_err(|e| HoneytokenError::Internal(e.to_string()))?;
        out.push_str(&name);
        out.push(':');
        out.push_str(&value);
    }
    out.push('}');
    Ok(out)
}

impl TokenKind for JwtKind {
    fn id(&self) -> &str {
        &self.spec.id
    }

    fn class(&self) -> KindClass {
        KindClass::Jwt
    }

    fn carriers(&self) -> &[Carrier] {
        &self.carriers
    }

    fn assemble(&self, ctx: &AssembleContext<'_>) -> Result<Assembled> {
        let jti = ctx
            .text("jti")
            .ok_or_else(|| HoneytokenError::Internal("missing jti".into()))?;
        let jitter = ctx.filler("iat", 8);
        let mut arr = [0u8; 8];
        arr.copy_from_slice(jitter.get(..8).unwrap_or(&[0; 8]));
        let iat = ctx
            .issued_unix()
            .saturating_add(u64::from_be_bytes(arr) % SECONDS_PER_WEEK);
        let exp = iat.saturating_add(self.spec.lifetime_secs);
        let header = compact(&self.spec.header, jti, iat, exp)?;
        let claims = compact(&self.spec.claims, jti, iat, exp)?;
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.as_bytes()),
            URL_SAFE_NO_PAD.encode(claims.as_bytes())
        );
        let key = match &self.spec.signing_secret {
            Some(s) => s.as_bytes().to_vec(),
            None => ctx.kind_secret(JWT_SIGNING_LABEL, 32),
        };
        let sig = self.spec.algorithm.sign(&key, signing_input.as_bytes())?;
        Ok(Assembled {
            value: format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig)),
            extra_exact: Vec::new(),
        })
    }
}
