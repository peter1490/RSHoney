//! NTLM/Negotiate verdicts handed to the profile runtime.
//!
//! The HTTP session steps the NTLM/Negotiate token exchange itself, before the runtime answers
//! the request. For the profile's routes to depend on it (`when: { auth: { state: accepted,
//! extractor: <id> } }`), the session gives the runtime the request's verdict
//! ([`RequestExtras`], rsh-profile FORMAT.md §7.5) under each mechanism named in
//! `http.ntlm_verdict_mechanisms`. An extractor of such a mechanism (best written
//! `scheme: { external: {} }`) takes the verdict instead of reading fields, and the honey
//! accounts are not asked:
//!
//! - the exchange completed: `accepted` or `rejected`, with its captured credential;
//! - it goes on: `challenged`, `${auth.challenge}` being the server's token;
//! - the token was refused or did not decode: `failed` (`malformed`);
//! - another `Authorization` header, or a request no exchange is run for (HTTP/2, no NTLM
//!   persona): `failed` (`unsupported`);
//! - no `Authorization` header: no verdict.

use rsh_profile::{AuthVerdict, RequestExtras};

/// The mechanisms whose extractors take the NTLM exchange's verdict.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerdictMechanisms(Vec<String>);

impl VerdictMechanisms {
    /// The given mechanism names.
    pub fn new(names: &[String]) -> Self {
        Self(names.to_vec())
    }

    /// Whether `mechanism` is one of them (ASCII case ignored).
    pub fn contains(&self, mechanism: &str) -> bool {
        self.0.iter().any(|m| m.eq_ignore_ascii_case(mechanism))
    }

    /// What the runtime is given with a request: `verdict` under every mechanism. The runtime
    /// keeps at most [`rsh_profile::MAX_EXTERNAL_VERDICTS`] of them.
    pub fn extras(&self, verdict: Option<AuthVerdict>) -> RequestExtras {
        let mut extras = RequestExtras::new();
        if let Some(v) = verdict {
            for m in &self.0 {
                extras.push_verdict(m.clone(), v.clone());
            }
        }
        extras
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_profile::spec::AuthFailureSpec;

    #[test]
    fn a_verdict_is_given_under_every_mechanism() {
        let m = VerdictMechanisms::new(&["ntlm".into(), "negotiate".into()]);
        assert!(m.contains("NTLM"));
        assert!(!m.contains("basic"));
        let v = AuthVerdict::Failed {
            failure: AuthFailureSpec::Unsupported,
        };
        let extras = m.extras(Some(v.clone()));
        let named: Vec<&str> = extras
            .verdicts()
            .iter()
            .map(|x| x.mechanism.as_str())
            .collect();
        assert_eq!(named, ["ntlm", "negotiate"]);
        assert!(extras.verdicts().iter().all(|x| x.verdict == v));
        assert!(m.extras(None).verdicts().is_empty());
        assert!(
            VerdictMechanisms::default()
                .extras(Some(v))
                .verdicts()
                .is_empty()
        );
    }
}
