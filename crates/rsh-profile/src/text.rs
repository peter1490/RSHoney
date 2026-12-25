//! A small, protocol-neutral template API for banners and other texts.
//!
//! Engines that are not HTTP (SSH banners, SMTP greetings, FTP replies) render their persona
//! strings with the same language as profile responses: persona facts, generators, and
//! caller-supplied inputs (`${in.<name>}`) with encoders. See `FORMAT.md`, "Text templates".

use std::sync::Arc;

use bytes::Bytes;
use rsh_base::{ConnInfo, Env};

use crate::bundle::parse_yaml;
use crate::compile::{CompiledTexts, compile_texts};
use crate::error::{BundleError, RenderError};
use crate::generators::GeneratorRegistry;
use crate::model::Limits;
use crate::render::{RenderCtx, RenderEnv, ScopeIds, StateTtls};
use crate::spec::TextTemplatesSpec;
use crate::state::StateStore;

/// State for stateful text variables (`scope: session|actor|decoy`, counters).
#[derive(Clone, Copy)]
pub struct TextState<'a> {
    pub store: &'a dyn StateStore,
    pub decoy: &'a str,
    /// Namespace that keeps keys of different template sets apart (stands in for a profile id).
    pub namespace: &'a str,
    pub session: &'a str,
    pub actor: &'a str,
    pub ttls: &'a StateTtls,
}

impl std::fmt::Debug for TextState<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TextState")
            .field("decoy", &self.decoy)
            .field("namespace", &self.namespace)
            .field("session", &self.session)
            .field("actor", &self.actor)
            .finish_non_exhaustive()
    }
}

/// Everything one rendering may read.
#[derive(Clone, Copy)]
pub struct TextInput<'a> {
    pub env: &'a dyn Env,
    pub facts: &'a serde_json::Value,
    /// Values readable as `${in.<name>}`; the first entry with a name wins.
    pub inputs: &'a [(&'a str, &'a [u8])],
    pub conn: Option<&'a ConnInfo>,
    /// Without state, rendering a stateful variable fails with [`RenderError::StateRequired`].
    pub state: Option<TextState<'a>>,
}

impl std::fmt::Debug for TextInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TextInput")
            .field("inputs", &self.inputs.len())
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl<'a> TextInput<'a> {
    /// Facts and environment only.
    pub fn new(env: &'a dyn Env, facts: &'a serde_json::Value) -> Self {
        Self {
            env,
            facts,
            inputs: &[],
            conn: None,
            state: None,
        }
    }
}

/// A compiled set of text templates.
pub struct TextTemplates {
    compiled: Arc<CompiledTexts>,
    limits: Limits,
}

impl std::fmt::Debug for TextTemplates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TextTemplates")
            .field("names", &self.names().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl TextTemplates {
    /// Parses and compiles a YAML document (`encoders`, `variables`, `templates`).
    /// `file` names the source in diagnostics.
    pub fn from_yaml(
        file: &str,
        src: &[u8],
        registry: &GeneratorRegistry,
    ) -> Result<Self, BundleError> {
        let spec: TextTemplatesSpec = parse_yaml(file, src).map_err(|d| BundleError {
            diagnostics: vec![d],
        })?;
        Self::from_spec(file, &spec, registry)
    }

    /// Compiles an already-deserialised specification.
    pub fn from_spec(
        file: &str,
        spec: &TextTemplatesSpec,
        registry: &GeneratorRegistry,
    ) -> Result<Self, BundleError> {
        let compiled = compile_texts(spec, registry, file)
            .map_err(|diagnostics| BundleError { diagnostics })?;
        Ok(Self {
            compiled: Arc::new(compiled),
            limits: Limits::default(),
        })
    }

    /// Replaces the rendering limits.
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Template names, in declaration order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.compiled.texts.keys().map(String::as_str)
    }

    /// Persona facts the templates and variables read, as dotted paths.
    pub fn required_facts(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut push = |s: &crate::template::Source| {
            if let crate::template::Source::Fact(p) = s {
                out.push(p.dotted.clone());
            }
        };
        for (t, _) in self.compiled.texts.values() {
            t.walk(&mut push);
        }
        for v in &self.compiled.vars {
            v.generator.walk(&mut push);
        }
        out.sort();
        out.dedup();
        out
    }

    /// Renders template `name`.
    pub async fn render(&self, name: &str, input: &TextInput<'_>) -> Result<Bytes, RenderError> {
        let (t, stateful) = self
            .compiled
            .texts
            .get(name)
            .ok_or_else(|| RenderError::UnknownTemplate(name.to_owned()))?;
        let ids = match &input.state {
            Some(s) => ScopeIds {
                decoy: s.decoy.to_owned(),
                profile: s.namespace.to_owned(),
                session: s.session.to_owned(),
                actor: s.actor.to_owned(),
            },
            None => ScopeIds::default(),
        };
        let re = RenderEnv {
            env: input.env,
            facts: input.facts,
            vars: &self.compiled.vars,
            encoders: &self.compiled.encoders,
            honeytokens: &[],
            honeytoken_source: None,
            limits: &self.limits,
            pin_reference: false,
        };
        let mut ctx = RenderCtx::new(re, &ids);
        ctx.conn = input.conn;
        ctx.inputs = input.inputs;
        if let Some(s) = &input.state {
            ctx.prefetch(s.store, s.ttls, stateful).await?;
        }
        ctx.render(t).map(Bytes::from)
    }
}
