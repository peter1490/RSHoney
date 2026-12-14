//! Template rendering for prompts, errors, help layouts and command output.
//!
//! Templates use the Jinja syntax implemented by `minijinja` (loops, conditionals, macros,
//! filters). They are **dialect data**, written by engineers from lab captures; attacker
//! input only ever reaches a template as a *value* in the render context, never as template
//! source, so there is no template injection path.
//!
//! Extra filters available to every template:
//!
//! | Filter | Meaning |
//! |---|---|
//! | `ljust(width)` / `rjust(width)` | pad with spaces to `width` characters (left/right aligned) |
//! | `strftime(fmt, tz_offset_secs=0, tz_name="UTC")` | format Unix seconds, see [`crate::timefmt`] |
//! | `octal(width=0)` | integer in octal, zero-padded to `width` |
//! | `hexstr(width=0)` | integer in lower-case hexadecimal, zero-padded to `width` |
//!
//! Every render context of a session carries `secret(placement, default=none)`, a callable
//! that asks the [`crate::hooks::HoneytokenHook`] for a traceable value placed under
//! `placement` (see [`SecretFn`]).

use std::fmt;
use std::sync::{Arc, Mutex};

use indexmap::IndexMap;
use minijinja::value::{Object, Value};
use minijinja::{Environment, Error, ErrorKind, State, UndefinedBehavior};
use serde::{Deserialize, Serialize};

use crate::error::DialectError;
use crate::hooks::{HoneytokenHook, SecretRequest};
use crate::timefmt::{Locale, strftime};

/// How undefined variables behave in a dialect's templates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UndefinedMode {
    /// Any use of an undefined value is a render error (the command becomes a miss).
    Strict,
    /// Undefined prints as empty; attribute access on it fails.
    Lenient,
    /// Undefined prints as empty and attribute chains on it stay undefined.
    #[default]
    Chainable,
}

/// Template syntax options of a dialect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TemplateSyntax {
    /// Remove the first newline after a block tag.
    pub trim_blocks: bool,
    /// Strip whitespace before a block tag on its line.
    pub lstrip_blocks: bool,
    /// Keep the final newline of a template.
    pub keep_trailing_newline: bool,
    pub undefined: UndefinedMode,
}

impl Default for TemplateSyntax {
    fn default() -> Self {
        Self {
            trim_blocks: true,
            lstrip_blocks: true,
            keep_trailing_newline: true,
            undefined: UndefinedMode::Chainable,
        }
    }
}

/// A template failed to render (undefined value in strict mode, fuel exhausted, missing
/// honeytoken without default…). The caller treats the command as a miss.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("template {template}: {detail}")]
pub struct RenderError {
    pub template: String,
    pub detail: String,
}

/// The compiled templates of one dialect. Cheap to share (`Arc`) between sessions.
pub struct Templates {
    env: Environment<'static>,
}

impl fmt::Debug for Templates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Templates")
            .field("named", &self.env.templates().count())
            .finish()
    }
}

const MAX_PAD: usize = 4096;

fn pad(value: &Value, width: usize, right: bool) -> String {
    let s = value.to_string();
    let width = width.min(MAX_PAD);
    let len = s.chars().count();
    if len >= width {
        return s;
    }
    let fill = " ".repeat(width - len);
    if right { fill + &s } else { s + &fill }
}

impl Templates {
    /// Compiles `named` templates with `syntax`. `fuel` bounds each render.
    pub fn new(
        named: &IndexMap<String, String>,
        syntax: &TemplateSyntax,
        fuel: u64,
        locale: &Locale,
    ) -> Result<Self, DialectError> {
        let mut env = Environment::new();
        let cfg = minijinja::syntax::SyntaxConfig::builder()
            .trim_blocks(syntax.trim_blocks)
            .lstrip_blocks(syntax.lstrip_blocks)
            .keep_trailing_newline(syntax.keep_trailing_newline)
            .build()
            .map_err(|e| DialectError::new("syntax", e.to_string()))?;
        env.set_syntax(cfg);
        env.set_undefined_behavior(match syntax.undefined {
            UndefinedMode::Strict => UndefinedBehavior::Strict,
            UndefinedMode::Lenient => UndefinedBehavior::Lenient,
            UndefinedMode::Chainable => UndefinedBehavior::Chainable,
        });
        env.set_auto_escape_callback(|_| minijinja::AutoEscape::None);
        env.set_fuel(Some(fuel));
        env.set_recursion_limit(64);
        env.add_filter("ljust", |v: Value, w: usize| pad(&v, w, false));
        env.add_filter("rjust", |v: Value, w: usize| pad(&v, w, true));
        env.add_filter("octal", |v: i64, w: Option<usize>| {
            format!("{:0width$o}", v, width = w.unwrap_or(0).min(64))
        });
        env.add_filter("hexstr", |v: i64, w: Option<usize>| {
            format!("{:0width$x}", v, width = w.unwrap_or(0).min(64))
        });
        let loc = locale.clone();
        env.add_filter(
            "strftime",
            move |ts: i64, fmt: String, off: Option<i64>, tz: Option<String>| {
                if fmt.len() > 256 {
                    return Err(Error::new(ErrorKind::InvalidOperation, "format too long"));
                }
                Ok(strftime(
                    ts,
                    &fmt,
                    off.unwrap_or(0),
                    tz.as_deref().unwrap_or("UTC"),
                    &loc,
                ))
            },
        );
        for (name, src) in named {
            env.add_template_owned(name.clone(), src.clone())
                .map_err(|e| DialectError::new(format!("templates.{name}"), e.to_string()))?;
        }
        Ok(Self { env })
    }

    /// Whether a named template exists.
    pub fn has(&self, name: &str) -> bool {
        self.env.get_template(name).is_ok()
    }

    /// Checks that an inline template compiles (used at dialect load).
    pub fn check_inline(&self, src: &str, location: &str) -> Result<(), DialectError> {
        self.env
            .template_from_str(src)
            .map(|_| ())
            .map_err(|e| DialectError::new(location, e.to_string()))
    }

    /// Checks that an expression compiles (used at dialect load).
    pub fn check_expr(&self, expr: &str, location: &str) -> Result<(), DialectError> {
        self.env
            .compile_expression(expr)
            .map(|_| ())
            .map_err(|e| DialectError::new(location, e.to_string()))
    }

    /// Renders the named template.
    pub fn render_named(&self, name: &str, ctx: &Value) -> Result<String, RenderError> {
        let err = |e: Error| RenderError {
            template: name.to_owned(),
            detail: e.to_string(),
        };
        self.env
            .get_template(name)
            .map_err(err)?
            .render(ctx)
            .map_err(err)
    }

    /// Renders an inline template source.
    pub fn render_inline(&self, src: &str, ctx: &Value) -> Result<String, RenderError> {
        self.env.render_str(src, ctx).map_err(|e| RenderError {
            template: abbreviate(src),
            detail: e.to_string(),
        })
    }

    /// Evaluates an expression for truthiness.
    pub fn eval_bool(&self, expr: &str, ctx: &Value) -> Result<bool, RenderError> {
        let err = |e: Error| RenderError {
            template: abbreviate(expr),
            detail: e.to_string(),
        };
        let e = self.env.compile_expression(expr).map_err(err)?;
        Ok(e.eval(ctx).map_err(err)?.is_true())
    }
}

fn abbreviate(src: &str) -> String {
    let mut s: String = src.chars().take(60).collect();
    if src.chars().count() > 60 {
        s.push('…');
    }
    s
}

/// Converts any serialisable value into a template value.
pub fn to_value<T: Serialize>(v: &T) -> Value {
    Value::from(minijinja::value::Serde(v))
}

/// The `secret(placement, default=none)` callable placed in every render context.
///
/// It asks the session's [`HoneytokenHook`] for the value of `placement` and remembers which
/// placements were served so the session can report them as events.
pub struct SecretFn {
    hook: Arc<dyn HoneytokenHook>,
    decoy_id: String,
    session_id: String,
    served: Mutex<Vec<String>>,
}

impl fmt::Debug for SecretFn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretFn")
            .field("decoy_id", &self.decoy_id)
            .finish()
    }
}

impl SecretFn {
    /// A callable bound to one session.
    pub fn new(hook: Arc<dyn HoneytokenHook>, decoy_id: &str, session_id: &str) -> Arc<Self> {
        Arc::new(Self {
            hook,
            decoy_id: decoy_id.to_owned(),
            session_id: session_id.to_owned(),
            served: Mutex::new(Vec::new()),
        })
    }

    /// Placements served since the last call (and forgets them).
    pub fn take_served(&self) -> Vec<String> {
        let mut g = self.served.lock().unwrap_or_else(|p| p.into_inner());
        std::mem::take(&mut *g)
    }
}

impl Object for SecretFn {
    fn call(self: &Arc<Self>, _state: &mut State<'_, '_>, args: &[Value]) -> Result<Value, Error> {
        let placement = args
            .first()
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::new(ErrorKind::MissingArgument, "secret(placement)"))?;
        let req = SecretRequest {
            placement,
            decoy_id: &self.decoy_id,
            session_id: &self.session_id,
        };
        match self.hook.secret(&req) {
            Some(v) => {
                let mut g = self.served.lock().unwrap_or_else(|p| p.into_inner());
                if g.len() < 1024 {
                    g.push(placement.to_owned());
                }
                Ok(Value::from(v))
            }
            None => match args.get(1) {
                Some(d) if !d.is_none() && !d.is_undefined() => Ok(d.clone()),
                _ => Err(Error::new(
                    ErrorKind::InvalidOperation,
                    format!("no honeytoken for placement {placement:?}"),
                )),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn templates(named: &[(&str, &str)]) -> Templates {
        let m: IndexMap<String, String> = named
            .iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect();
        Templates::new(&m, &TemplateSyntax::default(), 100_000, &Locale::default()).unwrap()
    }

    #[test]
    fn filters_and_loops() {
        let t = templates(&[(
            "t",
            "{% for i in items %}{{ i.n | ljust(6) }}|{{ i.v | rjust(4) }}\n{% endfor %}",
        )]);
        let ctx = to_value(
            &serde_json::json!({"items": [{"n": "ab", "v": 7}, {"n": "abcdefgh", "v": 12345}]}),
        );
        assert_eq!(
            t.render_named("t", &ctx).unwrap(),
            "ab    |   7\nabcdefgh|12345\n"
        );
        let ctx = to_value(&serde_json::json!({"m": 0o755, "t": 0}));
        assert_eq!(
            t.render_inline("{{ m | octal(4) }} {{ t | strftime('%Y') }}", &ctx)
                .unwrap(),
            "0755 1970"
        );
    }

    #[test]
    fn fuel_bounds_runaway_templates() {
        let t = templates(&[(
            "loop",
            "{% for i in range(100000) %}{% for j in range(100000) %}x{% endfor %}{% endfor %}",
        )]);
        assert!(t.render_named("loop", &Value::from(())).is_err());
    }

    #[test]
    fn attacker_values_are_not_templates() {
        let t = templates(&[("t", "{{ v }}")]);
        let ctx = to_value(&serde_json::json!({"v": "{{ 7 * 7 }}{% for x in range(9) %}"}));
        assert_eq!(
            t.render_named("t", &ctx).unwrap(),
            "{{ 7 * 7 }}{% for x in range(9) %}"
        );
    }

    struct OneToken;
    impl HoneytokenHook for OneToken {
        fn secret(&self, req: &SecretRequest<'_>) -> Option<String> {
            (req.placement == "admin").then(|| "HT-1234".to_owned())
        }
    }

    #[test]
    fn secret_callable() {
        let t = templates(&[]);
        let f = SecretFn::new(Arc::new(OneToken), "d", "s");
        let mut m = BTreeMap::new();
        m.insert("secret", Value::from_dyn_object(f.clone()));
        let ctx = Value::from(m);
        assert_eq!(
            t.render_inline("{{ secret('admin') }} {{ secret('other', 'dflt') }}", &ctx)
                .unwrap(),
            "HT-1234 dflt"
        );
        assert_eq!(f.take_served(), vec!["admin".to_owned()]);
        assert!(t.render_inline("{{ secret('other') }}", &ctx).is_err());
    }
}
