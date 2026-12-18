//! The standalone text-template API (banners and texts for non-HTTP engines).

use std::sync::Arc;

use rsh_base::{Env, TestEnv};
use rsh_profile::{
    GeneratorRegistry, MemoryStateStore, RenderError, StateTtls, TextInput, TextState,
    TextTemplates,
};

// Illustrative only: not captured from a reference system.
const DOC: &str = r##"
encoders:
  shout: { escape: { "!": "!!" } }
variables:
  host: { fact: host.name }
  seq: { counter: { start: 1, scope: session } }
  token: { random: { chars: { length: 6, alphabet: upper } } }
  stamp: { clock: { format: rfc3339 } }
templates:
  greeting: "220 ${host} ESMTP ready ${stamp}\r\n"
  helo: "250 ${host} Hello ${in.helo | shout} [${in.peer}]\r\n"
  numbered: "#${seq} ${token}"
"##;

fn templates() -> TextTemplates {
    TextTemplates::from_yaml("smtp.yaml", DOC.as_bytes(), &GeneratorRegistry::new())
        .unwrap_or_else(|e| panic!("{e}"))
}

#[tokio::test]
async fn renders_facts_inputs_and_generators() {
    let t = templates();
    assert_eq!(
        t.names().collect::<Vec<_>>(),
        ["greeting", "helo", "numbered"]
    );
    assert_eq!(t.required_facts(), ["host.name"]);
    let env = TestEnv::new(1_772_366_400, 3);
    let facts = serde_json::json!({ "host": { "name": "mx1" } });
    let input = TextInput::new(&env, &facts);
    assert_eq!(
        &t.render("greeting", &input).await.expect("greeting")[..],
        b"220 mx1 ESMTP ready 2026-03-01T12:00:00Z\r\n"
    );
    let inputs: &[(&str, &[u8])] = &[("helo", b"evil!"), ("peer", b"203.0.113.9")];
    let input = TextInput { inputs, ..input };
    assert_eq!(
        &t.render("helo", &input).await.expect("helo")[..],
        b"250 mx1 Hello evil!! [203.0.113.9]\r\n"
    );
    assert!(matches!(
        t.render("nope", &input).await,
        Err(RenderError::UnknownTemplate(_))
    ));
}

#[tokio::test]
async fn stateful_values_need_state() {
    let t = templates();
    let env = Arc::new(TestEnv::new(1_772_366_400, 3));
    let facts = serde_json::json!({ "host": { "name": "mx1" } });
    let input = TextInput::new(env.as_ref(), &facts);
    assert!(matches!(
        t.render("numbered", &input).await,
        Err(RenderError::StateRequired(_))
    ));

    let dyn_env: Arc<dyn Env> = env.clone();
    let store = MemoryStateStore::new(dyn_env, 100);
    let ttls = StateTtls::default();
    let state = TextState {
        store: &store,
        decoy: "dcy-1",
        namespace: "smtp",
        session: "ses-1",
        actor: "actor-1",
        ttls: &ttls,
    };
    let input = TextInput {
        state: Some(state),
        ..input
    };
    let a = t.render("numbered", &input).await.expect("first");
    let b = t.render("numbered", &input).await.expect("second");
    assert!(
        a.starts_with(b"#1 ") && b.starts_with(b"#2 "),
        "{a:?} {b:?}"
    );
    assert_eq!(a.len(), 9);
    assert!(a[3..].iter().all(u8::is_ascii_uppercase));
}

#[tokio::test]
async fn missing_fact_is_an_error() {
    let t = templates();
    let env = TestEnv::default();
    let facts = serde_json::json!({});
    let r = t.render("greeting", &TextInput::new(&env, &facts)).await;
    assert!(matches!(r, Err(RenderError::Fact(p)) if p == "host.name"));
}

#[test]
fn compile_errors_are_located() {
    let reg = GeneratorRegistry::new();
    let e = TextTemplates::from_yaml("t.yaml", b"templates:\n  a: \"${req.path}\"\n", &reg)
        .expect_err("request is not available");
    assert!(e.mentions("request is not available"), "{e}");
    assert!(e.mentions("templates.a"), "{e}");

    let e = TextTemplates::from_yaml("t.yaml", b"templates: {}\nextra: 1\n", &reg)
        .expect_err("unknown field");
    let d = e.errors().next().expect("error");
    assert_eq!(d.location.file, "t.yaml");
    assert_eq!(d.location.line, Some(2));
}

/// A registered extension generator: `ext: { kind: shout, params: { word: … } }`.
#[derive(Debug)]
struct Shout(String);

impl rsh_profile::Generator for Shout {
    fn generate(&self, ctx: &rsh_profile::GenContext<'_>) -> Result<Vec<u8>, String> {
        let host = ctx.facts["host"]["name"].as_str().ok_or("no host")?;
        Ok(format!("{}@{host}", self.0.to_uppercase()).into_bytes())
    }
}

struct ShoutFactory;

impl rsh_profile::GeneratorFactory for ShoutFactory {
    fn build(&self, params: &serde_json::Value) -> Result<Arc<dyn rsh_profile::Generator>, String> {
        let w = params["word"].as_str().ok_or("`word` is required")?;
        Ok(Arc::new(Shout(w.to_owned())))
    }
}

#[tokio::test]
async fn extension_generators() {
    let mut reg = GeneratorRegistry::new();
    reg.register("shout", Arc::new(ShoutFactory));
    assert!(reg.kinds().any(|k| k == "shout"));
    let doc = b"variables:\n  s: { ext: { kind: shout, params: { word: hi } } }\ntemplates:\n  t: \"${s}!\"\n";
    let t = TextTemplates::from_yaml("x.yaml", doc, &reg).unwrap_or_else(|e| panic!("{e}"));
    let env = TestEnv::default();
    let facts = serde_json::json!({ "host": { "name": "mx1" } });
    assert_eq!(
        &t.render("t", &TextInput::new(&env, &facts))
            .await
            .expect("render")[..],
        b"HI@mx1!"
    );
    let facts = serde_json::json!({});
    assert!(matches!(
        t.render("t", &TextInput::new(&env, &facts)).await,
        Err(RenderError::Generator { name, .. }) if name == "shout"
    ));

    // Unknown kind and bad parameters are load-time errors.
    let e =
        TextTemplates::from_yaml("x.yaml", doc, &GeneratorRegistry::new()).expect_err("unknown");
    assert!(e.mentions("shout"), "{e}");
    let bad = b"variables:\n  s: { ext: { kind: shout } }\ntemplates:\n  t: \"${s}\"\n";
    let e = TextTemplates::from_yaml("x.yaml", bad, &reg).expect_err("bad params");
    assert!(e.mentions("`word` is required"), "{e}");
}
