//! The lines behind list matches, as the lists' sources wrote them.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::ip;
use rsh_base::{BoxFuture, TestEnv};
use rsh_enrich::{
    EnrichConfig, Enricher, FetchError, FetchRequest, FetchResponse, ListFetcher, ListLine,
};

fn line(list: &str, number: usize, text: &str) -> ListLine {
    ListLine {
        list: list.into(),
        line: number,
        text: text.into(),
    }
}

struct Serves(&'static str);

impl ListFetcher for Serves {
    fn fetch<'a>(
        &'a self,
        _: &'a FetchRequest,
    ) -> BoxFuture<'a, Result<FetchResponse, FetchError>> {
        Box::pin(async move {
            Ok(FetchResponse::Content {
                body: self.0.as_bytes().to_vec(),
                etag: None,
                last_modified: None,
            })
        })
    }
}

#[tokio::test]
async fn the_original_lines_are_kept_across_refreshes() {
    let dir = tempfile::tempdir().expect("tmp");
    let fixed = dir.path().join("fixed.txt");
    std::fs::write(
        &fixed,
        "# office\n10.1.0.0/16 ; lab\n10.1.2.5-10.1.2.9 # printers\nAS64500\n",
    )
    .expect("write");
    let moving = dir.path().join("moving.txt");
    std::fs::write(&moving, "10.1.2.7\n").expect("write");
    let large = dir.path().join("large.txt");
    std::fs::write(&large, "10.1.2.7/32\n").expect("write");
    let config: EnrichConfig = serde_yaml_ng::from_str(&format!(
        "lists:
  - {{ name: fixed, source: f, class: other, path: {fixed:?} }}
  - {{ name: moving, source: m, class: other, path: {moving:?},
      refresh: {{ location: x, every_secs: 60, jitter_percent: 0, min_entries: 1 }} }}
  - {{ name: large, source: l, class: other, path: {large:?}, keep_lines_bytes: 4 }}
",
    ))
    .expect("config");
    let env = Arc::new(TestEnv::default());
    let e = Enricher::builder(config, env.clone())
        .load_configured()
        .expect("load")
        .build()
        .expect("build");
    let ranged = line("fixed", 3, "10.1.2.5-10.1.2.9 # printers");
    let prefix = line("fixed", 2, "10.1.0.0/16 ; lab");
    let before = e.list_lines(ip("10.1.2.7"), 10);
    assert_eq!(
        before,
        [
            prefix.clone(),
            ranged.clone(),
            line("moving", 1, "10.1.2.7")
        ]
    );
    assert_eq!(e.list_lines(ip("10.1.2.7"), 1).len(), 2, "one per list");
    assert_eq!(e.list_lines(ip("::ffff:10.1.2.7"), 10), before);
    assert!(e.list_lines(ip("10.2.0.1"), 10).is_empty());

    env.advance(Duration::from_secs(120));
    let reports = e
        .refresh_lists(&Serves("\u{feff}# new\r\n10.1.2.0/24   # fresh\r\n"))
        .await;
    assert_eq!(reports.len(), 1, "{reports:?}");
    let after = e.list_lines(ip("10.1.2.7"), 10);
    assert_eq!(
        after,
        [prefix, ranged, line("moving", 2, "10.1.2.0/24   # fresh")],
        "{reports:?}"
    );
    // A snapshot the caller built has no source text.
    e.replace_lists((*e.lists()).clone());
    assert!(e.list_lines(ip("10.1.2.7"), 10).is_empty());
}
