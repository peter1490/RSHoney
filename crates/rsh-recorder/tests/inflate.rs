//! Decoded companions of compressed streams (`inflate_from`, `inflated.pcapng`), checked with
//! a captured IMAP `COMPRESS=DEFLATE` session (see
//! `fixtures/captured-dovecot-2.4.1-compress/PROVENANCE.md`), a stream written by zlib
//! (`fixtures/zlib-1.3-stream/`), damaged input, decompression bombs, late marks and gaps.

mod common;

use std::sync::Arc;

use common::*;
use proptest::prelude::*;
use rsh_base::{ConnInfo, Env, TestEnv};
use rsh_recorder::*;
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

#[derive(Deserialize)]
struct Line {
    #[serde(default)]
    dir: String,
    hex: String,
}

fn lines(file: &str) -> Vec<(String, Vec<u8>)> {
    let path = format!("{FIXTURES}/{file}");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .lines()
        .map(|l| {
            let l: Line = serde_json::from_str(l).unwrap();
            (l.dir, hex::decode(l.hex).unwrap())
        })
        .collect()
}

fn fixture(file: &str) -> Vec<u8> {
    let path = format!("{FIXTURES}/{file}");
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// One step of a connection: bytes the peer sent, or bytes the decoy wrote.
#[derive(Clone, Debug)]
enum Step {
    In(Vec<u8>),
    Out(Vec<u8>),
}

fn steps_of_capture() -> Vec<Step> {
    lines("captured-dovecot-2.4.1-compress/chunks.jsonl")
        .into_iter()
        .map(|(dir, data)| match dir.as_str() {
            "in" => Step::In(data),
            "out" => Step::Out(data),
            other => panic!("direction {other}"),
        })
        .collect()
}

/// Where each direction turns compressed in the captured session: past the client's
/// `COMPRESS DEFLATE` line, and past the server's tagged `OK`.
fn marks_of_capture(steps: &[Step]) -> (u64, u64) {
    let cat = |out: bool| -> Vec<u8> {
        steps
            .iter()
            .flat_map(|s| match (s, out) {
                (Step::In(d), false) | (Step::Out(d), true) => d.clone(),
                _ => Vec::new(),
            })
            .collect()
    };
    let end_of_line = |hay: &[u8], needle: &[u8]| {
        let at = hay
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("the line is there");
        let rest = &hay[at..];
        (at + rest.windows(2).position(|w| w == b"\r\n").unwrap() + 2) as u64
    };
    (
        end_of_line(&cat(false), b"COMPRESS DEFLATE"),
        end_of_line(&cat(true), b" OK Begin compression"),
    )
}

/// A recorded connection: the peer's end and the decoy's recorded end.
struct Link {
    client: DuplexStream,
    io: RecordingIo<DuplexStream>,
}

fn link(session: &SessionHandle) -> Link {
    let (client, server) = tokio::io::duplex(1 << 22);
    Link {
        client,
        io: session.wrap_connection(server),
    }
}

impl Link {
    async fn run(&mut self, step: &Step) {
        match step {
            Step::In(d) => {
                self.client.write_all(d).await.unwrap();
                let mut got = vec![0u8; d.len()];
                self.io.read_exact(&mut got).await.unwrap();
            }
            Step::Out(d) => {
                self.io.write_all(d).await.unwrap();
                let mut got = vec![0u8; d.len()];
                self.client.read_exact(&mut got).await.unwrap();
            }
        }
    }

    fn mark(&self, dir: Direction, offset: Option<u64>, format: InflateFormat) -> bool {
        self.io.handle().unwrap().inflate_from(dir, offset, format)
    }
}

/// The TCP conversation of `inflated.pcapng`, reassembled with every check of the helpers.
fn inflated(sink: &MemorySink, m: &SessionManifest) -> Option<TcpConv> {
    let bytes = artifact_bytes(sink, m, "inflated.pcapng")?;
    let cap = parse_pcapng(&bytes);
    let mut convs = tcp_conversations(&cap);
    assert_eq!(convs.len(), 1, "one conversation per marked stream");
    let c = convs.pop_first().map(|(_, v)| v).unwrap();
    assert!(c.holes.is_empty(), "{:?}", c.holes);
    Some(c)
}

fn record(m: &SessionManifest, dir: Direction) -> &InflateRecord {
    m.inflated
        .iter()
        .find(|r| r.direction == dir)
        .expect("a record of the direction")
}

fn artifact<'a>(m: &'a SessionManifest, name: &str) -> &'a ArtifactEntry {
    m.artifacts.iter().find(|a| a.name == name).unwrap()
}

fn concat(steps: &[Step], out: bool) -> Vec<u8> {
    steps
        .iter()
        .flat_map(|s| match (s, out) {
            (Step::In(d), false) | (Step::Out(d), true) => d.clone(),
            _ => Vec::new(),
        })
        .collect()
}

/// Replays the captured IMAP session, marking both directions as an IMAP engine would: the
/// outbound one right after it wrote the tagged `OK`, the inbound one at the offset past the
/// command line. With `spill_each`, what was recorded is written out after every chunk.
async fn replay_imap(rec: &Recorder, spill_each: bool) -> FinishedSession {
    let steps = steps_of_capture();
    let (in_at, out_at) = marks_of_capture(&steps);
    let session = rec.start_session(ConnInfo::for_test());
    let mut l = link(&session);
    let mut out_seen = 0u64;
    let mut marked = false;
    for step in &steps {
        l.run(step).await;
        if let Step::Out(d) = step {
            out_seen += d.len() as u64;
        }
        if !marked && out_seen >= out_at {
            assert_eq!(out_seen, out_at, "the OK ends a chunk in this capture");
            assert!(l.mark(Direction::Outbound, None, InflateFormat::RawDeflate));
            assert!(l.mark(Direction::Inbound, Some(in_at), InflateFormat::RawDeflate));
            // The first mark of a direction wins.
            assert!(!l.mark(Direction::Inbound, Some(0), InflateFormat::Zlib));
            marked = true;
        }
        if spill_each {
            session.spill().await.unwrap();
        }
    }
    assert!(marked);
    drop(l);
    session.finish().await.unwrap()
}

#[tokio::test]
async fn a_captured_imap_compress_session_is_decoded_as_the_server_logged_it() {
    let steps = steps_of_capture();
    let (in_at, out_at) = marks_of_capture(&steps);
    let in_plain = fixture("captured-dovecot-2.4.1-compress/rawlog.in");
    let out_plain = fixture("captured-dovecot-2.4.1-compress/rawlog.out");
    for spill_each in [false, true] {
        let (rec, sink, _obs, _env) = recorder();
        let done = replay_imap(&rec, spill_each).await;
        let m = &done.manifest;
        // Two marked directions of one stream. mbsync closes without a final block, so its
        // direction is still open; Dovecot ends its stream before it closes. Nothing is
        // missing in either.
        assert_eq!(m.inflated.len(), 2, "spill_each={spill_each}");
        for (dir, at, plain, outcome) in [
            (Direction::Inbound, in_at, &in_plain, InflateOutcome::Open),
            (
                Direction::Outbound,
                out_at,
                &out_plain,
                InflateOutcome::StreamEnd,
            ),
        ] {
            let r = record(m, dir);
            assert_eq!(r.offset, at);
            assert_eq!(r.format, InflateFormat::RawDeflate);
            assert_eq!(r.outcome, outcome);
            assert_eq!(r.inflated_bytes, plain.len() as u64);
            assert_eq!(
                r.compressed_bytes,
                concat(&steps, dir == Direction::Outbound).len() as u64 - at
            );
        }
        let c = inflated(&sink, m).expect("inflated.pcapng");
        assert_eq!(c.c2s, in_plain, "client bytes, spill_each={spill_each}");
        assert_eq!(c.s2c, out_plain, "server bytes, spill_each={spill_each}");
        assert!(!artifact(m, "inflated.pcapng").truncated);
        // The wire capture still holds what crossed, byte for byte.
        let wire = parse_pcapng(&artifact_bytes(&sink, m, "wire.pcapng").unwrap());
        let conv = tcp_conversations(&wire).pop_first().unwrap().1;
        assert_eq!(conv.c2s, concat(&steps, false));
        assert_eq!(conv.s2c, concat(&steps, true));
        let checks = verify_artifacts(m, &sink).await.unwrap();
        assert!(checks.iter().all(|c| c.status == ArtifactStatus::Intact));
        assert_eq!(rec.bytes_in_use(), 0);
    }
}

/// The zlib stream of the fixture, chunk by chunk.
fn zlib_chunks() -> Vec<Vec<u8>> {
    lines("zlib-1.3-stream/chunks.jsonl")
        .into_iter()
        .map(|(_, d)| d)
        .collect()
}

#[tokio::test]
async fn a_zlib_stream_is_decoded_and_bytes_after_its_end_are_carried() {
    let plain = fixture("captured-dovecot-2.4.1-compress/rawlog.out");
    let (rec, sink, _obs, _env) = recorder();
    let session = rec.start_session(ConnInfo::for_test());
    let mut l = link(&session);
    l.run(&Step::In(b"START TLS-FREE ZLIB\r\n".to_vec())).await;
    assert!(l.mark(Direction::Inbound, None, InflateFormat::Zlib));
    for c in zlib_chunks() {
        l.run(&Step::In(c)).await;
    }
    l.run(&Step::In(b"after the end, in clear".to_vec())).await;
    drop(l);
    let done = session.finish().await.unwrap();
    let r = record(&done.manifest, Direction::Inbound);
    assert_eq!(r.outcome, InflateOutcome::StreamEnd);
    assert_eq!(r.inflated_bytes, plain.len() as u64);
    let c = inflated(&sink, &done.manifest).unwrap();
    let mut want = plain.clone();
    want.extend_from_slice(b"after the end, in clear");
    assert_eq!(c.c2s, want);
    assert!(!artifact(&done.manifest, "inflated.pcapng").truncated);
}

/// Feeds `chunks` to one direction marked from the start and returns the manifest and the
/// decoded bytes (none when there is no companion).
async fn inflate_one(
    cfg: RecorderConfig,
    format: InflateFormat,
    chunks: &[Vec<u8>],
) -> (SessionManifest, Vec<u8>) {
    let (rec, sink, _obs, _env) = recorder_with(cfg);
    let session = rec.start_session(ConnInfo::for_test());
    let mut l = link(&session);
    assert!(l.mark(Direction::Inbound, Some(0), format));
    for c in chunks {
        l.run(&Step::In(c.clone())).await;
    }
    drop(l);
    let done = session.finish().await.unwrap();
    let got = inflated(&sink, &done.manifest).map_or(Vec::new(), |c| c.c2s);
    // The wire capture is untouched whatever decoding did.
    let wire = parse_pcapng(&artifact_bytes(&sink, &done.manifest, "wire.pcapng").unwrap());
    let conv = tcp_conversations(&wire).pop_first().unwrap().1;
    assert_eq!(conv.c2s, chunks.concat());
    (done.manifest, got)
}

fn raw_deflate(data: &[u8]) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec(data, 6)
}

/// Text that does not compress away: a repeating but long-period pattern.
fn text(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| b'a' + ((i * 7 + i / 251) % 26) as u8)
        .collect()
}

/// One compressed chunk that expands to much more than the decoder's output buffer is
/// decoded whole, even when nothing follows it.
#[tokio::test]
async fn a_chunk_that_expands_past_the_output_buffer_is_decoded_whole() {
    for len in [32 * 1024, 100_000, 700_000] {
        let plain = text(len);
        let (m, got) = inflate_one(
            RecorderConfig::default(),
            InflateFormat::RawDeflate,
            &[raw_deflate(&plain)],
        )
        .await;
        assert_eq!(got.len(), plain.len(), "len {len}");
        assert_eq!(got, plain);
        let r = record(&m, Direction::Inbound);
        assert_eq!(r.outcome, InflateOutcome::StreamEnd);
        assert_eq!(r.inflated_bytes, len as u64);
    }
}

/// A raw DEFLATE block ended by a sync flush and no final block, as a connection that stays
/// open (IMAP) sends it.
fn raw_deflate_flushed(data: &[u8]) -> Vec<u8> {
    use miniz_oxide::deflate::core::{CompressorOxide, create_comp_flags_from_zip_params};
    use miniz_oxide::deflate::stream::deflate;
    let mut c = CompressorOxide::new(create_comp_flags_from_zip_params(6, -15, 0));
    let mut out = vec![0u8; data.len() + 4096];
    let r = deflate(&mut c, data, &mut out, miniz_oxide::MZFlush::Sync);
    assert_eq!(r.bytes_consumed, data.len());
    out.truncate(r.bytes_written);
    out
}

/// The output of the last chunk of a stream that is still open is all there, however much it
/// expands (the decoder holds output back when its window fills up).
#[tokio::test]
async fn the_output_of_a_last_flushed_chunk_is_all_decoded() {
    let cases: [Vec<u8>; 4] = [
        vec![0u8; 100_000],
        vec![b'A'; 32 * 1024 * 3 + 1],
        text(250_000),
        b"abcdefgh".repeat(40_000),
    ];
    for plain in cases {
        let data = raw_deflate_flushed(&plain);
        let (m, got) = inflate_one(
            RecorderConfig::default(),
            InflateFormat::RawDeflate,
            &[data],
        )
        .await;
        assert_eq!(got.len(), plain.len());
        assert_eq!(got, plain);
        let r = record(&m, Direction::Inbound);
        assert_eq!(r.outcome, InflateOutcome::Open);
        assert_eq!(r.inflated_bytes, plain.len() as u64);
    }
}

/// Everything `data` (a raw DEFLATE prefix) yields when the decoder is called until it has
/// nothing more to give.
fn drained(data: &[u8]) -> usize {
    use miniz_oxide::inflate::stream::{InflateState, inflate};
    let mut state = InflateState::new_boxed(miniz_oxide::DataFormat::Raw);
    let mut buf = vec![0u8; 32 * 1024];
    let (mut input, mut total) = (data, 0usize);
    loop {
        let r = inflate(&mut state, input, &mut buf, miniz_oxide::MZFlush::None);
        input = &input[r.bytes_consumed..];
        total += r.bytes_written;
        if r.bytes_written == 0 && r.bytes_consumed == 0 {
            return total;
        }
    }
}

/// A stream cut anywhere (a capture that ends mid-block) gives all the output its bytes hold.
#[tokio::test]
async fn a_cut_stream_gives_all_the_output_its_bytes_hold() {
    for plain in [vec![0u8; 400_000], text(300_000)] {
        let data = raw_deflate(&plain);
        let step = (data.len() / 40).max(1);
        for cut in (1..data.len()).step_by(step) {
            let (m, got) = inflate_one(
                RecorderConfig::default(),
                InflateFormat::RawDeflate,
                &[data[..cut].to_vec()],
            )
            .await;
            let want = drained(&data[..cut]);
            assert_eq!(got.len(), want, "cut at {cut} of {}", data.len());
            assert_eq!(got, plain[..want]);
            assert_eq!(record(&m, Direction::Inbound).inflated_bytes, want as u64);
        }
    }
}

#[tokio::test]
async fn corrupt_input_stops_decoding_and_keeps_what_was_decoded() {
    // Sync-flushed blocks, then a reserved block type (BTYPE 11).
    let good = zlib_chunks();
    let plain = fixture("captured-dovecot-2.4.1-compress/rawlog.out");
    // As raw DEFLATE, the zlib header makes the first bytes invalid at once.
    let (m, got) = inflate_one(
        RecorderConfig::default(),
        InflateFormat::RawDeflate,
        &[vec![0xff; 40]],
    )
    .await;
    assert_eq!(
        record(&m, Direction::Inbound).outcome,
        InflateOutcome::Corrupt
    );
    assert!(got.is_empty());

    // Good chunks, then garbage: what was decoded stays, the companion says it is short.
    let mut chunks: Vec<Vec<u8>> = good[..3].to_vec();
    chunks.push(vec![0xff; 40]);
    chunks.push(good[3].clone());
    let (m, got) = inflate_one(RecorderConfig::default(), InflateFormat::Zlib, &chunks).await;
    let r = record(&m, Direction::Inbound);
    assert_eq!(r.outcome, InflateOutcome::Corrupt);
    assert_eq!(got, plain[..3000]);
    assert_eq!(r.inflated_bytes, 3000);
    assert!(artifact(&m, "inflated.pcapng").truncated);

    // A wrong Adler-32 at the end: the content is kept and the record says corrupt.
    let mut chunks = good.clone();
    let last = chunks.len() - 1;
    let n = chunks[last].len();
    chunks[last][n - 1] ^= 0x01;
    let (m, got) = inflate_one(RecorderConfig::default(), InflateFormat::Zlib, &chunks).await;
    assert_eq!(
        record(&m, Direction::Inbound).outcome,
        InflateOutcome::Corrupt
    );
    assert_eq!(got, plain);
}

#[tokio::test]
async fn a_cut_stream_gives_the_prefix_it_holds() {
    let whole = zlib_chunks().concat();
    let plain = fixture("captured-dovecot-2.4.1-compress/rawlog.out");
    let cut = whole[..whole.len() / 2].to_vec();
    let (m, got) = inflate_one(RecorderConfig::default(), InflateFormat::Zlib, &[cut]).await;
    let r = record(&m, Direction::Inbound);
    assert_eq!(r.outcome, InflateOutcome::Open);
    assert!(!got.is_empty() && got.len() < plain.len());
    assert_eq!(got, plain[..got.len()]);
}

#[tokio::test]
async fn a_decompression_bomb_is_cut_by_the_ratio_then_by_the_output_limit() {
    // 64 MiB of zeros in about 64 KiB.
    let bomb = raw_deflate(&vec![0u8; 64 << 20]);
    assert!(bomb.len() < 100_000);
    let chunks: Vec<Vec<u8>> = bomb.chunks(4096).map(<[u8]>::to_vec).collect();

    let cfg = RecorderConfig::default();
    let ratio = cfg.inflate.max_ratio;
    let (m, got) = inflate_one(cfg.clone(), InflateFormat::RawDeflate, &chunks).await;
    let r = record(&m, Direction::Inbound);
    assert_eq!(r.outcome, InflateOutcome::RatioLimit);
    assert_eq!(r.inflated_bytes, got.len() as u64);
    // One output buffer past the bound at most.
    assert!(r.inflated_bytes <= ratio * r.compressed_bytes + (1 << 20) + 32 * 1024);
    assert!(r.inflated_bytes < 16 << 20);
    assert!(artifact(&m, "inflated.pcapng").truncated);

    let mut cfg = RecorderConfig::default();
    cfg.inflate.max_ratio = 0;
    cfg.inflate.max_output_bytes = 300_000;
    let (m, got) = inflate_one(cfg, InflateFormat::RawDeflate, &chunks).await;
    let r = record(&m, Direction::Inbound);
    assert_eq!(r.outcome, InflateOutcome::OutputLimit);
    assert_eq!(r.inflated_bytes, 300_000);
    assert_eq!(got.len(), 300_000);

    // max_output_bytes 0: never decode.
    let mut cfg = RecorderConfig::default();
    cfg.inflate.max_output_bytes = 0;
    let (m, got) = inflate_one(cfg, InflateFormat::RawDeflate, &chunks).await;
    assert_eq!(
        record(&m, Direction::Inbound).outcome,
        InflateOutcome::OutputLimit
    );
    assert!(got.is_empty());
}

/// A mark behind bytes a spill already wrote and released cannot be honoured; one behind
/// bytes still held can.
#[tokio::test]
async fn a_mark_that_comes_after_a_spill_is_late() {
    let data = raw_deflate(&text(2000));
    for spill_before_mark in [false, true] {
        let (rec, sink, _obs, _env) = recorder();
        let session = rec.start_session(ConnInfo::for_test());
        let mut l = link(&session);
        l.run(&Step::In(data.clone())).await;
        if spill_before_mark {
            session.spill().await.unwrap();
        }
        assert!(l.mark(Direction::Inbound, Some(0), InflateFormat::RawDeflate));
        drop(l);
        let done = session.finish().await.unwrap();
        let m = &done.manifest;
        let r = record(m, Direction::Inbound);
        if spill_before_mark {
            assert_eq!(r.outcome, InflateOutcome::LateMark);
            assert_eq!(r.inflated_bytes, 0);
            assert!(m.artifacts.iter().all(|a| a.name != "inflated.pcapng"));
        } else {
            assert_eq!(r.outcome, InflateOutcome::StreamEnd);
            assert_eq!(inflated(&sink, m).unwrap().c2s, text(2000));
        }
    }
}

/// A mark set after a first spill of the same stream but ahead of its bytes is not late.
#[tokio::test]
async fn a_mark_ahead_of_the_spilled_bytes_is_honoured() {
    let plain = text(5000);
    let data = raw_deflate(&plain);
    let (rec, sink, _obs, _env) = recorder();
    let session = rec.start_session(ConnInfo::for_test());
    let mut l = link(&session);
    l.run(&Step::In(b"a1 COMPRESS DEFLATE\r\n".to_vec())).await;
    session.spill().await.unwrap();
    assert!(l.mark(Direction::Inbound, None, InflateFormat::RawDeflate));
    l.run(&Step::In(data)).await;
    session.spill().await.unwrap();
    drop(l);
    let done = session.finish().await.unwrap();
    let r = record(&done.manifest, Direction::Inbound);
    assert_eq!(r.outcome, InflateOutcome::StreamEnd);
    assert_eq!(r.offset, 21);
    assert_eq!(inflated(&sink, &done.manifest).unwrap().c2s, plain);
}

#[tokio::test]
async fn a_mark_never_reached_gives_no_companion() {
    let (rec, _sink, _obs, _env) = recorder();
    let session = rec.start_session(ConnInfo::for_test());
    let mut l = link(&session);
    assert!(l.mark(Direction::Inbound, Some(1000), InflateFormat::Zlib));
    l.run(&Step::In(b"short".to_vec())).await;
    drop(l);
    let done = session.finish().await.unwrap();
    let r = record(&done.manifest, Direction::Inbound);
    assert_eq!(r.outcome, InflateOutcome::Open);
    assert_eq!(r.inflated_bytes, 0);
    assert!(
        done.manifest
            .artifacts
            .iter()
            .all(|a| a.name != "inflated.pcapng")
    );
    // Marks after the session finished are refused.
    assert!(!session_mark_after_finish().await);
}

async fn session_mark_after_finish() -> bool {
    let (rec, _sink, _obs, _env) = recorder();
    let session = rec.start_session(ConnInfo::for_test());
    let l = link(&session);
    let handle = l.io.handle().unwrap();
    session.finish().await.unwrap();
    handle.inflate_from(Direction::Outbound, None, InflateFormat::RawDeflate)
}

#[tokio::test]
async fn bytes_not_recorded_inside_the_compressed_region_stop_decoding() {
    let plain = text(200_000);
    let data = raw_deflate(&plain);
    let first = data.len() / 3;
    let mut cfg = RecorderConfig::default();
    cfg.limits.chunk_overhead_bytes = 0;
    cfg.limits.max_session_bytes = first as u64;
    let (rec, sink, _obs, _env) = recorder_with(cfg);
    let session = rec.start_session(ConnInfo::for_test());
    let mut l = link(&session);
    assert!(l.mark(Direction::Inbound, Some(0), InflateFormat::RawDeflate));
    l.run(&Step::In(data[..first].to_vec())).await;
    l.run(&Step::In(data[first..].to_vec())).await;
    drop(l);
    let done = session.finish().await.unwrap();
    let m = &done.manifest;
    assert!(m.truncated());
    let r = record(m, Direction::Inbound);
    assert_eq!(r.outcome, InflateOutcome::Gap);
    assert_eq!(r.compressed_bytes, first as u64);
    let got = inflated(&sink, m).unwrap().c2s;
    assert!(!got.is_empty() && got == plain[..got.len()]);
    assert!(artifact(m, "inflated.pcapng").truncated);
}

#[tokio::test]
async fn the_number_of_marked_streams_is_bounded() {
    let mut cfg = RecorderConfig::default();
    cfg.inflate.max_streams = 1;
    let (rec, _sink, _obs, _env) = recorder_with(cfg);
    let session = rec.start_session(ConnInfo::for_test());
    let a = link(&session);
    let b = link(&session);
    assert!(a.mark(Direction::Inbound, None, InflateFormat::RawDeflate));
    // The second direction of the same stream is the same stream.
    assert!(a.mark(Direction::Outbound, None, InflateFormat::RawDeflate));
    assert!(!b.mark(Direction::Inbound, None, InflateFormat::RawDeflate));
}

/// The same two marked streams, inbound and outbound, decode independently.
#[tokio::test]
async fn two_marked_streams_keep_their_own_bytes() {
    let (rec, sink, _obs, _env) = recorder();
    let session = rec.start_session(ConnInfo::for_test());
    let mut a = link(&session);
    let mut conn = ConnInfo::for_test();
    conn.peer = "198.18.0.77:40000".parse().unwrap();
    let (client, server) = tokio::io::duplex(1 << 20);
    let mut b = Link {
        client,
        io: session.wrap(server, StreamSpec::wire(conn)),
    };
    let one = text(3000);
    let two = b"second stream ".repeat(100);
    a.mark(Direction::Outbound, Some(0), InflateFormat::RawDeflate);
    b.mark(Direction::Outbound, Some(0), InflateFormat::RawDeflate);
    a.run(&Step::Out(raw_deflate(&one))).await;
    b.run(&Step::Out(raw_deflate(&two))).await;
    drop((a, b));
    let done = session.finish().await.unwrap();
    let bytes = artifact_bytes(&sink, &done.manifest, "inflated.pcapng").unwrap();
    let convs = tcp_conversations(&parse_pcapng(&bytes));
    assert_eq!(convs.len(), 2);
    let mut s2c: Vec<Vec<u8>> = convs.into_values().map(|c| c.s2c).collect();
    s2c.sort_by_key(Vec::len);
    let mut want = vec![one, two];
    want.sort_by_key(Vec::len);
    assert_eq!(s2c, want);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    /// Whatever stands after a mark, decoding neither panics nor passes its bounds, and the
    /// wire capture is exact.
    #[test]
    fn any_bytes_after_a_mark_are_bounded(
        chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..200), 1..10),
        zlib in any::<bool>(),
        prefix_is_valid in any::<bool>(),
        max_output in prop_oneof![Just(0u64), 1u64..5000, Just(1u64 << 20)],
        spill in any::<bool>(),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let format = if zlib { InflateFormat::Zlib } else { InflateFormat::RawDeflate };
            let mut chunks = chunks.clone();
            if prefix_is_valid {
                // A valid start followed by arbitrary bytes reaches deeper states.
                let head = if zlib {
                    zlib_chunks()[0].clone()
                } else {
                    raw_deflate(&text(100))[..20].to_vec()
                };
                chunks.insert(0, head);
            }
            let mut cfg = RecorderConfig::default();
            cfg.inflate.max_output_bytes = max_output;
            let env = Arc::new(TestEnv::default());
            let sink = MemorySink::new();
            let rec = Recorder::new(
                cfg,
                Arc::new(sink.clone()),
                Arc::new(NullObserver),
                env as Arc<dyn Env>,
                ManifestSigner::from_seed([3u8; 32], "p"),
            );
            let session = rec.start_session(ConnInfo::for_test());
            let mut l = link(&session);
            l.mark(Direction::Inbound, Some(0), format);
            for c in &chunks {
                l.run(&Step::In(c.clone())).await;
                if spill {
                    session.spill().await.unwrap();
                }
            }
            drop(l);
            let done = session.finish().await.unwrap();
            let r = record(&done.manifest, Direction::Inbound);
            assert!(r.inflated_bytes <= max_output, "{r:?}");
            assert!(r.compressed_bytes <= chunks.concat().len() as u64);
            if let Some(bytes) = artifact_bytes(&sink, &done.manifest, "inflated.pcapng") {
                let conv = tcp_conversations(&parse_pcapng(&bytes)).pop_first().unwrap().1;
                // Decoded bytes, then whatever followed the end of the stream as it is.
                assert!(conv.c2s.len() as u64 <= r.inflated_bytes + chunks.concat().len() as u64);
            }
            assert_eq!(rec.bytes_in_use(), 0);
        });
    }
}
