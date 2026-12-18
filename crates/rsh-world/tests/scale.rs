//! A large specification (thousands of people and hosts) generates, checks and freezes within
//! bounded time and memory.
//!
//! Memory is measured with a counting global allocator. Implementing `GlobalAlloc` requires
//! `unsafe`; it is confined to this test binary, delegates to the system allocator and only
//! adds atomic counters (the library itself forbids unsafe code).
#![allow(unsafe_code)]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every method forwards to `System` with the caller's layout and pointer unchanged;
// the counters do not affect allocation.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded unchanged.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let now = CURRENT.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: forwarded unchanged.
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            if new_size >= layout.size() {
                let now = CURRENT.fetch_add(new_size - layout.size(), Ordering::Relaxed) + new_size
                    - layout.size();
                PEAK.fetch_max(now, Ordering::Relaxed);
            } else {
                CURRENT.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        p
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// Generous bounds for an unoptimised test build on a small machine; an optimised build is
/// several times faster.
const MAX_SECONDS: f64 = 30.0;
const MAX_PEAK_BYTES: usize = 384 << 20;

#[test]
fn large_world_is_bounded() {
    let packs = common::packs();
    let catalog = common::catalog();
    let mut spec = common::spec("scale", "retail", "fr", 4000);
    spec.content.mailboxes = 200;
    spec.content.home_directories = 100;
    let baseline = CURRENT.load(Ordering::Relaxed);
    PEAK.store(baseline, Ordering::Relaxed);
    let start = Instant::now();
    let w = rsh_world::generate(2026, &spec, &packs, &catalog).unwrap_or_else(|e| panic!("{e}"));
    let generated = start.elapsed().as_secs_f64();
    let findings = rsh_world::check(&w, &rsh_world::CheckOptions::from_packs(&packs));
    let checked = start.elapsed().as_secs_f64();
    let frozen = rsh_world::freeze(&w).unwrap_or_else(|e| panic!("{e}"));
    let total = start.elapsed().as_secs_f64();
    let peak = PEAK.load(Ordering::Relaxed).saturating_sub(baseline);
    eprintln!(
        "people {} hosts {} messages {} files {} bytes {} | generate {generated:.1}s check {:.1}s freeze {:.1}s | peak {} MiB",
        w.people.len(),
        w.hosts.len(),
        w.content.messages.len(),
        w.content
            .file_trees
            .iter()
            .map(|t| t.entries.len())
            .sum::<usize>(),
        frozen.canonical.len(),
        checked - generated,
        total - checked,
        peak >> 20
    );
    assert_eq!(w.people.len(), 4000);
    assert!(w.hosts.len() >= 3000, "{} hosts", w.hosts.len());
    assert!(
        !rsh_world::has_errors(&findings),
        "{:#?}",
        findings
            .iter()
            .filter(|f| f.severity == rsh_world::Severity::Error)
            .take(10)
            .collect::<Vec<_>>()
    );
    assert!(total < MAX_SECONDS, "took {total:.1}s");
    assert!(peak < MAX_PEAK_BYTES, "peak {} MiB", peak >> 20);
}

#[test]
fn limits_stop_runaway_specifications() {
    let packs = common::packs();
    let catalog = common::catalog();
    let mut spec = common::spec("scale", "retail", "fr", 600);
    spec.limits.max_hosts = 50;
    assert!(rsh_world::generate(1, &spec, &packs, &catalog).is_err());
    let mut spec = common::spec("scale", "retail", "fr", 300);
    spec.limits.max_messages = 10;
    assert!(rsh_world::generate(1, &spec, &packs, &catalog).is_err());
    let mut spec = common::spec("scale", "retail", "fr", 300);
    spec.limits.max_people = 100;
    assert!(rsh_world::generate(1, &spec, &packs, &catalog).is_err());
    let mut spec = common::spec("scale", "retail", "fr", 300);
    spec.limits.max_files = 5;
    assert!(rsh_world::generate(1, &spec, &packs, &catalog).is_err());
    let mut spec = common::spec("scale", "retail", "fr", 300);
    spec.limits.max_people = u32::MAX;
    assert!(
        rsh_world::generate(1, &spec, &packs, &catalog).is_err(),
        "limits above the hard cap"
    );
}
