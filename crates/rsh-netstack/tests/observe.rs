//! The observation tools read packets a remote system sent: arbitrary and damaged ones never
//! make them panic.

use std::sync::OnceLock;

use proptest::prelude::*;
use rsh_netstack::observe::compare::compare;
use rsh_netstack::observe::{Observation, compile, decode};

fn shipped() -> &'static Observation {
    static OBSERVATION: OnceLock<Observation> = OnceLock::new();
    OBSERVATION.get_or_init(|| {
        serde_json::from_str(include_str!(
            "../../../profiles/tcpip/linux-6.18/observation.json"
        ))
        .expect("the shipped observation")
    })
}

/// One way of damaging an observation.
#[derive(Clone, Debug)]
enum Damage {
    /// Overwrite bytes of a packet.
    Scribble(prop::sample::Index, prop::sample::Index, Vec<u8>),
    /// Cut a packet short.
    Truncate(prop::sample::Index, prop::sample::Index),
    /// Forget a conversation.
    Forget(prop::sample::Index),
    /// Keep only the first packets of a conversation.
    Shorten(prop::sample::Index, prop::sample::Index),
}

fn damage() -> impl Strategy<Value = Damage> {
    let index = any::<prop::sample::Index>;
    prop_oneof![
        (
            index(),
            index(),
            proptest::collection::vec(any::<u8>(), 1..6)
        )
            .prop_map(|(c, p, b)| Damage::Scribble(c, p, b)),
        (index(), index()).prop_map(|(c, p)| Damage::Truncate(c, p)),
        index().prop_map(Damage::Forget),
        (index(), index()).prop_map(|(c, n)| Damage::Shorten(c, n)),
    ]
}

/// Damages conversations of `o`; `at` is where scribbled bytes begin.
fn apply(o: &mut Observation, damages: &[Damage], at: usize) {
    for d in damages {
        if o.conversations.is_empty() {
            return;
        }
        let n = o.conversations.len();
        match d {
            Damage::Scribble(c, p, bytes) => {
                let c = &mut o.conversations[c.index(n)];
                if c.packets.is_empty() {
                    continue;
                }
                let k = p.index(c.packets.len());
                let packet = &mut c.packets[k];
                for (i, b) in bytes.iter().enumerate() {
                    let len = packet.bytes.len().max(1);
                    if let Some(slot) = packet.bytes.get_mut((at + i) % len) {
                        *slot = *b;
                    }
                }
            }
            Damage::Truncate(c, p) => {
                let c = &mut o.conversations[c.index(n)];
                if c.packets.is_empty() {
                    continue;
                }
                let k = p.index(c.packets.len());
                let packet = &mut c.packets[k];
                let keep = at % (packet.bytes.len() + 1);
                packet.bytes.truncate(keep);
            }
            Damage::Forget(c) => {
                o.conversations.remove(c.index(n));
            }
            Damage::Shorten(c, keep) => {
                let c = &mut o.conversations[c.index(n)];
                let k = keep.index(c.packets.len() + 1);
                c.packets.truncate(k);
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_packets_decode_without_panicking(
        bytes in proptest::collection::vec(any::<u8>(), 0..200),
        version in prop_oneof![Just(None), Just(Some(0x45u8)), Just(Some(0x60u8))],
        claimed in any::<u32>(),
    ) {
        let mut bytes = bytes;
        if let (Some(v), Some(first)) = (version, bytes.first_mut()) {
            *first = v;
        }
        if let Some(d) = decode::decode(&bytes, claimed, 0) {
            let _ = decode::line(&d);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    #[test]
    fn a_damaged_observation_compiles_or_says_why_not(
        damages in proptest::collection::vec(damage(), 1..40),
        at in 0usize..96,
    ) {
        let mut o = shipped().clone();
        apply(&mut o, &damages, at);
        match compile::persona(&o, "damaged") {
            Ok(c) => {
                // What compiles is checked before a stack takes it.
                let _ = c.persona.validate();
            }
            Err(e) => prop_assert!(!e.is_empty()),
        }
        let _ = compare(shipped(), &o);
    }
}
