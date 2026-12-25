//! Path MTUs learned from ICMP "fragmentation needed" (RFC 1191) and ICMPv6 "packet too
//! big" (RFC 8201), per peer.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::Duration;

use crate::persona::PathMtuSpec;

/// What has been learned about one peer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Learned {
    pub mtu: u16,
    /// The report was below the persona's floor.
    pub below_floor: bool,
    expires: Duration,
}

/// A bounded cache; the oldest peer makes room for a new one.
#[derive(Default)]
pub(crate) struct PathMtus {
    map: HashMap<IpAddr, Learned>,
    /// The keys of `map`, oldest first.
    order: VecDeque<IpAddr>,
}

impl PathMtus {
    pub(crate) fn get(&self, peer: IpAddr, now: Duration) -> Option<Learned> {
        self.map.get(&peer).copied().filter(|l| l.expires > now)
    }

    /// Takes a report of `reported` bytes on the way to `peer`, over a link of `link` bytes.
    /// Returns the new path MTU when the report lowers it. A report never raises it; one
    /// below the floor is also remembered when the floor leaves the MTU as it is.
    pub(crate) fn learn(
        &mut self,
        peer: IpAddr,
        reported: u16,
        link: u16,
        spec: &PathMtuSpec,
        now: Duration,
        max_entries: usize,
    ) -> Option<u16> {
        let known = self.get(peer, now);
        let current = known.map_or(link, |l| l.mtu.min(link));
        let below_floor = reported < spec.min_mtu;
        let mtu = if below_floor {
            current.min(spec.min_mtu)
        } else {
            reported
        };
        let lowered = mtu < current;
        let newly_below = below_floor && !known.is_some_and(|l| l.below_floor);
        // The same report late in the entry's life starts it again, if the persona says so.
        let half = Duration::from_millis(u64::from(spec.lifetime_ms) / 2);
        let renewed = spec.renew_after_half
            && known.is_some_and(|l| l.mtu == mtu && l.expires.saturating_sub(now) < half);
        if !(lowered || newly_below || renewed) || max_entries == 0 {
            return None;
        }
        let entry = Learned {
            mtu,
            below_floor,
            expires: now.saturating_add(Duration::from_millis(u64::from(spec.lifetime_ms))),
        };
        if self.map.insert(peer, entry).is_none() {
            self.order.push_back(peer);
            while self.map.len() > max_entries {
                let Some(oldest) = self.order.pop_front() else {
                    break;
                };
                self.map.remove(&oldest);
            }
        }
        lowered.then_some(mtu)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: PathMtuSpec = PathMtuSpec {
        min_mtu: 552,
        lifetime_ms: 1000,
        clear_df_below_min: true,
        udp_any_port: false,
        quote_next_byte: false,
        renew_after_half: false,
        advertise_learned: false,
        keep_df_on_syn_ack: false,
    };

    fn peer(n: u32) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::from(n))
    }

    #[test]
    fn a_report_only_lowers_and_expires() {
        let mut c = PathMtus::default();
        let t = Duration::from_secs;
        assert_eq!(c.learn(peer(1), 1500, 1500, &SPEC, t(0), 8), None);
        assert_eq!(c.learn(peer(1), 1000, 1500, &SPEC, t(0), 8), Some(1000));
        assert_eq!(c.learn(peer(1), 1400, 1500, &SPEC, t(0), 8), None);
        assert_eq!(c.learn(peer(1), 1000, 1500, &SPEC, t(0), 8), None);
        assert!(c.get(peer(1), t(0)).is_some());
        assert!(c.get(peer(1), t(1)).is_none());
        assert_eq!(c.learn(peer(1), 1400, 1500, &SPEC, t(1), 8), Some(1400));
        // Below the floor: the floor is used, and the fact is kept.
        assert_eq!(c.learn(peer(1), 0, 1500, &SPEC, t(1), 8), Some(552));
        assert!(c.get(peer(1), t(1)).is_some_and(|l| l.below_floor));
        // A link already under the floor keeps its own MTU.
        assert_eq!(c.learn(peer(2), 100, 500, &SPEC, t(1), 8), None);
        assert!(
            c.get(peer(2), t(1))
                .is_some_and(|l| l.mtu == 500 && l.below_floor)
        );
    }

    #[test]
    fn a_repeated_report_can_renew_the_entry() {
        let mut c = PathMtus::default();
        let ms = Duration::from_millis;
        let spec = PathMtuSpec {
            renew_after_half: true,
            ..SPEC
        };
        assert_eq!(c.learn(peer(1), 1000, 1500, &spec, ms(0), 8), Some(1000));
        // Early in its life the repeat changes nothing; late, it starts it again.
        assert_eq!(c.learn(peer(1), 1000, 1500, &spec, ms(400), 8), None);
        assert!(c.get(peer(1), ms(1000)).is_none());
        assert_eq!(c.learn(peer(1), 1000, 1500, &spec, ms(600), 8), None);
        assert!(c.get(peer(1), ms(1500)).is_some());
        assert!(c.get(peer(1), ms(1600)).is_none());
    }

    #[test]
    fn the_cache_is_bounded() {
        let mut c = PathMtus::default();
        for n in 0..100 {
            c.learn(peer(n), 600, 1500, &SPEC, Duration::ZERO, 8);
        }
        assert_eq!(c.len(), 8);
        assert!(c.get(peer(91), Duration::ZERO).is_none());
        assert!(c.get(peer(92), Duration::ZERO).is_some());
        assert_eq!(
            c.learn(peer(200), 600, 1500, &SPEC, Duration::ZERO, 0),
            None
        );
    }
}
