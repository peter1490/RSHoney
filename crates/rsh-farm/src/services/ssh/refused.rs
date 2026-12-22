//! Channel data the engine took from a client and no program read: for a channel that is not
//! open, past a window, on a session with nothing to read it, or left on a command's input
//! (see `input`). No command and no file records it, so it is gathered here and reported
//! once, when the connection ends: a client chooses how
//! many pieces it sends, and one event a piece would crowd everything else out of the queue.

use std::collections::BTreeMap;

use parking_lot::Mutex;

use super::telemetry::{Note, Telemetry};

/// Channels told apart. A client names any number of channels that were never open: what is
/// for more of them is gathered under no number.
const MAX_CHANNELS: usize = 16;

/// What one channel was sent and nothing read.
#[derive(Debug, Default)]
struct Kept {
    data: Vec<u8>,
    /// How many of `data` the caller bounds ([`RefusedData::add_held`]).
    held_elsewhere: usize,
    bytes: u64,
    messages: u64,
}

/// Where `channel`'s data is gathered: its own entry while few channels are told apart.
fn entry(channels: &mut BTreeMap<Option<u32>, Kept>, channel: u32) -> &mut Kept {
    let known = channels.contains_key(&Some(channel));
    let key = (known || channels.len() < MAX_CHANNELS).then_some(channel);
    channels.entry(key).or_default()
}

/// The refused data of one connection, its first `limit` bytes kept.
#[derive(Debug)]
pub struct RefusedData {
    limit: usize,
    channels: Mutex<BTreeMap<Option<u32>, Kept>>,
}

impl RefusedData {
    /// Nothing yet, with room for `limit` bytes over all channels.
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            channels: Mutex::default(),
        }
    }

    /// `data` came for `channel` and nobody read it.
    pub fn add(&self, channel: u32, data: &[u8]) {
        let mut channels = self.channels.lock();
        let held: usize = channels
            .values()
            .map(|k| k.data.len().saturating_sub(k.held_elsewhere))
            .sum();
        let room = self.limit.saturating_sub(held).min(data.len());
        let kept = entry(&mut channels, channel);
        kept.data
            .extend_from_slice(data.get(..room).unwrap_or_default());
        kept.bytes = kept
            .bytes
            .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        kept.messages = kept.messages.saturating_add(1);
    }

    /// The same for `bytes` bytes in `messages` messages, of which the caller held `data`
    /// within bounds of its own: it is kept whole.
    pub fn add_held(&self, channel: u32, data: Vec<u8>, bytes: u64, messages: u64) {
        let mut channels = self.channels.lock();
        let kept = entry(&mut channels, channel);
        kept.held_elsewhere = kept.held_elsewhere.saturating_add(data.len());
        if kept.data.is_empty() {
            kept.data = data;
        } else {
            kept.data.extend_from_slice(&data);
        }
        kept.bytes = kept.bytes.saturating_add(bytes);
        kept.messages = kept.messages.saturating_add(messages);
    }

    /// Reports what was gathered, one note a channel, and forgets it. Waits for room in the
    /// queue.
    pub async fn report(&self, telemetry: &Telemetry) {
        let channels = std::mem::take(&mut *self.channels.lock());
        for (channel, kept) in channels {
            telemetry
                .deliver(Note::RefusedData {
                    channel,
                    data: kept.data,
                    bytes: kept.bytes,
                    messages: kept.messages,
                })
                .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn refused_data_is_one_bounded_note_a_channel() {
        let r = RefusedData::new(10);
        for b in b"payload" {
            r.add(3, &[*b]);
        }
        r.add(4, b"0123456789");
        // More channels than are told apart: all counted, under no number.
        for channel in 100..100 + 40 {
            r.add(channel, b"x");
        }
        let (telemetry, mut rx) = Telemetry::new(64, 1024);
        r.report(&telemetry).await;
        r.report(&telemetry).await;
        drop(telemetry);
        let mut notes = Vec::new();
        while let Some(n) = rx.recv().await {
            let Note::RefusedData {
                channel,
                data,
                bytes,
                messages,
            } = n
            else {
                panic!("another note");
            };
            notes.push((channel, data, bytes, messages));
        }
        assert_eq!(notes.len(), MAX_CHANNELS + 1, "and only once");
        assert_eq!(notes[0], (None, Vec::new(), 26, 26));
        assert_eq!(notes[1], (Some(3), b"payload".to_vec(), 7, 7));
        assert_eq!(notes[2], (Some(4), b"012".to_vec(), 10, 1));
    }
}
