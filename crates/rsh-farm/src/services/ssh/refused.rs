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
    bytes: u64,
    messages: u64,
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
        self.add_counted(
            channel,
            data,
            u64::try_from(data.len()).unwrap_or(u64::MAX),
            1,
        );
    }

    /// The same for `bytes` bytes in `messages` messages, of which `data` is what was kept.
    pub fn add_counted(&self, channel: u32, data: &[u8], bytes: u64, messages: u64) {
        let mut channels = self.channels.lock();
        let held: usize = channels.values().map(|k| k.data.len()).sum();
        let known = channels.contains_key(&Some(channel));
        let key = (known || channels.len() < MAX_CHANNELS).then_some(channel);
        let kept = channels.entry(key).or_default();
        let room = self.limit.saturating_sub(held).min(data.len());
        kept.data
            .extend_from_slice(data.get(..room).unwrap_or_default());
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
