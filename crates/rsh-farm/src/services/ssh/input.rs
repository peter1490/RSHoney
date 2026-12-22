//! Standard input of `exec` channels. A command reads it through [`Recorded`], which counts
//! what it takes; what the client sent comes from the engine's events. When the connection
//! ends, the bytes the command read are reported as the channel's input and the rest joins its
//! refused data ([`RefusedData`]): each byte is in one of the two, once.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use parking_lot::Mutex;
use tokio::io::{AsyncRead, ReadBuf};

use super::refused::RefusedData;
use super::telemetry::{Note, Telemetry};

/// Message boundaries remembered over all channels, to count the messages left unread.
const MAX_ENDS: usize = 1 << 16;

/// What the client sent on one channel.
#[derive(Debug, Default)]
struct Sent {
    /// The first bytes the engine handed to the command's input, and how many there were.
    data: Vec<u8>,
    bytes: u64,
    /// Where messages end in them (the first of the connection), and how many there were.
    ends: Vec<u64>,
    messages: u64,
    /// What came when no command took input any more.
    refused: Vec<u8>,
    refused_bytes: u64,
    refused_messages: u64,
}

/// The input of one `exec` channel.
#[derive(Debug)]
pub struct Input {
    channel: u32,
    sent: Mutex<Sent>,
    /// Bytes the command has taken.
    read: AtomicU64,
}

#[derive(Debug, Default)]
struct State {
    /// The input of each channel number in use.
    open: HashMap<u32, Arc<Input>>,
    /// Those whose number has been given to another channel.
    closed: Vec<Arc<Input>>,
    /// Bytes kept over all of them: handed to a command, and refused.
    held: usize,
    held_refused: usize,
    /// Message ends kept over all of them.
    ends: usize,
}

/// The `exec` inputs of one connection: the first `limit` bytes handed to commands are kept,
/// and the first `refused_limit` bytes that came when none took them any more.
#[derive(Debug)]
pub struct ExecInputs {
    limit: usize,
    refused_limit: usize,
    state: Mutex<State>,
}

impl ExecInputs {
    /// Nothing yet, with room for these bytes over all channels.
    pub fn new(limit: usize, refused_limit: usize) -> Self {
        Self {
            limit,
            refused_limit,
            state: Mutex::default(),
        }
    }

    /// A command is started on `channel`: what comes for it from now on is its input.
    pub fn open(&self, channel: u32) -> Arc<Input> {
        let input = Arc::new(Input {
            channel,
            sent: Mutex::default(),
            read: AtomicU64::new(0),
        });
        let mut state = self.state.lock();
        if let Some(old) = state.open.insert(channel, input.clone()) {
            state.closed.push(old);
        }
        input
    }

    /// The number `channel` belongs to a new channel: the input it had is complete.
    pub fn retire(&self, channel: u32) {
        let mut state = self.state.lock();
        if let Some(old) = state.open.remove(&channel) {
            state.closed.push(old);
        }
    }

    /// `data` came for `channel` (`refused`: the engine gave it to no program). Whether an
    /// input took it.
    pub fn add(&self, channel: u32, data: &[u8], refused: bool) -> bool {
        let mut state = self.state.lock();
        let Some(input) = state.open.get(&channel).cloned() else {
            return false;
        };
        let room = if refused {
            self.refused_limit.saturating_sub(state.held_refused)
        } else {
            self.limit.saturating_sub(state.held)
        }
        .min(data.len());
        let kept = data.get(..room).unwrap_or_default();
        let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let mut sent = input.sent.lock();
        if refused {
            sent.refused.extend_from_slice(kept);
            sent.refused_bytes = sent.refused_bytes.saturating_add(len);
            sent.refused_messages = sent.refused_messages.saturating_add(1);
        } else {
            sent.data.extend_from_slice(kept);
            sent.bytes = sent.bytes.saturating_add(len);
            sent.messages = sent.messages.saturating_add(1);
            if state.ends < MAX_ENDS {
                state.ends = state.ends.saturating_add(1);
                let end = sent.bytes;
                sent.ends.push(end);
            }
        }
        let held = if refused {
            &mut state.held_refused
        } else {
            &mut state.held
        };
        *held = held.saturating_add(room);
        true
    }

    /// Reports each channel's input and hands what was not read to `refused`, once. Waits
    /// for room in the queue.
    pub async fn report(&self, refused: &RefusedData, telemetry: &Telemetry) {
        let (mut inputs, open) = {
            let mut state = self.state.lock();
            (state.held, state.held_refused, state.ends) = (0, 0, 0);
            let mut open: Vec<_> = state.open.drain().map(|(_, i)| i).collect();
            open.sort_by_key(|i| i.channel);
            (std::mem::take(&mut state.closed), open)
        };
        inputs.extend(open);
        for input in inputs {
            let sent = std::mem::take(&mut *input.sent.lock());
            let read = input.read.load(Ordering::Acquire).min(sent.bytes);
            let cut = usize::try_from(read)
                .unwrap_or(usize::MAX)
                .min(sent.data.len());
            let (taken, left) = sent.data.split_at(cut);
            let unread = sent.bytes.saturating_sub(read);
            if unread > 0 {
                let whole = sent.ends.partition_point(|end| *end <= read);
                let messages = sent
                    .messages
                    .saturating_sub(u64::try_from(whole).unwrap_or(u64::MAX));
                refused.add_counted(input.channel, left, unread, messages);
            }
            if sent.refused_bytes > 0 {
                refused.add_counted(
                    input.channel,
                    &sent.refused,
                    sent.refused_bytes,
                    sent.refused_messages,
                );
            }
            if read > 0 {
                telemetry
                    .deliver(Note::ExecInput {
                        channel: input.channel,
                        data: taken.to_vec(),
                        bytes: read,
                    })
                    .await;
            }
        }
    }
}

/// A command's standard input, what it takes counted.
#[derive(Debug)]
pub struct Recorded<R> {
    inner: R,
    input: Arc<Input>,
}

impl<R> Recorded<R> {
    /// `inner`, read on behalf of `input`.
    pub fn new(inner: R, input: Arc<Input>) -> Self {
        Self { inner, input }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Recorded<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        std::task::ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        let taken = buf.filled().len().saturating_sub(before);
        self.input
            .read
            .fetch_add(u64::try_from(taken).unwrap_or(u64::MAX), Ordering::Release);
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt as _;

    use super::*;

    async fn reported(inputs: &ExecInputs) -> Vec<String> {
        let refused = RefusedData::new(1024);
        let (telemetry, mut rx) = Telemetry::new(64, 1024);
        inputs.report(&refused, &telemetry).await;
        inputs.report(&refused, &telemetry).await;
        refused.report(&telemetry).await;
        drop(telemetry);
        let mut out = Vec::new();
        while let Some(n) = rx.recv().await {
            out.push(match n {
                Note::ExecInput {
                    channel,
                    data,
                    bytes,
                } => format!(
                    "input {channel} {:?} {bytes}",
                    String::from_utf8_lossy(&data)
                ),
                Note::RefusedData {
                    channel,
                    data,
                    bytes,
                    messages,
                } => format!(
                    "refused {channel:?} {:?} {bytes} {messages}",
                    String::from_utf8_lossy(&data)
                ),
                _ => panic!("another note"),
            });
        }
        out
    }

    #[tokio::test]
    async fn what_a_command_read_is_its_input_and_the_rest_is_refused() {
        let inputs = ExecInputs::new(1024, 1024);
        assert!(!inputs.add(0, b"before", false), "no command yet");
        let input = inputs.open(0);
        assert!(inputs.add(0, b"abc", false));
        assert!(inputs.add(0, b"def", false));
        assert!(inputs.add(0, b"gh", false));
        let mut reader = Recorded::new(&b"abcd"[..], input);
        let mut got = Vec::new();
        reader
            .read_to_end(&mut got)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(got, b"abcd");
        assert!(inputs.add(0, b"late", true));
        assert_eq!(
            reported(&inputs).await,
            vec![
                "input 0 \"abcd\" 4".to_owned(),
                "refused Some(0) \"efghlate\" 8 3".to_owned(),
            ],
            "each byte once, in the order it was sent"
        );
    }

    #[tokio::test]
    async fn a_number_given_again_starts_a_new_input_and_the_bytes_are_bounded() {
        let inputs = ExecInputs::new(5, 2);
        let first = inputs.open(1);
        assert!(inputs.add(1, b"one", false));
        let mut got = [0u8; 8];
        let mut reader = Recorded::new(&b"one"[..], first);
        let n = reader
            .read(&mut got)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(n, 3);
        inputs.retire(1);
        assert!(
            !inputs.add(1, b"shell", false),
            "the new channel is not an exec"
        );
        let second = inputs.open(1);
        assert!(inputs.add(1, b"two-and-more", false));
        assert!(inputs.add(1, b"after", true));
        let mut reader = Recorded::new(&b"two-and-more"[..], second);
        let mut all = Vec::new();
        reader
            .read_to_end(&mut all)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            reported(&inputs).await,
            vec![
                "input 1 \"one\" 3".to_owned(),
                "input 1 \"tw\" 12".to_owned(),
                "refused Some(1) \"af\" 5 1".to_owned(),
            ],
            "five bytes of input and two refused kept in all, every one counted"
        );
    }
}
