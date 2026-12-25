//! Standard input of `exec` channels. A command reads it through [`Recorded`], which counts
//! what it takes; what the client sent comes from the engine's events. When the connection
//! ends, the bytes the command read are reported as the channel's input and the rest joins its
//! refused data ([`RefusedData`]): each byte is in one of the two, once.
//!
//! What is kept of it, read or not, comes out of the connection's upload budget (the persona's
//! `limits.max_buffered_uploads`), and so does what a command line holds of it
//! ([`Holding`]).

use std::collections::{HashMap, VecDeque};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};

use parking_lot::Mutex;
use rsh_clishell::hooks::InputAllowance;
use rsh_proto_ssh::{UploadBudget, UploadReservation};
use tokio::io::{AsyncRead, ReadBuf};

use super::refused::RefusedData;
use super::telemetry::{Note, Taken, Telemetry};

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
    late: Vec<u8>,
    late_bytes: u64,
    late_messages: u64,
    /// A piece was not kept whole: nothing after it is kept, so that what is kept is the
    /// start of what was sent.
    cut: bool,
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
    /// Bytes kept over all of them, and their share of the upload budget.
    held: usize,
    share: Option<UploadReservation>,
    /// Message ends kept over all of them.
    ends: usize,
}

/// The `exec` inputs of one connection: the first `limit` bytes sent to them are kept, as far
/// as the upload budget allows.
#[derive(Debug)]
pub struct ExecInputs {
    limit: usize,
    state: Mutex<State>,
}

impl ExecInputs {
    /// Nothing yet, with room for `limit` bytes over all channels.
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            state: Mutex::default(),
        }
    }

    /// A command is started on `channel`: what comes for it from now on is its input, held
    /// against the connection's `uploads`.
    pub fn open(&self, channel: u32, uploads: &UploadBudget) -> Arc<Input> {
        let input = Arc::new(Input {
            channel,
            sent: Mutex::default(),
            read: AtomicU64::new(0),
        });
        let mut state = self.state.lock();
        state.share.get_or_insert_with(|| uploads.reservation());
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
        let mut guard = self.state.lock();
        let state = &mut *guard;
        let Some(input) = state.open.get(&channel) else {
            return false;
        };
        let mut sent = input.sent.lock();
        let wanted = if sent.cut {
            0
        } else {
            self.limit.saturating_sub(state.held).min(data.len())
        };
        let total = state.held.saturating_add(wanted);
        let room = state
            .share
            .as_mut()
            .map_or(0, |share| share.grow_to(total))
            .saturating_sub(state.held)
            .min(wanted);
        state.held = state.held.saturating_add(room);
        sent.cut |= room < data.len();
        let kept = data.get(..room).unwrap_or_default();
        let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if refused {
            sent.late.extend_from_slice(kept);
            sent.late_bytes = sent.late_bytes.saturating_add(len);
            sent.late_messages = sent.late_messages.saturating_add(1);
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
        true
    }

    /// Reports each channel's input and hands what was not read to `refused`, once. Waits
    /// for room in the queue.
    pub async fn report(&self, refused: &RefusedData, telemetry: &Telemetry) {
        let (mut inputs, open, _share) = {
            let mut state = self.state.lock();
            (state.held, state.ends) = (0, 0);
            let mut open: Vec<_> = state.open.drain().map(|(_, i)| i).collect();
            open.sort_by_key(|i| i.channel);
            (std::mem::take(&mut state.closed), open, state.share.take())
        };
        inputs.extend(open);
        for input in inputs {
            let mut sent = std::mem::take(&mut *input.sent.lock());
            let read = input.read.load(Ordering::Acquire).min(sent.bytes);
            let cut = usize::try_from(read)
                .unwrap_or(usize::MAX)
                .min(sent.data.len());
            let left = sent.data.split_off(cut);
            let unread = sent.bytes.saturating_sub(read);
            if unread > 0 {
                let whole = sent.ends.partition_point(|end| *end <= read);
                let messages = sent
                    .messages
                    .saturating_sub(u64::try_from(whole).unwrap_or(u64::MAX));
                refused.add_held(input.channel, left, unread, messages);
            }
            if sent.late_bytes > 0 {
                refused.add_held(
                    input.channel,
                    sent.late,
                    sent.late_bytes,
                    sent.late_messages,
                );
            }
            if read > 0 {
                telemetry
                    .deliver(Note::ExecInput {
                        channel: input.channel,
                        data: sent.data,
                        bytes: read,
                    })
                    .await;
            }
        }
    }
}

/// Most bytes typed on the `shell` channels of one connection that are kept.
const MAX_TYPED_BYTES: usize = 64 * 1024;

/// What one command line took of its input, written by whoever watches it.
pub type TookLog = Arc<Mutex<Taken>>;

/// The handles of one `shell` command line on its record.
#[derive(Debug)]
pub struct Typing {
    /// Set by whoever sees the command line end by itself.
    pub done: Arc<AtomicBool>,
    /// What it took of what was typed.
    pub took: TookLog,
}

/// What the client typed on one `shell` channel.
#[derive(Debug)]
struct Typed {
    channel: u32,
    data: VecDeque<u8>,
    /// The start was forgotten, so the first line kept may not be whole.
    cut: bool,
    /// Set when the command line ran to its end: everything typed was then dealt with.
    done: Arc<AtomicBool>,
    took: TookLog,
}

impl Typed {
    /// Forgets at most `n` of the oldest bytes; how many went.
    fn forget(&mut self, n: usize) -> usize {
        let n = n.min(self.data.len());
        self.data.drain(..n);
        self.cut |= n > 0;
        n
    }

    /// The bytes kept, from the first line that is whole.
    fn whole_lines(self) -> Vec<u8> {
        let mut data = Vec::from(self.data);
        if self.cut {
            let from = data
                .iter()
                .position(|b| matches!(b, b'\r' | b'\n'))
                .map_or(data.len(), |i| i.saturating_add(1));
            data.drain(..from);
        }
        data
    }
}

#[derive(Debug, Default)]
struct TypedState {
    open: HashMap<u32, Typed>,
    closed: VecDeque<Typed>,
    held: usize,
}

impl TypedState {
    /// Keeps the last [`MAX_TYPED_BYTES`] of the connection: the oldest go, those of
    /// channels that are gone first, then those of `channel`, then of the others.
    fn make_room(&mut self, channel: u32) {
        let mut over = self.held.saturating_sub(MAX_TYPED_BYTES);
        if over == 0 {
            return;
        }
        while over > 0 {
            let Some(old) = self.closed.front_mut() else {
                break;
            };
            over = over.saturating_sub(old.forget(over));
            if old.data.is_empty() {
                self.closed.pop_front();
            }
        }
        if let Some(typed) = self.open.get_mut(&channel) {
            over = over.saturating_sub(typed.forget(over));
        }
        for typed in self.open.values_mut() {
            over = over.saturating_sub(typed.forget(over));
        }
        self.held = MAX_TYPED_BYTES.saturating_add(over);
    }

    fn close(&mut self, typed: Typed) {
        // One that ended by itself has nothing to report: it goes with what it took.
        if typed.done.load(Ordering::Acquire) {
            self.held = self.held.saturating_sub(typed.data.len());
        } else if !typed.data.is_empty() {
            self.closed.push_back(typed);
        }
    }
}

/// The input of one connection's `shell` channels. A command line with a terminal is hung up
/// with its client, and what was typed ahead of the command then running dies unread inside
/// it: the last of each channel's input is kept here, and what no command line was reported
/// for is recorded as received and not run.
#[derive(Debug, Default)]
pub struct TypedInputs {
    state: Mutex<TypedState>,
}

impl TypedInputs {
    /// A `shell` is started on `channel`.
    pub fn open(&self, channel: u32) -> Typing {
        let done = Arc::new(AtomicBool::new(false));
        let took = TookLog::default();
        let mut state = self.state.lock();
        let typed = Typed {
            channel,
            data: VecDeque::new(),
            cut: false,
            done: done.clone(),
            took: took.clone(),
        };
        if let Some(old) = state.open.insert(channel, typed) {
            state.close(old);
        }
        Typing { done, took }
    }

    /// The number `channel` belongs to a new channel.
    pub fn retire(&self, channel: u32) {
        let mut state = self.state.lock();
        if let Some(old) = state.open.remove(&channel) {
            state.close(old);
        }
    }

    /// `data` came for `channel`.
    pub fn add(&self, channel: u32, data: &[u8]) {
        let mut guard = self.state.lock();
        let state = &mut *guard;
        let Some(typed) = state.open.get_mut(&channel) else {
            return;
        };
        let skip = data.len().saturating_sub(MAX_TYPED_BYTES);
        let last = data.get(skip..).unwrap_or_default();
        if skip > 0 {
            state.held = state.held.saturating_sub(typed.forget(usize::MAX));
            typed.cut = true;
        }
        typed.data.extend(last);
        state.held = state.held.saturating_add(last.len());
        state.make_room(channel);
    }

    /// Hands what was typed on each channel whose command line did not end by itself to the
    /// telemetry, once.
    pub async fn report(&self, telemetry: &Telemetry) {
        let all = {
            let mut state = self.state.lock();
            state.held = 0;
            let mut open: Vec<_> = state.open.drain().map(|(_, t)| t).collect();
            open.sort_by_key(|t| t.channel);
            let mut all = std::mem::take(&mut state.closed);
            all.extend(open);
            all
        };
        for typed in all {
            if typed.done.load(Ordering::Acquire) {
                continue;
            }
            let channel = typed.channel;
            let took = std::mem::take(&mut *typed.took.lock());
            let data = typed.whole_lines();
            if !data.is_empty() {
                telemetry
                    .deliver(Note::TypedAhead {
                        channel,
                        data,
                        took,
                    })
                    .await;
            }
        }
    }
}

/// What one command line holds of the client's input, out of the connection's upload budget.
#[derive(Debug)]
pub struct Holding(UploadReservation);

impl Holding {
    /// Nothing held yet.
    pub fn new(uploads: &UploadBudget) -> Self {
        Self(uploads.reservation())
    }
}

impl InputAllowance for Holding {
    fn hold(&mut self, more: usize) -> bool {
        let before = self.0.held();
        let wanted = before.saturating_add(more);
        let allowed = self.0.grow_to(wanted) >= wanted;
        if !allowed {
            self.0.shrink_to(before);
        }
        allowed
    }

    fn release(&mut self) {
        self.0.shrink_to(0);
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
    async fn only_a_shell_that_was_cut_reports_what_was_typed() {
        let typed = TypedInputs::default();
        let finished = typed.open(0).done;
        typed.add(0, b"exit\r");
        finished.store(true, Ordering::Release);
        let _cut = typed.open(1);
        typed.add(1, b"sleep 30\rls\r");
        typed.add(7, b"no shell there");
        let (telemetry, mut rx) = Telemetry::new(64, 1024);
        typed.report(&telemetry).await;
        typed.report(&telemetry).await;
        drop(telemetry);
        let mut seen = Vec::new();
        while let Some(n) = rx.recv().await {
            if let Note::TypedAhead { channel, data, .. } = n {
                seen.push((channel, data));
            }
        }
        assert_eq!(seen, [(1, b"sleep 30\rls\r".to_vec())]);
    }

    #[test]
    fn what_is_kept_of_the_typing_is_bounded() {
        let typed = TypedInputs::default();
        let _done = typed.open(0);
        for _ in 0..100 {
            typed.add(0, &[b'a'; 4096]);
        }
        assert_eq!(typed.state.lock().held, MAX_TYPED_BYTES);
        // Over all the channels, closed ones too.
        let _second = typed.open(1);
        typed.retire(0);
        typed.add(1, &[b'b'; 3 * MAX_TYPED_BYTES]);
        let state = typed.state.lock();
        assert_eq!(state.held, MAX_TYPED_BYTES);
        assert!(state.closed.is_empty(), "the older channel was forgotten");
    }

    #[tokio::test]
    async fn the_last_of_what_was_typed_is_kept() {
        let typed = TypedInputs::default();
        let _cut = typed.open(0);
        // A paste far over what is kept, then the lines that matter.
        for i in 0..20_000 {
            typed.add(0, format!("echo {i}\r").as_bytes());
        }
        typed.add(0, b"sleep 30\rid\r");
        let (telemetry, mut rx) = Telemetry::new(64, 1024 * 1024);
        typed.report(&telemetry).await;
        drop(telemetry);
        let Some(Note::TypedAhead { data, .. }) = rx.recv().await else {
            panic!("nothing reported");
        };
        assert!(data.len() <= MAX_TYPED_BYTES);
        assert!(data.ends_with(b"echo 19999\rsleep 30\rid\r"));
        assert!(data.starts_with(b"echo "), "a line cut in two is left out");
    }

    #[tokio::test]
    async fn what_a_command_read_is_its_input_and_the_rest_is_refused() {
        let budget = UploadBudget::new(1024);
        let inputs = ExecInputs::new(1024);
        assert!(!inputs.add(0, b"before", false), "no command yet");
        let input = inputs.open(0, &budget);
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
        let budget = UploadBudget::new(1024);
        let inputs = ExecInputs::new(5);
        let first = inputs.open(1, &budget);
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
        let second = inputs.open(1, &budget);
        assert!(inputs.add(1, b"two-and-more", false));
        assert!(inputs.add(1, b"after", true));
        assert_eq!(budget.used(), 5, "what is kept is drawn from the budget");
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
                "refused Some(1) \"\" 5 1".to_owned(),
            ],
            "five bytes kept in all, the start of what each was sent, every byte counted"
        );
        assert_eq!(budget.used(), 0, "given back once reported");
    }

    #[tokio::test]
    async fn the_upload_budget_bounds_what_is_kept_and_what_is_held() {
        let budget = UploadBudget::new(10);
        let inputs = ExecInputs::new(1024);
        inputs.open(0, &budget);
        inputs.open(2, &budget);
        let mut holding = Holding::new(&budget);
        assert!(inputs.add(0, b"123456", false));
        assert!(holding.hold(3));
        assert!(!holding.hold(2), "one byte is left");
        assert!(inputs.add(2, b"abcdef", false));
        assert_eq!(budget.used(), 10);
        holding.release();
        assert!(
            inputs.add(2, b"ghij", false),
            "room again, but the start was cut"
        );
        assert!(holding.hold(3));
        drop(holding);
        assert_eq!(budget.used(), 7);
        assert_eq!(
            reported(&inputs).await,
            vec![
                "refused Some(0) \"123456\" 6 1".to_owned(),
                "refused Some(2) \"a\" 10 2".to_owned(),
            ]
        );
    }

    #[tokio::test]
    async fn what_nobody_read_is_reported_whole() {
        let budget = UploadBudget::new(1 << 20);
        let inputs = ExecInputs::new(1 << 20);
        inputs.open(0, &budget);
        let data = vec![b'x'; 200_000];
        assert!(inputs.add(0, &data, false));
        assert!(inputs.add(0, &data, true));
        let refused = RefusedData::new(16);
        refused.add(5, b"0123456789012345");
        let (telemetry, mut rx) = Telemetry::new(64, 1 << 22);
        inputs.report(&refused, &telemetry).await;
        refused.report(&telemetry).await;
        drop(telemetry);
        let mut kept = Vec::new();
        while let Some(n) = rx.recv().await {
            if let Note::RefusedData {
                channel,
                data,
                bytes,
                ..
            } = n
            {
                kept.push((channel, data.len(), bytes));
            }
        }
        assert_eq!(
            kept,
            vec![(Some(0), 400_000, 400_000), (Some(5), 16, 16)],
            "past the bound of what no command was ever given"
        );
    }
}
