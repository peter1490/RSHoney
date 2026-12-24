//! RELP, the Reliable Event Logging Protocol, client side: what rsyslog's `imrelp` speaks.
//!
//! A frame is `TXNR SP COMMAND SP DATALEN [SP DATA] LF`. The client opens with its offers,
//! sends each message as a `syslog` command and the server answers every transaction with
//! `rsp 200` once it has taken the message. A message counts as delivered only then, so a
//! connection that dies loses nothing: what was not answered is sent again.

use std::collections::VecDeque;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{DeliveryError, ResponseClass};

/// Most messages sent and not yet answered.
pub(super) const WINDOW: usize = 128;
/// Largest transaction number; the one after it is 1.
const MAX_TXNR: u32 = 999_999_999;
/// Longest data of a frame accepted from the server.
const MAX_DATA: usize = 16 * 1024;
/// Longest header of a frame: two numbers, a command and three blanks.
const MAX_HEADER: usize = 9 + 1 + 32 + 1 + 9 + 1;

/// One frame.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Frame {
    pub txnr: u32,
    pub command: String,
    pub data: Vec<u8>,
}

/// The bytes of a frame.
pub(super) fn encode(txnr: u32, command: &str, data: &[u8]) -> Vec<u8> {
    let mut out = format!("{txnr} {command} {}", data.len()).into_bytes();
    if !data.is_empty() {
        out.push(b' ');
        out.extend_from_slice(data);
    }
    out.push(b'\n');
    out
}

/// Bytes that are not RELP.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Malformed;

/// Takes the next blank-terminated word of at most `max` bytes of `buf` from `at`. `None` when
/// more bytes are needed.
fn word<'a>(buf: &'a [u8], at: &mut usize, max: usize) -> Result<Option<&'a [u8]>, Malformed> {
    let rest = buf.get(*at..).unwrap_or_default();
    match rest
        .iter()
        .take(max + 1)
        .position(|&b| b == b' ' || b == b'\n')
    {
        Some(0) => Err(Malformed),
        Some(end) => {
            *at = at.saturating_add(end);
            Ok(rest.get(..end))
        }
        None if rest.len() > max => Err(Malformed),
        None => Ok(None),
    }
}

fn number(word: &[u8]) -> Result<u32, Malformed> {
    if !word.iter().all(u8::is_ascii_digit) {
        return Err(Malformed);
    }
    std::str::from_utf8(word)
        .ok()
        .and_then(|w| w.parse().ok())
        .ok_or(Malformed)
}

/// Reads one frame from the start of `buf`: the frame and its length, or `None` when `buf`
/// does not hold a whole one yet.
pub(super) fn parse(buf: &[u8]) -> Result<Option<(Frame, usize)>, Malformed> {
    let mut at = 0;
    let Some(txnr) = word(buf, &mut at, 9)? else {
        return Ok(None);
    };
    let txnr = number(txnr)?;
    if buf.get(at) != Some(&b' ') {
        return Err(Malformed);
    }
    at = at.saturating_add(1);
    let Some(command) = word(buf, &mut at, 32)? else {
        return Ok(None);
    };
    if !command.iter().all(u8::is_ascii_alphabetic) || buf.get(at) != Some(&b' ') {
        return Err(Malformed);
    }
    let command = String::from_utf8_lossy(command).into_owned();
    at = at.saturating_add(1);
    let Some(length) = word(buf, &mut at, 9)? else {
        return Ok(None);
    };
    let length = usize::try_from(number(length)?).map_err(|_| Malformed)?;
    if length > MAX_DATA {
        return Err(Malformed);
    }
    let mut data = Vec::new();
    if length > 0 {
        match buf.get(at) {
            Some(b' ') => at = at.saturating_add(1),
            Some(_) => return Err(Malformed),
            None => return Ok(None),
        }
        let end = at.saturating_add(length);
        let Some(bytes) = buf.get(at..end) else {
            return Ok(None);
        };
        data = bytes.to_vec();
        at = end;
    }
    match buf.get(at) {
        Some(b'\n') => Ok(Some((
            Frame {
                txnr,
                command,
                data,
            },
            at.saturating_add(1),
        ))),
        Some(_) => Err(Malformed),
        None => Ok(None),
    }
}

/// The status code a response starts with.
fn status(data: &[u8]) -> Option<u16> {
    let code = data.get(..3)?;
    if !code.iter().all(u8::is_ascii_digit) || data.get(3).is_some_and(|b| b.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(code).ok()?.parse().ok()
}

fn protocol(what: &'static str) -> DeliveryError {
    DeliveryError::transient(ResponseClass::Protocol, what)
}

/// An open RELP session.
pub(super) struct Session<S> {
    io: S,
    /// Bytes received and not yet read as frames.
    buf: Vec<u8>,
    next: u32,
    /// Longest wait for one write or one response.
    deadline: Duration,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Session<S> {
    /// Opens a session on a fresh connection.
    pub async fn open(io: S, deadline: Duration) -> Result<Self, DeliveryError> {
        let mut session = Self {
            io,
            buf: Vec::new(),
            next: 1,
            deadline,
        };
        let offers = concat!(
            "relp_version=0\nrelp_software=rsh-publish,",
            env!("CARGO_PKG_VERSION"),
            "\ncommands=syslog"
        );
        let txnr = session.send("open", offers.as_bytes()).await?;
        session.flush().await?;
        let (answered, code, data) = session.response().await?;
        if answered != txnr || code != 200 {
            return Err(protocol("the collector refused the RELP session"));
        }
        // The offers follow the status line; a server that lists its commands lists this one.
        let text = String::from_utf8_lossy(&data);
        let refused = text
            .lines()
            .find_map(|l| l.strip_prefix("commands="))
            .is_some_and(|c| !c.split(',').any(|c| c == "syslog"));
        if refused {
            return Err(protocol("the collector does not take syslog over RELP"));
        }
        Ok(session)
    }

    /// The stream under the session.
    pub fn stream(&mut self) -> &mut S {
        &mut self.io
    }

    /// Whether bytes wait to be read: nothing is expected between batches.
    pub fn has_unread(&self) -> bool {
        !self.buf.is_empty()
    }

    async fn send(&mut self, command: &str, data: &[u8]) -> Result<u32, DeliveryError> {
        let txnr = self.next;
        self.next = if txnr >= MAX_TXNR { 1 } else { txnr + 1 };
        let frame = encode(txnr, command, data);
        match tokio::time::timeout(self.deadline, self.io.write_all(&frame)).await {
            Ok(Ok(())) => Ok(txnr),
            Ok(Err(_)) => Err(protocol("write failed")),
            Err(_) => Err(DeliveryError::transient(
                ResponseClass::Timeout,
                "write timed out",
            )),
        }
    }

    async fn flush(&mut self) -> Result<(), DeliveryError> {
        match tokio::time::timeout(self.deadline, self.io.flush()).await {
            Ok(Ok(())) => Ok(()),
            _ => Err(protocol("write failed")),
        }
    }

    /// The next response: the transaction it answers, its code and what follows.
    async fn response(&mut self) -> Result<(u32, u16, Vec<u8>), DeliveryError> {
        let read = async {
            loop {
                match parse(&self.buf) {
                    Ok(Some((frame, used))) => {
                        self.buf.drain(..used.min(self.buf.len()));
                        return Ok(frame);
                    }
                    Ok(None) if self.buf.len() <= MAX_HEADER + MAX_DATA => {}
                    _ => return Err(protocol("not a RELP response")),
                }
                let mut chunk = [0u8; 2048];
                match self.io.read(&mut chunk).await {
                    Ok(0) => return Err(protocol("the collector closed the connection")),
                    Ok(n) => self
                        .buf
                        .extend_from_slice(chunk.get(..n).unwrap_or_default()),
                    Err(_) => return Err(protocol("read failed")),
                }
            }
        };
        let frame = tokio::time::timeout(self.deadline, read)
            .await
            .map_err(|_| {
                DeliveryError::transient(ResponseClass::Timeout, "the collector did not answer")
            })??;
        match frame.command.as_str() {
            "rsp" => {
                let code = status(&frame.data).ok_or_else(|| protocol("not a RELP response"))?;
                Ok((frame.txnr, code, frame.data))
            }
            "serverclose" => Err(protocol("the collector is closing")),
            _ => Err(protocol("not a RELP response")),
        }
    }

    /// Sends `messages` and waits until every one is answered. `taken` is told, as it grows,
    /// how many messages from the start are all taken.
    pub async fn deliver<I: Iterator<Item = String>>(
        &mut self,
        mut messages: I,
        mut taken: impl FnMut(usize),
    ) -> Result<usize, DeliveryError> {
        // (transaction, position) of what is sent and not answered, oldest first.
        let mut waiting: VecDeque<(u32, usize)> = VecDeque::with_capacity(WINDOW);
        let mut sent = 0usize;
        let mut bytes = 0usize;
        let mut done = false;
        // Why nothing more is sent. What the collector had answered by then is still read, so
        // that it is not sent again.
        let mut failed = None;
        loop {
            while failed.is_none() && !done && waiting.len() < WINDOW {
                match messages.next() {
                    Some(message) => match self.send("syslog", message.as_bytes()).await {
                        Ok(txnr) => {
                            bytes = bytes.saturating_add(message.len());
                            waiting.push_back((txnr, sent));
                            sent = sent.saturating_add(1);
                        }
                        Err(e) => failed = Some(e),
                    },
                    None => done = true,
                }
            }
            if waiting.is_empty() {
                return failed.map_or(Ok(bytes), Err);
            }
            if failed.is_none() {
                failed = self.flush().await.err();
            }
            let (txnr, code, _) = match self.response().await {
                Ok(response) => response,
                Err(e) => return Err(failed.unwrap_or(e)),
            };
            let Some(at) = waiting.iter().position(|(t, _)| *t == txnr) else {
                return Err(protocol("an answer to nothing"));
            };
            if code != 200 {
                return Err(protocol("the collector refused a message"));
            }
            waiting.remove(at);
            // A message whose send failed is not among those answered.
            taken(waiting.front().map_or(sent, |(_, position)| *position));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn frames_read_as_written() {
        for (txnr, command, data) in [
            (1, "open", b"relp_version=0\ncommands=syslog".as_slice()),
            (MAX_TXNR, "syslog", b"<13>1 - - - - - - a\n b"),
            (7, "close", b""),
        ] {
            let bytes = encode(txnr, command, data);
            let (frame, used) = parse(&bytes).unwrap().unwrap();
            assert_eq!(used, bytes.len());
            assert_eq!((frame.txnr, frame.command.as_str()), (txnr, command));
            assert_eq!(frame.data, data);
            // Every prefix asks for more.
            for n in 0..bytes.len() {
                assert_eq!(parse(&bytes[..n]), Ok(None), "{n} of {bytes:?}");
            }
        }
        assert_eq!(status(b"200 OK"), Some(200));
        assert_eq!(status(b"500 error"), Some(500));
        assert_eq!(status(b"2000"), None);
        assert_eq!(status(b"OK"), None);
    }

    #[test]
    fn what_is_not_relp_is_refused() {
        for bytes in [
            b" 1 rsp 0\n".as_slice(),
            b"x rsp 0\n",
            b"1234567890 rsp 0\n",
            b"1 r5p 0\n",
            b"1 rsp x\n",
            b"1 rsp 999999999 ",
            b"1 rsp 3 200x",
            b"1 rsp 0 x",
            b"HTTP/1.1 400 Bad Request\r\n",
        ] {
            assert_eq!(parse(bytes), Err(Malformed), "{bytes:?}");
        }
    }

    proptest! {
        #[test]
        fn any_bytes_are_read_without_panic(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
            if let Ok(Some((frame, used))) = parse(&bytes) {
                prop_assert!(used <= bytes.len());
                prop_assert!(frame.data.len() <= MAX_DATA);
            }
        }

        #[test]
        fn a_frame_is_read_back_from_a_longer_stream(
            txnr in 0..=MAX_TXNR,
            data in proptest::collection::vec(any::<u8>(), 0..200),
            rest in proptest::collection::vec(any::<u8>(), 0..50),
        ) {
            let mut bytes = encode(txnr, "rsp", &data);
            let length = bytes.len();
            bytes.extend_from_slice(&rest);
            let (frame, used) = parse(&bytes).unwrap().unwrap();
            prop_assert_eq!(used, length);
            prop_assert_eq!(frame.data, data);
        }
    }
}
