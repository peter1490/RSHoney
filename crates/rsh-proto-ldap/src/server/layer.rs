//! The SASL security layer a bind negotiated (RFC 4422 §3.7): after it, each direction is a
//! sequence of buffers, four octets of length followed by a token of the mechanism. The
//! mechanism's [`SecurityContext`] seals or signs; the framing is here.

use rsh_base::SecurityContext;

/// What a token adds to the message it carries, at most.
const TOKEN_OVERHEAD: usize = 1024;

pub(crate) struct Layer {
    context: Box<dyn SecurityContext>,
    /// The client has sent a buffer: from then on both directions are buffers. Until then a
    /// client that negotiated the layer and writes plain LDAP is served in plain.
    active: bool,
    /// Unwrapped octets not framed into messages yet (a message may span buffers).
    pub plain: Vec<u8>,
    /// Messages gathered for the next outgoing buffer.
    pub gathered: Vec<u8>,
}

/// What [`Layer::open`] found at the start of the input.
pub(crate) enum Opened {
    /// Not a whole buffer yet.
    More,
    /// One buffer was unwrapped into `plain`.
    Buffer,
    /// A length outside the limit or a token the context refuses: the octets, at most
    /// `cap` of them. The stream cannot continue.
    Bad(Vec<u8>),
}

impl Layer {
    pub fn new(context: Box<dyn SecurityContext>) -> Self {
        Self {
            context,
            active: false,
            plain: Vec::new(),
            gathered: Vec::new(),
        }
    }

    /// A layer negotiated by a new bind takes the place of `old`. `plain`: plain LDAP is
    /// accepted until the first buffer.
    pub fn replacing(context: Box<dyn SecurityContext>, old: Option<Self>, plain: bool) -> Self {
        let mut layer = Self::new(context);
        layer.active = !plain;
        if let Some(old) = old {
            layer.active |= old.active;
            layer.plain = old.plain;
        }
        layer
    }

    pub fn active(&self) -> bool {
        self.active
    }

    /// Whether `input` is read as buffers.
    pub fn reads(&self, input: &[u8]) -> bool {
        // An LDAP message starts with 0x30; no acceptable buffer length does.
        self.active || input.first().is_some_and(|b| *b != 0x30)
    }

    /// Unwraps the buffer at the start of `input`, which carries at most a message of `max`
    /// octets.
    pub fn open(&mut self, input: &mut Vec<u8>, max: usize, cap: usize) -> Opened {
        let Some(head) = input.first_chunk::<4>() else {
            return Opened::More;
        };
        let limit = max.saturating_add(TOKEN_OVERHEAD);
        let length = usize::try_from(u32::from_be_bytes(*head)).unwrap_or(usize::MAX);
        if length == 0 || length > limit {
            return refuse(input, cap);
        }
        let end = length.saturating_add(4);
        let Some(token) = input.get(4..end) else {
            return Opened::More;
        };
        let Some(plain) = self.context.unwrap(token) else {
            return refuse(input, cap);
        };
        self.active = true;
        self.plain.extend_from_slice(&plain);
        input.drain(..end);
        Opened::Buffer
    }

    /// The octets to write for `message`; `None` when the context cannot be used any more.
    pub fn seal<'a>(&mut self, message: &'a [u8]) -> Option<std::borrow::Cow<'a, [u8]>> {
        if !self.active {
            return Some(message.into());
        }
        let token = self.context.wrap(message)?;
        let length = u32::try_from(token.len()).ok()?;
        let mut buffer = length.to_be_bytes().to_vec();
        buffer.extend(token);
        Some(buffer.into())
    }
}

fn refuse(input: &mut Vec<u8>, cap: usize) -> Opened {
    let raw = input
        .get(..input.len().min(cap))
        .unwrap_or_default()
        .to_vec();
    input.clear();
    Opened::Bad(raw)
}
