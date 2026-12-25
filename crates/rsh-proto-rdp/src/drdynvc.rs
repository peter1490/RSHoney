//! The server's side of the dynamic virtual channels ([MS-RDPEDYC]) as far as opening them
//! goes: what it sends for the client's channel PDUs on the `drdynvc` static channel. What it
//! asks for, after which capability versions and what it writes on an open channel come from
//! [`DynamicChannelsPersona`].

use crate::persona::DynamicChannelsPersona;

/// `CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST`: only a whole PDU in one chunk is read, and only
/// whole PDUs are written.
const FIRST_AND_LAST: u32 = 0x0000_0003;
/// Length of the `CHANNEL_PDU_HEADER`.
const CHANNEL_HEADER: usize = 8;

const CMD_CREATE: u8 = 0x1;
const CMD_DATA: u8 = 0x3;
const CMD_CLOSE: u8 = 0x4;
const CMD_CAPS: u8 = 0x5;

/// What the client told about itself that decides which channels are asked for.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ClientFacts {
    pub(crate) early_capability_flags: u16,
    pub(crate) color_depth: u16,
}

/// The channel ids of one connection. Ids are one byte: the server hands out the lowest free
/// one from 1.
pub(crate) struct Drdynvc {
    /// The static channel that carries the PDUs.
    pub(crate) channel: u16,
    in_use: [bool; 256],
    /// The persona channel each id was last handed out for.
    asked: [Option<u8>; 256],
}

impl Drdynvc {
    pub(crate) fn new(channel: u16) -> Self {
        Self {
            channel,
            in_use: [false; 256],
            asked: [None; 256],
        }
    }

    /// The static channel PDUs (with their `CHANNEL_PDU_HEADER`) the server sends for `pdu`,
    /// one of the client's on the static channel. Hostile input: anything unreadable is
    /// answered with nothing.
    pub(crate) fn receive(
        &mut self,
        persona: &DynamicChannelsPersona,
        client: ClientFacts,
        pdu: &[u8],
    ) -> Vec<Vec<u8>> {
        let Some((flags, data)) = channel_pdu(pdu) else {
            return Vec::new();
        };
        if flags & FIRST_AND_LAST != FIRST_AND_LAST {
            return Vec::new();
        }
        let Some((&first, rest)) = data.split_first() else {
            return Vec::new();
        };
        let width = first & 0x03;
        match first >> 4 {
            CMD_CAPS => self.capabilities(persona, client, rest),
            CMD_CREATE => self.create_response(persona, width, rest),
            CMD_CLOSE => {
                if let Some((id, _)) = channel_id(width, rest) {
                    self.mark(id, false);
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// `pad` and `version` of a Capabilities Response.
    fn capabilities(
        &mut self,
        persona: &DynamicChannelsPersona,
        client: ClientFacts,
        rest: &[u8],
    ) -> Vec<Vec<u8>> {
        let Some(&[_pad, low, high]) = rest.first_chunk::<3>() else {
            return Vec::new();
        };
        if !persona
            .capability_versions
            .contains(&u16::from_le_bytes([low, high]))
        {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (index, channel) in persona.channels.iter().enumerate() {
            let flagged = channel
                .client_early_capability_flag
                .is_none_or(|f| client.early_capability_flags & f != 0);
            let deep = channel
                .min_color_depth
                .is_none_or(|d| client.color_depth >= d);
            if !flagged || !deep {
                continue;
            }
            let (Ok(index), Some(id)) = (u8::try_from(index), self.free()) else {
                continue;
            };
            self.mark(u32::from(id), true);
            if let Some(slot) = self.asked.get_mut(usize::from(id)) {
                *slot = Some(index);
            }
            let mut body = vec![CMD_CREATE << 4, id];
            body.extend_from_slice(channel.name.as_bytes());
            body.push(0);
            out.extend(wrap(&body));
        }
        out
    }

    /// A Create Response: the channel id and `creationStatus`.
    fn create_response(
        &mut self,
        persona: &DynamicChannelsPersona,
        width: u8,
        rest: &[u8],
    ) -> Vec<Vec<u8>> {
        let Some((id, rest)) = channel_id(width, rest) else {
            return Vec::new();
        };
        let Some(&status) = rest.first_chunk::<4>() else {
            return Vec::new();
        };
        let Some(channel) = self
            .asked_for(id)
            .and_then(|i| persona.channels.get(usize::from(i)))
        else {
            return Vec::new();
        };
        let open = u32::from_le_bytes(status) == 0;
        self.mark(id, open);
        if !open || channel.data_on_open.is_empty() {
            return Vec::new();
        }
        let Ok(id) = u8::try_from(id) else {
            return Vec::new();
        };
        let mut body = vec![CMD_DATA << 4, id];
        body.extend_from_slice(&channel.data_on_open);
        wrap(&body).into_iter().collect()
    }

    fn free(&self) -> Option<u8> {
        (1..=u8::MAX).find(|&id| !self.in_use.get(usize::from(id)).copied().unwrap_or(true))
    }

    fn asked_for(&self, id: u32) -> Option<u8> {
        let id = usize::try_from(id).ok()?;
        self.asked.get(id).copied().flatten()
    }

    fn mark(&mut self, id: u32, used: bool) {
        if let Some(slot) = usize::try_from(id)
            .ok()
            .and_then(|i| self.in_use.get_mut(i))
        {
            *slot = used;
        }
    }
}

/// `flags` and data of a static channel PDU.
fn channel_pdu(pdu: &[u8]) -> Option<(u32, &[u8])> {
    let flags = pdu.get(4..CHANNEL_HEADER)?.first_chunk::<4>()?;
    Some((u32::from_le_bytes(*flags), pdu.get(CHANNEL_HEADER..)?))
}

/// The channel id whose width the two low bits of the first byte give, and what follows it.
fn channel_id(width: u8, data: &[u8]) -> Option<(u32, &[u8])> {
    let length = match width {
        0 => 1,
        1 => 2,
        _ => 4,
    };
    let (bytes, rest) = (data.get(..length)?, data.get(length..)?);
    let mut id = [0u8; 4];
    id.get_mut(..length)?.copy_from_slice(bytes);
    Some((u32::from_le_bytes(id), rest))
}

/// `body` behind a `CHANNEL_PDU_HEADER`.
fn wrap(body: &[u8]) -> Option<Vec<u8>> {
    let length = u32::try_from(body.len()).ok()?;
    let mut out = length.to_le_bytes().to_vec();
    out.extend_from_slice(&FIRST_AND_LAST.to_le_bytes());
    out.extend_from_slice(body);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persona::DynamicChannelPersona;

    fn persona() -> DynamicChannelsPersona {
        DynamicChannelsPersona {
            static_channel: "drdynvc".to_owned(),
            capability_versions: vec![2, 3],
            channels: vec![
                DynamicChannelPersona {
                    name: "gfx".to_owned(),
                    client_early_capability_flag: Some(0x0100),
                    min_color_depth: Some(32),
                    data_on_open: Vec::new(),
                },
                DynamicChannelPersona {
                    name: "display".to_owned(),
                    client_early_capability_flag: None,
                    min_color_depth: None,
                    data_on_open: vec![0xAA, 0xBB],
                },
            ],
        }
    }

    const PLAIN: ClientFacts = ClientFacts {
        early_capability_flags: 0,
        color_depth: 16,
    };
    const GFX: ClientFacts = ClientFacts {
        early_capability_flags: 0x0100,
        color_depth: 32,
    };

    fn pdu(body: &[u8]) -> Vec<u8> {
        wrap(body).unwrap()
    }

    fn bodies(replies: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        replies.into_iter().map(|r| r[8..].to_vec()).collect()
    }

    #[test]
    fn channels_are_asked_for_and_written_on_as_the_persona_says() {
        let p = persona();
        let mut d = Drdynvc::new(1005);
        // Version 1 asks for nothing, version 3 does.
        assert!(d.receive(&p, PLAIN, &pdu(&[0x50, 0, 1, 0])).is_empty());
        let first = bodies(d.receive(&p, PLAIN, &pdu(&[0x50, 0, 3, 0])));
        assert_eq!(first, vec![b"\x10\x01display\0".to_vec()]);
        // A client with the graphics pipeline gets that channel too, with the next free ids.
        let second = bodies(d.receive(&p, GFX, &pdu(&[0x50, 0, 2, 0])));
        assert_eq!(
            second,
            vec![b"\x10\x02gfx\0".to_vec(), b"\x10\x03display\0".to_vec()]
        );
        // Open: the data; refused: nothing, and the id is free again.
        assert_eq!(
            bodies(d.receive(&p, GFX, &pdu(&[0x10, 3, 0, 0, 0, 0]))),
            vec![vec![0x30, 3, 0xAA, 0xBB]]
        );
        assert!(d.receive(&p, GFX, &pdu(&[0x10, 1, 5, 0, 0, 0])).is_empty());
        let third = bodies(d.receive(&p, PLAIN, &pdu(&[0x50, 0, 2, 0])));
        assert_eq!(third, vec![b"\x10\x01display\0".to_vec()]);
        // A wider channel id, a close and ids never handed out.
        assert_eq!(
            bodies(d.receive(&p, GFX, &pdu(&[0x11, 3, 0, 0, 0, 0, 0]))).len(),
            1
        );
        assert!(d.receive(&p, GFX, &pdu(&[0x40, 3])).is_empty());
        assert!(d.receive(&p, GFX, &pdu(&[0x10, 9, 0, 0, 0, 0])).is_empty());
        assert!(
            d.receive(&p, GFX, &pdu(&[0x11, 0x2C, 1, 0, 0, 0, 0]))
                .is_empty()
        );
    }

    #[test]
    fn a_pdu_that_is_not_whole_is_passed_over() {
        let p = persona();
        let mut d = Drdynvc::new(1005);
        for bad in [
            Vec::new(),
            vec![0x50, 0, 2, 0],
            pdu(&[]),
            pdu(&[0x50, 0, 2]),
            {
                let mut first_only = pdu(&[0x50, 0, 2, 0]);
                first_only[4] = 1;
                first_only
            },
        ] {
            assert!(d.receive(&p, PLAIN, &bad).is_empty(), "{bad:?}");
        }
    }

    #[test]
    fn ids_run_out_and_nothing_more_is_asked_for() {
        let p = persona();
        let mut d = Drdynvc::new(1005);
        let caps = pdu(&[0x50, 0, 2, 0]);
        let asked: usize = (0..400).map(|_| d.receive(&p, PLAIN, &caps).len()).sum();
        assert_eq!(asked, 255);
    }
}
