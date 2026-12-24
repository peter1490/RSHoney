//! `AndX` chains (MS-CIFS 2.2.3.4 and 3.3.5.2.4): the commands of one message run in order,
//! each seeing the `UID`, `TID` and `FID` its predecessors produced, and are answered in one
//! message that ends at the first error.
//!
//! Every command is parsed where it stands in the request, so offsets and string alignment
//! stay those of the client; its answer is built as a message of its own and appended.

use crate::events::AnomalyKind;
use crate::persona::Smb1Legacy;
use crate::server::{Conn, FrameOutcome, nt};
use crate::wire::{le_u16, le_u32, patch};

use super::smb1_header;

const SMB1_CLOSE: u8 = 0x04;
const SMB1_FLUSH: u8 = 0x05;
const SMB1_LOCKING_ANDX: u8 = 0x24;
const SMB1_TRANSACTION: u8 = 0x25;
const SMB1_ECHO: u8 = 0x2B;
const SMB1_OPEN_ANDX: u8 = 0x2D;
const SMB1_READ_ANDX: u8 = 0x2E;
const SMB1_WRITE_ANDX: u8 = 0x2F;
const SMB1_TRANSACTION2: u8 = 0x32;
const SMB1_NEGOTIATE: u8 = 0x72;
const SMB1_SESSION_SETUP_ANDX: u8 = 0x73;
const SMB1_LOGOFF_ANDX: u8 = 0x74;
const SMB1_TREE_CONNECT_ANDX: u8 = 0x75;
const SMB1_NT_TRANSACT: u8 = 0xA0;
const SMB1_NT_CREATE_ANDX: u8 = 0xA2;

/// Where the status, `TID` and `UID` sit in a header, and `WordCount` after it.
const STATUS: std::ops::Range<usize> = 5..9;
const TID: std::ops::Range<usize> = 24..26;
const UID: std::ops::Range<usize> = 28..30;
const FIRST_BLOCK: usize = 32;

fn is_andx(command: u8) -> bool {
    matches!(
        command,
        SMB1_LOCKING_ANDX
            | SMB1_OPEN_ANDX
            | SMB1_READ_ANDX
            | SMB1_WRITE_ANDX
            | SMB1_SESSION_SETUP_ANDX
            | SMB1_LOGOFF_ANDX
            | SMB1_TREE_CONNECT_ANDX
            | SMB1_NT_CREATE_ANDX
    )
}

/// Whether the request's first command announces a follow-on command.
pub(super) fn has_follow_on(p: &[u8], command: u8) -> bool {
    is_andx(command)
        && p.get(FIRST_BLOCK).is_some_and(|words| *words >= 2)
        && p.get(FIRST_BLOCK + 1).is_some_and(|next| *next != 0xFF)
}

/// Commands that are never run as a follow-on: each answers with several messages, none or
/// with offsets that cannot be moved.
fn stands_alone(command: u8) -> bool {
    matches!(command, SMB1_ECHO | SMB1_NEGOTIATE | SMB1_NT_TRANSACT)
}

/// Severity "warning" of an `NTSTATUS`: the command did its work.
fn ends_the_chain(status: u32) -> bool {
    status != nt::SUCCESS && status >> 30 != 0b10
}

/// The words that hold the `FID` of the command at `at`, when it takes one.
fn fid_at(command: u8, at: usize) -> Option<usize> {
    match command {
        SMB1_READ_ANDX | SMB1_WRITE_ANDX | SMB1_LOCKING_ANDX => at.checked_add(5),
        SMB1_CLOSE | SMB1_FLUSH => at.checked_add(1),
        _ => None,
    }
}

/// Moves the offsets an answer counts from the header by `shift`.
fn move_offsets(command: u8, answer: &mut [u8], shift: usize) {
    let shift = u16::try_from(shift).unwrap_or(u16::MAX);
    // `DataOffset` of READ_ANDX; `ParameterOffset` and `DataOffset` of a transaction.
    let fields: &[(u8, usize)] = match command {
        SMB1_READ_ANDX => &[(12, 45)],
        SMB1_TRANSACTION | SMB1_TRANSACTION2 => &[(10, 41), (10, 47)],
        _ => &[],
    };
    for &(words, at) in fields {
        if answer.get(FIRST_BLOCK) == Some(&words)
            && let Some(offset) = le_u16(answer, at)
        {
            patch(answer, at, &offset.saturating_add(shift).to_le_bytes());
        }
    }
}

impl Conn {
    /// Runs the chain that starts with `first` and builds its one answer.
    pub(super) async fn legacy_chain(
        &mut self,
        p: &[u8],
        first: u8,
        l: &Smb1Legacy,
    ) -> FrameOutcome {
        let limit = self.persona.limits.max_compound.max(1);
        let mut request = p.to_vec();
        let (mut command, mut at) = (first, FIRST_BLOCK);
        let mut answer: Vec<u8> = Vec::new();
        // Where the block before this one starts in the answer, and whose it is.
        let mut previous = FIRST_BLOCK;
        let mut before = first;
        let mut fid: Option<u16> = None;
        let mut run = 0u32;
        let mut close = None;
        loop {
            // Read before the request's words are touched.
            let follow = (is_andx(command) && request.get(at).is_some_and(|w| *w >= 2))
                .then(|| {
                    let next = *request.get(at.checked_add(1)?)?;
                    let offset = le_u16(&request, at.checked_add(3)?)?;
                    (next != 0xFF).then_some((next, usize::from(offset)))
                })
                .flatten();
            if let (Some(fid), Some(field)) = (fid, fid_at(command, at)) {
                patch(&mut request, field, &fid.to_le_bytes());
            }
            run = run.saturating_add(1);
            let mut block = if run > 1 && stands_alone(command) {
                self.anomaly(
                    AnomalyKind::UnexpectedSmb1,
                    None,
                    format!("SMB1 command {command:#04x} as a follow-on command"),
                    &[],
                );
                self.chain_error(&request, command, l.unsupported_status, l)
            } else {
                let mut out = self.legacy_command(&request, at, command).await;
                close = out.close.take();
                match out.frames.pop() {
                    Some((_, m)) => m,
                    None => break,
                }
            };
            // `AndXOffset` has 16 bits: an answer longer than that cannot be chained.
            if !answer.is_empty()
                && answer.len().saturating_add(block.len()) > usize::from(u16::MAX)
            {
                self.anomaly(
                    AnomalyKind::LimitReached,
                    None,
                    "SMB1 chain answer past AndXOffset",
                    &[],
                );
                let full = self.persona.status.insufficient_resources;
                block = self.chain_error(&request, command, full, l);
            }
            let status = le_u32(&block, STATUS.start).unwrap_or(0);
            let start = if answer.is_empty() {
                answer = block;
                FIRST_BLOCK
            } else {
                if before == SMB1_TREE_CONNECT_ANDX && l.chain_tree_connect_padded {
                    let words = usize::from(answer.get(previous).copied().unwrap_or(0));
                    let at = previous.saturating_add(1).saturating_add(words * 2);
                    let bytes = usize::from(le_u16(&answer, at).unwrap_or(0));
                    answer.resize(answer.len().saturating_add(bytes + 1), 0);
                }
                // Keeping the shift even keeps the alignment of Unicode strings.
                if answer.len() % 2 == 1 {
                    answer.push(0);
                }
                let start = answer.len();
                move_offsets(command, &mut block, start.saturating_sub(FIRST_BLOCK));
                let offset = u16::try_from(start).unwrap_or(u16::MAX);
                if let Some(field) = answer.get_mut(previous.saturating_add(1)) {
                    *field = command;
                }
                patch(
                    &mut answer,
                    previous.saturating_add(3),
                    &offset.to_le_bytes(),
                );
                // The header speaks for the last command run.
                for range in [STATUS, TID, UID] {
                    if let (Some(to), Some(from)) =
                        (answer.get_mut(range.clone()), block.get(range))
                    {
                        to.copy_from_slice(from);
                    }
                }
                answer.extend_from_slice(block.get(FIRST_BLOCK..).unwrap_or_default());
                start
            };
            // The last block's offset is what it would be on its own.
            if is_andx(command) && answer.get(start).is_some_and(|w| *w >= 2) {
                let end = if l.andx_offset_zero {
                    0
                } else {
                    u16::try_from(answer.len()).unwrap_or(u16::MAX)
                };
                patch(&mut answer, start.saturating_add(3), &end.to_le_bytes());
            }
            previous = start;
            before = command;
            if close.is_some() || ends_the_chain(status) {
                break;
            }
            let Some((next, offset)) = follow else {
                break;
            };
            for range in [TID, UID] {
                if let (Some(to), Some(from)) = (request.get_mut(range.clone()), answer.get(range))
                {
                    to.copy_from_slice(from);
                }
            }
            if command == SMB1_NT_CREATE_ANDX && status == nt::SUCCESS {
                fid = le_u16(&answer, start.saturating_add(6));
            }
            // Offsets only go forward, so a chain cannot loop.
            let bad = offset <= at.saturating_add(2) || offset >= request.len();
            let error = if bad {
                Some(self.persona.status.invalid_parameter)
            } else if run >= limit {
                Some(self.persona.status.insufficient_resources)
            } else {
                None
            };
            if let Some(error) = error {
                let kind = if bad {
                    AnomalyKind::MalformedRequest
                } else {
                    AnomalyKind::LimitReached
                };
                self.anomaly(kind, None, format!("SMB1 chain at {next:#04x}"), p);
                if answer.len() % 2 == 1 {
                    answer.push(0);
                }
                let end = u16::try_from(answer.len()).unwrap_or(u16::MAX);
                if let Some(field) = answer.get_mut(previous.saturating_add(1)) {
                    *field = next;
                }
                patch(&mut answer, previous.saturating_add(3), &end.to_le_bytes());
                patch(&mut answer, STATUS.start, &error.to_le_bytes());
                answer.extend_from_slice(&[0, 0, 0]);
                break;
            }
            command = next;
            at = offset;
        }
        // The answer names the command that opened the chain.
        if let Some(field) = answer.get_mut(4) {
            *field = first;
        }
        FrameOutcome {
            frames: if answer.is_empty() {
                Vec::new()
            } else {
                vec![(0, answer)]
            },
            close,
        }
    }

    /// The answer of a follow-on command that is not run.
    fn chain_error(&self, request: &[u8], command: u8, status: u32, l: &Smb1Legacy) -> Vec<u8> {
        let uid = le_u16(request, UID.start).unwrap_or(0);
        let mut m = smb1_header(request, command, status, l.flags, l.flags2, uid);
        m.extend_from_slice(&[0, 0, 0]);
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answer_offsets_move_with_their_block() {
        let mut read = vec![0u8; 64];
        read[32] = 12;
        read[45] = 60;
        move_offsets(SMB1_READ_ANDX, &mut read, 40);
        assert_eq!(le_u16(&read, 45), Some(100));
        let mut transaction = vec![0u8; 64];
        transaction[32] = 10;
        transaction[41] = 56;
        transaction[47] = 60;
        move_offsets(SMB1_TRANSACTION2, &mut transaction, 40);
        assert_eq!(
            (le_u16(&transaction, 41), le_u16(&transaction, 47)),
            (Some(96), Some(100))
        );
        // An error answer has no words to move.
        let mut error = vec![0u8; 35];
        move_offsets(SMB1_READ_ANDX, &mut error, 40);
        assert_eq!(error, vec![0u8; 35]);
    }
}
