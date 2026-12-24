//! `IOCTL`: validate-negotiate, named-pipe transceive, and persona statuses for the rest.

use super::fsctl::FSCTL_NETWORK_INTERFACE_INFO;
use super::{Conn, Reply, Request, Target, nt};
use crate::events::{AnomalyKind, EndReason, SmbEvent};
use crate::persona::{TransceiveInterim, ValidateNegotiatePolicy};
use crate::smb2::{FileId, Header, cmd, flags, msg};
use crate::wire::{Put, Reader};

const FSCTL_VALIDATE_NEGOTIATE_INFO: u32 = 0x0014_0204;
const FSCTL_PIPE_TRANSCEIVE: u32 = 0x0011_C017;
const FSCTL_DFS_GET_REFERRALS: u32 = 0x0006_0194;
/// The control codes that name no file and carry an all-ones `FileId` (MS-SMB2 3.3.5.15):
/// DFS referrals (two forms), pipe wait, validate negotiate and network interface query.
const HANDLELESS: [u32; 5] = [
    0x0006_0194,
    0x0006_01B0,
    0x0011_0018,
    FSCTL_VALIDATE_NEGOTIATE_INFO,
    0x0014_01FC,
];
/// `SMB2_0_IOCTL_IS_FSCTL`.
const IOCTL_IS_FSCTL: u32 = 0x0000_0001;

/// What the `FileId` of an `IOCTL` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IoctlTarget {
    None,
    File,
    Directory,
    Pipe,
}

impl Conn {
    pub(crate) async fn ioctl(&mut self, req: &Request<'_>) -> Reply {
        let st = self.persona.status;
        let Some(io) = msg::parse_ioctl(req.msg) else {
            self.anomaly(
                AnomalyKind::MalformedRequest,
                Some(cmd::IOCTL),
                "undecodable ioctl",
                req.msg,
            );
            return Reply::err(st.invalid_parameter);
        };
        let file_id = req.file_id(io.file_id);
        let (reply, path) = if io.flags != IOCTL_IS_FSCTL {
            (Reply::err(st.not_supported), None)
        } else {
            match io.ctl_code {
                FSCTL_VALIDATE_NEGOTIATE_INFO => (
                    self.validate_negotiate(&io.input, io.file_id, io.max_output),
                    None,
                ),
                FSCTL_PIPE_TRANSCEIVE => {
                    self.transceive(req, file_id, &io.input, io.max_output)
                        .await
                }
                code => {
                    let target = self.ioctl_target(req, file_id);
                    // A code that acts on a file fails on its handle before anything else.
                    if !HANDLELESS.contains(&code) && target == IoctlTarget::None {
                        (Reply::err(st.file_closed), None)
                    } else if let Some(status) = self.short_output(code, io.max_output) {
                        (Reply::err(status), None)
                    } else if code == FSCTL_NETWORK_INTERFACE_INFO
                        && let Some(reply) = self.network_interfaces(io.file_id, io.max_output)
                    {
                        (reply, None)
                    } else if let Some(served) = self
                        .file_code(req, file_id, code, &io.input, io.max_output)
                        .await
                    {
                        served
                    } else {
                        // A DFS referral too short to hold a level and a name asks for
                        // nothing.
                        let no_input = io.input.is_empty()
                            || (code == FSCTL_DFS_GET_REFERRALS && io.input.len() < 4);
                        let status = self.ioctl_status(code, target, no_input);
                        (Reply::err(status), None)
                    }
                }
            }
        };
        self.emit(SmbEvent::Ioctl {
            session_id: req.session_id,
            ctl_code: io.ctl_code,
            path,
            status: reply.status,
        });
        reply
    }

    fn ioctl_target(&self, req: &Request<'_>, file_id: FileId) -> IoctlTarget {
        match self
            .open_for(req, file_id)
            .and_then(|v| self.opens.get(&v))
            .map(|o| &o.target)
        {
            None => IoctlTarget::None,
            Some(Target::Pipe { .. }) => IoctlTarget::Pipe,
            Some(Target::File { meta, .. }) if meta.is_directory => IoctlTarget::Directory,
            Some(Target::File { .. }) => IoctlTarget::File,
        }
    }

    fn short_output(&self, code: u32, max_output: u32) -> Option<u32> {
        let s = self
            .persona
            .ioctl
            .statuses
            .iter()
            .find(|s| s.ctl_code == code)?;
        s.short_status.filter(|_| max_output < s.min_output)
    }

    /// The answer to a code this engine does not serve on `target`.
    fn ioctl_status(&self, code: u32, target: IoctlTarget, no_input: bool) -> u32 {
        let p = &self.persona.ioctl;
        let Some(s) = p.statuses.iter().find(|s| s.ctl_code == code) else {
            return match target {
                IoctlTarget::Pipe => p.pipe_default_status.unwrap_or(p.default_status),
                _ => p.default_status,
            };
        };
        let other = match target {
            IoctlTarget::None => s.no_input.filter(|_| no_input).or(s.no_file),
            IoctlTarget::Pipe => s.pipe,
            IoctlTarget::Directory => s.directory,
            IoctlTarget::File => None,
        };
        other
            .or(s.no_input.filter(|_| no_input))
            .unwrap_or(s.status)
    }

    /// `FSCTL_VALIDATE_NEGOTIATE_INFO` on a request without a session; `None` when the request
    /// is another control code (handled as usual).
    pub(crate) fn sessionless_validate_negotiate(&mut self, req: &Request<'_>) -> Option<Reply> {
        let io = msg::parse_ioctl(req.msg)?;
        if io.flags != IOCTL_IS_FSCTL || io.ctl_code != FSCTL_VALIDATE_NEGOTIATE_INFO {
            return None;
        }
        let reply = self.validate_negotiate(&io.input, io.file_id, io.max_output);
        self.emit(SmbEvent::Ioctl {
            session_id: req.session_id,
            ctl_code: io.ctl_code,
            path: None,
            status: reply.status,
        });
        Some(reply)
    }

    fn validate_negotiate(&mut self, input: &[u8], file_id: FileId, max_output: u32) -> Reply {
        let st = self.persona.status;
        let Some(neg) = self.neg.clone() else {
            return Reply::err(st.invalid_parameter);
        };
        let policy = if neg.dialect == 0x0311 {
            self.persona.ioctl.validate_negotiate_311
        } else {
            self.persona.ioctl.validate_negotiate
        };
        match policy {
            ValidateNegotiatePolicy::Status { status } => return Reply::err(status),
            ValidateNegotiatePolicy::Disconnect => {
                let mut r = Reply::err(st.invalid_parameter);
                r.suppress = true;
                r.close = Some(EndReason::ServerClosed {
                    detail: "validate negotiate refused".into(),
                });
                return r;
            }
            ValidateNegotiatePolicy::Respond => {}
        }
        let mut r = Reader::new(input);
        let parsed = (|| {
            let caps = r.u32()?;
            let guid = r.array::<16>()?;
            let mode = r.u16()?;
            let count = usize::from(r.u16()?);
            let mut dialects = Vec::with_capacity(count.min(64));
            for _ in 0..count {
                dialects.push(r.u16()?);
            }
            Some((caps, guid, mode, dialects))
        })();
        // What is wrong with the request itself is answered, not punished.
        if let Some(errors) = self.persona.ioctl.validate_negotiate_errors {
            let status = if file_id.persistent != u64::MAX || file_id.volatile != u64::MAX {
                Some(errors.file_id)
            } else if parsed.is_none() {
                Some(errors.malformed)
            } else {
                (max_output < 24).then_some(errors.output_too_small)
            };
            if let Some(status) = status {
                return Reply::err(status);
            }
        }
        let matches = parsed.as_ref().is_some_and(|(caps, guid, mode, dialects)| {
            *caps == neg.client_capabilities
                && *guid == neg.client_guid
                && *mode == neg.client_security_mode
                && *dialects == neg.client_dialects
        });
        if !matches {
            self.anomaly(
                AnomalyKind::ValidateNegotiateMismatch,
                Some(cmd::IOCTL),
                "validate negotiate does not match the negotiate",
                input,
            );
            let mut r = Reply::err(st.access_denied);
            r.suppress = true;
            r.close = Some(EndReason::ServerClosed {
                detail: "validate negotiate mismatch".into(),
            });
            return r;
        }
        let mut out = Vec::with_capacity(24);
        out.put_u32(neg.entry.capabilities);
        out.put_slice(&self.persona.identity.server_guid.to_bytes_le());
        out.put_u16(self.persona.negotiate.security_mode);
        out.put_u16(neg.dialect);
        Reply::ok(msg::ioctl_response(
            FSCTL_VALIDATE_NEGOTIATE_INFO,
            file_id,
            &out,
        ))
    }

    async fn transceive(
        &mut self,
        req: &Request<'_>,
        file_id: FileId,
        input: &[u8],
        max_output: u32,
    ) -> (Reply, Option<String>) {
        let st = self.persona.status;
        let Some(v) = self.open_for(req, file_id) else {
            return (Reply::err(st.file_closed), None);
        };
        let name = match self.opens.get(&v).map(|o| &o.target) {
            Some(Target::Pipe { name, .. }) => name.clone(),
            _ => {
                let status = self
                    .persona
                    .ioctl
                    .statuses
                    .iter()
                    .find(|s| s.ctl_code == FSCTL_PIPE_TRANSCEIVE)
                    .map_or(st.invalid_device_request, |s| s.status);
                return (Reply::err(status), None);
            }
        };
        if input.len() > self.persona.limits.max_pipe_buffer as usize {
            return (Reply::err(st.invalid_parameter), Some(name));
        }
        self.pipe_write(v, input).await;
        let reply = match self.pipe_read(v, max_output as usize) {
            Some((data, more)) => Reply::with_status(
                if more {
                    nt::BUFFER_OVERFLOW
                } else {
                    nt::SUCCESS
                },
                msg::ioctl_response(FSCTL_PIPE_TRANSCEIVE, file_id, &data),
            ),
            None => Reply::err(st.pipe_empty),
        };
        let interim = match self.persona.rpc.transceive_interim {
            TransceiveInterim::Never => false,
            TransceiveInterim::Always => true,
            TransceiveInterim::Bind => matches!(input.get(2), Some(11 | 14)),
        };
        if interim {
            return (self.go_async(req, reply), Some(name));
        }
        (reply, Some(name))
    }

    /// Turns `reply` into an interim `STATUS_PENDING` answer and queues the final response as
    /// an asynchronous message (`AsyncId` = `MessageId`, no credit granted), sent after the
    /// current frame.
    fn go_async(&mut self, req: &Request<'_>, reply: Reply) -> Reply {
        let async_id = req.hdr.message_id;
        let h = Header {
            credit_charge: req.hdr.credit_charge,
            status: reply.status,
            command: req.hdr.command,
            credits: 0,
            flags: flags::SERVER_TO_REDIR
                | flags::ASYNC
                | (req.hdr.flags & self.persona.echo_request_flags),
            next_command: 0,
            message_id: req.hdr.message_id,
            async_id,
            process_id: 0,
            tree_id: 0,
            session_id: req.session_id,
            signature: [0; 16],
        };
        let mut m = Vec::new();
        h.encode(&mut m);
        m.extend_from_slice(&reply.body);
        let seal = self.seal_for(req.session_id, req.tree_id, req.hdr.command);
        let sign = self.response_key(req.session_id, req.signed());
        let m = self.finish_out_of_band(m, seal, sign);
        self.late_out.push(m);
        let pad = self.persona.rpc.interim_pad;
        let mut r = Reply::with_status(nt::PENDING, vec![9, 0, 0, 0, 0, 0, 0, 0, pad]);
        r.async_id = Some(async_id);
        r.no_sign = true;
        r.interim = true;
        r
    }
}
