//! `IOCTL`: validate-negotiate, named-pipe transceive, and persona statuses for the rest.

use super::{Conn, Reply, Request, Target, nt};
use crate::events::{AnomalyKind, EndReason, SmbEvent};
use crate::persona::ValidateNegotiatePolicy;
use crate::smb2::{FileId, cmd, msg};
use crate::wire::{Put, Reader};

const FSCTL_VALIDATE_NEGOTIATE_INFO: u32 = 0x0014_0204;
const FSCTL_PIPE_TRANSCEIVE: u32 = 0x0011_C017;
/// `SMB2_0_IOCTL_IS_FSCTL`.
const IOCTL_IS_FSCTL: u32 = 0x0000_0001;

impl Conn {
    pub(crate) fn ioctl(&mut self, req: &Request<'_>) -> Reply {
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
                FSCTL_VALIDATE_NEGOTIATE_INFO => {
                    (self.validate_negotiate(&io.input, io.file_id), None)
                }
                FSCTL_PIPE_TRANSCEIVE => self.transceive(req, file_id, &io.input, io.max_output),
                code => {
                    let status = self
                        .persona
                        .ioctl
                        .statuses
                        .iter()
                        .find(|s| s.ctl_code == code)
                        .map(|s| s.status)
                        .unwrap_or(self.persona.ioctl.default_status);
                    (Reply::err(status), None)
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

    fn validate_negotiate(&mut self, input: &[u8], file_id: FileId) -> Reply {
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

    fn transceive(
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
            _ => return (Reply::err(st.invalid_device_request), None),
        };
        if input.len() > self.persona.limits.max_pipe_buffer as usize {
            return (Reply::err(st.invalid_parameter), Some(name));
        }
        self.pipe_write(v, input);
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
        (reply, Some(name))
    }
}
