//! `CHANGE_NOTIFY` on a connection: requests, the changes reported to them, and what this
//! connection's own operations report.

use std::sync::Arc;

use super::path::names_stream;
use super::{Conn, PendingNotify, Reply, Request, Target, nt};
use crate::fs::SmbPath;
use crate::notify::{Bounds, Change, News, Queued};
use crate::persona::{ChangeReport, NotifyPersona};
use crate::smb2::{self, Header, cmd, flags, msg};

/// `SMB2_WATCH_TREE`.
const WATCH_TREE: u16 = 0x0001;
/// `FILE_LIST_DIRECTORY`.
const LIST_DIRECTORY: u32 = 0x0000_0001;
/// `FILE_ACTION_RENAMED_OLD_NAME`.
const RENAMED_OLD_NAME: u32 = 4;
/// `FILE_ACTION_RENAMED_NEW_NAME`.
const RENAMED_NEW_NAME: u32 = 5;

impl Conn {
    pub(crate) fn change_notify(&mut self, req: &Request<'_>) -> Reply {
        let p = self.persona.clone();
        let st = p.status;
        let Some(q) = msg::parse_change_notify(req.msg) else {
            return Reply::err(st.invalid_parameter);
        };
        let Some(v) = self.open_for(req, q.file_id) else {
            return Reply::err(st.file_closed);
        };
        let Some(o) = self.opens.get(&v) else {
            return Reply::err(st.file_closed);
        };
        let Target::File { meta, path, .. } = &o.target else {
            return Reply::err(st.invalid_parameter);
        };
        if !meta.is_directory {
            return Reply::err(st.invalid_parameter);
        }
        if p.files.notify.is_some() {
            if o.granted & LIST_DIRECTORY == 0 {
                return Reply::err(st.access_denied);
            }
            let max = self.neg.as_ref().map_or(0, |n| n.entry.max_transact_size);
            if q.output_length > max {
                return Reply::err(st.invalid_parameter);
            }
            let (share, components) = (o.share_name.clone(), path.components().to_vec());
            self.watches.start(
                v,
                &share,
                &components,
                q.filter,
                q.flags & WATCH_TREE != 0,
                q.output_length,
            );
            self.changes.watching(true);
            // What queued since the last request answers this one at once, unless another
            // request is ahead of it.
            if !self.notifies.iter().any(|n| n.volatile == v)
                && let Some((status, data)) = self.notify_answer(v, q.output_length)
            {
                return match data {
                    Some(data) => Reply::ok(msg::output_response(&data, self.pads_empty())),
                    None => Reply::err(status),
                };
            }
        }
        if self.notifies.len() >= p.limits.max_pending_notifies as usize {
            return Reply::err(st.insufficient_resources);
        }
        self.counters.async_id = self.counters.async_id.wrapping_add(1);
        let async_id = self.counters.async_id;
        self.notifies.push(PendingNotify {
            message_id: req.hdr.message_id,
            async_id,
            session_id: req.session_id,
            tree_id: req.tree_id,
            volatile: v,
            output_length: q.output_length,
            encrypted: self.encrypt_for.is_some(),
        });
        let mut r = Reply::with_status(nt::PENDING, self.pending_body());
        r.async_id = Some(async_id);
        r.no_sign = true;
        r
    }

    /// Takes what the watch of `volatile` has for a request that takes `output_length` bytes.
    fn notify_answer(
        &mut self,
        volatile: u64,
        output_length: u32,
    ) -> Option<(u32, Option<Vec<u8>>)> {
        let rules = self.persona.files.notify.as_ref()?;
        let enum_dir = rules.enum_dir;
        let room = output_length.min(self.watches.max_buffer(volatile)) as usize;
        Some(match self.watches.take(volatile)? {
            Queued::Lost => (enum_dir, None),
            Queued::Records(records) => match crate::notify::encode(&records, room) {
                Some(data) => (nt::SUCCESS, Some(data)),
                None => (enum_dir, None),
            },
        })
    }

    fn complete_ready_notifies(&mut self) {
        for volatile in self.watches.ready() {
            let Some(at) = self.notifies.iter().position(|n| n.volatile == volatile) else {
                continue;
            };
            let length = self.notifies.get(at).map_or(0, |n| n.output_length);
            let Some((status, data)) = self.notify_answer(volatile, length) else {
                continue;
            };
            let n = self.notifies.remove(at);
            self.complete_notify(&n, status, data.as_deref());
        }
    }

    /// Takes up what this and the other connections of the scope have reported.
    pub(crate) fn deliver_changes(&mut self) {
        if self.watches.is_empty() {
            return;
        }
        let (news, overflowed) = self.changes.take();
        if overflowed {
            self.watches.lose_all();
            self.complete_ready_notifies();
        }
        let limits = self.persona.limits;
        let bounds = Bounds {
            per_watch: limits.max_notify_records as usize,
            total: (limits.max_notify_records as usize)
                .saturating_mul(limits.max_pending_notifies.max(1) as usize),
            per_watch_bytes: limits.max_notify_bytes_per_watch as usize,
            total_bytes: limits.max_notify_bytes as usize,
        };
        for n in news {
            match n {
                News::Changes(changes) => {
                    if self.watches.record(&changes, bounds) {
                        self.complete_ready_notifies();
                    }
                }
                News::Gone { share, path } => {
                    let Some(status) = self.persona.files.notify.as_ref().map(|r| r.delete_pending)
                    else {
                        continue;
                    };
                    let gone = self.watches.of_directory(&share, &path);
                    let (ended, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.notifies)
                        .into_iter()
                        .partition(|n| gone.contains(&n.volatile));
                    self.notifies = rest;
                    for n in ended {
                        self.complete_notify(&n, status, None);
                    }
                }
            }
        }
    }

    /// Ends the watch of an open that goes.
    pub(crate) fn end_watch(&mut self, volatile: u64) {
        if !self.watches.is_empty() {
            self.watches.remove(volatile);
            self.changes.watching(!self.watches.is_empty());
        }
    }

    /// Tells the watches of the scope what an operation on `path` of `share` did, as `pick`
    /// names it; `renamed` is the new name of a rename.
    pub(crate) fn report(
        &mut self,
        share: &str,
        path: &SmbPath,
        renamed: Option<&SmbPath>,
        pick: impl Fn(&NotifyPersona) -> &ChangeReport,
    ) {
        self.report_as(share, path, renamed.unwrap_or(path), pick, false);
    }

    /// [`Self::report`] with both names. `temporary`: `path` is the name the object was made
    /// under, which only watches of the directory that holds it are told of.
    fn report_as(
        &mut self,
        share: &str,
        path: &SmbPath,
        renamed: &SmbPath,
        pick: impl Fn(&NotifyPersona) -> &ChangeReport,
        temporary: bool,
    ) {
        let persona = self.persona.clone();
        let Some(report) = persona.files.notify.as_ref().map(&pick) else {
            return;
        };
        self.publish_report(share, path, renamed, report, temporary);
    }

    /// [`Self::report_as`] with what to tell already chosen.
    pub(crate) fn publish_report(
        &mut self,
        share: &str,
        path: &SmbPath,
        renamed: &SmbPath,
        report: &ChangeReport,
        temporary: bool,
    ) {
        // What a stream changes is not captured: nothing is told.
        if names_stream(renamed) || renamed.is_root() {
            return;
        }
        let share = share.to_uppercase();
        // One copy of each name for every connection and watch that is told.
        let old: Arc<[String]> = path.components().into();
        let new: Arc<[String]> = renamed.components().into();
        let steps = report.here.len().max(report.below.len());
        let news: Vec<News> = (0..steps)
            .map(|step| {
                let here = report
                    .here
                    .get(step)
                    .into_iter()
                    .flatten()
                    .map(|r| (r, false));
                let below = report
                    .below
                    .get(step)
                    .into_iter()
                    .flatten()
                    .map(|r| (r, true));
                News::Changes(
                    here.chain(below)
                        .map(|(&(action, filter), below)| {
                            // All but the old name of a rename speak of the new one. Of a
                            // temporary name, all but the new name of the rename speak of
                            // the old one, and a tree above hears of the new one only.
                            let named = match (temporary, below) {
                                (false, _) if action == RENAMED_OLD_NAME => &old,
                                (true, false) if action != RENAMED_NEW_NAME => &old,
                                _ => &new,
                            };
                            Change {
                                share: share.clone(),
                                path: named.clone(),
                                action,
                                filter,
                                below,
                            }
                        })
                        .collect(),
                )
            })
            .collect();
        self.changes.publish(&news);
    }

    /// The name the directory `name` has while it is made, where the persona gives one.
    pub(crate) fn temporary_name(&mut self, name: &str) -> Option<String> {
        let persona = self.persona.clone();
        let t = persona.files.directory_temporary_name.as_ref()?;
        let (pid, unique) = *self.temporary_ids.get_or_insert_with(|| {
            let span = u64::from(t.pid_max.saturating_sub(t.pid_min)) + 1;
            let [pid, unique] =
                [(); 2].map(|()| u64::from_le_bytes(rsh_base::random_array::<8>(&*self.env)));
            let offset = u32::try_from(pid % span).unwrap_or(0);
            (t.pid_min.saturating_add(offset), unique)
        });
        // `{name}` last: a directory's name is never searched for the other placeholders.
        Some(
            t.template
                .replace("{pid}", &pid.to_string())
                .replace("{unique}", &unique.to_string())
                .replace("{name}", name),
        )
    }

    /// Whether the temporary name of the directory `name` is a name the server can make.
    pub(crate) fn temporary_name_fits(&mut self, name: &str) -> bool {
        match (self.temporary_name(name), self.persona.files.path_limits) {
            (Some(t), Some(l)) => t.len() <= l.max_name_bytes as usize,
            _ => true,
        }
    }

    /// Reports the new directory `path`.
    pub(crate) fn report_new_directory(&mut self, share: &str, path: &SmbPath) {
        let temporary = self
            .temporary_name(path.name())
            .map(|t| path.parent().join(&t));
        match temporary {
            Some(temporary) => {
                self.report_as(share, &temporary, path, |r| &r.directory_created, true)
            }
            None => self.report(share, path, None, |r| &r.directory_created),
        }
    }

    /// Reports the rename of `from` to `to`: within one directory, or out of one into another.
    pub(crate) fn report_rename(
        &mut self,
        share: &str,
        from: &SmbPath,
        to: &SmbPath,
        directory: bool,
    ) {
        if from == to {
            return;
        }
        if from.parent() == to.parent() {
            let pick: fn(&NotifyPersona) -> &ChangeReport = if directory {
                |r| &r.directory_renamed
            } else {
                |r| &r.file_renamed
            };
            self.report(share, from, Some(to), pick);
        } else if directory {
            self.report(share, from, None, |r| &r.directory_moved_from);
            self.report(share, to, None, |r| &r.directory_moved_to);
        } else {
            self.report(share, from, None, |r| &r.file_moved_from);
            self.report(share, to, None, |r| &r.file_moved_to);
        }
    }

    /// Tells the watches of the scope that the directory `path` of `share` is being deleted.
    pub(crate) fn report_gone(&mut self, share: &str, path: &SmbPath) {
        if self.persona.files.notify.is_some() {
            self.changes.publish(&[News::Gone {
                share: share.to_uppercase(),
                path: path.components().to_vec(),
            }]);
        }
    }

    /// Queues the final asynchronous response of a pending `CHANGE_NOTIFY`: `data` with
    /// `status`, or an error status with none.
    pub(crate) fn complete_notify(&mut self, n: &PendingNotify, status: u32, data: Option<&[u8]>) {
        let h = Header {
            credit_charge: 0,
            status,
            command: cmd::CHANGE_NOTIFY,
            credits: 0,
            flags: flags::SERVER_TO_REDIR | flags::ASYNC,
            next_command: 0,
            message_id: n.message_id,
            async_id: n.async_id,
            process_id: 0,
            tree_id: 0,
            session_id: n.session_id,
            signature: [0; 16],
        };
        let mut m = Vec::new();
        h.encode(&mut m);
        match data {
            Some(data) => m.extend_from_slice(&msg::output_response(data, self.pads_empty())),
            None => m.extend_from_slice(&smb2::error_body(&[])),
        }
        let seal = self.seal_for_open(n.session_id, n.tree_id, n.encrypted);
        let sign = self.response_key(n.session_id, false);
        let m = self.finish_out_of_band(m, seal, sign);
        self.async_out.push(m);
    }
}
