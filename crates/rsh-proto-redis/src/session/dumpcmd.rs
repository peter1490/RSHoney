//! `DUMP` and `RESTORE` (`data_types.core.dump`): values as the reference serialises them,
//! and payloads loaded into the scope's keyspace.

use bytes::Bytes;

use super::server::Prop;
use super::{Done, KErr, Session, arg, bulk, null, parse_int, upper};
use crate::data_types::{CoreSpec, DumpSpec};
use crate::dump::{DumpSettings, LoadError, footer_checks, load, payload};
use crate::keyspace::Slot;
use crate::state::FunctionLibrary;

/// The options after `RESTORE key ttl payload`.
#[derive(Default)]
struct RestoreOptions {
    replace: bool,
    absttl: bool,
    idle_secs: Option<i64>,
    freq: Option<i64>,
}

impl Session {
    fn dump_settings(&self, spec: &DumpSpec) -> DumpSettings {
        let number = |name: &str| -> u64 {
            self.config_value(name)
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0)
        };
        DumpSettings {
            encoding: self.rdb_encoding(),
            zset: self.rdb_zset_limits(),
            version: spec.rdb_version,
            idmp: (
                number("stream-idmp-duration"),
                number("stream-idmp-maxsize"),
            ),
        }
    }

    /// The payload of `FUNCTION DUMP`: each library's code behind its opcode, then the
    /// footer of every dump.
    pub(super) fn function_payload(
        &self,
        spec: &DumpSpec,
        libraries: &[FunctionLibrary],
    ) -> Vec<u8> {
        /// `RDB_OPCODE_FUNCTION2`.
        const FUNCTION: u8 = 0xf5;
        let lzf = self.dump_settings(spec).encoding.lzf;
        let mut out = crate::rdb::serialised(lzf, |w| {
            for library in libraries {
                w.raw(&[FUNCTION]);
                w.string(library.code.as_bytes());
            }
        });
        out.extend_from_slice(&spec.rdb_version.to_le_bytes());
        let crc = crate::rdb::crc64(0, &out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    pub(super) fn dump_cmd(&mut self, spec: &DumpSpec, args: &[Bytes]) -> Done {
        let Some(slot) = self.read(arg(args, 1)) else {
            return Done::reply(null());
        };
        let settings = self.dump_settings(spec);
        Done::reply(bulk(Bytes::from(payload(&slot.data, &settings))))
    }

    /// `RESTORE` and `RESTORE-ASKING`; `None`: a payload of a type the engine does not load.
    pub(super) fn restore_cmd(
        &mut self,
        core: &CoreSpec,
        spec: &DumpSpec,
        canon: &str,
        args: &[Bytes],
    ) -> Option<Done> {
        let p = self.p.clone();
        let mut options = RestoreOptions::default();
        let mut i = 4;
        while i < args.len() {
            let more = i.saturating_add(1) < args.len();
            match upper(arg(args, i)).as_str() {
                "REPLACE" => options.replace = true,
                "ABSTTL" => options.absttl = true,
                word @ ("IDLETIME" | "FREQ")
                    if more
                        && (word == "IDLETIME" && options.freq.is_none()
                            || word == "FREQ" && options.idle_secs.is_none()) =>
                {
                    let Some(n) = parse_int(arg(args, i + 1)) else {
                        return Some(self.not_int(canon, args));
                    };
                    if word == "IDLETIME" {
                        if n < 0 {
                            let e = &spec.invalid_idletime;
                            return Some(Done::reply(self.err(e, canon, args)));
                        }
                        options.idle_secs = Some(n);
                    } else {
                        if !(0..=255).contains(&n) {
                            return Some(Done::reply(self.err(&spec.invalid_freq, canon, args)));
                        }
                        options.freq = Some(n);
                    }
                    i += 1;
                }
                _ => return Some(Done::reply(self.err(&p.errors.syntax, canon, args))),
            }
            i += 1;
        }
        let key = arg(args, 1).to_vec();
        if !options.replace && self.read(&key).is_some() {
            return Some(Done::reply(self.err(&core.restore_busykey, canon, args)));
        }
        let Some(ttl) = parse_int(arg(args, 2)) else {
            return Some(self.not_int(canon, args));
        };
        let Ok(ttl) = u64::try_from(ttl) else {
            return Some(Done::reply(self.err(&core.restore_ttl, canon, args)));
        };
        let data = args.get(3).cloned().unwrap_or_default();
        if !footer_checks(&data, spec.rdb_version) {
            return Some(Done::reply(self.err(&core.restore_payload, canon, args)));
        }
        let now = self.now_ms();
        let expire_at_ms = match ttl {
            0 => None,
            t if options.absttl => Some(t),
            t => {
                let at = now.checked_add(t).filter(|&at| i64::try_from(at).is_ok());
                let Some(at) = at else {
                    return Some(Done::reply(self.err(&spec.invalid_expire, canon, args)));
                };
                Some(at)
            }
        };
        let value = match load(&data, self.h.store().max_bytes()) {
            Ok(v) => v,
            Err(LoadError::Bad) => {
                return Some(Done::reply(self.err(&spec.bad_data, canon, args)));
            }
            Err(LoadError::Unsupported) => return None,
        };
        let db = self.db;
        // A time already past: nothing is stored, and what `REPLACE` names goes.
        let past = expire_at_ms.is_some_and(|at| at <= now);
        let idle = options
            .idle_secs
            .and_then(|s| u64::try_from(s).ok())
            .map(|s| s.saturating_mul(1000));
        let stored = self.view(|v| {
            if past {
                return v.del(db, &key).map(|had| {
                    if had {
                        Prop::Instead(vec![vec![
                            Bytes::from_static(b"DEL"),
                            Bytes::copy_from_slice(&key),
                        ]])
                    } else {
                        Prop::Nothing
                    }
                });
            }
            let slot = Slot {
                data: value,
                expire_at_ms,
            };
            v.set_slot(db, &key, slot)?;
            if let Some(ms) = idle {
                v.set_idle(db, &key, ms);
            }
            Ok(match expire_at_ms {
                // Replicas get the time itself.
                Some(at) if !options.absttl => {
                    let mut sent = args.to_vec();
                    if let Some(t) = sent.get_mut(2) {
                        *t = Bytes::from(at.to_string());
                    }
                    sent.push(Bytes::from_static(b"ABSTTL"));
                    Prop::Instead(vec![sent])
                }
                _ => Prop::AsSent,
            })
        });
        Some(match stored {
            Ok(prop) => {
                self.prop = prop;
                Done::reply(self.ok())
            }
            Err(_) => Done::reply(self.kerr(KErr::Full, canon, args)),
        })
    }
}
