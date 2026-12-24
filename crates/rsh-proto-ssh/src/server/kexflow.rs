//! Key-exchange orchestration: KEXINIT, method messages, NEWKEYS, re-keys, EXT_INFO.

use tokio::time::Instant;

use super::{Flow, Session, Stop, msg};
use crate::algorithms::{self, KexInit, Negotiated, md5_hex};
use crate::cipher::{Direction, Protection, cipher_spec, mac_spec};
use crate::events::{AnomalyKind, EndReason, SshEvent};
use crate::kex::{self, DhGroup, KexMethod, SharedSecret};
use crate::persona::{Extension, KexInitProposal, Reaction};
use crate::wire::{Reader, Writer, mpint_magnitude};

/// Context of a key exchange once both KEXINITs are known.
pub(crate) struct KexCtx {
    method: KexMethod,
    negotiated: Negotiated,
    ignore_next: bool,
    client_kexinit: Vec<u8>,
    server_kexinit: Vec<u8>,
}

/// Group-exchange parameters.
pub(crate) struct GexParams {
    min: u32,
    n: u32,
    max: u32,
    old: bool,
    group: DhGroup,
}

/// Incoming keys waiting for the client's NEWKEYS.
pub(crate) struct PendingKeys {
    opening: Protection,
    compression: String,
}

/// Key-exchange state.
#[derive(Default)]
pub(crate) enum KexState {
    /// No key exchange in progress.
    #[default]
    Idle,
    /// Our KEXINIT is out; the client's has not arrived.
    SentInit,
    /// Both KEXINITs known; waiting for the method's first client message.
    Negotiated(Box<KexCtx>),
    /// Group sent; waiting for GEX_INIT.
    GexGroupSent(Box<KexCtx>, Box<GexParams>),
    /// Our NEWKEYS sent; waiting for the client's.
    AwaitNewKeys(Box<PendingKeys>),
}

impl KexCtx {
    /// Whether the packet being handled is the client's wrong guess (cleared once taken).
    pub(crate) fn take_ignore_next(&mut self) -> bool {
        std::mem::take(&mut self.ignore_next)
    }
}

impl KexState {
    /// Whether the client has sent KEXINIT but not yet NEWKEYS.
    pub(crate) fn client_in_kex(&self) -> bool {
        matches!(
            self,
            KexState::Negotiated(_) | KexState::GexGroupSent(..) | KexState::AwaitNewKeys(_)
        )
    }
}

const MSG_KEX_ECDH_INIT: u8 = 30;
const MSG_KEX_ECDH_REPLY: u8 = 31;
const MSG_KEX_DH_GEX_REQUEST_OLD: u8 = 30;
const MSG_KEX_DH_GEX_GROUP: u8 = 31;
const MSG_KEX_DH_GEX_INIT: u8 = 32;
const MSG_KEX_DH_GEX_REPLY: u8 = 33;
const MSG_KEX_DH_GEX_REQUEST: u8 = 34;

fn closed(reason: &str) -> Stop {
    Stop(EndReason::ServerClosed {
        reason: reason.to_owned(),
    })
}

impl Session {
    /// What our next KEXINIT offers.
    fn next_proposal(&self) -> &KexInitProposal {
        let rekey = self.persona.rekey.rekey_kexinit.as_ref();
        rekey
            .filter(|_| self.first_kex_done)
            .unwrap_or(&self.persona.kexinit)
    }

    /// Queues our KEXINIT for a new round.
    pub(crate) fn send_kexinit(&mut self) -> Flow {
        let proposal = self.next_proposal().clone();
        let cookie = rsh_base::random_array::<16>(self.env.as_ref());
        let payload = KexInit::from_proposal(&proposal, cookie).encode();
        self.our_kexinit = Some(payload.clone());
        self.send(payload)?;
        if proposal.first_kex_packet_follows
            && let Some(g) = &self.persona.transport.server_guess
            && (!self.first_kex_done || g.on_rekey)
            && let Some(guess) = crate::persona::decode_hex(&g.payload_hex)
        {
            self.send(guess)?;
        }
        self.out_kex_active = true;
        if matches!(self.kex, KexState::Idle) {
            self.kex = KexState::SentInit;
        }
        Ok(())
    }

    pub(crate) fn rekey_possible(&self) -> bool {
        self.first_kex_done && matches!(self.kex, KexState::Idle)
    }

    /// Starts a server-initiated re-key.
    pub(crate) fn start_rekey(&mut self) -> Flow {
        if !self.rekey_possible() {
            return Ok(());
        }
        self.send_kexinit()
    }

    /// Starts a re-key when the persona's volume thresholds are crossed.
    pub(crate) fn check_rekey_volume(&mut self) -> Flow {
        if !self.rekey_possible() {
            return Ok(());
        }
        let bytes = self
            .dec
            .bytes
            .saturating_add(self.enc.bytes)
            .saturating_sub(self.rekey_mark_bytes);
        let packets = self
            .dec
            .packets
            .saturating_add(self.enc.packets)
            .saturating_sub(self.rekey_mark_packets);
        let r = &self.persona.rekey;
        if r.after_bytes.is_some_and(|b| bytes >= b)
            || r.after_packets.is_some_and(|p| packets >= p)
        {
            self.start_rekey()?;
        }
        Ok(())
    }

    /// A key-exchange message out of sequence. During a strict initial exchange (when the
    /// persona says so) this is a strict-KEX violation. With `close`, the connection ends
    /// unless the reaction is `unimplemented` (answer and carry on).
    async fn kex_sequence_violation(&mut self, detail: String, close: bool) -> Flow {
        let v = &self.persona.violations;
        let (kind, reaction) =
            if self.strict && !self.first_kex_done && v.strict_kex_covers_sequence {
                (AnomalyKind::StrictKex, v.strict_kex.clone())
            } else {
                (
                    AnomalyKind::KexUnexpectedMessage,
                    v.kex_unexpected_message.clone(),
                )
            };
        let carry_on = !close || reaction == Reaction::Unimplemented;
        self.react(kind, reaction, detail.clone()).await?;
        if carry_on {
            Ok(())
        } else {
            Err(closed(&detail))
        }
    }

    pub(crate) async fn on_kexinit(&mut self, payload: Vec<u8>) -> Flow {
        if self.kex.client_in_kex() {
            return self
                .kex_sequence_violation("KEXINIT during key exchange".into(), true)
                .await;
        }
        let rekey = self.first_kex_done;
        if rekey
            && matches!(self.kex, KexState::Idle)
            && self.auth.authenticated.is_none()
            && let Some(reaction) = self.persona.rekey.before_auth.clone()
        {
            return self
                .react(
                    AnomalyKind::UnexpectedMessage,
                    reaction,
                    "KEXINIT before authentication".into(),
                )
                .await;
        }
        if rekey && matches!(self.kex, KexState::Idle) && !self.persona.rekey.accept_client_rekey {
            return self
                .violation(
                    AnomalyKind::UnexpectedMessage,
                    |v| &v.unexpected_message,
                    "client re-key refused",
                )
                .await
                .and(Err(closed("client re-key refused")));
        }
        self.kex_count = self.kex_count.saturating_add(1);
        if self.kex_count > self.persona.limits.max_key_exchanges {
            return self
                .violation(
                    AnomalyKind::ResourceLimit,
                    |v| &v.resource_limit,
                    "too many key exchanges",
                )
                .await
                .and(Err(closed("too many key exchanges")));
        }
        let (client, trailing) =
            match KexInit::parse(&payload, self.persona.limits.max_names_per_list) {
                Ok(v) => v,
                Err(e) => {
                    return self
                        .violation(
                            AnomalyKind::MalformedMessage,
                            |v| &v.malformed_message,
                            format!("KEXINIT: {e}"),
                        )
                        .await
                        .and(Err(closed("malformed KEXINIT")));
                }
            };
        let hassh_algorithms = client.hassh_string();
        let hassh = md5_hex(&hassh_algorithms);
        if !rekey {
            self.summary.hassh = Some(hassh.clone());
        }
        self.emit(SshEvent::ClientKexInit {
            raw: payload.clone(),
            parsed: client.clone(),
            hassh_algorithms,
            hassh,
            rekey,
            trailing_bytes: trailing,
        });
        self.no_trailing_bytes("KEXINIT", usize::from(trailing))
            .await?;
        if matches!(self.kex, KexState::Idle) {
            // The reference has its KEXINIT queued when the lists do not match, and ends
            // before it is written.
            if rekey && self.persona.rekey.silent_on_no_common_algorithm {
                let ours = KexInit::from_proposal(self.next_proposal(), [0; 16]);
                if let Err(nc) = algorithms::negotiate(&client, &ours) {
                    return self
                        .react(
                            AnomalyKind::NoCommonAlgorithm,
                            Reaction::Close,
                            nc.0.to_string(),
                        )
                        .await
                        .and(Err(closed("no common algorithm")));
                }
            }
            self.send_kexinit()?;
        }
        let Some(server_payload) = self.our_kexinit.clone() else {
            return Err(closed("missing server KEXINIT"));
        };
        let (server, _) = KexInit::parse(&server_payload, usize::MAX)
            .map_err(|_| closed("own KEXINIT unparsable"))?;
        if !rekey {
            self.seen_first_kexinit = true;
            self.client_host_key_algorithms = client.server_host_key_algorithms.clone();
            let client_strict = client
                .kex_algorithms
                .iter()
                .any(|k| k == algorithms::STRICT_C);
            let server_strict = server
                .kex_algorithms
                .iter()
                .any(|k| k == algorithms::STRICT_S);
            self.strict = client_strict && server_strict;
            self.client_ext_info = client
                .kex_algorithms
                .iter()
                .any(|k| k == algorithms::EXT_INFO_C);
            if self.strict && self.packets_before_kexinit > 0 {
                let v = &self.persona.violations;
                let reaction = v
                    .strict_kex_not_first
                    .clone()
                    .unwrap_or_else(|| v.strict_kex.clone());
                return self
                    .react(
                        AnomalyKind::StrictKex,
                        reaction,
                        "KEXINIT was not the first packet".into(),
                    )
                    .await
                    .and(Err(closed("strict kex")));
            }
        }
        let negotiated = match algorithms::negotiate(&client, &server) {
            Ok(n) => n,
            Err(nc) => {
                return self
                    .violation(
                        AnomalyKind::NoCommonAlgorithm,
                        |v| &v.no_common_algorithm,
                        nc.0,
                    )
                    .await
                    .and(Err(closed("no common algorithm")));
            }
        };
        let method = KexMethod::from_name(&negotiated.kex);
        let unimplemented = negotiated.unimplemented().map(str::to_owned).or_else(|| {
            self.handler
                .host_keys()
                .for_algorithm(&negotiated.host_key)
                .is_none()
                .then(|| negotiated.host_key.clone())
        });
        self.emit(SshEvent::Negotiated {
            algorithms: negotiated.clone(),
            strict_kex: self.strict,
            client_ext_info: self.client_ext_info,
            rekey,
        });
        if !rekey {
            self.summary.negotiated = Some(negotiated.clone());
        }
        let (Some(method), None) = (method, unimplemented.clone()) else {
            return self
                .violation(
                    AnomalyKind::UnimplementedAlgorithm,
                    |v| &v.unimplemented_algorithm,
                    unimplemented.unwrap_or_else(|| negotiated.kex.clone()),
                )
                .await
                .and(Err(closed("unimplemented algorithm")));
        };
        let guessed_wrong = match self.persona.transport.client_guess {
            // Right only when both sides prefer the same method and host key (RFC 4253 §7).
            crate::persona::ClientGuess::Rfc => {
                client.first_kex_packet_follows
                    && (client.kex_algorithms.first() != server.kex_algorithms.first()
                        || client.server_host_key_algorithms.first()
                            != server.server_host_key_algorithms.first())
            }
            crate::persona::ClientGuess::AlwaysIgnore => client.first_kex_packet_follows,
            crate::persona::ClientGuess::NeverIgnore => false,
        };
        self.kex = KexState::Negotiated(Box::new(KexCtx {
            method,
            negotiated,
            ignore_next: guessed_wrong,
            client_kexinit: payload,
            server_kexinit: server_payload,
        }));
        Ok(())
    }

    pub(crate) async fn on_kex_message(&mut self, m: u8, payload: Vec<u8>) -> Flow {
        let state = std::mem::take(&mut self.kex);
        match state {
            KexState::Negotiated(mut ctx) => {
                if ctx.ignore_next {
                    ctx.ignore_next = false;
                    self.kex = KexState::Negotiated(ctx);
                    return Ok(());
                }
                match ctx.method {
                    KexMethod::Gex { .. } => self.on_gex_request(ctx, m, &payload).await,
                    _ if m == MSG_KEX_ECDH_INIT => self.on_kex_init_value(ctx, &payload).await,
                    _ => {
                        self.kex = KexState::Negotiated(ctx);
                        self.kex_out_of_order(m).await
                    }
                }
            }
            KexState::GexGroupSent(ctx, params) if m == MSG_KEX_DH_GEX_INIT => {
                self.on_gex_init(ctx, *params, &payload).await
            }
            other => {
                self.kex = other;
                self.kex_out_of_order(m).await
            }
        }
    }

    async fn kex_out_of_order(&mut self, m: u8) -> Flow {
        self.kex_sequence_violation(format!("key-exchange message {m} out of sequence"), false)
            .await
    }

    async fn bad_kex_value(&mut self, detail: String) -> Flow {
        self.violation(AnomalyKind::BadKexValue, |v| &v.bad_kex_value, detail)
            .await
            .and(Err(closed("bad key-exchange value")))
    }

    async fn malformed_kex(&mut self) -> Flow {
        self.violation(
            AnomalyKind::MalformedMessage,
            |v| &v.malformed_message,
            "malformed key-exchange message",
        )
        .await
        .and(Err(closed("malformed key-exchange message")))
    }

    /// KEX_ECDH_INIT / KEXDH_INIT / KEX_HYBRID_INIT.
    async fn on_kex_init_value(&mut self, ctx: Box<KexCtx>, payload: &[u8]) -> Flow {
        let mut r = Reader::new(payload);
        let _ = r.u8();
        let Ok(value) = r.string() else {
            return self.malformed_kex().await;
        };
        let value = value.to_vec();
        self.no_trailing_bytes("key-exchange value", r.remaining())
            .await?;
        let Some(host_key) = self
            .handler
            .host_keys()
            .for_algorithm(&ctx.negotiated.host_key)
            .cloned()
        else {
            return Err(closed("host key vanished"));
        };
        let k_s = host_key.public_blob().to_vec();
        let mut h_in = kex::hash_prefix(
            &self.client_id,
            &self.server_id,
            &ctx.client_kexinit,
            &ctx.server_kexinit,
            &k_s,
        );
        let (eph, reply_value_is_mpint) = match ctx.method {
            KexMethod::DhFixed { group, .. } => {
                let Some(e) = mpint_magnitude(&value) else {
                    return self.bad_kex_value("negative e".into()).await;
                };
                let group = kex::fixed_group(group);
                match kex::dh(&group, e, self.env.as_ref()) {
                    Ok(eph) => {
                        h_in.mpint_unsigned(e).mpint_unsigned(&eph.server_public);
                        (eph, true)
                    }
                    Err(err) => return self.bad_kex_value(err.to_string()).await,
                }
            }
            method => match kex::ecdh_like(method, &value, self.env.as_ref()) {
                Ok(eph) => {
                    h_in.string(&value).string(&eph.server_public);
                    (eph, false)
                }
                Err(err) => return self.bad_kex_value(err.to_string()).await,
            },
        };
        self.finish_kex(
            *ctx,
            &host_key,
            h_in,
            &eph.shared,
            &eph.server_public,
            reply_value_is_mpint,
            MSG_KEX_ECDH_REPLY,
        )
    }

    async fn on_gex_request(&mut self, ctx: Box<KexCtx>, m: u8, payload: &[u8]) -> Flow {
        let mut r = Reader::new(payload);
        let _ = r.u8();
        let parsed = match m {
            MSG_KEX_DH_GEX_REQUEST => match (r.u32(), r.u32(), r.u32()) {
                (Ok(min), Ok(n), Ok(max)) => Some((min, n, max, false)),
                _ => None,
            },
            MSG_KEX_DH_GEX_REQUEST_OLD => r.u32().ok().map(|n| (1024, n, 8192, true)),
            _ => {
                self.kex = KexState::Negotiated(ctx);
                return self.kex_out_of_order(m).await;
            }
        };
        let Some((min, n, max, old)) = parsed else {
            return self.malformed_kex().await;
        };
        if min > n || n > max {
            return self
                .bad_kex_value(format!("GEX bounds {min}/{n}/{max}"))
                .await;
        }
        let groups: Vec<DhGroup> = self
            .persona
            .gex
            .groups
            .iter()
            .filter_map(kex::parse_gex_group)
            .collect();
        let Some(group) = kex::choose_gex_group(&groups, min, n, max, self.env.as_ref()) else {
            return self
                .violation(
                    AnomalyKind::NoCommonAlgorithm,
                    |v| &v.no_common_algorithm,
                    format!("no group-exchange group for {min}/{n}/{max}"),
                )
                .await
                .and(Err(closed("no gex group")));
        };
        let mut w = Writer::message(MSG_KEX_DH_GEX_GROUP);
        w.mpint_unsigned(&group.prime)
            .mpint_unsigned(&group.generator);
        self.send(w.into_vec())?;
        self.kex = KexState::GexGroupSent(
            ctx,
            Box::new(GexParams {
                min,
                n,
                max,
                old,
                group,
            }),
        );
        Ok(())
    }

    async fn on_gex_init(&mut self, ctx: Box<KexCtx>, params: GexParams, payload: &[u8]) -> Flow {
        let mut r = Reader::new(payload);
        let _ = r.u8();
        let Ok(e) = r.mpint() else {
            return self.malformed_kex().await;
        };
        let Some(e) = mpint_magnitude(e) else {
            return self.bad_kex_value("negative e".into()).await;
        };
        let e = e.to_vec();
        self.no_trailing_bytes("key-exchange value", r.remaining())
            .await?;
        let Some(host_key) = self
            .handler
            .host_keys()
            .for_algorithm(&ctx.negotiated.host_key)
            .cloned()
        else {
            return Err(closed("host key vanished"));
        };
        let eph = match kex::dh(&params.group, &e, self.env.as_ref()) {
            Ok(eph) => eph,
            Err(err) => return self.bad_kex_value(err.to_string()).await,
        };
        let k_s = host_key.public_blob().to_vec();
        let mut h_in = kex::hash_prefix(
            &self.client_id,
            &self.server_id,
            &ctx.client_kexinit,
            &ctx.server_kexinit,
            &k_s,
        );
        if params.old {
            h_in.u32(params.n);
        } else {
            h_in.u32(params.min).u32(params.n).u32(params.max);
        }
        h_in.mpint_unsigned(&params.group.prime)
            .mpint_unsigned(&params.group.generator)
            .mpint_unsigned(&e)
            .mpint_unsigned(&eph.server_public);
        self.finish_kex(
            *ctx,
            &host_key,
            h_in,
            &eph.shared,
            &eph.server_public,
            true,
            MSG_KEX_DH_GEX_REPLY,
        )
    }

    /// Computes H, signs it, sends the reply and NEWKEYS, and switches outgoing keys.
    #[allow(clippy::too_many_arguments)]
    fn finish_kex(
        &mut self,
        ctx: KexCtx,
        host_key: &crate::HostKey,
        mut h_in: Writer,
        shared: &SharedSecret,
        server_public: &[u8],
        server_public_is_mpint: bool,
        reply_msg: u8,
    ) -> Flow {
        shared.encode_into(&mut h_in);
        let hash = ctx.method.hash();
        let h = hash.digest(h_in.as_slice());
        let session_id = self.session_id.get_or_insert_with(|| h.clone()).clone();
        let signature = host_key
            .sign(&ctx.negotiated.host_key, &h, self.env.as_ref())
            .map_err(|_| closed("host key signature failed"))?;
        let mut w = Writer::message(reply_msg);
        w.string(host_key.public_blob());
        if server_public_is_mpint {
            w.mpint_unsigned(server_public);
        } else {
            w.string(server_public);
        }
        w.string(&signature);
        self.send(w.into_vec())?;
        self.send(vec![msg::NEWKEYS])?;
        let n = &ctx.negotiated;
        let key_len = |c: &str| cipher_spec(c).map_or(0, |s| s.key_len);
        let iv_len = |c: &str| cipher_spec(c).map_or(0, |s| s.iv_len);
        let mac_len = |m: &str| mac_spec(m).map_or(0, |s| s.key_len);
        let derive =
            |letter: u8, len: usize| kex::derive_key(hash, shared, &h, letter, &session_id, len);
        let iv_c2s = derive(b'A', iv_len(&n.cipher_client_to_server));
        let iv_s2c = derive(b'B', iv_len(&n.cipher_server_to_client));
        let key_c2s = derive(b'C', key_len(&n.cipher_client_to_server));
        let key_s2c = derive(b'D', key_len(&n.cipher_server_to_client));
        let mac_c2s = derive(b'E', mac_len(&n.mac_client_to_server));
        let mac_s2c = derive(b'F', mac_len(&n.mac_server_to_client));
        let sealing = Protection::new(
            &n.cipher_server_to_client,
            &n.mac_server_to_client,
            Direction::Seal,
            &key_s2c,
            &iv_s2c,
            &mac_s2c,
        )
        .ok_or_else(|| closed("cannot build server-to-client protection"))?;
        let opening = Protection::new(
            &n.cipher_client_to_server,
            &n.mac_client_to_server,
            Direction::Open,
            &key_c2s,
            &iv_c2s,
            &mac_c2s,
        )
        .ok_or_else(|| closed("cannot build client-to-server protection"))?;
        self.enc.set_protection(sealing);
        if self.strict {
            self.enc.seq = 0;
        }
        let authenticated = self.auth.authenticated.is_some();
        match n.compression_server_to_client.as_str() {
            "zlib" => self.enc.compression.activate_deflate(),
            "zlib@openssh.com" if authenticated => self.enc.compression.activate_deflate(),
            "zlib@openssh.com" => self.enc.compression.delayed = true,
            _ => {
                self.enc.compression.stream = None;
                self.enc.compression.delayed = false;
            }
        }
        self.out_kex_active = false;
        let first = !self.first_kex_done;
        if first && self.client_ext_info && !self.persona.ext_info.after_first_newkeys.is_empty() {
            let exts = self.persona.ext_info.after_first_newkeys.clone();
            self.send_ext_info(&exts)?;
        }
        self.release_deferred()?;
        self.kex = KexState::AwaitNewKeys(Box::new(PendingKeys {
            opening,
            compression: n.compression_client_to_server.clone(),
        }));
        Ok(())
    }

    pub(crate) fn send_ext_info(&mut self, exts: &[Extension]) -> Flow {
        let mut w = Writer::message(msg::EXT_INFO);
        w.u32(u32::try_from(exts.len()).unwrap_or(0));
        for e in exts {
            w.str(&e.name).str(&e.value);
        }
        self.send(w.into_vec())
    }

    pub(crate) async fn on_newkeys(&mut self) -> Flow {
        let state = std::mem::take(&mut self.kex);
        let KexState::AwaitNewKeys(pending) = state else {
            self.kex = state;
            return self
                .kex_sequence_violation("NEWKEYS out of sequence".into(), true)
                .await;
        };
        let pending = *pending;
        self.dec.set_protection(pending.opening);
        if self.strict {
            self.dec.seq = 0;
        }
        let authenticated = self.auth.authenticated.is_some();
        match pending.compression.as_str() {
            "zlib" => self.dec.compression.activate_inflate(),
            "zlib@openssh.com" if authenticated => self.dec.compression.activate_inflate(),
            "zlib@openssh.com" => self.dec.compression.delayed = true,
            _ => {
                self.dec.compression.stream = None;
                self.dec.compression.delayed = false;
            }
        }
        self.first_kex_done = true;
        self.last_kex_at = Instant::now();
        self.rekey_mark_bytes = self.dec.bytes.saturating_add(self.enc.bytes);
        self.rekey_mark_packets = self.dec.packets.saturating_add(self.enc.packets);
        self.emit(SshEvent::KexComplete {
            count: self.kex_count,
        });
        self.resume_output()
    }
}
