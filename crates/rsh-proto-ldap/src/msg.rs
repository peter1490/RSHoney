//! The LDAPv3 message model (RFC 4511 §4), its bounded decoder and its style-driven encoder.
//!
//! Every request and response type decodes and encodes, so the same code serves the engine,
//! the tests' scripted clients and the property tests. Operations and filter choices this
//! codec does not know are preserved raw ([`ProtocolOp::Unknown`], [`Filter::Unknown`]);
//! unknown controls are kept with their value bytes.

use serde::{Deserialize, Serialize};

use crate::ber::{self, BerError, DecodeCtx, DecodeLimits, Deviation, LengthForm, Reader, Tag};
use crate::filter::{self, Ava, Filter, FilterLimits};
use crate::octets::Octets;
use crate::positional::{ParseFault, Position, ReadFailure};

/// A control attached to a message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Control {
    pub oid: Octets,
    /// `None` when the field was absent (DEFAULT FALSE).
    pub criticality: Option<bool>,
    pub value: Option<Octets>,
}

impl Control {
    /// Whether the control is critical.
    pub fn critical(&self) -> bool {
        self.criticality.unwrap_or(false)
    }
}

/// The LDAPResult components.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdapResult {
    pub code: i64,
    pub matched_dn: Octets,
    pub message: Octets,
    pub referral: Option<Vec<Octets>>,
}

/// Authentication choice of a bind request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindAuth {
    /// `[0]` simple password.
    Simple(Octets),
    /// `[3]` SASL.
    Sasl {
        mechanism: Octets,
        credentials: Option<Octets>,
    },
    /// Any other context tag (reserved or vendor choices), preserved. The persona maps tag
    /// numbers to behaviours.
    ///
    /// Encodes back to `raw` while `raw` is one context-specific element holding exactly the
    /// other fields ([`ber::element_is`]), so its identifier and length form go back on the
    /// wire as they arrived; otherwise from the fields, with the encoding style's length form.
    Other {
        tag: u32,
        constructed: bool,
        content: Octets,
        /// The whole element as received (identifier, length and contents octets); empty
        /// when the value was not decoded.
        #[serde(default)]
        raw: Octets,
    },
}

/// BindRequest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindRequest {
    pub version: i64,
    pub name: Octets,
    pub auth: BindAuth,
}

/// SearchRequest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchRequest {
    pub base: Octets,
    pub scope: i64,
    pub deref: i64,
    pub size_limit: i64,
    pub time_limit: i64,
    pub types_only: bool,
    pub filter: Filter,
    pub attributes: Vec<Octets>,
}

/// An attribute with its values (PartialAttribute / Attribute).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialAttribute {
    pub name: Octets,
    pub values: Vec<Octets>,
}

/// SearchResultEntry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchResultEntry {
    pub dn: Octets,
    pub attributes: Vec<PartialAttribute>,
}

/// One change of a ModifyRequest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    /// 0 add, 1 delete, 2 replace, 3 increment; other values preserved.
    pub operation: i64,
    pub modification: PartialAttribute,
}

/// ModifyRequest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModifyRequest {
    pub dn: Octets,
    pub changes: Vec<Change>,
}

/// AddRequest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddRequest {
    pub dn: Octets,
    pub attributes: Vec<PartialAttribute>,
}

/// ModifyDNRequest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModifyDnRequest {
    pub dn: Octets,
    pub new_rdn: Octets,
    pub delete_old_rdn: bool,
    pub new_superior: Option<Octets>,
}

/// CompareRequest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareRequest {
    pub dn: Octets,
    pub ava: Ava,
}

/// The protocolOp CHOICE.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolOp {
    BindRequest(BindRequest),
    BindResponse {
        result: LdapResult,
        server_sasl_creds: Option<Octets>,
    },
    UnbindRequest,
    SearchRequest(SearchRequest),
    SearchResultEntry(SearchResultEntry),
    SearchResultDone(LdapResult),
    SearchResultReference(Vec<Octets>),
    ModifyRequest(ModifyRequest),
    ModifyResponse(LdapResult),
    AddRequest(AddRequest),
    AddResponse(LdapResult),
    DelRequest(Octets),
    DelResponse(LdapResult),
    ModifyDnRequest(ModifyDnRequest),
    ModifyDnResponse(LdapResult),
    CompareRequest(CompareRequest),
    CompareResponse(LdapResult),
    AbandonRequest(i64),
    ExtendedRequest {
        name: Octets,
        value: Option<Octets>,
    },
    ExtendedResponse {
        result: LdapResult,
        name: Option<Octets>,
        value: Option<Octets>,
    },
    IntermediateResponse {
        name: Option<Octets>,
        value: Option<Octets>,
    },
    /// An operation this codec does not know, preserved as received.
    Unknown {
        tag: Tag,
        raw: Octets,
    },
}

impl ProtocolOp {
    /// Short lower-case name, for telemetry.
    pub fn name(&self) -> &'static str {
        match self {
            ProtocolOp::BindRequest(_) => "bind_request",
            ProtocolOp::BindResponse { .. } => "bind_response",
            ProtocolOp::UnbindRequest => "unbind_request",
            ProtocolOp::SearchRequest(_) => "search_request",
            ProtocolOp::SearchResultEntry(_) => "search_result_entry",
            ProtocolOp::SearchResultDone(_) => "search_result_done",
            ProtocolOp::SearchResultReference(_) => "search_result_reference",
            ProtocolOp::ModifyRequest(_) => "modify_request",
            ProtocolOp::ModifyResponse(_) => "modify_response",
            ProtocolOp::AddRequest(_) => "add_request",
            ProtocolOp::AddResponse(_) => "add_response",
            ProtocolOp::DelRequest(_) => "del_request",
            ProtocolOp::DelResponse(_) => "del_response",
            ProtocolOp::ModifyDnRequest(_) => "modify_dn_request",
            ProtocolOp::ModifyDnResponse(_) => "modify_dn_response",
            ProtocolOp::CompareRequest(_) => "compare_request",
            ProtocolOp::CompareResponse(_) => "compare_response",
            ProtocolOp::AbandonRequest(_) => "abandon_request",
            ProtocolOp::ExtendedRequest { .. } => "extended_request",
            ProtocolOp::ExtendedResponse { .. } => "extended_response",
            ProtocolOp::IntermediateResponse { .. } => "intermediate_response",
            ProtocolOp::Unknown { .. } => "unknown",
        }
    }
}

/// An LDAPMessage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdapMessage {
    pub message_id: i64,
    pub op: ProtocolOp,
    /// `None` when absent; `Some(vec![])` when an empty `[0]` was sent.
    pub controls: Option<Vec<Control>>,
    /// Elements after the controls (an extensibility deviation), preserved raw.
    pub trailing: Vec<Octets>,
    /// What known elements inside the message carried beyond their grammar, preserved raw.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub surplus: Vec<Surplus>,
}

impl LdapMessage {
    /// A message without controls.
    pub fn new(message_id: i64, op: ProtocolOp) -> Self {
        Self {
            message_id,
            op,
            controls: None,
            trailing: Vec::new(),
            surplus: Vec::new(),
        }
    }
}

/// A known element of a message that may carry more than its grammar defines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "element", content = "index", rename_all = "snake_case")]
pub enum SurplusSite {
    /// The protocolOp itself. For an unbind request, its content octets.
    Operation,
    /// The SASL credentials of a bind request.
    Sasl,
    /// The assertion of a compare request.
    Assertion,
    /// Change `index` of a modify request.
    Change(u32),
    /// The attribute of change `index`, or attribute `index` of an add request or an entry.
    Attribute(u32),
    /// Control `index`.
    Control(u32),
    /// Node `index` of the search filter, counted in pre-order from 0.
    Filter(u32),
}

/// Elements a known element carried beyond its grammar (a `trailing_data` deviation). The
/// engine does not interpret them; the encoder puts them back where they were.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Surplus {
    pub site: SurplusSite,
    /// The extra elements exactly as received, in order. For an unbind request, one item
    /// holding its content octets.
    pub elements: Vec<Octets>,
}

/// Ends the element read by `r`, keeping under `site` what its grammar does not define.
pub(crate) fn keep(
    into: &mut Vec<Surplus>,
    site: SurplusSite,
    r: &mut Reader<'_, '_>,
) -> Result<(), BerError> {
    let rest = r.surplus()?;
    if !rest.is_empty() {
        let elements = rest.into_iter().map(|e| Octets(e.to_vec())).collect();
        into.push(Surplus { site, elements });
    }
    Ok(())
}

/// Appends what `surplus` holds for `site` to the contents of that element.
pub(crate) fn put_back(content: &mut Vec<u8>, surplus: &[Surplus], site: SurplusSite) {
    for s in surplus.iter().filter(|s| s.site == site) {
        for e in &s.elements {
            content.extend_from_slice(e);
        }
    }
}

/// The index of the next item of a list, as a [`SurplusSite`] carries it.
fn index_of(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

/// A decoded message with the facts the engine needs besides the model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoded {
    pub message: LdapMessage,
    pub deviations: Vec<Deviation>,
    /// The search filter element exactly as received, for search requests. Read positionally,
    /// the bytes the reading of the filter consumed.
    pub filter_raw: Option<Vec<u8>>,
    /// A search request read positionally whose filter or attribute selection stops the
    /// server: the filter and attributes of `message` are then what was read before it.
    pub fault: Option<ParseFault>,
}

/// A message that did not decode, with whatever could be recovered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodeFailure {
    pub error: BerError,
    /// Set when the envelope and message ID decoded.
    pub message_id: Option<i64>,
    /// Tag of the protocolOp, when it was reached.
    pub op_tag: Option<Tag>,
    pub deviations: Vec<Deviation>,
    /// The part that failed, when it is one the persona can react to separately.
    #[serde(default)]
    pub part: Option<DecodePart>,
}

/// Where a message stopped decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecodePart {
    /// The controls of an otherwise decoded message.
    Controls,
    /// What follows the operation where the controls belong, and is no element.
    AfterOperation,
    /// The attribute selection of a search request.
    SearchAttributes,
    /// The filter of a search request read positionally
    /// ([`crate::ber::Tolerance::positional_search`]).
    SearchFilter,
    /// The body of an abandon request.
    Abandon,
    /// The protocolOp element is present but its header does not parse.
    OperationTag,
    /// The message holds a message ID and nothing else.
    MissingOperation,
    /// A primitive operation (a delete) sent in constructed form that does not decode as
    /// one (the segmented DN is not tolerated).
    OperationForm,
}

/// Decodes one framed LDAPMessage (exactly one element).
pub fn decode_message(
    frame: &[u8],
    limits: DecodeLimits,
    tolerance: ber::Tolerance,
) -> Result<Decoded, DecodeFailure> {
    let ctx = DecodeCtx::new(limits, tolerance);
    let mut message_id = None;
    let mut op_tag = None;
    let mut filter_raw = None;
    let mut part = None;
    let mut fault = None;
    let result = decode_inner(
        &ctx,
        frame,
        &mut message_id,
        &mut op_tag,
        &mut filter_raw,
        &mut part,
        &mut fault,
    );
    match result {
        Ok(message) => Ok(Decoded {
            message,
            deviations: ctx.deviations(),
            filter_raw,
            fault,
        }),
        Err(error) => Err(DecodeFailure {
            error,
            message_id,
            op_tag,
            deviations: ctx.deviations(),
            part,
        }),
    }
}

fn decode_inner(
    ctx: &DecodeCtx,
    frame: &[u8],
    message_id: &mut Option<i64>,
    op_tag: &mut Option<Tag>,
    filter_raw: &mut Option<Vec<u8>>,
    part: &mut Option<DecodePart>,
    fault: &mut Option<ParseFault>,
) -> Result<LdapMessage, BerError> {
    let mut top = Reader::new(frame, ctx);
    let env = top.read()?;
    if env.tag != Tag::SEQUENCE {
        return Err(BerError::malformed("envelope is not a SEQUENCE"));
    }
    if !top.is_empty() {
        return Err(BerError::malformed("bytes after the envelope"));
    }
    let mut r = top.child(&env)?;
    let id_tlv = r.read()?;
    if !id_tlv.tag.same_slot(&Tag::INTEGER) || id_tlv.tag.constructed {
        return Err(BerError::malformed("message ID is not an INTEGER"));
    }
    let mut id = r.integer(&id_tlv)?;
    if ctx.tolerance.message_id_32_bits {
        id = i64::from(id as i32);
    }
    if !(i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&id) {
        return Err(BerError::malformed("message ID out of range"));
    }
    if id < 0 {
        ctx.deviate(Deviation::NegativeMessageId)?;
    }
    *message_id = Some(id);
    *part = Some(if r.is_empty() {
        DecodePart::MissingOperation
    } else {
        DecodePart::OperationTag
    });
    let op_at = r.position();
    let op_tlv = r.read()?;
    *part = None;
    *op_tag = Some(op_tlv.tag);
    let mut surplus = Vec::new();
    let positional = ctx.tolerance.positional_search
        && op_tlv.tag.class == ber::Class::Application
        && op_tlv.tag.constructed;
    let op = if positional && op_tlv.tag.number == 14 {
        let body = r.child(&op_tlv)?;
        let start = op_at.saturating_add(op_tlv.raw.len() - op_tlv.value.len());
        let (op, end) = decode_compare(ctx, body, env.value, start)?;
        r.seek(end);
        op
    } else if positional && op_tlv.tag.number == 3 {
        let body = r.child(&op_tlv)?;
        let start = op_at.saturating_add(op_tlv.raw.len() - op_tlv.value.len());
        let (op, end) = decode_search(ctx, body, env.value, start, filter_raw, part, fault)?;
        // What follows the attribute selection where the reading stopped is what the server
        // takes for the controls.
        r.seek(if fault.is_some() {
            env.value.len()
        } else {
            end
        });
        op
    } else {
        decode_op(&r, &op_tlv, filter_raw, part, &mut surplus)?
    };
    *part = Some(DecodePart::Controls);
    let mut controls = None;
    if let Some(t) = r.read_if(Tag::ctx(0, true))? {
        let mut c = r.child(&t)?;
        let mut list = Vec::new();
        while !c.is_empty() {
            if list.len() >= ctx.limits.max_controls as usize {
                return Err(BerError::limit("controls"));
            }
            let ct = c.expect(Tag::SEQUENCE, "control")?;
            let mut cr = c.child(&ct)?;
            let oid_tlv = cr.expect(Tag::OCTET_STRING, "control type")?;
            let oid = Octets(cr.octets(&oid_tlv)?);
            let mut criticality = None;
            if let Some(b) = cr.read_if(Tag::BOOLEAN)? {
                criticality = Some(cr.boolean(&b)?);
            }
            let mut value = None;
            if let Some(v) = cr.read_if(Tag::OCTET_STRING)? {
                value = Some(Octets(cr.octets(&v)?));
            }
            let site = SurplusSite::Control(index_of(list.len()));
            keep(&mut surplus, site, &mut cr)?;
            list.push(Control {
                oid,
                criticality,
                value,
            });
        }
        controls = Some(list);
    }
    *part = None;
    let mut trailing = Vec::new();
    if !r.is_empty() {
        ctx.deviate(Deviation::TrailingData)?;
        while !r.is_empty() {
            if trailing.is_empty() {
                *part = Some(DecodePart::AfterOperation);
            }
            match r.read() {
                Ok(t) => trailing.push(Octets(t.raw.to_vec())),
                // Only the first is looked at; the recording has the rest.
                Err(_) if ctx.tolerance.first_trailing_only && !trailing.is_empty() => break,
                Err(e) => return Err(e),
            }
            *part = None;
        }
    }
    Ok(LdapMessage {
        message_id: id,
        op,
        controls,
        trailing,
        surplus,
    })
}

/// A search request whose filter and attribute selection are read positionally. `body` is the
/// reader of the operation's contents, which start at `start` of the message contents
/// `buf`. Returns the request and where the reading stopped.
fn decode_search(
    ctx: &DecodeCtx,
    mut body: Reader<'_, '_>,
    buf: &[u8],
    start: usize,
    filter_raw: &mut Option<Vec<u8>>,
    part: &mut Option<DecodePart>,
    fault: &mut Option<ParseFault>,
) -> Result<(ProtocolOp, usize), BerError> {
    let base = octets_of(&mut body, "baseObject")?;
    let scope = int_of(&mut body, Tag::ENUMERATED, "scope")?;
    let deref = int_of(&mut body, Tag::ENUMERATED, "derefAliases")?;
    let size_limit = int_of(&mut body, Tag::INTEGER, "sizeLimit")?;
    let time_limit = int_of(&mut body, Tag::INTEGER, "timeLimit")?;
    let types_only = bool_of(&mut body, "typesOnly")?;
    let at = start.saturating_add(body.position());
    let mut position = Position::new(buf, at, ctx);
    let (filter, attributes) = match position.filter() {
        Ok(read) => {
            *filter_raw = Some(buf.get(at..read.end).unwrap_or_default().to_vec());
            match position.attributes() {
                Ok(attributes) => (read.filter, attributes),
                Err(ReadFailure::Fault(f)) => {
                    *fault = Some(f);
                    (read.filter, Vec::new())
                }
                Err(ReadFailure::Limit(e)) => {
                    *part = Some(DecodePart::SearchAttributes);
                    return Err(e);
                }
            }
        }
        Err(ReadFailure::Fault(f)) => {
            *fault = Some(f);
            let rest = buf.get(at..).unwrap_or_default();
            *filter_raw = Some(rest.to_vec());
            (Filter::unread(rest), Vec::new())
        }
        Err(ReadFailure::Limit(e)) => return Err(e),
    };
    let op = ProtocolOp::SearchRequest(SearchRequest {
        base,
        scope,
        deref,
        size_limit,
        time_limit,
        types_only,
        filter,
        attributes,
    });
    Ok((op, position.offset()))
}

/// A compare request read positionally: the assertion is two strings in an element of any
/// tag, and what follows them is where the controls are looked for. Returns the request and
/// where the reading stopped.
fn decode_compare(
    ctx: &DecodeCtx,
    mut body: Reader<'_, '_>,
    buf: &[u8],
    start: usize,
) -> Result<(ProtocolOp, usize), BerError> {
    let dn = octets_of(&mut body, "entry")?;
    let mut position = Position::new(buf, start.saturating_add(body.position()), ctx);
    let (attribute, value) = position
        .pair()
        .ok_or_else(|| BerError::malformed("attribute value assertion"))?;
    let op = ProtocolOp::CompareRequest(CompareRequest {
        dn,
        ava: Ava { attribute, value },
    });
    Ok((op, position.offset()))
}

fn octets_of(r: &mut Reader<'_, '_>, what: &str) -> Result<Octets, BerError> {
    let t = r.read()?;
    let ctx = r.ctx();
    let slot = t.tag.same_slot(&Tag::OCTET_STRING);
    if slot && (!t.tag.constructed || ctx.tolerance.constructed_string) {
        return r.octets(&t).map(Octets);
    }
    if ctx.tolerance.wrong_tag {
        // The contents octets as they are, whatever the tag (liblber's `m`).
        ctx.deviate(Deviation::WrongTag)?;
        return Ok(Octets(t.value.to_vec()));
    }
    if slot {
        // Reports (and rejects) the segmented string.
        return r.octets(&t).map(Octets);
    }
    Err(BerError::Malformed {
        reason: format!("expected OCTET STRING for {what}, found {}", t.tag),
    })
}

fn int_of(r: &mut Reader<'_, '_>, tag: Tag, what: &str) -> Result<i64, BerError> {
    let t = r.read()?;
    if !t.tag.same_slot(&tag) || t.tag.constructed {
        if !r.ctx().tolerance.wrong_tag {
            return Err(BerError::Malformed {
                reason: format!("expected {tag} for {what}, found {}", t.tag),
            });
        }
        r.ctx().deviate(Deviation::WrongTag)?;
    }
    r.integer(&t)
}

fn bool_of(r: &mut Reader<'_, '_>, what: &str) -> Result<bool, BerError> {
    let t = r.read()?;
    if t.tag != Tag::BOOLEAN {
        if !r.ctx().tolerance.wrong_tag {
            return Err(BerError::Malformed {
                reason: format!("expected BOOLEAN for {what}, found {}", t.tag),
            });
        }
        r.ctx().deviate(Deviation::WrongTag)?;
    }
    r.boolean(&t)
}

fn result_of(r: &mut Reader<'_, '_>) -> Result<LdapResult, BerError> {
    let code = int_of(r, Tag::ENUMERATED, "resultCode")?;
    let matched_dn = octets_of(r, "matchedDN")?;
    let message = octets_of(r, "diagnosticMessage")?;
    let mut referral = None;
    if let Some(t) = r.read_if(Tag::ctx(3, true))? {
        referral = Some(uris_of(r, &t)?);
    }
    Ok(LdapResult {
        code,
        matched_dn,
        message,
        referral,
    })
}

fn uris_of(r: &Reader<'_, '_>, t: &ber::Tlv<'_>) -> Result<Vec<Octets>, BerError> {
    let mut c = r.child(t)?;
    let mut out = Vec::new();
    while !c.is_empty() {
        if out.len() >= r.ctx().limits.max_values as usize {
            return Err(BerError::limit("referral URIs"));
        }
        out.push(octets_of(&mut c, "URI")?);
    }
    Ok(out)
}

/// Reads one PartialAttribute, the `index`th of its message.
fn attribute_of(
    r: &mut Reader<'_, '_>,
    index: u32,
    surplus: &mut Vec<Surplus>,
) -> Result<PartialAttribute, BerError> {
    let t = r.expect(Tag::SEQUENCE, "attribute")?;
    let mut c = r.child(&t)?;
    let name = octets_of(&mut c, "attribute description")?;
    let set = c.read()?;
    if !set.tag.same_slot(&Tag::SET) {
        return Err(BerError::malformed("attribute values are not a SET"));
    }
    let mut s = c.child(&set)?;
    let mut values = Vec::new();
    while !s.is_empty() {
        if values.len() >= r.ctx().limits.max_values as usize {
            return Err(BerError::limit("attribute values"));
        }
        values.push(octets_of(&mut s, "attribute value")?);
    }
    keep(surplus, SurplusSite::Attribute(index), &mut c)?;
    Ok(PartialAttribute { name, values })
}

fn attribute_list_of(
    r: &mut Reader<'_, '_>,
    surplus: &mut Vec<Surplus>,
) -> Result<Vec<PartialAttribute>, BerError> {
    let t = r.expect(Tag::SEQUENCE, "attribute list")?;
    let mut c = r.child(&t)?;
    let mut out = Vec::new();
    while !c.is_empty() {
        if out.len() >= r.ctx().limits.max_attributes as usize {
            return Err(BerError::limit("attributes"));
        }
        let index = index_of(out.len());
        out.push(attribute_of(&mut c, index, surplus)?);
    }
    Ok(out)
}

fn decode_op(
    outer: &Reader<'_, '_>,
    t: &ber::Tlv<'_>,
    filter_raw: &mut Option<Vec<u8>>,
    part: &mut Option<DecodePart>,
    surplus: &mut Vec<Surplus>,
) -> Result<ProtocolOp, BerError> {
    let ctx = outer.ctx();
    if t.tag.class != ber::Class::Application {
        return Ok(ProtocolOp::Unknown {
            tag: t.tag,
            raw: Octets(t.raw.to_vec()),
        });
    }
    // Primitive operations first.
    match (t.tag.number, t.tag.constructed) {
        (2, false) => {
            if !t.value.is_empty() {
                ctx.deviate(Deviation::TrailingData)?;
                surplus.push(Surplus {
                    site: SurplusSite::Operation,
                    elements: vec![Octets(t.value.to_vec())],
                });
            }
            return Ok(ProtocolOp::UnbindRequest);
        }
        (10, false) => return Ok(ProtocolOp::DelRequest(Octets(t.value.to_vec()))),
        (10, true) => {
            *part = Some(DecodePart::OperationForm);
            let v = outer.octets(t)?;
            *part = None;
            return Ok(ProtocolOp::DelRequest(Octets(v)));
        }
        (16, false) => {
            *part = Some(DecodePart::Abandon);
            let id = ber::integer_value(t.value, ctx)?;
            *part = None;
            return Ok(ProtocolOp::AbandonRequest(id));
        }
        (_, false) => {
            return Ok(ProtocolOp::Unknown {
                tag: t.tag,
                raw: Octets(t.raw.to_vec()),
            });
        }
        _ => {}
    }
    let mut r = outer.child(t)?;
    let op = match t.tag.number {
        0 => {
            let version = int_of(&mut r, Tag::INTEGER, "version")?;
            let name = octets_of(&mut r, "bind name")?;
            let a = r.read()?;
            if a.tag.class != ber::Class::Context {
                return Err(BerError::malformed("authentication choice"));
            }
            let auth = match (a.tag.number, a.tag.constructed) {
                (0, _) => BindAuth::Simple(Octets(r.octets(&a)?)),
                (3, true) => {
                    let mut s = r.child(&a)?;
                    let mechanism = octets_of(&mut s, "SASL mechanism")?;
                    let mut credentials = None;
                    if !s.is_empty() {
                        credentials = Some(octets_of(&mut s, "SASL credentials")?);
                    }
                    keep(surplus, SurplusSite::Sasl, &mut s)?;
                    BindAuth::Sasl {
                        mechanism,
                        credentials,
                    }
                }
                (n, constructed) => BindAuth::Other {
                    tag: n,
                    constructed,
                    content: Octets(a.value.to_vec()),
                    raw: Octets(a.raw.to_vec()),
                },
            };
            ProtocolOp::BindRequest(BindRequest {
                version,
                name,
                auth,
            })
        }
        1 => {
            let result = result_of(&mut r)?;
            let mut server_sasl_creds = None;
            if let Some(c) = r.read_if(Tag::ctx(7, false))? {
                server_sasl_creds = Some(Octets(r.octets(&c)?));
            }
            ProtocolOp::BindResponse {
                result,
                server_sasl_creds,
            }
        }
        3 => {
            let base = octets_of(&mut r, "baseObject")?;
            let scope = int_of(&mut r, Tag::ENUMERATED, "scope")?;
            let deref = int_of(&mut r, Tag::ENUMERATED, "derefAliases")?;
            let size_limit = int_of(&mut r, Tag::INTEGER, "sizeLimit")?;
            let time_limit = int_of(&mut r, Tag::INTEGER, "timeLimit")?;
            let types_only = bool_of(&mut r, "typesOnly")?;
            let ft = r.read()?;
            *filter_raw = Some(ft.raw.to_vec());
            let filter = filter::decode_filter_keeping(
                &r,
                &ft,
                FilterLimits {
                    max_items: ctx.limits.max_filter_items,
                    max_depth: ctx.limits.max_filter_depth,
                },
                surplus,
            )?;
            *part = Some(DecodePart::SearchAttributes);
            let at = r.expect(Tag::SEQUENCE, "attribute selection")?;
            let mut a = r.child(&at)?;
            let mut attributes = Vec::new();
            while !a.is_empty() {
                if attributes.len() >= ctx.limits.max_attributes as usize {
                    return Err(BerError::limit("requested attributes"));
                }
                attributes.push(octets_of(&mut a, "attribute selector")?);
            }
            *part = None;
            ProtocolOp::SearchRequest(SearchRequest {
                base,
                scope,
                deref,
                size_limit,
                time_limit,
                types_only,
                filter,
                attributes,
            })
        }
        4 => {
            let dn = octets_of(&mut r, "objectName")?;
            let attributes = attribute_list_of(&mut r, surplus)?;
            ProtocolOp::SearchResultEntry(SearchResultEntry { dn, attributes })
        }
        5 => ProtocolOp::SearchResultDone(result_of(&mut r)?),
        7 => ProtocolOp::ModifyResponse(result_of(&mut r)?),
        9 => ProtocolOp::AddResponse(result_of(&mut r)?),
        11 => ProtocolOp::DelResponse(result_of(&mut r)?),
        13 => ProtocolOp::ModifyDnResponse(result_of(&mut r)?),
        15 => ProtocolOp::CompareResponse(result_of(&mut r)?),
        19 => {
            let mut out = Vec::new();
            while !r.is_empty() {
                if out.len() >= ctx.limits.max_values as usize {
                    return Err(BerError::limit("reference URIs"));
                }
                out.push(octets_of(&mut r, "URI")?);
            }
            ProtocolOp::SearchResultReference(out)
        }
        6 => {
            let dn = octets_of(&mut r, "object")?;
            let ct = r.expect(Tag::SEQUENCE, "changes")?;
            let mut c = r.child(&ct)?;
            let mut changes = Vec::new();
            while !c.is_empty() {
                if changes.len() >= ctx.limits.max_attributes as usize {
                    return Err(BerError::limit("changes"));
                }
                let ch = c.expect(Tag::SEQUENCE, "change")?;
                let mut chr = c.child(&ch)?;
                let operation = int_of(&mut chr, Tag::ENUMERATED, "operation")?;
                let index = index_of(changes.len());
                let modification = attribute_of(&mut chr, index, surplus)?;
                keep(surplus, SurplusSite::Change(index), &mut chr)?;
                changes.push(Change {
                    operation,
                    modification,
                });
            }
            ProtocolOp::ModifyRequest(ModifyRequest { dn, changes })
        }
        8 => {
            let dn = octets_of(&mut r, "entry")?;
            let attributes = attribute_list_of(&mut r, surplus)?;
            ProtocolOp::AddRequest(AddRequest { dn, attributes })
        }
        12 => {
            let dn = octets_of(&mut r, "entry")?;
            let new_rdn = octets_of(&mut r, "newrdn")?;
            let delete_old_rdn = bool_of(&mut r, "deleteoldrdn")?;
            let mut new_superior = None;
            if let Some(s) = r.read_if(Tag::ctx(0, false))? {
                new_superior = Some(Octets(r.octets(&s)?));
            }
            ProtocolOp::ModifyDnRequest(ModifyDnRequest {
                dn,
                new_rdn,
                delete_old_rdn,
                new_superior,
            })
        }
        14 => {
            let dn = octets_of(&mut r, "entry")?;
            let at = r.expect(Tag::SEQUENCE, "ava")?;
            let mut a = r.child(&at)?;
            let attribute = octets_of(&mut a, "attributeDesc")?;
            let value = octets_of(&mut a, "assertionValue")?;
            keep(surplus, SurplusSite::Assertion, &mut a)?;
            ProtocolOp::CompareRequest(CompareRequest {
                dn,
                ava: Ava { attribute, value },
            })
        }
        23 => {
            let n = r.read()?;
            let name = if n.tag.same_slot(&Tag::ctx(0, false)) {
                Octets(r.octets(&n)?)
            } else if ctx.tolerance.wrong_tag {
                ctx.deviate(Deviation::WrongTag)?;
                Octets(n.value.to_vec())
            } else {
                return Err(BerError::malformed("extended request name"));
            };
            let mut value = None;
            if let Some(v) = r.read_if(Tag::ctx(1, false))? {
                value = Some(Octets(r.octets(&v)?));
            }
            ProtocolOp::ExtendedRequest { name, value }
        }
        24 => {
            let result = result_of(&mut r)?;
            let mut name = None;
            let mut value = None;
            if let Some(n) = r.read_if(Tag::ctx(10, false))? {
                name = Some(Octets(r.octets(&n)?));
            }
            if let Some(v) = r.read_if(Tag::ctx(11, false))? {
                value = Some(Octets(r.octets(&v)?));
            }
            ProtocolOp::ExtendedResponse {
                result,
                name,
                value,
            }
        }
        25 => {
            let mut name = None;
            let mut value = None;
            if let Some(n) = r.read_if(Tag::ctx(0, false))? {
                name = Some(Octets(r.octets(&n)?));
            }
            if let Some(v) = r.read_if(Tag::ctx(1, false))? {
                value = Some(Octets(r.octets(&v)?));
            }
            ProtocolOp::IntermediateResponse { name, value }
        }
        _ => {
            return Ok(ProtocolOp::Unknown {
                tag: t.tag,
                raw: Octets(t.raw.to_vec()),
            });
        }
    };
    keep(surplus, SurplusSite::Operation, &mut r)?;
    Ok(op)
}

// ---------------------------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------------------------

/// Length forms used when encoding, by role. Persona data (`encoding`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EncodingStyle {
    /// The LDAPMessage envelope.
    pub message: LengthForm,
    /// The protocolOp element.
    pub protocol_op: LengthForm,
    /// Other constructed elements (attribute lists, value sets, controls…).
    pub constructed: LengthForm,
    /// Primitive elements (strings, integers…).
    pub primitive: LengthForm,
}

struct Enc<'s> {
    s: &'s EncodingStyle,
    /// Put back into the elements that carried it.
    surplus: &'s [Surplus],
}

impl Enc<'_> {
    fn prim(&self, out: &mut Vec<u8>, tag: Tag, v: &[u8]) {
        ber::push_tlv(out, tag, v, self.s.primitive);
    }

    fn cons(&self, out: &mut Vec<u8>, tag: Tag, v: &[u8]) {
        ber::push_tlv(out, tag, v, self.s.constructed);
    }

    fn int(&self, out: &mut Vec<u8>, tag: Tag, v: i64) {
        self.prim(out, tag, &ber::int_content(v));
    }

    fn result(&self, out: &mut Vec<u8>, r: &LdapResult) {
        self.int(out, Tag::ENUMERATED, r.code);
        self.prim(out, Tag::OCTET_STRING, &r.matched_dn);
        self.prim(out, Tag::OCTET_STRING, &r.message);
        if let Some(refs) = &r.referral {
            let mut c = Vec::new();
            for u in refs {
                self.prim(&mut c, Tag::OCTET_STRING, u);
            }
            self.cons(out, Tag::ctx(3, true), &c);
        }
    }

    fn attribute(&self, out: &mut Vec<u8>, a: &PartialAttribute, index: u32) {
        let mut vals = Vec::new();
        for v in &a.values {
            self.prim(&mut vals, Tag::OCTET_STRING, v);
        }
        let mut c = Vec::new();
        self.prim(&mut c, Tag::OCTET_STRING, &a.name);
        self.cons(&mut c, Tag::SET, &vals);
        put_back(&mut c, self.surplus, SurplusSite::Attribute(index));
        self.cons(out, Tag::SEQUENCE, &c);
    }

    fn attributes(&self, out: &mut Vec<u8>, list: &[PartialAttribute]) {
        let mut c = Vec::new();
        for (i, a) in list.iter().enumerate() {
            self.attribute(&mut c, a, index_of(i));
        }
        self.cons(out, Tag::SEQUENCE, &c);
    }

    /// Returns (tag, contents) of the protocolOp.
    fn op(&self, op: &ProtocolOp) -> (Tag, Vec<u8>) {
        let mut c = Vec::new();
        let tag = match op {
            ProtocolOp::BindRequest(b) => {
                self.int(&mut c, Tag::INTEGER, b.version);
                self.prim(&mut c, Tag::OCTET_STRING, &b.name);
                match &b.auth {
                    BindAuth::Simple(p) => self.prim(&mut c, Tag::ctx(0, false), p),
                    BindAuth::Sasl {
                        mechanism,
                        credentials,
                    } => {
                        let mut s = Vec::new();
                        self.prim(&mut s, Tag::OCTET_STRING, mechanism);
                        if let Some(cr) = credentials {
                            self.prim(&mut s, Tag::OCTET_STRING, cr);
                        }
                        put_back(&mut s, self.surplus, SurplusSite::Sasl);
                        self.cons(&mut c, Tag::ctx(3, true), &s);
                    }
                    BindAuth::Other {
                        tag,
                        constructed,
                        content,
                        raw,
                    } => {
                        let t = Tag::ctx(*tag, *constructed);
                        if ber::element_is(raw, t, content) {
                            c.extend_from_slice(raw);
                        } else if *constructed {
                            self.cons(&mut c, t, content);
                        } else {
                            self.prim(&mut c, t, content);
                        }
                    }
                }
                Tag::app(0, true)
            }
            ProtocolOp::BindResponse {
                result,
                server_sasl_creds,
            } => {
                self.result(&mut c, result);
                if let Some(s) = server_sasl_creds {
                    self.prim(&mut c, Tag::ctx(7, false), s);
                }
                Tag::app(1, true)
            }
            ProtocolOp::UnbindRequest => Tag::app(2, false),
            ProtocolOp::SearchRequest(s) => {
                self.prim(&mut c, Tag::OCTET_STRING, &s.base);
                self.int(&mut c, Tag::ENUMERATED, s.scope);
                self.int(&mut c, Tag::ENUMERATED, s.deref);
                self.int(&mut c, Tag::INTEGER, s.size_limit);
                self.int(&mut c, Tag::INTEGER, s.time_limit);
                self.prim(
                    &mut c,
                    Tag::BOOLEAN,
                    &[if s.types_only { 0xff } else { 0x00 }],
                );
                filter::encode_filter_keeping(&mut c, &s.filter, self.s.constructed, self.surplus);
                let mut a = Vec::new();
                for x in &s.attributes {
                    self.prim(&mut a, Tag::OCTET_STRING, x);
                }
                self.cons(&mut c, Tag::SEQUENCE, &a);
                Tag::app(3, true)
            }
            ProtocolOp::SearchResultEntry(e) => {
                self.prim(&mut c, Tag::OCTET_STRING, &e.dn);
                self.attributes(&mut c, &e.attributes);
                Tag::app(4, true)
            }
            ProtocolOp::SearchResultDone(r) => {
                self.result(&mut c, r);
                Tag::app(5, true)
            }
            ProtocolOp::SearchResultReference(uris) => {
                for u in uris {
                    self.prim(&mut c, Tag::OCTET_STRING, u);
                }
                Tag::app(19, true)
            }
            ProtocolOp::ModifyRequest(m) => {
                self.prim(&mut c, Tag::OCTET_STRING, &m.dn);
                let mut chs = Vec::new();
                for (i, ch) in m.changes.iter().enumerate() {
                    let mut one = Vec::new();
                    self.int(&mut one, Tag::ENUMERATED, ch.operation);
                    self.attribute(&mut one, &ch.modification, index_of(i));
                    put_back(&mut one, self.surplus, SurplusSite::Change(index_of(i)));
                    self.cons(&mut chs, Tag::SEQUENCE, &one);
                }
                self.cons(&mut c, Tag::SEQUENCE, &chs);
                Tag::app(6, true)
            }
            ProtocolOp::ModifyResponse(r) => {
                self.result(&mut c, r);
                Tag::app(7, true)
            }
            ProtocolOp::AddRequest(a) => {
                self.prim(&mut c, Tag::OCTET_STRING, &a.dn);
                self.attributes(&mut c, &a.attributes);
                Tag::app(8, true)
            }
            ProtocolOp::AddResponse(r) => {
                self.result(&mut c, r);
                Tag::app(9, true)
            }
            ProtocolOp::DelRequest(dn) => {
                c.extend_from_slice(dn);
                Tag::app(10, false)
            }
            ProtocolOp::DelResponse(r) => {
                self.result(&mut c, r);
                Tag::app(11, true)
            }
            ProtocolOp::ModifyDnRequest(m) => {
                self.prim(&mut c, Tag::OCTET_STRING, &m.dn);
                self.prim(&mut c, Tag::OCTET_STRING, &m.new_rdn);
                self.prim(
                    &mut c,
                    Tag::BOOLEAN,
                    &[if m.delete_old_rdn { 0xff } else { 0x00 }],
                );
                if let Some(s) = &m.new_superior {
                    self.prim(&mut c, Tag::ctx(0, false), s);
                }
                Tag::app(12, true)
            }
            ProtocolOp::ModifyDnResponse(r) => {
                self.result(&mut c, r);
                Tag::app(13, true)
            }
            ProtocolOp::CompareRequest(cr) => {
                self.prim(&mut c, Tag::OCTET_STRING, &cr.dn);
                let mut a = Vec::new();
                self.prim(&mut a, Tag::OCTET_STRING, &cr.ava.attribute);
                self.prim(&mut a, Tag::OCTET_STRING, &cr.ava.value);
                put_back(&mut a, self.surplus, SurplusSite::Assertion);
                self.cons(&mut c, Tag::SEQUENCE, &a);
                Tag::app(14, true)
            }
            ProtocolOp::CompareResponse(r) => {
                self.result(&mut c, r);
                Tag::app(15, true)
            }
            ProtocolOp::AbandonRequest(id) => {
                c = ber::int_content(*id);
                Tag::app(16, false)
            }
            ProtocolOp::ExtendedRequest { name, value } => {
                self.prim(&mut c, Tag::ctx(0, false), name);
                if let Some(v) = value {
                    self.prim(&mut c, Tag::ctx(1, false), v);
                }
                Tag::app(23, true)
            }
            ProtocolOp::ExtendedResponse {
                result,
                name,
                value,
            } => {
                self.result(&mut c, result);
                if let Some(n) = name {
                    self.prim(&mut c, Tag::ctx(10, false), n);
                }
                if let Some(v) = value {
                    self.prim(&mut c, Tag::ctx(11, false), v);
                }
                Tag::app(24, true)
            }
            ProtocolOp::IntermediateResponse { name, value } => {
                if let Some(n) = name {
                    self.prim(&mut c, Tag::ctx(0, false), n);
                }
                if let Some(v) = value {
                    self.prim(&mut c, Tag::ctx(1, false), v);
                }
                Tag::app(25, true)
            }
            ProtocolOp::Unknown { tag, raw } => {
                // Already a complete element: returned as is by `encode_message`.
                return (*tag, raw.0.clone());
            }
        };
        // The primitive operations hold a value, not elements: nothing to put back.
        if tag.constructed || matches!(op, ProtocolOp::UnbindRequest) {
            put_back(&mut c, self.surplus, SurplusSite::Operation);
        }
        (tag, c)
    }
}

/// Encodes the controls element (`[0]`).
pub fn encode_controls(out: &mut Vec<u8>, controls: &[Control], style: &EncodingStyle) {
    Enc {
        s: style,
        surplus: &[],
    }
    .controls(out, controls);
}

impl Enc<'_> {
    fn controls(&self, out: &mut Vec<u8>, controls: &[Control]) {
        let e = self;
        let mut c = Vec::new();
        for (i, ctl) in controls.iter().enumerate() {
            let mut one = Vec::new();
            e.prim(&mut one, Tag::OCTET_STRING, &ctl.oid);
            if let Some(b) = ctl.criticality {
                e.prim(&mut one, Tag::BOOLEAN, &[if b { 0xff } else { 0x00 }]);
            }
            if let Some(v) = &ctl.value {
                e.prim(&mut one, Tag::OCTET_STRING, v);
            }
            put_back(&mut one, e.surplus, SurplusSite::Control(index_of(i)));
            e.cons(&mut c, Tag::SEQUENCE, &one);
        }
        e.cons(out, Tag::ctx(0, true), &c);
    }
}

/// Encodes one protocol operation on its own (the value of a read-entry control).
pub(crate) fn encode_op(op: &ProtocolOp, style: &EncodingStyle) -> Vec<u8> {
    let e = Enc {
        s: style,
        surplus: &[],
    };
    let (tag, content) = e.op(op);
    let mut out = Vec::new();
    ber::push_tlv(&mut out, tag, &content, style.protocol_op);
    out
}

/// Encodes `msg` with the length forms of `style`.
pub fn encode_message(msg: &LdapMessage, style: &EncodingStyle) -> Vec<u8> {
    let e = Enc {
        s: style,
        surplus: &msg.surplus,
    };
    let mut body = Vec::new();
    e.int(&mut body, Tag::INTEGER, msg.message_id);
    match &msg.op {
        ProtocolOp::Unknown { raw, .. } => body.extend_from_slice(raw),
        op => {
            let (tag, content) = e.op(op);
            ber::push_tlv(&mut body, tag, &content, style.protocol_op);
        }
    }
    if let Some(ctls) = &msg.controls {
        e.controls(&mut body, ctls);
    }
    for t in &msg.trailing {
        body.extend_from_slice(t);
    }
    ber::tlv(Tag::SEQUENCE, &body, style.message)
}

/// Encodes with minimal lengths everywhere (clients, tests).
pub fn encode_minimal(msg: &LdapMessage) -> Vec<u8> {
    encode_message(msg, &EncodingStyle::default())
}
