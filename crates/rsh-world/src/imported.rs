//! Reviewed content produced elsewhere (for example by a language model at build time) and
//! attached to a world. This crate calls no model: it records the text with its origin and
//! review state, verifies its hash, and applies only approved items.

use rsh_core::Sha256Digest;
use serde::{Deserialize, Serialize};

use crate::error::WorldError;
use crate::model::{
    CmsId, ContentOrigin, EntryKind, ImportedContent, ImportedId, ImportedKind, MessageId, Review,
    ReviewState, SlotLocation, TextOrigin, TreeId, World, next_number,
};

/// Longest imported text.
pub const MAX_IMPORTED_BYTES: usize = 256 * 1024;

/// Hexadecimal SHA-256 of a text, as recorded in [`ImportedContent::sha256`].
pub fn text_hash(text: &str) -> String {
    Sha256Digest::of(text.as_bytes()).to_hex()
}

/// Builds a pending item for `text` (the hash is computed here).
pub fn pending(
    kind: ImportedKind,
    language: &str,
    title: Option<String>,
    text: String,
    origin: ContentOrigin,
) -> ImportedContent {
    ImportedContent {
        id: ImportedId::new(0),
        kind,
        language: language.to_owned(),
        title,
        sha256: text_hash(&text),
        text,
        origin,
        review: Review {
            state: ReviewState::Pending,
            reviewer: None,
            reviewed_at: None,
            note: None,
        },
        applied_to: None,
    }
}

/// Attaches an item to the world, giving it the next identifier. The recorded hash must match
/// the text; the item need not be approved yet.
pub fn attach(world: &mut World, mut item: ImportedContent) -> Result<ImportedId, WorldError> {
    if item.text.len() > MAX_IMPORTED_BYTES {
        return Err(WorldError::TooLarge {
            what: "imported text",
            size: item.text.len(),
            limit: MAX_IMPORTED_BYTES,
        });
    }
    if text_hash(&item.text) != item.sha256 {
        return Err(WorldError::Imported(
            "the recorded hash does not match the text".into(),
        ));
    }
    if item.text.contains("{{token:") {
        return Err(WorldError::Imported(
            "imported text may not carry token markers".into(),
        ));
    }
    let id = ImportedId::new(next_number(world.imported.iter().map(|i| i.id.number())));
    item.id = id.clone();
    item.applied_to = None;
    world.imported.push(item);
    Ok(id)
}

/// Records a review decision.
pub fn review(world: &mut World, id: &ImportedId, review: Review) -> Result<(), WorldError> {
    let item = world
        .imported
        .iter_mut()
        .find(|i| &i.id == id)
        .ok_or_else(|| WorldError::UnknownEntity {
            kind: "imported content",
            id: id.to_string(),
        })?;
    if item.applied_to.is_some() {
        return Err(WorldError::Imported(format!("{id} is already applied")));
    }
    item.review = review;
    Ok(())
}

/// Where an imported text goes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "target", deny_unknown_fields)]
pub enum ImportTarget {
    /// The body of a message (kind `mail_body`).
    MessageBody {
        /// Message.
        message: MessageId,
    },
    /// The text of a file (kind `document`).
    Document {
        /// Tree.
        tree: TreeId,
        /// Path in the tree.
        path: String,
    },
    /// The body of a CMS post or page (kind `cms_body`).
    CmsBody {
        /// Site.
        site: CmsId,
        /// Post number.
        number: u32,
    },
    /// A comment on a CMS post (kind `comment`).
    CmsComment {
        /// Site.
        site: CmsId,
        /// Post number.
        number: u32,
        /// Comment index.
        index: usize,
    },
}

fn unknown(kind: &'static str, id: String) -> WorldError {
    WorldError::UnknownEntity { kind, id }
}

/// Applies an approved item to its target, recording the origin on the target and the target
/// on the item.
pub fn apply(world: &mut World, id: &ImportedId, target: &ImportTarget) -> Result<(), WorldError> {
    let item = world
        .imported
        .iter()
        .find(|i| &i.id == id)
        .ok_or_else(|| unknown("imported content", id.to_string()))?;
    if item.review.state != ReviewState::Approved {
        return Err(WorldError::Imported(format!("{id} is not approved")));
    }
    if item.applied_to.is_some() {
        return Err(WorldError::Imported(format!("{id} is already applied")));
    }
    if text_hash(&item.text) != item.sha256 {
        return Err(WorldError::Imported(format!("{id}: hash mismatch")));
    }
    let expected = match target {
        ImportTarget::MessageBody { .. } => ImportedKind::MailBody,
        ImportTarget::Document { .. } => ImportedKind::Document,
        ImportTarget::CmsBody { .. } => ImportedKind::CmsBody,
        ImportTarget::CmsComment { .. } => ImportedKind::Comment,
    };
    if item.kind != expected {
        return Err(WorldError::Imported(format!(
            "{id} is {:?}, the target needs {expected:?}",
            item.kind
        )));
    }
    let text = item.text.clone();
    let origin = TextOrigin::Imported { id: id.clone() };
    let location = match target {
        ImportTarget::MessageBody { message } => {
            let m = world
                .content
                .messages
                .iter_mut()
                .find(|m| &m.id == message)
                .ok_or_else(|| unknown("message", message.to_string()))?;
            m.body = text;
            m.origin = origin;
            SlotLocation {
                collection: "messages".into(),
                entity: message.to_string(),
                field: "body".into(),
            }
        }
        ImportTarget::Document { tree, path } => {
            let t = world
                .content
                .file_trees
                .iter_mut()
                .find(|t| &t.id == tree)
                .ok_or_else(|| unknown("file tree", tree.to_string()))?;
            let e = t
                .entries
                .iter_mut()
                .find(|e| &e.path == path && e.kind == EntryKind::File)
                .ok_or_else(|| unknown("file", path.clone()))?;
            e.size = u64::try_from(text.len()).unwrap_or(u64::MAX);
            e.text = Some(text);
            e.origin = Some(origin);
            SlotLocation {
                collection: "file_trees".into(),
                entity: tree.to_string(),
                field: format!("entries[{path}].text"),
            }
        }
        ImportTarget::CmsBody { site, number } => {
            let post = cms_post(world, site, *number)?;
            post.body = text;
            post.origin = origin;
            SlotLocation {
                collection: "cms_sites".into(),
                entity: site.to_string(),
                field: format!("posts[{number}].body"),
            }
        }
        ImportTarget::CmsComment {
            site,
            number,
            index,
        } => {
            let post = cms_post(world, site, *number)?;
            let c = post
                .comments
                .get_mut(*index)
                .ok_or_else(|| unknown("comment", index.to_string()))?;
            c.body = text;
            SlotLocation {
                collection: "cms_sites".into(),
                entity: site.to_string(),
                field: format!("posts[{number}].comments[{index}].body"),
            }
        }
    };
    if let Some(item) = world.imported.iter_mut().find(|i| &i.id == id) {
        item.applied_to = Some(location);
    }
    Ok(())
}

fn cms_post<'w>(
    world: &'w mut World,
    site: &CmsId,
    number: u32,
) -> Result<&'w mut crate::model::CmsPost, WorldError> {
    world
        .content
        .cms_sites
        .iter_mut()
        .find(|s| &s.id == site)
        .ok_or_else(|| unknown("CMS site", site.to_string()))?
        .posts
        .iter_mut()
        .find(|p| p.number == number)
        .ok_or_else(|| unknown("CMS post", number.to_string()))
}
