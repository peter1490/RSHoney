//! Intelligence sharing (docs/05 §2.14). Contract only: every operation is described and answers
//! 501 naming the module until it is completed (see `MODULES.md`).
//!
//! Ports this module will need: A feed repository, a feed-entry store, an allow-list repository, the publication engine port, a disclosure store.
use serde_json::Value;
use crate::app::Registrar;
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::list::Page;

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "sharing",
    title: "Intelligence sharing",
    description: "Feeds (plain lists, STIX over TAXII, MISP), allow-lists, disclosure packages.",
    status: ModuleStatus::Contract,
};

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    r.stub(
        Op::get("/api/v1/feeds", "listFeeds", Access::Permission(Permission::Read))
            .summary("List feeds")
            .ok::<Page<Value>>(200, "A page."),
    );
    r.stub(
        Op::post("/api/v1/feeds", "createFeed", Access::Permission(Permission::FeedsPublish))
            .summary("Create a feed")
            .body::<Value>()
            .ok::<Value>(201, "Created."),
    );
    r.stub(
        Op::get("/api/v1/feeds/{id}", "getFeed", Access::Permission(Permission::Read))
            .summary("Get a feed")
            .path_param::<crate::ids::FeedId>("id", "Feed identifier.")
            .ok::<Value>(200, "The result."),
    );
    r.stub(
        Op::get("/api/v1/feeds/{id}/entries", "listFeedEntries", Access::Permission(Permission::Read))
            .summary("List the entries of a feed")
            .path_param::<crate::ids::FeedId>("id", "Feed identifier.")
            .ok::<Page<Value>>(200, "A page."),
    );
    r.stub(
        Op::post("/api/v1/feeds/{id}/entries", "addFeedEntries", Access::Permission(Permission::FeedsPublish))
            .summary("Publish entries to a feed")
            .path_param::<crate::ids::FeedId>("id", "Feed identifier.")
            .body::<Value>()
            .ok::<Value>(201, "Created."),
    );
    r.stub(
        Op::get("/api/v1/allow-list", "listAllowEntries", Access::Permission(Permission::Read))
            .summary("List allow-list entries")
            .ok::<Page<Value>>(200, "A page."),
    );
    r.stub(
        Op::post("/api/v1/allow-list", "createAllowEntry", Access::Permission(Permission::FeedsPublish))
            .summary("Add an allow-list entry")
            .body::<Value>()
            .ok::<Value>(201, "Created."),
    );
    r.stub(
        Op::get("/api/v1/disclosures", "listDisclosures", Access::Permission(Permission::Read))
            .summary("List disclosure packages")
            .ok::<Page<Value>>(200, "A page."),
    );
    r.stub(
        Op::post("/api/v1/disclosures", "createDisclosure", Access::Permission(Permission::IntelWrite))
            .summary("Build a disclosure package")
            .body::<Value>()
            .ok::<Value>(201, "Created."),
    );
}
