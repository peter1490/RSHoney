//! Adapters to the organisation's own systems, each configured by the operator and absent by
//! default: without its section the capability keeps answering `not_configured`.

pub mod case_tool;
pub mod cti;
pub mod http;
pub mod inventory;
