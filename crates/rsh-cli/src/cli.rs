//! Command-line syntax. The API key is never an argument (see [`crate::credentials`]).

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::output::OutputFormat;

/// `rsh`: the command line of RSHoney, a client of its REST API.
#[derive(Debug, Parser)]
#[command(
    name = "rsh",
    version,
    about = "RSHoney command line: a client of the REST API",
    long_about = "RSHoney command line: a client of the REST API and nothing else.\n\n\
        Environment: RSH_API_URL (base URL), RSH_API_KEY (the key) or RSH_API_KEY_FILE (a file \
        readable by its owner only), RSH_CA_FILE (extra trusted roots, PEM), RSH_LOG (log \
        filter, on stderr). The key is never accepted on the command line.\n\n\
        Exit codes: 0 done, 1 local failure, 2 usage, 3 refused by the API, 4 approval \
        pending, 5 precondition failed, 6 network, 8 plan has changes (--detailed-exitcode).",
    disable_help_subcommand = true
)]
pub struct Cli {
    /// Options shared by every command.
    #[command(flatten)]
    pub global: Global,
    /// The command.
    #[command(subcommand)]
    pub command: Command,
}

/// Options shared by every command.
#[derive(Debug, Clone, Args)]
pub struct Global {
    /// Base URL of the API (default: $RSH_API_URL). `http://` only to loopback.
    #[arg(long, global = true, value_name = "URL")]
    pub url: Option<String>,
    /// File holding the API key, readable by its owner only (default: $RSH_API_KEY_FILE).
    #[arg(long, global = true, value_name = "PATH")]
    pub api_key_file: Option<PathBuf>,
    /// PEM file of extra trusted root certificates (default: $RSH_CA_FILE).
    #[arg(long, global = true, value_name = "PATH")]
    pub ca_file: Option<PathBuf>,
    /// Output format of stdout.
    #[arg(short, long, global = true, value_enum, default_value_t = OutputFormat::Table)]
    pub output: OutputFormat,
    /// Do not clip long table cells.
    #[arg(long, global = true)]
    pub wide: bool,
    /// Request timeout in seconds (idle-read timeout for downloads).
    #[arg(long, global = true, value_name = "SECS", default_value_t = 30,
          value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub timeout: u64,
    /// Largest response body accepted, in MiB.
    #[arg(long, global = true, value_name = "MIB", default_value_t = 32,
          value_parser = clap::value_parser!(u64).range(1..=1024))]
    pub max_response_mib: u64,
    /// Confirm destructive or outward-facing actions without asking (required when not on a
    /// terminal).
    #[arg(short = 'y', long, global = true)]
    pub yes: bool,
}

/// Commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Call any operation of the contract (`rsh api --list`).
    Api(ApiArgs),
    /// Show who the API sees: principal, roles, permissions, grants.
    Whoami,
    /// Search, read and export sessions.
    #[command(subcommand)]
    Sessions(SessionsCmd),
    /// Read, acknowledge and close alerts.
    #[command(subcommand)]
    Alerts(AlertsCmd),
    /// List decoys and change their lifecycle.
    #[command(subcommand)]
    Decoys(DecoysCmd),
    /// Declarative fleet definitions: plan, apply, schema.
    #[command(subcommand)]
    Fleet(FleetCmd),
    /// List and engage kill switches.
    #[command(subcommand, name = "kill-switch")]
    KillSwitch(KillSwitchCmd),
    /// Two-person approval requests.
    #[command(subcommand)]
    Approvals(ApprovalsCmd),
    /// Indicator feeds.
    #[command(subcommand)]
    Feeds(FeedsCmd),
    /// Exploit intelligence and exposure correlation.
    #[command(subcommand)]
    Exploits(ExploitsCmd),
}

/// `rsh api`.
#[derive(Debug, Args)]
pub struct ApiArgs {
    /// Operation id (for example `listDecoys`).
    pub operation: Option<String>,
    /// List the operations of the contract.
    #[arg(long, conflicts_with = "operation")]
    pub list: bool,
    /// With --list: only this module (tag).
    #[arg(long, requires = "list")]
    pub module: Option<String>,
    /// Describe an operation: parameters, body, access, problem codes.
    #[arg(long, conflicts_with = "list")]
    pub describe: bool,
    /// Path parameter (repeatable).
    #[arg(long = "path", value_name = "NAME=VALUE")]
    pub path: Vec<String>,
    /// Query parameter (repeatable).
    #[arg(long = "query", value_name = "NAME=VALUE")]
    pub query: Vec<String>,
    /// Declared header parameter other than If-Match (repeatable).
    #[arg(long = "header", value_name = "NAME=VALUE")]
    pub header: Vec<String>,
    /// JSON body: `@FILE` or `-` for stdin.
    #[arg(long, value_name = "@FILE|-")]
    pub body: Option<String>,
    /// Entity tag of the revision being changed.
    #[arg(long, value_name = "ETAG")]
    pub if_match: Option<String>,
    /// Write the response body to this file (mode 0600). Required for downloads and exports.
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,
    /// Replace an existing --out file.
    #[arg(long)]
    pub force: bool,
    /// Follow `next_cursor` and return every row of a list.
    #[arg(long)]
    pub all: bool,
    /// With --all: stop after this many rows.
    #[arg(long, value_name = "N", default_value_t = 100_000)]
    pub max_items: usize,
    /// Print a response that carries a secret (shown once) to stdout.
    #[arg(long)]
    pub reveal: bool,
    /// Do not check the body against the contract before sending.
    #[arg(long)]
    pub no_body_check: bool,
}

/// Filter, sort and paging of a list.
#[derive(Debug, Clone, Args)]
pub struct ListArgs {
    /// Filter expression (the API's query language).
    #[arg(short = 'q', long = "filter", value_name = "QUERY")]
    pub filter: Option<String>,
    /// Start of the time range (RFC 3339).
    #[arg(long)]
    pub from: Option<String>,
    /// End of the time range (RFC 3339, exclusive).
    #[arg(long)]
    pub to: Option<String>,
    /// Sort: comma-separated fields, `-` for descending.
    #[arg(long)]
    pub sort: Option<String>,
    /// Page size (1-500).
    #[arg(long)]
    pub limit: Option<u32>,
    /// Follow `next_cursor` and return every row.
    #[arg(long)]
    pub all: bool,
    /// With --all: stop after this many rows.
    #[arg(long, value_name = "N", default_value_t = 100_000)]
    pub max_items: usize,
}

/// Export format of a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ExportFormat {
    /// CSV (formula cells neutralised by the API).
    Csv,
    /// JSON lines.
    Jsonl,
}

/// `rsh sessions`.
#[derive(Debug, Subcommand)]
pub enum SessionsCmd {
    /// Search sessions.
    Search(ListArgs),
    /// Show one session.
    Get {
        /// Session id.
        id: String,
    },
    /// Export every matching session to a file (audited by the API).
    Export {
        /// Filter and range.
        #[command(flatten)]
        list: ListArgs,
        /// File format.
        #[arg(long, value_enum)]
        format: ExportFormat,
        /// Output file (mode 0600).
        #[arg(long, value_name = "PATH")]
        out: PathBuf,
        /// Replace an existing file.
        #[arg(long)]
        force: bool,
    },
}

/// `rsh alerts`.
#[derive(Debug, Subcommand)]
pub enum AlertsCmd {
    /// List alerts.
    Ls(ListArgs),
    /// Show one alert.
    Get {
        /// Alert id.
        id: String,
    },
    /// Acknowledge an alert.
    Ack {
        /// Alert id.
        id: String,
        /// Entity tag (default: read the alert first).
        #[arg(long)]
        if_match: Option<String>,
    },
    /// Close an alert.
    Close {
        /// Alert id.
        id: String,
        /// Closing reason (true_positive, false_positive, authorised, duplicate, benign).
        #[arg(long)]
        reason: String,
        /// Comment.
        #[arg(long)]
        comment: Option<String>,
        /// Entity tag (default: read the alert first).
        #[arg(long)]
        if_match: Option<String>,
    },
}

/// A lifecycle change of one decoy.
#[derive(Debug, Clone, Args)]
pub struct DecoyTarget {
    /// Decoy id.
    pub id: String,
    /// Entity tag (default: read the decoy first).
    #[arg(long)]
    pub if_match: Option<String>,
}

/// `rsh decoys`.
#[derive(Debug, Subcommand)]
pub enum DecoysCmd {
    /// List decoys.
    Ls(ListArgs),
    /// Show one decoy.
    Get {
        /// Decoy id.
        id: String,
    },
    /// Deploy (or resume) a decoy: lifecycle `active`.
    Deploy(DecoyTarget),
    /// Pause a decoy.
    Pause(DecoyTarget),
    /// Retire a decoy.
    Retire(DecoyTarget),
    /// Rotate a burned decoy to new addresses and a new persona.
    Rotate {
        /// Decoy id.
        id: String,
        /// New address (repeatable).
        #[arg(long = "address", required = true)]
        addresses: Vec<String>,
        /// New persona id.
        #[arg(long)]
        persona: String,
        /// Why.
        #[arg(long)]
        reason: String,
        /// Sensor group owning the new addresses.
        #[arg(long)]
        sensor_group: Option<String>,
        /// New exposure class.
        #[arg(long)]
        exposure: Option<String>,
        /// Entity tag (default: read the decoy first).
        #[arg(long)]
        if_match: Option<String>,
    },
}

/// `rsh fleet`.
#[derive(Debug, Subcommand)]
pub enum FleetCmd {
    /// Show what `apply` would change.
    Plan {
        /// Fleet definition (YAML or JSON).
        #[arg(short = 'f', long = "file", value_name = "PATH")]
        file: PathBuf,
        /// Also delete objects of the declared kinds that the definition does not list.
        #[arg(long)]
        prune: bool,
        /// Exit 8 when there are changes.
        #[arg(long)]
        detailed_exitcode: bool,
    },
    /// Make the API state match the definition.
    Apply {
        /// Fleet definition (YAML or JSON).
        #[arg(short = 'f', long = "file", value_name = "PATH")]
        file: PathBuf,
        /// Also delete objects of the declared kinds that the definition does not list.
        #[arg(long)]
        prune: bool,
        /// Why (required when a change needs a two-person approval request).
        #[arg(long)]
        reason: Option<String>,
    },
    /// Print the JSON Schema of fleet definitions.
    Schema,
    /// Print a new identifier for a sensor, persona or decoy.
    NewId {
        /// `sensor`, `persona` or `decoy`.
        kind: String,
    },
}

/// `rsh kill-switch`.
#[derive(Debug, Subcommand)]
pub enum KillSwitchCmd {
    /// List kill switches.
    Ls(ListArgs),
    /// Show one kill switch.
    Get {
        /// Kill-switch id.
        id: String,
    },
    /// Engage a kill switch.
    Engage {
        /// session, decoy, sensor, sensor_group, twin_farm or global.
        #[arg(long)]
        scope: String,
        /// Target (required except for twin_farm and global).
        #[arg(long)]
        target: Option<String>,
        /// Why.
        #[arg(long)]
        reason: String,
    },
}

/// `rsh approvals`.
#[derive(Debug, Subcommand)]
pub enum ApprovalsCmd {
    /// List approval requests.
    Ls(ListArgs),
    /// Show one request.
    Get {
        /// Approval id.
        id: String,
    },
    /// File a two-person request.
    Request {
        /// decoy.exposure, decoy.egress_policy, decoy.twin_policy or killswitch.release.
        #[arg(long)]
        kind: String,
        /// Object to change (decoy or kill-switch id).
        #[arg(long)]
        object: String,
        /// The change as JSON: `@FILE` or `-`.
        #[arg(long, value_name = "@FILE|-")]
        change: Option<String>,
        /// Why.
        #[arg(long)]
        reason: String,
        /// Lifetime of the request in seconds.
        #[arg(long)]
        ttl: Option<u64>,
    },
    /// Approve a request (as the second person).
    Approve {
        /// Approval id.
        id: String,
        /// Comment.
        #[arg(long)]
        comment: Option<String>,
    },
    /// Reject a request.
    Reject {
        /// Approval id.
        id: String,
        /// Comment.
        #[arg(long)]
        comment: Option<String>,
    },
    /// Execute an approved request (as its requester).
    Execute {
        /// Approval id.
        id: String,
    },
}

/// `rsh feeds`.
#[derive(Debug, Subcommand)]
pub enum FeedsCmd {
    /// List feeds.
    Ls(ListArgs),
    /// Publish entries to a feed (`AddFeedEntries` JSON, or an array of candidates).
    Add {
        /// Feed id.
        feed: String,
        /// Entries: `@FILE` or `-`.
        #[arg(long, value_name = "@FILE|-")]
        entries: String,
    },
}

/// `rsh exploits`.
#[derive(Debug, Subcommand)]
pub enum ExploitsCmd {
    /// List exploited vulnerabilities.
    Ls(ListArgs),
    /// Show one vulnerability.
    Get {
        /// Vulnerability id (CVE).
        vuln: String,
    },
    /// Our assets running the affected product.
    Exposure {
        /// Vulnerability id (CVE).
        vuln: String,
    },
}
