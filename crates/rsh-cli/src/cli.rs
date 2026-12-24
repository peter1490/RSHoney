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
        owned and readable by its user only), RSH_CA_FILE (extra trusted roots, PEM), RSH_PROXY \
        (HTTP(S) proxy URL), RSH_NO_PROXY (hosts reached directly), RSH_PROXY_CREDENTIALS or \
        RSH_PROXY_CREDENTIALS_FILE (`user:password` for the proxy), RSH_LOG (log filter, on \
        stderr). Keys and passwords are never accepted on the command line.\n\n\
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
    /// HTTP(S) proxy, `http://host:port` without credentials (default: $RSH_PROXY; never used
    /// for a loopback API).
    #[arg(long, global = true, value_name = "URL")]
    pub proxy: Option<String>,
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
    /// Cases: open, update, attach alerts, sessions and artifacts (W1, W3).
    #[command(subcommand)]
    Cases(CasesCmd),
    /// Credential intelligence: attempts and matches with the directory (W2).
    #[command(subcommand)]
    Credentials(CredentialsCmd),
    /// Honeytokens and their trips (W3).
    #[command(subcommand)]
    Honeytokens(HoneytokensCmd),
    /// Product profiles and their fidelity scorecards (W4, W5).
    #[command(subcommand)]
    Profiles(ProfilesCmd),
    /// Campaign templates: list and instantiate (W4).
    #[command(subcommand)]
    Campaigns(CampaignsCmd),
    /// Fidelity misses: replay in the lab and close (W5).
    #[command(subcommand)]
    Misses(MissesCmd),
    /// Captured artifacts: read, download, share (W6).
    #[command(subcommand)]
    Artifacts(ArtifactsCmd),
    /// The novelty queue: requests nobody has seen before (W7).
    #[command(subcommand)]
    Novelty(NoveltyCmd),
    /// Disclosure packages for vendors and CERTs (W7).
    #[command(subcommand)]
    Disclosures(DisclosuresCmd),
    /// SIEM hunt queries (KQL, Lucene) for the indicators of a session, artifact or directory
    /// match.
    Hunt(HuntArgs),
    /// Actor clustering: recorded operations, queued requests and their undo.
    #[command(subcommand)]
    Actors(ActorsCmd),
    /// Notification routes of the detection module (SIEM, chat, e-mail, paging).
    #[command(subcommand)]
    Routes(RoutesCmd),
    /// Maintenance windows: alerts held back while they last.
    #[command(subcommand)]
    Maintenance(MaintenanceCmd),
    /// Reports: request, follow, download the rendered output; schedules.
    #[command(subcommand)]
    Reports(ReportsCmd),
    /// Detection-rule drafts (Sigma, Suricata, YARA): write, test, export.
    #[command(subcommand, name = "rule-drafts")]
    RuleDrafts(RuleDraftsCmd),
    /// Saved searches: keep, share and run a filter.
    #[command(subcommand)]
    Searches(SearchesCmd),
    /// Administration: API keys, grants, integrations, retention, quarantined pipeline
    /// events, roll-up rebuilds.
    #[command(subcommand)]
    Admin(AdminCmd),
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
    #[arg(
        short = 'q',
        long = "filter",
        value_name = "QUERY",
        allow_hyphen_values = true
    )]
    pub filter: Option<String>,
    /// Start of the time range (RFC 3339).
    #[arg(long)]
    pub from: Option<String>,
    /// End of the time range (RFC 3339, exclusive).
    #[arg(long)]
    pub to: Option<String>,
    /// Sort: comma-separated fields, `-` for descending.
    #[arg(long, allow_hyphen_values = true)]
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
    /// The custody record of a session: sealed manifest, seal check, chain position, recorded
    /// artifacts and audit trail (every read is audited by the API).
    Custody {
        /// Session id.
        id: String,
    },
    /// Reference (lab) responses and lab replays of a session (every read is audited by the
    /// API). Prints metadata only; the bytes of one reference response are written only to the
    /// file named with --out.
    Lab {
        /// Session id.
        id: String,
        /// SHA-256 of the reference response to write (from the listing).
        #[arg(long, value_name = "SHA256", requires = "out")]
        reference: Option<String>,
        /// File for the reference bytes (mode 0600). Captured hostile content: never executed
        /// or opened by `rsh`.
        #[arg(long, value_name = "PATH", requires = "reference")]
        out: Option<PathBuf>,
        /// Replace an existing --out file.
        #[arg(long, requires = "out")]
        force: bool,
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
    /// Attach an alert to a case.
    Link {
        /// Alert id.
        id: String,
        /// Case id.
        #[arg(long = "case")]
        case_id: String,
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
        /// Why (required when a change needs a two-person approval request, and for campaigns
        /// that declare no reason).
        #[arg(long)]
        reason: Option<String>,
    },
    /// Print the JSON Schema of fleet definitions.
    Schema,
    /// Print a new identifier for a sensor, world, persona or decoy.
    NewId {
        /// `sensor`, `world`, `persona` or `decoy`.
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

/// `rsh cases`.
#[derive(Debug, Subcommand)]
pub enum CasesCmd {
    /// List cases.
    Ls(ListArgs),
    /// Show one case with its items.
    Get {
        /// Case id.
        id: String,
    },
    /// Open a case.
    Create {
        /// Title.
        #[arg(long)]
        title: String,
        /// Description.
        #[arg(long)]
        description: Option<String>,
        /// Severity.
        #[arg(long)]
        severity: Option<String>,
        /// Assignee (user or team).
        #[arg(long)]
        assignee: Option<String>,
        /// Tag (repeatable).
        #[arg(long = "tag")]
        tags: Vec<String>,
    },
    /// Change a case (only the options given).
    Update {
        /// Case id.
        id: String,
        /// Title.
        #[arg(long)]
        title: Option<String>,
        /// Description.
        #[arg(long)]
        description: Option<String>,
        /// Status.
        #[arg(long)]
        status: Option<String>,
        /// Resolution.
        #[arg(long)]
        resolution: Option<String>,
        /// Severity.
        #[arg(long)]
        severity: Option<String>,
        /// Assignee.
        #[arg(long)]
        assignee: Option<String>,
        /// Tags (repeatable; replace the current ones).
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Entity tag (default: read the case first).
        #[arg(long)]
        if_match: Option<String>,
    },
    /// Attach an alert, session, artifact, token trip or note to a case.
    AddItem {
        /// Case id.
        id: String,
        /// alert, session, artifact, token_trip or note.
        #[arg(long)]
        kind: String,
        /// Identifier of the attached object.
        #[arg(long = "ref")]
        ref_id: Option<String>,
        /// Text (notes).
        #[arg(long)]
        text: Option<String>,
    },
}

/// `rsh credentials`.
#[derive(Debug, Subcommand)]
pub enum CredentialsCmd {
    /// Credential attempts seen by the decoys.
    Attempts(ListArgs),
    /// Attempted user names that match the real directory.
    Matches(ListArgs),
    /// Export attempts or directory matches to a file (audited by the API).
    Export {
        /// `attempts` or `matches`.
        #[arg(long, value_enum)]
        list: CredentialList,
        /// Filter and range.
        #[command(flatten)]
        filter: ListArgs,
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

/// A credential list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum CredentialList {
    /// `listCredentialAttempts`.
    Attempts,
    /// `listDirectoryMatches`.
    Matches,
}

/// `rsh honeytokens`.
#[derive(Debug, Subcommand)]
pub enum HoneytokensCmd {
    /// List honeytokens (never with their values).
    Ls(ListArgs),
    /// Show one honeytoken with its placements.
    Get {
        /// Honeytoken id.
        id: String,
    },
    /// Token trips: uses of a honeytoken, on a decoy or a real system.
    Trips(ListArgs),
}

/// `rsh profiles`.
#[derive(Debug, Subcommand)]
pub enum ProfilesCmd {
    /// List product profiles.
    Ls(ListArgs),
    /// The fidelity scorecard of a profile.
    Scorecard {
        /// Profile name.
        name: String,
        /// Version (default: the API's choice).
        #[arg(long)]
        version: Option<String>,
    },
}

/// `rsh campaigns`.
#[derive(Debug, Subcommand)]
pub enum CampaignsCmd {
    /// List campaign templates.
    Templates(ListArgs),
    /// Instantiate a template: decoys in draft, one per persona.
    Apply {
        /// Template name.
        template: String,
        /// Persona, one per decoy in placement order (repeatable).
        #[arg(long = "persona", required = true)]
        personas: Vec<String>,
        /// Why.
        #[arg(long)]
        reason: String,
        /// Decoy name prefix.
        #[arg(long)]
        name_prefix: Option<String>,
        /// Vuln pack instead of the template's (repeatable).
        #[arg(long = "vuln-pack")]
        vuln_packs: Vec<String>,
        /// Deploy at once (templates that are not internet-facing only).
        #[arg(long)]
        activate: bool,
    },
}

/// `rsh misses`.
#[derive(Debug, Subcommand)]
pub enum MissesCmd {
    /// List fidelity misses.
    Ls(ListArgs),
    /// Replay a miss in the lab against the reference.
    Replay {
        /// Miss id.
        id: String,
        /// Reference system (default: the profile's).
        #[arg(long)]
        reference: Option<String>,
    },
    /// Close a miss.
    Close {
        /// Miss id.
        id: String,
        /// fixed, duplicate, accepted, not_reproducible or wont_fix.
        #[arg(long)]
        resolution: String,
        /// Profile version that fixes it (`name@version`).
        #[arg(long)]
        fixed_in: Option<String>,
        /// The miss this one duplicates.
        #[arg(long)]
        duplicate_of: Option<String>,
        /// Note.
        #[arg(long)]
        note: Option<String>,
        /// Entity tag (default: read the miss first).
        #[arg(long)]
        if_match: Option<String>,
    },
}

/// `rsh artifacts`.
#[derive(Debug, Subcommand)]
pub enum ArtifactsCmd {
    /// List artifacts.
    Ls(ListArgs),
    /// Show one artifact: static and sandbox results, extracted indicators.
    Get {
        /// SHA-256.
        sha256: String,
    },
    /// Download the stored object to a file (mode 0600; audited by the API).
    Download {
        /// SHA-256.
        sha256: String,
        /// Output file.
        #[arg(long, value_name = "PATH")]
        out: PathBuf,
        /// Replace an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Build an encrypted archive of the stored object for safe download (the only way sample
    /// bytes leave the platform; audited by the API with the reason).
    Archive(ArchiveArgs),
    /// The established sharing partners (`--destination` of `share`).
    Destinations,
    /// Share an artifact with an integration (CTI platform, sandbox).
    Share {
        /// SHA-256.
        sha256: String,
        /// Destination (an identifier listed by `rsh artifacts destinations`).
        #[arg(long)]
        destination: String,
        /// Traffic Light Protocol marking.
        #[arg(long)]
        tlp: String,
        /// Why.
        #[arg(long)]
        reason: String,
        /// Case it belongs to.
        #[arg(long = "case")]
        case_id: Option<String>,
        /// Include the sample itself.
        #[arg(long)]
        include_sample: bool,
        /// Entity tag (default: read the artifact first).
        #[arg(long)]
        if_match: Option<String>,
    },
}

/// `rsh novelty`.
#[derive(Debug, Subcommand)]
pub enum NoveltyCmd {
    /// List novelty candidates.
    Ls {
        /// Filter, range and paging.
        #[command(flatten)]
        list: ListArgs,
        /// Include closed candidates.
        #[arg(long)]
        include_closed: bool,
    },
    /// Show one candidate: example preview, verdicts, history.
    Get {
        /// Candidate id.
        id: String,
    },
    /// Write the raw bytes of a candidate's best example to a file (mode 0600). Captured
    /// hostile content: never executed or opened by `rsh`.
    Example {
        /// Candidate id.
        id: String,
        /// Output file.
        #[arg(long, value_name = "PATH")]
        out: PathBuf,
        /// Replace an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Triage a candidate.
    Triage {
        /// Candidate id.
        id: String,
        /// triaging, known_variant, broken_scanner, confirmed_new or dismissed.
        #[arg(long)]
        label: String,
        /// What it is a variant of.
        #[arg(long)]
        of: Option<String>,
        /// The scanner or tool, for broken_scanner.
        #[arg(long)]
        tool: Option<String>,
        /// Note.
        #[arg(long)]
        note: Option<String>,
        /// Entity tag (default: read the candidate first).
        #[arg(long)]
        if_match: Option<String>,
    },
}

/// `rsh disclosures`.
#[derive(Debug, Subcommand)]
pub enum DisclosuresCmd {
    /// List disclosure packages.
    Ls(ListArgs),
    /// Show one package.
    Get {
        /// Disclosure id.
        id: String,
    },
    /// Build a disclosure package (`NewDisclosure` JSON).
    Create {
        /// The package: `@FILE` or `-`.
        #[arg(long, value_name = "@FILE|-")]
        body: String,
    },
}

/// Which text of a hunt to print alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum HuntText {
    /// Kibana Query Language.
    Kql,
    /// Lucene query syntax.
    Lucene,
    /// The bare values, `kind,value` lines.
    Values,
}

/// `rsh hunt`: exactly one subject.
#[derive(Debug, Args)]
#[command(group(
    clap::ArgGroup::new("subject")
        .required(true)
        .args(["session", "artifact", "directory_match"])
))]
pub struct HuntArgs {
    /// Session whose indicators to hunt for.
    #[arg(long)]
    pub session: Option<String>,
    /// Artifact (SHA-256) whose indicators to hunt for.
    #[arg(long, value_name = "SHA256")]
    pub artifact: Option<String>,
    /// Directory match (row identifier of `rsh credentials matches`).
    #[arg(long, value_name = "ID")]
    pub directory_match: Option<String>,
    /// Window start (RFC 3339; default: 30 days before the subject was first seen).
    #[arg(long)]
    pub from: Option<String>,
    /// Window end (RFC 3339, exclusive; default: now).
    #[arg(long)]
    pub to: Option<String>,
    /// Print only this text, unclipped (for pipes): kql, lucene or values.
    #[arg(long, value_enum)]
    pub print: Option<HuntText>,
}

/// `rsh actors`.
#[derive(Debug, Subcommand)]
pub enum ActorsCmd {
    /// List actors (clusters of attacker sources).
    Ls {
        /// Filter, range and paging.
        #[command(flatten)]
        list: ListArgs,
        /// Also list merged and retired actors.
        #[arg(long)]
        include_retired: bool,
    },
    /// One actor: its sources and its recent sessions.
    Get {
        /// Actor id.
        id: String,
    },
    /// Operations recorded on an actor (merge, split, pins, undo), with their ids.
    Operations {
        /// Actor id.
        actor: String,
        /// Filter, range and paging.
        #[command(flatten)]
        list: ListArgs,
    },
    /// A request queued for the clustering engine (merge, split, pins, undo) and its outcome,
    /// with the engine's own `engine_operation`.
    Operation {
        /// Request id (`aop_…`, from the queued answer or its `Location`).
        id: String,
    },
    /// Merge other actors into this one (it keeps its identifier).
    Merge {
        /// The surviving actor.
        actor: String,
        /// An actor to merge into it (repeatable).
        #[arg(long = "with", value_name = "ACTOR", required = true)]
        with: Vec<String>,
        /// Why.
        #[arg(long)]
        reason: String,
        /// Entity tag (default: read the actor first).
        #[arg(long)]
        if_match: Option<String>,
    },
    /// Move sources out of an actor into a new one, and keep them apart.
    #[command(after_help = SOURCES)]
    Split {
        /// Actor id.
        actor: String,
        /// Source of this actor to split out (repeatable). See below.
        #[arg(long = "source", value_name = "SOURCE", required = true)]
        sources: Vec<String>,
        /// Why.
        #[arg(long)]
        reason: String,
        /// Name of the new actor.
        #[arg(long)]
        name: Option<String>,
        /// Entity tag (default: read the actor first).
        #[arg(long)]
        if_match: Option<String>,
    },
    /// Pin two sources together (the second joins this actor) or apart.
    #[command(after_help = SOURCES)]
    Pin {
        /// Actor id.
        actor: String,
        /// A source of this actor. See below.
        #[arg(long, value_name = "SOURCE")]
        a: String,
        /// The other source. See below.
        #[arg(long, value_name = "SOURCE")]
        b: String,
        /// `together` or `apart`.
        #[arg(long, value_enum)]
        mode: PinMode,
        /// Why.
        #[arg(long)]
        reason: String,
        /// Entity tag (default: read the actor first).
        #[arg(long)]
        if_match: Option<String>,
    },
    /// Name or annotate an actor.
    Annotate {
        /// Actor id.
        actor: String,
        /// New name.
        #[arg(long, required_unless_present = "note")]
        name: Option<String>,
        /// Note to add.
        #[arg(long)]
        note: Option<String>,
        /// Why.
        #[arg(long)]
        reason: String,
        /// Entity tag (default: read the actor first).
        #[arg(long)]
        if_match: Option<String>,
    },
    /// Undo an operation. Name the operation or queued request id (`aop_…`), never the engine's
    /// `engine_operation`: the workers resolve the request to it.
    Undo {
        /// Operation or request id (`aop_…`).
        op: String,
        /// Why.
        #[arg(long)]
        reason: String,
    },
}

/// What `actors split` and `actors pin` take as a source (the engine's own naming).
const SOURCES: &str = "\
A SOURCE is what the clustering engine groups by, which is set by the workers (`source_unit`):
  session (the default): a session id, `ses_…` or `session:ses_…`
  address:               an address, `203.0.113.5` or `source:203.0.113.5`
`rsh actors get ACTOR` lists the recent sessions and the addresses of an actor, and
`rsh sessions search -q actor:ACTOR` every session. The request is queued: whether the engine
applied it or refused it is shown by `rsh actors operation aop_…`.";

/// A JSON specification read from a file or stdin, with the entity tag of the revision.
#[derive(Debug, Clone, Args)]
pub struct ReplaceArgs {
    /// Identifier.
    pub id: String,
    /// The whole specification as JSON: `@FILE` or `-`.
    #[arg(long, value_name = "@FILE|-")]
    pub spec: String,
    /// Entity tag (default: read the object first).
    #[arg(long)]
    pub if_match: Option<String>,
}

/// One object to delete.
#[derive(Debug, Clone, Args)]
pub struct DeleteArgs {
    /// Identifier.
    pub id: String,
    /// Entity tag (default: read the object first).
    #[arg(long)]
    pub if_match: Option<String>,
}

/// `rsh routes`.
#[derive(Debug, Subcommand)]
pub enum RoutesCmd {
    /// List notification routes, with their rate limits and digests.
    Ls(ListArgs),
    /// Show one route.
    Get {
        /// Route id.
        id: String,
    },
    /// Create a route (`NotificationRoute` JSON, `rate_limit` and `digest` included).
    Create {
        /// The route: `@FILE` or `-`.
        #[arg(long, value_name = "@FILE|-")]
        spec: String,
    },
    /// Replace a route with a whole specification.
    Replace(ReplaceArgs),
    /// Delete a route.
    Delete(DeleteArgs),
    /// Set or clear the rate limit of a route (the rest of the route is kept).
    RateLimit(RateLimitArgs),
    /// Set or clear the digest of a route (the rest of the route is kept).
    Digest(DigestArgs),
}

/// `rsh routes rate-limit`.
#[derive(Debug, Clone, Args)]
pub struct RateLimitArgs {
    /// Route id.
    pub id: String,
    /// Notifications allowed per window (at least 1).
    #[arg(long, required_unless_present = "clear", conflicts_with = "clear")]
    pub max: Option<u32>,
    /// Window length (`10m`, `1h`; at least `1s`).
    #[arg(long, required_unless_present = "clear", conflicts_with = "clear")]
    pub per: Option<String>,
    /// Beyond the limit: `digest` (default) or `drop`.
    #[arg(long, conflicts_with = "clear")]
    pub overflow: Option<String>,
    /// Alerts at or above this severity are never rate limited.
    #[arg(long, conflicts_with = "clear")]
    pub exempt_min_severity: Option<String>,
    /// Remove the rate limit.
    #[arg(long)]
    pub clear: bool,
    /// Entity tag (default: read the route first).
    #[arg(long)]
    pub if_match: Option<String>,
}

/// `rsh routes digest`.
#[derive(Debug, Clone, Args)]
pub struct DigestArgs {
    /// Route id.
    pub id: String,
    /// Release held notifications this long after the first one was held (at least `1m`).
    #[arg(long, required_unless_present = "clear", conflicts_with = "clear")]
    pub every: Option<String>,
    /// Alerts at or above this severity are delivered at once.
    #[arg(long, conflicts_with = "clear")]
    pub immediate_min_severity: Option<String>,
    /// Alerts listed per digest (1 to 1000).
    #[arg(long, conflicts_with = "clear")]
    pub max_items: Option<u32>,
    /// Remove the digest.
    #[arg(long)]
    pub clear: bool,
    /// Entity tag (default: read the route first).
    #[arg(long)]
    pub if_match: Option<String>,
}

/// `rsh maintenance`.
// Boxing `Create` would change this public enum's variant type; it is parsed once per run.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
pub enum MaintenanceCmd {
    /// List maintenance windows.
    Ls(ListArgs),
    /// Show one window.
    Get {
        /// Window id.
        id: String,
    },
    /// Create a window, from options or a whole specification (`--spec`).
    Create(MaintenanceArgs),
    /// Replace a window with a whole specification.
    Replace(ReplaceArgs),
    /// Delete a window.
    Delete(DeleteArgs),
}

/// `rsh maintenance create`.
#[derive(Debug, Clone, Args)]
pub struct MaintenanceArgs {
    /// The whole window as JSON (`MaintenanceWindow`): `@FILE` or `-`, instead of the options.
    #[arg(long, value_name = "@FILE|-", conflicts_with_all = [
        "reason", "start", "end", "decoys", "sensors", "sensor_groups", "max_severity",
        "repeat_every", "until", "at",
    ])]
    pub spec: Option<String>,
    /// Why (1–1000 characters).
    #[arg(long, required_unless_present = "spec")]
    pub reason: Option<String>,
    /// Start (RFC 3339). With a calendar: start of the period in which occurrences may start.
    #[arg(long, required_unless_present = "spec")]
    pub start: Option<String>,
    /// End (RFC 3339, at most 7 days after the start; with a calendar, at most 366 days).
    #[arg(long, required_unless_present = "spec")]
    pub end: Option<String>,
    /// Decoy (repeatable).
    #[arg(long = "decoy")]
    pub decoys: Vec<String>,
    /// Sensor (repeatable).
    #[arg(long = "sensor")]
    pub sensors: Vec<String>,
    /// Sensor group (repeatable).
    #[arg(long = "sensor-group")]
    pub sensor_groups: Vec<String>,
    /// Most severe firing held back (default: every severity).
    #[arg(long)]
    pub max_severity: Option<String>,
    /// Repeat interval (`7d`); requires --until.
    #[arg(long, requires = "until")]
    pub repeat_every: Option<String>,
    /// Last repetition starts before this (RFC 3339).
    #[arg(long)]
    pub until: Option<String>,
    /// Calendar recurrence: local start time of each occurrence (`HH:MM` or `HH:MM:SS`).
    #[arg(long, requires = "duration", conflicts_with_all = ["repeat_every", "until"])]
    pub at: Option<String>,
    /// Calendar recurrence: length of each occurrence (`3h`; 1m to 7d).
    #[arg(long, requires = "at")]
    pub duration: Option<String>,
    /// Calendar recurrence: day of the week (repeatable; `sunday`…).
    #[arg(long = "weekday", requires = "at")]
    pub weekdays: Vec<String>,
    /// Calendar recurrence: which occurrence of the weekday in the month (repeatable; 1 to 5,
    /// or -1 to -5 from the end).
    #[arg(long = "nth", requires = "at", allow_negative_numbers = true)]
    pub nth: Vec<i8>,
    /// Calendar recurrence: day of the month (repeatable; 1 to 31, or -1 to -31 from the end).
    #[arg(long = "day", requires = "at", allow_negative_numbers = true)]
    pub days: Vec<i8>,
    /// Calendar recurrence: month (repeatable; 1 to 12).
    #[arg(long = "month", requires = "at")]
    pub months: Vec<u8>,
    /// Calendar recurrence: fixed offset of local time from UTC (`+02:00`).
    #[arg(long, requires = "at", allow_hyphen_values = true)]
    pub utc_offset: Option<String>,
}

/// Output format of a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ReportFormat {
    /// A page (`text/html`).
    Html,
    /// Markdown.
    Markdown,
    /// Structured data.
    Json,
    /// A PDF file.
    Pdf,
}

impl ReportFormat {
    /// The contract's value.
    pub fn as_str(self) -> &'static str {
        match self {
            ReportFormat::Html => "html",
            ReportFormat::Markdown => "markdown",
            ReportFormat::Json => "json",
            ReportFormat::Pdf => "pdf",
        }
    }
}

/// `rsh reports`.
#[derive(Debug, Subcommand)]
pub enum ReportsCmd {
    /// List reports and the state of their rendering.
    Ls(ListArgs),
    /// Show one report and its rendering job (output digest, media type, size).
    Get {
        /// Report id.
        id: String,
    },
    /// Request a report on demand (rendered asynchronously; follow it with `get`).
    Create {
        /// weekly_soc_digest, monthly_management, vulnerability or actor.
        #[arg(long)]
        kind: String,
        /// Output format (default: html).
        #[arg(long, value_enum)]
        format: Option<ReportFormat>,
        /// Subject: the vulnerability or actor identifier (those kinds only).
        #[arg(long)]
        subject: Option<String>,
        /// Title (default per kind).
        #[arg(long)]
        title: Option<String>,
        /// Start of the period (RFC 3339; default by kind).
        #[arg(long)]
        from: Option<String>,
        /// End of the period (RFC 3339; default now).
        #[arg(long)]
        to: Option<String>,
        /// Keep decoy addresses, sensor identities and internal host names (needs
        /// `deception.manage`).
        #[arg(long)]
        include_internals: bool,
    },
    /// Download the rendered output of a report (by its SHA-256, through `downloadObject`) to
    /// the file named here, never to a name the server suggests.
    Download {
        /// Report id.
        id: String,
        /// Output file (mode 0600).
        #[arg(long, value_name = "PATH")]
        out: PathBuf,
        /// Replace an existing file.
        #[arg(long)]
        force: bool,
    },
    /// List report schedules.
    Schedules(ListArgs),
    /// Replace a schedule with a whole specification (`NewReportSchedule` JSON).
    ScheduleReplace(ReplaceArgs),
    /// Pause a schedule (`enabled: false`).
    SchedulePause(DeleteArgs),
    /// Resume a paused schedule.
    ScheduleResume(DeleteArgs),
    /// Delete a schedule (the reports it produced stay).
    ScheduleDelete(DeleteArgs),
    /// Schedule a report for principals of the organisation.
    Schedule {
        /// Name (1–200 characters).
        #[arg(long)]
        name: String,
        /// weekly_soc_digest, monthly_management, vulnerability or actor.
        #[arg(long)]
        kind: String,
        /// daily, weekly or monthly.
        #[arg(long)]
        cadence: String,
        /// Hour of the run, UTC (0–23).
        #[arg(long)]
        hour: u8,
        /// Output format (default: html).
        #[arg(long, value_enum)]
        format: Option<ReportFormat>,
        /// Day of a weekly schedule (`monday`…).
        #[arg(long)]
        weekday: Option<String>,
        /// Day (1–28) of a monthly schedule.
        #[arg(long)]
        day_of_month: Option<u8>,
        /// Recipient, `user:<subject>` or `group:<name>` (repeatable).
        #[arg(long = "recipient")]
        recipients: Vec<String>,
        /// Subject of per-vulnerability and per-actor schedules.
        #[arg(long)]
        subject: Option<String>,
        /// Keep internals in every run (needs `deception.manage`).
        #[arg(long)]
        include_internals: bool,
        /// Create it disabled.
        #[arg(long)]
        disabled: bool,
    },
}

/// Where a secret that is shown once goes.
#[derive(Debug, Clone, Args)]
pub struct SecretOutput {
    /// Write the token to this new file (mode 0600), ready for `--api-key-file`.
    #[arg(long, value_name = "PATH", conflicts_with = "reveal")]
    pub out: Option<PathBuf>,
    /// Replace an existing --out file.
    #[arg(long, requires = "out")]
    pub force: bool,
    /// Print the whole answer, token included, on stdout.
    #[arg(long)]
    pub reveal: bool,
}

/// `rsh admin api-keys`.
#[derive(Debug, Subcommand)]
pub enum ApiKeysCmd {
    /// List API keys (never their secrets).
    Ls(ListArgs),
    /// Show one key.
    Get {
        /// Key id.
        id: String,
    },
    /// Create a key. Its token is shown only now: name --out PATH or --reveal.
    Create {
        /// Name.
        #[arg(long)]
        name: String,
        /// Role (repeatable): viewer, analyst, intel, detection, deception, admin, auditor.
        #[arg(long = "role", required = true)]
        roles: Vec<String>,
        /// What it is for.
        #[arg(long)]
        description: Option<String>,
        /// Expiry (RFC 3339; default and longest from the API's configuration).
        #[arg(long)]
        expires_at: Option<String>,
        /// Where the token goes.
        #[command(flatten)]
        secret: SecretOutput,
    },
    /// Revoke a key.
    Revoke(DeleteArgs),
}

/// `rsh admin grants`.
#[derive(Debug, Subcommand)]
pub enum GrantsCmd {
    /// List named grants.
    Ls(ListArgs),
    /// Show one grant.
    Get {
        /// Grant id.
        id: String,
    },
    /// Grant a person a permission that the role matrix gives only with a named grant.
    Create {
        /// The person (`user:<subject>`).
        #[arg(long)]
        principal: String,
        /// Permission (for example `credentials.cleartext`).
        #[arg(long)]
        permission: String,
        /// Why.
        #[arg(long)]
        reason: String,
        /// Expiry (RFC 3339).
        #[arg(long)]
        expires_at: Option<String>,
    },
    /// Revoke a grant.
    Revoke(DeleteArgs),
}

/// A specification with secrets read from files.
#[derive(Debug, Clone, Args)]
pub struct IntegrationSpecArgs {
    /// The integration (`IntegrationSpec` JSON): `@FILE` or `-`.
    #[arg(long, value_name = "@FILE|-")]
    pub spec: String,
    /// A secret member, its value from a file readable by you only or from stdin:
    /// `NAME=@FILE` or `NAME=-` (repeatable; one trailing line end is removed). Secrets are
    /// never accepted as arguments.
    #[arg(long = "secret", value_name = "NAME=@FILE|-")]
    pub secrets: Vec<String>,
}

/// `rsh admin integrations`.
#[derive(Debug, Subcommand)]
pub enum IntegrationsCmd {
    /// List integrations (secrets are never returned).
    Ls(ListArgs),
    /// Show one integration.
    Get {
        /// Integration id.
        id: String,
    },
    /// Add an integration.
    Create(IntegrationSpecArgs),
    /// Replace an integration. A secret left out is kept.
    Replace {
        /// Integration id.
        id: String,
        /// The specification and secrets.
        #[command(flatten)]
        spec: IntegrationSpecArgs,
        /// Remove a stored secret (repeatable).
        #[arg(long = "remove-secret", value_name = "NAME")]
        remove_secrets: Vec<String>,
        /// Entity tag (default: read the integration first).
        #[arg(long)]
        if_match: Option<String>,
    },
    /// Delete an integration.
    Delete(DeleteArgs),
}

/// Periods a retention preview can count, in days.
#[derive(Debug, Clone, Default, Args)]
pub struct RetentionPeriods {
    /// Events kept in all.
    #[arg(long)]
    pub events_total_days: Option<u32>,
    /// Raw captures.
    #[arg(long)]
    pub captures_days: Option<u32>,
    /// Captured credentials.
    #[arg(long)]
    pub credentials_days: Option<u32>,
    /// Events from internal sources.
    #[arg(long)]
    pub internal_events_days: Option<u32>,
    /// Evidence of cases under legal hold.
    #[arg(long)]
    pub case_legal_days: Option<u32>,
}

/// `rsh admin retention set`.
#[derive(Debug, Clone, Args)]
pub struct RetentionSet {
    /// The whole settings (`RetentionSettings` JSON): `@FILE` or `-`, instead of the options.
    #[arg(long, value_name = "@FILE|-", conflicts_with_all = [
        "events_hot_days", "events_total_days", "captures_days", "credentials_days",
        "internal_events_days", "case_legal_days", "aggregates_days", "audit_min_days",
        "source_rollup_days", "staging_days", "downsample_lag_hours",
    ])]
    pub spec: Option<String>,
    /// Events kept hot.
    #[arg(long)]
    pub events_hot_days: Option<u32>,
    /// Events kept in all.
    #[arg(long)]
    pub events_total_days: Option<u32>,
    /// Raw captures.
    #[arg(long)]
    pub captures_days: Option<u32>,
    /// Captured credentials.
    #[arg(long)]
    pub credentials_days: Option<u32>,
    /// Events from internal sources.
    #[arg(long)]
    pub internal_events_days: Option<u32>,
    /// Evidence of cases under legal hold.
    #[arg(long)]
    pub case_legal_days: Option<u32>,
    /// Daily and hourly aggregates.
    #[arg(long)]
    pub aggregates_days: Option<u32>,
    /// Audit log (never less than the API's floor).
    #[arg(long)]
    pub audit_min_days: Option<u32>,
    /// Per-source roll-ups.
    #[arg(long)]
    pub source_rollup_days: Option<u32>,
    /// Staging data.
    #[arg(long)]
    pub staging_days: Option<u32>,
    /// Hours before events are downsampled.
    #[arg(long)]
    pub downsample_lag_hours: Option<u32>,
    /// Entity tag (default: the one of the settings read now).
    #[arg(long)]
    pub if_match: Option<String>,
}

/// `rsh admin retention`.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
pub enum RetentionCmd {
    /// The settings in force, with their floors and the last expiry pass.
    Show,
    /// Count what settings would delete now; nothing is changed. Periods left out are those in
    /// force.
    Preview(RetentionPeriods),
    /// Change settings (only the options given change). Shows what would be deleted before
    /// asking.
    Set(RetentionSet),
}

/// `rsh rule-drafts`.
#[derive(Debug, Subcommand)]
pub enum RuleDraftsCmd {
    /// List drafts.
    Ls(ListArgs),
    /// Show one draft.
    Get {
        /// Draft id.
        id: String,
        /// Print only the rendered rule.
        #[arg(long)]
        rendered: bool,
    },
    /// Draft a rule, from a whole specification or from a session or cluster.
    Create(RuleDraftSpec),
    /// Replace a draft with a whole specification (it must be tested again).
    Replace(ReplaceArgs),
    /// Delete a draft.
    Delete(DeleteArgs),
    /// Test a draft against stored traffic (answers with a job).
    Test(DeleteArgs),
    /// Export a tested draft to the rule repository (answers with a job).
    Export(DeleteArgs),
    /// Show a test or export job.
    Job {
        /// Job id (`djb_…`).
        id: String,
    },
}

/// `rsh rule-drafts create`.
#[derive(Debug, Clone, Args)]
pub struct RuleDraftSpec {
    /// The whole draft (`DraftSpec` JSON): `@FILE` or `-`, instead of the options. Conditions
    /// of your own are given this way.
    #[arg(long, value_name = "@FILE|-", conflicts_with_all = [
        "format", "name", "description", "severity", "session", "cluster", "attack",
    ])]
    pub spec: Option<String>,
    /// sigma, suricata or yara.
    #[arg(long, required_unless_present = "spec")]
    pub format: Option<String>,
    /// Name.
    #[arg(long, required_unless_present = "spec")]
    pub name: Option<String>,
    /// Description.
    #[arg(long)]
    pub description: Option<String>,
    /// informational, low, medium, high or critical.
    #[arg(long)]
    pub severity: Option<String>,
    /// Session the conditions are derived from and the test counts as true positive (needed
    /// without --spec: the options cannot state conditions).
    #[arg(long, required_unless_present = "spec")]
    pub session: Option<String>,
    /// Sessions of the payload cluster (repeatable).
    #[arg(long = "cluster", value_name = "SESSION")]
    pub cluster: Vec<String>,
    /// ATT&CK technique (repeatable).
    #[arg(long = "attack")]
    pub attack: Vec<String>,
}

/// `rsh searches`.
#[derive(Debug, Subcommand)]
pub enum SearchesCmd {
    /// List saved searches.
    Ls(ListArgs),
    /// Show one saved search.
    Get {
        /// Saved search id.
        id: String,
    },
    /// Save a filter of a list.
    Save {
        /// Name.
        #[arg(long)]
        name: String,
        /// The list it filters (`searchSessions`, `listAlerts`…).
        #[arg(long, value_name = "OPERATION", default_value = "searchSessions")]
        operation: String,
        /// Filter expression.
        #[arg(
            short = 'q',
            long = "filter",
            value_name = "QUERY",
            allow_hyphen_values = true
        )]
        filter: String,
        /// Sort.
        #[arg(long, allow_hyphen_values = true)]
        sort: Option<String>,
        /// Let others see it.
        #[arg(long)]
        shared: bool,
    },
    /// Change a saved search (only the options given).
    Update {
        /// Saved search id.
        id: String,
        /// Name.
        #[arg(long)]
        name: Option<String>,
        /// Filter expression.
        #[arg(
            short = 'q',
            long = "filter",
            value_name = "QUERY",
            allow_hyphen_values = true
        )]
        filter: Option<String>,
        /// Sort.
        #[arg(long, allow_hyphen_values = true)]
        sort: Option<String>,
        /// `true` or `false`.
        #[arg(long)]
        shared: Option<bool>,
        /// Entity tag (default: read it first).
        #[arg(long)]
        if_match: Option<String>,
    },
    /// Delete a saved search.
    Delete(DeleteArgs),
    /// Run a saved search (the list it names, with its filter and sort).
    Run {
        /// Saved search id.
        id: String,
        /// Start of the time range (RFC 3339).
        #[arg(long)]
        from: Option<String>,
        /// End of the time range (RFC 3339, exclusive).
        #[arg(long)]
        to: Option<String>,
        /// Page size (1-500).
        #[arg(long)]
        limit: Option<u32>,
        /// Follow `next_cursor` and return every row.
        #[arg(long)]
        all: bool,
        /// With --all: stop after this many rows.
        #[arg(long, value_name = "N", default_value_t = 100_000)]
        max_items: usize,
    },
}

/// `rsh artifacts archive`.
#[derive(Debug, Clone, Args)]
pub struct ArchiveArgs {
    /// SHA-256 of the artifact.
    pub sha256: String,
    /// Why (recorded with the archive).
    #[arg(long)]
    pub reason: String,
    /// Encryption: aes256 or zip_crypto (default: the API's).
    #[arg(long)]
    pub encryption: Option<String>,
    /// Read the password from this file (readable by you only; one trailing line end is
    /// removed). Without a password option the conventional one of the platform is used.
    #[arg(long, value_name = "PATH", conflicts_with = "ask_password")]
    pub password_file: Option<PathBuf>,
    /// Ask for the password on the terminal (not shown).
    #[arg(long)]
    pub ask_password: bool,
    /// Case it belongs to.
    #[arg(long = "case")]
    pub case_id: Option<String>,
    /// Also download the archive to this file (mode 0600).
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,
    /// Replace an existing --out file.
    #[arg(long, requires = "out")]
    pub force: bool,
}

/// Where a pinned pair of sources goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum PinMode {
    /// The second source joins the actor and stays with the first.
    Together,
    /// The two sources are kept in different actors.
    Apart,
}

impl PinMode {
    /// The contract's value.
    pub fn as_str(self) -> &'static str {
        match self {
            PinMode::Together => "together",
            PinMode::Apart => "apart",
        }
    }
}

/// `rsh admin`.
#[derive(Debug, Subcommand)]
pub enum AdminCmd {
    /// API keys of automation: list, create (the token is shown once) and revoke. Only a
    /// person can create one.
    #[command(subcommand, name = "api-keys")]
    ApiKeys(ApiKeysCmd),
    /// Named grants of a permission to a person, with a reason and an expiry.
    #[command(subcommand)]
    Grants(GrantsCmd),
    /// Integrations: SIEM, SOAR, EDR, firewall, CTI, chat, e-mail, ticketing, webhook.
    #[command(subcommand)]
    Integrations(IntegrationsCmd),
    /// Retention periods: show, count what a change would delete, set.
    #[command(subcommand)]
    Retention(RetentionCmd),
    /// Events the pipeline quarantined: counts per reason code and the newest events (the
    /// payloads themselves are never served).
    Quarantines {
        /// Only this reason code.
        #[arg(long)]
        code: Option<String>,
        /// Most events (1–500, default 100).
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Rebuild the events store's roll-ups over whole UTC days (at most 31).
    RebuildRollups {
        /// First day (RFC 3339; whole UTC days are rebuilt).
        #[arg(long)]
        from: String,
        /// Last day, exclusive (RFC 3339).
        #[arg(long)]
        to: String,
        /// Why (3–1000 characters).
        #[arg(long)]
        reason: String,
    },
}
