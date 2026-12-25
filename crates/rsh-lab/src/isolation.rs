//! The reference that requests written by attackers are sent to.
//!
//! It is started for one run, from the lab's compose definition, and removed after it. It has
//! **no network at all**: a container with `--network none` holds the network namespace, the
//! reference and the relay share it, and Docker refuses to attach any network to such a
//! container afterwards. The namespace has the loopback interface and nothing else, so whatever
//! happens to the reference while the run lasts, the bytes have nowhere to go. They enter
//! through `docker exec -i` in the relay, which connects to the reference's address inside the
//! namespace, never to a name.
//!
//! [`Route::check`] looks at the three containers again before every request and requires what
//! was verified at the start: a second line behind the structure, not the thing that holds.

use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use rsh_base::Env;
use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, ReadBuf};

use crate::error::LabError;
use crate::target::TargetDef;
use crate::util::sha256_hex;

/// Image of the namespace holder and of the relay (socat on Alpine), pinned.
pub const RELAY_IMAGE: &str =
    "alpine/socat:1.8.1.3@sha256:2443f596b9f49110a2c7de7d55cf64f5398caa1943b9552ff11469afab3137ed";

/// Label carrying the checkout that started a lab container, so that `lab/down.sh` removes only
/// its own.
pub const CHECKOUT_LABEL: &str = "rshlab.checkout";

/// Longest a reference may take to become healthy.
const READY: Duration = Duration::from_secs(900);
/// Largest memory limit a definition may ask for.
const MAX_MEMORY: u64 = 4 << 30;

fn refused(why: impl Into<String>) -> LabError {
    LabError::Invalid(format!(
        "refusing to send attacker requests: {}",
        why.into()
    ))
}

/// A container that did not come up or could not be looked at: the run failed, which may
/// pass. A refusal of the definition is not this.
fn failed_run(why: impl Into<String>) -> LabError {
    LabError::Docker(format!(
        "refusing to send attacker requests: {}",
        why.into()
    ))
}

/// A two-way byte stream.
pub trait RigStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> RigStream for T {}

/// The result of opening a connection: the stream and the address it is bound to.
pub type Connecting<'a> =
    Pin<Box<dyn Future<Output = io::Result<(Box<dyn RigStream>, SocketAddr)>> + Send + 'a>>;

/// Removes containers when dropped, and also if this process dies first.
pub trait Reaper: Send + Sync {}

/// The Docker operations a run needs. [`DockerCli`] is the real one; tests stand in with the
/// answers Docker would give.
pub trait Docker: Send + Sync {
    /// Fails unless the daemon asked is the one of this machine.
    fn is_local(&self) -> Result<(), LabError>;
    /// `docker compose config` of a definition file, as JSON.
    fn definition(&self, compose: &Path) -> Result<Value, LabError>;
    /// `docker image inspect`; an error when the image is not on this machine.
    fn image(&self, image: &str) -> Result<Value, LabError>;
    /// Starts a container (`docker run -d` with these arguments) and returns its identifier.
    fn run(&self, args: &[String]) -> Result<String, LabError>;
    /// Runs a command in a container; true when it exits with status 0.
    fn exec(&self, container: &str, argv: &[String]) -> Result<bool, LabError>;
    /// `docker inspect` of a container.
    fn container(&self, name: &str) -> Result<Value, LabError>;
    /// Names of the running containers that match every `docker ps --filter`.
    fn containers(&self, filters: &[String]) -> Result<Vec<String>, LabError>;
    /// Watches over the named containers: they are removed when the result is dropped, or
    /// when this process ends without dropping it.
    fn reaper(&self, names: &[String]) -> Result<Box<dyn Reaper>, LabError>;
    /// A connection made inside `relay`, from `from` to `to`.
    fn connect<'a>(&'a self, relay: &'a str, from: Ipv4Addr, to: SocketAddrV4) -> Connecting<'a>;
}

/// What a run will start, taken from the lab definition of a reference. Only
/// [`Plan::from_lab`] makes one, after refusing anything a reference that receives attacker
/// requests may not have.
#[derive(Clone, Debug)]
pub struct Plan {
    /// The compose file the definition was read from.
    compose: PathBuf,
    compose_sha256: String,
    /// The compose service started as the reference.
    service: String,
    image: String,
    image_id: String,
    env: BTreeMap<String, String>,
    /// Read-only files of the lab: source on this machine, target in the container.
    mounts: Vec<(String, String)>,
    hostname: Option<String>,
    domainname: Option<String>,
    /// Names the reference is known by: they resolve to itself.
    names: Vec<String>,
    memory: u64,
    init: bool,
    entrypoint: Vec<String>,
    command: Vec<String>,
    healthcheck: Option<Vec<String>>,
    /// Target service → port inside the reference.
    ports: BTreeMap<String, u16>,
    server: Ipv4Addr,
    client: Ipv4Addr,
}

/// Compose keys a reference definition may use. Anything else is refused: a new key means new
/// behaviour this code has not judged.
const ALLOWED_KEYS: [&str; 15] = [
    "image",
    "command",
    "entrypoint",
    "environment",
    "volumes",
    "networks",
    "mem_limit",
    "healthcheck",
    "hostname",
    "domainname",
    "init",
    "cap_drop",
    "restart",
    "build",
    // Read past: the run sets its own.
    "ulimits",
];

fn host_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

/// Compose writes a literal `$` as `$$` in its resolved configuration.
fn unescape(s: &str) -> String {
    s.replace("$$", "$")
}

fn strings(v: &Value, what: &str) -> Result<Vec<String>, LabError> {
    match v {
        Value::Null => Ok(Vec::new()),
        Value::Array(a) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .map(unescape)
                    .ok_or_else(|| refused(format!("{what} holds something that is not text")))
            })
            .collect(),
        _ => Err(refused(format!("{what} is not a list"))),
    }
}

/// The compose file of a target: `lab/refs/<ref>/compose.yaml`, beside the variant directory
/// that holds `target.yaml`.
fn compose_of(target_path: &Path) -> Result<PathBuf, LabError> {
    let path = std::fs::canonicalize(target_path).map_err(|e| LabError::io(target_path, e))?;
    let variant = if path.is_dir() {
        Some(path.as_path())
    } else {
        path.parent()
    };
    variant
        .and_then(Path::parent)
        .map(|r| r.join("compose.yaml"))
        .filter(|c| c.is_file())
        .ok_or_else(|| {
            refused(format!(
                "{} has no compose.yaml beside its variant: only a reference of the lab can be \
                 started for a run",
                target_path.display()
            ))
        })
}

/// A read-only file or directory under `lab/refs` or `lab/out`, never a socket.
fn lab_source(lab: &Path, source: &str) -> Result<String, LabError> {
    let path = std::fs::canonicalize(source).map_err(|_| {
        refused(format!(
            "{source} does not exist (run the reference's prepare.sh first)"
        ))
    })?;
    let inside = ["refs", "out"]
        .iter()
        .any(|d| path.starts_with(lab.join(d)) && path != lab.join(d));
    let kind = std::fs::metadata(&path).map(|m| m.is_file() || m.is_dir());
    let text = path.to_str().unwrap_or("");
    // A comma would read as another option of `--mount`.
    if !inside || !matches!(kind, Ok(true)) || text.is_empty() || text.contains([',', '\n']) {
        return Err(refused(format!(
            "{source} is not a file of the lab (under {} or {})",
            lab.join("refs").display(),
            lab.join("out").display()
        )));
    }
    Ok(text.to_owned())
}

impl Plan {
    /// Reads how to start the reference of `target` (loaded from `target_path`) for the
    /// services named, from the compose file of its directory.
    pub fn from_lab(
        docker: &dyn Docker,
        target_path: &Path,
        target: &TargetDef,
        services: &std::collections::BTreeSet<String>,
    ) -> Result<Self, LabError> {
        docker.is_local()?;
        let compose = compose_of(target_path)?;
        let lab = compose
            .ancestors()
            .nth(3)
            .ok_or_else(|| refused("the compose file is not under lab/refs/<ref>/"))?
            .to_owned();
        let deployment = target
            .product
            .as_ref()
            .and_then(|p| p.get("deployment"))
            .ok_or_else(|| refused("the target says nothing about its deployment"))?;
        let text = |key: &str| deployment.get(key).and_then(Value::as_str);
        let service = text("service")
            .ok_or_else(|| refused("the target names no compose service (deployment.service)"))?
            .to_owned();
        if services.is_empty() {
            return Err(refused("no service to send to"));
        }
        let mut ports = BTreeMap::new();
        for name in services {
            let key = format!("internal_{name}");
            let (host, port) = text(&key)
                .and_then(crate::target::split_host_port)
                .ok_or_else(|| refused(format!("the target has no deployment.{key}")))?;
            if host != service {
                return Err(refused(format!(
                    "deployment.{key} is on {host:?}, not on the service {service:?}"
                )));
            }
            ports.insert(name.clone(), port);
        }
        let definition = docker.definition(&compose)?;
        let def = definition
            .pointer("/services")
            .and_then(|s| s.get(&service))
            .and_then(Value::as_object)
            .ok_or_else(|| refused(format!("the compose file has no service {service:?}")))?;
        if let Some((key, _)) = def
            .iter()
            .find(|(k, v)| !v.is_null() && !ALLOWED_KEYS.contains(&k.as_str()))
        {
            return Err(refused(format!(
                "the definition of {service} sets {key:?}, which a reference that receives \
                 attacker requests may not have"
            )));
        }
        let get = |k: &str| def.get(k).unwrap_or(&Value::Null);
        let image = get("image")
            .as_str()
            .filter(|i| !i.is_empty() && !i.starts_with('-'))
            .ok_or_else(|| refused(format!("{service} names no image")))?
            .to_owned();
        let found = docker.image(&image)?;
        let image_id = found
            .pointer("/Id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| refused(format!("docker does not say what {image} is")))?
            .to_owned();
        let mut env = BTreeMap::new();
        for (name, value) in get("environment").as_object().into_iter().flatten() {
            if name.to_ascii_lowercase().ends_with("_proxy") {
                return Err(refused(format!("the definition sets the proxy {name}")));
            }
            let value = value
                .as_str()
                .ok_or_else(|| refused(format!("environment {name} has no value")))?;
            env.insert(name.clone(), unescape(value));
        }
        let mut mounts = Vec::new();
        for v in get("volumes").as_array().into_iter().flatten() {
            let field = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
            if field("type") != "bind" || v.get("read_only").and_then(Value::as_bool) != Some(true)
            {
                return Err(refused(format!(
                    "{service} mounts {:?}, which is not a read-only file of the lab",
                    field("source")
                )));
            }
            let to = field("target");
            if !to.starts_with('/') || to.contains([',', '\n']) {
                return Err(refused(format!("{service} mounts at {to:?}")));
            }
            mounts.push((lab_source(&lab, field("source"))?, to.to_owned()));
        }
        let memory = match get("mem_limit") {
            Value::String(s) => s.parse::<u64>().ok(),
            v => v.as_u64(),
        }
        .filter(|m| (1..=MAX_MEMORY).contains(m))
        .ok_or_else(|| refused(format!("{service} has no memory limit of at most 4 GiB")))?;
        let healthcheck = match get("healthcheck").get("test") {
            None => None,
            Some(test) => {
                let test = strings(test, "healthcheck.test")?;
                match test.split_first() {
                    Some((kind, rest)) if kind == "CMD" && !rest.is_empty() => Some(rest.to_vec()),
                    Some((kind, rest)) if kind == "CMD-SHELL" && rest.len() == 1 => {
                        let mut argv = vec!["/bin/sh".to_owned(), "-c".to_owned()];
                        argv.extend_from_slice(rest);
                        Some(argv)
                    }
                    _ => return Err(refused("the healthcheck cannot be read")),
                }
            }
        };
        let name = |k: &str| -> Result<Option<String>, LabError> {
            match get(k) {
                Value::Null => Ok(None),
                v => v
                    .as_str()
                    .filter(|s| host_name(s))
                    .map(|s| Some(s.to_owned()))
                    .ok_or_else(|| refused(format!("{k} of {service} is not a host name"))),
            }
        };
        let hostname = name("hostname")?;
        let domainname = name("domainname")?;
        let mut names = vec![service.clone()];
        for n in get("networks")
            .as_object()
            .into_iter()
            .flat_map(|m| m.values())
        {
            names.extend(strings(
                n.get("aliases").unwrap_or(&Value::Null),
                "aliases",
            )?);
        }
        if let Some(bad) = names.iter().find(|n| !host_name(n)) {
            return Err(refused(format!("{bad:?} is not a host name")));
        }
        names.sort();
        names.dedup();
        // The addresses the target says the reference and its client have, so that what a
        // server says about them is what it says in an ordinary capture.
        let address = |fact: &str, otherwise: Ipv4Addr| {
            target
                .facts
                .get(fact)
                .and_then(|v| v.first())
                .and_then(|a| a.parse::<Ipv4Addr>().ok())
                .filter(Ipv4Addr::is_private)
                .unwrap_or(otherwise)
        };
        let server = address("addresses.server", Ipv4Addr::new(10, 231, 99, 1));
        let mut client = address(
            "addresses.client_seen_by_server",
            Ipv4Addr::new(10, 231, 99, 2),
        );
        if client == server {
            let [a, b, c, d] = client.octets();
            client = Ipv4Addr::new(a, b, c, d.wrapping_add(1));
        }
        let bytes = std::fs::read(&compose).map_err(|e| LabError::io(&compose, e))?;
        Ok(Self {
            compose_sha256: sha256_hex(&bytes),
            compose,
            service,
            image,
            image_id,
            env,
            mounts,
            hostname,
            domainname,
            names,
            memory,
            init: get("init").as_bool() == Some(true),
            entrypoint: strings(get("entrypoint"), "entrypoint")?,
            command: strings(get("command"), "command")?,
            healthcheck,
            ports,
            server,
            client,
        })
    }
}

/// What makes a container this one: a replaced or restarted one differs.
fn identity(c: &Value) -> String {
    format!("{} started {}", text(c, "/Id"), text(c, "/State/StartedAt"))
}

fn text<'a>(v: &'a Value, pointer: &str) -> &'a str {
    v.pointer(pointer).and_then(Value::as_str).unwrap_or("")
}

fn list<'a>(v: &'a Value, pointer: &str) -> &'a [Value] {
    v.pointer(pointer)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn empty(v: &Value, pointer: &str) -> bool {
    match v.pointer(pointer) {
        None | Some(Value::Null) => true,
        Some(Value::Array(a)) => a.is_empty(),
        Some(Value::Object(o)) => o.is_empty(),
        Some(_) => false,
    }
}

fn capability(v: &Value) -> Option<String> {
    let cap = v.as_str()?.to_ascii_uppercase();
    Some(cap.strip_prefix("CAP_").unwrap_or(&cap).to_owned())
}

/// Which of the three containers of a run is looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    /// Holds the network namespace.
    Netns,
    Reference,
    Relay,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Role::Netns => "netns",
            Role::Reference => "ref",
            Role::Relay => "relay",
        }
    }
}

/// Everything a container of a run must be. `netns` is the identifier of the namespace holder.
fn confined(role: Role, c: &Value, plan: &Plan, netns: &str) -> Result<(), LabError> {
    let who = role.name();
    let no = |why: String| Err(refused(format!("the {who} container {why}")));
    if c.pointer("/State/Running").and_then(Value::as_bool) != Some(true) {
        return no("is not running".into());
    }
    if c.pointer("/HostConfig/Privileged").and_then(Value::as_bool) != Some(false) {
        return no("is privileged, or does not say".into());
    }
    // The network: none for the holder, the holder's for the others.
    let mode = text(c, "/HostConfig/NetworkMode");
    let attached: Vec<&String> = c
        .pointer("/NetworkSettings/Networks")
        .and_then(Value::as_object)
        .map(|m| m.keys().collect())
        .unwrap_or_default();
    match role {
        Role::Netns if mode != "none" || attached.iter().any(|n| *n != "none") => {
            return no(format!("has a network ({mode:?}, {attached:?})"));
        }
        Role::Reference | Role::Relay
            if mode != format!("container:{netns}") || !attached.is_empty() =>
        {
            return no(format!(
                "is not in the namespace without network ({mode:?})"
            ));
        }
        _ => {}
    }
    for shared in [
        "PidMode",
        "IpcMode",
        "UTSMode",
        "UsernsMode",
        "CgroupnsMode",
    ] {
        let mode = text(c, &format!("/HostConfig/{shared}"));
        if mode == "host" || mode.starts_with("container:") {
            return no(format!("shares a namespace ({shared})"));
        }
    }
    for given in [
        "Devices",
        "DeviceRequests",
        "DeviceCgroupRules",
        "Links",
        "VolumesFrom",
        "Sysctls",
        "GroupAdd",
        "PortBindings",
    ] {
        if !empty(c, &format!("/HostConfig/{given}")) {
            return no(format!("is given {given}"));
        }
    }
    let published = c
        .pointer("/NetworkSettings/Ports")
        .and_then(Value::as_object)
        .is_some_and(|p| p.values().any(|b| !b.is_null()));
    if published {
        return no("publishes a port".into());
    }
    // Names may stand only for the reference itself.
    let own = format!(":{}", plan.server);
    let hosts = list(c, "/HostConfig/ExtraHosts");
    if !hosts
        .iter()
        .all(|h| role == Role::Netns && h.as_str().is_some_and(|h| h.ends_with(&own)))
    {
        return no("is given ExtraHosts".into());
    }
    let options: Vec<&str> = list(c, "/HostConfig/SecurityOpt")
        .iter()
        .map(|o| o.as_str().unwrap_or(""))
        .collect();
    if options.is_empty()
        || !options
            .iter()
            .all(|o| matches!(*o, "no-new-privileges" | "no-new-privileges:true"))
    {
        return no(format!(
            "has security options {options:?}, not no-new-privileges"
        ));
    }
    let added: Vec<Option<String>> = list(c, "/HostConfig/CapAdd")
        .iter()
        .map(capability)
        .collect();
    let expected: &[&str] = if role == Role::Netns {
        &["NET_ADMIN"]
    } else {
        &[]
    };
    if !added
        .iter()
        .map(|c| c.as_deref().unwrap_or(""))
        .eq(expected.iter().copied())
    {
        return no("has added capabilities".into());
    }
    let dropped: Vec<String> = list(c, "/HostConfig/CapDrop")
        .iter()
        .filter_map(capability)
        .collect();
    let all = dropped.iter().any(|c| c == "ALL");
    let raw = all || dropped.iter().any(|c| c == "NET_RAW");
    if (role == Role::Reference && !raw) || (role != Role::Reference && !all) {
        return no("keeps capabilities it must drop".into());
    }
    let core = list(c, "/HostConfig/Ulimits").iter().any(|u| {
        u.get("Name").and_then(Value::as_str) == Some("core")
            && u.get("Soft").and_then(Value::as_u64) == Some(1)
            && u.get("Hard").and_then(Value::as_u64) == Some(1)
    });
    if !core {
        return no("may write a core dump (ulimit core=1:1 missing)".into());
    }
    if c.pointer("/HostConfig/Memory")
        .and_then(Value::as_u64)
        .is_none_or(|m| m == 0)
    {
        return no("has no memory limit".into());
    }
    if role != Role::Reference
        && c.pointer("/HostConfig/ReadonlyRootfs")
            .and_then(Value::as_bool)
            != Some(true)
    {
        return no("may write its file system".into());
    }
    for e in list(c, "/Config/Env") {
        let Some((name, value)) = e.as_str().and_then(|e| e.split_once('=')) else {
            continue;
        };
        if name.to_ascii_lowercase().ends_with("_proxy") && !value.is_empty() {
            return no(format!("has the proxy {name}"));
        }
    }
    let (image, id) = match role {
        Role::Reference => (plan.image.as_str(), Some(plan.image_id.as_str())),
        _ => (RELAY_IMAGE, None),
    };
    if text(c, "/Config/Image") != image || id.is_some_and(|id| text(c, "/Image") != id) {
        return no(format!("does not run {image}"));
    }
    for m in list(c, "/Mounts") {
        let fine = match text(m, "/Type") {
            "bind" => {
                role == Role::Reference
                    && m.pointer("/RW").and_then(Value::as_bool) == Some(false)
                    && plan
                        .mounts
                        .iter()
                        .any(|(s, t)| s == text(m, "/Source") && t == text(m, "/Destination"))
            }
            // An anonymous volume of the image, or memory.
            "volume" => {
                let name = text(m, "/Name");
                name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
            }
            "tmpfs" => true,
            _ => false,
        };
        if !fine {
            return no(format!(
                "mounts {:?}, which is not a read-only file of the lab",
                text(m, "/Source")
            ));
        }
    }
    Ok(())
}

/// What a run started and verified.
#[derive(Clone, Debug, Serialize)]
pub struct Verified {
    pub compose: PathBuf,
    pub compose_sha256: String,
    pub service: String,
    pub image: String,
    pub image_id: String,
    /// Target service → address and port inside the namespace.
    pub addresses: BTreeMap<String, SocketAddrV4>,
    pub client: Ipv4Addr,
    /// Container names of this run: namespace holder, reference, relay.
    pub containers: [String; 3],
}

struct Running {
    docker: Arc<dyn Docker>,
    plan: Plan,
    /// Identifiers: namespace holder, reference, relay.
    ids: [String; 3],
    identities: [String; 3],
    names: [String; 3],
    /// Last, so that the containers outlive everything that uses them.
    _reaper: Box<dyn Reaper>,
}

const ROLES: [Role; 3] = [Role::Netns, Role::Reference, Role::Relay];

impl Running {
    fn look(docker: &dyn Docker, plan: &Plan, ids: &[String; 3]) -> Result<[String; 3], LabError> {
        docker.is_local()?;
        let mut out: [String; 3] = Default::default();
        for ((role, id), identity_of) in ROLES.iter().zip(ids).zip(&mut out) {
            let c = docker
                .container(id)
                .map_err(|e| failed_run(format!("the {} container is gone: {e}", role.name())))?;
            confined(*role, &c, plan, &ids[0])?;
            *identity_of = identity(&c);
        }
        Ok(out)
    }
}

/// The way to a reference started for this run. Only [`Route::start`] makes one, and the
/// containers live as long as it does.
#[derive(Clone)]
pub struct Route {
    inner: Arc<Running>,
}

impl std::fmt::Debug for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Route")
            .field("containers", &self.inner.names)
            .finish_non_exhaustive()
    }
}

/// Arguments of `docker run` common to the three containers.
fn common(name: &str, checkout: &str, memory: &str, pids: &str) -> Vec<String> {
    let mut a: Vec<String> = [
        "--rm",
        "--pull",
        "never",
        "--name",
        name,
        "--security-opt",
        "no-new-privileges",
        // Asked for: a daemon on cgroup v1 shares the host's unless told otherwise.
        "--cgroupns",
        "private",
        "--memory",
        memory,
        "--memory-swap",
        memory,
        "--pids-limit",
        pids,
        "--ulimit",
        "core=1:1",
        "--label",
    ]
    .map(str::to_owned)
    .to_vec();
    a.push(format!("{CHECKOUT_LABEL}={checkout}"));
    // A proxy of the Docker client's configuration would otherwise be handed to containers.
    for proxy in ["http", "https", "ftp", "no", "all"] {
        for name in [
            format!("{proxy}_proxy"),
            format!("{}_PROXY", proxy.to_uppercase()),
        ] {
            a.push("-e".to_owned());
            a.push(format!("{name}="));
        }
    }
    a
}

fn words(w: &[&str]) -> impl Iterator<Item = String> {
    w.iter().map(|s| (*s).to_owned())
}

impl Route {
    /// Starts the reference of `plan` with no network, waits until it is healthy, and
    /// verifies what Docker says about it. Blocks. The containers are removed when the last
    /// clone of the route is dropped, or when this process ends.
    pub fn start(docker: Arc<dyn Docker>, plan: Plan, env: &dyn Env) -> Result<Self, LabError> {
        docker.is_local()?;
        let mut random = [0u8; 6];
        env.fill_random(&mut random);
        let run = hex::encode(random);
        let names = ROLES.map(|r| format!("rshlab-misses-{run}-{}", r.name()));
        // Watched before anything exists.
        let reaper = docker.reaper(&names)?;
        let checkout = plan
            .compose
            .ancestors()
            .nth(4)
            .and_then(Path::to_str)
            .unwrap_or("")
            .to_owned();

        let mut netns_args = common(&names[0], &checkout, "32m", "32");
        netns_args.extend(words(&[
            "--network",
            "none",
            "--dns",
            "192.0.2.1",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "NET_ADMIN",
            "--read-only",
        ]));
        if let Some(h) = &plan.hostname {
            netns_args.extend(words(&["--hostname", h]));
        }
        if let Some(d) = &plan.domainname {
            netns_args.extend(words(&["--domainname", d]));
        }
        for n in &plan.names {
            netns_args.extend(words(&["--add-host", &format!("{n}:{}", plan.server)]));
        }
        netns_args.extend(words(&["--entrypoint", "/bin/sh", RELAY_IMAGE, "-c"]));
        netns_args.push(format!(
            "ip addr add {}/32 dev lo && ip addr add {}/32 dev lo && exec sleep 86400",
            plan.server, plan.client
        ));
        let netns = docker.run(&netns_args)?;
        let has = |a: Ipv4Addr| format!("ip -o addr show lo | grep -qF ' {a}/32'");
        let addressed = vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            format!("{} && {}", has(plan.server), has(plan.client)),
        ];
        wait(Duration::from_secs(30), || docker.exec(&netns, &addressed))
            .map_err(|e| failed_run(format!("the namespace did not get its addresses: {e}")))?;

        let memory = plan.memory.to_string();
        let mut args = common(&names[1], &checkout, &memory, "1024");
        args.extend(words(&["--network", &format!("container:{netns}")]));
        args.extend(words(&["--cap-drop", "NET_RAW"]));
        for (name, value) in &plan.env {
            args.extend(words(&["-e", &format!("{name}={value}")]));
        }
        for (source, to) in &plan.mounts {
            args.push("--mount".to_owned());
            args.push(format!("type=bind,source={source},target={to},readonly"));
        }
        if plan.init {
            args.push("--init".to_owned());
        }
        let mut rest = plan.command.clone();
        if let Some((first, more)) = plan.entrypoint.split_first() {
            args.extend(words(&["--entrypoint", first]));
            rest = more.iter().cloned().chain(rest).collect();
        }
        args.push(plan.image.clone());
        args.extend(rest);
        let reference = docker.run(&args)?;

        let mut args = common(&names[2], &checkout, "64m", "64");
        args.extend(words(&[
            "--network",
            &format!("container:{netns}"),
            "--user",
            "65534:65534",
            "--cap-drop",
            "ALL",
            "--read-only",
            "--entrypoint",
            "/bin/sleep",
            RELAY_IMAGE,
            "86400",
        ]));
        let relay = docker.run(&args)?;

        let ids = [netns, reference, relay];
        wait(READY, || {
            // A reference that stopped will not become healthy.
            let c = docker.container(&ids[1])?;
            if c.pointer("/State/Running").and_then(Value::as_bool) != Some(true) {
                return Err(LabError::Docker("the reference stopped".into()));
            }
            match &plan.healthcheck {
                Some(argv) => docker.exec(&ids[1], argv),
                None => {
                    for port in plan.ports.values() {
                        let to = format!("TCP4:{}:{port}", plan.server);
                        let argv = words(&["socat", "-T1", "/dev/null", &to]).collect::<Vec<_>>();
                        if !docker.exec(&ids[2], &argv)? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
            }
        })
        .map_err(|e| failed_run(format!("the reference did not become healthy: {e}")))?;

        let identities = Running::look(docker.as_ref(), &plan, &ids)?;
        Ok(Self {
            inner: Arc::new(Running {
                docker,
                plan,
                ids,
                identities,
                names,
                _reaper: reaper,
            }),
        })
    }

    /// What was started and verified.
    pub fn verified(&self) -> Verified {
        let r = &self.inner;
        Verified {
            compose: r.plan.compose.clone(),
            compose_sha256: r.plan.compose_sha256.clone(),
            service: r.plan.service.clone(),
            image: r.plan.image.clone(),
            image_id: r.plan.image_id.clone(),
            addresses: r
                .plan
                .ports
                .iter()
                .map(|(s, p)| (s.clone(), SocketAddrV4::new(r.plan.server, *p)))
                .collect(),
            client: r.plan.client,
            containers: r.names.clone(),
        }
    }

    /// Whether the reference listens for `service`.
    pub fn covers(&self, service: &str) -> bool {
        self.inner.plan.ports.contains_key(service)
    }

    /// Verifies again: an error unless the three containers are the same ones, started at
    /// the same time, and still everything they must be. Asks Docker: blocks.
    pub fn check(&self) -> Result<(), LabError> {
        let r = &self.inner;
        let now = Running::look(r.docker.as_ref(), &r.plan, &r.ids)?;
        if now == r.identities {
            return Ok(());
        }
        Err(refused(
            "the reference is not the one that was verified: a container was replaced or \
             restarted",
        ))
    }

    /// The address `service` is reached at inside the namespace.
    pub fn address(&self, service: &str) -> Option<SocketAddr> {
        let port = *self.inner.plan.ports.get(service)?;
        Some(SocketAddr::V4(SocketAddrV4::new(
            self.inner.plan.server,
            port,
        )))
    }

    /// A connection to `service`, made by the relay from inside the namespace.
    pub fn connect<'a>(&'a self, service: &str) -> Connecting<'a> {
        let port = self.inner.plan.ports.get(service).copied();
        let r = &self.inner;
        match port {
            Some(port) => r.docker.connect(
                &r.ids[2],
                r.plan.client,
                SocketAddrV4::new(r.plan.server, port),
            ),
            None => Box::pin(async { Err(io::Error::other("no such service in the reference")) }),
        }
    }
}

/// Calls `ready` once a second until it says yes, at most for `limit`.
fn wait(
    limit: Duration,
    mut ready: impl FnMut() -> Result<bool, LabError>,
) -> Result<(), LabError> {
    let until = Instant::now() + limit;
    loop {
        if ready()? {
            return Ok(());
        }
        if Instant::now() >= until {
            return Err(LabError::Docker(format!(
                "not ready after {} s",
                limit.as_secs()
            )));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The `docker` command, held to the daemon of this machine's socket.
pub struct DockerCli {
    /// The endpoint in use when this was made; every command names it, so that a changed
    /// context cannot send one elsewhere.
    host: String,
}

impl DockerCli {
    /// Fails unless Docker is at a socket of this machine.
    pub fn local() -> Result<Self, LabError> {
        // The endpoint in use, whether from DOCKER_HOST or from the current context.
        let out = run_docker(&[
            "context",
            "inspect",
            "--format",
            "{{.Endpoints.docker.Host}}",
        ])?;
        let host = String::from_utf8_lossy(&out).trim().to_owned();
        let cli = Self { host };
        cli.is_local()?;
        Ok(cli)
    }

    fn command(&self) -> Command {
        let mut c = Command::new("docker");
        c.env_remove("DOCKER_CONTEXT").args(["--host", &self.host]);
        c
    }

    fn output(&self, args: &[String]) -> Result<std::process::Output, LabError> {
        self.command()
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| LabError::Docker(format!("docker: {e}")))
    }

    fn stdout(&self, args: &[String]) -> Result<Vec<u8>, LabError> {
        let out = self.output(args)?;
        if !out.status.success() {
            return Err(failed(args, &out.stderr));
        }
        Ok(out.stdout)
    }

    fn inspect(&self, args: &[&str]) -> Result<Value, LabError> {
        let args: Vec<String> = words(args).collect();
        match serde_json::from_slice::<Value>(&self.stdout(&args)?) {
            Ok(Value::Array(mut a)) if a.len() == 1 => Ok(a.remove(0)),
            _ => Err(LabError::Docker("docker: unexpected inspect output".into())),
        }
    }
}

fn failed(args: &[String], stderr: &[u8]) -> LabError {
    LabError::Docker(format!(
        "docker {}: {}",
        args.first().map_or("", String::as_str),
        String::from_utf8_lossy(stderr).trim()
    ))
}

fn run_docker(args: &[&str]) -> Result<Vec<u8>, LabError> {
    let args: Vec<String> = words(args).collect();
    let out = Command::new("docker")
        .args(&args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| LabError::Docker(format!("docker: {e}")))?;
    if !out.status.success() {
        return Err(failed(&args, &out.stderr));
    }
    Ok(out.stdout)
}

/// A shell of its own process group that removes the containers once its standard input
/// closes, which happens when this process ends for any reason.
struct ShellReaper {
    child: std::process::Child,
    host: String,
    names: Vec<String>,
}

/// Waits for the end of input, then removes twice: a `docker run` in flight may finish after
/// the first time.
const REAP: &str = "cat >/dev/null; for i in 1 2; do docker --host \"$0\" rm -f -v \"$@\" \
                    >/dev/null 2>&1; sleep 3; done";

impl Reaper for ShellReaper {}

impl Drop for ShellReaper {
    fn drop(&mut self) {
        let mut args = words(&["--host", &self.host, "rm", "-f", "-v"]).collect::<Vec<_>>();
        args.extend(self.names.iter().cloned());
        let removed = Command::new("docker")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if let Err(e) = removed {
            tracing::warn!("removing {:?}: {e}", self.names);
        }
        // Lets the shell end; it outlives this process if need be.
        drop(self.child.stdin.take());
    }
}

/// The two ends of `docker exec -i … socat`.
struct Pipe {
    stdin: Option<tokio::process::ChildStdin>,
    stdout: tokio::process::ChildStdout,
}

impl AsyncRead for Pipe {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for Pipe {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().stdin {
            Some(s) => Pin::new(s).poll_write(cx, data),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().stdin {
            Some(s) => Pin::new(s).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    /// Closing the input makes socat half-close the connection.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(s) = &mut this.stdin {
            std::task::ready!(Pin::new(s).poll_flush(cx))?;
        }
        this.stdin = None;
        Poll::Ready(Ok(()))
    }
}

/// Reads socat's log until the transfer starts, and returns the local address it says.
async fn connected(stderr: tokio::process::ChildStderr, from: Ipv4Addr) -> io::Result<SocketAddr> {
    let mut lines = tokio::io::BufReader::new(stderr).lines();
    let mut local = SocketAddr::from((from, 0));
    // The last line that says what went wrong.
    let mut error = String::new();
    while let Some(line) = lines.next_line().await? {
        if let Some((_, a)) = line.split_once("from local address AF=2 ")
            && let Ok(a) = a.trim().parse()
        {
            local = a;
        }
        if line.contains("starting data transfer loop") {
            // The rest of the log is read so that socat never blocks on it.
            tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
            return Ok(local);
        }
        // `… socat[n] E what`; a failing `docker exec` writes plain lines.
        if line.contains(" E ") || !line.contains("socat[") {
            error = line;
        }
    }
    let kind = if error.contains("Connection refused") {
        io::ErrorKind::ConnectionRefused
    } else {
        io::ErrorKind::Other
    };
    Err(io::Error::new(kind, format!("relay: {error}")))
}

impl Docker for DockerCli {
    fn is_local(&self) -> Result<(), LabError> {
        if self.host.starts_with("unix://") {
            return Ok(());
        }
        Err(refused(format!(
            "Docker is at {:?}, not on this machine's socket",
            self.host
        )))
    }

    fn definition(&self, compose: &Path) -> Result<Value, LabError> {
        let (Some(dir), Some(file)) = (compose.parent().and_then(Path::to_str), compose.to_str())
        else {
            return Err(refused("the compose path is not text"));
        };
        let args: Vec<String> = words(&[
            "compose",
            "--project-directory",
            dir,
            "-f",
            file,
            "config",
            "--format",
            "json",
        ])
        .collect();
        serde_json::from_slice(&self.stdout(&args)?)
            .map_err(|e| LabError::Docker(format!("docker compose config: {e}")))
    }

    fn image(&self, image: &str) -> Result<Value, LabError> {
        self.inspect(&["image", "inspect", "--", image])
    }

    fn run(&self, args: &[String]) -> Result<String, LabError> {
        let mut all: Vec<String> = words(&["run", "-d"]).collect();
        all.extend_from_slice(args);
        let out = self.stdout(&all)?;
        let id = String::from_utf8_lossy(&out).trim().to_owned();
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(LabError::Docker("docker run: no container id".into()));
        }
        Ok(id)
    }

    fn exec(&self, container: &str, argv: &[String]) -> Result<bool, LabError> {
        let mut args: Vec<String> = words(&["exec", container]).collect();
        args.extend_from_slice(argv);
        Ok(self.output(&args)?.status.success())
    }

    fn container(&self, name: &str) -> Result<Value, LabError> {
        self.inspect(&["inspect", "--type", "container", "--", name])
    }

    fn containers(&self, filters: &[String]) -> Result<Vec<String>, LabError> {
        let mut args: Vec<String> = words(&["ps", "--format", "{{.Names}}"]).collect();
        for f in filters {
            args.extend(words(&["--filter", f]));
        }
        Ok(String::from_utf8_lossy(&self.stdout(&args)?)
            .lines()
            .map(str::to_owned)
            .filter(|l| !l.is_empty())
            .collect())
    }

    fn reaper(&self, names: &[String]) -> Result<Box<dyn Reaper>, LabError> {
        use std::os::unix::process::CommandExt as _;
        let child = Command::new("/bin/sh")
            .args(["-c", REAP, &self.host])
            .args(names)
            .env_remove("DOCKER_CONTEXT")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            // A signal to this process's group must not take the cleaner with it.
            .process_group(0)
            .spawn()
            .map_err(|e| LabError::Docker(format!("cleanup shell: {e}")))?;
        Ok(Box::new(ShellReaper {
            child,
            host: self.host.clone(),
            names: names.to_vec(),
        }))
    }

    fn connect<'a>(&'a self, relay: &'a str, from: Ipv4Addr, to: SocketAddrV4) -> Connecting<'a> {
        Box::pin(async move {
            let mut command = tokio::process::Command::from(self.command());
            command
                .args(["exec", "-i", relay, "socat", "-d", "-d", "-t", "0.05", "-"])
                .arg(format!("TCP4:{to},bind={from},nodelay,connect-timeout=10"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = command.spawn()?;
            let (Some(stdin), Some(stdout), Some(stderr)) =
                (child.stdin.take(), child.stdout.take(), child.stderr.take())
            else {
                return Err(io::Error::other("docker exec has no pipes"));
            };
            // It ends by itself once its input is closed; this only collects it.
            tokio::spawn(async move {
                let _ = child.wait().await;
            });
            let local = tokio::time::timeout(Duration::from_secs(30), connected(stderr, from))
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
            let pipe: Box<dyn RigStream> = Box::new(Pipe {
                stdin: Some(stdin),
                stdout,
            });
            Ok((pipe, local))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_docker_fails_at_is_not_a_refusal() {
        // No daemon listens there; without a `docker` command the error is of the same kind.
        let cli = DockerCli {
            host: "unix:///nonexistent/rsh-lab-test.sock".into(),
        };
        let failed = |e: LabError| assert!(matches!(e, LabError::Docker(_)), "{e:?}");
        failed(cli.image("busybox").unwrap_err());
        failed(cli.run(&["busybox".to_owned()]).unwrap_err());
        failed(cli.containers(&[]).unwrap_err());
    }
}
