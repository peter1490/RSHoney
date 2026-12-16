//! Helpers of the `svc-windows` end-to-end tests: a farm serving a Windows decoy, a minimal
//! SMB2 client that builds requests byte by byte (independently of the engine's encoders,
//! adapted from rsh-proto-smb's test toolkit) and authenticates with real NTLMv2
//! (`rsh_proto_ntlm::client`), and event lookups.

#![allow(dead_code)]
// `ring::default_provider` is deprecated only because it lacks post-quantum groups.
#![allow(deprecated)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use rsh_base::Transport;
use rsh_core::fleet::Surface;
use rsh_farm::NodeConfig;
use rsh_proto_ntlm::NegotiateFlags;
use rsh_proto_ntlm::client::{ClientMode, NtlmClient};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::*;

// ---------------------------------------------------------------------------------------------
// Farm
// ---------------------------------------------------------------------------------------------

/// Surface ports of the Windows decoy.
pub const SMB: u16 = 445;
pub const RDP: u16 = 3389;

/// Honey accounts of `illustrative-persona-windows.yaml`.
pub const SVC_BACKUP: (&str, &str, &str) = ("svc_backup", "RETAIL", "Autumn-Backup-2026");
pub const JDOE: (&str, &str) = ("jdoe", "Illustrative-Pass-1");

/// Persona A's identity (illustrative-smb-persona-a.yaml).
pub const SERVER: &str = "FS-STORE-012";
pub const GUID_A: &str = "3f2a9c4e-51b7-4d0e-9a61-7c2e8b14d0a5";
pub const GUID_B: &str = "9b1e07d2-6c4a-4f3e-8d25-1a0c7e93b6f4";

/// The svc-windows fixture directory.
pub fn fixtures() -> PathBuf {
    crate_dir().join("tests/fixtures/svc-windows")
}

/// Registers the Windows persona, the SMB service descriptor `smb_service` (a file of the
/// fixture directory), both engine personas, the share manifests and the NTLM persona.
pub fn configure_windows_with(c: &mut NodeConfig, smb_service: &str) {
    let fx = fixtures();
    let cat = &mut c.catalog;
    for p in cat.personas.values_mut() {
        *p = fx.join("illustrative-persona-windows.yaml");
    }
    let mut put = |kind: &str, name: &str, path: PathBuf| {
        cat.descriptors
            .entry(kind.into())
            .or_default()
            .insert(name.into(), path);
    };
    put("smb", "illustrative-gateway", fx.join(smb_service));
    for p in ["illustrative-smb-persona-a", "illustrative-smb-persona-b"] {
        put("smb-persona", p, fx.join(format!("{p}.yaml")));
    }
    for m in ["illustrative-share-public", "illustrative-share-finance"] {
        put("vfs-manifest", m, fx.join(format!("{m}.yaml")));
    }
    put(
        "rdp",
        "illustrative-gateway",
        fx.join("illustrative-rdp-service.yaml"),
    );
    for p in [
        "illustrative-windows-server-nla",
        "illustrative-windows-server-tls",
    ] {
        put(
            "rdp-persona",
            p,
            crate_dir().join(format!("../rsh-proto-rdp/tests/fixtures/{p}.yaml")),
        );
    }
    cat.ntlm_personas.insert(
        "illustrative-ntlm-fs-store".into(),
        fx.join("illustrative-ntlm-fs-store.yaml"),
    );
}

/// [`configure_windows_with`] the default SMB service descriptor.
pub fn configure_windows(c: &mut NodeConfig) {
    configure_windows_with(c, "illustrative-smb-service.yaml");
}

fn surface(port: u16, protocol: &str) -> Surface {
    Surface {
        port,
        transport: Transport::Tcp,
        protocol: protocol.into(),
        tls: None,
    }
}

/// The SMB surface.
pub fn smb_surfaces() -> Vec<Surface> {
    vec![surface(SMB, "smb")]
}

/// The RDP surface.
pub fn rdp_surfaces() -> Vec<Surface> {
    vec![surface(RDP, "rdp")]
}

/// A farm serving one Windows decoy with `surfaces`, configured by [`configure_windows_with`]
/// `smb_service` and then `edit`.
pub async fn windows_farm_with(
    surfaces: Vec<Surface>,
    smb_service: &'static str,
    edit: impl FnOnce(&mut NodeConfig) + 'static,
) -> Farm {
    Farm::start(FarmOpts {
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            configure_windows_with(c, smb_service);
            edit(c);
        })),
        decoys_from: Some(Box::new(move |f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, surfaces)]
        })),
        ..FarmOpts::default()
    })
    .await
}

/// A farm serving the SMB surface with the default descriptor.
pub async fn smb_farm() -> Farm {
    windows_farm_with(smb_surfaces(), "illustrative-smb-service.yaml", |_| {}).await
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

pub fn str_at<'a>(e: &'a serde_json::Value, ptr: &str) -> &'a str {
    e.pointer(ptr).and_then(|v| v.as_str()).unwrap_or("")
}

/// `rshoney.smb` events with `command`.
pub fn smb_events<'a>(v: &'a [serde_json::Value], command: &str) -> Vec<&'a serde_json::Value> {
    of_dataset(v, "rshoney.smb")
        .into_iter()
        .filter(|e| str_at(e, "/rshoney/smb/command") == command)
        .collect()
}

// ---------------------------------------------------------------------------------------------
// SMB2 client
// ---------------------------------------------------------------------------------------------

/// A byte stream (TCP or in-memory).
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

pub mod cmd {
    pub const NEGOTIATE: u16 = 0;
    pub const SESSION_SETUP: u16 = 1;
    pub const LOGOFF: u16 = 2;
    pub const TREE_CONNECT: u16 = 3;
    pub const TREE_DISCONNECT: u16 = 4;
    pub const CREATE: u16 = 5;
    pub const CLOSE: u16 = 6;
    pub const READ: u16 = 8;
    pub const WRITE: u16 = 9;
    pub const IOCTL: u16 = 11;
    pub const QUERY_DIRECTORY: u16 = 14;
}

/// NT status codes the tests compare with (they come from the persona's status table).
pub mod status {
    pub const SUCCESS: u32 = 0;
    pub const MORE_PROCESSING: u32 = 0xC000_0016;
    pub const LOGON_FAILURE: u32 = 0xC000_006D;
    pub const ACCESS_DENIED: u32 = 0xC000_0022;
    pub const BAD_NETWORK_NAME: u32 = 0xC000_00CC;
    pub const NAME_NOT_FOUND: u32 = 0xC000_0034;
    pub const DISK_FULL: u32 = 0xC000_007F;
}

pub const FSCTL_PIPE_TRANSCEIVE: u32 = 0x0011_C017;
/// `GENERIC_READ`-like access for files.
pub const READ_ACCESS: u32 = 0x0012_0089;
/// Read and write data.
pub const RW_ACCESS: u32 = 0x0012_019F;
/// `FILE_LIST_DIRECTORY | SYNCHRONIZE | READ_ATTRIBUTES`.
pub const LIST_ACCESS: u32 = 0x0010_0081;
pub const DIRECTORY_FILE: u32 = 0x0000_0001;
pub const NON_DIRECTORY_FILE: u32 = 0x0000_0040;
pub const FILE_OPEN: u32 = 1;
pub const FILE_CREATE: u32 = 2;

pub fn le16(b: &[u8], o: usize) -> u16 {
    match b.get(o..o + 2) {
        Some(s) => u16::from_le_bytes([s[0], s[1]]),
        None => panic!("short message: u16 at {o} of {}", b.len()),
    }
}

pub fn le32(b: &[u8], o: usize) -> u32 {
    match b.get(o..o + 4) {
        Some(s) => u32::from_le_bytes([s[0], s[1], s[2], s[3]]),
        None => panic!("short message: u32 at {o} of {}", b.len()),
    }
}

pub fn le64(b: &[u8], o: usize) -> u64 {
    u64::from(le32(b, o)) | (u64::from(le32(b, o + 4)) << 32)
}

pub fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

pub fn from_utf16(b: &[u8]) -> String {
    let u: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&u)
}

/// The GUID string form of 16 wire bytes (mixed-endian, as Windows writes GUIDs).
pub fn guid_string(b: &[u8]) -> String {
    let d1 = le32(b, 0);
    let d2 = le16(b, 4);
    let d3 = le16(b, 6);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{}-{}",
        hex::encode(&b[8..10]),
        hex::encode(&b[10..16])
    )
}

/// One response message.
#[derive(Clone, Debug)]
pub struct Resp {
    pub raw: Vec<u8>,
}

impl Resp {
    pub fn status(&self) -> u32 {
        le32(&self.raw, 8)
    }
    pub fn command(&self) -> u16 {
        le16(&self.raw, 12)
    }
    pub fn tree_id(&self) -> u32 {
        le32(&self.raw, 36)
    }
    pub fn session_id(&self) -> u64 {
        le64(&self.raw, 40)
    }
    pub fn body(&self) -> &[u8] {
        &self.raw[64..]
    }
    /// The `FileId` of a CREATE response.
    pub fn file_id(&self) -> [u8; 16] {
        let mut f = [0u8; 16];
        f.copy_from_slice(&self.body()[64..80]);
        f
    }
    /// The security buffer of a SESSION_SETUP response.
    pub fn security_buffer(&self) -> Vec<u8> {
        let off = le16(self.body(), 4) as usize;
        let len = le16(self.body(), 6) as usize;
        self.raw[off..off + len].to_vec()
    }
    /// Output buffer of a QUERY_DIRECTORY response.
    pub fn output(&self) -> Vec<u8> {
        let off = le16(self.body(), 2) as usize;
        let len = le32(self.body(), 4) as usize;
        if len == 0 {
            return Vec::new();
        }
        self.raw[off..off + len].to_vec()
    }
    /// Data of a READ response.
    pub fn read_data(&self) -> Vec<u8> {
        let off = self.body()[2] as usize;
        let len = le32(self.body(), 4) as usize;
        self.raw[off..off + len].to_vec()
    }
    /// Output of an IOCTL response.
    pub fn ioctl_output(&self) -> Vec<u8> {
        let off = le32(self.body(), 32) as usize;
        let len = le32(self.body(), 36) as usize;
        if len == 0 {
            return Vec::new();
        }
        self.raw[off..off + len].to_vec()
    }
    /// NEGOTIATE response: selected dialect.
    pub fn dialect(&self) -> u16 {
        le16(self.body(), 4)
    }
    /// NEGOTIATE response: security mode.
    pub fn security_mode(&self) -> u16 {
        le16(self.body(), 2)
    }
    /// NEGOTIATE response: server GUID.
    pub fn server_guid(&self) -> String {
        guid_string(&self.body()[8..24])
    }
}

const IO_TIMEOUT: Duration = Duration::from_secs(15);

/// A minimal SMB2 client.
pub struct SmbClient {
    io: Box<dyn Stream>,
    pub message_id: u64,
    pub session_id: u64,
    pub tree_id: u32,
    pub dialect: u16,
}

impl SmbClient {
    pub fn over(io: Box<dyn Stream>) -> Self {
        Self {
            io,
            message_id: 0,
            session_id: 0,
            tree_id: 0,
            dialect: 0,
        }
    }

    pub async fn tcp(addr: SocketAddr) -> Self {
        let s = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
        Self::over(Box::new(s))
    }

    pub async fn send_raw(&mut self, bytes: &[u8]) {
        tokio::time::timeout(IO_TIMEOUT, self.io.write_all(bytes))
            .await
            .unwrap_or_else(|_| panic!("write timed out"))
            .unwrap_or_else(|e| panic!("send: {e}"));
    }

    pub async fn send_frame(&mut self, payload: &[u8]) {
        let l = u32::try_from(payload.len())
            .unwrap_or_else(|_| panic!("frame too long"))
            .to_be_bytes();
        let mut f = vec![0, l[1], l[2], l[3]];
        f.extend_from_slice(payload);
        self.send_raw(&f).await;
    }

    /// Reads one transport frame: (type, payload). `None` at end of stream.
    pub async fn recv_frame(&mut self) -> Option<(u8, Vec<u8>)> {
        let mut h = [0u8; 4];
        tokio::time::timeout(IO_TIMEOUT, self.io.read_exact(&mut h))
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for a frame"))
            .ok()?;
        let len = u32::from_be_bytes([0, h[1], h[2], h[3]]) as usize;
        let mut p = vec![0u8; len];
        tokio::time::timeout(IO_TIMEOUT, self.io.read_exact(&mut p))
            .await
            .unwrap_or_else(|_| panic!("timed out reading a frame"))
            .ok()?;
        Some((h[0], p))
    }

    /// Whether the server closed the connection within `wait`.
    pub async fn closed_within(&mut self, wait: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let mut chunk = [0u8; 4096];
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(left, self.io.read(&mut chunk)).await {
                Err(_) => return false,
                Ok(Ok(0)) | Ok(Err(_)) => return true,
                Ok(Ok(_)) => {}
            }
        }
    }

    /// Builds one request message (header + body).
    pub fn message(&mut self, command: u16, body: &[u8]) -> Vec<u8> {
        let mid = self.message_id;
        self.message_id += 1;
        let mut m = Vec::with_capacity(64 + body.len());
        m.extend_from_slice(&[0xFE, b'S', b'M', b'B']);
        m.extend_from_slice(&64u16.to_le_bytes());
        m.extend_from_slice(&1u16.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&command.to_le_bytes());
        m.extend_from_slice(&64u16.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&mid.to_le_bytes());
        m.extend_from_slice(&0xFEFFu32.to_le_bytes());
        m.extend_from_slice(&self.tree_id.to_le_bytes());
        m.extend_from_slice(&self.session_id.to_le_bytes());
        m.extend_from_slice(&[0u8; 16]);
        m.extend_from_slice(body);
        m
    }

    /// Sends one request and returns its response, `None` when the connection closed.
    pub async fn try_call(&mut self, command: u16, body: &[u8]) -> Option<Resp> {
        let m = self.message(command, body);
        self.send_frame(&m).await;
        let (_, p) = self.recv_frame().await?;
        let resp = Resp { raw: p };
        assert_eq!(resp.command(), command, "response to another command");
        Some(resp)
    }

    pub async fn call(&mut self, command: u16, body: &[u8]) -> Resp {
        self.try_call(command, body)
            .await
            .unwrap_or_else(|| panic!("connection closed on command {command}"))
    }

    // ---- request bodies ----

    pub fn negotiate_body(
        dialects: &[u16],
        guid: [u8; 16],
        security_mode: u16,
        contexts: &[(u16, Vec<u8>)],
    ) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&36u16.to_le_bytes());
        b.extend_from_slice(&(dialects.len() as u16).to_le_bytes());
        b.extend_from_slice(&security_mode.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0x7Fu32.to_le_bytes());
        b.extend_from_slice(&guid);
        let ctx_pos = b.len();
        b.extend_from_slice(&[0u8; 8]);
        for d in dialects {
            b.extend_from_slice(&d.to_le_bytes());
        }
        if dialects.contains(&0x0311) && !contexts.is_empty() {
            while !(64 + b.len()).is_multiple_of(8) {
                b.push(0);
            }
            let off = (64 + b.len()) as u32;
            b[ctx_pos..ctx_pos + 4].copy_from_slice(&off.to_le_bytes());
            b[ctx_pos + 4..ctx_pos + 6].copy_from_slice(&(contexts.len() as u16).to_le_bytes());
            for (i, (ty, data)) in contexts.iter().enumerate() {
                if i > 0 {
                    while !(64 + b.len()).is_multiple_of(8) {
                        b.push(0);
                    }
                }
                b.extend_from_slice(&ty.to_le_bytes());
                b.extend_from_slice(&(data.len() as u16).to_le_bytes());
                b.extend_from_slice(&[0u8; 4]);
                b.extend_from_slice(data);
            }
        }
        b
    }

    pub fn std_contexts() -> Vec<(u16, Vec<u8>)> {
        let mut pre = vec![1, 0, 32, 0, 1, 0];
        pre.extend_from_slice(&[7u8; 32]);
        vec![
            (1, pre),
            (2, vec![2, 0, 2, 0, 1, 0]),
            (8, vec![2, 0, 1, 0, 0, 0]),
        ]
    }

    pub fn session_setup_body(token: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&25u16.to_le_bytes());
        b.push(0);
        b.push(1);
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0x58u16.to_le_bytes());
        b.extend_from_slice(&(token.len() as u16).to_le_bytes());
        b.extend_from_slice(&0u64.to_le_bytes());
        b.extend_from_slice(token);
        b
    }

    pub fn tree_connect_body(path: &str) -> Vec<u8> {
        let p = utf16(path);
        let mut b = Vec::new();
        b.extend_from_slice(&9u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0x48u16.to_le_bytes());
        b.extend_from_slice(&(p.len() as u16).to_le_bytes());
        b.extend_from_slice(&p);
        b
    }

    pub fn create_body(name: &str, access: u32, disposition: u32, options: u32) -> Vec<u8> {
        let n = utf16(name);
        let mut b = Vec::new();
        b.extend_from_slice(&57u16.to_le_bytes());
        b.push(0);
        b.push(0);
        b.extend_from_slice(&2u32.to_le_bytes());
        b.extend_from_slice(&[0u8; 16]);
        b.extend_from_slice(&access.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&7u32.to_le_bytes());
        b.extend_from_slice(&disposition.to_le_bytes());
        b.extend_from_slice(&options.to_le_bytes());
        b.extend_from_slice(&0x78u16.to_le_bytes());
        b.extend_from_slice(&(n.len() as u16).to_le_bytes());
        b.extend_from_slice(&[0u8; 8]);
        b.extend_from_slice(&n);
        if n.is_empty() {
            b.push(0);
        }
        b
    }

    pub fn close_body(fid: [u8; 16]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&24u16.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&fid);
        b
    }

    pub fn read_body(fid: [u8; 16], offset: u64, length: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&49u16.to_le_bytes());
        b.push(0x50);
        b.push(0);
        b.extend_from_slice(&length.to_le_bytes());
        b.extend_from_slice(&offset.to_le_bytes());
        b.extend_from_slice(&fid);
        b.extend_from_slice(&[0u8; 12]);
        b.extend_from_slice(&[0u8; 4]);
        b.push(0);
        b
    }

    pub fn write_body(fid: [u8; 16], offset: u64, data: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&49u16.to_le_bytes());
        b.extend_from_slice(&0x70u16.to_le_bytes());
        b.extend_from_slice(&(data.len() as u32).to_le_bytes());
        b.extend_from_slice(&offset.to_le_bytes());
        b.extend_from_slice(&fid);
        b.extend_from_slice(&[0u8; 16]);
        b.extend_from_slice(data);
        b
    }

    pub fn query_directory_body(fid: [u8; 16], pattern: &str, out: u32) -> Vec<u8> {
        let p = utf16(pattern);
        let mut b = Vec::new();
        b.extend_from_slice(&33u16.to_le_bytes());
        b.push(37); // FileIdBothDirectoryInformation
        b.push(0);
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&fid);
        b.extend_from_slice(&0x60u16.to_le_bytes());
        b.extend_from_slice(&(p.len() as u16).to_le_bytes());
        b.extend_from_slice(&out.to_le_bytes());
        b.extend_from_slice(&p);
        b
    }

    pub fn ioctl_body(fid: [u8; 16], code: u32, input: &[u8], max_out: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&57u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&code.to_le_bytes());
        b.extend_from_slice(&fid);
        b.extend_from_slice(&0x78u32.to_le_bytes());
        b.extend_from_slice(&(input.len() as u32).to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&max_out.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(input);
        b
    }

    // ---- flows ----

    /// Negotiates the dialects given (with 3.1.1 contexts) and returns the response.
    pub async fn negotiate(&mut self, dialects: &[u16]) -> Resp {
        let body = Self::negotiate_body(dialects, [0x11; 16], 1, &Self::std_contexts());
        let r = self.call(cmd::NEGOTIATE, &body).await;
        self.dialect = r.dialect();
        r
    }

    /// Negotiates SMB 2.1 (no pre-authentication integrity, no signing key needed).
    pub async fn negotiate_21(&mut self) -> Resp {
        self.negotiate(&[0x0202, 0x0210]).await
    }

    /// NTLMv2 login (raw NTLMSSP in SESSION_SETUP): returns the final response.
    pub async fn login(&mut self, user: &str, domain: &str, password: &str) -> Resp {
        let mut c = NtlmClient::new(
            user,
            domain,
            password,
            ClientMode::NtlmV2,
            NegotiateFlags(0xe208_8297),
        );
        c.workstation = "ATTACKER-PC".into();
        let r1 = self
            .call(
                cmd::SESSION_SETUP,
                &Self::session_setup_body(&c.negotiate()),
            )
            .await;
        assert_eq!(r1.status(), status::MORE_PROCESSING, "NTLM challenge");
        self.session_id = r1.session_id();
        let auth = c
            .authenticate(&r1.security_buffer())
            .unwrap_or_else(|e| panic!("authenticate: {e}"));
        let r2 = self
            .call(cmd::SESSION_SETUP, &Self::session_setup_body(&auth))
            .await;
        if r2.status() != status::SUCCESS {
            self.session_id = 0;
        }
        r2
    }

    /// Anonymous (null) NTLM session: NEGOTIATE, then an AUTHENTICATE with no user and a
    /// one-byte LM response (MS-NLMP 3.2.5.1.2).
    pub async fn anonymous(&mut self) -> Resp {
        let mut c = NtlmClient::new("", "", "", ClientMode::NtlmV2, NegotiateFlags(0xe208_8297));
        let r1 = self
            .call(
                cmd::SESSION_SETUP,
                &Self::session_setup_body(&c.negotiate()),
            )
            .await;
        assert_eq!(r1.status(), status::MORE_PROCESSING, "NTLM challenge");
        self.session_id = r1.session_id();
        let r2 = self
            .call(
                cmd::SESSION_SETUP,
                &Self::session_setup_body(&anonymous_authenticate()),
            )
            .await;
        if r2.status() != status::SUCCESS {
            self.session_id = 0;
        }
        r2
    }

    pub async fn tree_connect(&mut self, share: &str) -> Resp {
        self.tree_connect_path(&format!("\\\\{SERVER}\\{share}"))
            .await
    }

    pub async fn tree_connect_path(&mut self, path: &str) -> Resp {
        let r = self
            .call(cmd::TREE_CONNECT, &Self::tree_connect_body(path))
            .await;
        if r.status() == status::SUCCESS {
            self.tree_id = r.tree_id();
        }
        r
    }

    pub async fn create(
        &mut self,
        name: &str,
        access: u32,
        disposition: u32,
        options: u32,
    ) -> Resp {
        self.call(
            cmd::CREATE,
            &Self::create_body(name, access, disposition, options),
        )
        .await
    }

    pub async fn close(&mut self, fid: [u8; 16]) -> Resp {
        self.call(cmd::CLOSE, &Self::close_body(fid)).await
    }

    pub async fn read(&mut self, fid: [u8; 16], offset: u64, len: u32) -> Resp {
        self.call(cmd::READ, &Self::read_body(fid, offset, len))
            .await
    }

    pub async fn write(&mut self, fid: [u8; 16], offset: u64, data: &[u8]) -> Resp {
        self.call(cmd::WRITE, &Self::write_body(fid, offset, data))
            .await
    }

    /// Lists directory `dir` of the connected tree with pattern `*`.
    pub async fn list(&mut self, dir: &str) -> Vec<String> {
        let r = self
            .create(dir, LIST_ACCESS, FILE_OPEN, DIRECTORY_FILE)
            .await;
        assert_eq!(r.status(), status::SUCCESS, "open directory {dir}");
        let fid = r.file_id();
        let q = self
            .call(
                cmd::QUERY_DIRECTORY,
                &Self::query_directory_body(fid, "*", 65_536),
            )
            .await;
        assert_eq!(q.status(), status::SUCCESS, "list {dir}");
        let names = dir_names(&q.output());
        self.close(fid).await;
        names
    }

    /// Reads a whole small file of the connected tree.
    pub async fn read_file(&mut self, name: &str) -> (u32, Vec<u8>) {
        let r = self
            .create(name, READ_ACCESS, FILE_OPEN, NON_DIRECTORY_FILE)
            .await;
        if r.status() != status::SUCCESS {
            return (r.status(), Vec::new());
        }
        let fid = r.file_id();
        let d = self.read(fid, 0, 65_536).await;
        let data = if d.status() == status::SUCCESS {
            d.read_data()
        } else {
            Vec::new()
        };
        self.close(fid).await;
        (d.status(), data)
    }
}

/// An anonymous NTLM AUTHENTICATE message: empty user, domain, workstation and NT response,
/// a one-byte LM response.
pub fn anonymous_authenticate() -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(b"NTLMSSP\0");
    m.extend_from_slice(&3u32.to_le_bytes());
    let payload = 72u32;
    // LmChallengeResponse: 1 byte at the payload.
    m.extend_from_slice(&1u16.to_le_bytes());
    m.extend_from_slice(&1u16.to_le_bytes());
    m.extend_from_slice(&payload.to_le_bytes());
    // NtChallengeResponse, DomainName, UserName, Workstation, EncryptedRandomSessionKey:
    // empty.
    for _ in 0..5 {
        m.extend_from_slice(&0u16.to_le_bytes());
        m.extend_from_slice(&0u16.to_le_bytes());
        m.extend_from_slice(&(payload + 1).to_le_bytes());
    }
    // UNICODE | REQUEST_TARGET | NTLM | ANONYMOUS | ALWAYS_SIGN | EXTENDED_SESSIONSECURITY.
    m.extend_from_slice(&0x0008_8a05u32.to_le_bytes());
    m.extend_from_slice(&[0u8; 8]); // version
    m.push(0);
    m
}

/// Parses FileIdBothDirectoryInformation entries into names.
pub fn dir_names(buf: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let e = &buf[pos..];
        let next = le32(e, 0) as usize;
        let nlen = le32(e, 60) as usize;
        out.push(from_utf16(&e[104..104 + nlen]));
        if next == 0 {
            break;
        }
        pos += next;
    }
    out
}

// ---------------------------------------------------------------------------------------------
// DCE/RPC request builders (srvsvc)
// ---------------------------------------------------------------------------------------------

pub const SRVSVC: [u8; 16] = [
    0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 0x01, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88,
];
pub const NDR: [u8; 16] = [
    0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60,
];

pub fn rpc_header(ptype: u8, call_id: u32, body: &[u8]) -> Vec<u8> {
    let mut p = vec![5, 0, ptype, 3, 0x10, 0, 0, 0];
    let len = (16 + body.len()) as u16;
    p.extend_from_slice(&len.to_le_bytes());
    p.extend_from_slice(&0u16.to_le_bytes());
    p.extend_from_slice(&call_id.to_le_bytes());
    p.extend_from_slice(body);
    p
}

pub fn srvsvc_bind() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&4280u16.to_le_bytes());
    b.extend_from_slice(&4280u16.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&[1, 0, 0, 0]);
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&[1, 0]);
    b.extend_from_slice(&SRVSVC);
    b.extend_from_slice(&3u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&NDR);
    b.extend_from_slice(&2u32.to_le_bytes());
    rpc_header(11, 1, &b)
}

fn ndr_wstr(b: &mut Vec<u8>, s: &str) {
    while !b.len().is_multiple_of(4) {
        b.push(0);
    }
    let n = (s.encode_utf16().count() + 1) as u32;
    b.extend_from_slice(&n.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&n.to_le_bytes());
    b.extend_from_slice(&utf16(s));
    b.extend_from_slice(&[0, 0]);
}

/// `NetrShareEnum` at `level`.
pub fn share_enum_request(level: u32) -> Vec<u8> {
    let mut s = Vec::new();
    s.extend_from_slice(&0x0002_0000u32.to_le_bytes());
    ndr_wstr(&mut s, &format!("\\\\{SERVER}"));
    while !s.len().is_multiple_of(4) {
        s.push(0);
    }
    for v in [level, level, 0x0002_0004, 0, 0, 0xFFFF_FFFF, 0x0002_0008, 0] {
        s.extend_from_slice(&u32::to_le_bytes(v));
    }
    let mut body = Vec::new();
    body.extend_from_slice(&(s.len() as u32).to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&15u16.to_le_bytes());
    body.extend_from_slice(&s);
    rpc_header(0, 2, &body)
}

/// Whether `haystack` contains the UTF-16LE form of `needle`.
pub fn contains_utf16(haystack: &[u8], needle: &str) -> bool {
    let n = utf16(needle);
    haystack.windows(n.len()).any(|w| w == n.as_slice())
}

// ---------------------------------------------------------------------------------------------
// RDP client
// ---------------------------------------------------------------------------------------------

/// `requestedProtocols` bits.
pub mod proto {
    pub const SSL: u32 = 0x01;
    pub const HYBRID: u32 = 0x02;
    pub const HYBRID_EX: u32 = 0x08;
}

pub fn tpkt(payload: &[u8]) -> Vec<u8> {
    let mut v = vec![3, 0];
    v.extend_from_slice(&((payload.len() + 4) as u16).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// X.224 Connection Request with an optional cookie and negotiation request.
pub fn connection_request(cookie: Option<&str>, requested: Option<u32>) -> Vec<u8> {
    let mut tpdu = vec![0, 0xe0, 0, 0, 0, 0, 0];
    if let Some(c) = cookie {
        tpdu.extend_from_slice(format!("Cookie: mstshash={c}\r\n").as_bytes());
    }
    if let Some(p) = requested {
        tpdu.extend_from_slice(&[1, 0, 8, 0]);
        tpdu.extend_from_slice(&p.to_le_bytes());
    }
    tpdu[0] = (tpdu.len() - 1) as u8;
    tpkt(&tpdu)
}

/// What the server answered to a Connection Request.
#[derive(Debug, PartialEq, Eq)]
pub enum Negotiated {
    Selected(u32),
    Failed(u32),
}

#[derive(Debug)]
struct AcceptAny(std::sync::Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// A minimal RDP client: X.224, TLS, CredSSP TSRequests.
pub struct RdpClient {
    io: Box<dyn Stream>,
}

impl RdpClient {
    pub fn over(io: Box<dyn Stream>) -> Self {
        Self { io }
    }

    pub async fn tcp(addr: SocketAddr) -> Self {
        let s = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
        Self::over(Box::new(s))
    }

    pub async fn send(&mut self, bytes: &[u8]) {
        tokio::time::timeout(IO_TIMEOUT, self.io.write_all(bytes))
            .await
            .unwrap_or_else(|_| panic!("write timed out"))
            .unwrap_or_else(|e| panic!("send: {e}"));
    }

    pub async fn read_exact(&mut self, n: usize) -> Vec<u8> {
        let mut buf = vec![0u8; n];
        tokio::time::timeout(IO_TIMEOUT, self.io.read_exact(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("read timed out"))
            .unwrap_or_else(|e| panic!("read: {e}"));
        buf
    }

    /// One TPKT packet, header included.
    pub async fn read_tpkt(&mut self) -> Vec<u8> {
        let mut pkt = self.read_exact(4).await;
        let len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        pkt.extend(self.read_exact(len - 4).await);
        pkt
    }

    /// Sends a Connection Request and reads the Connection Confirm.
    pub async fn connect(&mut self, cookie: Option<&str>, requested: u32) -> Negotiated {
        self.send(&connection_request(cookie, Some(requested)))
            .await;
        let cc = self.read_tpkt().await;
        assert_eq!(cc[5], 0xd0, "connection confirm: {cc:02x?}");
        let value = le32(&cc, 15);
        match cc[11] {
            0x02 => Negotiated::Selected(value),
            0x03 => Negotiated::Failed(value),
            other => panic!("negotiation type {other:#x}"),
        }
    }

    /// Upgrades to TLS (the server's certificate is not checked).
    pub async fn starttls(self) -> Self {
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap_or_else(|e| panic!("{e}"))
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(AcceptAny(provider)))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
        let name = rustls::pki_types::ServerName::try_from("fs-store-012.retail.example")
            .unwrap_or_else(|e| panic!("{e}"))
            .to_owned();
        let tls = tokio::time::timeout(IO_TIMEOUT, connector.connect(name, self.io))
            .await
            .unwrap_or_else(|_| panic!("TLS handshake timed out"))
            .unwrap_or_else(|e| panic!("TLS handshake: {e}"));
        Self::over(Box::new(tls))
    }

    /// One DER TLV (a TSRequest).
    pub async fn read_der(&mut self) -> Vec<u8> {
        let mut raw = self.read_exact(2).await;
        let len = if raw[1] & 0x80 == 0 {
            raw[1] as usize
        } else {
            let n = (raw[1] & 0x7f) as usize;
            let lb = self.read_exact(n).await;
            raw.extend_from_slice(&lb);
            lb.iter().fold(0usize, |a, &b| a * 256 + b as usize)
        };
        raw.extend(self.read_exact(len).await);
        raw
    }

    pub async fn read_ts_request(&mut self) -> rsh_proto_rdp::codec::credssp::TsRequest {
        rsh_proto_rdp::codec::credssp::decode_ts_request(&self.read_der().await)
            .unwrap_or_else(|e| panic!("TSRequest: {e:?}"))
    }

    pub async fn send_ts_request(&mut self, req: &rsh_proto_rdp::codec::credssp::TsRequest) {
        use rsh_proto_rdp::codec::credssp;
        let bytes = credssp::encode_ts_request(
            req,
            &credssp::TsRequestEncoding {
                length_form: rsh_proto_rdp::codec::ber::LengthForm::Minimal,
                error_code: credssp::ErrorCodeEncoding::Signed,
            },
        )
        .unwrap_or_else(|e| panic!("encode: {e:?}"));
        self.send(&bytes).await;
    }

    /// Whether the server closed the connection within `wait`.
    pub async fn closed_within(&mut self, wait: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let mut chunk = [0u8; 4096];
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(left, self.io.read(&mut chunk)).await {
                Err(_) => return false,
                Ok(Ok(0)) | Ok(Err(_)) => return true,
                Ok(Ok(_)) => {}
            }
        }
    }

    /// CredSSP with real NTLMv2 up to the AUTHENTICATE leg (with a public-key binding the
    /// server cannot verify, so the exchange ends after the credential is judged).
    pub async fn nla(&mut self, user: &str, domain: &str, password: &str) {
        use rsh_proto_rdp::codec::credssp::TsRequest;
        let mut c = NtlmClient::new(
            user,
            domain,
            password,
            ClientMode::NtlmV2,
            NegotiateFlags(0xe208_8297),
        );
        c.workstation = "ATTACKER-PC".into();
        self.send_ts_request(&TsRequest {
            version: 6,
            nego_tokens: vec![c.negotiate()],
            ..TsRequest::default()
        })
        .await;
        let challenge = self.read_ts_request().await;
        let token = challenge
            .nego_tokens
            .first()
            .cloned()
            .unwrap_or_else(|| panic!("no challenge token: {challenge:?}"));
        let auth = c
            .authenticate(&token)
            .unwrap_or_else(|e| panic!("authenticate: {e}"));
        self.send_ts_request(&TsRequest {
            version: 6,
            nego_tokens: vec![auth],
            pub_key_auth: Some(vec![0x5a; 48]),
            client_nonce: Some(vec![0xa5; 32]),
            ..TsRequest::default()
        })
        .await;
    }
}

/// `rshoney.rdp` events of `phase`.
pub fn rdp_events<'a>(v: &'a [serde_json::Value], phase: &str) -> Vec<&'a serde_json::Value> {
    of_dataset(v, "rshoney.rdp")
        .into_iter()
        .filter(|e| str_at(e, "/rshoney/rdp/phase") == phase)
        .collect()
}

/// A farm serving the RDP surface with `rdp_service` (a file of the fixture directory).
pub async fn rdp_farm(rdp_service: &'static str) -> Farm {
    windows_farm_with(rdp_surfaces(), "illustrative-smb-service.yaml", move |c| {
        if let Some(m) = c.catalog.descriptors.get_mut("rdp") {
            m.insert("illustrative-gateway".into(), fixtures().join(rdp_service));
        }
    })
    .await
}
