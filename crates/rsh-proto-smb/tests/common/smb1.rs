//! A minimal SMB1 client for the engine tests: extended-security session setup, the file
//! commands and message signing, built byte by byte independently of the engine's encoders.

use md5::{Digest, Md5};

use super::{Client, HONEY_KEY, le16, le32, utf16};

pub const NEGOTIATE: u8 = 0x72;
pub const SESSION_SETUP: u8 = 0x73;
pub const TREE_CONNECT: u8 = 0x75;
pub const CREATE_DIRECTORY: u8 = 0x00;
pub const DELETE_DIRECTORY: u8 = 0x01;
pub const CLOSE: u8 = 0x04;
pub const FLUSH: u8 = 0x05;
pub const DELETE: u8 = 0x06;
pub const RENAME: u8 = 0x07;
pub const QUERY_INFORMATION: u8 = 0x08;
pub const CHECK_DIRECTORY: u8 = 0x10;
pub const LOCKING: u8 = 0x24;
pub const READ: u8 = 0x2E;
pub const TRANSACTION: u8 = 0x25;
pub const TRANSACTION_SECONDARY: u8 = 0x26;
pub const TRANSACTION2: u8 = 0x32;
pub const TRANSACTION2_SECONDARY: u8 = 0x33;
pub const NT_TRANSACT: u8 = 0xA0;
pub const NT_TRANSACT_SECONDARY: u8 = 0xA1;
pub const NT_CREATE: u8 = 0xA2;

/// Unicode strings, NT status codes, extended security and long names.
const FLAGS2: u16 = 0xC801;
const FLAGS2_SIGNATURE: u16 = 0x0004;

/// State of one SMB1 session on top of the framing of [`Client`].
pub struct Smb1 {
    pub uid: u16,
    pub tid: u16,
    mid: u16,
    /// Sequence number of the next request, when the client signs.
    pub seq: Option<u32>,
}

impl Smb1 {
    pub fn new() -> Self {
        Self {
            uid: 0,
            tid: 0,
            mid: 0,
            seq: None,
        }
    }

    /// A request: header, `words`, then `bytes` built from the offset they start at.
    pub fn message(&mut self, command: u8, words: &[u8], bytes: &[u8], signing: bool) -> Vec<u8> {
        self.mid = self.mid.wrapping_add(1);
        let mut m = vec![0xFF, b'S', b'M', b'B', command, 0, 0, 0, 0, 0x18];
        let flags2 = if signing {
            FLAGS2 | FLAGS2_SIGNATURE
        } else {
            FLAGS2
        };
        m.extend_from_slice(&flags2.to_le_bytes());
        m.resize(24, 0);
        m.extend_from_slice(&self.tid.to_le_bytes());
        m.extend_from_slice(&1u16.to_le_bytes());
        m.extend_from_slice(&self.uid.to_le_bytes());
        m.extend_from_slice(&self.mid.to_le_bytes());
        m.push((words.len() / 2) as u8);
        m.extend_from_slice(words);
        m.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
        m.extend_from_slice(bytes);
        m
    }

    /// Sends one request and returns the response, signing and verifying when a session
    /// signs.
    pub async fn call(
        &mut self,
        c: &mut Client,
        command: u8,
        words: &[u8],
        bytes: &[u8],
    ) -> Vec<u8> {
        let mut m = self.message(command, words, bytes, self.seq.is_some());
        let expect = self.seq.map(|seq| {
            sign(&mut m, seq);
            self.seq = Some(seq + 2);
            seq + 1
        });
        c.send_frame(&m).await;
        let (_, r) = c
            .recv_frame()
            .await
            .unwrap_or_else(|| panic!("connection closed"));
        assert_eq!(r[4], command);
        if let Some(seq) = expect {
            let mut copy = r.clone();
            sign(&mut copy, seq);
            assert_eq!(copy[14..22], r[14..22], "response signature");
        }
        r
    }

    pub async fn negotiate(&mut self, c: &mut Client) {
        let r = self.call(c, NEGOTIATE, &[], b"\x02NT LM 0.12\0").await;
        assert_eq!(status(&r), 0);
        assert_eq!(le16(&r, 33), 0, "dialect index");
    }

    pub fn setup_parts(token: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut w = vec![0xFF, 0, 0, 0];
        w.extend_from_slice(&16644u16.to_le_bytes());
        w.extend_from_slice(&50u16.to_le_bytes());
        w.extend_from_slice(&0u16.to_le_bytes());
        w.extend_from_slice(&0u32.to_le_bytes());
        w.extend_from_slice(&(token.len() as u16).to_le_bytes());
        w.extend_from_slice(&0u32.to_le_bytes());
        w.extend_from_slice(&0x8000_00D4u32.to_le_bytes());
        let mut bytes = token.to_vec();
        // The strings start on an even offset from the header.
        if (32 + 1 + w.len() + 2 + bytes.len()) % 2 == 1 {
            bytes.push(0);
        }
        bytes.extend_from_slice(&utf16("Unix\0Samba\0"));
        (w, bytes)
    }

    /// Logs the honey account on; with `signing` the client asks for signatures and, from
    /// then on, signs and checks every message.
    pub async fn login(&mut self, c: &mut Client, signing: bool) {
        let (w, b) = Self::setup_parts(b"hello");
        let m = self.message(SESSION_SETUP, &w, &b, signing);
        c.send_frame(&m).await;
        let (_, r) = c.recv_frame().await.unwrap_or_else(|| panic!("setup"));
        assert_eq!(status(&r), 0xC000_0016, "more processing required");
        self.uid = le16(&r, 28);
        let token = format!("user:{}:{}", super::HONEY_USER, super::HONEY_PASS);
        let (w, b) = Self::setup_parts(token.as_bytes());
        let m = self.message(SESSION_SETUP, &w, &b, signing);
        c.send_frame(&m).await;
        let (_, r) = c.recv_frame().await.unwrap_or_else(|| panic!("setup"));
        assert_eq!(status(&r), 0);
        if signing {
            // The response that activates signing is number 1.
            let mut copy = r.clone();
            sign(&mut copy, 1);
            assert_eq!(copy[14..22], r[14..22], "activation signature");
            self.seq = Some(2);
        }
    }

    /// The words and bytes of `TREE_CONNECT_ANDX`, for a block at an even offset.
    pub fn tree_parts(share: &str) -> (Vec<u8>, Vec<u8>) {
        let mut w = vec![0xFF, 0, 0, 0];
        w.extend_from_slice(&0u16.to_le_bytes());
        w.extend_from_slice(&1u16.to_le_bytes());
        // Password (one byte) puts the path on an even offset.
        let mut b = vec![0u8];
        b.extend_from_slice(&utf16(&format!("\\\\FS-STORE-012\\{share}\0")));
        b.extend_from_slice(b"?????\0");
        (w, b)
    }

    pub async fn tree_connect(&mut self, c: &mut Client, share: &str) {
        let (w, b) = Self::tree_parts(share);
        let r = self.call(c, TREE_CONNECT, &w, &b).await;
        assert_eq!(status(&r), 0);
        self.tid = le16(&r, 24);
    }

    /// The words and bytes of `NT_CREATE_ANDX`, for a block at an even offset.
    pub fn create_parts(
        name: &str,
        access: u32,
        disposition: u32,
        options: u32,
    ) -> (Vec<u8>, Vec<u8>) {
        let n = utf16(name);
        let mut w = vec![0xFF, 0, 0, 0, 0];
        w.extend_from_slice(&(n.len() as u16).to_le_bytes());
        for v in [0, 0, access] {
            w.extend_from_slice(&u32::to_le_bytes(v));
        }
        w.extend_from_slice(&0u64.to_le_bytes());
        for v in [0x80, 7, disposition, options, 2] {
            w.extend_from_slice(&u32::to_le_bytes(v));
        }
        w.push(0);
        let mut b = vec![0u8];
        b.extend_from_slice(&n);
        b.extend_from_slice(&[0, 0]);
        (w, b)
    }

    /// `NT_CREATE_ANDX`; the FID on success.
    pub async fn create(
        &mut self,
        c: &mut Client,
        name: &str,
        access: u32,
        disposition: u32,
        options: u32,
    ) -> Result<u16, u32> {
        let (w, b) = Self::create_parts(name, access, disposition, options);
        let r = self.call(c, NT_CREATE, &w, &b).await;
        match status(&r) {
            0 => Ok(le16(&r, 38)),
            s => Err(s),
        }
    }

    /// The words of `READ_ANDX`.
    pub fn read_words(fid: u16, offset: u32, max: u16) -> Vec<u8> {
        let mut w = vec![0xFF, 0, 0, 0];
        w.extend_from_slice(&fid.to_le_bytes());
        w.extend_from_slice(&offset.to_le_bytes());
        w.extend_from_slice(&max.to_le_bytes());
        w.extend_from_slice(&[0; 8]);
        w
    }

    /// The words of `CLOSE`.
    pub fn close_words(fid: u16) -> Vec<u8> {
        let mut w = fid.to_le_bytes().to_vec();
        w.extend_from_slice(&0u32.to_le_bytes());
        w
    }

    /// One message of the given commands, each follow-on on an even offset and linked from
    /// the block before it.
    pub fn chain(&mut self, blocks: &[(u8, Vec<u8>, Vec<u8>)], signing: bool) -> Vec<u8> {
        let (command, words, bytes) = &blocks[0];
        let mut m = self.message(*command, words, bytes, signing);
        let mut previous = 32;
        for (command, words, bytes) in &blocks[1..] {
            if m.len() % 2 == 1 {
                m.push(0);
            }
            let at = m.len();
            m[previous + 1] = *command;
            m[previous + 3..previous + 5].copy_from_slice(&(at as u16).to_le_bytes());
            m.push((words.len() / 2) as u8);
            m.extend_from_slice(words);
            m.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
            m.extend_from_slice(bytes);
            previous = at;
        }
        m
    }

    /// Sends a message built by [`Smb1::chain`] and returns its one response.
    pub async fn send_chain(
        &mut self,
        c: &mut Client,
        blocks: &[(u8, Vec<u8>, Vec<u8>)],
    ) -> Vec<u8> {
        let mut m = self.chain(blocks, self.seq.is_some());
        let expect = self.seq.map(|seq| {
            sign(&mut m, seq);
            self.seq = Some(seq + 2);
            seq + 1
        });
        c.send_frame(&m).await;
        let (_, r) = c
            .recv_frame()
            .await
            .unwrap_or_else(|| panic!("connection closed"));
        if let Some(seq) = expect {
            let mut copy = r.clone();
            sign(&mut copy, seq);
            assert_eq!(copy[14..22], r[14..22], "response signature");
        }
        r
    }

    pub async fn close(&mut self, c: &mut Client, fid: u16) -> u32 {
        status(&self.call(c, CLOSE, &Self::close_words(fid), &[]).await)
    }

    /// The bytes of a command that takes names: each behind its format byte.
    pub fn names(words: usize, names: &[&str]) -> Vec<u8> {
        let start = 32 + 1 + words * 2 + 2;
        let mut b = Vec::new();
        for name in names {
            b.push(4);
            if (start + b.len()) % 2 == 1 {
                b.push(0);
            }
            b.extend_from_slice(&utf16(name));
            b.extend_from_slice(&[0, 0]);
        }
        b
    }

    /// A command on one or two names; `DELETE` and `RENAME` carry `SearchAttributes`.
    pub async fn path(&mut self, c: &mut Client, command: u8, names: &[&str]) -> u32 {
        let words: &[u8] = if command == DELETE || command == RENAME {
            &[0, 0]
        } else {
            &[]
        };
        let b = Self::names(words.len() / 2, names);
        status(&self.call(c, command, words, &b).await)
    }

    /// The words and bytes of a `TRANSACTION2` subcommand.
    pub fn trans2(subcommand: u16, params: &[u8], data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        Self::trans2_first(subcommand, (params.len(), data.len()), params, data)
    }

    /// The primary request of a `TRANSACTION2` that carries only the first `params` and
    /// `data` of `totals` bytes.
    pub fn trans2_first(
        subcommand: u16,
        totals: (usize, usize),
        params: &[u8],
        data: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        // Header, word count, 15 words, byte count.
        let start = 32 + 1 + 30 + 2;
        let param_at = (start + 3) & !3;
        let data_at = (param_at + params.len() + 3) & !3;
        let mut w = Vec::new();
        for v in [totals.0 as u16, totals.1 as u16, 1024, 4096] {
            w.extend_from_slice(&v.to_le_bytes());
        }
        w.extend_from_slice(&[0; 10]);
        for v in [
            params.len() as u16,
            param_at as u16,
            data.len() as u16,
            data_at as u16,
        ] {
            w.extend_from_slice(&v.to_le_bytes());
        }
        w.extend_from_slice(&[1, 0]);
        w.extend_from_slice(&subcommand.to_le_bytes());
        let mut b = vec![0u8; param_at - start];
        b.extend_from_slice(params);
        b.resize(data_at - start, 0);
        b.extend_from_slice(data);
        (w, b)
    }

    /// A `TRANSACTION2_SECONDARY` with `params` and `data` at their displacements.
    pub fn trans2_more(
        totals: (usize, usize),
        params: (usize, &[u8]),
        data: (usize, &[u8]),
    ) -> (Vec<u8>, Vec<u8>) {
        let start = 32 + 1 + 18 + 2;
        let param_at = (start + 3) & !3;
        let data_at = (param_at + params.1.len() + 3) & !3;
        let mut w = Vec::new();
        for v in [
            totals.0,
            totals.1,
            params.1.len(),
            param_at,
            params.0,
            data.1.len(),
            data_at,
            data.0,
            0xFFFF,
        ] {
            w.extend_from_slice(&(v as u16).to_le_bytes());
        }
        let mut b = vec![0u8; param_at - start];
        b.extend_from_slice(params.1);
        b.resize(data_at - start, 0);
        b.extend_from_slice(data.1);
        (w, b)
    }

    /// The primary request of a `TRANSACTION` on a named pipe (`TransactNmPipe`) carrying only
    /// the first `data` of `total` bytes.
    pub fn transact_pipe(fid: u16, total: usize, data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let name = utf16("\\PIPE\\\0");
        // Header, word count, 16 words, byte count, one pad and the name.
        let data_at = (32 + 1 + 32 + 2 + 1 + name.len() + 3) & !3;
        let mut w = Vec::new();
        for v in [0, total as u16, 0, 4280] {
            w.extend_from_slice(&v.to_le_bytes());
        }
        w.extend_from_slice(&[0; 10]);
        for v in [0, 0, data.len() as u16, data_at as u16] {
            w.extend_from_slice(&v.to_le_bytes());
        }
        w.extend_from_slice(&[2, 0]);
        w.extend_from_slice(&0x0026u16.to_le_bytes());
        w.extend_from_slice(&fid.to_le_bytes());
        let mut b = vec![0u8];
        b.extend_from_slice(&name);
        b.resize(data_at - (32 + 1 + w.len() + 2), 0);
        b.extend_from_slice(data);
        (w, b)
    }

    /// A `TRANSACTION_SECONDARY` with `data` at its displacement.
    pub fn transact_more(total: usize, at: usize, data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let data_at = (32 + 1 + 16 + 2 + 3) & !3;
        let mut w = Vec::new();
        for v in [0, total, 0, 0, 0, data.len(), data_at, at] {
            w.extend_from_slice(&(v as u16).to_le_bytes());
        }
        let mut b = vec![0u8; data_at - (32 + 1 + w.len() + 2)];
        b.extend_from_slice(data);
        (w, b)
    }

    /// The words and bytes of a whole `NT_TRANSACT` function.
    pub fn nt_transact(
        function: u16,
        setup: &[u16],
        params: &[u8],
        data: &[u8],
        max_data: u32,
    ) -> (Vec<u8>, Vec<u8>) {
        // Header, word count, 19 words and the setup, byte count.
        let start = 32 + 1 + 38 + setup.len() * 2 + 2;
        let param_at = (start + 3) & !3;
        let data_at = (param_at + params.len() + 3) & !3;
        let mut w = vec![0, 0, 0];
        for v in [
            params.len() as u32,
            data.len() as u32,
            1024,
            max_data,
            params.len() as u32,
            param_at as u32,
            data.len() as u32,
            data_at as u32,
        ] {
            w.extend_from_slice(&v.to_le_bytes());
        }
        w.push(setup.len() as u8);
        w.extend_from_slice(&function.to_le_bytes());
        for v in setup {
            w.extend_from_slice(&v.to_le_bytes());
        }
        let mut b = vec![0u8; param_at - start];
        b.extend_from_slice(params);
        b.resize(data_at - start, 0);
        b.extend_from_slice(data);
        (w, b)
    }

    /// A further message of the last request: it keeps the `MID`.
    pub fn follow_up(&mut self, command: u8, words: &[u8], bytes: &[u8]) -> Vec<u8> {
        let signing = self.seq.is_some();
        self.mid = self.mid.wrapping_sub(1);
        self.message(command, words, bytes, signing)
    }
}

/// The parameter and data blocks of an `NT_TRANSACT` response.
pub fn nt_blocks(r: &[u8]) -> (&[u8], &[u8]) {
    assert_eq!(r[32], 18);
    let part = |count: usize, offset: usize| {
        let (count, offset) = (le32(r, count) as usize, le32(r, offset) as usize);
        &r[offset..offset + count]
    };
    (part(44, 48), part(56, 60))
}

/// The NT status of a response.
pub fn status(r: &[u8]) -> u32 {
    le32(r, 5)
}

/// Writes the signature of message number `seq` into `m` (MS-CIFS 3.1.4.1).
pub fn sign(m: &mut [u8], seq: u32) {
    let mut field = [0u8; 8];
    field[..4].copy_from_slice(&seq.to_le_bytes());
    m[14..22].copy_from_slice(&field);
    let mut md5 = Md5::new();
    md5.update(HONEY_KEY);
    md5.update(&*m);
    let out = md5.finalize();
    m[14..22].copy_from_slice(&out[..8]);
}

/// The blocks of a response: each command and where its `WordCount` is.
pub fn blocks(r: &[u8]) -> Vec<(u8, usize)> {
    let mut out = vec![(r[4], 32)];
    let (mut command, mut at) = (r[4], 32);
    while matches!(command, 0x24 | 0x2E | 0x2F | 0x73 | 0x74 | 0x75 | 0xA2)
        && r[at] >= 2
        && r[at + 1] != 0xFF
    {
        command = r[at + 1];
        let next = usize::from(le16(r, at + 3));
        assert!(next > at && next < r.len(), "AndXOffset {next}");
        at = next;
        out.push((command, at));
    }
    out
}
