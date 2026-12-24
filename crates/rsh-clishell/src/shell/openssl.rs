//! The parts of `openssl` that droppers and persistence scripts use: `passwd` (the MD5 and
//! SHA crypt schemes), digests, base64, `rand` and `version`. Texts and the list of
//! subcommands come from the dialect; other subcommands are misses.

use std::collections::BTreeMap;

use base64::Engine as _;
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

use super::builtins::x1;
use super::engine::{Outcome, ShellEngine};
use super::octets;
use crate::event::MissReason;

/// The longest password `openssl passwd` reads.
const MAX_PASSWORD: usize = 256;
/// The most rounds computed for one hash; a request for more is a miss.
const MAX_ROUNDS: u64 = 100_000;
const CRYPT64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// `n` characters of the value of three bytes, least significant first.
fn crypt64(out: &mut String, high: u8, middle: u8, low: u8, n: usize) {
    let mut v = (u32::from(high) << 16) | (u32::from(middle) << 8) | u32::from(low);
    for _ in 0..n {
        out.push(
            CRYPT64
                .get((v & 63) as usize)
                .copied()
                .map_or('.', char::from),
        );
        v >>= 6;
    }
}

/// The first `len` bytes of `source` repeated.
fn repeat_to(source: &[u8], len: usize) -> Vec<u8> {
    source.iter().copied().cycle().take(len).collect()
}

/// `crypt(3)` with MD5: `$1$salt$…` (or `$apr1$`); the salt is cut to eight bytes.
pub(super) fn md5_crypt(magic: &str, password: &[u8], salt: &[u8]) -> String {
    let salt = salt.get(..8).unwrap_or(salt);
    let mut ctx = Md5::new();
    ctx.update(password);
    ctx.update(magic.as_bytes());
    ctx.update(salt);
    let mut alt = Md5::new();
    alt.update(password);
    alt.update(salt);
    alt.update(password);
    let alt = alt.finalize();
    ctx.update(repeat_to(&alt, password.len()));
    let mut bits = password.len();
    while bits != 0 {
        if bits & 1 == 1 {
            ctx.update([0u8]);
        } else {
            ctx.update(password.get(..1).unwrap_or_default());
        }
        bits >>= 1;
    }
    let mut result = ctx.finalize();
    for i in 0..1000u32 {
        let mut c = Md5::new();
        if i & 1 == 1 {
            c.update(password);
        } else {
            c.update(result);
        }
        if i % 3 != 0 {
            c.update(salt);
        }
        if i % 7 != 0 {
            c.update(password);
        }
        if i & 1 == 1 {
            c.update(result);
        } else {
            c.update(password);
        }
        result = c.finalize();
    }
    let r: [u8; 16] = result.into();
    let mut hash = String::new();
    for (a, b, c) in [(0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)] {
        crypt64(&mut hash, r[a], r[b], r[c], 4);
    }
    crypt64(&mut hash, 0, 0, r[11], 2);
    format!("{magic}{}${hash}", String::from_utf8_lossy(salt))
}

/// The byte order of a SHA crypt's output, three bytes to four characters.
const ORDER_256: [[usize; 3]; 10] = [
    [0, 10, 20],
    [21, 1, 11],
    [12, 22, 2],
    [3, 13, 23],
    [24, 4, 14],
    [15, 25, 5],
    [6, 16, 26],
    [27, 7, 17],
    [18, 28, 8],
    [9, 19, 29],
];
const ORDER_512: [[usize; 3]; 21] = [
    [0, 21, 42],
    [22, 43, 1],
    [44, 2, 23],
    [3, 24, 45],
    [25, 46, 4],
    [47, 5, 26],
    [6, 27, 48],
    [28, 49, 7],
    [50, 8, 29],
    [9, 30, 51],
    [31, 52, 10],
    [53, 11, 32],
    [12, 33, 54],
    [34, 55, 13],
    [56, 14, 35],
    [15, 36, 57],
    [37, 58, 16],
    [59, 17, 38],
    [18, 39, 60],
    [40, 61, 19],
    [62, 20, 41],
];

fn sha_rounds<H: Digest>(password: &[u8], salt: &[u8], rounds: u64) -> Vec<u8> {
    let mut b = H::new();
    b.update(password);
    b.update(salt);
    b.update(password);
    let b = b.finalize();
    let mut a = H::new();
    a.update(password);
    a.update(salt);
    a.update(repeat_to(&b, password.len()));
    let mut bits = password.len();
    while bits != 0 {
        if bits & 1 == 1 {
            a.update(&b);
        } else {
            a.update(password);
        }
        bits >>= 1;
    }
    let mut a = a.finalize().to_vec();
    let mut dp = H::new();
    for _ in 0..password.len() {
        dp.update(password);
    }
    let p = repeat_to(&dp.finalize(), password.len());
    let mut ds = H::new();
    for _ in 0..16 + usize::from(a.first().copied().unwrap_or(0)) {
        ds.update(salt);
    }
    let s = repeat_to(&ds.finalize(), salt.len());
    for i in 0..rounds {
        let mut c = H::new();
        if i & 1 == 1 {
            c.update(&p);
        } else {
            c.update(&a);
        }
        if i % 3 != 0 {
            c.update(&s);
        }
        if i % 7 != 0 {
            c.update(&p);
        }
        if i & 1 == 1 {
            c.update(&a);
        } else {
            c.update(&p);
        }
        a = c.finalize().to_vec();
    }
    a
}

/// `crypt(3)` with SHA-256 (`wide` false) or SHA-512: `$5$` and `$6$`. `rounds` is what the
/// salt named, already clamped by the caller; the salt is cut to sixteen bytes.
pub(super) fn sha_crypt(wide: bool, password: &[u8], salt: &[u8], rounds: Option<u64>) -> String {
    let salt = salt.get(..16).unwrap_or(salt);
    let count = rounds.unwrap_or(5000).min(MAX_ROUNDS);
    let digest = if wide {
        sha_rounds::<Sha512>(password, salt, count)
    } else {
        sha_rounds::<Sha256>(password, salt, count)
    };
    let at = |i: usize| digest.get(i).copied().unwrap_or(0);
    let mut hash = String::new();
    if wide {
        for [a, b, c] in ORDER_512 {
            crypt64(&mut hash, at(a), at(b), at(c), 4);
        }
        crypt64(&mut hash, 0, 0, at(63), 2);
    } else {
        for [a, b, c] in ORDER_256 {
            crypt64(&mut hash, at(a), at(b), at(c), 4);
        }
        crypt64(&mut hash, 0, at(31), at(30), 3);
    }
    let magic = if wide { "6" } else { "5" };
    let named = rounds.map_or_else(String::new, |r| format!("rounds={r}$"));
    format!("${magic}${named}{}${hash}", String::from_utf8_lossy(salt))
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// The digest `openssl` computes for `algorithm` and the name it prints for it.
fn digest(algorithm: &str, data: &[u8]) -> Option<(&'static str, String)> {
    Some(match algorithm {
        "md5" => ("MD5", hex(&Md5::digest(data))),
        "sha1" => ("SHA1", hex(&Sha1::digest(data))),
        "sha256" => ("SHA2-256", hex(&Sha256::digest(data))),
        "sha512" => ("SHA2-512", hex(&Sha512::digest(data))),
        _ => return None,
    })
}

impl ShellEngine {
    /// `openssl SUBCOMMAND …`.
    pub(super) fn b_openssl(
        &mut self,
        name: &str,
        args: &[String],
        stdin: Option<Vec<u8>>,
    ) -> Outcome {
        let mut o = Outcome::default();
        let Some((sub, rest)) = args.split_first() else {
            o.missing = Some(MissReason::UnsupportedArguments);
            return o;
        };
        let data = stdin.unwrap_or_default();
        match sub.as_str() {
            "version" if rest.is_empty() => {
                self.say(&mut o, name, "version", BTreeMap::new(), 0, true, false);
            }
            "passwd" => return self.openssl_passwd(name, rest, &data),
            "md5" | "sha1" | "sha256" | "sha512" => {
                return self.openssl_digest(name, Some(sub), rest, data);
            }
            "dgst" => return self.openssl_digest(name, None, rest, data),
            "base64" => return self.openssl_base64(name, rest, data),
            "enc" if rest.iter().any(|a| a == "-base64" || a == "-a") => {
                let rest: Vec<String> = rest
                    .iter()
                    .filter(|a| *a != "-base64" && *a != "-a")
                    .cloned()
                    .collect();
                return self.openssl_base64(name, &rest, data);
            }
            "rand" => return self.openssl_rand(name, rest),
            _ => {
                let known = self
                    .d
                    .option(name, "commands")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|c| c.iter().any(|v| v.as_str() == Some(sub)));
                if known {
                    o.missing = Some(MissReason::UnsupportedArguments);
                } else {
                    self.say(
                        &mut o,
                        name,
                        "invalid_command",
                        x1("command", sub.clone()),
                        1,
                        true,
                        true,
                    );
                }
            }
        }
        o
    }

    fn openssl_passwd(&mut self, name: &str, args: &[String], input: &[u8]) -> Outcome {
        let mut o = Outcome::default();
        let (mut scheme, mut salt, mut from_stdin) = ('1', None, false);
        let mut words = Vec::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "-1" => scheme = '1',
                "-apr1" => scheme = 'a',
                "-5" => scheme = '5',
                "-6" => scheme = '6',
                "-salt" => salt = it.next().cloned(),
                "-stdin" => from_stdin = true,
                s if s.starts_with('-') => return self.bad_option(name, s),
                s => words.push(octets::encode(s).into_owned()),
            }
        }
        if from_stdin {
            words.extend(input.split(|b| *b == b'\n').map(<[u8]>::to_vec).take(64));
            if input.ends_with(b"\n") {
                words.pop();
            }
        }
        if words.is_empty() {
            // The password is asked for at a prompt that is not emulated.
            o.missing = Some(MissReason::UnsupportedArguments);
            return o;
        }
        for word in words.iter().take(64) {
            let password = word.get(..MAX_PASSWORD).unwrap_or(word);
            let salt: Vec<u8> = match &salt {
                Some(s) => octets::encode(s).into_owned(),
                None => {
                    let mut random = [0u8; 16];
                    self.ctx.env.fill_random(&mut random);
                    let n = if matches!(scheme, '5' | '6') { 16 } else { 8 };
                    random
                        .iter()
                        .take(n)
                        .map(|b| CRYPT64.get(usize::from(*b & 63)).copied().unwrap_or(b'.'))
                        .collect()
                }
            };
            let line = match scheme {
                '1' | 'a' => {
                    if !self.ctx.meter.work(200_000) {
                        return o;
                    }
                    let magic = if scheme == '1' { "$1$" } else { "$apr1$" };
                    md5_crypt(magic, password, &salt)
                }
                _ => {
                    let (rounds, salt) = match salt.strip_prefix(b"rounds=") {
                        Some(rest) => {
                            let end = rest.iter().position(|b| *b == b'$').unwrap_or(rest.len());
                            let n = octets::decode(rest.get(..end).unwrap_or_default())
                                .parse::<u64>()
                                .ok()
                                .map(|n| n.clamp(1000, 999_999_999));
                            (n, rest.get(end.saturating_add(1)..).unwrap_or_default())
                        }
                        None => (None, salt.as_slice()),
                    };
                    if rounds.is_some_and(|r| r > MAX_ROUNDS) {
                        o.missing = Some(MissReason::UnsupportedArguments);
                        return o;
                    }
                    let cost = rounds
                        .unwrap_or(5000)
                        .saturating_mul(64 + password.len() as u64)
                        / 8;
                    if !self.ctx.meter.work(cost) {
                        return o;
                    }
                    if salt.is_empty() {
                        // As OpenSSL answers an empty salt for these two.
                        "<NULL>".to_owned()
                    } else {
                        sha_crypt(scheme == '6', password, salt, rounds)
                    }
                }
            };
            o.stdout.extend_from_slice(&octets::encode(&line));
            o.stdout.push(b'\n');
        }
        o
    }

    fn openssl_digest(
        &mut self,
        name: &str,
        algorithm: Option<&str>,
        args: &[String],
        stdin: Vec<u8>,
    ) -> Outcome {
        let mut o = Outcome::default();
        let mut named = algorithm.map(str::to_owned);
        let mut files = Vec::new();
        for a in args {
            match a.strip_prefix('-') {
                Some(flag) if digest(flag, b"").is_some() => named = Some(flag.to_owned()),
                Some(_) => return self.bad_option(name, a),
                None => files.push(a.clone()),
            }
        }
        // `dgst` without a digest is SHA-256 under its short name.
        let bare = named.is_none();
        let algorithm = named.unwrap_or_else(|| "sha256".to_owned());
        let inputs: Vec<(String, Result<Vec<u8>, ()>)> = if files.is_empty() {
            vec![("stdin".to_owned(), Ok(stdin))]
        } else {
            files
                .into_iter()
                .take(64)
                .map(|f| {
                    let data = self.read_file(&f).map_err(|_| ());
                    (f, data)
                })
                .collect()
        };
        for (file, data) in inputs {
            let Ok(data) = data else {
                self.fail(&mut o, name, "no_such_file", x1("path", file), 1);
                continue;
            };
            if !self.ctx.meter.work(64 + data.len() as u64 / 8) {
                break;
            }
            let Some((label, value)) = digest(&algorithm, &data) else {
                o.missing = Some(MissReason::UnsupportedArguments);
                break;
            };
            let label = if bare { "SHA256" } else { label };
            let line = format!("{label}({file})= {value}\n");
            o.stdout.extend_from_slice(&octets::encode(&line));
        }
        o
    }

    fn openssl_base64(&mut self, name: &str, args: &[String], stdin: Vec<u8>) -> Outcome {
        let mut o = Outcome::default();
        let (mut decode, mut single, mut input, mut output) = (false, false, None, None);
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "-d" => decode = true,
                "-e" => decode = false,
                "-A" => single = true,
                "-in" => input = it.next().cloned(),
                "-out" => output = it.next().cloned(),
                s => return self.bad_option(name, s),
            }
        }
        let data = match &input {
            Some(f) => match self.read_file(f) {
                Ok(d) => d,
                Err(_) => {
                    self.fail(&mut o, name, "no_such_file", x1("path", f.clone()), 1);
                    return o;
                }
            },
            None => stdin,
        };
        if !self.ctx.meter.work(64 + data.len() as u64 / 8)
            || !self.ctx.meter.build(data.len().saturating_mul(2))
        {
            return o;
        }
        let result = if decode {
            let clean: Vec<u8> = data
                .into_iter()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            base64::engine::general_purpose::STANDARD
                .decode(clean)
                .unwrap_or_default()
        } else {
            let text = base64::engine::general_purpose::STANDARD.encode(&data);
            let mut out = Vec::new();
            if single {
                out.extend_from_slice(text.as_bytes());
            } else {
                for chunk in text.as_bytes().chunks(64) {
                    out.extend_from_slice(chunk);
                    out.push(b'\n');
                }
            }
            out
        };
        match output {
            Some(f) => {
                if let Err(e) =
                    self.write_file(&f, &result, false, crate::event::WriteCause::Redirect)
                {
                    self.fail_path(&mut o, name, e.key(), &f, 1);
                }
            }
            None => o.stdout = result,
        }
        o
    }

    fn openssl_rand(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let (mut as_hex, mut as_base64, mut count) = (false, false, None);
        for a in args {
            match a.as_str() {
                "-hex" => as_hex = true,
                "-base64" => as_base64 = true,
                s if s.starts_with('-') => return self.bad_option(name, s),
                s => count = s.parse::<usize>().ok(),
            }
        }
        let Some(count) = count.filter(|n| *n <= 4096) else {
            o.missing = Some(MissReason::UnsupportedArguments);
            return o;
        };
        if !self.ctx.meter.build(count.saturating_mul(2)) {
            return o;
        }
        let mut data = vec![0u8; count];
        self.ctx.env.fill_random(&mut data);
        o.stdout = if as_hex {
            format!("{}\n", hex(&data)).into_bytes()
        } else if as_base64 {
            let text = base64::engine::general_purpose::STANDARD.encode(&data);
            text.as_bytes()
                .chunks(64)
                .flat_map(|c| c.iter().copied().chain(*b"\n"))
                .collect()
        } else {
            data
        };
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Outputs of `openssl passwd` of OpenSSL 3.5 on the reference system.
    #[test]
    fn hashes_match_openssl() {
        assert_eq!(
            md5_crypt("$1$", b"password", b"abcd"),
            "$1$abcd$ABOCfICGTWeBeG/njucVA1"
        );
        assert_eq!(
            md5_crypt("$1$", b"password", b"abcdefghijklmnopqrstuvwxyz"),
            "$1$abcdefgh$G//4keteveJp0qb8z2DxG/"
        );
        assert_eq!(md5_crypt("$1$", b"", b""), "$1$$qRPK7m23GJusamGpoGLby/");
        assert_eq!(
            sha_crypt(false, b"password", b"abcd", None),
            "$5$abcd$ctDNcy8gP8YryO6SZVQk3LOWoK2InsHPQ08.rUfnPFB"
        );
        assert_eq!(
            sha_crypt(true, b"password", b"abcd", None),
            "$6$abcd$ppTPsprDG6d3iAZ2zvw1PFuDm.xk9ICr.lWnGSW5RCIpHTsu6AR5b38dLJlJ4Z4xzErqEDZT28Lh8.pW5mKul."
        );
        assert_eq!(
            sha_crypt(true, b"a", b"abcdefghijklmnopqrstuvwxyz", None),
            "$6$abcdefghijklmnop$5IETrK7DfmBLCcDDd2uUkHSMDWAJF6Icsj01AxgOg03tQ1u38QhUaKCWDwYi/e/EJYW.XtfPCzI7EG7M7zlvZ."
        );
        let long = b"a very long password that goes on and on past sixty four bytes of the block size of sha512 and even more, yes more than 128 bytes in total length xyz";
        assert_eq!(
            sha_crypt(false, long, b"abcd", None),
            "$5$abcd$h33uO4cZzc0Oy9srRMoq.WEHrSAtZugJetPFbkq6CY2"
        );
        assert_eq!(
            sha_crypt(true, long, b"abcd", None),
            "$6$abcd$ATzsJSX7oC9YLzGU1Cpf2gFyPRd20P9DTrhu3c1XFQwdlkKzrbBczobPcHJ42kucAcFVOWi2s5/F5NqlppK20/"
        );
        assert_eq!(
            sha_crypt(true, b"pw", b"abc", Some(2000)),
            "$6$rounds=2000$abc$Z/IoF69o2Mn3//dd1nJT0vo92qnfGi2vR/PPR1quEmqQQckFN9CbgqryfNjiLWzKNyj8zrPRve1BZ9fcMIqIh/"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]
        #[test]
        fn hashing_never_panics(
            password in proptest::collection::vec(any::<u8>(), 0..200),
            salt in proptest::collection::vec(any::<u8>(), 0..40),
            rounds in proptest::option::of(1000u64..1100),
        ) {
            let _ = md5_crypt("$1$", &password, &salt);
            let _ = sha_crypt(false, &password, &salt, rounds);
            let _ = sha_crypt(true, &password, &salt, rounds);
        }
    }
}
