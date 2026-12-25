//! Argument and URL parsing for download tools. Nothing here opens a connection: the
//! request goes to the caller's [`crate::hooks::FetchHook`].

/// A parsed URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    /// Path and query, starting with `/`.
    pub path: String,
    /// Normalised form passed to the hook.
    pub full: String,
}

impl Url {
    /// Last path segment, if any.
    pub fn file_name(&self) -> Option<String> {
        let p = self.path.split(['?', '#']).next().unwrap_or_default();
        p.rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    }
}

/// Parses `s`; a missing scheme becomes `default_scheme`.
pub fn parse_url(s: &str, default_scheme: &str) -> Option<Url> {
    let (scheme, rest) = match s.split_once("://") {
        Some((sc, r))
            if !sc.is_empty()
                && sc
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) =>
        {
            (sc.to_ascii_lowercase(), r)
        }
        Some(_) => return None,
        None => (default_scheme.to_owned(), s),
    };
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(i) => (rest.get(..i)?, rest.get(i..)?),
        None => (rest, ""),
    };
    let authority = authority.rsplit('@').next().unwrap_or_default();
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let (h, after) = r.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p.parse().ok()?),
            None if after.is_empty() => None,
            None => return None,
        };
        (h.to_owned(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() => (h.to_owned(), Some(p.parse().ok()?)),
            Some((h, _)) => (h.to_owned(), None),
            None => (authority.to_owned(), None),
        }
    };
    if host.is_empty()
        || host.len() > 253
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let path = if path.is_empty() || !path.starts_with('/') {
        format!("/{path}")
    } else {
        path.to_owned()
    };
    let host_fmt = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let full = match port {
        Some(p) => format!("{scheme}://{host_fmt}:{p}{path}"),
        None => format!("{scheme}://{host_fmt}{path}"),
    };
    Some(Url {
        scheme,
        host,
        port,
        path,
        full,
    })
}

/// Parsed `wget` arguments.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WgetArgs {
    pub urls: Vec<String>,
    /// `-O file`; `-` means standard output.
    pub output: Option<String>,
    pub quiet: bool,
    /// `-P dir`.
    pub prefix: Option<String>,
    pub method: String,
    /// Request body (`--post-data`, `--post-file`).
    pub body: Vec<BodyPart>,
}

/// One piece of a request body, in the order given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyPart {
    /// Text given on the command line.
    Inline(String),
    /// Content of a file of the virtual filesystem (`-` is standard input).
    File(String),
}

/// Parses `wget` arguments. Options that take no part in the emulation are accepted and
/// ignored; an unknown option is returned as `Err`.
pub fn parse_wget(argv: &[String]) -> Result<WgetArgs, String> {
    let mut a = WgetArgs {
        method: "GET".into(),
        ..Default::default()
    };
    let with_value = [
        "-O",
        "-P",
        "-o",
        "-a",
        "-U",
        "-t",
        "-T",
        "-e",
        "-i",
        "--header",
        "--user-agent",
        "--user",
        "--password",
        "--post-data",
        "--post-file",
        "--output-document",
        "--directory-prefix",
        "--tries",
        "--timeout",
    ];
    let mut it = argv.iter().skip(1);
    while let Some(arg) = it.next() {
        if arg == "--" {
            a.urls.extend(it.by_ref().cloned());
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, val) = match long.split_once('=') {
                Some((n, v)) => (format!("--{n}"), Some(v.to_owned())),
                None => (arg.clone(), None),
            };
            let val = if with_value.contains(&name.as_str()) && val.is_none() {
                it.next().cloned()
            } else {
                val
            };
            match name.as_str() {
                "--output-document" => a.output = val,
                "--directory-prefix" => a.prefix = val,
                "--quiet" => a.quiet = true,
                "--post-data" => {
                    a.method = "POST".into();
                    a.body.extend(val.map(BodyPart::Inline));
                }
                "--post-file" => {
                    a.method = "POST".into();
                    a.body.extend(val.map(BodyPart::File));
                }
                "--no-check-certificate"
                | "--continue"
                | "--header"
                | "--user-agent"
                | "--user"
                | "--password"
                | "--tries"
                | "--timeout"
                | "--no-verbose"
                | "--spider" => {}
                other => return Err(other.to_owned()),
            }
            continue;
        }
        if let Some(short) = arg.strip_prefix('-').filter(|s| !s.is_empty()) {
            for (i, c) in short.char_indices() {
                let opt = format!("-{c}");
                if with_value.contains(&opt.as_str()) {
                    let rest = short.get(i + c.len_utf8()..).unwrap_or_default();
                    let val = if rest.is_empty() {
                        it.next().cloned()
                    } else {
                        Some(rest.to_owned())
                    };
                    match c {
                        'O' => a.output = val,
                        'P' => a.prefix = val,
                        _ => {}
                    }
                    break;
                }
                match c {
                    'q' => a.quiet = true,
                    'c' | 'b' | 'N' | 'n' | 'v' | 'S' | 'k' => {}
                    other => return Err(format!("-{other}")),
                }
            }
            continue;
        }
        a.urls.push(arg.clone());
    }
    Ok(a)
}

/// Parsed `curl` arguments.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CurlArgs {
    pub urls: Vec<String>,
    /// `-o file`.
    pub output: Option<String>,
    /// `-O`: name the file after the URL.
    pub remote_name: bool,
    pub silent: bool,
    pub show_error: bool,
    pub fail: bool,
    pub method: String,
    /// Request body: `-d`/`--data*` pieces (joined with `&`), or the `-T` file.
    pub body: Vec<BodyPart>,
    /// The body came from `-T`/`--upload-file` (sent as is, not joined).
    pub upload: bool,
    /// `-w`/`--write-out` format.
    pub write_out: Option<String>,
    /// `-I`/`--head`: the response headers only.
    pub head: bool,
    /// `-i`/`--include`: headers before the body.
    pub include: bool,
}

/// The standard reason phrase of an HTTP status; empty for others.
pub(super) fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}

/// A `-d` value: `@file` reads a file except for `--data-raw`.
fn curl_data(val: Option<String>, raw: bool) -> Option<BodyPart> {
    let v = val?;
    match v.strip_prefix('@') {
        Some(f) if !raw => Some(BodyPart::File(f.to_owned())),
        _ => Some(BodyPart::Inline(v)),
    }
}

/// Parses `curl` arguments.
pub fn parse_curl(argv: &[String]) -> Result<CurlArgs, String> {
    let mut a = CurlArgs {
        method: "GET".into(),
        ..Default::default()
    };
    let short_with_value = [
        'o', 'X', 'd', 'H', 'A', 'u', 'm', 'e', 'x', 'T', 'F', 'b', 'c', 'w', 'r', 'C', 'E', 'U',
        'K', 'Y', 'y', 'z', 'D',
    ];
    let long_with_value = [
        "--output",
        "--request",
        "--data",
        "--data-binary",
        "--data-raw",
        "--header",
        "--user-agent",
        "--user",
        "--max-time",
        "--connect-timeout",
        "--referer",
        "--proxy",
        "--upload-file",
        "--form",
        "--cookie",
        "--retry",
        "--write-out",
        "--url",
    ];
    let mut it = argv.iter().skip(1);
    while let Some(arg) = it.next() {
        if let Some(long) = arg.strip_prefix("--") {
            if long.is_empty() {
                a.urls.extend(it.by_ref().cloned());
                break;
            }
            let (name, val) = match long.split_once('=') {
                Some((n, v)) => (format!("--{n}"), Some(v.to_owned())),
                None => (arg.clone(), None),
            };
            let val = if long_with_value.contains(&name.as_str()) && val.is_none() {
                it.next().cloned()
            } else {
                val
            };
            match name.as_str() {
                "--output" => a.output = val,
                "--remote-name" => a.remote_name = true,
                "--silent" => a.silent = true,
                "--show-error" => a.show_error = true,
                "--fail" => a.fail = true,
                "--request" => a.method = val.unwrap_or_default().to_ascii_uppercase(),
                "--data" | "--data-binary" | "--data-raw" | "--form" | "--upload-file" => {
                    if a.method == "GET" {
                        a.method = "POST".into();
                    }
                    match name.as_str() {
                        "--upload-file" => {
                            a.upload = true;
                            a.body = val.map(BodyPart::File).into_iter().collect();
                        }
                        "--form" => {}
                        n => a.body.extend(curl_data(val, n == "--data-raw")),
                    }
                }
                "--url" => a.urls.extend(val),
                "--write-out" => a.write_out = val,
                "--head" => {
                    a.head = true;
                    if a.method == "GET" {
                        a.method = "HEAD".into();
                    }
                }
                "--include" => a.include = true,
                "--insecure" | "--location" | "--header" | "--user-agent" | "--user"
                | "--max-time" | "--connect-timeout" | "--referer" | "--proxy" | "--cookie"
                | "--retry" | "--compressed" | "--progress-bar" | "--verbose" | "--globoff"
                | "--ipv4" | "--ipv6" => {}
                other => return Err(other.to_owned()),
            }
            continue;
        }
        if let Some(short) = arg.strip_prefix('-').filter(|s| !s.is_empty()) {
            for (i, c) in short.char_indices() {
                if short_with_value.contains(&c) {
                    let rest = short.get(i + c.len_utf8()..).unwrap_or_default();
                    let val = if rest.is_empty() {
                        it.next().cloned()
                    } else {
                        Some(rest.to_owned())
                    };
                    if matches!(c, 'd' | 'F' | 'T') && a.method == "GET" {
                        a.method = "POST".into();
                    }
                    match c {
                        'o' => a.output = val,
                        'X' => a.method = val.unwrap_or_default().to_ascii_uppercase(),
                        'd' => a.body.extend(curl_data(val, false)),
                        'T' => {
                            a.upload = true;
                            a.body = val.map(BodyPart::File).into_iter().collect();
                        }
                        'w' => a.write_out = val,
                        _ => {}
                    }
                    break;
                }
                match c {
                    'O' => a.remote_name = true,
                    's' => a.silent = true,
                    'S' => a.show_error = true,
                    'f' => a.fail = true,
                    'I' => {
                        a.head = true;
                        if a.method == "GET" {
                            a.method = "HEAD".into();
                        }
                    }
                    'i' => a.include = true,
                    'L' | 'k' | 'v' | '4' | '6' | 'g' | '#' | 'q' | 'N' | 'R' | 'j' => {}
                    other => return Err(format!("-{other}")),
                }
            }
            continue;
        }
        a.urls.push(arg.clone());
    }
    Ok(a)
}

/// Parsed `tftp` arguments (busybox `-g -r FILE [-l FILE] HOST [PORT]`, or
/// `HOST -c get FILE [LOCAL]`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TftpArgs {
    pub host: String,
    pub port: Option<u16>,
    pub remote: String,
    pub local: String,
    pub get: bool,
}

/// Parses `tftp` arguments.
pub fn parse_tftp(argv: &[String]) -> Result<TftpArgs, String> {
    let mut a = TftpArgs::default();
    let mut pos = Vec::new();
    let mut it = argv.iter().skip(1);
    let mut cmd_mode = false;
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-g" => a.get = true,
            "-p" => a.get = false,
            "-r" => a.remote = it.next().cloned().unwrap_or_default(),
            "-l" => a.local = it.next().cloned().unwrap_or_default(),
            "-b" | "-m" => {
                it.next();
            }
            "-c" => cmd_mode = true,
            s if s.starts_with('-') && s.len() > 1 => return Err(s.to_owned()),
            s => pos.push(s.to_owned()),
        }
    }
    if cmd_mode {
        // HOST -c get REMOTE [LOCAL] (or -c get REMOTE when HOST came first).
        let mut p = pos.into_iter();
        a.host = p.next().unwrap_or_default();
        let verb = p.next().unwrap_or_default();
        a.get = verb.eq_ignore_ascii_case("get");
        a.remote = p.next().unwrap_or_default();
        a.local = p.next().unwrap_or_default();
    } else {
        let mut p = pos.into_iter();
        a.host = p.next().unwrap_or_default();
        if let Some(port) = p.next() {
            a.port = Some(port.parse().map_err(|_| port.clone())?);
        }
    }
    if a.local.is_empty() {
        a.local = a.remote.rsplit('/').next().unwrap_or_default().to_owned();
    }
    if a.host.is_empty() || a.remote.is_empty() {
        return Err(String::new());
    }
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn urls() {
        let u = parse_url("http://198.51.100.7:8080/bins/x86?a=1", "http").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("198.51.100.7", Some(8080), "/bins/x86?a=1")
        );
        assert_eq!(u.file_name().as_deref(), Some("x86"));
        let u = parse_url("example.com", "http").unwrap();
        assert_eq!(u.full, "http://example.com/");
        assert_eq!(u.file_name(), None);
        assert!(parse_url("http://[::1]:80/a", "http").is_some());
        assert!(parse_url("http:///x", "http").is_none());
        assert!(parse_url("ht tp://x", "http").is_none());
        assert!(parse_url("http://x:99999/", "http").is_none());
    }

    #[test]
    fn tool_args() {
        let w = parse_wget(&v(
            "wget -q http://x/a.sh -O /tmp/a.sh --no-check-certificate",
        ))
        .unwrap();
        assert_eq!(
            (w.urls, w.output.as_deref(), w.quiet),
            (vec!["http://x/a.sh".to_owned()], Some("/tmp/a.sh"), true)
        );
        assert_eq!(
            parse_wget(&v("wget -O- http://x"))
                .unwrap()
                .output
                .as_deref(),
            Some("-")
        );
        assert!(parse_wget(&v("wget -Z x")).is_err());
        let c = parse_curl(&v("curl -fsSLo out http://x/y")).unwrap();
        assert!(c.fail && c.silent && c.show_error);
        assert_eq!(c.output.as_deref(), Some("out"));
        assert_eq!(
            parse_curl(&v("curl -X post -d a=1 http://x"))
                .unwrap()
                .method,
            "POST"
        );
        let t = parse_tftp(&v("tftp -g -r bins/mips -l m 203.0.113.9 69")).unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.remote.as_str(), t.local.as_str()),
            ("203.0.113.9", Some(69), "bins/mips", "m")
        );
        let t = parse_tftp(&v("tftp 203.0.113.9 -c get x.sh")).unwrap();
        assert_eq!(
            (t.remote.as_str(), t.local.as_str(), t.get),
            ("x.sh", "x.sh", true)
        );
        assert!(parse_tftp(&v("tftp")).is_err());
    }
}
