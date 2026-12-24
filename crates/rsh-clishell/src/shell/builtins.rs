//! Built-in commands over the virtual filesystem.
//!
//! Every message is a dialect text looked up as `<command>.<key>` then `<key>`; a missing
//! text makes the answer a miss. Exit statuses come from the dialect's `statuses` with the
//! same lookup, defaulting to the conventional value given at each call.

use super::dialect::EchoSpec;
use super::fs::ShellFs as _;
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use base64::Engine as _;
use minijinja::value::Value;
use rsh_base::BoxFuture;
use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};

use super::datearg;
use super::engine::{Outcome, ShellEngine, ShellOpts};
use super::fs::{Appended, FileKind, FileMeta, FsError, VPath};
use super::input::is_stdin_path;
use super::input::{Measured, StdinKind, measures_stream, want_of};
use super::interp::reads_stdin;
use super::octets;
use super::syntax::valid_name;
use super::vars::Saved;
use super::{awk, ls, net, printf, text, unrun};
use crate::engine::{Interaction, Response};
use crate::event::{MissReason, ShellEvent, WriteCause};
use crate::hooks::{FetchOutcome, FetchRequest};
use crate::template::to_value;
use crate::timefmt;

/// Parsed command-line options.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Opts {
    pub flags: Vec<(char, Option<String>)>,
    pub operands: Vec<String>,
}

/// Whether this is `tail` asked to follow what it reads.
fn follows(imp: &str, args: &[String]) -> bool {
    imp == "tail"
        && args.iter().take_while(|a| *a != "--").any(|a| {
            a.starts_with("--follow")
                || a.strip_prefix('-')
                    .is_some_and(|c| !c.starts_with('-') && c.contains(['f', 'F']))
        })
}

impl Opts {
    /// Whether `c` was given.
    pub fn has(&self, c: char) -> bool {
        self.flags.iter().any(|(f, _)| *f == c)
    }

    /// Last value of `c`.
    pub fn value(&self, c: char) -> Option<&str> {
        self.flags
            .iter()
            .rev()
            .find(|(f, _)| *f == c)
            .and_then(|(_, v)| v.as_deref())
    }

    /// All values of `c`.
    pub fn values(&self, c: char) -> Vec<&str> {
        self.flags
            .iter()
            .filter(|(f, _)| *f == c)
            .filter_map(|(_, v)| v.as_deref())
            .collect()
    }
}

/// Parses options anywhere among `args` (GNU style; `--` ends them, `-` is an operand).
/// `allowed` lists flag letters, `with_value` those taking a value, `long` maps long names.
/// An unknown option is returned as `Err` with its text.
pub fn parse_opts(
    args: &[String],
    allowed: &str,
    with_value: &str,
    long: &[(&str, char)],
) -> Result<Opts, String> {
    let mut o = Opts::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            o.operands.extend(it.by_ref().cloned());
            break;
        }
        if let Some(name) = a.strip_prefix("--") {
            let (name, inline) = match name.split_once('=') {
                Some((n, v)) => (n, Some(v.to_owned())),
                None => (name, None),
            };
            let Some((_, c)) = long.iter().find(|(l, _)| *l == name) else {
                return Err(a.clone());
            };
            let v = if with_value.contains(*c) {
                match inline {
                    Some(v) => Some(v),
                    None => Some(it.next().cloned().ok_or_else(|| a.clone())?),
                }
            } else {
                None
            };
            o.flags.push((*c, v));
            continue;
        }
        let Some(cluster) = a.strip_prefix('-').filter(|c| !c.is_empty()) else {
            o.operands.push(a.clone());
            continue;
        };
        for (i, c) in cluster.char_indices() {
            if !allowed.contains(c) {
                return Err(format!("-{c}"));
            }
            if with_value.contains(c) {
                let rest = cluster.get(i + c.len_utf8()..).unwrap_or_default();
                let v = if rest.is_empty() {
                    it.next().cloned().ok_or_else(|| format!("-{c}"))?
                } else {
                    rest.to_owned()
                };
                o.flags.push((c, Some(v)));
                break;
            }
            o.flags.push((c, None));
        }
    }
    Ok(o)
}

pub(super) fn x1(k: &'static str, v: impl Into<Value>) -> BTreeMap<&'static str, Value> {
    let mut m = BTreeMap::new();
    m.insert(k, v.into());
    m
}

/// `F[.C][opts][,F[.C][opts]]` of `sort -k`.
fn sort_key(spec: &str) -> Option<text::SortKey> {
    let mut key = text::SortKey::default();
    for (end, part) in spec.splitn(2, ',').enumerate() {
        let digits = part.len() - part.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        let field: usize = part.get(..digits)?.parse().ok()?;
        let mut rest = part.get(digits..)?;
        let mut chars = 0usize;
        if let Some(after) = rest.strip_prefix('.') {
            let n = after.len() - after.trim_start_matches(|c: char| c.is_ascii_digit()).len();
            chars = after.get(..n)?.parse().ok()?;
            rest = after.get(n..)?;
        }
        for c in rest.chars() {
            match c {
                'n' | 'g' => key.numeric = true,
                'r' => key.reverse = true,
                'f' => key.fold = true,
                'h' => key.human = true,
                'V' => key.version = true,
                'b' => key.skip_blanks = true,
                'd' | 'i' => {}
                _ => return None,
            }
        }
        if field == 0 {
            return None;
        }
        if end == 0 {
            key.start_field = field;
            key.start_char = chars.max(1);
        } else {
            key.end_field = field;
            key.end_char = chars;
        }
    }
    Some(key)
}

/// How `cat` shows what it copies.
#[derive(Clone, Copy)]
struct CatStyle {
    number: bool,
    number_nonblank: bool,
    ends: bool,
    tabs: bool,
    visible: bool,
    squeeze: bool,
}

fn cat_styled(data: &[u8], style: CatStyle, bound: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().min(bound));
    let mut n = 0u64;
    let mut blank = false;
    for line in data.split_inclusive(|b| *b == b'\n') {
        if out.len() > bound {
            break;
        }
        let (body, ended) = match line.strip_suffix(b"\n") {
            Some(b) => (b, true),
            None => (line, false),
        };
        let empty = body.is_empty() && ended;
        if style.squeeze && empty && blank {
            continue;
        }
        blank = empty;
        if style.number_nonblank && !empty || style.number && !style.number_nonblank {
            n = n.saturating_add(1);
            out.extend_from_slice(format!("{n:>6}\t").as_bytes());
        }
        for &c in body {
            match c {
                b'\t' if style.tabs => out.extend_from_slice(b"^I"),
                b'\t' => out.push(c),
                _ if !style.visible => out.push(c),
                0..=31 => out.extend([b'^', c + 64]),
                127 => out.extend_from_slice(b"^?"),
                128..=255 => {
                    out.extend_from_slice(b"M-");
                    let low = c - 128;
                    match low {
                        0..=31 => out.extend([b'^', low + 64]),
                        127 => out.extend_from_slice(b"^?"),
                        _ => out.push(low),
                    }
                }
                _ => out.push(c),
            }
        }
        if ended {
            if style.ends {
                out.push(b'$');
            }
            out.push(b'\n');
        }
    }
    out
}

/// The value holding the bytes an expansion or a command line gave.
fn value_of(b: &[u8]) -> String {
    octets::decode(b)
}

/// Applies a `chmod` mode (octal or symbolic) to `cur`.
pub fn apply_mode(spec: &str, cur: u32, umask: u32, is_dir: bool) -> Option<u32> {
    if !spec.is_empty() && spec.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return u32::from_str_radix(spec, 8).ok().filter(|m| *m <= 0o7777);
    }
    let mut mode = cur & 0o7777;
    for clause in spec.split(',') {
        let mut chars = clause.chars().peekable();
        let mut who = 0u32;
        while let Some(&c) = chars.peek() {
            match c {
                'u' => who |= 0o4700,
                'g' => who |= 0o2070,
                'o' => who |= 0o1007,
                'a' => who |= 0o7777,
                _ => break,
            }
            chars.next();
        }
        let explicit = who != 0;
        if !explicit {
            who = 0o7777;
        }
        let mut any = false;
        while let Some(op) = chars.next() {
            if !matches!(op, '+' | '-' | '=') {
                return None;
            }
            let mut bits = 0u32;
            while let Some(&c) = chars.peek() {
                match c {
                    'r' => bits |= 0o444,
                    'w' => bits |= 0o222,
                    'x' => bits |= 0o111,
                    'X' => {
                        if is_dir || mode & 0o111 != 0 {
                            bits |= 0o111;
                        }
                    }
                    's' => bits |= 0o6000,
                    't' => bits |= 0o1000,
                    _ => break,
                }
                chars.next();
            }
            let mut mask = bits & who;
            if !explicit {
                mask &= !umask;
            }
            match op {
                '+' => mode |= mask,
                '-' => mode &= !mask,
                _ => {
                    mode &= !who;
                    mode |= mask;
                }
            }
            any = true;
        }
        if !any {
            return None;
        }
    }
    Some(mode)
}

/// Commands one `awk` program may run.
const MAX_AWK_COMMANDS: usize = 32;

/// What one `awk` step counts as in the line's work.
const AWK_STEP_WORK: u64 = 4;

impl ShellEngine {
    /// Runs built-in `imp` invoked as `name`.
    ///
    /// Shell scripts recurse through here, so the frame is kept small: the long table of
    /// utilities is a function of its own.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn builtin(
        &mut self,
        imp: &str,
        name: &str,
        argv: &[Vec<u8>],
        stdin: Option<Vec<u8>>,
        tty: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let args: Vec<String> = argv.iter().skip(1).map(|a| value_of(a)).collect();
        if !self.applet
            && let Some(o) = self.documentation(name, &args)
        {
            return o;
        }
        // A filter without input of its own reads the enclosing compound's input, the
        // client's, or the terminal (`cat` writes what it reads as it comes).
        let mut stdin = stdin;
        // A tool that only measures the client's bytes does so as they arrive: it holds
        // none, so their number is not bounded by what may be held.
        if stdin.is_none() && self.input_open() && measures_stream(imp, &args) {
            if self.flush_out(out, io).await {
                return Outcome::status(self.status);
            }
            self.measured = Some(self.measure(imp, io).await);
            stdin = Some(Vec::new());
        }
        if stdin.is_none()
            && imp != "read"
            && !(imp == "sh" && self.input_open())
            && reads_stdin(imp, &args)
        {
            let through = tty || (self.input_open() && self.stdout_through);
            let stream = imp == "cat" && through && args.is_empty();
            let from_terminal = self.stdin_stack.is_empty();
            let lines = self.opt_u64(name, "default_lines").unwrap_or(10);
            let want = want_of(imp, &args, lines);
            match self.inherited_stdin(stream, want, out, io).await {
                Ok(Some(d)) if stream && from_terminal => {
                    let _ = d;
                    return Outcome::default();
                }
                Ok(d) => stdin = d,
                Err(()) => return Outcome::status(self.status),
            }
        }
        // Input too long to be held: a command that copies it fails where it is written;
        // one that would count, search or change a part of it, as if it were all, ends as
        // killed.
        if stdin
            .as_ref()
            .is_some_and(|d| d.len() > self.ctx.limits.max_file_bytes)
            && !matches!(imp, "cat" | "tee" | "head" | "dd" | "read")
        {
            self.ctx.meter.overrun();
            return Outcome::status(self.status);
        }
        // What opens `/dev/stdin` reads this input (a shell takes it as `-s` does).
        if imp != "sh"
            && args
                .iter()
                .any(|a| is_stdin_path(a.strip_prefix("if=").unwrap_or(a)))
        {
            self.stdin_file = stdin.take();
        }
        let o = if super::interp::is_language_builtin(imp)
            && let Some(o) = self.language(imp, name, &args, stdin.take(), out, io).await
        {
            o
        } else {
            self.utility(imp, name, argv, args, stdin, tty, out, io)
                .await
        };
        self.stdin_file = None;
        o
    }

    // Every command that runs a command is a level of nesting on the stack, and in a debug
    // build a function's frame holds every state it builds. These two, with large states,
    // are built in frames of their own.

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn language<'a>(
        &'a mut self,
        imp: &'a str,
        name: &'a str,
        args: &'a [String],
        stdin: Option<Vec<u8>>,
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, Option<Outcome>> {
        Box::pin(self.language_builtin(imp, name, args, stdin, out, io))
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn tail<'a>(
        &'a mut self,
        imp: &'a str,
        name: &'a str,
        args: Vec<String>,
        stdin: Option<Vec<u8>>,
        tty: bool,
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, Outcome> {
        Box::pin(async move {
            let o = self.b_head_tail(imp, name, &args, stdin);
            self.follow(o, tty, out, io).await
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn utility<'a>(
        &'a mut self,
        imp: &'a str,
        name: &'a str,
        argv: &'a [Vec<u8>],
        args: Vec<String>,
        mut stdin: Option<Vec<u8>>,
        tty: bool,
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, Outcome> {
        Box::pin(async move {
            if let Some(o) = self.utility_sync(imp, name, argv, &args, &mut stdin, tty) {
                return o;
            }
            let argv_s: Vec<String> = argv.iter().map(|a| value_of(a)).collect();
            // Each state is built in a frame of its own: a debug build gives a function's
            // frame room for every one it names, and every command that runs a command is a
            // level of nesting on the stack.
            let (args, words) = (&args, &argv_s);
            match imp {
                "tail" => {
                    self.tail(imp, name, args.clone(), stdin, tty, out, io)
                        .await
                }
                "env" => apart(self, move |s| s.b_env(name, argv, stdin, tty, out, io)).await,
                "command" => {
                    apart(self, move |s| s.b_command(name, argv, stdin, tty, out, io)).await
                }
                "awk" => apart(self, move |s| s.b_awk(name, args, stdin, out, io)).await,
                "su" => apart(self, move |s| s.b_su(name, args, stdin, out, io)).await,
                "sudo" => apart(self, move |s| s.b_sudo(name, argv, stdin, out, io)).await,
                "wget" => {
                    let stdin = &stdin;
                    apart(self, move |s| s.b_wget(name, words, stdin)).await
                }
                "curl" => {
                    let stdin = &stdin;
                    apart(self, move |s| s.b_curl(name, words, tty, stdin)).await
                }
                "tftp" => apart(self, move |s| s.b_tftp(name, words)).await,
                "ftpget" => apart(self, move |s| s.b_ftpget(name, words)).await,
                "sh" => apart(self, move |s| s.b_sh(name, argv, stdin, out, io)).await,
                "source" => apart(self, move |s| s.b_source(name, args, out, io)).await,
                "busybox" => {
                    apart(self, move |s| s.b_busybox(name, argv, stdin, tty, out, io)).await
                }
                "nohup" => apart(self, move |s| s.b_nohup(name, argv, stdin, tty, out, io)).await,
                "xargs" => apart(self, move |s| s.b_xargs(name, argv, stdin, out, io)).await,
                "find" => apart(self, move |s| s.b_find(name, argv, out, io)).await,
                "crontab" => apart(self, move |s| s.b_crontab(name, args, stdin)).await,
                "timeout" => {
                    apart(self, move |s| s.b_timeout(name, argv, stdin, tty, out, io)).await
                }
                "nice" | "setsid" | "stdbuf" | "ionice" => {
                    apart(self, move |s| {
                        s.b_wrapper(imp, name, argv, stdin, tty, out, io)
                    })
                    .await
                }
                "time" => apart(self, move |s| s.b_time(name, argv, stdin, tty, out, io)).await,
                "builtin" => {
                    apart(self, move |s| s.b_builtin(name, argv, stdin, tty, out, io)).await
                }
                _ => Outcome {
                    missing: Some(MissReason::NotCaptured),
                    ..Default::default()
                },
            }
        })
    }

    /// The utilities that run no command of their own. They are kept out of [`Self::utility`]
    /// so that its stack frame, which every nested command pays for, stays small.
    /// Whether the dialect lists `name` among the commands whose `--help` is their usage.
    fn applet_help(&self, name: &str) -> bool {
        self.d
            .option(name, "help_applets")
            .and_then(Json::as_array)
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(name)))
    }

    /// The refusal of an option that the parser knows and this dialect's command does not:
    /// `flags` names the letters it has, and a command of that kind has no long options.
    fn refuse_options(
        &self,
        name: &str,
        args: &[String],
        opts: &Opts,
        all: &str,
    ) -> Option<Outcome> {
        let flags = self.opt_str(name, "flags")?;
        if let Some(long) = args
            .iter()
            .take_while(|a| *a != "--")
            .find(|a| a.len() > 2 && a.starts_with("--"))
        {
            return Some(self.bad_option(name, long));
        }
        let lacking = all.chars().find(|c| !flags.contains(*c) && opts.has(*c))?;
        Some(self.bad_option(name, &format!("-{lacking}")))
    }

    #[inline(never)]
    fn utility_sync(
        &mut self,
        imp: &str,
        name: &str,
        argv: &[Vec<u8>],
        args: &[String],
        stdin: &mut Option<Vec<u8>>,
        tty: bool,
    ) -> Option<Outcome> {
        // A multi-call binary answers `--help` for any applet with its usage.
        if args.iter().any(|a| a == "--help") && self.applet_help(name) {
            let mut o = Outcome::default();
            let x = x1("cmd", name.to_owned());
            self.say(&mut o, name, "usage", x, 0, true, true);
            return Some(o);
        }
        Some(match imp {
            "cd" => self.b_cd(name, args),
            "pwd" => {
                // `-P`: the directory itself, whatever link it was reached by.
                let physical = args.iter().any(|a| a == "-P" || a == "--physical");
                let shown = physical
                    .then(|| self.fs.canonicalize(&self.cwd).ok())
                    .flatten()
                    .map_or_else(|| self.cwd.to_string(), |p| p.to_string());
                Outcome::ok(format!("{shown}\n").into_bytes())
            }
            "echo" => self.b_echo(argv),
            "printf" => self.b_printf(name, argv),
            "export" => self.b_export(name, args),
            "true" => Outcome::default(),
            "false" => Outcome::status(1),
            "exit" => self.b_exit(name, args),
            "history" => self.b_history(name, args),
            "which" => self.b_which(name, args),
            "type" => self.b_type(name, args),
            "sleep" => self.b_sleep(name, args),
            "ls" => self.b_ls(name, args, tty),
            "cat" => self.b_cat(name, args, stdin.take()),
            "tty" | "stty" | "cmp" | "diff" | "fold" | "sysctl" | "shuf" | "factor" | "comm"
            | "install" | "more" | "whereis" | "ssh" => {
                return self.system_program(imp, name, args, stdin, tty);
            }
            // `tail -f` waits, which the asynchronous dispatch does.
            "head" | "tail" if !follows(imp, args) => {
                self.b_head_tail(imp, name, args, stdin.take())
            }
            "wc" => self.b_wc(name, args, stdin.take()),
            "grep" => {
                let (args, color) = self.take_color(args, tty);
                // Where grep has no colours the option changes nothing.
                let colors = self.d.option(name, "color").and_then(Json::as_bool) == Some(true);
                self.b_grep(name, &args, color && colors, stdin.take())
            }
            "sort" => self.b_sort(name, args, stdin.take()),
            "uniq" => self.b_uniq(name, args, stdin.take()),
            "cut" => self.b_cut(name, args, stdin.take()),
            "tr" => self.b_tr(name, args, stdin.take()),
            "base64" => self.b_base64(name, args, stdin.take()),
            "base32" => self.b_base32(name, args, stdin.take()),
            "truncate" => self.b_truncate(name, args),
            "shred" => self.b_shred(name, args),
            "touch" => self.b_touch(name, args),
            "mkdir" => self.b_mkdir(name, args),
            "rm" => self.b_rm(name, args),
            "rmdir" => self.b_rmdir(name, args),
            "cp" => self.b_cp(name, args),
            "mv" => self.b_mv(name, args),
            "chmod" => self.b_chmod(name, args),
            "ln" => self.b_ln(name, args),
            "stat" => self.b_stat(name, args),
            "dd" => self.b_dd(name, args, stdin.take()),
            "tee" => self.b_tee(name, args, stdin.take()),
            "sed" => self.b_sed(name, args, stdin.take()),
            "md5sum" | "sha1sum" | "sha224sum" | "sha256sum" | "sha384sum" | "sha512sum" => {
                self.b_digest(imp, name, args, stdin.take())
            }
            "od" => self.b_od(name, args, stdin.take()),
            "hexdump" => self.b_hexdump(name, args, stdin.take()),
            "xxd" => self.b_xxd(name, args, stdin.take()),
            "strings" => self.b_strings(name, args, stdin.take()),
            "umask" => self.b_umask(name, args),
            "ulimit" => self.b_ulimit(name, args),
            "alias" => self.b_alias(name, args),
            "unalias" => self.b_unalias(name, args),
            "date" => self.b_date(name, args),
            "uname" => self.b_uname(name, args),
            "whoami" => self.b_whoami(name, args),
            "id" => self.b_id(name, args),
            "groups" => self.b_groups(name, args),
            "hostname" => self.b_hostname(name, args),
            "nproc" => self.b_nproc(name, args),
            "getconf" => self.b_getconf(name, args),
            "free" => self.b_free(name, args),
            "df" => self.b_df(name, args),
            "du" => self.b_du(name, args),
            "uptime" => self.b_uptime(name, args),
            "mount" => self.b_mount(name, args),
            "w" => self.b_w(name, args),
            "who" => self.b_who(name, args),
            "users" => self.b_users(name),
            "ps" => self.b_ps(name, args),
            "top" => self.b_top(name, args),
            "pgrep" => self.b_pgrep(name, args),
            "pidof" => self.b_pidof(name, args),
            "pkill" | "killall" => self.b_pkill(imp, name, args),
            "chpasswd" => self.b_chpasswd(name, args, stdin.take()),
            "passwd" => self.b_passwd(name, args, stdin.take()),
            "useradd" => self.b_useradd(name, args),
            "adduser" => self.b_adduser(name, args),
            "openssl" => self.b_openssl(name, args, stdin.take()),
            "userdel" => self.b_userdel(name, args),
            "usermod" => self.b_usermod(name, args),
            "groupadd" => self.b_groupadd(name, args),
            "getent" => self.b_getent(name, args),
            "chown" | "chgrp" => self.b_chown(imp, name, args),
            "chattr" => self.b_chattr(name, args),
            "lsattr" => self.b_lsattr(name, args),
            "basename" => self.b_basename(name, args),
            "dirname" => self.b_dirname(name, args),
            "readlink" => self.b_readlink(name, args),
            "realpath" => self.b_realpath(name, args),
            "rev" => self.b_rev(name, args, stdin.take()),
            "tac" => self.b_tac(name, args, stdin.take()),
            "nl" => self.b_nl(name, args, stdin.take()),
            "paste" => self.b_paste(name, args, stdin.take()),
            "cksum" => self.b_cksum(name, args, stdin.take()),
            "mktemp" => self.b_mktemp(name, args),
            "sync" => Outcome::default(),
            "clear" => self.b_clear(name),
            "yes" => self.b_yes(args),
            "printenv" => self.b_printenv(name, args),
            "arch" => self.b_arch(),
            "logname" => self.b_logname(name),
            "times" => self.b_times(name),
            "shopt" => self.b_shopt(name, args),
            _ => return None,
        })
    }

    /// An option the emulation does not know: the dialect's text, flagged as a miss because
    /// the real command might accept it.
    pub(super) fn bad_option(&self, cmd: &str, opt: &str) -> Outcome {
        // An option the real command has is one the emulation lacks: nothing is known of
        // what it prints, and refusing it would give the emulation away.
        if self.has_real_option(cmd, opt) {
            // Not 0: with no fallback to answer, silence must not pass for success.
            return Outcome {
                missing: Some(MissReason::UnsupportedArguments),
                status: 1,
                ..Outcome::default()
            };
        }
        let mut o = Outcome::default();
        self.fail(
            &mut o,
            cmd,
            "invalid_option",
            x1("option", opt.to_owned()),
            1,
        );
        o.missing = Some(MissReason::UnsupportedArguments);
        o
    }

    /// Reads operands (or standard input when none, or for `-`).
    fn inputs(
        &mut self,
        cmd: &str,
        files: &[String],
        stdin: &Option<Vec<u8>>,
        o: &mut Outcome,
    ) -> Vec<(Option<String>, Vec<u8>)> {
        if files.is_empty() {
            return vec![(None, stdin.clone().unwrap_or_default())];
        }
        let mut v = Vec::new();
        // The first `-` reads standard input to its end; a second one finds nothing left.
        let mut unread = stdin.as_ref();
        for f in files {
            if f == "-" {
                v.push((None, unread.take().cloned().unwrap_or_default()));
                continue;
            }
            match self.read_file(f) {
                Ok(d) => v.push((Some(f.clone()), d)),
                Err(e) => self.fail_path(o, cmd, e.key(), f, 1),
            }
        }
        v
    }

    /// Operands of a recursive search with directories replaced by the regular files below
    /// them (no operand: the working directory, shown without a `./` prefix); links inside
    /// a tree are followed only with `follow`. Bounded by `max_tree_entries`.
    fn expand_trees(
        &mut self,
        cmd: &str,
        operands: &[String],
        follow: bool,
    ) -> (Vec<String>, bool) {
        let mut out = Vec::new();
        let mut any_dir = false;
        let mut budget = self.ctx.limits.max_tree_entries;
        let implicit = operands.is_empty();
        let ops: Vec<String> = if implicit {
            vec![".".to_owned()]
        } else {
            operands.to_vec()
        };
        for op in ops {
            let is_dir = self
                .path(&op)
                .and_then(|p| self.fs.stat(&p))
                .is_ok_and(|m| m.kind == FileKind::Dir);
            if !is_dir {
                out.push(op);
                continue;
            }
            any_dir = true;
            let Ok(root) = self.path(&op) else { continue };
            let mut stack: Vec<(VPath, String)> = vec![(root, String::new())];
            while let Some((d, shown)) = stack.pop() {
                let Ok(entries) = self.fs.read_dir(&d) else {
                    continue;
                };
                if !self.pay_entries(entries.len()) {
                    return (out, any_dir);
                }
                let mut subdirs = Vec::new();
                for e in entries {
                    if budget == 0 {
                        self.ctx.emit(ShellEvent::Anomaly {
                            kind: "tree_limit".into(),
                            detail: cmd.to_owned(),
                        });
                        return (out, any_dir);
                    }
                    budget -= 1;
                    let rel = if shown.is_empty() {
                        e.name.clone()
                    } else {
                        format!("{shown}/{}", e.name)
                    };
                    let display = if implicit {
                        rel.clone()
                    } else if op.ends_with('/') {
                        format!("{op}{rel}")
                    } else {
                        format!("{op}/{rel}")
                    };
                    let p = d.join(&e.name);
                    let kind = if e.meta.kind == FileKind::Symlink && follow {
                        self.fs
                            .stat(&p)
                            .map(|m| m.kind)
                            .unwrap_or(FileKind::Symlink)
                    } else {
                        e.meta.kind
                    };
                    match kind {
                        FileKind::Dir => subdirs.push((p, rel)),
                        FileKind::File => out.push(display),
                        _ => {}
                    }
                }
                stack.extend(subdirs.into_iter().rev());
            }
        }
        (out, any_dir)
    }

    /// How the dialect names standard input in headers and prefixes.
    fn stdin_name(&self, cmd: &str, o: &mut Outcome) -> String {
        match self.text(cmd, "stdin_name", BTreeMap::new()) {
            Some(t) => t,
            None => {
                if o.missing.is_none() {
                    o.missing = Some(MissReason::MissingText {
                        key: format!("{cmd}.stdin_name"),
                    });
                }
                "-".into()
            }
        }
    }

    pub(super) fn concat(
        &mut self,
        cmd: &str,
        files: &[String],
        stdin: &Option<Vec<u8>>,
        o: &mut Outcome,
    ) -> Vec<u8> {
        // One byte over `max_file_bytes` is kept: writing the result to a file then fails,
        // where a silent cut would report success.
        let max = self.ctx.limits.max_file_bytes.saturating_add(1);
        let mut all = Vec::new();
        for (_, d) in self.inputs(cmd, files, stdin, o) {
            all.extend(d);
            if all.len() >= max {
                all.truncate(max);
                break;
            }
        }
        all
    }

    // ---------------------------------------------------------------------------------------
    // Shell state
    // ---------------------------------------------------------------------------------------

    pub(super) fn b_cd(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let mut print = false;
        if args.len() > 1 && self.d.text(name, "too_many").is_some() {
            self.fail(&mut o, name, "too_many", BTreeMap::new(), 1);
            return o;
        }
        let target = match args.first().map(String::as_str) {
            None => self.vars.get("HOME").unwrap_or(&self.user.home).to_owned(),
            Some("-") => match self.vars.get("OLDPWD") {
                Some(v) => {
                    print = true;
                    v.to_owned()
                }
                None => {
                    self.fail(&mut o, name, "oldpwd_not_set", BTreeMap::new(), 1);
                    return o;
                }
            },
            // An empty operand is where the shell already is.
            Some("") => self.cwd.to_string(),
            Some(a) => a.to_owned(),
        };
        let p = match self.path(&target) {
            Ok(p) => p,
            Err(e) => {
                self.fail_path(&mut o, name, e.key(), &target, 1);
                return o;
            }
        };
        let key = match self.fs.stat(&p) {
            Ok(m) if m.kind != FileKind::Dir => Some("not_a_directory"),
            Ok(m) if !self.can(&m, 1) => Some("permission_denied"),
            Ok(_) => None,
            Err(e) => Some(e.key()),
        };
        if let Some(k) = key {
            self.fail_path(&mut o, name, k, &target, 1);
            return o;
        }
        let from = self.cwd.to_string();
        self.fs.cwd = p.clone();
        self.cwd = p;
        let to = self.cwd.to_string();
        self.set_var("OLDPWD".into(), from.clone());
        self.set_var("PWD".into(), to.clone());
        self.ctx.emit(ShellEvent::DirectoryChanged {
            from,
            to: to.clone(),
        });
        if print {
            o.stdout = format!("{to}\n").into_bytes();
        }
        o
    }

    /// How `echo` behaves as it was started: the shell's own word, `/bin/echo`, or the
    /// BusyBox applet (options `echo.program` and `echo.applet`).
    fn echo_spec(&self, argv: &[Vec<u8>]) -> Cow<'_, EchoSpec> {
        let started = if self.applet {
            Some("applet")
        } else {
            argv.first()
                .is_some_and(|a| a.contains(&b'/'))
                .then_some("program")
        };
        started
            .and_then(|how| self.d.option("echo", how))
            .and_then(|v| EchoSpec::deserialize(v).ok())
            .map_or(Cow::Borrowed(&self.d.dialect.echo), Cow::Owned)
    }

    fn b_echo(&self, argv: &[Vec<u8>]) -> Outcome {
        let spec = &*self.echo_spec(argv);
        let mut newline = true;
        let mut esc = spec.escapes_by_default;
        let mut i = 1;
        if spec.options {
            while let Some(a) = argv.get(i) {
                let flags = a.strip_prefix(b"-").filter(|r| {
                    !r.is_empty()
                        && r.iter().all(|c| {
                            matches!(c, b'n' | b'e' | b'E')
                                && spec
                                    .option_letters
                                    .as_ref()
                                    .is_none_or(|l| l.as_bytes().contains(c))
                        })
                });
                let Some(flags) = flags else { break };
                for c in flags {
                    match c {
                        b'n' => newline = false,
                        b'e' => esc = true,
                        _ => esc = false,
                    }
                }
                i += 1;
            }
        }
        let mut out = Vec::new();
        for (k, a) in argv.iter().skip(i).enumerate() {
            if k > 0 {
                out.push(b' ');
            }
            if esc {
                let (b, stop) = printf::escapes(a, spec.hex_escapes, spec.octal_without_zero);
                out.extend(b);
                if stop {
                    return Outcome::ok(out);
                }
            } else {
                out.extend_from_slice(a);
            }
        }
        if newline {
            out.push(b'\n');
        }
        Outcome::ok(out)
    }

    fn b_printf(&mut self, name: &str, argv: &[Vec<u8>]) -> Outcome {
        let mut args = argv.get(1..).unwrap_or_default();
        // `-v name`: into a variable instead of standard output (bash).
        let mut into = None;
        let assigns = self.d.option(name, "assign").and_then(Json::as_bool) == Some(true);
        if assigns
            && let [flag, var, rest @ ..] = args
            && flag == b"-v"
        {
            into = Some(octets::decode(var));
            args = rest;
        }
        let program = self.applet || argv.first().is_some_and(|a| a.contains(&b'/'));
        let refuses = !program
            && self
                .d
                .option(name, "refuses_options")
                .and_then(Json::as_bool)
                == Some(true);
        if refuses
            && let Some(first) = args.first()
            && first.len() > 1
            && first.starts_with(b"-")
            && first != b"--"
        {
            let flag = first.get(..2).unwrap_or(first);
            let mut o = Outcome::default();
            let x = x1("option", octets::decode(flag));
            self.fail(&mut o, name, "invalid_option", x, 2);
            return o;
        }
        if args.first().is_some_and(|a| a == b"--") {
            args = args.get(1..).unwrap_or_default();
        }
        let Some((fmt, rest)) = args.split_first() else {
            let mut o = Outcome::default();
            self.fail(&mut o, name, "usage", BTreeMap::new(), 2);
            return o;
        };
        let hex = program
            || self
                .d
                .option(name, "hex_escapes")
                .and_then(Json::as_bool)
                .unwrap_or(true);
        let quote = (self.d.option(name, "quote").and_then(Json::as_str) == Some("bash"))
            .then(|| self.utf8_locale());
        let strict = self.d.text(name, "invalid_directive").is_some()
            || self.d.text(name, "invalid_character").is_some();
        let (bytes, failures) = printf::printf_forms(
            fmt,
            rest,
            self.output_bound(),
            printf::Forms { hex, quote, strict },
        );
        let mut o = Outcome::ok(bytes);
        if let Some(c) = failures.directive {
            let (key, status) = if self.d.text(name, "invalid_directive").is_some() {
                ("invalid_directive", 2)
            } else {
                ("invalid_character", 1)
            };
            let mut extra = x1("directive", format!("%{}", char::from(c)));
            extra.insert("char", Value::from(char::from(c).to_string()));
            extra.insert("format", Value::from(octets::decode(fmt)));
            let mut said = Outcome::default();
            self.fail(&mut said, name, key, extra, status);
            o.stderr = said.stderr;
            o.status = said.status;
        }
        // What could not be read as a number counts as zero, and the status says so.
        if let Some(bad) = failures.number {
            let status = self.d.status(name, "invalid_number").unwrap_or(1);
            if let Some(t) = self.text(name, "invalid_number", x1("arg", octets::decode(&bad))) {
                o.stderr = octets::encode(&t).into_owned();
            }
            o.status = status;
        }
        if let Some(var) = into {
            let value = octets::decode(&std::mem::take(&mut o.stdout));
            let element = var
                .strip_suffix(']')
                .and_then(|v| v.split_once('['))
                .filter(|_| self.d.dialect.grammar.arrays);
            match element {
                Some((array, sub)) if valid_name(array.as_bytes()) => {
                    if let Some(key) = self.element_key(array, sub) {
                        self.set_element(array, &key, &value);
                    }
                }
                None if valid_name(var.as_bytes()) => self.set_var(var, value),
                _ => self.fail(&mut o, name, "invalid_identifier", x1("name", var), 2),
            }
        }
        o
    }

    fn b_export(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let mut on = true;
        if args.is_empty() || args.iter().all(|a| a == "-p") {
            match self.text(name, "list", BTreeMap::new()) {
                Some(t) => o.stdout = octets::encode(&t).into_owned(),
                None => {
                    o.missing = Some(MissReason::MissingText {
                        key: format!("{name}.list"),
                    })
                }
            }
            return o;
        }
        for a in args {
            match a.as_str() {
                "-n" => {
                    on = false;
                    continue;
                }
                "-p" | "--" => continue,
                _ => {}
            }
            let (k, v) = match a.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (a.as_str(), None),
            };
            if !valid_name(k.as_bytes()) {
                self.fail(&mut o, name, "invalid_identifier", x1("name", a.clone()), 1);
                continue;
            }
            if let Some(v) = v {
                self.set_var(k.to_owned(), v.to_owned());
            } else if on && self.vars.declare(k, None, &self.ctx.limits).is_err() {
                continue;
            }
            // The mark stays through later assignments.
            self.vars.set_exported(k, on);
        }
        o
    }

    async fn b_env(
        &mut self,
        name: &str,
        argv: &[Vec<u8>],
        stdin: Option<Vec<u8>>,
        tty: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let mut i = 1;
        let mut tmp: Vec<(String, String)> = Vec::new();
        // `-i` (and `-`): start from nothing; `-u NAME`: without that variable.
        let mut empty = false;
        let mut without: Vec<String> = Vec::new();
        while let Some(a) = argv.get(i) {
            let s = value_of(a);
            match s.as_str() {
                "-" | "-i" | "--ignore-environment" => {
                    empty = true;
                    i += 1;
                    continue;
                }
                "--" => {
                    i += 1;
                    break;
                }
                "-u" | "--unset" => {
                    without.extend(argv.get(i + 1).map(|a| value_of(a)));
                    i += 2;
                    continue;
                }
                _ => {}
            }
            let attached = s.strip_prefix("--unset=");
            if let Some(v) = attached.or_else(|| s.strip_prefix("-u")) {
                without.push(v.to_owned());
                i += 1;
                continue;
            }
            if s.starts_with('-') {
                return self.bad_option(name, &s);
            }
            match s.split_once('=') {
                Some((k, v)) if !k.is_empty() => tmp.push((k.to_owned(), v.to_owned())),
                _ => break,
            }
            i += 1;
        }
        let dropped: Vec<String> = if empty {
            self.vars.exported().map(|(k, _)| k.to_owned()).collect()
        } else {
            without
        };
        if !self.ctx.meter.build(dropped.len().saturating_mul(64)) {
            return Outcome::status(self.status);
        }
        let saved: Vec<(String, Saved)> = dropped
            .iter()
            .chain(tmp.iter().map(|(k, _)| k))
            .map(|k| (k.clone(), self.vars.save(k)))
            .collect();
        for k in &dropped {
            self.vars.unset(k);
        }
        for (k, v) in tmp {
            self.set_var(k.clone(), v);
            self.vars.set_exported(&k, true);
        }
        // Without a `PATH` the program is still looked for, which `env` itself does not show.
        let default_path = i < argv.len() && self.vars.get("PATH").is_none();
        let path_before = default_path.then(|| self.vars.save("PATH"));
        if default_path {
            self.set_var("PATH".into(), "/bin:/usr/bin".into());
        }
        // `env` runs programs only: a built-in of the shell is none.
        let lost = argv
            .get(i)
            .map(|a| value_of(a))
            .filter(|program| !program.contains('/') && self.find_in_path(program).is_none());
        let o = if let Some(program) = lost.filter(|_| self.d.text(name, "not_found").is_some()) {
            let mut o = Outcome::default();
            self.fail(&mut o, name, "not_found", x1("arg", program), 127);
            o
        } else if i >= argv.len() {
            let mut s = Vec::new();
            for (k, v) in self.vars.exported() {
                s.extend_from_slice(&octets::encode(&format!("{k}={v}\n")));
            }
            // bash tells a program it starts its path, in `_`.
            let underscore = self.d.option(name, "underscore").and_then(Json::as_bool);
            if underscore == Some(true)
                && !empty
                && !self.env_cleared
                && !argv.is_empty()
                && let Some(path) = self.find_in_path(name)
            {
                s.extend_from_slice(&octets::encode(&format!("_={path}\n")));
            }
            Outcome::ok(s)
        } else {
            let rest = argv.get(i..).unwrap_or_default().to_vec();
            // What `env -i` starts inherits no `_` either.
            let cleared = self.env_cleared;
            self.env_cleared |= empty;
            let o = self.dispatch(rest, stdin, tty, out, io).await;
            self.env_cleared = cleared;
            o
        };
        if let Some(old) = path_before {
            self.vars.restore("PATH", old);
        }
        self.restore_variables(saved);
        o
    }

    fn b_exit(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::status(self.status);
        if let Some(a) = args.first() {
            match a.parse::<i64>() {
                Ok(n) => o.status = i32::try_from(n.rem_euclid(256)).unwrap_or(0),
                Err(_) => self.fail(&mut o, name, "numeric_required", x1("arg", a.clone()), 2),
            }
        }
        self.logout = true;
        o
    }

    fn b_history(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        if args.first().map(String::as_str) == Some("-c") {
            self.history.clear();
            return o;
        }
        // A shell that was not started at a prompt keeps no history.
        let off = self
            .d
            .option(name, "interactive_only")
            .and_then(Json::as_bool)
            == Some(true);
        if off && !self.interactive {
            return o;
        }
        let base = self.opt_u64(name, "base").unwrap_or(1);
        let lines: Vec<String> = self.history.iter().cloned().collect();
        for (i, l) in lines.into_iter().enumerate() {
            let mut x = x1("line", l);
            x.insert("n", Value::from(base.saturating_add(i as u64)));
            match self.text(name, "line", x) {
                Some(t) => o.stdout.extend_from_slice(&octets::encode(&t)),
                None => {
                    o.missing = Some(MissReason::MissingText {
                        key: format!("{name}.line"),
                    });
                    break;
                }
            }
        }
        o
    }

    pub(super) fn shell_builtins(&self) -> Vec<String> {
        self.d
            .option("type", "builtins")
            .and_then(Json::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn b_which(&self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let names: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
        if names.is_empty() {
            o.status = self.d.status(name, "usage").unwrap_or(1);
            if let Some(t) = self.text(name, "usage", BTreeMap::new()) {
                o.stderr = octets::encode(&t).into_owned();
            }
            return o;
        }
        let all = args.iter().any(|a| a == "-a");
        for n in names {
            let found = if all {
                self.all_in_path(n)
            } else {
                self.find_in_path(n).into_iter().collect()
            };
            if found.is_empty() {
                self.fail(&mut o, name, "not_found", x1("name", n.clone()), 1);
            }
            for p in found {
                o.stdout.extend_from_slice(format!("{p}\n").as_bytes());
            }
        }
        o
    }

    /// Whether `word` is one of the shell's reserved words.
    pub(super) fn shell_keywords(&self) -> Vec<String> {
        self.d
            .option("type", "keywords")
            .and_then(Json::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn is_keyword(&self, word: &str) -> bool {
        self.d
            .option("type", "keywords")
            .and_then(Json::as_array)
            .is_some_and(|k| k.iter().any(|k| k.as_str() == Some(word)))
    }

    fn b_type(&self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let builtins = self.shell_builtins();
        // `-t`, `-a`, `-p` and `-P` where the shell has them (bash, and part of ash).
        let takes: &str = self
            .d
            .option(name, "options")
            .and_then(Json::as_str)
            .unwrap_or_default();
        let mut args = args;
        let (mut kind, mut all, mut path_only) = (false, false, false);
        while let Some(a) = args.first() {
            let Some(flags) = a
                .strip_prefix('-')
                .filter(|f| !f.is_empty() && f.chars().all(|c| takes.contains(c)))
            else {
                break;
            };
            kind |= flags.contains('t');
            all |= flags.contains('a');
            path_only |= flags.contains(['p', 'P']);
            args = args.get(1..).unwrap_or_default();
        }
        // bash expands aliases only at a terminal, and reports them only then.
        let aliases = self.interactive
            || self
                .d
                .option(name, "alias_interactive_only")
                .and_then(Json::as_bool)
                != Some(true);
        let mut failed = 0;
        for n in args {
            if kind || path_only {
                let found = if aliases && self.aliases.contains_key(n) {
                    Some(("alias", None))
                } else if self.is_keyword(n) {
                    Some(("keyword", None))
                } else if self.funcs.contains_key(n) {
                    Some(("function", None))
                } else if builtins.iter().any(|b| b == n) {
                    Some(("builtin", None))
                } else {
                    self.find_in_path(n).map(|p| ("file", Some(p)))
                };
                match found {
                    Some((what, path)) => {
                        let line = match (&path, path_only) {
                            (Some(p), true) => Some(p.clone()),
                            (_, true) => None,
                            _ => Some(what.to_owned()),
                        };
                        // ash answers `-t` with the path or the name.
                        let line = match self.d.option(name, "kind_is_path").and_then(Json::as_bool)
                        {
                            Some(true) => Some(path.unwrap_or_else(|| n.clone())),
                            _ => line,
                        };
                        if let Some(line) = line {
                            o.stdout.extend_from_slice(format!("{line}\n").as_bytes());
                        }
                    }
                    None => o.status = 1,
                }
                continue;
            }
            if let Some(value) = self.aliases.get(n).filter(|_| aliases) {
                let mut x = x1("name", n.clone());
                x.insert("value", Value::from(value.clone()));
                self.say(&mut o, "type", "alias", x, 0, true, false);
            } else if self.is_keyword(n) {
                self.say(
                    &mut o,
                    name,
                    "keyword",
                    x1("name", n.clone()),
                    0,
                    true,
                    false,
                );
            } else if self.funcs.contains_key(n) {
                self.say(
                    &mut o,
                    name,
                    "function",
                    x1("name", n.clone()),
                    0,
                    true,
                    false,
                );
            } else if builtins.iter().any(|b| b == n) {
                self.say(
                    &mut o,
                    name,
                    "builtin",
                    x1("name", n.clone()),
                    0,
                    true,
                    false,
                );
                if all && let Some(p) = self.find_in_path(n) {
                    let mut x = x1("name", n.clone());
                    x.insert("path", Value::from(p));
                    self.say(&mut o, name, "file", x, 0, true, false);
                }
            } else {
                let found = if all {
                    self.all_in_path(n)
                } else {
                    self.find_in_path(n).into_iter().collect()
                };
                if found.is_empty() {
                    let answers = self
                        .d
                        .option(name, "not_found_stdout")
                        .and_then(Json::as_bool)
                        == Some(true);
                    let x = x1("name", n.clone());
                    if answers {
                        self.say(&mut o, name, "not_found", x, 1, true, false);
                        failed = o.status;
                    } else {
                        self.fail(&mut o, name, "not_found", x, 1);
                    }
                }
                for p in found {
                    let mut x = x1("name", n.clone());
                    x.insert("path", Value::from(p));
                    self.say(&mut o, name, "file", x, 0, true, false);
                }
            }
        }
        if failed != 0 {
            o.status = failed;
        }
        o
    }

    async fn b_command(
        &mut self,
        name: &str,
        argv: &[Vec<u8>],
        stdin: Option<Vec<u8>>,
        tty: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let first = argv.get(1).map(|a| value_of(a));
        match first.as_deref() {
            Some("-v") => {
                let mut o = Outcome::status(0);
                let mut found = false;
                let builtins = self.shell_builtins();
                // ash looks at the first name only.
                let names = match self
                    .d
                    .option("command", "first_only")
                    .and_then(Json::as_bool)
                {
                    Some(true) => 1,
                    _ => usize::MAX,
                };
                for a in argv.iter().skip(2).take(names).map(|a| value_of(a)) {
                    if let Some(value) = self.aliases.get(&a).cloned() {
                        let mut x = x1("name", a.clone());
                        x.insert("quoted", Value::from(value.replace('\'', r"'\''")));
                        x.insert("value", Value::from(value));
                        self.say(&mut o, "command", "alias", x, 0, true, false);
                        found = true;
                    } else if builtins.contains(&a) || self.is_keyword(&a) {
                        o.stdout.extend_from_slice(format!("{a}\n").as_bytes());
                        found = true;
                    } else if let Some(p) = self.find_in_path(&a) {
                        o.stdout.extend_from_slice(format!("{p}\n").as_bytes());
                        found = true;
                    }
                }
                if !found && argv.len() > 2 {
                    o.status = self.d.status(name, "not_found").unwrap_or(1);
                }
                o
            }
            Some("-V") => {
                let rest: Vec<String> = argv.iter().skip(2).map(|a| value_of(a)).collect();
                self.b_type(name, &rest)
            }
            Some(s) if s.starts_with('-') => self.bad_option(name, s),
            Some(_) => {
                let rest = argv.get(1..).unwrap_or_default().to_vec();
                self.dispatch(rest, stdin, tty, out, io).await
            }
            None => Outcome::default(),
        }
    }

    /// `builtin name [arg…]`: the shell's own command of that name, and nothing else.
    async fn b_builtin(
        &mut self,
        name: &str,
        argv: &[Vec<u8>],
        stdin: Option<Vec<u8>>,
        tty: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let Some(first) = argv.get(1).map(|a| value_of(a)) else {
            return Outcome::default();
        };
        if !self.shell_builtins().contains(&first) {
            let mut o = Outcome::default();
            self.fail(&mut o, name, "not_builtin", x1("name", first), 1);
            return o;
        }
        let rest = argv.get(1..).unwrap_or_default().to_vec();
        if self.d.dialect.commands.contains_key(&first) {
            self.run_named(&first, rest, stdin, tty, out, io).await
        } else {
            Outcome {
                missing: Some(MissReason::NotCaptured),
                status: 1,
                ..Outcome::default()
            }
        }
    }

    fn b_sleep(&self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        if args.is_empty() {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
            return o;
        }
        let mut total = 0f64;
        for a in args {
            let (num, mult) = match a.strip_suffix(['s', 'm', 'h', 'd']) {
                Some(n) => (
                    n,
                    match a.chars().last() {
                        Some('m') => 60.0,
                        Some('h') => 3600.0,
                        Some('d') => 86400.0,
                        _ => 1.0,
                    },
                ),
                None => (a.as_str(), 1.0),
            };
            match num.parse::<f64>() {
                Ok(v) if v.is_finite() && v >= 0.0 => total += v * mult,
                _ => {
                    self.fail(&mut o, name, "invalid_number", x1("arg", a.clone()), 1);
                    return o;
                }
            }
        }
        let ms = (total * 1000.0).min(u64::MAX as f64) as u64;
        o.delay_ms = ms.min(self.ctx.limits.max_delay_ms);
        o
    }

    /// Renders text `key`, appending to stderr (`to_err`) or stdout, if `show`; sets the
    /// status from the dialect or `default_status`. A missing shown text is a miss.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn say(
        &self,
        o: &mut Outcome,
        cmd: &str,
        key: &str,
        extra: BTreeMap<&'static str, Value>,
        default_status: i32,
        show: bool,
        to_err: bool,
    ) {
        if show {
            match self.text(cmd, key, extra) {
                Some(t) if to_err => o.stderr.extend_from_slice(&octets::encode(&t)),
                Some(t) => o.stdout.extend_from_slice(&octets::encode(&t)),
                None => {
                    if o.missing.is_none() {
                        o.missing = Some(MissReason::MissingText {
                            key: format!("{cmd}.{key}"),
                        });
                    }
                }
            }
        }
        o.status = self
            .d
            .status(&self.spoken(cmd, key), key)
            .unwrap_or(default_status);
    }

    // ---------------------------------------------------------------------------------------
    // ls
    // ---------------------------------------------------------------------------------------

    fn user_name(&self, uid: u32, numeric: bool) -> String {
        if !numeric && let Some(u) = self.passwd.iter().find(|u| u.uid == uid) {
            return u.name.clone();
        }
        uid.to_string()
    }

    fn group_name(&self, gid: u32, numeric: bool) -> String {
        if !numeric && let Some(g) = self.groups.iter().find(|g| g.gid == gid) {
            return g.name.clone();
        }
        gid.to_string()
    }

    fn ls_entry(&self, name: &str, m: &FileMeta, o: &Opts) -> Json {
        let spec = &self.d.dialect.ls;
        let now = self.ctx.now_secs();
        let tz_off = self
            .facts
            .get("tz_offset")
            .and_then(Json::as_i64)
            .unwrap_or(0);
        let tz_name = self
            .facts
            .get("tz_name")
            .and_then(Json::as_str)
            .unwrap_or("UTC");
        let recent =
            m.mtime <= now.saturating_add(60) && now.saturating_sub(m.mtime) < spec.recent_secs;
        let fmt = if recent {
            &spec.date_recent
        } else {
            &spec.date_old
        };
        let date = timefmt::strftime(m.mtime, fmt, tz_off, tz_name, &self.d.dialect.locale);
        let numeric = o.has('n');
        let (major, minor) = m.rdev.unwrap_or((0, 0));
        let size = if m.rdev.is_some() {
            format!("{major}, {minor}")
        } else {
            m.size.to_string()
        };
        let classify = match m.kind {
            FileKind::Dir => "/",
            FileKind::Symlink => "@",
            FileKind::Fifo => "|",
            FileKind::Socket => "=",
            _ if m.mode & 0o111 != 0 => "*",
            _ => "",
        };
        let display = if o.has('F') {
            format!("{name}{classify}")
        } else {
            name.to_owned()
        };
        json!({
            "mode": ls::mode_string(m),
            "nlink": m.nlink.to_string(),
            "owner": self.user_name(m.uid, numeric),
            "group": self.group_name(m.gid, numeric),
            "size": size,
            "size_h": if self.d.dialect.ls.human_one_decimal {
                ls::human_one_decimal(m.size)
            } else {
                ls::human_size(m.size)
            },
            "major": major,
            "minor": minor,
            "dev_major": m.rdev.map(|d| d.0.to_string()),
            "dev_minor": m.rdev.map(|d| d.1.to_string()),
            "date": date,
            "name": name,
            "display": display,
            "target": m.target,
            "kind": m.kind,
            "mtime": m.mtime,
            "inode": m.inode.to_string(),
            "blocks": m.blocks.to_string(),
            "uid": m.uid,
            "gid": m.gid,
        })
    }

    /// What `ls --color` paints the file with (option `ls.colors`, by kind).
    fn ls_color(&self, m: &FileMeta) -> Option<&str> {
        let kind = match m.kind {
            FileKind::Dir if m.mode & 0o1002 == 0o1002 => "sticky_other_writable",
            FileKind::Dir if m.mode & 0o2 != 0 => "other_writable",
            FileKind::Dir if m.mode & 0o1000 != 0 => "sticky",
            FileKind::Dir => "dir",
            FileKind::Symlink => "link",
            FileKind::Fifo => "fifo",
            FileKind::Socket => "socket",
            FileKind::BlockDevice => "block",
            FileKind::CharDevice => "char",
            FileKind::File if m.mode & 0o4000 != 0 => "setuid",
            FileKind::File if m.mode & 0o2000 != 0 => "setgid",
            FileKind::File if m.mode & 0o111 != 0 => "exec",
            FileKind::File => return None,
        };
        self.d.option("ls", "colors")?.get(kind)?.as_str()
    }

    /// `name` in the colour of `m`; the first colour of the output is preceded by a reset.
    fn ls_paint(&self, name: &str, m: &FileMeta, painted: &mut bool) -> String {
        match self.ls_color(m) {
            Some(code) => {
                let reset = if *painted { "" } else { "\x1b[0m" };
                *painted = true;
                format!("{reset}\x1b[{code}m{name}\x1b[0m")
            }
            None => name.to_owned(),
        }
    }

    fn ls_render(
        &self,
        entries: Vec<(String, FileMeta)>,
        opts: &Opts,
        is_dir: bool,
        tty: bool,
        color: bool,
        o: &mut Outcome,
    ) {
        let mut entries = entries;
        // -U and -f leave the directory's own order.
        if !opts.has('U') && !opts.has('f') {
            let sort = self.d.dialect.ls.sort;
            ls::sort_names(&mut entries, |e| e.0.as_str(), sort);
            if opts.has('t') {
                entries.sort_by_key(|e| std::cmp::Reverse(e.1.mtime));
            } else if opts.has('S') {
                entries.sort_by_key(|e| std::cmp::Reverse(e.1.size));
            }
            if opts.has('r') {
                entries.reverse();
            }
        }
        let long = ['l', 'n', 'g', 'o'].iter().any(|c| opts.has(*c));
        let mut painted = o.stdout.contains(&0x1b);
        let total: u64 = entries
            .iter()
            .map(|(_, m)| m.blocks)
            .fold(0, u64::saturating_add);
        if long {
            let mut rows: Vec<Json> = entries
                .iter()
                .map(|(n, m)| self.ls_entry(n, m, opts))
                .collect();
            if color {
                for (row, (n, m)) in rows.iter_mut().zip(&entries) {
                    let shown = self.ls_paint(n, m, &mut painted);
                    let row_display = row.get("display").and_then(Json::as_str);
                    let mark = row_display.and_then(|d| d.strip_prefix(n.as_str()));
                    let display = format!("{shown}{}", mark.unwrap_or_default());
                    if let Some(map) = row.as_object_mut() {
                        map.insert("display".to_owned(), json!(display));
                    }
                }
            }
            let mut widths = serde_json::Map::new();
            for k in [
                "mode",
                "nlink",
                "owner",
                "group",
                "size",
                "size_h",
                "date",
                "inode",
                "blocks",
                "dev_major",
                "dev_minor",
                "blocks",
            ] {
                let w = rows
                    .iter()
                    .filter_map(|r| r.get(k).and_then(Json::as_str))
                    .map(|s| s.chars().count())
                    .max()
                    .unwrap_or(0);
                widths.insert(k.to_owned(), json!(w));
            }
            let flags: serde_json::Map<String, Json> = opts
                .flags
                .iter()
                .map(|(c, _)| (c.to_string(), json!(true)))
                .collect();
            let mut x = BTreeMap::new();
            x.insert("entries", to_value(&rows));
            x.insert("widths", to_value(&widths));
            x.insert("total", Value::from(total));
            x.insert(
                "total_h",
                Value::from(ls::human_size(total.saturating_mul(1024))),
            );
            x.insert("is_dir", Value::from(is_dir));
            x.insert("flags", to_value(&flags));
            let ctx = self.context(x);
            match self
                .d
                .templates
                .render_named(&self.d.dialect.ls.long_template, &ctx)
            {
                Ok(t) => o.stdout.extend_from_slice(t.as_bytes()),
                Err(e) => {
                    self.ctx.render_anomaly(&e.to_string());
                    o.missing = Some(MissReason::RenderFailed {
                        detail: e.to_string(),
                    });
                }
            }
            return;
        }
        let width_of = |it: &dyn Fn(&FileMeta) -> String| {
            entries.iter().map(|(_, m)| it(m).len()).max().unwrap_or(0)
        };
        let inode_width = width_of(&|m| m.inode.to_string());
        let block_width = width_of(&|m| m.blocks.to_string());
        if opts.has('s') && is_dir {
            o.stdout
                .extend_from_slice(format!("total {total}\n").as_bytes());
        }
        // Each name, and the columns it takes on a terminal.
        let names: Vec<(String, usize)> = entries
            .iter()
            .map(|(n, m)| {
                let mut s = String::new();
                if opts.has('i') {
                    s.push_str(&format!("{:>inode_width$} ", m.inode));
                }
                if opts.has('s') {
                    s.push_str(&format!("{:>block_width$} ", m.blocks));
                }
                let mut len = s.len().saturating_add(n.chars().count());
                if color {
                    s.push_str(&self.ls_paint(n, m, &mut painted));
                } else {
                    s.push_str(n);
                }
                let marked = opts.has('F') || (opts.has('p') && m.kind == FileKind::Dir);
                if marked {
                    let mark = match m.kind {
                        FileKind::Dir => "/",
                        FileKind::Symlink => "@",
                        FileKind::Fifo => "|",
                        FileKind::Socket => "=",
                        FileKind::File if m.mode & 0o111 != 0 => "*",
                        _ => "",
                    };
                    s.push_str(mark);
                    len = len.saturating_add(mark.len());
                }
                (s, len)
            })
            .collect();
        let screen = usize::from(self.size.cols);
        let width = if tty { screen } else { 80 };
        if opts.has('m') {
            // GNU `ls -m`: a list with commas, broken before the line would fill.
            let names: Vec<String> = names.into_iter().map(|n| n.0).collect();
            o.stdout
                .extend_from_slice(ls::commas(&names, width).as_bytes());
        } else if !opts.has('1') && (tty || opts.has('C') || opts.has('x')) {
            let tabs = self.d.option("ls", "tabsize").and_then(Json::as_u64);
            let out = match tabs {
                Some(t) => {
                    let t = if color {
                        0
                    } else {
                        usize::try_from(t).unwrap_or(0)
                    };
                    ls::gnu_columns(&names, width, t, opts.has('x'))
                }
                None => {
                    let names: Vec<String> = names.into_iter().map(|n| n.0).collect();
                    ls::columns(&names, width, self.d.dialect.ls.column_gap)
                }
            };
            o.stdout.extend_from_slice(out.as_bytes());
        } else {
            for (n, _) in names {
                o.stdout.extend_from_slice(n.as_bytes());
                o.stdout.push(b'\n');
            }
        }
    }

    /// Charges the rows of one listing before they are built; false when the line must stop
    /// or its output is full already.
    fn pay_ls(&self, rows: usize, long: bool, o: &Outcome) -> bool {
        // A long row is some twenty values and as many texts, a short one its name.
        let (work, bytes) = if long { (64, 1024) } else { (8, 64) };
        o.stdout.len() < self.output_bound()
            && self.pay_context()
            && self.ctx.meter.work(16 + (rows as u64).saturating_mul(work))
            && self.ctx.meter.build(rows.saturating_mul(bytes))
    }

    fn b_ls(&mut self, name: &str, args: &[String], tty: bool) -> Outcome {
        // `ls --color` alone means always.
        let args: Vec<String> = args
            .iter()
            .map(|a| {
                if a == "--color" {
                    "--color=always".to_owned()
                } else {
                    a.clone()
                }
            })
            .collect();
        let (plain, color) = self.take_color(&args, tty);
        let opts = match parse_opts(
            &plain,
            "laAhd1trSinFRQmCxsucgopkNqUf",
            "",
            &[
                ("recursive", 'R'),
                ("all", 'a'),
                ("almost-all", 'A'),
                ("human-readable", 'h'),
                ("directory", 'd'),
                ("classify", 'F'),
                ("inode", 'i'),
                ("reverse", 'r'),
                ("size", 's'),
                ("no-group", 'G'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        if color && self.d.option("ls", "colors").is_none() {
            return Outcome {
                missing: Some(MissReason::UnsupportedArguments),
                status: 1,
                ..Outcome::default()
            };
        }
        let lacks =
            |c: char| opts.has(c) && self.opt_str(name, "flags").is_some_and(|f| !f.contains(c));
        if let Some(c) = ['m', 'Q'].into_iter().find(|c| lacks(*c)) {
            return self.bad_option(name, &format!("-{c}"));
        }
        let mut o = Outcome::default();
        let operands = if opts.operands.is_empty() {
            vec![".".to_owned()]
        } else {
            opts.operands.clone()
        };
        let long = ['l', 'n', 'g', 'o'].iter().any(|c| opts.has(*c));
        let mut files: Vec<(String, FileMeta)> = Vec::new();
        let mut dirs: Vec<(String, VPath)> = Vec::new();
        for op in &operands {
            let resolved = self
                .path(op)
                .and_then(|p| self.fs.lstat(&p).map(|m| (p, m)));
            let (p, lm) = match resolved {
                Ok(x) => x,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), op, 2);
                    continue;
                }
            };
            let follow =
                lm.kind == FileKind::Symlink && (!long || op.ends_with('/')) && !opts.has('d');
            let m = if follow {
                self.fs.stat(&p).unwrap_or_else(|_| lm.clone())
            } else {
                lm.clone()
            };
            if m.kind == FileKind::Dir && !opts.has('d') {
                dirs.push((op.clone(), p));
            } else {
                files.push((op.clone(), if long { lm } else { m }));
            }
        }
        let status_so_far = o.status;
        let mut groups = 0usize;
        if !files.is_empty() && self.pay_ls(files.len(), long, &o) {
            self.ls_render(files, &opts, false, tty, color, &mut o);
            groups += 1;
        }
        let sort = self.d.dialect.ls.sort;
        ls::sort_names(&mut dirs, |d| d.0.as_str(), sort);
        let recursive = opts.has('R') && !opts.has('d');
        let headers = operands.len() > 1 || recursive;
        // A stack: with -R each directory's subdirectories are listed right after it.
        dirs.reverse();
        let mut budget = self.ctx.limits.max_tree_entries;
        while let Some((op, p)) = dirs.pop() {
            let Ok(dm) = self.fs.stat(&p) else { continue };
            if !self.can(&dm, 4) {
                self.fail_path(&mut o, name, "cannot_open_dir", op.as_str(), 2);
                continue;
            }
            let Ok(list) = self.fs.read_dir(&p) else {
                self.fail_path(&mut o, name, "cannot_open_dir", op.as_str(), 2);
                continue;
            };
            if !self.pay_ls(list.len(), long, &o) {
                break;
            }
            let mut entries: Vec<(String, FileMeta)> = Vec::new();
            let all = opts.has('a') || opts.has('f');
            if all {
                entries.push((".".into(), dm.clone()));
                let parent = self.fs.stat(&p.parent()).unwrap_or_else(|_| dm.clone());
                entries.push(("..".into(), parent));
            }
            let mut subdirs: Vec<(String, VPath)> = Vec::new();
            for e in list {
                if e.name.starts_with('.') && !all && !opts.has('A') {
                    continue;
                }
                if recursive && e.meta.kind == FileKind::Dir {
                    if budget == 0 {
                        self.ctx.emit(ShellEvent::Anomaly {
                            kind: "tree_limit".into(),
                            detail: name.to_owned(),
                        });
                    } else {
                        budget -= 1;
                        let shown = if op.ends_with('/') {
                            format!("{op}{}", e.name)
                        } else {
                            format!("{op}/{}", e.name)
                        };
                        subdirs.push((shown, p.join(&e.name)));
                    }
                }
                entries.push((e.name, e.meta));
            }
            ls::sort_names(&mut subdirs, |d| d.0.as_str(), sort);
            dirs.extend(subdirs.into_iter().rev());
            if groups > 0 && self.d.dialect.ls.blank_between {
                o.stdout.push(b'\n');
            }
            if headers {
                let ctx = self.context(x1("path", op.clone()));
                match self
                    .d
                    .templates
                    .render_inline(&self.d.dialect.ls.dir_header, &ctx)
                {
                    Ok(h) => o.stdout.extend_from_slice(h.as_bytes()),
                    Err(e) => {
                        self.ctx.render_anomaly(&e.to_string());
                        o.missing = Some(MissReason::RenderFailed {
                            detail: e.to_string(),
                        });
                    }
                }
            }
            self.ls_render(entries, &opts, true, tty, color, &mut o);
            groups += 1;
        }
        if o.status == 0 {
            o.status = status_so_far;
        }
        o
    }

    // ---------------------------------------------------------------------------------------
    // Text utilities
    // ---------------------------------------------------------------------------------------

    fn b_cat(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let long = [
            ("number", 'n'),
            ("number-nonblank", 'b'),
            ("show-all", 'A'),
            ("show-ends", 'E'),
            ("show-tabs", 'T'),
            ("show-nonprinting", 'v'),
            ("squeeze-blank", 's'),
        ];
        let accepted = self
            .opt_str(name, "flags")
            .unwrap_or_else(|| "AbeEnstTuv".to_owned());
        let opts = match parse_opts(args, &accepted, "", &long) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let data = self.concat(name, &opts.operands, &stdin, &mut o);
        o.stdout = if opts.flags.is_empty() {
            data
        } else {
            let all = opts.has('A');
            let style = CatStyle {
                number: opts.has('n'),
                number_nonblank: opts.has('b'),
                ends: all || opts.has('E') || opts.has('e'),
                tabs: all || opts.has('T') || opts.has('t'),
                visible: all || opts.has('v') || opts.has('e') || opts.has('t'),
                squeeze: opts.has('s'),
            };
            cat_styled(&data, style, self.output_bound())
        };
        o
    }

    fn b_head_tail(
        &mut self,
        imp: &str,
        name: &str,
        args: &[String],
        stdin: Option<Vec<u8>>,
    ) -> Outcome {
        let mut legacy = None;
        let mut rest = Vec::new();
        for a in args {
            let value_of_flag = rest.last().is_some_and(|l: &String| l == "-n" || l == "-c");
            match a.strip_prefix('-') {
                Some(n)
                    if !value_of_flag && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    legacy = Some(n.to_owned())
                }
                _ => rest.push(a.clone()),
            }
        }
        let (letters, long): (_, &[(&str, char)]) = if imp == "tail" {
            ("nqvcfF", &[("lines", 'n'), ("bytes", 'c'), ("follow", 'f')])
        } else {
            ("nqvc", &[("lines", 'n'), ("bytes", 'c')])
        };
        let opts = match parse_opts(&rest, letters, "nc", long) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let default = self.opt_u64(name, "default_lines").unwrap_or(10);
        // `head -n -N`: all but the last N; `tail` takes `-N` as `N`.
        let signed = |text: &str| -> (bool, String) {
            match text.strip_prefix('-') {
                Some(rest) => (imp == "head", rest.to_owned()),
                None => (false, text.to_owned()),
            }
        };
        let amount = if let Some(c) = opts.value('c') {
            let (but_last, c) = signed(c);
            c.parse::<usize>()
                .map(if but_last {
                    text::Amount::AllButBytes
                } else {
                    text::Amount::Bytes
                })
                .map_err(|_| c.clone())
        } else if let Some(n) = opts.value('n').map(str::to_owned).or(legacy) {
            if let Some(from) = n.strip_prefix('+').filter(|_| imp == "tail") {
                from.parse::<usize>()
                    .map(text::Amount::FromLine)
                    .map_err(|_| n.clone())
            } else {
                let (but_last, n) = signed(&n);
                n.parse::<usize>()
                    .map(if but_last {
                        text::Amount::AllButLines
                    } else {
                        text::Amount::Lines
                    })
                    .map_err(|_| n.clone())
            }
        } else {
            Ok(text::Amount::Lines(usize::try_from(default).unwrap_or(10)))
        };
        let amount = match amount {
            Ok(a) => a,
            Err(bad) => {
                self.fail(&mut o, name, "invalid_number", x1("arg", bad), 1);
                o.missing = Some(MissReason::UnsupportedArguments);
                return o;
            }
        };
        // `head -c N` takes N bytes of an endless device, however many that is.
        self.device_want = match amount {
            text::Amount::Bytes(n) if imp == "head" => Some(n),
            _ => None,
        };
        let inputs = self.inputs(name, &opts.operands, &stdin, &mut o);
        self.device_want = None;
        let headers = (opts.operands.len() > 1 || opts.has('v')) && !opts.has('q');
        for (i, (path, data)) in inputs.into_iter().enumerate() {
            if headers {
                let shown = match path {
                    Some(p) => p,
                    None => self.stdin_name(name, &mut o),
                };
                let mut x = x1("path", shown);
                x.insert("first", Value::from(i == 0));
                self.say(&mut o, name, "file_header", x, 0, true, false);
            }
            let part = if imp == "head" {
                text::head(&data, amount)
            } else {
                text::tail(&data, amount)
            };
            o.stdout.extend(part);
        }
        o
    }

    fn b_wc(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let opts = match parse_opts(
            args,
            "lwcm",
            "",
            &[
                ("lines", 'l'),
                ("words", 'w'),
                ("bytes", 'c'),
                ("chars", 'm'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let any = ['l', 'w', 'c', 'm'].iter().any(|c| opts.has(*c));
        let flags = json!({
            "l": !any || opts.has('l'),
            "w": !any || opts.has('w'),
            "c": !any || opts.has('c'),
            "m": opts.has('m'),
        });
        let counts: Vec<(Option<String>, text::WcCounts)> = match self.measured.take() {
            Some(Measured::Counts(c)) => {
                let named = opts.operands.first().filter(|f| *f != "-");
                vec![(named.cloned(), c)]
            }
            _ => self
                .inputs(name, &opts.operands, &stdin, &mut o)
                .iter()
                .map(|(p, d)| (p.clone(), text::wc(d)))
                .collect(),
        };
        let mut total = text::WcCounts::default();
        for (_, c) in &counts {
            total.lines = total.lines.saturating_add(c.lines);
            total.words = total.words.saturating_add(c.words);
            total.bytes = total.bytes.saturating_add(c.bytes);
            total.chars = total.chars.saturating_add(c.chars);
        }
        let width = [total.lines, total.words, total.bytes, total.chars]
            .iter()
            .map(|n| n.to_string().len())
            .max()
            .unwrap_or(1);
        let status = o.status;
        let multi = counts.len() > 1;
        // GNU's columns are as wide as the size of all the files named: one column of one
        // file needs none, and input that is no file takes seven.
        let columns = ['l', 'w', 'c', 'm']
            .iter()
            .filter(|c| opts.has(**c))
            .count();
        let columns = if columns == 0 { 3 } else { columns };
        let size_width = if opts.operands.is_empty() {
            0
        } else if opts.operands.len() == 1 && columns == 1 {
            1
        } else {
            let mut size = 0u64;
            let mut other = false;
            for f in opts.operands.iter().take(1024) {
                match self.path(f).and_then(|p| self.fs.stat(&p)) {
                    Ok(m) if f != "-" && m.kind == FileKind::File => {
                        size = size.saturating_add(m.size);
                    }
                    Ok(_) => other = true,
                    Err(_) => other |= f == "-",
                }
            }
            let digits = size.to_string().len();
            if other { digits.max(7) } else { digits }
        };
        // It gives a total for several names, even if only one could be read.
        let several = opts.operands.len() > 1;
        let rows = counts
            .into_iter()
            .map(|(p, c)| (p, c, false))
            .chain((multi || several).then_some((None, total, true)));
        for (path, c, is_total) in rows {
            let mut x = BTreeMap::new();
            x.insert("counts", to_value(&c));
            x.insert("flags", to_value(&flags));
            x.insert("path", Value::from(path));
            x.insert("total", Value::from(is_total));
            x.insert("width", Value::from(width));
            x.insert("files", Value::from(multi || several));
            x.insert("size_width", Value::from(size_width));
            self.say(&mut o, name, "line", x, 0, true, false);
        }
        o.status = status;
        o
    }

    /// `--color[=WHEN]` (and `--colour`) taken out of the arguments: what remains, and
    /// whether to colour. It takes its value in the same word or not at all.
    fn take_color(&self, args: &[String], tty: bool) -> (Vec<String>, bool) {
        let mut color = false;
        let mut rest: Vec<String> = Vec::with_capacity(args.len());
        let mut ended = false;
        // Colours "if on a terminal" are a terminal type's: none without one.
        let auto = tty && !matches!(self.vars.get("TERM"), None | Some("" | "dumb"));
        for a in args {
            ended = ended || a == "--";
            let value = a
                .strip_prefix("--color")
                .or_else(|| a.strip_prefix("--colour"))
                .filter(|_| !ended);
            match value {
                Some("") => color = auto,
                Some(v) if v.starts_with('=') => {
                    color = match v {
                        "=always" | "=yes" | "=force" => true,
                        "=auto" | "=tty" | "=if-tty" => auto,
                        _ => false,
                    };
                }
                _ => rest.push(a.clone()),
            }
        }
        (rest, color)
    }

    fn b_grep(
        &mut self,
        name: &str,
        args: &[String],
        color: bool,
        stdin: Option<Vec<u8>>,
    ) -> Outcome {
        let opts = match parse_opts(
            args,
            "ivcnoqEFwsHhlerRxmABCPfLaIzbGZ",
            "emABCf",
            &[
                ("recursive", 'r'),
                ("dereference-recursive", 'R'),
                ("ignore-case", 'i'),
                ("invert-match", 'v'),
                ("count", 'c'),
                ("line-number", 'n'),
                ("only-matching", 'o'),
                ("quiet", 'q'),
                ("silent", 'q'),
                ("extended-regexp", 'E'),
                ("fixed-strings", 'F'),
                ("word-regexp", 'w'),
                ("no-messages", 's'),
                ("files-with-matches", 'l'),
                ("regexp", 'e'),
                ("line-regexp", 'x'),
                ("max-count", 'm'),
                ("after-context", 'A'),
                ("before-context", 'B'),
                ("context", 'C'),
                ("perl-regexp", 'P'),
                ("file", 'f'),
                ("files-without-match", 'L'),
                ("text", 'a'),
                ("basic-regexp", 'G'),
                ("null", 'Z'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        if let Some(o) = self.refuse_options(name, args, &opts, "ivcnoqEFwsHhlerRxmABCPfLaIzbGZ") {
            return o;
        }
        let mut o = Outcome::default();
        let mut operands = opts.operands.clone();
        let mut patterns: Vec<String> = opts.values('e').iter().map(|p| (*p).to_owned()).collect();
        for file in opts.values('f') {
            let file = file.to_owned();
            match self.read_file(&file) {
                Ok(d) => patterns.extend(
                    super::octets::decode(&d)
                        .lines()
                        .take(256)
                        .map(str::to_owned),
                ),
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), &file, 2);
                    return o;
                }
            }
        }
        if patterns.is_empty() {
            if opts.values('f').is_empty() {
                if operands.is_empty() {
                    self.fail(&mut o, name, "usage", BTreeMap::new(), 2);
                    return o;
                }
                patterns.push(operands.remove(0));
            } else {
                // A file of no patterns selects nothing.
                o.status = 1;
                return o;
            }
        }
        let perl = opts.has('P');
        let number = |c: char| opts.value(c).map(|v| v.parse::<usize>());
        for c in ['m', 'A', 'B', 'C'] {
            if let Some(Err(_)) = number(c) {
                self.fail(
                    &mut o,
                    name,
                    "invalid_context",
                    x1("arg", opts.value(c).unwrap_or_default().to_owned()),
                    2,
                );
                return o;
            }
        }
        let count_of = |c: char| number(c).and_then(Result::ok);
        // Several patterns are one alternation in the syntax they are written in.
        let pattern = if patterns.len() == 1 {
            patterns.first().cloned().unwrap_or_default()
        } else if opts.has('F') || opts.has('E') || perl {
            patterns
                .iter()
                .map(|p| {
                    if opts.has('F') {
                        regex::escape(p)
                    } else {
                        format!("(?:{p})")
                    }
                })
                .collect::<Vec<_>>()
                .join("|")
        } else {
            patterns.join(r"\|")
        };
        let joined_fixed = patterns.len() > 1 && opts.has('F');
        // `-x`: the whole line must match.
        let extended_given = opts.has('E') || perl || joined_fixed;
        let (core, fixed, extended) = if opts.has('x') {
            let core = if opts.has('F') && !joined_fixed {
                regex::escape(&pattern)
            } else if extended_given {
                pattern.clone()
            } else {
                text::bre_to_ere(&pattern)
            };
            (format!("^(?:{core})$"), false, true)
        } else {
            (
                pattern.clone(),
                opts.has('F') && !joined_fixed,
                extended_given,
            )
        };
        if !self.ctx.meter.work(core.len() as u64 * 32 + 2048) {
            return o;
        }
        let re = match text::matcher(&core, fixed, extended, opts.has('i'), opts.has('w')) {
            Ok(r) => r,
            Err(_) => {
                self.fail(&mut o, name, "bad_regex", x1("pattern", pattern), 2);
                return o;
            }
        };
        let recursive = opts.has('r') || opts.has('R');
        let mut walked = false;
        if recursive {
            let (files, any_dir) = self.expand_trees(name, &operands, opts.has('R'));
            walked = any_dir;
            operands = files;
        }
        let mut err = Outcome::default();
        let inputs = self.inputs(name, &operands, &stdin, &mut err);
        if !opts.has('s') {
            o.stderr.extend(err.stderr);
        }
        if o.missing.is_none() {
            o.missing = err.missing;
        }
        let prefix = ((operands.len() > 1 || walked) && !opts.has('h')) || opts.has('H');
        // `-Z`: a NUL ends each listed name. Before matching lines it is not emulated.
        let listing = opts.has('l') || opts.has('L');
        if opts.has('Z') && prefix && !listing {
            o.missing = Some(MissReason::UnsupportedArguments);
        }
        let go = text::GrepOpts {
            invert: opts.has('v'),
            count: opts.has('c'),
            line_numbers: opts.has('n'),
            only_matching: opts.has('o'),
            quiet: opts.has('q') || opts.has('l') || opts.has('L'),
            max_count: count_of('m').map_or(0, |n| n as u64),
            before: count_of('B')
                .or_else(|| count_of('C'))
                .unwrap_or(0)
                .min(10_000),
            after: count_of('A')
                .or_else(|| count_of('C'))
                .unwrap_or(0)
                .min(10_000),
            color,
        };
        let mut selected = 0u64;
        for (path, data) in inputs {
            let shown = match path {
                Some(p) => p,
                None if prefix || opts.has('l') || opts.has('L') => self.stdin_name(name, &mut o),
                None => String::new(),
            };
            // A fixed string is searched for, whatever its size.
            let matching = if fixed {
                0
            } else {
                text::match_cost(&core, data.len())
            };
            let work = (data.len() as u64 / 16).saturating_add(matching);
            if !self.ctx.meter.work(work) {
                break;
            }
            let room = self.output_bound().saturating_sub(o.stdout.len());
            let prefix = prefix.then_some(shown.as_bytes());
            let (text_out, n) = text::grep_bounded(&data, &re, go, prefix, room);
            selected = selected.saturating_add(n);
            if (opts.has('l') && n > 0 || opts.has('L') && n == 0) && !opts.has('q') {
                if color {
                    text::grep_paint(&mut o.stdout, "35", shown.as_bytes());
                } else {
                    o.stdout.extend_from_slice(shown.as_bytes());
                }
                o.stdout.push(if opts.has('Z') { 0 } else { b'\n' });
            }
            o.stdout.extend(text_out);
            if o.stdout.len() > self.output_bound() {
                break;
            }
        }
        o.status = if err.status != 0 && !(opts.has('q') && selected > 0) {
            self.d.status(name, "error").unwrap_or(2)
        } else if selected > 0 {
            0
        } else {
            1
        };
        o
    }

    fn b_sort(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let accepted = self
            .opt_str(name, "flags")
            .unwrap_or_else(|| "bfhnrsuVktoTSm".to_owned());
        let opts = match parse_opts(
            args,
            &accepted,
            "ktoTS",
            &[
                ("reverse", 'r'),
                ("numeric-sort", 'n'),
                ("unique", 'u'),
                ("ignore-case", 'f'),
                ("human-numeric-sort", 'h'),
                ("version-sort", 'V'),
                ("stable", 's'),
                ("ignore-leading-blanks", 'b'),
                ("key", 'k'),
                ("field-separator", 't'),
                ("output", 'o'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let mut keys = Vec::new();
        for spec in opts.values('k') {
            match sort_key(spec) {
                Some(k) => keys.push(k),
                None => {
                    self.fail(&mut o, name, "bad_key", x1("arg", spec.to_owned()), 2);
                    o.missing = Some(MissReason::UnsupportedArguments);
                    return o;
                }
            }
        }
        let all = self.concat(name, &opts.operands, &stdin, &mut o);
        // Sorting keeps a list of the lines.
        if !self.afford_lines(&all, 16) {
            return o;
        }
        let sorted = text::sort(
            &all,
            text::SortOpts {
                reverse: opts.has('r'),
                numeric: opts.has('n'),
                unique: opts.has('u'),
                fold: opts.has('f'),
                human: opts.has('h'),
                version: opts.has('V'),
                stable: opts.has('s'),
                skip_blanks: opts.has('b'),
                separator: opts.value('t').and_then(|t| match t {
                    "\\t" => Some(b'\t'),
                    "\\0" => Some(0),
                    other => other.bytes().next(),
                }),
                keys,
            },
        );
        match opts.value('o') {
            Some(file) => {
                let file = file.to_owned();
                if let Err(e) = self.write_file(&file, &sorted, false, WriteCause::Redirect) {
                    self.fail_path(&mut o, name, e.key(), &file, 2);
                }
            }
            None => o.stdout = sorted,
        }
        o
    }

    /// Charges a list of `data`'s lines, `each` bytes a line, and a step for each.
    fn afford_lines(&self, data: &[u8], each: usize) -> bool {
        let n = text::line_count(data);
        self.ctx.meter.build(n.saturating_mul(each)) && self.ctx.meter.work(n as u64)
    }

    fn b_uniq(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let opts = match parse_opts(
            args,
            "cdui",
            "",
            &[
                ("count", 'c'),
                ("repeated", 'd'),
                ("unique", 'u'),
                ("ignore-case", 'i'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        // `uniq IN OUT` (writing to OUT) is not emulated.
        if let Some(extra) = opts.operands.get(1) {
            return self.bad_option(name, extra);
        }
        let all = self.concat(name, &opts.operands, &stdin, &mut o);
        // The list of the lines, and the list of their runs.
        if !self.afford_lines(&all, 40) {
            return o;
        }
        let fmt = self
            .d
            .option(name, "count_format")
            .and_then(Json::as_str)
            .map(str::to_owned);
        for (n, l) in text::uniq_runs_by(&all, opts.has('i')) {
            if (opts.has('d') && n < 2) || (opts.has('u') && n > 1) {
                continue;
            }
            // A count before each line makes the output longer than the input.
            if !self.ctx.meter.build(l.len().saturating_add(16)) {
                break;
            }
            if opts.has('c') {
                match &fmt {
                    Some(f) => o.stdout.extend(printf::printf(
                        f.as_bytes(),
                        &[n.to_string().into_bytes()],
                        4096,
                    )),
                    None => {
                        o.missing = Some(MissReason::MissingText {
                            key: format!("{name}.count_format"),
                        });
                    }
                }
            }
            o.stdout.extend_from_slice(l);
            o.stdout.push(b'\n');
        }
        o
    }

    fn b_cut(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let opts = match parse_opts(
            args,
            "dfcb",
            "dfcb",
            &[
                ("delimiter", 'd'),
                ("fields", 'f'),
                ("characters", 'c'),
                ("bytes", 'b'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let (spec, delim) = if let Some(f) = opts.value('f') {
            let d = opts.value('d').map_or(Some(b'\t'), |d| d.bytes().next());
            (f, d)
        } else if let Some(c) = opts.value('c').or(opts.value('b')) {
            (c, None)
        } else {
            self.fail(&mut o, name, "usage", BTreeMap::new(), 1);
            return o;
        };
        let Some(list) = text::parse_list(spec) else {
            self.fail(&mut o, name, "invalid_list", x1("list", spec.to_owned()), 1);
            return o;
        };
        let all = self.concat(name, &opts.operands, &stdin, &mut o);
        o.stdout = text::cut(&all, &list, delim);
        o
    }

    fn b_tr(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let opts = match parse_opts(
            args,
            "dscC",
            "",
            &[
                ("delete", 'd'),
                ("squeeze-repeats", 's'),
                ("complement", 'c'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let delete = opts.has('d');
        let squeeze = opts.has('s');
        let (set1, set2) = match (opts.operands.first(), opts.operands.get(1)) {
            (Some(a), None) if delete != squeeze => (a.clone(), None),
            (Some(a), Some(b)) if !delete || squeeze => (a.clone(), Some(b.clone())),
            _ => {
                self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
                return o;
            }
        };
        let set1 = if opts.has('c') || opts.has('C') {
            text::tr_complement(set1.as_bytes())
        } else {
            set1.into_bytes()
        };
        let data = stdin.unwrap_or_default();
        let set2 = set2.as_ref().map(String::as_bytes);
        o.stdout = if squeeze && set2.is_none() && !delete {
            data
        } else {
            text::tr(&data, &set1, set2, delete)
        };
        if squeeze {
            // Runs of the last set given become one.
            let set = text::tr_set(set2.unwrap_or(&set1));
            o.stdout.dedup_by(|a, b| a == b && set.contains(a));
        }
        o
    }

    /// `awk [-F fs] [-v var=value]... [-f progfile | 'program'] [operand...]`, interpreted
    /// by [`awk`](super::awk) under `max_awk_steps`. Programs using what the interpreter
    /// lacks (pipes, redirections, `system`) are misses. Error texts: `usage`,
    /// `division_by_zero`, `limit` (optional: without it the output stops silently).
    async fn b_awk(
        &mut self,
        name: &str,
        args: &[String],
        stdin: Option<Vec<u8>>,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let mut o = Outcome::default();
        let mut field_sep: Option<Vec<u8>> = None;
        let mut assigns: Vec<(String, Vec<u8>)> = Vec::new();
        let mut prog_files: Vec<String> = Vec::new();
        let mut i = 0usize;
        // Options end at the program text (POSIX).
        while let Some(a) = args.get(i) {
            if a == "--" {
                i += 1;
                break;
            }
            let Some(rest) = a.strip_prefix('-').filter(|r| !r.is_empty()) else {
                break;
            };
            let (flag, inline) = match rest.char_indices().nth(1) {
                Some((pos, _)) => (rest.get(..pos).unwrap_or(rest), rest.get(pos..)),
                None => (rest, None),
            };
            if !matches!(flag, "F" | "v" | "f") {
                return self.bad_option(name, a);
            }
            let value = match inline {
                Some(v) => v.to_owned(),
                None => {
                    i += 1;
                    match args.get(i) {
                        Some(v) => v.clone(),
                        None => return self.bad_option(name, a),
                    }
                }
            };
            match flag {
                "F" => field_sep = Some(value.into_bytes()),
                "v" => match awk::is_assignment(&value) {
                    Some(kv) => assigns.push(kv),
                    None => {
                        o.missing = Some(MissReason::UnsupportedArguments);
                        return o;
                    }
                },
                _ => prog_files.push(value),
            }
            i += 1;
        }
        let rest = args.get(i..).unwrap_or_default();
        let (prog_text, operands) = if prog_files.is_empty() {
            let Some(p) = rest.first() else {
                self.fail(&mut o, name, "usage", BTreeMap::new(), 2);
                return o;
            };
            (p.clone(), rest.get(1..).unwrap_or_default())
        } else {
            let mut text = String::new();
            for f in &prog_files {
                match self.read_file(f) {
                    Ok(d) => {
                        text.push_str(&String::from_utf8_lossy(&d));
                        text.push('\n');
                    }
                    Err(e) => {
                        self.fail_path(&mut o, name, e.key(), f, 2);
                        return o;
                    }
                }
            }
            (text, rest)
        };
        let lim = awk::AwkLimits {
            // Within both the run's own bound and what the line has left.
            max_steps: self
                .ctx
                .limits
                .max_awk_steps
                .min(self.ctx.meter.work_left() / AWK_STEP_WORK),
            max_string: self.ctx.limits.max_variable_bytes.max(1024),
            max_output: self.output_bound(),
            max_array_entries: self.ctx.limits.max_awk_entries.max(16),
            max_depth: self.ctx.limits.max_syntax_depth,
            max_memory: self.ctx.limits.max_awk_memory,
            max_stack: self
                .ctx
                .limits
                .max_stack_bytes
                .saturating_add(self.ctx.limits.max_stack_bytes / 8),
        };
        let program = match awk::parse_within(&prog_text, lim.max_depth, lim.max_stack) {
            Ok(p) => p,
            Err(e) => {
                // What the program would have fetched is still evidence.
                self.report_unrun(&unrun::literals(prog_text.as_bytes()));
                // The two mistakes the dialect can word; anything else is a miss.
                let known = match &e {
                    awk::AwkError::Unsupported(what) if what == "unterminated block" => {
                        let line = prog_text.lines().count() as u64 + 1;
                        Some(("unterminated", x1("line", line)))
                    }
                    awk::AwkError::Unsupported(what) => what
                        .strip_prefix("function ")
                        .and_then(|w| w.strip_suffix(" not defined"))
                        .map(|f| {
                            let line = prog_text.lines().count() as u64 + 1;
                            let mut extra = x1("name", f.to_owned());
                            extra.insert("line", Value::from(line));
                            ("undefined_function", extra)
                        }),
                    _ => None,
                };
                match known {
                    Some((key, extra)) if self.d.text(name, key).is_some() => {
                        self.fail(&mut o, name, key, extra, 2);
                    }
                    _ => o.missing = Some(MissReason::UnsupportedArguments),
                }
                return o;
            }
        };
        // Operands: assignments and inputs, read lazily in order. Reads are bounded by
        // `max_file_bytes` in total.
        let mut sources = Vec::new();
        let mut budget = self.ctx.limits.max_file_bytes;
        let mut any_input = false;
        for op in operands {
            if let Some((k, v)) = awk::is_assignment(op) {
                sources.push(awk::AwkSource::Assign(k, v));
                continue;
            }
            any_input = true;
            if op == "-" {
                let d = stdin.clone().unwrap_or_default();
                budget = budget.saturating_sub(d.len());
                sources.push(awk::AwkSource::Input {
                    name: None,
                    data: d,
                });
                continue;
            }
            match self.read_file(op) {
                Ok(mut d) => {
                    d.truncate(budget);
                    budget = budget.saturating_sub(d.len());
                    sources.push(awk::AwkSource::Input {
                        name: Some(op.clone()),
                        data: d,
                    });
                }
                Err(e) => {
                    sources.push(awk::AwkSource::Unreadable {
                        name: op.clone(),
                        key: e.key(),
                    });
                    break;
                }
            }
        }
        if !any_input {
            sources.push(awk::AwkSource::Input {
                name: None,
                data: stdin.unwrap_or_default(),
            });
        }
        let mut argv = vec![name.to_owned()];
        argv.extend(operands.iter().cloned());
        let env = awk::AwkEnv {
            argv,
            environ: self
                .vars
                .exported()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            assigns,
            field_sep,
            ieee_division: self
                .d
                .option(name, "ieee_division")
                .and_then(Json::as_bool)
                .unwrap_or(false),
            now: self.ctx.now_secs(),
            style: match self.d.option(name, "style").and_then(Json::as_str) {
                Some("mawk") => awk::AwkStyle::Mawk,
                Some("busybox") => awk::AwkStyle::Busybox,
                _ => awk::AwkStyle::Posix,
            },
        };
        // What the program's commands gave: each one that is asked for runs once, and the
        // program starts again with the answer.
        let mut results: Vec<(awk::AwkCommand, awk::AwkResult)> = Vec::new();
        let run = loop {
            // What `getline <` reads shares the bound on the operands.
            let mut left = budget;
            let mut reader = |path: &str| {
                let mut d = self.read_file(path).ok()?;
                d.truncate(left);
                left = left.saturating_sub(d.len());
                Some(d)
            };
            let mut asked = 0usize;
            let mut runner = |c: &awk::AwkCommand| {
                let found = results.get(asked).filter(|(k, _)| k == c);
                asked += 1;
                found.map(|(_, r)| r.clone())
            };
            let run = awk::run_with(
                &program,
                sources.clone(),
                &env,
                lim,
                &mut reader,
                &mut runner,
            );
            self.ctx
                .meter
                .work(run.steps.saturating_mul(AWK_STEP_WORK).saturating_add(1));
            match run.error {
                Some(awk::AwkError::NeedCommand(command))
                    if results.len() < MAX_AWK_COMMANDS && !self.stopped() =>
                {
                    let result = self.awk_command(&command, out, io).await;
                    results.push((command, result));
                }
                _ => break run,
            }
        };
        o.stdout = run.stdout;
        o.stderr = run.stderr;
        o.status = run.status;
        for file in run.files {
            let path = octets::decode(&file.name);
            if let Err(e) = self.write_file(&path, &file.data, file.append, WriteCause::Builtin) {
                let mut extra = x1("path", path);
                extra.insert("error", Value::from(e.key()));
                self.fail(&mut o, name, "cannot_write", extra, 2);
            }
        }
        match run.error {
            None => {}
            Some(awk::AwkError::NeedCommand(_)) => {
                o.missing = Some(MissReason::UnsupportedArguments);
            }
            Some(awk::AwkError::Unsupported(_) | awk::AwkError::Runtime(_)) => {
                self.report_unrun(&unrun::literals(prog_text.as_bytes()));
                o.stdout.clear();
                o.missing = Some(MissReason::UnsupportedArguments);
            }
            Some(awk::AwkError::DivisionByZero) => {
                self.fail(&mut o, name, "division_by_zero", BTreeMap::new(), 2);
            }
            Some(awk::AwkError::Unreadable { name: f, key }) => {
                self.fail_path(&mut o, name, key, &f, 2);
            }
            Some(awk::AwkError::Limit(what)) => {
                self.ctx.emit(ShellEvent::Anomaly {
                    kind: "awk_limit".into(),
                    detail: what.to_owned(),
                });
                if self.d.text(name, "limit").is_some() {
                    self.fail(&mut o, name, "limit", x1("what", what), 2);
                } else {
                    o.status = self.d.status(name, "limit").unwrap_or(2);
                }
            }
        }
        o
    }

    /// Runs one command of an `awk` program in a child shell, as `sh -c` would.
    async fn awk_command(
        &mut self,
        command: &awk::AwkCommand,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> awk::AwkResult {
        let depth = self.stdin_stack.len();
        if let Some(data) = &command.stdin {
            self.stdin_stack.push((Arc::new(data.clone()), 0));
        }
        let status = self.status;
        self.child_opts = ShellOpts::default();
        let r = Box::pin(self.interpret(
            &command.line,
            Vec::new(),
            Some("sh".to_owned()),
            out,
            io,
            Some("sh"),
        ))
        .await;
        self.stdin_stack.truncate(depth);
        self.status = status;
        awk::AwkResult {
            stdout: r.stdout,
            stderr: r.stderr,
            status: r.status,
        }
    }

    fn b_base64(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let opts = match parse_opts(
            args,
            "dwi",
            "w",
            &[("decode", 'd'), ("wrap", 'w'), ("ignore-garbage", 'i')],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        if let Some(o) = self.refuse_options(name, args, &opts, "dwi") {
            return o;
        }
        let mut o = Outcome::default();
        let data = self.concat(
            name,
            opts.operands.get(..1).unwrap_or_default(),
            &stdin,
            &mut o,
        );
        if opts.has('d') {
            // A lenient decoder passes over what is not of its alphabet.
            let lenient = self.d.option(name, "lenient").and_then(Json::as_bool) == Some(true);
            let clean: Vec<u8> = data
                .into_iter()
                .filter(|b| {
                    !b.is_ascii_whitespace()
                        && (!lenient || b.is_ascii_alphanumeric() || b"+/=".contains(b))
                })
                .collect();
            let engine = base64::engine::GeneralPurpose::new(
                &base64::alphabet::STANDARD,
                base64::engine::GeneralPurposeConfig::new()
                    .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
            );
            match engine.decode(&clean) {
                Ok(d) => o.stdout = d,
                Err(_) => self.fail(&mut o, name, "invalid_input", BTreeMap::new(), 1),
            }
            return o;
        }
        let wrap = match opts.value('w') {
            Some(w) => match w.parse::<usize>() {
                Ok(w) => w,
                Err(_) => {
                    self.fail(&mut o, name, "invalid_wrap", x1("arg", w.to_owned()), 1);
                    return o;
                }
            },
            None => match self
                .opt_u64(name, "wrap")
                .and_then(|w| usize::try_from(w).ok())
            {
                Some(w) => w,
                None => {
                    o.missing = Some(MissReason::MissingText {
                        key: format!("{name}.wrap"),
                    });
                    76
                }
            },
        };
        let enc = base64::engine::general_purpose::STANDARD.encode(&data);
        if wrap == 0 {
            o.stdout = enc.into_bytes();
        } else {
            for chunk in enc.as_bytes().chunks(wrap) {
                o.stdout.extend_from_slice(chunk);
                o.stdout.push(b'\n');
            }
        }
        o
    }

    // ---------------------------------------------------------------------------------------
    // File manipulation
    // ---------------------------------------------------------------------------------------

    pub(super) fn parent_writable(&self, p: &VPath) -> Result<(), FsError> {
        let parent = self.fs.stat(&p.parent())?;
        if parent.kind != FileKind::Dir {
            return Err(FsError::NotADirectory);
        }
        if !self.can(&parent, 2) {
            return Err(FsError::PermissionDenied);
        }
        Ok(())
    }

    fn b_touch(&mut self, name: &str, args: &[String]) -> Outcome {
        let opts = match parse_opts(
            args,
            "cdrtamh",
            "drt",
            &[
                ("no-create", 'c'),
                ("date", 'd'),
                ("reference", 'r'),
                ("no-dereference", 'h'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        if opts.operands.is_empty() {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
        }
        let now = self.ctx.now_secs().saturating_add(self.clock_shift);
        let offset = self
            .facts
            .get("tz_offset")
            .and_then(Json::as_i64)
            .unwrap_or(0);
        // The instant to give the files, and whether it is a whole second.
        let mut when = (now, false);
        if let Some(text) = opts.value('d') {
            let forms = datearg::Forms {
                relative: self.d.option("date", "relative").and_then(Json::as_bool) != Some(false),
            };
            match datearg::parse(text, now, offset, forms) {
                Some(t) => when = (t, true),
                None => {
                    let text = text.to_owned();
                    self.fail(&mut o, name, "invalid_date", x1("arg", text), 1);
                    return o;
                }
            }
        }
        if let Some(text) = opts.value('t') {
            match datearg::stamp(text, now, offset) {
                Some(t) => when = (t, true),
                None => {
                    let text = text.to_owned();
                    self.fail(&mut o, name, "invalid_date", x1("arg", text), 1);
                    return o;
                }
            }
        }
        if let Some(file) = opts.value('r') {
            let file = file.to_owned();
            match self.path(&file).and_then(|p| self.fs.stat(&p)) {
                Ok(m) => when = (m.mtime, self.exact_times.contains(&m.inode)),
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), &file, 1);
                    return o;
                }
            }
        }
        // `-a` alone leaves the modification time, which is the only one kept.
        let keeps_mtime = opts.has('a') && !opts.has('m');
        for f in &opts.operands {
            let r = self.path(f).and_then(|p| match self.fs.stat(&p) {
                Ok(m) if self.can(&m, 2) || m.uid == self.user.uid => {
                    if keeps_mtime {
                        return Ok(());
                    }
                    self.fs.set_mtime(&p, when.0)
                }
                Ok(_) => Err(FsError::PermissionDenied),
                Err(FsError::NotFound) if opts.has('c') => Ok(()),
                Err(FsError::NotFound) => self
                    .write_file(f, b"", true, WriteCause::Touch)
                    .and_then(|_| self.fs.set_mtime(&p, when.0)),
                Err(e) => Err(e),
            });
            if let Err(e) = r {
                self.fail_path(&mut o, name, e.key(), f, 1);
            } else if let Ok(m) = self.path(f).and_then(|p| self.fs.stat(&p)) {
                if when.1 && self.exact_times.len() < 4096 {
                    self.exact_times.insert(m.inode);
                } else {
                    self.exact_times.remove(&m.inode);
                }
            }
        }
        o
    }

    fn b_mkdir(&mut self, name: &str, args: &[String]) -> Outcome {
        let opts = match parse_opts(
            args,
            "pmv",
            "m",
            &[("parents", 'p'), ("mode", 'm'), ("verbose", 'v')],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        if opts.operands.is_empty() {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
        }
        let mode = match opts.value('m') {
            Some(m) => match apply_mode(m, 0o777, self.umask, true) {
                Some(m) => Some(m),
                None => {
                    self.fail(&mut o, name, "invalid_mode", x1("mode", m.to_owned()), 1);
                    return o;
                }
            },
            None => None,
        };
        for f in &opts.operands {
            let p = match self.path(f) {
                Ok(p) => p,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), f, 1);
                    continue;
                }
            };
            let targets: Vec<VPath> = if opts.has('p') {
                let comps = p.components().to_vec();
                (1..=comps.len())
                    .map(|n| {
                        comps
                            .get(..n)
                            .unwrap_or_default()
                            .iter()
                            .fold(VPath::root(), |acc, c| acc.join(c))
                    })
                    .collect()
            } else {
                vec![p.clone()]
            };
            // The operand's own prefixes, which `-v` names the directories by.
            let typed: Vec<(VPath, String)> = if opts.has('v') && opts.has('p') {
                let slash =
                    self.d.option(name, "prefix_slash").and_then(Json::as_bool) == Some(true);
                f.match_indices('/')
                    .map(|(k, _)| k)
                    .filter(|k| *k > 0)
                    .take(self.ctx.limits.max_tree_entries)
                    .filter(|_| self.ctx.meter.work(f.len() as u64 / 8 + 1))
                    .filter_map(|k| {
                        let prefix = f.get(..k + usize::from(slash))?;
                        Some((self.path(prefix).ok()?, prefix.to_owned()))
                    })
                    .collect()
            } else {
                Vec::new()
            };
            let mut failed = false;
            for t in targets {
                match self.fs.stat(&t) {
                    Ok(m) if m.kind == FileKind::Dir && opts.has('p') => continue,
                    Ok(_) => {
                        let key = if opts.has('p') {
                            "not_a_directory"
                        } else {
                            "file_exists"
                        };
                        self.fail_path(&mut o, name, key, f, 1);
                        failed = true;
                        break;
                    }
                    Err(FsError::NotFound) => {}
                    Err(e) => {
                        self.fail_path(&mut o, name, e.key(), f, 1);
                        failed = true;
                        break;
                    }
                }
                let who = self.creator(0o777);
                let r = self
                    .parent_writable(&t)
                    .and_then(|()| self.fs.mkdir(&t, who));
                if let Err(e) = r {
                    self.fail_path(&mut o, name, e.key(), f, 1);
                    failed = true;
                    break;
                }
                self.ctx.emit(ShellEvent::FileWritten {
                    path: t.to_string(),
                    bytes: 0,
                    sha256: String::new(),
                    cause: WriteCause::Mkdir,
                });
                if opts.has('v') {
                    let shown = typed.iter().find(|(p, _)| *p == t).map_or(f, |(_, s)| s);
                    self.note(&mut o, name, "created", x1("path", shown.clone()));
                }
            }
            if !failed && let Some(m) = mode {
                let _ = self.fs.set_mode(&p, m);
            }
        }
        o
    }

    fn b_rm(&mut self, name: &str, args: &[String]) -> Outcome {
        let opts = match parse_opts(
            args,
            "rRfv",
            "",
            &[("recursive", 'r'), ("force", 'f'), ("verbose", 'v')],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let recursive = opts.has('r') || opts.has('R');
        let force = opts.has('f');
        if opts.operands.is_empty() && !force {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
        }
        for f in &opts.operands {
            let p = match self.path(f) {
                Ok(p) => p,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), f, 1);
                    continue;
                }
            };
            if p.is_root() && recursive {
                self.fail_path(&mut o, name, "preserve_root", f, 1);
                continue;
            }
            let m = match self.fs.lstat(&p) {
                Ok(m) => m,
                Err(FsError::NotFound) if force => continue,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), f, 1);
                    continue;
                }
            };
            if m.kind == FileKind::Dir && !recursive {
                self.fail_path(&mut o, name, "is_a_directory", f, 1);
                continue;
            }
            // What `-v` will name, listed while it still exists.
            let gone = if opts.has('v') {
                self.removal_list(&p, f, m.kind == FileKind::Dir)
            } else {
                Vec::new()
            };
            let r = self
                .parent_writable(&p)
                .and_then(|()| self.fs.remove(&p, recursive));
            match r {
                Ok(()) => {
                    self.ctx.emit(ShellEvent::FileDeleted {
                        path: p.to_string(),
                    });
                    for (shown, dir) in gone {
                        let key = if dir { "removed_dir" } else { "removed" };
                        self.note(&mut o, name, key, x1("path", shown));
                    }
                }
                Err(e) => self.fail_path(&mut o, name, e.key(), f, 1),
            }
        }
        o
    }

    /// What removing `path` (typed as `typed`) takes, each directory after its contents, as
    /// `rm -v` lists it. Bounded by the tree limit and by the line's memory.
    fn removal_list(&mut self, path: &VPath, typed: &str, dir: bool) -> Vec<(String, bool)> {
        let mut out = Vec::new();
        // An entry, and whether its contents are listed already.
        let mut stack = vec![(path.clone(), typed.to_owned(), dir, false)];
        let mut budget = self.ctx.limits.max_tree_entries;
        while let Some((p, shown, dir, listed)) = stack.pop() {
            if !dir || listed {
                out.push((shown, dir));
                continue;
            }
            stack.push((p.clone(), shown.clone(), true, true));
            let entries = self.fs.read_dir(&p).unwrap_or_default();
            if !self.pay_entries(entries.len()) {
                break;
            }
            let base = shown.trim_end_matches('/');
            for e in entries.into_iter().rev() {
                if budget == 0 || !self.ctx.meter.build(base.len() + e.name.len()) {
                    return out;
                }
                budget -= 1;
                let child = format!("{base}/{}", e.name);
                let is_dir = e.meta.kind == FileKind::Dir;
                stack.push((p.join(&e.name), child, is_dir, false));
            }
        }
        out
    }

    fn b_rmdir(&mut self, name: &str, args: &[String]) -> Outcome {
        let opts = match parse_opts(args, "", "", &[]) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        if opts.operands.is_empty() {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
        }
        for f in &opts.operands {
            let r = self.path(f).and_then(|p| {
                self.parent_writable(&p)?;
                self.fs.remove_dir(&p)?;
                Ok(p)
            });
            match r {
                Ok(p) => self.ctx.emit(ShellEvent::FileDeleted {
                    path: p.to_string(),
                }),
                Err(e) => self.fail_path(&mut o, name, e.key(), f, 1),
            }
        }
        o
    }

    /// Destination for `cp`/`mv`: inside `dest` when it is a directory.
    pub(super) fn dest_path(&self, src: &str, dest: &str) -> Result<VPath, FsError> {
        let d = self.path(dest)?;
        match self.fs.stat(&d) {
            Ok(m) if m.kind == FileKind::Dir => {
                let s = self.path(src)?;
                Ok(d.join(s.file_name().unwrap_or_default()))
            }
            _ => Ok(d),
        }
    }

    /// Whether `cp`/`mv` of `src` to `dest` would name one file twice (hard links).
    fn same_file(&self, src: &str, dest: &str) -> bool {
        let found = self.path(src).and_then(|s| {
            let d = self.dest_path(src, dest)?;
            Ok((self.fs.lstat(&s)?, self.fs.lstat(&d)?))
        });
        found.is_ok_and(|(a, b)| a.inode == b.inode && a.kind != FileKind::Dir)
    }

    fn fail_same_file(&self, o: &mut Outcome, cmd: &str, src: &str, dest: &str) {
        let mut x = x1("path", src.to_owned());
        x.insert("dest", Value::from(dest.to_owned()));
        self.fail(o, cmd, "same_file", x, 1);
    }

    fn b_cp(&mut self, name: &str, args: &[String]) -> Outcome {
        let opts = match parse_opts(
            args,
            "fprRadv",
            "",
            &[
                ("force", 'f'),
                ("recursive", 'r'),
                ("archive", 'a'),
                ("verbose", 'v'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let recursive = opts.has('r') || opts.has('R') || opts.has('a');
        let keep = opts.has('p') || opts.has('a');
        let verbose = opts.has('v');
        let mut o = Outcome::default();
        let Some((dest, srcs)) = opts.operands.split_last().filter(|(_, s)| !s.is_empty()) else {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
            return o;
        };
        let mut budget = self.ctx.limits.max_tree_entries;
        for s in srcs {
            let src_meta = match self.path(s).and_then(|p| self.fs.stat(&p)) {
                Ok(m) => m,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), s, 1);
                    continue;
                }
            };
            if src_meta.kind == FileKind::Dir {
                if recursive {
                    self.copy_tree(name, s, dest, (keep, verbose), &mut budget, &mut o);
                } else {
                    self.fail_path(&mut o, name, "omitting_directory", s, 1);
                }
                continue;
            }
            if self.same_file(s, dest) {
                self.fail_same_file(&mut o, name, s, dest);
                continue;
            }
            let data = match self.read_file(s) {
                Ok(d) => d,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), s, 1);
                    continue;
                }
            };
            let shown = verbose.then(|| self.typed_dest(s, dest));
            let r = self.dest_path(s, dest).and_then(|d| {
                let ds = d.to_string();
                self.write_file(&ds, &data, false, WriteCause::Copy)
            });
            match r {
                Ok(d) => {
                    let _ = self.fs.set_mode(&d, src_meta.mode & 0o7777 & !self.umask);
                    if let Some(shown) = shown {
                        let mut x = x1("path", s.clone());
                        x.insert("dest", Value::from(shown));
                        self.note(&mut o, name, "copied", x);
                    }
                }
                Err(e) => self.fail_path(&mut o, name, e.key(), dest, 1),
            }
        }
        o
    }

    /// `cp -r` of directory `src` to `dest` (into it when it is a directory). Symbolic
    /// links are copied as links; a copy into the source's own tree is refused.
    fn copy_tree(
        &mut self,
        name: &str,
        src: &str,
        dest: &str,
        (keep, verbose): (bool, bool),
        budget: &mut usize,
        o: &mut Outcome,
    ) {
        let (sp, dp) = match self.path(src).and_then(|sp| {
            let dp = match self
                .path(dest)
                .and_then(|d| self.fs.stat(&d).map(|m| (d, m)))
            {
                Ok((d, m)) if m.kind == FileKind::Dir => d.join(sp.file_name().unwrap_or_default()),
                Ok(_) => return Err(FsError::NotADirectory),
                Err(FsError::NotFound) => self.path(dest)?,
                Err(e) => return Err(e),
            };
            Ok((sp, dp))
        }) {
            Ok(x) => x,
            Err(e) => {
                self.fail_path(o, name, e.key(), dest, 1);
                return;
            }
        };
        if dp.starts_with(&sp) {
            self.fail_path(o, name, "invalid_argument", dest, 1);
            return;
        }
        let shown = verbose.then(|| self.typed_dest(src, dest));
        // Where directories are named after their contents (BusyBox).
        let after = self.d.option(name, "dirs_after").and_then(Json::as_bool) == Some(true);
        let below = |from: &VPath, base: &str| {
            let rest = from.components().get(sp.components().len()..);
            rest.unwrap_or_default()
                .iter()
                .fold(base.trim_end_matches('/').to_owned(), |s, c| {
                    format!("{s}/{c}")
                })
        };
        // A directory to name once all above it on the stack is copied.
        let mut named: Vec<(usize, VPath)> = Vec::new();
        let mut stack = vec![(sp.clone(), dp)];
        while let Some((from, to)) = stack.pop() {
            if *budget == 0 {
                self.ctx.emit(ShellEvent::Anomaly {
                    kind: "tree_limit".into(),
                    detail: name.to_owned(),
                });
                return;
            }
            *budget -= 1;
            if !self.pay_entries(2) {
                return;
            }
            let meta = match self.fs.lstat(&from) {
                Ok(m) => m,
                Err(e) => {
                    self.fail_path(o, name, e.key(), &from.to_string(), 1);
                    continue;
                }
            };
            let to_s = to.to_string();
            match meta.kind {
                FileKind::Dir => {
                    let entries = match self.fs.read_dir(&from) {
                        Ok(v) => v,
                        Err(e) => {
                            self.fail_path(o, name, e.key(), &from.to_string(), 1);
                            continue;
                        }
                    };
                    let made = match self.fs.stat(&to) {
                        Ok(m) if m.kind == FileKind::Dir => Ok(()),
                        Ok(_) => Err(FsError::Exists),
                        Err(_) => self.parent_writable(&to).and_then(|()| {
                            let who = self.creator(meta.mode & 0o7777);
                            self.fs.mkdir(&to, who)
                        }),
                    };
                    if let Err(e) = made {
                        self.fail_path(o, name, e.key(), &to_s, 1);
                        continue;
                    }
                    if keep {
                        let _ = self.fs.set_mode(&to, meta.mode & 0o7777);
                        let _ = self.fs.set_mtime(&to, meta.mtime);
                    }
                    if let Some(shown) = &shown {
                        if after {
                            named.push((stack.len(), from.clone()));
                        } else {
                            self.note_copy(o, name, below(&from, src), below(&from, shown));
                        }
                    }
                    for e in entries.into_iter().rev() {
                        stack.push((from.join(&e.name), to.join(&e.name)));
                    }
                }
                FileKind::Symlink => {
                    let target = meta.target.clone().unwrap_or_default();
                    let r = self.parent_writable(&to).and_then(|()| {
                        let who = self.creator(0o777);
                        self.fs.symlink(&target, &to, who)
                    });
                    if let Err(e) = r {
                        self.fail_path(o, name, e.key(), &to_s, 1);
                    } else if let Some(shown) = &shown {
                        self.note_copy(o, name, below(&from, src), below(&from, shown));
                    }
                }
                _ => {
                    if !self.pay_read(&from) {
                        return;
                    }
                    let data = match self.fs.read(&from, self.ctx.limits.max_file_bytes) {
                        Ok(d) => d,
                        Err(e) => {
                            self.fail_path(o, name, e.key(), &from.to_string(), 1);
                            continue;
                        }
                    };
                    match self.write_file(&to_s, &data, false, WriteCause::Copy) {
                        Ok(d) => {
                            let mode = if keep {
                                meta.mode & 0o7777
                            } else {
                                meta.mode & 0o7777 & !self.umask
                            };
                            let _ = self.fs.set_mode(&d, mode);
                            if keep {
                                let _ = self.fs.set_mtime(&d, meta.mtime);
                            }
                            if let Some(shown) = &shown {
                                self.note_copy(o, name, below(&from, src), below(&from, shown));
                            }
                        }
                        Err(e) => self.fail_path(o, name, e.key(), &to_s, 1),
                    }
                }
            }
            while let Some((_, dir)) = named.pop_if(|(depth, _)| *depth >= stack.len()) {
                if let Some(shown) = &shown {
                    self.note_copy(o, name, below(&dir, src), below(&dir, shown));
                }
            }
        }
    }

    fn note_copy(&mut self, o: &mut Outcome, name: &str, from: String, to: String) {
        let mut x = x1("path", from);
        x.insert("dest", Value::from(to));
        self.note(o, name, "copied", x);
    }

    /// The destination of `cp`/`mv` as their `-v` names it: what was typed, with the
    /// source's name under it when it is a directory.
    fn typed_dest(&mut self, src: &str, dest: &str) -> String {
        let is_dir = self
            .path(dest)
            .and_then(|d| self.fs.stat(&d))
            .is_ok_and(|m| m.kind == FileKind::Dir);
        if !is_dir {
            return dest.to_owned();
        }
        let base = src.trim_end_matches('/').rsplit('/').next().unwrap_or(src);
        format!("{}/{base}", dest.trim_end_matches('/'))
    }

    /// A line of what a command did (`-v`): on standard output, leaving its status.
    pub(super) fn note(
        &mut self,
        o: &mut Outcome,
        cmd: &str,
        key: &str,
        extra: BTreeMap<&'static str, Value>,
    ) {
        match self.text(cmd, key, extra) {
            Some(t) if self.ctx.meter.build(t.len()) => {
                o.stdout.extend_from_slice(&octets::encode(&t));
            }
            Some(_) => {}
            None => {
                if o.missing.is_none() {
                    o.missing = Some(MissReason::MissingText {
                        key: format!("{cmd}.{key}"),
                    });
                }
            }
        }
    }

    fn b_mv(&mut self, name: &str, args: &[String]) -> Outcome {
        let opts = match parse_opts(args, "fv", "", &[("force", 'f'), ("verbose", 'v')]) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let Some((dest, srcs)) = opts.operands.split_last().filter(|(_, s)| !s.is_empty()) else {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
            return o;
        };
        for s in srcs {
            if self.same_file(s, dest) {
                self.fail_same_file(&mut o, name, s, dest);
                continue;
            }
            let shown = opts.has('v').then(|| self.typed_dest(s, dest));
            let r = self.path(s).and_then(|sp| {
                self.fs.lstat(&sp)?;
                let dp = self.dest_path(s, dest)?;
                self.parent_writable(&sp)?;
                self.parent_writable(&dp)?;
                self.fs.rename(&sp, &dp)?;
                Ok((sp, dp))
            });
            match r {
                Ok((sp, dp)) => {
                    self.ctx.emit(ShellEvent::FileDeleted {
                        path: sp.to_string(),
                    });
                    self.report_moved(&dp);
                    if let Some(shown) = shown {
                        let mut x = x1("path", s.clone());
                        x.insert("dest", Value::from(shown));
                        self.note(&mut o, name, "renamed", x);
                    }
                    if self.exhausted() {
                        break;
                    }
                }
                Err(e) => self.fail_path(&mut o, name, e.key(), s, 1),
            }
        }
        o
    }

    fn b_chmod(&mut self, name: &str, args: &[String]) -> Outcome {
        // Symbolic modes such as `-x` look like options: take the first operand verbatim.
        let mut o = Outcome::default();
        let mut it = args.iter().filter(|a| a.as_str() != "--").peekable();
        let mut recursive = false;
        // `-v` reports every file, `-c` only those whose mode changes.
        let (mut verbose, mut changes) = (false, false);
        while let Some(a) = it.peek() {
            match a.as_str() {
                "-R" | "--recursive" => recursive = true,
                "-v" | "--verbose" => verbose = true,
                "-c" | "--changes" => changes = true,
                "-f" | "--silent" | "--quiet" => return self.bad_option(name, a),
                _ => break,
            }
            it.next();
        }
        let Some(spec) = it.next().cloned() else {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
            return o;
        };
        let operands: Vec<String> = it.cloned().collect();
        if operands.is_empty() {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
            return o;
        }
        // With -R, every operand expands to its tree (links inside are not followed).
        let mut files: Vec<(String, Option<VPath>)> = Vec::new();
        let mut budget = self.ctx.limits.max_tree_entries;
        for f in &operands {
            files.push((f.clone(), None));
            if !recursive {
                continue;
            }
            let Ok(root) = self.path(f) else { continue };
            if !self.fs.stat(&root).is_ok_and(|m| m.kind == FileKind::Dir) {
                continue;
            }
            let mut stack = vec![root];
            while let Some(d) = stack.pop() {
                let Ok(entries) = self.fs.read_dir(&d) else {
                    continue;
                };
                if !self.pay_entries(entries.len()) {
                    return o;
                }
                for e in entries {
                    if budget == 0 {
                        break;
                    }
                    budget -= 1;
                    let p = d.join(&e.name);
                    if e.meta.kind == FileKind::Dir {
                        stack.push(p.clone());
                    }
                    if e.meta.kind != FileKind::Symlink {
                        files.push((p.to_string(), Some(p)));
                    }
                }
            }
        }
        if budget == 0 {
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "tree_limit".into(),
                detail: name.to_owned(),
            });
        }
        for (f, known) in &files {
            if !self.pay_entries(2) {
                break;
            }
            let r = match known {
                Some(p) => self.fs.stat(p).map(|m| (p.clone(), m)),
                None => self.path(f).and_then(|p| self.fs.stat(&p).map(|m| (p, m))),
            };
            let (p, m) = match r {
                Ok(x) => x,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), f, 1);
                    if verbose {
                        let x = x1("path", f.clone());
                        let status = o.status;
                        if self.d.text(name, "not_accessed").is_some() {
                            self.say(&mut o, name, "not_accessed", x, status, true, false);
                        }
                    }
                    continue;
                }
            };
            let Some(new) = apply_mode(&spec, m.mode, self.umask, m.kind == FileKind::Dir) else {
                self.fail(&mut o, name, "invalid_mode", x1("mode", spec.clone()), 1);
                return o;
            };
            if self.user.uid != 0 && m.uid != self.user.uid {
                self.fail_path(&mut o, name, "not_permitted", f, 1);
                continue;
            }
            match self.fs.set_mode(&p, new) {
                Ok(()) => {
                    self.ctx.emit(ShellEvent::FileModeChanged {
                        path: p.to_string(),
                        mode: new,
                    });
                    let changed = m.mode & 0o7777 != new & 0o7777;
                    if verbose || changes && changed {
                        let mut x = x1("path", f.clone());
                        let text = |mode: u32| {
                            let meta = FileMeta { mode, ..m.clone() };
                            ls::mode_string(&meta)
                                .get(1..)
                                .unwrap_or_default()
                                .to_owned()
                        };
                        x.insert("old", Value::from(format!("{:04o}", m.mode & 0o7777)));
                        x.insert("old_text", Value::from(text(m.mode)));
                        x.insert("new", Value::from(format!("{:04o}", new & 0o7777)));
                        x.insert("new_text", Value::from(text(new)));
                        let key = if changed { "changed" } else { "retained" };
                        let status = o.status;
                        self.say(&mut o, name, key, x, status, true, false);
                    }
                }
                Err(e) => self.fail_path(&mut o, name, e.key(), f, 1),
            }
        }
        o
    }

    fn b_ln(&mut self, name: &str, args: &[String]) -> Outcome {
        let opts = match parse_opts(
            args,
            "sfLP",
            "",
            &[
                ("symbolic", 's'),
                ("force", 'f'),
                ("logical", 'L'),
                ("physical", 'P'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let (target, link) = match opts.operands.as_slice() {
            [t] => (t.clone(), t.rsplit('/').next().unwrap_or(t).to_owned()),
            [t, l] => (t.clone(), l.clone()),
            _ => {
                if !opts.has('s') && !self.fs.supports_links() {
                    o.missing = Some(MissReason::UnsupportedArguments);
                    return o;
                }
                self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
                return o;
            }
        };
        if !opts.has('s') {
            if !self.fs.supports_links() {
                o.missing = Some(MissReason::UnsupportedArguments);
                return o;
            }
            self.ln_hard(name, &opts, &target, &link, &mut o);
            return o;
        }
        let r = self.dest_path(&target, &link).and_then(|lp| {
            if opts.has('f') && self.fs.lstat(&lp).is_ok() {
                self.fs.remove(&lp, false)?;
            }
            self.parent_writable(&lp)?;
            let who = self.creator(0o777);
            self.fs.symlink(&target, &lp, who)?;
            Ok(lp)
        });
        match r {
            Ok(lp) => self.ctx.emit(ShellEvent::FileWritten {
                path: lp.to_string(),
                bytes: target.len() as u64,
                sha256: hex::encode(Sha256::digest(target.as_bytes())),
                cause: WriteCause::Builtin,
            }),
            Err(e) => self.fail_path(&mut o, name, e.key(), &link, 1),
        }
        o
    }

    /// `ln` without `-s`: a hard link. Errors use the texts `hard_link_<error>` when the
    /// dialect has them (the source is named for source errors, the link otherwise), else
    /// the plain error texts; a directory source uses `hard_link_dir`.
    fn ln_hard(&mut self, name: &str, opts: &Opts, target: &str, link: &str, o: &mut Outcome) {
        enum Fail {
            Source(FsError),
            Dest(FsError),
            Dir,
        }
        let r = (|| {
            let mut src = self.path(target).map_err(Fail::Source)?;
            if opts.has('L') {
                src = self.fs.canonicalize(&src).map_err(Fail::Source)?;
            }
            let m = self.fs.lstat(&src).map_err(Fail::Source)?;
            if m.kind == FileKind::Dir {
                return Err(Fail::Dir);
            }
            let lp = self.dest_path(target, link).map_err(Fail::Dest)?;
            if self.fs.lstat(&lp).is_ok() {
                if !opts.has('f') {
                    return Err(Fail::Dest(FsError::Exists));
                }
                if lp == src {
                    // `ln -f a a`: the same file.
                    return Err(Fail::Dest(FsError::Invalid));
                }
                self.fs.remove(&lp, false).map_err(Fail::Dest)?;
            }
            self.parent_writable(&lp).map_err(Fail::Dest)?;
            self.fs.link(&src, &lp).map_err(Fail::Dest)?;
            Ok((lp, m))
        })();
        match r {
            Ok((lp, m)) => {
                let file = if m.kind == FileKind::File {
                    self.described(&lp)
                } else {
                    let target = m.target.clone().unwrap_or_default();
                    Appended {
                        size: target.len() as u64,
                        sha256: Some(Sha256::digest(target.as_bytes()).into()),
                    }
                };
                self.ctx
                    .report_write(lp.to_string(), file, WriteCause::Builtin);
            }
            Err(Fail::Dir) => self.fail_path(o, name, "hard_link_dir", target, 1),
            Err(Fail::Source(e)) => {
                let key = self.hard_link_key(name, e);
                self.fail_path(o, name, &key, target, 1);
            }
            Err(Fail::Dest(e)) => {
                let key = self.hard_link_key(name, e);
                let mut x = x1("path", link.to_owned());
                x.insert("target", Value::from(target.to_owned()));
                self.fail(o, name, &key, x, 1);
            }
        }
    }

    fn hard_link_key(&self, cmd: &str, e: FsError) -> String {
        let specific = format!("hard_link_{}", e.key());
        if self.d.text(cmd, &specific).is_some() {
            specific
        } else {
            e.key().to_owned()
        }
    }

    // ---------------------------------------------------------------------------------------
    // stat
    // ---------------------------------------------------------------------------------------

    /// `stat [-L] [-t] [-c FORMAT | --printf FORMAT] FILE...`. Without a format the
    /// dialect's `stat.default` text is rendered per file; `-t` uses the format of option
    /// `stat.terse_format`. Directives are interpreted by [`Self::stat_format`].
    fn b_stat(&mut self, name: &str, args: &[String]) -> Outcome {
        if self.d.option(name, "long_options").and_then(Json::as_bool) == Some(false)
            && let Some(long) = args.iter().find(|a| a.len() > 2 && a.starts_with("--"))
        {
            return self.bad_option(name, long);
        }
        let opts = match parse_opts(
            args,
            "Lctf",
            "cp",
            &[
                ("dereference", 'L'),
                ("format", 'c'),
                ("printf", 'p'),
                ("terse", 't'),
                ("file-system", 'f'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let printf_fmt = opts.value('p').map(str::to_owned);
        let operands = opts.operands.clone();
        let mut o = Outcome::default();
        if operands.is_empty() {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
            return o;
        }
        let format: Option<(String, bool)> = if let Some(p) = printf_fmt {
            Some((value_of(&printf::echo_escapes(p.as_bytes(), true).0), false))
        } else if let Some(c) = opts.value('c') {
            Some((c.to_owned(), true))
        } else if opts.has('t') {
            match self
                .d
                .option(name, "terse_format")
                .and_then(Json::as_str)
                .map(str::to_owned)
            {
                Some(f) => Some((f, true)),
                None => {
                    o.missing = Some(MissReason::UnsupportedArguments);
                    return o;
                }
            }
        } else {
            None
        };
        if opts.has('f') {
            return self.stat_filesystems(name, &operands, format.as_ref());
        }
        let mut status = 0;
        for f in &operands {
            let r = self.path(f).and_then(|p| {
                if opts.has('L') {
                    self.fs.stat(&p)
                } else {
                    self.fs.lstat(&p)
                }
            });
            let m = match r {
                Ok(m) => m,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), f, 1);
                    status = o.status;
                    continue;
                }
            };
            match &format {
                Some((fmt, newline)) => match self.stat_format(name, fmt, f, &m) {
                    Some(mut line) => {
                        if *newline {
                            line.push('\n');
                        }
                        if !self.ctx.meter.build(line.len()) {
                            break;
                        }
                        o.stdout.extend_from_slice(line.as_bytes());
                    }
                    None => {
                        o.missing = Some(MissReason::UnsupportedArguments);
                        return o;
                    }
                },
                None => {
                    let ctx = self.stat_context(name, f, &m);
                    self.say(&mut o, name, "default", ctx, 0, true, false);
                    if o.missing.is_some() {
                        return o;
                    }
                }
            }
        }
        o.status = status;
        o
    }

    /// `stat -f`: the filesystem each operand is on, from the persona's table. A row
    /// without the fields `stat` needs is a miss.
    fn stat_filesystems(
        &mut self,
        name: &str,
        operands: &[String],
        format: Option<&(String, bool)>,
    ) -> Outcome {
        let mut o = Outcome::default();
        let rows: Vec<Json> = self
            .facts
            .get("filesystems")
            .and_then(Json::as_array)
            .map(|a| a.iter().take(64).cloned().collect())
            .unwrap_or_default();
        let mut status = 0;
        for f in operands {
            let path = match self.path(f) {
                Ok(p) if self.fs.stat(&p).is_ok() => p.to_string(),
                _ => {
                    self.fail_path(&mut o, name, "no_such_file", f, 1);
                    status = o.status;
                    continue;
                }
            };
            let text = |r: &Json, k: &str| r.get(k).and_then(Json::as_str).map(str::to_owned);
            let under = |m: &str| {
                m == "/" || path == m || path.starts_with(&format!("{}/", m.trim_end_matches('/')))
            };
            let row = rows
                .iter()
                .filter(|r| text(r, "mount").is_some_and(|m| under(&m)))
                .max_by_key(|r| text(r, "mount").map_or(0, |m| m.len()));
            let fields = row.and_then(|r| {
                let n = |k: &str| r.get(k).and_then(Json::as_u64);
                let block = n("block_size")?.max(1);
                let blocks = |k: &str| n(k).map(|kib| kib.saturating_mul(1024) / block);
                let total = blocks("total_kib")?;
                Some([
                    ('n', "file", f.clone()),
                    ('i', "id", text(r, "fsid")?),
                    ('l', "namelen", n("namelen")?.to_string()),
                    ('T', "type", text(r, "stat_type")?),
                    ('s', "block_size", block.to_string()),
                    ('S', "fundamental", block.to_string()),
                    ('b', "blocks", total.to_string()),
                    (
                        'f',
                        "free",
                        total.saturating_sub(blocks("used_kib")?).to_string(),
                    ),
                    ('a', "available", blocks("available_kib")?.to_string()),
                    ('c', "inodes", n("inodes")?.to_string()),
                    ('d', "inodes_free", n("inodes_free")?.to_string()),
                ])
            });
            let Some(fields) = fields else {
                o.missing = Some(MissReason::UnsupportedArguments);
                return o;
            };
            match format {
                Some((format, newline)) => {
                    let mut line = String::new();
                    let mut chars = format.chars();
                    while let Some(c) = chars.next() {
                        if c != '%' {
                            line.push(c);
                            continue;
                        }
                        match chars.next() {
                            Some('%') | None => line.push('%'),
                            Some(d) => match fields.iter().find(|f| f.0 == d) {
                                Some(field) => line.push_str(&field.2),
                                None => {
                                    o.missing = Some(MissReason::UnsupportedArguments);
                                    return o;
                                }
                            },
                        }
                        if line.len() > self.ctx.meter.memory_left() {
                            return o;
                        }
                    }
                    if *newline {
                        line.push('\n');
                    }
                    if !self.ctx.meter.build(line.len()) {
                        break;
                    }
                    o.stdout.extend_from_slice(line.as_bytes());
                }
                None => {
                    let x: BTreeMap<&'static str, Value> = fields
                        .iter()
                        .map(|f| (f.1, Value::from(f.2.clone())))
                        .collect();
                    self.say(&mut o, name, "filesystem", x, 0, true, false);
                    if o.missing.is_some() {
                        return o;
                    }
                }
            }
        }
        o.status = status;
        o
    }

    /// A stat time, formatted with option `stat.time_format` (`strftime`, plus `%N`).
    fn stat_time(&self, cmd: &str, m: &FileMeta) -> Option<String> {
        let fmt = self.d.option(cmd, "time_format").and_then(Json::as_str)?;
        let tz_off = self
            .facts
            .get("tz_offset")
            .and_then(Json::as_i64)
            .unwrap_or(0);
        let tz_name = self
            .facts
            .get("tz_name")
            .and_then(Json::as_str)
            .unwrap_or("UTC");
        // Seconds are all that is kept: the fraction is a fixed mix of the file and its
        // time, so that it is not the same for every file.
        let fraction = if self.exact_times.contains(&m.inode) {
            0
        } else {
            (m.inode ^ (m.mtime.unsigned_abs() << 17)).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 24
        };
        let fmt = fmt.replace("%N", &format!("{:09}", fraction % 1_000_000_000));
        Some(timefmt::strftime(
            m.mtime,
            &fmt,
            tz_off,
            tz_name,
            &self.d.dialect.locale,
        ))
    }

    /// The dialect's name of a file kind (`stat.kind_<kind>`, `stat.kind_empty_file`).
    fn stat_kind(&self, cmd: &str, m: &FileMeta) -> Option<String> {
        let k = match m.kind {
            FileKind::File if m.size == 0 => "kind_empty_file",
            FileKind::File => "kind_file",
            FileKind::Dir => "kind_dir",
            FileKind::Symlink => "kind_symlink",
            FileKind::CharDevice => "kind_char_device",
            FileKind::BlockDevice => "kind_block_device",
            FileKind::Fifo => "kind_fifo",
            FileKind::Socket => "kind_socket",
        };
        self.text(cmd, k, BTreeMap::new())
    }

    fn stat_type_bits(m: &FileMeta) -> u32 {
        match m.kind {
            FileKind::File => 0o100000,
            FileKind::Dir => 0o040000,
            FileKind::Symlink => 0o120000,
            FileKind::CharDevice => 0o020000,
            FileKind::BlockDevice => 0o060000,
            FileKind::Fifo => 0o010000,
            FileKind::Socket => 0o140000,
        }
    }

    /// Context of the `stat.default` text.
    fn stat_context(&self, cmd: &str, file: &str, m: &FileMeta) -> BTreeMap<&'static str, Value> {
        let unit = self.opt_u64(cmd, "block_unit").unwrap_or(512).max(1);
        let blocks = m.blocks.saturating_mul(1024) / unit;
        let (major, minor) = m.rdev.unwrap_or((0, 0));
        let time = self.stat_time(cmd, m);
        let mut x = BTreeMap::new();
        x.insert("file", Value::from(file.to_owned()));
        x.insert("target", Value::from(m.target.clone()));
        x.insert("size", Value::from(m.size));
        x.insert("blocks", Value::from(blocks));
        x.insert("io_block", Value::from(self.opt_u64(cmd, "io_block")));
        let device = self.opt_u64(cmd, "device");
        x.insert("device", Value::from(device));
        x.insert("device_major", Value::from(device.map(|d| d >> 8)));
        x.insert("device_minor", Value::from(device.map(|d| d & 0xff)));
        x.insert("device_hex", Value::from(device.map(|d| format!("{d:x}"))));
        x.insert("kind", Value::from(self.stat_kind(cmd, m)));
        x.insert("inode", Value::from(m.inode));
        x.insert("nlink", Value::from(m.nlink));
        x.insert(
            "mode_octal",
            Value::from(format!("{:04o}", m.mode & 0o7777)),
        );
        x.insert("mode_string", Value::from(ls::mode_string(m)));
        x.insert("uid", Value::from(m.uid));
        x.insert("gid", Value::from(m.gid));
        x.insert("owner", Value::from(self.user_name(m.uid, false)));
        x.insert("group", Value::from(self.group_name(m.gid, false)));
        x.insert("is_device", Value::from(m.rdev.is_some()));
        x.insert("major", Value::from(major));
        x.insert("minor", Value::from(minor));
        x.insert("mtime", Value::from(m.mtime));
        x.insert("time", Value::from(time));
        x
    }

    /// Expands a `stat -c` format. `None` when a directive needs data the dialect lacks or
    /// is unknown (the answer is then a miss).
    fn stat_format(&self, cmd: &str, fmt: &str, file: &str, m: &FileMeta) -> Option<String> {
        let mut out = String::new();
        let mut chars = fmt.chars();
        let unit = self.opt_u64(cmd, "block_unit").unwrap_or(512).max(1);
        while let Some(c) = chars.next() {
            if c != '%' {
                out.push(c);
                continue;
            }
            // `%[flags][width]d`
            let (mut left, mut zero) = (false, false);
            let mut width = 0usize;
            let mut d = chars.next();
            while let Some(f @ ('-' | '0' | ' ' | '+' | '#')) = d {
                left |= f == '-';
                zero |= f == '0';
                d = chars.next();
            }
            while let Some(n) = d.and_then(|c| c.to_digit(10)) {
                width = (width * 10 + n as usize).min(4096);
                d = chars.next();
            }
            let Some(d) = d else {
                out.push('%');
                break;
            };
            let start = out.len();
            match d {
                '%' => out.push('%'),
                'n' => out.push_str(file),
                'N' => {
                    let mut x = x1("file", file.to_owned());
                    x.insert("target", Value::from(m.target.clone()));
                    out.push_str(&self.text(cmd, "quoted_name", x)?);
                }
                's' => out.push_str(&m.size.to_string()),
                'b' => out.push_str(&(m.blocks.saturating_mul(1024) / unit).to_string()),
                'B' => out.push_str(&unit.to_string()),
                'o' => out.push_str(&self.opt_u64(cmd, "io_block")?.to_string()),
                'd' => out.push_str(&self.opt_u64(cmd, "device")?.to_string()),
                'D' => out.push_str(&format!("{:x}", self.opt_u64(cmd, "device")?)),
                'f' => out.push_str(&format!(
                    "{:x}",
                    Self::stat_type_bits(m) | (m.mode & 0o7777)
                )),
                'F' => out.push_str(&self.stat_kind(cmd, m)?),
                'a' => out.push_str(&format!("{:o}", m.mode & 0o7777)),
                'A' => out.push_str(&ls::mode_string(m)),
                'h' => out.push_str(&m.nlink.to_string()),
                'i' => out.push_str(&m.inode.to_string()),
                'u' => out.push_str(&m.uid.to_string()),
                'U' => out.push_str(&self.user_name(m.uid, false)),
                'g' => out.push_str(&m.gid.to_string()),
                'G' => out.push_str(&self.group_name(m.gid, false)),
                't' => out.push_str(&format!("{:x}", m.rdev.map_or(0, |r| r.0))),
                'T' => out.push_str(&format!("{:x}", m.rdev.map_or(0, |r| r.1))),
                'x' | 'y' | 'z' => out.push_str(&self.stat_time(cmd, m)?),
                'X' | 'Y' | 'Z' => out.push_str(&m.mtime.to_string()),
                'w' | 'W' if self.d.option(cmd, "birth").and_then(Json::as_bool) == Some(true) => {
                    match d {
                        'w' => out.push_str(&self.stat_time(cmd, m)?),
                        _ => out.push_str(&m.mtime.to_string()),
                    }
                }
                'w' => out.push_str(&self.text(cmd, "no_birth", BTreeMap::new())?),
                'W' => out.push('0'),
                _ => return None,
            }
            let len = out.get(start..).map_or(0, |p| p.chars().count());
            if width > len {
                let fill = width - len;
                if left {
                    out.extend(std::iter::repeat_n(' ', fill));
                } else {
                    let numeric = matches!(d, 's' | 'b' | 'a' | 'h' | 'i' | 'u' | 'g' | 'X'..='Z');
                    let c = if zero && numeric { '0' } else { ' ' };
                    out.insert_str(start, &c.to_string().repeat(fill));
                }
            }
            if out.len()
                > self
                    .ctx
                    .limits
                    .max_file_bytes
                    .min(self.ctx.meter.memory_left())
            {
                return None;
            }
        }
        Some(out)
    }

    // ---------------------------------------------------------------------------------------
    // Downloads
    // ---------------------------------------------------------------------------------------

    async fn fetch(
        &mut self,
        tool: &str,
        argv: &[String],
        url: &str,
        method: &str,
    ) -> FetchOutcome {
        self.fetch_with(tool, argv, url, method, None).await
    }

    /// The bytes of a request body; `Err` names the unreadable file.
    fn request_body(
        &mut self,
        parts: &[net::BodyPart],
        join: bool,
        stdin: &Option<Vec<u8>>,
    ) -> Result<Option<Vec<u8>>, (FsError, String)> {
        if parts.is_empty() {
            return Ok(None);
        }
        let max = self.ctx.limits.max_fetch_bytes;
        let mut body = Vec::new();
        for (i, p) in parts.iter().enumerate() {
            if join && i > 0 {
                body.push(b'&');
            }
            match p {
                net::BodyPart::Inline(s) => body.extend_from_slice(s.as_bytes()),
                net::BodyPart::File(f) if f == "-" => {
                    body.extend_from_slice(stdin.as_deref().unwrap_or_default());
                }
                net::BodyPart::File(f) => match self.read_file(f) {
                    Ok(d) => body.extend_from_slice(&d),
                    Err(e) => return Err((e, f.clone())),
                },
            }
            if body.len() > max {
                body.truncate(max);
                break;
            }
        }
        Ok(Some(body))
    }

    async fn fetch_with(
        &mut self,
        tool: &str,
        argv: &[String],
        url: &str,
        method: &str,
        body: Option<Vec<u8>>,
    ) -> FetchOutcome {
        let req = FetchRequest {
            decoy_id: self.ctx.conn.decoy_id.clone(),
            session_id: self.ctx.conn.session_id.clone(),
            tool: tool.to_owned(),
            argv: argv.to_vec(),
            url: url.to_owned(),
            method: method.to_owned(),
            cwd: self.cwd.to_string(),
            body,
        };
        if !self.may_fetch() {
            return FetchOutcome::TimedOut;
        }
        let mut r = self.ctx.hooks.fetch.fetch(&req).await;
        if let FetchOutcome::Fetched { body, .. } = &mut r {
            body.truncate(self.ctx.limits.max_fetch_bytes);
        }
        r
    }

    #[allow(clippy::too_many_arguments)]
    fn report_download(
        &self,
        tool: &str,
        argv: &[String],
        url: &str,
        outcome: &str,
        status: Option<u16>,
        body: Option<&[u8]>,
        saved_as: Option<String>,
    ) {
        self.ctx.emit(ShellEvent::DownloadAttempt {
            tool: tool.to_owned(),
            argv: argv.to_vec(),
            url: url.to_owned(),
            outcome: outcome.to_owned(),
            status,
            bytes: body.map(|b| b.len() as u64),
            sha256: body.map(|b| hex::encode(Sha256::digest(b))),
            saved_as,
        });
    }

    fn fetch_context(url: &net::Url, r: &FetchOutcome) -> BTreeMap<&'static str, Value> {
        let mut x = BTreeMap::new();
        x.insert("url", Value::from(url.full.clone()));
        x.insert("scheme", Value::from(url.scheme.clone()));
        x.insert("host", Value::from(url.host.clone()));
        x.insert("port", Value::from(url.port));
        x.insert("path", Value::from(url.path.clone()));
        x.insert("outcome", Value::from(r.name()));
        match r {
            FetchOutcome::Fetched {
                status,
                content_type,
                body,
            } => {
                x.insert("status", Value::from(*status));
                x.insert("content_type", Value::from(content_type.clone()));
                x.insert("size", Value::from(body.len()));
            }
            FetchOutcome::HttpError { status, reason } => {
                x.insert("status", Value::from(*status));
                x.insert("reason", Value::from(reason.clone()));
            }
            _ => {}
        }
        x
    }

    /// Picks the file name `wget` saves to, per the dialect's `wget.existing` policy.
    fn wget_target(&self, name: &str, base: String) -> Result<String, ()> {
        let policy = self
            .d
            .option(name, "existing")
            .and_then(Json::as_str)
            .unwrap_or("overwrite");
        let exists = |s: &str| self.path(s).is_ok_and(|p| self.fs.lstat(&p).is_ok());
        if !exists(&base) {
            return Ok(base);
        }
        match policy {
            "suffix" => {
                for i in 1..1000 {
                    let c = format!("{base}.{i}");
                    if !exists(&c) {
                        return Ok(c);
                    }
                }
                Err(())
            }
            "error" => Err(()),
            _ => Ok(base),
        }
    }

    async fn b_wget(&mut self, name: &str, argv: &[String], stdin: &Option<Vec<u8>>) -> Outcome {
        let a = match net::parse_wget(argv) {
            Ok(a) => a,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let body = match self.request_body(&a.body, false, stdin) {
            Ok(b) => b,
            Err((e, f)) => {
                self.fail_path(&mut o, name, e.key(), &f, 1);
                return o;
            }
        };
        if a.urls.is_empty() {
            self.fail(&mut o, name, "missing_url", BTreeMap::new(), 1);
            return o;
        }
        let show = !a.quiet;
        // Some report a failure even when told to be quiet.
        let show_errors = show
            || self
                .d
                .option(
                    if self.applet { "busybox.wget" } else { name },
                    "quiet_errors",
                )
                .and_then(Json::as_bool)
                == Some(true);
        let mut first_write = true;
        let mut final_status = 0;
        for u in &a.urls {
            // GNU wget announces the scheme it adds, `-q` or not.
            if !u.contains("://") && self.d.text(name, "prepended").is_some() {
                let status = o.status;
                self.say(
                    &mut o,
                    name,
                    "prepended",
                    x1("url", u.clone()),
                    status,
                    true,
                    true,
                );
                o.status = status;
            }
            let Some(url) = net::parse_url(u, "http") else {
                self.report_download(name, argv, u, "bad_url", None, None, None);
                self.say(&mut o, name, "bad_url", x1("url", u.clone()), 1, show, true);
                final_status = o.status;
                continue;
            };
            let r = self
                .fetch_with(name, argv, &url.full, &a.method, body.clone())
                .await;
            let mut x = Self::fetch_context(&url, &r);
            match &r {
                FetchOutcome::Fetched { status, body, .. } if *status < 400 => {
                    let file = match &a.output {
                        Some(f) if f == "-" => {
                            o.stdout.extend_from_slice(body);
                            self.report_download(
                                name,
                                argv,
                                &url.full,
                                "fetched",
                                Some(*status),
                                Some(body),
                                None,
                            );
                            x.insert("file", Value::from("-"));
                            self.say(&mut o, name, "fetched", x, 0, show, true);
                            continue;
                        }
                        Some(f) => f.clone(),
                        None => {
                            let base = match url.file_name() {
                                Some(n) => n,
                                None => match self.text(name, "default_name", BTreeMap::new()) {
                                    Some(n) => n,
                                    None => {
                                        self.report_download(
                                            name,
                                            argv,
                                            &url.full,
                                            "fetched",
                                            Some(*status),
                                            Some(body),
                                            None,
                                        );
                                        o.missing = Some(MissReason::MissingText {
                                            key: format!("{name}.default_name"),
                                        });
                                        continue;
                                    }
                                },
                            };
                            let base = match &a.prefix {
                                Some(p) => format!("{}/{base}", p.trim_end_matches('/')),
                                None => base,
                            };
                            match self.wget_target(name, base.clone()) {
                                Ok(t) => t,
                                Err(()) => {
                                    self.report_download(
                                        name,
                                        argv,
                                        &url.full,
                                        "fetched",
                                        Some(*status),
                                        Some(body),
                                        None,
                                    );
                                    self.fail_path(&mut o, name, "file_exists", &base, 1);
                                    final_status = o.status;
                                    continue;
                                }
                            }
                        }
                    };
                    let append = a.output.is_some() && !first_write;
                    first_write = false;
                    match self.write_file(&file, body, append, WriteCause::Download) {
                        Ok(p) => {
                            self.report_download(
                                name,
                                argv,
                                &url.full,
                                "fetched",
                                Some(*status),
                                Some(body),
                                Some(p.to_string()),
                            );
                            x.insert("file", Value::from(file.clone()));
                            self.say(&mut o, name, "fetched", x, 0, show, true);
                        }
                        Err(e) => {
                            self.report_download(
                                name,
                                argv,
                                &url.full,
                                "fetched",
                                Some(*status),
                                Some(body),
                                None,
                            );
                            self.fail_path(&mut o, name, e.key(), &file, 1);
                        }
                    }
                }
                FetchOutcome::Fetched { status, .. } => {
                    self.report_download(
                        name,
                        argv,
                        &url.full,
                        "http_error",
                        Some(*status),
                        None,
                        None,
                    );
                    self.say(&mut o, name, "http_error", x, 8, show_errors, true);
                }
                other => {
                    let status = match other {
                        FetchOutcome::HttpError { status, .. } => Some(*status),
                        _ => None,
                    };
                    self.report_download(name, argv, &url.full, other.name(), status, None, None);
                    // Some say less when told to be quiet than what they say otherwise.
                    let terse = format!("{}_quiet", other.name());
                    let quiet = !show
                        && show_errors
                        && self.d.text(&self.spoken(name, &terse), &terse).is_some();
                    if quiet {
                        self.say(&mut o, name, &terse, x, 1, true, true);
                        let key = other.name();
                        o.status = self.d.status(&self.spoken(name, key), key).unwrap_or(1);
                    } else {
                        self.say(&mut o, name, other.name(), x, 1, show_errors, true);
                    }
                }
            }
            if o.status != 0 {
                final_status = o.status;
            }
        }
        o.status = final_status;
        o
    }

    async fn b_curl(
        &mut self,
        name: &str,
        argv: &[String],
        tty: bool,
        stdin: &Option<Vec<u8>>,
    ) -> Outcome {
        let a = match net::parse_curl(argv) {
            Ok(a) => a,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let body = match self.request_body(&a.body, !a.upload, stdin) {
            Ok(b) => b,
            Err((e, f)) => {
                let mut o = Outcome::default();
                self.fail_path(&mut o, name, e.key(), &f, 26);
                return o;
            }
        };
        let mut o = Outcome::default();
        if a.urls.is_empty() {
            self.fail(&mut o, name, "missing_url", BTreeMap::new(), 2);
            return o;
        }
        let show_err = !a.silent || a.show_error;
        let mut final_status = 0;
        for u in &a.urls {
            let Some(url) = net::parse_url(u, "http") else {
                self.report_download(name, argv, u, "bad_url", None, None, None);
                self.say(
                    &mut o,
                    name,
                    "bad_url",
                    x1("url", u.clone()),
                    3,
                    show_err,
                    true,
                );
                final_status = o.status;
                continue;
            };
            let r = self
                .fetch_with(name, argv, &url.full, &a.method, body.clone())
                .await;
            let mut x = Self::fetch_context(&url, &r);
            let http_status = match &r {
                FetchOutcome::Fetched { status, .. } | FetchOutcome::HttpError { status, .. } => {
                    Some(*status)
                }
                _ => None,
            };
            let before = o.stdout.len();
            if (a.head || a.include) && !(a.fail && http_status.is_some_and(|s| s >= 400)) {
                self.curl_headers(&mut o, name, &r);
            }
            match &r {
                FetchOutcome::Fetched { status, .. } | FetchOutcome::HttpError { status, .. }
                    if a.fail && *status >= 400 =>
                {
                    self.report_download(
                        name,
                        argv,
                        &url.full,
                        "http_error",
                        Some(*status),
                        None,
                        None,
                    );
                    self.say(&mut o, name, "http_error", x, 22, show_err, true);
                }
                FetchOutcome::HttpError { .. } => {
                    self.report_download(
                        name,
                        argv,
                        &url.full,
                        "http_error",
                        http_status,
                        None,
                        None,
                    );
                    o.status = 0;
                }
                FetchOutcome::Fetched { status, body, .. } => {
                    let body: &[u8] = if a.head { &[] } else { body };
                    // The headers go where the body goes.
                    let headers = if a.output.is_some() || a.remote_name {
                        o.stdout.split_off(before)
                    } else {
                        Vec::new()
                    };
                    let with_headers: std::borrow::Cow<'_, [u8]> = if headers.is_empty() {
                        body.into()
                    } else {
                        [headers.as_slice(), body].concat().into()
                    };
                    let file = if let Some(f) = &a.output {
                        Some(f.clone())
                    } else if a.remote_name {
                        match url.file_name() {
                            Some(n) => Some(n),
                            None => {
                                self.report_download(
                                    name,
                                    argv,
                                    &url.full,
                                    "fetched",
                                    Some(*status),
                                    Some(body),
                                    None,
                                );
                                self.say(&mut o, name, "no_remote_name", x, 23, show_err, true);
                                final_status = o.status;
                                continue;
                            }
                        }
                    } else {
                        None
                    };
                    match file {
                        Some(f) if f == "/dev/null" => {
                            self.report_download(
                                name,
                                argv,
                                &url.full,
                                "fetched",
                                Some(*status),
                                Some(body),
                                None,
                            );
                            self.say(&mut o, name, "progress", x, 0, !a.silent, true);
                        }
                        Some(f) if f != "-" => {
                            match self.write_file(&f, &with_headers, false, WriteCause::Download) {
                                Ok(p) => {
                                    self.report_download(
                                        name,
                                        argv,
                                        &url.full,
                                        "fetched",
                                        Some(*status),
                                        Some(body),
                                        Some(p.to_string()),
                                    );
                                    x.insert("file", Value::from(f));
                                    self.say(&mut o, name, "progress", x, 0, !a.silent, true);
                                }
                                Err(e) => {
                                    self.report_download(
                                        name,
                                        argv,
                                        &url.full,
                                        "fetched",
                                        Some(*status),
                                        Some(body),
                                        None,
                                    );
                                    self.fail_path(&mut o, name, e.key(), &f, 23);
                                }
                            }
                        }
                        _ => {
                            self.report_download(
                                name,
                                argv,
                                &url.full,
                                "fetched",
                                Some(*status),
                                Some(body),
                                None,
                            );
                            o.stdout.extend_from_slice(body);
                            self.say(&mut o, name, "progress", x, 0, !a.silent && !tty, true);
                        }
                    }
                }
                other => {
                    self.report_download(name, argv, &url.full, other.name(), None, None, None);
                    // What the progress meter had drawn before curl gave up.
                    let meter = format!("{}_meter", other.name());
                    if !a.silent && self.d.text(name, &meter).is_some() {
                        self.say(&mut o, name, &meter, x.clone(), 7, true, true);
                    }
                    self.say(&mut o, name, other.name(), x, 7, show_err, true);
                }
            }
            if o.status != 0 {
                final_status = o.status;
            }
            if let Some(format) = &a.write_out {
                self.curl_write_out(&mut o, format, &url, &r);
            }
        }
        o.status = final_status;
        o
    }

    /// The status line and headers of `-I`/`-i`, from the dialect's `curl.headers`.
    fn curl_headers(&mut self, o: &mut Outcome, name: &str, r: &FetchOutcome) {
        let mut x = BTreeMap::new();
        match r {
            FetchOutcome::Fetched {
                status,
                content_type,
                body,
            } => {
                x.insert("status", Value::from(*status));
                x.insert("reason", Value::from(net::reason_phrase(*status)));
                x.insert("content_type", Value::from(content_type.clone()));
                x.insert("size", Value::from(body.len()));
            }
            FetchOutcome::HttpError { status, reason } => {
                x.insert("status", Value::from(*status));
                x.insert("reason", Value::from(reason.clone()));
            }
            _ => return,
        }
        let status = o.status;
        self.say(o, name, "headers", x, 0, true, false);
        o.status = status;
    }

    /// `-w`: the variables that are known; an unknown one stays as written.
    fn curl_write_out(&mut self, o: &mut Outcome, format: &str, url: &net::Url, r: &FetchOutcome) {
        let (code, size, content_type) = match r {
            FetchOutcome::Fetched {
                status,
                content_type,
                body,
            } => (
                *status,
                body.len(),
                content_type.clone().unwrap_or_default(),
            ),
            FetchOutcome::HttpError { status, .. } => (*status, 0, String::new()),
            _ => (0, 0, String::new()),
        };
        let format = printf::echo_escapes(format.as_bytes(), false).0;
        let format = String::from_utf8_lossy(&format);
        let mut out = String::new();
        let mut rest: &str = &format;
        while let Some(at) = rest.find('%') {
            out.push_str(rest.get(..at).unwrap_or_default());
            rest = rest.get(at..).unwrap_or_default();
            if let Some(after) = rest.strip_prefix("%%") {
                out.push('%');
                rest = after;
                continue;
            }
            let variable = rest.strip_prefix("%{").and_then(|r| r.split_once('}'));
            let value = variable.and_then(|(name, _)| {
                Some(match name {
                    "http_code" | "response_code" => format!("{code:03}"),
                    "size_download" => size.to_string(),
                    "url_effective" | "url" => url.full.clone(),
                    "content_type" => content_type.clone(),
                    "time_total" => "0.000731".to_owned(),
                    _ => return None,
                })
            });
            match (value, variable) {
                (Some(v), Some((_, after))) => {
                    out.push_str(&v);
                    rest = after;
                }
                _ => {
                    out.push('%');
                    rest = rest.get(1..).unwrap_or_default();
                }
            }
            if out.len() > self.ctx.meter.memory_left() {
                return;
            }
        }
        out.push_str(rest);
        if self.ctx.meter.build(out.len()) {
            o.stdout.extend_from_slice(out.as_bytes());
        }
    }

    async fn b_tftp(&mut self, name: &str, argv: &[String]) -> Outcome {
        let a = match net::parse_tftp(argv) {
            Ok(a) => a,
            // No host or no file at all: the usage.
            Err(opt) if opt.is_empty() => {
                let mut o = Outcome::default();
                self.fail(&mut o, name, "usage", BTreeMap::new(), 1);
                return o;
            }
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let port = a.port.map(|p| format!(":{p}")).unwrap_or_default();
        let full = format!(
            "tftp://{}{port}/{}",
            a.host,
            a.remote.trim_start_matches('/')
        );
        let url = net::Url {
            scheme: "tftp".into(),
            host: a.host.clone(),
            port: a.port,
            path: format!("/{}", a.remote.trim_start_matches('/')),
            full: full.clone(),
        };
        if !a.get {
            // Upload: the hook sees the request and the content sent.
            let data = match self.read_file(&a.local) {
                Ok(d) => d,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), &a.local, 1);
                    return o;
                }
            };
            let mut data = data;
            data.truncate(self.ctx.limits.max_fetch_bytes);
            let r = self.fetch_with(name, argv, &full, "put", Some(data)).await;
            self.report_download(name, argv, &full, r.name(), None, None, None);
            let x = Self::fetch_context(&url, &r);
            self.say(&mut o, name, &format!("put_{}", r.name()), x, 1, true, true);
            return o;
        }
        let r = self.fetch(name, argv, &full, "get").await;
        let mut x = Self::fetch_context(&url, &r);
        match &r {
            FetchOutcome::Fetched { body, .. } => {
                match self.write_file(&a.local, body, false, WriteCause::Download) {
                    Ok(p) => {
                        self.report_download(
                            name,
                            argv,
                            &full,
                            "fetched",
                            None,
                            Some(body),
                            Some(p.to_string()),
                        );
                        x.insert("file", Value::from(a.local.clone()));
                        self.say(&mut o, name, "fetched", x, 0, true, true);
                    }
                    Err(e) => {
                        self.report_download(name, argv, &full, "fetched", None, Some(body), None);
                        self.fail_path(&mut o, name, e.key(), &a.local, 1);
                    }
                }
            }
            other => {
                self.report_download(name, argv, &full, other.name(), None, None, None);
                self.say(&mut o, name, other.name(), x, 1, true, true);
            }
        }
        o
    }

    async fn b_ftpget(&mut self, name: &str, argv: &[String]) -> Outcome {
        let args = argv.get(1..).unwrap_or_default();
        let opts = match parse_opts(args, "cvupP", "upP", &[]) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let (host, local, remote) = match opts.operands.as_slice() {
            [h, r] => (
                h.clone(),
                r.rsplit('/').next().unwrap_or(r).to_owned(),
                r.clone(),
            ),
            [h, l, r] => (h.clone(), l.clone(), r.clone()),
            _ => {
                self.fail(&mut o, name, "usage", BTreeMap::new(), 1);
                return o;
            }
        };
        let port: Option<u16> = opts.value('P').and_then(|p| p.parse().ok());
        let user = opts.value('u').map(|u| format!("{u}@")).unwrap_or_default();
        let port_s = port.map(|p| format!(":{p}")).unwrap_or_default();
        let path = format!("/{}", remote.trim_start_matches('/'));
        let full = format!("ftp://{user}{host}{port_s}{path}");
        let url = net::Url {
            scheme: "ftp".into(),
            host,
            port,
            path,
            full: full.clone(),
        };
        let r = self.fetch(name, argv, &full, "GET").await;
        let mut x = Self::fetch_context(&url, &r);
        // `-v` names the server it connects to, whatever comes of it.
        if opts.has('v')
            && r.name() != "resolve_failed"
            && self
                .d
                .dialect
                .texts
                .contains_key(&format!("{}.connecting", self.spoken(name, "connecting")))
        {
            self.say(&mut o, name, "connecting", x.clone(), 0, true, false);
        }
        match &r {
            FetchOutcome::Fetched { body, .. } => {
                match self.write_file(&local, body, false, WriteCause::Download) {
                    Ok(p) => {
                        self.report_download(
                            name,
                            argv,
                            &full,
                            "fetched",
                            None,
                            Some(body),
                            Some(p.to_string()),
                        );
                        x.insert("file", Value::from(local.clone()));
                        self.say(&mut o, name, "fetched", x, 0, opts.has('v'), true);
                    }
                    Err(e) => {
                        self.report_download(name, argv, &full, "fetched", None, Some(body), None);
                        self.fail_path(&mut o, name, e.key(), &local, 1);
                    }
                }
            }
            other => {
                self.report_download(name, argv, &full, other.name(), None, None, None);
                self.say(&mut o, name, other.name(), x, 1, true, true);
            }
        }
        o
    }

    // ---------------------------------------------------------------------------------------
    // Interpreters
    // ---------------------------------------------------------------------------------------

    async fn b_sh(
        &mut self,
        name: &str,
        argv: &[Vec<u8>],
        stdin: Option<Vec<u8>>,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let args: Vec<String> = argv.iter().skip(1).map(|a| value_of(a)).collect();
        let mut opts = ShellOpts::default();
        let (mut command, mut from_stdin) = (false, false);
        // `args[i]` is `argv[i + 1]`.
        let mut i = 0;
        while let Some(a) = args.get(i) {
            if a == "--" || a == "-" {
                i += 1;
                break;
            }
            if ["--norc", "--noprofile", "--login", "--posix"].contains(&a.as_str()) {
                i += 1;
                continue;
            }
            let (on, flags) = match (a.strip_prefix('-'), a.strip_prefix('+')) {
                (Some(f), _) if !f.is_empty() => (true, f),
                (_, Some(f)) if !f.is_empty() => (false, f),
                _ => break,
            };
            if !flags.chars().all(|c| "cefilosuvx".contains(c)) {
                return self.bad_option(name, a);
            }
            for c in flags.chars() {
                match c {
                    'c' => command = on,
                    's' => from_stdin = on,
                    'e' => opts.errexit = on,
                    'u' => opts.nounset = on,
                    'x' => opts.xtrace = on,
                    'f' => opts.noglob = on,
                    'o' => {
                        i += 1;
                        match args.get(i).map(String::as_str) {
                            Some("errexit") => opts.errexit = on,
                            Some("nounset") => opts.nounset = on,
                            Some("xtrace") => opts.xtrace = on,
                            Some("noglob") => opts.noglob = on,
                            Some("pipefail") => opts.pipefail = on,
                            _ => return self.bad_option(name, a),
                        }
                    }
                    _ => {}
                }
            }
            i += 1;
        }
        if command {
            let Some(src) = argv.get(i + 1) else {
                let mut o = Outcome::default();
                self.fail(&mut o, name, "c_requires_arg", BTreeMap::new(), 2);
                return o;
            };
            let src = src.clone();
            // `sh -c text name arg…`: the first operand is `$0`.
            let arg0 = args.get(i + 1).cloned().unwrap_or_else(|| name.to_owned());
            let pos = args.get(i + 2..).unwrap_or_default().to_vec();
            self.child_opts = opts;
            return self
                .interpret(&src, pos, Some(arg0), out, io, Some(name))
                .await;
        }
        // `sh /dev/stdin a b` is `sh -s -- a b` with the path as `$0`.
        let as_file = args
            .get(i)
            .filter(|f| !from_stdin && is_stdin_path(f))
            .cloned();
        if as_file.is_some() {
            i += 1;
        } else if let Some(file) = args.get(i).filter(|_| !from_stdin) {
            let file = file.clone();
            self.child_opts = opts;
            // `sh <(…)`
            if let Some(p) = self.proc_sub(&file) {
                let src = std::mem::take(&mut p.data);
                self.ctx.emit(ShellEvent::ExecutionAttempt {
                    path: file.clone(),
                    argv: argv.iter().map(|a| value_of(a)).collect(),
                    sha256: Some(hex::encode(Sha256::digest(&src))),
                    kind: "script".into(),
                    detail: Some(name.to_owned()),
                    outcome: "interpreted".into(),
                });
                let pos = args.get(i + 1..).unwrap_or_default().to_vec();
                return self
                    .interpret(&src, pos, Some(file), out, io, Some(name))
                    .await;
            }
            let rest = argv.get(i + 1..).unwrap_or_default().to_vec();
            // The shell started says what goes wrong with its script.
            let parent = self
                .dialect_of_child(name)
                .map(|d| std::mem::replace(&mut self.d, d));
            let o = self.exec_file(&file, rest, out, io, Some(name)).await;
            if let Some(d) = parent {
                self.d = d;
            }
            // Nothing that was not interpreted keeps them for a later shell.
            self.child_opts = ShellOpts::default();
            return o;
        }
        self.child_opts = opts;
        if stdin.is_none() && (self.input_open() || self.stdin.kind == StdinKind::Terminal) {
            // `sh -s -- a b`
            let mut pos = args.get(i..).unwrap_or_default();
            if pos.first().is_some_and(|a| a == "--") {
                pos = pos.get(1..).unwrap_or_default();
            }
            let pos = pos.to_vec();
            let argv = argv.iter().map(|a| value_of(a)).collect();
            let arg0 = as_file.unwrap_or_else(|| name.to_owned());
            return self.stdin_script(name, argv, pos, arg0, out, io).await;
        }
        match stdin {
            Some(src) => {
                self.ctx.emit(ShellEvent::ExecutionAttempt {
                    path: "-".into(),
                    argv: argv.iter().map(|a| value_of(a)).collect(),
                    sha256: Some(hex::encode(Sha256::digest(&src))),
                    kind: "script".into(),
                    detail: Some(name.to_owned()),
                    outcome: "interpreted".into(),
                });
                // `… | sh -s -- a b`
                let mut pos = args.get(i..).unwrap_or_default();
                if pos.first().is_some_and(|a| a == "--") {
                    pos = pos.get(1..).unwrap_or_default();
                }
                let pos = pos.to_vec();
                let arg0 = as_file.unwrap_or_else(|| name.to_owned());
                self.next_is_piped = true;
                let o = self
                    .interpret(&src, pos, Some(arg0), out, io, Some(name))
                    .await;
                self.next_is_piped = false;
                o
            }
            // An interactive child shell: the session simply continues.
            None => Outcome::default(),
        }
    }

    async fn b_source(
        &mut self,
        name: &str,
        args: &[String],
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let mut o = Outcome::default();
        let Some(file) = args.first() else {
            self.fail(&mut o, name, "usage", BTreeMap::new(), 2);
            return o;
        };
        match self.read_file(file) {
            Ok(src) => {
                self.ctx.emit(ShellEvent::ExecutionAttempt {
                    path: file.clone(),
                    argv: args.to_vec(),
                    sha256: Some(hex::encode(Sha256::digest(&src))),
                    kind: "script".into(),
                    detail: Some(name.to_owned()),
                    outcome: "interpreted".into(),
                });
                // Where `.` takes no arguments of its own, those given are ignored.
                let ignores = self
                    .d
                    .option("source", "ignores_args")
                    .and_then(Json::as_bool);
                let pos = if ignores == Some(true) {
                    Vec::new()
                } else {
                    args.get(1..).unwrap_or_default().to_vec()
                };
                self.interpret(&src, pos, None, out, io, None).await
            }
            Err(e) => {
                let mut key = e.key();
                if !file.contains('/') && self.d.text("source", "not_in_path").is_some() {
                    key = "not_in_path";
                }
                let cmd = if self.d.text("source", key).is_some() {
                    "source"
                } else {
                    name
                };
                let mut extra = x1("path", file.clone());
                extra.insert("word", Value::from(name.to_owned()));
                self.fail(&mut o, cmd, key, extra, 1);
                // `.` is a special builtin: its failure ends a POSIX shell that is not
                // at a prompt.
                let fatal = self.d.option("source", "fatal").and_then(Json::as_bool);
                if fatal == Some(true) && !self.interactive {
                    self.logout = true;
                }
                o
            }
        }
    }

    async fn b_busybox(
        &mut self,
        name: &str,
        argv: &[Vec<u8>],
        stdin: Option<Vec<u8>>,
        tty: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let mut o = Outcome::default();
        let Some(applet) = argv.get(1).map(|a| value_of(a)) else {
            self.say(&mut o, name, "usage", BTreeMap::new(), 0, true, false);
            return o;
        };
        let applets: Option<Vec<String>> = self
            .d
            .option(name, "applets")
            .and_then(Json::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            });
        if applet == "--help" {
            self.say(&mut o, name, "usage", BTreeMap::new(), 0, true, false);
            return o;
        }
        if applet == "--list"
            && let Some(list) = &applets
        {
            for a in list.iter().take(1024) {
                o.stdout.extend_from_slice(a.as_bytes());
                o.stdout.push(b'\n');
            }
            return o;
        }
        let known = match &applets {
            Some(list) => list.contains(&applet),
            None => self.d.dialect.commands.contains_key(&applet),
        };
        if !known {
            self.fail(&mut o, name, "applet_not_found", x1("applet", applet), 127);
            return o;
        }
        if !self.d.dialect.commands.contains_key(&applet) {
            // The downloaders that a system may have inside BusyBox only (option
            // `busybox.own_downloaders`): droppers call them this way.
            let own = self
                .d
                .option(name, "own_downloaders")
                .and_then(Json::as_bool)
                == Some(true);
            if own && matches!(applet.as_str(), "tftp" | "ftpget") {
                let args: Vec<String> = argv.iter().skip(1).map(|a| value_of(a)).collect();
                let outer = std::mem::replace(&mut self.applet, true);
                let o = if applet == "tftp" {
                    Box::pin(self.b_tftp(&applet, &args)).await
                } else {
                    Box::pin(self.b_ftpget(&applet, &args)).await
                };
                self.applet = outer;
                return o;
            }
            o.missing = Some(MissReason::NotCaptured);
            return o;
        }
        let rest = argv.get(1..).unwrap_or_default().to_vec();
        let outer = std::mem::replace(&mut self.applet, true);
        let o = self.dispatch(rest, stdin, tty, out, io).await;
        self.applet = outer;
        o
    }

    async fn b_nohup(
        &mut self,
        name: &str,
        argv: &[Vec<u8>],
        stdin: Option<Vec<u8>>,
        tty: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let rest = argv.get(1..).unwrap_or_default().to_vec();
        if rest.is_empty() {
            let mut o = Outcome::default();
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 125);
            return o;
        }
        let mut o = self.dispatch(rest, stdin, false, out, io).await;
        if tty {
            let data = std::mem::take(&mut o.stdout);
            match self
                .d
                .option(name, "file")
                .and_then(Json::as_str)
                .map(str::to_owned)
            {
                Some(f) => {
                    let _ = self.write_file(&f, &data, true, WriteCause::Redirect);
                }
                None => {
                    o.missing = Some(MissReason::MissingText {
                        key: format!("{name}.file"),
                    });
                }
            }
            let status = o.status;
            self.say(&mut o, name, "notice", BTreeMap::new(), status, true, true);
            o.status = status;
        }
        o
    }
}

/// `grep` over one input (wrapper keeping the call site short).
/// The future `make` builds over `shell`, boxed in this frame and not in the caller's.
#[inline(never)]
fn apart<S, F: std::future::Future>(shell: S, make: impl FnOnce(S) -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(make(shell))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn options() {
        let o =
            parse_opts(&s(&["-la", "x", "-n5", "--", "-y"]), "lan", "n", &[]).unwrap_or_default();
        assert!(o.has('l') && o.has('a'));
        assert_eq!(o.value('n'), Some("5"));
        assert_eq!(o.operands, s(&["x", "-y"]));
        assert_eq!(parse_opts(&s(&["-z"]), "l", "", &[]), Err("-z".into()));
        let o =
            parse_opts(&s(&["--lines=3", "-"]), "n", "n", &[("lines", 'n')]).unwrap_or_default();
        assert_eq!(o.value('n'), Some("3"));
        assert_eq!(o.operands, s(&["-"]));
        assert!(parse_opts(&s(&["-n"]), "n", "n", &[]).is_err());
    }

    #[test]
    fn modes() {
        assert_eq!(apply_mode("755", 0, 0o022, false), Some(0o755));
        assert_eq!(apply_mode("+x", 0o644, 0o022, false), Some(0o755));
        assert_eq!(apply_mode("u+x", 0o644, 0o022, false), Some(0o744));
        assert_eq!(apply_mode("go-rwx", 0o755, 0o022, false), Some(0o700));
        assert_eq!(apply_mode("a=r", 0o755, 0o022, false), Some(0o444));
        assert_eq!(apply_mode("u=rwx,g=rx,o=", 0, 0o022, false), Some(0o750));
        assert_eq!(apply_mode("q", 0o644, 0, false), None);
        assert_eq!(apply_mode("99999", 0o644, 0, false), None);
    }
}
