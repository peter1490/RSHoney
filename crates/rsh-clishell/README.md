# rsh-clishell

This crate answers when an attacker reaches a command line on a decoy: an SSH or telnet login, or commands sent to a webshell. It has three engines behind one terminal front end:

- **Network-OS CLI emulator** (`cli`): closed appliances such as routers, firewalls and VPN concentrators.
- **Unix-like shell emulator** (`shell`): generic hosts and embedded Linux, over a virtual filesystem.
- **Windows `cmd.exe` emulator** (`cmd`): webshells and remote shells on Windows hosts, over the same filesystem.

The engines are *mechanisms*. Everything an attacker can see is dialect data (YAML) or persona facts (JSON):

- command trees, prompts, error texts and caret formats;
- help and pager layout, echo sequences;
- command output, exit statuses, timings.

Product dialects are compiled from lab captures elsewhere. This crate ships only small illustrative fixtures, all marked UNVERIFIED.

Nothing an attacker types is ever executed on the host:

- The shells work on a `ShellFs`, an in-memory tree.
- Downloads go through a `FetchHook`, so the caller's policy decides.
- "Running" a dropped file is an event answered by an `ExecHook` or the dialect.

## Modules

| Module | Contents |
|---|---|
| `term` | Line discipline: `TerminalSpec` (keymap, echo texts, history, EOF rules, pager); `LineEditor` (byte-at-a-time state machine: echo, erase, kill, cursor keys, history, completion, inline help, secret input); `Pager` (`--More--`). |
| `cli` | `CliDialect` (YAML) → `CompiledCli`, and `CliEngine` with its `CliPersona` (facts, configuration model). Also JSON path helpers. |
| `shell` | `syntax` (tokenizer/parser), `ShellDialect` → `CompiledShell`, `ShellEngine` and `ShellPersona`, `fs` (`ShellFs` trait, `VPath`, `MemFs`, `FsSpec`), and `builtins`. Helpers: `text` (head, tail, wc, grep, sort, uniq, cut, tr, awk-print), `awk` (the interpreter), `printf`, `ls`, `net` (URL and wget/curl/tftp arguments). |
| `cmd` | `CmdDialect` → `CompiledCmd`, `CmdEngine` and `CmdPersona`: parser and expansion (`parse`), built-ins, batch files and programs, file commands, download commands. |
| `session` | `ShellSession`: binds a terminal to an engine over async byte streams (PTY or line mode), plus `exec` for single commands. |
| `hooks` | `MissHook`, `FetchHook`, `ExecHook`, `HoneytokenHook` with default implementations, and `Hooks` (which also carries the `rsh_base::AuthPolicy` and the observer). |
| `event` | Typed, serde events (`ShellEvent`, `EventRecord`) and `ShellObserver`. |
| `template` | minijinja environment (fuel-bounded) with the `ljust`, `rjust`, `octal`, `hexstr` and `strftime` filters and the `secret()` callable. |
| `limits` | `Limits`: every memory, time and size bound, serde-configurable. |
| `meter` | The work and memory budgets of one line and of one session. |
| `timefmt` | `strftime` with a data-driven `Locale`. |

## Public API sketch

```rust
// Dialects (load once, share between sessions)
let cli: Arc<CompiledCli> = CliDialect::from_yaml(&yaml)?.compile(limits.template_fuel)?;
let sh:  Arc<CompiledShell> = ShellDialect::from_yaml(&yaml)?.compile(limits.template_fuel)?;

// Session
let params = SessionParams { conn: ConnInfo, env: Arc<dyn Env>, hooks: Hooks, limits: Limits };
let opts = SessionOptions { pty: Some(TermSize { cols, rows }), skip_delays: false,
                            window: Some(watch::Receiver<TermSize>) };
let mut s = ShellSession::cli(cli, CliPersona { facts, config }, "admin", params, opts);
let mut s = ShellSession::shell(sh, ShellPersona { facts, login, cwd, umask, pid },
                                Box::new(fs) /* impl ShellFs */, params, opts)?;
let cmd: Arc<CompiledCmd> = CmdDialect::from_yaml(&yaml)?.compile(limits.template_fuel)?;
let mut s = ShellSession::cmd(cmd, CmdPersona { facts, user, cwd, uid, gid },
                              Box::new(fs), params, opts)?;

s.run(reader, writer).await -> SessionSummary      // interactive (PTY) or line mode
s.serve(io: impl rsh_base::Io).await -> SessionSummary
s.exec(b"uname -a").await -> ExecResult            // SSH exec / webshell: stdout, stderr, status, timed chunks
s.exec_with_input(b"cat > x", stdin, stdout, stderr).await -> ExecResult
                                                   // SSH exec with its input; writes the output itself
s.outlive(departed_rx);                               // work on after the client left
s.allow_input(Box::new(allowance));                   // account for the input held
s.summary(); s.into_fs() -> Option<Box<dyn ShellFs>> // persist the actor's filesystem

// Hooks (all async except honeytokens)
trait MissHook  { fn on_miss(&self, &MissContext) -> BoxFuture<MissResponse> }   // UseDefault | Text { text, exit_status, synthetic }
trait FetchHook { fn fetch(&self, &FetchRequest) -> BoxFuture<FetchOutcome> }   // Fetched | HttpError | ResolveFailed | ConnectionRefused | TimedOut | Unsupported
trait ExecHook  { fn on_exec(&self, &ExecRequest) -> BoxFuture<ExecOutcome> }   // Default | Interpret | Output { … }
trait HoneytokenHook { fn secret(&self, &SecretRequest) -> Option<String> }
trait ShellObserver { fn on_event(&self, &EventRecord) }
trait ShellFs: Send + Sync { stat, lstat, canonicalize, read, read_dir, write, mkdir, remove,
                             remove_dir, rename, set_mode, set_owner, set_mtime, symlink,
                             // with defaults: supports_links, link, set_attributes, append
                             }
// FileMeta.attributes: Option<u32> (`shell::attribute::{READONLY, HIDDEN, SYSTEM, ARCHIVE}`);
// FsSpec entries take `attributes: "rhsa"`.
trait Interaction { ask, flush, read_input, shows_prompts }  // false: prompts stay in the answer
CompletionResult { erase, insert, listing, bell }
```

`Hooks::default()` is safe:

- misses use the dialect's text and mark the session degraded;
- fetches are refused (`ConnectionRefused`);
- execution answers with the dialect outcome;
- there are no honeytokens;
- authentication is `RejectAll`.

## Dialect reference

### Terminal (`terminal:`, both engines)

| Key | Meaning |
|---|---|
| `newline` | What one output `\n` becomes on a PTY. |
| `submit_echo` | Bytes echoed when a line is submitted. |
| `swallow_after_cr` | Bytes ignored right after the CR that submitted a line (CR LF, CR NUL). |
| `keymap` | Key sequence → action. Actions: `submit` `erase` `delete_forward` `kill_line` `kill_to_end` `kill_word` `left` `right` `home` `end` `history_prev` `history_next` `complete` `help` `redraw` `interrupt` `eof` `suspend` `ignore` `bell` `insert`. Unbound printable bytes are inserted. Unbound controls and complete ECMA-48 escape sequences follow `unknown_key` (`drop`, `bell` or `insert`). |
| `texts` | `erase`, `left`, `bell`, `interrupt`, `eof`, `suspend`, `help` (echoed before help output), `redraw`. |
| `history` | `enabled`, `skip_duplicates`, `skip_space_prefixed`. |
| `eof_on_empty` / `eof_on_non_empty` | `^D` behaviour. |
| `bell_at_edges` | Ring the bell at the edges of the line. |
| `max_line` | The product's own line limit. |
| `pager` | `prompt`, `erase`, `next_page` / `next_line` / `quit` (lists of byte values), `other`, `quit_text`, `reserve_rows`. |
| `default_size`, `prompt_without_pty` | Terminal size when the client gives none, and whether to show the prompt without a PTY. |

### Network-OS CLI (`CliDialect`)

**Modes and matching**

- `initial_mode` and `modes.<name>`, each with `prompt` (a template), `commands`, `include` (shared `groups`) and `exit_at_root`.
- `matching`: `case_sensitive`, `abbreviate` (unique prefix), `quotes`, and `caret: token_start | divergence`.
- `matching.tree_complete`: when true, an unknown word gets the product's own error as an exact answer; otherwise it is a miss whose default text is that error.

**Command nodes**

- Each node has exactly one of `kw` or `arg`, plus `help`, `hidden`, `min_abbrev`, `children`, `do` (actions; when absent, the command is incomplete at this node), `timing {ms, jitter_ms}` and `paged`.
- `arg: {name, label, type}`, where `type` is one of:
  - `word` (optional `complete:` key reference), `line`, `int {min, max}`;
  - `ipv4`, `ipv4_prefix`, `ipv6`, `mac`;
  - `choice {values}`;
  - `keys {from: {source: config|facts|data, path, field}}`, whose names come from the configuration model;
  - `regex {pattern}`.

**Actions** (`do:` list; one-key maps)

| Action | Effect |
|---|---|
| `output: <template>` | Render a named template. |
| `text: "<inline template>"` | Render an inline template. |
| `enter: {mode, vars}` | Enter a mode. |
| `exit` | Leave the current mode. |
| `pop_to: <mode>` | Pop modes until `<mode>`. |
| `logout` | End the session. |
| `set` / `unset` / `append: {path, value, kind}` | Change the per-session configuration model. |
| `var: {name, value, session}` | Set a variable. |
| `terminal: {length, width}` | Terminal settings (`length` 0 turns paging off). |
| `ask: {prompt, var, echo}` | Read a line from the attacker. |
| `authenticate: {service, username, secret_var, then, else}` | Check credentials with the `AuthPolicy`. |
| `if: {cond, then, else}` | Conditional. |
| `miss` | Hand the command to the miss hook. |

**Errors, help and other settings**

- `errors`: `invalid_input`, `ambiguous`, `incomplete`, `unknown_command`, `not_captured`. Their context is `line`, `token`, `column`, `prompt`, `prompt_width`, `marker` and `candidates`.
- `help`: `list`, `partial`, `no_match`, `cr_label`, `cr_help`, `sort`, `cr_first`. Item context is `items` (`name`, `help`) and `width`.
- `completion`: `append_space`, `on_ambiguous: bell|list|nothing`, `bell_on_none`, `list`.
- `filters` (`| include/exclude/begin/count`): separator, keywords and help are data.
- Also: `banner`, `logout_text`, `on_suspend`, `comment_prefixes`, `paged_by_default`, `data`.

**Template context**: `config`, `facts`, `data`, `mode`, `depth`, `vars`, `session`, `args`, `input`, `term` (`cols`, `rows`, `length`), `now`, `user`, `peer`, `local` and `secret(placement[, default])`.

### Unix-like shell (`ShellDialect`)

**Shell-level settings**

- `prompt`: a template. Context: `user`, `uid`, `gid`, `home`, `hostname`, `cwd`, `cwd_tilde`, `status`, `env`, `facts`, `data`, `users`, `groups`, `user_groups`, `pid`, `tty`, `cols`, `rows`.
- `banner`, `logout_text`.
- `env`: templates, in order.
- `shell_name` (`$0`, and the command name used for shell-level texts).
- `bin_dirs`: `/bin/ls` runs the dialect's `ls`.

**Commands** (`commands.<name>.kind`)

- `builtin` (with `impl:` to rename): one of the `BUILTINS`:
  - `cd pwd echo printf export unset env true false exit history which type command sleep`
  - `ls cat head tail wc grep sort uniq cut tr awk base64`
  - `touch mkdir rm rmdir cp mv chmod ln`
  - `wget curl tftp ftpget sh source busybox nohup`
  - `test read local return shift set break continue eval let jobs wait seq expr stat`
  - `trap kill exec declare fg bg readonly getopts mapfile readarray` (`[`, `typeset` and `.` are dialect names with `impl:`)
  - `dd tee xargs sed md5sum sha1sum sha256sum od hexdump umask ulimit alias unalias date` (see [Utilities](#utilities))
  - machine and accounts: `uname whoami id groups hostname arch logname nproc getconf free df du uptime mount w who users ps top pgrep pidof pkill killall su sudo chpasswd passwd useradd adduser userdel usermod groupadd getent crontab`
  - files and text: `find chown chgrp chattr lsattr basename dirname readlink realpath rev tac nl paste cksum base32 truncate shred mktemp sync printenv clear yes timeout nice setsid stdbuf ionice xxd strings openssl shopt time times`
- `template`: `variants: [{args | args_regex, template, status, stderr, timing}]`. Arguments that match no variant are a miss.
- `alias: {to: [...]}`.
- `miss`: the command exists but its output was not captured.
- `commands_complete: true`: an unknown command gets the exact `command_not_found` text; otherwise it is a miss with that default text.

**Texts, statuses and options** (each looked up as `<command>.<key>`, then `<key>`)

- **`texts`** (templates; `cmd` and `path`/`name`/`option`/… in context). Keys the built-ins use:
  - Shell level: `command_not_found`, `syntax_error`, `unterminated`, `ambiguous_redirect`, `redirect.<fs error>`, `exec_not_found`, `exec_is_directory`, `exec_permission_denied`, `cannot_execute_binary`, `exec_script`, `exec_script_other`, `exec_elf`, `exec_elf_foreign`, `exec_other`.
  - Filesystem errors: `no_such_file`, `not_a_directory`, `is_a_directory`, `permission_denied`, `file_exists`, `directory_not_empty`, `no_space`, `symlink_loop`, `file_too_large`, `invalid_argument`, `read_only`.
  - Generic: `invalid_option`, `missing_operand`, `usage`.
  - Per command:
    - `cd.oldpwd_not_set`, `export.list`, `export.invalid_identifier`, `exit.numeric_required`, `history.line`, `which.not_found`, `type.builtin|file|not_found`, `sleep.invalid_number`;
    - `ls.cannot_open_dir`, `head.file_header`, `<cmd>.stdin_name`, `<cmd>.invalid_number`, `wc.line`, `grep.bad_regex`, `cut.invalid_list`, `base64.invalid_input|invalid_wrap`;
    - `rm.preserve_root|is_a_directory`, `cp.omitting_directory`, `chmod.invalid_mode|not_permitted`, `mkdir.invalid_mode`;
    - `wget.missing_url|bad_url|default_name|fetched|http_error|<fetch outcome>`, `curl.progress|http_error|no_remote_name|<fetch outcome>`, `tftp.<outcome>|put_<outcome>`, `ftpget.<outcome>`;
    - `sh.c_requires_arg`, `busybox.usage|applet_not_found`, `nohup.notice`;
    - `getopts.illegal_option|missing_argument` (`option`), `select.item` (`n`, `word`), `select.prompt` (when `PS3` is unset), `select.eof`, `bad_descriptor` (`fd`), `printf.invalid_number`;
    - `readonly_variable` and `<cmd>.readonly_variable`, `readonly.line`;
    - `dd.records` (`in_full`, `in_partial`, `out_full`, `out_partial`), `dd.summary` (`bytes`, `si`, `iec`, `short`, `seconds`, `seconds_fixed`, `rate`, `rate_short`), `dd.invalid_number|invalid_conversion|unrecognized|no_space`, `xargs.unmatched_single|unmatched_double|not_found`, `sed.*`, `<digest>.no_such_file|is_a_directory`, `umask.value|symbolic|invalid`, `ulimit.all|not_permitted|invalid_number`, `alias.line|not_found`, `unalias.not_found`, `type.alias`, `command.alias` (the fixture lists every key);
    - `nesting_limit` (with status `nesting_limit`, default 2): a script, `eval` or `$(…)` nested past `max_nesting`;
    - `exhausted` (with status `exhausted`, default 137): what a line that used up a budget ends with.
- **`statuses`**: exit codes, with the same keys.
- **`options`**:
  - `type.builtins` (names reported as shell built-ins);
  - `base64.wrap`, `uniq.count_format` (a printf format);
  - `wget.existing` (`overwrite|suffix|error`);
  - `busybox.applets`, `nohup.file`, `head.default_lines`, `history.base`;
  - `<cmd>.delay_ms` and `<cmd>.jitter_ms`;
  - `printf.assign` (bash's `printf -v`), `readonly_exits` (whether a refused assignment ends the shell; default true);
  - `getopts.early_optind`, `getopts.optarg_empty` (what `dash` does and `bash` does not);
  - `<name>.script_input`: how a child shell invoked as `<name>` takes a script from the client's input, `block` (default, as `dash`) or `line` (as `bash`);
  - `date.format`, `dd.bytes_per_second` (the speed `dd` claims), `ulimit.values` (letter to value), `ulimit.max` (letter to the highest value it may be set to), `alias.in_scripts` (default true, as `ash`; `bash` scripts do not expand aliases).

**Other settings**

- `ls`: `long_template` (context `entries[]` with `mode`, `nlink`, `owner`, `group`, `size`, `size_h`, `major`, `minor`, `date`, `name`, `display`, `target`, `kind`, `mtime`, `inode`, `blocks`; plus `widths`, `total`, `total_h`, `is_dir`, `flags`), `date_recent`, `date_old`, `recent_secs`, `sort: bytewise|folded`, `column_gap`, `dir_header`, `blank_between`.
- `echo`: `escapes_by_default`, `options`, `hex_escapes`, `octal_without_zero` (`\NNN` besides `\0NNN`: BusyBox yes, bash no).
- `variables` (templated, set and not exported), `readonly_variables`, and `computed: {random, random_max, pipeline_status}`: the names a shell has of its own (`RANDOM`, `UID`, `BASH_VERSION`, `PIPESTATUS`). Without them those names are ordinary variables.
- `exec`: `script: interpret|outcome`, `shells` (`#!` interpreters the emulator interprets).

**Options that change language behaviour** (defaults are what `dash` does)

| Option | Default | `bash` |
|---|---|---|
| `set.errexit_in_substitution` | true | false |
| `set.nounset_in_arithmetic` | false | true |
| `set.substitution_sets_status` | false | true |
| `trap.err` (whether `trap … ERR` exists) | false | true |
| `local.inherit` (a new local keeps the outer value) | true | false |
| `printf.hex_escapes` | true | true (`dash`: false) |
| `procsubst.first_fd` | 63 | 63 |

Grammar flags (`grammar:`) switch language families on: `posix`, `brace_expansion`, `here_strings`, `arith_command`, `function_keyword`, `bash_parameter_ops`, `case_fallthrough`, `ansi_c_quotes`, `background_jobs`, `double_bracket`, `arrays`, `process_substitution`, `amp_redirect` (`&>`, `&>>`, `|&`; without it `&>` is `&` then `>`), `select`.

**How a script is read and held**

- A shell reads one complete command at a time: what comes before a syntax error runs. After a construct the emulator does not support, the downloads written in the rest are still reported (`DownloadAttempt` with outcome `unsupported`), and so are those quoted inside an `awk` program it refuses.
- Variables and output are bytes: what is not UTF-8 is carried losslessly, and a command substitution drops NUL bytes.
- Descriptors 0 to 9 can be opened, duplicated, closed, read and written.
- A `PATH` that leads nowhere, or an unset one in a shell that had one, finds no program.
- `exec` runs programs, not the shell's own words (`exec exec x` says `exec` was not found).

### Utilities

Built in, over the virtual filesystem and within the line's budgets. None runs anything on the host.

- `dd`: `if of bs ibs obs count skip seek`, `conv=notrunc,sync` (`noerror`, `fsync`, `fdatasync` accepted), `status=none|noxfer`; `/dev/zero`, `/dev/urandom` (bounded by `max_file_bytes`), `/dev/null`, and `/proc/self/exe` (the file of `dd` on `PATH` when the filesystem has no such entry, so an ELF header read needs `/bin/dd` there). The report's speed is `dd.bytes_per_second`, not measured. `iflag`/`oflag` are accepted and ignored.
- `tee` (`-a`), `xargs` (`-0 -r -t -n -L -l -I -i -d -E -e -a`; `-P` and `-s` accepted, commands run one after the other; runs the dialect's commands only).
- `sed`: `-n -E -r -e -f -i[SUF] -s -z`; addresses (line, `$`, `/re/`, ranges, `!`, `first~step`, `addr,+N`); the commands `s y d D p P n N g G h H x b t T : { } = a i c r R w W q Q l z F` (files in the virtual filesystem only, a bounded number of them).
- `md5sum sha1sum sha256sum`, `od`, `hexdump` (the default layout, `-C -b -c -d -o -x -v -n -s -e FORMAT`), `xxd` (`-p -r -i -g -c -l -s -o`), `strings` (`-a -f -o -n -t`).
- `openssl`: `version`, `passwd -1|-apr1|-5|-6` (with `-salt`, `-stdin`, `rounds=`), digests (`md5 sha1 sha256 sha512 dgst`), `base64`/`enc -base64`, `rand -hex|-base64`. Other subcommands the dialect lists are misses; unknown ones get its text.
- `adduser` (the Debian front end and the BusyBox applet), over the same account files as `useradd`.
- `date` (`-u -R -I -d -s -r +FORMAT`, from `Env` and the facts `tz_offset`, `tz_name`); `-s` moves the session's clock only.
- `umask` (`-S`, octal and symbolic), `ulimit` (`-a` and one limit at a time; held for the session, nothing is limited by it; `-H` and `-S` are accepted and not held apart), `alias`/`unalias` (bounded by `max_functions` and `max_variable_memory`; as `ash`, a line does not use the aliases it defines itself).
- `shopt`, `time`, `times`; `printf %q` where the dialect's shell has it.
- `tty`, `stty` (reading and the usual modes), `cmp`, `diff` (normal and unified, `-q`, `-s`), `fold`, `sysctl` (over `/proc/sys` of the virtual filesystem), `shuf`, `factor`, `comm`, `install`, `more`, `whereis`, `sha224sum sha384sum sha512sum`, and `ssh`, which never connects anywhere: it answers as a client that reaches nothing.

**A program on `PATH` that is not emulated** answers what the reference answered to it run without arguments, where that was captured; otherwise it is a miss and, with no fallback, ends with status 1 (or `<name>.not_captured`) and prints nothing. It never ends with status 0 and no output, which `tests/captured.rs` checks for every program on the captured `PATH`. The same holds for an option the real command has and the emulation lacks.

Arguments outside these lists answer as other unsupported options do (the dialect's text, marked as a miss).

**Dialect options added for the captured shells** (all optional, each looked up as `<command>.<key>`): `help_applets` with `usage` texts (`--help`), `flags` (the option letters a utility accepts), `base64.lenient`, `adduser.*`, `openssl.commands`, `find.unsupported`, `free.style|used|round`, `df.style|round`, `ps.style`, `w.style`, `who.no_operands`, `users.empty_line`, `groups.plain`, `crontab.style|validate`, `wget.quiet_errors`, `return.exits_shell`, `source.fatal`, `env.underscore`, `clear.needs_terminal`, `echo.program` and `echo.applet` (how `/bin/echo` and `busybox echo` differ from the shell's `echo`), `printf.refuses_options`, `type.not_found_stdout`, `set.fatal`, `shift.fatal`, `trap.fatal`, `arith.power`, `busybox.own_downloaders` (`tftp` and `ftpget` exist inside BusyBox only), `ls.colors`, `grep.color`, `read.flags`, `mkdir.prefix_slash`, `cp.dirs_after`, `source.ignores_args`, `awk.style` (`mawk` or `busybox`), `xtrace.quote|compound|nesting`, `history.join_lines`, `jobs.killed_told_later`, `jobs.newest_first`, `<command>.real_options`. The captured dialects (`tests/fixtures/captured-*/`) use each of them.

**How a shell names itself in an error** is written in the dialect's texts, from these values: `interactive` (a login shell), `zero` (`$0` of a child shell), `script` (the shell reads a script file), `at_line` (the line of its source on which the running command starts) and `input_line` (the lines an interactive shell has read). The captured dialects say `-bash: …` to a login, `<script>: line 2: …` inside a script and `bash: line 1: …` to `ssh host command`, as the reference does.

### Windows `cmd` (`CmdDialect`)

- `prompt`, `banner`, `logout_text`, `newline`, `env` (templates), `drives` (`C: /c`), `delayed_expansion`.
- `for` variables are put into the words of the body after it has been parsed for redirections and `&`, so a value adds neither (the documented order of `cmd`'s phases, see [dostips](https://www.dostips.com/forum/viewtopic.php?t=3587); UNVERIFIED against a real `cmd`).
- `commands.<name>.kind` as for the shell; the built-ins are `CMD_BUILTINS`: `dir type cd echo set whoami hostname ipconfig systeminfo tasklist net ver copy del mkdir more findstr where cls exit rem cmd setlocal endlocal call goto shift start pushd popd ren move rmdir attrib xcopy certutil bitsadmin powershell find sort reg sc schtasks wmic`.
- `pathext`: the extensions tried for a program while `PATHEXT` is unset.
- `texts`, `statuses`, `options` are looked up as `<command>.<key>`, then `<key>`. A text a command needs and the dialect lacks makes the answer a miss. The illustrative fixture lists every key; the ones with a behaviour of their own:
  - `copy.overwrite`, `move.overwrite`: the question before replacing a file (not asked with `/y`, in batch files, or without the text);
  - `batch.echo_line` (`prompt`, `line`): a batch line echoed while `echo` is on;
  - `program.run` (a file starting `MZ`), `program.invalid` (another `.exe`/`.com`), `program.open` (any other file);
  - `param.attributes`, option `param.time_format`: what `%~a` and `%~t` print;
  - `certutil.encode_header|encode_footer`: the lines around `-encode` output;
  - `copy.source` (`path`, each file of `copy a+b`), `del.deleted` (`path`, each file of `del /s`);
  - `find.header|line|count|count_header|bad_format`; option `sort.ignore_case`;
  - `reg`, `sc`, `schtasks`, `wmic`: `<tool>.<action>` (`reg.add`, `sc.query`, `schtasks.create`, `wmic.os_get`, `wmic.process_call_create`) with `target`, `verb`, `args`, `params`, and `<tool>.usage`. Nothing is changed on the emulated host: what was asked to change is reported as `ConfigChanged` (`path` is the tool and its target), and `wmic process call create` also as `ExecutionAttempt`. A later query does not show the change;
  - `nesting_limit` (else `exhausted`): `cmd /c`, `call`, `start`, aliases or batch files nested past `max_nesting`;
  - statuses `not_recognized`, `interrupted`, `exhausted`, `nesting_limit`.
- Identity and inventory commands render `<command>.<argument-key>` texts and miss on arguments without one.

### Persona

- `CliPersona {facts, config}`: the configuration model is a JSON tree, copied per session.
- `ShellPersona {facts, login, cwd, umask, pid}`:
  - The login must exist in the virtual `/etc/passwd`. Users and groups are read from `/etc/passwd` and `/etc/group`.
  - Facts the built-ins read: `hostname`, `tz_offset`, `tz_name`, `elf_machine` (the native ELF `e_machine`; other machines get `exec_elf_foreign`). Templates may use any other fact, such as process and socket tables.
- `FsSpec {default_mtime, root_mtime, default_dir_mode, default_file_mode, entries: [{path, kind, content | content_b64 | size, target, mode, uid, gid, mtime, nlink, rdev, link}]}` builds a `MemFs`. `link: /earlier/path` makes the entry another name of that earlier entry (a hard link: shared content and metadata, `nlink` counted up; directories refused; its own other fields are ignored). `nlink` on a plain entry only sets the displayed count; the object is freed when its last real name goes.

### Templates

minijinja with auto-escape off, `trim_blocks` and `lstrip_blocks`, and a fuel limit per render (`Limits::template_fuel`).

Filters: `ljust(w)`, `rjust(w)`, `octal(w)`, `hexstr(w)`, `strftime(fmt, tz_offset, tz_name)`.

`secret("placement", default?)` asks the `HoneytokenHook`. Each placement served is reported as `HoneytokenServed`. A configuration dump therefore carries traceable values.

## Events

Every event is wrapped in an `EventRecord {decoy_id, session_id, seq, at_ms, event}`. The `ShellEvent` variants are:

- **Session**: `SessionStarted`, `SessionEnded {reason, commands, degraded, synthetic}`, `WindowChanged`, `Signal`.
- **Commands**: `CommandLine {seq, raw (lossless; base64 when not UTF-8), parsed, context}`, `Output {seq, chunk, delay_ms, source, stream, text}` (the logical transcript; the caller records raw bytes by wrapping `io`).
- **CLI state**: `ModeChanged`, `ConfigChanged {path, op, old, new}`, `Credential` (`rsh_base::CapturedCredential`, `accepted`).
- **Files**: `FileRead`, `FileWritten {path, bytes, sha256, cause}`, `FileDeleted`, `FileModeChanged`, `DirectoryChanged`.
- **Downloads and execution**: `DownloadAttempt {tool, argv, url, outcome, status, bytes, sha256, saved_as}`, `ExecutionAttempt {path, argv, sha256, kind, detail, outcome}` (`kind`: `script`, `elf`, `batch`, `pe`, `other`; a `powershell -EncodedCommand` is reported with the decoded script as its last argument).
- **Fidelity**: `Miss {reason, answered}`, `Degraded`, `HoneytokenServed`, `Anomaly`.

Every answer carries a `ResponseSource`:

- `exact`: dialect data;
- `real`: given by a hook as real;
- `synthetic`: generated by a hook;
- `degraded`: the default answer to a miss.

## Unfinished input

A Unix shell session keeps reading while a typed command is unfinished (open quote, compound command, here-document), as every shell does, up to `max_pending_input` (`max_plain_line_bytes` for a here-document being typed); past that, what was typed is read as it stands. The prompt meanwhile is the dialect's `continuation_prompt`. Without it the prompt is empty, which no shell does: `ShellDialect::warnings()` says so, and compiling logs it. Set it in every Unix shell dialect (the illustrative fixture's `"> "` is UNVERIFIED).

At the end of input, and at `^D` typed at a continuation prompt, the command is read as it stands (a syntax error, or a here-document ended early); `^D` leaves the session open. A session that ends any other way (dropped connection, idle timeout, a limit) runs nothing: the text is reported as a `CommandLine` with the error `unfinished`, with the downloads written in it.

## Standard input of `exec`

`exec_with_input` gives a command what the client sends (`ssh host 'cat > x'`, `ssh host sh < script`). The bytes are taken only as commands ask for them, block by block as they arrive, so what is left in the reader afterwards was read by nothing.

- `cat` writes each block to the session as it arrives; redirected, piped or captured, it reads to the end first.
- `read` takes one line, `head` the blocks that hold what it shows (`head -c` exactly that), the other filters everything.
- `sh` (also `sh -s -- a b`, `/bin/sh`, `exec sh`) reads its script a block at a time and runs each command as soon as it is complete: with the whole script in one block, a `read` or `cat` inside finds nothing left, as with `dash`. With `<name>.script_input: line` it reads a line at a time, and the commands get what follows: `bash` reads so on the reference, and no captured shell dialect sets it yet. A line ending in a backslash waits for the next one. A command that is not finished (a here-document, a quote, a compound) waits whole, however many blocks it takes, while the complete commands above it run; past `max_file_bytes` the shell is killed and runs none of it. It stops at a syntax error, `exit`, or `sh -e`'s first failure; what it did not read stays in the input.
- A command that reads nothing (`true`, `sh -c 'echo c'`) leaves the input untouched.
- What a command takes is charged to the line's and the session's memory budget, and `cat` to the client stops reading once `max_output_bytes` is spent. An input without end ends the command.
- A here-document or here-string is data for a command and is bounded as a file is. A word, a `$(…)` or a `read` line longer than `max_variable_bytes` (256 KiB) ends the command line as killed; a pattern is matched as far as it is held, and a value made longer by `+=` is kept as its first part.
- A command holds at most `max_file_bytes` of input. From a longer one, `cat`, `tee`, `head` and `dd` fail where they write; anything else that would count, search or change a part of it ends as killed. `wc` and the checksum tools measure the bytes as they arrive and hold none, so their results are of everything or, past the memory budget, not given.
- `/dev/stdin`, `/dev/fd/0` and `/proc/self/fd/0` are the input, to read (`cat`, `md5sum`, `dd if=`, `sh`, `.`, `<`); what is redirected to them is dropped. On the reference `cp /dev/stdin f` makes `f` with mode 0600, the pipe's; here it gets a new file's mode. Whether the names are listed is the filesystem manifest's to say.
- A caller that accounts for input across sessions passes an `InputAllowance` to `allow_input`: it is asked before input is held (a file in the making, a script, typed lines), and released when the command line ends. Refused, the line ends as killed. Tools that only measure, and `cat` to the client, ask for nothing.
- With a pseudo-terminal, lines go through the line discipline (echo, `^C`, `^D`). The end of the client's bytes is a hang-up: the command reading keeps what it got and nothing after it runs.

A write that fails ends no work. To keep a command's effects when the client leaves, end its input, call `outlive` with a signal and give it, and wait for the command instead of dropping its future: from then nothing is slept or written, and the work goes on under the same budgets. The caller bounds the time. The reference does this without a terminal, with one difference: there a builtin that writes after the client left kills the shell (`SIGPIPE`; an external command only dies itself), where here the rest of the script runs, because what the client started is what a decoy wants to see.

## Limits and hostile input

`Limits` bounds:

- line length (`max_line_bytes` at a terminal, `max_plain_line_bytes` without one, where nothing cuts a line on a real system; the rest of a longer line is dropped with a `line_truncated` anomaly), pending input (`max_pending_input`; a here-document being typed may reach `max_plain_line_bytes`) and history;
- output per response (`max_output_bytes`); what a command substitution, a pipe or a redirection collects is held up to `max_file_bytes` instead (cut either way with an `output_truncated` anomaly). A redirection or `tee` whose output does not fit writes what fits and fails as on a full disk: the dialect's `write_error` text where it has one, else the shell's `no_space`. OpenSSH's reference prints `cat: write error: No space left on device`, status 1 (observed on `/dev/full`);
- tokens and commands per line (`max_tokens`, `max_commands_per_line`; scripts, here-documents given to a shell and commands without a terminal have `max_script_tokens` and `max_script_commands`), nesting of `$(…)`, scripts and commands that run commands, and commands one line runs (`max_script_commands`);
- downloads one line may ask the fetch hook for (`max_fetches_per_line`);
- work and bytes built, per line (`max_line_work`, `max_line_memory`) and per session (`max_session_work`, `max_session_memory`);
- variables (count, size of one, `max_variable_memory` for all, keys included; `cmd` too), array elements, batch file size (`max_batch_bytes`), run-time nesting (`max_call_depth`) and the stack it may take (`max_stack_bytes`);
- template fuel;
- file and fetch sizes, glob matches and configuration size;
- commands per session, delay length, path depth and name length;
- idle timeout.

The interpreters are synchronous inside an asynchronous task, so no timeout can stop them in the middle of a command: they account for themselves. An execution gives the scheduler a turn between commands and between loop rounds, every 200,000 units of work (`meter::TURN_WORK`); one command (an `awk` program, a pattern over a large file) holds its worker until it ends, so `max_line_work` is also the bound on how long a worker is held. A farm that sizes its workers should know it. Every loop, recursion, expansion, join, pattern match and comparison charges the line's work (history search excepted, see Known gaps), and everything a line builds charges its memory. `factor` pays for its search batch by batch and `compgen -W` for its list and `IFS` before splitting them. When either runs out, the line ends with the dialect's `exhausted` text and status, one `Anomaly` names the budget (`work_budget`, `memory_budget`, `session_budget`, and `command_budget` or `fetch_budget` for a line that ran or fetched too much) and the session goes on (a spent session budget ends it). A background job may run an eighth of the commands its line has left, and waits `max_line_delay_ms` at most: one that never ends counts as still running and the rest of the line goes on. The defaults (32 million units of work, 65,536 commands) let a mebibyte written by `echo`, 32 bytes a command, arrive as one command line. The bounds are counts, not times; `tests/budgets.rs` checks hostile lines against them, `tests/restored.rs` what a line leaves to the next one, `tests/refusals.rs` that what is cut or refused is said, and `tests/depth.rs` deep nesting on a 2 MiB stack. A regular expression is charged by the bytes it reads times the instructions its repetition counts expand to (an estimate, so a large legitimate pattern over a large file can be cut), and utilities that list the lines of their input (`sort`, `uniq`) pay for the list.

A thread that runs sessions needs a quarter more stack than `max_stack_bytes`; tokio's default of 2 MiB is enough for the default 1.5 MiB.

There are no panics on input. `unwrap`/`expect` appear only in tests. Paths are resolved lexically against the virtual root: `..` at `/` stays at `/`, and symbolic links resolve inside the tree with a hop limit.

The property tests feed arbitrary and adversarial bytes to:

- the editor, the pager and the parser;
- the text helpers;
- complete CLI, shell and `cmd` sessions, with and without a PTY;
- the shell grammar with every flag on, and the `cmd` parser and percent expansion.

They assert no panic, bounded output, and termination within a time bound. Runaway recursion (functions, substitutions, `eval`, `awk` functions, `call`, `cmd /c`, nested groups) is tested to stay within a test thread's stack in a debug build.

## Verified against a real system vs not

**The captured shell dialects.** `tests/fixtures/captured-debian-13/{bash,dash}.yaml` and `captured-busybox-1.37.0/ash.yaml`, with their `persona.json` and `fs.json`, are built from captures of pinned images (provenance in each directory). They are the only dialects here that may stand in for a real system, and only for what the corpus reaches: see [the corpus comparison](#the-corpus-comparison). Every other fixture is illustrative. What `exec` commands read from the client was observed on OpenSSH 10.0p1 (Debian 13.4: `dash` as `sh`, `bash` as login shell, `ssh host <command>` with piped input, with and without `-tt`); `tests/exec_input.rs` follows those observations with the illustrative dialect's texts. The Unix shell language is compared with real shells: `tests/differential.rs` runs 462 fixed scripts (written for the test; never attacker text), 851 comparisons in all, through `/bin/sh` or `bash` in an empty directory and through the emulator, and compares output and exit status. It covers the language, not any product's error texts: those come from the dialect. The `cmd` flavour has **no** such comparison: no Windows system was available.

**Which shells are the reference.** The emulator is written for a Linux one: dash as `/bin/sh`, bash 5 or later and GNU utilities (awk: `mawk` or GNU awk). The test asks the host (`tests/differential/reference.rs`): what `/bin/sh` resolves to, bash's version, what each utility's `--version` says, all with the scripts' `PATH` (`/usr/bin:/bin`). The operating system's name decides nothing.

- A host that answers so runs the scripts itself. CI's `ubuntu-24.04` runners are expected to.
- Any other host (macOS, Alpine, a distribution whose `/bin/sh` is bash, `uutils` in place of coreutils) runs them in one container of `debian:trixie-20261123-slim`, pinned by digest: no network, no mounts, an unprivileged user, the same environment and an empty directory per script. It reads the scripts from its standard input, so it ends and is removed when the test binary does, or when it is killed (a kill of the whole process group in the instant between Docker creating and starting it can leave a container `rsh-clishell-differential-<pid>` in state `Created`). The test never pulls: `docker pull` the image once. When Docker and the image are there and the container does not start, the test fails.
- With neither, the test passes without comparing and says `skipped: no reference shells: …`. CI's skip check does not allow that line, so a runner that stopped being a reference fails the job.

Verified on 2026-12-22, all 17 groups passing: on macOS through the Debian container (dash 0.5.12, bash 5.2.37, coreutils 9.7, mawk 1.3.4); and in an `ubuntu:24.04` container as its own reference (dash 0.5.12, bash 5.2.21, coreutils 9.4), with `mawk` and again with GNU awk 5.2.1. The Ubuntu run was a static arm64 build of the test, not a CI job.

The utilities were compared once, offline in containers, with BusyBox 1.37.0 (alpine:3.22) and with coreutils 9.7, findutils 4.10.0 and GNU sed 4.9 (debian:trixie-slim; `hexdump` with BusyBox only). What `tests/tools.rs` marks "as BusyBox" or "as GNU" comes from those runs: `dd`'s record and summary lines and its errors, the errors of `xargs`, `sed`, `md5sum`, `umask`, `ulimit` and `unalias`, `alias`, `type` and `command -v` of an alias, and the dumps of `od` and `hexdump -C`. The other texts in the fixture are written from memory. Where BusyBox and GNU differ, the mechanism follows one and the rest is dialect data: `sed s/a/b/2g` replaces from the second match on (GNU; BusyBox replaces all).

The fixtures are written from general knowledge, are UNVERIFIED, and must not be deployed:

- `tests/fixtures/illustrative-netos.yaml` (+ `-persona.json`);
- `illustrative-busybox.yaml`, `illustrative-cmd.yaml`;
- `illustrative-fs.yaml`, `illustrative-windows-fs.yaml`.

Mechanisms whose real-world behaviour is assumed rather than captured:

- **Line discipline.** Erase sequences mid-line, the redraw after help and completion, history replacement by erase-then-retype, and ECMA-48 escape-sequence completion. Each product's actual echo bytes must come from captures, and the keymap/texts make them data.
- **Pager.** Rows counted with wrapping at the terminal width; one row reserved for the prompt.
- **Abbreviation and the caret column.** Two rules are provided (`token_start`, `divergence`). Which one a product uses must be captured.
- **`ls` layout.** Column-major multi-column layout; `human_size` rounding; the "recent" date window.
- **`cmd` behaviour** (all of it): percent expansion on the command line and in batch files, pipe sides running apart, redirections opened before the command, which files are hidden from wildcards, `%~` modifiers, `ren` patterns, `exit /b` outside a batch file ending the processor, program lookup (current directory, then `PATH`, with `PATHEXT`), and what `start` without `/b` shows.
- **`cmd` `&&` and `||`** test the status of the command just run, also after one that leaves `ERRORLEVEL` alone.
- **`copy a+b`** joins byte for byte; the end-of-file mark of the text mode (`/a`) is not reproduced, and a missing source stops the copy.
- **`find`, `sort`, `reg`, `sc`, `schtasks`, `wmic`**: every text, status and listing order.
  An empty `find` string is taken to be in no line, so that `find /c /v ""` counts them all.
- **`awk`** follows GNU and BusyBox where the reference's `mawk` differs (`next` inside a function).
- **Text utilities.** POSIX defaults where a default is unavoidable: `head`/`tail` 10 lines and `cut`'s tab delimiter. BRE→ERE conversion is approximate.
- **ELF classification.** By `e_machine`, and `#!` interpreter detection.

## The corpus comparison

`tests/corpus/*.yaml` holds 792 command lines in 18 groups (system, hardware, user and network survey, processes, SSH keys, accounts, cron, download-and-run chains, hex droppers, BusyBox probes, history evasion, clean-up, text idioms, shell language, errors, encodings, files), written for this test from what public honeypot reports say is typed after a login. `tests/reference/capture.py` runs each line in the reference containers and records status, standard output and standard error; `tests/corpus.rs` runs it in the emulator with the captured dialect, files and facts, and compares all three. It needs neither Docker nor a network.

    cargo test --test corpus                              # fails on any unlisted difference
    CORPUS_SHOW=1 cargo test --test corpus -- --nocapture # print every difference
    CORPUS_ONLY=substring cargo test --test corpus        # only the lines holding it
    CORPUS_WRITE_DIFFERENCES=1 cargo test --test corpus   # rewrite the lists, keeping reasons

A line that differs is listed with its reason in `differences-<shell>.txt`; the test fails when an unlisted line differs and when a listed one no longer does. Lines marked in `tests/corpus-volatile.yaml` are compared loosely, for the reason given there.

Lines answered exactly (status, output and error), before and after the work that added the harness:

| Shell | Before | After |
|---|---|---|
| bash (Debian 13) | 407 of 792 (51.4 %) | 724 of 792 (91.4 %) |
| dash (Debian 13) | 403 of 792 (50.9 %) | 721 of 792 (91.0 %) |
| ash (BusyBox 1.37.0) | 443 of 792 (55.9 %) | 735 of 792 (92.8 %) |

"Before" is the engine as it was, with the captured dialects restricted to the built-ins it had; it was measured before two later corrections to the test's stand-in web server, which move those figures by a few lines at most. The corpus is what was written for it, and the engine was then worked on against it: the figures say nothing about lines it does not hold. It runs every line as `ssh host command` does; what a login shell and a script file put in front of errors is checked apart (`tests/captured.rs`).

**The further lines** of `tests/corpus-extra/` (393, written after a review of what the first corpus did not reach: child shells and script errors, devices, built-ins, common options, programs of `PATH`, small behaviours, and every program run wrongly) are compared by the same test, captured by `tests/reference/probe.py` in containers without network:

| Shell | Answered exactly |
|---|---|
| bash (Debian 13) | 371 of 393 |
| dash (Debian 13) | 374 of 393 |
| ash (BusyBox 1.37.0) | 333 of 393 |

The first 221 of them answered 101, 107 and 130 times exactly when they were first run; the rest were added later and have no "before". On BusyBox most of what differs is an applet that is not emulated there (`diff cmp tty stty sysctl fold shuf factor comm split expand hostid install more`).

`tests/captured.rs` also checks that the captured dialects name their sources, that they stay within bounds and never panic on arbitrary bytes or on operands chosen to make them loop, that no program on the captured `PATH` succeeds in silence, and what a login shell, a child shell and a script put in front of errors.

## Known gaps and follow-ups

- **Corpus lines that still differ** are in `tests/fixtures/captured-*/differences-*.txt`, each with its reason. Tools not emulated (the line is a miss): `perl file tar gzip scp ping apt watch`, `ssh-keygen` key generation, `ss -s`, `systemctl`, `service`, `hostnamectl`, `join numfmt split expand vmstat hostid b2sum lsblk chage` and BusyBox `top` among them; `bc`, `lsof` and `lspci` are not on the captured systems. Live or per-run values: process lists, memory, disk, uptime, CPU times, transfer speeds, inode numbers, interface counters. What comes from the capture being a container: `chattr` on an overlay, directory sizes and link counts, missing IPv6 tables, its own sockets and processes. Behaviour not reproduced: a few variables `set` and `env` of the reference have, the order of `env` after an assignment, the order of two writers of a pipe, `kill %1` without job control, one `for` syntax message, BusyBox `passwd`'s complaints.
- **The captured personas are for the comparison only.** Their `persona.json` describes the capture container (its addresses, sockets, processes); the BusyBox one records no socket, so `netstat` shows headings only.
- **Interactive shells** were captured only for the names in front of errors, the joining of multi-line history entries and the events of the extra corpus. Job notices, prompts and the login banner of the captured dialects are assumed.
- **Background jobs do not run beside the shell**: a job runs when it is started, so what it prints comes first and it has finished when the next command starts (`tail -f &` and endless loops are cut short and count as running).
- **`help`, `bind`, `fc` and `enable`** are built-ins of the captured shells that are not emulated: a miss.
- **A script whose interpreter is there but is not emulated** (`#!/usr/bin/perl`, say) prints nothing and ends with status 0, so `./x.pl && next` goes on.
- **History search** (`!text`, `!?text?`) reads the stored entries without charging the meter: only the typed line is paid for. It is bounded by the line and history limits alone; a 4 KiB line of searches over some 490 long entries was measured at about 2 s of CPU.
- **Unsupported constructs** of some utilities (`grep`, `awk`) may still end with status 0 and no output where no fallback answers.

- **Windows `cmd`, not done:** `dir /w /q /t /o` (order switches are accepted and ignored), `del /p`, `pause`, `net user /add` and other state changes (misses), alternate data streams, wildcards in the middle of a path, `if exist` on device names, Shift-Tab. `powershell` is not interpreted: only download idioms are recognised (`DownloadFile`, `DownloadString`, `DownloadData`, `OpenRead`, `Invoke-WebRequest`/`iwr`/`wget`/`curl`, `Invoke-RestMethod`/`irm`, `Start-BitsTransfer`, `-EncodedCommand`); a URL built at run time is not seen. `certutil -hashfile` knows SHA256 only. A `ShellFs` that does not implement `set_attributes` refuses `attrib`.
- **Shell language.** Interpreted when the dialect's `grammar` enables it (all flags off: misses). Not done: `coproc`, real concurrency of background jobs (a job runs when it is started, so its output comes first), `^Z` on a running job, namerefs, `declare -i`, `${x@Q}`, `{fd}>`, `set -C`, locale-dependent collation and ranges. `${#x}` counts characters, and one for each byte that is not UTF-8.
- **Known differences from real shells:** `cat < f >> f` doubles the file (GNU `cat` refuses); a descriptor opened for reading keeps what the file held then; inside `$(…)`, output sent to a saved copy of the standard output comes after the substitution; `shift` past the end, a bad `set -o` or `trap` option, `.` of a missing file and `return` at the top level end a POSIX shell only where the dialect says so (`shift.fatal`, `set.fatal`, `trap.fatal`, `source.fatal`, `return.exits_shell`); errors inside `eval` carry the line numbers of the evaluated text.
- **Utilities, not done:** `dd` `iflag`/`oflag` (so `skip_bytes` is not honoured) and other conversions; `od` formats of other sizes; `ulimit` hard and soft limits apart; other `openssl` subcommands.
- **Interruption** works while a command's delays elapse and while a command reads the terminal, only through the session's `TermIo` (`Interaction::flush`/`read_input`); other `Interaction` implementations keep the old buffered behaviour. Type-ahead typed during a delay is buffered (bounded by `max_pending_input`) and discarded on `^C`.
- **Missing options.** `ln` without `-s` makes hard links only through a `ShellFs` whose `supports_links()` is true (`MemFs` does: names share content and metadata, `nlink` follows `ln`, `rm` and rename-over, directories are refused; other implementations keep the miss until they implement `link`); `ls -l` and `stat` show link counts. `stat` (`-L`, `-c`, `--printf`, `-t` via option `stat.terse_format`, default layout from text `stat.default`, times through option `stat.time_format`) has no `%C`, `%m` or `%W` birth times. awk is a bounded interpreter (`shell::awk`: patterns and ranges, `BEGIN`/`END`, fields and `NF`/`NR`/`FNR`/`FS`/`OFS`/`ORS`/`RS`, scalars and arrays, `if`/`while`/`do`/`for`/`for-in`, `printf`, `length` `substr` `index` `split` `sub` `gsub` `match` `sprintf` `tolower` `toupper` and the math functions) under `max_awk_steps`, `max_awk_entries` and `max_awk_memory`; user functions, `getline` from the input, a file or a command, output redirection to files and pipes, `system`, `close` and `nextfile` work (commands run through the shell emulator); regexes are Rust syntax (`\<`, intervals on `{` edge cases differ), strings are bytes (C locale), `rand` is a fixed sequence. `cp` copies symbolic links inside trees as links and does not support `-L`/`-H`.
- **Standard input of `exec`.** Only `cat` writes while its input still arrives: a file it writes (`cat > x`) appears when the input ends, and `sh -c cat` or `cat | grep x` answer at the end. `ssh -tt host sh` reads typed lines without a prompt. A client that ends its input on a pseudo-terminal without leaving is treated as gone, where OpenSSH keeps the command waiting. `sudo`, `su` and other prompts read nothing without a pseudo-terminal. Network CLI and `cmd` engines read no input.
- **Uploads.** `curl -F` (multipart forms) carries no body; `-d @-`, `-T -` and `--post-file=-` read the command's standard input only when it is piped.
- **CLI.** Multi-word abbreviation tables (`sh ip int br` style shortcuts) depend on the tree being captured with those keywords. Per-mode history (`terminal.history.per_mode`) has no `show history` command.
- **The engine's `ShellFs` is synchronous.** The `rsh-vfs` adapter must load the actor's overlay before the session and persist it after (`ShellSession::into_fs`).
