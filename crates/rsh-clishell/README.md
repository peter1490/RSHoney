# rsh-clishell

This crate answers when an attacker reaches a command line on a decoy: an SSH or telnet login, or commands sent to a webshell. It has two engines behind one terminal front end:

- **Network-OS CLI emulator** (`cli`): closed appliances such as routers, firewalls and VPN concentrators.
- **Unix-like shell emulator** (`shell`): generic hosts and embedded Linux, over a virtual filesystem.

The engines are *mechanisms*. Everything an attacker can see is dialect data (YAML) or persona facts (JSON):

- command trees, prompts, error texts and caret formats;
- help and pager layout, echo sequences;
- command output, exit statuses, timings.

Product dialects are compiled from lab captures elsewhere. This crate ships only small illustrative fixtures, all marked UNVERIFIED.

Nothing an attacker types is ever executed on the host:

- The shell works on a `ShellFs`, an in-memory tree.
- Downloads go through a `FetchHook`, so the caller's policy decides.
- "Running" a dropped file is an event answered by an `ExecHook` or the dialect.

## Modules

| Module | Contents |
|---|---|
| `term` | Line discipline: `TerminalSpec` (keymap, echo texts, history, EOF rules, pager); `LineEditor` (byte-at-a-time state machine: echo, erase, kill, cursor keys, history, completion, inline help, secret input); `Pager` (`--More--`). |
| `cli` | `CliDialect` (YAML) → `CompiledCli`, and `CliEngine` with its `CliPersona` (facts, configuration model). Also JSON path helpers. |
| `shell` | `syntax` (tokenizer/parser), `ShellDialect` → `CompiledShell`, `ShellEngine` and `ShellPersona`, `fs` (`ShellFs` trait, `VPath`, `MemFs`, `FsSpec`), and `builtins`. Helpers: `text` (head, tail, wc, grep, sort, uniq, cut, tr, awk-print), `printf`, `ls`, `net` (URL and wget/curl/tftp arguments). |
| `session` | `ShellSession`: binds a terminal to an engine over async byte streams (PTY or line mode), plus `exec` for single commands. |
| `hooks` | `MissHook`, `FetchHook`, `ExecHook`, `HoneytokenHook` with default implementations, and `Hooks` (which also carries the `rsh_base::AuthPolicy` and the observer). |
| `event` | Typed, serde events (`ShellEvent`, `EventRecord`) and `ShellObserver`. |
| `template` | minijinja environment (fuel-bounded) with the `ljust`, `rjust`, `octal`, `hexstr` and `strftime` filters and the `secret()` callable. |
| `limits` | `Limits`: every memory, time and size bound, serde-configurable. |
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

s.run(reader, writer).await -> SessionSummary      // interactive (PTY) or line mode
s.serve(io: impl rsh_base::Io).await -> SessionSummary
s.exec(b"uname -a").await -> ExecResult            // SSH exec / webshell: stdout, stderr, status, timed chunks
s.summary(); s.into_fs() -> Option<Box<dyn ShellFs>> // persist the actor's filesystem

// Hooks (all async except honeytokens)
trait MissHook  { fn on_miss(&self, &MissContext) -> BoxFuture<MissResponse> }   // UseDefault | Text { text, exit_status, synthetic }
trait FetchHook { fn fetch(&self, &FetchRequest) -> BoxFuture<FetchOutcome> }   // Fetched | HttpError | ResolveFailed | ConnectionRefused | TimedOut | Unsupported
trait ExecHook  { fn on_exec(&self, &ExecRequest) -> BoxFuture<ExecOutcome> }   // Default | Interpret | Output { … }
trait HoneytokenHook { fn secret(&self, &SecretRequest) -> Option<String> }
trait ShellObserver { fn on_event(&self, &EventRecord) }
trait ShellFs: Send + Sync { stat, lstat, canonicalize, read, read_dir, write, mkdir, remove,
                             remove_dir, rename, set_mode, set_owner, set_mtime, symlink }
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
    - `sh.c_requires_arg`, `busybox.usage|applet_not_found`, `nohup.notice`.
- **`statuses`**: exit codes, with the same keys.
- **`options`**:
  - `type.builtins` (names reported as shell built-ins);
  - `base64.wrap`, `uniq.count_format` (a printf format);
  - `wget.existing` (`overwrite|suffix|error`);
  - `busybox.applets`, `nohup.file`, `head.default_lines`, `history.base`;
  - `<cmd>.delay_ms` and `<cmd>.jitter_ms`.

**Other settings**

- `ls`: `long_template` (context `entries[]` with `mode`, `nlink`, `owner`, `group`, `size`, `size_h`, `major`, `minor`, `date`, `name`, `display`, `target`, `kind`, `mtime`, `inode`, `blocks`; plus `widths`, `total`, `total_h`, `is_dir`, `flags`), `date_recent`, `date_old`, `recent_secs`, `sort: bytewise|folded`, `column_gap`, `dir_header`, `blank_between`.
- `echo`: `escapes_by_default`, `options`, `hex_escapes`.
- `exec`: `script: interpret|outcome`, `shells` (`#!` interpreters the emulator interprets).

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
- **Downloads and execution**: `DownloadAttempt {tool, argv, url, outcome, status, bytes, sha256, saved_as}`, `ExecutionAttempt {path, argv, sha256, kind, detail, outcome}`.
- **Fidelity**: `Miss {reason, answered}`, `Degraded`, `HoneytokenServed`, `Anomaly`.

Every answer carries a `ResponseSource`:

- `exact`: dialect data;
- `real`: given by a hook as real;
- `synthetic`: generated by a hook;
- `degraded`: the default answer to a miss.

## Limits and hostile input

`Limits` bounds:

- line length, pending input and history;
- output per response;
- tokens and commands per line, nesting of `$(…)` and scripts, and commands per script;
- template fuel;
- file and fetch sizes, glob matches and configuration size;
- commands per session, delay length, path depth and name length;
- idle timeout, and variable count and size.

There are no panics on input. `unwrap`/`expect` appear only in tests. Paths are resolved lexically against the virtual root: `..` at `/` stays at `/`, and symbolic links resolve inside the tree with a hop limit.

The property tests feed arbitrary and adversarial bytes to:

- the editor, the pager and the parser;
- the text helpers;
- complete CLI and shell sessions, with and without a PTY.

They assert no panic, bounded output, and termination within a time bound.

## Verified against a real system vs not

**Nothing in this crate is verified against a reference system.**

The fixtures are written from general knowledge, are UNVERIFIED, and must not be deployed:

- `tests/fixtures/illustrative-netos.yaml` (+ `-persona.json`);
- `illustrative-busybox.yaml`;
- `illustrative-fs.yaml`.

Mechanisms whose real-world behaviour is assumed rather than captured:

- **Line discipline.** Erase sequences mid-line, the redraw after help and completion, history replacement by erase-then-retype, and ECMA-48 escape-sequence completion. Each product's actual echo bytes must come from captures, and the keymap/texts make them data.
- **Pager.** Rows counted with wrapping at the terminal width; one row reserved for the prompt.
- **Abbreviation and the caret column.** Two rules are provided (`token_start`, `divergence`). Which one a product uses must be captured.
- **`ls` layout.** Column-major multi-column layout; `human_size` rounding; the "recent" date window.
- **Shell expansion order and field splitting.** Simplified (no `IFS`, no `${…}` operators).
- **Text utilities.** POSIX defaults where a default is unavoidable: `head`/`tail` 10 lines and `cut`'s tab delimiter. BRE→ERE conversion is approximate.
- **ELF classification.** By `e_machine`, and `#!` interpreter detection.

## Known gaps and follow-ups

- **Windows `cmd` flavour** (`cmd` module, `ShellSession::cmd`, `EngineKind::Cmd`, fixture `tests/fixtures/illustrative-cmd.yaml`, UNVERIFIED): `%VAR%` (with `:~s,n` and `:a=b`) and delayed `!VAR!`, `^` and quotes, `&` `&&` `||`, pipes, `<` `>` `>>` `2>` `2>&1` `nul`, groups, one-line `if` and `for` (`/d` `/r` `/l` `/f` over files, strings and `'command'`), `cmd /c` child shells (environment and directories restored), drive letters mapped onto virtual directories with case-insensitive lookup; built-ins `dir` (`/b` `/s`), `type`, `cd` (`/d`), `echo`, `set` (`/a` `/p`), `whoami`, `hostname`, `ipconfig`, `systeminfo`, `tasklist`, `net user`, `ver`, `copy`, `del` (`/q`), `mkdir`, `more`, `findstr`, `where`, `cls`, `exit`, `rem`, `setlocal`/`endlocal` (no-ops outside batch files). Identity and inventory commands render `<command>.<args-key>` texts and miss on arguments without one. Not done: `goto`, labels, batch files, `call`, `pushd`/`popd`, `ren`/`move`/`rmdir`/`attrib`/`xcopy`, `copy a+b`, `dir /w /q /t`, `findstr /s`, `del /s` and `/p`, alternate data streams, hidden and system attributes, tab completion, `%~` modifiers other than `%~v`, downloads (`certutil`, `bitsadmin`, `powershell`: misses), execution of dropped `.exe`/`.bat` files (a miss, no `ExecutionAttempt` event). No tests exercise it yet.
- **Shell language.** Interpreted when the dialect's `grammar` enables it (all flags off keeps the old behaviour: misses): here-documents and here-strings, `$((…))` and `((…))`, `if`/`while`/`until`/`for`/C-style `for`/`case` (with `;&`/`;;&` under `case_fallthrough`), functions (`name()` and `function`), `{ …; }` groups and `( … )` subshells, the `${…}` operator family, brace expansion, `$'…'`, `IFS` splitting, `set -e/-u/-x/-f/-o pipefail`, and background jobs with `[n] pid` / `Done` reports at the end of an interactive line (`jobs`, `wait`, `$!`). Fuel: every simple command, compound command and loop iteration spends the line's command budget; nesting is bounded by `max_syntax_depth` (parse) and `max_call_depth` (run time), functions by `max_functions`, jobs by `max_jobs`, brace expansion by `max_brace_expansion`. Still misses (not started this round): arrays, `[[ … ]]`, `select`, process substitution, `coproc`, `trap`, real concurrency of background jobs (their output appears at once, their delays only push back their `Done` time), job control (`fg`, `bg`, `^Z` on a running job).
- **Interruption** works while a command's delays elapse and while a command reads the terminal, only through the session's `TermIo` (`Interaction::flush`/`read_input`); other `Interaction` implementations keep the old buffered behaviour. Type-ahead typed during a delay is buffered (bounded by `max_pending_input`) and discarded on `^C`.
- **Missing options.** `ln` without `-s` makes hard links only through a `ShellFs` whose `supports_links()` is true (`MemFs` does: names share content and metadata, `nlink` follows `ln`, `rm` and rename-over, directories are refused; other implementations keep the miss until they implement `link`); `ls -l` and `stat` show link counts. `stat` (`-L`, `-c`, `--printf`, `-t` via option `stat.terse_format`, default layout from text `stat.default`, times through option `stat.time_format`) has no `%C`, `%m`, `%W` birth times or file-system mode (`-f`). awk is a bounded interpreter (`shell::awk`: patterns and ranges, `BEGIN`/`END`, fields and `NF`/`NR`/`FNR`/`FS`/`OFS`/`ORS`/`RS`, scalars and arrays, `if`/`while`/`do`/`for`/`for-in`, `printf`, `length` `substr` `index` `split` `sub` `gsub` `match` `sprintf` `tolower` `toupper` and the math functions) under `max_awk_steps`, `max_awk_entries` and `max_awk_memory`; still misses: user functions, `getline`, output redirection and pipes, `system`, `close`; regexes are Rust syntax (`\<`, intervals on `{` edge cases differ), strings are bytes (C locale), `rand` is a fixed sequence. `cp` copies symbolic links inside trees as links and does not support `-L`/`-H`.
- **Uploads.** `curl -F` (multipart forms) carries no body; `-d @-`, `-T -` and `--post-file=-` read the command's standard input only when it is piped.
- **CLI.** Multi-word abbreviation tables (`sh ip int br` style shortcuts) depend on the tree being captured with those keywords. Per-mode history (`terminal.history.per_mode`) has no `show history` command.
- **The engine's `ShellFs` is synchronous.** The `rsh-vfs` adapter must load the actor's overlay before the session and persist it after (`ShellSession::into_fs`).
