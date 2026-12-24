"""What the crate adds to the Debian 13 capture: how often things happen, what administrators
type and which role runs what.

The line layouts, the message texts and the process lines are those of the capture (see
`catalogs/debian-13/PROVENANCE.md`). The rates, weights, user names of failed logins, shell
histories and role assignments are AUTHORED here: they are not measurements of a real network.

Templates are `rsh-world` templates: `{slot}` is replaced, `[a|b]` varies, and a literal
brace or bracket is written `\\{`, `\\}`, `\\[`, `\\]`.
"""

ROLE_DEFAULTS = {
    "file_server": ["debian-13"],
    "mail_server": ["debian-13"],
    "web_server": ["debian-13"],
    "cms": ["debian-13"],
    "database": ["debian-13"],
    "app_server": ["debian-13"],
    "backup": ["debian-13"],
    "monitoring": ["debian-13"],
    "jump_host": ["debian-13"],
}

ROLE_APPS = {
    "file_server": ["samba"],
    "mail_server": ["postfix"],
    "web_server": ["apache2", "nginx"],
    "cms": ["apache2"],
    "database": ["mariadb", "postgresql"],
    "app_server": ["redis", "slapd"],
    "backup": ["vsftpd"],
    "monitoring": ["nginx"],
}

SERVICES = {
    "debian-13": [{"name": "ssh", "transport": "tcp", "port": 22}],
    "postfix": [{"name": "smtp", "transport": "tcp", "port": 25}],
    "vsftpd": [{"name": "ftp", "transport": "tcp", "port": 21}],
    "samba": [
        {"name": "netbios-ssn", "transport": "tcp", "port": 139},
        {"name": "microsoft-ds", "transport": "tcp", "port": 445},
    ],
    "mariadb": [{"name": "mysql", "transport": "tcp", "port": 3306}],
    "postgresql": [{"name": "postgresql", "transport": "tcp", "port": 5432}],
    "redis": [{"name": "redis", "transport": "tcp", "port": 6379}],
    "apache2": [{"name": "http", "transport": "tcp", "port": 80}],
    "nginx": [{"name": "http", "transport": "tcp", "port": 80}],
    "slapd": [{"name": "ldap", "transport": "tcp", "port": 389}],
}


def proc(user, command, at_boot=True):
    return {"user": user, "command": command, "at_boot": at_boot}


# `ps` of the booted system, without the kernel-less container's absent units.
PROCESSES = {
    "debian-13": [
        proc("root", "/sbin/init"),
        proc("root", "/usr/lib/systemd/systemd-journald"),
        proc("root", "/usr/sbin/cron -f"),
        proc("messagebus", "/usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only"),
        proc("root", "/usr/sbin/rsyslogd -n -iNONE"),
        proc("root", "/usr/lib/systemd/systemd-logind"),
        proc("root", "sshd: /usr/sbin/sshd -D \\[listener\\] 0 of 10-100 startups"),
    ],
    "postfix": [
        proc("root", "/usr/lib/postfix/sbin/master -w"),
        proc("postfix", "pickup -l -t unix -u -c"),
        proc("postfix", "qmgr -l -t unix -u"),
    ],
    "vsftpd": [proc("root", "/usr/sbin/vsftpd /etc/vsftpd.conf")],
    "samba": [
        proc("root", "/usr/sbin/nmbd --foreground --no-process-group"),
        proc("root", "/usr/sbin/winbindd --foreground --no-process-group"),
        proc("root", "winbindd: domain child \\[{host.netbios}\\]"),
        proc("root", "winbindd: idmap child"),
        proc("root", "/usr/sbin/smbd --foreground --no-process-group"),
        proc("root", "smbd: notifyd ."),
        proc("root", "smbd: cleanupd "),
    ],
    "mariadb": [proc("mysql", "/usr/sbin/mariadbd")],
    "postgresql": [
        proc("postgres", "/usr/lib/postgresql/17/bin/postgres -D /var/lib/postgresql/17/main -c config_file=/etc/postgresql/17/main/postgresql.conf"),
        proc("postgres", "postgres: 17/main: checkpointer "),
        proc("postgres", "postgres: 17/main: background writer "),
        proc("postgres", "postgres: 17/main: walwriter "),
        proc("postgres", "postgres: 17/main: autovacuum launcher "),
        proc("postgres", "postgres: 17/main: logical replication launcher "),
    ],
    "redis": [proc("redis", "/usr/bin/redis-server 127.0.0.1:6379")],
    "apache2": [
        proc("root", "/usr/sbin/apache2 -k start"),
        proc("www-data", "/usr/sbin/apache2 -k start"),
        proc("www-data", "/usr/sbin/apache2 -k start"),
    ],
    "nginx": [
        proc("root", "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;"),
        proc("www-data", "nginx: worker process"),
        proc("www-data", "nginx: worker process"),
    ],
    "slapd": [proc("openldap", "/usr/sbin/slapd -d0 -h ldap:/// ldapi:/// -u openldap -g openldap")],
}


def shell(history, length=(0, 0), files=()):
    out = {"history_length": list(length), "history": history}
    if files:
        out["files"] = list(files)
    return out


# What administrators keep in their home directory besides the skeleton. Written for this
# crate; the key is a honeytoken slot.
ADMIN_FILES = [
    {"path": ".ssh/id_ed25519", "mode": "0600", "text": "{token.ssh_key}\n",
     "permille": 350, "people_only": True},
    {"path": ".ssh/config", "mode": "0600", "requires": ".ssh/id_ed25519",
     "text": "Host {target.hostname}\n    HostName {target.fqdn}\n    User {account}\n"
             "    IdentityFile ~/.ssh/id_ed25519\n"},
    {"path": ".vimrc", "mode": "0644", "text": "syntax on\nset number\n",
     "permille": 200, "people_only": True},
]


SHELLS = {
    "debian-13": shell(
        [
            "uptime",
            "df -h",
            "free -h",
            "ls -la /var/log",
            "ls -la /etc",
            "tail -n 50 /var/log/auth.log",
            "tail -f /var/log/syslog",
            "grep -i error /var/log/syslog",
            "apt update",
            "apt list --upgradable",
            "apt upgrade",
            "systemctl status ssh",
            "systemctl --failed",
            "journalctl -u ssh --since today",
            "cat /etc/debian_version",
            "uname -a",
            "ip a",
            "ss -tlnp",
            "ps aux",
            "du -sh /var/*",
            "cd /etc",
            "cat /etc/hosts",
            "nano /etc/ssh/sshd_config",
            "ping -c 3 {target.hostname}",
            "ssh {account}@{target.hostname}",
            "sudo -i",
            "sudo -l",
            "history",
            "exit",
            "curl -s -u {service_account}:{token.password} https://{target.fqdn}/",
        ],
        (10, 30),
        ADMIN_FILES,
    ),
    "postfix": shell(
        [
            "postqueue -p",
            "postconf -n",
            "postfix check",
            "tail -n 100 /var/log/mail.log",
            "systemctl reload postfix",
            "nano /etc/postfix/main.cf",
        ]
    ),
    "vsftpd": shell(
        [
            "tail -n 50 /var/log/vsftpd.log",
            "systemctl restart vsftpd",
            "cat /etc/vsftpd.conf",
        ]
    ),
    "samba": shell(
        [
            "smbstatus",
            "testparm -s",
            "systemctl status smbd",
            "ls -la /srv/samba",
            "nano /etc/samba/smb.conf",
            "pdbedit -L",
        ]
    ),
    "mariadb": shell(
        [
            "systemctl status mariadb",
            "mariadb -e 'show databases;'",
            "mariadb-dump --all-databases > /var/backups/mariadb.sql",
            "mariadb -h {target.hostname} -u {service_account} -p'{token.password}'",
        ]
    ),
    "postgresql": shell(
        [
            "systemctl status postgresql",
            "pg_lsclusters",
            "su - postgres",
            "tail -n 50 /var/log/postgresql/postgresql-17-main.log",
        ]
    ),
    "redis": shell(
        [
            "redis-cli ping",
            "redis-cli info memory",
            "systemctl status redis-server",
        ]
    ),
    "apache2": shell(
        [
            "apache2ctl -S",
            "apache2ctl configtest",
            "tail -f /var/log/apache2/error.log",
            "a2enmod rewrite",
            "systemctl reload apache2",
        ]
    ),
    "nginx": shell(
        [
            "nginx -t",
            "systemctl reload nginx",
            "tail -n 50 /var/log/nginx/access.log",
            "cat /etc/nginx/nginx.conf",
        ]
    ),
    "slapd": shell(
        [
            "systemctl status slapd",
            "slapcat -n 1",
            "ldapsearch -x -H ldap://localhost -b '' -s base",
        ]
    ),
}

# --- logs ------------------------------------------------------------------------------------

SYSLOG_TIME = "%Y-%m-%dT%H:%M:%S"


def rsyslog_layout(events):
    head = "{time}.{us}{tz} {host} "
    return {
        "time": SYSLOG_TIME,
        "line": head + "{msg}",
        "events": {name: head + text for name, text in events.items()},
        "rotated": "{path}.{n}",
    }


def stamp_fields(**extra):
    fields = {"us": "{us}", "tz": "{tz}"}
    fields.update(extra)
    return fields


def event(name, weight, fields, working_hours=False, account=None, follow=None):
    e = {"event": name, "weight": weight, "fields": stamp_fields(**fields)}
    if working_hours:
        e["working_hours"] = True
    if account:
        e["account"] = account
    if follow:
        e["follow"] = follow
    return e


def follow(name, low, high, **fields):
    f = {"event": name, "after_seconds": [low, high]}
    if fields:
        f["fields"] = fields
    return f


def boot(name, **fields):
    return {"event": name, "weight": 1, "fields": stamp_fields(**fields)}


def scheduled(minutes, name, fields, hours=(), then=None):
    s = {"minutes": list(minutes), "event": name, "fields": stamp_fields(**fields)}
    if hours:
        s["hours"] = list(hours)
    if then:
        s["follow"] = then
    return s


def stream(name, path, rate, layout, events=(), boots=(), schedule=(), includes=(),
           days=7, retention=4):
    d = {
        "name": name,
        "path": path,
        "rotation_days": days,
        "retention": retention,
        "rate_per_hour": rate,
        "events": list(events),
        "layout": layout,
    }
    if boots:
        d["boot"] = list(boots)
    if schedule:
        d["schedule"] = list(schedule)
    if includes:
        d["includes"] = list(includes)
    return d


AUTH = stream(
    "auth",
    "/var/log/auth.log",
    2,
    rsyslog_layout(
        {
            "sshd_accept": "sshd-session[{pid}]: Accepted password for {user} from {src} port {port} ssh2",
            "sshd_opened": "sshd-session[{pid}]: pam_unix(sshd:session): session opened for user {user}(uid={uid}) by {user}(uid=0)",
            "sshd_received": "sshd-session[{pid2}]: Received disconnect from {src} port {port}:11: disconnected by user",
            "sshd_disconnected": "sshd-session[{pid2}]: Disconnected from user {user} {src} port {port}",
            "sshd_closed": "sshd-session[{pid}]: pam_unix(sshd:session): session closed for user {user}",
            "sshd_invalid": "sshd-session[{pid}]: Invalid user {bad} from {src} port {port}",
            "sshd_unknown": "sshd-session[{pid}]: pam_unix(sshd:auth): check pass; user unknown",
            "sshd_authfail": "sshd-session[{pid}]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost={src} ",
            "sshd_failed": "sshd-session[{pid}]: Failed password for invalid user {bad} from {src} port {port} ssh2",
            "sshd_closed_invalid": "sshd-session[{pid}]: Connection closed by invalid user {bad} {src} port {port} [preauth]",
            "sudo_command": "sudo:    {user} : PWD=/home/{user} ; USER=root ; COMMAND={cmd}",
            "sudo_opened": "sudo: pam_unix(sudo:session): session opened for user root(uid=0) by (uid={uid})",
            "sudo_closed": "sudo: pam_unix(sudo:session): session closed for user root",
            "cron_opened": "CRON[{tpid}]: pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)",
            "cron_closed": "CRON[{tpid}]: pam_unix(cron:session): session closed for user root",
            "sshd_listening": "sshd[{pid}]: Server listening on 0.0.0.0 port 22.",
            "seat": "systemd-logind[{pid}]: New seat seat0.",
        }
    ),
    events=[
        event(
            "sshd_accept",
            55,
            {"user": "{user}", "src": "{src_ip}", "port": "{port}", "pid": "{pid}",
             "pid2": "{pid2}", "uid": "{uid}"},
            working_hours=True,
            account="login",
            follow=[
                follow("sshd_opened", 0, 1),
                follow("sshd_received", 90, 5400),
                follow("sshd_disconnected", 0, 0),
                follow("sshd_closed", 0, 0),
            ],
        ),
        event(
            "sudo_command",
            30,
            {"user": "{user}", "uid": "{uid}",
             "cmd": "[/usr/bin/id|/usr/bin/apt update|/usr/bin/systemctl status ssh|/usr/bin/journalctl -xe|/usr/bin/tail -n 100 /var/log/syslog]"},
            working_hours=True,
            account="login",
            follow=[follow("sudo_opened", 0, 1), follow("sudo_closed", 0, 4)],
        ),
        event(
            "sshd_invalid",
            8,
            {"bad": "[admin|oracle|test|backup|user]", "src": "{src_ip}", "port": "{port}",
             "pid": "{pid}"},
            follow=[
                follow("sshd_unknown", 1, 4),
                follow("sshd_authfail", 0, 0),
                follow("sshd_failed", 1, 3),
                follow("sshd_closed_invalid", 0, 2),
            ],
        ),
    ],
    boots=[
        boot("sshd_listening", pid="{pid}"),
        boot("seat", pid="{pid2}"),
    ],
    schedule=[
        scheduled([17], "cron_opened", {"tpid": "{tpid}"}, then=[follow("cron_closed", 0, 1)]),
        scheduled([25], "cron_opened", {"tpid": "{tpid}"}, hours=[6], then=[follow("cron_closed", 0, 1)]),
    ],
)

CRON = stream(
    "cron",
    "/var/log/cron.log",
    0,
    rsyslog_layout(
        {
            "cron_cmd": "CRON[{tpid2}]: (root) CMD ({cmd})",
            "cron_pidfile": "cron[{pid}]: (CRON) INFO (pidfile fd = 3)",
            "cron_startup": "cron[{pid2}]: (CRON) STARTUP (fork ok)",
            "cron_reboot": "cron[{pid2}]: (CRON) INFO (Running @reboot jobs)",
        }
    ),
    boots=[
        boot("cron_pidfile", pid="{pid}"),
        boot("cron_startup", pid2="{pid2}"),
        boot("cron_reboot", pid2="{pid2}"),
    ],
    schedule=[
        scheduled([17], "cron_cmd", {"tpid2": "{tpid2}", "cmd": "cd / && run-parts --report /etc/cron.hourly"}),
        scheduled(
            [25],
            "cron_cmd",
            {"tpid2": "{tpid2}",
             "cmd": "test -x /usr/sbin/anacron || \\{ cd / && run-parts --report /etc/cron.daily; \\}"},
            hours=[6],
        ),
    ],
)

SYSLOG = stream(
    "syslog",
    "/var/log/syslog",
    0,
    rsyslog_layout(
        {
            "systemd_ssh": "systemd[1]: Started ssh.service - OpenBSD Secure Shell server.",
            "systemd_cron": "systemd[1]: Started cron.service - Regular background program processing daemon.",
            "systemd_logind": "systemd[1]: Started systemd-logind.service - User Login Management.",
            "systemd_multiuser": "systemd[1]: Reached target multi-user.target - Multi-User System.",
            "systemd_finished": "systemd[1]: Startup finished in {boot_seconds}s.",
        }
    ),
    boots=[
        boot("systemd_cron"),
        boot("systemd_ssh"),
        boot("systemd_logind"),
        boot("systemd_multiuser"),
        boot("systemd_finished", boot_seconds="[3|4|5|6].[031|153|417|753|902]"),
    ],
    includes=["cron", "mail", "mariadb", "slapd"],
)

MAIL = stream(
    "mail",
    "/var/log/mail.log",
    3,
    rsyslog_layout(
        {
            "pickup": "postfix/pickup[{pid}]: {queue_id}: uid=0 from=<root>",
            "cleanup": "postfix/cleanup[{pid2}]: {queue_id}: message-id=<{stamp}.{queue_id}@{fqdn}>",
            "qmgr_active": "postfix/qmgr[{pid3}]: {queue_id}: from=<root@{fqdn}>, size={size}, nrcpt=1 (queue active)",
            "local_sent": "postfix/local[{pid}]: {queue_id}: to=<root@{fqdn}>, relay=local, delay=0, delays=0/0/0/0, dsn=2.0.0, status=sent (delivered to mailbox)",
            "removed": "postfix/qmgr[{pid3}]: {queue_id}: removed",
            "connect": "postfix/smtpd[{pid}]: connect from localhost[127.0.0.1]",
            "disconnect": "postfix/smtpd[{pid}]: disconnect from localhost[127.0.0.1] ehlo=1 mail=1 rcpt=1 data=1 quit=1 commands=5",
            "daemon_started": "postfix/master[{pid}]: daemon started -- version {version}, configuration /etc/postfix",
        }
    ),
    events=[
        event(
            "pickup",
            60,
            {"pid": "{pid}", "pid2": "{pid2}", "pid3": "{pid3}", "queue_id": "{queue_id}",
             "stamp": "{stamp}", "fqdn": "{host.fqdn}", "size": "{size}"},
            follow=[
                follow("cleanup", 0, 1),
                follow("qmgr_active", 0, 0),
                follow("local_sent", 0, 1),
                follow("removed", 0, 0),
            ],
        ),
        event("connect", 25, {"pid": "{pid}"}, working_hours=True,
              follow=[follow("disconnect", 1, 3)]),
    ],
    boots=[boot("daemon_started", pid="{pid}", version="{version}")],
)

COMBINED_TIME = "%d/%b/%Y:%H:%M:%S %z"


def access_stream(name, path, rate, days, retention):
    return stream(
        name,
        path,
        rate,
        {
            "time": COMBINED_TIME,
            "line": '{ip} - - [{time}] "GET {path} HTTP/1.1" {status} {size} "-" "{agent}"',
            "rotated": "{path}.{n}",
        },
        events=[
            {"event": "request", "weight": 70, "working_hours": True, "fields": {
                "ip": "{src_ip}", "path": "[/|/index.html|/favicon.ico]", "status": "200",
                "size": "{size}",
                "agent": "[Mozilla/5.0 (X11; Linux x86_64)|curl/8.14.1]"}},
            {"event": "not_found", "weight": 15, "fields": {
                "ip": "{src_ip}", "path": "[/wp-login.php|/login|/.env|/missing.php]",
                "status": "404", "size": "[146|472]",
                "agent": "[Mozilla/5.0 (X11; Linux x86_64)|curl/8.14.1]"}},
        ],
        days=days,
        retention=retention,
    )


APACHE_ERROR = stream(
    "apache-error",
    "/var/log/apache2/error.log",
    0,
    {
        "time": "%a %b %d %H:%M:%S",
        "line": "[{time}.{us} {year}] [mpm_event:notice] [pid {pid}:tid {pid}] AH00489: Apache/{version} (Debian) configured -- resuming normal operations",
        "events": {
            "command_line": "[{time}.{us} {year}] [core:notice] [pid {pid}:tid {pid}] AH00094: Command line: '/usr/sbin/apache2'",
        },
        "rotated": "{path}.{n}",
    },
    boots=[
        {"event": "started", "weight": 1, "fields": {"us": "{us}", "year": "{year}", "pid": "{tpid}", "version": "{version}"}},
        {"event": "command_line", "weight": 1, "fields": {"us": "{us}", "year": "{year}", "pid": "{tpid}"}},
    ],
    days=1,
    retention=14,
)

VSFTPD = stream(
    "vsftpd",
    "/var/log/vsftpd.log",
    1,
    {
        "time": "%a %b %e %H:%M:%S %Y",
        "line": '{time} [pid {pid}] CONNECT: Client "{ip}"',
        "events": {
            "login": '{time} [pid {pid}] [{user}] OK LOGIN: Client "{ip}"',
            "anonymous": '{time} [pid {pid}] [anonymous] FAIL LOGIN: Client "{ip}"',
        },
        "rotated": "{path}.{n}",
    },
    events=[
        {"event": "connect", "weight": 60, "working_hours": True, "account": "login",
         "fields": {"ip": "{src_ip}", "pid": "{pid}", "user": "{user}"},
         "follow": [follow("login", 0, 1, pid="{pid2}")]},
        {"event": "connect", "weight": 5, "fields": {"ip": "{src_ip}", "pid": "{pid}"},
         "follow": [follow("anonymous", 1, 3, pid="{pid2}")]},
    ],
)

POSTGRES = stream(
    "postgresql",
    "/var/log/postgresql/postgresql-17-main.log",
    0,
    {
        "time": "%H:%M",
        "line": "{utc} UTC [{pid}] LOG:  {msg}",
        "events": {
            "failed": '{utc} UTC [{pid}] postgres@postgres FATAL:  password authentication failed for user "postgres"',
        },
        "rotated": "{path}.{n}",
    },
    events=[],
    boots=[
        {"event": "starting", "weight": 1, "fields": {"utc": "{utc}", "pid": "{tpid}", "msg": "starting PostgreSQL {version} (Debian {build}) on x86_64-pc-linux-gnu, compiled by gcc (Debian 14.2.0-19) 14.2.0, 64-bit"}},
        {"event": "listening", "weight": 1, "fields": {"utc": "{utc}", "pid": "{tpid}", "msg": 'listening on IPv4 address "127.0.0.1", port 5432'}},
        {"event": "socket", "weight": 1, "fields": {"utc": "{utc}", "pid": "{tpid}", "msg": 'listening on Unix socket "/var/run/postgresql/.s.PGSQL.5432"'}},
        {"event": "ready", "weight": 1, "fields": {"utc": "{utc}", "pid": "{tpid}", "msg": "database system is ready to accept connections"}},
    ],
)

REDIS = stream(
    "redis",
    "/var/log/redis/redis-server.log",
    1,
    {
        "time": "%d %b %Y %H:%M:%S",
        "line": "{pid}:M {time}.{ms} * {msg}",
        "events": {
            "starting": "{pid}:C {time}.{ms} * oO0OoO0OoO0Oo Redis is starting oO0OoO0OoO0Oo",
            "version": "{pid}:C {time}.{ms} * Redis version={version}, bits=64, commit=00000000, modified=0, pid={pid}, just started",
            "saved": "{pid2}:C {time}.{ms} * DB saved on disk",
        },
        "rotated": "{path}.{n}",
    },
    events=[
        {"event": "bgsave", "weight": 1, "fields": {
            "pid": "{tpid}", "ms": "{ms}", "pid2": "{pid2}",
            "msg": "Background saving started by pid {pid2}"},
         "follow": [follow("saved", 0, 2, ms="{ms}")]},
    ],
    boots=[
        {"event": "starting", "weight": 1, "fields": {"pid": "{tpid}", "ms": "{ms}"}},
        {"event": "version", "weight": 1, "fields": {"pid": "{tpid}", "ms": "{ms}", "version": "{version}"}},
        {"event": "loaded", "weight": 1, "fields": {"pid": "{tpid}", "ms": "{ms}", "msg": "Configuration loaded"}},
        {"event": "ready", "weight": 1, "fields": {"pid": "{tpid}", "ms": "{ms}", "msg": "Ready to accept connections tcp"}},
    ],
)

def samba_stream(daemon, source):
    """A start record of smbd or nmbd: a header with the time, then what it says."""
    s = stream(
        f"samba-{daemon}",
        f"/var/log/samba/log.{daemon}",
        0,
        {
            "time": "%Y/%m/%d %H:%M:%S",
            "line": "  {msg}",
            "events": {
                "header": "[{time}.{us},  0] " + source,
                "started": f"  {daemon} version " + "{version}-Debian-{noepoch} started.",
                "copyright": "  Copyright Andrew Tridgell and the Samba Team 1992-2025",
            },
            "rotated": "{path}.{n}",
        },
        boots=[
            {"event": "header", "weight": 1, "fields": {"us": "{us}"}},
            {"event": "started", "weight": 1,
             "fields": {"us": "{us}", "version": "{version}", "noepoch": "{noepoch}"}},
            {"event": "copyright", "weight": 1, "fields": {"us": "{us}"}},
        ],
        retention=7,
    )
    return s


def syslog_stream(name, program, messages, extra=None, clock=None):
    """Start lines a daemon sends to the system log: they have no file of their own, the
    `syslog` stream includes them."""
    events = {f"{name}_{i}": f"{program}[{{pid}}]: {text}" for i, text in enumerate(messages)}
    fields = {"pid": "{boot_pid}", **(extra or {})}
    s = stream(name, "", 0, rsyslog_layout(events),
               boots=[boot(event, **fields) for event in events])
    if clock:
        s["clock"] = clock
    return s


MARIADB = syslog_stream(
    "mariadb",
    "mariadbd",
    [
        "{clock} 0 [Note] InnoDB: Compressed tables use zlib 1.3.1",
        "{clock} 0 [Note] InnoDB: Number of transaction pools: 1",
        "{clock} 0 [Note] InnoDB: Using Linux native AIO",
        "{clock} 0 [Note] InnoDB: innodb_buffer_pool_size_max=8388608m, innodb_buffer_pool_size=128m",
        "{clock} 0 [Note] InnoDB: Completed initialization of buffer pool",
        "{clock} 0 [Note] InnoDB: Buffered log writes (block size=512 bytes)",
        "{clock} 0 [Note] InnoDB: Opened 3 undo tablespaces",
        "{clock} 0 [Note] InnoDB: 128 rollback segments in 3 undo tablespaces are active.",
        "{clock} 0 [Note] InnoDB: Setting file './ibtmp1' size to 12.000MiB. Physically writing the file full; Please wait ...",
        "{clock} 0 [Note] InnoDB: File './ibtmp1' size is now 12.000MiB.",
        "{clock} 0 [Note] Plugin 'FEEDBACK' is disabled.",
        "{clock} 0 [Note] Plugin 'wsrep-provider' is disabled.",
        "{clock} 0 [Note] InnoDB: Loading buffer pool(s) from /var/lib/mysql/ib_buffer_pool",
        "{clock} 0 [Note] Server socket created on IP: '127.0.0.1', port: '3306'.",
        "{clock} 0 [Note] mariadbd: Event Scheduler: Loaded 0 events",
        "{clock} 0 [Note] /usr/sbin/mariadbd: ready for connections.",
        "Version: '{version}-MariaDB-{revision} from Debian'  socket: '/run/mysqld/mysqld.sock'  port: 3306  -- Please help get to 10k stars at https://github.com/MariaDB/Server",
    ],
    extra={"clock": "{clock}", "version": "{version}", "revision": "{revision}"},
    clock="%Y-%m-%d %k:%M:%S",
)

SLAPD = syslog_stream("slapd", "slapd", ["slapd starting"])

LOGS = {
    "debian-13": [AUTH, CRON, SYSLOG],
    "samba": [
        samba_stream("smbd", "source3/smbd/server.c:1971(main)"),
        samba_stream("nmbd", "source3/nmbd/nmbd.c:901(main)"),
    ],
    "mariadb": [MARIADB],
    "slapd": [SLAPD],
    "postfix": [MAIL],
    "apache2": [access_stream("apache-access", "/var/log/apache2/access.log", 3, 1, 14), APACHE_ERROR],
    "nginx": [access_stream("nginx-access", "/var/log/nginx/access.log", 3, 1, 14)],
    "vsftpd": [VSFTPD],
    "postgresql": [POSTGRES],
    "redis": [REDIS],
}
