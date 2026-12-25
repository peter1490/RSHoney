# Provenance of `catalog.yaml`

Everything in the catalogue is derived by `../../capture/reduce.py` from captures taken for
this crate. The scripts are in `../../capture/debian-13/`.

## Captures

| Capture | Script | What it ran |
|---|---|---|
| system, packages, files, logs | `capture.sh` | image `debian:trixie-20261123@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2`, packages from snapshot.debian.org `20261123T000000Z`, on 2026-12-24T04:30:55Z (UTC), x86_64 |
| version history | `history.py` | the trixie and trixie-security package indexes of snapshot.debian.org at 9 dates, one after each point release |
| cron lines | `cron.sh` | image `debian:trixie-20261123@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2`, on 2026-12-24T04:53:58Z (UTC); cron 3.0pl1-197, libpam-runtime 1.7.0-5, rsyslog 8.2504.0-1+deb13u2 |
| directories made at first run | `started.sh` | image `debian:trixie-20261123@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2`, packages from snapshot.debian.org `20261123T000000Z`, on 2026-12-24T11:19:15Z (UTC) |

The `Recommends` fields and the control fields of the kernel package of this catalogue were
read from the same snapshot later the same day (`apt-cache show` for the captured versions,
`dpkg-deb -f` on the package); `capture.sh` now records both itself.

`capture.sh` installed the applications one after another in one container booted with systemd
and ran real client conversations against them (ssh, sudo, su, smtp, ftp, smb, mysql,
postgresql, redis, http, ldap); the logs those produced are the evidence for the line layouts.

## Where each part comes from

| Part | Source |
|---|---|
| packages, sizes, versions, maintainers | `dpkg-query` after each installation step |
| packages an application brings | what installing it on the base system pulls in: `Depends`, `Pre-Depends` and `Recommends` |
| file lists per package (`dpkg -L`) | `dpkg-query -L` after each step, restricted to the files the catalogue carries |
| files, modes, owners, sizes, times, links | `find` after each step (times are those of the files) |
| mail queues, nginx's temporary directories, samba's core directories | `find` before and after `started.sh` starts the daemons |
| owners and modes of `log.smbd` and `log.nmbd` | `find` after `started.sh` starts the daemons |
| samba, mariadb and slapd start lines | the files and journal of `capture.sh`; lines that describe the capture machine (CPU, io_uring, open file limit, no IPv6) and values that are one build's or one database's (source revision, server uid, log sequence numbers) are left out |
| contents of `/etc` | the files of the captured system, packages' conffiles keep their own licence notes |
| users, groups, shadow line shapes | `/etc/passwd`, `group`, `shadow` (hashes replaced) |
| `/boot`, kernel modules (top levels) | the files of the package `linux-image-6.12.118+deb13-amd64` 6.12.118-1 (a container has no kernel; the initrd it would build is absent) |
| history (versions by date) | the snapshot indexes, one after each point release; a version is dated with the point release of the first index that holds it, so security uploads between two point releases show from the later one. The kernel's versions are those of `linux-image-amd64` (read again on 2026-12-24 with `history.py`); the files of an older kernel are those of the captured one under its name, so their sizes are not its own |
| banners | the first line each service sent |
| log line layouts and events | `logs/var-log/*` of `capture.sh` and the output of `cron.sh`. Adapted by the crate: the mail logs are written from the messages of each host (SMTP deliveries as from localhost); the `sudo` lines are those of a session with a terminal (`TTY=`, the user name padded to 8, checked on 2026-12-24 in the same image with sudo 1.9.16p2); the slapd line has the time format of syslog |
| owner and mode of the redis log | the file of the booted system (`logs/var-log.ls`) |
| access log sizes | Apache's captured answer for `/` and each server's for a missing page; nginx's for `/` is the size of its `index.nginx-debian.html` |
| processes | `ps` in the booted system; the exim daemon, which postfix had replaced there, is the command of `EXIMSERVICE` in the captured `/etc/default/exim4` |

## Left out or changed

- Private keys, SSH host keys, certificates, the CA bundle, SSH moduli, LDAP schemas,
  `mime.types` and Apache's `magic` have their entry and size but no contents.
- `/etc/redis/redis.conf` and `exim4.conf.template` are carried without their comment lines.
- `/proc`, `/sys`, `/dev` and the contents of `/run`, `/tmp`, `/home` are not captured.
- What a container adds to the image (`/.dockerenv`, `policy-rc.d`, the docker apt and dpkg
  settings) is left out, as is `/etc/fstab`, which the image leaves unconfigured.
- `/var/lib/apt/lists` is left out: it names the snapshot the packages came from. For the
  same reason the comment lines of `debian.sources` that name it are removed.
- The name of the capture host is written `@HOST@`.

## Not carried

- `systemd-logind` session lines: a container numbers sessions `c1`, `c2`, an installed
  system does not.
- `pam_winbind` lines, which the capture shows because samba was installed with the others.
- `wtmp`, `btmp`, `lastlog` and the systemd journal.
- What a running daemon writes besides directories: pid files, sockets, the copies postfix
  keeps in its chroot (`/var/spool/postfix/etc`, `lib`, `usr`).

## Checked against the real programs

`verify.sh` lays the files of a generated host of each application over the same image with
that application's package and runs `pwck`, `grpck`, `dpkg`, `sshd -t`, `ifup --no-act` and
the daemon's own configuration check. The README of the crate records the last run.

## Authored, not captured

- The administrators' home files (an SSH private key, which is a honeytoken slot, its client
  configuration and a `.vimrc`).
- The traffic mix (how often each log event happens), the shell histories and which role gets
  which application are written by the crate (`capture/debian_profile.py`).
- Uids of application accounts are those of installing all applications one after another; a
  host with only some of them keeps those numbers.

## Size

| Layer | Packages | Files | With contents |
|---|---|---|---|
| base | 294 | 4080 | 238 |
| postfix | 4 | 221 | 15 |
| vsftpd | 2 | 63 | 5 |
| samba | 70 | 556 | 17 |
| mariadb | 47 | 584 | 27 |
| postgresql | 24 | 726 | 22 |
| redis | 4 | 73 | 4 |
| apache2 | 10 | 456 | 158 |
| nginx | 2 | 85 | 17 |
| slapd | 6 | 148 | 12 |
