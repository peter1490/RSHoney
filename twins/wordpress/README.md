# WordPress twin

The live WordPress of docs/04 §3.3 for the Docker driver: WordPress 7.2 on Apache 2.4.71 with
mod_php 8.4.28 and MariaDB 11.8 from Debian 13, the versions of the lab reference
[`lab/refs/wordpress-7.2.0`](../../lab/refs/wordpress-7.2.0/README.md). The site an intruder
finds is given at start; which plugins with a known flaw it runs is a switch of the kind spec.

```sh
twins/wordpress/build.sh rsh-twin-wordpress:7.2                        # image, ~1.2 GB
crates/rsh-twin/gateway/build.sh rsh-twin-gateway:latest               # egress helper
```

`build.sh` takes the tag and then `docker build` arguments (behind a proxy,
`--build-arg http_proxy=... --build-arg https_proxy=...`). It downloads or reuses the pinned
releases, checks each SHA-256, and builds from a context under `target/`. The image holds
software and an empty, freshly initialised database: no persona, password, key, `wp-config.php`
or salt.

| File | Contents |
|---|---|
| `Dockerfile`, `build.sh` | the pinned image; the package layer is that of the lab reference |
| `plugins.lock` | the vuln pack plugins (SHA-256); core, theme and the other plugins are pinned in `lab/refs/_shared/wordpress/artifacts.lock` |
| `kind.yaml` | the twin kind: limits, tmpfs mounts, capabilities, persona, vuln switch |
| `image/start-web`, `run-web` | PID 1: cleans the environment, seeds the site, runs MariaDB and Apache, ends when either ends |
| `image/prepare.php`, `seed.php` | check the persona; write `wp-config.php`, the database user and Apache sites; seed through WordPress's functions |
| `image/unpack.php` | build time: unpacks a release and gives its files the time of the archive's newest entry, the release's |
| `image/healthz.php`, `site-health` | the health endpoint and the image's `HEALTHCHECK` |

## Use

`kind.yaml` is a list with one kind, the form of `twins.pool.kinds` in a farm configuration and
of `PoolConfig::kinds`. The pool needs `timeouts.ready_ms` of 180000 or more (a first start
takes some 10 to 60 seconds, longer on a loaded host). The driver needs
`helper_image: rsh-twin-gateway:latest` and a `gateway` for the fake internet. The farm relays
the attacker's HTTP to the `http` service (port 80) and ends TLS itself; the twin also answers
on 443 with a certificate made at start, unused by the farm.

```yaml
twins:
  driver:
    kind: docker
    config: { instance: farm1, gateway: { upstream: ..., dns_upstream: ... }, owner_dir: /run/rsh-twin }
  pool:
    max_total_twins: 4
    timeouts: { ready_ms: 180000 }
    kinds: # the content of kind.yaml
```

## Persona (`SITE`, JSON)

Everything an intruder sees of the site. Unknown keys are ignored; a missing or malformed value
ends the twin at start with a message that names the field and never its value. At most 32 KiB
(the driver's bound on a variable). Text reaches the site as written, quotes and backslashes
included.

Under the driver that message is lost (a twin has no log): the creation fails with `the twin
ended before it was ready`. To see the field, check the persona by hand:

```sh
docker run --name persona-check --network none -e SITE="$(cat site.json)" -e SITE_VULNS="" \
  rsh-twin-wordpress:7.2      # a refused persona ends with `site: ...`; else it serves: docker stop it
```

| Key | Meaning |
|---|---|
| `url` (required) | `http(s)://host[:port]`, the site's address; `front_tls` (default: the scheme is https) says TLS ends in front, so port 80 answers as https |
| `title` (required), `tagline`, `timezone`, `date_format`, `time_format`, `week_starts` | general settings |
| `table_prefix` (`wp_`) | database prefix |
| `installed` (date), `update_delay_days` (3) | when the site was installed, and how long after a release it installs it (see below) |
| `admin` | `login`, `password` (no leading or trailing white space: WordPress trims what is typed), `email`, `name` |
| `users` | `login`, `password`, `email`, `role`, `name`, `registered` |
| `categories`, `posts`, `pages`, `comments` | content; a post names its `author`, `category` and `slug`; `@CF7@` in content is the Contact Form 7 form |
| `uploads` | `path` under `wp-content/uploads` (no scripts) with `text` or `base64`, `date`, `title` |
| `plugins` | any of `classic-editor`, `contact-form-7`, `wordpress-seo` |
| `account_page` | slug and title of the login page of the Essential Addons pack |
| `tls` | `certificate`, `key` (PEM); else a self-signed certificate is made at start |

Dates are `YYYY-MM-DD HH:MM:SS` of the site's time zone and must exist.

**File times.** A web server shows when a file was put there (`Last-Modified`, `ETag`, the
listing of uploads). The files of each plugin and of the theme are dated `update_delay_days`
after their release appeared (the newest entry of the pinned archive), and not before
`installed`, each at its own hour within half a day: the same in every twin of a site. Uploads,
the sizes made from them and their directories carry the upload's date. WordPress core keeps the
times of its release tarball.

**Passwords are bait.** They are meant to be guessed and used, so they open nothing else and must
not be a password of anyone or anything real. They are in the kind spec and visible in the
host's process list and `docker inspect` while a twin is created; inside the twin they exist only
as hashes (the description is deleted before Apache starts and PID 1's environment is clean).

## Vuln packs (`SITE_VULNS`)

Space-separated advisory identifiers. Each installs and activates the real plugin in an affected
version from the official repository, and sets what a site using it would have. Nothing is
emulated. With a pack off, its plugin is not in the document root at all.

| `SITE_VULNS` | Plugin (version) | Affected per the advisory | What the pack also sets |
|---|---|---|---|
| `CVE-2020-25213` | File Manager 6.0 | before 6.9 | nothing: the repository's 6.0 archive ships its elFinder connector |
| `CVE-2023-32243` | Essential Addons for Elementor Lite 5.7.1, with Elementor 3.13.4 | 5.4.0 to 5.7.1 | a public page (`account_page`) with the plugin's login form, which carries the only token the request needs |
| `CVE-2024-10924` | Really Simple Security 9.1.1 | 9.0.0 to 9.1.1.1 | two-factor login on (the flawed route exists only then) |
| `CVE-2024-28000` | LiteSpeed Cache 6.3.0.1 | 1.9 to 6.3.0.1 | the role-simulation hash, made by the plugin's own generator, as a site whose crawler has run holds it |

Advisories: [CVE-2020-25213](https://nvd.nist.gov/vuln/detail/CVE-2020-25213),
[CVE-2023-32243](https://nvd.nist.gov/vuln/detail/CVE-2023-32243),
[CVE-2024-10924](https://nvd.nist.gov/vuln/detail/CVE-2024-10924),
[CVE-2024-28000](https://nvd.nist.gov/vuln/detail/CVE-2024-28000).
The affected ranges are those of the public advisories as carried by the Nuclei templates of the
lab's pinned set.

WP Automatic (CVE-2024-27956), also listed in docs/04, is not built: it is a premium plugin that
the official repository does not offer.

## Inside the twin

- Read-only root; `/var/www/html`, `/var/lib/mysql`, `/var/log`, `/run`, `/tmp`, `/var/tmp`,
  the PHP sessions, Apache's `sites-enabled` and `/etc/ssl/private` are tmpfs. Programs run from
  the document root, `/tmp` and `/var/tmp`, as on a server. The document root is copied from the
  image at start, so an intruder's changes to core, themes and plugins, and their uploads and
  users, are real and end with the twin.
- MariaDB listens on loopback only, with a database password made at start. WordPress's cron and
  automatic updates are off (their traffic would look like an intruder's in the fake internet);
  update checks are marked done for half a day.
- Health: `/healthz` on `127.0.0.1:81` (PHP, database, configuration), asked by the image's
  `HEALTHCHECK`. The driver waits for it before the twin is ready and ignores it afterwards, so
  an intruder who breaks the application keeps their session. The pool separately ends a twin
  whose processes, filter or published port fail.
- Limits of `kind.yaml`: 2 processors, 1 GiB of memory (the tmpfs mounts are charged to it; an
  idle twin with every pack on uses about 600 MiB), 256 processes, 900 MiB of tmpfs, 20 Mbit/s
  if the driver shapes.

## Verified and not

Run on Docker 29.10.1, Linux x86_64 (cgroup v1), against the image built by `build.sh` and
`kind.yaml` as shipped:

- `crates/rsh-twin/tests/docker_wordpress.rs`: the site of the persona is served; the honey
  passwords log in and others do not; an upload is served; quotes and backslashes in the title,
  tagline, date and time formats, a name and a password come out as written; release files are
  dated `update_delay_days` after their release, the same in the next twin, and uploads at their
  date; a media item's GUID is its address; a refused persona fails the creation when the twin
  ends; a session's new user, upload,
  changed plugin, new plugin, deactivated plugin and file in `/tmp` are gone in the next twin;
  traffic to any address or name ends in a stand-in fake internet; processors, memory, processes,
  read-only root and a full tmpfs behave as the kind says; a broken application does not end the
  twin, a dead egress agent or web server does at once; each pack's check is positive with the
  pack on and negative with it off (all four on, or none; not each alone); the image holds no
  `wp-config.php`, private key, persona word or database.
- Same file, against what the lab reference's README records for the same versions (not against
  the reference running): the `Server` header, generator, REST user list, `?author=2` redirect,
  XML-RPC with 80 methods, `admin-ajax.php` 400 `0`, `setup-config.php` 409, a direct
  `wp-settings.php` 500 and the listing of the uploads directory.
- `rsh-farm --check` loads and validates `kind.yaml` as `twins.pool.kinds`, and refuses it with
  a tmpfs beyond the disk limit.

Not verified: sessions relayed by a running `rsh-farm` with rsh-fakenet; the pages against the
reference byte for byte or with its probe corpus; a browser's use of the admin interface; the
image on arm64; bandwidth shaping (needs a kernel with `act_police`); any flaw beyond its check
(none writes or runs code in the twin).

## Known gaps

- Every visitor reaches the twin from the forwarder's address: WordPress records it, not the
  attacker's, in comments, sessions and Apache logs.
- Salts are new in every twin, so a session cookie does not survive the replacement of a twin.
- `/dev/shm` is mounted `noexec` (Docker's default), where an ordinary server runs programs
  from it too.
- File times: WordPress core keeps its tarball's (as a site unpacked from it, not one updated in
  place); directories that plugins make under `uploads`, and `.htaccess`, carry the twin's start;
  a release younger than `update_delay_days` is dated at the start of the twin.
- Memory: the whole document root (about 260 MiB with every pack) and database are in tmpfs, so a
  twin holds about 600 MiB idle. A smaller footprint needs a copy-on-write root for the twin.
- A persona beyond 32 KiB (large uploads) needs another way in than the environment.
- Outdated core is not switchable: the lab's `wordpress-7.1.5` has no image of its own here.
- Apache logs `AH01916` (HTTP on the HTTPS port) for the port-80 site behind `front_tls`, and
  `AH00558` once at start.
