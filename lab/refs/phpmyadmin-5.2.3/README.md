# Lab reference `phpmyadmin-5.2.3` — phpMyAdmin 5.2.3 with MariaDB 11.8.10

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal Docker network with no egress; published on 127.0.0.1 through the socat gateway (see lab/README.md).

## What runs

Versions read from the running containers on 2026-12-24 (x86_64); the images are pinned by digest in `compose.yaml`.

- **phpMyAdmin 5.2.3** (the newest 5.2.x of the official image), image `phpmyadmin:5.2.3-apache@sha256:71ef851deb993e6afa458affe78990e7326cd5fdd5fae2d283121a0d5d26fc65`: Debian 13.8 (trixie), Apache `2.4.72 (Debian)` with mod_php **8.3.38**, OpenSSL 3.5.10. Loaded modules include `deflate`, `ssl`, `status`, `autoindex`, `remoteip`, `reqtimeout` (prefork).
- **MariaDB 11.8.10** (`11.8.10-MariaDB-ubu2404`), image `mariadb:11.8.10-noble@sha256:2b25eed044d8a905fc485627cd479a424b44561ae5f5a39b63cc3e89edbb20d8`.
- phpMyAdmin is configured by the image's own `config.inc.php` (cookie authentication; `PMA_HOST` names the database server). Each instance has its own database server.
- Seeded at first database start by `initdb/<persona>/10-seed.sql`: persona databases with a few rows and database users with fixed passwords. No default demo content; phpMyAdmin itself stores nothing (no configuration storage database).
- The image ships without the `/setup` installer (there is no `/var/www/html/setup`), so `/setup/` answers Apache's 404: the installer is finished and closed.
- The image serves plain HTTP only. `conf/tls.conf` and `a2enmod ssl` in the entrypoint add the HTTPS virtual host (lab certificate from `prepare.sh`), with Debian's own `ssl.conf`; `ServerName` is the persona's `PMA_SERVER_NAME`, which is what Apache writes in error page footers and redirects.

## Instances and ports

| variant | persona | service | address | hostname | host name used by probes | published on 127.0.0.1 | database server |
|---|---|---|---|---|---|---|---|
| a | northwind | web-a | 10.231.31.10 | nwt-pma01 | db.northwind-trading.example | http 18310, https 18311 | db-a 10.231.31.20 (`db01.northwind-trading.example`) |
| b | kestrel | web-b | 10.231.31.11 | kes-dbadmin-1 | portal.kestrel.test | http 18312, https 18313 | db-b 10.231.31.21 (`db02.kestrel.test`) |

Network 10.231.31.0/24 (internal, `gateway_mode_ipv4: isolated`); port 18314 of the range is unused. The gateway is `refs/_shared/gateway` (socat). Every service has `cap_drop: [NET_RAW]` and `ulimits: core: 1/1`.

```sh
lab/up.sh phpmyadmin-5.2.3 --no-build     # pull by digest, certificates, start, wait until healthy
lab/down.sh phpmyadmin-5.2.3              # remove containers, networks and volumes
```

Each instance is described in `<variant>/target.yaml` (format: lab/corpus/FORMAT.md §3).

## Credentials (lab only, fictional personas)

- Persona a: MariaDB `root` / `Lab-Root-2026!`; `jsmith` / `Northwind2026!`, `mlopez` / `Welcome123`, `dpatel` / `P@ssw0rd-IT`, `erp_app` / `erp-app-2026`, `backup` / `backup-2022`. Databases `northwind_erp`, `northwind_web`.
- Persona b: MariaDB `root` / `Kestrel-Root-2025#`; `amartin` / `Kestrel2020!`, `tnguyen` / `azerty123`, `jdubois` / `Lyon69003!`, `etl_job` / `etl-2025`. Database `kestrel_metrics`.

The login form accepts all of these; no probe set logs in successfully.

## Probe sets

`lab/corpus/phpmyadmin` and `lab/corpus/phpmyadmin-holdout`, written by `lab/tools/corpus/sets_phpmyadmin.py`.

## Observed against this reference

Through the gateway on 2026-12-24 (instance a).

- `GET /` answers 200 with `Server: Apache/2.4.72 (Debian)`, `X-Powered-By: PHP/8.3.38`, a session cookie `phpMyAdmin` (sent three times, the third value new and equal to the form's `set_session`), `pma_lang`, `Content-Security-Policy` and the other headers phpMyAdmin sets; the body is one chunk and is compressed when `Accept-Encoding` asks. The token differs on every answer.
- Over TLS the cookies are `__Secure-phpMyAdmin_https` and `__Secure-pma_lang_https`.
- A wrong password answers 200 with `mysqli::real_connect(): (HY000/1045): Access denied for user 'USER'@'10.231.31.10' (using password: YES)` (the address is the web container's, as MariaDB sees it) and a `pmaAuth-1=deleted` cookie; without a password, `(using password: NO)`. A POST without the token, with another token, without the cookie or with an empty user answers the login page without an error.
- The user name is written back escaped: `'` as `&#039;`, and `"`, `<`, `>`, `&` twice (`&amp;quot;`, `&amp;lt;`, `&amp;gt;`, `&amp;amp;`).
- A right password answers 302 (seen with `jsmith`; no probe set sends one).
- `/README`, `/ChangeLog`, `/package.json`, `/composer.json`, `/composer.lock`, `/vendor/composer/installed.json`, `/templates/login/form.twig` and `/sql/create_tables.sql` are served; `/doc/html/` is the documentation; `/libraries/config.default.php` and `/show_config_errors.php` print PHP errors with paths; `/libraries/`, `/js/`, `/themes/`, `/vendor/`, `/templates/`, `/sql/`, `/doc/`, `/tmp/` answer 403; `/setup/` answers 404.

## Assumed, deviations and known gaps

- The HTTPS virtual host is added by the lab (see above): the official image is HTTP only, so how a real deployment terminates TLS (in the container, or in a proxy in front of it) is an assumption, and the TLS persona describes Debian's Apache with its default `ssl.conf`.
- Database errors are those of MariaDB 11.8.10; a MySQL server behind phpMyAdmin words them differently.
- Each lab client is seen by the server as the gateway address `10.231.31.2`, not as itself; TCP/IP-level fingerprints observed through 127.0.0.1 are those of the port publishing.
- Server logs go to the container output (`docker compose logs`).
