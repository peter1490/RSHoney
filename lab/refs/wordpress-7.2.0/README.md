# Lab reference `wordpress-7.2.0` — WordPress 7.2.0

Real software for the Golden Lab (docs/03-fidelity-engine.md §4). Runs only on an internal Docker network with no egress; published on 127.0.0.1 through the socat gateway (see lab/README.md).

## What runs

- Product: **WordPress 7.2.0** (current major branch), core archive pinned by sha256 in `../_shared/wordpress/artifacts.lock` (fetched by `prepare.sh` into `lab/out/cache/wordpress/`).
- Stack (one container per instance): Debian 13, Apache `2.4.71-1~deb13u1` with mod_php `8.4.28-1~deb13u1`, MariaDB `1:11.8.9+ds-0+deb13u1` on 127.0.0.1; image `rshlab/wordpress-lamp:deb13-apache2.4.71-php8.4.28-mariadb11.8.9`, built locally from `debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` with packages from the Debian snapshot archive `20261123T000000Z` (see `../_shared/wordpress/Dockerfile`).
- Theme Astra 4.14.4 (active); plugins Contact Form 7 6.2.6, Yoast SEO 29.1, Classic Editor 1.7.0 (active), Akismet and Hello Dolly (bundled, inactive); WP-CLI 3.0.1 for seeding.
- Seeded deterministically at first start by `../_shared/wordpress/seed.sh` from `../_shared/wordpress/personas/<persona>.sh`: users with fixed registration dates, 4 categories, 8 posts dated 2019-2026 (2020-2026 for kestrel), 2 pages (about, contact with a CF7 form), 2 comments, permalinks `/%year%/%monthnum%/%postname%/`, salts derived from the persona name. Takes 30-90 s.
- `Server` header observed: `Apache/2.4.71 (Debian)`; generator `WordPress 7.2`.

## Instances and ports

| variant | persona | service | address | hostname | host name used by probes | published on 127.0.0.1 |
|---|---|---|---|---|---|---|
| a | northwind | wp-a | 10.231.5.10 | nwt-wp01 | www.northwind-trading.example | http 18080, https 18081 |
| b | kestrel | wp-b | 10.231.5.11 | kes-blog-02 | www.kestrel.test | http 18090, https 18091 |

Each instance is described in `<variant>/target.yaml` (format: lab/corpus/FORMAT.md §3): services, persona facts, and under `product.deployment` the compose service, network and internal endpoints.

```sh
lab/up.sh wordpress-7.2.0        # build if needed, start, wait until healthy
lab/down.sh wordpress-7.2.0      # remove containers, networks and volumes
```

## Credentials (lab only, fictional persona)

- Persona a: admin `nwt_admin` / `Northwind-WP-2026!`; jsmith (editor) `Northwind2026!`, mlopez (author) `Welcome123`, dpatel (author) `P@ssw0rd-IT`, ewright (contributor) `Summer2024`, newsletter (subscriber) `newsletter-2022`.
- Persona b: admin `kestrel-admin` / `Kestrel#Lab-2026`; amartin (editor) `Kestrel2020!`, tnguyen (author) `azerty123`, jdubois (author) `Lyon69003!`, lpetit (contributor) `Soleil2025`, sbernard (subscriber) `bernard-2023`.
- MariaDB: database `wordpress`, user `wordpress` / `wp-lab-db-2026` (local socket/127.0.0.1 only).

## Probe sets

`lab/corpus/`: wordpress (https by default, plain-http.yaml over http).

## Verified against this reference

Checked on 2026-12-14/15 on Docker Desktop (arm64), through the gateway unless stated.

- Generator `WordPress 7.2`, Yoast 29.1 markers, REST users list (jsmith, mlopez, dpatel for a), `?author=2` 301 to `/author/jsmith/`, feeds with fixed lastBuildDate, Yoast sitemap index, contact page with the CF7 form, failed login error, XML-RPC `system.listMethods` (80 methods) and `wp.getUsersBlogs` fault 403 "Incorrect username or password."
- Plain http on port 80 serves the site (no redirect to https); no egress (PHP `file_get_contents` of an outside URL fails).
- Corpus smoke run (variant a): wordpress 242/242 probes answered; every status matches stock behaviour (e.g. admin-ajax 400 `0`, setup-config 409, load-scripts.php 410, direct wp-settings.php 500).
- WPScan 4.2.1 (variant a): WordPress 7.2, Astra 4.14.4, contact-form-7 6.2.6, wordpress-seo 29.1, classic-editor 1.7.0, akismet; users nwt_admin, jsmith, mlopez, dpatel, ewright, newsletter; interesting findings: headers, robots.txt, xmlrpc, readme, upload directory listing, wp-cron.
- WhatWeb (variant b): `Apache[2.4.71]`, `WordPress[7.2]`, title of the persona. nuclei default profile (variant b, 2,893 templates): 42 results (wordpress-detect 7.2, plugin/theme detection, user enumeration, xmlrpc, directory listing, TLS facts); no honeypot-detection template matched.

## Assumed, deviations and known gaps

- The image is shared with the other WordPress reference; only the core archive differs (`WP_CORE_ARCHIVE`).
- Debian's apache2 configuration is used as packaged (`Options Indexes` on /var/www, hence listings of /wp-content/uploads/ and /wp-includes/), plus `wordpress.conf` (vhosts on 80 and 443 with `AllowOverride All`).
- Each lab client is seen by the server as the gateway address `10.231.N.2`, not as itself; a client RST reaches the server as an ordinary close. TCP/IP-level fingerprints observed through 127.0.0.1 are those of Docker Desktop's port publishing, not of the server.
- Server logs go to the container output (`docker compose logs`, or `lab/up.sh` prints them on failure).
