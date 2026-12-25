# Provenance: a browser using a WordPress site

* `requests.jsonl`: requests of headless Chrome for Testing 159.0.8154.112 using a container
  of the lab reference image `rshlab/wordpress-lamp:deb13-apache2.4.71-php8.4.28-mariadb11.8.9`
  (WordPress 7.2, persona `northwind`), recorded byte for byte by `capture/tls_record.py`
  between browser and server on 2026-12-24 (UTC): `WORK=<scratch> capture/wordpress.sh`, which
  drives `capture/browse_wp.py`. The session: pages, search and feed as a visitor, a forgotten
  password, a wrong and a right log-in, the administration pages with a saved post, a new
  post and an uploaded picture, and the log-out; 1 593 requests. Kept here: one request per
  method and path (of the static files outside the uploads directory, every eighth) and every
  request the reader of 2026-12-24 labelled, 135. Passwords, cookies and nonces are those of
  the seeded lab persona and of a container that no longer exists.
* `templates/`: 11 files of [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)
  v10.5.4, unchanged, under the MIT licence in `templates/LICENSE.md`
  (Copyright (c) 2025 ProjectDiscovery, Inc.): checks of fixed releases of WordPress and its
  plugins that the reader of 2026-12-24 named administration pages, the log-out and ordinary
  uploads after.
