# Variability analysis — http-core v1

**PASS** — every varying byte is classified.

## Summary

- captures: httpd-2.4.72-A-immediate-20261217T112848Z-16bb (A immediate, 1760 runs)
- responses: 181, constant segments: 4167, fields: 1552, explained issues: 0
- client-derived: 1
- persona-derived: 1246
- random: 26
- time-derived: 279

## Fields

| Field | Class | Length | Varies with | Example |
|---|---|---|---|---|
| `get-root/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:48 GMT` |
| `get-root/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-root/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-root/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-root/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-root/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-root/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-root/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-root/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-root/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-root/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-root/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-root/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-root/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-root/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-root-minimal/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:48 GMT` |
| `get-root-minimal/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-root-minimal/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-root-minimal/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-root-minimal/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-root-minimal/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-root-minimal/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-root-minimal/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-root-minimal/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-root-minimal/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-root-minimal/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-root-minimal/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-root-minimal/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-root-minimal/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-root-minimal/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-root-curl/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:50 GMT` |
| `get-root-curl/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-root-curl/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-root-curl/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-root-curl/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-root-curl/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-root-curl/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-root-curl/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-root-curl/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-root-curl/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-root-curl/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-root-curl/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-root-curl/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-root-curl/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-root-curl/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-root/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `head-root/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-root/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-index-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-index-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-index-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-index-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-index-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-index-html/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-index-html/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-index-html/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-index-html/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-index-html/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-index-html/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-index-html/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-index-html/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-about/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-about/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-about/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-about/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-about/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-about/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-about/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-about/1/m0/b16/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-about/1/m0/b16/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-about/1/m0/b16/2` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-about/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-about/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-about/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-about/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-contact/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-contact/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-contact/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-contact/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-contact/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-contact/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-contact/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-contact/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-contact/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-contact/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-contact/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-robots/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-robots/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-robots/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-robots/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-favicon/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-favicon/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-favicon/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-sitemap/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-sitemap/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-sitemap/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-sitemap/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-sitemap/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-sitemap/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-sitemap/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-security-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-security-txt/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-css/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-js/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-js/1/m0/b0/0` | persona fact domain (Identity), unconfirmed | 25–25 |  | `northwind-trading.example` |
| `get-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-txt/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-dir-no-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-dir-no-slash/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-dir-no-slash/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-dir-no-slash/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-dir-no-slash-query/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-dir-no-slash-query/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-dir-no-slash-query/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-dir-no-slash-query/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-dir-index/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-dir-index/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-dir-index/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-dir-index/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-dir-index/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-dir-index/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-dir-index/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-dir-index/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-dir-index/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-dir-index/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-page-in-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-page-in-dir/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-page-in-dir/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-page-in-dir/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-page-in-dir/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-page-in-dir/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-page-in-dir/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-page-in-dir/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-page-in-dir/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-page-in-dir/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-page-in-dir/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-autoindex/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-autoindex/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-autoindex-sub/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-autoindex-sub/1/m0/b10/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-autoindex-no-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-autoindex-no-slash/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-autoindex-no-slash/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-autoindex-no-slash/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-404-fixed/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-404-fixed/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-404-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-404-dir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-404/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-404-no-ext/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-404-no-ext/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-root-query/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `get-root-query/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-root-query/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-root-query/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-root-query/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-root-query/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-root-query/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-root-query/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-root-query/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-root-query/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-root-query/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-root-query/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-root-query/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-root-query/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-root-query/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `inm-star/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `inm-star/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `inm-star/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `inm-wrong/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `inm-wrong/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `inm-wrong/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `inm-wrong/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `inm-weak/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `inm-weak/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `inm-weak/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `inm-weak/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `inm-list/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `inm-list/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `inm-list/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `inm-list/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `inm-unquoted/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `inm-unquoted/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `inm-unquoted/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `inm-unquoted/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ims-future/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `ims-future/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ims-future/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ims-future/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ims-past/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `ims-past/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ims-past/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ims-past/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ims-epoch/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `ims-epoch/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ims-epoch/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ims-epoch/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ims-rfc850/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `ims-rfc850/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ims-rfc850/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ims-rfc850/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ims-asctime/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `ims-asctime/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ims-asctime/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ims-asctime/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ims-invalid/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `ims-invalid/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ims-invalid/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ims-invalid/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ims-persona-a/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `ims-persona-a/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ims-persona-a/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ims-persona-b/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `ims-persona-b/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ims-persona-b/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ims-persona-b/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ims-on-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `ims-on-dir/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ius-past/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `ius-past/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ius-past/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ius-future/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `ius-future/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ius-future/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ius-future/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `im-star/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `im-star/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `im-star/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `im-star/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `im-wrong/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `im-wrong/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `im-wrong/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `im-on-404/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `im-on-404/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `range-first/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `range-first/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `range-first/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `range-suffix/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `range-suffix/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `range-suffix/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `range-open/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `range-open/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `range-open/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `range-open/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `range-multi/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `range-multi/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `range-multi/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `range-many/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `range-many/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `range-many/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `range-unsatisfiable/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `range-unsatisfiable/1/m0/b9/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `range-invalid/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `range-invalid/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `range-invalid/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `range-invalid/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `range-reversed/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `range-reversed/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `range-reversed/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `range-reversed/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `range-unit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `range-unit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `range-unit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `range-unit/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `range-head/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `range-head/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `range-head/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `range-on-dir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `range-on-404/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `range-on-404/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `if-range-wrong/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `if-range-wrong/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `if-range-wrong/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `if-range-wrong/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `if-range-date/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `if-range-date/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `if-range-date/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `if-range-date/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `keepalive-two/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:51 GMT` |
| `keepalive-two/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `keepalive-two/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `keepalive-two/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `keepalive-two/3/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:53 GMT` |
| `keepalive-two/3/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `keepalive-two/3/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `keepalive-default-11/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:53 GMT` |
| `keepalive-default-11/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `keepalive-default-11/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `keepalive-default-11/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `keepalive-default-11/3/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `keepalive-default-11/3/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `keepalive-default-11/3/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `keepalive-default-11/3/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `keepalive-default-11/3/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `keepalive-default-11/3/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `keepalive-default-11/3/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `keepalive-default-11/3/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `keepalive-default-11/3/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `keepalive-default-11/3/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `keepalive-default-11/3/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `keepalive-default-11/3/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `keepalive-default-11/3/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `keepalive-default-11/3/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `keepalive-default-11/3/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `pipeline-two/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-two/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-two/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-two/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-two/1/m1/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-two/1/m1/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-two/1/m1/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-three/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-three/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-three/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-three/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-three/1/m1/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-three/1/m1/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-three/1/m2/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-three/1/m2/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-three/1/m2/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-three/1/m2/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `pipeline-three/1/m2/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `pipeline-three/1/m2/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `pipeline-three/1/m2/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `pipeline-three/1/m2/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `pipeline-three/1/m2/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `pipeline-three/1/m2/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `pipeline-three/1/m2/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `pipeline-three/1/m2/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `pipeline-three/1/m2/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `pipeline-three/1/m2/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `pipeline-three/1/m2/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `pipeline-head-get/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-head-get/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-head-get/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-head-get/1/m1/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-head-get/1/m1/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-head-get/1/m1/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-head-get/1/m1/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m1/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m1/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m1/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m1/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m2/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m2/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m2/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m2/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m3/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m3/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m3/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m3/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m4/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m4/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m4/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m4/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m5/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m5/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m5/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m5/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m6/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m6/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m6/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m6/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m7/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m7/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m7/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m7/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m8/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m8/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m8/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m8/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m9/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m9/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m9/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m9/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m10/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m10/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m10/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m10/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m11/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m11/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m11/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m11/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m12/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m12/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m12/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m12/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m13/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m13/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m13/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m13/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m14/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m14/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m14/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m14/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m15/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m15/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m15/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m15/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m16/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m16/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m16/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m16/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m17/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m17/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m17/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m17/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m18/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m18/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m18/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m18/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m19/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m19/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m19/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m19/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m20/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m20/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m20/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m20/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m21/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m21/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m21/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m21/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m22/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m22/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m22/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m22/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m23/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m23/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m23/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m23/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m24/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m24/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m24/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m24/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m25/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m25/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m25/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m25/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m26/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m26/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m26/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m26/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m27/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m27/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m27/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m27/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m28/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m28/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m28/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m28/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m29/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m29/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m29/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m29/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m30/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m30/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m30/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m30/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m31/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m31/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m31/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m31/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m32/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m32/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m32/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m32/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m33/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m33/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m33/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m33/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m34/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m34/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m34/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m34/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m35/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m35/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m35/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m35/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m36/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m36/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m36/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m36/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m37/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m37/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m37/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m37/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m38/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m38/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m38/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m38/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m39/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m39/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m39/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m39/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m40/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m40/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m40/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m40/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m41/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m41/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m41/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m41/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m42/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m42/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m42/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m42/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m43/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m43/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m43/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m43/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m44/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m44/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m44/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m44/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m45/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m45/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m45/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m45/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m46/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m46/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m46/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m46/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m47/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m47/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m47/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m47/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m48/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m48/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m48/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m48/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m49/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m49/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m49/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m49/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m50/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m50/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m50/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m50/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m51/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m51/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m51/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m51/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m52/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m52/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m52/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m52/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m53/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m53/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m53/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m53/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m54/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m54/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m54/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m54/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m55/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m55/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m55/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m55/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m56/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m56/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m56/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m56/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m57/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m57/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m57/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m57/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m58/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m58/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m58/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m58/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m59/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m59/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m59/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m59/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m60/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m60/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m60/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m60/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m61/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m61/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m61/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m61/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m62/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m62/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m62/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m62/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m63/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m63/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m63/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m63/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m64/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m64/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m64/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m64/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m65/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m65/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m65/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m65/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m66/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m66/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m66/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m66/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m67/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m67/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m67/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m67/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m68/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m68/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m68/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m68/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m69/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m69/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m69/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m69/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m70/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m70/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m70/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m70/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m71/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m71/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m71/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m71/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m72/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m72/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m72/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m72/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m73/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m73/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m73/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m73/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m74/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m74/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m74/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m74/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m75/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m75/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m75/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m75/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m76/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m76/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m76/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m76/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m77/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m77/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m77/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m77/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m78/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m78/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m78/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m78/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m79/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m79/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m79/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m79/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m80/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m80/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m80/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m80/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m81/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m81/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m81/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m81/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m82/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m82/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m82/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m82/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m83/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m83/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m83/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m83/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m84/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m84/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m84/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m84/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m85/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m85/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m85/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m85/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m86/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m86/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m86/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m86/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m87/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m87/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m87/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m87/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m88/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m88/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m88/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m88/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m89/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m89/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m89/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m89/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m90/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m90/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m90/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m90/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m91/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m91/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m91/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m91/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m92/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m92/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m92/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m92/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m93/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m93/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m93/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m93/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m94/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m94/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m94/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m94/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m95/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m95/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m95/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m95/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m96/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m96/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m96/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m96/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m97/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m97/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m97/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m97/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m98/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m98/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m98/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m98/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m99/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m99/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m99/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m99/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-120/1/m100/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `pipeline-120/1/m100/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-120/1/m100/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `pipeline-120/1/m100/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `http10-no-host/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `http10-no-host/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `http10-no-host/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `http10-no-host/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `http10-no-host/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `http10-no-host/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `http10-no-host/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `http10-no-host/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `http10-no-host/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `http10-no-host/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `http10-no-host/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `http10-no-host/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `http10-no-host/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `http10-no-host/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `http10-no-host/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `http10-host/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `http10-host/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `http10-host/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `http10-host/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `http10-host/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `http10-host/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `http10-host/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `http10-host/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `http10-host/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `http10-host/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `http10-host/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `http10-host/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `http10-host/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `http10-host/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `http10-host/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `http10-keepalive/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:54 GMT` |
| `http10-keepalive/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `http10-keepalive/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `http10-keepalive/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `http10-keepalive/3/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:56 GMT` |
| `http10-keepalive/3/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `http10-keepalive/3/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `http10-keepalive/3/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `http10-keepalive/3/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `http10-keepalive/3/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `http10-keepalive/3/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `http10-keepalive/3/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `http10-keepalive/3/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `http10-keepalive/3/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `http10-keepalive/3/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `http10-keepalive/3/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `http10-keepalive/3/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `http10-keepalive/3/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `http10-keepalive/3/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `http09/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `http09/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `http09/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `http09/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `http09/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `http09/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `http09/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `http09/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `http09/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `http09/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `http09/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `http09/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `http11-no-host/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:56 GMT` |
| `http11-no-host/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `connection-upper/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:56 GMT` |
| `connection-upper/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `connection-upper/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `connection-upper/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `connection-list/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:56 GMT` |
| `connection-list/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `connection-list/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `connection-list/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `te-trailers/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:56 GMT` |
| `te-trailers/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `te-trailers/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `te-trailers/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `keepalive-timeout/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:28:56 GMT` |
| `keepalive-timeout/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `keepalive-timeout/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `keepalive-timeout/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `host-empty/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-empty/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `host-addr/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-addr/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `host-addr/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `host-addr/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-addr/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-addr/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-addr/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-addr/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `host-addr/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `host-addr/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-addr/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-addr/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `host-addr/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `host-addr/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-addr/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-addr-port/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-addr-port/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `host-addr-port/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `host-addr-port/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-addr-port/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-addr-port/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-addr-port/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-addr-port/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `host-addr-port/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `host-addr-port/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-addr-port/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-addr-port/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `host-addr-port/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `host-addr-port/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-addr-port/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-localhost/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-localhost/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `host-localhost/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `host-localhost/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-localhost/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-localhost/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-localhost/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-localhost/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `host-localhost/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `host-localhost/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-localhost/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-localhost/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `host-localhost/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `host-localhost/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-localhost/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-unknown/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-unknown/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `host-unknown/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `host-unknown/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-unknown/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-unknown/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-unknown/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-unknown/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `host-unknown/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `host-unknown/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-unknown/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-unknown/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `host-unknown/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `host-unknown/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-unknown/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-random/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-random/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `host-random/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `host-random/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-random/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-random/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-random/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-random/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `host-random/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `host-random/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-random/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-random/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `host-random/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `host-random/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-random/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-port-mismatch/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-port-mismatch/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `host-port-mismatch/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `host-port-mismatch/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-port-mismatch/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-port-mismatch/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-port-mismatch/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-port-mismatch/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `host-port-mismatch/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `host-port-mismatch/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-port-mismatch/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-port-mismatch/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `host-port-mismatch/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `host-port-mismatch/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-port-mismatch/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-port-empty/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-port-empty/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `host-port-invalid/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-port-invalid/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `host-trailing-dot/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-trailing-dot/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `host-trailing-dot/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `host-trailing-dot/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-trailing-dot/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-trailing-dot/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-trailing-dot/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-trailing-dot/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `host-trailing-dot/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `host-trailing-dot/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-trailing-dot/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-trailing-dot/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `host-trailing-dot/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `host-trailing-dot/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-trailing-dot/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-upper/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-upper/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `host-upper/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `host-upper/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-upper/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-upper/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-upper/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-upper/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `host-upper/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `host-upper/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-upper/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-upper/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `host-upper/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `host-upper/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-upper/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-userinfo/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-userinfo/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `host-ipv6/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-ipv6/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `host-ipv6/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `host-ipv6/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-ipv6/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-ipv6/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-ipv6/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-ipv6/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `host-ipv6/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `host-ipv6/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-ipv6/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-ipv6/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `host-ipv6/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `host-ipv6/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-ipv6/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-ipv6-unbracketed/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-ipv6-unbracketed/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `host-space/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-space/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `host-underscore/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-underscore/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `host-underscore/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `host-underscore/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-underscore/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-underscore/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-underscore/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-underscore/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `host-underscore/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `host-underscore/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-underscore/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-underscore/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `host-underscore/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `host-underscore/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-underscore/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-slash/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `host-dotdot/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-dotdot/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `host-long/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-long/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `host-long/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `host-long/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-long/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-long/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-long/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `host-long/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `host-long/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `host-long/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-long/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-long/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `host-long/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `host-long/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-long/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `host-duplicate/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-duplicate/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `host-duplicate-same/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `host-duplicate-same/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `absolute-uri-self/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `absolute-uri-self/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `absolute-uri-self/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `absolute-uri-self/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `absolute-uri-other-host/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `absolute-uri-other-host/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `absolute-uri-other-host/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `absolute-uri-other-host/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `absolute-uri-proxy/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `absolute-uri-proxy/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `absolute-uri-proxy/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `absolute-uri-proxy/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `absolute-uri-proxy/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `absolute-uri-proxy/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `absolute-uri-proxy/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `absolute-uri-proxy/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `absolute-uri-proxy/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `absolute-uri-proxy/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `absolute-uri-proxy/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `absolute-uri-proxy/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `absolute-uri-proxy/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `absolute-uri-proxy/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `absolute-uri-proxy/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `absolute-uri-https/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `absolute-uri-https/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `absolute-uri-https/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `absolute-uri-https/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `absolute-uri-https/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `absolute-uri-https/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `absolute-uri-https/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `absolute-uri-https/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `absolute-uri-https/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `absolute-uri-https/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `absolute-uri-https/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `absolute-uri-https/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `absolute-uri-https/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `absolute-uri-https/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `absolute-uri-https/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `absolute-uri-ftp/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `absolute-uri-ftp/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `absolute-uri-no-path/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `absolute-uri-no-path/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `absolute-uri-no-path/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `absolute-uri-no-path/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `absolute-uri-no-path/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `absolute-uri-no-path/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `absolute-uri-no-path/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `absolute-uri-no-path/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `absolute-uri-no-path/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `absolute-uri-no-path/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `absolute-uri-no-path/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `absolute-uri-no-path/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `absolute-uri-no-path/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `absolute-uri-no-path/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `absolute-uri-no-path/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `absolute-uri-host-missing/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `absolute-uri-host-missing/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `authority-form-get/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `authority-form-get/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `options-root/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `options-star/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `options-static/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `post-root/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `post-root/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-root/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-root/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-root/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-root/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-root/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-root/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-root/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-root/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-root/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-root/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-root/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-root/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-root/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-static/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `post-static/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-static/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-static/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-404/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `post-404/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-no-length/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `post-no-length/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-no-length/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-no-length/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-no-length/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-no-length/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-no-length/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-no-length/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-no-length/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-no-length/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-no-length/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-no-length/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-no-length/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-no-length/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-no-length/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-empty/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `post-empty/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-empty/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-empty/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-empty/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-empty/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-empty/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-empty/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-empty/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-empty/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-empty/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-empty/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-empty/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-empty/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-empty/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-chunked/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `post-chunked/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-chunked/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-chunked/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-chunked/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-chunked/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-chunked/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-chunked/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-chunked/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-chunked/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-chunked/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-chunked/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-chunked/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-chunked/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-chunked/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-expect-100/3/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:01 GMT` |
| `post-expect-100/3/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-expect-100/3/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-expect-100/3/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-expect-100/3/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-expect-100/3/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-expect-100/3/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-expect-100/3/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-expect-100/3/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-expect-100/3/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-expect-100/3/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-expect-100/3/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-expect-100/3/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-expect-100/3/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-expect-100/3/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `put-file/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `put-file/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `put-root/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `put-root/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `delete-file/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `delete-file/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `patch-root/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `patch-root/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `trace-root/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `trace-root/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `trace-max-forwards/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `trace-max-forwards/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `connect-external/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `connect-self/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `connect-self/1/m0/b7/0` | reflects target.addr (Identity), unconfirmed | 9–9 |  | `127.0.0.1` |
| `propfind-root/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `propfind-root/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `propfind-no-body/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `propfind-no-body/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `mkcol/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `mkcol/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `copy/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `copy/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `move/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `move/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `lock/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `lock/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `unlock/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `unlock/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `search/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `search/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `method-unknown/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `method-unknown/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `method-brew/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `method-brew/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `method-lowercase/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `method-lowercase/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `method-mixed-case/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `method-mixed-case/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `method-digits/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `method-digits/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `method-long/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `method-long/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-with-body/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `get-with-body/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-with-body/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-with-body/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-with-body/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-with-body/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-with-body/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-with-body/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-with-body/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-with-body/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-with-body/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-with-body/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-with-body/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-with-body/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-with-body/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-with-body/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `head-with-body/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-with-body/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ae-gzip/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `ae-gzip/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ae-gzip/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ae-gzip-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `ae-gzip-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ae-gzip-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ae-gzip-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ae-gzip-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ae-gzip-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ae-gzip-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ae-gzip-html/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `ae-gzip-html/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `ae-gzip-html/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ae-gzip-html/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ae-gzip-html/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `ae-gzip-html/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `ae-gzip-html/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ae-gzip-html/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ae-br/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `ae-br/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ae-br/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ae-identity-refused/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `ae-identity-refused/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ae-identity-refused/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ae-star/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `ae-star/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ae-star/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `accept-language-fr/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `accept-language-fr/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `accept-language-fr/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `accept-language-fr/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `accept-language-fr/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `accept-language-fr/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `accept-language-fr/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `accept-language-fr/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `accept-language-fr/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `accept-language-fr/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `accept-language-fr/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `accept-language-fr/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `accept-language-fr/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `accept-language-fr/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `accept-language-fr/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `accept-json-404/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `accept-json-404/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `accept-none/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `accept-none/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `accept-none/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `accept-none/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `accept-none/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `accept-none/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `accept-none/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `accept-none/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `accept-none/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `accept-none/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `accept-none/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `accept-none/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `accept-none/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `accept-none/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `accept-none/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `accept-bogus/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `accept-bogus/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `accept-bogus/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `accept-bogus/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `accept-bogus/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `accept-bogus/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `accept-bogus/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `accept-bogus/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `accept-bogus/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `accept-bogus/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `accept-bogus/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `accept-bogus/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `accept-bogus/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `accept-bogus/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `accept-bogus/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `upgrade-websocket/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:02 GMT` |
| `upgrade-websocket/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `upgrade-websocket/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `upgrade-websocket/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `upgrade-websocket/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `upgrade-websocket/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `upgrade-websocket/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `upgrade-websocket/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `upgrade-websocket/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `upgrade-websocket/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `upgrade-websocket/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `upgrade-websocket/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `upgrade-websocket/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `upgrade-websocket/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `upgrade-websocket/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `upgrade-h2c/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:04 GMT` |
| `upgrade-h2c/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `upgrade-h2c/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `upgrade-h2c/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `upgrade-h2c/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `upgrade-h2c/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `upgrade-h2c/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `upgrade-h2c/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `upgrade-h2c/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `upgrade-h2c/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `upgrade-h2c/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `upgrade-h2c/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `upgrade-h2c/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `upgrade-h2c/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `upgrade-h2c/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `upgrade-tls/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:05 GMT` |
| `upgrade-tls/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `upgrade-tls/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `upgrade-tls/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `upgrade-tls/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `upgrade-tls/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `upgrade-tls/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `upgrade-tls/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `upgrade-tls/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `upgrade-tls/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `upgrade-tls/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `upgrade-tls/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `upgrade-tls/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `upgrade-tls/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `upgrade-tls/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `h2-prior-knowledge/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:07 GMT` |
| `h2-prior-knowledge/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `cache-control-no-cache/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:07 GMT` |
| `cache-control-no-cache/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `cache-control-no-cache/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `cache-control-no-cache/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `cache-control-no-cache/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `cache-control-no-cache/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `cache-control-no-cache/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `cache-control-no-cache/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `cache-control-no-cache/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `cache-control-no-cache/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `cache-control-no-cache/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `cache-control-no-cache/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `cache-control-no-cache/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `cache-control-no-cache/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `cache-control-no-cache/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `forwarded-headers/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:07 GMT` |
| `forwarded-headers/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `forwarded-headers/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `forwarded-headers/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `forwarded-headers/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `forwarded-headers/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `forwarded-headers/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `forwarded-headers/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `forwarded-headers/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `forwarded-headers/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `forwarded-headers/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `forwarded-headers/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `forwarded-headers/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `forwarded-headers/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `forwarded-headers/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `cookie-sent/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:07 GMT` |
| `cookie-sent/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `cookie-sent/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `cookie-sent/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `cookie-sent/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `cookie-sent/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `cookie-sent/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `cookie-sent/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `cookie-sent/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `cookie-sent/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `cookie-sent/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `cookie-sent/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `cookie-sent/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `cookie-sent/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `cookie-sent/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `referer/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:07 GMT` |
| `referer/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `referer/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `referer/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `referer/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `referer/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `referer/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `referer/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `referer/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `referer/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `referer/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `referer/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `referer/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `referer/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `referer/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `dnt-gpc/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:07 GMT` |
| `dnt-gpc/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `dnt-gpc/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `dnt-gpc/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `dnt-gpc/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `dnt-gpc/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `dnt-gpc/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `dnt-gpc/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `dnt-gpc/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `dnt-gpc/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `dnt-gpc/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `dnt-gpc/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `dnt-gpc/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `dnt-gpc/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `dnt-gpc/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-get-root/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:07 GMT` |
| `tls-get-root/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `tls-get-root/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `tls-get-root/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-get-root/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-get-root/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-get-root/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-get-root/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `tls-get-root/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `tls-get-root/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-get-root/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-get-root/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `tls-get-root/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `tls-get-root/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-get-root/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-head-root/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:07 GMT` |
| `tls-head-root/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `tls-head-root/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `tls-get-robots/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:07 GMT` |
| `tls-get-robots/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `tls-get-robots/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `tls-get-robots/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `tls-get-404/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:07 GMT` |
| `tls-get-404/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `tls-dir-redirect/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:07 GMT` |
| `tls-dir-redirect/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `tls-dir-redirect/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `tls-dir-redirect/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `tls-autoindex/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:07 GMT` |
| `tls-autoindex/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `tls-options/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:07 GMT` |
| `tls-http10-no-host/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:07 GMT` |
| `tls-http10-no-host/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `tls-host-mismatch/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:07 GMT` |
| `tls-host-mismatch/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `tls-host-mismatch/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `tls-host-mismatch/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-host-mismatch/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-host-mismatch/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-host-mismatch/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-host-mismatch/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `tls-host-mismatch/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `tls-host-mismatch/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-host-mismatch/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-host-mismatch/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `tls-host-mismatch/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `tls-host-mismatch/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-host-mismatch/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-no-host/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:07 GMT` |
| `tls-no-host/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `tls-keepalive-two/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:07 GMT` |
| `tls-keepalive-two/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `tls-keepalive-two/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `tls-keepalive-two/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `tls-keepalive-two/3/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:08 GMT` |
| `tls-keepalive-two/3/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `tls-keepalive-two/3/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `tls-keepalive-two/3/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-keepalive-two/3/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-keepalive-two/3/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-keepalive-two/3/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-keepalive-two/3/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `tls-keepalive-two/3/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `tls-keepalive-two/3/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-keepalive-two/3/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-keepalive-two/3/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `tls-keepalive-two/3/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `tls-keepalive-two/3/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-keepalive-two/3/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-sni-other/2/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:08 GMT` |
| `tls-sni-other/2/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `tls-sni-other/2/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `tls-sni-other/2/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-sni-other/2/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-sni-other/2/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-sni-other/2/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-sni-other/2/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `tls-sni-other/2/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `tls-sni-other/2/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-sni-other/2/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-sni-other/2/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `tls-sni-other/2/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `tls-sni-other/2/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-sni-other/2/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-sni-addr-like/2/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:08 GMT` |
| `tls-sni-addr-like/2/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `tls-sni-addr-like/2/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `tls-sni-addr-like/2/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-sni-addr-like/2/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-sni-addr-like/2/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-sni-addr-like/2/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `tls-sni-addr-like/2/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `tls-sni-addr-like/2/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `tls-sni-addr-like/2/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-sni-addr-like/2/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-sni-addr-like/2/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `tls-sni-addr-like/2/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `tls-sni-addr-like/2/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-sni-addr-like/2/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-plain-http/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:08 GMT` |
| `tls-plain-http/1/m0/b10/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `tls-plain-http10/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:29:08 GMT` |
| `tls-plain-http10/1/m0/b10/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `tls-clienthello-no-sni/1/m0/b0/0` | random Bytes len 5 Binary | 5–5 | immediate | `?5\xbda\xf8` |
| `tls-clienthello-no-sni/1/m0/b1/0` | random Bytes len 16 Binary | 16–16 | immediate | `\x08u\xa3\xcc\x90t_\x95J\x8b\xa7K\x80\x94\xc6\x17` |
| `tls-clienthello-no-sni/1/m0/b2/0` | random Bytes len 10 Binary | 10–10 | immediate | `\xf4\xda\xcdDOWNGRD` |
| `tls-clienthello-no-sni/1/m0/b2/1` | random Bytes len 4 Binary | 4–4 | immediate | `\xc25@\x08` |
| `tls-clienthello-no-sni/1/m0/b3/0` | random Bytes len 16 Binary | 16–16 | immediate | `\xe5\xf97\xca\x9b\x94\xb6\xf6\x1b\xf8\xa4g\xb8rIu` |
| `tls-clienthello-no-sni/1/m0/b4/0` | random Bytes len 12 Binary | 12–12 | immediate | `\x19t\xf3iAT3\x07s\xe5\xbc\xd5` |
| `tls-clienthello-no-sni/1/m0/b71/0` | random Bytes len 13 Binary | 13–13 | immediate | `\xee\xaa\x85\x1f\x8e\xa2\xdcu\xdc\xed\xe4\xc2\xaf` |
| `tls-clienthello-no-sni/1/m0/b72/0` | random Bytes len 16 Binary | 16–16 | immediate | `a\xb4-\xaf\xc7\x9f7\xd16E\x86:T<k\x1c` |
| `tls-clienthello-no-sni/1/m0/b73/0` | random Bytes len 3 Binary | 3–3 | immediate | `!\xf2\x13` |
| `tls-clienthello-no-sni/1/m0/b73/1` | random Bytes len 9 Binary | 9–9 | immediate | `\xb8\x8a\x1c4\xc6\xe87\x1fd` |
| `tls-clienthello-no-sni/1/m0/b74/0` | random Bytes len 16 Binary | 16–16 | immediate | `\xa0\xca9\x18\xc2\xae+Q\xec\xd5\xa3\xd3\xe8\n\x87\x17` |
| `tls-clienthello-no-sni/1/m0/b75/0` | random Bytes len 16 Binary | 16–16 | immediate | `\xf4'mYe\xd3\xa3\xd7e\x04[\xce\x02\xaaw'` |
| `tls-clienthello-no-sni/1/m0/b76/0` | random Bytes len 16 Binary | 16–16 | immediate | `0\xeeW\x92Y.\xe2D=Z\xbaC\x18_H\xfe` |
| `tls-clienthello-no-sni/1/m0/b77/0` | random Bytes len 16 Binary | 16–16 | immediate | `\x8c\xd9\xc5\x91?\xcbR\x1d\xfc\xa6@$\x1bF\x9c\xe1` |
| `tls-clienthello-no-sni/1/m0/b78/0` | random Bytes len 16 Binary | 16–16 | immediate | `\xfa\xad\xfe6\xf2\x85\xf2{\xcfh\xcb\x9eceE\xfc` |
| `tls-clienthello-no-sni/1/m0/b79/0` | random Bytes len 16 Binary | 16–16 | immediate | `\x08\xbeT\xd5\x0b=\xfc2\xd80Y\xf2\xa5\xc7:\x88` |
| `tls-clienthello-no-sni/1/m0/b80/0` | random Bytes len 16 Binary | 16–16 | immediate | `)\x94Fj*\x1cB\x7f"\x9d`\xb2\xd0\xa6\xfc`` |
| `tls-clienthello-no-sni/1/m0/b81/0` | random Bytes len 16 Binary | 16–16 | immediate | `M+\xc0\x8eiB\xfb\x04]*bh\x88LXP` |
| `tls-clienthello-no-sni/1/m0/b82/0` | random Bytes len 16 Binary | 16–16 | immediate | `\xab\x12?\xbeo\x92\x80\xfb?.\xc6\x9f\xc3(^\x18` |
| `tls-clienthello-no-sni/1/m0/b83/0` | random Bytes len 16 Binary | 16–16 | immediate | `\xac\x88\xe6\n\xf5)\x9c\xe7\x02\xcd@\xef\x97q\xb0\xee` |
| `tls-clienthello-no-sni/1/m0/b84/0` | random Bytes len 16 Binary | 16–16 | immediate | `*\xb9\xdea\x0f\xe7\x9c/\x8eg\x82\x12\xbd\xdeBj` |
| `tls-clienthello-no-sni/1/m0/b85/0` | random Bytes len 16 Binary | 16–16 | immediate | `9D\x04J\x02A@\xde\xa8\xc5\xe8\x94DF\xc5>` |
| `tls-clienthello-no-sni/1/m0/b86/0` | random Bytes len 16 Binary | 16–16 | immediate | `-\xfa\xa1\x0e\xbe\x1e<\x02L\xc6\xdd\xedPvaF` |
| `tls-clienthello-no-sni/1/m0/b87/0` | random Bytes len 16 Binary | 16–16 | immediate | `\x9a\t\xbe\xe4\xd4\xe6]\x96\xef\x9f\xde\xd7!\x14\xea\x8b` |
| `tls-clienthello-no-sni/1/m0/b88/0` | random Bytes len 16 Binary | 16–16 | immediate | `%\xd9AN\x8c\xe1}}T\xaf\xb1vM\x031\|` |
| `tls-clienthello-no-sni/1/m0/b89/0` | random Bytes len 7 Binary | 7–7 | immediate | `\x8d\xcd>ZM\xe5\xf7` |

## Templates

### get-root (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### get-root-minimal (10 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### get-root-curl (10 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### head-root (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
```

### get-index-html (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### get-about (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3d4-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 980\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>About | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>About ⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p>⟨persona fact organisation (Identity), unconfirmed⟩ is based in ⟨persona fact city (Identity), unconfirmed⟩. ⟨persona fact tagline (Identity), unconfirmed⟩.<…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### get-contact (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "44d-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1101\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Contact | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>Contact</h1>\n
<form method="post" action="/contact.html"><label>E-mail <input name="email" type="email"></label>\n
<label>Message <textarea name="message"></textarea></label><button type="submit">Send</button></form>\n
<p>Phone: ⟨persona fact phone (Identity), unconfirmed⟩</p>\n
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### get-robots (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### get-favicon (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "47e-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1150\r\n
Connection: close\r\n
Content-Type: image/x-icon\r\n
\r\n
\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00 \x00h\x04\x00\x00\x16\x00\x00\x00(\x00\x00\x00\x10\x00\x00\x00 \x00\x00\x00\x01\x00 \x00\x00\x00\x00\x00@\x04\x…
```

### get-sitemap (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "17d-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 381\r\n
Connection: close\r\n
Content-Type: application/xml\r\n
\r\n
<?xml version="1.0" encoding="UTF-8"?>\n
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n
<url><loc>https://⟨persona fact server_names (Identity), unconfirmed⟩/</loc></url>\n
<url><loc>https://⟨persona fact server_names (Identity), unconfirmed⟩/about.html</loc></url>\n
<url><loc>https://⟨persona fact server_names (Identity), unconfirmed⟩/contact.html</loc></url>\n
<url><loc>https://⟨persona fact server_names (Identity), unconfirmed⟩/docs/</loc></url>\n
</urlset>\n
```

### get-security-txt (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "6e-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 110\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
Contact: mailto:⟨persona fact admin_email (Identity), unconfirmed⟩\n
Expires: 2027-12-31T23:00:00.000Z\n
Preferred-Languages: en\n
```

### get-css (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "1df-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 479\r\n
Connection: close\r\n
Content-Type: text/css\r\n
\r\n
body{font-family:Helvetica,Arial,sans-serif;margin:0;color:#222}\n
.top{background:#1f4e79;color:#fff;padding:12px 24px;display:flex;justify-content:space-between}\n
.top a{color:#fff;text-decoration:none;margin-left:12px}\n
.brand{font-weight:bold;font-size:20px}\n
main{max-width:960px;margin:24px auto;padding:0 24px}\n
.prices td,.prices th{border-bottom:1px solid #ddd;padding:6px 12px;text-align:left}\n
footer{border-top:3px solid #c8102e;padding:12px 24px;font-size:13px;color:#555}\n
```

### get-js (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "78-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 120\r\n
Connection: close\r\n
Content-Type: text/javascript\r\n
\r\n
(function(){var y=document.querySelector('footer');if(y){y.setAttribute('data-site','⟨persona fact domain (Identity), unconfirmed⟩');}})();\n
```

### get-svg (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "ee-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 238\r\n
Connection: close\r\n
Content-Type: image/svg+xml\r\n
\r\n
<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 40 40"><rect width="40" height="40" rx="6" fill="#1f4e79"/><text x="20" y="27" font-…
```

### get-csv (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "8c-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 140\r\n
Connection: close\r\n
Content-Type: text/csv\r\n
\r\n
sku,product,price_eur\n
0001,Arabica Supremo 1kg,18.40\n
0002,Assam Breakfast 500g,9.75\n
0003,Sencha Kyoto 250g,12.10\n
0004,Dried Mango 2kg,21.30\n
```

### get-txt (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "47-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 71\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
⟨persona fact organisation (Identity), unconfirmed⟩ - general terms of sale.\n
All prices exclude VAT.\n
```

### get-dir-no-slash (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/docs/\r\n
Content-Length: 398\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>301 Moved Permanently</title>\n
</head><body>\n
<h1>Moved Permanently</h1>\n
<p>The document has moved <a href="http://⟨persona fact server_names (Identity), unconfirmed⟩/docs/">here</a>.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### get-dir-no-slash-query (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/docs/?x=1\r\n
Content-Length: 402\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>301 Moved Permanently</title>\n
</head><body>\n
<h1>Moved Permanently</h1>\n
<p>The document has moved <a href="http://⟨persona fact server_names (Identity), unconfirmed⟩/docs/?x=1">here</a>.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### get-dir-index (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3bc-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 956\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Documentation | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>Documentation</h1>\n
<ul><li><a href="/docs/getting-started.html">Getting started</a></li></ul>\n
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### get-page-in-dir (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3bf-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 959\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Getting started | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>Getting started</h1>\n
<p>Contact ⟨persona fact admin_email (Identity), unconfirmed⟩ to request an account.</p>\n
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### get-autoindex (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 510\r\n
Connection: close\r\n
Content-Type: text/html;charset=ISO-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html>\n
 <head>\n
  <title>Index of /downloads</title>\n
 </head>\n
 <body>\n
<h1>Index of /downloads</h1>\n
<ul><li><a href="/"> Parent Directory</a></li>\n
<li><a href="archive/"> archive/</a></li>\n
<li><a href="price-list-2026.csv"> price-list-2026.csv</a></li>\n
<li><a href="terms.txt"> terms.txt</a></li>\n
</ul>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### get-autoindex-sub (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 450\r\n
Connection: close\r\n
Content-Type: text/html;charset=ISO-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html>\n
 <head>\n
  <title>Index of /downloads/archive</title>\n
 </head>\n
 <body>\n
<h1>Index of /downloads/archive</h1>\n
<ul><li><a href="/downloads/"> Parent Directory</a></li>\n
<li><a href="price-list-2025.csv"> price-list-2025.csv</a></li>\n
</ul>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### get-autoindex-no-slash (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/downloads/\r\n
Content-Length: 403\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>301 Moved Permanently</title>\n
</head><body>\n
<h1>Moved Permanently</h1>\n
<p>The document has moved <a href="http://⟨persona fact server_names (Identity), unconfirmed⟩/downloads/">here</a>.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### get-404-fixed (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>404 Not Found</title>\n
</head><body>\n
<h1>Not Found</h1>\n
<p>The requested URL was not found on this server.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### get-404-dir (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>404 Not Found</title>\n
</head><body>\n
<h1>Not Found</h1>\n
<p>The requested URL was not found on this server.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### head-404 (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### get-404-no-ext (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>404 Not Found</title>\n
</head><body>\n
<h1>Not Found</h1>\n
<p>The requested URL was not found on this server.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### get-root-query (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### inm-star (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 304 Not Modified\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Connection: close\r\n
\r\n
```

### inm-wrong (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### inm-weak (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### inm-list (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### inm-unquoted (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### ims-future (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### ims-past (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### ims-epoch (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### ims-rfc850 (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### ims-asctime (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### ims-invalid (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### ims-persona-a (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 304 Not Modified\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Connection: close\r\n
\r\n
```

### ims-persona-b (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### ims-on-dir (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 510\r\n
Connection: close\r\n
Content-Type: text/html;charset=ISO-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html>\n
 <head>\n
  <title>Index of /downloads</title>\n
 </head>\n
 <body>\n
<h1>Index of /downloads</h1>\n
<ul><li><a href="/"> Parent Directory</a></li>\n
<li><a href="archive/"> archive/</a></li>\n
<li><a href="price-list-2026.csv"> price-list-2026.csv</a></li>\n
<li><a href="terms.txt"> terms.txt</a></li>\n
</ul>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### ius-past (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 412 Precondition Failed\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 0\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
```

### ius-future (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### im-star (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### im-wrong (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 412 Precondition Failed\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 0\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
```

### im-on-404 (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>404 Not Found</title>\n
</head><body>\n
<h1>Not Found</h1>\n
<p>The requested URL was not found on this server.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### range-first (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 206 Partial Content\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 10\r\n
Content-Range: bytes 0-9/95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent
```

### range-suffix (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 206 Partial Content\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 10\r\n
Content-Range: bytes 85-94/95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
temap.xml\n
```

### range-open (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 206 Partial Content\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 85\r\n
Content-Range: bytes 10-94/95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### range-multi (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 206 Partial Content\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 188\r\n
Connection: close\r\n
Content-Type: multipart/byteranges; boundary=9c1930c08dbbeb2a\r\n
\r\n
\r\n
--9c1930c08dbbeb2a\r\n
Content-type: text/plain\r\n
Content-range: bytes 0-0/95\r\n
\r\n
U\r\n
--9c1930c08dbbeb2a\r\n
Content-type: text/plain\r\n
Content-range: bytes 5-9/95\r\n
\r\n
agent\r\n
--9c1930c08dbbeb2a--\r\n
```

### range-many (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 206 Partial Content\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 2\r\n
Content-Range: bytes 0-1/95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
Us
```

### range-unsatisfiable (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 416 Requested Range Not Satisfiable\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>416 Requested Range Not Satisfiable</title>\n
</head><body>\n
<h1>Requested Range Not Satisfiable</h1>\n
<p>None of the range-specifier values in the Range\n
request-header field overlap the current extent\n
of the selected resource.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### range-invalid (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### range-reversed (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### range-unit (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### range-head (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 206 Partial Content\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 10\r\n
Content-Range: bytes 0-9/95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
```

### range-on-dir (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 206 Partial Content\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Range: bytes 0-9/510\r\n
Content-Length: 10\r\n
Connection: close\r\n
Content-Type: text/html;charset=ISO-8859-1\r\n
\r\n
<!DOCTYPE 
```

### range-on-404 (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>404 Not Found</title>\n
</head><body>\n
<h1>Not Found</h1>\n
<p>The requested URL was not found on this server.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### if-range-wrong (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### if-range-date (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### keepalive-two (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

step 3 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "47e-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1150\r\n
Connection: close\r\n
Content-Type: image/x-icon\r\n
\r\n
\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00 \x00h\x04\x00\x00\x16\x00\x00\x00(\x00\x00\x00\x10\x00\x00\x00 \x00\x00\x00\x01\x00 \x00\x00\x00\x00\x00@\x04\x…
```

### keepalive-default-11 (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

step 3 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### pipeline-two (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "47e-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1150\r\n
Connection: close\r\n
Content-Type: image/x-icon\r\n
\r\n
\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00 \x00h\x04\x00\x00\x16\x00\x00\x00(\x00\x00\x00\x10\x00\x00\x00 \x00\x00\x00\x01\x00 \x00\x00\x00\x00\x00@\x04\x…
```

### pipeline-three (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Keep-Alive: timeout=5, max=99\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>404 Not Found</title>\n
</head><body>\n
<h1>Not Found</h1>\n
<p>The requested URL was not found on this server.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### pipeline-head-get (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html\r\n
\r\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### pipeline-120 (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=99\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=98\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=97\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=96\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=95\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=94\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=93\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=92\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=91\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=90\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=89\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=88\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=87\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=86\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=85\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=84\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=83\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=82\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=81\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=80\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=79\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=78\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=77\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=76\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=75\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=74\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=73\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=72\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=71\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=70\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=69\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=68\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=67\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=66\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=65\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=64\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=63\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=62\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=61\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=60\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=59\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=58\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=57\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=56\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=55\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=54\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=53\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=52\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=51\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=50\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=49\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=48\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=47\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=46\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=45\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=44\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=43\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=42\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=41\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=40\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=39\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=38\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=37\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=36\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=35\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=34\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=33\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=32\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=31\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=30\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=29\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=28\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=27\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=26\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=25\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=24\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=23\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=22\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=21\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=20\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=19\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=18\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=17\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=16\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=15\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=14\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=13\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=12\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=11\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=10\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=9\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=8\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=7\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=6\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=5\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=4\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=3\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=2\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=1\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### http10-no-host (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### http10-host (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### http10-keepalive (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

step 3 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### http09 (10 runs, outcome fin by Server)

step 1 (Generic):

```text
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### http11-no-host (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 374\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### connection-upper (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### connection-list (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### te-trailers (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### keepalive-timeout (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

step 2 (Empty):

```text
```

### half-close-after-request (10 runs, outcome fin by Client)

### host-empty (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 374\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### host-addr (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### host-addr-port (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### host-localhost (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### host-unknown (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### host-random (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### host-port-mismatch (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### host-port-empty (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 374\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### host-port-invalid (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 374\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### host-trailing-dot (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### host-upper (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### host-userinfo (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 374\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### host-ipv6 (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### host-ipv6-unbracketed (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 373\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 1</address>\n
</body></html>\n
```

### host-space (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 374\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### host-underscore (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### host-slash (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 374\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### host-dotdot (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 374\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### host-long (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### host-duplicate (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 374\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### host-duplicate-same (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 374\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### absolute-uri-self (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### absolute-uri-other-host (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### absolute-uri-proxy (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### absolute-uri-https (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### absolute-uri-ftp (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 374\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### absolute-uri-no-path (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### absolute-uri-host-missing (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 374\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### authority-form-get (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 374\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### options-root (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
```

### options-star (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 0\r\n
Connection: close\r\n
\r\n
```

### options-static (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
```

### post-root (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### post-static (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### post-404 (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>404 Not Found</title>\n
</head><body>\n
<h1>Not Found</h1>\n
<p>The requested URL was not found on this server.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-no-length (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### post-empty (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### post-chunked (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### post-expect-100 (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 100 Continue\r\n
\r\n
```

step 3 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### put-file (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Method Not Allowed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 368\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>405 Method Not Allowed</title>\n
</head><body>\n
<h1>Method Not Allowed</h1>\n
<p>The requested method PUT is not allowed for this URL.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### put-root (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Method Not Allowed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 368\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>405 Method Not Allowed</title>\n
</head><body>\n
<h1>Method Not Allowed</h1>\n
<p>The requested method PUT is not allowed for this URL.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### delete-file (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Method Not Allowed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 371\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>405 Method Not Allowed</title>\n
</head><body>\n
<h1>Method Not Allowed</h1>\n
<p>The requested method DELETE is not allowed for this URL.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### patch-root (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Method Not Allowed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 370\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>405 Method Not Allowed</title>\n
</head><body>\n
<h1>Method Not Allowed</h1>\n
<p>The requested method PATCH is not allowed for this URL.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### trace-root (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Transfer-Encoding: chunked\r\n
Content-Type: message/http\r\n
\r\n
d2\r\n
TRACE / HTTP/1.1\r\n
Host: ⟨persona fact server_names (Identity), unconfirmed⟩\r\n
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0\r\n
Accept: */*\r\n
X-Probe: trace-reflection\r\n
Connection: close\r\n
\r\n
\r\n
0\r\n
\r\n
```

### trace-max-forwards (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Transfer-Encoding: chunked\r\n
Content-Type: message/http\r\n
\r\n
c8\r\n
TRACE / HTTP/1.1\r\n
Host: ⟨persona fact server_names (Identity), unconfirmed⟩\r\n
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0\r\n
Accept: */*\r\n
Max-Forwards: 0\r\n
Connection: close\r\n
\r\n
\r\n
0\r\n
\r\n
```

### connect-external (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Method Not Allowed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 359\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>405 Method Not Allowed</title>\n
</head><body>\n
<h1>Method Not Allowed</h1>\n
<p>The requested method CONNECT is not allowed for this URL.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at www.example.com Port 443</address>\n
</body></html>\n
```

### connect-self (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Method Not Allowed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 352\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>405 Method Not Allowed</title>\n
</head><body>\n
<h1>Method Not Allowed</h1>\n
<p>The requested method CONNECT is not allowed for this URL.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨reflects target.addr (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### propfind-root (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Method Not Allowed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 373\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>405 Method Not Allowed</title>\n
</head><body>\n
<h1>Method Not Allowed</h1>\n
<p>The requested method PROPFIND is not allowed for this URL.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### propfind-no-body (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Method Not Allowed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 373\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>405 Method Not Allowed</title>\n
</head><body>\n
<h1>Method Not Allowed</h1>\n
<p>The requested method PROPFIND is not allowed for this URL.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### mkcol (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Method Not Allowed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 370\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>405 Method Not Allowed</title>\n
</head><body>\n
<h1>Method Not Allowed</h1>\n
<p>The requested method MKCOL is not allowed for this URL.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### copy (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Method Not Allowed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 369\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>405 Method Not Allowed</title>\n
</head><body>\n
<h1>Method Not Allowed</h1>\n
<p>The requested method COPY is not allowed for this URL.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### move (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Method Not Allowed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 369\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>405 Method Not Allowed</title>\n
</head><body>\n
<h1>Method Not Allowed</h1>\n
<p>The requested method MOVE is not allowed for this URL.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### lock (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Method Not Allowed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 369\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>405 Method Not Allowed</title>\n
</head><body>\n
<h1>Method Not Allowed</h1>\n
<p>The requested method LOCK is not allowed for this URL.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### unlock (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Method Not Allowed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 371\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>405 Method Not Allowed</title>\n
</head><body>\n
<h1>Method Not Allowed</h1>\n
<p>The requested method UNLOCK is not allowed for this URL.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### search (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 501 Not Implemented\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 353\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>501 Not Implemented</title>\n
</head><body>\n
<h1>Not Implemented</h1>\n
<p>SEARCH not supported for current URL.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### method-unknown (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 501 Not Implemented\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 350\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>501 Not Implemented</title>\n
</head><body>\n
<h1>Not Implemented</h1>\n
<p>FOO not supported for current URL.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### method-brew (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 501 Not Implemented\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 351\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>501 Not Implemented</title>\n
</head><body>\n
<h1>Not Implemented</h1>\n
<p>BREW not supported for current URL.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### method-lowercase (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 501 Not Implemented\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 350\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>501 Not Implemented</title>\n
</head><body>\n
<h1>Not Implemented</h1>\n
<p>get not supported for current URL.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### method-mixed-case (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 501 Not Implemented\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 350\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>501 Not Implemented</title>\n
</head><body>\n
<h1>Not Implemented</h1>\n
<p>GeT not supported for current URL.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### method-digits (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 501 Not Implemented\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 350\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>501 Not Implemented</title>\n
</head><body>\n
<h1>Not Implemented</h1>\n
<p>G3T not supported for current URL.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### method-long (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 501 Not Implemented\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 411\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>501 Not Implemented</title>\n
</head><body>\n
<h1>Not Implemented</h1>\n
<p>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA not supported for current URL.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### get-with-body (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### head-with-body (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
```

### ae-gzip (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "1df-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 479\r\n
Connection: close\r\n
Content-Type: text/css\r\n
\r\n
body{font-family:Helvetica,Arial,sans-serif;margin:0;color:#222}\n
.top{background:#1f4e79;color:#fff;padding:12px 24px;display:flex;justify-content:space-between}\n
.top a{color:#fff;text-decoration:none;margin-left:12px}\n
.brand{font-weight:bold;font-size:20px}\n
main{max-width:960px;margin:24px auto;padding:0 24px}\n
.prices td,.prices th{border-bottom:1px solid #ddd;padding:6px 12px;text-align:left}\n
footer{border-top:3px solid #c8102e;padding:12px 24px;font-size:13px;color:#555}\n
```

### ae-gzip-html (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### ae-br (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "1df-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 479\r\n
Connection: close\r\n
Content-Type: text/css\r\n
\r\n
body{font-family:Helvetica,Arial,sans-serif;margin:0;color:#222}\n
.top{background:#1f4e79;color:#fff;padding:12px 24px;display:flex;justify-content:space-between}\n
.top a{color:#fff;text-decoration:none;margin-left:12px}\n
.brand{font-weight:bold;font-size:20px}\n
main{max-width:960px;margin:24px auto;padding:0 24px}\n
.prices td,.prices th{border-bottom:1px solid #ddd;padding:6px 12px;text-align:left}\n
footer{border-top:3px solid #c8102e;padding:12px 24px;font-size:13px;color:#555}\n
```

### ae-identity-refused (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "1df-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 479\r\n
Connection: close\r\n
Content-Type: text/css\r\n
\r\n
body{font-family:Helvetica,Arial,sans-serif;margin:0;color:#222}\n
.top{background:#1f4e79;color:#fff;padding:12px 24px;display:flex;justify-content:space-between}\n
.top a{color:#fff;text-decoration:none;margin-left:12px}\n
.brand{font-weight:bold;font-size:20px}\n
main{max-width:960px;margin:24px auto;padding:0 24px}\n
.prices td,.prices th{border-bottom:1px solid #ddd;padding:6px 12px;text-align:left}\n
footer{border-top:3px solid #c8102e;padding:12px 24px;font-size:13px;color:#555}\n
```

### ae-star (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "1df-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 479\r\n
Connection: close\r\n
Content-Type: text/css\r\n
\r\n
body{font-family:Helvetica,Arial,sans-serif;margin:0;color:#222}\n
.top{background:#1f4e79;color:#fff;padding:12px 24px;display:flex;justify-content:space-between}\n
.top a{color:#fff;text-decoration:none;margin-left:12px}\n
.brand{font-weight:bold;font-size:20px}\n
main{max-width:960px;margin:24px auto;padding:0 24px}\n
.prices td,.prices th{border-bottom:1px solid #ddd;padding:6px 12px;text-align:left}\n
footer{border-top:3px solid #c8102e;padding:12px 24px;font-size:13px;color:#555}\n
```

### accept-language-fr (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### accept-json-404 (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>404 Not Found</title>\n
</head><body>\n
<h1>Not Found</h1>\n
<p>The requested URL was not found on this server.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### accept-none (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### accept-bogus (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### upgrade-websocket (10 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### upgrade-h2c (10 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### upgrade-tls (10 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### h2-prior-knowledge (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 374\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### cache-control-no-cache (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### forwarded-headers (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### cookie-sent (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### referer (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### dnt-gpc (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### tls-get-root (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### tls-head-root (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
```

### tls-get-robots (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### tls-get-404 (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 345\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>404 Not Found</title>\n
</head><body>\n
<h1>Not Found</h1>\n
<p>The requested URL was not found on this server.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 443</address>\n
</body></html>\n
```

### tls-dir-redirect (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: https://⟨persona fact server_names (Identity), unconfirmed⟩/docs/\r\n
Content-Length: 400\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>301 Moved Permanently</title>\n
</head><body>\n
<h1>Moved Permanently</h1>\n
<p>The document has moved <a href="https://⟨persona fact server_names (Identity), unconfirmed⟩/docs/">here</a>.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 443</address>\n
</body></html>\n
```

### tls-autoindex (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 511\r\n
Connection: close\r\n
Content-Type: text/html;charset=ISO-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html>\n
 <head>\n
  <title>Index of /downloads</title>\n
 </head>\n
 <body>\n
<h1>Index of /downloads</h1>\n
<ul><li><a href="/"> Parent Directory</a></li>\n
<li><a href="archive/"> archive/</a></li>\n
<li><a href="price-list-2026.csv"> price-list-2026.csv</a></li>\n
<li><a href="terms.txt"> terms.txt</a></li>\n
</ul>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 443</address>\n
</body></html>\n
```

### tls-options (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
```

### tls-http10-no-host (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 375\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 443</address>\n
</body></html>\n
```

### tls-host-mismatch (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### tls-no-host (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 375\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 443</address>\n
</body></html>\n
```

### tls-keepalive-two (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "5f-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 95\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

step 3 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### tls-sni-other (10 runs, outcome fin by Server)

step 2 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### tls-sni-addr-like (10 runs, outcome fin by Server)

step 2 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "564-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1380\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
<!DOCTYPE html>\n
<html lang="en">\n
<head>\n
<meta charset="utf-8">\n
<meta name="viewport" content="width=device-width, initial-scale=1">\n
<title>Home | ⟨persona fact site_title (Identity), unconfirmed⟩</title>\n
<link rel="stylesheet" href="/assets/css/site.css">\n
<link rel="icon" href="/favicon.ico">\n
</head>\n
<body>\n
<header class="top">\n
  <a class="brand" href="/"><img src="/assets/img/logo.svg" alt="⟨persona fact site_title (Identity), unconfirmed⟩" width="40" height="40"> ⟨persona fact site_t…
  <nav><a href="/">Home</a> <a href="/about.html">About</a> <a href="/contact.html">Contact</a> <a href="/docs/">Documentation</a> <a href="/downloads/">Downloa…
</header>\n
<main>\n
<h1>⟨persona fact site_title (Identity), unconfirmed⟩</h1>\n
<p class="lead">⟨persona fact tagline (Identity), unconfirmed⟩.</p>\n
<table class="prices">\n
  <tr><th>Product</th><th>Price (EUR)</th></tr>\n
  <tr><td>Arabica Supremo 1kg</td><td>18.40</td></tr>\n
  <tr><td>Assam Breakfast 500g</td><td>9.75</td></tr>\n
  <tr><td>Sencha Kyoto 250g</td><td>12.10</td></tr>\n
  <tr><td>Dried Mango 2kg</td><td>21.30</td></tr>\n
</table>\n
<p>Questions? Call ⟨persona fact phone (Identity), unconfirmed⟩ or write to <a href="mailto:⟨persona fact admin_email (Identity), unconfirmed⟩">⟨persona fact ad…
</main>\n
<footer>&copy; ⟨persona fact organisation (Identity), unconfirmed⟩ &middot; ⟨persona fact city (Identity), unconfirmed⟩ &middot; <a href="mailto:⟨persona fact a…
<script src="/assets/js/site.js"></script>\n
</body>\n
</html>\n
```

### tls-plain-http (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 511\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
Reason: You're speaking plain HTTP to an SSL-enabled server port.<br />\n
 Instead use the HTTPS scheme to access this URL, please.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 443</address>\n
</body></html>\n
```

### tls-plain-http10 (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 511\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>400 Bad Request</title>\n
</head><body>\n
<h1>Bad Request</h1>\n
<p>Your browser sent a request that this server could not understand.<br />\n
Reason: You're speaking plain HTTP to an SSL-enabled server port.<br />\n
 Instead use the HTTPS scheme to access this URL, please.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 443</address>\n
</body></html>\n
```

### tls-clienthello-no-sni (10 runs, outcome open by None)

step 1 (Generic):

```text
\x16\x03\x03\x00Y\x02\x00\x00U\x03\x03⟨random Bytes len 5 Binary⟩
⟨random Bytes len 16 Binary⟩
⟨random Bytes len 10 Binary⟩\x01 ⟨random Bytes len 4 Binary⟩
⟨random Bytes len 16 Binary⟩
⟨random Bytes len 12 Binary⟩\xc00\x00\x00
\r\xff\x01\x00\x01\x00\x00\x0b\x00\x04\x03\x00\x01\x02\x16\x03
\x03\x04\x03\x0b\x00\x03\xff\x00\x03\xfc\x00\x03\xf90\x82\x03
\xf50\x82\x02\xdd\xa0\x03\x02\x01\x02\x02\x14<\xaf\xa3:
\x14\\n\x7f\xd3r\xfev}\xb3\x10\t~\xeba\x8e
0\r\x06\t*\x86H\x86\xf7\r\x01\x01\x0b\x05\x000
f1\x0b0\t\x06\x03U\x04\x06\x13\x02GB1\x0f
0\r\x06\x03U\x04\x07\x0c\x06London1
\x1e0\x1c\x06\x03U\x04\n\x0c\x15Northw
ind Trading Ltd1
&0$\x06\x03U\x04\x03\x0c\x1dwww.no
rthwind-trading.
example0\x1e\x17\r26121
4175514Z\x17\r290318
175514Z0f1\x0b0\t\x06\x03U
\x04\x06\x13\x02GB1\x0f0\r\x06\x03U\x04\x07\x0c
\x06London1\x1e0\x1c\x06\x03U\x04\n
\x0c\x15Northwind Trad
ing Ltd1&0$\x06\x03U\x04\x03
\x0c\x1dwww.northwind-
trading.example0
\x82\x01"0\r\x06\t*\x86H\x86\xf7\r\x01\x01\x01
\x05\x00\x03\x82\x01\x0f\x000\x82\x01\n\x02\x82\x01\x01\x00
\xd4;\xdeacD|p; \xe3|\xad\xaf\xa4&
\xef\n\x18\x1a/NL\xce\x8bP\xf9\xc4S\xae\x1d\x01
IR\xb1\x1d\x96\xa1Iv\xcd6\xd8\xafw\xf7\xb5\x87
\xc9C$\x1c\x1e\xba\x1dgH~\xe3\x04.\xd6\x15\x03
\xb5\xfa3\xc0<\xb6\xcc~g\xcd\xd7\nX\x1f\x07\xec
\xa2\xae\x03\x81\x93N\x0c\xbeUt\xb0\x17;\xf0\x996
(\xa6\x00/pnj$\x9f\xfe\xe9\xf8\xfe\xaeV\xe6
\xf9\x11\xbb\xbcc\x11\x1f\x1c\xf3\x90\x8fwh\xd9\xab\x87
\xac\r\x89\xc5\x1c\xec\xeb0\x81\xd7\xe6\xb7\xc2U\x0ev
\xa2\xe7ikJ\xc0b\xb1\x15K\x88\xf7\x9d\xcd\xdb\xdd
\xfc\x17\xffI^\xaa\xf2*\x91\x9f\xbd\xa2\xc3\xd9]\x0c
B\x0e\x8b\xd5>Ar\xca\x1c\xe3\x08\xc67\x86D\xaf
\xb4J\xe9o\x94\xfa^O\xae\x8f[\x07\x9b\x10=$
\xcd\x19\x98\xce\xbe\xb0Vr\xfa\x0f\x94?\x87<A\xe2
}E\xa926\xe1\x9f'-\x1ft\xf0\x84\xdef2
\xa5\x9f\xe2*\xf8f\xed~B\xdb\xa5\xbd\x11\x98\xb3\xdf
\x02\x03\x01\x00\x01\xa3\x81\x9a0\x81\x970C\x06\x03U
\x1d\x11\x04<0:\x82\x1dwww.nort
hwind-trading.ex
ample\x82\x19northwind
-trading.example
0\x0c\x06\x03U\x1d\x13\x01\x01\xff\x04\x020\x000\x0e
\x06\x03U\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x05\xa00\x13
\x06\x03U\x1d%\x04\x0c0\n\x06\x08+\x06\x01\x05\x05
\x07\x03\x010\x1d\x06\x03U\x1d\x0e\x04\x16\x04\x143\xe6
\xb3]\xd5\x1d\xd7\xa0\x0c/6\xa6\xfaN\xa2\x8a:\xb5
\xd2H0\r\x06\t*\x86H\x86\xf7\r\x01\x01\x0b\x05
\x00\x03\x82\x01\x01\x00\n\xb7\xd1g\xb2\xf7\xe3\x1d0\xcb
\x1fY\x07z\xa8\xee\x89E3C\x1d%\xd7\x80\xd4\x0b
\x1b!4ix\x89\x1fg"\xd7(\xd6\x17\xfa,\xf7
v\xdaH\xa5pT\xc7DCV4\x84\xc6\xb6D\x95
r\xa2\x91\x00D\xd5=\x16dc\xb3\t\xfduDA
\xb4\x85\x15\xc6\x9b\x92\x0b>0k\xc8\xa9\xc4\x06\xc1.
\x02\xa5\x19\xc3\x07s7-y\xbf\x8e\x05\xda\x98\xfc\x07
Y\xb2m\xd4\xc4\xac\x05e\xbf\xd8\xcb\xf6\x9c\xb2\x9aR
z{\xea\x9aZ\x825\xf83v `\xbd d\x11
\x98r\x12>Y\xc6\xe1\xe4\xbb\xf7\x87s\x94t_\x9f
\xb50\x1b+A\x1ak\xc7\xc4m\x93\xea1\r7\xf1
\x1f\xd1\x19W\t\xc1\xb4HD\x1a=\x1d\x1c\x07X\xfb
\xdb_\xf0ZP\xc4\xdb\xc0\xa0\xb2\xf3/\xc2\xd5fp
\x8b6B\x08\xff\n\x95U\xe8\xe0\xc9XRN\xf0\x87
}\xb1L\x19\xd3(\x8d\xd1h\xd2#:\xb3B9\xb8
cm\x8d\xb2X\x15\x9c\x8a\x02\xa8@E\x89\xd7\x05\xdc
\xdc''\xe7\xd59\x16\x03\x03\x01,\x0c\x00\x01(\x03
\x00\x1d ⟨random Bytes len 13 Binary⟩
⟨random Bytes len 16 Binary⟩
⟨random Bytes len 3 Binary⟩\x08\x04\x01\x00⟨random Bytes len 9 Binary⟩
⟨random Bytes len 16 Binary⟩
⟨random Bytes len 16 Binary⟩
⟨random Bytes len 16 Binary⟩
⟨random Bytes len 16 Binary⟩
⟨random Bytes len 16 Binary⟩
⟨random Bytes len 16 Binary⟩
⟨random Bytes len 16 Binary⟩
⟨random Bytes len 16 Binary⟩
⟨random Bytes len 16 Binary⟩
⟨random Bytes len 16 Binary⟩
⟨random Bytes len 16 Binary⟩
⟨random Bytes len 16 Binary⟩
⟨random Bytes len 16 Binary⟩
⟨random Bytes len 16 Binary⟩
⟨random Bytes len 16 Binary⟩
⟨random Bytes len 7 Binary⟩\x16\x03\x03\x00\x04\x0e\x00\x00\x00
```

### tls-garbage (10 runs, outcome fin by Server)

step 1 (Empty):

```text
```

### tls-idle (10 runs, outcome timeout by None)

step 0 (Empty):

```text
```

