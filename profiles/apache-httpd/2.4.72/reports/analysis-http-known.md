# Variability analysis — http-known v1

**PASS** — every varying byte is classified.

## Summary

- captures: httpd-2.4.72-A-immediate-20261222T235450Z-f1ab (A immediate, 1030 runs)
- responses: 206, constant segments: 2461, fields: 894, explained issues: 0
- persona-derived: 688
- time-derived: 206

## Fields

| Field | Class | Length | Varies with | Example |
|---|---|---|---|---|
| `get-absent-10-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:51 GMT` |
| `get-absent-10-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-index-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-index-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-index-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-index-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-index-html/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-absent-10-index-html/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-absent-10-index-html/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-index-html/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-index-html/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-index-html/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-index-html/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-index-html/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:51 GMT` |
| `get-close-10-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-10-index-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-index-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-index-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-index-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-index-html/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-close-10-index-html/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-close-10-index-html/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-index-html/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-index-html/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-10-index-html/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-10-index-html/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-index-html/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:51 GMT` |
| `get-ka-10-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-index-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-index-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-index-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-index-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-index-html/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-ka-10-index-html/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-ka-10-index-html/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-index-html/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-index-html/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-index-html/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-10-index-html/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-index-html/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:51 GMT` |
| `head-absent-10-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-10-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:51 GMT` |
| `head-ka-10-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:52 GMT` |
| `get-absent-10-nohost-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-index-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-index-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-index-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-index-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-index-html/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-absent-10-nohost-index-html/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-absent-10-nohost-index-html/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-nohost-index-html/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-nohost-index-html/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-nohost-index-html/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-nohost-index-html/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-nohost-index-html/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:52 GMT` |
| `get-ka-10-nohost-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-nohost-index-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-index-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-index-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-index-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-index-html/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-ka-10-nohost-index-html/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-ka-10-nohost-index-html/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-index-html/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-index-html/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-nohost-index-html/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-10-nohost-index-html/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-index-html/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-nohost-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:52 GMT` |
| `head-absent-10-nohost-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-about-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:52 GMT` |
| `get-absent-10-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-about-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-about-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-about-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-about-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-about-html/1/m0/b16/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-about-html/1/m0/b16/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-about-html/1/m0/b16/2` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-absent-10-about-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-about-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-about-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-about-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-about-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:52 GMT` |
| `get-close-10-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-10-about-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-about-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-about-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-about-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-about-html/1/m0/b16/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-10-about-html/1/m0/b16/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-10-about-html/1/m0/b16/2` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-close-10-about-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-10-about-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-10-about-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-about-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-about-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:52 GMT` |
| `head-absent-10-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-10-about-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:52 GMT` |
| `head-ka-10-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-about-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:53 GMT` |
| `get-absent-10-nohost-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-about-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-about-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-about-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-about-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-about-html/1/m0/b16/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-nohost-about-html/1/m0/b16/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-nohost-about-html/1/m0/b16/2` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-absent-10-nohost-about-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-nohost-about-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-nohost-about-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-nohost-about-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-nohost-about-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:53 GMT` |
| `head-absent-10-nohost-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-contact-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:53 GMT` |
| `get-absent-10-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-contact-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-contact-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-contact-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-contact-html/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-absent-10-contact-html/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-contact-html/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-contact-html/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-contact-html/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-contact-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:53 GMT` |
| `get-close-10-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-10-contact-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-contact-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-contact-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-contact-html/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-close-10-contact-html/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-10-contact-html/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-10-contact-html/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-contact-html/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-contact-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:53 GMT` |
| `get-ka-10-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-contact-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-contact-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-contact-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-contact-html/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-ka-10-contact-html/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-contact-html/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-10-contact-html/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-contact-html/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-contact-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:54 GMT` |
| `head-absent-10-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-10-contact-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:54 GMT` |
| `head-ka-10-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-contact-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:54 GMT` |
| `get-absent-10-nohost-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-contact-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-contact-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-contact-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-contact-html/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-absent-10-nohost-contact-html/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-nohost-contact-html/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-nohost-contact-html/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-nohost-contact-html/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-contact-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:54 GMT` |
| `get-ka-10-nohost-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-nohost-contact-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-contact-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-contact-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-contact-html/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-ka-10-nohost-contact-html/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-nohost-contact-html/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-10-nohost-contact-html/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-contact-html/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-nohost-contact-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:55 GMT` |
| `head-absent-10-nohost-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:55 GMT` |
| `get-absent-10-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-robots-txt/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-10-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:55 GMT` |
| `get-close-10-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-10-robots-txt/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:55 GMT` |
| `get-ka-10-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-robots-txt/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-10-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:55 GMT` |
| `head-absent-10-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-10-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:55 GMT` |
| `head-ka-10-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:56 GMT` |
| `get-absent-10-nohost-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-robots-txt/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-nohost-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:56 GMT` |
| `get-ka-10-nohost-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-nohost-robots-txt/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-10-nohost-robots-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:57 GMT` |
| `head-absent-10-nohost-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-favicon-ico/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:57 GMT` |
| `get-absent-10-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-10-favicon-ico/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:57 GMT` |
| `get-close-10-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-favicon-ico/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:57 GMT` |
| `get-ka-10-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-10-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:57 GMT` |
| `head-absent-10-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-10-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:57 GMT` |
| `head-ka-10-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:58 GMT` |
| `get-absent-10-nohost-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-nohost-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:58 GMT` |
| `get-ka-10-nohost-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-10-nohost-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:58 GMT` |
| `head-absent-10-nohost-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:58 GMT` |
| `get-absent-10-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-sitemap-xml/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-sitemap-xml/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-sitemap-xml/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-sitemap-xml/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:58 GMT` |
| `get-ka-10-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-sitemap-xml/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-sitemap-xml/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-sitemap-xml/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-sitemap-xml/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-10-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:59 GMT` |
| `head-absent-10-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-10-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:54:59 GMT` |
| `head-ka-10-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:00 GMT` |
| `get-absent-10-nohost-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-sitemap-xml/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-nohost-sitemap-xml/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-nohost-sitemap-xml/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-nohost-sitemap-xml/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-nohost-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:00 GMT` |
| `get-ka-10-nohost-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-nohost-sitemap-xml/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-nohost-sitemap-xml/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-nohost-sitemap-xml/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-nohost-sitemap-xml/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-10-nohost-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:00 GMT` |
| `head-absent-10-nohost-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:00 GMT` |
| `get-absent-10-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-well-known-security-txt/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:00 GMT` |
| `get-close-10-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-10-well-known-security-txt/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:00 GMT` |
| `get-ka-10-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-well-known-security-txt/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:01 GMT` |
| `head-absent-10-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-10-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:01 GMT` |
| `head-ka-10-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:02 GMT` |
| `get-absent-10-nohost-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-well-known-security-txt/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:02 GMT` |
| `get-ka-10-nohost-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-nohost-well-known-security-txt/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-nohost-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:02 GMT` |
| `head-absent-10-nohost-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:02 GMT` |
| `get-absent-10-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-10-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:02 GMT` |
| `get-close-10-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:02 GMT` |
| `get-ka-10-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-10-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:03 GMT` |
| `head-absent-10-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:03 GMT` |
| `get-absent-10-nohost-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-nohost-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:03 GMT` |
| `get-ka-10-nohost-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-10-nohost-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:03 GMT` |
| `head-absent-10-nohost-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:03 GMT` |
| `get-absent-10-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-assets-js-site-js/1/m0/b0/0` | persona fact domain (Identity), unconfirmed | 25–25 |  | `northwind-trading.example` |
| `get-close-10-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:03 GMT` |
| `get-close-10-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-10-assets-js-site-js/1/m0/b0/0` | persona fact domain (Identity), unconfirmed | 25–25 |  | `northwind-trading.example` |
| `head-absent-10-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:03 GMT` |
| `head-absent-10-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-10-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:03 GMT` |
| `head-ka-10-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:04 GMT` |
| `get-absent-10-nohost-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-assets-js-site-js/1/m0/b0/0` | persona fact domain (Identity), unconfirmed | 25–25 |  | `northwind-trading.example` |
| `head-absent-10-nohost-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:04 GMT` |
| `head-absent-10-nohost-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:04 GMT` |
| `get-absent-10-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-10-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:04 GMT` |
| `get-close-10-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:04 GMT` |
| `get-ka-10-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-10-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:05 GMT` |
| `head-absent-10-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-10-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:05 GMT` |
| `head-ka-10-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:05 GMT` |
| `get-absent-10-nohost-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-nohost-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:05 GMT` |
| `get-ka-10-nohost-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-10-nohost-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:06 GMT` |
| `head-absent-10-nohost-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:06 GMT` |
| `get-absent-10-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-10-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:06 GMT` |
| `get-close-10-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:06 GMT` |
| `get-ka-10-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-10-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:06 GMT` |
| `head-absent-10-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-10-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:06 GMT` |
| `head-ka-10-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:07 GMT` |
| `get-absent-10-nohost-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-nohost-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:07 GMT` |
| `get-ka-10-nohost-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-10-nohost-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:08 GMT` |
| `head-absent-10-nohost-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:08 GMT` |
| `get-absent-10-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-downloads-terms-txt/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-10-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:08 GMT` |
| `get-close-10-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-10-downloads-terms-txt/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:08 GMT` |
| `get-ka-10-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-downloads-terms-txt/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `head-absent-10-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:08 GMT` |
| `head-absent-10-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-10-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:08 GMT` |
| `head-ka-10-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:09 GMT` |
| `get-absent-10-nohost-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-downloads-terms-txt/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-nohost-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:09 GMT` |
| `get-ka-10-nohost-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-nohost-downloads-terms-txt/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `head-absent-10-nohost-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:10 GMT` |
| `head-absent-10-nohost-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-docs-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:10 GMT` |
| `get-absent-10-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-docs-slash/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-docs-slash/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-docs-slash/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-docs-slash/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-docs-slash/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-docs-slash/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-docs-slash/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-docs-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:10 GMT` |
| `get-close-10-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-10-docs-slash/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-docs-slash/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-docs-slash/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-docs-slash/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-10-docs-slash/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-10-docs-slash/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-docs-slash/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-docs-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:10 GMT` |
| `get-ka-10-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-docs-slash/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-docs-slash/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-docs-slash/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-docs-slash/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-docs-slash/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-10-docs-slash/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-docs-slash/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-docs-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:10 GMT` |
| `head-absent-10-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-10-docs-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:10 GMT` |
| `head-ka-10-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-docs-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:11 GMT` |
| `get-absent-10-nohost-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-docs-slash/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-docs-slash/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-docs-slash/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-docs-slash/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-nohost-docs-slash/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-nohost-docs-slash/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-nohost-docs-slash/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-docs-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:11 GMT` |
| `get-ka-10-nohost-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-nohost-docs-slash/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-docs-slash/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-docs-slash/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-docs-slash/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-nohost-docs-slash/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-10-nohost-docs-slash/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-docs-slash/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-nohost-docs-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:11 GMT` |
| `head-absent-10-nohost-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:11 GMT` |
| `get-absent-10-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-docs-getting-started-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-docs-getting-started-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-docs-getting-started-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-docs-getting-started-html/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-docs-getting-started-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-docs-getting-started-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-docs-getting-started-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-docs-getting-started-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:11 GMT` |
| `get-close-10-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-10-docs-getting-started-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-docs-getting-started-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-docs-getting-started-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-docs-getting-started-html/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-docs-getting-started-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-10-docs-getting-started-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-10-docs-getting-started-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-docs-getting-started-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:11 GMT` |
| `get-ka-10-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-docs-getting-started-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-docs-getting-started-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-docs-getting-started-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-docs-getting-started-html/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-docs-getting-started-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-docs-getting-started-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-10-docs-getting-started-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-docs-getting-started-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:12 GMT` |
| `head-absent-10-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-10-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:12 GMT` |
| `head-ka-10-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:13 GMT` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:13 GMT` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-nohost-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:13 GMT` |
| `head-absent-10-nohost-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-downloads/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:13 GMT` |
| `get-absent-10-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-downloads/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-downloads/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-10-downloads/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:13 GMT` |
| `get-close-10-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-10-downloads/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-10-downloads/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-downloads/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:13 GMT` |
| `get-ka-10-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-downloads/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-downloads/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-10-downloads/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:14 GMT` |
| `head-absent-10-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-ka-10-downloads/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:14 GMT` |
| `head-ka-10-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-nohost-downloads/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:14 GMT` |
| `get-absent-10-nohost-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-nohost-downloads/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-nohost-downloads/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-nohost-downloads/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:14 GMT` |
| `get-ka-10-nohost-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-nohost-downloads/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-nohost-downloads/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-10-nohost-downloads/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:15 GMT` |
| `head-absent-10-nohost-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-downloads-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:15 GMT` |
| `get-absent-10-downloads-slash/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-10-downloads-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:15 GMT` |
| `get-close-10-downloads-slash/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-downloads-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:15 GMT` |
| `get-ka-10-downloads-slash/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-10-downloads-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:16 GMT` |
| `head-ka-10-downloads-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:16 GMT` |
| `get-absent-10-nohost-downloads-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:16 GMT` |
| `get-absent-10-nohost-downloads-slash/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-nohost-downloads-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:16 GMT` |
| `get-ka-10-nohost-downloads-slash/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-10-nohost-downloads-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:17 GMT` |
| `get-absent-10-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:17 GMT` |
| `get-absent-10-downloads-archive-slash/1/m0/b10/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-10-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:17 GMT` |
| `get-close-10-downloads-archive-slash/1/m0/b10/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:17 GMT` |
| `get-ka-10-downloads-archive-slash/1/m0/b10/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-10-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:18 GMT` |
| `head-ka-10-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:18 GMT` |
| `get-absent-10-nohost-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:18 GMT` |
| `get-absent-10-nohost-downloads-archive-slash/1/m0/b10/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-nohost-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:18 GMT` |
| `get-ka-10-nohost-downloads-archive-slash/1/m0/b10/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-10-nohost-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:19 GMT` |
| `options-absent-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:19 GMT` |
| `options-close-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:19 GMT` |
| `options-ka-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:19 GMT` |
| `post-absent-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:20 GMT` |
| `post-absent-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-absent-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-absent-index-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-index-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-index-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-index-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-index-html/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-absent-index-html/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-absent-index-html/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-index-html/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-index-html/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-absent-index-html/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-absent-index-html/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-index-html/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:21 GMT` |
| `post-close-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-index-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-index-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-index-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-index-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-index-html/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-close-index-html/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-close-index-html/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-index-html/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-index-html/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-close-index-html/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-close-index-html/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-index-html/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:21 GMT` |
| `post-ka-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-ka-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-ka-index-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-index-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-index-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-index-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-index-html/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-ka-index-html/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-ka-index-html/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-index-html/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-index-html/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-ka-index-html/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-ka-index-html/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-index-html/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `options-close-about-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:21 GMT` |
| `options-ka-about-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:21 GMT` |
| `post-close-about-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:22 GMT` |
| `post-close-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-about-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-about-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-about-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-about-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-about-html/1/m0/b16/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-close-about-html/1/m0/b16/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-close-about-html/1/m0/b16/2` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-close-about-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-close-about-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-close-about-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-about-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-about-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:22 GMT` |
| `post-ka-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-ka-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-ka-about-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-about-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-about-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-about-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-about-html/1/m0/b16/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-ka-about-html/1/m0/b16/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-ka-about-html/1/m0/b16/2` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-ka-about-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-ka-about-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-ka-about-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-about-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `options-absent-contact-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:22 GMT` |
| `options-close-contact-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:23 GMT` |
| `options-ka-contact-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:23 GMT` |
| `post-absent-contact-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:24 GMT` |
| `post-absent-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-absent-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-absent-contact-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-contact-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-contact-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-contact-html/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-absent-contact-html/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-absent-contact-html/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-absent-contact-html/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-contact-html/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-contact-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:24 GMT` |
| `post-close-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-contact-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-contact-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-contact-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-contact-html/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-close-contact-html/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-close-contact-html/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-close-contact-html/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-contact-html/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-contact-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:24 GMT` |
| `post-ka-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-ka-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-ka-contact-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-contact-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-contact-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-contact-html/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-ka-contact-html/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-ka-contact-html/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-ka-contact-html/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-contact-html/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `options-absent-robots-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:25 GMT` |
| `options-close-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:25 GMT` |
| `options-ka-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:25 GMT` |
| `post-absent-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:26 GMT` |
| `post-absent-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-absent-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-absent-robots-txt/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:27 GMT` |
| `post-close-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-robots-txt/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:27 GMT` |
| `post-ka-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-ka-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-ka-robots-txt/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `options-absent-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:27 GMT` |
| `options-close-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:28 GMT` |
| `options-ka-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:28 GMT` |
| `post-absent-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:28 GMT` |
| `post-absent-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-absent-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:29 GMT` |
| `post-close-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-ka-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:29 GMT` |
| `post-ka-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-ka-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `options-absent-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:30 GMT` |
| `options-close-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:30 GMT` |
| `options-ka-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:30 GMT` |
| `post-absent-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:31 GMT` |
| `post-absent-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-absent-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-absent-sitemap-xml/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-sitemap-xml/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-sitemap-xml/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-sitemap-xml/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:32 GMT` |
| `post-close-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-sitemap-xml/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-sitemap-xml/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-sitemap-xml/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-sitemap-xml/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:32 GMT` |
| `post-ka-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-ka-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-ka-sitemap-xml/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-sitemap-xml/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-sitemap-xml/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-sitemap-xml/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `options-absent-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:32 GMT` |
| `options-close-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:33 GMT` |
| `options-ka-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:33 GMT` |
| `post-absent-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:33 GMT` |
| `post-absent-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-absent-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-absent-well-known-security-txt/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:34 GMT` |
| `post-close-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-well-known-security-txt/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:34 GMT` |
| `post-ka-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-ka-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-ka-well-known-security-txt/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `options-absent-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:35 GMT` |
| `options-close-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:35 GMT` |
| `options-ka-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:35 GMT` |
| `post-absent-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:36 GMT` |
| `post-absent-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-absent-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:36 GMT` |
| `post-close-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-ka-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:36 GMT` |
| `post-ka-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-ka-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `options-absent-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:37 GMT` |
| `options-close-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:38 GMT` |
| `options-ka-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:38 GMT` |
| `post-absent-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:38 GMT` |
| `post-absent-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-absent-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-absent-assets-js-site-js/1/m0/b0/0` | persona fact domain (Identity), unconfirmed | 25–25 |  | `northwind-trading.example` |
| `post-close-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:39 GMT` |
| `post-close-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-assets-js-site-js/1/m0/b0/0` | persona fact domain (Identity), unconfirmed | 25–25 |  | `northwind-trading.example` |
| `post-ka-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:39 GMT` |
| `post-ka-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-ka-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-ka-assets-js-site-js/1/m0/b0/0` | persona fact domain (Identity), unconfirmed | 25–25 |  | `northwind-trading.example` |
| `options-absent-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:39 GMT` |
| `options-close-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:40 GMT` |
| `options-ka-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:40 GMT` |
| `post-absent-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:41 GMT` |
| `post-absent-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-absent-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:41 GMT` |
| `post-close-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-ka-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:41 GMT` |
| `post-ka-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-ka-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `options-absent-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:42 GMT` |
| `options-close-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:42 GMT` |
| `options-ka-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:42 GMT` |
| `post-absent-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:43 GMT` |
| `post-absent-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-absent-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:44 GMT` |
| `post-close-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-ka-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:44 GMT` |
| `post-ka-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-ka-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `options-absent-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:44 GMT` |
| `options-close-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:45 GMT` |
| `options-ka-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:45 GMT` |
| `post-absent-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:46 GMT` |
| `post-absent-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-absent-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-absent-downloads-terms-txt/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-close-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:46 GMT` |
| `post-close-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-downloads-terms-txt/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-ka-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:46 GMT` |
| `post-ka-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-ka-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-ka-downloads-terms-txt/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `options-absent-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:47 GMT` |
| `options-close-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:47 GMT` |
| `options-ka-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:47 GMT` |
| `post-absent-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:48 GMT` |
| `post-absent-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-absent-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-absent-docs-getting-started-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-docs-getting-started-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-docs-getting-started-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-docs-getting-started-html/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-docs-getting-started-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-absent-docs-getting-started-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-absent-docs-getting-started-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-docs-getting-started-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:49 GMT` |
| `post-close-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-docs-getting-started-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-docs-getting-started-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-docs-getting-started-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-docs-getting-started-html/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-docs-getting-started-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-close-docs-getting-started-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-close-docs-getting-started-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-docs-getting-started-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:55:49 GMT` |
| `post-ka-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-ka-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-ka-docs-getting-started-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-docs-getting-started-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-docs-getting-started-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-docs-getting-started-html/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-docs-getting-started-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-ka-docs-getting-started-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-ka-docs-getting-started-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-docs-getting-started-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |

## Templates

### get-absent-10-index-html (5 runs, outcome fin by Server)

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

### get-close-10-index-html (5 runs, outcome fin by Server)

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

### get-ka-10-index-html (5 runs, outcome open by None)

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

### head-absent-10-index-html (5 runs, outcome fin by Server)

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

### head-ka-10-index-html (5 runs, outcome open by None)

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
```

### get-absent-10-nohost-index-html (5 runs, outcome fin by Server)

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

### get-ka-10-nohost-index-html (5 runs, outcome open by None)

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

### head-absent-10-nohost-index-html (5 runs, outcome fin by Server)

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

### get-absent-10-about-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-close-10-about-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### head-absent-10-about-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3d4-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 980\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
```

### head-ka-10-about-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3d4-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 980\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html\r\n
\r\n
```

### get-absent-10-nohost-about-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### head-absent-10-nohost-about-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3d4-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 980\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
```

### get-absent-10-contact-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-close-10-contact-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-ka-10-contact-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "44d-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1101\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### head-absent-10-contact-html (5 runs, outcome fin by Server)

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
```

### head-ka-10-contact-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "44d-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1101\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html\r\n
\r\n
```

### get-absent-10-nohost-contact-html (5 runs, outcome fin by Server)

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

### get-ka-10-nohost-contact-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "44d-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1101\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### head-absent-10-nohost-contact-html (5 runs, outcome fin by Server)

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
```

### get-absent-10-robots-txt (5 runs, outcome fin by Server)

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

### get-close-10-robots-txt (5 runs, outcome fin by Server)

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

### get-ka-10-robots-txt (5 runs, outcome open by None)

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

### head-absent-10-robots-txt (5 runs, outcome fin by Server)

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
```

### head-ka-10-robots-txt (5 runs, outcome open by None)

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
```

### get-absent-10-nohost-robots-txt (5 runs, outcome fin by Server)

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

### get-ka-10-nohost-robots-txt (5 runs, outcome open by None)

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

### head-absent-10-nohost-robots-txt (5 runs, outcome fin by Server)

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
```

### get-absent-10-favicon-ico (5 runs, outcome fin by Server)

step 1 (Http):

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

### get-close-10-favicon-ico (5 runs, outcome fin by Server)

step 1 (Http):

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

### get-ka-10-favicon-ico (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "47e-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1150\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: image/x-icon\r\n
\r\n
\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00 \x00h\x04\x00\x00\x16\x00\x00\x00(\x00\x00\x00\x10\x00\x00\x00 \x00\x00\x00\x01\x00 \x00\x00\x00\x00\x00@\x04\x…
```

### head-absent-10-favicon-ico (5 runs, outcome fin by Server)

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
```

### head-ka-10-favicon-ico (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "47e-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1150\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: image/x-icon\r\n
\r\n
```

### get-absent-10-nohost-favicon-ico (5 runs, outcome fin by Server)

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

### get-ka-10-nohost-favicon-ico (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "47e-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1150\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: image/x-icon\r\n
\r\n
\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00 \x00h\x04\x00\x00\x16\x00\x00\x00(\x00\x00\x00\x10\x00\x00\x00 \x00\x00\x00\x01\x00 \x00\x00\x00\x00\x00@\x04\x…
```

### head-absent-10-nohost-favicon-ico (5 runs, outcome fin by Server)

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
```

### get-absent-10-sitemap-xml (5 runs, outcome fin by Server)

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

### get-ka-10-sitemap-xml (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "17d-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 381\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### head-absent-10-sitemap-xml (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "17d-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 381\r\n
Connection: close\r\n
Content-Type: application/xml\r\n
\r\n
```

### head-ka-10-sitemap-xml (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "17d-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 381\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: application/xml\r\n
\r\n
```

### get-absent-10-nohost-sitemap-xml (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-ka-10-nohost-sitemap-xml (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "17d-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 381\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### head-absent-10-nohost-sitemap-xml (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "17d-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 381\r\n
Connection: close\r\n
Content-Type: application/xml\r\n
\r\n
```

### get-absent-10-well-known-security-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-close-10-well-known-security-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-ka-10-well-known-security-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "6e-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 110\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
Contact: mailto:⟨persona fact admin_email (Identity), unconfirmed⟩\n
Expires: 2027-12-31T23:00:00.000Z\n
Preferred-Languages: en\n
```

### head-absent-10-well-known-security-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "6e-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 110\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
```

### head-ka-10-well-known-security-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "6e-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 110\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
```

### get-absent-10-nohost-well-known-security-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-ka-10-nohost-well-known-security-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "6e-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 110\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
Contact: mailto:⟨persona fact admin_email (Identity), unconfirmed⟩\n
Expires: 2027-12-31T23:00:00.000Z\n
Preferred-Languages: en\n
```

### head-absent-10-nohost-well-known-security-txt (5 runs, outcome fin by Server)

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
```

### get-absent-10-assets-css-site-css (5 runs, outcome fin by Server)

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

### get-close-10-assets-css-site-css (5 runs, outcome fin by Server)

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

### get-ka-10-assets-css-site-css (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "1df-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 479\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### head-absent-10-assets-css-site-css (5 runs, outcome fin by Server)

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
```

### get-absent-10-nohost-assets-css-site-css (5 runs, outcome fin by Server)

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

### get-ka-10-nohost-assets-css-site-css (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "1df-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 479\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### head-absent-10-nohost-assets-css-site-css (5 runs, outcome fin by Server)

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
```

### get-absent-10-assets-js-site-js (5 runs, outcome fin by Server)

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

### get-close-10-assets-js-site-js (5 runs, outcome fin by Server)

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

### head-absent-10-assets-js-site-js (5 runs, outcome fin by Server)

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
```

### head-ka-10-assets-js-site-js (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "78-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 120\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/javascript\r\n
\r\n
```

### get-absent-10-nohost-assets-js-site-js (5 runs, outcome fin by Server)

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

### head-absent-10-nohost-assets-js-site-js (5 runs, outcome fin by Server)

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
```

### get-absent-10-assets-img-logo-svg (5 runs, outcome fin by Server)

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

### get-close-10-assets-img-logo-svg (5 runs, outcome fin by Server)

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

### get-ka-10-assets-img-logo-svg (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "ee-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 238\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: image/svg+xml\r\n
\r\n
<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 40 40"><rect width="40" height="40" rx="6" fill="#1f4e79"/><text x="20" y="27" font-…
```

### head-absent-10-assets-img-logo-svg (5 runs, outcome fin by Server)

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
```

### head-ka-10-assets-img-logo-svg (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "ee-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 238\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: image/svg+xml\r\n
\r\n
```

### get-absent-10-nohost-assets-img-logo-svg (5 runs, outcome fin by Server)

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

### get-ka-10-nohost-assets-img-logo-svg (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "ee-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 238\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: image/svg+xml\r\n
\r\n
<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 40 40"><rect width="40" height="40" rx="6" fill="#1f4e79"/><text x="20" y="27" font-…
```

### head-absent-10-nohost-assets-img-logo-svg (5 runs, outcome fin by Server)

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
```

### get-absent-10-downloads-price-list-2026-csv (5 runs, outcome fin by Server)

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

### get-close-10-downloads-price-list-2026-csv (5 runs, outcome fin by Server)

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

### get-ka-10-downloads-price-list-2026-csv (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "8c-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 140\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/csv\r\n
\r\n
sku,product,price_eur\n
0001,Arabica Supremo 1kg,18.40\n
0002,Assam Breakfast 500g,9.75\n
0003,Sencha Kyoto 250g,12.10\n
0004,Dried Mango 2kg,21.30\n
```

### head-absent-10-downloads-price-list-2026-csv (5 runs, outcome fin by Server)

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
```

### head-ka-10-downloads-price-list-2026-csv (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "8c-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 140\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/csv\r\n
\r\n
```

### get-absent-10-nohost-downloads-price-list-2026-csv (5 runs, outcome fin by Server)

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

### get-ka-10-nohost-downloads-price-list-2026-csv (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "8c-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 140\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/csv\r\n
\r\n
sku,product,price_eur\n
0001,Arabica Supremo 1kg,18.40\n
0002,Assam Breakfast 500g,9.75\n
0003,Sencha Kyoto 250g,12.10\n
0004,Dried Mango 2kg,21.30\n
```

### head-absent-10-nohost-downloads-price-list-2026-csv (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "8c-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 140\r\n
Connection: close\r\n
Content-Type: text/csv\r\n
\r\n
```

### get-absent-10-downloads-terms-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-close-10-downloads-terms-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-ka-10-downloads-terms-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "47-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 71\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
⟨persona fact organisation (Identity), unconfirmed⟩ - general terms of sale.\n
All prices exclude VAT.\n
```

### head-absent-10-downloads-terms-txt (5 runs, outcome fin by Server)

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
```

### head-ka-10-downloads-terms-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "47-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 71\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
```

### get-absent-10-nohost-downloads-terms-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-ka-10-nohost-downloads-terms-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "47-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 71\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
⟨persona fact organisation (Identity), unconfirmed⟩ - general terms of sale.\n
All prices exclude VAT.\n
```

### head-absent-10-nohost-downloads-terms-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "47-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 71\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
```

### get-absent-10-docs-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-close-10-docs-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-ka-10-docs-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3bc-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 956\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### head-absent-10-docs-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3bc-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 956\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
```

### head-ka-10-docs-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3bc-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 956\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html\r\n
\r\n
```

### get-absent-10-nohost-docs-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-ka-10-nohost-docs-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3bc-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 956\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### head-absent-10-nohost-docs-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3bc-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 956\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
```

### get-absent-10-docs-getting-started-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-close-10-docs-getting-started-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-ka-10-docs-getting-started-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3bf-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 959\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### head-absent-10-docs-getting-started-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3bf-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 959\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
```

### head-ka-10-docs-getting-started-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3bf-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 959\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html\r\n
\r\n
```

### get-absent-10-nohost-docs-getting-started-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-ka-10-nohost-docs-getting-started-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3bf-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 959\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### head-absent-10-nohost-docs-getting-started-html (5 runs, outcome fin by Server)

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
```

### get-absent-10-downloads (5 runs, outcome fin by Server)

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

### get-close-10-downloads (5 runs, outcome fin by Server)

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

### get-ka-10-downloads (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/downloads/\r\n
Content-Length: 403\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### head-absent-10-downloads (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/downloads/\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-ka-10-downloads (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/downloads/\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### get-absent-10-nohost-downloads (5 runs, outcome fin by Server)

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

### get-ka-10-nohost-downloads (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/downloads/\r\n
Content-Length: 403\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### head-absent-10-nohost-downloads (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/downloads/\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### get-absent-10-downloads-slash (5 runs, outcome fin by Server)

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

### get-close-10-downloads-slash (5 runs, outcome fin by Server)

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

### get-ka-10-downloads-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 510\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### head-absent-10-downloads-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html;charset=ISO-8859-1\r\n
\r\n
```

### head-ka-10-downloads-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html;charset=ISO-8859-1\r\n
\r\n
```

### get-absent-10-nohost-downloads-slash (5 runs, outcome fin by Server)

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

### get-ka-10-nohost-downloads-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 510\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### head-absent-10-nohost-downloads-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html;charset=ISO-8859-1\r\n
\r\n
```

### get-absent-10-downloads-archive-slash (5 runs, outcome fin by Server)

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

### get-close-10-downloads-archive-slash (5 runs, outcome fin by Server)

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

### get-ka-10-downloads-archive-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 450\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### head-absent-10-downloads-archive-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html;charset=ISO-8859-1\r\n
\r\n
```

### head-ka-10-downloads-archive-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html;charset=ISO-8859-1\r\n
\r\n
```

### get-absent-10-nohost-downloads-archive-slash (5 runs, outcome fin by Server)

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

### get-ka-10-nohost-downloads-archive-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 450\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### head-absent-10-nohost-downloads-archive-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html;charset=ISO-8859-1\r\n
\r\n
```

### options-absent-index-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Content-Type: text/html\r\n
\r\n
```

### options-close-index-html (5 runs, outcome fin by Server)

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

### options-ka-index-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html\r\n
\r\n
```

### post-absent-index-html (5 runs, outcome open by None)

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

### post-close-index-html (5 runs, outcome fin by Server)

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

### post-ka-index-html (5 runs, outcome open by None)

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

### options-close-about-html (5 runs, outcome fin by Server)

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

### options-ka-about-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html\r\n
\r\n
```

### post-close-about-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### post-ka-about-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3d4-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 980\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### options-absent-contact-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Content-Type: text/html\r\n
\r\n
```

### options-close-contact-html (5 runs, outcome fin by Server)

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

### options-ka-contact-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html\r\n
\r\n
```

### post-absent-contact-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "44d-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1101\r\n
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

### post-close-contact-html (5 runs, outcome fin by Server)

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

### post-ka-contact-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "44d-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1101\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### options-absent-robots-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Content-Type: text/plain\r\n
\r\n
```

### options-close-robots-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
```

### options-ka-robots-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
```

### post-absent-robots-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### post-close-robots-txt (5 runs, outcome fin by Server)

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

### post-ka-robots-txt (5 runs, outcome open by None)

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

### options-absent-favicon-ico (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Content-Type: image/x-icon\r\n
\r\n
```

### options-close-favicon-ico (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Connection: close\r\n
Content-Type: image/x-icon\r\n
\r\n
```

### options-ka-favicon-ico (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: image/x-icon\r\n
\r\n
```

### post-absent-favicon-ico (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "47e-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1150\r\n
Content-Type: image/x-icon\r\n
\r\n
\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00 \x00h\x04\x00\x00\x16\x00\x00\x00(\x00\x00\x00\x10\x00\x00\x00 \x00\x00\x00\x01\x00 \x00\x00\x00\x00\x00@\x04\x…
```

### post-close-favicon-ico (5 runs, outcome fin by Server)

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

### post-ka-favicon-ico (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "47e-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1150\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: image/x-icon\r\n
\r\n
\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00 \x00h\x04\x00\x00\x16\x00\x00\x00(\x00\x00\x00\x10\x00\x00\x00 \x00\x00\x00\x01\x00 \x00\x00\x00\x00\x00@\x04\x…
```

### options-absent-sitemap-xml (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Content-Type: application/xml\r\n
\r\n
```

### options-close-sitemap-xml (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Connection: close\r\n
Content-Type: application/xml\r\n
\r\n
```

### options-ka-sitemap-xml (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: application/xml\r\n
\r\n
```

### post-absent-sitemap-xml (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "17d-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 381\r\n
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

### post-close-sitemap-xml (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### post-ka-sitemap-xml (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "17d-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 381\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### options-absent-well-known-security-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Content-Type: text/plain\r\n
\r\n
```

### options-close-well-known-security-txt (5 runs, outcome fin by Server)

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

### options-ka-well-known-security-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
```

### post-absent-well-known-security-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "6e-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 110\r\n
Content-Type: text/plain\r\n
\r\n
Contact: mailto:⟨persona fact admin_email (Identity), unconfirmed⟩\n
Expires: 2027-12-31T23:00:00.000Z\n
Preferred-Languages: en\n
```

### post-close-well-known-security-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### post-ka-well-known-security-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "6e-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 110\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
Contact: mailto:⟨persona fact admin_email (Identity), unconfirmed⟩\n
Expires: 2027-12-31T23:00:00.000Z\n
Preferred-Languages: en\n
```

### options-absent-assets-css-site-css (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Content-Type: text/css\r\n
\r\n
```

### options-close-assets-css-site-css (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Connection: close\r\n
Content-Type: text/css\r\n
\r\n
```

### options-ka-assets-css-site-css (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/css\r\n
\r\n
```

### post-absent-assets-css-site-css (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "1df-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 479\r\n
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

### post-close-assets-css-site-css (5 runs, outcome fin by Server)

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

### post-ka-assets-css-site-css (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "1df-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 479\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### options-absent-assets-js-site-js (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Content-Type: text/javascript\r\n
\r\n
```

### options-close-assets-js-site-js (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Connection: close\r\n
Content-Type: text/javascript\r\n
\r\n
```

### options-ka-assets-js-site-js (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/javascript\r\n
\r\n
```

### post-absent-assets-js-site-js (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "78-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 120\r\n
Content-Type: text/javascript\r\n
\r\n
(function(){var y=document.querySelector('footer');if(y){y.setAttribute('data-site','⟨persona fact domain (Identity), unconfirmed⟩');}})();\n
```

### post-close-assets-js-site-js (5 runs, outcome fin by Server)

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

### post-ka-assets-js-site-js (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "78-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 120\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/javascript\r\n
\r\n
(function(){var y=document.querySelector('footer');if(y){y.setAttribute('data-site','⟨persona fact domain (Identity), unconfirmed⟩');}})();\n
```

### options-absent-assets-img-logo-svg (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Content-Type: image/svg+xml\r\n
\r\n
```

### options-close-assets-img-logo-svg (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Connection: close\r\n
Content-Type: image/svg+xml\r\n
\r\n
```

### options-ka-assets-img-logo-svg (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: image/svg+xml\r\n
\r\n
```

### post-absent-assets-img-logo-svg (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "ee-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 238\r\n
Content-Type: image/svg+xml\r\n
\r\n
<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 40 40"><rect width="40" height="40" rx="6" fill="#1f4e79"/><text x="20" y="27" font-…
```

### post-close-assets-img-logo-svg (5 runs, outcome fin by Server)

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

### post-ka-assets-img-logo-svg (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "ee-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 238\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: image/svg+xml\r\n
\r\n
<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 40 40"><rect width="40" height="40" rx="6" fill="#1f4e79"/><text x="20" y="27" font-…
```

### options-absent-downloads-price-list-2026-csv (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Content-Type: text/csv\r\n
\r\n
```

### options-close-downloads-price-list-2026-csv (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Connection: close\r\n
Content-Type: text/csv\r\n
\r\n
```

### options-ka-downloads-price-list-2026-csv (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/csv\r\n
\r\n
```

### post-absent-downloads-price-list-2026-csv (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "8c-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 140\r\n
Content-Type: text/csv\r\n
\r\n
sku,product,price_eur\n
0001,Arabica Supremo 1kg,18.40\n
0002,Assam Breakfast 500g,9.75\n
0003,Sencha Kyoto 250g,12.10\n
0004,Dried Mango 2kg,21.30\n
```

### post-close-downloads-price-list-2026-csv (5 runs, outcome fin by Server)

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

### post-ka-downloads-price-list-2026-csv (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "8c-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 140\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/csv\r\n
\r\n
sku,product,price_eur\n
0001,Arabica Supremo 1kg,18.40\n
0002,Assam Breakfast 500g,9.75\n
0003,Sencha Kyoto 250g,12.10\n
0004,Dried Mango 2kg,21.30\n
```

### options-absent-downloads-terms-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Content-Type: text/plain\r\n
\r\n
```

### options-close-downloads-terms-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Connection: close\r\n
Content-Type: text/plain\r\n
\r\n
```

### options-ka-downloads-terms-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
```

### post-absent-downloads-terms-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "47-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 71\r\n
Content-Type: text/plain\r\n
\r\n
⟨persona fact organisation (Identity), unconfirmed⟩ - general terms of sale.\n
All prices exclude VAT.\n
```

### post-close-downloads-terms-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### post-ka-downloads-terms-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "47-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 71\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/plain\r\n
\r\n
⟨persona fact organisation (Identity), unconfirmed⟩ - general terms of sale.\n
All prices exclude VAT.\n
```

### options-absent-docs-getting-started-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Content-Type: text/html\r\n
\r\n
```

### options-close-docs-getting-started-html (5 runs, outcome fin by Server)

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

### options-ka-docs-getting-started-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html\r\n
\r\n
```

### post-absent-docs-getting-started-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3bf-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 959\r\n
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

### post-close-docs-getting-started-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### post-ka-docs-getting-started-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3bf-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 959\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

