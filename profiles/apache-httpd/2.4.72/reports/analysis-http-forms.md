# Variability analysis — http-forms v2

**PASS** — every varying byte is classified.

## Summary

- captures: httpd-2.4.72-A-immediate-20261222T212849Z-80b9 (A immediate, 2525 runs)
- responses: 505, constant segments: 6660, fields: 2041, explained issues: 0
- persona-derived: 1544
- time-derived: 497

## Fields

| Field | Class | Length | Varies with | Example |
|---|---|---|---|---|
| `post-absent-cl0-hit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:28:50 GMT` |
| `post-absent-cl0-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-absent-cl0-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-absent-cl0-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-cl0-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-cl0-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-cl0-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-cl0-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-absent-cl0-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-absent-cl0-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-cl0-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-cl0-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-absent-cl0-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-absent-cl0-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-cl0-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-cl0-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:28:50 GMT` |
| `post-absent-cl0-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-cl0-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:28:51 GMT` |
| `post-absent-cl0-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-cl0-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:28:51 GMT` |
| `post-absent-cl0-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-cl0-hit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:28:52 GMT` |
| `post-close-cl0-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-cl0-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-cl0-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-cl0-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-cl0-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-cl0-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-cl0-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-close-cl0-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-close-cl0-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-cl0-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-cl0-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-close-cl0-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-close-cl0-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-cl0-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-cl0-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:28:52 GMT` |
| `post-close-cl0-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-cl0-miss2/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:28:52 GMT` |
| `post-close-cl0-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-cl0-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:28:52 GMT` |
| `post-close-cl0-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-nolength-hit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:28:52 GMT` |
| `post-absent-nolength-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-absent-nolength-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-absent-nolength-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-nolength-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-nolength-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-nolength-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-nolength-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-absent-nolength-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-absent-nolength-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-nolength-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-nolength-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-absent-nolength-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-absent-nolength-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-nolength-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-nolength-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:28:53 GMT` |
| `post-absent-nolength-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-nolength-miss2/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:28:53 GMT` |
| `post-absent-nolength-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-nolength-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:28:54 GMT` |
| `post-absent-nolength-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-nolength-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:28:55 GMT` |
| `post-close-nolength-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-nolength-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-nolength-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-nolength-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-nolength-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-nolength-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-nolength-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-close-nolength-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-close-nolength-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-nolength-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-nolength-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-close-nolength-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-close-nolength-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-nolength-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-nolength-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:28:55 GMT` |
| `post-close-nolength-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-nolength-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:28:55 GMT` |
| `post-close-nolength-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-nolength-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:28:55 GMT` |
| `post-close-nolength-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-huge-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:27 GMT` |
| `post-absent-huge-hit/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-huge-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:27 GMT` |
| `post-absent-huge-miss1/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-huge-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:27 GMT` |
| `post-absent-huge-miss2/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-huge-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:27 GMT` |
| `post-absent-huge-miss3/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-huge-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:27 GMT` |
| `post-close-huge-hit/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-huge-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:27 GMT` |
| `post-close-huge-miss1/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-huge-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:27 GMT` |
| `post-close-huge-miss2/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-huge-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:27 GMT` |
| `post-close-huge-miss3/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-chunked-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:27 GMT` |
| `post-absent-chunked-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-absent-chunked-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-absent-chunked-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-chunked-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-chunked-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-chunked-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-chunked-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-absent-chunked-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-absent-chunked-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-chunked-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-chunked-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-absent-chunked-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-absent-chunked-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-chunked-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-chunked-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:27 GMT` |
| `post-absent-chunked-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-chunked-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:28 GMT` |
| `post-absent-chunked-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-chunked-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:28 GMT` |
| `post-absent-chunked-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-chunked-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:29 GMT` |
| `post-close-chunked-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-chunked-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-chunked-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-chunked-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-chunked-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-chunked-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-chunked-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-close-chunked-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-close-chunked-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-chunked-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-chunked-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-close-chunked-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-close-chunked-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-chunked-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-chunked-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:29 GMT` |
| `post-close-chunked-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-chunked-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:29 GMT` |
| `post-close-chunked-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-chunked-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:29 GMT` |
| `post-close-chunked-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:29 GMT` |
| `get-absent-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-index-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-index-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-index-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-index-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-index-html/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-absent-index-html/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-absent-index-html/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-index-html/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-index-html/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-index-html/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-index-html/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-index-html/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:30 GMT` |
| `get-close-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-index-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-index-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-index-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-index-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-index-html/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-close-index-html/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-close-index-html/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-index-html/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-index-html/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-index-html/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-index-html/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-index-html/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:30 GMT` |
| `get-ka-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-index-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-index-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-index-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-index-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-index-html/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-ka-index-html/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-ka-index-html/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-index-html/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-index-html/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-index-html/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-index-html/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-index-html/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-index-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:30 GMT` |
| `head-absent-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:31 GMT` |
| `head-close-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:31 GMT` |
| `head-ka-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-about-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:31 GMT` |
| `get-absent-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-about-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-about-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-about-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-about-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-about-html/1/m0/b16/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-about-html/1/m0/b16/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-about-html/1/m0/b16/2` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-absent-about-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-about-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-about-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-about-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-about-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:32 GMT` |
| `get-close-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-about-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-about-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-about-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-about-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-about-html/1/m0/b16/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-about-html/1/m0/b16/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-about-html/1/m0/b16/2` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-close-about-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-about-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-about-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-about-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-about-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:32 GMT` |
| `get-ka-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-about-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-about-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-about-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-about-html/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-about-html/1/m0/b16/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-about-html/1/m0/b16/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-about-html/1/m0/b16/2` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-ka-about-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-about-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-about-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-about-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-about-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:33 GMT` |
| `head-absent-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-about-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:33 GMT` |
| `head-close-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-about-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:33 GMT` |
| `head-ka-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-contact-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:34 GMT` |
| `get-absent-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-contact-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-contact-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-contact-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-contact-html/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-absent-contact-html/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-contact-html/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-contact-html/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-contact-html/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-contact-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:34 GMT` |
| `get-close-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-contact-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-contact-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-contact-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-contact-html/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-close-contact-html/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-contact-html/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-contact-html/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-contact-html/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-contact-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:34 GMT` |
| `get-ka-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-contact-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-contact-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-contact-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-contact-html/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-ka-contact-html/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-contact-html/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-contact-html/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-contact-html/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-contact-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:35 GMT` |
| `head-absent-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-contact-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:36 GMT` |
| `head-close-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-contact-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:36 GMT` |
| `head-ka-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:36 GMT` |
| `get-absent-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-robots-txt/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-robots-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:37 GMT` |
| `get-close-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-robots-txt/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-robots-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:37 GMT` |
| `get-ka-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-robots-txt/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:38 GMT` |
| `head-absent-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:38 GMT` |
| `head-close-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:38 GMT` |
| `head-ka-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-favicon-ico/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:39 GMT` |
| `get-absent-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:39 GMT` |
| `get-close-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:39 GMT` |
| `get-ka-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-favicon-ico/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:40 GMT` |
| `head-absent-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-favicon-ico/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:41 GMT` |
| `head-close-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-favicon-ico/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:41 GMT` |
| `head-ka-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:41 GMT` |
| `get-absent-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-sitemap-xml/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-sitemap-xml/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-sitemap-xml/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-sitemap-xml/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:42 GMT` |
| `get-close-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-sitemap-xml/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-sitemap-xml/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-sitemap-xml/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-sitemap-xml/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:42 GMT` |
| `get-ka-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-sitemap-xml/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-sitemap-xml/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-sitemap-xml/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-sitemap-xml/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:42 GMT` |
| `head-absent-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:43 GMT` |
| `head-close-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:43 GMT` |
| `head-ka-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:44 GMT` |
| `get-absent-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-well-known-security-txt/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:44 GMT` |
| `get-close-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-well-known-security-txt/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:44 GMT` |
| `get-ka-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-well-known-security-txt/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:45 GMT` |
| `head-absent-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:45 GMT` |
| `head-close-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:45 GMT` |
| `head-ka-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:46 GMT` |
| `get-absent-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:47 GMT` |
| `get-close-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:47 GMT` |
| `get-ka-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:47 GMT` |
| `head-absent-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:48 GMT` |
| `head-close-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:48 GMT` |
| `head-ka-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:48 GMT` |
| `get-absent-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-assets-js-site-js/1/m0/b0/0` | persona fact domain (Identity), unconfirmed | 25–25 |  | `northwind-trading.example` |
| `get-close-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:49 GMT` |
| `get-close-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-assets-js-site-js/1/m0/b0/0` | persona fact domain (Identity), unconfirmed | 25–25 |  | `northwind-trading.example` |
| `get-ka-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:49 GMT` |
| `get-ka-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-assets-js-site-js/1/m0/b0/0` | persona fact domain (Identity), unconfirmed | 25–25 |  | `northwind-trading.example` |
| `head-absent-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:50 GMT` |
| `head-absent-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:50 GMT` |
| `head-close-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:50 GMT` |
| `head-ka-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:51 GMT` |
| `get-absent-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:51 GMT` |
| `get-close-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:51 GMT` |
| `get-ka-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:52 GMT` |
| `head-absent-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:53 GMT` |
| `head-close-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:53 GMT` |
| `head-ka-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:53 GMT` |
| `get-absent-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:54 GMT` |
| `get-close-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:54 GMT` |
| `get-ka-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:54 GMT` |
| `head-absent-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:55 GMT` |
| `head-close-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:55 GMT` |
| `head-ka-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:56 GMT` |
| `get-absent-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-downloads-terms-txt/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:56 GMT` |
| `get-close-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-downloads-terms-txt/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:56 GMT` |
| `get-ka-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-downloads-terms-txt/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `head-absent-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:57 GMT` |
| `head-absent-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:58 GMT` |
| `head-close-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:58 GMT` |
| `head-ka-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-docs-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:58 GMT` |
| `get-absent-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-docs-slash/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-docs-slash/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-docs-slash/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-docs-slash/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-docs-slash/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-docs-slash/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-docs-slash/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-docs-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:59 GMT` |
| `get-close-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-docs-slash/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-docs-slash/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-docs-slash/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-docs-slash/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-docs-slash/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-docs-slash/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-docs-slash/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-docs-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:59 GMT` |
| `get-ka-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-docs-slash/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-docs-slash/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-docs-slash/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-docs-slash/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-docs-slash/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-docs-slash/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-docs-slash/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-docs-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:29:59 GMT` |
| `head-absent-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-docs-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:00 GMT` |
| `head-close-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-docs-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:00 GMT` |
| `head-ka-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:01 GMT` |
| `get-absent-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-docs-getting-started-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-docs-getting-started-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-docs-getting-started-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-docs-getting-started-html/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-docs-getting-started-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-docs-getting-started-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-docs-getting-started-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-docs-getting-started-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:01 GMT` |
| `get-close-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-docs-getting-started-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-docs-getting-started-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-docs-getting-started-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-docs-getting-started-html/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-docs-getting-started-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-docs-getting-started-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-docs-getting-started-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-docs-getting-started-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:01 GMT` |
| `get-ka-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-docs-getting-started-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-docs-getting-started-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-docs-getting-started-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-docs-getting-started-html/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-docs-getting-started-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-docs-getting-started-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-docs-getting-started-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-docs-getting-started-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:02 GMT` |
| `head-absent-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:02 GMT` |
| `head-close-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:02 GMT` |
| `head-ka-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-downloads/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:03 GMT` |
| `get-absent-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-downloads/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-downloads/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-downloads/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:04 GMT` |
| `get-close-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-downloads/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-downloads/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-downloads/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:04 GMT` |
| `get-ka-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-downloads/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-downloads/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-downloads/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:04 GMT` |
| `head-absent-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-close-downloads/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:05 GMT` |
| `head-close-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-ka-downloads/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:05 GMT` |
| `head-ka-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-downloads-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:05 GMT` |
| `get-absent-downloads-slash/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-downloads-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:06 GMT` |
| `get-close-downloads-slash/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-downloads-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:06 GMT` |
| `get-ka-downloads-slash/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-downloads-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:07 GMT` |
| `head-close-downloads-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:07 GMT` |
| `head-ka-downloads-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:07 GMT` |
| `get-absent-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:08 GMT` |
| `get-absent-downloads-archive-slash/1/m0/b10/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:08 GMT` |
| `get-close-downloads-archive-slash/1/m0/b10/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:08 GMT` |
| `get-ka-downloads-archive-slash/1/m0/b10/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:09 GMT` |
| `head-close-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:10 GMT` |
| `head-ka-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:10 GMT` |
| `get-absent-expect-continue-hit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:10 GMT` |
| `get-absent-expect-continue-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-expect-continue-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-expect-continue-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-expect-continue-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-expect-continue-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-expect-continue-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-expect-continue-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-absent-expect-continue-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-absent-expect-continue-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-expect-continue-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-expect-continue-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-expect-continue-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-expect-continue-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-expect-continue-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-expect-continue-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:10 GMT` |
| `get-absent-expect-continue-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-expect-continue-miss2/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:10 GMT` |
| `get-absent-expect-continue-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-expect-continue-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:10 GMT` |
| `get-absent-expect-continue-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-expect-continue-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:10 GMT` |
| `get-absent-expect-continue-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-expect-continue-dir/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-expect-continue-dir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-expect-continue-hit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:10 GMT` |
| `get-close-expect-continue-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-expect-continue-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-expect-continue-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-expect-continue-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-expect-continue-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-expect-continue-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-expect-continue-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-close-expect-continue-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-close-expect-continue-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-expect-continue-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-expect-continue-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-expect-continue-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-expect-continue-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-expect-continue-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-expect-continue-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:10 GMT` |
| `get-close-expect-continue-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-expect-continue-miss2/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:10 GMT` |
| `get-close-expect-continue-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-expect-continue-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:10 GMT` |
| `get-close-expect-continue-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-expect-continue-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:10 GMT` |
| `get-close-expect-continue-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-expect-continue-dir/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-expect-continue-dir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-expect-continue-hit/1/m1/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:10 GMT` |
| `post-absent-expect-continue-hit/1/m1/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-absent-expect-continue-hit/1/m1/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-absent-expect-continue-hit/1/m1/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-expect-continue-hit/1/m1/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-expect-continue-hit/1/m1/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-expect-continue-hit/1/m1/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-expect-continue-hit/1/m1/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-absent-expect-continue-hit/1/m1/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-absent-expect-continue-hit/1/m1/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-expect-continue-hit/1/m1/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-expect-continue-hit/1/m1/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-absent-expect-continue-hit/1/m1/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-absent-expect-continue-hit/1/m1/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-expect-continue-hit/1/m1/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-expect-continue-miss1/1/m1/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:11 GMT` |
| `post-absent-expect-continue-miss1/1/m1/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-expect-continue-miss2/1/m1/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:11 GMT` |
| `post-absent-expect-continue-miss2/1/m1/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-expect-continue-miss3/1/m1/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:12 GMT` |
| `post-absent-expect-continue-miss3/1/m1/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-expect-continue-dir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `post-absent-expect-continue-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-expect-continue-dir/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-expect-continue-dir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-expect-continue-hit/1/m1/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `post-close-expect-continue-hit/1/m1/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-expect-continue-hit/1/m1/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-expect-continue-hit/1/m1/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-expect-continue-hit/1/m1/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-expect-continue-hit/1/m1/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-expect-continue-hit/1/m1/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-expect-continue-hit/1/m1/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-close-expect-continue-hit/1/m1/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-close-expect-continue-hit/1/m1/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-expect-continue-hit/1/m1/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-expect-continue-hit/1/m1/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-close-expect-continue-hit/1/m1/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-close-expect-continue-hit/1/m1/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-expect-continue-hit/1/m1/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-expect-continue-miss1/1/m1/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `post-close-expect-continue-miss1/1/m1/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-expect-continue-miss2/1/m1/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `post-close-expect-continue-miss2/1/m1/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-expect-continue-miss3/1/m1/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `post-close-expect-continue-miss3/1/m1/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-expect-continue-dir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `post-close-expect-continue-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-expect-continue-dir/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-expect-continue-dir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-expect-unknown-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-expect-unknown-hit/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-expect-unknown-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-expect-unknown-miss1/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-expect-unknown-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-expect-unknown-miss2/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-expect-unknown-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-expect-unknown-miss3/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-expect-unknown-dir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-expect-unknown-dir/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-expect-unknown-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-close-expect-unknown-hit/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-expect-unknown-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-close-expect-unknown-miss1/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-expect-unknown-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-close-expect-unknown-miss2/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-expect-unknown-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-close-expect-unknown-miss3/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-expect-unknown-dir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-close-expect-unknown-dir/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-expect-unknown-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `post-absent-expect-unknown-hit/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-expect-unknown-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `post-absent-expect-unknown-miss1/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-expect-unknown-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `post-absent-expect-unknown-miss2/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-expect-unknown-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `post-absent-expect-unknown-miss3/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-expect-unknown-dir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `post-absent-expect-unknown-dir/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-expect-unknown-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `post-close-expect-unknown-hit/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-expect-unknown-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `post-close-expect-unknown-miss1/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-expect-unknown-miss2/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `post-close-expect-unknown-miss2/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-expect-unknown-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `post-close-expect-unknown-miss3/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-expect-unknown-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `post-close-expect-unknown-dir/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-nohost-hit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-nohost-hit/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-nohost-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-nohost-miss1/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-nohost-miss2/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-nohost-miss2/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-nohost-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-nohost-miss3/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-nohost-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-nohost-dir/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-nohost-err/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-nohost-err/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-nohost-hit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-close-nohost-hit/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-nohost-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-close-nohost-miss1/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-nohost-miss2/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-close-nohost-miss2/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-nohost-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-close-nohost-miss3/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-nohost-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-close-nohost-dir/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-nohost-err/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-close-nohost-err/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-emptyhost-hit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-emptyhost-hit/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-emptyhost-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-emptyhost-miss1/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-emptyhost-miss2/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-emptyhost-miss2/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-emptyhost-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-emptyhost-miss3/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-emptyhost-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-emptyhost-dir/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-emptyhost-err/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-emptyhost-err/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-emptyhost-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-close-emptyhost-hit/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-emptyhost-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-close-emptyhost-miss1/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-emptyhost-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-close-emptyhost-miss2/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-emptyhost-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-close-emptyhost-miss3/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-emptyhost-dir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-close-emptyhost-dir/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-emptyhost-err/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-close-emptyhost-err/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-otherhost-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-otherhost-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-otherhost-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-otherhost-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-otherhost-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-otherhost-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-otherhost-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-otherhost-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-absent-otherhost-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-absent-otherhost-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-otherhost-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-otherhost-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-otherhost-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-otherhost-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-otherhost-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-otherhost-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:13 GMT` |
| `get-absent-otherhost-miss2/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:14 GMT` |
| `get-absent-otherhost-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:15 GMT` |
| `get-absent-otherhost-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:15 GMT` |
| `get-absent-otherhost-err/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:16 GMT` |
| `get-close-otherhost-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:16 GMT` |
| `get-close-otherhost-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-otherhost-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-otherhost-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-otherhost-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-otherhost-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-otherhost-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-otherhost-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-close-otherhost-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-close-otherhost-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-otherhost-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-otherhost-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-otherhost-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-otherhost-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-otherhost-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-otherhost-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:16 GMT` |
| `get-close-otherhost-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:16 GMT` |
| `get-close-otherhost-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:16 GMT` |
| `get-close-otherhost-dir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:16 GMT` |
| `get-close-otherhost-err/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:16 GMT` |
| `get-absent-iphost-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:16 GMT` |
| `get-absent-iphost-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-iphost-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-iphost-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-iphost-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-iphost-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-iphost-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-iphost-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-absent-iphost-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-absent-iphost-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-iphost-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-iphost-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-iphost-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-iphost-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-iphost-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-iphost-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:16 GMT` |
| `get-absent-iphost-miss2/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:17 GMT` |
| `get-absent-iphost-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:18 GMT` |
| `get-absent-iphost-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:18 GMT` |
| `get-absent-iphost-err/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:19 GMT` |
| `get-close-iphost-hit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:19 GMT` |
| `get-close-iphost-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-iphost-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-iphost-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-iphost-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-iphost-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-iphost-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-iphost-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-close-iphost-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-close-iphost-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-iphost-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-iphost-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-iphost-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-iphost-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-iphost-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-iphost-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:19 GMT` |
| `get-close-iphost-miss2/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:19 GMT` |
| `get-close-iphost-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:19 GMT` |
| `get-close-iphost-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:19 GMT` |
| `get-close-iphost-err/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:19 GMT` |
| `head-absent-nohost-hit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:19 GMT` |
| `head-absent-nohost-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:19 GMT` |
| `head-absent-nohost-miss2/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:19 GMT` |
| `head-absent-nohost-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:19 GMT` |
| `head-absent-iphost-hit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:19 GMT` |
| `head-absent-iphost-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-iphost-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-iphost-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:19 GMT` |
| `head-absent-iphost-miss2/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:20 GMT` |
| `head-absent-iphost-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:21 GMT` |
| `get-absent-10-nohost-hit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:21 GMT` |
| `get-absent-10-nohost-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-nohost-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-absent-10-nohost-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-absent-10-nohost-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-nohost-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-nohost-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-nohost-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-nohost-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-nohost-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-nohost-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:21 GMT` |
| `get-absent-10-nohost-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-nohost-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:21 GMT` |
| `get-absent-10-nohost-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-nohost-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:21 GMT` |
| `get-absent-10-nohost-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-nohost-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:21 GMT` |
| `get-ka-10-nohost-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-nohost-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-ka-10-nohost-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-ka-10-nohost-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-nohost-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-10-nohost-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:22 GMT` |
| `get-ka-10-nohost-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-nohost-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:22 GMT` |
| `get-ka-10-nohost-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-nohost-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:23 GMT` |
| `get-ka-10-nohost-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-10-nohost-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:24 GMT` |
| `head-absent-10-nohost-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-10-nohost-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:24 GMT` |
| `head-absent-10-nohost-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:24 GMT` |
| `head-absent-10-nohost-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:24 GMT` |
| `head-ka-10-nohost-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:24 GMT` |
| `head-ka-10-nohost-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-nohost-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-10-nohost-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:24 GMT` |
| `head-ka-10-nohost-miss2/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:25 GMT` |
| `head-ka-10-nohost-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:25 GMT` |
| `get-absent-11-hit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:26 GMT` |
| `get-absent-11-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-11-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-11-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-11-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-11-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-11-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-11-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-absent-11-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-absent-11-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-11-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-11-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-11-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-11-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-11-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-11-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:27 GMT` |
| `get-absent-11-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-11-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:27 GMT` |
| `get-absent-11-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-11-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:28 GMT` |
| `get-absent-11-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-11-dir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-absent-11-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-11-dir/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-11-dir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-11-err/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-absent-11-err/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-hit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-absent-10-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-10-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-absent-10-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-absent-10-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-absent-10-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-miss2/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-absent-10-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-absent-10-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-absent-10-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-dir/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-dir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-err/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-absent-10-err/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-11-hit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-close-11-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-11-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-11-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-11-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-11-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-11-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-11-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-close-11-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-close-11-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-11-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-11-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-11-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-11-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-11-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-11-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-close-11-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-11-miss2/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-close-11-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-11-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-close-11-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-11-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-close-11-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-11-dir/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-11-dir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-11-err/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-close-11-err/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-10-hit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-close-10-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-10-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-close-10-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-close-10-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-10-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-10-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-close-10-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-10-miss2/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-close-10-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-10-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-close-10-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-10-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-close-10-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-10-dir/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-10-dir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-10-err/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-close-10-err/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-11-hit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:29 GMT` |
| `get-ka-11-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-11-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-11-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-11-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-11-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-11-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-11-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-ka-11-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-ka-11-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-11-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-11-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-11-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-11-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-11-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-11-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:30 GMT` |
| `get-ka-11-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-11-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:30 GMT` |
| `get-ka-11-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-11-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:31 GMT` |
| `get-ka-11-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-11-dir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:32 GMT` |
| `get-ka-11-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-11-dir/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-11-dir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-11-err/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:32 GMT` |
| `get-ka-11-err/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-hit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:32 GMT` |
| `get-ka-10-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-10-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-ka-10-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-ka-10-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-10-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:33 GMT` |
| `get-ka-10-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:33 GMT` |
| `get-ka-10-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:34 GMT` |
| `get-ka-10-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-dir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:35 GMT` |
| `get-ka-10-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-dir/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-dir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-err/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:35 GMT` |
| `get-ka-10-err/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-11-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:35 GMT` |
| `head-absent-11-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-11-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-11-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:36 GMT` |
| `head-absent-11-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:36 GMT` |
| `head-absent-11-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:37 GMT` |
| `head-absent-11-dir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-absent-11-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-11-err/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-absent-10-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-absent-10-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-10-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-absent-10-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-absent-10-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-absent-10-dir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-absent-10-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-10-err/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-close-11-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-close-11-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-11-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-11-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-close-11-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-close-11-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-close-11-dir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-close-11-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-close-11-err/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-close-10-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-close-10-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-10-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-10-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-close-10-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-close-10-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-close-10-dir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-close-10-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-close-10-err/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-ka-11-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:38 GMT` |
| `head-ka-11-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-11-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-11-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:39 GMT` |
| `head-ka-11-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:39 GMT` |
| `head-ka-11-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:40 GMT` |
| `head-ka-11-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:41 GMT` |
| `head-ka-11-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-ka-11-err/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:41 GMT` |
| `head-ka-10-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:41 GMT` |
| `head-ka-10-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-10-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:42 GMT` |
| `head-ka-10-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:42 GMT` |
| `head-ka-10-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:43 GMT` |
| `head-ka-10-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:44 GMT` |
| `head-ka-10-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-ka-10-err/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:44 GMT` |
| `post-absent-11-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:44 GMT` |
| `post-absent-11-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-absent-11-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-absent-11-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-11-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-11-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-11-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-11-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-absent-11-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-absent-11-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-11-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-11-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-absent-11-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-absent-11-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-11-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-11-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:45 GMT` |
| `post-absent-11-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-11-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:46 GMT` |
| `post-absent-11-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-11-miss3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:46 GMT` |
| `post-absent-11-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-11-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-absent-11-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-11-dir/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-11-dir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-11-err/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-absent-11-err/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-10-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-absent-10-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-absent-10-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-absent-10-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-10-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-10-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-10-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-absent-10-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-absent-10-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-absent-10-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-10-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-10-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-absent-10-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-absent-10-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-10-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-absent-10-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-absent-10-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-10-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-absent-10-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-10-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-absent-10-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-10-dir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-absent-10-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-10-dir/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-10-dir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-absent-10-err/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-absent-10-err/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-11-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-close-11-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-11-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-11-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-11-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-11-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-11-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-11-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-close-11-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-close-11-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-11-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-11-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-close-11-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-close-11-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-11-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-11-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-close-11-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-11-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-close-11-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-11-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-close-11-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-11-dir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-close-11-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-11-dir/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-11-dir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-11-err/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-close-11-err/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-10-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-close-10-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-close-10-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-close-10-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-10-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-10-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-10-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-close-10-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-close-10-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-close-10-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-10-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-10-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-close-10-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-close-10-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-10-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-close-10-miss1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-close-10-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-10-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-close-10-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-10-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-close-10-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-10-dir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-close-10-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-10-dir/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-10-dir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-close-10-err/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-close-10-err/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-11-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:47 GMT` |
| `post-ka-11-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-ka-11-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-ka-11-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-11-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-11-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-11-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-11-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-ka-11-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-ka-11-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-11-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-11-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-ka-11-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-ka-11-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-11-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-11-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:48 GMT` |
| `post-ka-11-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-11-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:49 GMT` |
| `post-ka-11-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-11-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:49 GMT` |
| `post-ka-11-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-11-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:50 GMT` |
| `post-ka-11-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-11-dir/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-11-dir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-11-err/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:50 GMT` |
| `post-ka-11-err/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-10-hit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:50 GMT` |
| `post-ka-10-hit/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `post-ka-10-hit/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `post-ka-10-hit/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-10-hit/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-10-hit/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-10-hit/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `post-ka-10-hit/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `post-ka-10-hit/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `post-ka-10-hit/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-10-hit/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-10-hit/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `post-ka-10-hit/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `post-ka-10-hit/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-10-hit/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `post-ka-10-miss1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:51 GMT` |
| `post-ka-10-miss1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-10-miss2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:52 GMT` |
| `post-ka-10-miss2/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-10-miss3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:52 GMT` |
| `post-ka-10-miss3/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-10-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:53 GMT` |
| `post-ka-10-dir/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-10-dir/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-10-dir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `post-ka-10-err/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:53 GMT` |
| `post-ka-10-err/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-11-err2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:53 GMT` |
| `get-absent-11-err2/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-11-err3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:53 GMT` |
| `get-absent-11-err3/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-err2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:53 GMT` |
| `get-absent-10-err2/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-err3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:53 GMT` |
| `get-absent-10-err3/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-11-err2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:53 GMT` |
| `get-close-11-err2/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-11-err3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:53 GMT` |
| `get-close-11-err3/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-10-err2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:53 GMT` |
| `get-close-10-err2/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-10-err3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:53 GMT` |
| `get-close-10-err3/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-11-err2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:53 GMT` |
| `get-ka-11-err2/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-11-err3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:53 GMT` |
| `get-ka-11-err3/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-err2/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:53 GMT` |
| `get-ka-10-err2/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-err3/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:53 GMT` |
| `get-ka-10-err3/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-root-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:53 GMT` |
| `get-absent-root-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-root-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-root-query-pair/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-root-query-pair/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-root-query-pair/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-root-query-pair/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-root-query-pair/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-absent-root-query-pair/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-absent-root-query-pair/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-root-query-pair/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-root-query-pair/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-root-query-pair/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-root-query-pair/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-root-query-pair/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-root-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:54 GMT` |
| `get-close-root-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-root-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-root-query-pair/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-root-query-pair/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-root-query-pair/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-root-query-pair/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-root-query-pair/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-close-root-query-pair/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-close-root-query-pair/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-root-query-pair/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-root-query-pair/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-root-query-pair/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-root-query-pair/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-root-query-pair/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-root-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:54 GMT` |
| `get-ka-root-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-root-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-root-query-pair/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-root-query-pair/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-root-query-pair/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-root-query-pair/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-root-query-pair/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-ka-root-query-pair/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-ka-root-query-pair/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-root-query-pair/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-root-query-pair/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-root-query-pair/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-root-query-pair/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-root-query-pair/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-root-query-word/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:55 GMT` |
| `get-close-root-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-root-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-root-query-word/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-root-query-word/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-root-query-word/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-root-query-word/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-root-query-word/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-close-root-query-word/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-close-root-query-word/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-root-query-word/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-root-query-word/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-root-query-word/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-root-query-word/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-root-query-word/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-root-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:55 GMT` |
| `head-absent-root-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-root-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-root-query-word/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:55 GMT` |
| `head-close-root-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-root-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-root-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:55 GMT` |
| `head-ka-root-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-root-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-docs-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:56 GMT` |
| `get-absent-docs-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-docs-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-docs-query-pair/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-docs-query-pair/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-docs-query-pair/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-docs-query-pair/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-docs-query-pair/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-docs-query-pair/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-docs-query-pair/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-docs-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:56 GMT` |
| `get-close-docs-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-docs-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-docs-query-pair/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-docs-query-pair/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-docs-query-pair/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-docs-query-pair/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-docs-query-pair/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-docs-query-pair/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-docs-query-pair/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-docs-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:56 GMT` |
| `get-ka-docs-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-docs-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-docs-query-pair/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-docs-query-pair/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-docs-query-pair/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-docs-query-pair/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-docs-query-pair/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-docs-query-pair/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-docs-query-pair/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-docs-query-word/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:57 GMT` |
| `get-close-docs-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-docs-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-docs-query-word/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-docs-query-word/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-docs-query-word/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-docs-query-word/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-docs-query-word/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-docs-query-word/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-docs-query-word/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-docs-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:57 GMT` |
| `head-absent-docs-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-docs-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-docs-query-word/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:58 GMT` |
| `head-close-docs-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-docs-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-docs-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:58 GMT` |
| `head-ka-docs-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-docs-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-index-html-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:58 GMT` |
| `get-absent-index-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-index-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-index-html-query-pair/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-index-html-query-pair/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-index-html-query-pair/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-index-html-query-pair/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-index-html-query-pair/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-absent-index-html-query-pair/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-absent-index-html-query-pair/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-index-html-query-pair/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-index-html-query-pair/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-index-html-query-pair/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-index-html-query-pair/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-index-html-query-pair/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-index-html-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:59 GMT` |
| `get-close-index-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-index-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-index-html-query-pair/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-index-html-query-pair/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-index-html-query-pair/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-index-html-query-pair/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-index-html-query-pair/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-close-index-html-query-pair/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-close-index-html-query-pair/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-index-html-query-pair/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-index-html-query-pair/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-index-html-query-pair/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-index-html-query-pair/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-index-html-query-pair/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-index-html-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:30:59 GMT` |
| `get-ka-index-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-index-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-index-html-query-pair/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-index-html-query-pair/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-index-html-query-pair/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-index-html-query-pair/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-index-html-query-pair/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-ka-index-html-query-pair/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-ka-index-html-query-pair/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-index-html-query-pair/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-index-html-query-pair/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-index-html-query-pair/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-index-html-query-pair/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-index-html-query-pair/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-index-html-query-word/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:00 GMT` |
| `get-close-index-html-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-index-html-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-index-html-query-word/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-index-html-query-word/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-index-html-query-word/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-index-html-query-word/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-index-html-query-word/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-close-index-html-query-word/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-close-index-html-query-word/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-index-html-query-word/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-index-html-query-word/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-index-html-query-word/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-index-html-query-word/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-index-html-query-word/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-index-html-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:00 GMT` |
| `head-absent-index-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-index-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-index-html-query-word/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:00 GMT` |
| `head-close-index-html-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-index-html-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-index-html-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:00 GMT` |
| `head-ka-index-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-index-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-about-html-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:01 GMT` |
| `get-absent-about-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-about-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-about-html-query-pair/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-about-html-query-pair/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-about-html-query-pair/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-about-html-query-pair/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-about-html-query-pair/1/m0/b16/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-about-html-query-pair/1/m0/b16/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-about-html-query-pair/1/m0/b16/2` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-absent-about-html-query-pair/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-about-html-query-pair/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-about-html-query-pair/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-about-html-query-pair/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-about-html-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:01 GMT` |
| `get-close-about-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-about-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-about-html-query-pair/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-about-html-query-pair/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-about-html-query-pair/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-about-html-query-pair/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-about-html-query-pair/1/m0/b16/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-about-html-query-pair/1/m0/b16/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-about-html-query-pair/1/m0/b16/2` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-close-about-html-query-pair/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-about-html-query-pair/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-about-html-query-pair/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-about-html-query-pair/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-about-html-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:01 GMT` |
| `get-ka-about-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-about-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-about-html-query-pair/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-about-html-query-pair/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-about-html-query-pair/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-about-html-query-pair/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-about-html-query-pair/1/m0/b16/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-about-html-query-pair/1/m0/b16/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-about-html-query-pair/1/m0/b16/2` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-ka-about-html-query-pair/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-about-html-query-pair/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-about-html-query-pair/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-about-html-query-pair/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-about-html-query-word/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:02 GMT` |
| `get-close-about-html-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-about-html-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-about-html-query-word/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-about-html-query-word/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-about-html-query-word/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-about-html-query-word/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-about-html-query-word/1/m0/b16/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-about-html-query-word/1/m0/b16/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-about-html-query-word/1/m0/b16/2` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-close-about-html-query-word/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-about-html-query-word/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-about-html-query-word/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-about-html-query-word/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-about-html-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:02 GMT` |
| `head-absent-about-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-about-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-about-html-query-word/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:03 GMT` |
| `head-close-about-html-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-about-html-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-about-html-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:03 GMT` |
| `head-ka-about-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-about-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-contact-html-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:03 GMT` |
| `get-absent-contact-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-contact-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-contact-html-query-pair/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-contact-html-query-pair/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-contact-html-query-pair/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-contact-html-query-pair/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-absent-contact-html-query-pair/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-contact-html-query-pair/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-contact-html-query-pair/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-contact-html-query-pair/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-contact-html-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:04 GMT` |
| `get-close-contact-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-contact-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-contact-html-query-pair/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-contact-html-query-pair/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-contact-html-query-pair/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-contact-html-query-pair/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-close-contact-html-query-pair/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-contact-html-query-pair/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-contact-html-query-pair/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-contact-html-query-pair/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-contact-html-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:04 GMT` |
| `get-ka-contact-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-contact-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-contact-html-query-pair/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-contact-html-query-pair/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-contact-html-query-pair/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-contact-html-query-pair/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-ka-contact-html-query-pair/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-contact-html-query-pair/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-contact-html-query-pair/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-contact-html-query-pair/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-contact-html-query-word/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:04 GMT` |
| `get-close-contact-html-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-contact-html-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-contact-html-query-word/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-contact-html-query-word/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-contact-html-query-word/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-contact-html-query-word/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-close-contact-html-query-word/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-contact-html-query-word/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-contact-html-query-word/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-contact-html-query-word/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-contact-html-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:04 GMT` |
| `head-absent-contact-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-contact-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-contact-html-query-word/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:05 GMT` |
| `head-close-contact-html-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-contact-html-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-contact-html-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:05 GMT` |
| `head-ka-contact-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-contact-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-robots-txt-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:06 GMT` |
| `get-absent-robots-txt-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-robots-txt-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-robots-txt-query-pair/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-robots-txt-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:06 GMT` |
| `get-close-robots-txt-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-robots-txt-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-robots-txt-query-pair/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-robots-txt-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:06 GMT` |
| `get-ka-robots-txt-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-robots-txt-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-robots-txt-query-pair/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-robots-txt-query-word/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:07 GMT` |
| `get-close-robots-txt-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-robots-txt-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-robots-txt-query-word/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-robots-txt-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:07 GMT` |
| `head-absent-robots-txt-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-robots-txt-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-robots-txt-query-word/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:07 GMT` |
| `head-close-robots-txt-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-robots-txt-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-robots-txt-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:07 GMT` |
| `head-ka-robots-txt-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-robots-txt-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-favicon-ico-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:08 GMT` |
| `get-absent-favicon-ico-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-favicon-ico-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-favicon-ico-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:09 GMT` |
| `get-close-favicon-ico-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-favicon-ico-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-favicon-ico-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:09 GMT` |
| `get-ka-favicon-ico-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-favicon-ico-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-favicon-ico-query-word/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:09 GMT` |
| `get-close-favicon-ico-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-favicon-ico-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-favicon-ico-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:09 GMT` |
| `head-absent-favicon-ico-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-favicon-ico-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-favicon-ico-query-word/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:10 GMT` |
| `head-close-favicon-ico-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-favicon-ico-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-favicon-ico-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:10 GMT` |
| `head-ka-favicon-ico-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-favicon-ico-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-sitemap-xml-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:10 GMT` |
| `get-absent-sitemap-xml-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-sitemap-xml-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-sitemap-xml-query-pair/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-sitemap-xml-query-pair/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-sitemap-xml-query-pair/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-sitemap-xml-query-pair/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-sitemap-xml-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:11 GMT` |
| `get-close-sitemap-xml-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-sitemap-xml-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-sitemap-xml-query-pair/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-sitemap-xml-query-pair/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-sitemap-xml-query-pair/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-sitemap-xml-query-pair/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-sitemap-xml-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:11 GMT` |
| `get-ka-sitemap-xml-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-sitemap-xml-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-sitemap-xml-query-pair/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-sitemap-xml-query-pair/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-sitemap-xml-query-pair/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-sitemap-xml-query-pair/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-sitemap-xml-query-word/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:12 GMT` |
| `get-close-sitemap-xml-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-sitemap-xml-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-sitemap-xml-query-word/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-sitemap-xml-query-word/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-sitemap-xml-query-word/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-sitemap-xml-query-word/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-sitemap-xml-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:12 GMT` |
| `head-absent-sitemap-xml-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-sitemap-xml-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-sitemap-xml-query-word/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:12 GMT` |
| `head-close-sitemap-xml-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-sitemap-xml-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-sitemap-xml-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:12 GMT` |
| `head-ka-sitemap-xml-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-sitemap-xml-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-well-known-security-txt-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:13 GMT` |
| `get-absent-well-known-security-txt-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-well-known-security-txt-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-well-known-security-txt-query-pair/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-well-known-security-txt-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:14 GMT` |
| `get-close-well-known-security-txt-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-well-known-security-txt-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-well-known-security-txt-query-pair/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-well-known-security-txt-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:14 GMT` |
| `get-ka-well-known-security-txt-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-well-known-security-txt-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-well-known-security-txt-query-pair/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-well-known-security-txt-query-word/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:14 GMT` |
| `get-close-well-known-security-txt-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-well-known-security-txt-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-well-known-security-txt-query-word/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-well-known-security-txt-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:14 GMT` |
| `head-absent-well-known-security-txt-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-well-known-security-txt-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-well-known-security-txt-query-word/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:15 GMT` |
| `head-close-well-known-security-txt-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-well-known-security-txt-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-well-known-security-txt-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:15 GMT` |
| `head-ka-well-known-security-txt-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-well-known-security-txt-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-assets-css-site-css-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:15 GMT` |
| `get-absent-assets-css-site-css-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-assets-css-site-css-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-assets-css-site-css-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:16 GMT` |
| `get-close-assets-css-site-css-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-assets-css-site-css-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-assets-css-site-css-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:16 GMT` |
| `get-ka-assets-css-site-css-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-assets-css-site-css-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-assets-css-site-css-query-word/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:17 GMT` |
| `get-close-assets-css-site-css-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-assets-css-site-css-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-assets-css-site-css-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:17 GMT` |
| `head-absent-assets-css-site-css-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-assets-css-site-css-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-assets-css-site-css-query-word/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:17 GMT` |
| `head-close-assets-css-site-css-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-assets-css-site-css-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-assets-css-site-css-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:17 GMT` |
| `head-ka-assets-css-site-css-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-assets-css-site-css-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-assets-js-site-js-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:18 GMT` |
| `get-absent-assets-js-site-js-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-assets-js-site-js-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-assets-js-site-js-query-pair/1/m0/b0/0` | persona fact domain (Identity), unconfirmed | 25–25 |  | `northwind-trading.example` |
| `get-close-assets-js-site-js-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:18 GMT` |
| `get-close-assets-js-site-js-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-assets-js-site-js-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-assets-js-site-js-query-pair/1/m0/b0/0` | persona fact domain (Identity), unconfirmed | 25–25 |  | `northwind-trading.example` |
| `get-ka-assets-js-site-js-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:18 GMT` |
| `get-ka-assets-js-site-js-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-assets-js-site-js-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-assets-js-site-js-query-pair/1/m0/b0/0` | persona fact domain (Identity), unconfirmed | 25–25 |  | `northwind-trading.example` |
| `get-close-assets-js-site-js-query-word/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:19 GMT` |
| `get-close-assets-js-site-js-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-assets-js-site-js-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-assets-js-site-js-query-word/1/m0/b0/0` | persona fact domain (Identity), unconfirmed | 25–25 |  | `northwind-trading.example` |
| `head-absent-assets-js-site-js-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:19 GMT` |
| `head-absent-assets-js-site-js-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-assets-js-site-js-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-assets-js-site-js-query-word/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:20 GMT` |
| `head-close-assets-js-site-js-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-assets-js-site-js-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-assets-js-site-js-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:20 GMT` |
| `head-ka-assets-js-site-js-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-assets-js-site-js-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-assets-img-logo-svg-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:20 GMT` |
| `get-absent-assets-img-logo-svg-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-assets-img-logo-svg-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-assets-img-logo-svg-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:21 GMT` |
| `get-close-assets-img-logo-svg-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-assets-img-logo-svg-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-assets-img-logo-svg-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:21 GMT` |
| `get-ka-assets-img-logo-svg-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-assets-img-logo-svg-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-assets-img-logo-svg-query-word/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:21 GMT` |
| `get-close-assets-img-logo-svg-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-assets-img-logo-svg-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-assets-img-logo-svg-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:21 GMT` |
| `head-absent-assets-img-logo-svg-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-assets-img-logo-svg-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-assets-img-logo-svg-query-word/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:22 GMT` |
| `head-close-assets-img-logo-svg-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-assets-img-logo-svg-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-assets-img-logo-svg-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:22 GMT` |
| `head-ka-assets-img-logo-svg-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-assets-img-logo-svg-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-downloads-price-list-2026-csv-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:23 GMT` |
| `get-absent-downloads-price-list-2026-csv-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-downloads-price-list-2026-csv-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-downloads-price-list-2026-csv-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:23 GMT` |
| `get-close-downloads-price-list-2026-csv-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-downloads-price-list-2026-csv-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-downloads-price-list-2026-csv-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:23 GMT` |
| `get-ka-downloads-price-list-2026-csv-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-downloads-price-list-2026-csv-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-downloads-price-list-2026-csv-query-word/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:24 GMT` |
| `get-close-downloads-price-list-2026-csv-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-downloads-price-list-2026-csv-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-absent-downloads-price-list-2026-csv-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:24 GMT` |
| `head-absent-downloads-price-list-2026-csv-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-downloads-price-list-2026-csv-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-downloads-price-list-2026-csv-query-word/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:24 GMT` |
| `head-close-downloads-price-list-2026-csv-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-downloads-price-list-2026-csv-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-downloads-price-list-2026-csv-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:24 GMT` |
| `head-ka-downloads-price-list-2026-csv-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-downloads-price-list-2026-csv-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-downloads-terms-txt-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:25 GMT` |
| `get-absent-downloads-terms-txt-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-downloads-terms-txt-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-downloads-terms-txt-query-pair/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-downloads-terms-txt-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:26 GMT` |
| `get-close-downloads-terms-txt-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-downloads-terms-txt-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-downloads-terms-txt-query-pair/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-downloads-terms-txt-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:26 GMT` |
| `get-ka-downloads-terms-txt-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-downloads-terms-txt-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-downloads-terms-txt-query-pair/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-downloads-terms-txt-query-word/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:26 GMT` |
| `get-close-downloads-terms-txt-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-downloads-terms-txt-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-downloads-terms-txt-query-word/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `head-absent-downloads-terms-txt-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:26 GMT` |
| `head-absent-downloads-terms-txt-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-downloads-terms-txt-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-downloads-terms-txt-query-word/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:27 GMT` |
| `head-close-downloads-terms-txt-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-downloads-terms-txt-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-downloads-terms-txt-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:27 GMT` |
| `head-ka-downloads-terms-txt-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-downloads-terms-txt-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-docs-getting-started-html-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:27 GMT` |
| `get-absent-docs-getting-started-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-docs-getting-started-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-docs-getting-started-html-query-pair/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-docs-getting-started-html-query-pair/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-docs-getting-started-html-query-pair/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-docs-getting-started-html-query-pair/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-docs-getting-started-html-query-pair/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-docs-getting-started-html-query-pair/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-docs-getting-started-html-query-pair/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-docs-getting-started-html-query-pair/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-docs-getting-started-html-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:28 GMT` |
| `get-close-docs-getting-started-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-docs-getting-started-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-docs-getting-started-html-query-pair/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-docs-getting-started-html-query-pair/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-docs-getting-started-html-query-pair/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-docs-getting-started-html-query-pair/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-docs-getting-started-html-query-pair/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-docs-getting-started-html-query-pair/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-docs-getting-started-html-query-pair/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-docs-getting-started-html-query-pair/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-docs-getting-started-html-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:28 GMT` |
| `get-ka-docs-getting-started-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-docs-getting-started-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-docs-getting-started-html-query-pair/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-docs-getting-started-html-query-pair/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-docs-getting-started-html-query-pair/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-docs-getting-started-html-query-pair/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-docs-getting-started-html-query-pair/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-docs-getting-started-html-query-pair/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-docs-getting-started-html-query-pair/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-docs-getting-started-html-query-pair/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-docs-getting-started-html-query-word/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:29 GMT` |
| `get-close-docs-getting-started-html-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-docs-getting-started-html-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-close-docs-getting-started-html-query-word/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-docs-getting-started-html-query-word/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-docs-getting-started-html-query-word/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-docs-getting-started-html-query-word/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-docs-getting-started-html-query-word/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-docs-getting-started-html-query-word/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-docs-getting-started-html-query-word/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-docs-getting-started-html-query-word/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-docs-getting-started-html-query-pair/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:29 GMT` |
| `head-absent-docs-getting-started-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-docs-getting-started-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-close-docs-getting-started-html-query-word/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:29 GMT` |
| `head-close-docs-getting-started-html-query-word/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-close-docs-getting-started-html-query-word/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `head-ka-docs-getting-started-html-query-pair/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:29 GMT` |
| `head-ka-docs-getting-started-html-query-pair/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-docs-getting-started-html-query-pair/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-spelled-encoded-letter/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:30 GMT` |
| `get-absent-spelled-encoded-letter/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-spelled-encoded-letter/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-spelled-encoded-letter/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-spelled-encoded-letter/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:31 GMT` |
| `get-ka-spelled-encoded-letter/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-spelled-encoded-letter/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-spelled-encoded-letter/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-spelled-encoded-dot/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:31 GMT` |
| `get-absent-spelled-encoded-dot/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-spelled-encoded-dot/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-spelled-encoded-dot/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-spelled-encoded-dot/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:32 GMT` |
| `get-ka-spelled-encoded-dot/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-spelled-encoded-dot/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-spelled-encoded-dot/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-spelled-upper/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:32 GMT` |
| `get-absent-spelled-upper/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-spelled-upper/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-spelled-upper/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-spelled-upper/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:33 GMT` |
| `get-ka-spelled-upper/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-spelled-upper/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-spelled-upper/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-spelled-capital/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:34 GMT` |
| `get-absent-spelled-capital/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-spelled-capital/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-spelled-capital/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-spelled-capital/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:34 GMT` |
| `get-ka-spelled-capital/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-spelled-capital/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-spelled-capital/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-spelled-dot-segment/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:35 GMT` |
| `get-absent-spelled-dot-segment/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-spelled-dot-segment/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-spelled-dot-segment/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-spelled-dot-segment/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:35 GMT` |
| `get-ka-spelled-dot-segment/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-spelled-dot-segment/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-spelled-dot-segment/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-spelled-double-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:36 GMT` |
| `get-absent-spelled-double-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-spelled-double-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-spelled-double-slash/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-spelled-double-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:37 GMT` |
| `get-ka-spelled-double-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-spelled-double-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-spelled-double-slash/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-spelled-dot-dot/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:37 GMT` |
| `get-absent-spelled-dot-dot/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-spelled-dot-dot/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-spelled-dot-dot/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-spelled-dot-dot/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:38 GMT` |
| `get-ka-spelled-dot-dot/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-spelled-dot-dot/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-spelled-dot-dot/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-spelled-encoded-dots/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:38 GMT` |
| `get-absent-spelled-encoded-dots/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-spelled-encoded-dots/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-spelled-encoded-dots/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-spelled-encoded-dots/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:39 GMT` |
| `get-ka-spelled-encoded-dots/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-spelled-encoded-dots/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-spelled-encoded-dots/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-spelled-encoded-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:40 GMT` |
| `get-absent-spelled-encoded-slash/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-spelled-encoded-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:40 GMT` |
| `get-ka-spelled-encoded-slash/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-spelled-inner-slashes/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:41 GMT` |
| `get-absent-spelled-inner-slashes/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-spelled-inner-slashes/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-spelled-inner-slashes/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-spelled-inner-slashes/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-spelled-inner-slashes/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-spelled-inner-slashes/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-spelled-inner-slashes/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-spelled-inner-slashes/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-spelled-inner-slashes/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-spelled-inner-slashes/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-spelled-inner-slashes/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:41 GMT` |
| `get-ka-spelled-inner-slashes/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-spelled-inner-slashes/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-spelled-inner-slashes/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-spelled-inner-slashes/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-spelled-inner-slashes/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-spelled-inner-slashes/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-spelled-inner-slashes/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-spelled-inner-slashes/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-spelled-inner-slashes/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-spelled-inner-slashes/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-spelled-directory-query/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:42 GMT` |
| `get-absent-spelled-directory-query/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-spelled-directory-query/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-spelled-directory-query/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-spelled-directory-query/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:43 GMT` |
| `get-ka-spelled-directory-query/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-spelled-directory-query/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-spelled-directory-query/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-spelled-absolute/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:43 GMT` |
| `get-absent-spelled-absolute/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-spelled-absolute/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-spelled-absolute/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-spelled-absolute/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:44 GMT` |
| `get-ka-spelled-absolute/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-spelled-absolute/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-spelled-absolute/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-spelled-absolute-root/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:44 GMT` |
| `get-absent-spelled-absolute-root/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-spelled-absolute-root/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-absent-spelled-absolute-root/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-spelled-absolute-root/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-spelled-absolute-root/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-spelled-absolute-root/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-spelled-absolute-root/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-absent-spelled-absolute-root/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-absent-spelled-absolute-root/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-spelled-absolute-root/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-spelled-absolute-root/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-spelled-absolute-root/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-spelled-absolute-root/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-spelled-absolute-root/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-spelled-absolute-root/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 21:31:45 GMT` |
| `get-ka-spelled-absolute-root/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-spelled-absolute-root/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `get-ka-spelled-absolute-root/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-spelled-absolute-root/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-spelled-absolute-root/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-spelled-absolute-root/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-spelled-absolute-root/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `get-ka-spelled-absolute-root/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-ka-spelled-absolute-root/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-spelled-absolute-root/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-spelled-absolute-root/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-spelled-absolute-root/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-spelled-absolute-root/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-spelled-absolute-root/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |

## Templates

### post-absent-cl0-hit (5 runs, outcome open by None)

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

### post-absent-cl0-miss1 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### post-absent-cl0-miss2 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### post-absent-cl0-miss3 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### post-close-cl0-hit (5 runs, outcome fin by Server)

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

### post-close-cl0-miss1 (5 runs, outcome fin by Server)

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

### post-close-cl0-miss2 (5 runs, outcome fin by Server)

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

### post-close-cl0-miss3 (5 runs, outcome fin by Server)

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

### post-absent-nolength-hit (5 runs, outcome open by None)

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

### post-absent-nolength-miss1 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### post-absent-nolength-miss2 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### post-absent-nolength-miss3 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### post-close-nolength-hit (5 runs, outcome fin by Server)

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

### post-close-nolength-miss1 (5 runs, outcome fin by Server)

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

### post-close-nolength-miss2 (5 runs, outcome fin by Server)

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

### post-close-nolength-miss3 (5 runs, outcome fin by Server)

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

### post-absent-large-hit (5 runs, outcome timeout by None)

step 1 (Empty):

```text
```

### post-absent-large-miss1 (5 runs, outcome timeout by None)

step 1 (Empty):

```text
```

### post-absent-large-miss2 (5 runs, outcome timeout by None)

step 1 (Empty):

```text
```

### post-absent-large-miss3 (5 runs, outcome timeout by None)

step 1 (Empty):

```text
```

### post-close-large-hit (5 runs, outcome timeout by None)

step 1 (Empty):

```text
```

### post-close-large-miss1 (5 runs, outcome timeout by None)

step 1 (Empty):

```text
```

### post-close-large-miss2 (5 runs, outcome timeout by None)

step 1 (Empty):

```text
```

### post-close-large-miss3 (5 runs, outcome timeout by None)

step 1 (Empty):

```text
```

### post-absent-huge-hit (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 413 Request Entity Too Large\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>413 Request Entity Too Large</title>\n
</head><body>\n
<h1>Request Entity Too Large</h1>\n
The requested resource does not allow request data with POST requests, or the amount of data provided in\n
the request exceeds the capacity limit.\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-absent-huge-miss1 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 413 Request Entity Too Large\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>413 Request Entity Too Large</title>\n
</head><body>\n
<h1>Request Entity Too Large</h1>\n
The requested resource does not allow request data with POST requests, or the amount of data provided in\n
the request exceeds the capacity limit.\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-absent-huge-miss2 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 413 Request Entity Too Large\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>413 Request Entity Too Large</title>\n
</head><body>\n
<h1>Request Entity Too Large</h1>\n
The requested resource does not allow request data with POST requests, or the amount of data provided in\n
the request exceeds the capacity limit.\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-absent-huge-miss3 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 413 Request Entity Too Large\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>413 Request Entity Too Large</title>\n
</head><body>\n
<h1>Request Entity Too Large</h1>\n
The requested resource does not allow request data with POST requests, or the amount of data provided in\n
the request exceeds the capacity limit.\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-close-huge-hit (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 413 Request Entity Too Large\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>413 Request Entity Too Large</title>\n
</head><body>\n
<h1>Request Entity Too Large</h1>\n
The requested resource does not allow request data with POST requests, or the amount of data provided in\n
the request exceeds the capacity limit.\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-close-huge-miss1 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 413 Request Entity Too Large\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>413 Request Entity Too Large</title>\n
</head><body>\n
<h1>Request Entity Too Large</h1>\n
The requested resource does not allow request data with POST requests, or the amount of data provided in\n
the request exceeds the capacity limit.\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-close-huge-miss2 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 413 Request Entity Too Large\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>413 Request Entity Too Large</title>\n
</head><body>\n
<h1>Request Entity Too Large</h1>\n
The requested resource does not allow request data with POST requests, or the amount of data provided in\n
the request exceeds the capacity limit.\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-close-huge-miss3 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 413 Request Entity Too Large\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>413 Request Entity Too Large</title>\n
</head><body>\n
<h1>Request Entity Too Large</h1>\n
The requested resource does not allow request data with POST requests, or the amount of data provided in\n
the request exceeds the capacity limit.\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-absent-chunked-hit (5 runs, outcome open by None)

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

### post-absent-chunked-miss1 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### post-absent-chunked-miss2 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### post-absent-chunked-miss3 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### post-close-chunked-hit (5 runs, outcome fin by Server)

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

### post-close-chunked-miss1 (5 runs, outcome fin by Server)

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

### post-close-chunked-miss2 (5 runs, outcome fin by Server)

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

### post-close-chunked-miss3 (5 runs, outcome fin by Server)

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

### get-absent-index-html (5 runs, outcome open by None)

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

### get-close-index-html (5 runs, outcome fin by Server)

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

### get-ka-index-html (5 runs, outcome open by None)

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

### head-absent-index-html (5 runs, outcome open by None)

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
```

### head-close-index-html (5 runs, outcome fin by Server)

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

### head-ka-index-html (5 runs, outcome open by None)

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

### get-absent-about-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3d4-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 980\r\n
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

### get-close-about-html (5 runs, outcome fin by Server)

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

### get-ka-about-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### head-absent-about-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3d4-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 980\r\n
Content-Type: text/html\r\n
\r\n
```

### head-close-about-html (5 runs, outcome fin by Server)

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
```

### head-ka-about-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-contact-html (5 runs, outcome open by None)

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

### get-close-contact-html (5 runs, outcome fin by Server)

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

### get-ka-contact-html (5 runs, outcome open by None)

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

### head-absent-contact-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "44d-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1101\r\n
Content-Type: text/html\r\n
\r\n
```

### head-close-contact-html (5 runs, outcome fin by Server)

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
```

### head-ka-contact-html (5 runs, outcome open by None)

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
```

### get-absent-robots-txt (5 runs, outcome open by None)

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

### get-close-robots-txt (5 runs, outcome fin by Server)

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

### get-ka-robots-txt (5 runs, outcome open by None)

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

### head-absent-robots-txt (5 runs, outcome open by None)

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
```

### head-close-robots-txt (5 runs, outcome fin by Server)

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

### head-ka-robots-txt (5 runs, outcome open by None)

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

### get-absent-favicon-ico (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "47e-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1150\r\n
Content-Type: image/x-icon\r\n
\r\n
\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00 \x00h\x04\x00\x00\x16\x00\x00\x00(\x00\x00\x00\x10\x00\x00\x00 \x00\x00\x00\x01\x00 \x00\x00\x00\x00\x00@\x04\x…
```

### get-close-favicon-ico (5 runs, outcome fin by Server)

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

### get-ka-favicon-ico (5 runs, outcome open by None)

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

### head-absent-favicon-ico (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "47e-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1150\r\n
Content-Type: image/x-icon\r\n
\r\n
```

### head-close-favicon-ico (5 runs, outcome fin by Server)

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
```

### head-ka-favicon-ico (5 runs, outcome open by None)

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
```

### get-absent-sitemap-xml (5 runs, outcome open by None)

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

### get-close-sitemap-xml (5 runs, outcome fin by Server)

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

### get-ka-sitemap-xml (5 runs, outcome open by None)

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

### head-absent-sitemap-xml (5 runs, outcome open by None)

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
```

### head-close-sitemap-xml (5 runs, outcome fin by Server)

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

### head-ka-sitemap-xml (5 runs, outcome open by None)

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

### get-absent-well-known-security-txt (5 runs, outcome open by None)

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

### get-close-well-known-security-txt (5 runs, outcome fin by Server)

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

### get-ka-well-known-security-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### head-absent-well-known-security-txt (5 runs, outcome open by None)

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
```

### head-close-well-known-security-txt (5 runs, outcome fin by Server)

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

### head-ka-well-known-security-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-assets-css-site-css (5 runs, outcome open by None)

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

### get-close-assets-css-site-css (5 runs, outcome fin by Server)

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

### get-ka-assets-css-site-css (5 runs, outcome open by None)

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

### head-absent-assets-css-site-css (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "1df-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 479\r\n
Content-Type: text/css\r\n
\r\n
```

### head-close-assets-css-site-css (5 runs, outcome fin by Server)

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

### head-ka-assets-css-site-css (5 runs, outcome open by None)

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
```

### get-absent-assets-js-site-js (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "78-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 120\r\n
Content-Type: text/javascript\r\n
\r\n
(function(){var y=document.querySelector('footer');if(y){y.setAttribute('data-site','⟨persona fact domain (Identity), unconfirmed⟩');}})();\n
```

### get-close-assets-js-site-js (5 runs, outcome fin by Server)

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

### get-ka-assets-js-site-js (5 runs, outcome open by None)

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

### head-absent-assets-js-site-js (5 runs, outcome open by None)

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
```

### head-close-assets-js-site-js (5 runs, outcome fin by Server)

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

### head-ka-assets-js-site-js (5 runs, outcome open by None)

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

### get-absent-assets-img-logo-svg (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "ee-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 238\r\n
Content-Type: image/svg+xml\r\n
\r\n
<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 40 40"><rect width="40" height="40" rx="6" fill="#1f4e79"/><text x="20" y="27" font-…
```

### get-close-assets-img-logo-svg (5 runs, outcome fin by Server)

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

### get-ka-assets-img-logo-svg (5 runs, outcome open by None)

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

### head-absent-assets-img-logo-svg (5 runs, outcome open by None)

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
```

### head-close-assets-img-logo-svg (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "ee-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 238\r\n
Connection: close\r\n
Content-Type: image/svg+xml\r\n
\r\n
```

### head-ka-assets-img-logo-svg (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-absent-downloads-price-list-2026-csv (5 runs, outcome open by None)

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

### get-close-downloads-price-list-2026-csv (5 runs, outcome fin by Server)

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
sku,product,price_eur\n
0001,Arabica Supremo 1kg,18.40\n
0002,Assam Breakfast 500g,9.75\n
0003,Sencha Kyoto 250g,12.10\n
0004,Dried Mango 2kg,21.30\n
```

### get-ka-downloads-price-list-2026-csv (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### head-absent-downloads-price-list-2026-csv (5 runs, outcome open by None)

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
```

### head-close-downloads-price-list-2026-csv (5 runs, outcome fin by Server)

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

### head-ka-downloads-price-list-2026-csv (5 runs, outcome open by None)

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

### get-absent-downloads-terms-txt (5 runs, outcome open by None)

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

### get-close-downloads-terms-txt (5 runs, outcome fin by Server)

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

### get-ka-downloads-terms-txt (5 runs, outcome open by None)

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
⟨persona fact organisation (Identity), unconfirmed⟩ - general terms of sale.\n
All prices exclude VAT.\n
```

### head-absent-downloads-terms-txt (5 runs, outcome open by None)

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
```

### head-close-downloads-terms-txt (5 runs, outcome fin by Server)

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

### head-ka-downloads-terms-txt (5 runs, outcome open by None)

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
```

### get-absent-docs-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3bc-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 956\r\n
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

### get-close-docs-slash (5 runs, outcome fin by Server)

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

### get-ka-docs-slash (5 runs, outcome open by None)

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

### head-absent-docs-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3bc-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 956\r\n
Content-Type: text/html\r\n
\r\n
```

### head-close-docs-slash (5 runs, outcome fin by Server)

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
```

### head-ka-docs-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-docs-getting-started-html (5 runs, outcome open by None)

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

### get-close-docs-getting-started-html (5 runs, outcome fin by Server)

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

### get-ka-docs-getting-started-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### head-absent-docs-getting-started-html (5 runs, outcome open by None)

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
```

### head-close-docs-getting-started-html (5 runs, outcome fin by Server)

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

### head-ka-docs-getting-started-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-downloads (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/downloads/\r\n
Content-Length: 403\r\n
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

### get-close-downloads (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-ka-downloads (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### head-absent-downloads (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/downloads/\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-close-downloads (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/downloads/\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-ka-downloads (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/downloads/\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### get-absent-downloads-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 510\r\n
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

### get-close-downloads-slash (5 runs, outcome fin by Server)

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

### get-ka-downloads-slash (5 runs, outcome open by None)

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

### head-absent-downloads-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Type: text/html;charset=ISO-8859-1\r\n
\r\n
```

### head-close-downloads-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html;charset=ISO-8859-1\r\n
\r\n
```

### head-ka-downloads-slash (5 runs, outcome open by None)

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

### get-absent-downloads-archive-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 450\r\n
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

### get-close-downloads-archive-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-ka-downloads-archive-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### head-absent-downloads-archive-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Type: text/html;charset=ISO-8859-1\r\n
\r\n
```

### head-close-downloads-archive-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html;charset=ISO-8859-1\r\n
\r\n
```

### head-ka-downloads-archive-slash (5 runs, outcome open by None)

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

### get-absent-expect-continue-hit (5 runs, outcome fin by Server)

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

### get-absent-expect-continue-miss1 (5 runs, outcome fin by Server)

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

### get-absent-expect-continue-miss2 (5 runs, outcome fin by Server)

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

### get-absent-expect-continue-miss3 (5 runs, outcome fin by Server)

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

### get-absent-expect-continue-dir (5 runs, outcome fin by Server)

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

### get-close-expect-continue-hit (5 runs, outcome fin by Server)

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

### get-close-expect-continue-miss1 (5 runs, outcome fin by Server)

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

### get-close-expect-continue-miss2 (5 runs, outcome fin by Server)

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

### get-close-expect-continue-miss3 (5 runs, outcome fin by Server)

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

### get-close-expect-continue-dir (5 runs, outcome fin by Server)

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

### post-absent-expect-continue-hit (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 100 Continue\r\n
\r\n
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

### post-absent-expect-continue-miss1 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 100 Continue\r\n
\r\n
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### post-absent-expect-continue-miss2 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 100 Continue\r\n
\r\n
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### post-absent-expect-continue-miss3 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 100 Continue\r\n
\r\n
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### post-absent-expect-continue-dir (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### post-close-expect-continue-hit (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 100 Continue\r\n
\r\n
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

### post-close-expect-continue-miss1 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 100 Continue\r\n
\r\n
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

### post-close-expect-continue-miss2 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 100 Continue\r\n
\r\n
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

### post-close-expect-continue-miss3 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 100 Continue\r\n
\r\n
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

### post-close-expect-continue-dir (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-absent-expect-unknown-hit (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### get-absent-expect-unknown-miss1 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### get-absent-expect-unknown-miss2 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### get-absent-expect-unknown-miss3 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### get-absent-expect-unknown-dir (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### get-close-expect-unknown-hit (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### get-close-expect-unknown-miss1 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### get-close-expect-unknown-miss2 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### get-close-expect-unknown-miss3 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### get-close-expect-unknown-dir (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-absent-expect-unknown-hit (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-absent-expect-unknown-miss1 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-absent-expect-unknown-miss2 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-absent-expect-unknown-miss3 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-absent-expect-unknown-dir (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-close-expect-unknown-hit (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-close-expect-unknown-miss1 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-close-expect-unknown-miss2 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-close-expect-unknown-miss3 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### post-close-expect-unknown-dir (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 417 Expectation Failed\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 509\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>417 Expectation Failed</title>\n
</head><body>\n
<h1>Expectation Failed</h1>\n
<p>The expectation given in the Expect request-header\n
field could not be met by this server.\n
The client sent<pre>\n
    Expect: x-unknown\n
</pre>\n
</p><p>Only the 100-continue expectation is supported.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### get-absent-nohost-hit (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-nohost-miss1 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-nohost-miss2 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-nohost-miss3 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-nohost-dir (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-nohost-err (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-close-nohost-hit (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-close-nohost-miss1 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-close-nohost-miss2 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-close-nohost-miss3 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-close-nohost-dir (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-close-nohost-err (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-emptyhost-hit (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-emptyhost-miss1 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-emptyhost-miss2 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-emptyhost-miss3 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-emptyhost-dir (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-emptyhost-err (5 runs, outcome fin by Server)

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

### get-close-emptyhost-hit (5 runs, outcome fin by Server)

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

### get-close-emptyhost-miss1 (5 runs, outcome fin by Server)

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

### get-close-emptyhost-miss2 (5 runs, outcome fin by Server)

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

### get-close-emptyhost-miss3 (5 runs, outcome fin by Server)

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

### get-close-emptyhost-dir (5 runs, outcome fin by Server)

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

### get-close-emptyhost-err (5 runs, outcome fin by Server)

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

### get-absent-otherhost-hit (5 runs, outcome open by None)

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

### get-absent-otherhost-miss1 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 332\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>404 Not Found</title>\n
</head><body>\n
<h1>Not Found</h1>\n
<p>The requested URL was not found on this server.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at other.example.net Port 80</address>\n
</body></html>\n
```

### get-absent-otherhost-miss2 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 332\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>404 Not Found</title>\n
</head><body>\n
<h1>Not Found</h1>\n
<p>The requested URL was not found on this server.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at other.example.net Port 80</address>\n
</body></html>\n
```

### get-absent-otherhost-miss3 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 332\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>404 Not Found</title>\n
</head><body>\n
<h1>Not Found</h1>\n
<p>The requested URL was not found on this server.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at other.example.net Port 80</address>\n
</body></html>\n
```

### get-absent-otherhost-dir (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://other.example.net/docs/\r\n
Content-Length: 374\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>301 Moved Permanently</title>\n
</head><body>\n
<h1>Moved Permanently</h1>\n
<p>The document has moved <a href="http://other.example.net/docs/">here</a>.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at other.example.net Port 80</address>\n
</body></html>\n
```

### get-absent-otherhost-err (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 362\r\n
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
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at other.example.net Port 80</address>\n
</body></html>\n
```

### get-close-otherhost-hit (5 runs, outcome fin by Server)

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

### get-close-otherhost-miss1 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 332\r\n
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
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at other.example.net Port 80</address>\n
</body></html>\n
```

### get-close-otherhost-miss2 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 332\r\n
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
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at other.example.net Port 80</address>\n
</body></html>\n
```

### get-close-otherhost-miss3 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 332\r\n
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
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at other.example.net Port 80</address>\n
</body></html>\n
```

### get-close-otherhost-dir (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://other.example.net/docs/\r\n
Content-Length: 374\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>301 Moved Permanently</title>\n
</head><body>\n
<h1>Moved Permanently</h1>\n
<p>The document has moved <a href="http://other.example.net/docs/">here</a>.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at other.example.net Port 80</address>\n
</body></html>\n
```

### get-close-otherhost-err (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 362\r\n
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
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at other.example.net Port 80</address>\n
</body></html>\n
```

### get-absent-iphost-hit (5 runs, outcome open by None)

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

### get-absent-iphost-miss1 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 325\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>404 Not Found</title>\n
</head><body>\n
<h1>Not Found</h1>\n
<p>The requested URL was not found on this server.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at 192.0.2.10 Port 80</address>\n
</body></html>\n
```

### get-absent-iphost-miss2 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 325\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>404 Not Found</title>\n
</head><body>\n
<h1>Not Found</h1>\n
<p>The requested URL was not found on this server.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at 192.0.2.10 Port 80</address>\n
</body></html>\n
```

### get-absent-iphost-miss3 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 325\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>404 Not Found</title>\n
</head><body>\n
<h1>Not Found</h1>\n
<p>The requested URL was not found on this server.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at 192.0.2.10 Port 80</address>\n
</body></html>\n
```

### get-absent-iphost-dir (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://192.0.2.10/docs/\r\n
Content-Length: 360\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>301 Moved Permanently</title>\n
</head><body>\n
<h1>Moved Permanently</h1>\n
<p>The document has moved <a href="http://192.0.2.10/docs/">here</a>.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at 192.0.2.10 Port 80</address>\n
</body></html>\n
```

### get-absent-iphost-err (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 355\r\n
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
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at 192.0.2.10 Port 80</address>\n
</body></html>\n
```

### get-close-iphost-hit (5 runs, outcome fin by Server)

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

### get-close-iphost-miss1 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 325\r\n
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
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at 192.0.2.10 Port 80</address>\n
</body></html>\n
```

### get-close-iphost-miss2 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 325\r\n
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
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at 192.0.2.10 Port 80</address>\n
</body></html>\n
```

### get-close-iphost-miss3 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 325\r\n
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
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at 192.0.2.10 Port 80</address>\n
</body></html>\n
```

### get-close-iphost-dir (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://192.0.2.10/docs/\r\n
Content-Length: 360\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>301 Moved Permanently</title>\n
</head><body>\n
<h1>Moved Permanently</h1>\n
<p>The document has moved <a href="http://192.0.2.10/docs/">here</a>.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at 192.0.2.10 Port 80</address>\n
</body></html>\n
```

### get-close-iphost-err (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 355\r\n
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
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at 192.0.2.10 Port 80</address>\n
</body></html>\n
```

### head-absent-nohost-hit (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-absent-nohost-miss1 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-absent-nohost-miss2 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-absent-nohost-miss3 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-absent-iphost-hit (5 runs, outcome open by None)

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
```

### head-absent-iphost-miss1 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-absent-iphost-miss2 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-absent-iphost-miss3 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### get-absent-10-nohost-hit (5 runs, outcome fin by Server)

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

### get-absent-10-nohost-miss1 (5 runs, outcome fin by Server)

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

### get-absent-10-nohost-miss2 (5 runs, outcome fin by Server)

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

### get-absent-10-nohost-miss3 (5 runs, outcome fin by Server)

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

### get-ka-10-nohost-hit (5 runs, outcome open by None)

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

### get-ka-10-nohost-miss1 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Keep-Alive: timeout=5, max=100\r\n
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
```

### get-ka-10-nohost-miss2 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Keep-Alive: timeout=5, max=100\r\n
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
```

### get-ka-10-nohost-miss3 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Keep-Alive: timeout=5, max=100\r\n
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
```

### head-absent-10-nohost-hit (5 runs, outcome fin by Server)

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

### head-absent-10-nohost-miss1 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-absent-10-nohost-miss2 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-absent-10-nohost-miss3 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-ka-10-nohost-hit (5 runs, outcome open by None)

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

### head-ka-10-nohost-miss1 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-ka-10-nohost-miss2 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-ka-10-nohost-miss3 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### get-absent-11-hit (5 runs, outcome open by None)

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

### get-absent-11-miss1 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### get-absent-11-miss2 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### get-absent-11-miss3 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### get-absent-11-dir (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/docs/\r\n
Content-Length: 398\r\n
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

### get-absent-11-err (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-10-hit (5 runs, outcome fin by Server)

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

### get-absent-10-miss1 (5 runs, outcome fin by Server)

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

### get-absent-10-miss2 (5 runs, outcome fin by Server)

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

### get-absent-10-miss3 (5 runs, outcome fin by Server)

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

### get-absent-10-dir (5 runs, outcome fin by Server)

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

### get-absent-10-err (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-close-11-hit (5 runs, outcome fin by Server)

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

### get-close-11-miss1 (5 runs, outcome fin by Server)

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

### get-close-11-miss2 (5 runs, outcome fin by Server)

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

### get-close-11-miss3 (5 runs, outcome fin by Server)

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

### get-close-11-dir (5 runs, outcome fin by Server)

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

### get-close-11-err (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-close-10-hit (5 runs, outcome fin by Server)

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

### get-close-10-miss1 (5 runs, outcome fin by Server)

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

### get-close-10-miss2 (5 runs, outcome fin by Server)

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

### get-close-10-miss3 (5 runs, outcome fin by Server)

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

### get-close-10-dir (5 runs, outcome fin by Server)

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

### get-close-10-err (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-ka-11-hit (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-ka-11-miss1 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Keep-Alive: timeout=5, max=100\r\n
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
```

### get-ka-11-miss2 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Keep-Alive: timeout=5, max=100\r\n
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
```

### get-ka-11-miss3 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Keep-Alive: timeout=5, max=100\r\n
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
```

### get-ka-11-dir (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/docs/\r\n
Content-Length: 398\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### get-ka-11-err (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-ka-10-hit (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-ka-10-miss1 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Keep-Alive: timeout=5, max=100\r\n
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
```

### get-ka-10-miss2 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Keep-Alive: timeout=5, max=100\r\n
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
```

### get-ka-10-miss3 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Keep-Alive: timeout=5, max=100\r\n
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
```

### get-ka-10-dir (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/docs/\r\n
Content-Length: 398\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### get-ka-10-err (5 runs, outcome fin by Server)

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

### head-absent-11-hit (5 runs, outcome open by None)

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
```

### head-absent-11-miss1 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-absent-11-miss2 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-absent-11-miss3 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-absent-11-dir (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/docs/\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-absent-11-err (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-absent-10-hit (5 runs, outcome fin by Server)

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

### head-absent-10-miss1 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-absent-10-miss2 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-absent-10-miss3 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-absent-10-dir (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/docs/\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-absent-10-err (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-close-11-hit (5 runs, outcome fin by Server)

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

### head-close-11-miss1 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-close-11-miss2 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-close-11-miss3 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-close-11-dir (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/docs/\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-close-11-err (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-close-10-hit (5 runs, outcome fin by Server)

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

### head-close-10-miss1 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-close-10-miss2 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-close-10-miss3 (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-close-10-dir (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/docs/\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-close-10-err (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-ka-11-hit (5 runs, outcome open by None)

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

### head-ka-11-miss1 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-ka-11-miss2 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-ka-11-miss3 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-ka-11-dir (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/docs/\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-ka-11-err (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-ka-10-hit (5 runs, outcome open by None)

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

### head-ka-10-miss1 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-ka-10-miss2 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-ka-10-miss3 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-ka-10-dir (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/docs/\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### head-ka-10-err (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### post-absent-11-hit (5 runs, outcome open by None)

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

### post-absent-11-miss1 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### post-absent-11-miss2 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### post-absent-11-miss3 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### post-absent-11-dir (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/docs/\r\n
Content-Length: 398\r\n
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

### post-absent-11-err (5 runs, outcome fin by Server)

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

### post-absent-10-hit (5 runs, outcome fin by Server)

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

### post-absent-10-miss1 (5 runs, outcome fin by Server)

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

### post-absent-10-miss2 (5 runs, outcome fin by Server)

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

### post-absent-10-miss3 (5 runs, outcome fin by Server)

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

### post-absent-10-dir (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### post-absent-10-err (5 runs, outcome fin by Server)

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

### post-close-11-hit (5 runs, outcome fin by Server)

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

### post-close-11-miss1 (5 runs, outcome fin by Server)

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

### post-close-11-miss2 (5 runs, outcome fin by Server)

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

### post-close-11-miss3 (5 runs, outcome fin by Server)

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

### post-close-11-dir (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### post-close-11-err (5 runs, outcome fin by Server)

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

### post-close-10-hit (5 runs, outcome fin by Server)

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

### post-close-10-miss1 (5 runs, outcome fin by Server)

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

### post-close-10-miss2 (5 runs, outcome fin by Server)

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

### post-close-10-miss3 (5 runs, outcome fin by Server)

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

### post-close-10-dir (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### post-close-10-err (5 runs, outcome fin by Server)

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

### post-ka-11-hit (5 runs, outcome open by None)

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

### post-ka-11-miss1 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Keep-Alive: timeout=5, max=100\r\n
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
```

### post-ka-11-miss2 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Keep-Alive: timeout=5, max=100\r\n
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
```

### post-ka-11-miss3 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Keep-Alive: timeout=5, max=100\r\n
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
```

### post-ka-11-dir (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/docs/\r\n
Content-Length: 398\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### post-ka-11-err (5 runs, outcome fin by Server)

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

### post-ka-10-hit (5 runs, outcome open by None)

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

### post-ka-10-miss1 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Keep-Alive: timeout=5, max=100\r\n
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
```

### post-ka-10-miss2 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Keep-Alive: timeout=5, max=100\r\n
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
```

### post-ka-10-miss3 (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Keep-Alive: timeout=5, max=100\r\n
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
```

### post-ka-10-dir (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/docs/\r\n
Content-Length: 398\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### post-ka-10-err (5 runs, outcome fin by Server)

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

### get-absent-11-err2 (5 runs, outcome fin by Server)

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

### get-absent-11-err3 (5 runs, outcome fin by Server)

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

### get-absent-10-err2 (5 runs, outcome fin by Server)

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

### get-absent-10-err3 (5 runs, outcome fin by Server)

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

### get-close-11-err2 (5 runs, outcome fin by Server)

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

### get-close-11-err3 (5 runs, outcome fin by Server)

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

### get-close-10-err2 (5 runs, outcome fin by Server)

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

### get-close-10-err3 (5 runs, outcome fin by Server)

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

### get-ka-11-err2 (5 runs, outcome fin by Server)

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

### get-ka-11-err3 (5 runs, outcome fin by Server)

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

### get-ka-10-err2 (5 runs, outcome fin by Server)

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

### get-ka-10-err3 (5 runs, outcome fin by Server)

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

### get-absent-root-query-pair (5 runs, outcome open by None)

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

### get-close-root-query-pair (5 runs, outcome fin by Server)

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

### get-ka-root-query-pair (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-close-root-query-word (5 runs, outcome fin by Server)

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

### head-absent-root-query-pair (5 runs, outcome open by None)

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
```

### head-close-root-query-word (5 runs, outcome fin by Server)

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

### head-ka-root-query-pair (5 runs, outcome open by None)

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

### get-absent-docs-query-pair (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3bc-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 956\r\n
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

### get-close-docs-query-pair (5 runs, outcome fin by Server)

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

### get-ka-docs-query-pair (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-close-docs-query-word (5 runs, outcome fin by Server)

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

### head-absent-docs-query-pair (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3bc-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 956\r\n
Content-Type: text/html\r\n
\r\n
```

### head-close-docs-query-word (5 runs, outcome fin by Server)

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
```

### head-ka-docs-query-pair (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-index-html-query-pair (5 runs, outcome open by None)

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

### get-close-index-html-query-pair (5 runs, outcome fin by Server)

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

### get-ka-index-html-query-pair (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-close-index-html-query-word (5 runs, outcome fin by Server)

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

### head-absent-index-html-query-pair (5 runs, outcome open by None)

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
```

### head-close-index-html-query-word (5 runs, outcome fin by Server)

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

### head-ka-index-html-query-pair (5 runs, outcome open by None)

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

### get-absent-about-html-query-pair (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3d4-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 980\r\n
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

### get-close-about-html-query-pair (5 runs, outcome fin by Server)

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

### get-ka-about-html-query-pair (5 runs, outcome open by None)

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

### get-close-about-html-query-word (5 runs, outcome fin by Server)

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

### head-absent-about-html-query-pair (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3d4-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 980\r\n
Content-Type: text/html\r\n
\r\n
```

### head-close-about-html-query-word (5 runs, outcome fin by Server)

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

### head-ka-about-html-query-pair (5 runs, outcome open by None)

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

### get-absent-contact-html-query-pair (5 runs, outcome open by None)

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

### get-close-contact-html-query-pair (5 runs, outcome fin by Server)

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

### get-ka-contact-html-query-pair (5 runs, outcome open by None)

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

### get-close-contact-html-query-word (5 runs, outcome fin by Server)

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

### head-absent-contact-html-query-pair (5 runs, outcome open by None)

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
```

### head-close-contact-html-query-word (5 runs, outcome fin by Server)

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

### head-ka-contact-html-query-pair (5 runs, outcome open by None)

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

### get-absent-robots-txt-query-pair (5 runs, outcome open by None)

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

### get-close-robots-txt-query-pair (5 runs, outcome fin by Server)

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

### get-ka-robots-txt-query-pair (5 runs, outcome open by None)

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

### get-close-robots-txt-query-word (5 runs, outcome fin by Server)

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

### head-absent-robots-txt-query-pair (5 runs, outcome open by None)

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
```

### head-close-robots-txt-query-word (5 runs, outcome fin by Server)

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

### head-ka-robots-txt-query-pair (5 runs, outcome open by None)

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
```

### get-absent-favicon-ico-query-pair (5 runs, outcome open by None)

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

### get-close-favicon-ico-query-pair (5 runs, outcome fin by Server)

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

### get-ka-favicon-ico-query-pair (5 runs, outcome open by None)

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

### get-close-favicon-ico-query-word (5 runs, outcome fin by Server)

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

### head-absent-favicon-ico-query-pair (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "47e-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1150\r\n
Content-Type: image/x-icon\r\n
\r\n
```

### head-close-favicon-ico-query-word (5 runs, outcome fin by Server)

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

### head-ka-favicon-ico-query-pair (5 runs, outcome open by None)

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

### get-absent-sitemap-xml-query-pair (5 runs, outcome open by None)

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

### get-close-sitemap-xml-query-pair (5 runs, outcome fin by Server)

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

### get-ka-sitemap-xml-query-pair (5 runs, outcome open by None)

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

### get-close-sitemap-xml-query-word (5 runs, outcome fin by Server)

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

### head-absent-sitemap-xml-query-pair (5 runs, outcome open by None)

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
```

### head-close-sitemap-xml-query-word (5 runs, outcome fin by Server)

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

### head-ka-sitemap-xml-query-pair (5 runs, outcome open by None)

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

### get-absent-well-known-security-txt-query-pair (5 runs, outcome open by None)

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

### get-close-well-known-security-txt-query-pair (5 runs, outcome fin by Server)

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

### get-ka-well-known-security-txt-query-pair (5 runs, outcome open by None)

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

### get-close-well-known-security-txt-query-word (5 runs, outcome fin by Server)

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

### head-absent-well-known-security-txt-query-pair (5 runs, outcome open by None)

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
```

### head-close-well-known-security-txt-query-word (5 runs, outcome fin by Server)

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

### head-ka-well-known-security-txt-query-pair (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-assets-css-site-css-query-pair (5 runs, outcome open by None)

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

### get-close-assets-css-site-css-query-pair (5 runs, outcome fin by Server)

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

### get-ka-assets-css-site-css-query-pair (5 runs, outcome open by None)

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

### get-close-assets-css-site-css-query-word (5 runs, outcome fin by Server)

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

### head-absent-assets-css-site-css-query-pair (5 runs, outcome open by None)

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
```

### head-close-assets-css-site-css-query-word (5 runs, outcome fin by Server)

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

### head-ka-assets-css-site-css-query-pair (5 runs, outcome open by None)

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
```

### get-absent-assets-js-site-js-query-pair (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "78-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 120\r\n
Content-Type: text/javascript\r\n
\r\n
(function(){var y=document.querySelector('footer');if(y){y.setAttribute('data-site','⟨persona fact domain (Identity), unconfirmed⟩');}})();\n
```

### get-close-assets-js-site-js-query-pair (5 runs, outcome fin by Server)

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

### get-ka-assets-js-site-js-query-pair (5 runs, outcome open by None)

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

### get-close-assets-js-site-js-query-word (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### head-absent-assets-js-site-js-query-pair (5 runs, outcome open by None)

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
```

### head-close-assets-js-site-js-query-word (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "78-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 120\r\n
Connection: close\r\n
Content-Type: text/javascript\r\n
\r\n
```

### head-ka-assets-js-site-js-query-pair (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-absent-assets-img-logo-svg-query-pair (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "ee-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 238\r\n
Content-Type: image/svg+xml\r\n
\r\n
<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 40 40"><rect width="40" height="40" rx="6" fill="#1f4e79"/><text x="20" y="27" font-…
```

### get-close-assets-img-logo-svg-query-pair (5 runs, outcome fin by Server)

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

### get-ka-assets-img-logo-svg-query-pair (5 runs, outcome open by None)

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

### get-close-assets-img-logo-svg-query-word (5 runs, outcome fin by Server)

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

### head-absent-assets-img-logo-svg-query-pair (5 runs, outcome open by None)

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
```

### head-close-assets-img-logo-svg-query-word (5 runs, outcome fin by Server)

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

### head-ka-assets-img-logo-svg-query-pair (5 runs, outcome open by None)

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

### get-absent-downloads-price-list-2026-csv-query-pair (5 runs, outcome open by None)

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

### get-close-downloads-price-list-2026-csv-query-pair (5 runs, outcome fin by Server)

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
sku,product,price_eur\n
0001,Arabica Supremo 1kg,18.40\n
0002,Assam Breakfast 500g,9.75\n
0003,Sencha Kyoto 250g,12.10\n
0004,Dried Mango 2kg,21.30\n
```

### get-ka-downloads-price-list-2026-csv-query-pair (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### get-close-downloads-price-list-2026-csv-query-word (5 runs, outcome fin by Server)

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

### head-absent-downloads-price-list-2026-csv-query-pair (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "8c-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 140\r\n
Content-Type: text/csv\r\n
\r\n
```

### head-close-downloads-price-list-2026-csv-query-word (5 runs, outcome fin by Server)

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

### head-ka-downloads-price-list-2026-csv-query-pair (5 runs, outcome open by None)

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

### get-absent-downloads-terms-txt-query-pair (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-close-downloads-terms-txt-query-pair (5 runs, outcome fin by Server)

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

### get-ka-downloads-terms-txt-query-pair (5 runs, outcome open by None)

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
⟨persona fact organisation (Identity), unconfirmed⟩ - general terms of sale.\n
All prices exclude VAT.\n
```

### get-close-downloads-terms-txt-query-word (5 runs, outcome fin by Server)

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

### head-absent-downloads-terms-txt-query-pair (5 runs, outcome open by None)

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
```

### head-close-downloads-terms-txt-query-word (5 runs, outcome fin by Server)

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

### head-ka-downloads-terms-txt-query-pair (5 runs, outcome open by None)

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
```

### get-absent-docs-getting-started-html-query-pair (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-close-docs-getting-started-html-query-pair (5 runs, outcome fin by Server)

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

### get-ka-docs-getting-started-html-query-pair (5 runs, outcome open by None)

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

### get-close-docs-getting-started-html-query-word (5 runs, outcome fin by Server)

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

### head-absent-docs-getting-started-html-query-pair (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
ETag: "3bf-⟨persona fact content_mtime.epoch_us_hex (Identity), unconfirmed⟩"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 959\r\n
Content-Type: text/html\r\n
\r\n
```

### head-close-docs-getting-started-html-query-word (5 runs, outcome fin by Server)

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

### head-ka-docs-getting-started-html-query-pair (5 runs, outcome open by None)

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

### get-absent-spelled-encoded-letter (5 runs, outcome open by None)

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

### get-ka-spelled-encoded-letter (5 runs, outcome open by None)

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

### get-absent-spelled-encoded-dot (5 runs, outcome open by None)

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

### get-ka-spelled-encoded-dot (5 runs, outcome open by None)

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

### get-absent-spelled-upper (5 runs, outcome open by None)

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

### get-ka-spelled-upper (5 runs, outcome open by None)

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

### get-absent-spelled-capital (5 runs, outcome open by None)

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

### get-ka-spelled-capital (5 runs, outcome open by None)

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

### get-absent-spelled-dot-segment (5 runs, outcome open by None)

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

### get-ka-spelled-dot-segment (5 runs, outcome open by None)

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

### get-absent-spelled-double-slash (5 runs, outcome open by None)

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

### get-ka-spelled-double-slash (5 runs, outcome open by None)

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

### get-absent-spelled-dot-dot (5 runs, outcome open by None)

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

### get-ka-spelled-dot-dot (5 runs, outcome open by None)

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

### get-absent-spelled-encoded-dots (5 runs, outcome open by None)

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

### get-ka-spelled-encoded-dots (5 runs, outcome open by None)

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

### get-absent-spelled-encoded-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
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

### get-ka-spelled-encoded-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 344\r\n
Keep-Alive: timeout=5, max=100\r\n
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
```

### get-absent-spelled-inner-slashes (5 runs, outcome open by None)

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

### get-ka-spelled-inner-slashes (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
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

### get-absent-spelled-directory-query (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/docs/?x=1\r\n
Content-Length: 402\r\n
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

### get-ka-spelled-directory-query (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/docs/?x=1\r\n
Content-Length: 402\r\n
Keep-Alive: timeout=5, max=100\r\n
Connection: Keep-Alive\r\n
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

### get-absent-spelled-absolute (5 runs, outcome open by None)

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

### get-ka-spelled-absolute (5 runs, outcome open by None)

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

### get-absent-spelled-absolute-root (5 runs, outcome open by None)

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

### get-ka-spelled-absolute-root (5 runs, outcome open by None)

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

