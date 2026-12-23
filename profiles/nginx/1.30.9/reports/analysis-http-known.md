# Variability analysis — http-known v1

**PASS** — every varying byte is classified.

## Summary

- captures: nginx-1.30.9-A-immediate-20261222T234931Z-6b42 (A immediate, 1030 runs)
- responses: 206, constant segments: 2516, fields: 688, explained issues: 0
- persona-derived: 482
- time-derived: 206

## Fields

| Field | Class | Length | Varies with | Example |
|---|---|---|---|---|
| `get-absent-10-index-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:31 GMT` |
| `get-absent-10-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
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
| `get-close-10-index-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:31 GMT` |
| `get-close-10-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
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
| `get-ka-10-index-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:31 GMT` |
| `get-ka-10-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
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
| `head-absent-10-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:32 GMT` |
| `head-absent-10-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-ka-10-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:32 GMT` |
| `head-ka-10-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-index-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:32 GMT` |
| `get-absent-10-nohost-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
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
| `get-ka-10-nohost-index-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:32 GMT` |
| `get-ka-10-nohost-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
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
| `head-absent-10-nohost-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:33 GMT` |
| `head-absent-10-nohost-index-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-index-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-about-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:33 GMT` |
| `get-absent-10-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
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
| `get-close-10-about-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:33 GMT` |
| `get-close-10-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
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
| `head-absent-10-about-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:33 GMT` |
| `head-absent-10-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-ka-10-about-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:33 GMT` |
| `head-ka-10-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-about-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:34 GMT` |
| `get-absent-10-nohost-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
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
| `head-absent-10-nohost-about-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:34 GMT` |
| `head-absent-10-nohost-about-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-about-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-contact-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:34 GMT` |
| `get-absent-10-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-contact-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-contact-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-contact-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-contact-html/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-absent-10-contact-html/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-contact-html/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-contact-html/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-contact-html/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-contact-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:34 GMT` |
| `get-close-10-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-close-10-contact-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-contact-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-contact-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-contact-html/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-close-10-contact-html/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-10-contact-html/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-10-contact-html/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-contact-html/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-contact-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:34 GMT` |
| `get-ka-10-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-contact-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-contact-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-contact-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-contact-html/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-ka-10-contact-html/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-contact-html/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-10-contact-html/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-contact-html/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-contact-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:34 GMT` |
| `head-absent-10-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-ka-10-contact-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:34 GMT` |
| `head-ka-10-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-contact-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:35 GMT` |
| `get-absent-10-nohost-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-contact-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-contact-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-contact-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-contact-html/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-absent-10-nohost-contact-html/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-nohost-contact-html/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-nohost-contact-html/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-nohost-contact-html/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-contact-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:35 GMT` |
| `get-ka-10-nohost-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-nohost-contact-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-contact-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-contact-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-contact-html/1/m0/b18/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `get-ka-10-nohost-contact-html/1/m0/b20/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-nohost-contact-html/1/m0/b20/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-10-nohost-contact-html/1/m0/b20/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-contact-html/1/m0/b20/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-nohost-contact-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:36 GMT` |
| `head-absent-10-nohost-contact-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-contact-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:36 GMT` |
| `get-absent-10-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-robots-txt/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-10-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:36 GMT` |
| `get-close-10-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-close-10-robots-txt/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:36 GMT` |
| `get-ka-10-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-robots-txt/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-10-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:36 GMT` |
| `head-absent-10-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-ka-10-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:36 GMT` |
| `head-ka-10-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-robots-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:37 GMT` |
| `get-absent-10-nohost-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-robots-txt/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-nohost-robots-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:37 GMT` |
| `get-ka-10-nohost-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-nohost-robots-txt/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-10-nohost-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:37 GMT` |
| `head-absent-10-nohost-robots-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-robots-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:37 GMT` |
| `get-absent-10-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-close-10-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:37 GMT` |
| `get-close-10-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:37 GMT` |
| `get-ka-10-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-absent-10-favicon-ico/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:38 GMT` |
| `head-absent-10-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-ka-10-favicon-ico/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:38 GMT` |
| `head-ka-10-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:39 GMT` |
| `get-absent-10-nohost-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-nohost-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:39 GMT` |
| `get-ka-10-nohost-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-absent-10-nohost-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:39 GMT` |
| `head-absent-10-nohost-favicon-ico/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-favicon-ico/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:39 GMT` |
| `get-absent-10-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-sitemap-xml/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-sitemap-xml/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-sitemap-xml/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-sitemap-xml/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:39 GMT` |
| `get-ka-10-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-sitemap-xml/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-sitemap-xml/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-sitemap-xml/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-sitemap-xml/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-10-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:40 GMT` |
| `head-absent-10-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-ka-10-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:40 GMT` |
| `head-ka-10-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:40 GMT` |
| `get-absent-10-nohost-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-sitemap-xml/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-nohost-sitemap-xml/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-nohost-sitemap-xml/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-nohost-sitemap-xml/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-nohost-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:40 GMT` |
| `get-ka-10-nohost-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-nohost-sitemap-xml/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-nohost-sitemap-xml/1/m0/b3/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-nohost-sitemap-xml/1/m0/b4/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-nohost-sitemap-xml/1/m0/b5/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-10-nohost-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:41 GMT` |
| `head-absent-10-nohost-sitemap-xml/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-sitemap-xml/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:41 GMT` |
| `get-absent-10-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-well-known-security-txt/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:41 GMT` |
| `get-close-10-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-close-10-well-known-security-txt/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:41 GMT` |
| `get-ka-10-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-well-known-security-txt/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:42 GMT` |
| `head-absent-10-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-ka-10-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:42 GMT` |
| `head-ka-10-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:42 GMT` |
| `get-absent-10-nohost-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-well-known-security-txt/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:42 GMT` |
| `get-ka-10-nohost-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-nohost-well-known-security-txt/1/m0/b0/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-nohost-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:43 GMT` |
| `head-absent-10-nohost-well-known-security-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-well-known-security-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:43 GMT` |
| `get-absent-10-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-close-10-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:43 GMT` |
| `get-close-10-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:43 GMT` |
| `get-ka-10-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-absent-10-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:43 GMT` |
| `head-absent-10-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:43 GMT` |
| `get-absent-10-nohost-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-nohost-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:43 GMT` |
| `get-ka-10-nohost-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-absent-10-nohost-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:44 GMT` |
| `head-absent-10-nohost-assets-css-site-css/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-assets-css-site-css/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:44 GMT` |
| `get-absent-10-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-assets-js-site-js/1/m0/b0/0` | persona fact domain (Identity), unconfirmed | 25–25 |  | `northwind-trading.example` |
| `get-close-10-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:44 GMT` |
| `get-close-10-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-close-10-assets-js-site-js/1/m0/b0/0` | persona fact domain (Identity), unconfirmed | 25–25 |  | `northwind-trading.example` |
| `head-absent-10-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:44 GMT` |
| `head-absent-10-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-ka-10-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:44 GMT` |
| `head-ka-10-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:45 GMT` |
| `get-absent-10-nohost-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-assets-js-site-js/1/m0/b0/0` | persona fact domain (Identity), unconfirmed | 25–25 |  | `northwind-trading.example` |
| `head-absent-10-nohost-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:45 GMT` |
| `head-absent-10-nohost-assets-js-site-js/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-assets-js-site-js/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:45 GMT` |
| `get-absent-10-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-close-10-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:45 GMT` |
| `get-close-10-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:45 GMT` |
| `get-ka-10-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-absent-10-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:45 GMT` |
| `head-absent-10-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-ka-10-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:45 GMT` |
| `head-ka-10-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:46 GMT` |
| `get-absent-10-nohost-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-nohost-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:46 GMT` |
| `get-ka-10-nohost-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-absent-10-nohost-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:47 GMT` |
| `head-absent-10-nohost-assets-img-logo-svg/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-assets-img-logo-svg/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:47 GMT` |
| `get-absent-10-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-close-10-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:47 GMT` |
| `get-close-10-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:47 GMT` |
| `get-ka-10-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-absent-10-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:47 GMT` |
| `head-absent-10-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-ka-10-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:47 GMT` |
| `head-ka-10-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:48 GMT` |
| `get-absent-10-nohost-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-nohost-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:48 GMT` |
| `get-ka-10-nohost-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-absent-10-nohost-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:48 GMT` |
| `head-absent-10-nohost-downloads-price-list-2026-csv/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-downloads-price-list-2026-csv/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:48 GMT` |
| `get-absent-10-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-downloads-terms-txt/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-10-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:48 GMT` |
| `get-close-10-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-close-10-downloads-terms-txt/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:48 GMT` |
| `get-ka-10-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-downloads-terms-txt/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `head-absent-10-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:49 GMT` |
| `head-absent-10-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-ka-10-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:49 GMT` |
| `head-ka-10-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:50 GMT` |
| `get-absent-10-nohost-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-downloads-terms-txt/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-nohost-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:50 GMT` |
| `get-ka-10-nohost-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-nohost-downloads-terms-txt/1/m0/b0/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `head-absent-10-nohost-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:50 GMT` |
| `head-absent-10-nohost-downloads-terms-txt/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-downloads-terms-txt/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-docs-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:50 GMT` |
| `get-absent-10-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-docs-slash/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-docs-slash/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-docs-slash/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-docs-slash/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-docs-slash/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-docs-slash/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-docs-slash/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-docs-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:50 GMT` |
| `get-close-10-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-close-10-docs-slash/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-docs-slash/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-docs-slash/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-docs-slash/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-10-docs-slash/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-10-docs-slash/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-docs-slash/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-docs-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:50 GMT` |
| `get-ka-10-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-docs-slash/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-docs-slash/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-docs-slash/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-docs-slash/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-docs-slash/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-10-docs-slash/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-docs-slash/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-docs-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:51 GMT` |
| `head-absent-10-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-ka-10-docs-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:51 GMT` |
| `head-ka-10-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-docs-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:51 GMT` |
| `get-absent-10-nohost-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-docs-slash/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-docs-slash/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-docs-slash/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-docs-slash/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-nohost-docs-slash/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-nohost-docs-slash/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-nohost-docs-slash/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-docs-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:51 GMT` |
| `get-ka-10-nohost-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-nohost-docs-slash/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-docs-slash/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-docs-slash/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-docs-slash/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-nohost-docs-slash/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-10-nohost-docs-slash/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-docs-slash/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-nohost-docs-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:52 GMT` |
| `head-absent-10-nohost-docs-slash/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-docs-slash/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:52 GMT` |
| `get-absent-10-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-docs-getting-started-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-docs-getting-started-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-docs-getting-started-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-docs-getting-started-html/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-docs-getting-started-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-docs-getting-started-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-docs-getting-started-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-docs-getting-started-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:52 GMT` |
| `get-close-10-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-close-10-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-close-10-docs-getting-started-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-docs-getting-started-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-docs-getting-started-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-close-10-docs-getting-started-html/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-docs-getting-started-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-close-10-docs-getting-started-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-close-10-docs-getting-started-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-close-10-docs-getting-started-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:52 GMT` |
| `get-ka-10-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-docs-getting-started-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-docs-getting-started-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-docs-getting-started-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-docs-getting-started-html/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-docs-getting-started-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-docs-getting-started-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-10-docs-getting-started-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-docs-getting-started-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:53 GMT` |
| `head-absent-10-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `head-ka-10-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:53 GMT` |
| `head-ka-10-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-ka-10-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:53 GMT` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-absent-10-nohost-docs-getting-started-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:53 GMT` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `get-ka-10-nohost-docs-getting-started-html/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `head-absent-10-nohost-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:54 GMT` |
| `head-absent-10-nohost-docs-getting-started-html/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `head-absent-10-nohost-docs-getting-started-html/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-absent-10-downloads/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:54 GMT` |
| `get-absent-10-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-close-10-downloads/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:54 GMT` |
| `get-close-10-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-ka-10-downloads/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:54 GMT` |
| `get-ka-10-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-absent-10-downloads/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:54 GMT` |
| `head-absent-10-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `head-ka-10-downloads/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:54 GMT` |
| `head-ka-10-downloads/1/m0/h/location/0/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-absent-10-nohost-downloads/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:55 GMT` |
| `get-absent-10-nohost-downloads/1/m0/h/location/0/0` | persona fact addresses.server (Identity), unconfirmed | 11–11 |  | `10.231.1.10` |
| `get-ka-10-nohost-downloads/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:55 GMT` |
| `get-ka-10-nohost-downloads/1/m0/h/location/0/0` | persona fact addresses.server (Identity), unconfirmed | 11–11 |  | `10.231.1.10` |
| `head-absent-10-nohost-downloads/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:56 GMT` |
| `head-absent-10-nohost-downloads/1/m0/h/location/0/0` | persona fact addresses.server (Identity), unconfirmed | 11–11 |  | `10.231.1.10` |
| `get-absent-10-downloads-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:56 GMT` |
| `get-absent-10-downloads-slash/1/m0/b4/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `get-absent-10-downloads-slash/1/m0/b5/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `get-absent-10-downloads-slash/1/m0/b6/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `get-close-10-downloads-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:56 GMT` |
| `get-close-10-downloads-slash/1/m0/b4/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `get-close-10-downloads-slash/1/m0/b5/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `get-close-10-downloads-slash/1/m0/b6/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `get-ka-10-downloads-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:56 GMT` |
| `get-ka-10-downloads-slash/1/m0/b4/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `get-ka-10-downloads-slash/1/m0/b5/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `get-ka-10-downloads-slash/1/m0/b6/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `head-absent-10-downloads-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:56 GMT` |
| `head-ka-10-downloads-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:56 GMT` |
| `get-absent-10-nohost-downloads-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:56 GMT` |
| `get-absent-10-nohost-downloads-slash/1/m0/b4/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `get-absent-10-nohost-downloads-slash/1/m0/b5/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `get-absent-10-nohost-downloads-slash/1/m0/b6/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `get-ka-10-nohost-downloads-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:56 GMT` |
| `get-ka-10-nohost-downloads-slash/1/m0/b4/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `get-ka-10-nohost-downloads-slash/1/m0/b5/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `get-ka-10-nohost-downloads-slash/1/m0/b6/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `head-absent-10-nohost-downloads-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:56 GMT` |
| `get-absent-10-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:56 GMT` |
| `get-absent-10-downloads-archive-slash/1/m0/b4/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `get-close-10-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:56 GMT` |
| `get-close-10-downloads-archive-slash/1/m0/b4/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `get-ka-10-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:56 GMT` |
| `get-ka-10-downloads-archive-slash/1/m0/b4/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `head-absent-10-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:56 GMT` |
| `head-ka-10-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:56 GMT` |
| `get-absent-10-nohost-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:57 GMT` |
| `get-absent-10-nohost-downloads-archive-slash/1/m0/b4/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `get-ka-10-nohost-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:57 GMT` |
| `get-ka-10-nohost-downloads-archive-slash/1/m0/b4/0` | persona fact content_mtime.nginx_autoindex (Identity), unconfirmed | 17–17 |  | `14-Mar-2026 09:26` |
| `head-absent-10-nohost-downloads-archive-slash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:57 GMT` |
| `options-absent-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:57 GMT` |
| `options-close-index-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:58 GMT` |
| `options-ka-index-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:58 GMT` |
| `post-absent-index-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:58 GMT` |
| `post-close-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:59 GMT` |
| `post-ka-index-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:59 GMT` |
| `options-close-about-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:59 GMT` |
| `options-ka-about-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:49:59 GMT` |
| `post-close-about-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:00 GMT` |
| `post-ka-about-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:00 GMT` |
| `options-absent-contact-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:01 GMT` |
| `options-close-contact-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:01 GMT` |
| `options-ka-contact-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:01 GMT` |
| `post-absent-contact-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:02 GMT` |
| `post-close-contact-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:02 GMT` |
| `post-ka-contact-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:02 GMT` |
| `options-absent-robots-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:03 GMT` |
| `options-close-robots-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:04 GMT` |
| `options-ka-robots-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:04 GMT` |
| `post-absent-robots-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:04 GMT` |
| `post-close-robots-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:05 GMT` |
| `post-ka-robots-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:05 GMT` |
| `options-absent-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:06 GMT` |
| `options-close-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:06 GMT` |
| `options-ka-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:06 GMT` |
| `post-absent-favicon-ico/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:07 GMT` |
| `post-close-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:07 GMT` |
| `post-ka-favicon-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:07 GMT` |
| `options-absent-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:08 GMT` |
| `options-close-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:09 GMT` |
| `options-ka-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:09 GMT` |
| `post-absent-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:09 GMT` |
| `post-close-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:10 GMT` |
| `post-ka-sitemap-xml/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:10 GMT` |
| `options-absent-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:10 GMT` |
| `options-close-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:11 GMT` |
| `options-ka-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:11 GMT` |
| `post-absent-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:12 GMT` |
| `post-close-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:12 GMT` |
| `post-ka-well-known-security-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:12 GMT` |
| `options-absent-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:13 GMT` |
| `options-close-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:13 GMT` |
| `options-ka-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:13 GMT` |
| `post-absent-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:14 GMT` |
| `post-close-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:15 GMT` |
| `post-ka-assets-css-site-css/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:15 GMT` |
| `options-absent-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:15 GMT` |
| `options-close-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:16 GMT` |
| `options-ka-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:16 GMT` |
| `post-absent-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:16 GMT` |
| `post-close-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:17 GMT` |
| `post-ka-assets-js-site-js/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:17 GMT` |
| `options-absent-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:18 GMT` |
| `options-close-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:18 GMT` |
| `options-ka-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:18 GMT` |
| `post-absent-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:19 GMT` |
| `post-close-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:20 GMT` |
| `post-ka-assets-img-logo-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:20 GMT` |
| `options-absent-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:20 GMT` |
| `options-close-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:21 GMT` |
| `options-ka-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:21 GMT` |
| `post-absent-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:21 GMT` |
| `post-close-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:22 GMT` |
| `post-ka-downloads-price-list-2026-csv/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:22 GMT` |
| `options-absent-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:23 GMT` |
| `options-close-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:23 GMT` |
| `options-ka-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:23 GMT` |
| `post-absent-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:24 GMT` |
| `post-close-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:24 GMT` |
| `post-ka-downloads-terms-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:24 GMT` |
| `options-absent-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:25 GMT` |
| `options-close-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:26 GMT` |
| `options-ka-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:26 GMT` |
| `post-absent-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:26 GMT` |
| `post-close-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:27 GMT` |
| `post-ka-docs-getting-started-html/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 22 Dec 2026 23:50:27 GMT` |

## Templates

### get-absent-10-index-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 1380\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-564"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 1380\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-564"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 1380\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-564"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 1380\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-564"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### head-ka-10-index-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 1380\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-564"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-nohost-index-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 1380\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-564"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 1380\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-564"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 1380\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-564"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-about-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 980\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3d4"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 980\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3d4"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 980\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3d4"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### head-ka-10-about-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 980\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3d4"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-nohost-about-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 980\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3d4"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 980\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3d4"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-contact-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 1101\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-44d"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 1101\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-44d"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 1101\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-44d"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 1101\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-44d"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### head-ka-10-contact-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 1101\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-44d"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-nohost-contact-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 1101\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-44d"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 1101\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-44d"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 1101\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-44d"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-robots-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 95\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-5f"\r\n
Accept-Ranges: bytes\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### get-close-10-robots-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 95\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-5f"\r\n
Accept-Ranges: bytes\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### get-ka-10-robots-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 95\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-5f"\r\n
Accept-Ranges: bytes\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### head-absent-10-robots-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 95\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-5f"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### head-ka-10-robots-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 95\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-5f"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-nohost-robots-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 95\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-5f"\r\n
Accept-Ranges: bytes\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### get-ka-10-nohost-robots-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 95\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-5f"\r\n
Accept-Ranges: bytes\r\n
\r\n
User-agent: *\n
Disallow: /downloads/\n
Sitemap: https://⟨persona fact server_names (Identity), unconfirmed⟩/sitemap.xml\n
```

### head-absent-10-nohost-robots-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 95\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-5f"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-favicon-ico (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: image/x-icon\r\n
Content-Length: 1150\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-47e"\r\n
Accept-Ranges: bytes\r\n
\r\n
\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00 \x00h\x04\x00\x00\x16\x00\x00\x00(\x00\x00\x00\x10\x00\x00\x00 \x00\x00\x00\x01\x00 \x00\x00\x00\x00\x00@\x04\x…
```

### get-close-10-favicon-ico (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: image/x-icon\r\n
Content-Length: 1150\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-47e"\r\n
Accept-Ranges: bytes\r\n
\r\n
\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00 \x00h\x04\x00\x00\x16\x00\x00\x00(\x00\x00\x00\x10\x00\x00\x00 \x00\x00\x00\x01\x00 \x00\x00\x00\x00\x00@\x04\x…
```

### get-ka-10-favicon-ico (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: image/x-icon\r\n
Content-Length: 1150\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-47e"\r\n
Accept-Ranges: bytes\r\n
\r\n
\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00 \x00h\x04\x00\x00\x16\x00\x00\x00(\x00\x00\x00\x10\x00\x00\x00 \x00\x00\x00\x01\x00 \x00\x00\x00\x00\x00@\x04\x…
```

### head-absent-10-favicon-ico (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: image/x-icon\r\n
Content-Length: 1150\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-47e"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### head-ka-10-favicon-ico (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: image/x-icon\r\n
Content-Length: 1150\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-47e"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-nohost-favicon-ico (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: image/x-icon\r\n
Content-Length: 1150\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-47e"\r\n
Accept-Ranges: bytes\r\n
\r\n
\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00 \x00h\x04\x00\x00\x16\x00\x00\x00(\x00\x00\x00\x10\x00\x00\x00 \x00\x00\x00\x01\x00 \x00\x00\x00\x00\x00@\x04\x…
```

### get-ka-10-nohost-favicon-ico (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: image/x-icon\r\n
Content-Length: 1150\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-47e"\r\n
Accept-Ranges: bytes\r\n
\r\n
\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00 \x00h\x04\x00\x00\x16\x00\x00\x00(\x00\x00\x00\x10\x00\x00\x00 \x00\x00\x00\x01\x00 \x00\x00\x00\x00\x00@\x04\x…
```

### head-absent-10-nohost-favicon-ico (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: image/x-icon\r\n
Content-Length: 1150\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-47e"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-sitemap-xml (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/xml\r\n
Content-Length: 381\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-17d"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/xml\r\n
Content-Length: 381\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-17d"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/xml\r\n
Content-Length: 381\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-17d"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### head-ka-10-sitemap-xml (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/xml\r\n
Content-Length: 381\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-17d"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-nohost-sitemap-xml (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/xml\r\n
Content-Length: 381\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-17d"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/xml\r\n
Content-Length: 381\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-17d"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/xml\r\n
Content-Length: 381\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-17d"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-well-known-security-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 110\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-6e"\r\n
Accept-Ranges: bytes\r\n
\r\n
Contact: mailto:⟨persona fact admin_email (Identity), unconfirmed⟩\n
Expires: 2027-12-31T23:00:00.000Z\n
Preferred-Languages: en\n
```

### get-close-10-well-known-security-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 110\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-6e"\r\n
Accept-Ranges: bytes\r\n
\r\n
Contact: mailto:⟨persona fact admin_email (Identity), unconfirmed⟩\n
Expires: 2027-12-31T23:00:00.000Z\n
Preferred-Languages: en\n
```

### get-ka-10-well-known-security-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 110\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-6e"\r\n
Accept-Ranges: bytes\r\n
\r\n
Contact: mailto:⟨persona fact admin_email (Identity), unconfirmed⟩\n
Expires: 2027-12-31T23:00:00.000Z\n
Preferred-Languages: en\n
```

### head-absent-10-well-known-security-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 110\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-6e"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### head-ka-10-well-known-security-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 110\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-6e"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-nohost-well-known-security-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 110\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-6e"\r\n
Accept-Ranges: bytes\r\n
\r\n
Contact: mailto:⟨persona fact admin_email (Identity), unconfirmed⟩\n
Expires: 2027-12-31T23:00:00.000Z\n
Preferred-Languages: en\n
```

### get-ka-10-nohost-well-known-security-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 110\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-6e"\r\n
Accept-Ranges: bytes\r\n
\r\n
Contact: mailto:⟨persona fact admin_email (Identity), unconfirmed⟩\n
Expires: 2027-12-31T23:00:00.000Z\n
Preferred-Languages: en\n
```

### head-absent-10-nohost-well-known-security-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 110\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-6e"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-assets-css-site-css (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/css\r\n
Content-Length: 479\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-1df"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/css\r\n
Content-Length: 479\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-1df"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/css\r\n
Content-Length: 479\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-1df"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/css\r\n
Content-Length: 479\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-1df"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-nohost-assets-css-site-css (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/css\r\n
Content-Length: 479\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-1df"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/css\r\n
Content-Length: 479\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-1df"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/css\r\n
Content-Length: 479\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-1df"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-assets-js-site-js (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: application/javascript\r\n
Content-Length: 120\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-78"\r\n
Accept-Ranges: bytes\r\n
\r\n
(function(){var y=document.querySelector('footer');if(y){y.setAttribute('data-site','⟨persona fact domain (Identity), unconfirmed⟩');}})();\n
```

### get-close-10-assets-js-site-js (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: application/javascript\r\n
Content-Length: 120\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-78"\r\n
Accept-Ranges: bytes\r\n
\r\n
(function(){var y=document.querySelector('footer');if(y){y.setAttribute('data-site','⟨persona fact domain (Identity), unconfirmed⟩');}})();\n
```

### head-absent-10-assets-js-site-js (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: application/javascript\r\n
Content-Length: 120\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-78"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### head-ka-10-assets-js-site-js (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: application/javascript\r\n
Content-Length: 120\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-78"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-nohost-assets-js-site-js (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: application/javascript\r\n
Content-Length: 120\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-78"\r\n
Accept-Ranges: bytes\r\n
\r\n
(function(){var y=document.querySelector('footer');if(y){y.setAttribute('data-site','⟨persona fact domain (Identity), unconfirmed⟩');}})();\n
```

### head-absent-10-nohost-assets-js-site-js (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: application/javascript\r\n
Content-Length: 120\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-78"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-assets-img-logo-svg (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: image/svg+xml\r\n
Content-Length: 238\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-ee"\r\n
Accept-Ranges: bytes\r\n
\r\n
<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 40 40"><rect width="40" height="40" rx="6" fill="#1f4e79"/><text x="20" y="27" font-…
```

### get-close-10-assets-img-logo-svg (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: image/svg+xml\r\n
Content-Length: 238\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-ee"\r\n
Accept-Ranges: bytes\r\n
\r\n
<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 40 40"><rect width="40" height="40" rx="6" fill="#1f4e79"/><text x="20" y="27" font-…
```

### get-ka-10-assets-img-logo-svg (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: image/svg+xml\r\n
Content-Length: 238\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-ee"\r\n
Accept-Ranges: bytes\r\n
\r\n
<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 40 40"><rect width="40" height="40" rx="6" fill="#1f4e79"/><text x="20" y="27" font-…
```

### head-absent-10-assets-img-logo-svg (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: image/svg+xml\r\n
Content-Length: 238\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-ee"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### head-ka-10-assets-img-logo-svg (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: image/svg+xml\r\n
Content-Length: 238\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-ee"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-nohost-assets-img-logo-svg (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: image/svg+xml\r\n
Content-Length: 238\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-ee"\r\n
Accept-Ranges: bytes\r\n
\r\n
<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 40 40"><rect width="40" height="40" rx="6" fill="#1f4e79"/><text x="20" y="27" font-…
```

### get-ka-10-nohost-assets-img-logo-svg (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: image/svg+xml\r\n
Content-Length: 238\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-ee"\r\n
Accept-Ranges: bytes\r\n
\r\n
<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 40 40"><rect width="40" height="40" rx="6" fill="#1f4e79"/><text x="20" y="27" font-…
```

### head-absent-10-nohost-assets-img-logo-svg (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: image/svg+xml\r\n
Content-Length: 238\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-ee"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-downloads-price-list-2026-csv (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: application/octet-stream\r\n
Content-Length: 140\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-8c"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: application/octet-stream\r\n
Content-Length: 140\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-8c"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: application/octet-stream\r\n
Content-Length: 140\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-8c"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: application/octet-stream\r\n
Content-Length: 140\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-8c"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### head-ka-10-downloads-price-list-2026-csv (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: application/octet-stream\r\n
Content-Length: 140\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-8c"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-nohost-downloads-price-list-2026-csv (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: application/octet-stream\r\n
Content-Length: 140\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-8c"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: application/octet-stream\r\n
Content-Length: 140\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-8c"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: application/octet-stream\r\n
Content-Length: 140\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-8c"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-downloads-terms-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 71\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-47"\r\n
Accept-Ranges: bytes\r\n
\r\n
⟨persona fact organisation (Identity), unconfirmed⟩ - general terms of sale.\n
All prices exclude VAT.\n
```

### get-close-10-downloads-terms-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 71\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-47"\r\n
Accept-Ranges: bytes\r\n
\r\n
⟨persona fact organisation (Identity), unconfirmed⟩ - general terms of sale.\n
All prices exclude VAT.\n
```

### get-ka-10-downloads-terms-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 71\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-47"\r\n
Accept-Ranges: bytes\r\n
\r\n
⟨persona fact organisation (Identity), unconfirmed⟩ - general terms of sale.\n
All prices exclude VAT.\n
```

### head-absent-10-downloads-terms-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 71\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-47"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### head-ka-10-downloads-terms-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 71\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-47"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-nohost-downloads-terms-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 71\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-47"\r\n
Accept-Ranges: bytes\r\n
\r\n
⟨persona fact organisation (Identity), unconfirmed⟩ - general terms of sale.\n
All prices exclude VAT.\n
```

### get-ka-10-nohost-downloads-terms-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 71\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-47"\r\n
Accept-Ranges: bytes\r\n
\r\n
⟨persona fact organisation (Identity), unconfirmed⟩ - general terms of sale.\n
All prices exclude VAT.\n
```

### head-absent-10-nohost-downloads-terms-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/plain\r\n
Content-Length: 71\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-47"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-docs-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 956\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3bc"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 956\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3bc"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 956\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3bc"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 956\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3bc"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### head-ka-10-docs-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 956\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3bc"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-nohost-docs-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 956\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3bc"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 956\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3bc"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 956\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3bc"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-docs-getting-started-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 959\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3bf"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 959\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3bf"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 959\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3bf"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 959\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3bf"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### head-ka-10-docs-getting-started-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 959\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3bf"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-nohost-docs-getting-started-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 959\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3bf"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 959\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: keep-alive\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3bf"\r\n
Accept-Ranges: bytes\r\n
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
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 959\r\n
Last-Modified: ⟨persona fact content_mtime.http_date (Identity), unconfirmed⟩\r\n
Connection: close\r\n
ETag: "⟨persona fact content_mtime.epoch_hex (Identity), unconfirmed⟩-3bf"\r\n
Accept-Ranges: bytes\r\n
\r\n
```

### get-absent-10-downloads (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 169\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/downloads/\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>301 Moved Permanently</title></head>\r\n
<body>\r\n
<center><h1>301 Moved Permanently</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### get-close-10-downloads (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 169\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/downloads/\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>301 Moved Permanently</title></head>\r\n
<body>\r\n
<center><h1>301 Moved Permanently</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### get-ka-10-downloads (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 169\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/downloads/\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>301 Moved Permanently</title></head>\r\n
<body>\r\n
<center><h1>301 Moved Permanently</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### head-absent-10-downloads (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 169\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/downloads/\r\n
Connection: close\r\n
\r\n
```

### head-ka-10-downloads (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 169\r\n
Location: http://⟨persona fact server_names (Identity), unconfirmed⟩/downloads/\r\n
Connection: keep-alive\r\n
\r\n
```

### get-absent-10-nohost-downloads (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 169\r\n
Location: http://⟨persona fact addresses.server (Identity), unconfirmed⟩/downloads/\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>301 Moved Permanently</title></head>\r\n
<body>\r\n
<center><h1>301 Moved Permanently</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### get-ka-10-nohost-downloads (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 169\r\n
Location: http://⟨persona fact addresses.server (Identity), unconfirmed⟩/downloads/\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>301 Moved Permanently</title></head>\r\n
<body>\r\n
<center><h1>301 Moved Permanently</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### head-absent-10-nohost-downloads (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 301 Moved Permanently\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 169\r\n
Location: http://⟨persona fact addresses.server (Identity), unconfirmed⟩/downloads/\r\n
Connection: close\r\n
\r\n
```

### get-absent-10-downloads-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>Index of /downloads/</title></head>\r\n
<body>\r\n
<h1>Index of /downloads/</h1><hr><pre><a href="../">../</a>\r\n
<a href="archive/">archive/</a>                                           ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩                  …
<a href="price-list-2026.csv">price-list-2026.csv</a>                                ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩       …
<a href="terms.txt">terms.txt</a>                                          ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩                 …
</pre><hr></body>\r\n
</html>\r\n
```

### get-close-10-downloads-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>Index of /downloads/</title></head>\r\n
<body>\r\n
<h1>Index of /downloads/</h1><hr><pre><a href="../">../</a>\r\n
<a href="archive/">archive/</a>                                           ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩                  …
<a href="price-list-2026.csv">price-list-2026.csv</a>                                ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩       …
<a href="terms.txt">terms.txt</a>                                          ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩                 …
</pre><hr></body>\r\n
</html>\r\n
```

### get-ka-10-downloads-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>Index of /downloads/</title></head>\r\n
<body>\r\n
<h1>Index of /downloads/</h1><hr><pre><a href="../">../</a>\r\n
<a href="archive/">archive/</a>                                           ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩                  …
<a href="price-list-2026.csv">price-list-2026.csv</a>                                ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩       …
<a href="terms.txt">terms.txt</a>                                          ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩                 …
</pre><hr></body>\r\n
</html>\r\n
```

### head-absent-10-downloads-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Connection: close\r\n
\r\n
```

### head-ka-10-downloads-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Connection: keep-alive\r\n
\r\n
```

### get-absent-10-nohost-downloads-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>Index of /downloads/</title></head>\r\n
<body>\r\n
<h1>Index of /downloads/</h1><hr><pre><a href="../">../</a>\r\n
<a href="archive/">archive/</a>                                           ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩                  …
<a href="price-list-2026.csv">price-list-2026.csv</a>                                ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩       …
<a href="terms.txt">terms.txt</a>                                          ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩                 …
</pre><hr></body>\r\n
</html>\r\n
```

### get-ka-10-nohost-downloads-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>Index of /downloads/</title></head>\r\n
<body>\r\n
<h1>Index of /downloads/</h1><hr><pre><a href="../">../</a>\r\n
<a href="archive/">archive/</a>                                           ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩                  …
<a href="price-list-2026.csv">price-list-2026.csv</a>                                ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩       …
<a href="terms.txt">terms.txt</a>                                          ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩                 …
</pre><hr></body>\r\n
</html>\r\n
```

### head-absent-10-nohost-downloads-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Connection: close\r\n
\r\n
```

### get-absent-10-downloads-archive-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>Index of /downloads/archive/</title></head>\r\n
<body>\r\n
<h1>Index of /downloads/archive/</h1><hr><pre><a href="../">../</a>\r\n
<a href="price-list-2025.csv">price-list-2025.csv</a>                                ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩       …
</pre><hr></body>\r\n
</html>\r\n
```

### get-close-10-downloads-archive-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>Index of /downloads/archive/</title></head>\r\n
<body>\r\n
<h1>Index of /downloads/archive/</h1><hr><pre><a href="../">../</a>\r\n
<a href="price-list-2025.csv">price-list-2025.csv</a>                                ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩       …
</pre><hr></body>\r\n
</html>\r\n
```

### get-ka-10-downloads-archive-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>Index of /downloads/archive/</title></head>\r\n
<body>\r\n
<h1>Index of /downloads/archive/</h1><hr><pre><a href="../">../</a>\r\n
<a href="price-list-2025.csv">price-list-2025.csv</a>                                ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩       …
</pre><hr></body>\r\n
</html>\r\n
```

### head-absent-10-downloads-archive-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Connection: close\r\n
\r\n
```

### head-ka-10-downloads-archive-slash (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Connection: keep-alive\r\n
\r\n
```

### get-absent-10-nohost-downloads-archive-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>Index of /downloads/archive/</title></head>\r\n
<body>\r\n
<h1>Index of /downloads/archive/</h1><hr><pre><a href="../">../</a>\r\n
<a href="price-list-2025.csv">price-list-2025.csv</a>                                ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩       …
</pre><hr></body>\r\n
</html>\r\n
```

### get-ka-10-nohost-downloads-archive-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>Index of /downloads/archive/</title></head>\r\n
<body>\r\n
<h1>Index of /downloads/archive/</h1><hr><pre><a href="../">../</a>\r\n
<a href="price-list-2025.csv">price-list-2025.csv</a>                                ⟨persona fact content_mtime.nginx_autoindex (Identity), unconfirmed⟩       …
</pre><hr></body>\r\n
</html>\r\n
```

### head-absent-10-nohost-downloads-archive-slash (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Connection: close\r\n
\r\n
```

### options-absent-index-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-close-index-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-ka-index-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-absent-index-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-close-index-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-ka-index-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-close-about-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-ka-about-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-close-about-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-ka-about-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-absent-contact-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-close-contact-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-ka-contact-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-absent-contact-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-close-contact-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-ka-contact-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-absent-robots-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-close-robots-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-ka-robots-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-absent-robots-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-close-robots-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-ka-robots-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-absent-favicon-ico (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-close-favicon-ico (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-ka-favicon-ico (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-absent-favicon-ico (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-close-favicon-ico (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-ka-favicon-ico (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-absent-sitemap-xml (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-close-sitemap-xml (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-ka-sitemap-xml (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-absent-sitemap-xml (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-close-sitemap-xml (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-ka-sitemap-xml (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-absent-well-known-security-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-close-well-known-security-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-ka-well-known-security-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-absent-well-known-security-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-close-well-known-security-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-ka-well-known-security-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-absent-assets-css-site-css (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-close-assets-css-site-css (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-ka-assets-css-site-css (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-absent-assets-css-site-css (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-close-assets-css-site-css (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-ka-assets-css-site-css (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-absent-assets-js-site-js (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-close-assets-js-site-js (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-ka-assets-js-site-js (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-absent-assets-js-site-js (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-close-assets-js-site-js (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-ka-assets-js-site-js (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-absent-assets-img-logo-svg (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-close-assets-img-logo-svg (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-ka-assets-img-logo-svg (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-absent-assets-img-logo-svg (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-close-assets-img-logo-svg (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-ka-assets-img-logo-svg (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-absent-downloads-price-list-2026-csv (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-close-downloads-price-list-2026-csv (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-ka-downloads-price-list-2026-csv (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-absent-downloads-price-list-2026-csv (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-close-downloads-price-list-2026-csv (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-ka-downloads-price-list-2026-csv (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-absent-downloads-terms-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-close-downloads-terms-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-ka-downloads-terms-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-absent-downloads-terms-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-close-downloads-terms-txt (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-ka-downloads-terms-txt (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-absent-docs-getting-started-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-close-docs-getting-started-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### options-ka-docs-getting-started-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-absent-docs-getting-started-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-close-docs-getting-started-html (5 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### post-ka-docs-getting-started-html (5 runs, outcome open by None)

step 1 (Http):

```text
HTTP/1.1 405 Not Allowed\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: keep-alive\r\n
\r\n
<html>\r\n
<head><title>405 Not Allowed</title></head>\r\n
<body>\r\n
<center><h1>405 Not Allowed</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

