# Variability analysis — http-malformed v1

**PASS** — every varying byte is classified.

## Summary

- captures: nginx-1.30.9-A-immediate-20261215T202431Z-d4a9 (A immediate, 1490 runs)
- responses: 148, constant segments: 2299, fields: 505, explained issues: 0
- persona-derived: 362
- time-derived: 143

## Fields

| Field | Class | Length | Varies with | Example |
|---|---|---|---|---|
| `cl-te-both/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:31 GMT` |
| `cl-duplicate-differ/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:31 GMT` |
| `te-chunked-twice/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:31 GMT` |
| `te-xchunked/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:31 GMT` |
| `te-chunked-case/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:31 GMT` |
| `te-space-colon/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:31 GMT` |
| `te-obs-fold/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:31 GMT` |
| `te-http10/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:31 GMT` |
| `chunk-ext/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:31 GMT` |
| `chunk-upper-hex/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:31 GMT` |
| `chunk-leading-zeros/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:31 GMT` |
| `chunk-overflow/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:31 GMT` |
| `chunk-negative/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:31 GMT` |
| `chunk-invalid/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:31 GMT` |
| `chunk-bare-lf/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:31 GMT` |
| `chunk-missing-crlf/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:31 GMT` |
| `chunk-trailers/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:31 GMT` |
| `chunk-no-last/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:31 GMT` |
| `cl-short-smuggle/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:36 GMT` |
| `cl-long-wait/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:36 GMT` |
| `pipeline-garbage-second/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:41 GMT` |
| `pipeline-garbage-second/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-garbage-second/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `pipeline-garbage-second/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `pipeline-garbage-second/1/m1/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:41 GMT` |
| `pipeline-trailing-crlf/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:41 GMT` |
| `pipeline-trailing-crlf/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `pipeline-trailing-crlf/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `pipeline-trailing-crlf/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-body-no-length/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:43 GMT` |
| `get-body-no-length/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `get-body-no-length/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `get-body-no-length/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `get-body-no-length/1/m1/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:43 GMT` |
| `header-no-colon/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:43 GMT` |
| `header-space-before-colon/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:43 GMT` |
| `header-empty-name/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:43 GMT` |
| `header-name-space/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:43 GMT` |
| `header-name-utf8/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:43 GMT` |
| `header-name-utf8/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `header-name-utf8/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `header-name-utf8/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-name-utf8/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-name-utf8/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-name-utf8/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-name-utf8/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `header-name-utf8/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `header-name-utf8/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-name-utf8/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-name-utf8/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `header-name-utf8/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `header-name-utf8/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-name-utf8/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-name-underscore/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `header-name-underscore/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `header-name-underscore/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `header-name-underscore/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-name-underscore/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-name-underscore/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-name-underscore/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-name-underscore/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `header-name-underscore/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `header-name-underscore/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-name-underscore/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-name-underscore/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `header-name-underscore/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `header-name-underscore/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-name-underscore/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-obs-fold/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `header-obs-fold-first/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `header-nul-value/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `header-cr-value/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `header-high-bytes/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `header-high-bytes/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `header-high-bytes/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `header-high-bytes/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-high-bytes/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-high-bytes/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-high-bytes/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-high-bytes/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `header-high-bytes/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `header-high-bytes/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-high-bytes/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-high-bytes/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `header-high-bytes/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `header-high-bytes/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-high-bytes/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-utf8-value/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `header-utf8-value/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `header-utf8-value/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `header-utf8-value/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-utf8-value/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-utf8-value/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-utf8-value/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-utf8-value/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `header-utf8-value/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `header-utf8-value/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-utf8-value/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-utf8-value/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `header-utf8-value/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `header-utf8-value/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-utf8-value/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-empty-value/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `header-empty-value/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `header-empty-value/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `header-empty-value/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-empty-value/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-empty-value/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-empty-value/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-empty-value/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `header-empty-value/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `header-empty-value/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-empty-value/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-empty-value/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `header-empty-value/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `header-empty-value/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-empty-value/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-no-space/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `header-no-space/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `header-no-space/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `header-no-space/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-no-space/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-no-space/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-no-space/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-no-space/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `header-no-space/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `header-no-space/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-no-space/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-no-space/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `header-no-space/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `header-no-space/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-no-space/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-tab-value/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `header-tab-value/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `header-tab-value/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `header-tab-value/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-tab-value/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-tab-value/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-tab-value/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-tab-value/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `header-tab-value/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `header-tab-value/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-tab-value/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-tab-value/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `header-tab-value/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `header-tab-value/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-tab-value/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `cl-duplicate-same/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `cl-negative/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `cl-non-numeric/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `cl-plus/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `cl-huge/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `cl-list/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `te-unknown/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `te-identity/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `expect-unknown/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `expect-unknown/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `expect-unknown/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `expect-unknown/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `expect-unknown/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `expect-unknown/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `expect-unknown/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `expect-unknown/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `expect-unknown/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `expect-unknown/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `expect-unknown/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `expect-unknown/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `expect-unknown/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `expect-unknown/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `expect-unknown/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `upgrade-garbage/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `upgrade-garbage/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `upgrade-garbage/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `upgrade-garbage/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `upgrade-garbage/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `upgrade-garbage/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `upgrade-garbage/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `upgrade-garbage/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `upgrade-garbage/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `upgrade-garbage/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `upgrade-garbage/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `upgrade-garbage/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `upgrade-garbage/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `upgrade-garbage/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `upgrade-garbage/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-name-8k/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `header-name-8k/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `header-name-8k/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `header-name-8k/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-name-8k/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-name-8k/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-name-8k/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-name-8k/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `header-name-8k/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `header-name-8k/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-name-8k/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-name-8k/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `header-name-8k/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `header-name-8k/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-name-8k/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-value-4k/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `header-value-4k/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `header-value-4k/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `header-value-4k/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-value-4k/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-value-4k/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-value-4k/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-value-4k/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `header-value-4k/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `header-value-4k/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-value-4k/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-value-4k/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `header-value-4k/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `header-value-4k/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-value-4k/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-value-8k/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `header-value-16k/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `header-value-64k/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `cookie-16k/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `header-count-100/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `header-count-100/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `header-count-100/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `header-count-100/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-count-100/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-count-100/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-count-100/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-count-100/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `header-count-100/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `header-count-100/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-count-100/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-count-100/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `header-count-100/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `header-count-100/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-count-100/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-count-99/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `header-count-99/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `header-count-99/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `header-count-99/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-count-99/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-count-99/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-count-99/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `header-count-99/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `header-count-99/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `header-count-99/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-count-99/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-count-99/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `header-count-99/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `header-count-99/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-count-99/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `header-count-1000/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `headers-total-40k/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:44 GMT` |
| `nmap-getrequest/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-getrequest/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `nmap-getrequest/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `nmap-getrequest/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `nmap-getrequest/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `nmap-getrequest/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `nmap-getrequest/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `nmap-getrequest/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `nmap-getrequest/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `nmap-getrequest/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `nmap-getrequest/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `nmap-getrequest/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `nmap-getrequest/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `nmap-getrequest/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `nmap-getrequest/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `nmap-httpoptions/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-rtsprequest/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-rpccheck/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-dnsversionbindreqtcp/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-dnsstatusrequesttcp/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-help/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-sslsessionreq/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-terminalservercookie/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-tlssessionreq/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-kerberos/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-smbprogneg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-x11probe/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-fourohfourrequest/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-lpdstring/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-ldapsearchreq/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-ldapbindreq/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-sipoptions/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-landesk-rc/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-terminalserver/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-ncp/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-notesrpc/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-javarmi/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-wmsrequest/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-oracle-tns/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-ms-sql-s/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-afp/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `nmap-giop/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `version-http12/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `version-http12/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `version-http12/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `version-http12/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `version-http12/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `version-http12/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `version-http12/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `version-http12/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `version-http12/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `version-http12/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `version-http12/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `version-http12/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `version-http12/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `version-http12/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `version-http12/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `version-http20-text/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `version-http3/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `version-http09-explicit/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `version-lowercase/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `version-garbage/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `version-no-minor/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `version-big/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `version-two-digit-minor/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `version-two-digit-minor/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `version-two-digit-minor/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `version-two-digit-minor/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `version-two-digit-minor/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `version-two-digit-minor/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `version-two-digit-minor/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `version-two-digit-minor/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `version-two-digit-minor/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `version-two-digit-minor/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `version-two-digit-minor/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `version-two-digit-minor/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `version-two-digit-minor/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `version-two-digit-minor/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `version-two-digit-minor/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `version-leading-zero/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `version-trailing-space/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `version-trailing-space/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `version-trailing-space/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `version-trailing-space/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `version-trailing-space/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `version-trailing-space/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `version-trailing-space/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `version-trailing-space/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `version-trailing-space/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `version-trailing-space/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `version-trailing-space/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `version-trailing-space/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `version-trailing-space/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `version-trailing-space/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `version-trailing-space/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `version-extra-token/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `double-space/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `double-space/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `double-space/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `double-space/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `double-space/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `double-space/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `double-space/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `double-space/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `double-space/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `double-space/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `double-space/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `double-space/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `double-space/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `double-space/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `double-space/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tab-separator/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `leading-space/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `uri-missing/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `uri-star-get/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `uri-no-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `uri-space/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `uri-nul/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `uri-ctl/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `uri-del/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `uri-high-byte/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `uri-utf8/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `uri-fragment/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `uri-fragment/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `uri-fragment/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `uri-fragment/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `uri-scheme-relative/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `uri-backslash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `method-only/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `method-nul/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `method-with-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `bare-lf/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `bare-lf/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `bare-lf/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `bare-lf/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `bare-lf/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `bare-lf/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `bare-lf/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `bare-lf/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `bare-lf/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `bare-lf/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `bare-lf/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `bare-lf/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `bare-lf/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `bare-lf/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `bare-lf/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `bare-cr/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `mixed-eol/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `mixed-eol/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `mixed-eol/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `mixed-eol/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `mixed-eol/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `mixed-eol/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `mixed-eol/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `mixed-eol/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `mixed-eol/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `mixed-eol/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `mixed-eol/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `mixed-eol/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `mixed-eol/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `mixed-eol/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `mixed-eol/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `leading-crlf/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `leading-crlf/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `leading-crlf/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `leading-crlf/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `leading-crlf/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `leading-crlf/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `leading-crlf/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `leading-crlf/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `leading-crlf/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `leading-crlf/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `leading-crlf/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `leading-crlf/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `leading-crlf/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `leading-crlf/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `leading-crlf/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `many-leading-crlf/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:24:55 GMT` |
| `many-leading-crlf/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `many-leading-crlf/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `many-leading-crlf/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `many-leading-crlf/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `many-leading-crlf/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `many-leading-crlf/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `many-leading-crlf/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `many-leading-crlf/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `many-leading-crlf/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `many-leading-crlf/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `many-leading-crlf/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `many-leading-crlf/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `many-leading-crlf/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `many-leading-crlf/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `request-line-8k/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:25:03 GMT` |
| `request-line-9k/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:25:03 GMT` |
| `request-line-70k/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:25:03 GMT` |
| `slowloris-5s/9/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 15 Dec 2026 20:28:23 GMT` |
| `slowloris-5s/9/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `slowloris-5s/9/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `slowloris-5s/9/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `slowloris-5s/9/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `slowloris-5s/9/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `slowloris-5s/9/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `slowloris-5s/9/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `slowloris-5s/9/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `slowloris-5s/9/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `slowloris-5s/9/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `slowloris-5s/9/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `slowloris-5s/9/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `slowloris-5s/9/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `slowloris-5s/9/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `slowloris-25s/3/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 15 Dec 2026 20:28:48 GMT` |
| `slowloris-25s/3/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `slowloris-25s/3/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `slowloris-25s/3/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `slowloris-25s/3/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `slowloris-25s/3/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `slowloris-25s/3/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `slowloris-25s/3/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `slowloris-25s/3/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `slowloris-25s/3/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `slowloris-25s/3/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `slowloris-25s/3/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `slowloris-25s/3/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `slowloris-25s/3/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `slowloris-25s/3/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `slow-body/3/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Tue, 15 Dec 2026 20:28:48 GMT` |
| `byte-split/7/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:29:13 GMT` |
| `byte-split/7/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `byte-split/7/m0/h/etag/0/0` | persona fact content_mtime.epoch_hex (Identity), unconfirmed | 8–8 |  | `69b529dd` |
| `byte-split/7/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `byte-split/7/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `byte-split/7/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `byte-split/7/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `byte-split/7/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `byte-split/7/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `byte-split/7/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `byte-split/7/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `byte-split/7/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `byte-split/7/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `byte-split/7/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `byte-split/7/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `tls-clienthello-on-http/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:29:14 GMT` |
| `ssh-banner-on-http/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:29:14 GMT` |
| `smtp-ehlo-on-http/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:29:14 GMT` |
| `ftp-user-on-http/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:29:14 GMT` |
| `binary-garbage/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:29:14 GMT` |
| `nul-bytes/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:29:14 GMT` |
| `proxy-v1/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:29:14 GMT` |
| `proxy-v2/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:29:14 GMT` |
| `telnet-iac/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:29:14 GMT` |
| `rtsp-describe/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:29:14 GMT` |
| `sip-options/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:29:14 GMT` |
| `json-rpc/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:29:14 GMT` |
| `template-literal/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Tue, 15 Dec 2026 20:29:14 GMT` |

## Templates

### cl-te-both (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### cl-duplicate-differ (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### te-chunked-twice (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 501 Not Implemented\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 165\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>501 Not Implemented</title></head>\r\n
<body>\r\n
<center><h1>501 Not Implemented</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### te-xchunked (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 501 Not Implemented\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 165\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>501 Not Implemented</title></head>\r\n
<body>\r\n
<center><h1>501 Not Implemented</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### te-chunked-case (10 runs, outcome fin by Server)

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

### te-space-colon (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### te-obs-fold (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### te-http10 (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### chunk-ext (10 runs, outcome fin by Server)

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

### chunk-upper-hex (10 runs, outcome fin by Server)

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

### chunk-leading-zeros (10 runs, outcome fin by Server)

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

### chunk-overflow (10 runs, outcome fin by Server)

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

### chunk-negative (10 runs, outcome fin by Server)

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

### chunk-invalid (10 runs, outcome fin by Server)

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

### chunk-bare-lf (10 runs, outcome fin by Server)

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

### chunk-missing-crlf (10 runs, outcome fin by Server)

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

### chunk-trailers (10 runs, outcome fin by Server)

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

### chunk-no-last (10 runs, outcome fin by Server)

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

### cl-short-smuggle (10 runs, outcome fin by Server)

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

### cl-long-wait (10 runs, outcome fin by Server)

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

### pipeline-garbage-second (10 runs, outcome fin by Server)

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
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### pipeline-trailing-crlf (10 runs, outcome open by None)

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

### get-body-no-length (10 runs, outcome fin by Server)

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
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### header-no-colon (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### header-space-before-colon (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### header-empty-name (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### header-name-space (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### header-name-utf8 (10 runs, outcome fin by Server)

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

### header-name-underscore (10 runs, outcome fin by Server)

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

### header-obs-fold (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### header-obs-fold-first (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### header-nul-value (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### header-cr-value (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### header-high-bytes (10 runs, outcome fin by Server)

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

### header-utf8-value (10 runs, outcome fin by Server)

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

### header-empty-value (10 runs, outcome fin by Server)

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

### header-no-space (10 runs, outcome fin by Server)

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

### header-tab-value (10 runs, outcome fin by Server)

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

### cl-duplicate-same (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### cl-negative (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### cl-non-numeric (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### cl-plus (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### cl-huge (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### cl-list (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### te-unknown (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 501 Not Implemented\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 165\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>501 Not Implemented</title></head>\r\n
<body>\r\n
<center><h1>501 Not Implemented</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### te-identity (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 501 Not Implemented\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 165\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>501 Not Implemented</title></head>\r\n
<body>\r\n
<center><h1>501 Not Implemented</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### expect-unknown (10 runs, outcome fin by Server)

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

### upgrade-garbage (10 runs, outcome fin by Server)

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

### header-name-8k (10 runs, outcome fin by Server)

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

### header-value-4k (10 runs, outcome fin by Server)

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

### header-value-8k (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 233\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Request Header Or Cookie Too Large</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<center>Request Header Or Cookie Too Large</center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### header-value-16k (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 233\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Request Header Or Cookie Too Large</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<center>Request Header Or Cookie Too Large</center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### header-value-64k (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 233\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Request Header Or Cookie Too Large</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<center>Request Header Or Cookie Too Large</center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### cookie-16k (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 233\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Request Header Or Cookie Too Large</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<center>Request Header Or Cookie Too Large</center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### header-count-100 (10 runs, outcome fin by Server)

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

### header-count-99 (10 runs, outcome fin by Server)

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

### header-count-1000 (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 233\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Request Header Or Cookie Too Large</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<center>Request Header Or Cookie Too Large</center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### headers-total-40k (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 233\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Request Header Or Cookie Too Large</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<center>Request Header Or Cookie Too Large</center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-null (10 runs, outcome timeout by None)

step 0 (Empty):

```text
```

### nmap-genericlines (10 runs, outcome timeout by None)

step 1 (Empty):

```text
```

### nmap-getrequest (10 runs, outcome fin by Server)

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

### nmap-httpoptions (10 runs, outcome fin by Server)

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

### nmap-rtsprequest (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-rpccheck (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-dnsversionbindreqtcp (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-dnsstatusrequesttcp (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-help (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-sslsessionreq (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-terminalservercookie (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-tlssessionreq (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-kerberos (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-smbprogneg (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-x11probe (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-fourohfourrequest (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 153\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>404 Not Found</title></head>\r\n
<body>\r\n
<center><h1>404 Not Found</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-lpdstring (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-ldapsearchreq (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-ldapbindreq (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-sipoptions (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-landesk-rc (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-terminalserver (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-ncp (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-notesrpc (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-javarmi (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-wmsrequest (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-oracle-tns (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-ms-sql-s (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-afp (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nmap-giop (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### version-http12 (10 runs, outcome fin by Server)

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

### version-http20-text (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 505 HTTP Version Not Supported\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 187\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>505 HTTP Version Not Supported</title></head>\r\n
<body>\r\n
<center><h1>505 HTTP Version Not Supported</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### version-http3 (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 505 HTTP Version Not Supported\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 187\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>505 HTTP Version Not Supported</title></head>\r\n
<body>\r\n
<center><h1>505 HTTP Version Not Supported</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### version-http09-explicit (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### version-lowercase (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### version-garbage (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### version-no-minor (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### version-big (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 505 HTTP Version Not Supported\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 187\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>505 HTTP Version Not Supported</title></head>\r\n
<body>\r\n
<center><h1>505 HTTP Version Not Supported</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### version-two-digit-minor (10 runs, outcome fin by Server)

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

### version-leading-zero (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### version-trailing-space (10 runs, outcome fin by Server)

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

### version-extra-token (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### double-space (10 runs, outcome fin by Server)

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

### tab-separator (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### leading-space (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### uri-missing (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### uri-star-get (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### uri-no-slash (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### uri-space (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### uri-nul (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### uri-ctl (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### uri-del (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### uri-high-byte (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 153\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>404 Not Found</title></head>\r\n
<body>\r\n
<center><h1>404 Not Found</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### uri-utf8 (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 153\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>404 Not Found</title></head>\r\n
<body>\r\n
<center><h1>404 Not Found</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### uri-fragment (10 runs, outcome fin by Server)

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

### uri-scheme-relative (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 153\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>404 Not Found</title></head>\r\n
<body>\r\n
<center><h1>404 Not Found</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### uri-backslash (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 153\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>404 Not Found</title></head>\r\n
<body>\r\n
<center><h1>404 Not Found</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### method-only (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### method-nul (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### method-with-slash (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### bare-lf (10 runs, outcome fin by Server)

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

### bare-cr (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### mixed-eol (10 runs, outcome fin by Server)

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

### leading-crlf (10 runs, outcome fin by Server)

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

### many-leading-crlf (10 runs, outcome fin by Server)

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

### empty-request (10 runs, outcome timeout by None)

step 1 (Empty):

```text
```

### request-line-8k (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 153\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>404 Not Found</title></head>\r\n
<body>\r\n
<center><h1>404 Not Found</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### request-line-9k (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 414 Request-URI Too Large\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 177\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>414 Request-URI Too Large</title></head>\r\n
<body>\r\n
<center><h1>414 Request-URI Too Large</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### request-line-70k (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 414 Request-URI Too Large\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 177\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>414 Request-URI Too Large</title></head>\r\n
<body>\r\n
<center><h1>414 Request-URI Too Large</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### idle-no-request (10 runs, outcome fin by Server)

step 0 (Empty):

```text
```

### partial-request-line (10 runs, outcome fin by Server)

step 1 (Empty):

```text
```

### partial-headers (10 runs, outcome fin by Server)

step 1 (Empty):

```text
```

### slowloris-5s (10 runs, outcome fin by Server)

step 9 (Http):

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

### slowloris-25s (10 runs, outcome fin by Server)

step 3 (Http):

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

### slow-body (10 runs, outcome fin by Server)

step 3 (Http):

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

### byte-split (10 runs, outcome fin by Server)

step 7 (Http):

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

### half-close-partial (10 runs, outcome fin by Client)

### rst-after-partial (10 runs, outcome rst by Client)

step 1 (Empty):

```text
```

### tls-clienthello-on-http (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### ssh-banner-on-http (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### smtp-ehlo-on-http (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### ftp-user-on-http (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### binary-garbage (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### nul-bytes (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### proxy-v1 (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### proxy-v2 (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### telnet-iac (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### rtsp-describe (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### sip-options (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### json-rpc (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 400 Bad Request\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 157\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>400 Bad Request</title></head>\r\n
<body>\r\n
<center><h1>400 Bad Request</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

### template-literal (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Server: nginx/1.30.9\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Content-Type: text/html\r\n
Content-Length: 153\r\n
Connection: close\r\n
\r\n
<html>\r\n
<head><title>404 Not Found</title></head>\r\n
<body>\r\n
<center><h1>404 Not Found</h1></center>\r\n
<hr><center>nginx/1.30.9</center>\r\n
</body>\r\n
</html>\r\n
```

