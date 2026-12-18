# Variability analysis — http-class v1

**PASS** — every varying byte is classified.

## Summary

- captures: httpd-2.4.72-A-immediate-20261217T114801Z-a0f3 (A immediate, 2330 runs)
- responses: 233, constant segments: 3776, fields: 871, explained issues: 0
- persona-derived: 638
- time-derived: 233

## Fields

| Field | Class | Length | Varies with | Example |
|---|---|---|---|---|
| `enc-pct-dot/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-dot/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `enc-pct-dot/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `enc-pct-dot/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-letter/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-letter/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `enc-pct-letter/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `enc-pct-letter/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-lower-hex/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-lower-hex/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-slash/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-dotdot/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-dotdot/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `enc-pct-dotdot/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `enc-pct-dotdot/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-dotdot-upper/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-dotdot-upper/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `enc-pct-dotdot-upper/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `enc-pct-dotdot-upper/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-dotdot-mixed/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-dotdot-mixed/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `enc-pct-dotdot-mixed/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `enc-pct-dotdot-mixed/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-dotdot-slash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-dotdot-slash/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-dotdot-backslash/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-dotdot-backslash/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-all-encoded/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-all-encoded/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-above-root/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-above-root/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-double/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-double/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-overlong/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-overlong/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-u-encoding/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-u-encoding/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-nul/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-nul/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-space/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-space/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-lf/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-lf/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-crlf-inject/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-crlf-inject/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-invalid/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-invalid/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-truncated/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-truncated/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-truncated-1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-truncated-1/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-utf8/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-utf8/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-utf8-invalid/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-utf8-invalid/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-rtl/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-rtl/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-high/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-high/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-tilde/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-tilde/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-question/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-question/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-hash/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-hash/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-pct-plus/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-pct-plus/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `enc-backslash-dotdot/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `enc-backslash-dotdot/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-html/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-htm/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-htm/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-php/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-php/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-php5/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-php5/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-phtml/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-phtml/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-asp/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-asp/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-aspx/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-aspx/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-jsp/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-jsp/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-do/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-do/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-action/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-action/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-cgi/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-cgi/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-pl/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-pl/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-py/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-py/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-rb/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-rb/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-sh/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-sh/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-txt/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-md/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-md/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-json/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-json/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-xml/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-xml/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-yml/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-yml/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-yaml/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-yaml/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-ini/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-ini/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-conf/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-conf/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-cfg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-cfg/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-config/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-config/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-env/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-env/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-log/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-log/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-sql/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-sql/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-db/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-db/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-sqlite/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-sqlite/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-bak/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-bak/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-old/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-old/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-orig/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-orig/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-save/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-save/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-swp/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-swp/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-tmp/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-tmp/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-zip/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-zip/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-tar/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-tar/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-tar-gz/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-tar-gz/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-tgz/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-tgz/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-gz/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-gz/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-7z/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-7z/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-rar/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-rar/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-war/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-war/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-jar/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-jar/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-js/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-js/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-css/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-css/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-map/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-map/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-png/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-png/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-jpg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-jpg/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-gif/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-gif/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-ico/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-ico/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-svg/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-svg/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-webp/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-webp/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-pdf/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-pdf/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-doc/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-doc/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-xls/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-xls/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-csv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-csv/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-exe/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-exe/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-dll/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-dll/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-bin/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-bin/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-key/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-key/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-pem/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-pem/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-crt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-crt/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ext-p12/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ext-p12/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `ua-empty/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ua-empty/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ua-empty/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ua-empty/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-empty/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-empty/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-empty/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-empty/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `ua-empty/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `ua-empty/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-empty/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-empty/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `ua-empty/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `ua-empty/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-empty/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-sqlmap/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ua-sqlmap/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ua-sqlmap/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ua-sqlmap/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-sqlmap/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-sqlmap/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-sqlmap/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-sqlmap/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `ua-sqlmap/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `ua-sqlmap/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-sqlmap/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-sqlmap/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `ua-sqlmap/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `ua-sqlmap/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-sqlmap/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-nmap/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ua-nmap/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ua-nmap/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ua-nmap/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-nmap/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-nmap/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-nmap/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-nmap/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `ua-nmap/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `ua-nmap/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-nmap/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-nmap/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `ua-nmap/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `ua-nmap/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-nmap/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-zgrab/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ua-zgrab/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ua-zgrab/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ua-zgrab/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-zgrab/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-zgrab/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-zgrab/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-zgrab/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `ua-zgrab/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `ua-zgrab/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-zgrab/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-zgrab/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `ua-zgrab/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `ua-zgrab/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-zgrab/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-python/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ua-python/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ua-python/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ua-python/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-python/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-python/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-python/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-python/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `ua-python/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `ua-python/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-python/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-python/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `ua-python/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `ua-python/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-python/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-go/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ua-go/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ua-go/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ua-go/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-go/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-go/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-go/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-go/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `ua-go/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `ua-go/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-go/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-go/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `ua-go/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `ua-go/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-go/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-masscan/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ua-masscan/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ua-masscan/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ua-masscan/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-masscan/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-masscan/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-masscan/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-masscan/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `ua-masscan/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `ua-masscan/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-masscan/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-masscan/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `ua-masscan/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `ua-masscan/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-masscan/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-long/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `ua-long/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `ua-long/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `ua-long/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-long/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-long/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-long/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `ua-long/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `ua-long/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `ua-long/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-long/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-long/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `ua-long/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `ua-long/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `ua-long/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-header/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `rand-header/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `rand-header/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `rand-header/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-header/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-header/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-header/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-header/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `rand-header/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `rand-header/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-header/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-header/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `rand-header/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `rand-header/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-header/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-headers-10/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `rand-headers-10/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `rand-headers-10/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `rand-headers-10/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-headers-10/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-headers-10/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-headers-10/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-headers-10/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `rand-headers-10/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `rand-headers-10/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-headers-10/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-headers-10/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `rand-headers-10/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `rand-headers-10/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-headers-10/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-cookie/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `rand-cookie/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `rand-cookie/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `rand-cookie/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-cookie/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-cookie/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-cookie/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-cookie/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `rand-cookie/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `rand-cookie/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-cookie/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-cookie/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `rand-cookie/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `rand-cookie/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-cookie/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-auth-basic/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `rand-auth-basic/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `rand-auth-basic/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `rand-auth-basic/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-auth-basic/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-auth-basic/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-auth-basic/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-auth-basic/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `rand-auth-basic/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `rand-auth-basic/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-auth-basic/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-auth-basic/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `rand-auth-basic/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `rand-auth-basic/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-auth-basic/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-auth-bearer/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `rand-auth-bearer/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `rand-auth-bearer/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `rand-auth-bearer/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-auth-bearer/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-auth-bearer/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-auth-bearer/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-auth-bearer/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `rand-auth-bearer/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `rand-auth-bearer/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-auth-bearer/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-auth-bearer/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `rand-auth-bearer/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `rand-auth-bearer/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-auth-bearer/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-content-type/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `rand-content-type/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `rand-content-type/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `rand-content-type/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-content-type/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-content-type/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-content-type/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `rand-content-type/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `rand-content-type/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `rand-content-type/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-content-type/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-content-type/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `rand-content-type/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `rand-content-type/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `rand-content-type/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `x-original-url/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `x-original-url/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `x-original-url/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `x-original-url/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `x-original-url/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `x-original-url/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `x-original-url/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `x-original-url/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `x-original-url/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `x-original-url/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `x-original-url/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `x-original-url/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `x-original-url/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `x-original-url/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `x-original-url/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `x-http-method-override/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `x-http-method-override/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `x-http-method-override/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `x-http-method-override/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `x-http-method-override/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `x-http-method-override/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `x-http-method-override/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `x-http-method-override/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `x-http-method-override/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `x-http-method-override/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `x-http-method-override/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `x-http-method-override/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `x-http-method-override/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `x-http-method-override/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `x-http-method-override/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `origin-cors/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `origin-cors/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `origin-cors/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `origin-cors/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `origin-cors/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `origin-cors/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `origin-cors/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `origin-cors/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `origin-cors/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `origin-cors/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `origin-cors/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `origin-cors/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `origin-cors/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `origin-cors/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `origin-cors/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `cors-preflight/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `rand-path/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `rand-path/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `rand-path-12/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `rand-path-12/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `rand-path-hex/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `rand-path-hex/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `rand-path-digits/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `rand-path-digits/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `rand-dir/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:01 GMT` |
| `rand-dir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `rand-dir-file/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `rand-dir-file/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `rand-in-docs/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `rand-in-docs/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `rand-in-downloads/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `rand-in-downloads/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `rand-in-assets/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `rand-in-assets/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `rand-head/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `rand-post/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `rand-post/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `rand-options/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `rand-dotfile/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `rand-dotfile/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `rand-dotdir/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `rand-dotdir/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `rand-tilde/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `rand-tilde/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `rand-upper/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `rand-upper/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `deep-10/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `deep-10/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `deep-50/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `deep-50/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `deep-200/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `deep-200/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `deep-existing/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `deep-existing/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `deep-existing/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `deep-existing/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `path-4k/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `path-4k/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `double-slash-root/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `double-slash-root/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `double-slash-root/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `double-slash-root/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `double-slash-mid/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `double-slash-mid/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `double-slash-mid/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `double-slash-mid/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `double-slash-mid/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `double-slash-mid/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `double-slash-mid/1/m0/b16/0` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `double-slash-mid/1/m0/b18/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `double-slash-mid/1/m0/b18/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `double-slash-mid/1/m0/b18/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `double-slash-mid/1/m0/b18/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `dot-segment/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `dot-segment/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `dot-segment/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `dot-segment/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `dot-dot-inside/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `dot-dot-inside/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `dot-dot-inside/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `dot-dot-inside/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `dot-dot-above-root/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `dot-dot-above-root/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `trailing-dot/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `trailing-dot/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `trailing-slash-file/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `trailing-slash-file/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `path-info/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `path-info/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `path-info-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `path-info-html/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `case-upper/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `case-upper/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `case-upper/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `case-upper/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `case-mixed/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `case-mixed/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `case-mixed/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `case-mixed/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `semicolon/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `semicolon/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `dir-semicolon/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `dir-semicolon/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `index-php/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `index-php/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `q-empty/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `q-empty/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `q-empty/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `q-empty/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-empty/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-empty/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-empty/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-empty/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `q-empty/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `q-empty/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-empty/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-empty/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `q-empty/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `q-empty/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-empty/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-simple/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `q-simple/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `q-simple/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `q-simple/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-simple/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-simple/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-simple/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-simple/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `q-simple/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `q-simple/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-simple/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-simple/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `q-simple/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `q-simple/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-simple/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-rand/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `q-rand/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `q-rand/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `q-rand/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-rand/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-rand/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-rand/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-rand/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `q-rand/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `q-rand/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-rand/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-rand/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `q-rand/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `q-rand/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-rand/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-on-static/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `q-on-static/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `q-on-static/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `q-on-static/1/m0/b2/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `q-on-404/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `q-on-404/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `q-1k/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `q-1k/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `q-1k/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `q-1k/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-1k/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-1k/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-1k/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-1k/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `q-1k/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `q-1k/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-1k/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-1k/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `q-1k/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `q-1k/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-1k/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-4k/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `q-4k/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `q-4k/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `q-4k/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-4k/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-4k/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-4k/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-4k/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `q-4k/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `q-4k/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-4k/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-4k/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `q-4k/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `q-4k/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-4k/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-8k/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `q-8k/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `q-8k/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `q-8k/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-8k/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-8k/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-8k/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-8k/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `q-8k/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `q-8k/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-8k/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-8k/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `q-8k/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `q-8k/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-8k/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-16k/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `q-16k/1/m0/b9/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `q-many-params/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `q-many-params/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `q-many-params/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `q-many-params/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-many-params/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-many-params/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-many-params/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-many-params/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `q-many-params/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `q-many-params/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-many-params/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-many-params/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `q-many-params/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `q-many-params/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-many-params/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-repeated/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `q-repeated/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `q-repeated/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `q-repeated/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-repeated/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-repeated/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-repeated/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-repeated/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `q-repeated/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `q-repeated/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-repeated/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-repeated/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `q-repeated/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `q-repeated/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-repeated/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-special/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `q-special/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `q-special/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `q-special/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-special/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-special/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-special/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-special/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `q-special/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `q-special/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-special/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-special/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `q-special/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `q-special/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-special/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-unicode/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `q-unicode/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `q-unicode/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `q-unicode/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-unicode/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-unicode/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-unicode/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-unicode/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `q-unicode/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `q-unicode/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-unicode/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-unicode/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `q-unicode/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `q-unicode/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-unicode/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-fragment/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `q-fragment/1/m0/b8/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `q-sql/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `q-sql/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `q-sql/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `q-sql/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-sql/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-sql/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-sql/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-sql/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `q-sql/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `q-sql/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-sql/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-sql/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `q-sql/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `q-sql/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-sql/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-xss/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `q-xss/1/m0/h/last-modified/0/0` | persona fact content_mtime.http_date (Identity), unconfirmed | 29–29 |  | `Sat, 14 Mar 2026 09:26:53 GMT` |
| `q-xss/1/m0/h/etag/0/0` | persona fact content_mtime.epoch_us_hex (Identity), unconfirmed | 13–13 |  | `64cf896087140` |
| `q-xss/1/m0/b5/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-xss/1/m0/b11/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-xss/1/m0/b11/1` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-xss/1/m0/b15/0` | persona fact site_title (Identity), unconfirmed | 17–17 |  | `Northwind Trading` |
| `q-xss/1/m0/b16/0` | persona fact tagline (Identity), unconfirmed | 46–46 |  | `Wholesale coffee, tea and dry goods since 1998` |
| `q-xss/1/m0/b24/0` | persona fact phone (Identity), unconfirmed | 16–16 |  | `+44 20 7946 0321` |
| `q-xss/1/m0/b24/1` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-xss/1/m0/b24/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-xss/1/m0/b26/0` | persona fact organisation (Identity), unconfirmed | 21–21 |  | `Northwind Trading Ltd` |
| `q-xss/1/m0/b26/1` | persona fact city (Identity), unconfirmed | 6–6 |  | `London` |
| `q-xss/1/m0/b26/2` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `q-xss/1/m0/b26/3` | persona fact admin_email (Identity), unconfirmed | 35–35 |  | `webmaster@northwind-trading.example` |
| `autoindex-sort-mod/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `autoindex-sort-mod/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `autoindex-sort-name-desc/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `autoindex-sort-name-desc/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `autoindex-sort-size/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `autoindex-sort-size/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `autoindex-format/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `autoindex-format/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `autoindex-pattern/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `autoindex-pattern/1/m0/b10/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `autoindex-version-sort/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `autoindex-version-sort/1/m0/b12/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-admin/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-admin/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-administrator/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-administrator/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-login/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-login/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-wp-login/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-wp-login/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-xmlrpc/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-xmlrpc/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-phpmyadmin/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-phpmyadmin/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-pma/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-pma/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-git-head/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-git-head/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-git-config/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-git-config/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-svn-entries/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-svn-entries/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-hg/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-hg/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-env/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-env/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-env-prod/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-env-prod/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-ds-store/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-ds-store/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-htaccess/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-htaccess/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-htpasswd/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-htpasswd/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-aws-credentials/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-aws-credentials/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-server-status/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-server-status/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-server-status-auto/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-server-status-auto/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-server-info/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-server-info/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-nginx-status/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-nginx-status/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-status/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-status/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-cgi-bin/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-cgi-bin/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-cgi-bin-test/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-cgi-bin-printenv/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-icons/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-icons/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-icons-readme/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-icons-readme/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-icons-apache/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-icons-apache/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-manual/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-manual/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-config-php/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-config-php/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-info-php/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-info-php/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-phpinfo/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-phpinfo/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-backup-zip/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-backup-zip/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-dump-sql/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-dump-sql/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-actuator/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-actuator/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-api/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-api/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-api-v1/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-api-v1/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-swagger/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-swagger/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-graphql/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-graphql/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-console/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-console/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-owa/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-owa/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-autodiscover/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-autodiscover/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-ecp/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-ecp/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-remote-login/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-remote-login/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-global-protect/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-global-protect/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-vpn-tmui/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-vpn-tmui/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-phpunit/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-phpunit/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-boaform/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-boaform/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-hnap/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-hnap/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-solr/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-solr/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-jenkins/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-jenkins/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-manager-html/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-manager-html/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-druid/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-druid/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-telescope/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-telescope/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-debug-default/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-debug-default/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-well-known-openid/1/m0/h/date/0/0` | time Imf offset -0s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-well-known-openid/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-ads-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-ads-txt/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-humans-txt/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-humans-txt/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-crossdomain/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-crossdomain/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-apple-touch/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-apple-touch/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-sitemap-gz/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-sitemap-gz/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-shell-php/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-shell-php/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |
| `scan-cmd-asp/1/m0/h/date/0/0` | time Imf offset -1s | 29–29 | immediate | `Thu, 17 Dec 2026 11:48:02 GMT` |
| `scan-cmd-asp/1/m0/b7/0` | persona fact server_names (Identity), unconfirmed | 29–29 |  | `www.northwind-trading.example` |

## Templates

### enc-pct-dot (10 runs, outcome fin by Server)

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

### enc-pct-letter (10 runs, outcome fin by Server)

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

### enc-pct-lower-hex (10 runs, outcome fin by Server)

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

### enc-pct-slash (10 runs, outcome fin by Server)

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

### enc-pct-dotdot (10 runs, outcome fin by Server)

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

### enc-pct-dotdot-upper (10 runs, outcome fin by Server)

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

### enc-pct-dotdot-mixed (10 runs, outcome fin by Server)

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

### enc-pct-dotdot-slash (10 runs, outcome fin by Server)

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

### enc-pct-dotdot-backslash (10 runs, outcome fin by Server)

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

### enc-pct-all-encoded (10 runs, outcome fin by Server)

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

### enc-pct-above-root (10 runs, outcome fin by Server)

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

### enc-pct-double (10 runs, outcome fin by Server)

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

### enc-pct-overlong (10 runs, outcome fin by Server)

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

### enc-pct-u-encoding (10 runs, outcome fin by Server)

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

### enc-pct-nul (10 runs, outcome fin by Server)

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

### enc-pct-space (10 runs, outcome fin by Server)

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

### enc-pct-lf (10 runs, outcome fin by Server)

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

### enc-pct-crlf-inject (10 runs, outcome fin by Server)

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

### enc-pct-invalid (10 runs, outcome fin by Server)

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

### enc-pct-truncated (10 runs, outcome fin by Server)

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

### enc-pct-truncated-1 (10 runs, outcome fin by Server)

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

### enc-pct-utf8 (10 runs, outcome fin by Server)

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

### enc-pct-utf8-invalid (10 runs, outcome fin by Server)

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

### enc-pct-rtl (10 runs, outcome fin by Server)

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

### enc-pct-high (10 runs, outcome fin by Server)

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

### enc-pct-tilde (10 runs, outcome fin by Server)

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

### enc-pct-question (10 runs, outcome fin by Server)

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

### enc-pct-hash (10 runs, outcome fin by Server)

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

### enc-pct-plus (10 runs, outcome fin by Server)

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

### enc-backslash-dotdot (10 runs, outcome fin by Server)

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

### ext-html (10 runs, outcome fin by Server)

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

### ext-htm (10 runs, outcome fin by Server)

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

### ext-php (10 runs, outcome fin by Server)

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

### ext-php5 (10 runs, outcome fin by Server)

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

### ext-phtml (10 runs, outcome fin by Server)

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

### ext-asp (10 runs, outcome fin by Server)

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

### ext-aspx (10 runs, outcome fin by Server)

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

### ext-jsp (10 runs, outcome fin by Server)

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

### ext-do (10 runs, outcome fin by Server)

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

### ext-action (10 runs, outcome fin by Server)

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

### ext-cgi (10 runs, outcome fin by Server)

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

### ext-pl (10 runs, outcome fin by Server)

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

### ext-py (10 runs, outcome fin by Server)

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

### ext-rb (10 runs, outcome fin by Server)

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

### ext-sh (10 runs, outcome fin by Server)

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

### ext-txt (10 runs, outcome fin by Server)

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

### ext-md (10 runs, outcome fin by Server)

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

### ext-json (10 runs, outcome fin by Server)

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

### ext-xml (10 runs, outcome fin by Server)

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

### ext-yml (10 runs, outcome fin by Server)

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

### ext-yaml (10 runs, outcome fin by Server)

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

### ext-ini (10 runs, outcome fin by Server)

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

### ext-conf (10 runs, outcome fin by Server)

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

### ext-cfg (10 runs, outcome fin by Server)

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

### ext-config (10 runs, outcome fin by Server)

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

### ext-env (10 runs, outcome fin by Server)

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

### ext-log (10 runs, outcome fin by Server)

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

### ext-sql (10 runs, outcome fin by Server)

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

### ext-db (10 runs, outcome fin by Server)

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

### ext-sqlite (10 runs, outcome fin by Server)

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

### ext-bak (10 runs, outcome fin by Server)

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

### ext-old (10 runs, outcome fin by Server)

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

### ext-orig (10 runs, outcome fin by Server)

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

### ext-save (10 runs, outcome fin by Server)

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

### ext-swp (10 runs, outcome fin by Server)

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

### ext-tmp (10 runs, outcome fin by Server)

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

### ext-zip (10 runs, outcome fin by Server)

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

### ext-tar (10 runs, outcome fin by Server)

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

### ext-tar-gz (10 runs, outcome fin by Server)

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

### ext-tgz (10 runs, outcome fin by Server)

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

### ext-gz (10 runs, outcome fin by Server)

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

### ext-7z (10 runs, outcome fin by Server)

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

### ext-rar (10 runs, outcome fin by Server)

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

### ext-war (10 runs, outcome fin by Server)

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

### ext-jar (10 runs, outcome fin by Server)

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

### ext-js (10 runs, outcome fin by Server)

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

### ext-css (10 runs, outcome fin by Server)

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

### ext-map (10 runs, outcome fin by Server)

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

### ext-png (10 runs, outcome fin by Server)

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

### ext-jpg (10 runs, outcome fin by Server)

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

### ext-gif (10 runs, outcome fin by Server)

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

### ext-ico (10 runs, outcome fin by Server)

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

### ext-svg (10 runs, outcome fin by Server)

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

### ext-webp (10 runs, outcome fin by Server)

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

### ext-pdf (10 runs, outcome fin by Server)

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

### ext-doc (10 runs, outcome fin by Server)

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

### ext-xls (10 runs, outcome fin by Server)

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

### ext-csv (10 runs, outcome fin by Server)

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

### ext-exe (10 runs, outcome fin by Server)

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

### ext-dll (10 runs, outcome fin by Server)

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

### ext-bin (10 runs, outcome fin by Server)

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

### ext-key (10 runs, outcome fin by Server)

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

### ext-pem (10 runs, outcome fin by Server)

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

### ext-crt (10 runs, outcome fin by Server)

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

### ext-p12 (10 runs, outcome fin by Server)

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

### ua-empty (10 runs, outcome fin by Server)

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

### ua-sqlmap (10 runs, outcome fin by Server)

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

### ua-nmap (10 runs, outcome fin by Server)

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

### ua-zgrab (10 runs, outcome fin by Server)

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

### ua-python (10 runs, outcome fin by Server)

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

### ua-go (10 runs, outcome fin by Server)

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

### ua-masscan (10 runs, outcome fin by Server)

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

### ua-long (10 runs, outcome fin by Server)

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

### rand-header (10 runs, outcome fin by Server)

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

### rand-headers-10 (10 runs, outcome fin by Server)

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

### rand-cookie (10 runs, outcome fin by Server)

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

### rand-auth-basic (10 runs, outcome fin by Server)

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

### rand-auth-bearer (10 runs, outcome fin by Server)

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

### rand-content-type (10 runs, outcome fin by Server)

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

### x-original-url (10 runs, outcome fin by Server)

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

### x-http-method-override (10 runs, outcome fin by Server)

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

### origin-cors (10 runs, outcome fin by Server)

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

### cors-preflight (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Connection: close\r\n
Content-Type: text/html\r\n
\r\n
```

### rand-path (10 runs, outcome fin by Server)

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

### rand-path-12 (10 runs, outcome fin by Server)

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

### rand-path-hex (10 runs, outcome fin by Server)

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

### rand-path-digits (10 runs, outcome fin by Server)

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

### rand-dir (10 runs, outcome fin by Server)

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

### rand-dir-file (10 runs, outcome fin by Server)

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

### rand-in-docs (10 runs, outcome fin by Server)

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

### rand-in-downloads (10 runs, outcome fin by Server)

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

### rand-in-assets (10 runs, outcome fin by Server)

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

### rand-head (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 404 Not Found\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
```

### rand-post (10 runs, outcome fin by Server)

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

### rand-options (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Allow: GET,POST,OPTIONS,HEAD,TRACE\r\n
Content-Length: 0\r\n
Connection: close\r\n
\r\n
```

### rand-dotfile (10 runs, outcome fin by Server)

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

### rand-dotdir (10 runs, outcome fin by Server)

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

### rand-tilde (10 runs, outcome fin by Server)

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

### rand-upper (10 runs, outcome fin by Server)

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

### deep-10 (10 runs, outcome fin by Server)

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

### deep-50 (10 runs, outcome fin by Server)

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

### deep-200 (10 runs, outcome fin by Server)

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

### deep-existing (10 runs, outcome fin by Server)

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

### path-4k (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 403 Forbidden\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 347\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>403 Forbidden</title>\n
</head><body>\n
<h1>Forbidden</h1>\n
<p>You don't have permission to access this resource.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### double-slash-root (10 runs, outcome fin by Server)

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

### double-slash-mid (10 runs, outcome fin by Server)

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

### dot-segment (10 runs, outcome fin by Server)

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

### dot-dot-inside (10 runs, outcome fin by Server)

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

### dot-dot-above-root (10 runs, outcome fin by Server)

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

### trailing-dot (10 runs, outcome fin by Server)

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

### trailing-slash-file (10 runs, outcome fin by Server)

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

### path-info (10 runs, outcome fin by Server)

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

### path-info-html (10 runs, outcome fin by Server)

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

### case-upper (10 runs, outcome fin by Server)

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

### case-mixed (10 runs, outcome fin by Server)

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

### semicolon (10 runs, outcome fin by Server)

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

### dir-semicolon (10 runs, outcome fin by Server)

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

### index-php (10 runs, outcome fin by Server)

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

### q-empty (10 runs, outcome fin by Server)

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

### q-simple (10 runs, outcome fin by Server)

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

### q-rand (10 runs, outcome fin by Server)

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

### q-on-static (10 runs, outcome fin by Server)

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

### q-on-404 (10 runs, outcome fin by Server)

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

### q-1k (10 runs, outcome fin by Server)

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

### q-4k (10 runs, outcome fin by Server)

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

### q-8k (10 runs, outcome fin by Server)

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

### q-16k (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 414 Request-URI Too Long\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 396\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>414 Request-URI Too Long</title>\n
</head><body>\n
<h1>Request-URI Too Long</h1>\n
<p>The requested URL's length exceeds the capacity\n
limit for this server.<br />\n
</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### q-many-params (10 runs, outcome fin by Server)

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

### q-repeated (10 runs, outcome fin by Server)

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

### q-special (10 runs, outcome fin by Server)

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

### q-unicode (10 runs, outcome fin by Server)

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

### q-fragment (10 runs, outcome fin by Server)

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

### q-sql (10 runs, outcome fin by Server)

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

### q-xss (10 runs, outcome fin by Server)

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

### autoindex-sort-mod (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### autoindex-sort-name-desc (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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
<li><a href="terms.txt"> terms.txt</a></li>\n
<li><a href="price-list-2026.csv"> price-list-2026.csv</a></li>\n
<li><a href="archive/"> archive/</a></li>\n
</ul>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### autoindex-sort-size (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### autoindex-format (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### autoindex-pattern (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 424\r\n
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
<li><a href="price-list-2026.csv"> price-list-2026.csv</a></li>\n
</ul>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### autoindex-version-sort (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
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

### scan-admin (10 runs, outcome fin by Server)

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

### scan-administrator (10 runs, outcome fin by Server)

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

### scan-login (10 runs, outcome fin by Server)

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

### scan-wp-login (10 runs, outcome fin by Server)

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

### scan-xmlrpc (10 runs, outcome fin by Server)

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

### scan-phpmyadmin (10 runs, outcome fin by Server)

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

### scan-pma (10 runs, outcome fin by Server)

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

### scan-git-head (10 runs, outcome fin by Server)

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

### scan-git-config (10 runs, outcome fin by Server)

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

### scan-svn-entries (10 runs, outcome fin by Server)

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

### scan-hg (10 runs, outcome fin by Server)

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

### scan-env (10 runs, outcome fin by Server)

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

### scan-env-prod (10 runs, outcome fin by Server)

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

### scan-ds-store (10 runs, outcome fin by Server)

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

### scan-htaccess (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 403 Forbidden\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 347\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>403 Forbidden</title>\n
</head><body>\n
<h1>Forbidden</h1>\n
<p>You don't have permission to access this resource.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### scan-htpasswd (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 403 Forbidden\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Content-Length: 347\r\n
Connection: close\r\n
Content-Type: text/html; charset=iso-8859-1\r\n
\r\n
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n
<html><head>\n
<title>403 Forbidden</title>\n
</head><body>\n
<h1>Forbidden</h1>\n
<p>You don't have permission to access this resource.</p>\n
<hr>\n
<address>Apache/2.4.72 (Unix) OpenSSL/3.5.10 Server at ⟨persona fact server_names (Identity), unconfirmed⟩ Port 80</address>\n
</body></html>\n
```

### scan-aws-credentials (10 runs, outcome fin by Server)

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

### scan-server-status (10 runs, outcome fin by Server)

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

### scan-server-status-auto (10 runs, outcome fin by Server)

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

### scan-server-info (10 runs, outcome fin by Server)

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

### scan-nginx-status (10 runs, outcome fin by Server)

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

### scan-status (10 runs, outcome fin by Server)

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

### scan-cgi-bin (10 runs, outcome fin by Server)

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

### scan-cgi-bin-test (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -0s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: Sun, 06 Dec 2026 21:25:29 GMT\r\n
ETag: "4ed-661fdbf938440"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 1261\r\n
Connection: close\r\n
\r\n
#\n
\n
# To permit this cgi, replace # on the first line above with the\n
# appropriate #!/path/to/sh shebang, and set this script executable\n
# with chmod 755.\n
#\n
# ***** !!! WARNING !!! *****\n
# This script echoes the server environment variables and therefore\n
# leaks information - so NEVER use it in a live server environment!\n
# It is provided only for testing purpose.\n
# Also note that it is subject to cross site scripting attacks on\n
# MS IE and any other browser which fails to honor RFC2616. \n
\n
# disable filename globbing\n
set -f\n
\n
echo "Content-type: text/plain; charset=iso-8859-1"\n
echo\n
\n
echo CGI/1.0 test script report:\n
echo\n
\n
echo argc is $#. argv is "$*".\n
echo\n
\n
echo SERVER_SOFTWARE = $SERVER_SOFTWARE\n
echo SERVER_NAME = $SERVER_NAME\n
echo GATEWAY_INTERFACE = $GATEWAY_INTERFACE\n
echo SERVER_PROTOCOL = $SERVER_PROTOCOL\n
echo SERVER_PORT = $SERVER_PORT\n
echo REQUEST_METHOD = $REQUEST_METHOD\n
echo HTTP_ACCEPT = "$HTTP_ACCEPT"\n
echo PATH_INFO = "$PATH_INFO"\n
echo PATH_TRANSLATED = "$PATH_TRANSLATED"\n
echo SCRIPT_NAME = "$SCRIPT_NAME"\n
echo QUERY_STRING = "$QUERY_STRING"\n
echo REMOTE_HOST = $REMOTE_HOST\n
echo REMOTE_ADDR = $REMOTE_ADDR\n
echo REMOTE_USER = $REMOTE_USER\n
echo AUTH_TYPE = $AUTH_TYPE\n
echo CONTENT_TYPE = $CONTENT_TYPE\n
echo CONTENT_LENGTH = $CONTENT_LENGTH\n
```

### scan-cgi-bin-printenv (10 runs, outcome fin by Server)

step 1 (Http):

```text
HTTP/1.1 200 OK\r\n
Date: ⟨time Imf offset -1s⟩\r\n
Server: Apache/2.4.72 (Unix) OpenSSL/3.5.10\r\n
Last-Modified: Sun, 06 Dec 2026 21:25:29 GMT\r\n
ETag: "334-661fdbf938440"\r\n
Accept-Ranges: bytes\r\n
Content-Length: 820\r\n
Connection: close\r\n
\r\n
#\n
\n
# To permit this cgi, replace # on the first line above with the\n
# appropriate #!/path/to/perl shebang, and on Unix / Linux also\n
# set this script executable with chmod 755.\n
#\n
# ***** !!! WARNING !!! *****\n
# This script echoes the server environment variables and therefore\n
# leaks information - so NEVER use it in a live server environment!\n
# It is provided only for testing purpose.\n
# Also note that it is subject to cross site scripting attacks on\n
# MS IE and any other browser which fails to honor RFC2616. \n
\n
##\n
##  printenv -- demo CGI program which just prints its environment\n
##\n
use strict;\n
use warnings;\n
\n
print "Content-type: text/plain; charset=iso-8859-1\\n\\n";\n
foreach my $var (sort(keys(%ENV))) {\n
    my $val = $ENV{$var};\n
    $val =~ s|\\n|\\\\n|g;\n
    $val =~ s|"|\\\\"|g;\n
    print "${var}=\\"${val}\\"\\n";\n
}\n
\n
```

### scan-icons (10 runs, outcome fin by Server)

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

### scan-icons-readme (10 runs, outcome fin by Server)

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

### scan-icons-apache (10 runs, outcome fin by Server)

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

### scan-manual (10 runs, outcome fin by Server)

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

### scan-config-php (10 runs, outcome fin by Server)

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

### scan-info-php (10 runs, outcome fin by Server)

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

### scan-phpinfo (10 runs, outcome fin by Server)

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

### scan-backup-zip (10 runs, outcome fin by Server)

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

### scan-dump-sql (10 runs, outcome fin by Server)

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

### scan-actuator (10 runs, outcome fin by Server)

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

### scan-api (10 runs, outcome fin by Server)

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

### scan-api-v1 (10 runs, outcome fin by Server)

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

### scan-swagger (10 runs, outcome fin by Server)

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

### scan-graphql (10 runs, outcome fin by Server)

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

### scan-console (10 runs, outcome fin by Server)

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

### scan-owa (10 runs, outcome fin by Server)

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

### scan-autodiscover (10 runs, outcome fin by Server)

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

### scan-ecp (10 runs, outcome fin by Server)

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

### scan-remote-login (10 runs, outcome fin by Server)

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

### scan-global-protect (10 runs, outcome fin by Server)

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

### scan-vpn-tmui (10 runs, outcome fin by Server)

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

### scan-phpunit (10 runs, outcome fin by Server)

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

### scan-boaform (10 runs, outcome fin by Server)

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

### scan-hnap (10 runs, outcome fin by Server)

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

### scan-solr (10 runs, outcome fin by Server)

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

### scan-jenkins (10 runs, outcome fin by Server)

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

### scan-manager-html (10 runs, outcome fin by Server)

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

### scan-druid (10 runs, outcome fin by Server)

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

### scan-telescope (10 runs, outcome fin by Server)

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

### scan-debug-default (10 runs, outcome fin by Server)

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

### scan-well-known-openid (10 runs, outcome fin by Server)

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

### scan-ads-txt (10 runs, outcome fin by Server)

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

### scan-humans-txt (10 runs, outcome fin by Server)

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

### scan-crossdomain (10 runs, outcome fin by Server)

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

### scan-apple-touch (10 runs, outcome fin by Server)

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

### scan-sitemap-gz (10 runs, outcome fin by Server)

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

### scan-shell-php (10 runs, outcome fin by Server)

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

### scan-cmd-asp (10 runs, outcome fin by Server)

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

