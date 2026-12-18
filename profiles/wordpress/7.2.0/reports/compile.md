# Compile

Profile `wordpress-7.2.0`, 14 route(s), manifest b92e7b76642d.

Probes: exact 12, parametric 1, skipped 229.

| proposal | family | members | accepted | reason | exceptions |
|---|---|---|---|---|---|
| parametric | `/{p}` | 5 | false | wordpress/http-root#0 answers differently from wordpress/http-login#0: first differing byte 9: "200 OK\\r\\nDate: Thu, 17 Dec 2026 15:25:35 …(+118629 bytes)" vs "302 Found\\r\\nDate: Thu, 17 Dec 2026 15:25:…(+208 bytes)"; generalised forms differ: "status: HTTP/1.1 200 OK" vs "status: HTTP/1.1 302 Found" |  |
| parametric | `/{p}/` | 3 | false | wordpress/http-rest-index#0 answers differently from wordpress/http-feed#0: first differing byte 86: "X-Robots-Tag: noindex\\r\\nLink: <https://ww…(+350901 bytes)" vs "Last-Modified: Tue, 24 Feb 2026 11:30:00…(+13091 bytes)"; generalised forms differ: "- raw: 'X-Robots-Tag: noindex'" vs "- raw: 'Last-Modified: Tue, 24 Feb 2026 11:30:00 GMT'" |  |

- flow (request-count): route wordpress.http-feed.0 answers request 1 of a connection only
- flow (request-count): route wordpress.http-keepalive-two.1 answers request 2 of a connection only
- flow (connection-policy-unknown): limits.max_request_line: no refusal observed (largest accepted 35 bytes); engine default 16384
- flow (connection-policy-unknown): limits.max_header_line: no refusal observed (largest accepted 94 bytes); engine default 16384
- flow (connection-policy-unknown): limits.max_head: no refusal observed (largest accepted 237 bytes); engine default 65536
- flow (connection-policy-unknown): limits.max_headers: no refusal observed (largest accepted 6 header lines); engine default 200
- flow (connection-policy-unknown): non_http.request_line_rules: no request answered before its head ended
- flow (connection-policy-unknown): parse.version: no non-canonical version token captured
- flow (connection-policy-unknown): timeouts.initial_idle: no connection without a request was closed by the reference
- flow (connection-policy-unknown): timeouts.header: no incomplete head was closed by the reference
- flow (connection-policy-unknown): linger: no connection closed with unread client bytes
- flow (connection-policy-unknown): max_requests: not reached (at most 2 answers on one connection)
- flow (connection-policy-unknown): half_close: no request followed by a client half close was captured
- flow (connection-policy-unknown): eof.incomplete_head: no incomplete head followed by a client half close was captured

Required persona facts:
- `admin_login`: persona fact admin_login
- `categories`: persona fact categories
- `page_slugs`: persona fact page_slugs
- `page_titles`: persona fact page_titles
- `post_slugs`: persona fact post_slugs
- `post_titles`: persona fact post_titles
- `server_name`: persona fact server_name
- `site_title`: persona fact site_title
- `site_url`: persona fact site_url
- `tagline`: persona fact tagline
- `tls.l`: persona fact tls.l
- `users.display_names`: persona fact users.display_names
- `users.logins`: persona fact users.logins
