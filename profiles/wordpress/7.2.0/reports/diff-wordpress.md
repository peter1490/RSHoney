# Differential report — wordpress v1

**Byte parity 13/13 (100.0 %)** — timing: passed

- reference: wordpress-7.2.0-A-immediate-20261217T152532Z-0616
- candidate: wordpress-7.2.0-replica-replica-20261217T164051Z-b2d3 (wordpress-7.2.0 replica, 13 runs), wordpress-7.2.0-replica-replica-20261217T164053Z-6b2d (wordpress-7.2.0 replica, 13 runs), wordpress-7.2.0-replica-replica-20261217T164056Z-8b32 (wordpress-7.2.0 replica, 13 runs), wordpress-7.2.0-replica-replica-20261217T164058Z-7812 (wordpress-7.2.0 replica, 13 runs), wordpress-7.2.0-replica-replica-20261217T164100Z-6c40 (wordpress-7.2.0 replica, 13 runs), wordpress-7.2.0-replica-replica-20261217T164103Z-33de (wordpress-7.2.0 replica, 13 runs), wordpress-7.2.0-replica-replica-20261217T164105Z-6684 (wordpress-7.2.0 replica, 13 runs), wordpress-7.2.0-replica-replica-20261217T164107Z-5279 (wordpress-7.2.0 replica, 13 runs), wordpress-7.2.0-replica-replica-20261217T164110Z-685a (wordpress-7.2.0 replica, 13 runs), wordpress-7.2.0-replica-replica-20261217T164112Z-711c (wordpress-7.2.0 replica, 13 runs)

## Timing per route class

Procedure: holm step-down over a family of 13 tests (12 classes tested alone; 0 covered by the omnibus test only, having fewer than 3 samples on a side or a smallest attainable p above Tarone's level 3.85e-3, plus one stratified omnibus test), family-wise false-alarm rate at most 0.05.

Omnibus (van-elteren, 12 strata): z = -0.302, p = 0.7628, Holm-adjusted p = 1.0000, P(candidate slower) = 0.489; detects |P − ½| ≥ 0.131 with 80 % power — pass

| Class | n ref | n cand | median ref µs | median cand µs | test | D | critical D | p | Holm p | Result |
|---|---|---|---|---|---|---|---|---|---|---|
| admin | 10 | 10 | 12442 | 12425 | ks-exact | 0.200 | 0.800 | 9.945e-1 | 1.000e0 | pass |
| feed | 10 | 10 | 15261 | 14442 | ks-exact | 0.200 | 0.800 | 9.945e-1 | 1.000e0 | pass |
| http-host-addr | 10 | 10 | 24396 | 24525 | ks-exact | 0.200 | 0.800 | 9.945e-1 | 1.000e0 | pass |
| http-host-unknown | 10 | 10 | 24388 | 23949 | ks-exact | 0.200 | 0.800 | 9.945e-1 | 1.000e0 | pass |
| http-keepalive-two | 20 | 20 | 24768 | 15132 | ks-exact | 0.150 | 0.600 | 9.831e-1 | 1.000e0 | pass |
| http-readme | 10 | 10 | 964 | 967 | ks-exact | 0.200 | 0.800 | 9.945e-1 | 1.000e0 | pass |
| login | 10 | 10 | 11144 | 11273 | ks-exact | 0.300 | 0.800 | 7.869e-1 | 1.000e0 | pass |
| notfound | 10 | 10 | 20384 | 21044 | ks-exact | 0.100 | 0.800 | 1.000e0 | 1.000e0 | pass |
| rest | 20 | 20 | 18480 | 18471 | ks-exact | 0.100 | 0.600 | 1.000e0 | 1.000e0 | pass |
| root | 10 | 10 | 23245 | 23665 | ks-exact | 0.200 | 0.800 | 9.945e-1 | 1.000e0 | pass |
| user-enum | 10 | 10 | 12678 | 11905 | ks-exact | 0.500 | 0.800 | 1.678e-1 | 1.000e0 | pass |
| xmlrpc | 10 | 10 | 12231 | 12661 | ks-exact | 0.400 | 0.800 | 4.175e-1 | 1.000e0 | pass |

## All probes

- ✓ http-root (10 runs, class root)
- ✓ http-login (10 runs, class login)
- ✓ http-readme (10 runs, class http-readme)
- ✓ http-rest-index (10 runs, class rest)
- ✓ http-rest-users (10 runs, class rest)
- ✓ http-feed (10 runs, class feed)
- ✓ http-author-1 (10 runs, class user-enum)
- ✓ http-404 (10 runs, class notfound)
- ✓ http-wp-admin (10 runs, class admin)
- ✓ http-xmlrpc-list (10 runs, class xmlrpc)
- ✓ http-host-addr (10 runs, class http-host-addr)
- ✓ http-host-unknown (10 runs, class http-host-unknown)
- ✓ http-keepalive-two (10 runs, class http-keepalive-two)
