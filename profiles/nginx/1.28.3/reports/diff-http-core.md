# Differential report — http-core v1

**Byte parity 157/176 (89.2 %)** — timing: passed

- reference: nginx-1.28.3-A-immediate-20261216T010906Z-d326
- candidate: nginx-1.28.3-replica-replica-20261216T104619Z-0dbf (nginx-1.28.3 replica, 157 runs), nginx-1.28.3-replica-replica-20261216T104737Z-9e17 (nginx-1.28.3 replica, 157 runs), nginx-1.28.3-replica-replica-20261216T104856Z-cfcb (nginx-1.28.3 replica, 157 runs), nginx-1.28.3-replica-replica-20261216T105014Z-0613 (nginx-1.28.3 replica, 157 runs), nginx-1.28.3-replica-replica-20261216T105133Z-8e4d (nginx-1.28.3 replica, 157 runs), nginx-1.28.3-replica-replica-20261216T105251Z-5c2c (nginx-1.28.3 replica, 157 runs), nginx-1.28.3-replica-replica-20261216T105410Z-812c (nginx-1.28.3 replica, 157 runs), nginx-1.28.3-replica-replica-20261216T105528Z-6e8a (nginx-1.28.3 replica, 157 runs), nginx-1.28.3-replica-replica-20261216T105647Z-1ab8 (nginx-1.28.3 replica, 157 runs), nginx-1.28.3-replica-replica-20261216T105806Z-8e0a (nginx-1.28.3 replica, 157 runs)

## Failing probes

### half-close-after-request — structure (1)

- **structure**: no candidate run of this probe

### tls-get-root — structure (1)

- **structure**: no candidate run of this probe

### tls-head-root — structure (1)

- **structure**: no candidate run of this probe

### tls-get-robots — structure (1)

- **structure**: no candidate run of this probe

### tls-get-404 — structure (1)

- **structure**: no candidate run of this probe

### tls-dir-redirect — structure (1)

- **structure**: no candidate run of this probe

### tls-autoindex — structure (1)

- **structure**: no candidate run of this probe

### tls-options — structure (1)

- **structure**: no candidate run of this probe

### tls-http10-no-host — structure (1)

- **structure**: no candidate run of this probe

### tls-host-mismatch — structure (1)

- **structure**: no candidate run of this probe

### tls-no-host — structure (1)

- **structure**: no candidate run of this probe

### tls-keepalive-two — structure (1)

- **structure**: no candidate run of this probe

### tls-sni-other — structure (1)

- **structure**: no candidate run of this probe

### tls-sni-addr-like — structure (1)

- **structure**: no candidate run of this probe

### tls-plain-http — structure (1)

- **structure**: no candidate run of this probe

### tls-plain-http10 — structure (1)

- **structure**: no candidate run of this probe

### tls-clienthello-no-sni — structure (1)

- **structure**: no candidate run of this probe

### tls-garbage — structure (1)

- **structure**: no candidate run of this probe

### tls-idle — structure (1)

- **structure**: no candidate run of this probe

## Timing per route class

Procedure: holm step-down over a family of 99 tests (98 classes tested alone; 9 covered by the omnibus test only, having fewer than 3 samples on a side or a smallest attainable p above Tarone's level 5.05e-4, plus one stratified omnibus test), family-wise false-alarm rate at most 0.05.

Omnibus (van-elteren, 98 strata): z = 1.272, p = 0.2032, Holm-adjusted p = 1.0000, P(candidate slower) = 0.513; detects |P − ½| ≥ 0.044 with 80 % power — pass

| Class | n ref | n cand | median ref µs | median cand µs | test | D | critical D | p | Holm p | Result |
|---|---|---|---|---|---|---|---|---|---|---|
| absolute-uri | 80 | 80 | 712 | 714 | ks-exact | 0.112 | 0.325 | 6.953e-1 | 1.000e0 | pass |
| accept-bogus | 10 | 10 | 749 | 657 | ks-exact | 0.600 | 0.900 | 5.245e-2 | 1.000e0 | pass |
| accept-json-404 | 10 | 10 | 676 | 687 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| accept-language-fr | 10 | 10 | 736 | 729 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| accept-none | 10 | 10 | 714 | 697 | ks-exact | 0.400 | 0.900 | 4.175e-1 | 1.000e0 | pass |
| ae-br | 10 | 10 | 738 | 806 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| ae-gzip | 10 | 10 | 884 | 886 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| ae-gzip-html | 10 | 10 | 801 | 797 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| ae-identity-refused | 10 | 10 | 746 | 798 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| ae-star | 10 | 10 | 777 | 769 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| autoindex | 30 | 20 | 1204 | 1242 | ks-exact | 0.150 | 0.567 | 9.277e-1 | 1.000e0 | pass |
| bad-method | 60 | 60 | 681 | 684 | ks-exact | 0.117 | 0.383 | 8.133e-1 | 1.000e0 | pass |
| cache-control-no-cache | 10 | 10 | 2202 | 2257 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| connect-external | 10 | 10 | 1034 | 847 | ks-exact | 0.400 | 0.900 | 4.175e-1 | 1.000e0 | pass |
| connect-self | 10 | 10 | 996 | 1048 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| connection-list | 10 | 10 | 1372 | 1399 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| connection-upper | 10 | 10 | 1616 | 1449 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| cookie-sent | 10 | 10 | 1507 | 1501 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| delete-file | 10 | 10 | 1863 | 1926 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| dir-redirect | 40 | 30 | 838 | 1394 | ks-exact | 0.417 | 0.483 | 3.676e-3 | 3.639e-1 | pass |
| dnt-gpc | 10 | 10 | 1227 | 1254 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| forwarded-headers | 10 | 10 | 2122 | 2168 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| get-with-body | 10 | 10 | 936 | 942 | ks-exact | 0.400 | 0.900 | 4.175e-1 | 1.000e0 | pass |
| h2-prior-knowledge | 10 | 10 | 3291 | 3625 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| head-with-body | 10 | 10 | 823 | 868 | ks-exact | 0.400 | 0.900 | 4.175e-1 | 1.000e0 | pass |
| host-addr | 10 | 10 | 1877 | 2265 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| host-addr-port | 10 | 10 | 1387 | 1464 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| host-dotdot | 10 | 10 | 679 | 657 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| host-duplicate | 10 | 10 | 697 | 1072 | ks-exact | 0.500 | 0.900 | 1.678e-1 | 1.000e0 | pass |
| host-duplicate-same | 10 | 10 | 697 | 686 | ks-exact | 0.400 | 0.900 | 4.175e-1 | 1.000e0 | pass |
| host-empty | 10 | 10 | 1894 | 3731 | ks-exact | 0.700 | 0.900 | 1.234e-2 | 1.000e0 | pass |
| host-ipv6 | 10 | 10 | 861 | 842 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| host-ipv6-unbracketed | 10 | 10 | 735 | 746 | ks-exact | 0.100 | 0.900 | 1.000e0 | 1.000e0 | pass |
| host-localhost | 10 | 10 | 1250 | 1404 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| host-long | 10 | 10 | 781 | 1164 | ks-exact | 0.500 | 0.900 | 1.678e-1 | 1.000e0 | pass |
| host-port-empty | 10 | 10 | 1085 | 977 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| host-port-invalid | 10 | 10 | 1104 | 996 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| host-port-mismatch | 10 | 10 | 1182 | 824 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| host-random | 10 | 10 | 1165 | 805 | ks-exact | 0.400 | 0.900 | 4.175e-1 | 1.000e0 | pass |
| host-slash | 10 | 10 | 682 | 685 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| host-space | 10 | 10 | 745 | 711 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| host-trailing-dot | 10 | 10 | 1049 | 1245 | ks-exact | 0.500 | 0.900 | 1.678e-1 | 1.000e0 | pass |
| host-underscore | 10 | 10 | 886 | 884 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| host-unknown | 10 | 10 | 1227 | 1268 | ks-exact | 0.100 | 0.900 | 1.000e0 | 1.000e0 | pass |
| host-upper | 10 | 10 | 908 | 930 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| host-userinfo | 10 | 10 | 924 | 863 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| im-on-404 | 10 | 10 | 602 | 575 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| im-star | 10 | 10 | 640 | 600 | ks-exact | 0.400 | 0.900 | 4.175e-1 | 1.000e0 | pass |
| im-wrong | 10 | 10 | 626 | 620 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| ims-asctime | 10 | 10 | 736 | 976 | ks-exact | 0.500 | 0.900 | 1.678e-1 | 1.000e0 | pass |
| ims-epoch | 10 | 10 | 689 | 661 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| ims-future | 10 | 10 | 736 | 677 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| ims-invalid | 10 | 10 | 690 | 767 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| ims-on-dir | 10 | 10 | 905 | 892 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| ims-past | 10 | 10 | 737 | 705 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| ims-persona-a | 10 | 10 | 661 | 667 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| ims-persona-b | 10 | 10 | 718 | 724 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| ims-rfc850 | 10 | 10 | 707 | 691 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| inm-list | 10 | 10 | 762 | 750 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| inm-star | 10 | 10 | 866 | 968 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| inm-unquoted | 10 | 10 | 747 | 763 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| inm-weak | 10 | 10 | 750 | 720 | ks-exact | 0.400 | 0.900 | 4.175e-1 | 1.000e0 | pass |
| inm-wrong | 10 | 10 | 799 | 824 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| ius-future | 10 | 10 | 671 | 653 | ks-exact | 0.400 | 0.900 | 4.175e-1 | 1.000e0 | pass |
| ius-past | 10 | 10 | 655 | 705 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| keepalive-default-11 | 20 | 20 | 2231 | 2350 | ks-exact | 0.250 | 0.650 | 5.713e-1 | 1.000e0 | pass |
| keepalive-two | 20 | 20 | 1167 | 1017 | ks-exact | 0.150 | 0.650 | 9.831e-1 | 1.000e0 | pass |
| limits | 10 | 10 | 1222 | 1340 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| notfound | 50 | 40 | 787 | 770 | ks-exact | 0.125 | 0.425 | 8.368e-1 | 1.000e0 | pass |
| options-root | 10 | 10 | 587 | 559 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| options-star | 10 | 10 | 584 | 561 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| options-static | 10 | 10 | 601 | 574 | ks-exact | 0.400 | 0.900 | 4.175e-1 | 1.000e0 | pass |
| patch-root | 10 | 10 | 1330 | 1445 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| pipeline-head-get | 10 | 10 | 1370 | 1176 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| pipeline-three | 10 | 10 | 1947 | 2149 | ks-exact | 0.400 | 0.900 | 4.175e-1 | 1.000e0 | pass |
| pipeline-two | 10 | 10 | 2369 | 2044 | ks-exact | 0.400 | 0.900 | 4.175e-1 | 1.000e0 | pass |
| post-404 | 10 | 10 | 657 | 658 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| post-chunked | 10 | 10 | 649 | 646 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| post-empty | 10 | 10 | 624 | 621 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| post-expect-100 | 10 | 10 | 657 | 623 | ks-exact | 0.400 | 0.900 | 4.175e-1 | 1.000e0 | pass |
| post-no-length | 10 | 10 | 699 | 689 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| post-root | 10 | 10 | 690 | 769 | ks-exact | 0.500 | 0.900 | 1.678e-1 | 1.000e0 | pass |
| post-static | 10 | 10 | 654 | 633 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| put-file | 10 | 10 | 2918 | 3327 | ks-exact | 0.400 | 0.900 | 4.175e-1 | 1.000e0 | pass |
| put-root | 10 | 10 | 1984 | 1898 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| range | 140 | 140 | 667 | 652 | ks-exact | 0.086 | 0.243 | 6.844e-1 | 1.000e0 | pass |
| referer | 10 | 10 | 1348 | 1392 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| root | 70 | 50 | 1812 | 2697 | ks-exact | 0.291 | 0.369 | 1.113e-2 | 1.000e0 | pass |
| static | 150 | 140 | 1136 | 1250 | ks-exact | 0.126 | 0.236 | 1.792e-1 | 1.000e0 | pass |
| te-trailers | 10 | 10 | 1226 | 962 | ks-exact | 0.200 | 0.900 | 9.945e-1 | 1.000e0 | pass |
| timeout | 10 | 10 | 1201 | 1585 | ks-exact | 0.500 | 0.900 | 1.678e-1 | 1.000e0 | pass |
| tls-clienthello-no-sni | 10 | 0 | 2127 | 0 | not tested: fewer than 3 samples per side (omnibus only) | – | – | – | – | omnibus only |
| tls-host-mismatch | 10 | 0 | 593 | 0 | not tested: fewer than 3 samples per side (omnibus only) | – | – | – | – | omnibus only |
| tls-http10-no-host | 10 | 0 | 675 | 0 | not tested: fewer than 3 samples per side (omnibus only) | – | – | – | – | omnibus only |
| tls-keepalive-two | 20 | 0 | 1064 | 0 | not tested: fewer than 3 samples per side (omnibus only) | – | – | – | – | omnibus only |
| tls-no-host | 10 | 0 | 410 | 0 | not tested: fewer than 3 samples per side (omnibus only) | – | – | – | – | omnibus only |
| tls-options | 10 | 0 | 458 | 0 | not tested: fewer than 3 samples per side (omnibus only) | – | – | – | – | omnibus only |
| tls-sni-addr-like | 10 | 0 | 959 | 0 | not tested: fewer than 3 samples per side (omnibus only) | – | – | – | – | omnibus only |
| tls-sni-other | 10 | 0 | 1396 | 0 | not tested: fewer than 3 samples per side (omnibus only) | – | – | – | – | omnibus only |
| trace-max-forwards | 10 | 10 | 1234 | 1174 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| trace-root | 10 | 10 | 1245 | 886 | ks-exact | 0.400 | 0.900 | 4.175e-1 | 1.000e0 | pass |
| upgrade-h2c | 10 | 10 | 3471 | 3575 | ks-exact | 0.400 | 0.900 | 4.175e-1 | 1.000e0 | pass |
| upgrade-tls | 10 | 10 | 3067 | 3473 | ks-exact | 0.400 | 0.900 | 4.175e-1 | 1.000e0 | pass |
| upgrade-websocket | 10 | 10 | 739 | 696 | ks-exact | 0.300 | 0.900 | 7.869e-1 | 1.000e0 | pass |
| version | 60 | 60 | 1298 | 1322 | ks-exact | 0.133 | 0.383 | 6.648e-1 | 1.000e0 | pass |
| webdav | 80 | 80 | 849 | 856 | ks-exact | 0.088 | 0.325 | 9.220e-1 | 1.000e0 | pass |
| wrong-protocol | 30 | 0 | 1313 | 0 | not tested: fewer than 3 samples per side (omnibus only) | – | – | – | – | omnibus only |

## All probes

- ✓ get-root (10 runs, class root)
- ✓ get-root-minimal (10 runs, class root)
- ✓ get-root-curl (10 runs, class root)
- ✓ head-root (10 runs, class root)
- ✓ get-index-html (10 runs, class static)
- ✓ get-about (10 runs, class static)
- ✓ get-contact (10 runs, class static)
- ✓ get-robots (10 runs, class static)
- ✓ get-favicon (10 runs, class static)
- ✓ get-sitemap (10 runs, class static)
- ✓ get-security-txt (10 runs, class static)
- ✓ get-css (10 runs, class static)
- ✓ get-js (10 runs, class static)
- ✓ get-svg (10 runs, class static)
- ✓ get-csv (10 runs, class static)
- ✓ get-txt (10 runs, class static)
- ✓ get-dir-no-slash (10 runs, class dir-redirect)
- ✓ get-dir-no-slash-query (10 runs, class dir-redirect)
- ✓ get-dir-index (10 runs, class static)
- ✓ get-page-in-dir (10 runs, class static)
- ✓ get-autoindex (10 runs, class autoindex)
- ✓ get-autoindex-sub (10 runs, class autoindex)
- ✓ get-autoindex-no-slash (10 runs, class dir-redirect)
- ✓ get-404-fixed (10 runs, class notfound)
- ✓ get-404-dir (10 runs, class notfound)
- ✓ head-404 (10 runs, class notfound)
- ✓ get-404-no-ext (10 runs, class notfound)
- ✓ get-root-query (10 runs, class root)
- ✓ inm-star (10 runs, class inm-star)
- ✓ inm-wrong (10 runs, class inm-wrong)
- ✓ inm-weak (10 runs, class inm-weak)
- ✓ inm-list (10 runs, class inm-list)
- ✓ inm-unquoted (10 runs, class inm-unquoted)
- ✓ ims-future (10 runs, class ims-future)
- ✓ ims-past (10 runs, class ims-past)
- ✓ ims-epoch (10 runs, class ims-epoch)
- ✓ ims-rfc850 (10 runs, class ims-rfc850)
- ✓ ims-asctime (10 runs, class ims-asctime)
- ✓ ims-invalid (10 runs, class ims-invalid)
- ✓ ims-persona-a (10 runs, class ims-persona-a)
- ✓ ims-persona-b (10 runs, class ims-persona-b)
- ✓ ims-on-dir (10 runs, class ims-on-dir)
- ✓ ius-past (10 runs, class ius-past)
- ✓ ius-future (10 runs, class ius-future)
- ✓ im-star (10 runs, class im-star)
- ✓ im-wrong (10 runs, class im-wrong)
- ✓ im-on-404 (10 runs, class im-on-404)
- ✓ range-first (10 runs, class range)
- ✓ range-suffix (10 runs, class range)
- ✓ range-open (10 runs, class range)
- ✓ range-multi (10 runs, class range)
- ✓ range-many (10 runs, class range)
- ✓ range-unsatisfiable (10 runs, class range)
- ✓ range-invalid (10 runs, class range)
- ✓ range-reversed (10 runs, class range)
- ✓ range-unit (10 runs, class range)
- ✓ range-head (10 runs, class range)
- ✓ range-on-dir (10 runs, class range)
- ✓ range-on-404 (10 runs, class range)
- ✓ if-range-wrong (10 runs, class range)
- ✓ if-range-date (10 runs, class range)
- ✓ keepalive-two (10 runs, class keepalive-two)
- ✓ keepalive-default-11 (10 runs, class keepalive-default-11)
- ✓ pipeline-two (10 runs, class pipeline-two)
- ✓ pipeline-three (10 runs, class pipeline-three)
- ✓ pipeline-head-get (10 runs, class pipeline-head-get)
- ✓ pipeline-120 (10 runs, class limits)
- ✓ http10-no-host (10 runs, class version)
- ✓ http10-host (10 runs, class version)
- ✓ http10-keepalive (10 runs, class version)
- ✓ http09 (10 runs, class version)
- ✓ http11-no-host (10 runs, class version)
- ✓ connection-upper (10 runs, class connection-upper)
- ✓ connection-list (10 runs, class connection-list)
- ✓ te-trailers (10 runs, class te-trailers)
- ✓ keepalive-timeout (10 runs, class timeout)
- ✗ half-close-after-request (0 runs, class half-close-after-request)
- ✓ host-empty (10 runs, class host-empty)
- ✓ host-addr (10 runs, class host-addr)
- ✓ host-addr-port (10 runs, class host-addr-port)
- ✓ host-localhost (10 runs, class host-localhost)
- ✓ host-unknown (10 runs, class host-unknown)
- ✓ host-random (10 runs, class host-random)
- ✓ host-port-mismatch (10 runs, class host-port-mismatch)
- ✓ host-port-empty (10 runs, class host-port-empty)
- ✓ host-port-invalid (10 runs, class host-port-invalid)
- ✓ host-trailing-dot (10 runs, class host-trailing-dot)
- ✓ host-upper (10 runs, class host-upper)
- ✓ host-userinfo (10 runs, class host-userinfo)
- ✓ host-ipv6 (10 runs, class host-ipv6)
- ✓ host-ipv6-unbracketed (10 runs, class host-ipv6-unbracketed)
- ✓ host-space (10 runs, class host-space)
- ✓ host-underscore (10 runs, class host-underscore)
- ✓ host-slash (10 runs, class host-slash)
- ✓ host-dotdot (10 runs, class host-dotdot)
- ✓ host-long (10 runs, class host-long)
- ✓ host-duplicate (10 runs, class host-duplicate)
- ✓ host-duplicate-same (10 runs, class host-duplicate-same)
- ✓ absolute-uri-self (10 runs, class absolute-uri)
- ✓ absolute-uri-other-host (10 runs, class absolute-uri)
- ✓ absolute-uri-proxy (10 runs, class absolute-uri)
- ✓ absolute-uri-https (10 runs, class absolute-uri)
- ✓ absolute-uri-ftp (10 runs, class absolute-uri)
- ✓ absolute-uri-no-path (10 runs, class absolute-uri)
- ✓ absolute-uri-host-missing (10 runs, class absolute-uri)
- ✓ authority-form-get (10 runs, class absolute-uri)
- ✓ options-root (10 runs, class options-root)
- ✓ options-star (10 runs, class options-star)
- ✓ options-static (10 runs, class options-static)
- ✓ post-root (10 runs, class post-root)
- ✓ post-static (10 runs, class post-static)
- ✓ post-404 (10 runs, class post-404)
- ✓ post-no-length (10 runs, class post-no-length)
- ✓ post-empty (10 runs, class post-empty)
- ✓ post-chunked (10 runs, class post-chunked)
- ✓ post-expect-100 (10 runs, class post-expect-100)
- ✓ put-file (10 runs, class put-file)
- ✓ put-root (10 runs, class put-root)
- ✓ delete-file (10 runs, class delete-file)
- ✓ patch-root (10 runs, class patch-root)
- ✓ trace-root (10 runs, class trace-root)
- ✓ trace-max-forwards (10 runs, class trace-max-forwards)
- ✓ connect-external (10 runs, class connect-external)
- ✓ connect-self (10 runs, class connect-self)
- ✓ propfind-root (10 runs, class webdav)
- ✓ propfind-no-body (10 runs, class webdav)
- ✓ mkcol (10 runs, class webdav)
- ✓ copy (10 runs, class webdav)
- ✓ move (10 runs, class webdav)
- ✓ lock (10 runs, class webdav)
- ✓ unlock (10 runs, class webdav)
- ✓ search (10 runs, class webdav)
- ✓ method-unknown (10 runs, class bad-method)
- ✓ method-brew (10 runs, class bad-method)
- ✓ method-lowercase (10 runs, class bad-method)
- ✓ method-mixed-case (10 runs, class bad-method)
- ✓ method-digits (10 runs, class bad-method)
- ✓ method-long (10 runs, class bad-method)
- ✓ get-with-body (10 runs, class get-with-body)
- ✓ head-with-body (10 runs, class head-with-body)
- ✓ ae-gzip (10 runs, class ae-gzip)
- ✓ ae-gzip-html (10 runs, class ae-gzip-html)
- ✓ ae-br (10 runs, class ae-br)
- ✓ ae-identity-refused (10 runs, class ae-identity-refused)
- ✓ ae-star (10 runs, class ae-star)
- ✓ accept-language-fr (10 runs, class accept-language-fr)
- ✓ accept-json-404 (10 runs, class accept-json-404)
- ✓ accept-none (10 runs, class accept-none)
- ✓ accept-bogus (10 runs, class accept-bogus)
- ✓ upgrade-websocket (10 runs, class upgrade-websocket)
- ✓ upgrade-h2c (10 runs, class upgrade-h2c)
- ✓ upgrade-tls (10 runs, class upgrade-tls)
- ✓ h2-prior-knowledge (10 runs, class h2-prior-knowledge)
- ✓ cache-control-no-cache (10 runs, class cache-control-no-cache)
- ✓ forwarded-headers (10 runs, class forwarded-headers)
- ✓ cookie-sent (10 runs, class cookie-sent)
- ✓ referer (10 runs, class referer)
- ✓ dnt-gpc (10 runs, class dnt-gpc)
- ✗ tls-get-root (0 runs, class root)
- ✗ tls-head-root (0 runs, class root)
- ✗ tls-get-robots (0 runs, class static)
- ✗ tls-get-404 (0 runs, class notfound)
- ✗ tls-dir-redirect (0 runs, class dir-redirect)
- ✗ tls-autoindex (0 runs, class autoindex)
- ✗ tls-options (0 runs, class tls-options)
- ✗ tls-http10-no-host (0 runs, class tls-http10-no-host)
- ✗ tls-host-mismatch (0 runs, class tls-host-mismatch)
- ✗ tls-no-host (0 runs, class tls-no-host)
- ✗ tls-keepalive-two (0 runs, class tls-keepalive-two)
- ✗ tls-sni-other (0 runs, class tls-sni-other)
- ✗ tls-sni-addr-like (0 runs, class tls-sni-addr-like)
- ✗ tls-plain-http (0 runs, class wrong-protocol)
- ✗ tls-plain-http10 (0 runs, class wrong-protocol)
- ✗ tls-clienthello-no-sni (0 runs, class tls-clienthello-no-sni)
- ✗ tls-garbage (0 runs, class wrong-protocol)
- ✗ tls-idle (0 runs, class timeout)
