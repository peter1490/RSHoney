# Provenance: ordinary logins, and the templates they were once named after

* `requests.jsonl`: requests of hydra 9.5 (`http-post-form`, `http-get-form`), ffuf 2.1.0-dev,
  nmap (`http-form-brute`), curl 8.5.0 and python-requests 2.34.2 logging in to forms and
  APIs that do not exist, recorded byte for byte on the loopback interface by
  `capture/listen.py` on 2026-12-24 (UTC): `WORK=<scratch> capture/logins.sh` (228
  requests). Kept here: per run, one request per request line (for curl and python-requests
  also per body), 47 in all, in the record format of `capture/extract.py`. The passwords
  are those of `capture/passwords.txt`.
* `templates/`: 25 files of [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)
  v10.5.4, unchanged, under the MIT licence in `templates/LICENSE.md`
  (Copyright (c) 2025 ProjectDiscovery, Inc.): default logins, login panels and checks of
  fixed releases that log in first, chosen because the reader of 2026-12-24 named 20 of
  these 47 requests after one of them, plus enough WordPress login checks for the words of
  a WordPress login to be as common here as in the full set. `CVE-2023-49438` (fixed in
  Flask-Security-Too 5.3.3) is there for another reason: it posts an ordinary login whose
  exploit is in one field, and a reader that let one field of it stand for the whole named
  it on the logins of hydra, ffuf, curl and python-requests.
