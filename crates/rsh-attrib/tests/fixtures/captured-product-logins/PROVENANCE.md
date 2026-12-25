# Provenance: password guessing on the login forms of products

* `requests.jsonl`: requests of hydra 9.5 (`http-post-form`, and `http-get` for
  `/manager/html`) guessing the password of one user on forms that do not exist, recorded byte
  for byte on the loopback interface by `capture/listen.py` on 2026-12-24 (UTC):
  `WORK=<scratch> capture/logins.sh products` (450 requests). Kept here: each distinct request
  of a run once, 240, in the record format of `capture/extract.py`. The passwords are those of
  `capture/passwords-products.txt`; paths and field names are those that templates of the
  corpus post to these products, and `hydra-fortios-text` sends the content type
  `text/plain;charset=UTF-8` they send to FortiOS.
* `templates/`: 14 files of [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)
  v10.5.4, unchanged, under the MIT licence in `templates/LICENSE.md`
  (Copyright (c) 2025 ProjectDiscovery, Inc.): the checks that log in to those forms before
  their exploit, and the panel and default-login templates that ask for the same pages. The
  reader of 2026-12-24 named guesses after CVEs of Confluence, FortiOS, Jenkins, Spring,
  Zabbix, GlobalProtect and Joomla checks. `tests/captured_logins.rs` uses them together with
  the templates of `captured-logins`.
