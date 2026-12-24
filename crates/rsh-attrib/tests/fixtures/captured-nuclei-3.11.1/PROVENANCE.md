# Provenance: nuclei templates and the requests they sent

* `templates/`: files of [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)
  v10.5.4, unchanged, under the MIT licence in `templates/LICENSE.md`
  (Copyright (c) 2025 ProjectDiscovery, Inc.). The list is `capture/fixture-templates.txt`.
* `requests.jsonl`: the requests nuclei 3.11.1 sent when it ran each of those templates
  alone against the nginx target of `capture/up.sh` on 2026-12-24 (UTC): run
  `nuclei-fixtures` of `capture/capture.sh` (image
  `rshlab/webtools:whatweb0.6.4-nuclei3.11.1`). 15 requests, `head` (request line and headers,
  one character per byte) and `body` (hex) as they are in the pcap of the run, each labelled
  with the id of the template that sent it: `capture/nuclei_debug.py` reads the labels from
  `-debug-req` and `capture/wire_join.py` puts them on the bytes of the pcap. The printed
  request is not used: for `CVE-2018-8033` it showed an empty body and `Content-Length: 0`
  where 287 bytes were sent.

The reference images and versions are those of `../captured-tools/PROVENANCE.md`.
