# Provenance: nuclei templates and the requests they sent

* `templates/`: files of [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)
  v10.5.4, unchanged, under the MIT licence in `templates/LICENSE.md`
  (Copyright (c) 2025 ProjectDiscovery, Inc.). The list is `capture/fixture-templates.txt`.
* `requests.jsonl`: what nuclei 3.11.1 printed with `-debug-req` when it ran each of those
  templates alone against the nginx target of `capture/up.sh` on 2026-12-24 (UTC): run
  `nuclei-fixtures` of `capture/capture.sh`, parsed by `capture/nuclei_debug.py`. 15
  requests, each labelled with the id of the template that sent it. Header order is that of
  Go's request dump, not necessarily the order on the wire.

The reference images and versions are those of `../captured-tools/PROVENANCE.md`.
