# Candidate unknown flaw (docs/07 §7.6)

A request or payload that works against the reference system and matches no
known vulnerability. Until disclosed it is restricted: a leak can put every user
of the product at risk.

Who: intelligence lead and security lead; Legal for the disclosure (docs/07 §6).

1. Restrict first: open a case (`rsh cases create --title "candidate <product>" --severity high`),
   attach the sessions and artifacts (`rsh cases add-item <case id> --kind session --ref <session id>`,
   `--kind artifact --ref <sha256>`). Do not publish to feeds, rules or chat.
2. Do not burn it: leave the decoy up, unless a twin is at risk
   ([containment-breach.md](containment-breach.md)).
3. Reproduce in the lab only, never against a system we do not own:
   `rsh misses replay <miss id>`; reference responses: `rsh sessions lab <session id>`.
4. Protect our own estate: find our assets running the product
   (`rsh exploits exposure <CVE>` when an identifier exists; the asset inventory
   otherwise) and give the owners a mitigation that does not describe the flaw
   further than needed.
5. Disclose: build the package from the case
   (`POST /api/v1/disclosures`, [evidence-export.md](evidence-export.md)
   with `redact_internals`), send it to the vendor and the national CERT by the
   agreed process, record dates and references in the case.
6. After the fix or the agreed date: publish indicators and rules.

## Done when

The vendor and CERT have acknowledged, our exposed assets are mitigated, and the
case records the timeline.
