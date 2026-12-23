# Honeytoken used in production (docs/07 §7.4)

A secret that exists only inside a decoy was presented to a real system. Whoever
used it has read the decoy's content, and is now inside or probing the real
estate.

Who: incident response immediately. This is never closed by the analyst alone.

## 1. Identify

1. `rsh honeytokens trips` — which token, where it was presented, from where.
2. `rsh honeytokens get <token id>` and `GET /api/v1/honeytokens/{id}/graph` —
   where it was planted and which sessions could have read it.
3. The value itself is revealed only if a system owner needs it to search their
   logs: `POST /api/v1/honeytokens/{id}/reveal` (audited).

## 2. Contain the real side first

- The account or key presented: it grants nothing by design (docs/07 §3). Verify
  that with its owner; if it does grant something, disable it now.
- The source address of the trip: block at the real system's perimeter, hand the
  host to the endpoint team if it is internal.
- Do **not** stop the decoy the token came from yet: it is where the intruder
  may return.

## 3. Trace

`rsh sessions search` around the planting time for the sessions that read the
file or mailbox holding the token; add them to a case
(`rsh cases add-item <case id> --kind token_trip --ref <trip id>`).

## 4. Afterwards

Retire the tripped token and plant a new one; rotate the decoy if its content is
now known ([burned-decoy.md](burned-decoy.md)). Export the evidence
([evidence-export.md](evidence-export.md)).

## Done when

The path from decoy to real system is explained and closed, and no real
credential was found to accept the value.
