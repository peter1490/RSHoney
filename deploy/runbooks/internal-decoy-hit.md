# Internal decoy hit (docs/07 §7.3)

Nothing legitimate talks to an internal decoy. A hit is an intruder, an
unauthorised test, or a tool that was not declared (docs/07 §3, §5.3).

Who: the analyst on duty; incident response as soon as step 2 is not "declared
tool".

## 1. Triage (15 minutes)

1. `rsh alerts get <alert id>`, `rsh alerts ack <alert id>`.
2. `rsh sessions get <session id>`: source address, account tried, commands.
3. Is the source a declared scanner, or an agreed red-team exercise? Check the
   declared list with its owner, not with the alert. If so:
   `rsh alerts close <alert id> --reason authorised --comment "<who declared it>"`
   and stop here.

## 2. Treat the source as compromised

- **Leave the decoy running and visible**: stopping it tells the intruder.
  Stop it only if it is being used to reach something real.
- Hand the source host to the endpoint team for isolation; reset the accounts
  whose passwords were tried if they exist in the directory
  (`rsh credentials matches`).
- A honeytoken in the session: [honeytoken-in-production.md](honeytoken-in-production.md).
- Open the case: `rsh cases create --title "internal hit <source>" --severity high`,
  `rsh cases add-item <case id> --kind alert --ref <alert id>`, and the same for
  each session (`--kind session`).

## 3. Scope

`rsh sessions search -q 'source.ip:<address>'` for every other decoy the same
source touched; widen to the hosts that source talked to in the corporate logs.

## 4. Record

Export the evidence ([evidence-export.md](evidence-export.md)). Source
addresses and account names of staff are personal data: who may see the case,
and for how long, follows docs/07 §6.

## Done when

The source is explained, the accounts are dealt with, and the alert is closed
with its reason.
