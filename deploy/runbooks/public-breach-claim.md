# Public claim of breach involving a decoy (docs/07 §5.5, §7.8)

Somebody publishes screenshots or data "from our systems" that came from a
decoy. Branded decoys make this likely.

Who: security lead with communications and Legal. Nobody else answers.

1. Collect the claim as published (copy, time, author) without contacting the
   author, into a case (`rsh cases create --title "breach claim <date>" --severity high`).
2. Prove it is a decoy, internally: search the published strings, file names,
   addresses and accounts in our sessions (`rsh sessions search -q '<expression>'`);
   attach the matching sessions to the case. Fabricated content is unique to the
   decoy that served it, which is what proves it.
3. Also prove the negative: is any item **not** from a decoy? If so this is a
   real incident: invoke incident response now.
4. Use the statement agreed in advance (docs/07 §5.5). Do not name the decoy,
   its addresses or the platform unless communications and Legal decide to;
   saying it burns every decoy like it.
5. Rotate what the claim exposed ([burned-decoy.md](burned-decoy.md)).
6. Tell the rating vendors and the insurer the declarations of docs/07 §5.2
   apply.

## Done when

The origin of every published item is known, the statement is out or held by
decision, and the exposed decoys are rotated.
