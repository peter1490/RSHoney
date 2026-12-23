# Abuse complaint from a provider or a third party (docs/07 §7.7)

Someone says one of our addresses attacked them, sent spam, or hosts something
it should not. Providers suspend accounts quickly: acknowledge within hours.

Who: on call; security lead; Legal before answering a third party.

1. Record the complaint as received (headers, times with time zone, addresses)
   in a case: `rsh cases create --title "abuse <address>" --severity high`.
2. Is the address ours, and was it then? Sensor inventory: `GET /api/v1/sensors`
   and the Tofu state. A spoofed source proves nothing about us.
3. **If our traffic may be real, stop it now**, then look:
   `rsh kill-switch engage --scope sensor --target <sensor id> --reason "abuse complaint"`,
   and from the bastion
   `ansible-playbook playbooks/kill-switch.yml -e '{"kill_scope":"sensor","kill_addresses":["<sensor address>"]}'`.
   Then follow [containment-breach.md](containment-breach.md): decoys must not
   be able to originate traffic.
4. Check: replies from a decoy to a spoofed source (reflection) show as inbound
   datagrams followed by ours; the farm's `rsh_farm_datagram_amplification_refused`
   counter and the fetch proxy's log say what left.
5. Answer the provider with facts: it is a security research sensor, what was
   observed, what was done. Never send captured data, decoy addresses or
   configuration (docs/07 §5.4); use the contact agreed for the account.
6. Keep the decoy stopped until the cause is known.

## Done when

The provider has closed the ticket or we have retired the address, and the cause
is written in the case.
