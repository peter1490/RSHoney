# Provenance: `mtu-linux.json`

Link types measured, not copied from a reference database. Measured 2026-12-24 (UTC) on
Linux 6.18.44 (x86_64) with iproute2 6.1.0, in private network namespaces: a TCP connection
was opened over each link and the MSS option of the SYN read with tshark 4.2.2.

| link | link MTU (`ip link`) | MSS of the SYN and SYN-ACK | `inferred_mtu` (MSS + 40) |
|---|---|---|---|
| veth pair | 1500 | 1460 | 1500 |
| VXLAN (id 7, port 4789) over that pair | 1450 | 1410 | 1450 |
| loopback | 65536 | 65495 | 65535 |

The script is `../capture/measure-mtu.sh`; the recorded SYNs are in
`../tests/fixtures/captured-rig/vectors.json` (`mtu`). That kernel has no IPIP, GRE, SIT, Geneve,
WireGuard or PPP support, so those links are not in the table. IPv6 was not measured.
