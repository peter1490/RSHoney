# Project rules over the provider firewall rules generated from the zone
# model (deploy/tofu/zone-rules/<env>.json). Independent of zonectl.py: a
# second, simpler opinion on the two rules that matter most at the edge.
package rsh.zonerules

open_cidrs := {"0.0.0.0/0", "::/0"}

management_ports := {22, 2379, 3389, 5432, 6443, 8443, 9000, 10250}

deny contains sprintf("%s inbound %s: open to the internet on a management port %v", [zone, r.flow, r.ports]) if {
	some zone, z in input.zones
	some r in z.inbound
	some c in r.cidrs
	c in open_cidrs
	some p in r.ports
	p in management_ports
}

deny contains sprintf("%s inbound %s: only sensors take traffic from the whole internet (decoy plane)", [zone, r.flow]) if {
	some zone, z in input.zones
	some r in z.inbound
	some c in r.cidrs
	c in open_cidrs
	not zone == "z0_sensor"
}

deny contains sprintf("%s inbound %s: a sensor admits decoy-plane traffic only", [zone, r.flow]) if {
	some zone, z in input.zones
	startswith(zone, "z0_")
	some r in z.inbound
	not startswith(r.flow, "decoy-")
}

deny contains sprintf("%s outbound %s: 0.0.0.0/0 egress outside the fetch egress host", [zone, r.flow]) if {
	some zone, z in input.zones
	some r in z.outbound
	some c in r.cidrs
	c in open_cidrs
	not fetch_egress(zone, r)
}

fetch_egress(zone, r) if {
	zone == "z2_fetch_egress"
	r.flow == "fetch-egress-out"
	r.protocol == "tcp"
	every p in r.ports { p in {80, 443} }
	r.narrowed_on_host
}

deny contains "default policy must be drop in both directions" if {
	not input["default"].inbound == "drop"
}

deny contains "default policy must be drop in both directions" if {
	not input["default"].outbound == "drop"
}
