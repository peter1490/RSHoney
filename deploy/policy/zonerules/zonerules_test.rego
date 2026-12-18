package rsh.zonerules_test

import data.rsh.zonerules

base := {"default": {"inbound": "drop", "outbound": "drop"}, "zones": {}}

test_ssh_from_world_denied if {
	doc := object.union(base, {"zones": {"z1_farm": {"inbound": [{"flow": "x", "protocol": "tcp", "ports": [22], "cidrs": ["0.0.0.0/0"]}], "outbound": []}}})
	some m in zonerules.deny with input as doc
	contains(m, "management port")
}

test_open_egress_denied if {
	doc := object.union(base, {"zones": {"z1_farm": {"inbound": [], "outbound": [{"flow": "x", "protocol": "tcp", "ports": [443], "cidrs": ["0.0.0.0/0"]}]}}})
	some m in zonerules.deny with input as doc
	contains(m, "egress")
}

test_fetch_egress_allowed if {
	doc := object.union(base, {"zones": {"z2_fetch_egress": {"inbound": [], "outbound": [{"flow": "fetch-egress-out", "protocol": "tcp", "ports": [80, 443], "cidrs": ["0.0.0.0/0"], "narrowed_on_host": "reserved destinations are refused"}]}}})
	count(zonerules.deny) == 0 with input as doc
}

test_decoy_plane_on_sensor_allowed if {
	doc := object.union(base, {"zones": {"z0_sensor": {"inbound": [{"flow": "decoy-in-external", "protocol": "any", "ports": [], "cidrs": ["0.0.0.0/0", "::/0"]}], "outbound": []}}})
	count(zonerules.deny) == 0 with input as doc
}
