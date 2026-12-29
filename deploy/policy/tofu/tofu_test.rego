package rsh.tofu_test

import data.rsh.tofu

test_literal_open_cidr_denied if {
	some m in tofu.deny with input as {"resource": {"hcloud_firewall": {"x": [{"name": "x", "dynamic": {"rule": [{"content": [{"source_ips": ["0.0.0.0/0"]}]}]}}]}}}
	contains(m, "zone-rules")
}

test_static_rule_denied if {
	some m in tofu.deny with input as {"resource": {"hcloud_firewall": {"x": [{"name": "x", "rule": [{"direction": "in"}]}]}}}
	contains(m, "static firewall rules")
}

test_unencrypted_volume_denied if {
	some m in tofu.deny with input as {"resource": {"hcloud_volume": {"d": [{"name": "d", "labels": "${var.labels}"}]}}}
	contains(m, "LUKS")
}

test_luks_volume_allowed if {
	count(tofu.deny) == 0 with input as {"resource": {"hcloud_volume": {"d": [{"name": "d", "labels": "${merge(var.labels, { encryption = \"luks\" })}"}]}}}
}

test_literal_token_denied if {
	some m in tofu.deny with input as {"provider": {"hcloud": [{"token": "abcdef"}]}}
	contains(m, "literal secret")
}

test_secret_variable_with_default_denied if {
	some m in tofu.deny with input as {"variable": {"state_passphrase": [{"sensitive": true, "default": "x"}]}}
	contains(m, "no default")
}

test_unpinned_root_provider_denied if {
	doc := {"terraform": [{"backend": {"s3": [{}]}, "required_providers": [{"hcloud": {"source": "hetznercloud/hcloud", "version": "~> 1.71"}}], "encryption": [{"state": [{"enforced": true}], "plan": [{"enforced": true}]}]}]}
	some m in tofu.deny with input as doc
	contains(m, "pin exact")
}

test_unencrypted_root_denied if {
	doc := {"terraform": [{"backend": {"s3": [{}]}, "required_providers": [{"hcloud": {"source": "hetznercloud/hcloud", "version": "1.71.0"}}]}]}
	some m in tofu.deny with input as doc
	contains(m, "encrypt state")
}

test_volume_without_labels_denied if {
	some m in tofu.deny with input as {"resource": {"hcloud_volume": {"d": [{"name": "d"}]}}}
	contains(m, "LUKS")
}

# --- Google Cloud -----------------------------------------------------------------

deny_rule := {"name": "d", "direction": "EGRESS", "destination_ranges": ["0.0.0.0/0"], "deny": [{"protocol": "all"}]}

allow_rule := {
	"for_each": "${local.rules}", "direction": "EGRESS", "target_tags": ["${var.name}"],
	"destination_ranges": "${each.value.cidrs}", "allow": [{"protocol": "tcp"}],
}

test_google_deny_all_and_zone_rules_allowed if {
	count(tofu.deny) == 0 with input as {"resource": {
		"google_compute_network": {"n": [{"auto_create_subnetworks": false}]},
		"google_compute_firewall": {"d": [deny_rule], "out": [allow_rule]},
	}}
}

test_google_open_allow_rule_denied if {
	rule := {"name": "o", "direction": "EGRESS", "destination_ranges": ["0.0.0.0/0"], "allow": [{"protocol": "all"}]}
	found := tofu.deny with input as {"resource": {"google_compute_firewall": {"o": [rule]}}}
	some a in found
	contains(a, "literal 0.0.0.0/0")
	some b in found
	contains(b, "zone-rules")
}

test_google_allow_rule_for_the_whole_network_denied if {
	some m in tofu.deny with input as {"resource": {"google_compute_firewall": {"o": [object.remove(allow_rule, ["target_tags"])]}}}
	contains(m, "network tag")
}

test_google_network_without_egress_deny_denied if {
	some m in tofu.deny with input as {"resource": {"google_compute_network": {"n": [{"auto_create_subnetworks": false}]}}}
	contains(m, "implied rule")
}

instance(extra) := {"resource": {"google_compute_instance": {"i": [object.union({
	"machine_type": "${var.server_type}",
	"metadata": {"block-project-ssh-keys": "TRUE", "enable-oslogin": "FALSE", "serial-port-enable": "FALSE"},
	"shielded_instance_config": [{"enable_vtpm": true, "enable_integrity_monitoring": true}],
}, extra)]}}}

test_google_instance_allowed if {
	count(tofu.deny) == 0 with input as instance({})
}

test_google_instance_metadata_as_an_expression_allowed if {
	count(tofu.deny) == 0 with input as instance({"metadata": "${merge({ block-project-ssh-keys = \"TRUE\", enable-oslogin = \"FALSE\", serial-port-enable = \"FALSE\" }, var.extra)}"})
}

test_google_service_account_denied if {
	some m in tofu.deny with input as instance({"service_account": [{"scopes": ["cloud-platform"]}]})
	contains(m, "no service account")
}

test_google_project_keys_denied if {
	some m in tofu.deny with input as instance({"metadata": {"block-project-ssh-keys": "FALSE"}})
	contains(m, "block-project-ssh-keys")
}

test_google_ssh_key_denied if {
	some m in tofu.deny with input as instance({"metadata": {"ssh-keys": "x:y", "block-project-ssh-keys": "TRUE", "enable-oslogin": "FALSE", "serial-port-enable": "FALSE"}})
	contains(m, "SSH certificates only")
}

test_google_e2_with_twins_denied if {
	some m in tofu.deny with input as instance({"machine_type": "e2-standard-8", "advanced_machine_features": [{"enable_nested_virtualization": true}]})
	contains(m, "e2-standard-8 cannot run nested virtualization")
}

test_google_n1_with_twins_denied if {
	some m in tofu.deny with input as instance({"machine_type": "n1-standard-8", "advanced_machine_features": [{"enable_nested_virtualization": true}]})
	contains(m, "n1-standard-8 cannot run nested virtualization")
}

test_google_twins_without_a_precondition_denied if {
	some m in tofu.deny with input as instance({"dynamic": {"advanced_machine_features": [{"for_each": "${var.x}"}]}})
	contains(m, "precondition")
}

test_google_disk_without_stated_encryption_denied if {
	some m in tofu.deny with input as {"resource": {"google_compute_disk": {"d": [{"name": "d"}]}}}
	contains(m, "no LUKS is set up here")
}

# A label that claims LUKS where nothing opens the disk with it does not pass.
test_google_disk_claiming_luks_denied if {
	some m in tofu.deny with input as {"resource": {"google_compute_disk": {"d": [{"name": "d", "labels": "${merge(var.labels, { encryption = \"luks\" })}"}]}}}
	contains(m, "google-managed")
}

test_google_disk_with_provider_encryption_allowed if {
	count(tofu.deny) == 0 with input as {"resource": {"google_compute_disk": {"d": [{"name": "d", "labels": "${merge(var.labels, { encryption = \"google-managed\" })}"}]}}}
}
