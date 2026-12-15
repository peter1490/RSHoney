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
