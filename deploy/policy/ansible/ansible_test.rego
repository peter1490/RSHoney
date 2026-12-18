package rsh.ansible_test

import data.rsh.ansible

test_literal_password_denied if {
	some m in ansible.deny with input as [{"path": "inventories/prod/group_vars/all.yml", "contents": {"db_password": "hunter2"}}]
	contains(m, "literal secret")
}

test_lookup_allowed if {
	count(ansible.deny) == 0 with input as [{"path": "x.yml", "contents": {"db_password": "{{ lookup('rsh_secret', 'db') }}"}}]
}

test_sensor_with_ssh_denied if {
	some m in ansible.deny with input as [{"path": "inventories/prod/group_vars/sensor_external.yml", "contents": {"base_ssh_enabled": true}}]
	contains(m, "listens")
}

test_open_cidr_denied if {
	some m in ansible.deny with input as [{"path": "x.yml", "contents": {"fetch_proxy_allow": ["0.0.0.0/0"]}}]
	contains(m, "0.0.0.0/0")
}

test_wildcard_permit_open_denied if {
	some m in ansible.deny with input as [{"path": "x.yml", "contents": {"bastion_permit_open": ["*:22"]}}]
	contains(m, "explicit")
}
