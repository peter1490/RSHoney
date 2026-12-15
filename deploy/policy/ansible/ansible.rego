# Project rules over Ansible variables, inventories and tasks
# (conftest --combine: input is a list of {path, contents}).
package rsh.ansible

secret_key(k) if regex.match(`(?i)(password|passphrase|secret|token|private_key|_key$)`, k)

allowed_value(v) if contains(v, "lookup(")

allowed_value(v) if contains(v, "{{")

allowed_value(v) if contains(v, "PLACEHOLDER")

allowed_value(v) if v == ""

allowed_value(v) if startswith(v, "/")

deny contains sprintf("%s: %s looks like a literal secret; use a secret store reference (rsh_secret lookup)", [f.path, k]) if {
	some f in input
	walk(f.contents, [_, node])
	is_object(node)
	some k, v in node
	is_string(k)
	secret_key(k)
	is_string(v)
	not allowed_value(v)
}

deny contains sprintf("%s: private key material", [f.path]) if {
	some f in input
	walk(f.contents, [_, v])
	is_string(v)
	contains(v, "PRIVATE KEY-----")
}

deny contains sprintf("%s: 0.0.0.0/0 in Ansible data (only the fetch egress host may reach the internet, through the generated ruleset)", [f.path]) if {
	some f in input
	walk(f.contents, [_, v])
	is_string(v)
	some c in ["0.0.0.0/0", "::/0"]
	contains(v, c)
}

deny contains sprintf("%s: TLS verification must not be disabled", [f.path]) if {
	some f in input
	walk(f.contents, [_, node])
	is_object(node)
	node.validate_certs == false
}

deny contains sprintf("%s: sensors run nothing that listens (base_ssh_enabled must be false)", [f.path]) if {
	some f in input
	regex.match(`group_vars/sensor_[a-z]+\.ya?ml$`, f.path)
	not f.contents.base_ssh_enabled == false
}

deny contains sprintf("%s: SSH forwarding destinations must be explicit host:port pairs", [f.path]) if {
	some f in input
	some k in ["bastion_permit_open", "base_ssh_permit_open"]
	some d in f.contents[k]
	is_string(d)
	not contains(d, "{{")
	not regex.match(`^[0-9a-f.:\[\]]+:[0-9]+$`, d)
}
