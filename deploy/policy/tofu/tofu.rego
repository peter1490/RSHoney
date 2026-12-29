# Project rules over OpenTofu sources (conftest --parser hcl2, one file per
# input). conftest test --parser hcl2 --policy deploy/policy/tofu --namespace rsh.tofu <*.tf>
package rsh.tofu

open_cidrs := {"0.0.0.0/0", "::/0"}

# Strings outside validation conditions (where a module refuses a CIDR).
strings contains [path, v] if {
	walk(input, [path, v])
	is_string(v)
	not "validation" in path
	not "precondition" in path
	not "postcondition" in path
	not "check" in path
	not only_denies(path)
}

# A Google firewall rule that only denies admits nothing: it may name everything.
only_denies(path) if {
	count(path) > 3
	path[0] == "resource"
	path[1] == "google_compute_firewall"
	block := input.resource.google_compute_firewall[path[2]][path[3]]
	block.deny
	not block.allow
	not block.dynamic
}

has_block(b, k) if b[k]

has_block(b, k) if b.dynamic[k]

# --- firewall rules come only from the zone model -------------------------------
deny contains sprintf("literal %s at %v: provider firewall rules come only from deploy/tofu/zone-rules (zone model)", [c, path]) if {
	some [path, v] in strings
	some c in open_cidrs
	contains(v, c)
}

deny contains sprintf("%s.%s: static firewall rules are forbidden; use the zone-rules module", [t, n]) if {
	some t in ["hcloud_firewall", "scaleway_instance_security_group"]
	some n, blocks in input.resource[t]
	some b in blocks
	some k in ["rule", "inbound_rule", "outbound_rule"]
	b[k]
}

deny contains sprintf("scaleway_instance_security_group.%s: default policies must be drop", [n]) if {
	some n, blocks in input.resource.scaleway_instance_security_group
	some b in blocks
	some k in ["inbound_default_policy", "outbound_default_policy"]
	not b[k] == "drop"
}

# --- no unencrypted volume --------------------------------------------------------
deny contains sprintf("hcloud_volume.%s: Hetzner volumes are not encrypted by the provider; label it encryption = \"luks\" and open it with LUKS (role farm)", [n]) if {
	some n, blocks in input.resource.hcloud_volume
	some b in blocks
	not regex.match(`encryption\s*=\s*"luks"`, sprintf("%v", [object.get(b, "labels", "")]))
}

deny contains sprintf("scaleway_block_volume.%s: needs kms_key_id or the encryption=luks tag", [n]) if {
	some n, blocks in input.resource.scaleway_block_volume
	some b in blocks
	not b.kms_key_id
	not contains(sprintf("%v", [object.get(b, "tags", "")]), "encryption=luks")
}

deny contains sprintf("scaleway_object_bucket.%s: object lock and versioning are required", [n]) if {
	some n, blocks in input.resource.scaleway_object_bucket
	some b in blocks
	not b.object_lock_enabled == true
}

# --- no public management access ------------------------------------------------
deny contains sprintf("%s.%s: no SSH key on servers (SSH certificates only)", [t, n]) if {
	some t in ["hcloud_server"]
	some n, blocks in input.resource[t]
	some b in blocks
	not b.ssh_keys == []
}

deny contains sprintf("scaleway_k8s_pool.%s: nodes must not have public addresses", [n]) if {
	some n, blocks in input.resource.scaleway_k8s_pool
	some b in blocks
	not b.public_ip_disabled == true
}

deny contains "scaleway_k8s_cluster needs an ACL (scaleway_k8s_acl) restricting the API server" if {
	input.resource.scaleway_k8s_cluster
	not input.resource.scaleway_k8s_acl
}

# --- Google Cloud -----------------------------------------------------------------
deny contains sprintf("google_compute_firewall.%s: allow rules come from the zone-rules module (for_each, its cidrs), for a network tag, never for the whole network", [n]) if {
	some n, blocks in input.resource.google_compute_firewall
	some b in blocks
	has_block(b, "allow")
	not from_zone_rules(b)
}

from_zone_rules(b) if {
	b.for_each
	not b.dynamic.allow
	count(b.target_tags) > 0
	object.get(b, "source_ranges", object.get(b, "destination_ranges", "")) == "${each.value.cidrs}"
}

deny contains "google_compute_network: deny all egress of the network too (the implied rule allows it)" if {
	input.resource.google_compute_network
	not denies_egress
}

denies_egress if {
	some blocks in input.resource.google_compute_firewall
	some b in blocks
	b.direction == "EGRESS"
	b.deny
	not b.target_tags
}

deny contains sprintf("google_compute_network.%s: auto_create_subnetworks = false", [n]) if {
	some n, blocks in input.resource.google_compute_network
	some b in blocks
	not b.auto_create_subnetworks == false
}

deny contains sprintf("google_compute_instance.%s: no service account", [n]) if {
	some n, blocks in input.resource.google_compute_instance
	some b in blocks
	has_block(b, "service_account")
}

deny contains sprintf("google_compute_instance.%s: metadata %s = %s", [n, k, v]) if {
	some n, blocks in input.resource.google_compute_instance
	some b in blocks
	some k, v in {"block-project-ssh-keys": "TRUE", "enable-oslogin": "FALSE", "serial-port-enable": "FALSE"}
	not regex.match(sprintf(`%s\W+%s\b`, [k, v]), sprintf("%v", [object.get(b, "metadata", "")]))
}

deny contains sprintf("google_compute_instance.%s: no SSH key on servers (SSH certificates only)", [n]) if {
	some n, blocks in input.resource.google_compute_instance
	some b in blocks
	regex.match(`(^|[{,"\s])(ssh-keys|sshKeys)["\s]*[=:]`, sprintf("%v", [object.get(b, "metadata", "")]))
}

deny contains sprintf("google_compute_instance.%s: Shielded VM with vTPM and integrity monitoring", [n]) if {
	some n, blocks in input.resource.google_compute_instance
	some b in blocks
	not shielded(b)
}

shielded(b) if {
	some s in b.shielded_instance_config
	s.enable_vtpm == true
	s.enable_integrity_monitoring == true
}

nested(b) if has_block(b, "advanced_machine_features")

nested_capable(t) if {
	regex.match(`^(n2|n4|n4d|c2|c3|c4|m4|m4n)-[a-z0-9-]+$`, t)
	not contains(t, "metal")
}

deny contains sprintf("google_compute_instance.%s: machine type %s cannot run nested virtualization", [n, b.machine_type]) if {
	some n, blocks in input.resource.google_compute_instance
	some b in blocks
	nested(b)
	not startswith(b.machine_type, "${")
	not nested_capable(b.machine_type)
}

deny contains sprintf("google_compute_instance.%s: nested virtualization needs a precondition that refuses machine types without it", [n]) if {
	some n, blocks in input.resource.google_compute_instance
	some b in blocks
	nested(b)
	startswith(b.machine_type, "${")
	not contains(sprintf("%v", [object.get(b, "lifecycle", "")]), "nested_capable")
}

# Compute Engine encrypts every disk at rest and no role here sets up LUKS: a disk says
# that this is what protects it, or brings a customer key.
deny contains sprintf("google_compute_disk.%s: label it encryption = \"google-managed\" (encrypted at rest by Compute Engine; no LUKS is set up here), or give it a customer key", [n]) if {
	some n, blocks in input.resource.google_compute_disk
	some b in blocks
	not b.disk_encryption_key
	not regex.match(`encryption\W+google-managed\b`, sprintf("%v", [object.get(b, "labels", "")]))
}

# --- no secret literal -------------------------------------------------------------
secret_name(k) if regex.match(`(?i)^(token|password|passphrase|secret_key|access_key|private_key|tunnel_key|client_secret)$`, k)

deny contains sprintf("literal secret in attribute %s at %v", [k, path]) if {
	walk(input, [path, v])
	is_object(v)
	some k, val in v
	secret_name(k)
	is_string(val)
	not startswith(val, "${")
}

deny contains sprintf("variable %s holds a secret: it must be sensitive and have no default", [n]) if {
	some n, blocks in input.variable
	regex.match(`(?i)(passphrase|password|token|secret|_keys?$|tls$)`, n)
	some b in blocks
	not b.sensitive == true
}

deny contains sprintf("variable %s holds a secret: no default value", [n]) if {
	some n, blocks in input.variable
	regex.match(`(?i)(passphrase|password|token|secret|_keys?$)`, n)
	some b in blocks
	object.get(b, "default", null) != null
}

# --- pinned versions, encrypted state (roots) --------------------------------------
root if input.terraform[_].backend

deny contains sprintf("provider %s: roots pin exact provider versions (got %v)", [p, cfg.version]) if {
	root
	some t in input.terraform
	some rp in t.required_providers
	some p, cfg in rp
	not regex.match(`^=?\s*[0-9]+\.[0-9]+\.[0-9]+$`, cfg.version)
}

deny contains sprintf("provider %s: modules declare a version constraint", [p]) if {
	some t in input.terraform
	some rp in t.required_providers
	some p, cfg in rp
	not cfg.version
}

deny contains "roots encrypt state and plans with enforced = true" if {
	root
	some t in input.terraform
	not enforced(t, "state")
}

deny contains "roots encrypt state and plans with enforced = true" if {
	root
	some t in input.terraform
	not enforced(t, "plan")
}

enforced(t, what) if {
	some e in t.encryption
	some s in e[what]
	s.enforced == true
}
