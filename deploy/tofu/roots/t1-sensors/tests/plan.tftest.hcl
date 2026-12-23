# tofu test: plans the root against mocked providers. No credentials, no API.
mock_provider "hcloud" {
  mock_resource "hcloud_firewall" {
    defaults = { id = "1001" }
  }
  mock_resource "hcloud_network" {
    defaults = { id = "2001" }
  }
  mock_resource "hcloud_server" {
    defaults = { id = "3001", ipv4_address = "198.51.100.10", ipv6_address = "2001:db8:100::10" }
  }
  mock_resource "hcloud_volume" {
    defaults = { id = "4001" }
  }
}
mock_provider "scaleway" {
  mock_resource "scaleway_vpc" {
    defaults = { id = "11111111-1111-4111-8111-111111111111" }
  }
  mock_resource "scaleway_vpc_private_network" {
    defaults = { id = "22222222-2222-4222-8222-222222222222" }
  }
  mock_resource "scaleway_instance_security_group" {
    defaults = { id = "33333333-3333-4333-8333-333333333333" }
  }
  mock_resource "scaleway_instance_ip" {
    defaults = { id = "44444444-4444-4444-8444-444444444444", address = "203.0.113.50" }
  }
  mock_resource "scaleway_block_volume" {
    defaults = { id = "55555555-5555-4555-8555-555555555555" }
  }
  mock_resource "scaleway_instance_server" {
    defaults = { id = "66666666-6666-4666-8666-666666666666" }
  }
  mock_resource "scaleway_ipam_ip" {
    defaults = { id = "77777777-7777-4777-8777-777777777777" }
  }
  mock_resource "scaleway_k8s_cluster" {
    defaults = { id = "88888888-8888-4888-8888-888888888888" }
  }
}

variables {
  state_passphrase = "test-only-placeholder-passphrase-not-a-secret"
  images           = { hcloud = "img-placeholder", scaleway = "img-placeholder" }
  sensors = {
    s1 = { provider = "hcloud", location = "hel1", server_type = "type-placeholder", hostname = "vm-a1", sensor_config = { decoys = ["198.51.100.1/32"], farm_nodes = [], control = { url = "https://nodes.example.net:8443/api/v1/nodes/desired-state", trusted_keys = {} } } }
    s2 = { provider = "scaleway", location = "nl-ams-1", server_type = "type-placeholder", hostname = "vm-b2", sensor_config = { decoys = ["198.51.100.2/32"], farm_nodes = [], control = { url = "https://nodes.example.net:8443/api/v1/nodes/desired-state", trusted_keys = {} } } }
  }
  tunnel_keys = { s1 = "PLACEHOLDER-KEY-NOT-A-SECRET", s2 = "PLACEHOLDER-KEY-NOT-A-SECRET" }
  node_credentials = {
    s1 = { node_token = "PLACEHOLDER-TOKEN-NOT-A-SECRET", ca = "PLACEHOLDER-CA" }
    s2 = { node_token = "PLACEHOLDER-TOKEN-NOT-A-SECRET", ca = "PLACEHOLDER-CA" }
  }
}

run "warns_about_a_sensor_without_kill_switches" {
  command = plan
  variables {
    node_credentials = { s1 = { node_token = "PLACEHOLDER-TOKEN-NOT-A-SECRET", ca = "PLACEHOLDER-CA" } }
  }
  expect_failures = [check.signed_kill_switches]
}

run "plan_sensors" {
  command = plan

  assert {
    condition     = length(module.sensor_hcloud) == 1 && length(module.sensor_scaleway) == 1
    error_message = "One sensor per provider expected."
  }

  assert {
    condition     = alltrue([for r in module.rules.inbound : startswith(r.flow, "decoy-")])
    error_message = "A sensor admits decoy-plane traffic only (no management port)."
  }

  assert {
    condition     = alltrue([for r in module.rules.outbound : !contains(r.cidrs, "0.0.0.0/0")])
    error_message = "A sensor never has unrestricted egress."
  }

  assert {
    condition     = module.firewall_hcloud[0].rule_count.outbound > 0
    error_message = "Hetzner firewalls need at least one outbound rule to drop the rest."
  }
}
