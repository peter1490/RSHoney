# tofu test: plans the root against a mocked provider. No credentials, no API.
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
  hosts = {
    farm-1   = { zone_id = "z1_farm", server_type = "type-placeholder", private_ip = "10.66.1.10", data_volume_gb = 200 }
    twin-1   = { zone_id = "z2_twin_host", server_type = "type-placeholder", private_ip = "10.66.1.20" }
    egress-1 = { zone_id = "z2_fetch_egress", server_type = "type-placeholder", private_ip = "10.66.1.30" }
    bastion  = { zone_id = "z5_bastion", server_type = "type-placeholder", private_ip = "10.66.1.5" }
  }
}

run "plan_core" {
  command = plan

  assert {
    condition     = length(module.host) == 4
    error_message = "Four hosts expected."
  }

  assert {
    condition     = length(module.rules["z2_twin_host"].inbound) == 0 && length(module.rules["z2_fetch_egress"].inbound) == 0
    error_message = "Twin hosts and the fetch egress host have no public inbound flow."
  }

  assert {
    condition = alltrue(flatten([for z, r in module.rules : [
      for o in r.outbound : !contains(o.cidrs, "0.0.0.0/0") || (z == "z2_fetch_egress" && o.flow == "fetch-egress-out")
    ]]))
    error_message = "Only the fetch egress host has 0.0.0.0/0 egress, and only for flow fetch-egress-out."
  }

  assert {
    condition = alltrue(flatten([for z, r in module.rules : [
      for i in r.inbound : !(contains(i.ports, 22) && contains(i.cidrs, "0.0.0.0/0"))
    ]]))
    error_message = "No management port is open to the internet."
  }

  assert {
    condition     = alltrue([for z, r in module.rules : alltrue([for i in r.inbound : contains(i.ports, 22) ? z == "z5_bastion" : true])])
    error_message = "Only the bastion admits SSH from outside."
  }
}
