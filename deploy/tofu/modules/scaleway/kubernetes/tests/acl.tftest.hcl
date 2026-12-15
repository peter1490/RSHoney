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
  name               = "k-test"
  region             = "fr-par"
  kubernetes_version = "1.34"
  private_network_id = "22222222-2222-4222-8222-222222222222"
  api_allowed_cidrs  = ["203.0.113.5/32"]
  pools              = [{ name = "p", node_type = "type-placeholder", size = 3, zone = "fr-par-1" }]
  oidc               = { issuer_url = "https://idp.example.net", client_id = "kubernetes" }
}

run "nodes_without_public_addresses" {
  command = plan
  assert {
    condition     = alltrue([for p in scaleway_k8s_pool.this : p.public_ip_disabled])
    error_message = "Nodes have no public address."
  }
}

run "api_server_never_public" {
  command = plan
  variables {
    api_allowed_cidrs = ["0.0.0.0/0"]
  }
  expect_failures = [var.api_allowed_cidrs]
}
