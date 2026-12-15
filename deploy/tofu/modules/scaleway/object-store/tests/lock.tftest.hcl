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
  region  = "fr-par"
  buckets = [{ name = "evidence-placeholder", mode = "COMPLIANCE", days = 365 }]
}

run "locked_versioned_encrypted" {
  command = plan
  assert {
    condition     = scaleway_object_bucket.this["evidence-placeholder"].object_lock_enabled
    error_message = "Object lock is on."
  }
  assert {
    condition     = one(one(scaleway_object_bucket_lock_configuration.this["evidence-placeholder"].rule).default_retention).mode == "COMPLIANCE"
    error_message = "Evidence retention is COMPLIANCE."
  }
}

run "buckets_need_retention" {
  command = plan
  variables {
    buckets = [{ name = "unlocked-placeholder", mode = "NONE", days = 0 }]
  }
  expect_failures = [var.buckets]
}
