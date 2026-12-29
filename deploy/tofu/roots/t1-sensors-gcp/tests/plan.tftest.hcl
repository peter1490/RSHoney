# tofu test: plans the root against a mocked provider. No credentials, no API.
mock_provider "google" {
  mock_resource "google_compute_network" {
    defaults = { id = "projects/placeholder/global/networks/edge" }
  }
  mock_resource "google_compute_subnetwork" {
    defaults = { id = "projects/placeholder/regions/europe-west1/subnetworks/edge" }
  }
  mock_resource "google_compute_address" {
    defaults = { address = "198.51.100.20" }
  }
}

variables {
  state_passphrase = "test-only-placeholder-passphrase-not-a-secret"
  project_id       = "placeholder-project"
  image            = "projects/placeholder-project/global/images/base-1"
  tunnel_keys      = { s1 = "test-only-not-a-key" }
  sensors = {
    s1 = {
      location      = "europe-west1-b"
      server_type   = "e2-small"
      hostname      = "web-1"
      sensor_config = { placeholder = true }
    }
  }
}

run "plan_sensors" {
  command = plan
  # No node credential in this test: the root says so.
  expect_failures = [check.signed_kill_switches]

  assert {
    condition     = length(module.sensor) == 1
    error_message = "One sensor expected."
  }

  assert {
    condition = alltrue([
      for i in module.rules.inbound : i.flow == "decoy-in-external"
    ])
    error_message = "A sensor admits decoy-plane traffic only."
  }

  assert {
    condition = alltrue([
      for o in module.rules.outbound : !contains(o.cidrs, "0.0.0.0/0")
    ])
    error_message = "A sensor never has open egress."
  }
}

run "identifying_names_are_refused" {
  command = plan
  variables {
    project_id   = "rsh-sensors"
    network_name = "honeynet"
  }
  expect_failures = [var.project_id, var.network_name, check.signed_kill_switches]
}
