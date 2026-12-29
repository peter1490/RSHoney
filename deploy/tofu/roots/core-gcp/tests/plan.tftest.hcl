# tofu test: plans the root against a mocked provider. No credentials, no API.
mock_provider "google" {
  mock_resource "google_compute_network" {
    defaults = { id = "projects/placeholder/global/networks/core" }
  }
  mock_resource "google_compute_subnetwork" {
    defaults = { id = "projects/placeholder/regions/europe-west1/subnetworks/core" }
  }
  mock_resource "google_compute_address" {
    defaults = { address = "203.0.113.50" }
  }
  mock_resource "google_compute_disk" {
    defaults = { self_link = "projects/placeholder/zones/europe-west1-b/disks/data" }
  }
}

variables {
  state_passphrase = "test-only-placeholder-passphrase-not-a-secret"
  project_id       = "placeholder-project"
  ssh_user_ca      = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderPlaceholderPlaceholderPlaceho test-ca"
  hosts = {
    farm-1  = { zone_id = "z1_farm", server_type = "n2-standard-8", private_ip = "10.66.1.10", nested_virtualization = true, boot_volume_gb = 80, data_volume_gb = 100 }
    bastion = { zone_id = "z5_bastion", server_type = "e2-small", private_ip = "10.66.1.5" }
  }
}

run "plan_core" {
  command = plan

  assert {
    condition     = length(module.host) == 2
    error_message = "Two hosts expected."
  }

  # Farm and twins on one VM: nothing of it is open to the internet.
  assert {
    condition = alltrue(flatten([for z, r in module.rules : [
      for i in r.inbound : !contains(i.cidrs, "0.0.0.0/0")
    ]]))
    error_message = "No inbound rule of the core boundary admits the whole internet."
  }

  assert {
    condition = alltrue(flatten([for z, r in module.rules : [
      for o in r.outbound : !contains(o.cidrs, "0.0.0.0/0")
    ]]))
    error_message = "Without a fetch egress host nothing has open egress."
  }

  # Everything the VPC would let out or in by default is denied first.
  assert {
    condition     = module.firewall["z1_farm"].rule_count.inbound > 0 && module.firewall["z1_farm"].rule_count.outbound > 0
    error_message = "The farm has inbound and outbound rules of its own."
  }

  assert {
    condition     = alltrue([for z, r in module.rules : alltrue([for i in r.inbound : contains(i.ports, 22) ? z == "z5_bastion" || i.flow == "bastion-ssh-hosts" : true])])
    error_message = "SSH from outside enters at the bastion only."
  }

  assert {
    condition     = module.host["farm-1"].data_volume_device == "/dev/disk/by-id/google-rsh-data"
    error_message = "The farm's data disk has the path role farm expects."
  }
}

run "address_outside_the_zone_model_is_reported" {
  command = plan
  variables {
    hosts = {
      farm-1 = { zone_id = "z1_farm", server_type = "n2-standard-8", private_ip = "10.66.1.99" }
    }
  }
  expect_failures = [check.addresses_follow_the_zone_model]
}

run "two_lines_are_not_a_ca_key" {
  command = plan
  variables {
    ssh_user_ca = "ssh-ed25519 AAAA ca\nPermitRootLogin yes"
  }
  expect_failures = [var.ssh_user_ca]
}
