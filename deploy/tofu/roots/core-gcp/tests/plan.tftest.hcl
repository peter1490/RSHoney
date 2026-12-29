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

  # The first boot leaves certificates as the only way in: no password, no key
  # file, no root, and one line for each (sshd keeps the first it reads).
  assert {
    condition = [
      for line in split("\n", templatefile("bootstrap.sh.tftpl", { user = var.ssh_admin_user, principal = var.ssh_principal, ca_public_key = var.ssh_user_ca })) :
      trimspace(line) if can(regex("^\\s*(?i:PasswordAuthentication|KbdInteractiveAuthentication|AuthorizedKeysFile|PermitRootLogin)\\b", line))
    ] == ["AuthorizedKeysFile none", "PasswordAuthentication no", "KbdInteractiveAuthentication no", "PermitRootLogin no"]
    error_message = "The first-boot script allows another way in than a certificate."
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

# A zone without a public address gets no external one.
run "a_zone_without_a_public_address_gets_none" {
  command = plan
  variables {
    hosts = {
      twin-1 = { zone_id = "z2_twin_host", server_type = "n2-standard-8", private_ip = "10.66.1.20" }
    }
  }
  assert {
    condition     = module.host["twin-1"].ipv4 == ""
    error_message = "A host of a zone without a public address was given one."
  }
  # The gcp environment has no such host, so no rule names its address.
  expect_failures = [check.addresses_follow_the_zone_model]
}
