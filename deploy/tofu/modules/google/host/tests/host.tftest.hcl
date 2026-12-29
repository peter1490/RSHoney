mock_provider "google" {
  mock_resource "google_compute_address" {
    defaults = { address = "203.0.113.50" }
  }
  mock_resource "google_compute_disk" {
    defaults = { self_link = "projects/placeholder/zones/europe-west1-b/disks/data" }
  }
}

variables {
  name                  = "farm-1"
  zone_id               = "z1_farm"
  location              = "europe-west1-b"
  server_type           = "n2-standard-8"
  network_id            = "projects/placeholder/global/networks/core"
  subnet_id             = "projects/placeholder/regions/europe-west1/subnetworks/core"
  private_ip            = "10.66.1.10"
  firewall_id           = "fw-z1-farm"
  public_ip             = true
  nested_virtualization = true
  data_volume_gb        = 100
  user_data             = "#!/bin/sh\ntrue\n"
}

run "a_locked_down_instance" {
  command = plan

  assert {
    condition     = length(google_compute_instance.this.service_account) == 0
    error_message = "No service account."
  }

  assert {
    condition = (google_compute_instance.this.metadata["block-project-ssh-keys"] == "TRUE"
      && google_compute_instance.this.metadata["enable-oslogin"] == "FALSE"
    && google_compute_instance.this.metadata["serial-port-enable"] == "FALSE")
    error_message = "No project SSH key, no OS Login, no serial console."
  }

  assert {
    condition = (one(google_compute_instance.this.shielded_instance_config).enable_secure_boot
      && one(google_compute_instance.this.advanced_machine_features).enable_nested_virtualization
      && google_compute_instance.this.deletion_protection
    && !google_compute_instance.this.can_ip_forward)
    error_message = "Secure boot, nested virtualization, deletion protection, no forwarding."
  }

  assert {
    condition     = google_compute_disk.data[0].labels["encryption"] == "google-managed"
    error_message = "The data disk says who encrypts it: Compute Engine, no LUKS."
  }
}

run "without_twins_there_is_no_nested_virtualization" {
  command = plan
  variables {
    nested_virtualization = false
    server_type           = "e2-small"
    public_ip             = false
    data_volume_gb        = 0
  }
  assert {
    condition     = length(google_compute_instance.this.advanced_machine_features) == 0 && length(google_compute_address.this) == 0 && length(one(google_compute_instance.this.network_interface).access_config) == 0
    error_message = "No nested virtualization and no external address where none is asked."
  }
}

run "e2_cannot_run_twins" {
  command = plan
  variables {
    server_type = "e2-standard-8"
  }
  expect_failures = [google_compute_instance.this]
}

run "a_shared_core_machine_cannot_run_twins" {
  command = plan
  variables {
    server_type = "e2-medium"
  }
  expect_failures = [google_compute_instance.this]
}

run "n1_is_not_used_for_twins" {
  command = plan
  variables {
    server_type = "n1-standard-8"
  }
  expect_failures = [google_compute_instance.this]
}

run "arm_cannot_run_twins" {
  command = plan
  variables {
    server_type = "c4a-standard-8"
    disk_type   = "hyperdisk-balanced"
  }
  expect_failures = [google_compute_instance.this]
}

run "amd_cannot_run_twins" {
  command = plan
  variables {
    server_type = "n2d-standard-8"
  }
  expect_failures = [google_compute_instance.this]
}

run "n4d_can" {
  command = plan
  variables {
    server_type = "n4d-standard-8"
    disk_type   = "hyperdisk-balanced"
  }
  assert {
    condition     = google_compute_instance.this.machine_type == "n4d-standard-8"
    error_message = "N4D is the AMD series Google documents as able to."
  }
}

run "n4d_takes_no_persistent_disk" {
  command = plan
  variables {
    server_type = "n4d-standard-8"
  }
  expect_failures = [google_compute_instance.this]
}

run "m4_takes_no_persistent_disk_either_without_twins" {
  command = plan
  variables {
    server_type           = "m4-megamem-28"
    nested_virtualization = false
    disk_type             = "pd-ssd"
  }
  expect_failures = [google_compute_instance.this]
}

run "zones_outside_the_eu_are_refused" {
  command = plan
  variables {
    location = "europe-west6-a"
  }
  expect_failures = [var.location]
}
