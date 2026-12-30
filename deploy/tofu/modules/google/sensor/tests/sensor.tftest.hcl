mock_provider "google" {
  mock_resource "google_compute_address" {
    defaults = { address = "198.51.100.20" }
  }
}

variables {
  name        = "web-1"
  location    = "europe-west1-b"
  server_type = "e2-small"
  image       = "projects/placeholder/global/images/base-1"
  network_id  = "projects/placeholder/global/networks/edge"
  subnet_id   = "projects/placeholder/regions/europe-west1/subnetworks/edge"
  firewall_id = "fw-edge"
  user_data   = "#cloud-config\n"
}

run "a_sensor_has_no_account_and_no_key" {
  command = plan
  assert {
    condition = (length(google_compute_instance.this.service_account) == 0
    && google_compute_instance.this.metadata["block-project-ssh-keys"] == "TRUE")
    error_message = "No service account, no SSH key."
  }
}

run "identifying_names_are_refused" {
  command = plan
  variables {
    name        = "honeypot-1"
    firewall_id = "fw-rsh"
  }
  expect_failures = [var.name, var.firewall_id]
}
