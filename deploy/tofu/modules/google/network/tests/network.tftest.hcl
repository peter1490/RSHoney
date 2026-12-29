mock_provider "google" {}

variables {
  name    = "net"
  subnets = [{ cidr = "10.66.1.0/24", region = "europe-west1" }]
}

run "implied_rules_are_overridden" {
  command = plan

  assert {
    condition = (google_compute_firewall.deny_egress.direction == "EGRESS"
      && one(google_compute_firewall.deny_egress.deny).protocol == "all"
      && toset(google_compute_firewall.deny_egress.destination_ranges) == toset(["0.0.0.0/0"])
      && google_compute_firewall.deny_egress.priority > 1000
      && google_compute_firewall.deny_egress.priority < 65535
    && google_compute_firewall.deny_egress.target_tags == null)
    error_message = "Every instance's egress is denied below the allow rules and above the implied ones."
  }

  assert {
    condition = (google_compute_firewall.deny_ingress.direction == "INGRESS"
      && one(google_compute_firewall.deny_ingress.deny).protocol == "all"
    && google_compute_firewall.deny_ingress.target_tags == null)
    error_message = "Every instance's ingress is denied."
  }

  assert {
    condition     = google_compute_network.this.auto_create_subnetworks == false
    error_message = "No automatic subnets."
  }
}

run "regions_outside_the_eu_are_refused" {
  command = plan
  variables {
    subnets = [{ cidr = "10.66.1.0/24", region = "europe-west2" }]
  }
  expect_failures = [var.subnets]
}

run "regions_outside_europe_are_refused" {
  command = plan
  variables {
    subnets = [{ cidr = "10.66.1.0/24", region = "us-central1" }]
  }
  expect_failures = [var.subnets]
}
