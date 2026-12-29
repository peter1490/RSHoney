# Contract: private_network (deploy/tofu/README.md). Google Cloud implementation.
#
# A VPC network has two implied rules: every egress allowed, every ingress
# denied. This module overrides both with a deny of its own for every instance
# of the network, so that only what module google/firewall admits passes.
# Google always lets an instance reach its metadata server (169.254.169.254:
# DHCP, DNS, metadata, NTP), whatever the rules say.
#   https://docs.cloud.google.com/firewall/docs/firewalls

variable "name" {
  description = "Network name. Instances can read it from their metadata server: for sensors it must be neutral."
  type        = string
}

variable "subnets" {
  description = "Subnets: cidr and region (EU only). IPv4 only."
  type        = list(object({ cidr = string, region = string }))
  validation {
    condition     = length(var.subnets) > 0 && alltrue([for s in var.subnets : startswith(s.region, "europe-")])
    error_message = "At least one subnet, in EU regions only (europe-*)."
  }
  # europe-west2 is London and europe-west6 Zurich: in Europe, not in the EU.
  validation {
    condition     = alltrue([for s in var.subnets : !contains(["europe-west2", "europe-west6"], s.region)])
    error_message = "EU regions only: europe-west2 (London) and europe-west6 (Zurich) are outside the EU."
  }
}

resource "google_compute_network" "this" {
  name                    = var.name
  auto_create_subnetworks = false
  routing_mode            = "REGIONAL"
}

resource "google_compute_subnetwork" "this" {
  for_each                 = { for s in var.subnets : s.cidr => s }
  name                     = "${var.name}-${each.value.region}"
  network                  = google_compute_network.this.id
  region                   = each.value.region
  ip_cidr_range            = each.value.cidr
  stack_type               = "IPV4_ONLY"
  private_ip_google_access = false
}

# Below every rule of module google/firewall (priority 1000), above the implied
# ones (65535). Without targets: every instance of the network, tagged or not.
resource "google_compute_firewall" "deny_ingress" {
  name          = "${var.name}-deny-ingress"
  network       = google_compute_network.this.id
  direction     = "INGRESS"
  priority      = 65000
  source_ranges = ["0.0.0.0/0"]

  deny {
    protocol = "all"
  }
}

resource "google_compute_firewall" "deny_egress" {
  name               = "${var.name}-deny-egress"
  network            = google_compute_network.this.id
  direction          = "EGRESS"
  priority           = 65000
  destination_ranges = ["0.0.0.0/0"]

  deny {
    protocol = "all"
  }
}

output "network_id" {
  description = "Provider id of the network."
  value       = google_compute_network.this.id
  # Instances come after the deny rules.
  depends_on = [google_compute_firewall.deny_ingress, google_compute_firewall.deny_egress]
}

output "subnet_ids" {
  description = "Subnet ids by CIDR."
  value       = { for k, s in google_compute_subnetwork.this : k => s.id }
  depends_on  = [google_compute_firewall.deny_ingress, google_compute_firewall.deny_egress]
}
