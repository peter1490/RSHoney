# Contract: firewall (deploy/tofu/README.md). Google Cloud implementation.
# Rules come only from module zone-rules (generated from the zone model): one
# allow rule per entry, for the instances that carry this zone's network tag.
# Never for the whole network. Module google/network denies everything else, in
# both directions; an empty list therefore admits nothing.
# A VPC firewall filters every interface of an instance, the private network
# included (the environment needs `provider_firewall: all_interfaces`), and each
# rule holds IPv4 or IPv6 ranges, not both.
#   https://docs.cloud.google.com/firewall/docs/firewalls

variable "name" {
  description = "Name of the zone's rules and the network tag they apply to. Instances can read their tags: for sensors it must be neutral."
  type        = string
  validation {
    condition     = can(regex("^[a-z]([-a-z0-9]*[a-z0-9])?$", var.name)) && length(var.name) <= 24
    error_message = "Lower case, digits and dashes, 24 characters at most."
  }
}

variable "network_id" {
  description = "Network id (module google/network)."
  type        = string
}

variable "inbound" {
  description = "Inbound rules from module zone-rules."
  type        = list(object({ flow = string, protocol = string, ports = list(number), cidrs = list(string) }))
}

variable "outbound" {
  description = "Outbound rules from module zone-rules."
  type        = list(object({ flow = string, protocol = string, ports = list(number), cidrs = list(string) }))
}

locals {
  # Keyed by what the rule admits, so that a reordering changes nothing.
  rules = { for dir, list in { in = var.inbound, out = var.outbound } : dir => {
    for r in list :
    "${r.flow}-${substr(sha1(jsonencode([r.protocol, r.ports, r.cidrs])), 0, 6)}" => r
  } }
}

resource "google_compute_firewall" "in" {
  for_each      = local.rules["in"]
  name          = "${var.name}-in-${each.key}"
  description   = "flow:${each.value.flow}"
  network       = var.network_id
  direction     = "INGRESS"
  priority      = 1000
  source_ranges = each.value.cidrs
  target_tags   = [var.name]

  allow {
    protocol = each.value.protocol == "any" ? "all" : each.value.protocol
    ports    = length(each.value.ports) == 0 ? null : [for p in each.value.ports : tostring(p)]
  }

  lifecycle {
    precondition {
      condition     = alltrue([for c in each.value.cidrs : can(cidrnetmask(c))]) && length(each.value.cidrs) > 0
      error_message = "Flow ${each.value.flow}: IPv4 ranges only (the subnets have no IPv6)."
    }
  }
}

resource "google_compute_firewall" "out" {
  for_each           = local.rules["out"]
  name               = "${var.name}-out-${each.key}"
  description        = "flow:${each.value.flow}"
  network            = var.network_id
  direction          = "EGRESS"
  priority           = 1000
  destination_ranges = each.value.cidrs
  target_tags        = [var.name]

  allow {
    protocol = each.value.protocol == "any" ? "all" : each.value.protocol
    ports    = length(each.value.ports) == 0 ? null : [for p in each.value.ports : tostring(p)]
  }

  lifecycle {
    precondition {
      condition     = alltrue([for c in each.value.cidrs : can(cidrnetmask(c))]) && length(each.value.cidrs) > 0
      error_message = "Flow ${each.value.flow}: IPv4 ranges only (the subnets have no IPv6)."
    }
  }
}

output "firewall_id" {
  description = "The network tag the rules apply to (input of modules host and sensor)."
  value       = var.name
  depends_on  = [google_compute_firewall.in, google_compute_firewall.out]
}

output "rule_count" {
  description = "Number of provider rules (inbound, outbound)."
  value       = { inbound = length(local.rules["in"]), outbound = length(local.rules["out"]) }
}
