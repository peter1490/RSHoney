# Contract: firewall (deploy/tofu/README.md). Hetzner Cloud implementation.
# Rules come only from module zone-rules (generated from the zone model).
# Hetzner Cloud firewalls are stateful, drop every inbound packet no rule
# admits, and drop every outbound packet as soon as one outbound rule exists;
# so an empty outbound list would mean "allow all" and is refused.
# They filter public interfaces only; private flows are enforced by the host
# rulesets generated from the same model.

variable "name" {
  description = "Firewall name."
  type        = string
}

variable "inbound" {
  description = "Inbound rules from module zone-rules."
  type        = list(object({ flow = string, protocol = string, ports = list(number), cidrs = list(string) }))
}

variable "outbound" {
  description = "Outbound rules from module zone-rules (must not be empty)."
  type        = list(object({ flow = string, protocol = string, ports = list(number), cidrs = list(string) }))
}

variable "labels" {
  description = "Labels."
  type        = map(string)
  default     = {}
}

locals {
  expand = { for dir, rules in { in = var.inbound, out = var.outbound } : dir => flatten([
    for r in rules : r.protocol == "any" ? [
      for p in ["tcp", "udp", "icmp"] : { flow = r.flow, protocol = p, port = p == "icmp" ? null : "any", cidrs = r.cidrs }
      ] : length(r.ports) == 0 ? [
      { flow = r.flow, protocol = r.protocol, port = r.protocol == "icmp" ? null : "any", cidrs = r.cidrs }
      ] : [
      for port in r.ports : { flow = r.flow, protocol = r.protocol, port = tostring(port), cidrs = r.cidrs }
    ]
  ]) }
}

resource "hcloud_firewall" "this" {
  name   = var.name
  labels = var.labels

  dynamic "rule" {
    for_each = local.expand["in"]
    content {
      direction   = "in"
      protocol    = rule.value.protocol
      port        = rule.value.port
      source_ips  = rule.value.cidrs
      description = "flow:${rule.value.flow}"
    }
  }

  dynamic "rule" {
    for_each = local.expand["out"]
    content {
      direction       = "out"
      protocol        = rule.value.protocol
      port            = rule.value.port
      destination_ips = rule.value.cidrs
      description     = "flow:${rule.value.flow}"
    }
  }

  lifecycle {
    precondition {
      condition     = length(var.outbound) > 0
      error_message = "An empty outbound list would allow all egress on Hetzner Cloud."
    }
  }
}

output "firewall_id" {
  description = "Provider id of the firewall."
  value       = hcloud_firewall.this.id
}

output "rule_count" {
  description = "Number of provider rules (inbound, outbound)."
  value       = { inbound = length(local.expand["in"]), outbound = length(local.expand["out"]) }
}
