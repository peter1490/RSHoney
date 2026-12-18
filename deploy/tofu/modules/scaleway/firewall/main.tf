# Contract: firewall (deploy/tofu/README.md). Scaleway implementation: a
# stateful security group with drop as default in both directions. Rules come
# only from module zone-rules (generated from the zone model). Security groups
# filter public interfaces; private flows are enforced by the host rulesets.

variable "name" {
  description = "Security group name."
  type        = string
}

variable "zone" {
  description = "Availability zone (fr-par-1, nl-ams-1, pl-waw-1, ...)."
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

variable "tags" {
  description = "Tags."
  type        = list(string)
  default     = []
}

locals {
  expand = { for dir, rules in { in = var.inbound, out = var.outbound } : dir => flatten([
    for r in rules : [
      for cidr in r.cidrs : length(r.ports) == 0 ? [
        { flow = r.flow, protocol = upper(r.protocol), port = null, cidr = cidr }
        ] : [
        for port in r.ports : { flow = r.flow, protocol = upper(r.protocol), port = port, cidr = cidr }
      ]
    ]
  ]) }
}

resource "scaleway_instance_security_group" "this" {
  name                    = var.name
  zone                    = var.zone
  tags                    = var.tags
  stateful                = true
  inbound_default_policy  = "drop"
  outbound_default_policy = "drop"
  enable_default_security = true

  dynamic "inbound_rule" {
    for_each = local.expand["in"]
    content {
      action   = "accept"
      protocol = inbound_rule.value.protocol
      port     = inbound_rule.value.port
      ip_range = inbound_rule.value.cidr
    }
  }

  dynamic "outbound_rule" {
    for_each = local.expand["out"]
    content {
      action   = "accept"
      protocol = outbound_rule.value.protocol
      port     = outbound_rule.value.port
      ip_range = outbound_rule.value.cidr
    }
  }
}

output "firewall_id" {
  description = "Security group id."
  value       = scaleway_instance_security_group.this.id
}

output "rule_count" {
  description = "Number of provider rules (inbound, outbound)."
  value       = { inbound = length(local.expand["in"]), outbound = length(local.expand["out"]) }
}
