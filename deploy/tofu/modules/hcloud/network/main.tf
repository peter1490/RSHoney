# Contract: private_network (deploy/tofu/README.md). Hetzner Cloud implementation.

variable "name" {
  description = "Network name."
  type        = string
}

variable "ip_range" {
  description = "Range of the private network (e.g. 10.66.0.0/16)."
  type        = string
}

variable "subnets" {
  description = "Subnets: cidr and the provider network zone (eu-central)."
  type        = list(object({ cidr = string, network_zone = string }))
}

variable "labels" {
  description = "Labels (internal only; nothing naming the operator)."
  type        = map(string)
  default     = {}
}

variable "protect" {
  description = "Delete protection."
  type        = bool
  default     = true
}

resource "hcloud_network" "this" {
  name              = var.name
  ip_range          = var.ip_range
  labels            = var.labels
  delete_protection = var.protect
}

resource "hcloud_network_subnet" "this" {
  for_each     = { for s in var.subnets : s.cidr => s }
  network_id   = hcloud_network.this.id
  type         = "cloud"
  network_zone = each.value.network_zone
  ip_range     = each.value.cidr
}

output "network_id" {
  description = "Provider id of the network."
  value       = hcloud_network.this.id
}

output "subnet_ids" {
  description = "Subnet ids by CIDR."
  value       = { for k, s in hcloud_network_subnet.this : k => s.id }
}
