# Contract: sensor (T1). Hetzner Cloud implementation. A sensor has a public
# address and nothing else: no private network, no SSH key, nothing that
# listens; its firewall admits decoy-plane traffic and its tunnel only.

variable "name" {
  description = "Neutral server name (nothing naming the platform or its operator)."
  type        = string
  validation {
    condition     = !can(regex("rsh|honey|decoy|sensor", var.name))
    error_message = "Use a neutral name."
  }
}

variable "location" {
  description = "Location."
  type        = string
}

variable "server_type" {
  description = "Server type (sizing assumption, see deploy/README.md)."
  type        = string
}

variable "image" {
  description = "Baked sensor image id (playbooks/sensor-image.yml)."
  type        = string
}

variable "firewall_id" {
  description = "Firewall id (zone z0_sensor)."
  type        = string
}

variable "user_data" {
  description = "First-boot document (module sensor-cloudinit)."
  type        = string
  sensitive   = true
}

variable "reverse_dns" {
  description = "PTR of the public IPv4 (persona-consistent, neutral) or null for the provider default."
  type        = string
  default     = null
}

variable "labels" {
  description = "Labels."
  type        = map(string)
  default     = {}
}

resource "hcloud_server" "this" {
  name                     = var.name
  server_type              = var.server_type
  image                    = var.image
  location                 = var.location
  user_data                = var.user_data
  firewall_ids             = [var.firewall_id]
  ssh_keys                 = []
  backups                  = false
  shutdown_before_deletion = false
  labels                   = var.labels

  public_net {
    ipv4_enabled = true
    ipv6_enabled = true
  }
}

resource "hcloud_rdns" "ipv4" {
  count      = var.reverse_dns == null ? 0 : 1
  server_id  = hcloud_server.this.id
  ip_address = hcloud_server.this.ipv4_address
  dns_ptr    = var.reverse_dns
}

output "id" {
  description = "Server id."
  value       = hcloud_server.this.id
}

output "ipv4" {
  description = "Public IPv4 (the sensor's own address; decoys may be additional addresses)."
  value       = hcloud_server.this.ipv4_address
}

output "ipv6" {
  description = "Public IPv6."
  value       = hcloud_server.this.ipv6_address
}
