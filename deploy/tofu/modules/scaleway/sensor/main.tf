# Contract: sensor (T1). Scaleway implementation: public address only, no
# private network, no SSH key, security group from the zone model.

variable "name" {
  description = "Neutral server name."
  type        = string
  validation {
    condition     = !can(regex("rsh|honey|decoy|sensor", var.name))
    error_message = "Use a neutral name."
  }
}

variable "zone" {
  description = "Availability zone."
  type        = string
}

variable "server_type" {
  description = "Instance type (sizing assumption)."
  type        = string
}

variable "image" {
  description = "Baked sensor image id."
  type        = string
}

variable "firewall_id" {
  description = "Security group id (zone z0_sensor)."
  type        = string
}

variable "user_data" {
  description = "First-boot document (module sensor-cloudinit)."
  type        = string
  sensitive   = true
}

variable "reverse_dns" {
  description = "PTR of the public IPv4, or null for the provider default."
  type        = string
  default     = null
}

variable "tags" {
  description = "Tags."
  type        = list(string)
  default     = []
}

resource "scaleway_instance_ip" "this" {
  zone = var.zone
  type = "routed_ipv4"
  tags = var.tags
}

resource "scaleway_instance_server" "this" {
  name              = var.name
  type              = var.server_type
  image             = var.image
  zone              = var.zone
  security_group_id = var.firewall_id
  ip_id             = scaleway_instance_ip.this.id
  tags              = var.tags
  user_data         = { "cloud-init" = var.user_data }
}

resource "scaleway_instance_ip_reverse_dns" "this" {
  count   = var.reverse_dns == null ? 0 : 1
  ip_id   = scaleway_instance_ip.this.id
  reverse = var.reverse_dns
  zone    = var.zone
}

output "id" {
  description = "Server id."
  value       = scaleway_instance_server.this.id
}

output "ipv4" {
  description = "Public IPv4."
  value       = scaleway_instance_ip.this.address
}
