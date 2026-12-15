# Contract: host (farm node, twin host, fetch egress, bastion). Hetzner Cloud
# implementation. No SSH key is installed: administrators log in with SSH
# certificates (role base), the CA key arriving in user_data.

variable "name" {
  description = "Server name."
  type        = string
}

variable "zone_id" {
  description = "Zone of the host in the zone model (labels it; selects nothing by itself)."
  type        = string
  validation {
    condition     = contains(["z1_farm", "z2_twin_host", "z2_fetch_egress", "z5_bastion"], var.zone_id)
    error_message = "zone_id must be z1_farm, z2_twin_host, z2_fetch_egress or z5_bastion."
  }
}

variable "location" {
  description = "Location (EU only: fsn1, nbg1, hel1)."
  type        = string
  validation {
    condition     = contains(["fsn1", "nbg1", "hel1"], var.location)
    error_message = "EU locations only."
  }
}

variable "server_type" {
  description = "Server type (sizing assumption, see deploy/README.md)."
  type        = string
}

variable "image" {
  description = "Image (Debian 13 or the baked image id)."
  type        = string
  default     = "debian-13"
}

variable "network_id" {
  description = "Private network id (module network)."
  type        = string
}

variable "private_ip" {
  description = "Fixed private address (deploy/zones/environments/<env>.yaml)."
  type        = string
}

variable "firewall_id" {
  description = "Firewall id (module firewall, from the zone model)."
  type        = string
}

variable "public_ipv4" {
  description = "Give the host a public IPv4 (all host zones talk to the ops mirror and the object store)."
  type        = bool
  default     = true
}

variable "public_ipv6" {
  description = "Give the host a public IPv6."
  type        = bool
  default     = true
}

variable "user_data" {
  description = "cloud-init user data (no secret: secrets are installed by Ansible from the secret store)."
  type        = string
  default     = null
}

variable "data_volume_gb" {
  description = "Size of the data volume (0: none). Hetzner volumes are not encrypted by the provider: role farm opens it with LUKS."
  type        = number
  default     = 0
}

variable "labels" {
  description = "Extra labels."
  type        = map(string)
  default     = {}
}

variable "protect" {
  description = "Delete and rebuild protection."
  type        = bool
  default     = true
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
  delete_protection        = var.protect
  rebuild_protection       = var.protect
  shutdown_before_deletion = true
  labels                   = merge(var.labels, { zone = var.zone_id })

  public_net {
    ipv4_enabled = var.public_ipv4
    ipv6_enabled = var.public_ipv6
  }

  network {
    network_id = var.network_id
    ip         = var.private_ip
  }
}

resource "hcloud_volume" "data" {
  count             = var.data_volume_gb > 0 ? 1 : 0
  name              = "${var.name}-data"
  size              = var.data_volume_gb
  server_id         = hcloud_server.this.id
  automount         = false
  delete_protection = var.protect
  labels            = merge(var.labels, { zone = var.zone_id, encryption = "luks" })
}

output "id" {
  description = "Server id."
  value       = hcloud_server.this.id
}

output "ipv4" {
  description = "Public IPv4."
  value       = hcloud_server.this.ipv4_address
}

output "ipv6" {
  description = "Public IPv6."
  value       = hcloud_server.this.ipv6_address
}

output "private_ip" {
  description = "Private address."
  value       = var.private_ip
}

output "data_volume_device" {
  description = "Device path of the data volume, for role farm (farm_storage_device)."
  value       = var.data_volume_gb > 0 ? "/dev/disk/by-id/scsi-0HC_Volume_${hcloud_volume.data[0].id}" : ""
}
