# Contract: host (farm node, twin host, fetch egress, bastion). Scaleway
# implementation. No SSH key: SSH certificates only (role base).

variable "name" {
  description = "Server name."
  type        = string
}

variable "zone_id" {
  description = "Zone of the host in the zone model."
  type        = string
  validation {
    condition     = contains(["z1_farm", "z2_twin_host", "z2_fetch_egress", "z5_bastion"], var.zone_id)
    error_message = "zone_id must be z1_farm, z2_twin_host, z2_fetch_egress or z5_bastion."
  }
}

variable "zone" {
  description = "Availability zone (EU: fr-par-*, nl-ams-*, pl-waw-*)."
  type        = string
  validation {
    condition     = can(regex("^(fr-par|nl-ams|pl-waw)-[0-9]$", var.zone))
    error_message = "EU zones only."
  }
}

variable "server_type" {
  description = "Instance type (sizing assumption, see deploy/README.md)."
  type        = string
}

variable "image" {
  description = "Image (debian_trixie or the baked image id)."
  type        = string
  default     = "debian_trixie"
}

variable "private_network_id" {
  description = "Private network id (module network)."
  type        = string
}

variable "private_ip" {
  description = "Fixed private address (deploy/zones/environments/<env>.yaml)."
  type        = string
}

variable "firewall_id" {
  description = "Security group id (module firewall)."
  type        = string
}

variable "public_ip" {
  description = "Attach a routed public IPv4."
  type        = bool
  default     = true
}

variable "user_data" {
  description = "cloud-init user data (no secret)."
  type        = string
  default     = null
}

variable "data_volume_gb" {
  description = "Size of the data volume (0: none). Opened with LUKS by role farm (provider-side KMS encryption is not generally available)."
  type        = number
  default     = 0
}

variable "data_volume_iops" {
  description = "IOPS class of the data volume."
  type        = number
  default     = 5000
}

variable "tags" {
  description = "Extra tags."
  type        = list(string)
  default     = []
}

variable "protect" {
  description = "Deletion protection."
  type        = bool
  default     = true
}

resource "scaleway_instance_ip" "this" {
  count = var.public_ip ? 1 : 0
  zone  = var.zone
  type  = "routed_ipv4"
  tags  = concat(var.tags, ["zone=${var.zone_id}"])
}

resource "scaleway_block_volume" "data" {
  count      = var.data_volume_gb > 0 ? 1 : 0
  name       = "${var.name}-data"
  zone       = var.zone
  size_in_gb = var.data_volume_gb
  iops       = var.data_volume_iops
  tags       = concat(var.tags, ["zone=${var.zone_id}", "encryption=luks"])
}

resource "scaleway_instance_server" "this" {
  name                  = var.name
  type                  = var.server_type
  image                 = var.image
  zone                  = var.zone
  security_group_id     = var.firewall_id
  ip_id                 = var.public_ip ? scaleway_instance_ip.this[0].id : null
  additional_volume_ids = var.data_volume_gb > 0 ? [scaleway_block_volume.data[0].id] : []
  protected             = var.protect
  tags                  = concat(var.tags, ["zone=${var.zone_id}"])
  user_data             = var.user_data == null ? {} : { "cloud-init" = var.user_data }
}

resource "scaleway_ipam_ip" "private" {
  address = var.private_ip
  source {
    private_network_id = var.private_network_id
  }
}

resource "scaleway_instance_private_nic" "this" {
  server_id          = scaleway_instance_server.this.id
  private_network_id = var.private_network_id
  zone               = var.zone
  ipam_ip_ids        = [scaleway_ipam_ip.private.id]
}

output "id" {
  description = "Server id."
  value       = scaleway_instance_server.this.id
}

output "ipv4" {
  description = "Public IPv4."
  value       = var.public_ip ? scaleway_instance_ip.this[0].address : null
}

output "private_ip" {
  description = "Private address."
  value       = var.private_ip
}
