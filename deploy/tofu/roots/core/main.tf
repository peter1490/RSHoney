# Credentials: SCW_ACCESS_KEY, SCW_SECRET_KEY, SCW_DEFAULT_PROJECT_ID of the
# core project, from the secret store.
provider "scaleway" {
  region = var.region
}

variable "environment" {
  description = "Environment of deploy/zones/environments/ whose generated rules apply."
  type        = string
  default     = "prod"
}

variable "region" {
  description = "The one EU region of the farm (assumption: fr-par)."
  type        = string
  default     = "fr-par"
}

variable "zone" {
  description = "Availability zone of the hosts."
  type        = string
  default     = "fr-par-2"
}

variable "private_subnet" {
  description = "Core private subnet (deploy/zones/environments/<env>.yaml)."
  type        = string
  default     = "10.66.1.0/24"
}

variable "control_plane_vpc_id" {
  description = "VPC id output by root control-plane (null until it exists)."
  type        = string
  default     = null
}

variable "image" {
  description = "Base image of the hosts (Debian 13); roles are applied by Ansible."
  type        = string
  default     = "debian_trixie"
}

variable "hosts" {
  description = "Hosts: zone id, instance type, private address, data volume size. Sizing is an assumption (deploy/README.md)."
  type = map(object({
    zone_id        = string
    server_type    = string
    private_ip     = string
    data_volume_gb = optional(number, 0)
  }))
}

variable "bootstrap_user_data" {
  description = "cloud-init of the hosts: installs the SSH user CA (public key only) so that the bastion can run Ansible. No secret."
  type        = string
  default     = null
}

locals {
  zones = toset([for h in var.hosts : h.zone_id])
}

module "network" {
  source            = "../../modules/scaleway/network"
  name              = "core"
  region            = var.region
  ipv4_subnet       = var.private_subnet
  connect_to_vpc_id = var.control_plane_vpc_id
}

module "rules" {
  source     = "../../modules/zone-rules"
  for_each   = local.zones
  rules_file = "${path.module}/../../zone-rules/${var.environment}.json"
  zone       = each.key
}

module "firewall" {
  source   = "../../modules/scaleway/firewall"
  for_each = local.zones
  name     = "sg-${replace(each.key, "_", "-")}"
  zone     = var.zone
  inbound  = module.rules[each.key].inbound
  outbound = module.rules[each.key].outbound
}

module "host" {
  source             = "../../modules/scaleway/host"
  for_each           = var.hosts
  name               = each.key
  zone_id            = each.value.zone_id
  zone               = var.zone
  server_type        = each.value.server_type
  image              = var.image
  private_network_id = module.network.network_id
  private_ip         = each.value.private_ip
  firewall_id        = module.firewall[each.value.zone_id].firewall_id
  user_data          = var.bootstrap_user_data
  data_volume_gb     = each.value.data_volume_gb
}

output "vpc_id" {
  description = "Core VPC id (input of root control-plane)."
  value       = module.network.vpc_id
}

output "hosts" {
  description = "Public and private addresses per host: copy into deploy/zones/environments/<env>.yaml and the inventory."
  value       = { for k, h in module.host : k => { public = h.ipv4, private = h.private_ip } }
}
