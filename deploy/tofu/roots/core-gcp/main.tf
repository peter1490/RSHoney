# Credentials: the operator's Application Default Credentials (or
# GOOGLE_OAUTH_ACCESS_TOKEN set by a wrapper) for this project only.
provider "google" {
  project = var.project_id
  region  = var.region
}

variable "project_id" {
  description = "Id of the project of this boundary. Every instance can read it from its metadata server: nothing in it names the organisation."
  type        = string
}

variable "environment" {
  description = "Environment of deploy/zones/environments/ whose generated rules apply."
  type        = string
  default     = "gcp"
}

variable "region" {
  description = "The one EU region of the farm."
  type        = string
  default     = "europe-west1"
}

variable "location" {
  description = "Compute zone of the hosts."
  type        = string
  default     = "europe-west1-b"
}

variable "private_subnet" {
  description = "Core private subnet (the private addresses of deploy/zones/environments/<env>.yaml)."
  type        = string
  default     = "10.66.1.0/24"
}

variable "image" {
  description = "Base image of the hosts (Debian 13); roles are applied by Ansible."
  type        = string
  default     = "projects/debian-cloud/global/images/family/debian-13"
}

variable "hosts" {
  description = "Hosts: zone id, machine type, private address, disks; nested_virtualization for a host with Firecracker twins. Sizing: deploy/runbooks/gcp.md."
  type = map(object({
    zone_id               = string
    server_type           = string
    private_ip            = string
    nested_virtualization = optional(bool, false)
    boot_volume_gb        = optional(number, 20)
    data_volume_gb        = optional(number, 0)
    disk_type             = optional(string, "pd-balanced")
  }))
}

variable "ssh_user_ca" {
  description = "Public key of the SSH user certificate authority (role base: base_ssh_user_ca_public_key)."
  type        = string
  validation {
    condition     = can(regex("^ssh-ed25519 [A-Za-z0-9+/=]+( [A-Za-z0-9@._ -]*)?$", var.ssh_user_ca))
    error_message = "One ssh-ed25519 public key line."
  }
}

variable "ssh_admin_user" {
  description = "Administration account (role base: base_ssh_admin_user)."
  type        = string
  default     = "rsh-admin"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,31}$", var.ssh_admin_user))
    error_message = "A Linux account name."
  }
}

variable "ssh_principal" {
  description = "Certificate principal the account accepts (role base: base_ssh_principals)."
  type        = string
  default     = "rsh-admin"
  validation {
    condition     = can(regex("^[A-Za-z0-9@._-]+$", var.ssh_principal))
    error_message = "One principal name."
  }
}

variable "allow_stopping_for_update" {
  description = "Let this apply stop instances to change them. The twins of a stopped host die."
  type        = bool
  default     = false
}

locals {
  zones = toset([for h in var.hosts : h.zone_id])
  # Every address the generated rules name as a peer.
  listed = toset(flatten([for r in module.rules : [for rule in concat(r.inbound, r.outbound) : rule.cidrs]]))
}

module "network" {
  source  = "../../modules/google/network"
  name    = "core"
  subnets = [{ cidr = var.private_subnet, region = var.region }]
}

module "rules" {
  source     = "../../modules/zone-rules"
  for_each   = local.zones
  rules_file = "${path.module}/../../zone-rules/${var.environment}.json"
  zone       = each.key
}

module "firewall" {
  source     = "../../modules/google/firewall"
  for_each   = local.zones
  name       = "fw-${replace(each.key, "_", "-")}"
  network_id = module.network.network_id
  inbound    = module.rules[each.key].inbound
  outbound   = module.rules[each.key].outbound
}

module "host" {
  source                    = "../../modules/google/host"
  for_each                  = var.hosts
  name                      = each.key
  zone_id                   = each.value.zone_id
  location                  = var.location
  server_type               = each.value.server_type
  image                     = var.image
  network_id                = module.network.network_id
  subnet_id                 = module.network.subnet_ids[var.private_subnet]
  private_ip                = each.value.private_ip
  firewall_id               = module.firewall[each.value.zone_id].firewall_id
  public_ip                 = length(module.rules[each.value.zone_id].public_addresses) > 0
  nested_virtualization     = each.value.nested_virtualization
  boot_volume_gb            = each.value.boot_volume_gb
  data_volume_gb            = each.value.data_volume_gb
  disk_type                 = each.value.disk_type
  allow_stopping_for_update = var.allow_stopping_for_update
  user_data = templatefile("${path.module}/bootstrap.sh.tftpl", {
    user          = var.ssh_admin_user
    principal     = var.ssh_principal
    ca_public_key = var.ssh_user_ca
  })
}

# A host whose address the rules do not name is cut off from its peers.
check "addresses_follow_the_zone_model" {
  assert {
    condition     = alltrue([for h in var.hosts : contains(local.listed, "${h.private_ip}/32")])
    error_message = "A host's private_ip is not in the generated rules: set it in deploy/zones/environments/${var.environment}.yaml and run zonectl.py generate."
  }
}

output "hosts" {
  description = "Addresses and data disk per host: copy into deploy/zones/environments/<env>.yaml and the inventory."
  value = { for k, h in module.host : k => {
    public      = h.ipv4
    private     = h.private_ip
    data_device = h.data_volume_device
  } }
}
