# Contract: private_network (deploy/tofu/README.md). Scaleway implementation:
# a VPC per trust boundary, one private network, optional VPC connector to the
# VPC of another boundary (core <-> control plane, flows of the zone model).

variable "name" {
  description = "Name of the VPC and private network."
  type        = string
}

variable "region" {
  description = "Region (EU only: fr-par, nl-ams, pl-waw)."
  type        = string
  validation {
    condition     = contains(["fr-par", "nl-ams", "pl-waw"], var.region)
    error_message = "EU regions only."
  }
}

variable "ipv4_subnet" {
  description = "IPv4 subnet of the private network (e.g. 10.66.1.0/24)."
  type        = string
}

variable "connect_to_vpc_id" {
  description = "VPC id of another boundary to connect to (null: none). Assumed to work across projects of one organisation (spike S6)."
  type        = string
  default     = null
}

variable "tags" {
  description = "Tags (internal only)."
  type        = list(string)
  default     = []
}

resource "scaleway_vpc" "this" {
  name   = var.name
  region = var.region
  tags   = var.tags
}

resource "scaleway_vpc_private_network" "this" {
  name   = var.name
  region = var.region
  vpc_id = scaleway_vpc.this.id
  tags   = var.tags
  ipv4_subnet {
    subnet = var.ipv4_subnet
  }
}

resource "scaleway_vpc_connector" "peer" {
  count         = var.connect_to_vpc_id == null ? 0 : 1
  name          = "${var.name}-peer"
  region        = var.region
  vpc_id        = scaleway_vpc.this.id
  target_vpc_id = var.connect_to_vpc_id
  tags          = var.tags
}

output "network_id" {
  description = "Private network id."
  value       = scaleway_vpc_private_network.this.id
}

output "vpc_id" {
  description = "VPC id (for the other boundary's connector)."
  value       = scaleway_vpc.this.id
}
