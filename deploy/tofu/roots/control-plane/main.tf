provider "scaleway" {
  region = var.region
}

variable "region" {
  description = "EU region of the control plane (assumption: fr-par)."
  type        = string
  default     = "fr-par"
}

variable "private_subnet" {
  description = "Control-plane private subnet (10.66.2.0/23 in prod: API VIPs 10.66.3.x)."
  type        = string
  default     = "10.66.2.0/23"
}

variable "core_vpc_id" {
  description = "VPC id output by root core (flows farm-events, farm-config-pull, host-telemetry are initiated from there)."
  type        = string
  default     = null
}

variable "kubernetes_version" {
  description = "Pinned Kubernetes minor version."
  type        = string
  default     = "1.34"
}

variable "bastion_cidrs" {
  description = "Bastion public address (the only client of the API server)."
  type        = list(string)
  default     = ["203.0.113.5/32"]
}

variable "pools" {
  description = "Node pools (sizing assumption)."
  type        = list(object({ name = string, node_type = string, size = number, zone = string }))
  default = [
    { name = "system", node_type = "type-placeholder", size = 3, zone = "fr-par-1" },
    { name = "data", node_type = "type-placeholder", size = 3, zone = "fr-par-2" },
  ]
}

variable "oidc" {
  description = "Identity provider (SSO + MFA) for the API server; placeholders."
  type        = object({ issuer_url = string, client_id = string })
  default     = { issuer_url = "https://idp.example.net", client_id = "kubernetes" }
}

variable "buckets" {
  description = "Buckets with retention locks: evidence (COMPLIANCE) and backups (GOVERNANCE). Names are placeholders."
  type        = list(object({ name = string, mode = string, days = number }))
  default = [
    { name = "evidence-placeholder", mode = "COMPLIANCE", days = 365 },
    { name = "backups-placeholder", mode = "GOVERNANCE", days = 35 },
  ]
}

variable "dns_zone" {
  description = "Administration DNS zone (neutral; reserved name in the example)."
  type        = string
  default     = "example.net"
}

variable "dns_records" {
  description = "Administration names (bastion only: the console is reached through it)."
  type        = list(object({ name = string, type = string, ttl = number, values = list(string) }))
  default     = [{ name = "bastion", type = "A", ttl = 300, values = ["203.0.113.5"] }]
}

module "network" {
  source            = "../../modules/scaleway/network"
  name              = "control"
  region            = var.region
  ipv4_subnet       = var.private_subnet
  connect_to_vpc_id = var.core_vpc_id
}

module "kubernetes" {
  source             = "../../modules/scaleway/kubernetes"
  name               = "control"
  region             = var.region
  kubernetes_version = var.kubernetes_version
  private_network_id = module.network.network_id
  api_allowed_cidrs  = var.bastion_cidrs
  pools              = var.pools
  oidc               = var.oidc
}

module "object_store" {
  source  = "../../modules/scaleway/object-store"
  region  = var.region
  buckets = var.buckets
}

module "dns" {
  source    = "../../modules/scaleway/dns"
  zone_name = var.dns_zone
  records   = var.dns_records
}

output "vpc_id" {
  description = "Control-plane VPC id (input of root core)."
  value       = module.network.vpc_id
}

output "cluster_id" {
  description = "Cluster id."
  value       = module.kubernetes.cluster_id
}
