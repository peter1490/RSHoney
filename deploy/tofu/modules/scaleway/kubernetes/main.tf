# Control-plane cluster (Z3): managed Kubernetes in the control-plane boundary,
# nodes without public addresses, API server restricted to the bastion.

variable "name" {
  description = "Cluster name."
  type        = string
}

variable "region" {
  description = "Region (EU)."
  type        = string
}

variable "kubernetes_version" {
  description = "Kubernetes minor version (pinned; upgraded by the runbook)."
  type        = string
}

variable "private_network_id" {
  description = "Private network of the control plane."
  type        = string
}

variable "api_allowed_cidrs" {
  description = "Only these addresses may reach the API server (the bastion; zone model flow bastion-kube-api)."
  type        = list(string)
  validation {
    condition     = length(var.api_allowed_cidrs) > 0 && !contains(var.api_allowed_cidrs, "0.0.0.0/0")
    error_message = "The API server is never open to the internet."
  }
}

variable "pools" {
  description = "Node pools: name, node_type, size (min = max = size; sizing assumption)."
  type        = list(object({ name = string, node_type = string, size = number, zone = string }))
}

variable "oidc" {
  description = "OIDC issuer for the API server (SSO + MFA at the identity provider)."
  type        = object({ issuer_url = string, client_id = string })
}

variable "tags" {
  description = "Tags."
  type        = list(string)
  default     = []
}

resource "scaleway_k8s_cluster" "this" {
  name                        = var.name
  region                      = var.region
  version                     = var.kubernetes_version
  cni                         = "cilium"
  private_network_id          = var.private_network_id
  delete_additional_resources = false
  tags                        = var.tags

  auto_upgrade {
    enable                        = false
    maintenance_window_day        = "tuesday"
    maintenance_window_start_hour = 4
  }

  open_id_connect_config {
    issuer_url     = var.oidc.issuer_url
    client_id      = var.oidc.client_id
    username_claim = "email"
    groups_claim   = ["groups"]
  }
}

resource "scaleway_k8s_acl" "this" {
  cluster_id = scaleway_k8s_cluster.this.id
  region     = var.region
  dynamic "acl_rules" {
    for_each = var.api_allowed_cidrs
    content {
      ip          = acl_rules.value
      description = "bastion"
    }
  }
}

resource "scaleway_k8s_pool" "this" {
  for_each           = { for p in var.pools : p.name => p }
  cluster_id         = scaleway_k8s_cluster.this.id
  name               = each.key
  node_type          = each.value.node_type
  size               = each.value.size
  min_size           = each.value.size
  max_size           = each.value.size
  zone               = each.value.zone
  region             = var.region
  autohealing        = true
  public_ip_disabled = true
  root_volume_type   = "sbs_5k"
  tags               = var.tags
}

output "cluster_id" {
  description = "Cluster id."
  value       = scaleway_k8s_cluster.this.id
}
