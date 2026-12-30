# Credentials: the operator's Application Default Credentials (or
# GOOGLE_OAUTH_ACCESS_TOKEN set by a wrapper) for this project only.
provider "google" {
  project = var.project_id
}

variable "project_id" {
  description = "Id of the sensors' project. Every sensor can read it from its metadata server: it must be neutral."
  type        = string
  validation {
    condition     = !can(regex("rsh|honey|decoy|sensor", var.project_id))
    error_message = "Use a neutral project id: the sensors can read it."
  }
}

variable "environment" {
  description = "Environment of deploy/zones/environments/ whose generated rules apply."
  type        = string
  default     = "gcp"
}

variable "network_name" {
  description = "Name of the sensors' network. The sensors can read it: neutral."
  type        = string
  default     = "edge"
  validation {
    condition     = !can(regex("rsh|honey|decoy|sensor", var.network_name))
    error_message = "Use a neutral network name."
  }
}

variable "subnets" {
  description = "One subnet per region that holds a sensor."
  type        = list(object({ cidr = string, region = string }))
  default     = [{ cidr = "10.200.0.0/24", region = "europe-west1" }]
}

variable "image" {
  description = "Baked sensor image (playbooks/sensor-image.yml) with cloud-init, as projects/<p>/global/images/<name>."
  type        = string
}

variable "sensors" {
  description = "Sensors: compute zone, machine type, neutral name, optional PTR, rsh-edge configuration (non-secret)."
  type = map(object({
    location      = string
    server_type   = string
    hostname      = string
    reverse_dns   = optional(string)
    sensor_config = any
  }))
}

variable "tunnel_keys" {
  description = "Tunnel private key per sensor, read from the secret store by the wrapper (TF_VAR_tunnel_keys). Never in a file."
  type        = map(string)
  sensitive   = true
}

variable "log_tls" {
  description = "Log relay TLS material per sensor (ca, cert, key), from the secret store."
  type        = map(object({ ca = string, cert = string, key = string }))
  sensitive   = true
  default     = {}
}

variable "node_credentials" {
  description = "Node token and node-gateway CA per sensor that pulls signed state and kill switches (TF_VAR_node_credentials, from the secret store). A sensor without an entry is tunnel-only and gets no signed kill switches."
  type        = map(object({ node_token = string, ca = string }))
  sensitive   = true
  default     = {}
}

# Every sensor of this root faces the internet. One that pulls no signed kill list
# can only be stopped at the farm or at its provider: say so in every plan.
check "signed_kill_switches" {
  assert {
    condition     = length(setsubtract(keys(var.sensors), nonsensitive(keys(var.node_credentials)))) == 0
    error_message = "No node credentials, so no signed kill switches, for: ${join(", ", setsubtract(keys(var.sensors), nonsensitive(keys(var.node_credentials))))} (runbooks/add-sensor.md, step 4)."
  }
}

module "network" {
  source  = "../../modules/google/network"
  name    = var.network_name
  subnets = var.subnets
}

module "rules" {
  source     = "../../modules/zone-rules"
  rules_file = "${path.module}/../../zone-rules/${var.environment}.json"
  zone       = "z0_sensor"
}

module "cloudinit" {
  source        = "../../modules/sensor-cloudinit"
  for_each      = var.sensors
  hostname      = each.value.hostname
  sensor_config = merge(each.value.sensor_config, { sensor_id = each.key })
  tunnel_key    = var.tunnel_keys[each.key]
  log_tls       = lookup(var.log_tls, each.key, null)
  control       = lookup(var.node_credentials, each.key, null)
}

module "firewall" {
  source     = "../../modules/google/firewall"
  name       = "fw-edge"
  network_id = module.network.network_id
  inbound    = module.rules.inbound
  outbound   = module.rules.outbound
}

locals {
  subnet_of_region = { for s in var.subnets : s.region => s.cidr }
}

module "sensor" {
  source      = "../../modules/google/sensor"
  for_each    = var.sensors
  name        = each.value.hostname
  location    = each.value.location
  server_type = each.value.server_type
  image       = var.image
  network_id  = module.network.network_id
  subnet_id   = module.network.subnet_ids[local.subnet_of_region[regex("^(.*)-[a-z]$", each.value.location)[0]]]
  firewall_id = module.firewall.firewall_id
  user_data   = module.cloudinit[each.key].user_data
  reverse_dns = each.value.reverse_dns
}

output "sensors" {
  description = "External addresses: register them in the control plane and in deploy/zones/environments/<env>.yaml."
  value       = { for k, s in module.sensor : k => s.ipv4 }
}
