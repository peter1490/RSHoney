# Provider credentials come from the environment (HCLOUD_TOKEN; SCW_ACCESS_KEY,
# SCW_SECRET_KEY, SCW_DEFAULT_PROJECT_ID), set by the operator's wrapper from
# the secret store for this boundary only.
provider "hcloud" {}

provider "scaleway" {}

variable "environment" {
  description = "Environment of deploy/zones/environments/ whose generated rules apply."
  type        = string
  default     = "prod"
}

variable "images" {
  description = "Baked sensor image per provider (playbooks/sensor-image.yml)."
  type        = object({ hcloud = string, scaleway = string })
}

variable "sensors" {
  description = "Sensors: provider (hcloud or scaleway), location (hcloud location or Scaleway zone), server_type, neutral name and hostname, optional PTR, rsh-edge configuration (non-secret)."
  type = map(object({
    provider      = string
    location      = string
    server_type   = string
    hostname      = string
    reverse_dns   = optional(string)
    sensor_config = any
  }))
  validation {
    condition     = alltrue([for s in var.sensors : contains(["hcloud", "scaleway"], s.provider)])
    error_message = "provider must be hcloud or scaleway."
  }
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

module "rules" {
  source     = "../../modules/zone-rules"
  rules_file = "${path.module}/../../zone-rules/${var.environment}.json"
  zone       = "z0_sensor"
}

locals {
  hcloud_sensors   = { for k, s in var.sensors : k => s if s.provider == "hcloud" }
  scaleway_sensors = { for k, s in var.sensors : k => s if s.provider == "scaleway" }
  scaleway_zones   = toset([for s in local.scaleway_sensors : s.location])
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

module "firewall_hcloud" {
  source   = "../../modules/hcloud/firewall"
  count    = length(local.hcloud_sensors) > 0 ? 1 : 0
  name     = "fw-edge"
  inbound  = module.rules.inbound
  outbound = module.rules.outbound
}

module "firewall_scaleway" {
  source   = "../../modules/scaleway/firewall"
  for_each = local.scaleway_zones
  name     = "sg-edge-${each.key}"
  zone     = each.key
  inbound  = module.rules.inbound
  outbound = module.rules.outbound
}

module "sensor_hcloud" {
  source      = "../../modules/hcloud/sensor"
  for_each    = local.hcloud_sensors
  name        = each.value.hostname
  location    = each.value.location
  server_type = each.value.server_type
  image       = var.images.hcloud
  firewall_id = module.firewall_hcloud[0].firewall_id
  user_data   = module.cloudinit[each.key].user_data
  reverse_dns = each.value.reverse_dns
}

module "sensor_scaleway" {
  source      = "../../modules/scaleway/sensor"
  for_each    = local.scaleway_sensors
  name        = each.value.hostname
  zone        = each.value.location
  server_type = each.value.server_type
  image       = var.images.scaleway
  firewall_id = module.firewall_scaleway[each.value.location].firewall_id
  user_data   = module.cloudinit[each.key].user_data
  reverse_dns = each.value.reverse_dns
}

output "sensor_addresses" {
  description = "Public addresses per sensor: copy them into z0_sensor of deploy/zones/environments/<env>.yaml and regenerate (deploy/runbooks/add-sensor.md)."
  value = merge(
    { for k, s in module.sensor_hcloud : k => compact([s.ipv4, s.ipv6]) },
    { for k, s in module.sensor_scaleway : k => compact([s.ipv4]) }
  )
}
