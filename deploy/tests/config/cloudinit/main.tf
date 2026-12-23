# Used by ../run.sh only: renders tofu/modules/sensor-cloudinit for the two
# sensor types (no provider, no network), so that rsh-edge can parse the
# sensor.yaml each document writes. Every value is a placeholder.

locals {
  sensor_config = {
    sensor_id  = "config-check"
    decoys     = ["198.51.100.140/32"]
    farm_nodes = [{ name = "farm-1", public_key = var.farm_public_key, endpoint = "203.0.113.10:51820" }]
  }
}

variable "farm_public_key" {
  type = string
}

variable "control_public_key" {
  type = string
}

module "external" {
  source        = "../../../tofu/modules/sensor-cloudinit"
  hostname      = "vm-a1"
  sensor_config = merge(local.sensor_config, { control = { url = "https://nodes.example.net:8443/api/v1/nodes/desired-state", trusted_keys = { "config-check" = var.control_public_key } } })
  tunnel_key    = "PLACEHOLDER-KEY-NOT-A-SECRET"
  control       = { node_token = "rshn_config_check", ca = "PLACEHOLDER-CA" }
}

module "internal" {
  source        = "../../../tofu/modules/sensor-cloudinit"
  hostname      = "vm-a2"
  sensor_config = local.sensor_config
  network       = { interface = "ens3", addresses = ["192.0.2.10/24"], gateway = "192.0.2.1" }
}

output "documents" {
  value = {
    "external, delivered key, with the control plane" = nonsensitive(module.external.user_data)
    "internal, generated key, tunnel only"            = nonsensitive(module.internal.user_data)
  }
}
