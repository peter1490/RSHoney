# Root T3: an internal sensor inside a corporate network. It creates no cloud
# resource and needs no provider: it renders the first-boot document of the
# sensor image (NoCloud seed: user-data + network-config) for the corporate
# hypervisor team, and the corporate firewall request generated from the zone
# model (corp-firewall-request.<env>.json). The tunnel key is generated on the
# VM at first boot; its public key is read from the console and enrolled out
# of band (deploy/runbooks/add-sensor.md). The tunnel is its only flow.
terraform {
  required_version = "~> 1.13.0"
}

variable "environment" {
  description = "Environment whose corporate firewall request applies."
  type        = string
  default     = "prod"
}

variable "hostname" {
  description = "Neutral host name inside the corporate network."
  type        = string
  default     = "vm-int-01"
}

variable "network" {
  description = "Static addressing given by the corporate network team (no DHCP, no DNS, no NTP from it)."
  type        = object({ interface = string, addresses = list(string), gateway = string })
  default     = { interface = "eth0", addresses = ["192.0.2.80/24"], gateway = "192.0.2.1" }
}

variable "sensor_config" {
  description = "rsh-edge SensorConfig (non-secret): decoys and farm nodes."
  type        = any
  default = {
    sensor_id = "int-01"
    decoys    = ["192.0.2.130/32", "192.0.2.131/32"]
    farm_nodes = [
      { name = "farm-1", endpoint = "203.0.113.10:51820", public_key = "PLACEHOLDER-FARM-PUBLIC-KEY" },
    ]
    capture    = { interface = "eth0", kernel_drop = true, require_forwarding_disabled = true }
    privileges = { uid = null, gid = null }
  }
}

module "cloudinit" {
  source        = "../../modules/sensor-cloudinit"
  hostname      = var.hostname
  sensor_config = var.sensor_config
  network       = var.network
}

locals {
  firewall_request = jsondecode(file("${path.module}/corp-firewall-request.${var.environment}.json"))
}

output "user_data" {
  description = "NoCloud user-data for the sensor image (contains no secret: the key is generated on the VM)."
  value       = nonsensitive(module.cloudinit.user_data)
}

output "corp_firewall_request" {
  description = "Rules the corporate network team must implement (generated from the zone model)."
  value       = local.firewall_request
}
