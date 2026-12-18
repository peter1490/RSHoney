# Provider-neutral first-boot document of a sensor image (playbooks/sensor-image.yml).
# T1: the tunnel key comes from the secret store through a sensitive variable
#     (state is encrypted; see deploy/tofu/README.md "Secrets and state").
# T3: no key here; the image generates it on first boot and prints the public
#     key on the console. The document also carries static addressing.

terraform {
  required_version = ">= 1.10.0"
}

variable "hostname" {
  description = "Neutral host name (nothing that names the platform or its operator)."
  type        = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,62}$", var.hostname)) && !can(regex("rsh|honey|decoy|sensor", var.hostname))
    error_message = "Use a neutral host name: no rsh, honey, decoy or sensor in it."
  }
}

variable "sensor_config" {
  description = "rsh-edge SensorConfig (crates/rsh-edge/src/config.rs) as an object; written to /etc/rsh/edge/sensor.yaml."
  type        = any
}

variable "tunnel_key" {
  description = "T1 only: tunnel private key read from the secret store by the operator's wrapper. Null for T3 (generated on the host)."
  type        = string
  default     = null
  sensitive   = true
}

variable "log_tls" {
  description = "T1 only: TLS material for the log relay (ca, cert, key) from the secret store; null disables log shipping (T3)."
  type        = object({ ca = string, cert = string, key = string })
  default     = null
  sensitive   = true
}

variable "network" {
  description = "Static addressing (T3): interface, addresses, gateway. Null keeps the provider's DHCP (T1)."
  type        = object({ interface = string, addresses = list(string), gateway = string })
  default     = null
}

locals {
  key_file = var.tunnel_key == null ? "/var/lib/rsh-edge/tunnel.key" : "/etc/rsh/edge/tunnel.key"
  config   = merge(var.sensor_config, { private_key_file = local.key_file })
  files = concat(
    [{ path = "/etc/rsh/edge/sensor.yaml", owner = "root:rsh-edge", permissions = "0640", content = yamlencode(local.config) }],
    var.tunnel_key == null ? [] : [{ path = local.key_file, owner = "rsh-edge:rsh-edge", permissions = "0600", content = var.tunnel_key }],
    var.log_tls == null ? [] : [
      { path = "/etc/rsh/pki/log-ca.pem", owner = "root:root", permissions = "0644", content = var.log_tls.ca },
      { path = "/etc/rsh/pki/log-client.pem", owner = "root:root", permissions = "0644", content = var.log_tls.cert },
      { path = "/etc/rsh/pki/log-client.key", owner = "root:root", permissions = "0600", content = var.log_tls.key },
    ],
    var.network == null ? [] : [{
      path        = "/etc/systemd/network/10-rsh-sensor.network"
      owner       = "root:root"
      permissions = "0644"
      content = join("\n", concat(
        ["[Match]", "Name=${var.network.interface}", "", "[Network]", "DHCP=no", "IPv6AcceptRA=no", "LinkLocalAddressing=no"],
        [for a in var.network.addresses : "Address=${a}"],
        ["Gateway=${var.network.gateway}", ""]
      ))
    }]
  )
  document = {
    hostname          = var.hostname
    preserve_hostname = false
    manage_etc_hosts  = true
    ssh_pwauth        = false
    disable_root      = true
    users             = []
    write_files       = local.files
    runcmd = concat(
      var.network == null ? [] : [["systemctl", "restart", "systemd-networkd"]],
      [["systemctl", "start", "rsh-edge-keygen.service"], ["systemctl", "start", "rsh-edge.service"]]
    )
  }
}

output "user_data" {
  description = "cloud-init user data (#cloud-config)."
  value       = "#cloud-config\n${yamlencode(local.document)}"
  sensitive   = true
}

output "key_on_host" {
  description = "True when the key is generated on the host (T3): enrol the public key printed on the console."
  value       = nonsensitive(var.tunnel_key == null)
}
