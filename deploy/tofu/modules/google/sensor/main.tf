# Contract: sensor (T1). Google Compute Engine implementation. A sensor has an
# external address, no service account, no SSH key, nothing that listens but the
# decoys; its firewall admits decoy-plane traffic and its tunnel only.
#
# Everything an instance can read about itself from its metadata server (name,
# tags, network, project id, attributes) must be neutral. The image must carry
# cloud-init: it reads the first-boot document from the `user-data` attribute.

variable "name" {
  description = "Neutral instance name (nothing naming the platform or its operator)."
  type        = string
  validation {
    condition     = !can(regex("rsh|honey|decoy|sensor", var.name))
    error_message = "Use a neutral name."
  }
}

variable "location" {
  description = "Compute zone (EU only)."
  type        = string
  validation {
    condition     = can(regex("^europe-[a-z]+[0-9]+-[a-z]$", var.location)) && !can(regex("^europe-west(2|6)-", var.location))
    error_message = "EU zones only (europe-*, not London europe-west2 or Zurich europe-west6)."
  }
}

variable "server_type" {
  description = "Machine type (sizing assumption, see deploy/README.md)."
  type        = string
}

variable "image" {
  description = "Baked sensor image (playbooks/sensor-image.yml), as a self link or projects/<p>/global/images/<name>."
  type        = string
}

variable "network_id" {
  description = "Network id (module google/network)."
  type        = string
}

variable "subnet_id" {
  description = "Subnet id of the sensor's region."
  type        = string
}

variable "firewall_id" {
  description = "Network tag (zone z0_sensor, module google/firewall): neutral."
  type        = string
  validation {
    condition     = !can(regex("rsh|honey|decoy|sensor", var.firewall_id))
    error_message = "Use a neutral tag: the instance can read it."
  }
}

variable "user_data" {
  description = "First-boot document (module sensor-cloudinit)."
  type        = string
  sensitive   = true
}

variable "reverse_dns" {
  description = "PTR of the external IPv4 (persona-consistent, neutral) or null for the provider default."
  type        = string
  default     = null
}

variable "labels" {
  description = "Labels."
  type        = map(string)
  default     = {}
}

locals {
  region = regex("^(.*)-[a-z]$", var.location)[0]
}

resource "google_compute_address" "this" {
  name   = "${var.name}-address"
  region = local.region
}

resource "google_compute_instance" "this" {
  name           = var.name
  machine_type   = var.server_type
  zone           = var.location
  tags           = [var.firewall_id]
  labels         = var.labels
  can_ip_forward = false

  boot_disk {
    auto_delete = true
    initialize_params {
      image = var.image
    }
  }

  network_interface {
    network    = var.network_id
    subnetwork = var.subnet_id

    access_config {
      nat_ip                 = google_compute_address.this.address
      public_ptr_domain_name = var.reverse_dns
    }
  }

  metadata = {
    block-project-ssh-keys     = "TRUE"
    enable-oslogin             = "FALSE"
    serial-port-enable         = "FALSE"
    serial-port-logging-enable = "FALSE"
    disable-legacy-endpoints   = "TRUE"
    user-data                  = var.user_data
  }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  # No service_account block: the instance has no service account.
}

output "id" {
  description = "Instance id."
  value       = google_compute_instance.this.id
}

output "ipv4" {
  description = "External IPv4."
  value       = google_compute_address.this.address
}
