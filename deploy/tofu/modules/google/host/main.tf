# Contract: host (farm node, twin host, fetch egress, bastion). Google Compute
# Engine implementation.
#
# No service account, so no token on the metadata server. No project SSH key, no
# OS Login, no serial console: administrators log in with SSH certificates (role
# base), the CA key arriving in the startup script. The metadata server itself
# cannot be turned off; the host ruleset lets only root read it.
#
# Debian images of Google Cloud do not run cloud-init: `user_data` is a shell
# script for the guest agent (metadata `startup-script`), run at every boot.

variable "name" {
  description = "Instance name."
  type        = string
}

variable "zone_id" {
  description = "Zone of the host in the zone model (labels it; selects nothing by itself)."
  type        = string
  validation {
    condition     = contains(["z1_farm", "z2_twin_host", "z2_fetch_egress", "z5_bastion"], var.zone_id)
    error_message = "zone_id must be z1_farm, z2_twin_host, z2_fetch_egress or z5_bastion."
  }
}

variable "location" {
  description = "Compute zone (EU only, e.g. europe-west1-b)."
  type        = string
  validation {
    condition     = can(regex("^europe-[a-z]+[0-9]+-[a-z]$", var.location)) && !can(regex("^europe-west(2|6)-", var.location))
    error_message = "EU zones only (europe-*, not London europe-west2 or Zurich europe-west6)."
  }
}

variable "server_type" {
  description = "Machine type (sizing: deploy/runbooks/gcp.md)."
  type        = string
}

variable "image" {
  description = "Boot image (Debian 13 of Google Cloud)."
  type        = string
  default     = "projects/debian-cloud/global/images/family/debian-13"
}

variable "network_id" {
  description = "Network id (module google/network)."
  type        = string
}

variable "subnet_id" {
  description = "Subnet id of the host's region."
  type        = string
}

variable "private_ip" {
  description = "Fixed private address (deploy/zones/environments/<env>.yaml)."
  type        = string
}

variable "firewall_id" {
  description = "Network tag of the zone (module google/firewall)."
  type        = string
}

variable "public_ip" {
  description = "Reserve an external IPv4 address. False where the zone has no public address."
  type        = bool
}

variable "nested_virtualization" {
  description = "Let the instance run virtual machines of its own (Firecracker twins)."
  type        = bool
  default     = false
}

variable "user_data" {
  description = "Startup script (no secret: secrets are installed by Ansible from the secret store)."
  type        = string
  default     = null
}

variable "boot_volume_gb" {
  description = "Size of the boot disk. A host with twins keeps their private disks here."
  type        = number
  default     = 20
}

variable "data_volume_gb" {
  description = "Size of the data disk (0: none). Compute Engine encrypts it at rest; no LUKS (no role sets it up)."
  type        = number
  default     = 0
}

variable "disk_type" {
  description = "Type of the boot and data disks. N4, N4D, C4, C4D, C4A, M4 and M4N take Hyperdisk only: hyperdisk-balanced."
  type        = string
  default     = "pd-balanced"
}

variable "labels" {
  description = "Extra labels."
  type        = map(string)
  default     = {}
}

variable "protect" {
  description = "Deletion protection."
  type        = bool
  default     = true
}

variable "allow_stopping_for_update" {
  description = "Let an apply stop the instance to change it (machine type, Shielded VM options). Its twins die."
  type        = bool
  default     = false
}

locals {
  region = regex("^(.*)-[a-z]$", var.location)[0]
  # Series Google documents as able to run nested virtualization: Intel
  # processors, and the one AMD series N4D. Not E2 (shared core included), not
  # Arm, no other AMD, no memory-optimized series but M4 and M4N.
  #   https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/overview
  # Not N1 either, by choice: the oldest series, spread over several processor
  # generations, and this module sets no minimum CPU platform.
  nested_capable = can(regex("^(n2|n4|n4d|c2|c3|c4|m4|m4n)-[a-z0-9-]+$", var.server_type)) && !can(regex("metal", var.server_type))
  # Series whose disks can only be Hyperdisk: "doesn't support Persistent Disk"
  # for N4, N4D, C4, C4D and C4A in
  #   https://docs.cloud.google.com/compute/docs/general-purpose-machines
  # and for M4 in the page below, which lists only Hyperdisk for M4N.
  #   https://docs.cloud.google.com/compute/docs/memory-optimized-machines
  hyperdisk_only = can(regex("^(n4|n4d|c4|c4a|c4d|m4|m4n)-", var.server_type))
  data_device    = "rsh-data"
}

resource "google_compute_address" "this" {
  count  = var.public_ip ? 1 : 0
  name   = "${var.name}-address"
  region = local.region
}

resource "google_compute_disk" "data" {
  count = var.data_volume_gb > 0 ? 1 : 0
  name  = "${var.name}-data"
  zone  = var.location
  size  = var.data_volume_gb
  type  = var.disk_type
  labels = merge(var.labels, {
    zone = var.zone_id
    # How it is encrypted at rest: by Compute Engine. There is no LUKS on it.
    encryption = "google-managed"
  })
}

resource "google_compute_instance" "this" {
  name                      = var.name
  machine_type              = var.server_type
  zone                      = var.location
  tags                      = [var.firewall_id]
  labels                    = merge(var.labels, { zone = var.zone_id })
  deletion_protection       = var.protect
  can_ip_forward            = false
  allow_stopping_for_update = var.allow_stopping_for_update

  boot_disk {
    auto_delete = true
    initialize_params {
      image = var.image
      size  = var.boot_volume_gb
      type  = var.disk_type
    }
  }

  dynamic "attached_disk" {
    for_each = google_compute_disk.data
    content {
      source      = attached_disk.value.self_link
      device_name = local.data_device
    }
  }

  network_interface {
    network    = var.network_id
    subnetwork = var.subnet_id
    network_ip = var.private_ip

    dynamic "access_config" {
      for_each = google_compute_address.this
      content {
        nat_ip = access_config.value.address
      }
    }
  }

  metadata = merge({
    block-project-ssh-keys     = "TRUE"
    enable-oslogin             = "FALSE"
    serial-port-enable         = "FALSE"
    serial-port-logging-enable = "FALSE"
    disable-legacy-endpoints   = "TRUE"
    }, var.user_data == null ? {} : {
    startup-script = var.user_data
  })

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  dynamic "advanced_machine_features" {
    for_each = var.nested_virtualization ? [true] : []
    content {
      enable_nested_virtualization = true
    }
  }

  # No service_account block: the instance has no service account.

  lifecycle {
    precondition {
      condition     = !var.nested_virtualization || local.nested_capable
      error_message = "Machine type ${var.server_type} cannot run nested virtualization: use an Intel series (n2, n4, c2, c3, c4, m4) or n4d. E2 (shared core included), Arm (t2a, c4a, n4a) and other AMD series (n2d, c2d, c3d, c4d, t2d) cannot (cloud.google.com/compute/docs/instances/nested-virtualization/overview)."
    }
    precondition {
      condition     = !local.hyperdisk_only || startswith(var.disk_type, "hyperdisk-")
      error_message = "Machine type ${var.server_type} takes Hyperdisk only: set disk_type = \"hyperdisk-balanced\", not ${var.disk_type}."
    }
  }
}

output "id" {
  description = "Instance id."
  value       = google_compute_instance.this.id
}

output "ipv4" {
  description = "External IPv4, or an empty string."
  value       = var.public_ip ? google_compute_address.this[0].address : ""
}

output "private_ip" {
  description = "Private address."
  value       = var.private_ip
}

output "data_volume_device" {
  description = "Device path of the data disk, for role farm (farm_storage_device)."
  value       = var.data_volume_gb > 0 ? "/dev/disk/by-id/google-${local.data_device}" : ""
}
