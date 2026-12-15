# Evidence and backup buckets with object lock (retention locks of
# deploy/runbooks/backup-restore.md), versioning and server-side encryption.
# Not part of the provider-neutral contract: Hetzner's object storage is not
# managed by its provider plugin (S3 API only), so evidence lives here.

variable "region" {
  description = "Region (EU)."
  type        = string
  validation {
    condition     = contains(["fr-par", "nl-ams", "pl-waw"], var.region)
    error_message = "EU regions only."
  }
}

variable "buckets" {
  description = "Buckets: name, retention mode (GOVERNANCE or COMPLIANCE) and days."
  type        = list(object({ name = string, mode = string, days = number }))
  validation {
    condition     = alltrue([for b in var.buckets : contains(["GOVERNANCE", "COMPLIANCE"], b.mode) && b.days > 0])
    error_message = "Every bucket needs a retention lock (GOVERNANCE or COMPLIANCE, days > 0)."
  }
}

variable "tags" {
  description = "Tags."
  type        = map(string)
  default     = {}
}

resource "scaleway_object_bucket" "this" {
  for_each            = { for b in var.buckets : b.name => b }
  name                = each.key
  region              = var.region
  object_lock_enabled = true
  force_destroy       = false
  tags                = var.tags
  versioning {
    enabled = true
  }
}

resource "scaleway_object_bucket_lock_configuration" "this" {
  for_each = { for b in var.buckets : b.name => b }
  bucket   = scaleway_object_bucket.this[each.key].name
  region   = var.region
  rule {
    default_retention {
      mode = each.value.mode
      days = each.value.days
    }
  }
}

resource "scaleway_object_bucket_server_side_encryption_configuration" "this" {
  for_each = { for b in var.buckets : b.name => b }
  bucket   = scaleway_object_bucket.this[each.key].name
  region   = var.region
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

output "buckets" {
  description = "Bucket names."
  value       = keys(scaleway_object_bucket.this)
}
