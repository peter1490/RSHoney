# Contract: dns_records. Hetzner Cloud DNS implementation.

variable "zone_name" {
  description = "DNS zone (reserved names in examples: *.example)."
  type        = string
}

variable "create_zone" {
  description = "Create the zone (false: it exists in this account)."
  type        = bool
  default     = true
}

variable "records" {
  description = "Records: name (relative, @ for apex), type, ttl, values."
  type        = list(object({ name = string, type = string, ttl = number, values = list(string) }))
  default     = []
}

resource "hcloud_zone" "this" {
  count = var.create_zone ? 1 : 0
  name  = var.zone_name
  mode  = "primary"
  ttl   = 3600
}

resource "hcloud_zone_rrset" "this" {
  for_each = { for r in var.records : "${r.name}/${r.type}" => r }
  zone     = var.create_zone ? hcloud_zone.this[0].name : var.zone_name
  name     = each.value.name
  type     = each.value.type
  ttl      = each.value.ttl
  records  = [for v in each.value.values : { value = v }]
}

output "records" {
  description = "Record keys created."
  value       = keys(hcloud_zone_rrset.this)
}
