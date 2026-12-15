# Contract: dns_records. Scaleway Domains implementation (the zone exists in
# this account; Scaleway creates zones with the domain).

variable "zone_name" {
  description = "DNS zone (reserved names in examples: *.example)."
  type        = string
}

variable "records" {
  description = "Records: name (relative, empty for apex), type, ttl, values."
  type        = list(object({ name = string, type = string, ttl = number, values = list(string) }))
  default     = []
}

locals {
  flat = flatten([for r in var.records : [for i, v in r.values : merge(r, { value = v, key = "${r.name}/${r.type}/${i}" })]])
}

resource "scaleway_domain_record" "this" {
  for_each = { for r in local.flat : r.key => r }
  dns_zone = var.zone_name
  name     = each.value.name
  type     = each.value.type
  ttl      = each.value.ttl
  data     = each.value.value
}

output "records" {
  description = "Record keys created."
  value       = keys(scaleway_domain_record.this)
}
