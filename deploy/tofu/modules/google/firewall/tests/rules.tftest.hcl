mock_provider "google" {}

variables {
  name       = "fw-z1-farm"
  network_id = "projects/placeholder/global/networks/core"
  inbound = [
    { flow = "sensor-tunnel", protocol = "udp", ports = [51820], cidrs = ["198.51.100.0/26"] },
    { flow = "decoy-in-external", protocol = "any", ports = [], cidrs = ["0.0.0.0/0"] },
  ]
  outbound = [
    { flow = "farm-config-pull", protocol = "tcp", ports = [8443], cidrs = ["203.0.113.100/32"] },
  ]
}

run "one_allow_rule_per_entry_on_the_zone_tag" {
  command = plan

  assert {
    condition     = output.rule_count == { inbound = 2, outbound = 1 } && output.firewall_id == "fw-z1-farm"
    error_message = "One rule per entry; the tag is the output."
  }

  assert {
    condition = alltrue([for r in concat(values(google_compute_firewall.in), values(google_compute_firewall.out)) :
      toset(r.target_tags) == toset(["fw-z1-farm"]) && length(r.deny) == 0 && r.priority == 1000
    ])
    error_message = "Every rule applies to the zone's tag, never to the whole network."
  }

  assert {
    condition = alltrue([for r in values(google_compute_firewall.in) : r.direction == "INGRESS"
    ]) && alltrue([for r in values(google_compute_firewall.out) : r.direction == "EGRESS"])
    error_message = "Directions follow the lists."
  }

  assert {
    condition     = one([for r in values(google_compute_firewall.in) : one(r.allow) if r.description == "flow:decoy-in-external"]).protocol == "all"
    error_message = "Protocol any becomes all."
  }

  assert {
    condition     = toset(one([for r in values(google_compute_firewall.out) : one(r.allow)]).ports) == toset(["8443"])
    error_message = "Ports are the flow's."
  }
}

run "empty_lists_admit_nothing" {
  command = plan
  variables {
    inbound  = []
    outbound = []
  }
  assert {
    condition     = length(google_compute_firewall.in) == 0 && length(google_compute_firewall.out) == 0
    error_message = "No rule at all: the network's deny rules stand."
  }
}

run "ipv6_ranges_are_refused" {
  command = plan
  variables {
    inbound = [{ flow = "decoy-in-external", protocol = "any", ports = [], cidrs = ["0.0.0.0/0", "::/0"] }]
  }
  expect_failures = [google_compute_firewall.in]
}
