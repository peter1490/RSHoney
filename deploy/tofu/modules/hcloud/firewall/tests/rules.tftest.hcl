mock_provider "hcloud" {
  mock_resource "hcloud_firewall" {
    defaults = { id = "1001" }
  }
  mock_resource "hcloud_network" {
    defaults = { id = "2001" }
  }
  mock_resource "hcloud_server" {
    defaults = { id = "3001", ipv4_address = "198.51.100.10", ipv6_address = "2001:db8:100::10" }
  }
  mock_resource "hcloud_volume" {
    defaults = { id = "4001" }
  }
}
variables {
  name = "fw-test"
  inbound = [
    { flow = "decoy-in-external", protocol = "any", ports = [], cidrs = ["0.0.0.0/0", "::/0"] },
  ]
  outbound = [
    { flow = "sensor-tunnel", protocol = "udp", ports = [51820], cidrs = ["203.0.113.10/31"] },
    { flow = "ops-packages", protocol = "tcp", ports = [80, 443], cidrs = ["203.0.113.200/29"] },
  ]
}

run "expands_any_and_port_lists" {
  command = plan
  assert {
    condition     = output.rule_count.inbound == 3 && output.rule_count.outbound == 3
    error_message = "any expands to tcp, udp and icmp; a port list to one rule per port."
  }
}

run "refuses_empty_outbound" {
  command = plan
  variables {
    outbound = []
  }
  expect_failures = [hcloud_firewall.this]
}
