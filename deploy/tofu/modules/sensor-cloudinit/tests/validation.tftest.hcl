variables {
  sensor_config = { decoys = ["198.51.100.1/32"], farm_nodes = [] }
}

run "t1_document_carries_the_key" {
  command = plan
  variables {
    hostname   = "vm-a1"
    tunnel_key = "PLACEHOLDER-KEY-NOT-A-SECRET"
  }
  assert {
    condition     = !output.key_on_host && strcontains(output.user_data, "/etc/rsh/edge/tunnel.key")
    error_message = "A T1 document writes the delivered key."
  }
}

run "refuses_identifying_names" {
  command = plan
  variables {
    hostname = "honey-sensor-1"
  }
  expect_failures = [var.hostname]
}

run "a_pulling_sensor_gets_its_token_and_writable_state" {
  command = plan
  variables {
    hostname = "vm-a1"
    sensor_config = {
      decoys     = ["198.51.100.1/32"]
      farm_nodes = []
      control    = { url = "https://nodes.example.net:8443/api/v1/nodes/desired-state", trusted_keys = {} }
    }
    control = { node_token = "PLACEHOLDER-TOKEN-NOT-A-SECRET", ca = "PLACEHOLDER-CA" }
  }
  assert {
    condition = alltrue([for p in ["/etc/rsh/edge/node-token", "/etc/rsh/edge/control-ca.pem", "/var/lib/rsh-edge/desired-state.json"] :
    strcontains(output.user_data, p)])
    error_message = "The document writes the token and CA and names a state file the sensor can write."
  }
}
