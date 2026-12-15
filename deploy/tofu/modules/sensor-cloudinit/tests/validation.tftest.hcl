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
