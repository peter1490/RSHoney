run "render_internal_sensor" {
  command = plan

  assert {
    condition     = module.cloudinit.key_on_host
    error_message = "An internal sensor generates its key on the host."
  }

  assert {
    condition     = !strcontains(output.user_data, "/etc/rsh/edge/tunnel.key") && !strcontains(output.user_data, "/etc/rsh/pki/log-client.key")
    error_message = "No key material in the internal sensor's first-boot document."
  }

  assert {
    condition     = strcontains(output.user_data, "DHCP=no")
    error_message = "Static addressing: nothing is taken from the corporate network."
  }
}
