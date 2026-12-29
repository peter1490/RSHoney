# Captured material of the twin hand-over

## The client the farm presents to a twin (`src/services/ssh/twin/openssh-client.json`)

What the `ssh` client of Debian's `openssh-client` 1:10.0p1-7+deb13u4 sends first, taken on
2026-12-29 from the lab's image `rshlab/openssh:10.0p1-7-deb13u4`
(`lab/refs/openssh-10.0p1`) with its stock `/etc/ssh/ssh_config`: its identification line and
the name lists of its KEXINIT. `capture-client-kexinit.py` is the listener that read them;
it prints a port, and the client is pointed at it:

```sh
python3 -I capture-client-kexinit.py &
docker run --rm --entrypoint ssh rshlab/openssh:10.0p1-7-deb13u4 \
  -o StrictHostKeyChecking=no -p <port> probe@host.docker.internal true
```

The names russh cannot speak (the `umac` MACs) are not offered; nothing else is left out.
