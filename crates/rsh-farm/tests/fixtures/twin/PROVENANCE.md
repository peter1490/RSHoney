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

## Shell sessions (`sessions/*.json`), for the line reader

Recorded on 2026-12-29 by `capture-shell-sessions.py`: the `ssh` client of the recording
machine (OpenSSH_10.6p1) driven on an 80x24 pseudo-terminal with `TERM=xterm-256color`,
against `sshd` of the lab's image `rshlab/openssh:10.0p1-7-deb13u4`
(sha256:f1845e8bfe9bd14aa1cb584465793623ed876e1344d0ffc233b3e7b7697da761) with
`openssh-server` 1:10.0p1-7+deb13u4, `bash` 5.2.37-2+b10, `dash` 0.5.12-12 and, added to the
running container from the same snapshot, `less` 668-1 and `vim-tiny` 2:9.1.1230-2+deb13u2.
Stock Debian shell start-up files; the account and its password are made up.

```sh
docker run -d --name rsh-farm-capture -h twin-host -p 127.0.0.1::22 --entrypoint sh \
  rshlab/openssh:10.0p1-7-deb13u4 -c 'ssh-keygen -A && useradd -m -s /bin/bash admin &&
  echo admin:correct-horse | chpasswd && mkdir -p /run/sshd &&
  exec /usr/sbin/sshd -D -e -o PerSourcePenalties=no'
docker exec rsh-farm-capture sh -c \
  'apt-get update && apt-get install -y --no-install-recommends less vim-tiny'
python3 capture-shell-sessions.py <published port> sessions
docker rm -f rsh-farm-capture
```

Each file holds what was typed (`i`) and what the client wrote to its terminal (`o`), in the
order the client saw them. `su root` takes some seconds to fail: the line
typed behind its password was typed ahead of the shell.
