#!/bin/sh
# Runs `xfreerdp3 "$@"` on a virtual X server and clicks in its window until the client ends.
# Each click is a button press and a button release: two input PDUs.
#
# The container has a network namespace of its own, so its X server is reachable from nowhere
# else. With a directory mounted on /door, port 3389 on loopback leads to the socket /door/s,
# where the engine under test listens.
set -u
export DISPLAY=":99"
if [ -S /door/s ]; then
    socat TCP-LISTEN:3389,bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:/door/s &
    for _ in $(seq 1 50); do
        grep -q ':0D3D 00000000:0000 0A' /proc/net/tcp && break
        sleep 0.1
    done
fi
Xvfb "$DISPLAY" -displayfd 3 -screen 0 1280x1024x24 -nolisten tcp 3>/tmp/ready >/tmp/xvfb.log 2>&1 &
server=$!
for _ in $(seq 1 200); do
    [ -s /tmp/ready ] && break
    kill -0 "$server" 2>/dev/null || break
    sleep 0.1
done
if [ ! -s /tmp/ready ]; then
    echo "X server $DISPLAY did not start"
    cat /tmp/xvfb.log
    exit 1
fi
xfreerdp3 "$@" /log-level:WARN >/tmp/client.log 2>&1 &
client=$!
window=""
for _ in $(seq 1 100); do
    window=$(xdotool search --onlyvisible --name 'FreeRDP' 2>/dev/null | head -n 1)
    [ -n "$window" ] && break
    kill -0 "$client" 2>/dev/null || break
    sleep 0.1
done
echo "window: ${window:-none}"
if [ -n "$window" ]; then
    xdotool mousemove 200 200
    # In batches, to stop as soon as the server has closed the connection.
    for _ in $(seq 1 30); do
        kill -0 "$client" 2>/dev/null || break
        xdotool click --repeat 100 --delay 1 1 >/dev/null 2>&1
    done
fi
( sleep 30; kill "$client" 2>/dev/null ) &
wait "$client"
echo "client exit status: $?"
tail -c 20000 /tmp/client.log
