"""TLS front for the demo API: terminates TLS on 127.0.0.1 and relays bytes to the plain API.

Usage: python3 -I tls_proxy.py LISTEN_HOST:PORT UPSTREAM_HOST:PORT CERT KEY

The farm pulls its desired state only over https (rsh-farm refuses http:// for
desired_state.url), while the dev API serves plain http on loopback. This relay exists
for the demo only: it binds loopback, relays to loopback, and refuses any other address.
"""

import asyncio
import ipaddress
import signal
import ssl
import sys

MAX_CONNECTIONS = 64
IDLE_SECONDS = 120
CHUNK = 64 * 1024


def loopback(hostport):
    host, _, port = hostport.rpartition(":")
    if not ipaddress.ip_address(host).is_loopback:
        raise SystemExit(f"tls_proxy: {hostport} is not a loopback address")
    return host, int(port)


async def pump(reader, writer):
    try:
        while True:
            data = await asyncio.wait_for(reader.read(CHUNK), IDLE_SECONDS)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (asyncio.TimeoutError, ConnectionError, ssl.SSLError, OSError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def main():
    if len(sys.argv) != 5:
        raise SystemExit("usage: tls_proxy.py LISTEN UPSTREAM CERT KEY")
    listen, upstream = loopback(sys.argv[1]), loopback(sys.argv[2])
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(sys.argv[3], sys.argv[4])
    ctx.set_alpn_protocols(["http/1.1"])
    slots = asyncio.Semaphore(MAX_CONNECTIONS)

    async def handle(reader, writer):
        if slots.locked():
            writer.close()
            return
        async with slots:
            try:
                up_reader, up_writer = await asyncio.open_connection(*upstream)
            except OSError:
                writer.close()
                return
            await asyncio.gather(pump(reader, up_writer), pump(up_reader, writer))

    server = await asyncio.start_server(handle, listen[0], listen[1], ssl=ctx)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    print(f"tls_proxy: https://{sys.argv[1]} -> http://{sys.argv[2]}", flush=True)
    async with server:
        await stop.wait()


if __name__ == "__main__":
    asyncio.run(main())
