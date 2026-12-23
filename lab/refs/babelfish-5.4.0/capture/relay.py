"""A recording TCP relay: real clients connect to it, it forwards every byte to the reference and
keeps both directions, so the traffic of an unmodified client can be compared later.

Each accepted connection becomes one conversation in the same JSON form probe.py writes: events
`send` (client to server) and `recv` (server to client) with the bytes of one read, in the order
they were read, then `eof` of the side that closed first."""

import socket
import threading
import time


class Relay:
    def __init__(self, upstream_host, upstream_port=1433, listen=("127.0.0.1", 1433)):
        self.upstream = (upstream_host, upstream_port)
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(listen)
        self.server.listen(16)
        self.server.settimeout(0.2)
        self.label = ""
        self.done = []
        self.threads = []
        self.stopping = False
        self.accepter = threading.Thread(target=self._accept, daemon=True)
        self.accepter.start()

    def _accept(self):
        while not self.stopping:
            try:
                client, _ = self.server.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            conversation = {"name": f"{self.label}#{len(self.done)}", "server": self.upstream[0],
                            "note": self.label, "events": []}
            self.done.append(conversation)
            thread = threading.Thread(target=self._pump, args=(client, conversation), daemon=True)
            thread.start()
            self.threads.append(thread)

    def _pump(self, client, conversation):
        started = time.monotonic()
        lock = threading.Lock()

        def event(kind, **more):
            with lock:
                entry = {"e": kind, "t": int((time.monotonic() - started) * 1000)}
                entry.update(more)
                conversation["events"].append(entry)

        try:
            server = socket.create_connection(self.upstream, timeout=10)
        except OSError as err:
            event("connect_failed", error=type(err).__name__)
            client.close()
            return
        server.settimeout(None)
        event("connect")

        def copy(source, sink, kind, side):
            while True:
                try:
                    data = source.recv(65536)
                except ConnectionResetError:
                    event("reset", side=side)
                    break
                except OSError:
                    break
                if not data:
                    event("eof", side=side)
                    break
                event(kind, hex=data.hex())
                try:
                    sink.sendall(data)
                except OSError:
                    break
            try:
                sink.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        back = threading.Thread(target=copy, args=(server, client, "recv", "server"), daemon=True)
        back.start()
        copy(client, server, "send", "client")
        back.join(timeout=10)
        client.close()
        server.close()

    def settle(self, seconds=5.0):
        """Waits for the connections opened so far to end."""
        deadline = time.monotonic() + seconds
        for thread in self.threads:
            thread.join(timeout=max(0.0, deadline - time.monotonic()))

    def stop(self):
        self.stopping = True
        self.accepter.join(timeout=2)
        self.server.close()
