#!/usr/bin/env python3
"""Fixed-destination Unix socket relays for the agent network namespace."""
import os
import select
import socket
import socketserver
import subprocess
import sys
import threading
from urllib.parse import urlsplit, urlunsplit


def endpoint(url):
    parsed = urlsplit(url)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError('invalid upstream URL')
    return parsed, (parsed.hostname, parsed.port or (443 if parsed.scheme == 'https' else 80))


def local_url(url, port):
    parsed, _ = endpoint(url)
    host = f'[{parsed.hostname}]' if ':' in parsed.hostname else parsed.hostname
    return urlunsplit((parsed.scheme, f'{host}:{port}', parsed.path, '', ''))


def relay(a, b):
    try:
        while True:
            readable, _, _ = select.select([a, b], [], [], 60)
            if not readable:
                continue
            for src in readable:
                data = src.recv(65536)
                if not data:
                    return
                (b if src is a else a).sendall(data)
    except OSError:
        pass
    finally:
        a.close()
        b.close()


class UnixRelay(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, path, destination):
        self.destination = destination
        super().__init__(str(path), RelayHandler)
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.shutdown()
        self.server_close()
        self.thread.join()


class RelayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            upstream = socket.create_connection(self.server.destination, timeout=30)
            upstream.settimeout(None)
            relay(self.request, upstream)
        except OSError:
            pass


def sandbox(relays, command):
    listeners = []
    for port, path in relays:
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('127.0.0.1', port))
        listener.listen()
        listeners.append((listener, path))
    def serve(listener, path):
        while True:
            client, _ = listener.accept()
            try:
                upstream = socket.socket(socket.AF_UNIX)
                upstream.connect(path)
                threading.Thread(target=relay, args=(client, upstream), daemon=True).start()
            except OSError:
                client.close()
    for listener, path in listeners:
        threading.Thread(target=serve, args=(listener, path), daemon=True).start()
    return subprocess.call(command)


if __name__ == '__main__':
    split = sys.argv.index('--')
    specs = [item.split('=', 1) for item in sys.argv[1:split]]
    sys.exit(sandbox([(int(port), path) for port, path in specs], sys.argv[split + 1:]))
