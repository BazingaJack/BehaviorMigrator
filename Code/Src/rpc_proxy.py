"""Loopback RPC relay so upstream credentials stay out of child process arguments."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import time
import urllib.error
import urllib.request


def start(upstream):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
            request = urllib.request.Request(upstream, data=body, headers={'Content-Type': 'application/json'})
            for attempt in range(4):
                try:
                    with urllib.request.urlopen(request, timeout=120) as response:
                        data, status = response.read(), response.status
                    break
                except urllib.error.HTTPError as error:
                    if error.code not in (429, 502, 503, 504) or attempt == 3:
                        return self._gateway_error()
                except (urllib.error.URLError, TimeoutError, OSError):
                    if attempt == 3:
                        return self._gateway_error()
                time.sleep(0.5 * (2 ** attempt))
            try:
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def _gateway_error(self):
            try:
                self.send_error(502, 'upstream RPC failed after retries')
            except (BrokenPipeError, ConnectionResetError):
                pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f'http://127.0.0.1:{server.server_port}'
