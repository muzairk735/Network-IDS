"""Tiny helper "victim" services for the live demo, all on 127.0.0.1 only.

  WebServer   127.0.0.1:8080  a pretend website: GET pages answer "200 OK",
                              POST /login always answers "401 Unauthorized"
                              (every password is wrong), so brute force can be shown.
  DnsSink     127.0.0.1:53    receives DNS queries and throws them away. It
                              exists only so our fake DNS tunnel has a harmless
                              place to go (nothing is forwarded anywhere).
  BusyServer  127.0.0.1:9000  a server whose waiting queue is FULL: it never
                              accepts its one waiting connection. Linux then
                              silently drops every new SYN (we checked this
                              while building the demo). That makes the SYN
                              flood visible on loopback: the handshakes really
                              stay half-open, exactly like an overwhelmed server.

Every server runs in a background thread and is stopped by stop() at the end
of the demo (and by ./stop_demo.sh, which stops the whole demo process).
"""
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self._reply(200, b"<html><body>LayerGuard demo page</body></html>\n")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)                     # read and ignore the form data
        if self.path.split("?")[0] == "/login":
            self._reply(401, b"Login failed\n")
        else:
            self._reply(200, b"ok\n")

    def _reply(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):                   # keep the demo terminal quiet
        pass


class WebServer:
    def __init__(self, port: int = 8080):
        self.port = port
        self.httpd = ThreadingHTTPServer((HOST, port), _Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class DnsSink:
    def __init__(self, port: int = 53):
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((HOST, port))                # port 53 needs root
        self.sock.settimeout(0.5)
        self.received = 0
        self.running = True
        self.thread = threading.Thread(target=self._swallow, daemon=True)
        self.thread.start()

    def _swallow(self):
        while self.running:
            try:
                self.sock.recvfrom(4096)
                self.received += 1
            except OSError:                         # timeout (or closed): check running
                pass

    def stop(self):
        self.running = False
        self.thread.join(timeout=2)
        self.sock.close()


class BusyServer:
    def __init__(self, port: int = 9000):
        self.port = port
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((HOST, port))
        self.listener.listen(0)                     # the smallest possible waiting queue
        # Fill the queue with one real connection that is never accepted.
        self.filler = socket.create_connection((HOST, port), timeout=2)

    def stop(self):
        self.filler.close()
        self.listener.close()
