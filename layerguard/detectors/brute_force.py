"""Brute-force login detector (Layer 7, Application).

Background: in a brute-force attack, a program guesses passwords over and
over until one works. Each guess is a login attempt to a service.

Each service in rules.yaml is watched separately:
  kind "ssh":  SSH traffic is encrypted, so we can't see the password or
               whether it failed. But guessing tools open a NEW TCP
               connection for (almost) every guess, so each new connection
               (a SYN to port 22) counts as one attempt.
  kind "http": plain HTTP is readable. We watch for a POST request to a
               login page (e.g. "POST /login") and then look at the server's
               answer on the same connection. If the status code is a
               failure (e.g. 401 Unauthorized), it counts as a failed login.

Rule: one source makes more than `max_attempts` attempts to the same
server and service within `window_seconds`.
"""
from ..layers import BRUTE_FORCE
from ..tracker import SlidingWindow
from .base import Detector


class BruteForceDetector(Detector):
    attack = BRUTE_FORCE

    def __init__(self, settings):
        super().__init__(settings)
        self.high_attempts = settings["high_severity_attempts"]
        self.services = settings["services"]
        # one sliding window per service; key: (client IP, server IP)
        self.attempts = {s["name"]: SlidingWindow(s["window_seconds"]) for s in self.services}
        # HTTP connections whose last request was a login POST, waiting for the answer:
        # (client ip, client port, server ip, server port) -> (time, path)
        self.pending_logins = {}

    def process(self, packet):
        if not packet.is_tcp:
            return []
        alerts = []
        for service in self.services:
            if service["kind"] == "ssh":
                alerts += self._check_ssh(service, packet)
            else:
                alerts += self._check_http(service, packet)
        return alerts

    def _check_ssh(self, service, packet):
        if packet.dst_port != service["port"] or not packet.is_connection_start:
            return []
        return self._count_attempt(service, packet, client=packet.src_ip,
                                   server=packet.dst_ip, what="SSH connection attempts",
                                   client_mac=packet.src_mac)

    def _check_http(self, service, packet):
        port = service["port"]
        # Step 1: client -> server: remember login POSTs
        if packet.dst_port == port and packet.http_method == "POST":
            path = (packet.http_path or "").split("?")[0]
            if path in service["login_paths"]:
                flow = (packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port)
                self.pending_logins[flow] = (packet.timestamp, path)
            return []
        # Step 2: server -> client: is this the answer to a login POST?
        if packet.src_port == port and packet.http_status is not None:
            flow = (packet.dst_ip, packet.dst_port, packet.src_ip, packet.src_port)
            pending = self.pending_logins.pop(flow, None)
            if pending and packet.http_status in service["failure_status_codes"]:
                _, path = pending
                return self._count_attempt(
                    service, packet, client=packet.dst_ip, server=packet.src_ip,
                    what=f"failed logins (POST {path} answered {packet.http_status})",
                    client_mac=packet.dst_mac)
        return []

    def _count_attempt(self, service, packet, *, client, server, what, client_mac):
        window = self.attempts[service["name"]]
        key = (client, server)
        window.add(key, packet.timestamp)
        count = window.count(key, packet.timestamp)
        if count <= service["max_attempts"]:
            return []
        seconds = packet.timestamp - window.first_time(key, packet.timestamp)
        target = f"{server}:{service['port']}"
        return [self.make_alert(
            packet, severity="high" if count >= self.high_attempts else "medium",
            source_ip=client, source_mac=client_mac, target=target, count=count,
            rule=f"brute_force.{service['name']}: more than {service['max_attempts']} "
                 f"attempts within {service['window_seconds']}s",
            explanation=f"{client} made {count} {what} to {target} ({service['name']}) "
                        f"in {seconds:.0f} seconds.")]

    def cleanup(self, now):
        for window in self.attempts.values():
            window.cleanup(now)
        # forget login POSTs that never got an answer
        longest = max(s["window_seconds"] for s in self.services)
        for flow, (ts, _) in list(self.pending_logins.items()):
            if now - ts > longest:
                del self.pending_logins[flow]
