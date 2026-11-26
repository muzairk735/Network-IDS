"""Building blocks for synthetic traffic.

A `Traffic` object is a growing list of packets, each stamped with a time.
Helper methods add whole conversations at once (a TCP connection, a DNS
lookup, an ARP question/answer, ...). At the end, `save()` sorts the packets
by time and writes a PCAP file.

Nothing here is ever sent on a network: packets only go into files.
"""
import random

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from .hosts import Host, link_macs

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"


class Traffic:
    def __init__(self, seed: int):
        # A fixed seed makes the "random" choices identical on every run,
        # so the PCAP files are reproducible.
        self.rng = random.Random(seed)
        self.packets = []

    # ---- low level -------------------------------------------------------
    def add(self, packet, t: float):
        packet.time = t
        self.packets.append(packet)

    def ip_packet(self, src: Host, dst: Host, layer4, t: float):
        """Wrap a TCP/UDP/ICMP layer in Ethernet + IP and add it."""
        src_mac, dst_mac = link_macs(src, dst)
        self.add(Ether(src=src_mac, dst=dst_mac) / IP(src=src.ip, dst=dst.ip) / layer4, t)

    def ephemeral_port(self) -> int:
        """A random client-side port, like an operating system would pick."""
        return self.rng.randint(32768, 60999)

    # ---- ARP -------------------------------------------------------------
    def arp_request_reply(self, asker: Host, owner: Host, t: float):
        """`asker` broadcasts "who has owner.ip?" and `owner` answers truthfully."""
        self.add(Ether(src=asker.mac, dst=BROADCAST_MAC) /
                 ARP(op=1, hwsrc=asker.mac, psrc=asker.ip, pdst=owner.ip), t)
        self.add(Ether(src=owner.mac, dst=asker.mac) /
                 ARP(op=2, hwsrc=owner.mac, psrc=owner.ip, hwdst=asker.mac, pdst=asker.ip),
                 t + 0.0005)

    def arp_reply(self, sender_mac: str, claimed_ip: str, to: Host, t: float):
        """An ARP reply saying "claimed_ip is at sender_mac" (true or forged)."""
        self.add(Ether(src=sender_mac, dst=to.mac) /
                 ARP(op=2, hwsrc=sender_mac, psrc=claimed_ip, hwdst=to.mac, pdst=to.ip), t)

    def gratuitous_arp(self, host: Host, t: float):
        """A device announcing its own IP/MAC to everyone (normal behaviour)."""
        self.add(Ether(src=host.mac, dst=BROADCAST_MAC) /
                 ARP(op=1, hwsrc=host.mac, psrc=host.ip, pdst=host.ip), t)

    def arp_probe(self, host: Host, t: float):
        """A new device checking if an IP is free. Sender IP is 0.0.0.0 (RFC 5227)."""
        self.add(Ether(src=host.mac, dst=BROADCAST_MAC) /
                 ARP(op=1, hwsrc=host.mac, psrc="0.0.0.0", pdst=host.ip), t)

    # ---- UDP -------------------------------------------------------------
    def dns_lookup(self, client: Host, dns_server: Host, name: str, answer_ip: str, t: float):
        sport = self.ephemeral_port()
        qid = self.rng.randint(0, 65535)
        self.ip_packet(client, dns_server,
                       UDP(sport=sport, dport=53) / DNS(id=qid, rd=1, qd=DNSQR(qname=name)), t)
        self.ip_packet(dns_server, client,
                       UDP(sport=53, dport=sport) /
                       DNS(id=qid, qr=1, rd=1, ra=1, qd=DNSQR(qname=name),
                           an=DNSRR(rrname=name, ttl=300, rdata=answer_ip)),
                       t + self.rng.uniform(0.005, 0.03))
        return t + 0.03

    def ntp_query(self, client: Host, server: Host, t: float):
        sport = self.ephemeral_port()
        self.ip_packet(client, server, UDP(sport=sport, dport=123) / Raw(b"\x1b" + b"\x00" * 47), t)
        self.ip_packet(server, client, UDP(sport=123, dport=sport) / Raw(b"\x1c" + b"\x00" * 47),
                       t + 0.02)

    # ---- ICMP ------------------------------------------------------------
    def ping(self, client: Host, target: Host, t: float, count: int = 4):
        for i in range(count):
            self.ip_packet(client, target, ICMP(type=8, id=1, seq=i), t + i)
            self.ip_packet(target, client, ICMP(type=0, id=1, seq=i), t + i + 0.001)

    # ---- TCP -------------------------------------------------------------
    def tcp_session(self, client: Host, server: Host, dport: int, t: float,
                    exchanges=(), sport: int | None = None, rtt: float = 0.002) -> float:
        """A complete, polite TCP conversation.

        1. three-way handshake: SYN -> SYN/ACK -> ACK
        2. for every (request, response) in `exchanges`: client sends data,
           server sends data back (each side ACKs what it received)
        3. both sides close with FIN

        Returns the time at which the conversation finished.
        """
        sport = sport or self.ephemeral_port()
        c_seq = self.rng.randint(0, 2**31)
        s_seq = self.rng.randint(0, 2**31)
        half = rtt / 2

        def c2s(flags, payload=b""):
            nonlocal t
            layer = TCP(sport=sport, dport=dport, flags=flags, seq=c_seq, ack=s_seq)
            self.ip_packet(client, server, layer / Raw(payload) if payload else layer, t)
            t += half

        def s2c(flags, payload=b""):
            nonlocal t
            layer = TCP(sport=dport, dport=sport, flags=flags, seq=s_seq, ack=c_seq)
            self.ip_packet(server, client, layer / Raw(payload) if payload else layer, t)
            t += half

        # handshake
        self.ip_packet(client, server, TCP(sport=sport, dport=dport, flags="S", seq=c_seq), t)
        t += half
        c_seq += 1
        s2c("SA")
        s_seq += 1
        c2s("A")
        # data
        for request, response in exchanges:
            if request:
                c2s("PA", request)
                c_seq += len(request)
                s2c("A")
            if response:
                t += self.rng.uniform(0.001, 0.02)  # server "thinking" time
                s2c("PA", response)
                s_seq += len(response)
                c2s("A")
        # polite close
        c2s("FA")
        c_seq += 1
        s2c("FA")
        s_seq += 1
        c2s("A")
        return t

    def syn_only(self, src: Host, dst: Host, sport: int, dport: int, t: float) -> int:
        """Just a SYN, the first step of a handshake, with nothing after it.
        Returns the SYN's sequence number (the answer must acknowledge it)."""
        seq = self.rng.randint(0, 2**31)
        self.ip_packet(src, dst, TCP(sport=sport, dport=dport, flags="S", seq=seq), t)
        return seq

    def answer_syn(self, server: Host, client: Host, sport: int, dport: int,
                   syn_seq: int, t: float, port_open: bool):
        """The server's correct answer to a SYN (as RFC 793 requires, both answers
        acknowledge the SYN: ack = its sequence number + 1).
          open port   -> SYN/ACK with the server's own random sequence number
          closed port -> RST/ACK ("connection refused")
        `sport` is the client's port, `dport` the server's."""
        if port_open:
            layer = TCP(sport=dport, dport=sport, flags="SA",
                        seq=self.rng.randint(0, 2**31), ack=syn_seq + 1)
        else:
            layer = TCP(sport=dport, dport=sport, flags="RA", seq=0, ack=syn_seq + 1)
        self.ip_packet(server, client, layer, t)

    def save(self, path):
        self.packets.sort(key=lambda p: float(p.time))
        wrpcap(str(path), self.packets)
        return len(self.packets)
