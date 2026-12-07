"""Plain-language explanations of the 12 attacks, for the "Attack guide" tab.

For each attack: what it is, and when LayerGuard raises an alert. The "alert
when" text is filled in from config/rules.yaml, so it always shows the numbers
that are really in use. (The dashboard only READS the rules file to explain it;
all detection happens in LayerGuard's engine.)
"""

ATTACK_INFO = {
    "arp_spoof": (
        "Devices on a local network find each other by asking \"who has this address?\" "
        "(ARP). Nobody checks the answers, so an attacker can claim to be the router and "
        "secretly sit in the middle of everyone's traffic.",
        lambda c: f"one address is claimed by more than "
                  f"{c['arp_spoof']['max_macs_per_ip']} device(s) within "
                  f"{c['arp_spoof']['window_seconds']} seconds."),
    "mac_flood": (
        "A switch remembers which device is plugged into which of its sockets. Flooding it "
        "with thousands of fake devices fills that memory, and many switches then send "
        "everyone's traffic to everyone.",
        lambda c: f"more than {c['mac_flood']['max_new_macs']} different devices appear "
                  f"within {c['mac_flood']['window_seconds']} seconds."),
    "arp_scan": (
        "Asking \"who has this address?\" for every address of the local network quickly "
        "lists all devices that are switched on, even ones behind a firewall.",
        lambda c: f"one device asks about more than {c['arp_scan']['max_distinct_ips']} "
                  f"addresses within {c['arp_scan']['window_seconds']} seconds."),
    "ping_sweep": (
        "Pinging every address of a network one after the other shows which computers are "
        "alive: the usual first step before attacking them.",
        lambda c: f"one computer pings more than {c['ping_sweep']['max_distinct_hosts']} "
                  f"others within {c['ping_sweep']['window_seconds']} seconds."),
    "icmp_flood": (
        "Sending pings as fast as possible. The victim has to answer each one, which uses "
        "up its network and its time.",
        lambda c: f"one computer receives more than {c['icmp_flood']['max_echo_requests']} "
                  f"pings within {c['icmp_flood']['window_seconds']} seconds."),
    "smurf": (
        "Pinging the whole network at once while pretending to be the victim, so that "
        "every device replies to the victim at the same moment.",
        lambda c: f"more than {c['smurf']['max_broadcast_pings']} whole-network pings "
                  f"come from one sender within {c['smurf']['window_seconds']} seconds."),
    "port_scan": (
        "Knocking on many \"doors\" (ports) of a computer to find out which services are "
        "running and might be attacked.",
        lambda c: f"one computer tries more than {c['port_scan']['max_distinct_ports']} "
                  f"different ports of another within {c['port_scan']['window_seconds']} "
                  f"seconds."),
    "syn_flood": (
        "Every connection starts with a 3-step greeting (handshake). A SYN flood starts "
        "thousands of greetings and never finishes them, so the server runs out of room "
        "for real users. A distributed flood spreads this over many senders.",
        lambda c: f"a service receives more than {c['syn_flood']['max_half_open']} "
                  f"unfinished connection requests within "
                  f"{c['syn_flood']['window_seconds']} seconds."),
    "stealth_scan": (
        "A port scan that uses strangely-marked packets (called NULL, FIN and Xmas) which "
        "normal programs never send, hoping simple filters won't notice.",
        lambda c: f"one computer sends more than {c['stealth_scan']['max_odd_packets']} "
                  f"such packets to another within {c['stealth_scan']['window_seconds']} "
                  f"seconds."),
    "brute_force": (
        "A program guesses passwords over and over against a login, such as remote "
        "login (SSH) or a website's login page.",
        lambda c: f"more than {c['brute_force']['services'][0]['max_attempts']} login "
                  f"attempts or failed logins come from one computer within "
                  f"{c['brute_force']['services'][0]['window_seconds']} seconds."),
    "dns_tunnel": (
        "Hiding data inside the names a computer looks up (DNS), to sneak it past "
        "firewalls, because almost every network lets DNS through.",
        lambda c: f"one computer looks up more than "
                  f"{c['dns_tunnel']['max_suspicious_queries']} very long or random-looking "
                  f"names (or more than {c['dns_tunnel']['max_queries']} names in total) "
                  f"within {c['dns_tunnel']['window_seconds']} seconds."),
    "web_attack": (
        "Typing database commands (SQL injection) or JavaScript (cross-site scripting) "
        "into a web address or form, to steal data or attack other visitors.",
        lambda c: "a web request contains a known attack phrase, for example "
                  + ", ".join(f"\"{p}\"" for p in
                              c["web_attack"]["patterns"]["sql_injection"][:2]
                              + c["web_attack"]["patterns"]["xss"][:1]) + "."),
}
