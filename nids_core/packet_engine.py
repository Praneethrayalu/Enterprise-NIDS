"""
Scapy Packet Capture & Synthetic Traffic / Attack Generator Engine
Supports high-speed lab synthesis and live interface packet decoding.
"""
import time
import random
from scapy.all import IP, TCP, UDP, ICMP, ARP, Raw

class ScapyPacketEngine:
    def __init__(self):
        self.running = False
        self.packet_counter = 0

    @staticmethod
    def normalize_scapy_packet(pkt) -> dict:
        """
        Converts a Scapy packet into a standardized dictionary for NIDS processing.
        """
        data = {
            "timestamp": time.time(),
            "proto": "other",
            "src_ip": "0.0.0.0",
            "src_port": 0,
            "dst_ip": "0.0.0.0",
            "dst_port": 0,
            "flags": "",
            "length": len(pkt),
            "payload": "",
            "summary": pkt.summary() if hasattr(pkt, "summary") else "Raw Packet"
        }

        if IP in pkt:
            data["src_ip"] = pkt[IP].src
            data["dst_ip"] = pkt[IP].dst
            if TCP in pkt:
                data["proto"] = "tcp"
                data["src_port"] = pkt[TCP].sport
                data["dst_port"] = pkt[TCP].dport
                data["flags"] = str(pkt[TCP].flags)
            elif UDP in pkt:
                data["proto"] = "udp"
                data["src_port"] = pkt[UDP].sport
                data["dst_port"] = pkt[UDP].dport
            elif ICMP in pkt:
                data["proto"] = "icmp"
        elif ARP in pkt:
            data["proto"] = "arp"
            data["src_ip"] = pkt[ARP].psrc
            data["dst_ip"] = pkt[ARP].pdst

        if Raw in pkt:
            try:
                data["payload"] = pkt[Raw].load.decode("utf-8", errors="ignore")
            except Exception:
                data["payload"] = str(pkt[Raw].load)

        return data

    @classmethod
    def generate_synthetic_packet(cls, packet_type: str = "normal", src_ip: str = None, dst_ip: str = "192.168.1.100") -> dict:
        """
        Synthesizes realistic Scapy packets and returns normalized dictionaries.
        Supports: 'normal', 'syn_flood', 'port_scan', 'arp_spoof', 'sqli_probe'
        """
        now = time.time()
        if not src_ip:
            if packet_type == "syn_flood":
                src_ip = "185.220.101.44"  # Known suspicious scanner subnet
            elif packet_type == "port_scan":
                src_ip = "198.51.100.23"
            elif packet_type == "arp_spoof":
                src_ip = "192.168.1.55"
            else:
                src_ip = f"192.168.1.{random.randint(10, 80)}"

        if packet_type == "syn_flood":
            sport = random.randint(1024, 65535)
            pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=80, flags="S")
            data = cls.normalize_scapy_packet(pkt)
            data["timestamp"] = now
            return data

        elif packet_type == "port_scan":
            sport = 44321
            dport = random.randint(20, 1024)
            pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="S")
            data = cls.normalize_scapy_packet(pkt)
            data["timestamp"] = now
            return data

        elif packet_type == "arp_spoof":
            pkt = ARP(op=2, psrc="192.168.1.1", pdst=dst_ip, hwsrc="00:11:22:33:44:55")
            data = cls.normalize_scapy_packet(pkt)
            data["timestamp"] = now
            return data

        elif packet_type == "sqli_probe":
            payload = "GET /index.php?id=1' OR '1'='1' UNION SELECT username,password FROM users HTTP/1.1\r\n"
            pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=51234, dport=80, flags="PA") / Raw(load=payload.encode())
            data = cls.normalize_scapy_packet(pkt)
            data["timestamp"] = now
            return data

        else:
            # Benign background HTTP or DNS traffic
            ports = [80, 443, 53, 8080]
            pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=random.randint(1024, 65535), dport=random.choice(ports), flags="PA")
            data = cls.normalize_scapy_packet(pkt)
            data["timestamp"] = now
            return data
