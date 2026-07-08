"""
Snort-Compatible Rule Parsing & Signature Engine
Supports standard Snort signature format and custom Enterprise SOC rules.
"""
import re

class SnortRule:
    def __init__(self, raw_rule: str):
        self.raw_rule = raw_rule.strip()
        self.sid = 0
        self.msg = "Unknown Alert"
        self.proto = "any"
        self.src_ip = "any"
        self.src_port = "any"
        self.dst_ip = "any"
        self.dst_port = "any"
        self.flags = None
        self.mitre_tactic = "Defense Evasion"
        self.mitre_id = "T1040"
        self.severity = "MEDIUM"
        self.category = "signature"
        self.contents = []
        self.parse_rule()

    def parse_rule(self):
        # Example rule:
        # alert tcp any any -> any 80 (msg:"SYN Flood Attack Attempt"; flags:S; sid:100001; priority:1; mitre:"T1498";)
        header_match = re.match(r"^alert\s+([a-zA-Z]+)\s+([^\s]+)\s+([^\s]+)\s+->\s+([^\s]+)\s+([^\s(]+)", self.raw_rule, re.IGNORECASE)
        if header_match:
            self.proto = header_match.group(1).lower()
            self.src_ip = header_match.group(2)
            self.src_port = header_match.group(3)
            self.dst_ip = header_match.group(4)
            self.dst_port = header_match.group(5)

        # Extract options inside parentheses
        opt_match = re.search(r"\((.+)\)", self.raw_rule)
        if opt_match:
            options = opt_match.group(1).split(";")
            for opt in options:
                opt = opt.strip()
                if not opt:
                    continue
                if ":" in opt:
                    key, val = opt.split(":", 1)
                    key = key.strip().lower()
                    val = val.strip().strip('"')
                    if key == "msg":
                        self.msg = val
                    elif key == "sid":
                        self.sid = int(val)
                    elif key == "flags":
                        self.flags = val.upper()
                    elif key == "priority":
                        priority_map = {"1": "CRITICAL", "2": "HIGH", "3": "MEDIUM", "4": "LOW"}
                        self.severity = priority_map.get(val, "MEDIUM")
                    elif key == "mitre":
                        self.mitre_id = val
                    elif key == "tactic":
                        self.mitre_tactic = val
                    elif key == "content":
                        self.contents.append(val)

    def match_packet(self, pkt_data: dict) -> bool:
        """
        Evaluates a normalized packet dictionary against this Snort signature.
        pkt_data keys: proto, src_ip, src_port, dst_ip, dst_port, flags, payload
        """
        # Protocol check
        if self.proto != "any" and self.proto != pkt_data.get("proto", "").lower():
            return False

        # Port check (if specified)
        if self.dst_port != "any":
            try:
                if int(self.dst_port) != int(pkt_data.get("dst_port", 0)):
                    return False
            except ValueError:
                pass

        # Flags check (e.g. 'S' for SYN)
        if self.flags:
            pkt_flags = pkt_data.get("flags", "")
            for flag_char in self.flags:
                if flag_char not in pkt_flags:
                    return False

        return True


class SnortSignatureEngine:
    """
    Manages Enterprise Snort Rule Set & evaluates packets in real-time.
    """
    def __init__(self):
        self.rules = []
        self.load_default_enterprise_rules()

    def load_default_enterprise_rules(self):
        default_rules = [
            'alert tcp any any -> any any (msg:"TCP SYN Flood Attack Signature"; flags:S; sid:100001; priority:1; mitre:"T1498.001"; tactic:"Network Denial of Service";)',
            'alert tcp any any -> any any (msg:"Rapid Port Scan Sweep Activity"; sid:100002; priority:2; mitre:"T1046"; tactic:"Discovery";)',
            'alert arp any any -> any any (msg:"ARP Cache Poisoning / Spoofing Signature Match"; sid:100003; priority:1; mitre:"T1557.002"; tactic:"Credential Access";)',
            'alert icmp any any -> any any (msg:"ICMP Flood Recon / DoS Activity"; sid:100004; priority:3; mitre:"T1046"; tactic:"Discovery";)',
            'alert tcp any any -> any 80 (msg:"SQL Injection / Web Exploit Probe Signature"; sid:100005; priority:1; mitre:"T1190"; tactic:"Initial Access";)',
        ]
        self.rules = [SnortRule(r) for r in default_rules]

    def evaluate_raw_signatures(self, pkt_data: dict):
        """
        Returns a list of raw SnortRule matches for a packet.
        Raw matches represent un-filtered signature triggers.
        """
        matches = []
        for rule in self.rules:
            if rule.match_packet(pkt_data):
                matches.append(rule)
        return matches

    def add_custom_rule(self, raw_rule_str: str) -> SnortRule:
        rule = SnortRule(raw_rule_str)
        self.rules.append(rule)
        return rule
