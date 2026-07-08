"""
Stateful TCP Stream Reassembly & Evasion Detection Engine
Tracks bidirectional TCP connection states, reassembles payloads across segments,
and flags stealth scanning vectors (XMAS, FIN, NULL scans).
"""
import time

class TCPSession:
    def __init__(self, flow_key: str):
        self.flow_key = flow_key
        self.state = "INIT"
        self.created_at = time.time()
        self.last_seen = time.time()
        self.packet_count = 0
        self.payload_buffer = ""

    def update(self, flags: str, payload: str):
        self.last_seen = time.time()
        self.packet_count += 1
        if payload:
            self.payload_buffer += payload

        # Simple TCP state transition logic
        if "S" in flags and "A" not in flags:
            self.state = "SYN_SENT"
        elif "S" in flags and "A" in flags:
            self.state = "SYN_ACK_RCVD"
        elif "F" in flags or "R" in flags:
            self.state = "CLOSED"
        elif self.state in ["SYN_SENT", "SYN_ACK_RCVD"]:
            self.state = "ESTABLISHED"


class StatefulTCPEngine:
    def __init__(self):
        self.sessions = {}
        self.evasion_alerts = []

    def get_flow_key(self, pkt_data: dict) -> str:
        src = f"{pkt_data.get('src_ip')}:{pkt_data.get('src_port')}"
        dst = f"{pkt_data.get('dst_ip')}:{pkt_data.get('dst_port')}"
        # Canonical flow key independent of direction
        return " <-> ".join(sorted([src, dst]))

    def process_tcp_packet(self, pkt_data: dict) -> list:
        """
        Evaluates TCP packet for stealth scans and updates stateful reassembly buffer.
        Returns list of stealth scan / evasion alerts.
        """
        alerts = []
        flags = pkt_data.get("flags", "")
        src_ip = pkt_data.get("src_ip")
        dst_ip = pkt_data.get("dst_ip")

        # 1. Stealth Scan Detection
        # NULL Scan: No flags set
        if flags == "" or flags == "0":
            alerts.append({
                "type": "STEALTH_SCAN_NULL",
                "severity": "HIGH",
                "mitre_id": "T1046",
                "message": f"Stealth NULL Port Scan detected from host {src_ip} targeting {dst_ip}."
            })
        # XMAS Scan: FIN, PSH, URG all set
        elif all(f in flags for f in ["F", "P", "U"]):
            alerts.append({
                "type": "STEALTH_SCAN_XMAS",
                "severity": "CRITICAL",
                "mitre_id": "T1046",
                "message": f"Stealth XMAS Tree Port Scan detected from host {src_ip} targeting {dst_ip}."
            })
        # FIN Scan without prior ESTABLISHED session
        elif flags == "F":
            flow_key = self.get_flow_key(pkt_data)
            if flow_key not in self.sessions or self.sessions[flow_key].state != "ESTABLISHED":
                alerts.append({
                    "type": "STEALTH_SCAN_FIN",
                    "severity": "HIGH",
                    "mitre_id": "T1046",
                    "message": f"Stealth FIN Port Scan detected from host {src_ip} targeting {dst_ip} without established handshake."
                })

        # 2. Stateful Session Tracking
        flow_key = self.get_flow_key(pkt_data)
        if flow_key not in self.sessions:
            self.sessions[flow_key] = TCPSession(flow_key)
        self.sessions[flow_key].update(flags, pkt_data.get("payload", ""))

        # Prune old closed sessions
        if len(self.sessions) > 500:
            now = time.time()
            self.sessions = {k: v for k, v in self.sessions.items() if now - v.last_seen < 300}

        return alerts

    def get_active_sessions_count(self) -> int:
        return len(self.sessions)
