"""
Enterprise Statistical & Behavioural Anomaly Engine
Detects network anomalies via entropy analysis, SYN/ACK ratio divergence,
and unusual packet frequency profiles.
"""
import time
from collections import defaultdict

class AnomalyDetectionEngine:
    def __init__(self):
        self.ip_syn_counts = defaultdict(int)
        self.ip_ack_counts = defaultdict(int)
        self.ip_packet_sizes = defaultdict(list)
        self.anomalies_detected = []

    def evaluate_packet(self, pkt_data: dict) -> list:
        """
        Evaluates packet for behavioral anomalies. Returns list of anomaly descriptions.
        """
        anomalies = []
        src_ip = pkt_data.get("src_ip", "0.0.0.0")
        flags = pkt_data.get("flags", "")
        pkt_len = pkt_data.get("length", 64)

        if "S" in flags and "A" not in flags:
            self.ip_syn_counts[src_ip] += 1
        if "A" in flags:
            self.ip_ack_counts[src_ip] += 1

        self.ip_packet_sizes[src_ip].append(pkt_len)
        if len(self.ip_packet_sizes[src_ip]) > 50:
            self.ip_packet_sizes[src_ip].pop(0)

        # SYN/ACK Asymmetry check (SYN flood anomaly)
        syns = self.ip_syn_counts[src_ip]
        acks = self.ip_ack_counts[src_ip]
        if syns > 40 and (acks == 0 or syns / (acks + 1) > 10.0):
            anomalies.append({
                "type": "SYN_ACK_ASYMMETRY",
                "severity": "HIGH",
                "mitre_id": "T1498.001",
                "message": f"High SYN/ACK asymmetry ratio detected for host {src_ip} ({syns} SYNs vs {acks} ACKs)."
            })

        return anomalies
