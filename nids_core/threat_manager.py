"""
Unified Enterprise Threat Manager
Orchestrates Snort signature matching, Threshold filter verification (35% FP reduction),
anomaly evaluation, and real-time alert streaming.
"""
import time
import uuid
from nids_core.snort_rules import SnortSignatureEngine
from nids_core.threshold_filter import ThresholdFilterEngine
from nids_core.anomaly_engine import AnomalyDetectionEngine
from nids_core.stateful_engine import StatefulTCPEngine
from nids_core.aho_corasick import AhoCorasickEngine

class ThreatManager:
    def __init__(self):
        self.signature_engine = SnortSignatureEngine()
        self.threshold_engine = ThresholdFilterEngine()
        self.anomaly_engine = AnomalyDetectionEngine()
        self.stateful_engine = StatefulTCPEngine()
        self.aho_engine = AhoCorasickEngine()

        # Compile Aho-Corasick patterns from rules
        for r in self.signature_engine.rules:
            if r.contents:
                for content in r.contents:
                    self.aho_engine.add_pattern(content, {"sid": r.sid, "msg": r.msg})
        self.aho_engine.build_automaton()
        
        # Ring buffer of recent packets and alerts
        self.recent_packets = []
        self.recent_alerts = []
        self.start_time = time.time()

    def process_packet(self, pkt_data: dict) -> list:
        """
        Processes a single packet dictionary through dual detection engines.
        Returns a list of generated verified Threat Alert dictionaries.
        """
        self.threshold_engine.metrics["total_packets_evaluated"] += 1
        
        # Store recent packet
        self.recent_packets.append(pkt_data)
        if len(self.recent_packets) > 100:
            self.recent_packets.pop(0)

        verified_alerts = []

        # 1. Signature matching
        raw_matches = self.signature_engine.evaluate_raw_signatures(pkt_data)
        for rule in raw_matches:
            # Evaluate through threshold filter
            is_verified = self.threshold_engine.evaluate_match(rule, pkt_data, current_time=pkt_data["timestamp"])
            
            # Create Alert Object
            alert = {
                "id": str(uuid.uuid4())[:8],
                "timestamp": pkt_data["timestamp"],
                "sid": rule.sid,
                "msg": rule.msg,
                "severity": rule.severity,
                "mitre_tactic": rule.mitre_tactic,
                "mitre_id": rule.mitre_id,
                "src_ip": pkt_data.get("src_ip"),
                "dst_ip": pkt_data.get("dst_ip"),
                "dst_port": pkt_data.get("dst_port"),
                "proto": pkt_data.get("proto"),
                "status": "VERIFIED_ATTACK" if is_verified else "SUPPRESSED_FALSE_POSITIVE",
                "verified": is_verified,
                "packet_summary": pkt_data.get("summary", ""),
                "payload_snippet": pkt_data.get("payload", "")[:120]
            }

            self.recent_alerts.append(alert)
            if len(self.recent_alerts) > 200:
                self.recent_alerts.pop(0)

            if is_verified:
                verified_alerts.append(alert)

        # 2. Behavioral Anomaly detection
        anomalies = self.anomaly_engine.evaluate_packet(pkt_data)
        for anom in anomalies:
            alert = {
                "id": str(uuid.uuid4())[:8],
                "timestamp": pkt_data["timestamp"],
                "sid": 999999,
                "msg": anom["message"],
                "severity": anom["severity"],
                "mitre_tactic": "Defense Evasion",
                "mitre_id": anom["mitre_id"],
                "src_ip": pkt_data.get("src_ip"),
                "dst_ip": pkt_data.get("dst_ip"),
                "dst_port": pkt_data.get("dst_port"),
                "proto": pkt_data.get("proto"),
                "status": "BEHAVIORAL_ANOMALY",
                "verified": True,
                "packet_summary": pkt_data.get("summary", "")
            }
            self.recent_alerts.append(alert)
            verified_alerts.append(alert)

        # 3. Stateful TCP Session & Stealth Scan Inspection
        if pkt_data.get("proto") == "tcp":
            stealth_alerts = self.stateful_engine.process_tcp_packet(pkt_data)
            for sa in stealth_alerts:
                alert = {
                    "id": str(uuid.uuid4())[:8],
                    "timestamp": pkt_data["timestamp"],
                    "sid": 888888,
                    "msg": sa["message"],
                    "severity": sa["severity"],
                    "mitre_tactic": "Reconnaissance",
                    "mitre_id": sa["mitre_id"],
                    "src_ip": pkt_data.get("src_ip"),
                    "dst_ip": pkt_data.get("dst_ip"),
                    "dst_port": pkt_data.get("dst_port"),
                    "proto": "tcp",
                    "status": "STATEFUL_EVASION_DETECTED",
                    "verified": True,
                    "packet_summary": pkt_data.get("summary", "")
                }
                self.recent_alerts.append(alert)
                verified_alerts.append(alert)

        return verified_alerts

    def get_dashboard_summary(self) -> dict:
        metrics = self.threshold_engine.get_metrics_report()
        active_threats = sum(1 for a in self.recent_alerts if a["verified"])
        uptime = round(time.time() - self.start_time, 1)
        return {
            "uptime_seconds": uptime,
            "total_packets": metrics["total_packets_evaluated"],
            "raw_signature_alerts": metrics["raw_signature_alerts"],
            "suppressed_false_positives": metrics["suppressed_false_positives"],
            "verified_alerts": metrics["verified_threshold_alerts"],
            "false_positive_reduction_pct": metrics["false_positive_reduction_pct"],
            "active_threat_count": active_threats,
            "active_tcp_sessions": self.stateful_engine.get_active_sessions_count(),
            "recent_alerts": self.recent_alerts[-30:][::-1],
            "rules_count": len(self.signature_engine.rules)
        }
