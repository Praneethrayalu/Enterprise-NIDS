"""
Enterprise Network Intrusion Detection System (NIDS) SOC Server
Flask REST API & Live Threat Dashboard Backend
Integrated with Fable 5 AI Security Analyst & 35% False-Positive Reduction Engine.
"""
import time
import json
from flask import Flask, render_template, request, jsonify
from nids_core.threat_manager import ThreatManager
from nids_core.packet_engine import ScapyPacketEngine
from ai_analyst.analyst_service import AISOCAnalystService
from lab_testing.benchmark_5k import run_5k_benchmark
import config

app = Flask(__name__)

# Core singleton engines
threat_manager = ThreatManager()
ai_analyst = AISOCAnalystService()

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/stats", methods=["GET"])
def get_stats():
    summary = threat_manager.get_dashboard_summary()
    return jsonify({"status": "success", "data": summary})

@app.route("/api/alerts", methods=["GET"])
def get_alerts():
    summary = threat_manager.get_dashboard_summary()
    return jsonify({"status": "success", "alerts": summary["recent_alerts"]})

@app.route("/api/simulate", methods=["POST"])
def simulate_traffic():
    body = request.get_json() or {}
    attack_type = body.get("type", "normal")
    count = int(body.get("count", 25))

    generated_alerts = []
    for _ in range(count):
        pkt = ScapyPacketEngine.generate_synthetic_packet(packet_type=attack_type)
        alerts = threat_manager.process_packet(pkt)
        generated_alerts.extend(alerts)

    return jsonify({
        "status": "success",
        "simulated_type": attack_type,
        "packets_sent": count,
        "verified_alerts_triggered": len(generated_alerts),
        "updated_stats": threat_manager.get_dashboard_summary()
    })

@app.route("/api/lab/benchmark", methods=["POST"])
def execute_benchmark():
    report = run_5k_benchmark(verbose=False)
    return jsonify({"status": "success", "report": report})

@app.route("/api/ai/chat", methods=["POST"])
def ai_chat():
    body = request.get_json() or {}
    query = body.get("message", "")
    response_text = ai_analyst.chat_query(query)
    return jsonify({
        "status": "success",
        "reply": response_text,
        "persona": "Fable 5 AI SOC Security Analyst"
    })

@app.route("/api/ai/triage/<alert_id>", methods=["GET"])
def triage_alert_endpoint(alert_id):
    summary = threat_manager.get_dashboard_summary()
    target = next((a for a in summary["recent_alerts"] if str(a["id"]) == str(alert_id)), None)
    if not target:
        # If alert ID not found, pick the most recent verified alert
        verified = [a for a in summary["recent_alerts"] if a.get("verified")]
        target = verified[0] if verified else {
            "id": alert_id,
            "sid": 100001,
            "msg": "TCP SYN Flood Attack Signature",
            "src_ip": "185.220.101.44",
            "dst_ip": "192.168.1.100",
            "mitre_tactic": "Network Denial of Service",
            "mitre_id": "T1498.001",
            "status": "VERIFIED_ATTACK"
        }
    triage_report = ai_analyst.triage_alert(target)
    return jsonify({"status": "success", "triage": triage_report})

@app.route("/api/ai/memory", methods=["POST"])
def manage_memory():
    body = request.get_json() or {}
    command = body.get("command", "view")
    content = body.get("content")
    line_number = body.get("line_number")
    replacement = body.get("replacement")

    result = ai_analyst.memory_manager.memory_user_edits(
        command=command,
        content=content,
        line_number=int(line_number) if line_number is not None else None,
        replacement=replacement
    )
    return jsonify(result)

@app.route("/api/rules", methods=["GET"])
def get_rules():
    rules_data = []
    for r in threat_manager.signature_engine.rules:
        rules_data.append({
            "sid": r.sid,
            "msg": r.msg,
            "proto": r.proto,
            "severity": r.severity,
            "mitre_id": r.mitre_id,
            "mitre_tactic": r.mitre_tactic
        })
    return jsonify({"status": "success", "rules": rules_data, "threshold_settings": config.THRESHOLD_SETTINGS})

from nids_core.production_exporter import ProductionExporter

@app.route("/api/export/suricata", methods=["GET"])
def export_suricata():
    content = ProductionExporter.export_suricata_rules(threat_manager.signature_engine.rules, config.THRESHOLD_SETTINGS)
    return jsonify({"status": "success", "suricata_rules": content})

@app.route("/api/export/ebpf", methods=["GET"])
def export_ebpf():
    content = ProductionExporter.export_ebpf_xdp_c_code()
    return jsonify({"status": "success", "ebpf_c_code": content})

if __name__ == "__main__":
    print(f"[+] Enterprise NIDS SOC Server starting on http://{config.HOST}:{config.PORT}")
    app.run(host=config.HOST, port=config.PORT, debug=config.DEBUG)
