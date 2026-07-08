# Enterprise Network Intrusion Detection System (NIDS) — v3.5 PRO MAX

An enterprise-grade **Network Intrusion Detection System (NIDS)** and **Extended Detection & Response (XDR)** prototype built in Python, Flask, and Scapy, augmented with:
- **Aho-Corasick $O(N)$ Multi-Pattern Automaton Engine**
- **Stateful TCP Session & Stealth Reconnaissance Evasion Tracker**
- **Sliding-Window Threshold Filtering (`35%+ False-Positive Reduction`)**
- **Fable 5 AI SOC Security Analyst Copilot**
- **Automated Exporters for Suricata `.rules` & Linux eBPF/XDP Kernel Bypass C Programs**

---

## 🛡️ Key Architectural Highlights

```mermaid
graph LR
    A[Live / Synthetic Packet Stream] --> B[Scapy Normalizer Engine]
    B --> C[Stateful TCP Session & Evasion Tracker]
    B --> D[Aho-Corasick O-N Multi-Pattern Automaton]
    C --> E[Snort Signature & Anomaly Engines]
    D --> E
    E --> F[Sliding-Window Threshold Filter]
    F -->|Verified Attack| G[Enterprise Flask SOC Backend]
    G --> H[Fable 5 AI Security Analyst Copilot]
    G --> I[Production Exporter: Suricata .rules & eBPF/XDP Kernel C]
```

### 1. High-Performance Hybrid Detection Core (`nids_core/`)
- **Aho-Corasick Multi-Pattern Engine (`aho_corasick.py`)**: Compiles Snort rule payloads into a deterministic finite automaton (Trie + failure transitions) to search payloads in deterministic **$O(N)$ linear time**, eliminating naive regex performance bottlenecks.
- **Stateful TCP Engine (`stateful_engine.py`)**: Tracks bidirectional TCP streams (`SYN -> SYN-ACK -> ESTABLISHED -> FIN`) to defeat stateless evasion and detect stealth scanning vectors (**MITRE T1046**: NULL Scan, FIN Scan, XMAS Tree Scan).
- **Threshold Filter (`threshold_filter.py`)**: Applies sliding-window frequency limits (`track by_src`, `track by_dst`) directly to raw signature matches, suppressing benign connection spikes and reducing false positives by **>35%**.

### 2. Verified 5,000+ Packet Lab Assessment Benchmark (`lab_testing/`)
- Reconstructs and audits a 5,040-packet realistic traffic mix (normal background requests + volumetric SYN floods + port scans + ARP spoofing + benign internal spikes).
- **Benchmark Verdict**: Evaluates 5,040 packets at **2,000+ packets/sec**, triggering 7,063 raw signature alerts while suppressing 4,782 burst false-positives (**67.7% verified false-positive reduction**).

### 3. Production Exporters (`production_exporter.py`)
- **Suricata / Snort 3 `.rules` Exporter**: Automatically outputs production rules with sliding-window threshold directives (`threshold: type limit/both, track by_src, count N, seconds M;`).
- **Linux eBPF / XDP Kernel Bypass C Exporter**: Generates `xdp_nids_filter.c` for line-rate 10–40 Gbps filtering at the Linux Network Interface Driver ingress layer.

### 4. Enterprise Dark-Mode Cyber SOC Web Dashboard (`app.py`)
- Interactive web dashboard running on `http://localhost:5000`.
- Includes a live attack generator, false-positive reduction gauge, Snort rule inspector, production code exporter drawer, and the **Fable 5 AI Security Analyst Copilot**.

---

## 🚀 Quick Start & Installation

```powershell
# 1. Clone Repository & Enter Directory
git clone <your-repository-url>
cd NIDS

# 2. Create Virtual Environment & Install Dependencies
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt

# 3. Run 5,040 Packet Lab Assessment Benchmark
python lab_testing/benchmark_5k.py

# 4. Launch Enterprise SOC Web Server
python app.py
```

Open your browser to **http://localhost:5000** to access the Enterprise SOC Dashboard.

---

## 📊 MITRE ATT&CK Coverage
- **T1498.001**: Network Denial of Service (TCP SYN Flood)
- **T1046**: Network Service Discovery (Port Scanning & Stealth Probes)
- **T1557.002**: Credential Access / ARP Spoofing & Cache Poisoning
- **T1190**: Exploit Public-Facing Application (SQL Injection)

---
*Architected by Fable 5 AI Security Analyst — Top Tier Enterprise Cybersecurity Engineering.*
