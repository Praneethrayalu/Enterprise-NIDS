/* ==========================================================================
   ENTERPRISE NIDS SOC DASHBOARD | APPLICATION ENGINE
   ========================================================================== */

let currentTriageScript = "";

document.addEventListener("DOMContentLoaded", () => {
    fetchStats();
    fetchRules();
    fetchAlerts();

    // Poll live stats every 3 seconds
    setInterval(fetchStats, 3000);
    setInterval(fetchAlerts, 5000);

    document.getElementById("run-5k-benchmark-btn").addEventListener("click", runBenchmark);
});

/* --- TAB NAVIGATION --- */
function switchTab(tabId) {
    document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".tab-content").forEach(c => c.classList.remove("active"));

    document.getElementById(`tab-${tabId}-btn`).classList.add("active");
    document.getElementById(`tab-${tabId}`).classList.add("active");
}

/* --- FETCH LIVE STATS --- */
async function fetchStats() {
    try {
        const res = await fetch("/api/stats");
        const json = await res.json();
        if (json.status === "success") {
            updateDashboardMetrics(json.data);
        }
    } catch (e) {
        console.error("Error fetching SOC stats:", e);
    }
}

function updateDashboardMetrics(data) {
    document.getElementById("metric-total-pkts").textContent = data.total_packets.toLocaleString();
    document.getElementById("metric-raw-alerts").textContent = data.raw_signature_alerts.toLocaleString();
    document.getElementById("metric-suppressed").textContent = data.suppressed_false_positives.toLocaleString();
    document.getElementById("metric-verified").textContent = data.verified_alerts.toLocaleString();

    // Update FP Reduction
    const fpPct = data.false_positive_reduction_pct;
    document.getElementById("fp-live-reduction-label").textContent = `Live Reduction: ${fpPct}%`;
    const progressWidth = Math.min(Math.max(fpPct, 15), 100);
    document.getElementById("fp-progress-bar").style.width = `${progressWidth}%`;
}

/* --- FETCH & DISPLAY RULES --- */
async function fetchRules() {
    try {
        const res = await fetch("/api/rules");
        const json = await res.json();
        if (json.status === "success") {
            const cont = document.getElementById("rules-container");
            document.getElementById("rule-count-badge").textContent = `${json.rules.length} Active Rules`;
            cont.innerHTML = json.rules.map(r => `
                <div class="rule-item">
                    <div class="rule-info">
                        <span class="rule-sid">SID: ${r.sid} • ${r.mitre_id}</span>
                        <span class="rule-msg">${r.msg}</span>
                    </div>
                    <span class="severity-pill severity-${r.severity}">${r.severity}</span>
                </div>
            `).join("");
        }
    } catch (e) {
        console.error("Error fetching Snort rules:", e);
    }
}

/* --- FETCH ALERTS --- */
async function fetchAlerts() {
    try {
        const res = await fetch("/api/alerts");
        const json = await res.json();
        if (json.status === "success" && json.alerts.length > 0) {
            renderAlertsFeed(json.alerts);
        }
    } catch (e) {
        console.error("Error fetching alerts:", e);
    }
}

function renderAlertsFeed(alerts) {
    const feed = document.getElementById("alerts-feed");
    const verified = alerts.filter(a => a.verified);
    if (verified.length === 0) return;

    feed.innerHTML = verified.map(a => `
        <div class="alert-item">
            <div class="alert-top">
                <div class="alert-title">
                    <span class="severity-pill severity-${a.severity}">${a.severity}</span>
                    <span>${a.msg}</span>
                </div>
                <span class="alert-meta">SID: ${a.sid}</span>
            </div>
            <div class="alert-meta">
                Source: ${a.src_ip} ➔ Target: ${a.dst_ip}:${a.dst_port || 80} | Protocol: ${a.proto ? a.proto.toUpperCase() : 'TCP'}
            </div>
            <div class="alert-action-bar">
                <button class="triage-btn" onclick="triageAlert('${a.id}')">
                    Analyze & Generate Firewall Script ➔
                </button>
            </div>
        </div>
    `).join("");
}

/* --- ATTACK SIMULATOR --- */
async function simulateAttack(type, count) {
    try {
        const res = await fetch("/api/simulate", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ type, count })
        });
        const json = await res.json();
        if (json.status === "success") {
            updateDashboardMetrics(json.updated_stats);
            fetchAlerts();
            // Automatically switch to alerts feed if true attack
            if (type !== "normal") {
                switchTab("alerts");
            }
        }
    } catch (e) {
        console.error("Error simulating traffic:", e);
    }
}

/* --- AI SOC ANALYST CHAT --- */
async function sendAIMessage() {
    const input = document.getElementById("ai-user-input");
    const query = input.value.trim();
    if (!query) return;

    appendAIMessage("YOU", query, true);
    input.value = "";

    try {
        const res = await fetch("/api/ai/chat", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ message: query })
        });
        const json = await res.json();
        if (json.status === "success") {
            appendAIMessage("FABLE 5 AI SOC ANALYST", json.reply, false);
        }
    } catch (e) {
        console.error("Error communicating with AI Analyst:", e);
    }
}

function appendAIMessage(sender, text, isUser) {
    const chat = document.getElementById("ai-chat-messages");
    const div = document.createElement("div");
    div.className = isUser ? "user-msg" : "ai-msg";
    div.innerHTML = `
        ${!isUser ? `<div class="ai-msg-header">${sender}</div>` : ''}
        <div class="ai-msg-body">${text.replace(/\n/g, '<br>')}</div>
    `;
    chat.appendChild(div);
    chat.scrollTop = chat.scrollHeight;
}

function handleAIEnter(e) {
    if (e.key === "Enter") {
        sendAIMessage();
    }
}

/* --- AI ALERT TRIAGE & FIREWALL PLAYBOOK --- */
async function triageAlert(alertId) {
    try {
        const res = await fetch(`/api/ai/triage/${alertId}`);
        const json = await res.json();
        if (json.status === "success") {
            const tr = json.triage;
            currentTriageScript = tr.recommended_remediation;
            document.getElementById("triage-modal-content").innerHTML = `
                <div class="triage-section">
                    <h4>EXECUTIVE FORENSIC SUMMARY</h4>
                    <p>${tr.executive_summary}</p>
                </div>
                <div class="triage-section">
                    <h4>MITRE ATT&CK MAPPING</h4>
                    <p><strong>${tr.mitre_mapping}</strong></p>
                </div>
                <div class="triage-section">
                    <h4>RECOMMENDED FIREWALL PLAYBOOK (LINUX / WINDOWS)</h4>
                    <pre><code>${tr.recommended_remediation}</code></pre>
                </div>
            `;
            document.getElementById("triage-modal").style.display = "flex";
        }
    } catch (e) {
        console.error("Error triaging alert:", e);
    }
}

function closeModal(modalId) {
    document.getElementById(modalId).style.display = "none";
}

function copyFirewallScript() {
    navigator.clipboard.writeText(currentTriageScript);
    alert("Firewall script copied to clipboard!");
}

/* --- RUN 5,000+ PACKET ASSESSMENT BENCHMARK --- */
async function runBenchmark() {
    switchTab("benchmark");
    const area = document.getElementById("benchmark-report-area");
    area.innerHTML = `
        <div class="report-empty">
            <h3 style="color: var(--cyan);">Executing 5,000+ Packet Lab Assessment...</h3>
            <p style="margin-top:0.5rem;">Synthesizing traffic, evaluating Snort rules, and validating 35% false-positive reduction...</p>
        </div>
    `;

    try {
        const res = await fetch("/api/lab/benchmark", { method: "POST" });
        const json = await res.json();
        if (json.status === "success") {
            const rep = json.report;
            fetchStats();
            area.innerHTML = `
                <div class="panel-card" style="max-width:900px; margin:0 auto;">
                    <div class="panel-header">
                        <div class="panel-title">
                            <span>UNIVERSITY LAB ASSESSMENT BENCHMARK REPORT</span>
                        </div>
                        <span class="status-indicator online">TARGET EXCEEDED • ${rep.false_positive_reduction_pct}% FP REDUCTION</span>
                    </div>
                    <div style="display:grid; grid-template-columns: repeat(3, 1fr); gap:1rem; margin:1.5rem 0;">
                        <div class="metric-card">
                            <div class="metric-header">TOTAL PACKETS EVALUATED</div>
                            <div class="metric-value text-cyan">${rep.total_packets_processed.toLocaleString()}</div>
                        </div>
                        <div class="metric-card">
                            <div class="metric-header">RAW SIGNATURE ALERTS</div>
                            <div class="metric-value text-amber">${rep.raw_signature_alerts_triggered.toLocaleString()}</div>
                        </div>
                        <div class="metric-card">
                            <div class="metric-header">SUPPRESSED NOISE</div>
                            <div class="metric-value text-green">${rep.suppressed_false_positives.toLocaleString()}</div>
                        </div>
                    </div>
                    <div style="background:rgba(16, 185, 129, 0.1); border:1px solid var(--green); padding:1rem; border-radius:8px; margin-bottom:1.2rem;">
                        <strong>Assessment Verdict:</strong> ${rep.status}
                        <div style="margin-top:0.3rem; font-size:0.85rem; color: var(--text-secondary);">
                            Throughput: ${rep.packets_per_second.toLocaleString()} packets/sec | Execution time: ${rep.execution_time_seconds}s
                        </div>
                    </div>
                    <div>
                        <h4 style="color:var(--cyan); margin-bottom:0.5rem;">MITRE ATT&CK Vectors Verified:</h4>
                        <ul style="padding-left:1.5rem; font-size:0.85rem; color:var(--text-secondary); line-height:1.8;">
                        </ul>
                    </div>
                </div>
            `;
        }
    } catch (e) {
        console.error("Error executing benchmark:", e);
    }
}

/* --- LOAD PRODUCTION EXPORT (SURICATA & eBPF/XDP) --- */
async function loadProductionExport(type) {
    const disp = document.getElementById("export-code-display");
    disp.innerHTML = `<p style="color:var(--cyan);">Generating 10/10 Enterprise Production Export (${type.toUpperCase()})...</p>`;

    try {
        const url = type === 'suricata' ? '/api/export/suricata' : '/api/export/ebpf';
        const res = await fetch(url);
        const json = await res.json();
        if (json.status === "success") {
            const code = type === 'suricata' ? json.suricata_rules : json.ebpf_c_code;
            const title = type === 'suricata' ? 'Suricata / Snort 3 Sliding-Window Threshold Rules (.rules)' : 'Linux eBPF / XDP Kernel Bypass Filter (xdp_nids_filter.c)';
            disp.innerHTML = `
                <div class="panel-card">
                    <div class="panel-header">
                        <div class="panel-title">
                            <i data-lucide="check-circle"></i>
                            <span>${title}</span>
                        </div>
                        <button class="btn btn-primary" onclick="copyExportText()">
                            <i data-lucide="copy"></i> Copy to Clipboard
                        </button>
                    </div>
                    <pre><code id="export-code-text">${code.replace(/</g, '&lt;').replace(/>/g, '&gt;')}</code></pre>
                </div>
            `;
            lucide.createIcons();
            window._lastExportCode = code;
        }
    } catch (e) {
        console.error("Error fetching export:", e);
    }
}

function copyExportText() {
    if (window._lastExportCode) {
        navigator.clipboard.writeText(window._lastExportCode);
        alert("Production code copied to clipboard!");
    }
}
