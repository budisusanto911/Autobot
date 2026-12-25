"""Embedded single-file Security Operations Dashboard for Guardian Suite (zero build step)."""

from pathlib import Path

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <link rel="icon" href="data:,">
  <title>Guardian Suite — Shield, Sparring, Police & Autobot</title>
  <style>
    :root {
      --bg: #0b1020; --panel: #131b31; --panel-2: #192340; --border: #263459;
      --text: #e6edf7; --muted: #93a4c7; --accent: #38bdf8;
      --green: #22c55e; --yellow: #f59e0b; --red: #ef4444; --purple: #a78bfa;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); }
    header { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between; padding: 16px 24px; background: var(--panel); border-bottom: 1px solid var(--border); }
    h1 { margin: 0; font-size: 18px; display: flex; align-items: center; gap: 10px; }
    .badge { padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.4px; }
    .b-guard { background: rgba(34,197,94,.18); color: var(--green); border: 1px solid rgba(34,197,94,.4); }
    .b-sparring { background: rgba(167,139,250,.18); color: var(--purple); border: 1px solid rgba(167,139,250,.4); }
    .b-crit { background: rgba(239,68,68,.2); color: #fca5a5; border: 1px solid rgba(239,68,68,.45); }
    .b-warn { background: rgba(245,158,11,.2); color: #fcd34d; border: 1px solid rgba(245,158,11,.45); }
    .b-ok { background: rgba(34,197,94,.18); color: #86efac; border: 1px solid rgba(34,197,94,.4); }
    .controls { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    button, select { background: var(--panel-2); color: var(--text); border: 1px solid var(--border); padding: 7px 12px; border-radius: 8px; cursor: pointer; font-size: 12px; font-weight: 600; }
    button:hover { border-color: var(--accent); }
    button.primary { background: #0284c7; border-color: #38bdf8; }
    button.danger { background: #991b1b; border-color: #ef4444; }
    button.success { background: #166534; border-color: #22c55e; }
    main { max-width: 1320px; margin: 0 auto; padding: 20px 24px; display: grid; gap: 20px; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }
    .stat { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 14px; }
    .stat .label { color: var(--muted); font-size: 12px; }
    .stat .val { font-size: 26px; font-weight: 800; margin-top: 6px; }
    .grid-2 { display: grid; grid-template-columns: 1.4fr 1fr; gap: 20px; }
    @media (max-width: 960px) { .grid-2 { grid-template-columns: 1fr; } }
    .panel { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
    .panel h2 { margin: 0 0 12px 0; font-size: 15px; display: flex; justify-content: space-between; align-items: center; }
    .card { background: var(--panel-2); border: 1px solid var(--border); border-radius: 10px; padding: 14px; margin-bottom: 12px; }
    .card.crit { border-left: 4px solid var(--red); }
    .card.contained { border-left: 4px solid var(--green); }
    .muted { color: var(--muted); font-size: 12px; }
    .options { display: grid; gap: 8px; margin-top: 10px; }
    .opt { display: flex; justify-content: space-between; align-items: center; gap: 10px; background: rgba(11,16,32,.6); border: 1px solid var(--border); padding: 10px; border-radius: 8px; }
    pre { background: #070b15; border: 1px solid var(--border); border-radius: 8px; padding: 10px; font-size: 11px; overflow-x: auto; color: #cbd5e1; white-space: pre-wrap; }
    .tabs { display: flex; gap: 6px; margin-top: 8px; }
    .tab-btn { font-size: 11px; padding: 4px 8px; }
    .pill-list { display: flex; flex-wrap: wrap; gap: 6px; }
    .pill { background: #0d1428; border: 1px solid var(--border); padding: 4px 8px; border-radius: 6px; font-size: 11px; }
    .panel, .grid-2 > * { min-width:0; overflow-wrap:anywhere; }
    #routingForm { display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr)); gap:12px; margin:12px 0; }
    #routingForm label { display:grid; gap:6px; font-size:12px; color:var(--muted); }
    #routingForm select, #routingForm input[type=number] { min-width:0; width:100%; background:var(--bg); color:var(--text); border:1px solid var(--border); border-radius:7px; padding:8px; }
    #routingForm .controls { grid-column:1/-1; }
    #modelMetrics { white-space:pre-line; line-height:1.7; margin:10px 0; }
  </style>
</head>
<body>
  <header>
    <h1>🛡️ Guardian Suite <span id="modeBadge" class="badge b-warn">MEMUAT</span></h1>
    <div id="dataState" role="status">Menunggu data Control API</div>
    <div class="controls">
      <select id="modeSelect" onchange="setMode(this.value)">
        <option value="guard">Mode: GUARD (Production)</option>
        <option value="sparring">Mode: SPARRING (Lawan ARTEX/Decepticon)</option>
      </select>
      <select id="autonomySelect" onchange="setAutonomy(this.value)">
        <option value="advisory">Autonomy: ADVISORY (Monitor Virtual Patch)</option>
        <option value="guarded">Autonomy: GUARDED (1-Klik Approve)</option>
        <option value="active_police">Autonomy: ACTIVE POLICE (Auto Containment)</option>
      </select>
      <button class="primary" onclick="compileSparring()">⚡ Compile Sparring → Immunity</button>
      <button class="success" onclick="verifyFixes()">✅ Verifikasi replay</button>
      <button onclick="refreshAll()">↻ Refresh</button>
    </div>
  </header>

  <main>
    <section class="stats" id="statsBar"></section>
    <!-- RADAR -->

    <div class="grid-2">
      <section class="panel">
        <h2>
          <span>🚨 Police Decision Cards (Saran & Containment TKP)</span>
          <span class="muted" id="cardCount">Memuat</span>
        </h2>
        <div id="decisionCards"><p class="muted">Mengambil laporan dari Control API…</p></div>
      </section>

      <div style="display:grid; gap:20px; align-content:start;">
        <section class="panel">
          <h2>🤖 Autobot AI Brain (Self-Learning Defender)</h2>
          <details id="modelPanel">
            <summary style="cursor:pointer;color:var(--accent)">Pengaturan model</summary>
            <p class="muted" id="modelHint"></p>
            <form id="routingForm">
              <label>Utama<select name="primary"></select></label>
              <label>Skor tinggi<select name="reasoning"></select></label>
              <label>Cadangan<select name="fallback"></select></label>
              <label>Pemeriksa kedua<select name="reviewer"></select></label>
              <label>Ambang skor<input name="threshold" type="number" required min="0" max="100"></label>
              <div class="controls">
                <label style="display:flex;align-items:center"><input name="offline" type="checkbox"> Hanya statistik lokal</label>
                <button class="primary" type="submit">Terapkan</button>
                <button type="button" onclick="routingDirty=false; lastRoutes=''; refreshAll()">Batal</button>
              </div>
            </form>
            <div id="routingMessage" role="status" class="muted"></div>
            <div id="modelMetrics" class="muted"></div>
          </details>
          <div class="controls" style="margin:12px 0">
            <select id="testTarget" aria-label="Model yang diuji"></select>
            <button id="testEngine" type="button" onclick="testEngine()">Uji Autobot</button>
            <span id="testResult" class="muted" role="status"></span>
          </div>
          <div id="autobotBox"><p class="muted">Memuat status Otak AI Autobot...</p></div>
        </section>

        <section class="panel">
          <h2>🥊 Sparring & Verifikasi</h2>
          <div id="sparringBox"><p class="muted">Jalankan ARTEX/Decepticon/Scanner pada mode SPARRING, lalu klik "Compile Sparring → Immunity".</p></div>
        </section>

        <section class="panel">
          <h2>🧱 Active Police Line & Rule tersimpan</h2>
          <div id="policyBox"></div>
        </section>
      </div>
    </div>
  </main>

  <script>
    const viewMode = {};

    async function api(path, opts = {}) {
      const res = await fetch(path, {
        headers: { "Content-Type": "application/json" },
        signal: AbortSignal.timeout(opts.method === "POST" ? 65000 : 8000),
        ...opts,
      });
      if (!res.ok) throw new Error(`Control API HTTP ${res.status}`);
      return res.json();
    }

    const routingForm = document.getElementById("routingForm");
    const routingMessage = document.getElementById("routingMessage");
    let lastRoutes = "", routingDirty = false;
    routingForm.oninput = () => { routingDirty = true; routingMessage.textContent = "Perubahan belum diterapkan"; };
    routingForm.onsubmit = async event => {
      event.preventDefault();
      const changes = Object.fromEntries(new FormData(routingForm));
      changes.threshold = Number(changes.threshold);
      changes.offline = routingForm.elements.offline.checked;
      try {
        const res = await fetch("/api/v1/autobot/models", {
          method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(changes),
          signal: AbortSignal.timeout(8000)
        });
        const data = await res.json();
        if (!res.ok || !data.ok) throw new Error(data.error || "Perubahan gagal");
        routingDirty = false;
        lastRoutes = "";
        routingMessage.textContent = "Berlaku untuk analisis berikutnya sampai server dimulai ulang.";
        await refreshAll();
      } catch (error) {
        routingMessage.textContent = error.message;
      }
    };

    async function testEngine() {
      const button = document.getElementById("testEngine");
      const result = document.getElementById("testResult");
      const model = document.getElementById("testTarget").value;
      button.disabled = true;
      result.textContent = "Menguji data sintetis…";
      try {
        const report = await api("/api/v1/autobot/test", {method:"POST", body: JSON.stringify({model})});
        result.textContent = report.engine ? [report.engine, report.message, report.elapsed_ms + " ms"].join(" · ") : report.message;
      } catch (error) {
        result.textContent = error.message;
      } finally { button.disabled = false; }
    }

    function renderModels(ab) {
      const {models, routes, metrics} = ab.routing;
      const target = document.getElementById("testTarget");
      const choices = routes.offline ? [""] : [routes.primary, ...models.filter(m=>m!==routes.primary)];
      if (target.dataset.choices !== JSON.stringify(choices)) {
        target.dataset.choices = JSON.stringify(choices);
        target.replaceChildren(...choices.map(m=>new Option(m || "Statistik lokal",m)));
      }
      routingForm.style.display = models.length ? "grid" : "none";
      document.getElementById("modelHint").textContent = models.length
        ? "Model memakai provider yang sama. Pilih pemeriksa yang berbeda. Pengaturan ini berlaku sampai restart."
        : "Mode statistik lokal. Atur provider, model utama dan GUARDIAN_LLM_MODELS saat startup untuk memilih model.";
      const key = JSON.stringify([models, routes]);
      if (!routingDirty && key !== lastRoutes) {
        for (const role of ["primary", "reasoning", "fallback", "reviewer"]) {
          const select = routingForm.elements[role];
          select.replaceChildren();
          if (role !== "primary") select.add(new Option("Nonaktif", ""));
          for (const model of models) select.add(new Option(model, model));
          select.value = routes[role];
        }
        routingForm.elements.threshold.value = routes.threshold;
        routingForm.elements.offline.checked = routes.offline;
        lastRoutes = key;
      }
      document.getElementById("modelMetrics").textContent = models.map(m => {
        const info = metrics[m];
        if (info.retry_in_sec) return `${m} · jeda ${info.retry_in_sec} detik · ${info.skipped} panggilan dilewati`;
        return info.calls ? `${m} · terakhir ${info.last_result} · ${info.last_ms} ms · ${info.errors}/${info.calls} gagal`
                          : m + " · belum diuji";
      }).join(String.fromCharCode(10));
    }

    async function labelInsight(id, label) {
      if (label === "false_positive" && !confirm("Tandai salah deteksi dan pindahkan rule Autobot terkait ke shadow?")) return;
      await api("/api/v1/autobot/feedback", {method:"POST", body:JSON.stringify({insight_id:id, label})});
      await refreshAll();
    }

    function escapeText(value) {
      return String(value ?? "").replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
             .replaceAll('"', "&quot;").replaceAll("'", "&#39;");
    }

    async function setMode(mode) {
      await api("/api/v1/policy/mode", { method: "POST", body: JSON.stringify({ mode }) });
      refreshAll();
    }

    async function setAutonomy(autonomy) {
      await api("/api/v1/policy/autonomy", { method: "POST", body: JSON.stringify({ autonomy }) });
      refreshAll();
    }

    async function compileSparring() {
      const res = await api("/api/v1/sparring/compile", { method: "POST", body: JSON.stringify({ switch_to_guard: true }) });
      alert(`Sparring selesai dikompilasi! ${res.findings_count} indikasi, ${res.rules_added} rule baru, ${res.rules_reused} rule digunakan ulang, mode beralih ke ${res.active_mode.toUpperCase()}.`);
      refreshAll();
    }

    async function verifyFixes() {
      const res = await api("/api/v1/sparring/verify", { method: "POST", body: JSON.stringify({}) });
      alert(`Verifikasi replay: ${res.protected_count}/${res.total_findings} replay diblokir oleh rule yang sesuai.`);
      refreshAll();
    }

    async function runAction(cardId, actionType, params) {
      const res = await api("/api/v1/police/actions/execute", {
        method: "POST",
        body: JSON.stringify({ card_id: cardId, action_type: actionType, params }),
      });
      alert(res.action ? res.action.message : JSON.stringify(res));
      refreshAll();
    }

    async function resetContainments() {
      await api("/api/v1/policy/containments/reset", { method: "POST", body: "{}" });
      refreshAll();
    }

    async function toggleAutobot(patch) {
      await api("/api/v1/autobot/config", { method: "POST", body: JSON.stringify(patch) });
      refreshAll();
    }

    async function promoteInsight(insightId, action = "block") {
      const res = await api("/api/v1/autobot/insights/promote", {
        method: "POST",
        body: JSON.stringify({ insight_id: insightId, action }),
      });
      alert(res.ok ? `Rule AI Autobot dipromosikan (${res.status.toUpperCase()})!` : (res.error || JSON.stringify(res)));
      refreshAll();
    }

    async function rollbackInsight(insightId) {
      const res = await api("/api/v1/autobot/insights/rollback", {
        method: "POST",
        body: JSON.stringify({ insight_id: insightId }),
      });
      alert(res.ok ? "Rule AI Autobot berhasil di-rollback!" : (res.error || JSON.stringify(res)));
      refreshAll();
    }

    function toggleView(cardId, mode) {
      viewMode[cardId] = mode;
      refreshAll();
    }

    const dataState = document.getElementById("dataState");
    let refreshId = 0;
    function showError(error) {
      dataState.textContent = `Data belum terverifikasi. ${error.message}. Periksa koneksi dan autentikasi.`;
      const badge = document.getElementById("modeBadge");
      badge.className = "badge b-warn";
      badge.textContent = "DATA LAMA";
    }
    window.addEventListener("unhandledrejection", event => showError(event.reason));

    async function refreshAll() {
      const id = ++refreshId;
      try {
        const [status, cards, sparring] = await Promise.all([
          api("/api/v1/status"), api("/api/v1/police/cards"), api("/api/v1/sparring/status")
        ]);
        if (id !== refreshId) return;
        renderAll(status, cards, sparring);
        dataState.textContent = "Data terakhir " + new Date().toLocaleTimeString();
      } catch (error) {
        if (id === refreshId) showError(error);
      }
    }

    function renderAll(status, cards, sparring) {
      const mode = status.policy.mode;
      document.getElementById("modeSelect").value = mode;
      document.getElementById("autonomySelect").value = status.policy.autonomy;
      const badge = document.getElementById("modeBadge");
      badge.textContent = mode.toUpperCase();
      badge.className = "badge " + (mode === "guard" ? "b-guard" : "b-sparring");

      const s = status.shield_stats;
      document.getElementById("statsBar").innerHTML = `
        <div class="stat"><div class="label">Total Requests</div><div class="val">${s.total_requests}</div></div>
        <div class="stat"><div class="label">Blocked by Shield</div><div class="val" style="color:var(--green)">${s.blocked}</div></div>
        <div class="stat"><div class="label">Sinyal anomali</div><div class="val" style="color:var(--accent)">${s.anomalies_detected || 0}</div></div>
        <div class="stat"><div class="label">AI Tarpit / Labyrinth</div><div class="val" style="color:var(--purple)">${s.tarpitted}</div></div>
        <div class="stat"><div class="label">Canary Traps Hit</div><div class="val" style="color:var(--red)">${s.canary_hits}</div></div>
        <div class="stat"><div class="label">Rule tersimpan</div><div class="val" style="color:var(--yellow)">${status.policy.virtual_patches.length}</div></div>
      `;

      document.getElementById("cardCount").textContent = `${cards.cards.length} laporan`;
      if (!cards.cards.length) {
        document.getElementById("decisionCards").innerHTML = '<p class="muted">Belum ada laporan yang tercatat.</p>';
      } else {
        document.getElementById("decisionCards").innerHTML = cards.cards.map(c => {
          const vm = viewMode[c.id] || "exec";
          const badgeClass = c.status === "contained" ? "b-ok" : "b-warn";
          return `
            <div id="card-${c.id}" class="card ${c.status === "contained" ? "contained" : "crit"}">
              <div style="display:flex; justify-content:space-between; gap:8px; flex-wrap:wrap;">
                <strong>${escapeText(c.title)}</strong>
                <span class="badge ${badgeClass}">${c.verdict_badge} · skor ${c.confidence}/100</span>
              </div>
              <div class="muted" style="margin-top:4px;">Lokasi: <code>${escapeText(c.location)}</code> · Aktor: <code>${escapeText(c.actor_id)}</code> · IP: <code>${escapeText(c.client_ip)}</code></div>
              <div class="tabs">
                <button class="tab-btn" onclick="toggleView('${c.id}','exec')">👤 Bahasa Pemilik</button>
                <button class="tab-btn" onclick="toggleView('${c.id}','tech')">🛠️ Teknis & Bukti</button>
              </div>
              ${vm === "exec" ? `
                <p style="font-size:13px; margin:10px 0 6px;">${escapeText(c.executive_summary)}</p>
                <p class="muted" style="margin:0 0 8px;">⚠️ <strong>Risiko yang perlu diperiksa:</strong> ${escapeText(c.business_risk_10m)}</p>
              ` : `
                <p style="font-size:12px; margin:10px 0 6px;"><strong>Pemeriksaan lanjutan:</strong> ${escapeText(c.negative_control)}</p>
                <p style="font-size:12px; margin:0 0 6px;"><strong>MITRE Chain:</strong> ${c.mitre_chain.map(m => `${escapeText(m.tactic)} (${escapeText(m.technique)})`).join(" → ")}</p>
                <p style="font-size:12px; margin:0 0 6px;"><strong>Perbaikan Permanen:</strong> ${escapeText(c.permanent_fix.code_fix || "-")}</p>
                <pre>${escapeText(JSON.stringify(c.timeline.slice(-4), null, 2))}</pre>
              `}
              <div class="options">
                ${c.options.map(o => `
                  <div class="opt">
                    <div>
                      <div style="font-size:12px; font-weight:700;">Tier ${o.tier}: ${escapeText(o.title)} ${o.recommended ? '<span class="badge b-ok">REKOMENDASI</span>' : ''}</div>
                      <div class="muted">${escapeText(o.description_id)} · <em>Dampak user normal: ${escapeText(o.normal_user_impact)}</em></div>
                    </div>
                    <button class="${o.tier === 3 ? 'danger' : 'primary'}" onclick='runAction("${c.id}", "${o.action_type}", ${escapeText(JSON.stringify(o.params))})'>Eksekusi</button>
                  </div>
                `).join("")}
              </div>
              ${c.executed_actions.length ? `<div class="muted" style="margin-top:8px; color:var(--green);">✅ Aksi dijalankan: ${escapeText(c.executed_actions.map(a => a.message).join(" | "))}</div>` : ""}
            </div>
          `;
        }).join("");
      }

      const ab = status.autobot || {};
      renderModels(ab);
      const abStats = ab.stats || {};
      let abHtml = `
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:6px; margin-bottom:10px;">
          <span class="badge ${ab.enabled && ab.worker_running ? 'b-ok' : 'b-warn'}">${!ab.enabled ? 'PAUSED' : ab.worker_running ? 'WORKER ON' : 'WORKER OFF'} · ${ab.engine || 'statistical_learner'}</span>
          <div style="display:flex; gap:6px;">
            <button onclick='toggleAutobot({shadow_mode: ${!ab.shadow_mode}})'>Shadow: ${ab.shadow_mode ? 'ON' : 'OFF'}</button>
            <button onclick='toggleAutobot({decoy_labyrinth: ${!ab.decoy_labyrinth}})'>Labyrinth: ${ab.decoy_labyrinth ? 'ON' : 'OFF'}</button>
          </div>
        </div>
        <div class="muted" style="margin-bottom:8px;">
          Worker ${ab.workers_alive}/${ab.workers} · P95 analisis ${ab.latency_ms.samples ? ab.latency_ms.p95 + ' ms (' + ab.latency_ms.samples + ' sampel)' : 'belum ada sampel'}<br>
          Salah deteksi dilaporkan: ${ab.feedback.false_positive} dari ${ab.feedback.labeled_rules} rule berlabel · Eskalasi: ${ab.feedback.escalated_endpoints} endpoint<br>
          Antrean: ${ab.queue_depth}/${ab.queue_capacity} · Gagal: ${abStats.jobs_failed} · Antrean penuh: ${abStats.jobs_dropped} ·
          Baselines dipelajari: <strong>${ab.learned_baselines_count || 0}</strong> endpoint ·
          Rule Autobot non-shadow: <strong>${status.policy.virtual_patches.filter(r => r.source === "autobot" && r.enabled && !r.shadow && r.action !== "monitor").length}</strong> ·
          Rule Autobot shadow: <strong>${status.policy.virtual_patches.filter(r => r.source === "autobot" && r.enabled && (r.shadow || r.action === "monitor")).length}</strong> ·
          Kandidat ditolak: <strong>${abStats.rules_rejected_guardrail || 0}</strong>
        </div>
      `;
      if (ab.insights && ab.insights.length) {
        abHtml += ab.insights.slice(0, 6).map(ins => `
          <div class="pill" style="margin-bottom:6px; display:block; border-color:${ins.deployment_status === 'active' ? 'var(--green)' : (ins.deployment_status === 'rejected' ? 'var(--red)' : 'var(--accent)')}">
            <div style="display:flex; justify-content:space-between; gap:6px;">
              <strong>[${escapeText(ins.attack_family.toUpperCase())}] ${escapeText(ins.method)} <code>${escapeText(ins.endpoint)}</code></strong>
              <span class="badge ${ins.deployment_status === 'active' ? 'b-ok' : (ins.deployment_status === 'rejected' ? 'b-crit' : 'b-warn')}">${ins.deployment_status.toUpperCase()}</span>
            </div>
            <div class="muted" style="margin-top:3px;">${escapeText(ins.reasoning_id)}</div>
            ${ins.validation && ins.validation.reason ? `<div class="muted">🧪 ${escapeText(ins.validation.reason)}</div>` : ''}
            <div style="margin-top:6px; display:flex; gap:6px;">
              <div class="muted">${escapeText(ins.engine)} · ${escapeText(ins.validation.review || "tanpa pemeriksa kedua")} · ${escapeText(ins.validation.feedback || "belum dilabeli")}</div>
              ${ins.candidate_rule?.block_regex ? `<button onclick="labelInsight('${ins.id}','false_positive')">Salah deteksi</button>
                <button onclick="labelInsight('${ins.id}','confirmed')">Deteksi benar</button>` : ''}
              ${ins.validation.feedback !== 'false_positive' && (ins.deployment_status === 'proposed'  || ins.deployment_status === 'shadow') && ins.validation && ins.validation.passed ? `<button class="success" onclick="promoteInsight('${ins.id}','block')">⚡ Promote Block</button><button onclick="promoteInsight('${ins.id}','tarpit')">🕸️ Promote Tarpit</button>` : ''}
              ${ins.deployed_rule_id && (ins.deployment_status === 'active' || ins.deployment_status === 'shadow') ? `<button class="danger" onclick="rollbackInsight('${ins.id}')">↩️ Rollback</button>` : ''}
            </div>
          </div>
        `).join("");
      } else {
        abHtml += `<p class="muted">Belum ada hasil analisis yang tercatat.</p>`;
      }
      document.getElementById("autobotBox").innerHTML = abHtml;

      const sp = sparring;
      let spHtml = `<div class="muted">Captures terekam: <strong>${sp.captures_count}</strong> · Indikasi: <strong>${sp.findings.length}</strong></div>`;
      if (sp.findings.length) {
        spHtml += `<div style="margin-top:8px;">` + sp.findings.map(f => `
          <div class="pill" style="margin-bottom:6px; display:block;">
            <strong>[${f.vuln_type.toUpperCase()}]</strong> ${escapeText(f.method)} <code>${escapeText(f.endpoint)}</code> — ${escapeText(f.summary)}
          </div>
        `).join("") + `</div>`;
      }
      if (sp.last_verify && sp.last_verify.results) {
        spHtml += `<h3 style="font-size:13px; margin:12px 0 6px;">Hasil Verifikasi replay (${sp.last_verify.protected_count}/${sp.last_verify.total_findings} Tertahan)</h3>`;
        spHtml += sp.last_verify.results.map(r => `
          <div class="pill" style="margin-bottom:5px; display:block; border-color:${r.protected ? 'var(--green)' : 'var(--red)'}">
            ${r.protected ? '✅' : '❌'} <strong>${r.vuln_type.toUpperCase()}</strong> <code>${escapeText(r.endpoint)}</code>: ${r.before} → ${r.after}
          </div>
        `).join("");
      }
      document.getElementById("sparringBox").innerHTML = spHtml;

      const p = status.policy;
      const hd = status.hardening || {};
      document.getElementById("policyBox").innerHTML = `
        <div class="muted" style="margin-bottom:8px;">
          Policy v${p.version} · Canary Traps: ${p.canary_routes.length} ·
          Control Auth: <strong>${hd.control_auth_enabled ? 'ON 🔒' : 'OFF'}</strong> ·
          Max Body: <strong>${Math.round((hd.max_body_bytes || 1048576) / 1024)} KB</strong> ·
          413 Blocked: <strong>${s.payload_too_large || 0}</strong>
        </div>
        <div class="muted" style="margin-bottom:8px;">Trusted Proxies: <code>${(hd.trusted_proxies || []).join(", ") || "(none — strict direct mode)"}</code></div>
        <div style="margin-bottom:10px;">
          <strong style="font-size:12px;">Virtual Patches (${p.virtual_patches.length}):</strong>
          <div class="pill-list" style="margin-top:4px;">
            ${p.virtual_patches.length ? p.virtual_patches.map(r => `<span class="pill">${escapeText(r.name)} (${escapeText(r.source)})</span>`).join("") : '<span class="muted">Belum ada rule</span>'}
          </div>
        </div>
        <div style="margin-bottom:10px;">
          <strong style="font-size:12px;">Pembatasan tersimpan:</strong>
          <div class="pill-list" style="margin-top:4px;">
            ${Object.keys(p.blocked_ips).map(ip => `<span class="pill">🚫 IP ${escapeText(ip)}</span>`).join("")}
            ${Object.keys(p.tarpitted_ips).map(ip => `<span class="pill">🕸️ Tarpit ${escapeText(ip)}</span>`).join("")}
            ${Object.keys(p.frozen_actors).map(a => `<span class="pill">🧊 Frozen ${escapeText(a)}</span>`).join("")}
            ${Object.keys(p.readonly_actors).map(a => `<span class="pill">👁️ ReadOnly ${escapeText(a)}</span>`).join("")}
            ${Object.keys(p.circuit_breakers).map(cb => `<span class="pill">🔌 CircuitBreaker ${escapeText(cb)}</span>`).join("")}
          </div>
        </div>
        <button onclick="resetContainments()">Reset Containments</button>
      `;
    }

    async function poll() {
      await refreshAll();
      setTimeout(poll, 3000);
    }
    poll();
  </script>
</body>
</html>
""".replace("<!-- RADAR -->", Path(__file__).with_name("radar.html").read_text(encoding="utf-8"))
