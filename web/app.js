(() => {
  "use strict";

  const state = {
    health: null,
    config: null,
    enbs: [],
    ues: [],
    subscribers: [],
    faults: [],
    flows: [],
    pcapActive: [],
    pcapStopped: [],
    events: [],
    selectedSeq: null,
    paused: false,
    ws: null,
    chartHistory: [], // { dlMbps, ulMbps }
    flowRateDrafts: {}, // flow_id -> string draft Mbps
  };

  const MAX_EVENTS = 300;
  const MAX_CHART_POINTS = 60;

  const $ = (id) => document.getElementById(id);

  function escapeHtml(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function toast(msg, kind = "ok") {
    const container = $("toast-container");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    container.appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  async function api(method, path, body) {
    const opts = { method, headers: {} };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    const json = await resp.json().catch(() => null);
    if (!resp.ok || (json && json.code !== 0)) {
      const msg = (json && json.message) || `HTTP ${resp.status}`;
      throw new Error(msg);
    }
    return json ? json.data : null;
  }

  function formatBps(bps) {
    const v = Number(bps || 0);
    if (v >= 1e9) return (v / 1e9).toFixed(2) + " Gbps";
    if (v >= 1e6) return (v / 1e6).toFixed(2) + " Mbps";
    if (v >= 1e3) return (v / 1e3).toFixed(1) + " Kbps";
    return v + " bps";
  }

  function formatUptime(sec) {
    const s = Number(sec || 0);
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const rem = s % 60;
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m ${rem}s`;
    return `${rem}s`;
  }

  function formatTimeNs(ns) {
    if (!ns) return "--:--:--";
    const d = new Date(Number(ns) / 1e6);
    return d.toISOString().slice(11, 23);
  }

  // ---- Tabs ----
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((t) => {
        t.classList.remove("active");
        t.setAttribute("aria-selected", "false");
      });
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      const target = $("panel-" + btn.dataset.tab);
      if (target) target.classList.add("active");
      if (btn.dataset.tab === "traffic") drawChart();
    });
  });

  // ---- Renderers ----
  function renderHeader() {
    if (state.health) {
      $("sys-meta").textContent =
        `v${state.health.version} | ${state.health.os}/${state.health.arch} | SCTP: ${state.health.sctp_backend}`;
      $("kpi-enbs").textContent = state.health.active_enbs;
      $("kpi-ues").textContent = state.health.active_ues;
      $("kpi-uptime").textContent = formatUptime(state.health.uptime_sec);
    }
    const endcCount = state.ues.filter((u) =>
      (u.bearers || []).some((b) => b.is_endc_sgnb)
    ).length;
    $("kpi-endc").textContent = endcCount;
    const enabledFaults = state.faults.filter((f) => f.rule && f.rule.enabled).length;
    $("kpi-faults").textContent = enabledFaults;
    $("kpi-flows").textContent = state.flows.length;
  }

  function renderConfig() {
    if (!state.config) return;
    const sec = state.config.security || {};
    const eea = (sec.ciphering_order || []).join(",");
    const eia = (sec.integrity_order || []).join(",");
    $("sec-current-badge").textContent =
      `${(sec.ciphering_order || [])[0] || "-"} / ${(sec.integrity_order || [])[0] || "-"}`;
    if (document.activeElement !== $("input-eea-order")) $("input-eea-order").value = eea;
    if (document.activeElement !== $("input-eia-order")) $("input-eia-order").value = eia;

    const mme = state.config.mme || {};
    const s1u = state.config.s1_u || {};
    const plmn = mme.plmn
      ? typeof mme.plmn === "string"
        ? mme.plmn
        : `${mme.plmn.mcc}-${mme.plmn.mnc}`
      : "-";
    $("config-summary").innerHTML =
      `MME: <strong>${escapeHtml(mme.name)}</strong> | PLMN: ${escapeHtml(plmn)} | ` +
      `MMEGI: ${escapeHtml(mme.mmegi)} | MMEC: ${escapeHtml(mme.mmec)} | ` +
      `UE Pool: ${escapeHtml(s1u.ue_ipv4_cidr)} | MTU: ${escapeHtml(s1u.mtu)}`;
  }

  function renderEnbs() {
    $("enb-count-badge").textContent = state.enbs.length;
    const tbody = $("enbs-tbody");
    if (!state.enbs.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty">No eNBs connected</td></tr>`;
      return;
    }
    tbody.innerHTML = state.enbs
      .map((enb) => {
        const badgeCls =
          enb.state === "operational"
            ? "badge-ok"
            : enb.state === "connected"
              ? "badge-info"
              : "badge-err";
        return `<tr>
          <td class="mono">${escapeHtml(enb.enb_id)}</td>
          <td>${escapeHtml(enb.enb_name || "-")}</td>
          <td class="mono">${escapeHtml(enb.peer_addr)}</td>
          <td><span class="badge ${badgeCls}">${escapeHtml(enb.state)}</span></td>
          <td class="mono">${escapeHtml((enb.supported_tacs || []).join(", ") || "-")}</td>
          <td class="mono">${escapeHtml(enb.ue_count)}</td>
          <td>
            <div class="btn-row" style="margin-top:0">
              <button class="btn btn-ghost btn-sm" data-enb-reset="${escapeHtml(enb.enb_id)}">S1 Reset</button>
              <button class="btn btn-ghost btn-sm" data-enb-disconnect="${escapeHtml(enb.enb_id)}" data-abort="false">Disconnect</button>
              <button class="btn btn-danger btn-sm" data-enb-disconnect="${escapeHtml(enb.enb_id)}" data-abort="true">Abort</button>
            </div>
          </td>
        </tr>`;
      })
      .join("");
  }

  function renderUes() {
    $("ue-count-badge").textContent = state.ues.length;
    const tbody = $("ues-tbody");
    const tfSelect = $("tf-imsi");
    const prevSelected = tfSelect.value;

    tfSelect.innerHTML =
      `<option value="">-- Manual UL TEID --</option>` +
      state.ues
        .map(
          (u) =>
            `<option value="${escapeHtml(u.imsi)}">${escapeHtml(u.imsi)} (${escapeHtml(
              u.ue_ip || "no IP"
            )})</option>`
        )
        .join("");
    if ([...tfSelect.options].some((o) => o.value === prevSelected)) {
      tfSelect.value = prevSelected;
    }

    if (!state.ues.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty">No UE contexts active</td></tr>`;
      return;
    }

    tbody.innerHTML = state.ues
      .map((ue) => {
        const isEndc = (ue.bearers || []).some((b) => b.is_endc_sgnb);
        const ratBadge = isEndc
          ? `<span class="badge badge-endc">5G EN-DC (SgNB)</span>`
          : ue.dcnr_capable
            ? `<span class="badge badge-info">4G LTE (DCNR)</span>`
            : `<span class="badge badge-neutral">4G LTE</span>`;

        const emmCls =
          ue.emm_state === "registered_connected"
            ? "badge-ok"
            : ue.emm_state === "registered_idle"
              ? "badge-warn"
              : ue.emm_state === "deregistered"
                ? "badge-err"
                : "badge-info";

        const secText = `${ue.ciphering_algo || "-"} / ${ue.integrity_algo || "-"}`;
        const bearersText =
          (ue.bearers || [])
            .map(
              (b) =>
                `EBI ${b.ebi} (QCI ${b.qci}, UL=${b.ul_teid}${
                  b.is_endc_sgnb ? ", SgNB" : ""
                })`
            )
            .join("<br>") || "-";

        return `<tr>
          <td class="mono">${escapeHtml(ue.imsi)}</td>
          <td class="mono">${escapeHtml(ue.enb_id)}<br><span style="color:var(--text-muted)">MME:${escapeHtml(ue.mme_ue_s1ap_id)} eNB:${escapeHtml(ue.enb_ue_s1ap_id)}</span></td>
          <td><span class="badge ${emmCls}">${escapeHtml(ue.emm_state)}</span></td>
          <td>${ratBadge}</td>
          <td class="mono">${escapeHtml(ue.ue_ip || "-")}</td>
          <td class="mono">${escapeHtml(secText)}</td>
          <td class="mono">${bearersText}</td>
          <td>
            <div class="btn-row" style="margin-top:0">
              <button class="btn btn-primary btn-sm" data-ue-add-bearer="${escapeHtml(ue.imsi)}">+ Bearer</button>
              <button class="btn btn-ghost btn-sm" data-ue-action="paging" data-imsi="${escapeHtml(ue.imsi)}">Paging</button>
              <button class="btn btn-ghost btn-sm" data-ue-action="release-context" data-imsi="${escapeHtml(ue.imsi)}">Release</button>
              <button class="btn btn-danger btn-sm" data-ue-action="detach" data-imsi="${escapeHtml(ue.imsi)}">Detach</button>
            </div>
          </td>
        </tr>`;
      })
      .join("");
  }

  function renderSubscribers() {
    $("sub-count-badge").textContent = state.subscribers.length;
    const tbody = $("subs-tbody");
    if (!state.subscribers.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty">No subscribers loaded</td></tr>`;
      return;
    }
    tbody.innerHTML = state.subscribers
      .map(
        (s) => `<tr>
        <td class="mono">${escapeHtml(s.imsi)}</td>
        <td class="mono">${escapeHtml(s.auth_algo)}</td>
        <td class="mono">${escapeHtml(s.sqn)}</td>
        <td class="mono">${escapeHtml(s.apn)}</td>
        <td class="mono">${escapeHtml(s.default_qci)}</td>
        <td class="mono">${escapeHtml(formatBps(s.ue_ambr_dl))} / ${escapeHtml(formatBps(s.ue_ambr_ul))}</td>
        <td>${s.allow_endc ? `<span class="badge badge-endc">Allowed</span>` : `<span class="badge badge-neutral">4G Only</span>`}</td>
        <td><button class="btn btn-danger btn-sm" data-sub-del="${escapeHtml(s.imsi)}">Delete</button></td>
      </tr>`
      )
      .join("");
  }

  function renderPcapSessions() {
    $("pcap-count-badge").textContent = `${state.pcapActive.length} active`;
    const list = $("pcap-sessions-list");
    const chips = [];
    for (const s of state.pcapActive) {
      chips.push(`<div class="pcap-chip">
        <span class="badge badge-ok">REC</span>
        <span>${escapeHtml(s.name)} (${escapeHtml(s.id)}) [${escapeHtml(s.gtpu_mode)}]</span>
        <button class="btn btn-danger btn-sm" data-pcap-stop="${escapeHtml(s.id)}">Stop</button>
        <a class="btn btn-ghost btn-sm" href="/api/v1/pcap/sessions/${encodeURIComponent(s.id)}/download">Download</a>
      </div>`);
    }
    for (const s of state.pcapStopped) {
      chips.push(`<div class="pcap-chip">
        <span class="badge badge-neutral">DONE</span>
        <span>${escapeHtml(s.name)} (${escapeHtml(s.id)}) — ${escapeHtml(s.total_packets)} pkts</span>
        <a class="btn btn-primary btn-sm" href="/api/v1/pcap/sessions/${encodeURIComponent(s.id)}/download">Download .pcapng</a>
      </div>`);
    }
    list.innerHTML =
      chips.join("") || `<span style="color:var(--text-muted);font-size:12px;">No PCAPNG capture sessions running.</span>`;
  }

  function renderSignaling() {
    const imsiFilter = ($("sig-filter-imsi").value || "").trim().toLowerCase();
    const textFilter = ($("sig-filter-text").value || "").trim().toLowerCase();
    const tbody = $("sig-tbody");

    const filtered = state.events.filter((ev) => {
      if (imsiFilter && !(ev.imsi || "").toLowerCase().includes(imsiFilter)) return false;
      if (textFilter) {
        const hay = `${ev.s1ap_procedure || ""} ${ev.nas_msg || ""} ${ev.summary || ""} ${ev.topic || ""}`.toLowerCase();
        if (!hay.includes(textFilter)) return false;
      }
      return true;
    });

    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty">No matching signaling events</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .slice()
      .reverse()
      .map((ev) => {
        const dirCls =
          ev.direction === "UL"
            ? "badge-info"
            : ev.direction === "DL"
              ? "badge-ok"
              : "badge-warn";
        const proc = [ev.s1ap_procedure, ev.nas_msg].filter(Boolean).join(" / ") || ev.topic;
        const selected = ev.seq === state.selectedSeq ? "selected" : "";
        return `<tr class="${selected}" data-ev-seq="${escapeHtml(ev.seq)}">
          <td class="mono">${escapeHtml(ev.seq)}</td>
          <td class="mono">${escapeHtml(formatTimeNs(ev.timestamp_ns))}</td>
          <td><span class="badge ${dirCls}">${escapeHtml(ev.direction)}</span></td>
          <td class="mono">${escapeHtml(ev.layer)}</td>
          <td class="mono">${escapeHtml(ev.enb_id || "-")}</td>
          <td class="mono">${escapeHtml(ev.imsi || "-")}</td>
          <td class="mono">${escapeHtml(proc)}</td>
          <td>${escapeHtml(ev.summary)}</td>
        </tr>`;
      })
      .join("");
  }

  function renderFlows() {
    $("flow-count-badge").textContent = state.flows.length;
    const tbody = $("flows-tbody");
    if (!state.flows.length) {
      tbody.innerHTML = `<tr><td colspan="11" class="empty">No active traffic flows</td></tr>`;
      return;
    }

    const existingRows = [...tbody.querySelectorAll("tr[data-flow-row]")];
    const sameFlowSet =
      existingRows.length === state.flows.length &&
      existingRows.every((row, idx) => row.dataset.flowRow === String(state.flows[idx].flow_id));

    if (sameFlowSet) {
      state.flows.forEach((f, idx) => {
        const row = existingRows[idx];
        const totalExpected = Number(f.rx_packets || 0) + Number(f.lost_packets || 0);
        const lossPct = totalExpected > 0 ? ((f.lost_packets / totalExpected) * 100).toFixed(2) : "0.00";
        const rtt = f.avg_rtt_us >= 1000 ? `${(f.avg_rtt_us / 1000).toFixed(2)} ms` : `${Number(f.avg_rtt_us || 0).toFixed(1)} us`;
        row.querySelector('[data-cell="dl"]').textContent = formatBps(f.dl_bps);
        row.querySelector('[data-cell="ul"]').textContent = formatBps(f.ul_bps);
        row.querySelector('[data-cell="tx"]').textContent = String(f.tx_packets);
        row.querySelector('[data-cell="rx"]').textContent = String(f.rx_packets);
        row.querySelector('[data-cell="loss"]').textContent = `${lossPct}% (${f.lost_packets})`;
        row.querySelector('[data-cell="ooo"]').textContent = `${f.out_of_order_packets} / ${f.duplicate_packets}`;
        row.querySelector('[data-cell="rtt"]').textContent = rtt;
        row.querySelector('[data-cell="sw"]').textContent = String(f.tunnel_switches);
      });
      return;
    }

    tbody.innerHTML = state.flows
      .map((f) => {
        const totalExpected = Number(f.rx_packets || 0) + Number(f.lost_packets || 0);
        const lossPct = totalExpected > 0 ? ((f.lost_packets / totalExpected) * 100).toFixed(2) : "0.00";
        const rtt = f.avg_rtt_us >= 1000 ? `${(f.avg_rtt_us / 1000).toFixed(2)} ms` : `${Number(f.avg_rtt_us || 0).toFixed(1)} us`;
        const draft = state.flowRateDrafts[f.flow_id] ?? "";
        return `<tr data-flow-row="${escapeHtml(f.flow_id)}">
          <td class="mono">#${escapeHtml(f.flow_id)}</td>
          <td class="mono accent-cyan" data-cell="dl">${escapeHtml(formatBps(f.dl_bps))}</td>
          <td class="mono accent-purple" data-cell="ul">${escapeHtml(formatBps(f.ul_bps))}</td>
          <td class="mono" data-cell="tx">${escapeHtml(f.tx_packets)}</td>
          <td class="mono" data-cell="rx">${escapeHtml(f.rx_packets)}</td>
          <td class="mono" data-cell="loss">${escapeHtml(lossPct)}% (${escapeHtml(f.lost_packets)})</td>
          <td class="mono" data-cell="ooo">${escapeHtml(f.out_of_order_packets)} / ${escapeHtml(f.duplicate_packets)}</td>
          <td class="mono" data-cell="rtt">${escapeHtml(rtt)}</td>
          <td class="mono" data-cell="sw">${escapeHtml(f.tunnel_switches)}</td>
          <td>
            <div class="inline-rate-edit">
              <input type="number" class="input-rate" min="0.1" step="0.5" placeholder="Mbps" value="${escapeHtml(draft)}" data-flow-rate-input="${escapeHtml(f.flow_id)}" />
              <button class="btn btn-primary btn-sm" type="button" data-flow-rate-apply="${escapeHtml(f.flow_id)}">Set</button>
            </div>
          </td>
          <td><button class="btn btn-danger btn-sm" data-flow-stop="${escapeHtml(f.flow_id)}">Stop</button></td>
        </tr>`;
      })
      .join("");
  }

  function drawChart() {
    const canvas = $("traffic-chart");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    ctx.strokeStyle = "#1e293b";
    ctx.lineWidth = 1;
    for (let i = 1; i <= 3; i++) {
      const y = (h / 4) * i;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    const pts = state.chartHistory;
    if (!pts.length) {
      ctx.fillStyle = "#64748b";
      ctx.font = "12px monospace";
      ctx.fillText("Waiting for traffic telemetry...", 16, h / 2);
      return;
    }

    const maxMbps = Math.max(
      1,
      ...pts.map((p) => Math.max(p.dlMbps, p.ulMbps))
    );

    const plotLine = (key, color) => {
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.beginPath();
      pts.forEach((p, idx) => {
        const x = pts.length === 1 ? w : (idx / (MAX_CHART_POINTS - 1)) * (w - 20) + 10;
        const y = h - 18 - (p[key] / maxMbps) * (h - 36);
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.stroke();
    };

    plotLine("dlMbps", "#06b6d4");
    plotLine("ulMbps", "#a855f7");

    const latest = pts[pts.length - 1];
    ctx.fillStyle = "#cbd5e1";
    ctx.font = "11px monospace";
    ctx.fillText(
      `Peak: ${maxMbps.toFixed(2)} Mbps | Now DL: ${latest.dlMbps.toFixed(2)} Mbps | UL: ${latest.ulMbps.toFixed(2)} Mbps`,
      10,
      14
    );
  }

  function renderFaults() {
    $("fault-count-badge").textContent = state.faults.length;
    const tbody = $("faults-tbody");
    if (!state.faults.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty">No fault injection rules configured (zero-overhead fast path active)</td></tr>`;
      return;
    }
    tbody.innerHTML = state.faults
      .map((item) => {
        const r = item.rule;
        const matcherSummary = Object.entries(r.matcher || {})
          .filter(([, v]) => v !== null && v !== undefined)
          .map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : v}`)
          .join(", ") || "*";
        const actionSummary = (r.actions || [])
          .map((a) => a.type || JSON.stringify(a))
          .join(", ");
        return `<tr>
          <td class="mono">${escapeHtml(r.id)}</td>
          <td>${r.enabled ? `<span class="badge badge-ok">ENABLED</span>` : `<span class="badge badge-neutral">DISABLED</span>`}</td>
          <td class="mono">${escapeHtml(r.priority)}</td>
          <td class="mono">${escapeHtml(r.hook_point)}</td>
          <td class="mono">${escapeHtml(matcherSummary)}</td>
          <td class="mono">${escapeHtml(actionSummary)}</td>
          <td class="mono">${escapeHtml(item.total_matches)} / <strong>${escapeHtml(item.applied_hits)}</strong></td>
          <td>
            <div class="btn-row" style="margin-top:0">
              <button class="btn btn-ghost btn-sm" data-fault-toggle="${escapeHtml(r.id)}" data-next="${!r.enabled}">
                ${r.enabled ? "Disable" : "Enable"}
              </button>
              <button class="btn btn-danger btn-sm" data-fault-del="${escapeHtml(r.id)}">Delete</button>
            </div>
          </td>
        </tr>`;
      })
      .join("");
  }

  // ---- Data Refresh ----
  async function refreshAll() {
    try {
      const [health, config, enbs, ues, subs, faults, flows, pcapActive] = await Promise.all([
        api("GET", "/api/v1/health"),
        api("GET", "/api/v1/config"),
        api("GET", "/api/v1/enbs"),
        api("GET", "/api/v1/ues"),
        api("GET", "/api/v1/subscribers"),
        api("GET", "/api/v1/faults"),
        api("GET", "/api/v1/traffic/flows"),
        api("GET", "/api/v1/pcap/sessions"),
      ]);
      state.health = health;
      state.config = config;
      state.enbs = enbs || [];
      state.ues = ues || [];
      state.subscribers = subs || [];
      state.faults = faults || [];
      state.flows = flows || [];
      state.pcapActive = pcapActive || [];

      renderHeader();
      renderConfig();
      renderEnbs();
      renderUes();
      renderSubscribers();
      renderFaults();
      renderFlows();
      renderPcapSessions();
    } catch (err) {
      toast(`Refresh failed: ${err.message}`, "err");
    }
  }

  // ---- WebSocket Stream ----
  function connectWs() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const url = `${proto}//${location.host}/api/v1/ws/events?topics=all`;
    const dot = $("ws-dot");
    dot.className = "brand-dot";

    const ws = new WebSocket(url);
    state.ws = ws;

    ws.onopen = () => {
      dot.className = "brand-dot connected";
      dot.title = "WebSocket Connected";
    };

    ws.onclose = () => {
      dot.className = "brand-dot disconnected";
      dot.title = "WebSocket Reconnecting...";
      setTimeout(connectWs, 2000);
    };

    ws.onmessage = (msg) => {
      let ev;
      try {
        ev = JSON.parse(msg.data);
      } catch {
        return;
      }
      if (ev.topic === "traffic" && Array.isArray(ev.flows)) {
        state.flows = ev.flows;
        const dlMbps = ev.flows.reduce((a, f) => a + Number(f.dl_bps || 0), 0) / 1e6;
        const ulMbps = ev.flows.reduce((a, f) => a + Number(f.ul_bps || 0), 0) / 1e6;
        state.chartHistory.push({ dlMbps, ulMbps });
        if (state.chartHistory.length > MAX_CHART_POINTS) state.chartHistory.shift();
        renderHeader();
        renderFlows();
        drawChart();
        return;
      }

      if (!state.paused) {
        state.events.push(ev);
        if (state.events.length > MAX_EVENTS) state.events.shift();
        renderSignaling();
      }
    };
  }

  // ---- Event Handlers ----
  $("btn-refresh").addEventListener("click", refreshAll);

  $("btn-save-security").addEventListener("click", async () => {
    try {
      const ciphering_order = $("input-eea-order").value.split(",").map((s) => s.trim()).filter(Boolean);
      const integrity_order = $("input-eia-order").value.split(",").map((s) => s.trim()).filter(Boolean);
      await api("PATCH", "/api/v1/config/security", { ciphering_order, integrity_order });
      toast("Security algorithm order updated");
      refreshAll();
    } catch (err) {
      toast(err.message, "err");
    }
  });

  $("btn-preset-eea0").addEventListener("click", () => {
    $("input-eea-order").value = "EEA0,EEA2,EEA1,EEA3";
    $("input-eia-order").value = "EIA2,EIA1,EIA3,EIA0";
    $("btn-save-security").click();
  });

  $("btn-preset-eea2").addEventListener("click", () => {
    $("input-eea-order").value = "EEA2,EEA1,EEA3,EEA0";
    $("input-eia-order").value = "EIA2,EIA1,EIA3,EIA0";
    $("btn-save-security").click();
  });

  $("btn-toggle-add-sub").addEventListener("click", () => {
    $("add-sub-box").classList.toggle("hidden");
  });

  $("btn-submit-sub").addEventListener("click", async () => {
    try {
      const imsi = $("sub-imsi").value.trim();
      if (!imsi) throw new Error("IMSI is required");
      await api("PUT", `/api/v1/subscribers/${encodeURIComponent(imsi)}`, {
        auth_algo: $("sub-algo").value,
        k: $("sub-k").value.trim(),
        opc: $("sub-opc").value.trim() || null,
        apn: $("sub-apn").value.trim(),
        ue_ambr_dl: Number($("sub-ambr-dl").value),
        ue_ambr_ul: Number($("sub-ambr-ul").value),
        allow_endc: $("sub-endc").checked,
      });
      toast(`Subscriber ${imsi} saved`);
      $("add-sub-box").classList.add("hidden");
      refreshAll();
    } catch (err) {
      toast(err.message, "err");
    }
  });

  document.body.addEventListener("input", (e) => {
    const rateInput = e.target.closest("[data-flow-rate-input]");
    if (rateInput) {
      state.flowRateDrafts[rateInput.dataset.flowRateInput] = rateInput.value;
    }
  });

  document.body.addEventListener("click", async (e) => {
    const enbReset = e.target.closest("[data-enb-reset]");
    if (enbReset) {
      const id = enbReset.dataset.enbReset;
      try {
        await api("POST", `/api/v1/enbs/${encodeURIComponent(id)}/reset`);
        toast(`S1 Reset sent to ${id}`);
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
      return;
    }

    const enbDisconnect = e.target.closest("[data-enb-disconnect]");
    if (enbDisconnect) {
      const id = enbDisconnect.dataset.enbDisconnect;
      const abort = enbDisconnect.dataset.abort !== "false";
      try {
        await api("POST", `/api/v1/enbs/${encodeURIComponent(id)}/disconnect`, { abort });
        toast(`${abort ? "SCTP Abort" : "SCTP Shutdown"} sent to ${id}`);
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
      return;
    }

    const ueAddBearer = e.target.closest("[data-ue-add-bearer]");
    if (ueAddBearer) {
      const imsi = ueAddBearer.dataset.ueAddBearer;
      const qci = Number($("ue-bearer-qci")?.value || 1);
      const body = qci === 1
        ? { qci, gbr_dl: 64000, gbr_ul: 64000, mbr_dl: 128000, mbr_ul: 128000 }
        : { qci };
      try {
        const res = await api("POST", `/api/v1/ues/${encodeURIComponent(imsi)}/bearers`, body);
        toast(`Dedicated bearer EBI ${res.ebi} (QCI ${res.qci}) setup sent for ${imsi}`);
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
      return;
    }

    const ueBtn = e.target.closest("[data-ue-action]");
    if (ueBtn) {
      const action = ueBtn.dataset.ueAction;
      const imsi = ueBtn.dataset.imsi;
      try {
        await api("POST", `/api/v1/ues/${encodeURIComponent(imsi)}/${action}`, {});
        toast(`Triggered ${action} for ${imsi}`);
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
      return;
    }

    const subDel = e.target.closest("[data-sub-del]");
    if (subDel) {
      const imsi = subDel.dataset.subDel;
      try {
        await api("DELETE", `/api/v1/subscribers/${encodeURIComponent(imsi)}`);
        toast(`Deleted subscriber ${imsi}`);
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
      return;
    }

    const pcapStop = e.target.closest("[data-pcap-stop]");
    if (pcapStop) {
      const id = pcapStop.dataset.pcapStop;
      const activeMeta = state.pcapActive.find((s) => s.id === id);
      try {
        const stats = await api("POST", `/api/v1/pcap/sessions/${encodeURIComponent(id)}/stop`);
        const total = (stats.s1ap_packets || 0) + (stats.plain_nas_packets || 0) + (stats.gtpu_packets || 0);
        state.pcapStopped.unshift({
          id,
          name: activeMeta ? activeMeta.name : id,
          total_packets: total,
        });
        toast(`Stopped capture ${id} (${total} packets flushed)`);
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
      return;
    }

    const evRow = e.target.closest("[data-ev-seq]");
    if (evRow) {
      const seq = Number(evRow.dataset.evSeq);
      state.selectedSeq = seq;
      const ev = state.events.find((item) => item.seq === seq);
      if (ev) {
        $("sig-detail-json").textContent = JSON.stringify(ev, null, 2);
      }
      renderSignaling();
      return;
    }

    const flowRateApply = e.target.closest("[data-flow-rate-apply]");
    if (flowRateApply) {
      const fid = flowRateApply.dataset.flowRateApply;
      const input = document.querySelector(`[data-flow-rate-input="${CSS.escape(fid)}"]`);
      const mbps = Number(input ? input.value : NaN);
      if (!Number.isFinite(mbps) || mbps <= 0) {
        toast("Enter a positive rate in Mbps", "err");
        return;
      }
      try {
        await api("PATCH", `/api/v1/traffic/flows/${encodeURIComponent(fid)}`, {
          rate_mbps: mbps,
        });
        state.flowRateDrafts[fid] = String(mbps);
        toast(`Updated flow #${fid} live rate to ${mbps} Mbps`);
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
      return;
    }

    const flowStop = e.target.closest("[data-flow-stop]");
    if (flowStop) {
      const fid = flowStop.dataset.flowStop;
      try {
        await api("DELETE", `/api/v1/traffic/flows/${encodeURIComponent(fid)}`);
        delete state.flowRateDrafts[fid];
        toast(`Stopped traffic flow #${fid}`);
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
      return;
    }

    const faultToggle = e.target.closest("[data-fault-toggle]");
    if (faultToggle) {
      const id = faultToggle.dataset.faultToggle;
      const enabled = faultToggle.dataset.next === "true";
      try {
        await api("PATCH", `/api/v1/faults/${encodeURIComponent(id)}`, { enabled });
        toast(`Rule ${id} ${enabled ? "enabled" : "disabled"}`);
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
      return;
    }

    const faultDel = e.target.closest("[data-fault-del]");
    if (faultDel) {
      const id = faultDel.dataset.faultDel;
      try {
        await api("DELETE", `/api/v1/faults/${encodeURIComponent(id)}`);
        toast(`Deleted fault rule ${id}`);
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    }
  });

  // ---- PCAP Start ----
  $("btn-pcap-start").addEventListener("click", async () => {
    try {
      const name = $("pcap-name").value.trim() || "live_capture";
      const gtpu_mode = $("pcap-gtpu-mode").value;
      const info = await api("POST", "/api/v1/pcap/sessions", {
        name,
        gtpu_mode,
        gtpu_sample_rate: 100,
      });
      toast(`Started PCAPNG session ${info.id}`);
      refreshAll();
    } catch (err) {
      toast(err.message, "err");
    }
  });

  // ---- Signaling Filters ----
  $("sig-filter-imsi").addEventListener("input", renderSignaling);
  $("sig-filter-text").addEventListener("input", renderSignaling);
  $("btn-sig-pause").addEventListener("click", () => {
    state.paused = !state.paused;
    $("btn-sig-pause").textContent = state.paused ? "Resume" : "Pause";
  });
  $("btn-sig-clear").addEventListener("click", () => {
    state.events = [];
    state.selectedSeq = null;
    $("sig-detail-json").textContent = "Click any signaling event row to inspect fields and raw hex PDU.";
    renderSignaling();
  });

  // ---- Traffic Start ----
  $("btn-tf-start").addEventListener("click", async () => {
    try {
      const imsi = $("tf-imsi").value.trim() || null;
      const teidVal = $("tf-teid").value.trim();
      const target_ul_teid = teidVal ? Number(teidVal) : null;
      const protocol = $("tf-proto").value;
      const modeKind = $("tf-mode").value;
      const bps = Math.round(Number($("tf-mbps").value || 10) * 1e6);
      const rate_mode =
        modeKind === "Cbr"
          ? { Cbr: { bps } }
          : modeKind === "Burst"
            ? { Burst: { peak_bps: bps, on_ms: 200, off_ms: 200 } }
            : "MaxRate";
      const durVal = $("tf-duration").value.trim();
      const payload = {
        imsi,
        target_ul_teid,
        protocol,
        payload_size: Number($("tf-size").value || 1200),
        rate_mode,
        duration_ms: durVal ? Number(durVal) : null,
        echo_loopback: $("tf-echo").checked,
      };
      const res = await api("POST", "/api/v1/traffic/flows", payload);
      toast(`Started traffic flow #${res.flow_id}`);
      refreshAll();
    } catch (err) {
      toast(err.message, "err");
    }
  });

  // ---- Fault Presets & Custom ----
  const FAULT_PRESETS = {
    auth_bad_mac: {
      id: "preset-auth-bad-mac",
      enabled: true,
      priority: 100,
      hook_point: "dl_typed_s1ap",
      matcher: { nas_msg_type: 0x52 },
      actions: [{ type: "auth_bad_mac" }],
    },
    nas_bad_mac: {
      id: "preset-nas-bad-mac",
      enabled: true,
      priority: 90,
      hook_point: "dl_typed_s1ap",
      matcher: {},
      actions: [{ type: "nas_bad_mac" }],
    },
    s1setup_delay: {
      id: "preset-s1setup-delay-2s",
      enabled: true,
      priority: 80,
      hook_point: "dl_typed_s1ap",
      matcher: { s1ap_procedure_code: 17 },
      actions: [{ type: "delay_ms", min: 2000, max: 2000 }],
    },
    reject_endc: {
      id: "preset-reject-endc-mod",
      enabled: true,
      priority: 100,
      hook_point: "dl_typed_s1ap",
      matcher: { s1ap_procedure_code: 50 },
      actions: [
        { type: "replace_s1ap_cause", cause: { RadioNetwork: "RadioResourcesNotAvailable" } },
      ],
    },
    drop_icsr_once: {
      id: "preset-drop-icsr-hit1",
      enabled: true,
      priority: 100,
      hook_point: "dl_raw_s1ap",
      matcher: { s1ap_procedure_code: 9, nth_hit: { from: 1, to: 1 } },
      actions: [{ type: "drop" }],
    },
    sctp_abort: {
      id: "preset-force-sctp-abort",
      enabled: true,
      priority: 200,
      hook_point: "transport",
      matcher: { nth_hit: { from: 1, to: 1 } },
      actions: [{ type: "force_sctp_abort" }],
    },
  };

  document.querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const rule = FAULT_PRESETS[btn.dataset.preset];
      if (!rule) return;
      try {
        await api("POST", "/api/v1/faults", rule);
        toast(`Installed fault preset: ${rule.id}`);
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  });

  $("custom-fault-json").value = JSON.stringify(FAULT_PRESETS.s1setup_delay, null, 2);

  $("btn-toggle-custom-fault").addEventListener("click", () => {
    $("custom-fault-box").classList.toggle("hidden");
  });

  $("btn-submit-custom-fault").addEventListener("click", async () => {
    try {
      const rule = JSON.parse($("custom-fault-json").value);
      await api("POST", "/api/v1/faults", rule);
      toast(`Upserted rule: ${rule.id}`);
      $("custom-fault-box").classList.add("hidden");
      refreshAll();
    } catch (err) {
      toast(err.message, "err");
    }
  });

  $("btn-fault-clear").addEventListener("click", async () => {
    try {
      await api("DELETE", "/api/v1/faults");
      toast("Cleared all fault rules");
      refreshAll();
    } catch (err) {
      toast(err.message, "err");
    }
  });

  // ---- Boot ----
  refreshAll();
  connectWs();
  setInterval(refreshAll, 3000);
})();
