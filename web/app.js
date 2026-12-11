(() => {
  "use strict";

  const i18n = window.MmeI18n;
  const t = (key, params) => (i18n ? i18n.t(key, params) : key);
  const THEME_STORAGE_KEY = "mme_ui_theme";

  const ICON_SUN =
    '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"></circle>' +
    '<path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"></path></svg>';
  const ICON_MOON =
    '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path></svg>';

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
    wsStatus: "connecting", // "connecting" | "connected" | "disconnected"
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
      const msg = (json && json.message) || t("error.http_status", { status: resp.status });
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
    if (h > 0) return t("time.hm", { h, m });
    if (m > 0) return t("time.ms", { m, s: rem });
    return t("time.s", { s: rem });
  }

  function formatTimeNs(ns) {
    if (!ns) return "--:--:--";
    const d = new Date(Number(ns) / 1e6);
    return d.toISOString().slice(11, 23);
  }

  function translateMapped(prefix, raw) {
    if (!raw) return "-";
    const key = `${prefix}.${raw}`;
    if (i18n && i18n.hasKey(key)) {
      return t(key);
    }
    return String(raw);
  }

  function translateUeAction(action) {
    const normalized = String(action || "").replace(/-/g, "_");
    return translateMapped("ues.action_name", normalized);
  }

  // ---- Theme Switcher ----
  function getTheme() {
    return document.documentElement.dataset.theme === "light" ? "light" : "dark";
  }

  function updateThemeToggleUi() {
    const theme = getTheme();
    const btn = $("btn-theme-toggle");
    const iconEl = $("theme-icon");
    const labelEl = $("theme-label");
    if (iconEl) {
      iconEl.innerHTML = theme === "light" ? ICON_SUN : ICON_MOON;
    }
    if (labelEl) {
      labelEl.textContent = theme === "light" ? t("theme.light") : t("theme.dark");
    }
    if (btn) {
      btn.title = theme === "light" ? t("theme.to_dark_title") : t("theme.to_light_title");
    }
  }

  function setTheme(theme) {
    const next = theme === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem(THEME_STORAGE_KEY, next);
    } catch (_) {
      // Ignore storage errors.
    }
    updateThemeToggleUi();
    drawChart();
  }

  // ---- Language Switcher ----
  function updateLangToggleUi() {
    const activeLang = i18n ? i18n.getLang() : "zh-CN";
    document.querySelectorAll("[data-lang-btn]").forEach((btn) => {
      const isCurrent = btn.dataset.langBtn === activeLang;
      btn.classList.toggle("active", isCurrent);
      btn.setAttribute("aria-pressed", isCurrent ? "true" : "false");
    });
  }

  function updateWsDotUi() {
    const dot = $("ws-dot");
    if (!dot) return;
    if (state.wsStatus === "connected") {
      dot.className = "brand-dot connected";
      dot.title = t("ws.connected");
    } else if (state.wsStatus === "disconnected") {
      dot.className = "brand-dot disconnected";
      dot.title = t("ws.reconnecting");
    } else {
      dot.className = "brand-dot";
      dot.title = t("ws.connecting");
    }
  }

  function updateSignalingControlsUi() {
    const pauseBtn = $("btn-sig-pause");
    if (pauseBtn) {
      pauseBtn.textContent = state.paused ? t("sig.btn_resume") : t("sig.btn_pause");
    }
    if (state.selectedSeq === null) {
      const detail = $("sig-detail-json");
      if (detail) detail.textContent = t("sig.inspector_hint");
    }
  }

  function rerenderLocalizedViews() {
    updateLangToggleUi();
    updateThemeToggleUi();
    updateWsDotUi();
    updateSignalingControlsUi();
    renderHeader();
    renderConfig();
    renderEnbs();
    renderUes();
    renderSubscribers();
    renderPcapSessions();
    renderSignaling();
    renderFlows(true);
    renderFaults();
    drawChart();
  }

  // ---- Tabs ----
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((tabEl) => {
        tabEl.classList.remove("active");
        tabEl.setAttribute("aria-selected", "false");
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
      $("sys-meta").textContent = t("header.sys_meta", {
        version: state.health.version,
        os: state.health.os,
        arch: state.health.arch,
        backend: state.health.sctp_backend,
      });
      $("kpi-enbs").textContent = state.health.active_enbs;
      $("kpi-ues").textContent = state.health.active_ues;
      $("kpi-uptime").textContent = formatUptime(state.health.uptime_sec);
    } else {
      $("sys-meta").textContent = t("header.connecting");
      $("kpi-uptime").textContent = formatUptime(0);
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
      `${escapeHtml(t("config.label.mme"))}: <strong>${escapeHtml(mme.name)}</strong> | ` +
      `${escapeHtml(t("config.label.plmn"))}: ${escapeHtml(plmn)} | ` +
      `${escapeHtml(t("config.label.mmegi"))}: ${escapeHtml(mme.mmegi)} | ` +
      `${escapeHtml(t("config.label.mmec"))}: ${escapeHtml(mme.mmec)} | ` +
      `${escapeHtml(t("config.label.ue_pool"))}: ${escapeHtml(s1u.ue_ipv4_cidr)} | ` +
      `${escapeHtml(t("config.label.mtu"))}: ${escapeHtml(s1u.mtu)}`;
  }

  function renderEnbs() {
    $("enb-count-badge").textContent = state.enbs.length;
    const tbody = $("enbs-tbody");
    if (!state.enbs.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty">${escapeHtml(t("enbs.empty"))}</td></tr>`;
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
        const stateLabel = translateMapped("enbs.state", enb.state);
        return `<tr>
          <td class="mono">${escapeHtml(enb.enb_id)}</td>
          <td>${escapeHtml(enb.enb_name || "-")}</td>
          <td class="mono">${escapeHtml(enb.peer_addr)}</td>
          <td><span class="badge ${badgeCls}">${escapeHtml(stateLabel)}</span></td>
          <td class="mono">${escapeHtml((enb.supported_tacs || []).join(", ") || "-")}</td>
          <td class="mono">${escapeHtml(enb.ue_count)}</td>
          <td>
            <div class="btn-row btn-row-tight">
              <button class="btn btn-ghost btn-sm" data-enb-reset="${escapeHtml(enb.enb_id)}">${escapeHtml(t("enbs.action.reset"))}</button>
              <button class="btn btn-ghost btn-sm" data-enb-disconnect="${escapeHtml(enb.enb_id)}" data-abort="false">${escapeHtml(t("enbs.action.disconnect"))}</button>
              <button class="btn btn-danger btn-sm" data-enb-disconnect="${escapeHtml(enb.enb_id)}" data-abort="true">${escapeHtml(t("enbs.action.abort"))}</button>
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
      `<option value="">${escapeHtml(t("traffic.form.manual_teid_opt"))}</option>` +
      state.ues
        .map(
          (u) =>
            `<option value="${escapeHtml(u.imsi)}">${escapeHtml(u.imsi)} (${escapeHtml(
              u.ue_ip || t("ues.no_ip")
            )})</option>`
        )
        .join("");
    if ([...tfSelect.options].some((o) => o.value === prevSelected)) {
      tfSelect.value = prevSelected;
    }

    if (!state.ues.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty">${escapeHtml(t("ues.empty"))}</td></tr>`;
      return;
    }

    tbody.innerHTML = state.ues
      .map((ue) => {
        const isEndc = (ue.bearers || []).some((b) => b.is_endc_sgnb);
        const ratBadge = isEndc
          ? `<span class="badge badge-endc">${escapeHtml(t("ues.rat.endc"))}</span>`
          : ue.dcnr_capable
            ? `<span class="badge badge-info">${escapeHtml(t("ues.rat.lte_dcnr"))}</span>`
            : `<span class="badge badge-neutral">${escapeHtml(t("ues.rat.lte"))}</span>`;

        const emmCls =
          ue.emm_state === "registered_connected"
            ? "badge-ok"
            : ue.emm_state === "registered_idle"
              ? "badge-warn"
              : ue.emm_state === "deregistered"
                ? "badge-err"
                : "badge-info";
        const emmLabel = translateMapped("ues.emm", ue.emm_state);

        const secText = `${ue.ciphering_algo || "-"} / ${ue.integrity_algo || "-"}`;
        const bearersText =
          (ue.bearers || [])
            .map(
              (b) =>
                `EBI ${escapeHtml(b.ebi)} (QCI ${escapeHtml(b.qci)}, UL=${escapeHtml(b.ul_teid)}${
                  b.is_endc_sgnb ? ", SgNB" : ""
                })`
            )
            .join("<br>") || "-";

        return `<tr>
          <td class="mono">${escapeHtml(ue.imsi)}</td>
          <td class="mono">${escapeHtml(ue.enb_id)}<br><span class="sub-meta">MME:${escapeHtml(ue.mme_ue_s1ap_id)} eNB:${escapeHtml(ue.enb_ue_s1ap_id)}</span></td>
          <td><span class="badge ${emmCls}">${escapeHtml(emmLabel)}</span></td>
          <td>${ratBadge}</td>
          <td class="mono">${escapeHtml(ue.ue_ip || "-")}</td>
          <td class="mono">${escapeHtml(secText)}</td>
          <td class="mono">${bearersText}</td>
          <td>
            <div class="btn-row btn-row-tight">
              <button class="btn btn-primary btn-sm" data-ue-add-bearer="${escapeHtml(ue.imsi)}">${escapeHtml(t("ues.action.add_bearer"))}</button>
              <button class="btn btn-ghost btn-sm" data-ue-action="paging" data-imsi="${escapeHtml(ue.imsi)}">${escapeHtml(t("ues.action.paging"))}</button>
              <button class="btn btn-ghost btn-sm" data-ue-action="release-context" data-imsi="${escapeHtml(ue.imsi)}">${escapeHtml(t("ues.action.release"))}</button>
              <button class="btn btn-danger btn-sm" data-ue-action="detach" data-imsi="${escapeHtml(ue.imsi)}">${escapeHtml(t("ues.action.detach"))}</button>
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
      tbody.innerHTML = `<tr><td colspan="8" class="empty">${escapeHtml(t("subs.empty"))}</td></tr>`;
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
        <td>${s.allow_endc ? `<span class="badge badge-endc">${escapeHtml(t("subs.endc.allowed"))}</span>` : `<span class="badge badge-neutral">${escapeHtml(t("subs.endc.lte_only"))}</span>`}</td>
        <td><button class="btn btn-danger btn-sm" data-sub-del="${escapeHtml(s.imsi)}">${escapeHtml(t("subs.action.delete"))}</button></td>
      </tr>`
      )
      .join("");
  }

  function renderPcapSessions() {
    $("pcap-count-badge").textContent = t("pcap.active_badge", { count: state.pcapActive.length });
    const list = $("pcap-sessions-list");
    const chips = [];
    for (const s of state.pcapActive) {
      const modeLabel = translateMapped("pcap.gtpu_short", s.gtpu_mode);
      chips.push(`<div class="pcap-chip">
        <span class="badge badge-ok">${escapeHtml(t("pcap.badge.rec"))}</span>
        <span>${escapeHtml(s.name)} (${escapeHtml(s.id)}) [${escapeHtml(modeLabel)}]</span>
        <button class="btn btn-danger btn-sm" data-pcap-stop="${escapeHtml(s.id)}">${escapeHtml(t("pcap.btn_stop"))}</button>
        <a class="btn btn-ghost btn-sm" href="/api/v1/pcap/sessions/${encodeURIComponent(s.id)}/download">${escapeHtml(t("pcap.btn_download"))}</a>
      </div>`);
    }
    for (const s of state.pcapStopped) {
      const pktText = t("pcap.pkts_count", { count: s.total_packets });
      chips.push(`<div class="pcap-chip">
        <span class="badge badge-neutral">${escapeHtml(t("pcap.badge.done"))}</span>
        <span>${escapeHtml(s.name)} (${escapeHtml(s.id)}) — ${escapeHtml(pktText)}</span>
        <a class="btn btn-primary btn-sm" href="/api/v1/pcap/sessions/${encodeURIComponent(s.id)}/download">${escapeHtml(t("pcap.btn_download_pcapng"))}</a>
      </div>`);
    }
    list.innerHTML =
      chips.join("") || `<span class="pcap-empty">${escapeHtml(t("pcap.empty"))}</span>`;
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
      const emptyKey = state.events.length === 0 && !imsiFilter && !textFilter
        ? "sig.empty_waiting"
        : "sig.empty_no_match";
      tbody.innerHTML = `<tr><td colspan="8" class="empty">${escapeHtml(t(emptyKey))}</td></tr>`;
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

  function renderFlows(forceRebuild = false) {
    $("flow-count-badge").textContent = state.flows.length;
    const tbody = $("flows-tbody");
    if (!state.flows.length) {
      tbody.innerHTML = `<tr><td colspan="11" class="empty">${escapeHtml(t("flows.empty"))}</td></tr>`;
      return;
    }

    const existingRows = [...tbody.querySelectorAll("tr[data-flow-row]")];
    const sameFlowSet =
      !forceRebuild &&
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
              <input type="number" class="input-rate" min="0.1" step="0.5" placeholder="${escapeHtml(t("flows.rate_placeholder"))}" value="${escapeHtml(draft)}" data-flow-rate-input="${escapeHtml(f.flow_id)}" />
              <button class="btn btn-primary btn-sm" type="button" data-flow-rate-apply="${escapeHtml(f.flow_id)}">${escapeHtml(t("flows.btn_set"))}</button>
            </div>
          </td>
          <td><button class="btn btn-danger btn-sm" data-flow-stop="${escapeHtml(f.flow_id)}">${escapeHtml(t("flows.btn_stop"))}</button></td>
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

    const styles = getComputedStyle(document.documentElement);
    const bgColor = styles.getPropertyValue("--chart-bg").trim() || "#0b1120";
    const gridColor = styles.getPropertyValue("--chart-grid").trim() || "#1e293b";
    const textColor = styles.getPropertyValue("--chart-text").trim() || "#cbd5e1";
    const mutedColor = styles.getPropertyValue("--chart-muted").trim() || "#94a3b8";
    const dlColor = styles.getPropertyValue("--chart-dl").trim() || "#06b6d4";
    const dlFill = styles.getPropertyValue("--chart-dl-fill").trim() || "rgba(6, 182, 212, 0.12)";
    const ulColor = styles.getPropertyValue("--chart-ul").trim() || "#a855f7";
    const ulFill = styles.getPropertyValue("--chart-ul-fill").trim() || "rgba(168, 85, 247, 0.12)";
    const fontMono = styles.getPropertyValue("--mono").trim() || "monospace";

    ctx.fillStyle = bgColor;
    ctx.fillRect(0, 0, w, h);

    ctx.strokeStyle = gridColor;
    ctx.lineWidth = 1;
    for (let i = 1; i <= 3; i++) {
      const y = Math.round((h / 4) * i) + 0.5;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    const pts = state.chartHistory;
    if (!pts.length) {
      ctx.fillStyle = mutedColor;
      ctx.font = `12px ${fontMono}`;
      ctx.fillText(t("chart.waiting"), 16, h / 2);
      return;
    }

    const maxMbps = Math.max(
      1,
      ...pts.map((p) => Math.max(p.dlMbps, p.ulMbps))
    );

    const padTop = 24;
    const padBottom = 16;
    const padX = 10;
    const plotH = h - padTop - padBottom;

    const plotSeries = (key, strokeColor, fillColor) => {
      const coords = pts.map((p, idx) => {
        const x = pts.length === 1 ? w - padX : (idx / (MAX_CHART_POINTS - 1)) * (w - padX * 2) + padX;
        const y = h - padBottom - (p[key] / maxMbps) * plotH;
        return { x, y };
      });

      if (coords.length > 1) {
        ctx.fillStyle = fillColor;
        ctx.beginPath();
        ctx.moveTo(coords[0].x, h - padBottom);
        coords.forEach((pt) => ctx.lineTo(pt.x, pt.y));
        ctx.lineTo(coords[coords.length - 1].x, h - padBottom);
        ctx.closePath();
        ctx.fill();
      }

      ctx.strokeStyle = strokeColor;
      ctx.lineWidth = 2;
      ctx.beginPath();
      coords.forEach((pt, idx) => {
        if (idx === 0) ctx.moveTo(pt.x, pt.y);
        else ctx.lineTo(pt.x, pt.y);
      });
      ctx.stroke();
    };

    plotSeries("dlMbps", dlColor, dlFill);
    plotSeries("ulMbps", ulColor, ulFill);

    const latest = pts[pts.length - 1];
    ctx.fillStyle = textColor;
    ctx.font = `11px ${fontMono}`;
    ctx.fillText(
      t("chart.status_line", {
        peak: maxMbps.toFixed(2),
        dl: latest.dlMbps.toFixed(2),
        ul: latest.ulMbps.toFixed(2),
      }),
      10,
      15
    );
  }

  function renderFaults() {
    $("fault-count-badge").textContent = state.faults.length;
    const tbody = $("faults-tbody");
    if (!state.faults.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty">${escapeHtml(t("faults.empty"))}</td></tr>`;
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
          <td>${r.enabled ? `<span class="badge badge-ok">${escapeHtml(t("faults.status.enabled"))}</span>` : `<span class="badge badge-neutral">${escapeHtml(t("faults.status.disabled"))}</span>`}</td>
          <td class="mono">${escapeHtml(r.priority)}</td>
          <td class="mono">${escapeHtml(r.hook_point)}</td>
          <td class="mono">${escapeHtml(matcherSummary)}</td>
          <td class="mono">${escapeHtml(actionSummary)}</td>
          <td class="mono">${escapeHtml(item.total_matches)} / <strong>${escapeHtml(item.applied_hits)}</strong></td>
          <td>
            <div class="btn-row btn-row-tight">
              <button class="btn btn-ghost btn-sm" data-fault-toggle="${escapeHtml(r.id)}" data-next="${!r.enabled}">
                ${escapeHtml(r.enabled ? t("faults.btn.disable") : t("faults.btn.enable"))}
              </button>
              <button class="btn btn-danger btn-sm" data-fault-del="${escapeHtml(r.id)}">${escapeHtml(t("faults.btn.delete"))}</button>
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
      toast(t("toast.refresh_failed", { error: err.message }), "err");
    }
  }

  // ---- WebSocket Stream ----
  function connectWs() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const url = `${proto}//${location.host}/api/v1/ws/events?topics=all`;
    state.wsStatus = "connecting";
    updateWsDotUi();

    const ws = new WebSocket(url);
    state.ws = ws;

    ws.onopen = () => {
      state.wsStatus = "connected";
      updateWsDotUi();
    };

    ws.onclose = () => {
      state.wsStatus = "disconnected";
      updateWsDotUi();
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

  // ---- Theme & Language Controls ----
  document.querySelectorAll("[data-lang-btn]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (i18n) {
        i18n.setLang(btn.dataset.langBtn);
      }
    });
  });

  const themeBtn = $("btn-theme-toggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      setTheme(getTheme() === "dark" ? "light" : "dark");
    });
  }

  if (i18n) {
    i18n.onChange(() => {
      rerenderLocalizedViews();
    });
  }

  // ---- Event Handlers ----
  $("btn-refresh").addEventListener("click", refreshAll);

  $("btn-save-security").addEventListener("click", async () => {
    try {
      const ciphering_order = $("input-eea-order").value.split(",").map((s) => s.trim()).filter(Boolean);
      const integrity_order = $("input-eia-order").value.split(",").map((s) => s.trim()).filter(Boolean);
      await api("PATCH", "/api/v1/config/security", { ciphering_order, integrity_order });
      toast(t("toast.security_updated"));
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

  const DEFAULT_SUB_OPC = "e8ed289deba952e4283b54e88e6183ca";
  let lastMilenageOpc = $("sub-opc") ? $("sub-opc").value : DEFAULT_SUB_OPC;

  function syncSubscriberAlgoForm() {
    const algoEl = $("sub-algo");
    const opcEl = $("sub-opc");
    if (!algoEl || !opcEl) return;
    if (algoEl.value === "xor") {
      if (opcEl.value.trim()) {
        lastMilenageOpc = opcEl.value.trim();
      }
      opcEl.value = "";
      opcEl.disabled = true;
    } else {
      opcEl.disabled = false;
      if (!opcEl.value.trim()) {
        opcEl.value = lastMilenageOpc || DEFAULT_SUB_OPC;
      }
    }
  }

  if ($("sub-algo")) {
    $("sub-algo").addEventListener("change", syncSubscriberAlgoForm);
    syncSubscriberAlgoForm();
  }

  $("btn-submit-sub").addEventListener("click", async () => {
    try {
      const imsi = $("sub-imsi").value.trim();
      if (!imsi) throw new Error(t("toast.imsi_required"));
      const auth_algo = $("sub-algo").value;
      const payload = {
        auth_algo,
        k: $("sub-k").value.trim(),
        apn: $("sub-apn").value.trim(),
        ue_ambr_dl: Number($("sub-ambr-dl").value),
        ue_ambr_ul: Number($("sub-ambr-ul").value),
        allow_endc: $("sub-endc").checked,
      };
      if (auth_algo !== "xor") {
        payload.opc = $("sub-opc").value.trim() || null;
      }
      await api("PUT", `/api/v1/subscribers/${encodeURIComponent(imsi)}`, payload);
      toast(t("toast.subscriber_saved", { imsi }));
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
        toast(t("toast.enb_reset_sent", { id }));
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
        toast(t(abort ? "toast.enb_abort_sent" : "toast.enb_shutdown_sent", { id }));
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
        toast(t("toast.bearer_created", { ebi: res.ebi, qci: res.qci, imsi }));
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
        toast(t("toast.ue_action_sent", { action: translateUeAction(action), imsi }));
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
        toast(t("toast.subscriber_deleted", { imsi }));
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
        toast(t("toast.pcap_stopped", { id, count: total }));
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
        toast(t("toast.flow_rate_invalid"), "err");
        return;
      }
      try {
        await api("PATCH", `/api/v1/traffic/flows/${encodeURIComponent(fid)}`, {
          rate_mbps: mbps,
        });
        state.flowRateDrafts[fid] = String(mbps);
        toast(t("toast.flow_rate_updated", { id: fid, mbps }));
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
        toast(t("toast.flow_stopped", { id: fid }));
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
        toast(t(enabled ? "toast.fault_enabled" : "toast.fault_disabled", { id }));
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
        toast(t("toast.fault_deleted", { id }));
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
      toast(t("toast.pcap_started", { id: info.id }));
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
    updateSignalingControlsUi();
  });
  $("btn-sig-clear").addEventListener("click", () => {
    state.events = [];
    state.selectedSeq = null;
    updateSignalingControlsUi();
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
      toast(t("toast.flow_started", { id: res.flow_id }));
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
        { type: "remove_s1ap_ie", ie_id: 203 },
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
        toast(t("toast.fault_preset_installed", { id: rule.id }));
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
      toast(t("toast.fault_upserted", { id: rule.id }));
      $("custom-fault-box").classList.add("hidden");
      refreshAll();
    } catch (err) {
      toast(err.message, "err");
    }
  });

  $("btn-fault-clear").addEventListener("click", async () => {
    try {
      await api("DELETE", "/api/v1/faults");
      toast(t("toast.fault_cleared"));
      refreshAll();
    } catch (err) {
      toast(err.message, "err");
    }
  });

  // ---- Boot ----
  if (i18n) {
    i18n.applyTranslations(document);
  }
  rerenderLocalizedViews();
  refreshAll();
  connectWs();
  setInterval(refreshAll, 3000);
})();
