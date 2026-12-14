(() => {
  "use strict";

  const i18n = window.MmeI18n;
  const t = (key, params) => (i18n ? i18n.t(key, params) : key);

  const THEME_STORAGE_KEY = "mme_ui_theme";
  const SIDEBAR_STORAGE_KEY = "mme_ui_sidebar";
  const DRAWER_WIDTH_KEY = "mme_ui_drawer_width";
  const DEFAULT_DRAWER_WIDTH = 560;
  const MIN_DRAWER_WIDTH = 420;
  const MAX_DRAWER_WIDTH = 960;
  const VALID_VIEWS = [
    "dashboard",
    "enbs",
    "ues",
    "signaling",
    "traffic",
    "faults",
    "subscribers",
    "config",
  ];
  const MAX_EVENTS = 300;
  const MAX_CHART_POINTS = 60;
  const WS_BACKOFF_MS = [2000, 4000, 8000, 15000];
  const DEFAULT_SUB_K = "465b5ce8b199b49faa5f0a2ee238a6bc";
  const DEFAULT_SUB_OPC = "e8ed289deba952e4283b54e88e6183ca";
  const DEFAULT_SUB_AMF = "8000";
  const DEFAULT_EEA_ORDER = ["EEA2", "EEA1", "EEA3", "EEA0"];
  const DEFAULT_EIA_ORDER = ["EIA2", "EIA1", "EIA3", "EIA0"];

  const ICON_SUN =
    '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"></circle>' +
    '<path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"></path></svg>';
  const ICON_MOON =
    '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path></svg>';
  const ICON_CHEVRON_UP =
    '<svg class="icon-14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="18 15 12 9 6 15"></polyline></svg>';
  const ICON_CHEVRON_DOWN =
    '<svg class="icon-14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"></polyline></svg>';

  // Exact 6 fault presets aligned with mme-fault and E2E ST-UI-03 assertions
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

  const state = {
    activeView: "dashboard",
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
    lastEventSeq: 0,
    clearedUpToSeq: 0,
    eventsBackfilled: false,
    selectedSeq: null,
    selectedEvent: null,
    inspectorTab: "summary",
    sigDirFilter: "ALL",
    sigLayerFilter: "ALL",
    paused: false,
    ws: null,
    wsReconnectTimer: null,
    wsStatus: "connecting", // "connecting" | "connected" | "disconnected"
    wsRetryCount: 0,
    httpHealthy: false,
    lastWsTrafficAt: 0,
    chartHistory: [], // { dlMbps, ulMbps }
    flowRateDrafts: {}, // flow_id -> string draft Mbps
    bearerQciDrafts: {}, // "${imsi}:${ebi}" -> string draft QCI
    lastTfImsiSignature: "",
    lastTfEbiSignature: "",
    lastSecRenderSig: "",
    drawerWidth: DEFAULT_DRAWER_WIDTH,
    ueDrawerTab: "overview",
    enbDrawerTab: "overview",
    drawer: {
      open: false,
      type: null, // "enb" | "ue" | "sub" | "fault"
      id: null,
      mode: "add", // for subscriber drawer: "add" | "edit"
      ueDetail: null,
    },
    securityDraft: {
      eea: DEFAULT_EEA_ORDER.slice(),
      eia: DEFAULT_EIA_ORDER.slice(),
      dirty: false,
    },
    isRefreshing: false,
    refreshPending: false,
    refreshPendingManual: false,
    lastRefreshErrorAt: 0,
  };

  let lastMilenageOpc = DEFAULT_SUB_OPC;
  let lastMilenageOp = "";
  let lastFaultActionType = "delay_ms";
  let confirmResolver = null;
  let ueDrawerRequestSeq = 0;

  const $ = (id) => document.getElementById(id);

  // ==========================================================================
  // Utility & Formatting Helpers
  // ==========================================================================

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
    if (!container) return;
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

  function bytesToHex(val) {
    if (val === null || val === undefined) return "";
    if (typeof val === "string") {
      return val.replace(/^0x/i, "").trim().toLowerCase();
    }
    if (Array.isArray(val)) {
      return val.map((b) => Number(b & 0xff).toString(16).padStart(2, "0")).join("");
    }
    return "";
  }

  function formatPlmn(plmn) {
    if (!plmn) return "-";
    if (typeof plmn === "string") return plmn;
    if (typeof plmn === "object") {
      if (plmn.mcc !== undefined && plmn.mnc !== undefined) {
        return `${plmn.mcc}-${plmn.mnc}`;
      }
    }
    return String(plmn);
  }

  function formatGlobalEnbId(gid, fallback) {
    if (!gid) return fallback || "-";
    if (typeof gid === "string") return gid;
    const plmn = formatPlmn(gid.plmn);
    const rawId = gid.enb_id;
    let idText = fallback || "-";
    if (rawId && typeof rawId === "object") {
      const entries = Object.entries(rawId);
      if (entries.length) {
        const [kind, num] = entries[0];
        const hex = Number(num).toString(16).toUpperCase().padStart(5, "0");
        idText = `${kind} 0x${hex}`;
      }
    } else if (rawId !== undefined && rawId !== null) {
      idText = String(rawId);
    }
    return `${plmn} / ${idText}`;
  }

  function formatGuti(guti) {
    if (!guti) return "-";
    if (typeof guti === "string") return guti;
    const plmn = formatPlmn(guti.plmn);
    const mmegi =
      guti.mmegi !== undefined
        ? "0x" + Number(guti.mmegi).toString(16).toUpperCase().padStart(4, "0")
        : "-";
    const mmec =
      guti.mmec !== undefined
        ? "0x" + Number(guti.mmec).toString(16).toUpperCase().padStart(2, "0")
        : "-";
    const mtmsi =
      guti.m_tmsi !== undefined
        ? "0x" + (Number(guti.m_tmsi) >>> 0).toString(16).toUpperCase().padStart(8, "0")
        : "-";
    return `${plmn} · MMEGI ${mmegi} · MMEC ${mmec} · M-TMSI ${mtmsi}`;
  }

  function formatBps(bps) {
    const v = Number(bps || 0);
    if (v >= 1e9) return (v / 1e9).toFixed(2) + " Gbps";
    if (v >= 1e6) return (v / 1e6).toFixed(2) + " Mbps";
    if (v >= 1e3) return (v / 1e3).toFixed(1) + " Kbps";
    return v + " bps";
  }

  function formatRateCompact(bps) {
    const v = Number(bps || 0);
    if (v >= 1e9) return parseFloat((v / 1e9).toFixed(2)) + "G";
    if (v >= 1e6) return parseFloat((v / 1e6).toFixed(1)) + "M";
    if (v >= 1e3) return parseFloat((v / 1e3).toFixed(1)) + "K";
    return `${v}bps`;
  }

  function formatBytes(bytes) {
    const v = Number(bytes || 0);
    if (v >= 1073741824) return (v / 1073741824).toFixed(2) + " GB";
    if (v >= 1048576) return (v / 1048576).toFixed(2) + " MB";
    if (v >= 1024) return (v / 1024).toFixed(1) + " KB";
    return v + " B";
  }

  function formatUptime(sec) {
    const s = Math.max(0, Math.floor(Number(sec || 0)));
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
    if (Number.isNaN(d.getTime())) return "--:--:--";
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

  function formatHexDump(rawHex) {
    const clean = String(rawHex || "")
      .replace(/^0x/i, "")
      .replace(/[^0-9a-fA-F]/g, "")
      .toLowerCase();
    if (!clean.length) return { byteLen: 0, text: "" };
    const bytes = [];
    for (let i = 0; i + 1 < clean.length; i += 2) {
      bytes.push(parseInt(clean.slice(i, i + 2), 16));
    }
    const lines = [];
    for (let offset = 0; offset < bytes.length; offset += 16) {
      const slice = bytes.slice(offset, offset + 16);
      const addr = offset.toString(16).padStart(4, "0");
      const left = slice
        .slice(0, 8)
        .map((b) => b.toString(16).padStart(2, "0"))
        .join(" ");
      const right = slice
        .slice(8, 16)
        .map((b) => b.toString(16).padStart(2, "0"))
        .join(" ");
      const hexCols = `${left.padEnd(23, " ")}  ${right.padEnd(23, " ")}`;
      const ascii = slice
        .map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : "."))
        .join("");
      lines.push(`${addr}  ${hexCols}  |${ascii}|`);
    }
    return { byteLen: bytes.length, text: lines.join("\n") };
  }

  async function copyText(text) {
    const value = String(text ?? "");
    if (!value) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(value);
      } else {
        throw new Error("clipboard_unavailable");
      }
    } catch (_) {
      const ta = document.createElement("textarea");
      ta.value = value;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
      } catch (__) {
        // Ignore fallback error.
      }
      ta.remove();
    }
    toast(t("common.copied"), "ok");
  }

  function copyableHtml(text, extraClass = "mono") {
    const str = String(text ?? "");
    if (!str || str === "-") return escapeHtml(str || "-");
    return `<span class="copyable ${extraClass}" data-copy="${escapeHtml(str)}" title="${escapeHtml(
      t("common.copy")
    )}">${escapeHtml(str)}</span>`;
  }

  function kvItemHtml(label, valueHtml, fullWidth = false, monoValue = false) {
    return `<div class="kv-item${fullWidth ? " kv-item-full" : ""}">
      <span class="kv-label">${escapeHtml(label)}</span>
      <span class="kv-value${monoValue ? " mono" : ""}">${valueHtml}</span>
    </div>`;
  }

  function getUeRatCategory(ue) {
    const isEndc = (ue.bearers || []).some((b) => b.is_endc_sgnb);
    if (isEndc) return "endc";
    if (ue.dcnr_capable) return "lte_dcnr";
    return "lte";
  }

  function getRatBadgeInfo(ue) {
    const cat = getUeRatCategory(ue);
    if (cat === "endc") {
      return { cls: "badge-endc", key: "ues.rat.endc" };
    }
    if (cat === "lte_dcnr") {
      return { cls: "badge-info", key: "ues.rat.lte_dcnr" };
    }
    return { cls: "badge-neutral", key: "ues.rat.lte" };
  }

  function renderRatBadge(ue) {
    const info = getRatBadgeInfo(ue);
    return `<span class="badge ${info.cls}">${escapeHtml(t(info.key))}</span>`;
  }

  function getEmmBadgeClass(emmState) {
    return emmState === "registered_connected"
      ? "badge-ok"
      : emmState === "registered_idle"
        ? "badge-warn"
        : emmState === "deregistered"
          ? "badge-err"
          : "badge-info";
  }

  function renderEmmBadge(emmState) {
    return `<span class="badge ${getEmmBadgeClass(emmState)}">${escapeHtml(
      translateMapped("ues.emm", emmState)
    )}</span>`;
  }

  function renderEnbStateBadge(enbState) {
    const cls =
      enbState === "operational"
        ? "badge-ok"
        : enbState === "connected"
          ? "badge-info"
          : "badge-err";
    return `<span class="badge ${cls}">${escapeHtml(translateMapped("enbs.state", enbState))}</span>`;
  }

  function getCurrentPlmn() {
    const mme = state.config && state.config.mme;
    return mme && mme.plmn ? formatPlmn(mme.plmn) : "--";
  }

  function getAggregateRates() {
    const dlMbps = state.flows.reduce((sum, f) => sum + Number(f.dl_bps || 0), 0) / 1e6;
    const ulMbps = state.flows.reduce((sum, f) => sum + Number(f.ul_bps || 0), 0) / 1e6;
    return { dlMbps, ulMbps };
  }

  // ==========================================================================
  // Commercial Confirm Modal
  // ==========================================================================

  function closeConfirmModal(result) {
    const backdrop = $("confirm-backdrop");
    if (backdrop) backdrop.classList.add("hidden");
    const resolve = confirmResolver;
    confirmResolver = null;
    if (resolve) resolve(Boolean(result));
  }

  function confirmAction({ title, message, danger = true }) {
    const backdrop = $("confirm-backdrop");
    const titleEl = $("confirm-title");
    const msgEl = $("confirm-message");
    const okBtn = $("confirm-ok");
    const iconEl = backdrop ? backdrop.querySelector(".modal-icon-warn") : null;
    if (!backdrop || !titleEl || !msgEl || !okBtn) {
      return Promise.resolve(true);
    }
    if (confirmResolver) {
      closeConfirmModal(false);
    }
    titleEl.textContent = title || t("common.confirm_title");
    msgEl.textContent = message || "";
    if (iconEl) iconEl.classList.toggle("modal-icon-info", !danger);
    okBtn.classList.toggle("btn-danger", Boolean(danger));
    okBtn.classList.toggle("btn-primary", !danger);
    backdrop.classList.remove("hidden");
    okBtn.focus();
    return new Promise((resolve) => {
      confirmResolver = resolve;
    });
  }

  // ==========================================================================
  // Theme, Language, Sidebar & 8-View Shell Navigation
  // ==========================================================================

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

  function persistUiPref(key, value) {
    if (window.__mmeUiStorage && typeof window.__mmeUiStorage.set === "function") {
      window.__mmeUiStorage.set(key, value);
      return;
    }
    try {
      localStorage.setItem(key, value);
    } catch (_) {
      // Ignore storage errors.
    }
  }

  function setTheme(theme) {
    const next = theme === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    persistUiPref(THEME_STORAGE_KEY, next);
    updateThemeToggleUi();
    redrawCharts();
  }

  function updateLangToggleUi() {
    const activeLang = i18n ? i18n.getLang() : "zh-CN";
    document.querySelectorAll("[data-lang-btn]").forEach((btn) => {
      const isCurrent = btn.dataset.langBtn === activeLang;
      btn.classList.toggle("active", isCurrent);
      btn.setAttribute("aria-pressed", isCurrent ? "true" : "false");
    });
  }

  function toggleSidebar() {
    const root = document.documentElement;
    const nextCollapsed = root.dataset.sidebar !== "collapsed";
    if (nextCollapsed) {
      root.dataset.sidebar = "collapsed";
    } else {
      delete root.dataset.sidebar;
    }
    persistUiPref(SIDEBAR_STORAGE_KEY, nextCollapsed ? "collapsed" : "expanded");
    setTimeout(redrawCharts, 210);
  }

  function switchView(viewName, { updateHash = true } = {}) {
    const target = VALID_VIEWS.includes(viewName) ? viewName : "dashboard";
    state.activeView = target;

    document.querySelectorAll(".nav-item[data-view]").forEach((btn) => {
      const isActive = btn.dataset.view === target;
      btn.classList.toggle("active", isActive);
      if (isActive) {
        btn.setAttribute("aria-current", "page");
      } else {
        btn.removeAttribute("aria-current");
      }
    });

    document.querySelectorAll("section.view").forEach((sec) => {
      sec.classList.toggle("active", sec.id === `view-${target}`);
    });

    if (updateHash) {
      try {
        if (location.hash !== `#${target}`) {
          history.replaceState(null, "", `#${target}`);
        }
      } catch (_) {
        // Ignore history restrictions.
      }
    }

    const ws = $("workspace");
    if (ws) ws.scrollTop = 0;

    if (target === "dashboard") {
      renderDashboard();
      requestAnimationFrame(redrawCharts);
    } else if (target === "enbs") {
      renderEnbs();
    } else if (target === "ues") {
      renderUes();
    } else if (target === "signaling") {
      renderPcapSessions();
      renderSignaling();
      renderInspector();
    } else if (target === "traffic") {
      syncTrafficImsiSelect();
      renderFlows();
      requestAnimationFrame(redrawCharts);
    } else if (target === "faults") {
      renderFaults();
    } else if (target === "subscribers") {
      renderSubscribers();
    } else if (target === "config") {
      renderConfig();
    }
  }

  function updateWsDotUi() {
    const dot = $("ws-dot");
    const text = $("ws-status-text");
    const pill = $("ws-pill");
    if (state.wsStatus === "connected") {
      if (dot) dot.className = "status-dot connected";
      if (text) text.textContent = t("ws.connected");
      if (pill) pill.title = t("ws.connected");
    } else if (state.httpHealthy) {
      if (dot) dot.className = "status-dot polling";
      if (text) text.textContent = t("ws.http_polling");
      if (pill) pill.title = t("ws.http_polling_title");
    } else if (state.wsStatus === "disconnected") {
      if (dot) dot.className = "status-dot disconnected";
      if (text) text.textContent = t("ws.reconnecting");
      if (pill) pill.title = t("ws.reconnecting");
    } else {
      if (dot) dot.className = "status-dot";
      if (text) text.textContent = t("ws.connecting");
      if (pill) pill.title = t("ws.connecting");
    }
  }

  function updateSignalingControlsUi() {
    const pauseBtn = $("btn-sig-pause");
    if (pauseBtn) {
      pauseBtn.textContent = state.paused ? t("sig.btn_resume") : t("sig.btn_pause");
    }
  }

  // ==========================================================================
  // Topbar Capsules, Sidebar Badges & KPI Strip
  // ==========================================================================

  function renderShellStatus() {
    const enabledFaults = state.faults.filter((f) => f.rule && f.rule.enabled).length;
    const endcCount = state.ues.filter((u) => (u.bearers || []).some((b) => b.is_endc_sgnb)).length;
    const { dlMbps, ulMbps } = getAggregateRates();

    // Topbar env pill
    const sysMeta = $("sys-meta");
    if (sysMeta) {
      if (state.health && state.config) {
        sysMeta.textContent = t("header.sys_meta", {
          version: state.health.version,
          plmn: getCurrentPlmn(),
          backend: state.health.sctp_backend,
        });
      } else if (state.health) {
        sysMeta.textContent = t("header.sys_meta_short", {
          version: state.health.version,
          os: state.health.os,
          arch: state.health.arch,
          backend: state.health.sctp_backend,
        });
      } else {
        sysMeta.textContent = t("header.connecting");
      }
    }

    // Global PCAPNG capsule
    const pcapBtn = $("topbar-pcap-btn");
    const pcapDot = $("topbar-pcap-dot");
    const pcapText = $("topbar-pcap-text");
    if (pcapBtn && pcapDot && pcapText) {
      const recCount = state.pcapActive.length;
      pcapBtn.classList.toggle("status-pill-rec", recCount > 0);
      pcapDot.className = recCount > 0 ? "status-dot recording" : "status-dot dot-muted";
      pcapText.textContent =
        recCount > 0 ? t("topbar.pcap_recording", { count: recCount }) : t("topbar.pcap_idle");
    }

    // Global Fault Warning capsule
    const faultPill = $("topbar-fault-pill");
    const faultText = $("topbar-fault-text");
    if (faultPill && faultText) {
      faultPill.classList.toggle("hidden", enabledFaults === 0);
      faultText.textContent = t("topbar.fault_active", { count: enabledFaults });
    }

    // Sidebar badges & uptime
    const uptimeText = formatUptime(state.health ? state.health.uptime_sec : 0);
    if ($("nav-badge-enbs")) $("nav-badge-enbs").textContent = String(state.enbs.length);
    if ($("nav-badge-ues")) $("nav-badge-ues").textContent = String(state.ues.length);
    if ($("nav-badge-sig")) $("nav-badge-sig").textContent = String(state.events.length);
    if ($("nav-badge-flows")) $("nav-badge-flows").textContent = String(state.flows.length);
    const navFaultBadge = $("nav-badge-faults");
    if (navFaultBadge) {
      navFaultBadge.textContent = String(enabledFaults);
      navFaultBadge.classList.toggle("nav-badge-warn", enabledFaults > 0);
    }
    if ($("nav-badge-subs")) $("nav-badge-subs").textContent = String(state.subscribers.length);
    if ($("sidebar-uptime")) $("sidebar-uptime").textContent = uptimeText;
    const sidebarFooter = document.querySelector(".sidebar-footer");
    if (sidebarFooter) {
      sidebarFooter.title = `${t("kpi.uptime")}: ${uptimeText}`;
    }

    // Dashboard KPI cards
    const activeEnbs = state.health ? state.health.active_enbs : state.enbs.length;
    const activeUes = state.health ? state.health.active_ues : state.ues.length;
    if ($("kpi-enbs")) $("kpi-enbs").textContent = String(activeEnbs);
    if ($("kpi-ues")) $("kpi-ues").textContent = String(activeUes);
    if ($("kpi-endc")) $("kpi-endc").textContent = String(endcCount);
    const kpiTp = $("kpi-throughput");
    if (kpiTp) {
      kpiTp.textContent = `${dlMbps.toFixed(1)} / ${ulMbps.toFixed(1)}`;
      kpiTp.title = `DL ${dlMbps.toFixed(2)} Mbps / UL ${ulMbps.toFixed(2)} Mbps`;
    }
    if ($("kpi-flows")) $("kpi-flows").textContent = String(state.flows.length);
    if ($("kpi-faults")) $("kpi-faults").textContent = String(enabledFaults);
    if ($("kpi-uptime")) $("kpi-uptime").textContent = uptimeText;

    updateTrafficHud();
  }

  // ==========================================================================
  // View 1: Dashboard (Topology, NE Summary, Recent Events, Mini Chart)
  // ==========================================================================

  function renderDashboard() {
    const plmn = getCurrentPlmn();
    const topoPlmn = $("dash-topo-plmn");
    if (topoPlmn) topoPlmn.textContent = `PLMN ${plmn}`;

    const topoStage = $("dashboard-topology");
    if (topoStage) {
      const operationalEnbs = state.enbs.filter((e) => e.state !== "disconnected").length;
      const endcCount = state.ues.filter((u) => (u.bearers || []).some((b) => b.is_endc_sgnb)).length;
      const mmeName = (state.config && state.config.mme && state.config.mme.name) || "MME";
      const backend =
        (state.health && state.health.sctp_backend) ||
        (state.config && state.config.s1_mme && state.config.s1_mme.sctp_backend) ||
        "-";
      const uePool = (state.config && state.config.s1_u && state.config.s1_u.ue_ipv4_cidr) || "-";
      const ranActive = operationalEnbs > 0;
      const ueActive = state.ues.length > 0;

      const topoMetaHtml = (parts) =>
        parts
          .map((p) => `<span class="topo-meta-seg">${escapeHtml(p)}</span>`)
          .join('<span class="topo-meta-sep">·</span>');

      topoStage.innerHTML = `<div class="topo-flow">
        <button class="topo-node" type="button" data-nav-jump="enbs">
          <div class="topo-node-head">
            <span class="topo-node-title">${escapeHtml(t("dashboard.topology_enb"))}</span>
            <span class="status-dot ${ranActive ? "connected" : "dot-muted"}"></span>
          </div>
          <div class="topo-node-count">${escapeHtml(operationalEnbs)}</div>
          <div class="topo-node-meta">${topoMetaHtml([
            t("dashboard.topology_enbs_online", { count: operationalEnbs }),
            t("dashboard.topology_endc_count", { count: endcCount }),
          ])}</div>
        </button>

        <div class="topo-link">
          <span class="topo-link-label">${escapeHtml(t("dashboard.topology_s1mme"))}</span>
          <div class="topo-link-line${ranActive ? " active" : ""}"></div>
        </div>

        <button class="topo-node topo-node-core" type="button" data-nav-jump="config">
          <div class="topo-node-head">
            <span class="topo-node-title">${escapeHtml(t("dashboard.topology_mme"))}</span>
            <span class="status-dot connected"></span>
          </div>
          <div class="topo-node-count">${escapeHtml(mmeName)}</div>
          <div class="topo-node-meta">${topoMetaHtml([
            `PLMN ${plmn}`,
            backend,
            t("kpi.flows_sub", { count: state.flows.length }),
          ])}</div>
        </button>

        <div class="topo-link">
          <span class="topo-link-label">${escapeHtml(t("dashboard.topology_s1u"))}</span>
          <div class="topo-link-line${ueActive ? " active" : ""}"></div>
        </div>

        <button class="topo-node" type="button" data-nav-jump="ues">
          <div class="topo-node-head">
            <span class="topo-node-title">${escapeHtml(t("dashboard.topology_ue"))}</span>
            <span class="status-dot ${ueActive ? "connected" : "dot-muted"}"></span>
          </div>
          <div class="topo-node-count">${escapeHtml(state.ues.length)}</div>
          <div class="topo-node-meta">${topoMetaHtml([
            t("dashboard.topology_ues_online", { count: state.ues.length }),
            uePool,
          ])}</div>
        </button>
      </div>`;
    }

    // MME Instance Summary KV grid
    const neSummary = $("dashboard-ne-summary");
    if (neSummary) {
      const mme = (state.config && state.config.mme) || {};
      const s1mme = (state.config && state.config.s1_mme) || {};
      const s1u = (state.config && state.config.s1_u) || {};
      const sec = (state.config && state.config.security) || {};
      const eeaTop = (sec.ciphering_order || [])[0] || "-";
      const eiaTop = (sec.integrity_order || [])[0] || "-";
      const s1mmeBind = s1mme.bind_addr ? `${s1mme.bind_addr}:${s1mme.port || 36412}` : "-";
      const s1uBind = s1u.bind_addr ? `${s1u.bind_addr}:${s1u.port || 2152}` : "-";
      const backend =
        (state.health && state.health.sctp_backend) || s1mme.sctp_backend || "-";

      neSummary.innerHTML = [
        kvItemHtml(t("config.label.mme"), escapeHtml(mme.name || "-")),
        kvItemHtml(t("config.label.plmn"), escapeHtml(plmn), false, true),
        kvItemHtml(
          `${t("config.label.mmegi")} / ${t("config.label.mmec")}`,
          escapeHtml(
            mme.mmegi !== undefined ? `${mme.mmegi} / ${mme.mmec}` : "-"
          ),
          false,
          true
        ),
        kvItemHtml(t("config.label.sctp_backend"), escapeHtml(backend), false, true),
        kvItemHtml(t("config.label.s1mme_bind"), copyableHtml(s1mmeBind), false, true),
        kvItemHtml(t("config.label.s1u_bind"), copyableHtml(s1uBind), false, true),
        kvItemHtml(t("config.label.ue_pool"), escapeHtml(s1u.ue_ipv4_cidr || "-"), false, true),
        kvItemHtml(t("ues.col.security"), escapeHtml(`${eeaTop} / ${eiaTop}`), false, true),
      ].join("");
    }

    renderDashboardRecentEvents();
  }

  function renderDashboardRecentEvents() {
    const tbody = $("dashboard-recent-events");
    if (!tbody) return;
    const recent = state.events.slice(-8).reverse();
    if (!recent.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty">${escapeHtml(
        t("dashboard.events_empty")
      )}</td></tr>`;
      return;
    }
    tbody.innerHTML = recent
      .map((ev) => {
        const dirCls =
          ev.direction === "UL"
            ? "badge-info"
            : ev.direction === "DL"
              ? "badge-ok"
              : "badge-warn";
        const proc = [ev.s1ap_procedure, ev.nas_msg].filter(Boolean).join(" / ") || ev.topic;
        return `<tr data-dash-ev-seq="${escapeHtml(ev.seq)}" style="cursor:pointer;">
          <td class="mono">${escapeHtml(formatTimeNs(ev.timestamp_ns))}</td>
          <td><span class="badge ${dirCls}">${escapeHtml(ev.direction)}</span></td>
          <td class="mono">${escapeHtml(ev.layer)}</td>
          <td class="mono">${escapeHtml(proc)}</td>
          <td class="mono">${escapeHtml(ev.imsi || "-")}</td>
        </tr>`;
      })
      .join("");
  }

  // ==========================================================================
  // View 2: eNB Access & eNB Detail Drawer
  // ==========================================================================

  function renderEnbs() {
    const tbody = $("enbs-tbody");
    const countBadge = $("enb-count-badge");
    if (!tbody) return;

    const search = ($("enb-search")?.value || "").trim().toLowerCase();
    const stateFilter = $("enb-state-filter")?.value || "all";

    const filtered = state.enbs.filter((enb) => {
      if (stateFilter !== "all" && enb.state !== stateFilter) return false;
      if (search) {
        const hay = `${enb.enb_id || ""} ${enb.enb_name || ""} ${enb.peer_addr || ""}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });

    if (countBadge) {
      countBadge.textContent =
        filtered.length === state.enbs.length
          ? String(state.enbs.length)
          : `${filtered.length} / ${state.enbs.length}`;
    }

    if (!filtered.length) {
      const emptyKey = state.enbs.length === 0 ? "enbs.empty" : "enbs.empty_filter";
      tbody.innerHTML = `<tr><td colspan="7" class="empty">${escapeHtml(t(emptyKey))}</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map((enb) => {
        const tacs = (enb.supported_tacs || []).join(", ") || "-";
        return `<tr>
          <td>${copyableHtml(enb.enb_id)}</td>
          <td class="cell-primary">${escapeHtml(enb.enb_name || "-")}</td>
          <td>${copyableHtml(enb.peer_addr)}</td>
          <td>${renderEnbStateBadge(enb.state)}</td>
          <td class="mono">${escapeHtml(tacs)}</td>
          <td class="num mono tabular">${escapeHtml(enb.ue_count)}</td>
          <td class="actions-col">
            <div class="row-actions">
              <button class="btn btn-primary btn-xs" type="button" data-enb-detail="${escapeHtml(
                enb.enb_id
              )}">${escapeHtml(t("enbs.action.details"))}</button>
              <button class="btn btn-ghost btn-xs" type="button" data-enb-reset="${escapeHtml(
                enb.enb_id
              )}">${escapeHtml(t("enbs.action.reset"))}</button>
            </div>
          </td>
        </tr>`;
      })
      .join("");
  }

  function setEnbDrawerTab(tab) {
    const valid = ["overview", "ues", "control"];
    const target = valid.includes(tab) ? tab : "overview";
    state.enbDrawerTab = target;
    document.querySelectorAll("[data-enb-tab]").forEach((btn) => {
      const active = btn.dataset.enbTab === target;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll("[data-enb-panel]").forEach((panel) => {
      panel.classList.toggle("active", panel.dataset.enbPanel === target);
    });
    const scrollEl = $("enb-drawer-scroll");
    if (scrollEl) scrollEl.scrollTop = 0;
  }

  function renderEnbDrawer() {
    if (!state.drawer.open || state.drawer.type !== "enb") return;
    const enbId = state.drawer.id;
    const enb = state.enbs.find((item) => item.enb_id === enbId);
    if (!enb) {
      closeDrawer();
      return;
    }

    if ($("drawer-title")) $("drawer-title").textContent = enb.enb_name || enb.enb_id;
    if ($("drawer-subtitle")) $("drawer-subtitle").textContent = `${enb.enb_id} · ${enb.peer_addr}`;

    const infoEl = $("drawer-enb-info");
    if (infoEl) {
      const plmns = (enb.supported_plmns || []).map(formatPlmn).join(", ") || "-";
      const tacs = (enb.supported_tacs || []).join(", ") || "-";
      const globalId = formatGlobalEnbId(enb.global_enb_id, enb.enb_id);

      infoEl.innerHTML = [
        kvItemHtml(t("enbs.drawer.global_id"), copyableHtml(globalId), true, true),
        kvItemHtml(t("enbs.drawer.name"), escapeHtml(enb.enb_name || "-")),
        kvItemHtml(t("enbs.drawer.state"), renderEnbStateBadge(enb.state)),
        kvItemHtml(t("enbs.drawer.peer"), copyableHtml(enb.peer_addr), false, true),
        kvItemHtml(t("config.label.s1mme_bind"), copyableHtml(enb.local_addr || "-"), false, true),
        kvItemHtml(t("enbs.drawer.tacs"), escapeHtml(tacs), false, true),
        kvItemHtml(t("enbs.drawer.plmns"), escapeHtml(plmns), false, true),
        kvItemHtml(t("enbs.col.ues"), escapeHtml(enb.ue_count), false, true),
      ].join("");
    }

    const attached = state.ues.filter((u) => u.enb_id === enb.enb_id);
    if ($("enb-tab-ue-count")) {
      $("enb-tab-ue-count").textContent = String(attached.length);
    }

    const uesEl = $("drawer-enb-ues");
    if (uesEl) {
      if (!attached.length) {
        uesEl.innerHTML = `<div class="cell-secondary">${escapeHtml(
          t("enbs.drawer.ues_empty")
        )}</div>`;
      } else {
        uesEl.innerHTML = `<div class="bearer-list">${attached
          .map(
            (u) => `<div class="bearer-card bearer-card-clickable" data-ue-detail="${escapeHtml(
              u.imsi
            )}">
            <div class="bearer-card-top">
              <span class="mono cell-primary">${escapeHtml(u.imsi)}</span>
              <div class="row-actions">
                ${renderEmmBadge(u.emm_state)}
                ${renderRatBadge(u)}
                <button class="btn btn-ghost btn-xs" type="button" data-ue-detail="${escapeHtml(
                  u.imsi
                )}">${escapeHtml(t("ues.action.details"))}</button>
              </div>
            </div>
            <div class="bearer-meta">
              <span>IP: ${escapeHtml(u.ue_ip || t("ues.no_ip"))}</span>
              <span>MME:${escapeHtml(u.mme_ue_s1ap_id)} · eNB:${escapeHtml(u.enb_ue_s1ap_id)}</span>
            </div>
          </div>`
          )
          .join("")}</div>`;
      }
    }
  }

  function openEnbDrawer(enbId, { tab } = {}) {
    const enb = state.enbs.find((item) => item.enb_id === enbId);
    if (!enb) return;
    const isDifferentEnb = !state.drawer.open || state.drawer.type !== "enb" || state.drawer.id !== enbId;
    openDrawer("enb", {
      id: enbId,
      title: enb.enb_name || enb.enb_id,
      subtitle: `${enb.enb_id} · ${enb.peer_addr}`,
    });
    if (tab) {
      setEnbDrawerTab(tab);
    } else if (isDifferentEnb) {
      setEnbDrawerTab("overview");
    } else {
      setEnbDrawerTab(state.enbDrawerTab);
    }
    renderEnbDrawer();
  }

  // ==========================================================================
  // View 3: UE Sessions & UE Detail Drawer
  // ==========================================================================

  function syncTrafficBearerSelect() {
    const tfImsi = $("tf-imsi");
    const tfEbi = $("tf-ebi");
    if (!tfEbi) return;

    const imsi = (tfImsi ? tfImsi.value : "").trim();
    const lang = i18n ? i18n.getLang() : "zh-CN";

    if (!imsi) {
      const sig = `manual|${lang}`;
      if (sig !== state.lastTfEbiSignature) {
        state.lastTfEbiSignature = sig;
        tfEbi.innerHTML = `<option value="">${escapeHtml(
          t("traffic.form.bearer_auto_manual")
        )}</option>`;
      }
      tfEbi.value = "";
      tfEbi.disabled = true;
      return;
    }

    const ue = state.ues.find((u) => u.imsi === imsi) || null;
    const bearers = ue && Array.isArray(ue.bearers) ? ue.bearers : [];
    const sig =
      `ue|${imsi}|${lang}|` +
      bearers
        .map((b) => `${b.ebi}:${b.qci}:${b.is_endc_sgnb ? 1 : 0}:${b.ul_teid}`)
        .join(",");

    if (sig === state.lastTfEbiSignature) {
      tfEbi.disabled = false;
      return;
    }
    state.lastTfEbiSignature = sig;

    const prevSelected = tfEbi.value;
    const optionsHtml = [
      `<option value="">${escapeHtml(t("traffic.form.bearer_auto_default"))}</option>`,
      ...bearers.map((b) => {
        const pathLabel = b.is_endc_sgnb ? t("traffic.path.sgnb") : t("traffic.path.menb");
        const label = `EBI ${b.ebi} · QCI ${b.qci} · ${pathLabel} · TEID ${b.ul_teid}`;
        return `<option value="${escapeHtml(b.ebi)}">${escapeHtml(label)}</option>`;
      }),
    ].join("");

    tfEbi.innerHTML = optionsHtml;
    tfEbi.disabled = false;
    if ([...tfEbi.options].some((o) => o.value === prevSelected)) {
      tfEbi.value = prevSelected;
    } else {
      tfEbi.value = "";
    }
  }

  function syncTrafficImsiSelect() {
    const tfSelect = $("tf-imsi");
    if (!tfSelect) return;
    const signature =
      t("traffic.form.manual_teid_opt") +
      "|" +
      state.ues.map((u) => `${u.imsi}:${u.ue_ip || ""}`).join(",");
    if (signature !== state.lastTfImsiSignature) {
      state.lastTfImsiSignature = signature;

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
    }
    syncTrafficBearerSelect();
  }

  function renderUes() {
    syncTrafficImsiSelect();

    const tbody = $("ues-tbody");
    const countBadge = $("ue-count-badge");
    if (!tbody) return;

    const search = ($("ue-search")?.value || "").trim().toLowerCase();
    const emmFilter = $("ue-emm-filter")?.value || "all";
    const ratFilter = $("ue-rat-filter")?.value || "all";

    const filtered = state.ues.filter((ue) => {
      if (emmFilter !== "all" && ue.emm_state !== emmFilter) return false;
      if (ratFilter !== "all" && getUeRatCategory(ue) !== ratFilter) return false;
      if (search) {
        const hay = `${ue.imsi || ""} ${ue.ue_ip || ""} ${ue.enb_id || ""}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });

    if (countBadge) {
      countBadge.textContent =
        filtered.length === state.ues.length
          ? String(state.ues.length)
          : `${filtered.length} / ${state.ues.length}`;
    }

    if (!filtered.length) {
      const emptyKey = state.ues.length === 0 ? "ues.empty" : "ues.empty_filter";
      tbody.innerHTML = `<tr><td colspan="8" class="empty">${escapeHtml(t(emptyKey))}</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map((ue) => {
        const secText = `${ue.ciphering_algo || "-"} / ${ue.integrity_algo || "-"}`;
        const bearersHtml = (ue.bearers || []).length
          ? `<div class="bearer-badges">${(ue.bearers || [])
              .map(
                (b) =>
                  `<span class="badge ${b.is_endc_sgnb ? "badge-endc" : "badge-neutral"} mono">EBI ${escapeHtml(
                    b.ebi
                  )} · QCI ${escapeHtml(b.qci)}${b.is_endc_sgnb ? " · SgNB" : ""}</span>`
              )
              .join("")}</div>`
          : "-";

        return `<tr>
          <td class="nowrap">${copyableHtml(ue.imsi)}</td>
          <td class="mono nowrap">
            <div>${escapeHtml(ue.enb_id)}</div>
            <div class="cell-secondary nowrap">MME:${escapeHtml(ue.mme_ue_s1ap_id)} · eNB:${escapeHtml(
          ue.enb_ue_s1ap_id
        )}</div>
          </td>
          <td class="nowrap">${renderEmmBadge(ue.emm_state)}</td>
          <td class="nowrap">${renderRatBadge(ue)}</td>
          <td class="nowrap">${ue.ue_ip ? copyableHtml(ue.ue_ip) : escapeHtml("-")}</td>
          <td class="mono nowrap">${escapeHtml(secText)}</td>
          <td>${bearersHtml}</td>
          <td class="actions-col">
            <div class="row-actions">
              <button class="btn btn-primary btn-xs" type="button" data-ue-detail="${escapeHtml(
                ue.imsi
              )}">${escapeHtml(t("ues.action.details"))}</button>
              <button class="btn btn-ghost btn-xs" type="button" data-ue-trace="${escapeHtml(
                ue.imsi
              )}">${escapeHtml(t("ues.action.trace"))}</button>
            </div>
          </td>
        </tr>`;
      })
      .join("");
  }

  function buildBearerMetaHtml(b) {
    const gbrText =
      b.gbr_dl || b.gbr_ul
        ? `<span>GBR: ${escapeHtml(formatBps(b.gbr_dl || 0))} / ${escapeHtml(
            formatBps(b.gbr_ul || 0)
          )}</span>`
        : "";
    const mbrText =
      b.mbr_dl || b.mbr_ul
        ? `<span>MBR: ${escapeHtml(formatBps(b.mbr_dl || 0))} / ${escapeHtml(
            formatBps(b.mbr_ul || 0)
          )}</span>`
        : "";
    return `<span>UL TEID: ${escapeHtml(b.ul_teid)}</span>
      <span>DL: ${escapeHtml(b.dl_addr || "-")} / TEID ${escapeHtml(b.dl_teid ?? "-")}</span>
      ${gbrText}
      ${mbrText}`;
  }

  function setUeDrawerTab(tab) {
    const valid = ["overview", "bearers", "s1ap", "nas"];
    const target = valid.includes(tab) ? tab : "overview";
    state.ueDrawerTab = target;
    document.querySelectorAll("[data-ue-tab]").forEach((btn) => {
      const active = btn.dataset.ueTab === target;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll("[data-ue-panel]").forEach((panel) => {
      panel.classList.toggle("active", panel.dataset.uePanel === target);
    });
    const scrollEl = $("ue-drawer-scroll");
    if (scrollEl) scrollEl.scrollTop = 0;
  }

  function renderUeDrawer(forceBearers = false) {
    if (!state.drawer.open || state.drawer.type !== "ue") return;
    const imsi = state.drawer.id;
    const ue =
      state.drawer.ueDetail || state.ues.find((item) => item.imsi === imsi) || null;
    if (!ue) {
      closeDrawer();
      return;
    }

    const bearers = ue.bearers || [];
    const isIdle = ue.emm_state === "registered_idle";

    if ($("drawer-title")) $("drawer-title").textContent = ue.imsi;
    if ($("drawer-subtitle")) {
      $("drawer-subtitle").textContent = `${ue.enb_id} · ${ue.ue_ip || t("ues.no_ip")}`;
    }

    // Sticky top summary strip (JS-managed, no static data-i18n)
    const emmBadgeEl = $("ue-drawer-emm-badge");
    if (emmBadgeEl) {
      emmBadgeEl.className = `badge ${getEmmBadgeClass(ue.emm_state)}`;
      emmBadgeEl.textContent = translateMapped("ues.emm", ue.emm_state);
    }
    const ratBadgeEl = $("ue-drawer-rat-badge");
    if (ratBadgeEl) {
      const ratInfo = getRatBadgeInfo(ue);
      ratBadgeEl.className = `badge ${ratInfo.cls}`;
      ratBadgeEl.textContent = t(ratInfo.key);
    }
    const metaPillEl = $("ue-drawer-meta-pill");
    if (metaPillEl) {
      const metaText = `${ue.ue_ip || t("ues.no_ip")} · ${ue.enb_id}`;
      metaPillEl.textContent = metaText;
      metaPillEl.title = metaText;
    }

    // Live bearer count pill on Bearers tab
    if ($("ue-tab-bearer-count")) {
      $("ue-tab-bearer-count").textContent = String(bearers.length);
    }

    const infoEl = $("drawer-ue-info");
    if (infoEl) {
      const secText = `${ue.ciphering_algo || "-"} / ${ue.integrity_algo || "-"}`;
      const nasCount = `${ue.ul_nas_count ?? "-"} / ${ue.dl_nas_count ?? "-"}`;
      const secRat = `UL ${formatBytes(ue.secondary_rat_usage_ul)} / DL ${formatBytes(
        ue.secondary_rat_usage_dl
      )}`;

      infoEl.innerHTML = [
        kvItemHtml(t("ues.col.imsi"), copyableHtml(ue.imsi), false, true),
        kvItemHtml(t("enbs.col.enb_id"), copyableHtml(ue.enb_id), false, true),
        kvItemHtml(t("ues.drawer.mme_s1ap_id"), escapeHtml(ue.mme_ue_s1ap_id), false, true),
        kvItemHtml(t("ues.drawer.enb_s1ap_id"), escapeHtml(ue.enb_ue_s1ap_id), false, true),
        kvItemHtml(t("ues.drawer.guti"), copyableHtml(formatGuti(ue.guti)), true, true),
        kvItemHtml(t("ues.col.emm_state"), renderEmmBadge(ue.emm_state)),
        kvItemHtml(t("ues.col.rat_mode"), renderRatBadge(ue)),
        kvItemHtml(
          t("ues.col.ue_ip"),
          ue.ue_ip ? copyableHtml(ue.ue_ip) : escapeHtml(t("ues.no_ip")),
          false,
          true
        ),
        kvItemHtml(t("ues.col.security"), escapeHtml(secText), false, true),
        kvItemHtml(t("ues.drawer.nas_count"), escapeHtml(nasCount), false, true),
        kvItemHtml(t("ues.drawer.sec_rat"), escapeHtml(secRat), true, true),
      ].join("");
    }

    // Overview quick-jump hints (Bearer & State shortcuts)
    const quickJumpEl = $("ue-overview-quick-jump");
    if (quickJumpEl) {
      let stateHintText;
      if (isIdle) {
        stateHintText = t("ues.drawer.quick_jump_idle");
      } else if (ue.emm_state === "registered_connected") {
        stateHintText = t("ues.drawer.quick_jump_connected");
      } else {
        stateHintText = t("ues.drawer.quick_jump_other", {
          state: translateMapped("ues.emm", ue.emm_state),
        });
      }
      quickJumpEl.innerHTML = `
        <div class="drawer-quick-jump-card">
          <span class="drawer-quick-jump-text">${escapeHtml(
            t("ues.drawer.quick_jump_bearers", { count: bearers.length })
          )}</span>
          <button class="btn btn-ghost btn-xs" type="button" data-ue-tab-jump="bearers">${escapeHtml(
            t("ues.drawer.quick_jump_open_bearers")
          )}</button>
        </div>
        <div class="drawer-quick-jump-card${isIdle ? " is-highlight" : ""}">
          <span class="drawer-quick-jump-text">${escapeHtml(stateHintText)}</span>
          <button class="btn ${isIdle ? "btn-primary" : "btn-ghost"} btn-xs" type="button" data-ue-tab-jump="s1ap">${escapeHtml(
            t("ues.drawer.quick_jump_open_s1ap")
          )}</button>
        </div>
      `;
    }

    // Dynamic AS · S1AP Paging hint & button emphasis (JS-managed, no data-i18n)
    const pagingHintEl = $("ue-paging-hint");
    const pagingBtnEl = $("btn-ue-paging");
    if (pagingHintEl) {
      if (isIdle) {
        pagingHintEl.textContent = t("ues.drawer.paging_hint_idle");
        pagingHintEl.className = "proc-state-hint proc-hint-recommended";
      } else if (ue.emm_state === "registered_connected") {
        pagingHintEl.textContent = t("ues.drawer.paging_hint_connected");
        pagingHintEl.className = "proc-state-hint";
      } else {
        pagingHintEl.textContent = t("ues.drawer.paging_hint_other", {
          state: translateMapped("ues.emm", ue.emm_state),
        });
        pagingHintEl.className = "proc-state-hint";
      }
    }
    if (pagingBtnEl) {
      pagingBtnEl.classList.toggle("btn-primary", isIdle);
      pagingBtnEl.classList.toggle("btn-ghost", !isIdle);
    }

    const bearersEl = $("drawer-ue-bearers");
    if (!bearersEl) return;

    const lang = i18n ? i18n.getLang() : "zh-CN";

    if (!bearers.length) {
      bearersEl.dataset.ueImsi = ue.imsi;
      bearersEl.dataset.lang = lang;
      bearersEl.innerHTML = `<div class="cell-secondary">${escapeHtml(
        t("ues.drawer.bearers_empty")
      )}</div>`;
      return;
    }

    const existingCards = [...bearersEl.querySelectorAll(".bearer-card[data-bearer-card]")];
    const sameCardSet =
      !forceBearers &&
      bearersEl.dataset.ueImsi === ue.imsi &&
      bearersEl.dataset.lang === lang &&
      existingCards.length === bearers.length &&
      existingCards.every((card, idx) => card.dataset.bearerCard === String(bearers[idx].ebi));

    if (sameCardSet) {
      // Patch existing bearer cards in place so 3s polls never disrupt open <select> dropdowns or focus
      bearers.forEach((b, idx) => {
        const card = existingCards[idx];
        const qciBadge = card.querySelector("[data-bearer-qci-badge]");
        const qciLabel = `QCI ${b.qci}`;
        if (qciBadge && qciBadge.textContent !== qciLabel) {
          qciBadge.textContent = qciLabel;
        }
        const sgnbBadge = card.querySelector("[data-bearer-sgnb-badge]");
        if (sgnbBadge) {
          sgnbBadge.classList.toggle("hidden", !b.is_endc_sgnb);
        }
        const metaEl = card.querySelector("[data-bearer-meta]");
        if (metaEl) {
          const nextMeta = buildBearerMetaHtml(b);
          if (metaEl.dataset.metaSig !== nextMeta) {
            metaEl.dataset.metaSig = nextMeta;
            metaEl.innerHTML = nextMeta;
          }
        }
        const sel = card.querySelector("[data-bearer-qci-select]");
        if (sel) {
          const serverQci = String(b.qci);
          const draftKey = `${ue.imsi}:${b.ebi}`;
          const hasDraft = Object.prototype.hasOwnProperty.call(state.bearerQciDrafts, draftKey);
          if (
            sel.dataset.serverQci !== serverQci &&
            !hasDraft &&
            document.activeElement !== sel
          ) {
            sel.value = serverQci;
          }
          sel.dataset.serverQci = serverQci;
        }
      });
      return;
    }

    // Only skip full rebuild while user actively focuses a QCI <select> (unless forced)
    const activeEl = document.activeElement;
    const isEditingQciSelect = Boolean(
      !forceBearers &&
        activeEl &&
        bearersEl.contains(activeEl) &&
        typeof activeEl.matches === "function" &&
        activeEl.matches("[data-bearer-qci-select]")
    );
    if (isEditingQciSelect) return;

    bearersEl.dataset.ueImsi = ue.imsi;
    bearersEl.dataset.lang = lang;
    bearersEl.innerHTML = bearers
      .map((b) => {
        const draftKey = `${ue.imsi}:${b.ebi}`;
        const selectedQci = Object.prototype.hasOwnProperty.call(
          state.bearerQciDrafts,
          draftKey
        )
          ? Number(state.bearerQciDrafts[draftKey])
          : Number(b.qci);
        const qciOpts = [1, 2, 3, 4, 5, 6, 7, 8, 9]
          .map(
            (q) =>
              `<option value="${q}"${selectedQci === q ? " selected" : ""}>QCI ${q}</option>`
          )
          .join("");
        const metaHtml = buildBearerMetaHtml(b);

        return `<div class="bearer-card" data-bearer-card="${escapeHtml(b.ebi)}">
          <div class="bearer-card-top">
            <div class="row-actions">
              <span class="badge badge-info mono">EBI ${escapeHtml(b.ebi)}</span>
              <span class="badge badge-neutral mono" data-bearer-qci-badge>QCI ${escapeHtml(b.qci)}</span>
              <span class="badge badge-endc${b.is_endc_sgnb ? "" : " hidden"}" data-bearer-sgnb-badge>5G SgNB</span>
            </div>
            <div class="bearer-actions">
              <select class="input-sm select-auto" style="height:24px;min-width:80px;font-size:11px;" aria-label="EBI ${escapeHtml(
                b.ebi
              )} QCI" data-bearer-qci-select="${escapeHtml(
                b.ebi
              )}" data-server-qci="${escapeHtml(b.qci)}">${qciOpts}</select>
              <button class="btn btn-ghost btn-xs" type="button" data-bearer-modify="${escapeHtml(
                b.ebi
              )}">${escapeHtml(t("ues.action.modify_bearer"))}</button>
              <button class="btn btn-danger btn-xs" type="button" data-bearer-release="${escapeHtml(
                b.ebi
              )}">${escapeHtml(t("ues.action.release_bearer"))}</button>
            </div>
          </div>
          <div class="bearer-meta" data-bearer-meta>${metaHtml}</div>
        </div>`;
      })
      .join("");
  }

  function resetUeDrawerForms() {
    if ($("ue-bearer-gbr-dl")) $("ue-bearer-gbr-dl").value = "";
    if ($("ue-bearer-gbr-ul")) $("ue-bearer-gbr-ul").value = "";
    if ($("ue-bearer-mbr-dl")) $("ue-bearer-mbr-dl").value = "";
    if ($("ue-bearer-mbr-ul")) $("ue-bearer-mbr-ul").value = "";
    if ($("ue-mod-ambr-dl")) $("ue-mod-ambr-dl").value = "";
    if ($("ue-mod-ambr-ul")) $("ue-mod-ambr-ul").value = "";
    if ($("ue-mod-kenb")) $("ue-mod-kenb").value = "";
    if ($("ue-release-cause")) $("ue-release-cause").value = "RadioNetwork:UserInactivity";
    if ($("ue-detach-cause")) $("ue-detach-cause").value = "";
  }

  async function fetchFreshUeDetail(imsi, forceBearers = false, { surfaceError = false } = {}) {
    try {
      const fresh = await api("GET", `/api/v1/ues/${encodeURIComponent(imsi)}`);
      if (state.drawer.open && state.drawer.type === "ue" && state.drawer.id === imsi && fresh) {
        state.drawer.ueDetail = fresh;
        renderUeDrawer(forceBearers);
      }
    } catch (err) {
      if (state.drawer.open && state.drawer.type === "ue" && state.drawer.id === imsi) {
        closeDrawer();
        refreshAll();
        if (surfaceError) {
          toast(err.message, "err");
        }
      }
    }
  }

  async function openUeDrawer(imsi, { tab } = {}) {
    const reqSeq = ++ueDrawerRequestSeq;
    const isDifferentUe = !state.drawer.open || state.drawer.type !== "ue" || state.drawer.id !== imsi;
    const targetTab = tab || (isDifferentUe ? "overview" : state.ueDrawerTab);
    const cached = state.ues.find((u) => u.imsi === imsi) || null;
    if (cached) {
      openDrawer("ue", {
        id: imsi,
        title: imsi,
        subtitle: `${cached.enb_id} · ${cached.ue_ip || t("ues.no_ip")}`,
        ueDetail: cached,
      });
      setUeDrawerTab(targetTab);
      resetUeDrawerForms();
      renderUeDrawer(true);
      fetchFreshUeDetail(imsi, false, { surfaceError: true });
      return;
    }

    // UE not yet in 3s cache (e.g. flow arrived via 1s WS, or UE already detached):
    // fetch directly before deciding whether to open or surface error.
    try {
      const fresh = await api("GET", `/api/v1/ues/${encodeURIComponent(imsi)}`);
      if (reqSeq !== ueDrawerRequestSeq) return;
      if (!fresh) {
        if (state.drawer.open && state.drawer.type === "ue" && state.drawer.id === imsi) {
          closeDrawer();
        }
        refreshAll();
        return;
      }
      openDrawer("ue", {
        id: imsi,
        title: imsi,
        subtitle: `${fresh.enb_id} · ${fresh.ue_ip || t("ues.no_ip")}`,
        ueDetail: fresh,
      });
      setUeDrawerTab(targetTab);
      resetUeDrawerForms();
      renderUeDrawer(true);
      refreshAll();
    } catch (err) {
      if (reqSeq !== ueDrawerRequestSeq) return;
      if (state.drawer.open && state.drawer.type === "ue" && state.drawer.id === imsi) {
        closeDrawer();
      }
      toast(err.message, "err");
      refreshAll();
    }
  }

  function traceUeSignaling(imsi) {
    if ($("sig-filter-imsi")) $("sig-filter-imsi").value = imsi;
    if ($("sig-filter-text")) $("sig-filter-text").value = "";
    state.sigDirFilter = "ALL";
    state.sigLayerFilter = "ALL";
    syncSignalingFilterPills();
    closeDrawer();
    switchView("signaling");
    renderSignaling();
  }

  function startTrafficForUe(imsi) {
    syncTrafficImsiSelect();
    if ($("tf-imsi")) $("tf-imsi").value = imsi;
    syncTrafficBearerSelect();
    if ($("tf-teid")) $("tf-teid").value = "";
    closeDrawer();
    switchView("traffic");
    const targetInput = $("tf-ebi") && !$("tf-ebi").disabled ? $("tf-ebi") : $("tf-mbps");
    if (targetInput) {
      targetInput.focus();
      if (typeof targetInput.scrollIntoView === "function") {
        targetInput.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }
    }
  }

  // ==========================================================================
  // View 4: Live Signaling & PCAPNG Workbench
  // ==========================================================================

  function renderPcapSessions() {
    const badge = $("pcap-count-badge");
    if (badge) {
      badge.textContent = t("pcap.active_badge", { count: state.pcapActive.length });
      badge.className = `badge ${state.pcapActive.length > 0 ? "badge-ok" : "badge-neutral"} tabular`;
    }
    const list = $("pcap-sessions-list");
    if (!list) return;

    const chips = [];
    for (const s of state.pcapActive) {
      const modeLabel = translateMapped("pcap.gtpu_short", s.gtpu_mode);
      chips.push(`<div class="pcap-chip">
        <span class="badge badge-ok">${escapeHtml(t("pcap.badge.rec"))}</span>
        <span>${escapeHtml(s.name)} (${escapeHtml(s.id)}) [${escapeHtml(modeLabel)}]</span>
        <button class="btn btn-danger btn-xs" type="button" data-pcap-stop="${escapeHtml(
          s.id
        )}">${escapeHtml(t("pcap.btn_stop"))}</button>
        <a class="btn btn-ghost btn-xs" href="/api/v1/pcap/sessions/${encodeURIComponent(
          s.id
        )}/download">${escapeHtml(t("pcap.btn_download"))}</a>
      </div>`);
    }
    for (const s of state.pcapStopped) {
      const pktText = t("pcap.pkts_count", { count: s.total_packets });
      chips.push(`<div class="pcap-chip">
        <span class="badge badge-neutral">${escapeHtml(t("pcap.badge.done"))}</span>
        <span>${escapeHtml(s.name)} (${escapeHtml(s.id)}) — ${escapeHtml(pktText)}</span>
        <a class="btn btn-primary btn-xs" href="/api/v1/pcap/sessions/${encodeURIComponent(
          s.id
        )}/download">${escapeHtml(t("pcap.btn_download_pcapng"))}</a>
      </div>`);
    }
    // Keep .pcap-chips empty when no sessions exist so .pcap-chips:empty collapses the extra row
    list.innerHTML = chips.join("");
  }

  function syncSignalingFilterPills() {
    document.querySelectorAll("[data-sig-dir]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.sigDir === state.sigDirFilter);
    });
    document.querySelectorAll("[data-sig-layer]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.sigLayer === state.sigLayerFilter);
    });
  }

  function setInspectorTab(tab) {
    state.inspectorTab = tab;
    document.querySelectorAll("[data-inspector-tab]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.inspectorTab === tab);
    });
    ["summary", "hex", "json"].forEach((name) => {
      const pane = $(`sig-pane-${name}`);
      if (pane) pane.classList.toggle("active", name === tab);
    });
  }

  function getSelectedSignalingEvent() {
    if (state.selectedEvent && state.selectedEvent.seq === state.selectedSeq) {
      return state.selectedEvent;
    }
    if (state.selectedSeq !== null) {
      const found = state.events.find((item) => item.seq === state.selectedSeq) || null;
      if (found) state.selectedEvent = found;
      return found;
    }
    return null;
  }

  function renderInspector() {
    const ev = getSelectedSignalingEvent();

    const summaryPane = $("sig-pane-summary");
    const hexMeta = $("sig-hex-meta");
    const hexDump = $("sig-hex-dump");
    const jsonDump = $("sig-detail-json");

    if (!ev) {
      if (summaryPane) {
        summaryPane.innerHTML = `<div class="inspector-empty">${escapeHtml(
          t("sig.inspector_hint")
        )}</div>`;
      }
      if (hexMeta) hexMeta.textContent = "";
      if (hexDump) {
        hexDump.classList.add("hex-dump-empty");
        hexDump.textContent = t("sig.inspector_hint");
      }
      if (jsonDump) jsonDump.textContent = t("sig.inspector_hint");
      return;
    }

    if (summaryPane) {
      const dirCls =
        ev.direction === "UL"
          ? "badge-info"
          : ev.direction === "DL"
            ? "badge-ok"
            : "badge-warn";
      const ueOnline = ev.imsi && state.ues.some((u) => u.imsi === ev.imsi);
      const imsiHtml = ev.imsi
        ? `<div class="row-actions" style="justify-content:flex-start;">
            ${copyableHtml(ev.imsi)}
            ${
              ueOnline
                ? `<button class="btn btn-ghost btn-xs" type="button" data-ue-detail="${escapeHtml(
                    ev.imsi
                  )}">${escapeHtml(t("sig.jump_ue"))}</button>`
                : ""
            }
          </div>`
        : escapeHtml("-");
      const s1apIds =
        ev.mme_ue_s1ap_id !== undefined || ev.enb_ue_s1ap_id !== undefined
          ? `MME:${ev.mme_ue_s1ap_id ?? "-"} / eNB:${ev.enb_ue_s1ap_id ?? "-"}`
          : "-";

      const items = [
        kvItemHtml(t("sig.col.seq"), escapeHtml(`#${ev.seq}`), false, true),
        kvItemHtml(t("sig.col.time"), escapeHtml(formatTimeNs(ev.timestamp_ns)), false, true),
        kvItemHtml(
          t("sig.col.dir"),
          `<span class="badge ${dirCls}">${escapeHtml(ev.direction)}</span>`
        ),
        kvItemHtml(
          t("sig.col.layer"),
          escapeHtml(`${ev.layer || "-"} (${ev.topic || "-"})`),
          false,
          true
        ),
        kvItemHtml(t("sig.col.enb"), ev.enb_id ? copyableHtml(ev.enb_id) : "-", false, true),
        kvItemHtml(t("ues.col.s1ap_ids"), escapeHtml(s1apIds), false, true),
        kvItemHtml(t("sig.col.imsi"), imsiHtml, true),
        kvItemHtml(
          t("sig.col.proc"),
          escapeHtml(
            [ev.s1ap_procedure, ev.nas_msg].filter(Boolean).join(" / ") || ev.topic || "-"
          ),
          true,
          true
        ),
        kvItemHtml(t("sig.col.summary"), escapeHtml(ev.summary || "-"), true),
      ];

      if (Array.isArray(ev.fault_applied) && ev.fault_applied.length > 0) {
        const badges = ev.fault_applied
          .map((fid) => `<span class="badge badge-warn mono">${escapeHtml(fid)}</span>`)
          .join(" ");
        items.push(kvItemHtml(t("sig.fault_hit_badge"), badges, true));
      }

      summaryPane.innerHTML = `<div class="kv-grid">${items.join("")}</div>`;
    }

    if (hexMeta && hexDump) {
      if (ev.raw_hex && String(ev.raw_hex).trim()) {
        const formatted = formatHexDump(ev.raw_hex);
        hexMeta.textContent = `${formatted.byteLen} bytes`;
        hexDump.classList.remove("hex-dump-empty");
        hexDump.textContent = formatted.text;
      } else {
        hexMeta.textContent = "0 bytes";
        hexDump.classList.add("hex-dump-empty");
        hexDump.textContent = t("sig.hex_empty");
      }
    }

    if (jsonDump) {
      jsonDump.textContent = JSON.stringify(ev, null, 2);
    }
  }

  function renderSignaling() {
    const tbody = $("sig-tbody");
    if (!tbody) return;

    const imsiFilter = ($("sig-filter-imsi")?.value || "").trim().toLowerCase();
    const textFilter = ($("sig-filter-text")?.value || "").trim().toLowerCase();
    const dirFilter = state.sigDirFilter;
    const layerFilter = state.sigLayerFilter;

    const filtered = state.events.filter((ev) => {
      if (dirFilter !== "ALL" && String(ev.direction || "").toUpperCase() !== dirFilter) {
        return false;
      }
      if (layerFilter === "FAULT") {
        const isFault =
          (Array.isArray(ev.fault_applied) && ev.fault_applied.length > 0) ||
          ev.topic === "fault";
        if (!isFault) return false;
      } else if (layerFilter === "S1AP") {
        if (String(ev.layer || "").toUpperCase() !== "S1AP") return false;
      } else if (layerFilter === "NAS") {
        const isNas =
          String(ev.layer || "").toUpperCase() === "NAS" || Boolean(ev.nas_msg);
        if (!isNas) return false;
      }
      if (imsiFilter && !(ev.imsi || "").toLowerCase().includes(imsiFilter)) return false;
      if (textFilter) {
        const hay = `${ev.s1ap_procedure || ""} ${ev.nas_msg || ""} ${ev.summary || ""} ${
          ev.topic || ""
        } ${ev.enb_id || ""}`.toLowerCase();
        if (!hay.includes(textFilter)) return false;
      }
      return true;
    });

    if (!filtered.length) {
      const noFilters =
        !imsiFilter && !textFilter && dirFilter === "ALL" && layerFilter === "ALL";
      const emptyKey =
        state.events.length === 0 && noFilters ? "sig.empty_waiting" : "sig.empty_no_match";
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
        const faultTag =
          Array.isArray(ev.fault_applied) && ev.fault_applied.length > 0
            ? ` <span class="badge badge-warn">${escapeHtml(t("sig.fault_hit_badge"))}</span>`
            : "";

        return `<tr class="${selected}" data-ev-seq="${escapeHtml(ev.seq)}">
          <td class="num mono tabular">${escapeHtml(ev.seq)}</td>
          <td class="mono">${escapeHtml(formatTimeNs(ev.timestamp_ns))}</td>
          <td><span class="badge ${dirCls}">${escapeHtml(ev.direction)}</span></td>
          <td class="mono">${escapeHtml(ev.layer)}</td>
          <td class="mono">${escapeHtml(ev.enb_id || "-")}</td>
          <td class="mono">${escapeHtml(ev.imsi || "-")}</td>
          <td class="mono">${escapeHtml(proc)}</td>
          <td>${escapeHtml(ev.summary)}${faultTag}</td>
        </tr>`;
      })
      .join("");
  }

  // ==========================================================================
  // View 5: S1-U Traffic Engine & HiDPI Canvas Charts
  // ==========================================================================

  function updateTrafficHud() {
    const pts = state.chartHistory;
    const latest = pts.length ? pts[pts.length - 1] : getAggregateRates();
    const peak = pts.length
      ? Math.max(0, ...pts.map((p) => Math.max(p.dlMbps, p.ulMbps)))
      : Math.max(latest.dlMbps, latest.ulMbps);

    const dlStr = `${latest.dlMbps.toFixed(2)} Mbps`;
    const ulStr = `${latest.ulMbps.toFixed(2)} Mbps`;
    const peakStr = `${peak.toFixed(2)} Mbps`;

    if ($("chart-hud-dl")) $("chart-hud-dl").textContent = dlStr;
    if ($("chart-hud-ul")) $("chart-hud-ul").textContent = ulStr;
    if ($("chart-hud-peak")) $("chart-hud-peak").textContent = peakStr;

    if ($("dash-dl-mbps")) $("dash-dl-mbps").textContent = dlStr;
    if ($("dash-ul-mbps")) $("dash-ul-mbps").textContent = ulStr;
    if ($("dash-flows-count")) $("dash-flows-count").textContent = String(state.flows.length);
  }

  function drawThroughputCanvas(canvasId, compact = false) {
    const canvas = $(canvasId);
    if (!canvas || !canvas.parentElement) return;
    const rect = canvas.parentElement.getBoundingClientRect();
    if (rect.width <= 10 || rect.height <= 10) return;

    const dpr = Math.min(window.devicePixelRatio || 1, 3);
    const w = Math.floor(rect.width);
    const h = Math.floor(rect.height);
    const targetW = Math.round(w * dpr);
    const targetH = Math.round(h * dpr);
    if (canvas.width !== targetW || canvas.height !== targetH) {
      canvas.width = targetW;
      canvas.height = targetH;
    }

    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const styles = getComputedStyle(document.documentElement);
    const bgColor = styles.getPropertyValue("--chart-bg").trim() || "#0f1726";
    const gridColor = styles.getPropertyValue("--chart-grid").trim() || "rgba(50,69,99,0.55)";
    const mutedColor = styles.getPropertyValue("--chart-muted").trim() || "#8b9bb4";
    const dlColor = styles.getPropertyValue("--chart-dl").trim() || "#3b82f6";
    const dlFill = styles.getPropertyValue("--chart-dl-fill").trim() || "rgba(59,130,246,0.14)";
    const ulColor = styles.getPropertyValue("--chart-ul").trim() || "#10b981";
    const ulFill = styles.getPropertyValue("--chart-ul-fill").trim() || "rgba(16,185,129,0.14)";
    const fontMono = styles.getPropertyValue("--mono").trim() || "monospace";

    ctx.fillStyle = bgColor;
    ctx.fillRect(0, 0, w, h);

    const padLeft = compact ? 40 : 48;
    const padRight = 12;
    const padTop = compact ? 12 : 16;
    const padBottom = compact ? 14 : 18;
    const plotW = Math.max(10, w - padLeft - padRight);
    const plotH = Math.max(10, h - padTop - padBottom);

    const pts = state.chartHistory;
    const rawMax = pts.length
      ? Math.max(...pts.map((p) => Math.max(p.dlMbps, p.ulMbps)))
      : 0;
    const maxMbps = rawMax <= 1 ? 1 : Math.ceil(rawMax * 1.15);

    // Subtle dashed horizontal gridlines + Y-axis labels
    const levels = compact ? 2 : 4;
    ctx.font = `${compact ? 10 : 10.5}px ${fontMono}`;
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";

    for (let i = 0; i <= levels; i++) {
      const ratio = i / levels;
      const y = Math.round(padTop + plotH * (1 - ratio)) + 0.5;
      const val = maxMbps * ratio;

      ctx.save();
      ctx.strokeStyle = gridColor;
      ctx.lineWidth = 1;
      if (i > 0) ctx.setLineDash([3, 3]);
      ctx.beginPath();
      ctx.moveTo(padLeft, y);
      ctx.lineTo(w - padRight, y);
      ctx.stroke();
      ctx.restore();

      ctx.fillStyle = mutedColor;
      const tickLabel = val >= 100 ? val.toFixed(0) : val.toFixed(1);
      ctx.fillText(tickLabel, padLeft - 6, y);
    }

    if (!pts.length) {
      ctx.fillStyle = mutedColor;
      ctx.font = `12px ${fontMono}`;
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(t("chart.waiting"), padLeft + plotW / 2, padTop + plotH / 2);
      return;
    }

    const baseY = padTop + plotH;
    const xStep = plotW / Math.max(1, MAX_CHART_POINTS - 1);
    const startIdx = MAX_CHART_POINTS - pts.length;

    const plotSeries = (key, strokeColor, fillColor) => {
      const coords = pts.map((p, idx) => {
        const x = padLeft + (startIdx + idx) * xStep;
        const clamped = Math.max(0, Math.min(maxMbps, p[key]));
        const y = baseY - (clamped / maxMbps) * plotH;
        return { x, y };
      });

      if (coords.length > 1) {
        ctx.fillStyle = fillColor;
        ctx.beginPath();
        ctx.moveTo(coords[0].x, baseY);
        coords.forEach((pt) => ctx.lineTo(pt.x, pt.y));
        ctx.lineTo(coords[coords.length - 1].x, baseY);
        ctx.closePath();
        ctx.fill();
      }

      ctx.strokeStyle = strokeColor;
      ctx.lineWidth = compact ? 1.75 : 2;
      ctx.lineJoin = "round";
      ctx.lineCap = "round";
      ctx.beginPath();
      coords.forEach((pt, idx) => {
        if (idx === 0) ctx.moveTo(pt.x, pt.y);
        else ctx.lineTo(pt.x, pt.y);
      });
      ctx.stroke();

      const last = coords[coords.length - 1];
      if (last) {
        ctx.fillStyle = strokeColor;
        ctx.beginPath();
        ctx.arc(last.x, last.y, compact ? 2.5 : 3, 0, Math.PI * 2);
        ctx.fill();
      }
    };

    plotSeries("dlMbps", dlColor, dlFill);
    plotSeries("ulMbps", ulColor, ulFill);
  }

  function redrawCharts() {
    updateTrafficHud();
    if (state.activeView === "dashboard") {
      drawThroughputCanvas("dashboard-traffic-chart", true);
    }
    if (state.activeView === "traffic") {
      drawThroughputCanvas("traffic-chart", false);
    }
  }

  function formatFlowModeSubline(f) {
    const parts = [];
    if (f.protocol === "IcmpEcho") {
      parts.push("ICMP");
    } else if (f.protocol === "Udp") {
      parts.push("UDP");
    } else if (f.protocol) {
      parts.push(String(f.protocol));
    }

    if (f.rate_mode === "MaxRate") {
      parts.push("MaxRate");
    } else if (f.rate_mode && typeof f.rate_mode === "object") {
      if (f.rate_mode.Cbr && f.rate_mode.Cbr.bps !== undefined) {
        parts.push(`CBR ${formatRateCompact(f.rate_mode.Cbr.bps)}`);
      } else if (f.rate_mode.Burst && f.rate_mode.Burst.peak_bps !== undefined) {
        parts.push(`Burst ${formatRateCompact(f.rate_mode.Burst.peak_bps)}`);
      }
    }

    if (f.echo_loopback) {
      parts.push("Echo");
    }
    return parts.join(" · ");
  }

  function buildFlowModeHtml(f) {
    const subline = formatFlowModeSubline(f);
    const payloadTitle =
      f.payload_size !== undefined && f.payload_size !== null
        ? ` title="${escapeHtml(`${f.payload_size} B`)}"`
        : "";
    const subHtml = subline
      ? `<div class="flow-mode-sub"${payloadTitle}>${escapeHtml(subline)}</div>`
      : "";
    return `<div class="flow-cell-stack">
      <div class="mono cell-primary">#${escapeHtml(f.flow_id)}</div>
      ${subHtml}
    </div>`;
  }

  function buildFlowTargetHtml(f) {
    if (f.imsi) {
      const ipText = f.ue_ip || t("ues.no_ip");
      const metaParts = [];
      if (f.enb_id) {
        const enbTitle = f.enb_name ? ` title="${escapeHtml(f.enb_name)}"` : "";
        metaParts.push(`<span${enbTitle}>eNB ${escapeHtml(f.enb_id)}</span>`);
      }
      if (f.ebi !== undefined && f.ebi !== null) {
        const bearerText =
          f.qci !== undefined && f.qci !== null
            ? `EBI ${f.ebi} / QCI ${f.qci}`
            : `EBI ${f.ebi}`;
        metaParts.push(`<span>${escapeHtml(bearerText)}</span>`);
      } else if (f.qci !== undefined && f.qci !== null) {
        metaParts.push(`<span>QCI ${escapeHtml(f.qci)}</span>`);
      }
      if (typeof f.is_endc_sgnb === "boolean") {
        const pathCls = f.is_endc_sgnb ? "badge-endc" : "badge-neutral";
        const pathText = f.is_endc_sgnb ? t("traffic.path.sgnb") : t("traffic.path.menb");
        metaParts.push(
          `<span class="badge ${pathCls} badge-compact">${escapeHtml(pathText)}</span>`
        );
      }
      if (f.target_ul_teid !== undefined && f.target_ul_teid !== null) {
        metaParts.push(`<span>TEID ${escapeHtml(f.target_ul_teid)}</span>`);
      }

      const metaRow = metaParts.length
        ? `<div class="flow-target-meta">${metaParts.join(
            '<span class="flow-meta-sep">·</span>'
          )}</div>`
        : "";

      return `<div class="flow-cell-stack">
        <div class="flow-target-primary">
          <button class="link-mono" type="button" data-open-ue-drawer="${escapeHtml(
            f.imsi
          )}" title="${escapeHtml(t("flows.open_ue_title", { imsi: f.imsi }))}">${escapeHtml(
        f.imsi
      )}</button>
          <span class="cell-secondary mono">${escapeHtml(ipText)}</span>
        </div>
        ${metaRow}
      </div>`;
    }

    const teidText =
      f.target_ul_teid !== undefined && f.target_ul_teid !== null
        ? `TEID ${f.target_ul_teid}`
        : "TEID -";
    return `<div class="flow-cell-stack">
      <div class="mono cell-primary">${escapeHtml(teidText)}</div>
      <div class="cell-secondary">${escapeHtml(t("flows.unassociated_teid"))}</div>
    </div>`;
  }

  function renderFlows(forceRebuild = false) {
    const countBadge = $("flow-count-badge");
    const tbody = $("flows-tbody");
    if (!tbody) return;

    const search = ($("flow-search")?.value || "").trim().toLowerCase();
    const filtered = state.flows.filter((f) => {
      if (!search) return true;
      const hay = `#${f.flow_id} ${f.flow_id} ${f.imsi || ""} ${f.ue_ip || ""} ${
        f.enb_id || ""
      } ${f.enb_name || ""} ${f.target_ul_teid ?? ""} ${f.ebi ?? ""} ${f.qci ?? ""} ${
        f.protocol || ""
      }`.toLowerCase();
      return hay.includes(search);
    });

    if (countBadge) {
      countBadge.textContent =
        filtered.length === state.flows.length
          ? String(state.flows.length)
          : `${filtered.length} / ${state.flows.length}`;
    }

    const lang = i18n ? i18n.getLang() : "zh-CN";

    if (!filtered.length) {
      const emptyKey = state.flows.length === 0 ? "flows.empty" : "flows.empty_filter";
      tbody.dataset.lang = lang;
      tbody.innerHTML = `<tr><td colspan="9" class="empty">${escapeHtml(t(emptyKey))}</td></tr>`;
      return;
    }

    const existingRows = [...tbody.querySelectorAll("tr[data-flow-row]")];
    const sameFlowSet =
      !forceRebuild &&
      tbody.dataset.lang === lang &&
      existingRows.length === filtered.length &&
      existingRows.every((row, idx) => row.dataset.flowRow === String(filtered[idx].flow_id));

    if (sameFlowSet) {
      filtered.forEach((f, idx) => {
        const row = existingRows[idx];
        const totalExpected = Number(f.rx_packets || 0) + Number(f.lost_packets || 0);
        const lossPct =
          totalExpected > 0 ? ((f.lost_packets / totalExpected) * 100).toFixed(2) : "0.00";
        const rtt =
          f.avg_rtt_us >= 1000
            ? `${(f.avg_rtt_us / 1000).toFixed(2)} ms`
            : `${Number(f.avg_rtt_us || 0).toFixed(1)} us`;
        const hasLoss = Number(f.lost_packets || 0) > 0;
        const hasOoo =
          Number(f.out_of_order_packets || 0) > 0 || Number(f.duplicate_packets || 0) > 0;

        const modeCell = row.querySelector('[data-cell="mode"]');
        if (modeCell) {
          const nextModeSig = `${f.flow_id}|${formatFlowModeSubline(f)}|${f.payload_size ?? ""}`;
          if (modeCell.dataset.sig !== nextModeSig) {
            modeCell.dataset.sig = nextModeSig;
            modeCell.innerHTML = buildFlowModeHtml(f);
          }
        }
        const targetCell = row.querySelector('[data-cell="target"]');
        if (targetCell) {
          const nextTargetSig = f.imsi
            ? `ue|${lang}|${f.imsi}|${f.ue_ip || ""}|${f.enb_id || ""}|${f.enb_name || ""}|${
                f.ebi ?? ""
              }|${f.qci ?? ""}|${f.is_endc_sgnb}|${f.target_ul_teid ?? ""}`
            : `teid|${lang}|${f.target_ul_teid ?? ""}`;
          if (targetCell.dataset.sig !== nextTargetSig) {
            targetCell.dataset.sig = nextTargetSig;
            targetCell.innerHTML = buildFlowTargetHtml(f);
          }
        }

        row.querySelector('[data-cell="dl"]').textContent = `↓ ${formatBps(f.dl_bps)}`;
        row.querySelector('[data-cell="ul"]').textContent = `↑ ${formatBps(f.ul_bps)}`;
        row.querySelector('[data-cell="tx"]').textContent = String(f.tx_packets);
        row.querySelector('[data-cell="rx"]').textContent = String(f.rx_packets);
        const lossCell = row.querySelector('[data-cell="loss"]');
        lossCell.textContent = `${lossPct}% (${f.lost_packets})`;
        lossCell.classList.toggle("cell-danger", hasLoss);
        const oooCell = row.querySelector('[data-cell="ooo"]');
        oooCell.textContent = `${f.out_of_order_packets} / ${f.duplicate_packets}`;
        oooCell.classList.toggle("cell-warn", hasOoo);
        row.querySelector('[data-cell="rtt"]').textContent = rtt;
        row.querySelector('[data-cell="sw"]').textContent = String(f.tunnel_switches);
      });
      return;
    }

    tbody.dataset.lang = lang;
    tbody.innerHTML = filtered
      .map((f) => {
        const totalExpected = Number(f.rx_packets || 0) + Number(f.lost_packets || 0);
        const lossPct =
          totalExpected > 0 ? ((f.lost_packets / totalExpected) * 100).toFixed(2) : "0.00";
        const rtt =
          f.avg_rtt_us >= 1000
            ? `${(f.avg_rtt_us / 1000).toFixed(2)} ms`
            : `${Number(f.avg_rtt_us || 0).toFixed(1)} us`;
        const draft = state.flowRateDrafts[f.flow_id] ?? "";
        const lossCls = Number(f.lost_packets || 0) > 0 ? " cell-danger" : "";
        const oooCls =
          Number(f.out_of_order_packets || 0) > 0 || Number(f.duplicate_packets || 0) > 0
            ? " cell-warn"
            : "";
        const modeSig = `${f.flow_id}|${formatFlowModeSubline(f)}|${f.payload_size ?? ""}`;
        const targetSig = f.imsi
          ? `ue|${lang}|${f.imsi}|${f.ue_ip || ""}|${f.enb_id || ""}|${f.enb_name || ""}|${
              f.ebi ?? ""
            }|${f.qci ?? ""}|${f.is_endc_sgnb}|${f.target_ul_teid ?? ""}`
          : `teid|${lang}|${f.target_ul_teid ?? ""}`;
        const modeHtml = buildFlowModeHtml(f);
        const targetHtml = buildFlowTargetHtml(f);

        return `<tr data-flow-row="${escapeHtml(f.flow_id)}">
          <td data-cell="mode" data-sig="${escapeHtml(modeSig)}">${modeHtml}</td>
          <td class="flow-target-cell" data-cell="target" data-sig="${escapeHtml(
            targetSig
          )}">${targetHtml}</td>
          <td class="num">
            <div class="flow-cell-stack">
              <div class="flow-rate-dl mono tabular nowrap" data-cell="dl">↓ ${escapeHtml(
                formatBps(f.dl_bps)
              )}</div>
              <div class="flow-rate-ul mono tabular nowrap" data-cell="ul">↑ ${escapeHtml(
                formatBps(f.ul_bps)
              )}</div>
            </div>
          </td>
          <td class="num">
            <div class="flow-cell-stack">
              <div class="mono tabular nowrap"><span class="flow-kv-tag">TX</span><span data-cell="tx">${escapeHtml(
                f.tx_packets
              )}</span></div>
              <div class="mono tabular nowrap cell-secondary"><span class="flow-kv-tag">RX</span><span data-cell="rx">${escapeHtml(
                f.rx_packets
              )}</span></div>
            </div>
          </td>
          <td class="num mono tabular nowrap${lossCls}" data-cell="loss">${escapeHtml(
          lossPct
        )}% (${escapeHtml(f.lost_packets)})</td>
          <td class="num mono tabular nowrap${oooCls}" data-cell="ooo">${escapeHtml(
          f.out_of_order_packets
        )} / ${escapeHtml(f.duplicate_packets)}</td>
          <td class="num mono tabular nowrap" data-cell="rtt">${escapeHtml(rtt)}</td>
          <td class="num mono tabular nowrap" data-cell="sw">${escapeHtml(f.tunnel_switches)}</td>
          <td class="actions-col">
            <div class="inline-rate-edit">
              <input type="number" class="input-rate" min="0.1" step="0.5" placeholder="${escapeHtml(
                t("flows.rate_placeholder")
              )}" value="${escapeHtml(draft)}" data-flow-rate-input="${escapeHtml(f.flow_id)}" />
              <button class="btn btn-primary btn-xs" type="button" data-flow-rate-apply="${escapeHtml(
                f.flow_id
              )}">${escapeHtml(t("flows.btn_set"))}</button>
              <button class="btn btn-danger btn-xs" type="button" data-flow-stop="${escapeHtml(
                f.flow_id
              )}">${escapeHtml(t("flows.btn_stop"))}</button>
            </div>
          </td>
        </tr>`;
      })
      .join("");
  }

  // ==========================================================================
  // View 6: Fault Injection Engine & Rule Builder Drawer
  // ==========================================================================

  function mapFormHookToBackend(hookVal) {
    const map = {
      dl_typed_s1ap: "dl_typed_s1ap",
      ul_typed_s1ap: "ul_typed_s1ap",
      dl_raw_s1ap: "dl_raw_s1ap",
      ul_raw_s1ap: "ul_raw_s1ap",
      transport: "transport",
      // Legacy aliases
      s1ap_outbound: "dl_typed_s1ap",
      s1ap_inbound: "ul_typed_s1ap",
      nas_outbound: "dl_typed_s1ap",
      nas_inbound: "ul_typed_s1ap",
      s1ap_raw_outbound: "dl_raw_s1ap",
      sctp_transport: "transport",
    };
    return map[hookVal] || "dl_typed_s1ap";
  }

  function syncFaultActionParam({ preserveValue = false } = {}) {
    const actionEl = $("fb-action-type");
    const paramEl = $("fb-action-param");
    if (!actionEl || !paramEl) return;

    const actionType = actionEl.value || "delay_ms";
    const curVal = paramEl.value.trim();

    if (actionType === "delay_ms") {
      paramEl.disabled = false;
      paramEl.placeholder = t("faults.builder.param_delay_placeholder");
      if (
        !preserveValue &&
        (!curVal || !/^\d+$/.test(curVal) || lastFaultActionType !== "delay_ms")
      ) {
        paramEl.value = "2000";
      }
    } else if (actionType === "remove_s1ap_ie") {
      paramEl.disabled = false;
      paramEl.placeholder = t("faults.builder.param_ie_placeholder");
      if (
        !preserveValue &&
        (!curVal || curVal === "2000" || !/^\d+$/.test(curVal) || lastFaultActionType !== "remove_s1ap_ie")
      ) {
        paramEl.value = "203";
      }
    } else if (actionType === "force_sctp_abort" || actionType === "sctp_abort") {
      paramEl.disabled = false;
      paramEl.placeholder = t("faults.builder.param_abort_placeholder");
      if (!preserveValue) {
        paramEl.value = "";
      }
    } else {
      paramEl.value = "";
      paramEl.placeholder = t("faults.builder.param_none_placeholder");
      paramEl.disabled = true;
    }

    lastFaultActionType = actionType;
  }

  function parseStrictU8Field(raw, errKey) {
    let parsed;
    if (/^0[xX][0-9a-fA-F]+$/.test(raw)) {
      parsed = parseInt(raw.slice(2), 16);
    } else if (/^\d+$/.test(raw)) {
      parsed = Number(raw);
    } else {
      throw new Error(t(errKey));
    }
    if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > 255) {
      throw new Error(t(errKey));
    }
    return parsed;
  }

  function buildGuidedFaultRule() {
    const rawId = ($("fb-id")?.value || "").trim();
    const id = rawId || `custom-rule-${Date.now()}`;

    const prioRaw = ($("fb-priority")?.value ?? "").trim();
    let priority = 100;
    if (prioRaw !== "") {
      if (!/^-?\d+$/.test(prioRaw)) {
        throw new Error(t("faults.err.invalid_priority"));
      }
      priority = Number(prioRaw);
      if (!Number.isSafeInteger(priority) || priority < -2147483648 || priority > 2147483647) {
        throw new Error(t("faults.err.invalid_priority"));
      }
    }

    const rawHook = $("fb-hook")?.value || "dl_typed_s1ap";
    const hook_point = mapFormHookToBackend(rawHook);

    const matcher = {};
    const imsi = ($("fb-match-imsi")?.value || "").trim();
    const enb = ($("fb-match-enb")?.value || "").trim();
    const s1apProcRaw = ($("fb-match-s1ap-proc")?.value || "").trim();
    const nasMsgRaw = ($("fb-match-nas-msg")?.value || "").trim();
    const hitMode = $("fb-hit-mode")?.value || "always";

    if (imsi) matcher.imsi = imsi;
    if (enb) matcher.enb_id = enb;
    if (s1apProcRaw) {
      matcher.s1ap_procedure_code = parseStrictU8Field(
        s1apProcRaw,
        "faults.err.invalid_s1ap_proc"
      );
    }
    if (nasMsgRaw) {
      matcher.nas_msg_type = parseStrictU8Field(nasMsgRaw, "faults.err.invalid_nas_msg");
    }
    if (hitMode === "once" || hitMode === "first_only") {
      matcher.nth_hit = { from: 1, to: 1 };
    } else if (hitMode === "first_3") {
      matcher.nth_hit = { from: 1, to: 3 };
    }

    const actionType = $("fb-action-type")?.value || "delay_ms";
    const paramRaw = ($("fb-action-param")?.value || "").trim();
    let action;

    switch (actionType) {
      case "delay_ms": {
        let ms = 2000;
        if (paramRaw !== "") {
          if (!/^\d+$/.test(paramRaw)) {
            throw new Error(t("faults.err.invalid_delay_ms"));
          }
          ms = Number(paramRaw);
          if (!Number.isSafeInteger(ms) || ms < 0) {
            throw new Error(t("faults.err.invalid_delay_ms"));
          }
        }
        action = { type: "delay_ms", min: ms, max: ms };
        break;
      }
      case "drop":
        action = { type: "drop" };
        break;
      case "corrupt_nas_mac":
      case "nas_bad_mac":
        action = { type: "nas_bad_mac" };
        break;
      case "corrupt_auth_mac":
      case "auth_bad_mac":
        action = { type: "auth_bad_mac" };
        break;
      case "sctp_abort":
      case "force_sctp_abort": {
        if (paramRaw !== "") {
          const hexBody = paramRaw.replace(/^0x/i, "");
          if (!/^[0-9a-fA-F]+$/.test(hexBody) || hexBody.length % 2 !== 0) {
            throw new Error(t("faults.err.invalid_cause_hex"));
          }
          action = { type: "force_sctp_abort", cause_hex: hexBody };
        } else {
          action = { type: "force_sctp_abort" };
        }
        break;
      }
      case "remove_s1ap_ie": {
        let ieId = 203;
        if (paramRaw !== "") {
          if (!/^\d+$/.test(paramRaw)) {
            throw new Error(t("faults.err.invalid_ie_id"));
          }
          ieId = Number(paramRaw);
          if (!Number.isSafeInteger(ieId) || ieId < 0 || ieId > 65535) {
            throw new Error(t("faults.err.invalid_ie_id"));
          }
        }
        action = { type: "remove_s1ap_ie", ie_id: ieId };
        break;
      }
      case "replace_s1ap_cause":
        action = {
          type: "replace_s1ap_cause",
          cause: { RadioNetwork: paramRaw || "RadioResourcesNotAvailable" },
        };
        break;
      default:
        action = { type: actionType };
        break;
    }

    return {
      id,
      enabled: true,
      priority,
      hook_point,
      matcher,
      actions: [action],
    };
  }

  function setFaultBuilderTab(tab) {
    const target = tab === "json" ? "json" : "form";
    document.querySelectorAll("[data-fault-tab]").forEach((btn) => {
      const active = btn.dataset.faultTab === target;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    const formPane = $("fault-form-pane");
    const jsonPane = $("fault-json-pane");
    if (formPane) formPane.classList.toggle("active", target === "form");
    if (jsonPane) jsonPane.classList.toggle("active", target === "json");
    const activePane = target === "json" ? jsonPane : formPane;
    const scrollEl = activePane ? activePane.querySelector(".drawer-tab-scroll") : null;
    if (scrollEl) scrollEl.scrollTop = 0;
  }

  function openFaultDrawer() {
    openDrawer("fault", {
      title: t("faults.builder.title"),
      subtitle: t("faults.builder.subtitle"),
    });
    if ($("fb-id")) $("fb-id").value = "";
    syncFaultActionParam();
    setFaultBuilderTab("form");
    if ($("custom-fault-json") && !$("custom-fault-json").value.trim()) {
      $("custom-fault-json").value = JSON.stringify(FAULT_PRESETS.s1setup_delay, null, 2);
    }
  }

  function renderFaults() {
    const enabledCount = state.faults.filter((f) => f.rule && f.rule.enabled).length;

    const banner = $("fault-active-banner");
    const bannerText = $("fault-active-banner-text");
    if (banner && bannerText) {
      banner.classList.toggle("hidden", enabledCount === 0);
      bannerText.textContent = t("faults.active_banner", { count: enabledCount });
    }

    // Update preset deployed badges
    const enabledRuleIds = new Set(
      state.faults.filter((f) => f.rule && f.rule.enabled).map((f) => f.rule.id)
    );
    Object.entries(FAULT_PRESETS).forEach(([key, preset]) => {
      const card = document.querySelector(`[data-preset="${key}"]`);
      const badge = document.querySelector(`[data-preset-status="${key}"]`);
      const deployed = enabledRuleIds.has(preset.id);
      if (card) card.classList.toggle("deployed", deployed);
      if (badge) badge.textContent = deployed ? t("faults.preset.deployed") : "";
    });

    if ($("fault-count-badge")) $("fault-count-badge").textContent = String(state.faults.length);
    const tbody = $("faults-tbody");
    if (!tbody) return;

    if (!state.faults.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty">${escapeHtml(
        t("faults.empty")
      )}</td></tr>`;
      return;
    }

    tbody.innerHTML = state.faults
      .map((item) => {
        const r = item.rule;
        const matcherSummary =
          Object.entries(r.matcher || {})
            .filter(([, v]) => v !== null && v !== undefined)
            .map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : v}`)
            .join(", ") || "*";
        const actionSummary = (r.actions || [])
          .map((a) => {
            if (!a || !a.type) return JSON.stringify(a);
            if (a.type === "delay_ms") return `delay_ms(${a.min}..${a.max})`;
            if (a.type === "remove_s1ap_ie") return `remove_s1ap_ie(${a.ie_id})`;
            return a.type;
          })
          .join(", ");

        return `<tr>
          <td>${copyableHtml(r.id)}</td>
          <td>${
            r.enabled
              ? `<span class="badge badge-ok">${escapeHtml(t("faults.status.enabled"))}</span>`
              : `<span class="badge badge-neutral">${escapeHtml(t("faults.status.disabled"))}</span>`
          }</td>
          <td class="num mono tabular">${escapeHtml(r.priority)}</td>
          <td class="mono">${escapeHtml(r.hook_point)}</td>
          <td class="mono">${escapeHtml(matcherSummary)}</td>
          <td class="mono">${escapeHtml(actionSummary)}</td>
          <td class="num mono tabular">${escapeHtml(item.total_matches)} / <strong>${escapeHtml(
          item.applied_hits
        )}</strong></td>
          <td class="actions-col">
            <div class="row-actions">
              <button class="btn btn-ghost btn-xs" type="button" data-fault-toggle="${escapeHtml(
                r.id
              )}" data-next="${!r.enabled}">${escapeHtml(
          r.enabled ? t("faults.btn.disable") : t("faults.btn.enable")
        )}</button>
              <button class="btn btn-danger btn-xs" type="button" data-fault-del="${escapeHtml(
                r.id
              )}">${escapeHtml(t("faults.btn.delete"))}</button>
            </div>
          </td>
        </tr>`;
      })
      .join("");
  }

  // ==========================================================================
  // View 7: Local HSS Subscribers & Add/Edit Drawer
  // ==========================================================================

  // Required exact function name by api_integration.rs
  function syncSubscriberAlgoForm() {
    const algoEl = $("sub-algo");
    const opcEl = $("sub-opc");
    const opEl = $("sub-op");
    if (!algoEl || !opcEl) return;
    if (algoEl.value === "xor") {
      const curOpc = opcEl.value.trim();
      const curOp = opEl ? opEl.value.trim() : "";
      if (curOpc || curOp) {
        lastMilenageOpc = curOpc;
        lastMilenageOp = curOp;
      }
      opcEl.value = "";
      opcEl.disabled = true;
      if (opEl) {
        opEl.value = "";
        opEl.disabled = true;
      }
    } else {
      opcEl.disabled = false;
      if (opEl) opEl.disabled = false;
      const hasOpc = Boolean(opcEl.value.trim());
      const hasOp = Boolean(opEl && opEl.value.trim());
      if (!hasOpc && !hasOp) {
        if (lastMilenageOp && !lastMilenageOpc && opEl) {
          opEl.value = lastMilenageOp;
        } else {
          opcEl.value = lastMilenageOpc || DEFAULT_SUB_OPC;
          if (opEl && lastMilenageOp) {
            opEl.value = lastMilenageOp;
          }
        }
      }
    }
  }

  function renderSubscribers() {
    const tbody = $("subs-tbody");
    const countBadge = $("sub-count-badge");
    if (!tbody) return;

    const search = ($("sub-search")?.value || "").trim().toLowerCase();
    const algoFilter = $("sub-algo-filter")?.value || "all";
    const endcFilter = $("sub-endc-filter")?.value || "all";

    const filtered = state.subscribers.filter((s) => {
      if (algoFilter !== "all" && String(s.auth_algo || "").toLowerCase() !== algoFilter) {
        return false;
      }
      if (endcFilter === "allowed" && !s.allow_endc) return false;
      if (endcFilter === "lte_only" && s.allow_endc) return false;
      if (search) {
        const hay = `${s.imsi || ""} ${s.apn || ""}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });

    if (countBadge) {
      countBadge.textContent =
        filtered.length === state.subscribers.length
          ? String(state.subscribers.length)
          : `${filtered.length} / ${state.subscribers.length}`;
    }

    if (!filtered.length) {
      const emptyKey = state.subscribers.length === 0 ? "subs.empty" : "subs.empty_filter";
      tbody.innerHTML = `<tr><td colspan="8" class="empty">${escapeHtml(t(emptyKey))}</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map(
        (s) => `<tr>
        <td>${copyableHtml(s.imsi)}</td>
        <td class="mono">${escapeHtml(s.auth_algo)}</td>
        <td class="num mono tabular">${escapeHtml(s.sqn)}</td>
        <td class="mono">${escapeHtml(s.apn)}</td>
        <td class="num mono tabular">${escapeHtml(s.default_qci)}</td>
        <td class="mono tabular">${escapeHtml(formatBps(s.ue_ambr_dl))} / ${escapeHtml(
          formatBps(s.ue_ambr_ul)
        )}</td>
        <td>${
          s.allow_endc
            ? `<span class="badge badge-endc">${escapeHtml(t("subs.endc.allowed"))}</span>`
            : `<span class="badge badge-neutral">${escapeHtml(t("subs.endc.lte_only"))}</span>`
        }</td>
        <td class="actions-col">
          <div class="row-actions">
            <button class="btn btn-ghost btn-xs" type="button" data-sub-edit="${escapeHtml(
              s.imsi
            )}">${escapeHtml(t("subs.action.edit"))}</button>
            <button class="btn btn-danger btn-xs" type="button" data-sub-del="${escapeHtml(
              s.imsi
            )}">${escapeHtml(t("subs.action.delete"))}</button>
          </div>
        </td>
      </tr>`
      )
      .join("");
  }

  function openSubscriberDrawer(sub = null) {
    const isEdit = Boolean(sub);
    openDrawer("sub", {
      id: isEdit ? sub.imsi : null,
      mode: isEdit ? "edit" : "add",
      title: isEdit ? t("subs.drawer.edit_title") : t("subs.drawer.add_title"),
      subtitle: isEdit ? sub.imsi : t("subs.drawer.subtitle"),
    });

    const imsiEl = $("sub-imsi");
    const algoEl = $("sub-algo");
    const apnEl = $("sub-apn");
    const kEl = $("sub-k");
    const opcEl = $("sub-opc");
    const opEl = $("sub-op");
    const amfEl = $("sub-amf");
    const sqnEl = $("sub-sqn");
    const qciEl = $("sub-qci");
    const endcEl = $("sub-endc");
    const ambrDlEl = $("sub-ambr-dl");
    const ambrUlEl = $("sub-ambr-ul");

    if (isEdit) {
      const algo = String(sub.auth_algo || "milenage").toLowerCase();
      if (imsiEl) {
        imsiEl.value = sub.imsi || "";
        imsiEl.readOnly = true;
      }
      if (algoEl) algoEl.value = algo;
      if (apnEl) apnEl.value = sub.apn || "internet";
      if (kEl) kEl.value = bytesToHex(sub.k) || DEFAULT_SUB_K;
      const opHex = sub.op ? bytesToHex(sub.op) : "";
      // When OP is configured, treat OP as primary credential and leave OPc empty
      // because mme-common derives and stores OPc alongside OP.
      const opcHex = opHex ? "" : (sub.opc ? bytesToHex(sub.opc) : "");
      if (opcEl) opcEl.value = opcHex;
      if (opEl) opEl.value = opHex;
      if (algo === "xor") {
        lastMilenageOpc = DEFAULT_SUB_OPC;
        lastMilenageOp = "";
      } else if (opcHex || opHex) {
        lastMilenageOpc = opcHex;
        lastMilenageOp = opHex;
      }
      if (amfEl) amfEl.value = bytesToHex(sub.amf) || DEFAULT_SUB_AMF;
      if (sqnEl) sqnEl.value = String(sub.sqn ?? 32);
      if (qciEl) qciEl.value = String(sub.default_qci ?? 9);
      if (endcEl) endcEl.checked = Boolean(sub.allow_endc);
      if (ambrDlEl) ambrDlEl.value = String(sub.ue_ambr_dl ?? 5000000000);
      if (ambrUlEl) ambrUlEl.value = String(sub.ue_ambr_ul ?? 1000000000);
    } else {
      if (imsiEl) {
        imsiEl.value = "";
        imsiEl.readOnly = false;
      }
      if (algoEl) algoEl.value = "milenage";
      if (apnEl) apnEl.value = "internet";
      if (kEl) kEl.value = DEFAULT_SUB_K;
      lastMilenageOpc = DEFAULT_SUB_OPC;
      lastMilenageOp = "";
      if (opcEl) opcEl.value = DEFAULT_SUB_OPC;
      if (opEl) opEl.value = "";
      if (amfEl) amfEl.value = DEFAULT_SUB_AMF;
      if (sqnEl) sqnEl.value = "32";
      if (qciEl) qciEl.value = "9";
      if (endcEl) endcEl.checked = true;
      if (ambrDlEl) ambrDlEl.value = "5000000000";
      if (ambrUlEl) ambrUlEl.value = "1000000000";
    }

    syncSubscriberAlgoForm();
    const scrollEl = $("sub-drawer-scroll");
    if (scrollEl) scrollEl.scrollTop = 0;
    if (!isEdit && imsiEl) imsiEl.focus();
  }

  // ==========================================================================
  // View 8: NE & Security Configuration + Visual Priority Reorderer
  // ==========================================================================

  function syncSecurityHiddenInputs() {
    if ($("input-eea-order")) $("input-eea-order").value = state.securityDraft.eea.join(",");
    if ($("input-eia-order")) $("input-eia-order").value = state.securityDraft.eia.join(",");
  }

  function renderPriorityList(kind, containerId, items) {
    const el = $(containerId);
    if (!el) return;
    el.innerHTML = items
      .map((algo, idx) => {
        const desc = translateMapped("security.algo", algo);
        return `<div class="priority-item">
          <div class="priority-item-left">
            <span class="priority-rank">${idx + 1}</span>
            <span class="priority-code">${escapeHtml(algo)}</span>
            <span class="priority-desc">${escapeHtml(desc)}</span>
          </div>
          <div class="priority-controls">
            <button class="btn-icon" type="button" data-sec-move="${kind}" data-sec-idx="${idx}" data-sec-dir="-1" title="${escapeHtml(
          t("security.move_up")
        )}" aria-label="${escapeHtml(t("security.move_up"))}"${idx === 0 ? " disabled" : ""}>
              ${ICON_CHEVRON_UP}
            </button>
            <button class="btn-icon" type="button" data-sec-move="${kind}" data-sec-idx="${idx}" data-sec-dir="1" title="${escapeHtml(
          t("security.move_down")
        )}" aria-label="${escapeHtml(t("security.move_down"))}"${
          idx === items.length - 1 ? " disabled" : ""
        }>
              ${ICON_CHEVRON_DOWN}
            </button>
          </div>
        </div>`;
      })
      .join("");
  }

  function renderSecurityPriorityLists() {
    const lang = i18n ? i18n.getLang() : "zh-CN";
    const sig = `${state.securityDraft.eea.join(",")}|${state.securityDraft.eia.join(",")}|${lang}`;
    if (sig !== state.lastSecRenderSig) {
      state.lastSecRenderSig = sig;
      renderPriorityList("eea", "eea-priority-list", state.securityDraft.eea);
      renderPriorityList("eia", "eia-priority-list", state.securityDraft.eia);
    }
    syncSecurityHiddenInputs();
  }

  function renderConfig() {
    const sec = (state.config && state.config.security) || {};
    const liveEea =
      Array.isArray(sec.ciphering_order) && sec.ciphering_order.length
        ? sec.ciphering_order
        : DEFAULT_EEA_ORDER;
    const liveEia =
      Array.isArray(sec.integrity_order) && sec.integrity_order.length
        ? sec.integrity_order
        : DEFAULT_EIA_ORDER;

    if ($("sec-current-badge")) {
      $("sec-current-badge").textContent = `${liveEea[0] || "-"} / ${liveEia[0] || "-"}`;
    }

    if (!state.securityDraft.dirty) {
      state.securityDraft.eea = liveEea.slice();
      state.securityDraft.eia = liveEia.slice();
    }
    renderSecurityPriorityLists();

    const backendBadge = $("config-backend-badge");
    const s1mme = (state.config && state.config.s1_mme) || {};
    const backend =
      (state.health && state.health.sctp_backend) || s1mme.sctp_backend || "--";
    if (backendBadge) backendBadge.textContent = backend;

    const neGrid = $("config-ne-grid");
    if (!neGrid || !state.config) return;

    const mme = state.config.mme || {};
    const s1u = state.config.s1_u || {};
    const pcap = state.config.pcap || {};
    const dnsList = [s1u.dns_primary, s1u.dns_secondary].filter(Boolean).join(", ") || "-";
    const tunText = s1u.enable_tun
      ? `${t("common.yes")}${s1u.tun_name ? ` (${s1u.tun_name})` : ""}`
      : t("common.no");

    const sectionHtml = (titleKey, kvList) => `<div class="config-section">
      <div class="config-section-title">${escapeHtml(t(titleKey))}</div>
      <div class="kv-grid">${kvList.join("")}</div>
    </div>`;

    neGrid.innerHTML = [
      sectionHtml("config.section.identity", [
        kvItemHtml(t("config.label.mme"), escapeHtml(mme.name || "-")),
        kvItemHtml(t("config.label.plmn"), escapeHtml(formatPlmn(mme.plmn)), false, true),
        kvItemHtml(t("config.label.mmegi"), escapeHtml(mme.mmegi ?? "-"), false, true),
        kvItemHtml(t("config.label.mmec"), escapeHtml(mme.mmec ?? "-"), false, true),
        kvItemHtml(t("config.label.rel_cap"), escapeHtml(mme.relative_capacity ?? "-"), false, true),
        kvItemHtml(
          t("config.label.tacs"),
          escapeHtml((mme.supported_tacs || []).join(", ") || "-"),
          false,
          true
        ),
      ]),
      sectionHtml("config.section.s1mme", [
        kvItemHtml(
          t("config.label.s1mme_bind"),
          copyableHtml(s1mme.bind_addr ? `${s1mme.bind_addr}:${s1mme.port || 36412}` : "-"),
          false,
          true
        ),
        kvItemHtml(t("config.label.sctp_backend"), escapeHtml(backend), false, true),
        kvItemHtml(
          t("config.label.heartbeat"),
          escapeHtml(
            `${s1mme.heartbeat_interval_ms ?? 5000} ms × ${s1mme.max_heartbeat_missed ?? 3}`
          ),
          true,
          true
        ),
      ]),
      sectionHtml("config.section.s1u", [
        kvItemHtml(
          t("config.label.s1u_bind"),
          copyableHtml(s1u.bind_addr ? `${s1u.bind_addr}:${s1u.port || 2152}` : "-"),
          false,
          true
        ),
        kvItemHtml(t("config.label.ue_pool"), copyableHtml(s1u.ue_ipv4_cidr || "-"), false, true),
        kvItemHtml(t("config.label.dns"), escapeHtml(dnsList), false, true),
        kvItemHtml(t("config.label.mtu"), escapeHtml(s1u.mtu ?? "-"), false, true),
        kvItemHtml(t("config.label.tun"), escapeHtml(tunText), true),
      ]),
      sectionHtml("config.section.runtime", [
        kvItemHtml(t("config.label.pcap_dir"), escapeHtml(pcap.output_dir || "-"), false, true),
        kvItemHtml(
          t("config.label.pcap_gtpu"),
          escapeHtml(translateMapped("pcap.gtpu_short", pcap.gtpu_mode)),
          false
        ),
      ]),
    ].join("");
  }

  // ==========================================================================
  // Global Slide-Over Drawer Manager (Resizable Width + Tabbed Panes)
  // ==========================================================================

  function getMaxDrawerWidth() {
    const vwLimit = Math.floor(window.innerWidth * 0.92);
    return Math.max(MIN_DRAWER_WIDTH, Math.min(MAX_DRAWER_WIDTH, vwLimit));
  }

  function readSavedDrawerWidth() {
    let raw = null;
    try {
      if (window.__mmeUiStorage && typeof window.__mmeUiStorage.get === "function") {
        raw = window.__mmeUiStorage.get(DRAWER_WIDTH_KEY);
      } else if (typeof localStorage !== "undefined") {
        raw = localStorage.getItem(DRAWER_WIDTH_KEY);
      }
    } catch (_) {
      // Ignore storage read errors.
    }
    const parsed = Number(raw);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : DEFAULT_DRAWER_WIDTH;
  }

  let cancelDrawerResize = () => {};

  function applyDrawerWidth(px, { persist = false, updatePreferred = true } = {}) {
    const panel = $("drawer-panel");
    const handle = $("drawer-resize-handle");
    const maxW = getMaxDrawerWidth();
    const raw = Number(px);
    const target = Number.isFinite(raw) ? Math.round(raw) : DEFAULT_DRAWER_WIDTH;
    const preferred = Math.max(MIN_DRAWER_WIDTH, Math.min(MAX_DRAWER_WIDTH, target));
    if (updatePreferred) {
      state.drawerWidth = preferred;
    }
    const applied = Math.max(MIN_DRAWER_WIDTH, Math.min(maxW, target));

    if (panel) {
      panel.style.setProperty("--drawer-width", `${applied}px`);
    }
    if (handle) {
      handle.setAttribute("aria-valuemin", String(MIN_DRAWER_WIDTH));
      handle.setAttribute("aria-valuemax", String(maxW));
      handle.setAttribute("aria-valuenow", String(applied));
    }
    if (persist) {
      persistUiPref(DRAWER_WIDTH_KEY, String(updatePreferred ? preferred : applied));
    }
    return applied;
  }

  function initDrawerResize() {
    const handle = $("drawer-resize-handle");
    if (!handle) return;

    let activePointerId = null;
    let startX = 0;
    let startWidth = DEFAULT_DRAWER_WIDTH;
    let moved = false;

    const finishResize = (shouldPersist) => {
      if (activePointerId === null) return;
      const pid = activePointerId;
      const didMove = moved;
      activePointerId = null;
      moved = false;
      const panel = $("drawer-panel");
      if (panel) panel.classList.remove("resizing");
      document.body.classList.remove("drawer-resizing");
      try {
        if (handle.hasPointerCapture && handle.hasPointerCapture(pid)) {
          handle.releasePointerCapture(pid);
        }
      } catch (_) {
        // Ignore pointer capture release errors.
      }
      if (shouldPersist && didMove) {
        applyDrawerWidth(state.drawerWidth, { persist: true, updatePreferred: true });
      }
    };

    cancelDrawerResize = () => finishResize(false);

    handle.addEventListener("pointerdown", (e) => {
      if (e.button !== 0) return;
      e.preventDefault();
      const panel = $("drawer-panel");
      activePointerId = e.pointerId;
      startX = e.clientX;
      const rectWidth = panel ? panel.getBoundingClientRect().width : 0;
      startWidth = rectWidth > 0 ? rectWidth : state.drawerWidth;
      moved = false;
      if (panel) panel.classList.add("resizing");
      document.body.classList.add("drawer-resizing");
      try {
        if (handle.setPointerCapture) {
          handle.setPointerCapture(e.pointerId);
        }
      } catch (_) {
        // Ignore pointer capture errors.
      }
    });

    handle.addEventListener("pointermove", (e) => {
      if (activePointerId === null || e.pointerId !== activePointerId) return;
      if (e.pointerType === "mouse" && e.buttons === 0) {
        finishResize(moved);
        return;
      }
      const dx = startX - e.clientX;
      if (!moved && Math.abs(dx) < 2) return;
      moved = true;
      const clampedDrag = Math.max(MIN_DRAWER_WIDTH, Math.min(getMaxDrawerWidth(), startWidth + dx));
      applyDrawerWidth(clampedDrag, { persist: false, updatePreferred: true });
    });

    handle.addEventListener("pointerup", (e) => {
      if (e.pointerId !== activePointerId) return;
      finishResize(true);
    });

    handle.addEventListener("pointercancel", (e) => {
      if (e.pointerId !== activePointerId) return;
      finishResize(true);
    });

    handle.addEventListener("lostpointercapture", (e) => {
      if (e.pointerId === activePointerId) {
        finishResize(moved);
      }
    });

    window.addEventListener("blur", () => finishResize(false));

    handle.addEventListener("dblclick", (e) => {
      e.preventDefault();
      finishResize(false);
      applyDrawerWidth(DEFAULT_DRAWER_WIDTH, { persist: true, updatePreferred: true });
    });

    handle.addEventListener("keydown", (e) => {
      const currentApplied = Math.max(
        MIN_DRAWER_WIDTH,
        Math.min(getMaxDrawerWidth(), state.drawerWidth)
      );
      if (e.key === "ArrowLeft") {
        e.preventDefault();
        applyDrawerWidth(Math.min(getMaxDrawerWidth(), currentApplied + 32), {
          persist: true,
          updatePreferred: true,
        });
      } else if (e.key === "ArrowRight") {
        e.preventDefault();
        applyDrawerWidth(Math.max(MIN_DRAWER_WIDTH, currentApplied - 32), {
          persist: true,
          updatePreferred: true,
        });
      } else if (e.key === "Home") {
        e.preventDefault();
        applyDrawerWidth(DEFAULT_DRAWER_WIDTH, { persist: true, updatePreferred: true });
      }
    });
  }

  function openDrawer(type, opts = {}) {
    state.drawer.open = true;
    state.drawer.type = type;
    state.drawer.id = opts.id ?? null;
    state.drawer.mode = opts.mode || "add";
    state.drawer.ueDetail = opts.ueDetail ?? null;

    if ($("drawer-title")) $("drawer-title").textContent = opts.title || "";
    if ($("drawer-subtitle")) $("drawer-subtitle").textContent = opts.subtitle || "";

    ["enb", "ue", "sub", "fault"].forEach((paneName) => {
      const pane = $(`drawer-${paneName}-content`);
      if (pane) pane.classList.toggle("hidden", paneName !== type);
    });

    applyDrawerWidth(state.drawerWidth, { persist: false, updatePreferred: false });

    if ($("drawer-backdrop")) $("drawer-backdrop").classList.remove("hidden");
    if ($("drawer-panel")) $("drawer-panel").classList.remove("hidden");
  }

  function closeDrawer() {
    cancelDrawerResize();
    ueDrawerRequestSeq += 1;
    state.drawer.open = false;
    state.drawer.type = null;
    state.drawer.id = null;
    state.drawer.ueDetail = null;
    if ($("drawer-panel")) $("drawer-panel").classList.remove("resizing");
    document.body.classList.remove("drawer-resizing");
    if ($("drawer-backdrop")) $("drawer-backdrop").classList.add("hidden");
    if ($("drawer-panel")) $("drawer-panel").classList.add("hidden");
  }

  function pruneStaleFlowRateDrafts() {
    const activeIds = new Set(state.flows.map((f) => String(f.flow_id)));
    Object.keys(state.flowRateDrafts).forEach((fid) => {
      if (!activeIds.has(fid)) {
        delete state.flowRateDrafts[fid];
      }
    });
  }

  function pruneStaleBearerQciDrafts() {
    const activeKeys = new Set();
    state.ues.forEach((u) => {
      (u.bearers || []).forEach((b) => {
        activeKeys.add(`${u.imsi}:${b.ebi}`);
      });
    });
    Object.keys(state.bearerQciDrafts).forEach((key) => {
      if (!activeKeys.has(key)) {
        delete state.bearerQciDrafts[key];
      }
    });
  }

  function refreshOpenDrawer() {
    if (!state.drawer.open) return;
    if (state.drawer.type === "enb") {
      renderEnbDrawer();
    } else if (state.drawer.type === "ue") {
      const cached = state.ues.find((u) => u.imsi === state.drawer.id);
      state.drawer.ueDetail = cached || null;
      renderUeDrawer();
    } else if (state.drawer.type === "sub") {
      if ($("drawer-title")) {
        $("drawer-title").textContent =
          state.drawer.mode === "edit" ? t("subs.drawer.edit_title") : t("subs.drawer.add_title");
      }
      if ($("drawer-subtitle") && state.drawer.mode !== "edit") {
        $("drawer-subtitle").textContent = t("subs.drawer.subtitle");
      }
    } else if (state.drawer.type === "fault") {
      if ($("drawer-title")) $("drawer-title").textContent = t("faults.builder.title");
      if ($("drawer-subtitle")) $("drawer-subtitle").textContent = t("faults.builder.subtitle");
    }
  }

  // ==========================================================================
  // Full Localized Re-Render & Data Refresh
  // ==========================================================================

  function rerenderLocalizedViews() {
    updateLangToggleUi();
    updateThemeToggleUi();
    updateWsDotUi();
    updateSignalingControlsUi();
    syncFaultActionParam({ preserveValue: true });
    renderShellStatus();
    renderDashboard();
    renderEnbs();
    renderUes();
    renderPcapSessions();
    renderSignaling();
    renderInspector();
    renderFlows(true);
    renderFaults();
    renderSubscribers();
    renderConfig();
    refreshOpenDrawer();
    redrawCharts();
  }

  function mergeSignalingEvents(incoming, { respectPause = true } = {}) {
    const isInitialBackfill = !state.eventsBackfilled && !respectPause;
    if (isInitialBackfill) {
      state.eventsBackfilled = true;
    }
    if (!Array.isArray(incoming) || incoming.length === 0) {
      return 0;
    }

    let maxIncomingSeq = state.lastEventSeq;
    for (const ev of incoming) {
      if (ev && typeof ev.seq === "number" && Number.isFinite(ev.seq)) {
        if (ev.seq > maxIncomingSeq) maxIncomingSeq = ev.seq;
      }
    }

    if (respectPause && state.paused && !isInitialBackfill) {
      state.lastEventSeq = maxIncomingSeq;
      return 0;
    }

    const seenSeqs = new Set();
    for (const existing of state.events) {
      if (existing && existing.seq !== undefined && existing.seq !== null) {
        seenSeqs.add(existing.seq);
      }
    }

    const sortedIncoming = incoming
      .filter((ev) => ev && typeof ev === "object" && ev.topic !== "traffic")
      .slice()
      .sort((a, b) => Number(a.seq || 0) - Number(b.seq || 0));

    let added = 0;
    let needsSort = false;
    let prevSeq =
      state.events.length > 0
        ? Number(state.events[state.events.length - 1].seq || 0)
        : -Infinity;

    for (const ev of sortedIncoming) {
      const seq = ev.seq;
      if (seq !== undefined && seq !== null) {
        if (typeof seq === "number" && Number.isFinite(seq) && seq <= state.clearedUpToSeq) {
          continue;
        }
        if (seenSeqs.has(seq)) continue;
        seenSeqs.add(seq);
        if (typeof seq === "number" && Number.isFinite(seq)) {
          if (seq > state.lastEventSeq) state.lastEventSeq = seq;
          if (seq < prevSeq) needsSort = true;
          prevSeq = seq;
        }
      }
      state.events.push(ev);
      added += 1;
    }

    if (maxIncomingSeq > state.lastEventSeq) {
      state.lastEventSeq = maxIncomingSeq;
    }

    if (added === 0) return 0;

    if (needsSort) {
      state.events.sort((a, b) => Number(a.seq || 0) - Number(b.seq || 0));
    }
    if (state.events.length > MAX_EVENTS) {
      state.events = state.events.slice(-MAX_EVENTS);
    }

    if ($("nav-badge-sig")) $("nav-badge-sig").textContent = String(state.events.length);
    renderDashboardRecentEvents();
    if (state.activeView === "signaling") {
      renderSignaling();
    }
    return added;
  }

  async function refreshAll(manual = false) {
    const isManual = manual === true;
    if (state.isRefreshing) {
      state.refreshPending = true;
      if (isManual) state.refreshPendingManual = true;
      return;
    }
    state.isRefreshing = true;
    try {
      const shouldPollEvents = !state.eventsBackfilled || state.wsStatus !== "connected";
      const sinceSeq = state.eventsBackfilled ? state.lastEventSeq : 0;
      const [health, config, enbs, ues, subs, faults, flows, pcapActive, eventsResp] =
        await Promise.all([
          api("GET", "/api/v1/health"),
          api("GET", "/api/v1/config"),
          api("GET", "/api/v1/enbs"),
          api("GET", "/api/v1/ues"),
          api("GET", "/api/v1/subscribers"),
          api("GET", "/api/v1/faults"),
          api("GET", "/api/v1/traffic/flows"),
          api("GET", "/api/v1/pcap/sessions"),
          shouldPollEvents
            ? api("GET", `/api/v1/events?since_seq=${sinceSeq}&limit=300`).catch(() => null)
            : Promise.resolve(null),
        ]);
      state.httpHealthy = true;
      state.health = health;
      state.config = config;
      state.enbs = enbs || [];
      state.ues = ues || [];
      state.subscribers = subs || [];
      state.faults = faults || [];
      state.flows = flows || [];
      state.pcapActive = pcapActive || [];

      pruneStaleFlowRateDrafts();
      pruneStaleBearerQciDrafts();

      if (Array.isArray(eventsResp)) {
        mergeSignalingEvents(eventsResp, { respectPause: state.eventsBackfilled });
      }

      if (state.chartHistory.length === 0 || Date.now() - state.lastWsTrafficAt >= 2500) {
        const { dlMbps, ulMbps } = getAggregateRates();
        state.chartHistory.push({ dlMbps, ulMbps });
        if (state.chartHistory.length > MAX_CHART_POINTS) state.chartHistory.shift();
      }

      updateWsDotUi();
      renderShellStatus();
      renderDashboard();
      renderEnbs();
      renderUes();
      renderSubscribers();
      renderFaults();
      renderFlows();
      renderPcapSessions();
      renderConfig();
      refreshOpenDrawer();
      redrawCharts();
    } catch (err) {
      state.httpHealthy = false;
      updateWsDotUi();
      const now = Date.now();
      if (isManual || now - state.lastRefreshErrorAt >= 15000) {
        state.lastRefreshErrorAt = now;
        toast(t("toast.refresh_failed", { error: err.message }), "err");
      }
    } finally {
      state.isRefreshing = false;
      if (state.refreshPending) {
        const nextManual = state.refreshPendingManual;
        state.refreshPending = false;
        state.refreshPendingManual = false;
        refreshAll(nextManual);
      }
    }
  }

  // ==========================================================================
  // WebSocket Real-Time Event & Telemetry Stream
  // ==========================================================================

  function scheduleWsReconnect() {
    if (state.wsReconnectTimer) {
      clearTimeout(state.wsReconnectTimer);
      state.wsReconnectTimer = null;
    }
    const delayMs = WS_BACKOFF_MS[Math.min(state.wsRetryCount, WS_BACKOFF_MS.length - 1)];
    state.wsRetryCount += 1;
    state.wsReconnectTimer = setTimeout(connectWs, delayMs);
  }

  function connectWs() {
    if (state.wsReconnectTimer) {
      clearTimeout(state.wsReconnectTimer);
      state.wsReconnectTimer = null;
    }
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const basePath = (location.pathname || "/").replace(/\/[^/]*$/, "");
    const url = `${proto}//${location.host}${basePath}` + "/api/v1/ws/events?topics=all";
    state.wsStatus = "connecting";
    updateWsDotUi();

    let ws;
    try {
      ws = new WebSocket(url);
    } catch (_) {
      state.wsStatus = "disconnected";
      updateWsDotUi();
      scheduleWsReconnect();
      return;
    }
    state.ws = ws;

    ws.onopen = () => {
      if (state.ws !== ws) return;
      const wasReconnect = state.wsRetryCount > 0;
      state.wsStatus = "connected";
      state.wsRetryCount = 0;
      updateWsDotUi();
      if (wasReconnect && state.eventsBackfilled) {
        api("GET", `/api/v1/events?since_seq=${state.lastEventSeq}&limit=300`)
          .then((evs) => {
            if (Array.isArray(evs)) {
              mergeSignalingEvents(evs, { respectPause: true });
            }
          })
          .catch(() => {});
      }
    };

    ws.onclose = () => {
      if (state.ws !== ws) return;
      state.wsStatus = "disconnected";
      updateWsDotUi();
      scheduleWsReconnect();
    };

    ws.onmessage = (msg) => {
      let ev;
      try {
        ev = JSON.parse(msg.data);
      } catch {
        return;
      }

      if (ev.topic === "traffic" && Array.isArray(ev.flows)) {
        state.lastWsTrafficAt = Date.now();
        state.flows = ev.flows;
        pruneStaleFlowRateDrafts();
        const dlMbps = ev.flows.reduce((a, f) => a + Number(f.dl_bps || 0), 0) / 1e6;
        const ulMbps = ev.flows.reduce((a, f) => a + Number(f.ul_bps || 0), 0) / 1e6;
        state.chartHistory.push({ dlMbps, ulMbps });
        if (state.chartHistory.length > MAX_CHART_POINTS) state.chartHistory.shift();
        renderShellStatus();
        renderFlows();
        redrawCharts();
        return;
      }

      mergeSignalingEvents([ev], { respectPause: true });
    };
  }

  // ==========================================================================
  // Event Binding: Shell, Filters, Drawers, Modals & Actions
  // ==========================================================================

  // Sidebar & Theme & Language
  if ($("btn-sidebar-toggle")) {
    $("btn-sidebar-toggle").addEventListener("click", toggleSidebar);
  }

  document.querySelectorAll("[data-lang-btn]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (i18n) i18n.setLang(btn.dataset.langBtn);
    });
  });

  if ($("btn-theme-toggle")) {
    $("btn-theme-toggle").addEventListener("click", () => {
      setTheme(getTheme() === "dark" ? "light" : "dark");
    });
  }

  if (i18n) {
    i18n.onChange(() => rerenderLocalizedViews());
  }

  // Topbar / Dashboard refresh & quick PCAP
  if ($("btn-refresh")) $("btn-refresh").addEventListener("click", () => refreshAll(true));
  if ($("btn-dash-refresh")) $("btn-dash-refresh").addEventListener("click", () => refreshAll(true));

  if ($("topbar-pcap-btn")) {
    $("topbar-pcap-btn").addEventListener("click", () => {
      switchView("signaling");
      if ($("pcap-name")) $("pcap-name").focus();
    });
  }

  if ($("btn-dash-pcap")) {
    $("btn-dash-pcap").addEventListener("click", async () => {
      if (state.pcapActive.length > 0) {
        switchView("signaling");
        return;
      }
      try {
        const info = await api("POST", "/api/v1/pcap/sessions", {
          name: "quick_capture",
          gtpu_mode: "control_only",
          gtpu_sample_rate: 100,
        });
        toast(t("toast.pcap_started", { id: info.id }));
        switchView("signaling");
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  // Confirm modal & Drawer close controls
  if ($("confirm-cancel")) $("confirm-cancel").addEventListener("click", () => closeConfirmModal(false));
  if ($("confirm-ok")) $("confirm-ok").addEventListener("click", () => closeConfirmModal(true));
  if ($("confirm-backdrop")) {
    $("confirm-backdrop").addEventListener("click", (e) => {
      if (e.target === $("confirm-backdrop")) closeConfirmModal(false);
    });
  }
  if ($("btn-drawer-close")) $("btn-drawer-close").addEventListener("click", closeDrawer);
  if ($("drawer-backdrop")) $("drawer-backdrop").addEventListener("click", closeDrawer);

  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    if (confirmResolver) {
      closeConfirmModal(false);
    } else if (state.drawer.open) {
      closeDrawer();
    }
  });

  // Search & Filters across views
  if ($("enb-search")) $("enb-search").addEventListener("input", renderEnbs);
  if ($("enb-state-filter")) $("enb-state-filter").addEventListener("change", renderEnbs);

  if ($("ue-search")) $("ue-search").addEventListener("input", renderUes);
  if ($("ue-emm-filter")) $("ue-emm-filter").addEventListener("change", renderUes);
  if ($("ue-rat-filter")) $("ue-rat-filter").addEventListener("change", renderUes);

  if ($("sub-search")) $("sub-search").addEventListener("input", renderSubscribers);
  if ($("sub-algo-filter")) $("sub-algo-filter").addEventListener("change", renderSubscribers);
  if ($("sub-endc-filter")) $("sub-endc-filter").addEventListener("change", renderSubscribers);

  if ($("sig-filter-imsi")) $("sig-filter-imsi").addEventListener("input", renderSignaling);
  if ($("sig-filter-text")) $("sig-filter-text").addEventListener("input", renderSignaling);
  if ($("flow-search")) $("flow-search").addEventListener("input", () => renderFlows());

  if ($("btn-sig-pause")) {
    $("btn-sig-pause").addEventListener("click", () => {
      state.paused = !state.paused;
      updateSignalingControlsUi();
    });
  }

  if ($("btn-sig-clear")) {
    $("btn-sig-clear").addEventListener("click", () => {
      state.clearedUpToSeq = Math.max(state.clearedUpToSeq, state.lastEventSeq);
      state.events = [];
      state.selectedSeq = null;
      state.selectedEvent = null;
      state.eventsBackfilled = true;
      if ($("nav-badge-sig")) $("nav-badge-sig").textContent = "0";
      renderDashboardRecentEvents();
      renderSignaling();
      renderInspector();
    });
  }

  if ($("btn-copy-hex")) {
    $("btn-copy-hex").addEventListener("click", () => {
      const ev = getSelectedSignalingEvent();
      if (ev && ev.raw_hex) copyText(ev.raw_hex);
    });
  }

  if ($("btn-copy-json")) {
    $("btn-copy-json").addEventListener("click", () => {
      const ev = getSelectedSignalingEvent();
      if (ev) copyText(JSON.stringify(ev, null, 2));
    });
  }

  // PCAPNG start
  if ($("btn-pcap-start")) {
    $("btn-pcap-start").addEventListener("click", async () => {
      try {
        const name = ($("pcap-name")?.value || "").trim() || "live_capture";
        const gtpu_mode = $("pcap-gtpu-mode")?.value || "control_only";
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
  }

  // S1-U Traffic start & IMSI/Bearer/TEID mutual clarity
  if ($("tf-imsi")) {
    $("tf-imsi").addEventListener("change", () => {
      if ($("tf-imsi").value && $("tf-teid")) {
        $("tf-teid").value = "";
      }
      syncTrafficBearerSelect();
    });
  }
  if ($("btn-tf-start")) {
    $("btn-tf-start").addEventListener("click", async () => {
      try {
        const imsi = ($("tf-imsi")?.value || "").trim() || null;
        const ebiVal = ($("tf-ebi")?.value || "").trim();
        const teidVal = ($("tf-teid")?.value || "").trim();
        const target_ul_teid = teidVal ? Number(teidVal) : null;
        const protocol = $("tf-proto")?.value || "Udp";
        const modeKind = $("tf-mode")?.value || "Cbr";
        const bps = Math.round(Number($("tf-mbps")?.value || 10) * 1e6);
        const rate_mode =
          modeKind === "Cbr"
            ? { Cbr: { bps } }
            : modeKind === "Burst"
              ? { Burst: { peak_bps: bps, on_ms: 200, off_ms: 200 } }
              : "MaxRate";
        const durVal = ($("tf-duration")?.value || "").trim();
        const payload = {
          imsi,
          target_ul_teid,
          protocol,
          payload_size: Number($("tf-size")?.value || 1200),
          rate_mode,
          duration_ms: durVal ? Number(durVal) : null,
          echo_loopback: Boolean($("tf-echo")?.checked),
        };
        if (imsi && ebiVal) {
          payload.ebi = Number(ebiVal);
        }
        const res = await api("POST", "/api/v1/traffic/flows", payload);
        toast(t("toast.flow_started", { id: res.flow_id }));
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  // eNB Detail Drawer Controls
  if ($("btn-enb-config-update")) {
    $("btn-enb-config-update").addEventListener("click", async () => {
      const id = state.drawer.id;
      if (!id) return;
      try {
        await api("POST", `/api/v1/enbs/${encodeURIComponent(id)}/config-update`, {});
        toast(t("toast.enb_config_update_sent", { id }));
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  if ($("btn-enb-overload-start")) {
    $("btn-enb-overload-start").addEventListener("click", async () => {
      const id = state.drawer.id;
      if (!id) return;
      try {
        const overload_action =
          $("enb-overload-action")?.value || "reject_rrc_cr_non_emergency_mo_dt";
        await api("POST", `/api/v1/enbs/${encodeURIComponent(id)}/overload`, {
          active: true,
          overload_action,
        });
        toast(t("toast.enb_overload_started", { id }));
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  if ($("btn-enb-overload-stop")) {
    $("btn-enb-overload-stop").addEventListener("click", async () => {
      const id = state.drawer.id;
      if (!id) return;
      try {
        await api("POST", `/api/v1/enbs/${encodeURIComponent(id)}/overload`, {
          active: false,
        });
        toast(t("toast.enb_overload_stopped", { id }));
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  if ($("btn-enb-reset")) {
    $("btn-enb-reset").addEventListener("click", async () => {
      const id = state.drawer.id;
      if (!id) return;
      const ok = await confirmAction({
        title: t("enbs.action.reset"),
        message: t("enbs.confirm.reset", { id }),
        danger: true,
      });
      if (!ok) return;
      try {
        await api("POST", `/api/v1/enbs/${encodeURIComponent(id)}/reset`);
        toast(t("toast.enb_reset_sent", { id }));
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  if ($("btn-enb-disconnect")) {
    $("btn-enb-disconnect").addEventListener("click", async () => {
      const id = state.drawer.id;
      if (!id) return;
      const ok = await confirmAction({
        title: t("enbs.action.disconnect"),
        message: t("enbs.confirm.disconnect", { id }),
        danger: true,
      });
      if (!ok) return;
      try {
        await api("POST", `/api/v1/enbs/${encodeURIComponent(id)}/disconnect`, { abort: false });
        toast(t("toast.enb_shutdown_sent", { id }));
        closeDrawer();
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  if ($("btn-enb-abort")) {
    $("btn-enb-abort").addEventListener("click", async () => {
      const id = state.drawer.id;
      if (!id) return;
      const ok = await confirmAction({
        title: t("enbs.action.abort"),
        message: t("enbs.confirm.abort", { id }),
        danger: true,
      });
      if (!ok) return;
      try {
        await api("POST", `/api/v1/enbs/${encodeURIComponent(id)}/disconnect`, { abort: true });
        toast(t("toast.enb_abort_sent", { id }));
        closeDrawer();
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  // UE Detail Drawer Controls
  if ($("btn-ue-trace-sig")) {
    $("btn-ue-trace-sig").addEventListener("click", () => {
      if (state.drawer.id) traceUeSignaling(state.drawer.id);
    });
  }

  if ($("btn-ue-start-traffic")) {
    $("btn-ue-start-traffic").addEventListener("click", () => {
      if (state.drawer.id) startTrafficForUe(state.drawer.id);
    });
  }

  if ($("btn-ue-create-bearer")) {
    $("btn-ue-create-bearer").addEventListener("click", async () => {
      const imsi = state.drawer.id;
      if (!imsi) return;
      const qci = Number($("ue-bearer-qci")?.value || 1);
      const parseOptNum = (id) => {
        const raw = ($(id)?.value || "").trim();
        if (!raw) return null;
        const n = Number(raw);
        return Number.isFinite(n) && n > 0 ? Math.round(n) : null;
      };
      const gbr_dl = parseOptNum("ue-bearer-gbr-dl");
      const gbr_ul = parseOptNum("ue-bearer-gbr-ul");
      const mbr_dl = parseOptNum("ue-bearer-mbr-dl");
      const mbr_ul = parseOptNum("ue-bearer-mbr-ul");

      const body = { qci };
      if (qci === 1 && !gbr_dl && !gbr_ul && !mbr_dl && !mbr_ul) {
        body.gbr_dl = 64000;
        body.gbr_ul = 64000;
        body.mbr_dl = 128000;
        body.mbr_ul = 128000;
      } else {
        if (gbr_dl) body.gbr_dl = gbr_dl;
        if (gbr_ul) body.gbr_ul = gbr_ul;
        if (mbr_dl) body.mbr_dl = mbr_dl;
        if (mbr_ul) body.mbr_ul = mbr_ul;
      }

      try {
        const res = await api("POST", `/api/v1/ues/${encodeURIComponent(imsi)}/bearers`, body);
        delete state.bearerQciDrafts[`${imsi}:${res.ebi}`];
        toast(t("toast.bearer_created", { ebi: res.ebi, qci: res.qci, imsi }));
        await fetchFreshUeDetail(imsi, true);
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  if ($("btn-ue-modify-context")) {
    $("btn-ue-modify-context").addEventListener("click", async () => {
      const imsi = state.drawer.id;
      if (!imsi) return;
      const dlRaw = ($("ue-mod-ambr-dl")?.value || "").trim();
      const ulRaw = ($("ue-mod-ambr-ul")?.value || "").trim();
      const kenbRaw = ($("ue-mod-kenb")?.value || "").trim();
      const payload = {};
      if (dlRaw) payload.ue_ambr_dl = Math.round(Number(dlRaw));
      if (ulRaw) payload.ue_ambr_ul = Math.round(Number(ulRaw));
      if (kenbRaw) payload.security_key_hex = kenbRaw;
      try {
        await api("POST", `/api/v1/ues/${encodeURIComponent(imsi)}/modify-context`, payload);
        toast(t("toast.ue_context_modified", { imsi }));
        await fetchFreshUeDetail(imsi);
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  if ($("btn-ue-paging")) {
    $("btn-ue-paging").addEventListener("click", async () => {
      const imsi = state.drawer.id;
      if (!imsi) return;
      try {
        await api("POST", `/api/v1/ues/${encodeURIComponent(imsi)}/paging`, {});
        toast(t("toast.ue_action_sent", { action: translateUeAction("paging"), imsi }));
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  if ($("btn-ue-release")) {
    $("btn-ue-release").addEventListener("click", async () => {
      const imsi = state.drawer.id;
      if (!imsi) return;
      const causeSel = $("ue-release-cause");
      const rawCause = (causeSel ? causeSel.value : "RadioNetwork:UserInactivity") || "RadioNetwork:UserInactivity";
      const colonIdx = rawCause.indexOf(":");
      const group = colonIdx > 0 ? rawCause.slice(0, colonIdx) : "RadioNetwork";
      const variant = colonIdx > 0 ? rawCause.slice(colonIdx + 1) : "UserInactivity";
      const causeLabel =
        causeSel && causeSel.selectedIndex >= 0 && causeSel.options[causeSel.selectedIndex]
          ? causeSel.options[causeSel.selectedIndex].textContent
          : `${group} · ${variant}`;
      const ok = await confirmAction({
        title: t("ues.action.release"),
        message: t("ues.confirm.release_context", { imsi, cause: causeLabel }),
        danger: false,
      });
      if (!ok) return;
      try {
        await api("POST", `/api/v1/ues/${encodeURIComponent(imsi)}/release-context`, {
          cause: { [group]: variant },
        });
        toast(t("toast.ue_action_sent", { action: translateUeAction("release-context"), imsi }));
        await fetchFreshUeDetail(imsi);
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  if ($("btn-ue-detach")) {
    $("btn-ue-detach").addEventListener("click", async () => {
      const imsi = state.drawer.id;
      if (!imsi) return;
      const causeSel = $("ue-detach-cause");
      const rawVal = (causeSel ? causeSel.value : "").trim();
      const causeLabel =
        causeSel && causeSel.selectedIndex >= 0 && causeSel.options[causeSel.selectedIndex]
          ? causeSel.options[causeSel.selectedIndex].textContent
          : t("ues.cause.emm.none");
      const ok = await confirmAction({
        title: t("ues.action.detach"),
        message: t("ues.confirm.detach_with_cause", { imsi, cause: causeLabel }),
        danger: true,
      });
      if (!ok) return;
      const body = rawVal !== "" ? { cause: Number(rawVal) } : {};
      try {
        await api("POST", `/api/v1/ues/${encodeURIComponent(imsi)}/detach`, body);
        toast(t("toast.ue_action_sent", { action: translateUeAction("detach"), imsi }));
        closeDrawer();
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  // Subscriber Drawer Controls
  if ($("btn-open-sub-drawer")) {
    $("btn-open-sub-drawer").addEventListener("click", () => openSubscriberDrawer(null));
  }
  if ($("btn-cancel-sub")) $("btn-cancel-sub").addEventListener("click", closeDrawer);
  if ($("sub-algo")) {
    $("sub-algo").addEventListener("change", syncSubscriberAlgoForm);
    syncSubscriberAlgoForm();
  }

  if ($("btn-submit-sub")) {
    $("btn-submit-sub").addEventListener("click", async () => {
      try {
        const imsi = ($("sub-imsi")?.value || "").trim();
        if (!imsi) throw new Error(t("toast.imsi_required"));
        const auth_algo = $("sub-algo")?.value || "milenage";
        const payload = {
          auth_algo,
          k: ($("sub-k")?.value || "").trim(),
          apn: ($("sub-apn")?.value || "").trim() || "internet",
          default_qci: Number($("sub-qci")?.value || 9),
          amf: ($("sub-amf")?.value || "").trim() || DEFAULT_SUB_AMF,
          sqn: Number($("sub-sqn")?.value || 0),
          ue_ambr_dl: Number($("sub-ambr-dl")?.value || 5000000000),
          ue_ambr_ul: Number($("sub-ambr-ul")?.value || 1000000000),
          allow_endc: Boolean($("sub-endc")?.checked),
        };
        if (auth_algo !== "xor") {
          const opcVal = ($("sub-opc")?.value || "").trim();
          const opVal = ($("sub-op")?.value || "").trim();
          if (opcVal) payload.opc = opcVal;
          if (opVal) payload.op = opVal;
        }
        await api("PUT", `/api/v1/subscribers/${encodeURIComponent(imsi)}`, payload);
        toast(t("toast.subscriber_saved", { imsi }));
        closeDrawer();
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  // Fault Injection Controls
  if ($("btn-open-fault-drawer")) {
    $("btn-open-fault-drawer").addEventListener("click", openFaultDrawer);
  }
  if ($("fb-action-type")) {
    $("fb-action-type").addEventListener("change", () => syncFaultActionParam());
    syncFaultActionParam();
  }

  if ($("btn-sync-to-json")) {
    $("btn-sync-to-json").addEventListener("click", () => {
      try {
        const rule = buildGuidedFaultRule();
        if ($("custom-fault-json")) {
          $("custom-fault-json").value = JSON.stringify(rule, null, 2);
        }
        setFaultBuilderTab("json");
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  if ($("btn-submit-guided-fault")) {
    $("btn-submit-guided-fault").addEventListener("click", async () => {
      try {
        const rule = buildGuidedFaultRule();
        await api("POST", "/api/v1/faults", rule);
        toast(t("toast.fault_upserted", { id: rule.id }));
        closeDrawer();
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  if ($("btn-submit-custom-fault")) {
    $("btn-submit-custom-fault").addEventListener("click", async () => {
      try {
        const rule = JSON.parse($("custom-fault-json")?.value || "{}");
        await api("POST", "/api/v1/faults", rule);
        toast(t("toast.fault_upserted", { id: rule.id }));
        closeDrawer();
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }

  async function handleClearAllFaults() {
    const ok = await confirmAction({
      title: t("faults.btn_clear_all"),
      message: t("faults.confirm.clear_all"),
      danger: true,
    });
    if (!ok) return;
    try {
      await api("DELETE", "/api/v1/faults");
      toast(t("toast.fault_cleared"));
      refreshAll();
    } catch (err) {
      toast(err.message, "err");
    }
  }

  if ($("btn-fault-clear")) $("btn-fault-clear").addEventListener("click", handleClearAllFaults);
  if ($("btn-banner-fault-clear")) {
    $("btn-banner-fault-clear").addEventListener("click", handleClearAllFaults);
  }

  // Security Priority Controls
  async function saveSecurityOrder(ciphering_order, integrity_order) {
    try {
      await api("PATCH", "/api/v1/config/security", { ciphering_order, integrity_order });
      state.securityDraft.dirty = false;
      toast(t("toast.security_updated"));
      refreshAll();
    } catch (err) {
      toast(err.message, "err");
    }
  }

  if ($("btn-save-security")) {
    $("btn-save-security").addEventListener("click", () => {
      syncSecurityHiddenInputs();
      const ciphering_order = ($("input-eea-order")?.value || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const integrity_order = ($("input-eia-order")?.value || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      saveSecurityOrder(ciphering_order, integrity_order);
    });
  }

  if ($("btn-preset-eea0")) {
    $("btn-preset-eea0").addEventListener("click", () => {
      state.securityDraft.eea = ["EEA0", "EEA2", "EEA1", "EEA3"];
      state.securityDraft.eia = ["EIA2", "EIA1", "EIA3", "EIA0"];
      state.securityDraft.dirty = true;
      renderSecurityPriorityLists();
      saveSecurityOrder(state.securityDraft.eea, state.securityDraft.eia);
    });
  }

  if ($("btn-preset-eea2")) {
    $("btn-preset-eea2").addEventListener("click", () => {
      state.securityDraft.eea = ["EEA2", "EEA1", "EEA3", "EEA0"];
      state.securityDraft.eia = ["EIA2", "EIA1", "EIA3", "EIA0"];
      state.securityDraft.dirty = true;
      renderSecurityPriorityLists();
      saveSecurityOrder(state.securityDraft.eea, state.securityDraft.eia);
    });
  }

  function recordBearerQciDraft(qciSelect) {
    if (!qciSelect || state.drawer.type !== "ue" || !state.drawer.id) return;
    const key = `${state.drawer.id}:${qciSelect.dataset.bearerQciSelect}`;
    if (qciSelect.dataset.serverQci && qciSelect.value === qciSelect.dataset.serverQci) {
      delete state.bearerQciDrafts[key];
    } else {
      state.bearerQciDrafts[key] = qciSelect.value;
    }
  }

  // Delegated input tracking (preserves flow rate & bearer QCI drafts across polling ticks)
  document.body.addEventListener("input", (e) => {
    const rateInput = e.target.closest("[data-flow-rate-input]");
    if (rateInput) {
      state.flowRateDrafts[rateInput.dataset.flowRateInput] = rateInput.value;
    }
    const qciSelect = e.target.closest("[data-bearer-qci-select]");
    if (qciSelect) {
      recordBearerQciDraft(qciSelect);
    }
  });

  // Delegated change tracking (preserves bearer QCI drafts across polling ticks)
  document.body.addEventListener("change", (e) => {
    const qciSelect = e.target.closest("[data-bearer-qci-select]");
    if (qciSelect) {
      recordBearerQciDraft(qciSelect);
    }
  });

  // Delegated click dispatcher
  document.body.addEventListener("click", async (e) => {
    // 1. Copyable identifier click
    const copyEl = e.target.closest("[data-copy]");
    if (copyEl) {
      e.stopPropagation();
      copyText(copyEl.dataset.copy);
      return;
    }

    // 2. Navigation (sidebar items & cross-view jump buttons)
    const navView = e.target.closest("[data-view]");
    if (navView) {
      switchView(navView.dataset.view);
      return;
    }
    const navJump = e.target.closest("[data-nav-jump]");
    if (navJump) {
      switchView(navJump.dataset.navJump);
      return;
    }

    // 3. Dashboard recent signaling event jump
    const dashEvRow = e.target.closest("[data-dash-ev-seq]");
    if (dashEvRow) {
      const seq = Number(dashEvRow.dataset.dashEvSeq);
      state.selectedSeq = seq;
      state.selectedEvent = state.events.find((item) => item.seq === seq) || null;
      switchView("signaling");
      renderSignaling();
      renderInspector();
      return;
    }

    // 4. Signaling filter pills & inspector tabs
    const sigDirBtn = e.target.closest("[data-sig-dir]");
    if (sigDirBtn) {
      state.sigDirFilter = sigDirBtn.dataset.sigDir;
      syncSignalingFilterPills();
      renderSignaling();
      return;
    }
    const sigLayerBtn = e.target.closest("[data-sig-layer]");
    if (sigLayerBtn) {
      state.sigLayerFilter = sigLayerBtn.dataset.sigLayer;
      syncSignalingFilterPills();
      renderSignaling();
      return;
    }
    const inspectorTabBtn = e.target.closest("[data-inspector-tab]");
    if (inspectorTabBtn) {
      setInspectorTab(inspectorTabBtn.dataset.inspectorTab);
      return;
    }
    const faultTabBtn = e.target.closest("[data-fault-tab]");
    if (faultTabBtn) {
      setFaultBuilderTab(faultTabBtn.dataset.faultTab);
      return;
    }
    const ueTabBtn = e.target.closest("[data-ue-tab]");
    if (ueTabBtn) {
      setUeDrawerTab(ueTabBtn.dataset.ueTab);
      return;
    }
    const ueTabJumpBtn = e.target.closest("[data-ue-tab-jump]");
    if (ueTabJumpBtn) {
      setUeDrawerTab(ueTabJumpBtn.dataset.ueTabJump);
      return;
    }
    const enbTabBtn = e.target.closest("[data-enb-tab]");
    if (enbTabBtn) {
      setEnbDrawerTab(enbTabBtn.dataset.enbTab);
      return;
    }

    // 5. Security priority reorder buttons
    const secMoveBtn = e.target.closest("[data-sec-move]");
    if (secMoveBtn) {
      const kind = secMoveBtn.dataset.secMove;
      const idx = Number(secMoveBtn.dataset.secIdx);
      const dir = Number(secMoveBtn.dataset.secDir);
      const list = kind === "eea" ? state.securityDraft.eea : state.securityDraft.eia;
      const targetIdx = idx + dir;
      if (targetIdx >= 0 && targetIdx < list.length) {
        const tmp = list[idx];
        list[idx] = list[targetIdx];
        list[targetIdx] = tmp;
        state.securityDraft.dirty = true;
        renderSecurityPriorityLists();
      }
      return;
    }

    // 6. eNB actions
    const enbDetail = e.target.closest("[data-enb-detail]");
    if (enbDetail) {
      openEnbDrawer(enbDetail.dataset.enbDetail);
      return;
    }

    const enbReset = e.target.closest("[data-enb-reset]");
    if (enbReset) {
      const id = enbReset.dataset.enbReset;
      const ok = await confirmAction({
        title: t("enbs.action.reset"),
        message: t("enbs.confirm.reset", { id }),
        danger: true,
      });
      if (!ok) return;
      try {
        await api("POST", `/api/v1/enbs/${encodeURIComponent(id)}/reset`);
        toast(t("toast.enb_reset_sent", { id }));
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
      return;
    }

    // 7. UE actions & per-bearer actions inside UE drawer
    const openUeDrawerBtn = e.target.closest("[data-open-ue-drawer]");
    if (openUeDrawerBtn) {
      openUeDrawer(openUeDrawerBtn.dataset.openUeDrawer);
      return;
    }

    const ueDetail = e.target.closest("[data-ue-detail]");
    if (ueDetail) {
      openUeDrawer(ueDetail.dataset.ueDetail);
      return;
    }

    const ueTrace = e.target.closest("[data-ue-trace]");
    if (ueTrace) {
      traceUeSignaling(ueTrace.dataset.ueTrace);
      return;
    }

    const bearerModify = e.target.closest("[data-bearer-modify]");
    if (bearerModify) {
      const imsi = state.drawer.id;
      const ebi = Number(bearerModify.dataset.bearerModify);
      if (!imsi || !ebi) return;
      const card = bearerModify.closest(".bearer-card");
      const sel =
        (card && card.querySelector("[data-bearer-qci-select]")) ||
        document.querySelector(`[data-bearer-qci-select="${CSS.escape(String(ebi))}"]`);
      const qci = Number(sel ? sel.value : 9);
      const ue = state.drawer.ueDetail || state.ues.find((u) => u.imsi === imsi);
      const existing = ue && (ue.bearers || []).find((b) => Number(b.ebi) === ebi);
      const body = { qci };
      if (qci >= 1 && qci <= 4) {
        body.gbr_dl = (existing && existing.gbr_dl) || 64000;
        body.gbr_ul = (existing && existing.gbr_ul) || 64000;
      }
      try {
        await api(
          "PATCH",
          `/api/v1/ues/${encodeURIComponent(imsi)}/bearers/${encodeURIComponent(ebi)}`,
          body
        );
        delete state.bearerQciDrafts[`${imsi}:${ebi}`];
        toast(t("toast.bearer_modified", { imsi, ebi, qci }));
        await fetchFreshUeDetail(imsi, true);
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
      return;
    }

    const bearerRelease = e.target.closest("[data-bearer-release]");
    if (bearerRelease) {
      const imsi = state.drawer.id;
      const ebi = Number(bearerRelease.dataset.bearerRelease);
      if (!imsi || !ebi) return;
      const ok = await confirmAction({
        title: t("ues.action.release_bearer"),
        message: t("ues.confirm.release_bearer", { imsi, ebi }),
        danger: true,
      });
      if (!ok) return;
      try {
        await api(
          "DELETE",
          `/api/v1/ues/${encodeURIComponent(imsi)}/bearers/${encodeURIComponent(ebi)}`
        );
        delete state.bearerQciDrafts[`${imsi}:${ebi}`];
        toast(t("toast.bearer_released", { imsi, ebi }));
        await fetchFreshUeDetail(imsi, true);
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
      return;
    }

    // 8. Subscribers actions
    const subEdit = e.target.closest("[data-sub-edit]");
    if (subEdit) {
      const sub = state.subscribers.find((s) => s.imsi === subEdit.dataset.subEdit);
      if (sub) openSubscriberDrawer(sub);
      return;
    }

    const subDel = e.target.closest("[data-sub-del]");
    if (subDel) {
      const imsi = subDel.dataset.subDel;
      const ok = await confirmAction({
        title: t("subs.action.delete"),
        message: t("subs.confirm.delete", { imsi }),
        danger: true,
      });
      if (!ok) return;
      try {
        await api("DELETE", `/api/v1/subscribers/${encodeURIComponent(imsi)}`);
        toast(t("toast.subscriber_deleted", { imsi }));
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
      return;
    }

    // 9. PCAP stop
    const pcapStop = e.target.closest("[data-pcap-stop]");
    if (pcapStop) {
      const id = pcapStop.dataset.pcapStop;
      const activeMeta = state.pcapActive.find((s) => s.id === id);
      try {
        const stats = await api("POST", `/api/v1/pcap/sessions/${encodeURIComponent(id)}/stop`);
        const total =
          (stats.s1ap_packets || 0) + (stats.plain_nas_packets || 0) + (stats.gtpu_packets || 0);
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

    // 10. Signaling table row select
    const evRow = e.target.closest("[data-ev-seq]");
    if (evRow) {
      const seq = Number(evRow.dataset.evSeq);
      state.selectedSeq = seq;
      state.selectedEvent = state.events.find((item) => item.seq === seq) || null;
      renderSignaling();
      renderInspector();
      return;
    }

    // 11. Traffic flow live rate apply & stop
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

    // 12. Fault presets, toggle & delete
    const presetBtn = e.target.closest("[data-preset]");
    if (presetBtn) {
      const rule = FAULT_PRESETS[presetBtn.dataset.preset];
      if (!rule) return;
      try {
        await api("POST", "/api/v1/faults", rule);
        toast(t("toast.fault_preset_installed", { id: rule.id }));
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
      const ok = await confirmAction({
        title: t("faults.btn.delete"),
        message: t("faults.confirm.delete", { id }),
        danger: true,
      });
      if (!ok) return;
      try {
        await api("DELETE", `/api/v1/faults/${encodeURIComponent(id)}`);
        toast(t("toast.fault_deleted", { id }));
        refreshAll();
      } catch (err) {
        toast(err.message, "err");
      }
    }
  });

  // HiDPI chart ResizeObserver
  if (typeof ResizeObserver !== "undefined") {
    const ro = new ResizeObserver(() => redrawCharts());
    const dashWrap = $("dashboard-traffic-chart")?.parentElement;
    const mainWrap = $("traffic-chart")?.parentElement;
    if (dashWrap) ro.observe(dashWrap);
    if (mainWrap) ro.observe(mainWrap);
  }
  window.addEventListener("resize", () => {
    applyDrawerWidth(state.drawerWidth, { persist: false, updatePreferred: false });
    redrawCharts();
  });

  window.addEventListener("hashchange", () => {
    const hashView = location.hash.replace(/^#/, "");
    if (VALID_VIEWS.includes(hashView) && hashView !== state.activeView) {
      switchView(hashView, { updateHash: false });
    }
  });

  // ==========================================================================
  // Boot Sequence
  // ==========================================================================

  initDrawerResize();
  applyDrawerWidth(readSavedDrawerWidth(), { persist: false, updatePreferred: true });

  if (i18n) {
    i18n.applyTranslations(document);
  }
  if ($("custom-fault-json")) {
    $("custom-fault-json").value = JSON.stringify(FAULT_PRESETS.s1setup_delay, null, 2);
  }

  const initialHash = location.hash.replace(/^#/, "");
  switchView(VALID_VIEWS.includes(initialHash) ? initialHash : "dashboard", {
    updateHash: false,
  });

  rerenderLocalizedViews();
  refreshAll(false);
  connectWs();
  setInterval(() => refreshAll(false), 3000);
})();
