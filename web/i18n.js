(() => {
  "use strict";

  const DEFAULT_LANG = "zh-CN";
  const SUPPORTED_LANGS = ["zh-CN", "en-US"];
  const STORAGE_KEY = "mme_ui_lang";

  const DICTIONARIES = {
    "zh-CN": {
      // Application & Header
      "app.title": "模拟 MME 控制台 — LTE & 5G-NSA EN-DC",
      "brand.title": "模拟 MME 控制台",
      "header.connecting": "正在连接控制面...",
      "header.sys_meta": "v{version} | {os}/{arch} | SCTP: {backend}",

      // WebSocket Status
      "ws.status_title": "WebSocket 连接状态",
      "ws.connecting": "WebSocket 连接中...",
      "ws.connected": "WebSocket 已连接",
      "ws.reconnecting": "WebSocket 已断开，正在重连...",

      // KPI Strip
      "kpi.enbs": "在线基站",
      "kpi.active_ues": "在线终端",
      "kpi.endc": "5G EN-DC",
      "kpi.fault_rules": "故障规则",
      "kpi.flows": "灌包流",
      "kpi.uptime": "运行时长",

      // Topbar Controls
      "actions.metrics": "/metrics",
      "actions.metrics_title": "查看 Prometheus 监控指标",
      "actions.refresh": "刷新",
      "actions.refresh_title": "立即刷新全部网元与会话状态",
      "lang.switch_aria": "切换界面语言",
      "lang.zh": "中文",
      "lang.en": "EN",
      "theme.switch_aria": "切换深色/浅色主题",
      "theme.dark": "深色",
      "theme.light": "浅色",
      "theme.to_light_title": "切换至浅色模式",
      "theme.to_dark_title": "切换至深色模式",

      // Navigation Tabs
      "tabs.overview": "网元与用户概览",
      "tabs.signaling": "实时信令与 PCAPNG",
      "tabs.traffic": "S1-U 灌包与吞吐监控",
      "tabs.faults": "故障注入引擎",

      // Panel 1: Connected eNBs
      "enbs.title": "基站列表 (eNB)",
      "enbs.col.enb_id": "eNB ID",
      "enbs.col.name": "基站名称",
      "enbs.col.peer": "SCTP 对端地址",
      "enbs.col.state": "状态",
      "enbs.col.tacs": "支持 TAC",
      "enbs.col.ues": "终端数",
      "enbs.col.actions": "操作",
      "enbs.empty": "暂无已连接基站",
      "enbs.state.operational": "运行中",
      "enbs.state.connected": "已连接",
      "enbs.state.disconnected": "已断开",
      "enbs.action.reset": "S1 复位",
      "enbs.action.disconnect": "优雅断开",
      "enbs.action.abort": "强制中断",

      // Panel 1: Security Priority
      "security.title": "安全算法优先级 (NAS)",
      "security.ciphering_label": "加密算法顺序（逗号分隔：EEA2,EEA1,EEA3,EEA0）",
      "security.integrity_label": "完整性保护顺序（逗号分隔：EIA2,EIA1,EIA3,EIA0）",
      "security.btn_apply": "应用安全优先级",
      "security.btn_preset_eea0": "测试 EEA0+EIA2",
      "security.btn_preset_eea2": "恢复 EEA2+EIA2",
      "config.label.mme": "MME",
      "config.label.plmn": "PLMN",
      "config.label.mmegi": "MMEGI",
      "config.label.mmec": "MMEC",
      "config.label.ue_pool": "UE 地址池",
      "config.label.mtu": "MTU",

      // Panel 1: Active UEs
      "ues.title": "在线终端上下文与承载",
      "ues.dedicated_qci_label": "专有承载 QCI：",
      "ues.qci_1": "QCI 1 (VoLTE 语音 GBR)",
      "ues.qci_5": "QCI 5 (IMS 信令)",
      "ues.qci_9": "QCI 9 (默认互联网)",
      "ues.col.imsi": "IMSI",
      "ues.col.s1ap_ids": "eNB / S1AP ID",
      "ues.col.emm_state": "EMM 状态",
      "ues.col.rat_mode": "接入制式",
      "ues.col.ue_ip": "终端 IP",
      "ues.col.security": "安全算法",
      "ues.col.bearers": "承载 (EBI / UL TEID)",
      "ues.col.actions": "控制面操作",
      "ues.empty": "暂无在线终端上下文",
      "ues.no_ip": "无 IP",
      "ues.rat.endc": "5G EN-DC (SgNB)",
      "ues.rat.lte_dcnr": "4G LTE (支持 DCNR)",
      "ues.rat.lte": "4G LTE",
      "ues.emm.registered_connected": "已注册·连接态",
      "ues.emm.registered_idle": "已注册·空闲态",
      "ues.emm.deregistered": "已去注册",
      "ues.emm.auth_pending": "鉴权待确认",
      "ues.emm.security_mode_pending": "安全协商中",
      "ues.emm.registered_init": "附着初始化",
      "ues.action.add_bearer": "+ 专有承载",
      "ues.action.paging": "寻呼",
      "ues.action.release": "上下文释放",
      "ues.action.detach": "去附着",
      "ues.action_name.paging": "寻呼 (Paging)",
      "ues.action_name.release_context": "上下文释放 (Context Release)",
      "ues.action_name.detach": "去附着 (Detach)",

      // Panel 1: Local HSS Subscribers
      "subs.title": "本地 HSS 用户库",
      "subs.btn_add": "+ 新增 USIM",
      "subs.form.imsi": "IMSI（15 位数字）",
      "subs.form.imsi_placeholder": "例如：001010000000099",
      "subs.form.algo": "鉴权算法",
      "subs.form.algo_milenage": "Milenage",
      "subs.form.algo_xor": "XOR",
      "subs.form.k": "根密钥 K（32 位十六进制）",
      "subs.form.opc": "OPc（32 位十六进制）",
      "subs.form.apn": "APN",
      "subs.form.ambr_dl": "UE-AMBR 下行 (bps)",
      "subs.form.ambr_ul": "UE-AMBR 上行 (bps)",
      "subs.form.allow_endc": "允许 5G EN-DC",
      "subs.form.btn_save": "保存用户",
      "subs.col.imsi": "IMSI",
      "subs.col.algo": "算法",
      "subs.col.sqn": "SQN",
      "subs.col.apn": "APN",
      "subs.col.qci": "QCI",
      "subs.col.ambr": "UE-AMBR (下行 / 上行)",
      "subs.col.endc": "EN-DC",
      "subs.col.action": "操作",
      "subs.empty": "尚未加载任何用户",
      "subs.endc.allowed": "允许",
      "subs.endc.lte_only": "仅 4G",
      "subs.action.delete": "删除",

      // Panel 2: PCAPNG Capture
      "pcap.title": "PCAPNG 抓包录制（Wireshark 直开：S1AP + 明文 NAS + GTP-U）",
      "pcap.active_badge": "{count} 个录制中",
      "pcap.name_placeholder": "会话名称（例如：endc_debug）",
      "pcap.gtpu.control_only": "GTP-U：仅控制信令",
      "pcap.gtpu.sampled": "GTP-U：抽样录制 (1/100)",
      "pcap.gtpu.all": "GTP-U：全量录制",
      "pcap.gtpu.off": "GTP-U：关闭",
      "pcap.gtpu_short.control_only": "仅控制信令",
      "pcap.gtpu_short.sampled": "抽样 1/100",
      "pcap.gtpu_short.all": "全量",
      "pcap.gtpu_short.off": "关闭",
      "pcap.gtpu_short.headers_only": "仅包头",
      "pcap.btn_start": "开始录制",
      "pcap.badge.rec": "录制中",
      "pcap.badge.done": "已完成",
      "pcap.btn_stop": "停止",
      "pcap.btn_download": "下载",
      "pcap.btn_download_pcapng": "下载 .pcapng",
      "pcap.pkts_count": "{count} 包",
      "pcap.empty": "当前没有运行中的 PCAPNG 抓包会话。",

      // Panel 2: Real-Time Signaling Stream
      "sig.title": "实时信令流 (S1AP / NAS)",
      "sig.filter_imsi_placeholder": "按 IMSI 过滤...",
      "sig.filter_text_placeholder": "搜索流程 / 摘要...",
      "sig.btn_pause": "暂停",
      "sig.btn_resume": "继续",
      "sig.btn_clear": "清空",
      "sig.col.seq": "序号",
      "sig.col.time": "时间",
      "sig.col.dir": "方向",
      "sig.col.layer": "协议层",
      "sig.col.enb": "eNB",
      "sig.col.imsi": "IMSI",
      "sig.col.proc": "S1AP 流程 / NAS 消息",
      "sig.col.summary": "摘要",
      "sig.empty_waiting": "正在等待 WebSocket 实时信令事件...",
      "sig.empty_no_match": "没有匹配的信令事件",
      "sig.inspector_title": "事件详情检视",
      "sig.inspector_hint": "点击任意信令事件行以查看解析字段与原始十六进制 PDU。",

      // Panel 3: S1-U Traffic Engine
      "traffic.start_title": "启动 S1-U 下行灌包流",
      "traffic.form.target_ue": "目标终端 (IMSI)",
      "traffic.form.manual_teid_opt": "-- 手动指定 UL TEID --",
      "traffic.form.manual_teid": "手动 UL TEID（选择 IMSI 时可留空）",
      "traffic.form.manual_teid_placeholder": "例如：1",
      "traffic.form.protocol": "协议类型",
      "traffic.form.proto_udp": "UDP (MMET 探针)",
      "traffic.form.proto_icmp": "ICMP Echo",
      "traffic.form.rate_mode": "速率模式",
      "traffic.form.mode_cbr": "CBR（恒定比特率）",
      "traffic.form.mode_burst": "Burst（突发开/关）",
      "traffic.form.mode_maxrate": "MaxRate（线速灌包）",
      "traffic.form.target_rate": "目标速率 (Mbps)",
      "traffic.form.payload_size": "载荷大小（字节，≥24）",
      "traffic.form.duration": "持续时长（ms，留空表示持续发送）",
      "traffic.form.duration_placeholder": "持续发送",
      "traffic.form.echo": "开启回环测速 (Echo Loopback)",
      "traffic.form.btn_start": "启动灌包流",

      // Panel 3: Throughput Chart
      "chart.title": "实时总吞吐监控 (下行 / 上行 Mbps)",
      "chart.dl_mbps": "下行吞吐 Mbps",
      "chart.ul_mbps": "上行吞吐 Mbps",
      "chart.waiting": "正在等待用户面吞吐遥测数据...",
      "chart.status_line": "峰值: {peak} Mbps | 下行吞吐: {dl} Mbps | 上行吞吐: {ul} Mbps",

      // Panel 3: Flows Table
      "flows.title": "活跃与历史灌包流",
      "flows.col.flow_id": "流 ID",
      "flows.col.dl_rate": "下行吞吐",
      "flows.col.ul_rate": "上行吞吐",
      "flows.col.tx_pkts": "发送包数",
      "flows.col.rx_pkts": "接收包数",
      "flows.col.loss": "丢包率",
      "flows.col.ooo_dup": "乱序 / 重复",
      "flows.col.avg_rtt": "平均 RTT",
      "flows.col.switches": "隧道热切",
      "flows.col.live_rate": "实时调速 (Mbps)",
      "flows.col.action": "操作",
      "flows.empty": "暂无活跃灌包流",
      "flows.rate_placeholder": "Mbps",
      "flows.btn_set": "应用",
      "flows.btn_stop": "停止",

      // Panel 4: Fault Injection
      "faults.presets_title": "快捷故障预设（四层拦截引擎）",
      "faults.btn_custom": "+ 自定义 JSON 规则",
      "faults.btn_clear_all": "清空全部规则",
      "faults.preset.auth_bad_mac": "鉴权 Bad MAC (AUTN)",
      "faults.preset.auth_bad_mac_tip": "篡改下行 Authentication Request 中的 AUTN MAC，触发终端 MAC failure",
      "faults.preset.nas_bad_mac": "NAS Bad MAC (MAC-I)",
      "faults.preset.nas_bad_mac_tip": "篡改下行 NAS 报文的 MAC-I 完整性校验码",
      "faults.preset.s1setup_delay": "延迟响应 S1Setup (2000ms)",
      "faults.preset.s1setup_delay_tip": "对 S1SetupResponse 注入 2000ms 延迟响应",
      "faults.preset.reject_endc": "篡改 Cause 拒绝 EN-DC (E-RAB Mod)",
      "faults.preset.reject_endc_tip": "篡改 E-RAB Modification 响应 Cause 为 RadioResourcesNotAvailable",
      "faults.preset.drop_icsr_once": "丢弃报文 InitCtxSetup（首次命中）",
      "faults.preset.drop_icsr_once_tip": "丢弃首次命中的下行 InitialContextSetupRequest 报文",
      "faults.preset.sctp_abort": "强制中断 SCTP ABORT",
      "faults.preset.sctp_abort_tip": "传输层首次命中时强制发送 SCTP ABORT 中断偶联",
      "faults.custom_label": "自定义 FaultRule JSON",
      "faults.btn_upsert": "下发故障规则",
      "faults.table_title": "已注册故障注入规则",
      "faults.col.id": "规则 ID",
      "faults.col.status": "状态",
      "faults.col.priority": "优先级",
      "faults.col.hook": "拦截点",
      "faults.col.matcher": "匹配条件",
      "faults.col.actions": "注入动作",
      "faults.col.hits": "匹配 / 生效次数",
      "faults.col.controls": "控制",
      "faults.empty": "尚未配置故障注入规则（零开销快速路径运行中）",
      "faults.status.enabled": "已启用",
      "faults.status.disabled": "已停用",
      "faults.btn.disable": "停用",
      "faults.btn.enable": "启用",
      "faults.btn.delete": "删除",

      // Toasts & Errors
      "toast.refresh_failed": "刷新失败：{error}",
      "toast.security_updated": "安全算法优先级已更新",
      "toast.imsi_required": "请填写 IMSI",
      "toast.subscriber_saved": "用户 {imsi} 已保存",
      "toast.subscriber_deleted": "已删除用户 {imsi}",
      "toast.enb_reset_sent": "已向基站 {id} 发送 S1 复位",
      "toast.enb_abort_sent": "已向基站 {id} 发送 SCTP 强制中断 (ABORT)",
      "toast.enb_shutdown_sent": "已向基站 {id} 发送 SCTP 优雅断开 (SHUTDOWN)",
      "toast.bearer_created": "已为 {imsi} 下发专有承载 EBI {ebi} (QCI {qci}) 建立请求",
      "toast.ue_action_sent": "已对终端 {imsi} 触发 {action}",
      "toast.pcap_started": "已启动 PCAPNG 抓包会话 {id}",
      "toast.pcap_stopped": "已停止抓包 {id}（已落盘 {count} 个数据包）",
      "toast.flow_rate_invalid": "请输入大于 0 的有效速率 (Mbps)",
      "toast.flow_rate_updated": "已将灌包流 #{id} 实时速率调整为 {mbps} Mbps",
      "toast.flow_started": "已启动灌包流 #{id}",
      "toast.flow_stopped": "已停止灌包流 #{id}",
      "toast.fault_preset_installed": "已加载故障预设：{id}",
      "toast.fault_upserted": "已下发故障规则：{id}",
      "toast.fault_enabled": "故障规则 {id} 已启用",
      "toast.fault_disabled": "故障规则 {id} 已停用",
      "toast.fault_deleted": "已删除故障规则 {id}",
      "toast.fault_cleared": "已清空全部故障注入规则",
      "error.http_status": "HTTP 错误 {status}",

      // Duration Formatting
      "time.hm": "{h}小时 {m}分",
      "time.ms": "{m}分 {s}秒",
      "time.s": "{s}秒",
    },

    "en-US": {
      // Application & Header
      "app.title": "MME Simulator Console — LTE & 5G-NSA EN-DC",
      "brand.title": "MME Simulator",
      "header.connecting": "Connecting to control plane...",
      "header.sys_meta": "v{version} | {os}/{arch} | SCTP: {backend}",

      // WebSocket Status
      "ws.status_title": "WebSocket Status",
      "ws.connecting": "WebSocket Connecting...",
      "ws.connected": "WebSocket Connected",
      "ws.reconnecting": "WebSocket Reconnecting...",

      // KPI Strip
      "kpi.enbs": "eNBs",
      "kpi.active_ues": "Active UEs",
      "kpi.endc": "5G EN-DC",
      "kpi.fault_rules": "Fault Rules",
      "kpi.flows": "Flows",
      "kpi.uptime": "Uptime",

      // Topbar Controls
      "actions.metrics": "/metrics",
      "actions.metrics_title": "View Prometheus metrics",
      "actions.refresh": "Refresh",
      "actions.refresh_title": "Refresh all state now",
      "lang.switch_aria": "Switch language",
      "lang.zh": "中文",
      "lang.en": "EN",
      "theme.switch_aria": "Toggle Dark or Light theme",
      "theme.dark": "Dark",
      "theme.light": "Light",
      "theme.to_light_title": "Switch to Light mode",
      "theme.to_dark_title": "Switch to Dark mode",

      // Navigation Tabs
      "tabs.overview": "Overview & UEs",
      "tabs.signaling": "Live Signaling & PCAPNG",
      "tabs.traffic": "S1-U Traffic Engine",
      "tabs.faults": "Fault Injection",

      // Panel 1: Connected eNBs
      "enbs.title": "Connected Base Stations (eNBs)",
      "enbs.col.enb_id": "eNB ID",
      "enbs.col.name": "Name",
      "enbs.col.peer": "SCTP Peer",
      "enbs.col.state": "State",
      "enbs.col.tacs": "TACs",
      "enbs.col.ues": "UEs",
      "enbs.col.actions": "Actions",
      "enbs.empty": "No eNBs connected",
      "enbs.state.operational": "Operational",
      "enbs.state.connected": "Connected",
      "enbs.state.disconnected": "Disconnected",
      "enbs.action.reset": "S1 Reset",
      "enbs.action.disconnect": "Disconnect",
      "enbs.action.abort": "Abort",

      // Panel 1: Security Priority
      "security.title": "NAS Security Priority Order",
      "security.ciphering_label": "Ciphering Order (comma-separated: EEA2,EEA1,EEA3,EEA0)",
      "security.integrity_label": "Integrity Order (comma-separated: EIA2,EIA1,EIA3,EIA0)",
      "security.btn_apply": "Apply Security Order",
      "security.btn_preset_eea0": "Test EEA0+EIA2",
      "security.btn_preset_eea2": "Restore EEA2+EIA2",
      "config.label.mme": "MME",
      "config.label.plmn": "PLMN",
      "config.label.mmegi": "MMEGI",
      "config.label.mmec": "MMEC",
      "config.label.ue_pool": "UE Pool",
      "config.label.mtu": "MTU",

      // Panel 1: Active UEs
      "ues.title": "Active UE Contexts & Bearers",
      "ues.dedicated_qci_label": "Dedicated Bearer QCI:",
      "ues.qci_1": "QCI 1 (VoLTE Voice GBR)",
      "ues.qci_5": "QCI 5 (IMS Signaling)",
      "ues.qci_9": "QCI 9 (Default Internet)",
      "ues.col.imsi": "IMSI",
      "ues.col.s1ap_ids": "eNB / S1AP IDs",
      "ues.col.emm_state": "EMM State",
      "ues.col.rat_mode": "RAT Mode",
      "ues.col.ue_ip": "UE IP",
      "ues.col.security": "Security",
      "ues.col.bearers": "Bearers (EBI / UL TEID)",
      "ues.col.actions": "Control Actions",
      "ues.empty": "No UE contexts active",
      "ues.no_ip": "no IP",
      "ues.rat.endc": "5G EN-DC (SgNB)",
      "ues.rat.lte_dcnr": "4G LTE (DCNR)",
      "ues.rat.lte": "4G LTE",
      "ues.emm.registered_connected": "Registered (Connected)",
      "ues.emm.registered_idle": "Registered (Idle)",
      "ues.emm.deregistered": "Deregistered",
      "ues.emm.auth_pending": "Auth Pending",
      "ues.emm.security_mode_pending": "Security Mode Pending",
      "ues.emm.registered_init": "Registered (Init)",
      "ues.action.add_bearer": "+ Bearer",
      "ues.action.paging": "Paging",
      "ues.action.release": "Release",
      "ues.action.detach": "Detach",
      "ues.action_name.paging": "Paging",
      "ues.action_name.release_context": "Context Release",
      "ues.action_name.detach": "Detach",

      // Panel 1: Local HSS Subscribers
      "subs.title": "Local HSS Subscribers",
      "subs.btn_add": "+ Add USIM",
      "subs.form.imsi": "IMSI (15 digits)",
      "subs.form.imsi_placeholder": "e.g. 001010000000099",
      "subs.form.algo": "Auth Algo",
      "subs.form.algo_milenage": "Milenage",
      "subs.form.algo_xor": "XOR",
      "subs.form.k": "K (32 hex chars)",
      "subs.form.opc": "OPc (32 hex chars)",
      "subs.form.apn": "APN",
      "subs.form.ambr_dl": "UE-AMBR DL (bps)",
      "subs.form.ambr_ul": "UE-AMBR UL (bps)",
      "subs.form.allow_endc": "Allow 5G EN-DC",
      "subs.form.btn_save": "Save Subscriber",
      "subs.col.imsi": "IMSI",
      "subs.col.algo": "Algo",
      "subs.col.sqn": "SQN",
      "subs.col.apn": "APN",
      "subs.col.qci": "QCI",
      "subs.col.ambr": "UE-AMBR (DL / UL)",
      "subs.col.endc": "EN-DC",
      "subs.col.action": "Action",
      "subs.empty": "No subscribers loaded",
      "subs.endc.allowed": "Allowed",
      "subs.endc.lte_only": "4G Only",
      "subs.action.delete": "Delete",

      // Panel 2: PCAPNG Capture
      "pcap.title": "Native PCAPNG Capture Sessions (Wireshark-Ready: S1AP + Plain NAS + GTP-U)",
      "pcap.active_badge": "{count} active",
      "pcap.name_placeholder": "Session name (e.g. endc_debug)",
      "pcap.gtpu.control_only": "GTP-U: Control Only",
      "pcap.gtpu.sampled": "GTP-U: Sampled (1/100)",
      "pcap.gtpu.all": "GTP-U: All",
      "pcap.gtpu.off": "GTP-U: Off",
      "pcap.gtpu_short.control_only": "Control Only",
      "pcap.gtpu_short.sampled": "Sampled",
      "pcap.gtpu_short.all": "All",
      "pcap.gtpu_short.off": "Off",
      "pcap.gtpu_short.headers_only": "Headers Only",
      "pcap.btn_start": "Start Recording",
      "pcap.badge.rec": "REC",
      "pcap.badge.done": "DONE",
      "pcap.btn_stop": "Stop",
      "pcap.btn_download": "Download",
      "pcap.btn_download_pcapng": "Download .pcapng",
      "pcap.pkts_count": "{count} pkts",
      "pcap.empty": "No PCAPNG capture sessions running.",

      // Panel 2: Real-Time Signaling Stream
      "sig.title": "Real-Time S1AP / NAS Signaling Stream",
      "sig.filter_imsi_placeholder": "Filter IMSI...",
      "sig.filter_text_placeholder": "Search procedure / summary...",
      "sig.btn_pause": "Pause",
      "sig.btn_resume": "Resume",
      "sig.btn_clear": "Clear",
      "sig.col.seq": "Seq",
      "sig.col.time": "Time",
      "sig.col.dir": "Dir",
      "sig.col.layer": "Layer",
      "sig.col.enb": "eNB",
      "sig.col.imsi": "IMSI",
      "sig.col.proc": "Procedure / NAS",
      "sig.col.summary": "Summary",
      "sig.empty_waiting": "Waiting for live signaling events over WebSocket...",
      "sig.empty_no_match": "No matching signaling events",
      "sig.inspector_title": "Event Inspector",
      "sig.inspector_hint": "Click any signaling event row to inspect fields and raw hex PDU.",

      // Panel 3: S1-U Traffic Engine
      "traffic.start_title": "Start S1-U Downlink Traffic Flow",
      "traffic.form.target_ue": "Target UE (IMSI)",
      "traffic.form.manual_teid_opt": "-- Manual UL TEID --",
      "traffic.form.manual_teid": "Manual UL TEID (optional if IMSI chosen)",
      "traffic.form.manual_teid_placeholder": "e.g. 1",
      "traffic.form.protocol": "Protocol",
      "traffic.form.proto_udp": "UDP (MMET Probe)",
      "traffic.form.proto_icmp": "ICMP Echo",
      "traffic.form.rate_mode": "Rate Mode",
      "traffic.form.mode_cbr": "CBR (Constant Bit Rate)",
      "traffic.form.mode_burst": "Burst (On/Off)",
      "traffic.form.mode_maxrate": "MaxRate (Line Rate)",
      "traffic.form.target_rate": "Target Rate (Mbps)",
      "traffic.form.payload_size": "Payload Size (bytes, ≥24)",
      "traffic.form.duration": "Duration (ms, blank = continuous)",
      "traffic.form.duration_placeholder": "continuous",
      "traffic.form.echo": "Echo Loopback",
      "traffic.form.btn_start": "Start Traffic Flow",

      // Panel 3: Throughput Chart
      "chart.title": "Live Aggregate Throughput (DL / UL Mbps)",
      "chart.dl_mbps": "DL Mbps",
      "chart.ul_mbps": "UL Mbps",
      "chart.waiting": "Waiting for traffic telemetry...",
      "chart.status_line": "Peak: {peak} Mbps | Now DL: {dl} Mbps | UL: {ul} Mbps",

      // Panel 3: Flows Table
      "flows.title": "Active & Recent Traffic Flows",
      "flows.col.flow_id": "Flow ID",
      "flows.col.dl_rate": "DL Rate",
      "flows.col.ul_rate": "UL Rate",
      "flows.col.tx_pkts": "TX Pkts",
      "flows.col.rx_pkts": "RX Pkts",
      "flows.col.loss": "Loss %",
      "flows.col.ooo_dup": "OOO / Dup",
      "flows.col.avg_rtt": "Avg RTT",
      "flows.col.switches": "EN-DC Switches",
      "flows.col.live_rate": "Live Rate (Mbps)",
      "flows.col.action": "Action",
      "flows.empty": "No active traffic flows",
      "flows.rate_placeholder": "Mbps",
      "flows.btn_set": "Set",
      "flows.btn_stop": "Stop",

      // Panel 4: Fault Injection
      "faults.presets_title": "Quick Fault Presets (4-Layer Interceptor)",
      "faults.btn_custom": "+ Custom JSON Rule",
      "faults.btn_clear_all": "Clear All Rules",
      "faults.preset.auth_bad_mac": "Auth Bad MAC (AUTN)",
      "faults.preset.auth_bad_mac_tip": "Corrupt AUTN MAC in DL Authentication Request to trigger UE MAC failure",
      "faults.preset.nas_bad_mac": "NAS Bad MAC (MAC-I)",
      "faults.preset.nas_bad_mac_tip": "Corrupt MAC-I integrity code on DL NAS messages",
      "faults.preset.s1setup_delay": "Delay S1Setup 2000ms",
      "faults.preset.s1setup_delay_tip": "Inject 2000ms delay on S1SetupResponse",
      "faults.preset.reject_endc": "Reject EN-DC (E-RAB Mod)",
      "faults.preset.reject_endc_tip": "Replace Cause on E-RAB Modification response with RadioResourcesNotAvailable",
      "faults.preset.drop_icsr_once": "Drop InitCtxSetup (1st Hit)",
      "faults.preset.drop_icsr_once_tip": "Drop the first DL InitialContextSetupRequest PDU",
      "faults.preset.sctp_abort": "Force SCTP ABORT",
      "faults.preset.sctp_abort_tip": "Force SCTP ABORT on first transport hook match",
      "faults.custom_label": "Custom FaultRule JSON",
      "faults.btn_upsert": "Upsert Fault Rule",
      "faults.table_title": "Registered Fault Injection Rules",
      "faults.col.id": "Rule ID",
      "faults.col.status": "Status",
      "faults.col.priority": "Priority",
      "faults.col.hook": "Hook Point",
      "faults.col.matcher": "Matcher",
      "faults.col.actions": "Actions",
      "faults.col.hits": "Matches / Applied",
      "faults.col.controls": "Controls",
      "faults.empty": "No fault injection rules configured (zero-overhead fast path active)",
      "faults.status.enabled": "ENABLED",
      "faults.status.disabled": "DISABLED",
      "faults.btn.disable": "Disable",
      "faults.btn.enable": "Enable",
      "faults.btn.delete": "Delete",

      // Toasts & Errors
      "toast.refresh_failed": "Refresh failed: {error}",
      "toast.security_updated": "Security algorithm order updated",
      "toast.imsi_required": "IMSI is required",
      "toast.subscriber_saved": "Subscriber {imsi} saved",
      "toast.subscriber_deleted": "Deleted subscriber {imsi}",
      "toast.enb_reset_sent": "S1 Reset sent to {id}",
      "toast.enb_abort_sent": "SCTP Abort sent to {id}",
      "toast.enb_shutdown_sent": "SCTP Shutdown sent to {id}",
      "toast.bearer_created": "Dedicated bearer EBI {ebi} (QCI {qci}) setup sent for {imsi}",
      "toast.ue_action_sent": "Triggered {action} for {imsi}",
      "toast.pcap_started": "Started PCAPNG session {id}",
      "toast.pcap_stopped": "Stopped capture {id} ({count} packets flushed)",
      "toast.flow_rate_invalid": "Enter a positive rate in Mbps",
      "toast.flow_rate_updated": "Updated flow #{id} live rate to {mbps} Mbps",
      "toast.flow_started": "Started traffic flow #{id}",
      "toast.flow_stopped": "Stopped traffic flow #{id}",
      "toast.fault_preset_installed": "Installed fault preset: {id}",
      "toast.fault_upserted": "Upserted rule: {id}",
      "toast.fault_enabled": "Rule {id} enabled",
      "toast.fault_disabled": "Rule {id} disabled",
      "toast.fault_deleted": "Deleted fault rule {id}",
      "toast.fault_cleared": "Cleared all fault rules",
      "error.http_status": "HTTP {status}",

      // Duration Formatting
      "time.hm": "{h}h {m}m",
      "time.ms": "{m}m {s}s",
      "time.s": "{s}s",
    },
  };

  function readStoredLang() {
    try {
      if (typeof localStorage !== "undefined") {
        const stored = localStorage.getItem(STORAGE_KEY);
        if (stored && Object.prototype.hasOwnProperty.call(DICTIONARIES, stored)) {
          return stored;
        }
      }
    } catch (_) {
      // Ignore storage access errors in restricted contexts.
    }
    return DEFAULT_LANG;
  }

  let currentLang = readStoredLang();
  const listeners = new Set();

  function interpolate(template, params) {
    if (!params || typeof template !== "string") return template;
    return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, key) => {
      if (Object.prototype.hasOwnProperty.call(params, key) && params[key] !== undefined && params[key] !== null) {
        return String(params[key]);
      }
      return match;
    });
  }

  function t(key, params) {
    const activeDict = DICTIONARIES[currentLang] || DICTIONARIES[DEFAULT_LANG];
    let raw;
    if (activeDict && Object.prototype.hasOwnProperty.call(activeDict, key)) {
      raw = activeDict[key];
    } else if (
      DICTIONARIES["en-US"] &&
      Object.prototype.hasOwnProperty.call(DICTIONARIES["en-US"], key)
    ) {
      raw = DICTIONARIES["en-US"][key];
    } else {
      raw = key;
    }
    return interpolate(raw, params);
  }

  function hasKey(key, lang) {
    const dict = DICTIONARIES[lang || currentLang];
    return Boolean(dict && Object.prototype.hasOwnProperty.call(dict, key));
  }

  function applyTranslations(root) {
    if (typeof document === "undefined") return;
    const target = root || document;

    if (target === document) {
      document.documentElement.lang = currentLang;
      document.title = t("app.title");
    }

    target.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (key) el.textContent = t(key);
    });

    target.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      const key = el.getAttribute("data-i18n-placeholder");
      if (key) el.setAttribute("placeholder", t(key));
    });

    target.querySelectorAll("[data-i18n-title]").forEach((el) => {
      const key = el.getAttribute("data-i18n-title");
      if (key) el.setAttribute("title", t(key));
    });

    target.querySelectorAll("[data-i18n-aria-label]").forEach((el) => {
      const key = el.getAttribute("data-i18n-aria-label");
      if (key) el.setAttribute("aria-label", t(key));
    });
  }

  function setLang(lang) {
    if (!Object.prototype.hasOwnProperty.call(DICTIONARIES, lang)) {
      return currentLang;
    }
    if (currentLang === lang) {
      return currentLang;
    }
    currentLang = lang;
    try {
      if (typeof localStorage !== "undefined") {
        localStorage.setItem(STORAGE_KEY, lang);
      }
    } catch (_) {
      // Ignore storage errors.
    }
    applyTranslations(typeof document !== "undefined" ? document : null);
    listeners.forEach((fn) => {
      try {
        fn(currentLang);
      } catch (_) {
        // Isolate listener errors.
      }
    });
    return currentLang;
  }

  function getLang() {
    return currentLang;
  }

  function onChange(fn) {
    if (typeof fn !== "function") return () => {};
    listeners.add(fn);
    return () => listeners.delete(fn);
  }

  function registerLocale(lang, messages) {
    if (!lang || typeof messages !== "object" || messages === null) return;
    if (!Object.prototype.hasOwnProperty.call(DICTIONARIES, lang)) {
      DICTIONARIES[lang] = {};
      if (!SUPPORTED_LANGS.includes(lang)) {
        SUPPORTED_LANGS.push(lang);
      }
    }
    Object.assign(DICTIONARIES[lang], messages);
  }

  const MmeI18n = {
    DEFAULT_LANG,
    SUPPORTED_LANGS,
    STORAGE_KEY,
    DICTIONARIES,
    getLang,
    setLang,
    t,
    hasKey,
    applyTranslations,
    onChange,
    registerLocale,
  };

  if (typeof window !== "undefined") {
    window.MmeI18n = MmeI18n;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = MmeI18n;
  }
})();
