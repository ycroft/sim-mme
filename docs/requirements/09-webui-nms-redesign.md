# 09 嵌入式 Web 网管控制台（NMS）专业化重构方案

> 本文档定义 `mme-simulator` 嵌入式 Web 控制台的全面 UI/UX 与信息架构重构规范，目标是将现有“功能拼装式调试页面”升级为**素雅、简洁、大气、具备商业级电信核心网网管（EPC OMC / NMS）质感**的单二进制内嵌控制台。

---

## 1. 设计目标与视觉美学准则

### 1.1 商业级电信网管视觉定位
- **素雅（Restrained）**：克制用色，以低饱和度中性灰/冷白（Light）与深石板炭灰（Dark）为主体基调；全局仅使用**单一企业主强调色（Deep Slate Blue / Telecom Blue）**表达焦点、主按钮与选中态。状态语义色（绿/琥珀/红/紫）仅用于真实运行态与告警，绝不作为装饰性彩虹色铺满页面。
- **简洁（Clean）**：消除无意义的装饰阴影、过度圆角和密集的按钮墙；信息按“摘要 → 列表 → 详情抽屉”三层渐进披露，每屏聚焦单一网管职责。
- **大气（Spacious & Stately）**：留足呼吸空间（页面内边距 24px、卡片间距 20px、行高舒展），建立清晰的排印阶梯与 `tabular-nums` 等宽数字对齐，适配 1280px~2560px 桌面显示器与实验室宽屏。
- **专业商业感（Commercial-Grade）**：
  - 统一的 1px 精致发丝边框与克制的 Surface 层级（Canvas → Chrome → Surface → Subtle）。
  - 所有网络标识符（IMSI / GUTI / IP / TEID / eNB ID / Hex）使用等宽字体并提供一键复制反馈。
  - 高危操作（SCTP ABORT、S1 Reset、UE Detach、删除 USIM、清空故障规则）统一经由原生商业级确认对话框防误触。
  - 零外部 CDN/字体/构建工具依赖，继续保持 4 个静态文件（`web/index.html`、`web/style.css`、`web/i18n.js`、`web/app.js`）通过 `include_str!` 编译内嵌进单一 `mme-sim` 二进制，实验室离线即开即用。

### 1.2 双主题 Design Token 体系（严禁主题块外硬编码色值）

| Token 层级 | Light 商业素雅浅色 | Dark 专业暗夜石板 | 用途 |
| :--- | :--- | :--- | :--- |
| `--bg-canvas` | `#f5f7fa` | `#0c111b` | 页面主画布底色 |
| `--bg-chrome` | `#ffffff` | `#111827` | 左侧导航栏与顶部栏 |
| `--bg-surface` | `#ffffff` | `#151e2e` | 卡片、抽屉、弹窗主体 |
| `--bg-subtle` | `#f8fafc` | `#0f1726` | 表头、输入框、代码区、次级面板 |
| `--bg-hover` | `#f1f5f9` | `#1b263b` | 表格行/导航项悬停 |
| `--bg-active` | `rgba(30, 64, 175, 0.08)` | `rgba(59, 130, 246, 0.14)` | 导航/行选中底色 |
| `--border` | `#e2e8f0` | `#223047` | 标准 1px 容器分割线 |
| `--border-strong` | `#cbd5e1` | `#324563` | 输入框/按钮边框 |
| `--text-primary` | `#0f172a` | `#f1f5f9` | 主标题、核心数值 |
| `--text-secondary` | `#475569` | `#cbd5e1` | 表格正文、字段说明 |
| `--text-muted` | `#64748b` | `#8b9bb4` | 辅助标签、占位提示 |
| `--accent` | `#1d4ed8` | `#3b82f6` | 唯一企业强调色 |
| `--ok` / `--warn` / `--danger` / `--endc` | 柔和语义色系（带 `*-soft` / `*-border` / `*-text`） | 同步低眩光暗色语义色系 | 仅用于连接/在线/告警/异常/5G EN-DC 徽标 |

---

## 2. 整体布局架构（Commercial NMS App Shell）

从原有的「过载单行顶栏 + 水平 4-Tab + 长页面混堆」重构为标准企业网管三段式布局：

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ Topbar (52px 固定单行，绝不折行)                                              │
│ [≡] MME Simulator  PLMN 001-01 · v0.1.0  │  [● WS] [● PCAP 录制] [⚠ 故障激活] │ [中/EN] [主题] [/metrics] [刷新] │
├────────────────────┬─────────────────────────────────────────────────────────┤
│ Sidebar (228px)    │ Workspace Viewport (自适应剩余宽高)                      │
│ 可折叠至 64px      │                                                         │
│                    │  ┌───────────────────────────────────────────────────┐  │
│ 监控与运行         │  │ Page Header: 页面标题 + 副标题说明 + 右侧主动作区   │  │
│  · 运行总览        │  ├───────────────────────────────────────────────────┤  │
│  · 基站接入 (eNB)  │  │                                                   │  │
│  · 终端会话 (UE)   │  │   当前模块的专注内容区（卡片 / 表格 / 工作台）       │  │
│                    │  │                                                   │  │
│ 排障与测试         │  │                                                   │  │
│  · 实时信令与抓包  │  │                                                   │  │
│  · S1-U 灌包监控   │  └───────────────────────────────────────────────────┘  │
│  · 故障注入引擎    │                                                         │
│                    │                      ┌───────────────────────────────┐  │
│ 资源与配置         │                      │ Slide-over Detail Drawer      │  │
│  · 本地 HSS 用户库 │                      │ (480px~560px 按需右侧滑出)     │  │
│  · 网元与安全配置  │                      │ 承载 eNB/UE 详情、表单编辑器   │  │
└────────────────────┴──────────────────────┴───────────────────────────────┘  │
```

### 顶栏三大全局运行态胶囊（跨页面常驻感知）
1. **WS 实时通道胶囊（`#ws-dot` + 状态文本）**：实时显示控制面 WebSocket 连接/重连状态。
2. **PCAPNG 全局录制胶囊**：未录制时可一键快速开始默认录制或跳转抓包区；录制中显示柔和呼吸红点 + 活跃会话数，随时可跨页面感知与一键停止下载。
3. **故障注入激活警示胶囊**：平时隐藏或静默；当任意故障规则处于启用状态（`enabled: true`）时高亮琥珀色警示，点击直达故障注入页，防止工程师遗忘开启的故障规则干扰正常测试。

---

## 3. 信息架构重组（8 大职责单一的网管模块）

| 分组 | 视图 ID | 模块名称 | 核心职责与专业改造 | 关联后端 API |
| :--- | :--- | :--- | :--- | :--- |
| **监控与运行** | `dashboard` | **运行总览** | 5 张素雅 KPI 指标卡（在线基站、在线终端、5G EN-DC、实时吞吐 DL/UL、活跃故障）+ **SVG 核心网逻辑拓扑图**（`eNB/SgNB ──S1-MME/S1-U──▶ MME/SGW-U ──▶ UE Pool`，节点显示实时计数与状态灯，可点击钻取）+ 迷你吞吐趋势卡 + MME 实例概要卡 + 最近关键信令动态 | `health`, `config`, `enbs`, `ues`, `faults`, `flows`, WS |
| **监控与运行** | `enbs` | **基站接入 (eNB)** | 搜索/状态筛选 + 精简基站列表（行内收敛为「详情」+「S1 复位」）；点击打开 **eNB 详情抽屉**，展示 Global eNB ID / 本地&对端地址 / 支持 TAC / PLMN / 挂接 UE 列表，并完整开放 **MME Configuration Update**、**Overload Start/Stop**（支持 5 种 3GPP 过载动作选择）、S1 Reset、优雅断开、强制 SCTP ABORT | `GET /enbs`, `POST /enbs/:id/{reset,disconnect,config-update,overload}` |
| **监控与运行** | `ues` | **终端会话 (UE)** | IMSI/IP 搜索 + EMM 状态/制式（4G / DCNR / 5G EN-DC）筛选 + 精简高密度终端表（IMSI、归属 eNB、EMM 状态、接入制式、UE IP、安全算法、承载概要、操作）；点击打开 **UE 详情抽屉**（实时拉取 `GET /api/v1/ues/:imsi`），提供：① GUTI/S1AP ID/NAS Count/SecondaryRAT 用量全景；② 逐条承载管理（**修改 QoS** / **释放承载**）；③ **新增专有承载表单**（保留 `#ue-bearer-qci` 与 GBR/MBR 参数）；④ **UE Context Modification**（AMBR / `K_eNB`）；⑤ Paging / Release Context / Detach；⑥ 一键联动 **“追踪该 UE 信令”** 与 **“对该 UE 发起灌包”** | `GET /ues`, `GET /ues/:imsi`, `POST /ues/:imsi/{paging,detach,release-context,modify-context,bearers}`, `PATCH/DELETE /ues/:imsi/bearers/:ebi` |
| **排障与测试** | `signaling` | **实时信令与抓包** | 紧凑可折叠 **PCAPNG 录制控制条**（含进行中/已完成会话芯片与下载）+ **全视口双栏信令分析工作台**（自适应占满剩余视口高度）。工具栏支持 IMSI 过滤、关键字检索、方向芯片（`ALL/UL/DL/INTERNAL`）、协议层芯片（`ALL/S1AP/NAS/FAULT`）、暂停/清空；右侧检视器采用 **3 标签页**：`解析摘要`（结构化 KV + 命中故障标签 + 快捷跳转 UE）、`Hex 报文`（16 字节对齐 Offset + Hex + 一键复制）、`原始 JSON`（保留 `#sig-detail-json`） | `GET/POST /pcap/sessions`, `POST /pcap/sessions/:id/stop`, `GET .../download`, WS `/ws/events` |
| **排障与测试** | `traffic` | **S1-U 灌包监控** | 1:2 黄金比例布局：左栏紧凑型下行流创建器（支持选择在线 UE 或手动 UL TEID、协议、CBR/Burst/MaxRate、包长、时长、Echo Loopback）；右栏 **HiDPI 高清 Canvas 实时吞吐图表**（`ResizeObserver` + `devicePixelRatio` 适配、Y 轴刻度、虚线网格、DL/UL 实时峰值/当前值 HUD 读数）；底部灌包流表采用 `tabular-nums` 右对齐，保留行内实时调速（`data-flow-rate-apply`），丢包/乱序自动告警高亮 | `GET/POST /traffic/flows`, `PATCH/DELETE /traffic/flows/:id`, WS `traffic` |
| **排障与测试** | `faults` | **故障注入引擎** | 当有激活规则时展示顶部素雅琥珀色提醒横幅；6 项预置模板按 **四层拦截架构** 归类展示（`传输层 SCTP` / `S1AP Raw` / `S1AP Typed` / `NAS 信令层`），清晰呈现拦截点、作用描述与“已部署”状态徽标；点击「新建自定义规则」滑出 **规则构建抽屉**，支持「向导表单」与「JSON 编辑」双模式；规则表展示优先级、拦截点、匹配条件、动作、命中次数与快捷启停/删除 | `GET/POST/DELETE /faults`, `PATCH/DELETE /faults/:id` |
| **资源与配置** | `subscribers` | **本地 HSS 用户库** | IMSI/APN 搜索 + 算法/EN-DC 筛选 + 清爽用户表；点击「+ 新增 USIM」或行内「编辑」滑出 **USIM 抽屉表单**（编辑态自动将后端 `number[16]` 字节数组转换为 32 位 Hex 填充，保留 `syncSubscriberAlgoForm` 处理 Milenage/XOR 与 OPc 联动，支持默认 QCI / AMF / SQN / UE-AMBR / EN-DC 配置） | `GET /subscribers`, `PUT/DELETE /subscribers/:imsi` |
| **资源与配置** | `config` | **网元与安全配置** | 左侧只读结构化网格展示 MME 网元参数（名称、PLMN、MMEGI/MMEC、支持 TAC、S1-MME/S1-U 监听与心跳、UE 地址池、DNS、MTU、SCTP 后端）；右侧将 **NAS 安全算法优先级（EEA / EIA）** 改造为**可视化顺序调节卡片**（上移/下移排序按钮 + 场景一键预设 `EEA0+EIA2` / `EEA2+EIA2`），彻底告别手敲逗号字符串，同时兼容底层顺序输入 | `GET /config`, `PATCH /config/security` |

---

## 4. 关键工程与既有端到端测试（E2E）契约红线

为确保重构后 100% 通过既有 Rust 集成测试、Python 端到端系统测试与 `run_all_tests.py` 门禁，以下硬性契约**必须严格保留**：

1. **静态资产路径不变**（`crates/mme-api/src/routes.rs` 无需改动静态路由）：
   - `web/index.html` → `GET /`
   - `web/i18n.js` → `GET /assets/i18n.js`
   - `web/app.js` → `GET /assets/app.js`
   - `web/style.css` → `GET /assets/style.css`
2. **`crates/mme-api/tests/api_integration.rs` 硬断言契约**：
   - `web/index.html` 必须包含：`"MME Simulator"`、`"ue-bearer-qci"`、`"/assets/i18n.js"` 且出现在 `"/assets/app.js"` 之前、`"mme_ui_theme"`。
   - `web/i18n.js` 必须包含：`"zh-CN"`、`"en-US"`、`"MmeI18n"`。
   - `web/app.js` 必须包含：`"/api/v1/ws/events"`、`"/disconnect"`、`"/bearers"`、`"data-flow-rate-apply"`、`"remove_s1ap_ie"`、`"ie_id: 203"`、`"syncSubscriberAlgoForm"`。
   - `web/style.css` 必须包含：`":root"`、`"[data-theme=\"dark\"]"`、`"[data-theme=\"light\"]"`。
3. **`scripts/system_test_webui_api.py` & `scripts/run_all_tests.py` 契约**：
   - `web/i18n.js` 的 `DICTIONARIES` 必须保持 `zh-CN` 与 `en-US` **100% 键对称 & `{var}` 占位符对称**，保留 UMD 导出（`window.MmeI18n` 与 `module.exports`），且**严格保持 4 空格闭合缩进与尾随逗号**：
     ```js
         "zh-CN": {
           ...
         },

         "en-US": {
           ...
         },
       };
     ```
   - 保留 6 组 `FAULT_PRESETS` 与 `ST-UI-03` 审计的精确 JSON 请求体，同时在端到端测试中补充对新网管 UI 契约与新增交互能力的回归校验。
4. **`AGENTS.md` 前端铁律**：
   - **禁止**在 JS 动态接管的 DOM 节点（如 `#sig-detail-json`、`#sys-meta`、`#btn-sig-pause`、`#ws-dot`）上挂静态 `data-i18n`。
   - 后端状态枚举与 `i18n.js` 键后缀严格一致（`enbs.state.*`、`ues.emm.*`、`pcap.gtpu_short.*`）。
   - `web/style.css` 在 `:root` / `[data-theme="dark"]` / `[data-theme="light"]` 变量块之外**禁止出现硬编码颜色值**（`#...` / `rgb(...)` / `rgba(...)`）。
   - 所有动态 HTML 拼接必须经过 `escapeHtml()` 防 XSS。

---

## 5. 多 Subagent 编排与对抗验收策略

重构全程由主 Agent 编排，开发、代码对抗审计、端到端测试维护与实机浏览器视觉走查均由独立 Subagent 完成，状态持久化于 [WEBUI_REFACTOR_STATE.md](../orchestration/WEBUI_REFACTOR_STATE.md)：

| Wave | 子代理角色 | 文件所有权 | 交付与验证目标 |
| :---: | :--- | :--- | :--- |
| **0** | `API & E2E Test Auditor`（已完成） | 只读 | 全量盘点 `mme-api` 接口契约与 `api_integration.rs` / `system_test_webui_api.py` / `run_all_tests.py` 硬断言 |
| **1** | `UI-ARCHITECT`（开发） | `web/index.html`, `web/style.css`, `web/i18n.js` | 落地素雅商业级 NMS App Shell、8 视图语义结构、双主题 Design Token 系统、全量对称双语字典 |
| **2** | `UI-LOGIC`（开发） | `web/app.js` | 落地全部 8 视图渲染与交互、eNB/UE/HSS/Fault 抽屉、跨页联动、SVG 拓扑、HiDPI 图表、三标签信令检视器、可视化安全算法排序与确认弹窗 |
| **3A** | `ADVERSARIAL-CODE-AUDITOR`（对抗审计） | 只读 | 逐条对照本方案、`AGENTS.md` 红线、API 契约与 XSS/状态同步/CSS 硬编码/i18n 缩进进行对抗审查 |
| **3B** | `E2E-TEST-ENGINEER`（测试维护与回归） | `crates/mme-api/tests/api_integration.rs`, `scripts/system_test_webui_api.py` | 运行全量 `cargo test`、`clippy`、`web-check` 与真机 `system_test_webui_api.py`，维护并补充针对新网管界面的端到端断言 |
| **3C** | `browser`（实机视觉与交互 QA） | 只读（运行态实测） | 启动真实 `mme-sim run` + `sim-enb --scenario endc`，在真实浏览器遍历 8 个视图 × 明暗双主题 × 中英双语，抽检交互闭环并审查商业视觉质感 |
| **4** | `UI-FIXER` + 复检（闭环） | 按问题定向修复 | 修复 3A/3B/3C 发现的全部问题并复跑全量门禁至 **0 CRITICAL / 0 HIGH / 100% PASS** |
