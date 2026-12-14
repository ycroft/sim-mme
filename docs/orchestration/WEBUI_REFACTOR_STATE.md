# Web UI 专业网管重构 — 多 Agent 编排状态看板

> 本文档由主 Agent（Orchestrator）全程维护，记录 MME Simulator 嵌入式 Web 控制台商业化重构的任务拆解、Subagent 派发、对抗审查问题台账与端到端回归状态。
> 设计基线：[docs/requirements/09-webui-nms-redesign.md](../requirements/09-webui-nms-redesign.md)

---

## 1. 当前全局状态

- **总体阶段**：`DONE — 终审全绿 PASS（全部 21 项对抗与实机问题清零，全量 E2E 回归 100% 通过）`
- **最后更新时间**：`2026-12-12`
- **视觉定位**：素雅、简洁、大气、专业商业级电信核心网网管（EPC OMC/NMS）
- **核心红线**：零外部依赖（4 静态文件内嵌）、双主题无硬编码色值、`zh-CN`/`en-US` 100% 对称 + 4 空格闭合缩进、100% 兼容既有 `api_integration.rs` / `system_test_webui_api.py` / `run_all_tests.py`

---

## 2. Wave 任务编排与执行矩阵

| Wave | 任务 ID | Subagent 角色 | 状态 | 文件所有权 | 交付物 / 验收结果 |
| :---: | :--- | :--- | :---: | :--- | :--- |
| **0** | `AUDIT-00` | `API & E2E Test Auditor` (`research`) | `DONE` | 只读 | 已盘点全部 `mme-api` REST/WS Schema 与 `api_integration.rs`、`system_test_webui_api.py`、`run_all_tests.py` 硬断言（发现 4-space `i18n.js` 正则、`ue-bearer-qci`、`ie_id: 203`、`syncSubscriberAlgoForm` 等关键约束） |
| **0** | `DESIGN-01` | Orchestrator | `DONE` | `docs/requirements/09-webui-nms-redesign.md`, `docs/orchestration/WEBUI_REFACTOR_STATE.md` | 已产出商业级 NMS 重构方案文档与本编排状态看板 |
| **1** | `DEV-SHELL` | `UI-ARCHITECT` (`self`) | `DONE` | `web/index.html`, `web/style.css`, `web/i18n.js` | 已完成商业级 App Shell、8 视图、右侧抽屉与双主题 Token（`484` 对称键、`web-check` PASS、主题块外 0 硬编码色值、4-space 正则 PASS） |
| **2** | `DEV-LOGIC` | `UI-LOGIC` (`self`) | `DONE` | `web/app.js` | 已完成 8 视图交互、eNB/UE/HSS/Fault 抽屉、SVG 拓扑、HiDPI 吞吐图、三标签检视器、可视化安全排序、确认弹窗（`165/165` DOM ID、`166/166` i18n 键、`7/7` 硬断言全部通过） |
| **3A** | `REVIEW-CODE` | `ADVERSARIAL-CODE-AUDITOR` (`research`) | `DONE` | 只读 | **FAIL（首轮对抗抓出 6 HIGH / 6 MEDIUM / 3 LOW，0 CRITICAL / 0 XSS）** — 已全部登记至下方台账 |
| **3B** | `TEST-E2E` | `E2E-TEST-ENGINEER` (`self`) | `DONE` | `crates/mme-api/tests/api_integration.rs`, `scripts/system_test_webui_api.py` | **PASS**（`cargo test --workspace` **236/236**、`mme-api` clippy 0 warnings、真机 `system_test_webui_api.py` **23/23**；已补充 8 视图/抽屉/弹窗/新端点/零硬编码色值断言与完整 USIM 载荷校验） |
| **4A** | `FIX-AUDIT` | `UI-FIXER` (`self`) | `DONE` | `web/index.html`, `web/style.css`, `web/i18n.js`, `web/app.js` | 已清零全部 15 项问题（`AUD-01`..`AUD-15`），`506` 对称键、`web-check` PASS、`mme-api` 测试 PASS、`mme-cli` 已重编 |
| **4B** | `REAUDIT-CODE` | `ADVERSARIAL-CODE-AUDITOR` (`research`) | `DONE` | 只读 | **PASS**（全部 15/15 项验证通过、0 回归、0 硬编码色值、0 XSS） |
| **3C** | `REVIEW-BROWSER` | `browser` QA (`browser`) | `DONE` | 只读（运行态实测） | **NEEDS_POLISH**：商业视觉整体达标（明暗双主题与中英 0 漏翻、8 视图/拓扑/HiDPI 曲线/PCAP/故障/安全排序均正常），但实机抓出 6 项真问题（`BRW-01`..`BRW-06`） |
| **4C** | `FIX-POLISH` | `UI-FIXER` (`self`) | `DONE` | `web/index.html`, `web/style.css`, `web/app.js` | 已修复全部 `BRW-01`..`BRW-06`（UE 承载 DOM 稳定原位更新、OP/OPc 表单分离、Hex Dump 防折行、1280px 5-KPI/工具栏/表格单位精修、内联 SVG favicon）并重编 `mme-cli` |
| **5** | `FINAL-VERIFY` | `browser` QA + `E2E-TEST-ENGINEER` | `DONE` | 终审验收 | **PASS**（浏览器复检 `BRW-01`..`BRW-06` **6/6 PASS** 且 0 控制台报错；`web-check` PASS、`cargo test --workspace` **236/236**、`mme-api` clippy 0 warnings、`system_test_webui_api.py` **23/23 PASS**） |
| **6A** | `FIX-EVENTS-API` | `BACKEND-EVENTS` (`self`) | `DONE` | `crates/mme-core/src/engine.rs`, `crates/mme-api/src/{routes.rs,ws.rs}`, `crates/mme-api/tests/api_integration.rs` | 已落地 512 条环形缓冲与 `GET /api/v1/events`（`mme-core`+`mme-api` **21/21 PASS**、clippy 0 warnings、0 生产 panic） |
| **6B** | `FIX-UI-FALLBACK` | `UI-RESILIENCE` (`self`) | `DONE` | `web/app.js`, `web/i18n.js`, `web/style.css` | 已修复 `switchView` 全视图刷新、接入 `GET /api/v1/events` 冷启动回填+HTTP 轮询降级、S1-U 吞吐 HTTP 自动补点与顶栏 `HTTP 轮询` 状态（`web-check` **508** 键 PASS、0 硬编码色值） |
| **6C** | `VERIFY-WAVE6` | `E2E-TEST-ENGINEER` + `browser` QA | `DONE` | `scripts/system_test_webui_api.py` + 实机浏览器 | **PASS**（`web-check` **508** 键、`cargo test --workspace` **238/238**、`mme-core`/`mme-api` clippy 0 warnings、`system_test_webui_api.py` **24/24** 含 `ST-UI-04b`；实机浏览器冷启动直切信令页 **PASS** + 真实 HTTP-only 代理阻断 WS 降级实测 **PASS**） |
| **7A** | `FLOW-META-API` | `BACKEND-FLOW-META` (`self`) | `DONE` | `crates/mme-gtpu/src/engine.rs`, `crates/mme-api/src/{routes.rs,ws.rs}`, `crates/mme-api/tests/api_integration.rs` | 已落地 `EnrichedTrafficFlow` 12 项元信息 + `list_flows_with_config` 实时速率同步（`mme-gtpu`+`mme-api` **39/39 PASS**、`mme-api` clippy 0 warnings、0 生产 panic） |
| **7B** | `UI-DOMAIN-PRO` | `UI-DOMAIN-UPGRADE` (`self`) | `DONE` | `web/index.html`, `web/style.css`, `web/i18n.js`, `web/app.js` | 已按 3GPP 协议分层重构 UE 抽屉（`NAS ESM + S1AP E-RAB` / `AS · S1AP` / `NAS · EMM` + Cause 选择）并重构 S1-U 9 列流表与按承载启动器（`web-check` **555** 对称键 PASS、0 硬编码色值） |
| **7C** | `VERIFY-WAVE7` | `ADVERSARIAL-AUDITOR` + `E2E` + `browser` QA | `DONE` | `scripts/system_test_webui_api.py` + 实机浏览器 | **PASS**（对抗审计清零唯一 `W7-01` 竞态、`web-check` **555** 键、`cargo test --workspace` **240/240**、`mme-api` clippy 0 warnings、真机 `system_test_webui_api.py` **24/24** 含 `EnrichedTrafficFlow` 10 字段校验；实机浏览器 1280px 视觉与交互全绿 + Side Panel 预览已刷新） |
| **8A** | `DRAWER-TABS-RESIZE` | `UI-DRAWER-TABS` (`self`) | `DONE` | `web/index.html`, `web/style.css`, `web/i18n.js`, `web/app.js` | 已落地 UE 固定摘要头 + 4 页签、eNB 3 页签、统一故障/HSS 抽屉与左边缘拖拽调宽（`mme_ui_drawer_width` 持久化、双击还原、键盘支持；`web-check` **572** 键 PASS、0 硬编码色值、`mme-api` 单测 PASS） |
| **8B** | `AUDIT-WAVE8` | `ADVERSARIAL-AUDITOR-W8` (`research`) | `DONE` | 只读 | **FAIL（1 HIGH / 1 MEDIUM / 2 LOW，0 XSS / 0 CSS 硬编码）** — 已登记 `W8-01`..`W8-04` 交由子代理清零 |
| **8C** | `E2E-WAVE8` | `E2E-TEST-ENGINEER-W8` (`self`) | `DONE` | `crates/mme-api/tests/api_integration.rs`, `scripts/system_test_webui_api.py` | **PASS**（已补齐 `drawer-resize-handle`/`data-ue-tab`/`data-enb-tab`/`mme_ui_drawer_width` 断言；`web-check` **572** 键、`cargo test --workspace` **240/240**、`mme-api` clippy 0 warnings、真机 `system_test_webui_api.py` **24/24**） |
| **8D** | `BROWSER-PREVIEW-W8` | `UI-DRAWER-TABS` 修复 + 复审 + `browser` QA + 预览刷新 | `DONE` | 修复 `W8-01`..`W8-04` + 实机浏览器 + 预览 | **PASS**（复审 `W8-01`..`W8-04` 4/4 PASS、`web-check` **573** 键、`mme-api` 单测 PASS；实机浏览器验证 UE 4 页签 / eNB 3 页签 / 故障与 HSS 统一抽屉 / 拖拽调宽 `560→740px` 刷新持久化与双击还原 `560px` 全通过、0 控制台错误；Side Panel 预览已刷新） |

---

## 3. 对抗审查问题台账（Adversarial Findings Ledger）

| ID | 来源 | 严重度 | 问题描述 | 涉及文件 | 状态 | 修复验证 |
| :--- | :--- | :---: | :--- | :--- | :---: | :--- |
| `AUD-01` | Wave 3A | **HIGH** | 故障优先级文案与后端 `Reverse(priority)` 相反（应为越大越先执行），且 `#fb-priority` 限制了 `min="0"` | `web/index.html`, `web/i18n.js` | `CLOSED` | Wave 4B 复审 **PASS** |
| `AUD-02` | Wave 3A | **HIGH** | 故障向导切换动作类型时 `#fb-action-param` 未联动，选 `sctp_abort` 会静默发送畸形 `cause_hex: "2000"` | `web/index.html`, `web/app.js` | `CLOSED` | Wave 4B 复审 **PASS** |
| `AUD-03` | Wave 3A | **HIGH** | 故障向导 `#fb-hook` 使用自定义别名并遗漏后端 `ul_raw_s1ap` | `web/index.html`, `web/app.js`, `web/i18n.js` | `CLOSED` | Wave 4B 复审 **PASS** |
| `AUD-04` | Wave 3A | **HIGH** | 编辑基于 `op` 的 Milenage 用户（如内置 `001010000000003`）会丢失 `op` 并被默认 `opc` 覆写 | `web/index.html`, `web/app.js`, `web/i18n.js` | `CLOSED` | Wave 4B 复审 **PASS** |
| `AUD-05` | Wave 3A | **HIGH** | UE 抽屉点击修改承载 QoS 时 `activeElement` 停留在按钮上阻断刷新，且失焦时 3s 轮询丢弃草稿 | `web/app.js` | `CLOSED` | Wave 4B 复审 **PASS** |
| `AUD-06` | Wave 3A | **HIGH** | UE 断链/去附着后已打开的 UE 抽屉未清空缓存，形成僵尸抽屉导致 404 | `web/app.js` | `CLOSED` | Wave 4B 复审 **PASS** |
| `AUD-07` | Wave 3A | **MEDIUM** | 故障向导 `#fb-match-proc` / `#fb-action-param` 校验不足（非法输入静默退化通配或产生 `NaN`） | `web/index.html`, `web/app.js`, `web/i18n.js` | `CLOSED` | Wave 4B 复审 **PASS** |
| `AUD-08` | Wave 3A | **MEDIUM** | `web/i18n.js` 缺少 `pcap.gtpu_short.full` 键（匹配 `mme_common::PcapGtpuMode::Full`） | `web/i18n.js` | `CLOSED` | Wave 4B 复审 **PASS** |
| `AUD-09` | Wave 3A | **MEDIUM** | `refreshAll()` 在轮询并发时丢弃写操作后刷新，且后端重启时每 3s 刷屏错误 Toast | `web/app.js` | `CLOSED` | Wave 4B 复审 **PASS** |
| `AUD-10` | Wave 3A | **MEDIUM** | `renderConfig()` 每 3s 无条件重建安全算法排序列表 DOM，可能中断点击焦点 | `web/app.js` | `CLOSED` | Wave 4B 复审 **PASS** |
| `AUD-11` | Wave 3A | **MEDIUM** | `.sig-workbench` 缺少 `grid-template-rows: minmax(0, 1fr)` 及矮屏双滚动条问题 | `web/style.css` | `CLOSED` | Wave 4B 复审 **PASS** |
| `AUD-12` | Wave 3A | **MEDIUM** | `.topbar` 在 1025px–1260px 同时显示 PCAP+Fault 胶囊时可能裁切右侧按钮 | `web/style.css` | `CLOSED` | Wave 4B 复审 **PASS** |
| `AUD-13` | Wave 3A | **LOW** | `#ws-pill` 残留静态 `data-i18n-title` 与 `updateWsDotUi()` 动态写 `title` 冲突 | `web/index.html` | `CLOSED` | Wave 4B 复审 **PASS** |
| `AUD-14` | Wave 3A | **LOW** | 超过 300 条信令淘汰后，当前检视事件的复制 Hex/JSON 按钮失效 | `web/app.js` | `CLOSED` | Wave 4B 复审 **PASS** |
| `AUD-15` | Wave 3A | **LOW** | 细节体验：折叠侧栏底部时钟无 tooltip、选 IMSI 未清 TEID、重开故障向导残留旧 ID、`flowRateDrafts` 未裁剪 | `web/app.js` | `CLOSED` | Wave 4B 复审 **PASS** |
| `BRW-01` | Wave 3C | **HIGH** | 实机修改 UE 承载 QoS（EBI 6 从 QCI 1 改 QCI 5）时仍下发 QCI 1 且下拉草稿与徽标状态不一致 | `web/app.js` | `CLOSED` | Wave 5 浏览器复检 **PASS**（`EBI=6, QCI=5`） |
| `BRW-02` | Wave 3C | **MEDIUM** | 编辑 `op` 模式 USIM（`001010000000003`）时后端返回了派生 `opc`，表单同时填入 `#sub-op` 与 `#sub-opc` | `web/app.js` | `CLOSED` | Wave 5 浏览器复检 **PASS**（`#sub-opc=""`） |
| `BRW-03` | Wave 3C | **HIGH** | 信令右侧检视器 `Hex 报文` 16 字节行折行错位，需 `white-space: pre; overflow-x: auto;` | `web/style.css` | `CLOSED` | Wave 5 浏览器复检 **PASS** |
| `BRW-04` | Wave 3C | **MEDIUM** | 1280px 下 `#view-signaling` 顶部筛选与 PCAP 条堆叠过多，且左侧信令表宽度较窄 | `web/index.html`, `web/style.css` | `CLOSED` | Wave 5 浏览器复检 **PASS** |
| `BRW-05` | Wave 3C | **LOW** | 页面加载请求 `/favicon.ico` 报控制台 404，需内联极简商业 SVG Data-URI favicon | `web/index.html` | `CLOSED` | Wave 5 浏览器复检 **PASS**（0 console error） |
| `BRW-06` | Wave 3C | **LOW** | 1280px 视觉精细化：总览 5 张 KPI 改为单行 5 列均衡排布、列表页筛选栏单行不折行、表格数值单位 `nowrap` 防拆行 | `web/style.css` | `CLOSED` | Wave 5 浏览器复检 **PASS** |
| `LIVE-01` | 用户实测 | **CRITICAL** | `switchView("signaling")` 漏调 `renderSignaling()`，导致从侧栏切换信令页时即便内存已有事件也显示空态占位 | `web/app.js` | `CLOSED` | Wave 6C 冷启动直切信令页 **PASS** |
| `LIVE-02` | 用户实测 | **CRITICAL** | `S1-U 吞吐图` (`state.chartHistory`) 与信令流强依赖 WebSocket，在代理/WS 受限环境下无 HTTP 轮询降级，永远卡在“正在等待...” | `web/app.js`, `crates/mme-api` | `CLOSED` | Wave 6C 真实 HTTP-only 代理阻断 WS 降级实测 **PASS**（信令增量 + 9.94/9.93 Mbps 实时曲线） |
| `LIVE-03` | 用户实测 | **HIGH** | `MmeEngine` 仅有实时 `broadcast::channel` 无历史环形缓冲，先接入基站/终端后打开网管或按 F5 刷新时信令页一片空白 | `crates/mme-core/src/engine.rs`, `crates/mme-api/src/routes.rs` | `CLOSED` | Wave 6C Rust 单测 + `ST-UI-04b` + 浏览器冷启动 **PASS** |
| `W7-01` | Wave 7C | **MEDIUM** | `[data-open-ue-drawer]` / `openUeDrawer` 在点击刚去附着或刚接入流内 IMSI 时存在缓存与 API 竞态 | `web/app.js` | `CLOSED` | 增加 `ueDrawerRequestSeq` 与 404 显式 Toast 闭环，复检 **PASS** |
| `W8-01` | Wave 8B | **HIGH** | `initDrawerResize()` 缺少 `lostpointercapture`/`window.blur`/`closeDrawer` 清理及 `e.buttons === 0` 防护，Esc/切窗可能残留 `drawer-resizing` 或悬浮误拖 | `web/app.js` | `CLOSED` | Wave 8D 复审 + 浏览器实测 **PASS** |
| `W8-02` | Wave 8B | **MEDIUM** | 拖拽使用绝对 `innerWidth - clientX` 易在双击手柄时触发微跳误点遮罩关闭抽屉，且零位移点击也持久化宽度 | `web/app.js` | `CLOSED` | Wave 8D 复审 + 双击还原实测 **PASS** |
| `W8-03` | Wave 8B | **LOW** | 临时缩窄浏览器窗口后 `window.resize` 永久覆写用户偏好的 `state.drawerWidth` | `web/app.js` | `CLOSED` | Wave 8D 复审 **PASS** |
| `W8-04` | Wave 8B | **LOW** | `#ue-overview-quick-jump` 对 `auth_pending`/`deregistered` 等非空闲过渡态仍显示“已连接”文案 | `web/app.js`, `web/i18n.js` | `CLOSED` | Wave 8D 复审 **PASS** |

---

## 4. 门禁验收清单（Exit Criteria）

- [x] `node --check web/i18n.js && node --check web/app.js` + `zh-CN`/`en-US` 100% 键与 `{var}` 对称（`scripts/run_all_tests.py --only web-check`：**PASS**, `506` 对称键）
- [x] `web/style.css` 主题变量块外零硬编码色值（`#hex` / `rgb` / `rgba`：**0 处**，且已纳入 `api_integration.rs` 与 `system_test_webui_api.py` 自动化断言）
- [x] `cargo test --workspace` 全绿（**236/236 PASS**，含 `mme-api` `api_integration.rs` 既有与新增商业网管契约断言）
- [x] `cargo clippy -p mme-api --no-deps --all-targets -- -D warnings` 零告警（**0 warnings / 0 errors**）
- [x] `/usr/bin/python3 scripts/system_test_webui_api.py` 全量通过（**23/23 PASS**，含 `ST-UI-01/01b/02/03/04/05` 及 `tshark` 367/367 帧校验）
- [x] 实机浏览器完成 8 视图 × 明/暗双主题 × 中/英双语 × eNB/UE 抽屉/信令/灌包/故障/HSS/配置全交互闭环视觉验收，达到素雅、简洁、大气、商业级标准（**PASS**，0 控制台错误）
