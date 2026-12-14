# MME Simulator 多 Agent 编排状态看板（Orchestration State）

> 本文档由主 Agent（Orchestrator）全程维护，记录了本项目从需求设计、M0 基建、M1/M2 核心协议栈到 M3/M4 控制面 API、Web UI、跨平台 TUN、Python `pytest` 自动化测试工程及 **Wireshark `tshark 5.0.0` 第三方标准对抗验收** 的完整状态与 Git 里程碑。

## 1. 环境与工具链状态

| 工具 | 状态 | 版本 / 路径 |
| :--- | :---: | :--- |
| `git` | OK | `2.54.0.windows.1` |
| `rustc` / `cargo` | OK | `1.95.0` |
| `python` / `pip` | OK | `3.13.5`（含 `pytest`、`httpx`、`websockets`、`pyyaml`、`pydantic`） |
| `tshark` | OK | `TShark (Wireshark) 5.0.0` (`C:\Program Files\Wireshark\tshark.exe`)，MCP `tshark_available=True` |
| `node` / `npm` | OK | 已安装 |

---

## 2. 里程碑总览（全部主干交付完成）

| 里程碑 | 状态 | 目标概要 | Git Commit | 对抗验收结论 |
| :--- | :---: | :--- | :---: | :---: |
| **Design** | DONE | `docs/requirements/` 9 份模块化设计文档 | `eb252d8` | **PASS**（0 断链，11 幅 Mermaid 校验通过） |
| **M0** | DONE | 12 Crate Rust Workspace + `mme-common` + 本地 3GPP KB（441 FTS5 文档 / 49 黄金向量 / MCP Server） | `30a41de` | **PASS**（首轮 FAIL 抓出 4 HIGH，修复后复检 PASS） |
| **M1 + M2 Core** | DONE | 全套 3GPP 安全算法（Milenage/XOR/KDF/EEA0-3/EIA0-3 含 SNOW 3G & ZUC）、纯 Rust 用户态 SCTP、S1AP APER（21 流程 + EN-DC）、NAS EMM/ESM（16 组合）、GTP-U 无锁隧道表与内置灌包、原生 PCAPNG、四层故障注入、MME 控制面与虚拟基站/UE 闭环 | `0fb29e0` | **PASS**（123 项测试全绿、`clippy` 零告警、零生产 panic） |
| **M3 + M4 + `tshark` 对抗** | DONE | **Wireshark `tshark 5.0.0` 第三方标准验真工具 (`scripts/tshark_cross_verify.py`)** + 修复 `RestrictDCNR` 比特位 / RFC 4960 尾 TLV 填充 / S1-U PCAP 镜像 + 跨平台 TUN/Wintun HAL + 混合故障规则去重 + **`mme-api`（REST/WS/Prometheus + 嵌入式 Web UI）** + **`mme-cli` 完整运行时 (`run`/`sim-enb`/`codec`/`dump-tshark-matrix`)** + **`autotest/` Python `pytest` 自动化测试工程（41 条用例）** | 最终提交（当前） | **PASS**（137 Rust tests、`tshark 5.0.0` **352/352 PASS**、KB 14/14、跨语言 Python↔Rust 实时联调 + PCAPNG 下载解剖 **23/23 PASS**） |

---

## 3. 全栈测试与第三方标准验证汇总

| 验证维度 | 命令 | 结果 |
| :--- | :--- | :--- |
| Rust 全 Workspace 单元/集成/E2E | `cargo test --workspace` | **137 passed, 0 failed** |
| Rust 静态检查 | `cargo clippy --workspace --all-targets -- -D warnings` | **0 warnings, 0 errors** |
| 跨平台特性门控 | `cargo check -p mme-transport --features lksctp --all-targets` | **PASS** |
| **Wireshark `tshark 5.0.0` 标准对抗验真** | `mme-sim dump-tshark-matrix` + `python scripts/tshark_cross_verify.py --vectors-json ... --pcap ... --check-mcp` | **352/352 PASS, 0 FAIL**（S1AP 7+28、NAS 6+29、GTP-U 5+8、SCTP 13、3 接口 PCAPNG 253、MCP 3；`-V` 实证 `RestrictDCNR: Restricted`） |
| 本地 3GPP KB 索引与单测 | `build_index.py` + `unittest test_kb_tools.py` + `kb_mcp_server.py --self-test` | **441 docs, 14/14 OK, `tshark_available=True`** |
| Python `autotest/` 框架单测与收集 | `pytest autotest/cases/test_00_framework_unit.py -v` & `--collect-only` | **5/5 PASSED, 41 collected** |
| 跨语言真运行态联调（Python `MmeClient` ↔ Rust `mme-sim.exe`） | `mme-sim run` + `mme-sim sim-enb --scenario endc` + REST/WS/5 YAML 故障预设/PCAPNG 下载 + `tshark 5.0.0` | **PASS**（15 条实时 WS 事件，HTTP 下载 `.pcapng` 23/23 帧 0 畸形） |

---

## 4. 对抗验收日志摘要（Adversarial Review Log）

1. **M0-VERIFY**：首轮 `FAIL`（4 HIGH：MCP 漏扫 `*_vectors`、缺 `id=80`、DCNR 字典字节位错、Clap `--allow-endc false`）→ 全部修复复检 **`PASS`**。
2. **M1-M2-VERIFY**：首次即 **`PASS`**（123/123、零阻塞），顺手收紧 `AuthBadMac` 单次命中计数断言，记录 S1-U PCAP 镜像与混合规则去重改进项（已在 M3/M4 全部补齐）。
3. **TSHARK-ADVERSARIAL-AUDIT（Wireshark 5.0.0）**：首轮 **`FAIL`**（抓出 3 个自编自解无法发现的真缺陷：`mme-nas` `RestrictDCNR` 编在 `0x01` 而非 `0x20`、`mme-transport` RFC 4960 §3.2.1 尾 TLV 填充计入 Chunk Length、`mme-core` 未接 S1-U PCAP 镜像）→ 全部定点修复并加入回归单测，复跑 **352/352 PASS**！
4. **FINAL-FULLSTACK-AUDIT**：首轮 **`FAIL`**（跨语言真联调抓出 `stop_pcap_session` 缺 `id`/`active` 字段及 `test_07`/`fault_presets.yaml` 整数 Cause 枚举名不匹配）→ 全部修复复检 **`PASS`**（0 CRITICAL, 0 HIGH）。

---

## 5. Phase 2 交付完成（M2.5 功能补齐 + Windows 实网接入层 + M5 软件部分）

> 2026-12-11 状态：**步骤 1 / 2 / 3 已全部完成并通过独立对抗验收（`PHASE2-FINAL-AUDIT: PASS`）**，仅余步骤 4（实验室真基站硬件联调与 24 小时实网烤机）。

### 最终验收数据汇总（Phase 2）
| 维度 | 验证方式 | 实测结果 |
| :--- | :--- | :--- |
| **Rust 全 Workspace（12 Crate / 27 测试集）** | `cargo test --workspace` + `clippy -D warnings` | **228 passed / 0 failed**，**0 clippy warnings**，71 生产文件 **0 `.unwrap()`/`panic!()`** |
| **Wireshark `tshark 5.0.0` 全流程验真** | `mme-sim dump-tshark-matrix` + `tshark_cross_verify.py` | **325/325 PASS, 0 FAIL**（覆盖**全部 52 项 S1AP PDU** 59 条 + 29 NAS + 8 GTP-U + 13 SCTP + 18 Golden + 195 三接口 PCAPNG + 3 MCP） |
| **Windows 实机 Npcap & Wintun** | `mme-sim list-adapters --json` + `winnet_tests` | 动态加载 **Npcap 1.89** 枚举 **10 块真实网卡**（含 Killer E5000B 5GbE）；完整纯 Rust Ethernet II / 802.1Q VLAN / ARP Responder / IPv4 SCTP；Wintun C API + IP Helper API 落地 |
| **Windows Release 高吞吐灌包基准** | `cargo run --release -p mme-gtpu --example gtpu_bench` | CBR 1.0 Gbps：**1.000 Gbps（+0.00% 误差）**；单流 MaxRate：**5.642 Gbps**；4 隧道聚合：**8.854 Gbps**（100% 收包校验通过） |
| **M5 规模压测与零泄漏** | `cargo test -p mme-cli --test load_scale` | **32 eNB / 2,048 UE** 真实 Milenage+EEA2/EIA2 接入 **350 ms（5,849 CAPS）**、去附着 **198 ms（10,292 CAPS）**，结束后 **IP=0 / 隧道=0 零泄漏** |
| **6-Crate 模糊测试（`proptest`）** | `fuzz_{common,s1ap,nas,gtpu,sctp,pcap}` | **51 套测试**（压力跑 102,000 样本）**0 panic / 0 溢出 / 0 往返错误** |
| **跨语言实测 Phase 2 REST API** | Python `MmeClient` ↔ 运行态 `mme-sim.exe` | 专有承载 CRUD、ContextMod、ConfigUpdate、Overload、Disconnect/Abort、`PATCH traffic/flows` 实时调速 **全部 HTTP 200 OK** |

### 下一步唯一剩余阶段：步骤 4（真基站硬件联调）
待用户提供实验室真基站（4G eNB / 5G NSA MeNB+SgNB）组网信息后，以管理员权限在 Windows 上通过 `--sctp-backend npcap --npcap-iface <Killer 5GbE> --virtual-ip <MME虚拟IP>` 直连真基站执行 `autotest` 实网回归与 24 小时烤机。

---

### 分波完成记录（全部 DONE）

| Wave | 任务 ID | 文件所有权 | 交付目标 |
| :---: | :--- | :--- | :--- |
| A | **P2-S1AP** | `crates/mme-s1ap/**` | 补齐 E-RAB Setup/Modify/Release(+Indication)、S1 切换全套（HandoverRequired/Command/PreparationFailure/Request/RequestAck/Failure/Notify/Cancel/CancelAck、eNB/MME StatusTransfer）、UEContextModification、eNB/MME ConfigurationUpdate(+Ack/Failure)、NASNonDeliveryIndication、Overload Start/Stop、SecondaryRATDataUsageReport；全部经 `tshark 5.0.0` 验真 |
| A | **P2-WINNET** | `crates/mme-transport/**`（除 `tests/fuzz_*.rs`） | Windows Npcap L2 载体（动态加载 `wpcap.dll`、虚拟业务 IP + ARP 应答、IPv4/VLAN 封装）、Wintun 真实网卡（动态加载 `wintun.dll`）、Raw Socket 加固；真机测试环境变量门控 |
| A | **P2-PERF** | `crates/mme-gtpu/**`（除 `tests/fuzz_*.rs`） | Windows 高精度 Pacing（`timeBeginPeriod` + QPC 混合自旋）、多 Worker TX、零分配批量发送、`update_flow_rate` 运行时调速、release 模式吞吐基准 `examples/gtpu_bench.rs`（目标本机 ≥1 Gbps） |
| A | **P2-FUZZ** | `crates/*/tests/fuzz_*.rs` | `proptest` 覆盖 S1AP/NAS/GTP-U/SCTP/PCAPNG/common 全部解码入口：任意字节零 panic + 编解码往返性质；只报告缺陷不越界修复 |
| B | **P2-CORE** | `crates/mme-core/**`、`crates/mme-nas/**` | 专有承载全流程、S1 切换 MME 侧编排（NH/NCC、隧道切换、End Marker、释放源侧）、UEContextModification、ConfigUpdate、NAS Non-Delivery、Overload、SecondaryRAT 记录 |
| B | **P2-SIMENB** | `crates/mme-sim-enb/**`、`crates/mme-cli/tests/e2e_phase2.rs` | 虚拟基站支持上述全部新流程（含双 eNB S1 切换）+ 跨 Crate E2E |
| C | **P2-API-CLI** | `crates/mme-api/**`、`crates/mme-cli/src/**`、`web/**`、`autotest/**` | 补齐 bearers / disconnect / PATCH flows 路由、health `sctp_backend` 修正、`--sctp-backend npcap` 与 `--tun` 接线、`dump-tshark-matrix` 扩展新流程 |
| C | **P2-LOAD** | `crates/mme-cli/tests/load_scale.rs` | 32 eNB / 2000+ UE 并发接入/释放压测 + 内存/连接泄漏检查 |
| C | **P2-VERIFY** | 只读 | `tshark 5.0.0` 全量矩阵 + 全栈对抗验收 |

### 留待实网硬件联调阶段（Phase 2 / M5）跟进的非阻塞增强项
- `crates/mme-api/src/routes.rs` 按需补齐实验室可选路由：`PATCH /api/v1/traffic/flows/:flow_id`、`POST/DELETE /api/v1/ues/:imsi/bearers`、`POST /api/v1/enbs/:enb_id/disconnect`。
- `crates/mme-cli/src/main.rs` `--sctp-backend udp-encap` 同步更新 `GET /api/v1/health` 返回的 `sctp_backend` 字符串。
- 实网 Linux/Windows 物理机直连真实 4G/5G NSA 基站时，按需对接 `lksctp` cmsg 绑定（Linux）或 Npcap L2 虚拟业务 IP（Windows）与 1~5 Gbps 多核实测压测。

---

## 6. Web 网管控制台商业化重构与双通道容错（DONE — 2026-12-12）

- **设计规范**：[docs/requirements/09-webui-nms-redesign.md](../requirements/09-webui-nms-redesign.md)
- **编排与对抗台账**：[docs/orchestration/WEBUI_REFACTOR_STATE.md](./WEBUI_REFACTOR_STATE.md)
- **核心交付**：
  - 零外部依赖（4 静态文件单二进制内嵌）全面重构为**素雅、简洁、大气、专业商业风格**的电信核心网网管（左侧可折叠分组导航 + 52px 精简顶栏 + 全局 WS/HTTP 轮询/PCAPNG/Fault 状态胶囊 + 8 个职责单一视图 + 可左边缘拖拽调宽/持久化/双击还原的右侧滑出抽屉 + 商业确认弹窗 + SVG 拓扑 + HiDPI 吞吐图 + 三标签信令检视器 + 可视化 EEA/EIA 安全优先级排序）。
  - 全部右侧抽屉完成商业化页签规范重构：UE 抽屉（常驻摘要头 + 4 页签：`概览与上下文` / `承载管理 (ESM)` / `接入层 S1AP` / `非接入层 NAS EMM`）、eNB 抽屉（3 页签：`网元概览` / `挂接终端` / `S1AP 运维控制`）、统一故障规则双页签与 HSS 双分组吸底表单；主题/语言/侧栏/抽屉宽度支持多层容错持久化。
  - `mme-core`/`mme-api` 新增 512 条有界信令历史环形缓冲与 `GET /api/v1/events`，实现冷启动回填与 WS 受阻自动降级 HTTP 轮询；`mme-gtpu`/`mme-api` 为 `GET /api/v1/traffic/flows` 与 WS `traffic` 推送补充 12 项终端/基站/承载/4G·5G SgNB 路径与速率配置元信息，S1-U 页重构为 9 列零横滚流表与按承载灌包启动器。
- **对抗验收与回归**：经多轮独立代码对抗审计（清零 `AUD-01`..`AUD-15`、`W7-01`、`W8-01`..`W8-04`）+ 真实运行态浏览器 8 视图 × 明暗双主题 × 中英双语、HTTP-only 代理阻断 WS 降级与抽屉拖拽调宽/持久化/双击还原走查（清零 `BRW-01`..`BRW-06`、`LIVE-01`..`LIVE-03`，0 控制台报错）+ 全量端到端维护与回归（`web-check` **573** 对称键 PASS、`cargo test --workspace` **240/240 PASS**、`mme-api` clippy 0 warnings、真机 `system_test_webui_api.py` **24/24 PASS**）。
