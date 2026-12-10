# MME Simulator 多 Agent 编排状态看板（Orchestration State）

> 本文档由主 Agent（Orchestrator）持续维护，用于跨阶段、跨 Subagent 保持全局上下文、文件所有权边界、验收门禁与 Git 里程碑记录。

## 1. 环境探针记录

| 工具 | 状态 | 版本 / 路径 |
| :--- | :---: | :--- |
| `git` | OK | `2.54.0.windows.1` |
| `rustc` / `cargo` | OK | `1.95.0` |
| `python` / `pip` | OK | `3.13.5` |
| `node` / `npm` | OK | 已安装 |
| `tshark` | 缺失 | 不在本机 PATH（MCP 工具已实现优雅降级与自动探测，核心回归通过黄金向量 + Python/Rust 双向校验） |

---

## 2. 里程碑进度总览

| 里程碑 | 状态 | 目标概要 | Git Commit | 对抗验收结论 |
| :--- | :---: | :--- | :---: | :---: |
| **Design** | DONE | `docs/requirements/` 9 份设计文档 | `eb252d8` | PASS（0 断链，11 幅 Mermaid 校验通过） |
| **M0** | DONE | Git 仓库 + 12 Crate Workspace + `mme-common` + 本地 3GPP KB（441 文档 / 49 向量 / MCP） | M0 提交（当前） | **PASS**（首轮 FAIL 抓出 4 个 HIGH，定点修复后复检 PASS） |
| **M1** | IN_PROGRESS | Wave 1: `mme-crypto`（全套 Milenage/XOR/KDF/EEA0-3/EIA0-3）、`mme-transport`（纯 Rust 用户态 SCTP + HAL）、`mme-s1ap`（TS 36.413 APER + EN-DC IE）、`mme-gtpu`（GTP-U + 无锁隧道表 + 内置灌包）<br/>Wave 2: `mme-nas` + `mme-core` + `mme-sim-enb` + `mme-cli` 端到端闭环 | 待提交 | 待验收 |
| **M2** | PENDING | 完整 4G 信令扩展（TAU/Paging/HO/专有承载）+ 原生 PCAPNG 导出 (`mme-pcap`) | - | - |
| **M3** | PENDING | 5G NSA EN-DC Option 3x 端到端闭环 + 1~5 Gbps 性能压测 + TUN/Wintun 双模 | - | - |
| **M4** | PENDING | 四层故障注入引擎 (`mme-fault`) + REST/WS API + Web UI (`mme-api`) + Python `pytest` 自动化工程 (`autotest/`) | - | - |
| **M5** | PENDING | 高并发压测、Fuzz 加固与发布打包 | - | - |

---

## 3. 当前活动阶段：M1 Wave 1（4 路并行 Rust 核心模块）

### 并行工作流与严格文件所有权（Disjoint Ownership）

| 任务 ID | 负责 Subagent | 文件所有权范围 | 核心交付与验收目标 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **M1-CRYPTO** | `rust-builder` (3GPP Crypto Engineer) | `crates/mme-crypto/**` | 纯 Rust 实现 Milenage、XOR、TS 33.401 KDF、EEA0/1/2/3（Null/SNOW 3G/AES-CTR/ZUC-128）、EIA0/1/2/3（Null/SNOW 3G/AES-CMAC/ZUC-128），100% 通过 `kb/vectors/crypto/*.json` 全部向量 | IN_PROGRESS |
| **M1-TRANSPORT** | `rust-builder` (Cross-Platform SCTP Engineer) | `crates/mme-transport/**` | 纯 Rust RFC 4960 用户态 SCTP（CRC32c、4次握手、多流 PPID=18、分片重组、SACK/重传、Heartbeat、Shutdown/Abort）+ `IpPacketCarrier`（Memory / UDP-Encap / RawSocket / Npcap hook）+ Linux `lksctp` cfg 门控 + UDP HAL | IN_PROGRESS |
| **M1-S1AP** | `rust-builder` (S1AP APER Codec Engineer) | `crates/mme-s1ap/**` | 纯 Rust ITU-T X.691 APER 编解码引擎 + TS 36.413 核心 & EN-DC PDU/IE + `IeValue::Raw` 故障钩子容器，100% 逐字节通过 `kb/vectors/s1ap/s1ap_golden.json` 7 条黄金码流双向校验 | IN_PROGRESS |
| **M1-GTPU** | `rust-builder` (GTP-U DataPlane Engineer) | `crates/mme-gtpu/**` | 纯 Rust GTPv1-U 编解码 + `ArcSwap` 无锁 TEID 路由表 + EN-DC 隧道热切/End Marker + 内置灌包引擎（CBR/Burst/MaxRate、MMET 探针、吞吐/丢包/乱序/RTT），100% 通过 `kb/vectors/gtpu/gtpu_golden.json` 与本机 UDP 闭环测试 | IN_PROGRESS |

---

## 4. 对抗验收日志（Adversarial Review Log）

### M0-VERIFY（2026-12-11）
- **首轮结论**：`FAIL`（发现 4 个 HIGH + 4 个 MEDIUM/LOW）
  1. `[HIGH]` `kb/tools/kb_mcp_server.py` & `build_index.py` 未遍历 `*_vectors` 子数组键导致漏检 `aes_eea2_eia2` / `snow3g` / `zuc` 向量。
  2. `[HIGH]` `kb/dictionaries/s1ap_ie_ids.json` 与 `S1AP-Constants-Subset.asn` 缺失 `id-UEIdentityIndexValue (80)`。
  3. `[HIGH]` `kb/dictionaries/nas_emm_esm.json` 将 `DCNR` 误标为 octet 8（实为 TS 24.301 §9.9.3.34 octet 9 bit 5）。
  4. `[HIGH]` `mme-cli` `--allow-endc false` 因 Clap 默认 `SetTrue` 报错退出码 2。
- **修复与复检结论**：M0-A/B/C 全部定点修复并补齐单元测试后，复检 **`PASS`**（26 Rust tests + 0 clippy warnings + 14 Python tests + 441 FTS5 docs + 0 blocking issues）。
