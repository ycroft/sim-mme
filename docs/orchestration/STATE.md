# MME Simulator 多 Agent 编排状态看板（Orchestration State）

> 本文档由主 Agent（Orchestrator）持续维护，用于跨阶段、跨 Subagent 保持全局上下文、文件所有权边界、验收门禁与 Git 里程碑记录。

## 1. 环境探针记录

| 工具 | 状态 | 版本 / 路径 |
| :--- | :---: | :--- |
| `git` | OK | `2.54.0.windows.1` |
| `rustc` / `cargo` | OK | `1.95.0` |
| `python` / `pip` | OK | `3.13.5` |
| `node` / `npm` | OK | 已安装 |
| `tshark` | 待用户手动安装 | 当前断点暂停供用户安装 Wireshark/`tshark`，恢复后将在 CI 与 MCP 中启用真 `tshark` 交叉解码验证 |

---

## 2. 里程碑进度总览

| 里程碑 | 状态 | 目标概要 | Git Commit | 对抗验收结论 |
| :--- | :---: | :--- | :---: | :---: |
| **Design** | DONE | `docs/requirements/` 9 份设计文档 | `eb252d8` | PASS（0 断链，11 幅 Mermaid 校验通过） |
| **M0** | DONE | Git 仓库 + 12 Crate Workspace + `mme-common` + 本地 3GPP KB（441 文档 / 49 向量 / MCP） | `30a41de` | **PASS**（首轮 FAIL 抓出 4 个 HIGH，定点修复后复检 PASS） |
| **M1 + M2 Core** | DONE | `mme-crypto`（全套 Milenage/XOR/KDF/EEA0-3/EIA0-3 含 SNOW 3G & ZUC）、`mme-transport`（纯 Rust 用户态 SCTP + HAL）、`mme-s1ap`（APER + 21 流程 + EN-DC + Raw IE 钩子）、`mme-nas`（EMM/ESM + 16 组合安全信封）、`mme-gtpu`（GTP-U + 无锁隧道表 + EN-DC 热切/End Marker + 内置灌包）、`mme-pcap`（原生 PCAPNG）、`mme-fault`（四层故障注入）、`mme-core`（全栈 FSM/HSS/IP池）、`mme-sim-enb`（虚拟 MeNB/SgNB/UE）及跨 Crate `e2e_loopback` 真实联调 | M1/M2 提交（当前） | **PASS**（123 项测试全绿、`clippy` 零告警、零生产 panic、零阻塞问题） |
| **M3 + M4** | NEXT（暂停等待用户确认） | `mme-api`（REST + WebSocket + Prometheus `/metrics` + 嵌入式轻量 Web UI）、`mme-cli`（完整 `run`/`sim-enb`/`codec` 接线）、`mme-gtpu` PCAP 镜像与跨平台 TUN/Wintun 抽象、Python `pytest` 自动化测试工程（`autotest/`）及 `tshark` 真解码交叉回归 | 待执行 | - |
| **M5** | PENDING | 高并发压测、`proptest` Fuzz 加固、文档与发布打包 | - | - |

---

## 3. 已完成的核心 Crate 与测试覆盖统计（123 Passed / 0 Failed）

| Crate | 测试数 | 核心能力摘要 |
| :--- | :---: | :--- |
| `mme-common` | 14 | 3GPP TBCD PLMN（2/3 位 MNC）、IMSI BCD、TAI/ECGI/GUTI/S-TMSI、强类型 ID、TOML 配置校验、CSV 用户库 |
| `mme-crypto` | 13 | Milenage（TS 35.207 全部 4 组）、XOR、TS 33.401 KDF（10 组）、AES-128 EEA2/EIA2、纯 Rust SNOW 3G EEA1/EIA1、纯 Rust ZUC-128 EEA3/EIA3 |
| `mme-transport` | 21 | 纯 Rust RFC 4960/9260 用户态 SCTP（CRC32c、四次握手、HMAC Cookie、多流 PPID=18、分片重组、Gap SACK/T3-rtx 重传、Heartbeat、Shutdown/Abort）+ Memory/UDP-Encap/RawSocket/Npcap 载体 + Linux `lksctp` cfg 门控 |
| `mme-s1ap` | 12 | 纯 Rust ITU-T X.691 APER 编解码 + 21 项 S1AP 流程（含 EN-DC Option 3x `E-RABModificationIndication/Confirm`、`Extended-UE-AMBR`、`NRUESecurityCapabilities`、`HandoverRestrictionList`）+ `IeValue::Raw` 故障钩子 + 全部 7 条黄金向量逐比特通过 |
| `mme-nas` | 8 | TS 24.301/24.008 EMM & ESM 编解码 + Encrypt-then-MAC（全部 16 种 EEA0~3×EIA0~3）+ Short MAC + SN 回绕 + 全部 6 条黄金向量逐比特通过 |
| `mme-gtpu` | 11 | TS 29.281 GTPv1-U + `ArcSwap` 无锁 TEID 路由表 + EN-DC 热切与 `EndMarker` + 内置 CBR/Burst/MaxRate `"MMET"` 灌包与丢包/乱序/RTT 统计 + 全部 5 条黄金向量逐比特通过 |
| `mme-pcap` | 10 | 零依赖 PCAPNG v1.0 实时合成（IF 0 `s1-mme` Eth+IPv4+SCTP+S1AP、IF 1 `nas-plain` 明文伴随帧、IF 2 `s1-u` Eth+IPv4+UDP+GTP-U）+ 有界背压 + 命名会话管理 |
| `mme-fault` | 10 | 四层可编程故障注入（Drop/Delay/Cause 替换/IE 篡改与注入/字节损坏与截断/SCTP ABORT/AuthBadMac/NasBadMac）+ 空规则零锁快路径 + `nth_hit` 自动恢复 |
| `mme-core` | 8 | 完整 MME 控制面引擎（S1 Setup、Attach+AKA+AUTS 重同步+全算法安全、EN-DC Option 3x 隧道热切、Idle/Paging/Service Req、TAU、X2 HO、Detach、Reset、本地 HSS、IP 池、事件广播、故障注入与 PCAP 录制） |
| `mme-sim-enb` | 9 | 协议级虚拟 MeNB/SgNB + 虚拟 USIM UE 仿真器（走真实 SCTP/S1AP/NAS/UDP GTP-U，支持 `"MMET"`/ICMP 回环与 End Marker 计数） |
| `mme-cli` | 6 | CLI 单测（2）+ 跨 Crate 真实联调 `e2e_loopback`（4：Attach+AUTS+EN-DC 实时灌包热切+PCAPNG、SNOW 3G/ZUC/XOR 矩阵、故障注入、RestrictDCNR+Switch-Off Detach） |
| `mme-api` | 1 | 脚手架就绪，下一波（M3/M4）重点实现 |

---

## 4. 下一波（M3 + M4）待跟进清单与审计记录的改进项

在用户安装完 `tshark` 并确认继续后，将并行推进以下工作流：
1. **真 `tshark` 交叉验证回归**：使用本机新装 `tshark` 对 `kb/vectors/{s1ap,nas,gtpu}/*.json` 以及 `e2e_loopback` 导出的 `.pcapng` 文件执行真 Wireshark 解码校验（零 `Malformed Packet`），并验证 `kb_mcp_server.py` 的 `decode_hex_with_tshark` 工具 `tshark_available=True`。
2. **`mme-api` + 嵌入式轻量 Web UI + `mme-cli` 全量接线**：实现 `05-control-api-and-observability.md` 中的全部 `/api/v1` REST 路由、WebSocket 事件流、Prometheus `/metrics`、单二进制内嵌 Web 控制台，以及 `mme-sim run` / `mme-sim sim-enb` / `mme-sim codec decode` 完整命令。
3. **跨平台 TUN/Wintun 双模 + S1-U PCAP 镜像（审计改进项 #2）**：在 `mme-gtpu` 中接入 `PcapSessionManager::record_gtpu`（录制 Echo/EndMarker/采样 G-PDU），落地跨平台 `TunDevice` HAL（Linux TUN / Windows Wintun），并处理混合规则（加密+信令动作同规则）计数去重（审计改进项 #1）。
4. **Python `pytest` 自动化测试工程（`autotest/`）**：构建 `MMEClient`、`UEController`（ADB/AT/Mock 驱动）、`TrafficValidator`、`ArtifactCollector` 与分级测试用例套件，针对运行中的 `mme-sim` 完成全自动化端到端验证。

---

## 5. 对抗验收日志（Adversarial Review Log）

### M0-VERIFY（2026-12-11）
- 首轮 `FAIL`（4 HIGH）→ 修复后复检 **`PASS`**（Commit `30a41de`）。

### M1-M2-VERIFY（2026-12-11）
- **结论**：**`PASS`**（0 CRITICAL、0 HIGH；123/123 tests passed、`clippy -D warnings` 0 warnings、`e2e_loopback` 连续 2 次零抖动、Windows 下 `--features lksctp` 编译通过、0 生产 `.unwrap()`/`panic!`）。
- **记录的非阻塞优化项（留待 M3/M4 跟进）**：
  1. `[MEDIUM]` `mme-fault`：纯加密规则双计数已修复并收紧 `e2e_loopback` 断言 `applied_hits == 1`；若单条规则同时混合 `AuthBadMac` 与 `DelayMs`，下一波需避免在两个入口重复计数。
  2. `[MEDIUM]` `mme-gtpu` / `mme-core`：补齐 S1-U GTP-U 报文向 PCAPNG IF 2 (`record_gtpu`) 的实时镜像回调。
  3. `[LOW]` `mme-transport/src/sctp/lksctp.rs`：Linux 原生 `lksctp` 当前为清晰编译占位，后续在 Linux 实测环境补齐 cmsg 绑定。
  4. `[LOW]` `mme-core/src/engine.rs`：`build_ue_ambr` 对超过 4 Tbps 速率做静默钳位。
