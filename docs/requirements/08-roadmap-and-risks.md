# 08 分阶段开发路线图与关键技术风险评估

## 1. 分阶段里程碑路线图（M0 ~ M5）

本项目涉及传输层、3GPP 协议栈、密码学、高性能用户面、本地知识库与自动化测试，工作量庞大。为了尽早打通端到端闭环、快速验证高风险技术点（尤其是 Windows 原生 SCTP 与真实基站首呼），采用 **垂直切片、里程碑渐进交付** 策略：

```mermaid
flowchart LR
    M0["M0: 基建与本地 3GPP 知识库 (约 1~1.5 周)"] --> M1["M1: 跨平台 SCTP + 最小 4G 闭环 (约 3~4 周)"]
    M1 --> M2["M2: 完整安全/信令 + 真实 4G 基站首呼 (约 3~4 周)"]
    M2 --> M3["M3: 5G NSA EN-DC + 1~5Gbps 双模用户面 (约 3~4 周)"]
    M3 --> M4["M4: 故障注入 + API/Web UI + pytest 工程 (约 2~3 周)"]
    M4 --> M5["M5: 高并发烤机加固与正式发布 (约 1~2 周)"]
```

> [!NOTE]
> 以上工期按 **1~2 名熟悉通信协议与 Rust 的工程师 + 本地 3GPP 知识库 AI 辅助研发** 估算；若为纯手工编写无知识库辅助，S1AP/NAS 与测试向量工期通常会增加 1.5~2 倍。

### 里程碑详细交付物与验收标准（Definition of Done）

| 阶段 | 核心交付物 | 验收退出标准（Exit Criteria） |
| :--- | :--- | :--- |
| **M0：基建与本地知识库** | 1. Cargo Workspace 脚手架与 Windows/Linux GitHub/GitLab CI<br/>2. `kb/` 规范拉取/解析/ASN.1 抽取/字典脚本<br/>3. `kb_mcp_server.py` 本地 MCP 服务<br/>4. `kb/vectors/` 首批安全向量与核心 S1AP/NAS 黄金样本 | AI 编程助手可通过 MCP 准确检索 TS 36.413/24.301 条款与 ASN.1；`tshark` 交叉验证脚本在 Win/Linux 均可运行 |
| **M1：跨平台传输与最小 4G 闭环** | 1. `mme-transport`：纯 Rust 用户态 SCTP 核心状态机（In-Memory + Linux Raw/lksctp + Windows Npcap/Raw）<br/>2. `mme-s1ap` & `mme-nas` 核心子集（S1 Setup + Attach + Auth + SMC + ICS + Release）<br/>3. `mme-crypto`：Milenage + XOR + EEA0/2 + EIA0/2 + KDF<br/>4. `mme-gtpu` 基础收发 + ICMP/UDP 灌包雏形<br/>5. `mme-sim-enb` 虚拟基站/UE 闭环 | 在 Windows 和 Linux 上均可通过 `mme-sim-enb` 跑通完整 Attach + 鉴权 + 加密 + GTP-U 灌包闭环，且全部编码报文通过 `tshark` 零告警校验 |
| **M2：真实 4G 基站联调与完整安全** | 1. 补齐 `mme-crypto` 中的 **SNOW 3G (EEA1/EIA1)** 与 **ZUC-128 (EEA3/EIA3)** 并通过 3GPP 官方向量<br/>2. 补齐全部 4G 核心信令（Service Req、Paging、TAU、Dedicated Bearer、X2/S1 HO、Reset、SQN Resync、PCO/DNS）<br/>3. `mme-pcap` 原生 PCAPNG 导出（含明文 NAS 伴随帧）<br/>4. Linux Docker `srsRAN` 互操作 CI | **里程碑核心验收**：在 Windows 和 Linux 宿主上分别直连**真实 4G eNodeB + 真实商用手机**，成功完成入网、通话级 QCI 专有承载建立、释放寻呼及持续数传，导出 `.pcapng` 可用 Wireshark 完美分析 |
| **M3：5G NSA EN-DC 与高性能双模灌包** | 1. 完整支持 **EN-DC Option 3x**（`DCNR`、`UE-NR-SecurityCapabilities`、`Extended-UE-AMBR`、`E-RABModificationIndication/Confirm`、End Marker 热切）<br/>2. 内置灌包引擎 1~5 Gbps 跨平台调优（零拷贝 Slab、批收发、Windows 微秒级 Pacing）<br/>3. 跨平台虚拟网卡（Linux `TUN` + Windows `Wintun`）双模共存 | 真实 5G NSA 基站下成功触发 SgNB 添加与隧道热切；内置灌包在 Win/Linux 双平台达到 **1~5 Gbps** 目标且不阻塞信令；商用手机可通过虚拟网卡跑通 `iperf3` |
| **M4：故障注入、控制面板与自动化工程** | 1. `mme-fault` 四层拦截管道与 YAML/API 动态故障规则引擎<br/>2. `mme-api` 全套 REST + WebSocket 事件流 + Prometheus `/metrics`<br/>3. 嵌入式轻量 Web 控制台（单二进制内嵌）<br/>4. `autotest/` Python `pytest` 自动化测试框架（含 ADB/AT/Mock UE 驱动与失败自动归档 PCAPNG） | 通过 `pytest` 一键无人值守跑完真实基站 `smoke + signaling + endc + fault + throughput` 核心套件并产出带 PCAPNG 附件的 Allure 报告 |
| **M5：烤机加固与版本发布** | 1. 32 eNB / 2,000+ UE 并发压力测试与内存/连接泄漏排查<br/>2. `proptest` / `cargo-fuzz` 全面加固编解码防 panic<br/>3. 24 小时实网/仿真烤机验证与用户手册完善 | 连续 24 小时高负载零崩溃、零内存增长，发布 v1.0 跨平台二进制包（Windows `.exe` + Linux 静态/glibc 二进制） |

---

## 2. 关键技术风险登记册与缓解预案

| 编号 | 风险描述 | 影响等级 | 发生概率 | 架构与工程缓解预案 |
| :--- | :--- | :---: | :---: | :--- |
| **R-01** | **Windows 原生 SCTP 遭受系统干涉及网卡兼容性问题**：Windows 内核默认向未知协议号 132 回复 `ICMP Protocol Unreachable`，或企业防火墙拦截 Raw Socket SCTP | 极高 | 高 | 1. **主方案**：Npcap L2 载体 + 独立虚拟业务 IP（完全绕开 Windows TCP/IP 栈，彻底杜绝 OS 发 ICMP Unreachable，且支持 VLAN）<br/>2. **备选方案**：Raw Socket 模式提供一键 PowerShell 环境自检/防火墙配置脚本<br/>3. 早期 M1 阶段即用真实基站或 Linux `lksctp` 对端实测 Windows SCTP 建链与分片重传 |
| **R-02** | **TS 36.413 ASN.1 APER 开放类型复杂 & 厂商基站携带非标/高版本私有 IE** | 高 | 高 | 1. 以 `kb/asn1/` 官方规范为真源生成编解码，全量经 `tshark` 与 `pycrate` 双工具交叉校验<br/>2. 解码器严格实现 3GPP `Criticality` 容错机制，对未知 `ignore` IE 安全跳过并保留原始字节，绝不触发解码失败 |
| **R-03** | **SNOW 3G / ZUC-128 / Milenage 位序或大小端实现错误导致商用手机无法解密** | 高 | 中 | 1. M0 阶段即导入 3GPP 官方测试向量（TS 35.207/35.215/35.221/33.401），每个算法逐比特 100% 过官方向量后才集成至 NAS<br/>2. 通过 API 支持动态切换优先算法，在实网上逐个验证 EEA0/1/2/3 × EIA0/1/2/3 |
| **R-04** | **Windows 下 1~5 Gbps UDP 灌包出现 15.6ms 突刺丢包或 CPU 吃满** | 高 | 中 | 1. 控制面与数据面独立 OS 线程隔离，确保信令不受影响<br/>2. 发包线程启用 `timeBeginPeriod(1)` + `QueryPerformanceCounter` 混合自旋微秒级 Pacing<br/>3. 零分配 Slab + 增量校验和 + 多 Worker Socket 分片；保留 Linux `sendmmsg`/`SO_REUSEPORT` 与 Windows RIO 升级路径 |
| **R-05** | **商用手机对非核心字段敏感（如缺 PCO DNS/MTU、缺 TAI List、SQN 不同步）导致入网被手机拒接** | 中 | 高 | 1. 在 M2 联调前提前完善 `ESM Information`、PCO/ePCO（下发 DNS 与 1400B MTU）、`AUTS` SQN 重同步与标准 `GUTI` 分配<br/>2. 利用原生 PCAPNG 的明文 NAS 伴随帧，第一时间用 Wireshark 对比定位终端拒接原因 |
| **R-06** | **纯 Rust 用户态 SCTP 边缘 RFC 场景（如多宿切换、极端拥塞控制）开发超支** | 中 | 中 | 1. 明确用户态 SCTP 聚焦 S1-MME 核心 RFC 4960/9260 子集（四次握手、CRC32c、多流、分片重组、SACK/快速重传、Heartbeat、Shutdown/Abort），不做复杂多路径 CMT<br/>2. Linux 端保留原生内核 `lksctp` 后端作为生产/参照基线，并可互测校验用户态 SCTP 行为 |
| **R-07** | **缺乏真实基站硬件时研发与 CI 推进受阻** | 中 | 中 | 在 M1 同步交付 `mme-sim-enb`（虚拟 eNB/SgNB + 虚拟 UE）并在 M2 引入 `srsRAN` Docker 互操作，使 90% 的协议、故障注入与灌包回归均可在开发机纯软件秒级完成 |

---

## 3. 建议的下一步启动动作（进入 M0 阶段）

当本套设计文档评审通过后，建议按以下顺序立即启动 M0 阶段：
1. 初始化 Rust Cargo Workspace（创建 12 个占位 Crate 及共享依赖配置）与跨平台 CI 配置（Windows + Linux）。
2. 在 `kb/` 下落地 `manifest.yaml`（锁定 3GPP R15/R16 具体版本号）、规范解析/ASN.1 抽取脚本及首批 3GPP 安全算法测试向量与 S1AP/NAS 黄金样本。
3. 搭建并验证本地 `kb_mcp_server.py` 与 `tshark` 交叉解码命令，随后无缝切入 M1 阶段编码。
