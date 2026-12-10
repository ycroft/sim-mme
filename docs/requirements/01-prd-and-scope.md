# 01 产品需求规格说明书（PRD）与范围边界

## 1. 背景与建设目标

在真实 4G LTE 基站与 5G NSA（EN-DC Option 3x）基站的研发联调、功能验证、异常健壮性测试与峰值吞吐数传压测中，传统商用核心网或开源全套 EPC（如 Open5GS / NextEPC）存在以下显著痛点：

1. **部署复杂与平台受限**：依赖 Linux 内核 SCTP、MongoDB、多网元进程（MME/SGW-C/SGW-U/PGW-C/PGW-U/HSS）及复杂路由配置，难以在研发/测试工程师常用的 Windows 笔记本与 Linux 服务器间无缝迁移。
2. **协议黑盒与异常用例难构造**：标准核心网旨在"正常运行"，无法按测试需求精准篡改 S1AP/NAS 指定 IE、构造特定 Cause、延迟/丢弃某一条信令或触发特定竞态条件，导致基站异常处理逻辑极难自动化覆盖。
3. **数传灌包链路长且难精确统计**：依赖外接 iperf3 服务器与操作系统网络栈转发，调测 5G NSA 1~5 Gbps 峰值吞吐时容易受制于路由/NAT/网卡配置，且难以按 UE/E-RAB/QCI 维度实时统计空口下发前后的数据面丢包、乱序与切换中断时延。
4. **研发与测试割裂**：3GPP 协议细节分散在数百页官方 Word 文档中，开发与测试人员（以及 AI 辅助编程工具）极易在位域、IE Tag、APER 编码规则上出错。

因此，本项目目标是使用 **Rust** 从零构建一个**单进程可运行、严格跨平台（Windows/Linux）、协议精准可控、自带高性能灌包与可编程故障注入**的一体化模拟 MME 系统，并同步建设**本地 3GPP 协议知识库**与**两层自动化测试工程**。

---

## 2. 网元边界与系统定位

本项目定位为 **一体化轻量级模拟 EPC（All-in-One Simulated MME/EPC）**，对外呈现标准 3GPP `S1-MME` 与 `S1-U` 接口，内部逻辑整合三大核心网元能力：

| 内部逻辑网元 | 职责边界 |
| :--- | :--- |
| **模拟 MME（核心）** | 终结 `S1-MME`（SCTP:36412），实现完整 S1AP 与 NAS EMM/ESM 协议栈、UE/eNB 状态机、安全鉴权、EN-DC Option 3x 流程及故障注入拦截 |
| **内置 SGW / PGW-U（用户面）** | 终结 `S1-U`（UDP/GTP-U:2152），管理 UE IP 地址池与 E-RAB TEID 隧道表，提供**内置高性能灌包引擎**与**可选虚拟网卡（TUN/Wintun）**双模数据面 |
| **本地 HSS（用户鉴权库）** | 内置本地 USIM 签约数据库（支持静态文件批量导入与 API 动态增删），存储 `IMSI`、`K`、`OP/OPc`、`SQN`、签约 `APN`、默认 `QCI`、签约 `UE-AMBR`（含 EN-DC 扩展速率）与 `DCNR` 开关 |

> [!NOTE]
> 对被测真实基站而言，本系统表现为一个完全合规的 3GPP EPC 核心网（MME + SGW）；无需部署外部 SGW、PGW、HSS 或数据库即可完成"基站建链 → 商用手机入网 → EN-DC 辅站添加 → 峰值灌包数传 → 异常信令注入 → PCAP 自动落盘"的全闭环。

---

## 3. 目标用户与典型应用场景

| 用户角色 | 典型使用场景 | 核心诉求 |
| :--- | :--- | :--- |
| **基站协议研发工程师** | 在个人 Windows/Linux 工位上直连实验室微站/BBU，单步调试 Attach、切换、EN-DC 承载变更等信令 | 启动快、免配置复杂环境、实时查看解码信令、一键导出 Wireshark 可打开的 PCAPNG |
| **基站性能/数传工程师** | 测试 LTE 多载波或 5G NSA Option 3x 下行/上行峰值吞吐、多 QCI 调度、切换时延 | 内置灌包无需配路由即可打满 1~5 Gbps，实时看每条 E-RAB 的 bps/pps/丢包/乱序；也可用虚拟网卡跑 `iperf3` 或真实业务 |
| **基站系统测试（ST）与自动化工程师** | 编写夜间回归套件，验证基站在收到核心网异常 Cause、畸形 IE、响应超时、SCTP 断链、并发接入冲击下的稳定性 | 完备的 REST/WebSocket 控制接口、可编程故障注入规则、Python `pytest` 自动化测试框架与自动现场归档 |
| **协议工具维护者 / AI 研发** | 持续扩展 3GPP IE、排查实网厂商基站互操作问题 | 权威的本地 3GPP 知识库与黄金码流回归库，保证协议修改零回归、AI 辅助编码零幻觉 |

---

## 4. 功能需求矩阵（含优先级）

优先级定义：**P0** = 最小实网可用基线（4G 真实基站接入+灌包）；**P1** = 完整 4G + 5G NSA + 故障注入 + 自动化闭环；**P2** = 高级特性与增强体验。

### 4.1 传输与跨平台连接

| 编号 | 需求项 | 详细描述 | 优先级 |
| :--- | :--- | :--- | :---: |
| FR-TR-01 | 跨平台 S1-MME SCTP 服务端 | 支持在 Windows 和 Linux 上原生监听标准 SCTP（默认 36412），支持多 eNodeB 并发接入、多流（Multi-streaming）、PPID=18 校验与 Heartbeat 保活 | P0 |
| FR-TR-02 | 双后端传输适配 | Linux 支持用户态 SCTP 与原生内核 `lksctp` 切换；Windows 支持用户态 SCTP（Raw Socket / Npcap 后端），对外协议行为一致 | P0 |
| FR-TR-03 | 多 IP / VLAN 适配 | 支持配置绑定指定网卡、IPv4/IPv6（优先 IPv4，预留 IPv6）地址，满足实验室管理网与 S1 业务网隔离需求 | P1 |

### 4.2 3GPP 控制面信令（S1AP + NAS + EN-DC）

| 编号 | 需求项 | 详细描述 | 优先级 |
| :--- | :--- | :--- | :---: |
| FR-CP-01 | S1 接口管理流程 | `S1 Setup`、`eNB/MME Configuration Update`、`Reset`（全站/按 UE 复位）、`Error Indication`、`Overload Start/Stop` | P0 |
| FR-CP-02 | 初始入网与去附着 | `Initial UE Message` + `Attach Request/Accept/Complete/Reject`、`Identity Request/Response`、`Detach`（UE 发起与网络发起） | P0 |
| FR-CP-03 | 真实测试卡鉴权与安全 | 完整 EPS AKA（Milenage + XOR）、SQN 重同步（`Authentication Failure` with `AUTS`）、`Security Mode Command/Complete` | P0 |
| FR-CP-04 | 全套 NAS 加解密与完保 | 支持 `EEA0/1/2/3`（Null/SNOW 3G/AES-128/ZUC-128）与 `EIA0/1/2/3`，正确推导 $K_{ASME}$、$K_{NASenc}$、$K_{NASint}$、$K_{eNB}$ | P0（EEA0/2）<br>P1（SNOW3G/ZUC） |
| FR-CP-05 | 连接管理与寻呼 | `UE Context Release Request/Command/Complete`、`Service Request` / `Extended Service Request`、`Paging`（支持按 S-TMSI / IMSI / TAI List 寻呼） | P0 |
| FR-CP-06 | 移动性管理（TAU 与切换） | `Tracking Area Update (TAU)`、`X2 Handover (Path Switch Request/Ack)`、`S1 Handover (Required/Request/Command/Notify)`（含 NH/NCC 密钥更新） | P1 |
| FR-CP-07 | 承载管理（QoS / 专有承载） | 默认承载建立、`E-RAB Setup`（专有承载，支持 QCI 1/5/6/7/8/9、ARP、GBR/MBR）、`E-RAB Modify`、`E-RAB Release` | P1 |
| FR-CP-08 | **5G NSA EN-DC Option 3x** | 解析与下发 `DCNR`、`UE-NR-SecurityCapabilities`、`Extended-UE-AMBR`、`HandoverRestrictionList`；处理 `E-RAB Modification Indication/Confirm` 完成 MeNB↔SgNB 用户面隧道无缝切换；支持 `Secondary RAT Data Usage Report` 接收记录 | P1 |
| FR-CP-09 | 多 PLMN / 运营商配置 | 支持自定义 `MCC/MNC`、`MMEGI`、`MMEC`、`TAC`、`APN`、DNS 地址与 UE IP 池 | P0 |

### 4.3 可编程故障与异常注入引擎

| 编号 | 需求项 | 详细描述 | 优先级 |
| :--- | :--- | :--- | :---: |
| FR-FI-01 | 多维匹配规则 | 支持按 `eNB ID`、`IMSI`、`S1AP Procedure Code`、`NAS Msg Type`、消息方向（UL/DL）、命中次数/范围（如第 2 次触发）匹配 | P1 |
| FR-FI-02 | 时序与传输层异常 | 支持延迟响应（固定/随机抖动 ms）、静默丢弃（制造基站超时重传）、乱序发送、主动触发 SCTP ABORT/SHUTDOWN | P1 |
| FR-FI-03 | 协议内容篡改与畸形构造 | 支持动态覆盖指定 IE（如修改 Cause、篡改 TEID/QCI/AMBR、删除必填 IE、注入未知 Criticality IE、替换原始 APER/NAS 字节） | P1 |
| FR-FI-04 | 动态热更新 | 通过 REST API 运行时即时生效、禁用、查询命中计数与清空规则，无需重启 MME | P1 |

### 4.4 S1-U 用户面与双模数传灌包

| 编号 | 需求项 | 详细描述 | 优先级 |
| :--- | :--- | :--- | :---: |
| FR-UP-01 | 标准 GTPv1-U 协议栈 | 支持 GTP-U 收发、`Echo Request/Response`、`End Marker`（切换与 EN-DC 变更触发）、`Error Indication` 处理 | P0 |
| FR-UP-02 | 模式 A：内置高性能灌包引擎 | 按 UE / E-RAB / TEID 发起下行灌包（UDP / ICMP / 定制序列号负载），支持恒定码率（CBR）、突发（Burst）、阶梯爬坡（Ramp）、满速模式；支持上行回环（Echo）与吞吐/丢包/乱序/RTT 实时统计 | P0（基础）<br>P1（1~5 Gbps 调优） |
| FR-UP-03 | 模式 B：跨平台虚拟网卡 | 通过 Linux `TUN` / Windows `Wintun` 暴露虚拟网卡与 UE IP 路由，支持外部 `iperf3`、`ping`、HTTP/RTP 等真实业务穿通 | P1 |
| FR-UP-04 | EN-DC 隧道热切换 | 响应 `E-RAB Modification Indication` 毫秒级原子切换下行目的 IP（MeNB→SgNB）与 TEID，不中断正在运行的灌包流并统计切换丢包与中断时长 | P1 |

### 4.5 控制接口、可观测性与工具生态

| 编号 | 需求项 | 详细描述 | 优先级 |
| :--- | :--- | :--- | :---: |
| FR-OB-01 | 控制面 API | 提供标准 HTTP REST API 与 WebSocket 实时事件推送（信令摘要、状态变更、灌包秒级遥测） | P1 |
| FR-OB-02 | 免抓包原生 PCAPNG 导出 | 内置将 S1AP/NAS/GTP-U 报文按标准协议栈封装落盘为 `.pcapng`，Wireshark 开箱直接解析；支持按测试用例切分启停 | P0 |
| FR-OB-03 | 指标与结构化日志 | 暴露 Prometheus `/metrics` 端点；全链路结构化日志（按 `enb_id`/`imsi`/`ue_id` 关联检索） | P1 |
| FR-OB-04 | CLI 与嵌入式轻量 Web 控制台 | 单二进制自带 CLI 子命令及可选嵌入式 Web 页面（展示在线 eNB/UE、信令流、灌包启停、故障规则开关） | P2 |
| FR-KB-01 | 本地 3GPP 知识库 | 建立 `kb/` 结构化规范库、ASN.1 源码库、IE 字典、黄金码流库与本地检索/MCP 服务 | P0 |
| FR-AT-01 | 两层自动化测试工程 | Layer 1（Rust CI + `tshark` 回归 + 内置虚拟 eNB/UE + `srsRAN`）+ Layer 2（面向真实基站的 Python `pytest` 自动化测试框架） | P0（Layer 1）<br>P1（Layer 2） |

---

## 5. 非功能需求指标（NFR）

| 类别 | 指标项 | 目标要求 |
| :--- | :--- | :--- |
| **跨平台兼容性** | 目标操作系统 | **Windows 10/11 / Server 2019+**（x86_64）与 **Linux**（Ubuntu 22.04+/CentOS/Debian，x86_64 & ARM64）双平台原生运行，核心业务代码零平台分叉 |
| **用户面吞吐** | S1-U 灌包性能 | 单机内置灌包引擎稳定达到 **1~5 Gbps**（以 1400B MTU UDP 包计约 90k~450k pps），控制面信令不因用户面满载出现超时 |
| **并发与容量** | eNodeB / UE 规模 | 支持至少 **32 个并发 eNodeB/gNodeB 连接**、**2,000+ 在线 UE 上下文**、**4,000+ 活跃 E-RAB 隧道** |
| **信令处理时延** | 控制面响应 | 单条 S1AP/NAS 正常信令处理内部耗时 P99 **< 5 ms**（不含人为故障延迟） |
| **协议一致性** | 编解码准确性 | 核心 S1AP/NAS/GTP-U 报文 **100%** 通过 Wireshark (`tshark`) 最新版解码校验且无 `Malformed Packet` 告警；安全算法 **100%** 通过 3GPP 官方标准测试向量 |
| **健壮性** | 畸形输入容错 | 任何外部非法/截断/越界 SCTP、S1AP、NAS、GTP-U 报文均不得导致进程 panic 或内存泄漏，必须经由 `proptest`/Fuzz 测试验证 |
| **可部署性** | 运行依赖 | 核心模拟器为单可执行文件部署（Windows 下若启用 Npcap/Wintun 仅需标准驱动 DLL），无外部数据库强依赖 |

---

## 6. 范围之外（Out of Scope）

为防止范围蔓延、保证核心能力高质量落地，以下内容明确不纳入当前设计范围（但架构上预留接口）：

1. **完整 5G SA 核心网（AMF/SMF/UPF/NGAP/5G-NAS）**：当前聚焦 4G LTE 与 5G NSA（EN-DC Option 3x），不实现 N2/N3 接口。
2. **IMS / VoLTE 业务网元（P-CSCF/SIP/RTP 媒体服务器）**：支持为 VoLTE 建立 QCI 5 / QCI 1 专有承载并转发数据，但不内置 SIP 协议栈。
3. **NB-IoT / eMTC 专有特性（CP-CIoT、PSM、eDRX）**：暂不作为首期必选范围，后续可通过扩展 NAS/S1AP IE 平滑支持。
4. **电信级双机热备 / 跨地域集群容灾**：定位为测试与仿真工具，追求单节点极简高可控，不做分布式共识集群。
5. **计费（Gx/Gy/Diameter）与合法监听（LI）接口**：不做外部 Diameter/Radius 网元对接，HSS 保持轻量本地化。
