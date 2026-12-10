# 模拟 MME（Rust + 3GPP）需求与架构设计文档集

> **项目定位**：面向真实 4G LTE eNodeB 与 5G NSA（EN-DC Option 3x）基站的高可控、严格跨平台（Windows / Linux）、一体化轻量 EPC 模拟核心网，集成了 3GPP 全量核心信令、可编程故障注入、1~5 Gbps 双模 S1-U 数传灌包、本地 3GPP 协议知识库与两层自动化测试工程。

---

## 1. 文档导航与阅读指引

本目录（`docs/requirements/`）构成项目的顶层设计基线（Design Baseline），采用模块化拆分，既方便研发与测试人员按需查阅，也便于 AI 编程助手按需加载精准上下文。

| 序号 | 文档 | 核心内容 | 建议读者 |
| :---: | :--- | :--- | :--- |
| 00 | [README.md](./README.md) | 文档地图、统一术语表、3GPP 参考规范清单与 Monorepo 总体结构 | 全员 |
| 01 | [01-prd-and-scope.md](./01-prd-and-scope.md) | 产品需求规格（PRD）、网元边界、功能优先级矩阵（P0~P2）、性能与跨平台非功能指标 | 产品、架构、测试 |
| 02 | [02-system-architecture.md](./02-system-architecture.md) | 系统总体架构、Cargo Workspace 模块划分、严格跨平台（Windows/Linux）传输层（用户态 SCTP / lksctp / Npcap / TUN）、并发与本地 HSS 模型 | 核心网研发、架构师 |
| 03 | [03-3gpp-protocol-and-fsm.md](./03-3gpp-protocol-and-fsm.md) | S1AP（ASN.1 APER）与 NAS（TS 24.301）纯 Rust 编解码设计、EN-DC Option 3x、3GPP 安全与加解密（Milenage/EEA0-3/EIA0-3/KeNB）、三层 FSM 及可编程故障注入引擎 | 协议栈研发 |
| 04 | [04-data-plane-and-traffic-engine.md](./04-data-plane-and-traffic-engine.md) | S1-U / GTP-U 双模用户面（内置 1~5 Gbps 灌包引擎 + Linux TUN / Windows Wintun）、EN-DC 隧道切换、QoS 调度与跨平台高性能调优 | 用户面研发、性能测试 |
| 05 | [05-control-api-and-observability.md](./05-control-api-and-observability.md) | HTTP REST & WebSocket 控制面 API、故障规则 DSL、免抓包原生 PCAPNG 导出、Prometheus 指标、结构化日志与嵌入式 Web/CLI 控制台 | 研发、测试、自动化工程师 |
| 06 | [06-local-3gpp-knowledge-base.md](./06-local-3gpp-knowledge-base.md) | 本地 3GPP 协议知识库构建方案（规范采集、Markdown/ASN.1 抽取、IE 字典、黄金码流向量、本地检索与 MCP 服务防 AI 幻觉工作流） | 研发、AI 工程 |
| 07 | [07-automated-testing-engineering.md](./07-automated-testing-engineering.md) | 两层自动化测试工程（Layer 1：MME 自身 CI + `tshark` 回归 + 内置虚拟 eNB/UE + `srsRAN`；Layer 2：面向真实基站的 Python `pytest` 自动化测试框架） | 测试开发、QA、CI |
| 08 | [08-roadmap-and-risks.md](./08-roadmap-and-risks.md) | 分阶段里程碑路线图（M0~M5）、工作量评估、关键技术风险分析与缓解预案 | 项目负责人、全员 |

### 文档依赖关系

```mermaid
flowchart LR
    PRD["01 PRD 与范围边界"] --> ARCH["02 系统架构与跨平台传输"]
    ARCH --> PROTO["03 3GPP 协议栈、状态机与故障注入"]
    ARCH --> DATA["04 S1-U 用户面与灌包引擎"]
    PROTO --> API["05 控制 API、PCAPNG 与可观测性"]
    DATA --> API
    PROTO --> KB["06 本地 3GPP 知识库"]
    KB -.->|"规范真源与黄金向量"| PROTO
    API --> TEST["07 两层自动化测试工程"]
    KB --> TEST
    TEST --> ROAD["08 开发路线图与风险评估"]
    ARCH --> ROAD
```

---

## 2. 规划中的 Monorepo 目录总览

项目采用统一 Monorepo 组织，涵盖 **Rust 核心工程**、**本地 3GPP 知识库**、**Python 自动化测试工程**与**设计文档**：

```text
mme-simulator/
├── Cargo.toml                         # Rust Workspace 根配置
├── Cargo.lock
├── config/                            # 默认配置与示例（mme.toml、subscribers.csv、fault_rules.yaml）
├── docs/
│   └── requirements/                  # 本目录：需求与架构设计文档集
├── crates/                            # Rust 核心模块（详见 02-system-architecture.md）
│   ├── mme-common/                    # 公共类型、PLMN/IMSI/GUTI/TEID、错误码、配置结构
│   ├── mme-transport/                 # 严格跨平台传输 HAL（用户态 SCTP、Linux lksctp、Raw/Npcap、UDP、TUN/Wintun）
│   ├── mme-crypto/                    # 3GPP 安全算法（Milenage/XOR、EEA0-3、EIA0-3、KDF/KeNB/NH）
│   ├── mme-s1ap/                      # TS 36.413 ASN.1 APER 编解码与 IE 钩子容器
│   ├── mme-nas/                       # TS 24.301 / 24.008 EMM & ESM 位级编解码
│   ├── mme-gtpu/                      # TS 29.281 GTPv1-U 编解码、无锁路由表与双模灌包引擎
│   ├── mme-fault/                     # 规则匹配与可编程故障/异常注入引擎
│   ├── mme-core/                      # eNB/UE/E-RAB 状态机、EN-DC Option 3x 流程与本地 HSS
│   ├── mme-pcap/                      # 原生 PCAPNG 实时合成与导出器（S1AP/NAS/GTP-U）
│   ├── mme-api/                       # HTTP REST + WebSocket 控制接口、Prometheus 指标与嵌入式 Web UI
│   ├── mme-sim-enb/                   # 内置轻量虚拟 eNB/UE 仿真器（用于自测与压测闭环）
│   └── mme-cli/                       # 主程序入口、CLI 子命令与服务编排
├── web/                               # 嵌入式轻量 Web 控制台源码（编译后内嵌至 mme-api 二进制）
├── kb/                                # 本地 3GPP 知识库（详见 06-local-3gpp-knowledge-base.md）
│   ├── raw/                           # 官方 3GPP 规范原始压缩包/docx（.gitignore 忽略，脚本拉取）
│   ├── specs/                         # 转换后的结构化 Markdown 规范（按章节与条款切分）
│   ├── asn1/                          # 从 TS 36.413 提取的纯净 ASN.1 模块
│   ├── dictionaries/                  # 机器可读 YAML/JSON 字典（Procedure/IE/Cause/QCI）
│   ├── vectors/                       # 黄金码流（S1AP/NAS/GTP-U Hex/PCAP 及 3GPP 加密测试向量）
│   └── tools/                         # 规范解析、ASN.1 抽取、索引构建与本地 MCP Server
├── autotest/                          # 面向真实基站的 Python pytest 自动化测试工程（详见 07）
│   ├── pyproject.toml
│   ├── framework/                     # MMEClient、UEController（ADB/AT/Mock）、TrafficValidator
│   ├── cases/                         # smoke / signaling / endc / throughput / fault / soak 用例集
│   └── reports/                       # 测试报告与失败现场 PCAPNG 归档
└── scripts/                           # 构建、tshark 交叉验证、跨平台打包与 CI 辅助脚本
```

---

## 3. 核心参考协议与规范基线

本项目以 **3GPP Release 15（兼顾 R16 关键 EN-DC/S1AP 扩展）** 作为核心协议基线：

| 规范编号 | 名称 | 覆盖范围与用途 |
| :--- | :--- | :--- |
| **3GPP TS 36.413** | E-UTRAN; S1 Application Protocol (S1AP) | S1-MME 全部信令流程、ASN.1 APER 编码定义、EN-DC `E-RAB Modification Indication`、`Extended-UE-AMBR`、Cause 值定义 |
| **3GPP TS 24.301** | Non-Access-Stratum (NAS) protocol for EPS | EMM / ESM 状态机、消息编码、NAS 安全头与完保/加密封装、`DCNR` 能力标识 |
| **3GPP TS 24.008** | Mobile radio interface Layer 3 specification | NAS 复用的核心网 IE 定义（IMSI、PLMN、QoS、APN、PCO/ePCO、Cause 等） |
| **3GPP TS 24.007** | Mobile radio interface signalling layer 3; General aspects | L3 TLV/TV/V 编码通用规则与 Protocol Discriminator |
| **3GPP TS 29.281** | General Packet Radio System (GPRS) Tunnelling Protocol User Plane (GTPv1-U) | S1-U 隧道封装、Echo 保活、End Marker、Error Indication、扩展头 |
| **3GPP TS 33.401** | 3GPP System Architecture Evolution (SAE); Security architecture | EPS AKA、$K_{ASME}/K_{eNB}/K_{NASenc}/K_{NASint}$ 派生、NH/NCC 切换链、EEA0-3/EIA0-3 算法规范 |
| **3GPP TS 35.205~208** | 3GPP Confidentiality and Integrity Algorithms (Milenage) | AKA 鉴权核心函数 f1/f1*/f2/f3/f4/f5/f5* 与官方测试向量 |
| **3GPP TS 35.215~223** | UEA2/UIA2 (SNOW 3G) & 128-EEA3/128-EIA3 (ZUC) | EEA1/EIA1（SNOW 3G）与 EEA3/EIA3（ZUC-128）算法规范及测试向量 |
| **3GPP TS 37.340** | Evolved Universal Terrestrial Radio Access (E-UTRA) and NR; Multi-connectivity | 5G NSA EN-DC Option 3x 架构、MeNB-SgNB 协同、SCG 分流承载与密钥交互 |
| **3GPP TS 36.300** | E-UTRA and E-UTRAN; Overall description | LTE 接入网总体流程、S1/X2 切换、承载管理宏观交互 |
| **IETF RFC 4960 / 9260** | Stream Control Transmission Protocol (SCTP) | S1-MME 传输层协议（多流、消息边界、PPID=18、Heartbeat/SACK/TSN/INIT 四次握手） |

---

## 4. 统一术语表

| 术语 | 英文全称 / 说明 |
| :--- | :--- |
| **MME** | Mobility Management Entity，LTE 移动性管理实体，终结 S1-MME 控制面信令 |
| **eNodeB / MeNB** | Evolved Node B / Master eNodeB，4G 宏站或 EN-DC 中的锚点主站 |
| **gNodeB / SgNB** | Next Generation Node B / Secondary gNodeB，5G NSA EN-DC 中的辅站 |
| **EN-DC Option 3x** | E-UTRA-NR Dual Connectivity Option 3x，控制面锚定在 4G MeNB + EPC，用户面下行数据经 S1-U 直接灌入 SgNB 并分流至 UE |
| **S1-MME** | eNodeB 与 MME 之间的控制面接口（SCTP 端口 36412，PPID = 18，承载 S1AP + NAS） |
| **S1-U** | eNodeB/SgNB 与 SGW 之间的用户面接口（UDP 端口 2152，承载 GTPv1-U） |
| **APER** | Aligned Packed Encoding Rules，ASN.1 对齐压缩编码规则，TS 36.413 S1AP 所采用的二进制编码格式 |
| **AKA / Milenage** | Authentication and Key Agreement，3GPP 双向鉴权机制，常用 Milenage（基于 AES-128）算法计算 AUTN/XRES/CK/IK |
| **EEA / EIA** | EPS Encryption Algorithm / EPS Integrity Algorithm，编号 0=Null、1=SNOW 3G、2=AES-128、3=ZUC-128 |
| **TEID** | Tunnel Endpoint Identifier，GTP-U 32 位隧道端点标识，唯一索引某 UE 的某条 E-RAB 上下行隧道 |
| **HAL** | Hardware/OS Abstraction Layer，本项目中指屏蔽 Windows 与 Linux 网络差异的跨平台传输抽象层 |
| **SSOT** | Single Source of Truth，单一可信数据源，本项目指本地 3GPP 知识库 |
