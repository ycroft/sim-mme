# 03 3GPP 协议栈、状态机与故障注入引擎设计

## 1. S1AP（3GPP TS 36.413 R15/R16）编解码架构

### 1.1 混合纯 Rust APER 实现路线

S1AP 采用 **ASN.1 APER（Aligned Packed Encoding Rules，ITU-T X.691）** 编码，包含大量 `Information Object Class`（开放类型容器 `ProtocolIE-Container`）、可扩展枚举与约束整数。为了兼顾**严格跨平台（零 C FFI 痛点）**、**协议完备性**与**异常畸形构造能力**，采用以下分层策略：

1. **ASN.1 真源驱动的纯 Rust 代码生成**：
   - 从本地知识库 `kb/asn1/` 提取官方 TS 36.413（R15/R16）纯净 ASN.1 模块（`S1AP-PDU-Descriptions`、`S1AP-PDU-Contents`、`S1AP-IEs`、`S1AP-Containers`、`S1AP-Constants`、`S1AP-CommonDataTypes`）。
   - 优先基于 Rust `rasn` / `rasn-compiler` 进行评估；若遇到 3GPP Open Type / Parameterized Table 在通用编译器中支持不完善的部分，编写轻量化 Python/Rust 专用代码生成器（仅需覆盖 TS 36.413 使用的 ASN.1 子集：`SEQUENCE`、`CHOICE`、`SEQUENCE OF`、`ENUMERATED`、`INTEGER`、`BIT STRING`、`OCTET STRING`、`PrintableString`、扩展标记 `...` 及 `ProtocolIE-Field` 开放类型包装），生成零依赖纯 Rust 结构体与确定性 APER 编解码实现。
2. **双层表示：强类型 IE + 原始字节钩子容器（`ProtocolIeField`）**：
   - S1AP 顶层 PDU 为 `InitiatingMessage` / `SuccessfulOutcome` / `UnsuccessfulOutcome`，其 `value` 内部包含若干 `ProtocolIE-Field { id: u16, criticality: Criticality, value: OpenType }`。
   - 在 Rust 结构体中，每个开放类型字段支持 `IeValue::Typed(S1apIe)` 与 `IeValue::Raw(Bytes)` 两种形态：
     - **正常路径**：使用强类型结构体，编译期保障字段正确。
     - **故障注入路径**：`mme-fault` 可在不破坏外层 APER 帧结构的前提下，精准篡改某一个 IE 的 `criticality`、修改其内部字节、插入未知 `id` 或删除必填 IE；也可直接输出畸形原始字节流测试基站解码容错。
   - **未知扩展 IE 宽容解析**：遇到真实基站厂商携带的私有或高版本可选扩展 IE 时，按 3GPP Criticality 规则（`ignore` 跳过保留原始字节、`notify` 告警并继续、`reject` 返回 `Error Indication`），绝不因未知 IE 中断正常建链。
3. **双向黄金码流交叉验证**：
   - 所有编码出的 S1AP PDU 在测试中必须经由 `tshark -T json`（Wireshark S1AP 解析器）与 `pycrate` 验证解析无任何 `Malformed` 警告且关键字段值 100% 匹配。

### 1.2 S1AP 流程覆盖清单

| 分类 | Procedure Name | 方向 | 优先级 | 备注 |
| :--- | :--- | :---: | :---: | :--- |
| **接口管理** | `S1Setup` (Req / Resp / Failure) | eNB ↔ MME | P0 | 支持多 PLMN / 多 TAC / 能力协商 |
| | `ENBConfigurationUpdate` / `MMEConfigurationUpdate` | 双向 | P1 | 动态更新站名、TA、MME 相对容量 |
| | `Reset` (Req / Ack) | 双向 | P0 | 支持 S1-Interface 全复位与 PartOfS1 按 UE 复位 |
| | `ErrorIndication` | 双向 | P0 | 协议错误/语法语义错误上报与容错 |
| | `OverloadStart` / `OverloadStop` | MME → eNB | P2 | 过载控制测试 |
| **UE 接入与上下文** | `InitialUEMessage` | eNB → MME | P0 | 承载 Attach / Service Req / TAU / Detach |
| | `DownlinkNASTransport` / `UplinkNASTransport` | 双向 | P0 | 透传 NAS PDU |
| | `InitialContextSetup` (Req / Resp / Failure) | MME ↔ eNB | P0 | 下发 $K_{eNB}$、UE-AMBR、安全能力、默认承载与 Attach Accept |
| | `UEContextReleaseRequest` / `Command` / `Complete` | eNB ↔ MME | P0 | 释放空口与 S1-U 隧道 |
| | `UEContextModification` (Req / Resp / Failure) | MME ↔ eNB | P1 | 更新 Security Key、UE-AMBR、CSFB 指示 |
| | `UECapabilityInfoIndication` | eNB → MME | P0 | 缓存 UE 无线能力（含 NR 能力），后续接入回传减少空口查询 |
| | `NASNonDeliveryIndication` | eNB → MME | P1 | 处理基站未成功送达 UE 的 NAS 报文 |
| | `Paging` | MME → eNB | P0 | 按 S-TMSI / IMSI 在目标 TAI 列表下发寻呼 |
| **承载管理** | `E-RABSetup` (Req / Resp) | MME ↔ eNB | P1 | 建立 QCI 1/5/6/7/8/9 专有承载 |
| | `E-RABModify` (Req / Resp) | MME ↔ eNB | P1 | 修改承载 QoS / GBR / MBR |
| | `E-RABRelease` (Command / Resp / Indication) | 双向 | P1 | 核心网或基站发起承载释放 |
| **移动性（切换）** | `PathSwitchRequest` (Req / Ack / Failure) | eNB ↔ MME | P1 | **X2 切换**核心网路径切换 + 下发新 NH/NCC + 发 End Marker |
| | `HandoverPreparation` (`Required`/`Command`/`Failure`) | eNB ↔ MME | P1 | **S1 切换**准备阶段 |
| | `HandoverResourceAllocation` (`Request`/`Ack`/`Failure`) | MME ↔ eNB | P1 | 目标基站资源预留与 TEID 分配 |
| | `HandoverNotify` / `HandoverCancel` | eNB ↔ MME | P1 | 切换完成路径切换或回退 |
| | `ENBStatusTransfer` / `MMEStatusTransfer` | 双向 | P1 | PDCP SN 状态透传（无损切换） |
| **5G NSA EN-DC** | **`E-RABModificationIndication` / `Confirm`** | **eNB ↔ MME** | **P1** | **Option 3x 核心**：MeNB 上报 SgNB DL TEID/IP，MME 切换 S1-U 隧道并回复 Confirm |
| | `SecondaryRATDataUsageReport` | eNB → MME | P2 | 记录 5G NR 辅站流量统计上报 |

---

## 2. NAS（TS 24.301 + TS 24.008）编解码设计

NAS 协议采用 3GPP L3 位级 TLV / TV / V 编码（非 ASN.1），更适合在 Rust 中编写**强类型零拷贝位级编解码器（`mme-nas`）**：

### 2.1 分层封装结构

```text
+---------------------------------------------------------------+
| Security Header Type (4 bit) | Protocol Discriminator (4 bit) |
|   0 = Plain NAS              |   0x7 = EMM, 0x2 = ESM         |
|   1 = Integrity Protected    |                                |
|   2 = Integrity + Ciphered   |                                |
|   3 = Integrity (New Sec Ctx)|  (用于 Security Mode Command)   |
|   4 = Integrity + Ciphered (New Sec Ctx) (Security Mode Cmp)  |
|   12 = Service Request (短格式，自带 KSI + SN + Short MAC)     |
+---------------------------------------------------------------+
| Message Authentication Code (MAC, 32 bit) [当 SecHdr = 1..4]   |
+---------------------------------------------------------------+
| Sequence Number (NAS SN, 8 bit)           [当 SecHdr = 1..4]   |
+---------------------------------------------------------------+
| Plain / Decrypted EMM or ESM Message Body                     |
|   (Attach Request/Accept 内部嵌套 ESM Message Container!)      |
+---------------------------------------------------------------+
```

### 2.2 关键支持特性

- **EMM 消息**：`Attach Request/Accept/Complete/Reject`、`Detach Request/Accept`、`Authentication Request/Response/Reject/Failure`、`Security Mode Command/Complete/Reject`、`Identity Request/Response`、`Service Request`、`Service Reject`、`Tracking Area Update Request/Accept/Complete/Reject`、`EMM Information`、`EMM Status`。
- **ESM 消息**：`PDN Connectivity Request/Reject`、`Activate Default EPS Bearer Context Request/Accept/Reject`、`Activate Dedicated EPS Bearer Context Request/Accept/Reject`、`Modify/Deactivate EPS Bearer Context`、`ESM Information Request/Response`（处理 UE 延迟上报 APN 与 PCO/ePCO 的实网常见场景）。
- **EN-DC 关键 IE**：
  - 精确解析 `UE Network Capability` 中的 `DCNR`（bit 7 of octet 8，TS 24.301 9.9.3.34）与 `128-5G-EA/IA` 能力位。
  - 在 `Attach Accept` / `TAU Accept` 的 `EPS Network Feature Support` 中正确置位 `RestrictDCNR = 0`（允许 EN-DC）或 `1`（按 HSS/故障规则禁止 EN-DC）。
  - 完整支持 `Protocol Configuration Options (PCO)` / `Extended PCO (ePCO)`，向商用手机下发 IPv4/IPv6 DNS 地址与 MTU（典型 1400/1420 字节），防止商用手机因无 DNS 或分片异常导致上网/灌包失败。

---

## 3. 3GPP 安全、鉴权与 EN-DC 密钥体系（`mme-crypto`）

对接真实商用 UE 与真实基站，必须严格遵循 **TS 33.401** 与 **TS 35.205~223**：

### 3.1 EPS AKA 双向鉴权

- **Milenage（标准 USIM）**：基于 AES-128 实现 `f1`, `f1*`, `f2`, `f3`, `f4`, `f5`, `f5*`，输入 `(K, OPc, RAND, SQN, AMF)` 生成 `(MAC-A, XRES, CK, IK, AK)`，组装 `AUTN = (SQN ⊕ AK) || AMF || MAC-A`。
- **XOR 测试算法**：支持部分实验室白卡采用的简化 XOR 鉴权算法（可按 IMSI 配置切换）。
- **SQN 同步失败重同步（Resync）**：当真实卡内部 SQN 高于 MME 本地记录时，UE 返回 `Authentication Failure (Cause = Synch failure, AUTS)`；MME 自动使用 `f5*` 解出 `SQN_MS` 并用 `f1*` 校验 `MAC-S`，校验通过后更新本地 HSS 中的 `SQN` 并立即重发新一轮 `Authentication Request`。

### 3.2 密钥派生链（TS 33.401 Annex A）

```mermaid
flowchart TD
    SIM["K, OPc, RAND, SQN"] -->|"Milenage"| CKIK["CK, IK, XRES, AUTN"]
    CKIK -->|"KDF (FC=0x10, SN_ID, SQN⊕AK)"| KASME["K_ASME (256-bit)"]
    KASME -->|"KDF (FC=0x15, AlgoType=0x01, AlgoId)"| KNASENC["K_NASenc (取低 128-bit)"]
    KASME -->|"KDF (FC=0x15, AlgoType=0x02, AlgoId)"| KNASINT["K_NASint (取低 128-bit)"]
    KASME -->|"KDF (FC=0x11, UL_NAS_COUNT)"| KENB["K_eNB (256-bit) - InitialContextSetup 下发给 MeNB"]
    KASME -->|"KDF (FC=0x12, K_eNB / Prev_NH)"| NH["Next Hop (NH, 256-bit) + NCC - PathSwitchAck / HO Cmd 下发"]
    KENB -.->|"MeNB 侧本地结合 SCG Counter 派生 (TS 33.501)"| SKGNB["S-K_gNB (EN-DC 辅站密钥, MME 透传 NR 安全能力与扩展 AMBR)"]
```

### 3.3 完整加解密与完保算法套件

| 算法编号 | 算法名称 | 实现方式 | 规范测试向量验证 |
| :---: | :--- | :--- | :--- |
| **EEA0 / EIA0** | Null（空加密/空完保） | 透传 / 全零 MAC | TS 33.401 |
| **128-EEA1 / 128-EIA1** | **SNOW 3G** (UEA2 / UIA2) | 纯 Rust 实现 LFSR + FSM（32-bit 密钥流 + MULx 完保） | **TS 35.215 ~ 35.218** 官方向量 100% 校验 |
| **128-EEA2 / 128-EIA2** | **AES-128** (CTR / CMAC) | 基于 `aes` + `cmac` RustCrypto 生态 | **TS 33.401 Annex B** 官方向量 100% 校验 |
| **128-EEA3 / 128-EIA3** | **ZUC-128** | 纯 Rust 实现 16 级 31-bit LFSR + 比特重组 + 非线性函数 F | **TS 35.221 ~ 35.223** 官方向量 100% 校验 |

- 正确维护上下行 32-bit `NAS_COUNT`（24-bit Overflow + 8-bit Sequence Number），处理 SN 回绕（Wrap-around）与 `Service Request` 中的 5-bit `Short SN` + 16-bit `Short MAC` 校验。

---

## 4. 三层状态机（FSM）与核心信令流程

系统内部将状态解耦为三层相互协作的有限状态机：

1. **eNB Association FSM**：`Disconnected` → `SctpConnected` → `Operational`（`S1 Setup` 完成）→ `Resetting` / `Disconnected`。
2. **UE EMM FSM**：`EMM-Deregistered` → `EMM-Common-Procedure-Initiated`（Identity / Auth / Security Mode）→ `EMM-Registered-Init` → `EMM-Registered-Connected` ↔ `EMM-Registered-Idle`（支持 Paging / Service Request / TAU / Handover 迁移）。
3. **E-RAB / ESM Bearer FSM**：`Inactive` → `Activating` → `Active-MeNB` ↔ `Active-SgNB-Split`（EN-DC Option 3x）→ `Modifying` → `Releasing`。

### 4.1 典型流程一：初始附着 + AKA + 加密 + 5G NSA EN-DC Option 3x 辅站添加

```mermaid
sequenceDiagram
    participant UE as 真实 5G NSA UE
    participant MeNB as 4G 锚点基站 (MeNB)
    participant SgNB as 5G 辅站 (SgNB)
    participant MME as 模拟 MME (控制面+HSS)
    participant UP as 内置 S1-U 用户面

    Note over MeNB,MME: 阶段 1: S1 建链
    MeNB->>MME: S1SetupRequest (Global eNB ID, Supported TAs)
    MME-->>MeNB: S1SetupResponse (MME Name, Served GUMMEIs, Relative Capacity)

    Note over UE,UP: 阶段 2: 4G 锚点初始接入 (Attach + Milenage + Security)
    UE->>MeNB: RRC + Attach Request (DCNR=1, UE NR Sec Cap) + PDN Connectivity Req
    MeNB->>MME: InitialUEMessage (NAS Attach Request)
    MME->>MME: 查本地 HSS 计算 Milenage 向量 (RAND, AUTN, XRES, K_ASME)
    MME-->>MeNB: DownlinkNASTransport (Authentication Request)
    MeNB-->>UE: Authentication Request
    UE->>MeNB: Authentication Response (RES)
    MeNB->>MME: UplinkNASTransport (Authentication Response)
    MME->>MME: 校验 RES == XRES, 派生 K_NASenc / K_NASint / K_eNB
    MME-->>MeNB: DownlinkNASTransport (Security Mode Command, EIA2/EEA2 等)
    MeNB-->>UE: Security Mode Command
    UE->>MeNB: Security Mode Complete (加密+完保)
    MeNB->>MME: UplinkNASTransport (Security Mode Complete)
    MME->>UP: 创建默认 E-RAB 上下行隧道 (分配 MME UL TEID & UE IP)
    MME-->>MeNB: InitialContextSetupRequest (K_eNB, UE NR Sec Cap, Extended UE-AMBR, E-RAB List, Attach Accept)
    MeNB-->>UE: RRC Reconfiguration + Attach Accept
    UE->>MeNB: Attach Complete
    MeNB->>MME: InitialContextSetupResponse (MeNB DL TEID & IP)
    MME->>UP: 更新默认 E-RAB 下行目标为 (MeNB IP, MeNB DL TEID)
    MeNB->>MME: UplinkNASTransport (Attach Complete)

    Note over UE,UP: 阶段 3: 5G NSA EN-DC Option 3x 辅站添加与隧道切换
    MeNB->>SgNB: X2AP SgNB Addition Request (带 S-K_gNB & E-RAB 参数)
    SgNB-->>MeNB: X2AP SgNB Addition Request Ack (分配 SgNB DL TEID & IP)
    MeNB->>MME: E-RABModificationIndication (目标 E-RAB 指向 SgNB IP + SgNB DL TEID)
    MME->>UP: 原子切换下行隧道至 (SgNB IP, SgNB DL TEID) 并向 MeNB 发 End Marker
    UP-->>MeNB: GTP-U End Marker (旧 MeNB DL TEID)
    MME-->>MeNB: E-RABModificationConfirm (Modified E-RAB List)
    UP-->>SgNB: 高速灌包数据直达 SgNB (1~5 Gbps)
    SgNB-->>UE: 5G NR 空口高速下行数传
```

### 4.2 典型流程二：X2 / S1 切换流程摘要

- **X2 Handover**：目标 eNB 发送 `PathSwitchRequest`（携带新 DL TEID 与源 MME UE S1AP ID）→ MME 计算新一轮 `NH`（`NCC + 1`），通知 `mme-gtpu` 原子切换下行 TEID 并向源 eNB 发送 `GTP-U End Marker` → 回复 `PathSwitchRequestAcknowledge`（携带新 `SecurityContext { NH, NCC }`）。
- **S1 Handover**：源 eNB 发送 `HandoverRequired` → MME 向目标 eNB 发送 `HandoverRequest`（携带新 `NH/NCC`、E-RAB 列表与源到目标透明容器）→ 目标 eNB 回 `HandoverRequestAcknowledge` → MME 回源 eNB `HandoverCommand` → 透传 `ENBStatusTransfer`/`MMEStatusTransfer` → 目标 eNB 上报 `HandoverNotify` 后切通 S1-U 隧道并向源 eNB 发起 `UEContextReleaseCommand`。

---

## 5. 可编程故障与异常注入引擎（`mme-fault`）

为支撑真实基站的健壮性、协议一致性负向测试与异常容错验证，在协议编解码层与状态机之间插入**无侵入式拦截管道（Interceptor Pipeline）**：

```mermaid
flowchart LR
    NET["SCTP 收包"] --> RAW_IN["Hook 1: UlRawS1ap (原始字节匹配/丢弃/延迟)"]
    RAW_IN --> DEC["S1AP / NAS 解码"]
    DEC --> TYPED_IN["Hook 2: UlTypedMsg (篡改入站 IE / 伪造事件)"]
    TYPED_IN --> FSM["MME 状态机处理"]
    FSM --> TYPED_OUT["Hook 3: DlTypedMsg (修改 Cause / 删减 IE / 注入未知 IE)"]
    TYPED_OUT --> ENC["S1AP / NAS 编码"]
    ENC --> RAW_OUT["Hook 4: DlRawS1ap (比特翻转 / 截断 / 延迟 / 丢弃 / SCTP ABORT)"]
    RAW_OUT --> SEND["SCTP 发包"]
```

### 5.1 故障规则模型（YAML / JSON DSL）

每条规则由 **元数据 + 触发条件（Matcher）+ 执行动作（Action）+ 生命周期（Hit Policy）** 组成：

```yaml
id: "rule-endc-reject-erab-mod"
enabled: true
priority: 100
hook_point: "dl_typed_s1ap"
matcher:
  enb_id: "0x00102"                 # 可选，不填则匹配全部基站
  imsi_regex: "^00101.*"            # 可选，支持正则匹配
  s1ap_procedure_code: 50           # 50 = E-RABModificationIndication
  s1ap_pdu_type: "successful_outcome"
  nth_hit: { from: 1, to: 3 }       # 仅对第 1~3 次命中生效，之后自动恢复正常
actions:
  - type: "delay_ms"
    min: 1500
    max: 1500                       # 模拟核心网响应超时/抖动
  - type: "replace_s1ap_ie"
    ie_id: 2                        # Cause IE
    value:
      cause_group: "radioNetwork"
      cause_value: "unspecified"
  - type: "drop"                    # 可选：静默丢弃测试基站 T_reloct / 定时器超时
    enabled: false
```

### 5.2 支持的核心注入动作清单

| 动作类型 | 作用层 | 典型基站测试场景 |
| :--- | :--- | :--- |
| `drop` | SCTP / S1AP / NAS | 验证基站 S1AP 定时器（如 `TS1RELOCprep`、RRC/Context Setup 超时）与重传保护 |
| `delay_ms` | 任意出/入站 Hook | 验证基站异步信令竞态（如 `InitialContextSetup` 慢响应期间发生空口失步） |
| `override_ie` | `dl_typed_s1ap` / `dl_typed_nas` | 注入自定义 S1AP/EMM/ESM Cause（如 `#11 PLMN not allowed`、`#15 No suitable cells`）、篡改 QCI/AMBR/TEID |
| `remove_ie` | `dl_typed_s1ap` | 删除必填 IE（Mandatory IE），验证基站回复 `Error Indication` 或拒绝流程的规范性 |
| `inject_unknown_ie` | `dl_typed_s1ap` | 注入未知 IE 并分别设为 `criticality = ignore / notify / reject`，验证基站 3GPP 抽象语法容错 |
| `corrupt_bytes` | `dl_raw_s1ap` | 按偏移量翻转比特或截断末尾字节，测试基站 APER 解码器防崩溃能力 |
| `force_sctp_abort` | `transport` | 在信令交互中途突然发 SCTP `ABORT`，验证基站断链清理 UE 上下文与自动重连恢复能力 |
| `auth_bad_mac` / `nas_bad_mac` | `dl_typed_nas` | 故意发送错误 `AUTN` MAC 或错误 NAS Integrity MAC，验证 UE 与基站异常回退流程 |
