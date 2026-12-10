# 02 系统总体架构与严格跨平台传输设计

## 1. 架构设计原则

1. **控制面与用户面物理隔离**：S1-MME 控制面基于 `tokio` 异步 Actor 模型实现高可读性与精准状态追踪；S1-U 用户面采用独立 OS 线程工作池 + 无锁路由表，确保 1~5 Gbps 满载灌包时不会引起控制面信令抖动或超时。
2. **严格跨平台零分叉（Write Once, Connect Real eNB Everywhere）**：所有 3GPP 协议逻辑与状态机均不依赖任何 OS 私有 API，平台差异完全收敛在 `mme-transport` 抽象层（HAL）内部，使 Windows 笔记本与 Linux 服务器上的协议行为保持一致。
3. **无畏畸形输入（Panic-Free by Construction）**：面对真实基站非标 IE 或异常/截断报文，编解码层严禁 `unwrap()`/`expect()` 与越界切片，所有异常均转为强类型 `ProtocolError` 并由状态机返回合规的 S1AP `Error Indication` 或 `Cause`。
4. **可观测性与故障注入原生内建**：拦截器钩子（`mme-fault`）与 PCAPNG 镜像点（`mme-pcap`）不是外挂补丁，而是控制面与数据面管道的一等公民。

---

## 2. Rust Cargo Workspace 模块划分

系统采用多 Crate Workspace 架构，严格限制模块依赖方向（无循环依赖），便于单元测试、增量编译与代码复用：

```mermaid
flowchart TD
    CLI["mme-cli: 主入口 / 配置加载 / 进程编排"]
    API["mme-api: REST / WS / Prometheus / Web UI"]
    SIM["mme-sim-enb: 内置虚拟 eNB/UE 闭环仿真器"]
    CORE["mme-core: eNB/UE/E-RAB FSM / EN-DC / 本地 HSS"]
    FAULT["mme-fault: 规则匹配与故障注入引擎"]
    GTPU["mme-gtpu: GTP-U / 无锁隧道表 / 灌包引擎"]
    S1AP["mme-s1ap: TS 36.413 APER 编解码与 IE 钩子"]
    NAS["mme-nas: TS 24.301/24.008 位级编解码"]
    CRYPTO["mme-crypto: Milenage/XOR / EEA0-3 / EIA0-3 / KDF"]
    PCAP["mme-pcap: 原生 PCAPNG 实时合成写入"]
    TRANS["mme-transport: 跨平台 HAL (Userspace SCTP/lksctp/Npcap/UDP/TUN)"]
    COMMON["mme-common: PLMN / IMSI / GUTI / TEID / 错误码 / 公共类型"]

    CLI --> API
    CLI --> CORE
    CLI --> SIM
    API --> CORE
    API --> FAULT
    API --> GTPU
    API --> PCAP
    SIM --> TRANS
    SIM --> S1AP
    SIM --> NAS
    SIM --> CRYPTO
    SIM --> GTPU
    CORE --> TRANS
    CORE --> S1AP
    CORE --> NAS
    CORE --> CRYPTO
    CORE --> FAULT
    CORE --> GTPU
    CORE --> PCAP
    FAULT --> S1AP
    FAULT --> NAS
    GTPU --> TRANS
    GTPU --> PCAP
    S1AP --> COMMON
    NAS --> COMMON
    CRYPTO --> COMMON
    TRANS --> COMMON
    PCAP --> COMMON
```

### 各 Crate 职责速查

| Crate | 核心职责 | 关键外部依赖方向 |
| :--- | :--- | :--- |
| `mme-common` | 强类型标识（`PlmnId`, `Imsi`, `Guti`, `Tai`, `Teid`, `EnbUeS1apId`, `MmeUeS1apId`）、配置结构体、统一错误枚举 | `serde`, `thiserror`, `bytes` |
| `mme-transport` | 跨平台 `SctpTransport`、`UdpSocketPool`、`TunDevice` Trait 及 Windows/Linux 后端实现 | `socket2`, `tokio`, `crc32c`, `pcap`/`libloading`(可选 Npcap), `wintun`(Win), `tun`(Linux) |
| `mme-crypto` | 纯 Rust 实现 Milenage、XOR、AES-128-CTR/CMAC、SNOW 3G、ZUC-128、HMAC-SHA256 KDF | `aes`, `cmac`, `hmac`, `sha2`, `rand` |
| `mme-s1ap` | TS 36.413 APER 编解码器、ASN.1 生成代码、原始 IE 覆盖容器 `RawOrTypedIe` | `bitvec` / `rasn`（或自研 APER 引擎） |
| `mme-nas` | TS 24.301 EMM/ESM 与 TS 24.008 IE 位级编解码、NAS 安全保护封装解封 | `bytes`, `mme-crypto` |
| `mme-gtpu` | GTPv1-U 编解码、无锁 TEID 路由表、高性能灌包发生器、上行统计器、TUN 桥接 | `arc-swap`, `dashmap`, `mme-transport` |
| `mme-fault` | 多条件匹配器、延迟队列、IE 修改/字节篡改执行器、规则命中计数 | `serde`, `tokio`, `mme-s1ap`, `mme-nas` |
| `mme-core` | eNB 连接管理、UE/E-RAB FSM、EN-DC Option 3x 流程协调、本地 HSS、UE IP 池管理 | `tokio`, `dashmap`, `rusqlite`(可选持久化) |
| `mme-pcap` | 零依赖原生 PCAPNG 格式合成（Section/Interface/Enhanced Packet Block），支持按用例切分 | `tokio`, `bytes` |
| `mme-api` | `axum` REST + WebSocket 服务端、Prometheus 指标导出、`rust-embed` 内嵌 Web UI | `axum`, `prometheus`, `rust-embed` |
| `mme-sim-enb` | 轻量级虚拟 eNB + 虚拟 UE 仿真器，支持内存环回与真实 SCTP/UDP 环回自测 | `mme-s1ap`, `mme-nas`, `mme-gtpu` |
| `mme-cli` | 命令行参数解析、配置校验、信号优雅退出、日志与各服务组装启动 | `clap`, `tracing-subscriber` |

---

## 3. 严格跨平台传输抽象层（`mme-transport`）深度设计

### 3.1 为什么 Windows 原生对接真实基站 SCTP 是核心难点？

真实 4G/5G 基站的 `S1-MME` 使用 **标准 IPv4/IPv6 之上的裸 SCTP（IP Protocol Number = 132，默认端口 36412，非 UDP 封装）**。在跨平台落地时存在三大现实障碍：

1. **Windows 无内核 SCTP 协议栈**：Windows 内核不原生支持 `IPPROTO_SCTP`。当真实基站向 Windows 主机发送 SCTP `INIT` 报文时，Windows 内核会认为协议号 132 不可达，**自动向基站回复 `ICMP Protocol Unreachable`**，导致基站立即终止建链！
2. **Windows Raw Socket 限制**：即使以管理员权限创建 `SOCK_RAW` + `IPPROTO_SCTP`，部分 Windows 客户端版本对伪造源 IP、自定义 IP 头或防火墙入站策略存在拦截行为。
3. **跨平台行为一致性与 SCTP 故障注入**：Linux 内核 `lksctp` 虽然稳定，但无法在测试中轻易模拟"丢失指定 TSN 的 SACK"、"发送非法 Verification Tag"或"精确控制 Heartbeat 超时"。

### 3.2 分层传输抽象架构

为此，`mme-transport` 采用 **两级抽象** 设计：上层业务只面对统一的异步 Trait `SctpEndpoint` / `SctpAssociation`，底层按平台与配置自由切换后端：

```mermaid
flowchart TB
    CORE["mme-core (S1AP 业务层)"] --> TRAIT["Trait: SctpListener / SctpAssociation (stream_id, ppid=18, unordered, payload)"]

    TRAIT --> USR["后端 A (默认跨平台): 纯 Rust 用户态 SCTP 状态机 (RFC 4960/9260)"]
    TRAIT --> LKS["后端 B (Linux 可选高速模式): Linux 原生内核 lksctp (socket2 + libc)"]

    USR --> CARRIER["Trait: IpPacketCarrier (IPv4/IPv6 Protocol=132 收发器)"]
    CARRIER --> NPCAP["Windows 推荐载体: Npcap L2 网卡直收直发 (ARP/IPv4 封装 + 屏蔽 OS ICMP)"]
    CARRIER --> RAW["Linux / Windows 管理员载体: Raw Socket (IPPROTO_SCTP=132, Win 需配防火墙)"]
    CARRIER --> MEM["测试载体: In-Memory Channel Carrier (CI 虚拟 eNB 毫秒级闭环)"]
```

### 3.3 核心 Trait 定义（概念接口）

```rust
/// S1-MME 收发元数据（屏蔽底层内核/用户态差异）
#[derive(Debug, Clone)]
pub struct SctpMessage {
    pub stream_id: u16,
    pub ppid: u32,          // S1AP 固定为 18 (0x00000012, 网络字节序)
    pub unordered: bool,
    pub payload: Bytes,
}

#[async_trait]
pub trait SctpAssociation: Send + Sync {
    fn peer_addr(&self) -> SocketAddr;
    fn local_addr(&self) -> SocketAddr;
    fn outbound_streams(&self) -> u16;
    fn inbound_streams(&self) -> u16;

    async fn send(&self, msg: SctpMessage) -> Result<(), TransportError>;
    async fn recv(&self) -> Result<SctpMessage, TransportError>;
    async fn shutdown(&self) -> Result<(), TransportError>;
    async fn abort(&self, cause: Option<Bytes>) -> Result<(), TransportError>;
}
```

### 3.4 纯 Rust 用户态 SCTP 协议栈范围（RFC 4960 / RFC 9260 精简完备子集）

相比引入 C 语言 `usrsctp`（存在 Windows MSVC 编译复杂、全局锁、难以与 `tokio` 优雅融合、内存安全风险），实现一个聚焦于 `S1-MME` 场景的**纯 Rust 用户态 SCTP 核心状态机**工作量可控且优势巨大：

- **校验和**：硬件加速 `CRC32c`（Castagnoli，RFC 3309，非 Adler32）。
- **四次握手建链**：`INIT` → `INIT-ACK`（带 HMAC 防泛洪 State Cookie）→ `COOKIE-ECHO` → `COOKIE-ACK`，支持参数协商（`Outbound Streams` / `Inbound Streams`，典型为 2~64 条流，Stream 0 用于非 UE 关联信令，Stream 1..N 用于 UE 关联信令）。
- **可靠与多流数据传输**：`DATA` Chunk（支持 B/E 分片重组，解决大包如含长证书/多承载列表 S1AP 报文超过 MTU 的问题）、`SACK` 累计确认与 Gap Ack Block、快速重传与 `T3-rtx` RTO 指数退避。
- **链路保活与拆除**：`HEARTBEAT` / `HEARTBEAT-ACK`（可配置间隔与最大连续丢包数）、`SHUTDOWN` / `SHUTDOWN-ACK` / `SHUTDOWN-COMPLETE`、`ABORT`、`ERROR`。
- **关键工程细节（Windows 防 ICMP 干扰方案）**：
  - **推荐方案（Npcap L2 载体 + 独立测试 IP）**：在 Windows 物理网卡上，模拟器通过 Npcap 直接在 L2 链路层以独立的**虚拟业务 IP（Virtual MME IP）**响应 ARP 并收发 `IPPROTO_SCTP` 报文。由于该虚拟 IP 未绑定在 Windows OS 协议栈上，**Windows 内核绝对不会发送 `ICMP Protocol Unreachable`**，同时还能免受 Windows 防火墙干扰，且支持指定 802.1Q VLAN Tag！
  - **备选方案（Raw Socket 载体）**：当使用 Windows 宿主 IP 时，启动脚本自动检测并提示/配置一条 Windows 防火墙出站规则屏蔽 `ICMPv4 Type=3 Code=2 (Protocol Unreachable)`，再通过 `SOCK_RAW` 收发 SCTP。
- **Linux 生产环境**：既可使用上述纯 Rust 用户态 SCTP（配合 `iptables -A OUTPUT -p icmp --icmp-type protocol-unreachable -j DROP` 或 Raw Socket / AF_PACKET，享受 SCTP 级故障注入），也可在配置中一键切换 `sctp.backend = "lksctp"` 使用 Linux 原生内核协议栈。

### 3.5 跨平台 S1-U（UDP & 虚拟网卡）抽象

- **S1-U GTP-U（UDP 2152）**：Windows 与 Linux 均原生完美支持标准 UDP Socket，通过 `socket2` 统一配置大收发缓冲区（`SO_RCVBUF`/`SO_SNDBUF` ≥ 16~32 MB）与端口绑定；Linux 额外启用 `SO_REUSEPORT` + `recvmmsg`/`sendmmsg`，Windows 采用多线程独立 Worker Socket / 批量发送策略（详见 [04-data-plane-and-traffic-engine.md](./04-data-plane-and-traffic-engine.md)）。
- **虚拟网卡抽象（`TunDevice`）**：
  - Linux：操作 `/dev/net/tun` 创建 `IFF_TUN | IFF_NO_PI` 设备，通过 `rtnetlink` 自动配置子网路由。
  - Windows：动态加载官方签名 `wintun.dll` 创建三层虚拟网卡，通过 Win32 IP Helper API 自动配置 IP 与子网路由。

---

## 4. 并发与线程隔离架构

为防止 1~5 Gbps 灌包压测拖垮控制面信令，进程内部采用**双运行时隔离架构**：

```mermaid
flowchart LR
    subgraph ControlRuntime["控制面运行时 (Tokio Multi-Thread Runtime)"]
        Acceptor["SCTP Acceptor Task"]
        EnbActor1["eNB Actor #1"]
        EnbActorN["eNB Actor #N"]
        UeTable["UE Context Manager (DashMap)"]
        UeActor["Per-UE FSM Actor (串行处理单 UE 事件，无锁竞争)"]
        ApiSrv["HTTP REST / WS Server"]
        PcapWriter["Async PCAPNG Writer Task"]
    end

    subgraph SharedState["无锁共享同步桥"]
        TeidMap["ArcSwap / 分片 TEID 路由表 (控制面低频写，数据面无锁读)"]
        EventBus["broadcast / mpsc 有界通道 (信令事件 & 统计快照)"]
    end

    subgraph DataPlaneThreads["用户面独立 OS 线程组 (非 Tokio 阻塞隔离)"]
        RxWorkers["UDP RX Workers (1..K 核: 收包解析 GTP-U / 统计 / 送 TUN)"]
        TxWorkers["UDP TX & Pacer Workers (1..M 核: 内置灌包生成 / 精准限速发包)"]
        TunWorker["TUN / Wintun Bridge Thread"]
    end

    Acceptor --> EnbActor1 & EnbActorN
    EnbActor1 <--> UeTable <--> UeActor
    UeActor -->|"Create/Modify/Delete Tunnel"| TeidMap
    ApiSrv <--> UeTable
    ApiSrv <--> EventBus
    UeActor -.->|"Clone Raw Packet"| PcapWriter
    RxWorkers <--> TeidMap
    TxWorkers <--> TeidMap
    RxWorkers <--> TunWorker
```

### 关键并发设计要点

1. **Per-UE Actor 串行化**：每个 UE 的状态迁移（如 `Attach` 过程中突遇 `UE Context Release` 或 `Detach` 竞态）在其专属 Actor 邮箱中严格按到达顺序执行，天然杜绝多锁死锁与状态撕裂。
2. **控制面→数据面无锁同步**：`mme-core` 在建立/修改/删除 E-RAB（包括 EN-DC `E-RAB Modification Indication` 切换目的 IP 和 TEID）时，仅需向 `mme-gtpu` 的分片路由表执行原子替换（`ArcSwap` / 读写分片），数据面发包热路径 **0 锁竞争、0 堆分配**。
3. **背压保护（Backpressure）**：PCAPNG 录制队列、WebSocket 推送队列均采用有界环形队列（Ring Buffer）；若磁盘或前端消费慢，优先丢弃观测副本并递增 `dropped_telemetry_count` 指标，**绝不阻塞核心信令与数据面转发**。

---

## 5. 本地 HSS 与配置管理设计

### 5.1 配置分层

- **静态基础配置（`config/mme.toml`）**：网元标识（PLMN、MME Name、MMEGI、MMEC、Relative MME Capacity、支持的 TAC 列表）、S1-MME/S1-U 绑定地址与传输后端、安全算法优先级列表（如 `[EIA2, EIA1, EIA3, EIA0]`、`[EEA2, EEA1, EEA3, EEA0]`）、UE IPv4/IPv6 地址池、API 端口与 PCAP 输出目录。
- **本地 HSS 用户库**：
  - 支持启动时从 `CSV / JSON / TOML` 加载（支持单卡精确配置及**号段模板通配**，例如一键生成 10,000 个测试 IMSI 号段供压测）。
  - 支持运行时通过 REST API 热增删改与实时查询当前 `SQN`。
  - 可选开启 SQLite 持久化，确保重启 MME 后真实商用 USIM 的 `SQN` 连续递增，减少不必要的重同步（Resync）开销。

### 5.2 本地 HSS 核心数据模型

| 字段 | 类型 | 说明 |
| :--- | :--- | :--- |
| `imsi` | `String (15 digits)` | 国际移动用户识别码（主键） |
| `auth_algo` | `Enum(Milenage, Xor)` | 鉴权算法类型 |
| `k` | `[u8; 16]` | 128-bit 根密钥 Ki |
| `opc` / `op` | `[u8; 16]` | 运营商派生密钥（配置 `op` 时自动计算 `opc`） |
| `amf` | `[u8; 2]` | Authentication Management Field（默认 `0x8000`） |
| `sqn` | `u64 (48-bit)` | 序列号，每次生成鉴权向量按步长递增，支持 AUTS 重同步更新 |
| `apn_profiles` | `Vec<ApnProfile>` | 签约 APN 列表（默认 QCI、ARP、PDN Type、静态 IP 可选、DNS） |
| `ue_ambr_dl` / `ul` | `u64 (bps)` | 签约 UE 聚合最大比特率（支持超过 4.29 Gbps，用于 EN-DC `Extended-UE-AMBR`） |
| `allow_endc` | `bool` | 是否允许 5G NSA EN-DC（`false` 时下发 `HandoverRestrictionList` 中的 `RestrictDCNR`） |
