# 04 S1-U 双模用户面与高性能灌包引擎设计

## 1. 用户面设计目标

在 4G LTE 多载波聚合及 5G NSA（EN-DC Option 3x）实网测试中，下行吞吐常达 **500 Mbps ~ 1.5+ Gbps / 单 UE**，多 UE 并发压测需达到 **1~5 Gbps**。传统通过操作系统虚拟网卡转发外部 `iperf3` 的方式在 Windows 与高吞吐场景下存在大量内核拷贝、路由配置繁琐、难以感知 EN-DC 隧道切换时延等痛点。

因此，`mme-gtpu` 采用 **双模融合用户面架构**：
- **模式 A（内置高性能 GTP-U 灌包引擎）**：无需虚拟网卡驱动或路由配置，直接在用户态构造内层 IP + UDP/ICMP/定制探针报文并封装 GTPv1-U 发往 MeNB/SgNB，对上行包执行实时解封装、回环或吞吐/丢包/乱序/RTT 精确统计。
- **模式 B（跨平台虚拟网卡模式）**：通过 `Linux TUN` / `Windows Wintun` 将 UE IP 网段桥接至宿主网络栈，支持真实终端使用 `iperf3`、`curl`、VoLTE/RTP 等外部业务流量穿通。
- **混合共存**：支持按 UE 或按 E-RAB 粒度自由指定工作模式（例如：UE #1 的默认承载走内置灌包打 2 Gbps 满载，同时 UE #2 走 Wintun 跑真实网页/iperf3 业务）。

---

## 2. 双模用户面数据流架构

```mermaid
flowchart LR
    subgraph Peer["真实无线侧"]
        MeNB["4G MeNB (S1-U :2152)"]
        SgNB["5G SgNB (EN-DC S1-U :2152)"]
    end

    subgraph DataPlane["mme-gtpu (独立 OS 线程工作池)"]
        UDP["Multi-Worker UDP Pool (:2152)"]
        Parser["GTPv1-U 解析与分类器 (T-PDU / Echo / EndMarker / ErrorInd)"]
        TeidTbl["无锁隧道路由表 (UL TEID 与 UE IP -> TunnelCtx)"]

        subgraph ModeA["模式 A: 内置灌包与统计引擎"]
            Gen["多流发生器 (CBR / Burst / Ramp / MaxRate)"]
            Pacer["微秒级令牌桶 Pacer"]
            Stats["上行 Sink / Echo 回环 / 丢包与乱序统计"]
        end

        subgraph ModeB["模式 B: 跨平台虚拟网卡"]
            Tun["TunDevice HAL (Linux TUN / Windows Wintun)"]
        end
    end

    CP["mme-core 控制面"] -->|"原子创建/更新/EN-DC切换/删除"| TeidTbl
    API["mme-api"] -->|"启停灌包 / 查询实时统计"| ModeA

    MeNB <-->|"GTP-U"| UDP
    SgNB <-->|"GTP-U (EN-DC 下行高速)"| UDP
    UDP --> Parser --> TeidTbl
    TeidTbl -->|"Mode A 上行"| Stats
    TeidTbl -->|"Mode B 上行"| Tun
    Gen --> Pacer --> TeidTbl -->|"封装 GTP-U + 外层 DSCP"| UDP
    Tun -->|"外部 iperf3/真实下行包"| TeidTbl
```

---

## 3. GTPv1-U（TS 29.281）协议处理与隧道表

### 3.1 GTPv1-U 报文支持清单

| Message Type | 值 | 处理逻辑 |
| :--- | :---: | :--- |
| **Echo Request / Response** | `1` / `2` | 收到基站 `Echo Request` 立即在数据面回复 `Echo Response`（携带单调递增的 Recovery Counter）；同时支持按配置周期主动探测已关联基站 S1-U 链路存活 |
| **Error Indication** | `26` | 收到基站上报未知 TEID 的 `Error Indication` 时，解析源 Peer IP 与 TEID 并上报控制面触发告警或承载恢复/释放 |
| **End Marker** | `254` | 在 **X2/S1 切换** 或 **EN-DC `E-RAB Modification Indication`** 发生隧道目标变更时，由用户面向旧基站旧 DL TEID 立即发送 1~N 个（可配置）`End Marker`，帮助基站按序清空旧缓存并避免乱序 |
| **G-PDU (T-PDU)** | `255` | 承载内层 IPv4/IPv6 用户数据包；支持解析/跳过可选字段（Sequence Number、N-PDU Number 及 Next Extension Header，如 NR 场景可能携带的 PDCP PDU Number / UDP Port 扩展头） |

### 3.2 无锁隧道路由表设计

每条活跃 E-RAB 在数据面对应一个不可变快照结构 `TunnelEntry`（更新时通过 `ArcSwap` 替换指针，实现数据面零锁读取）：

```rust
pub struct TunnelEntry {
    pub local_ul_teid: u32,          // MME/SGW 分配的上行 TEID（接收索引键）
    pub peer_dl_addr: SocketAddr,    // 当前下行目的地址（MeNB IP 或 SgNB IP, :2152）
    pub peer_dl_teid: u32,           // 当前下行目的 TEID
    pub ue_ip: IpAddr,               // UE 分配的内层 IPv4/IPv6 地址
    pub qci: u8,                     // 承载 QCI (1..9 / 65..86)，用于映射外层 IP DSCP
    pub dscp: u8,                    // 外层 IPv4 TOS/DSCP 标记（便于验证基站传网 QoS 调度）
    pub mode: UserPlaneMode,         // BuiltinGenerator / VirtualNic / Hybrid
    pub active_generation: u64,      // 隧道版本号（用于精确追踪 EN-DC/HO 切换事件）
    pub counters: Arc<TunnelAtomicCounters>, // 原子缓存行对齐计数器 (CachePadded<AtomicU64>)
}
```

### 3.3 EN-DC Option 3x 与切换无缝隧道热变更

当 `mme-core` 处理 `E-RAB Modification Indication`（MeNB → SgNB）或 `Path Switch Request`（源 eNB → 目标 eNB）时：
1. 生成新的 `TunnelEntry`（更新 `peer_dl_addr`、`peer_dl_teid`、`active_generation + 1`）。
2. 在分片路由表中执行原子指针切换（耗时 < 1 微秒），正在以 1~5 Gbps 运行的发包 Worker 下一帧立即切往 SgNB，**灌包流不中断、不断链**。
3. 数据面同步向旧 `(old_peer_dl_addr, old_peer_dl_teid)` 发送 `GTP-U End Marker`。
4. 统计模块记录隧道切换时间戳，结合上行回环探针或基站侧接收反馈，精确测量 **EN-DC 辅站切入/切出中断时延（Interruption Time）与切换丢包数**。

---

## 4. 模式 A：内置高性能灌包与统计引擎

### 4.1 灌包流模型（Traffic Flow Profile）

支持通过配置文件或 REST API 为任意在线 UE / E-RAB 动态创建、修改、启停一条或多条并发灌包流：

| 参数 | 说明 |
| :--- | :--- |
| `flow_id` | 流唯一标识 |
| `target` | 目标维度：按 `imsi + ebi (E-RAB ID)` 或 `ue_ip` 绑定 |
| `protocol` | `udp`（默认）/ `icmp_echo` / `tcp_syn_probe` / `raw_ip` |
| `direction` | `downlink`（MME→基站→UE）/ `uplink_sink`（统计 UE→基站→MME）/ `bidirectional_echo`（双向回环测 RTT） |
| `payload_size` | 内层 IP 负载大小（默认 1360B，确保封装外层 IP+UDP+GTP-U 后总长 ≤ 1440B 不触发底层分片；也支持刻意发巨帧测试分片） |
| `rate_mode` | `cbr`（恒定码率如 800 Mbps）、`burst`（周期突发，如 100ms 满速 + 400ms 静默）、`ramp`（阶梯爬坡寻找基站极限吞吐）、`max_rate`（尽力满速） |
| `duration_sec` | 持续时长（`0` 表示持续至手动停止） |
| `src_ip` / `src_port` / `dst_port` | 伪造的内层源端服务器 IP（如模拟 `10.200.0.1:5201`）与 UE 侧目的端口 |
| `dscp_override` | 可选覆盖外层/内层 DSCP 值，验证不同 QCI 优先级抢占 |

### 4.2 定制统计探针头部（可选嵌入 UDP Payload 前 24 字节）

当测试端（虚拟 UE、Android/Linux 测试机上运行的配套极简 UDP Echo/Sink 小程序，或双向回环）配合内置灌包引擎时，UDP Payload 前部携带精简二进制探针头：

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Magic = 0x4D4D4554 ("MMET")                 |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                            Flow ID                            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Sequence Number (64-bit)                  |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    TX Monotonic Timestamp (ns)                |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                  Padding / Pattern / Checksum ...             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

借助该探针头，统计引擎可无损实时输出：
- **实时与累计吞吐**：DL / UL `bps`、`pps`、字节总数、包总数（秒级滑动窗口 + 全程均值）。
- **传输质量指标**：丢包数与丢包率（`Lost Packets / Loss %`）、乱序包数（`Out-of-Order`）、重复包数（`Duplicate`）、双向 RTT（Min / Avg / P95 / P99 / Max）与抖动（RFC 3550 Jitter）。
- **无客户端场景兼容**：即便真实商用手机不装任何测试 App，模拟器也能直接对其下发标准 `ICMP Echo Request`（手机内核自动回 `ICMP Echo Reply`）测通断与 RTT，或对其随机/指定 UDP 端口执行下行灌包（配合手机侧标准 `iperf3 -s -u` 或网卡收包计数统计下行吞吐）。

---

## 5. 模式 B：跨平台虚拟网卡（Linux TUN / Windows Wintun）

当需要真实商用手机访问真实应用服务器、运行标准 TCP `iperf3`、视频流或外网业务时，启用虚拟网卡模式：

1. **统一接口**：`mme-transport::TunDevice` 屏蔽 Linux `/dev/net/tun` 与 Windows `wintun.dll` 的差异，向上提供批量读写三层 IP 包接口。
2. **下行流向**：宿主机或外部测试机发往 UE IP 池（如 `10.45.0.0/16`）的 IP 包进入 TUN 设备 → 按目的 IP 查无锁隧道表（若该 UE 处于 `EMM-Idle` 状态，自动向 `mme-core` 抛出 `DownlinkDataNotification` 触发基站 **Paging 寻呼** 并短时缓存首包！）→ 封装 GTP-U 发往 MeNB/SgNB。
3. **上行流向**：基站发来的 GTP-U 解封装出内层 IP 包 → 直接写入 TUN 设备交由操作系统路由转发（Linux 下配合 `iptables MASQUERADE` 或 Windows ICS 即可让商用手机直接访问实验室内网/互联网）。

---

## 6. 1~5 Gbps 跨平台性能优化策略

为了在 **Windows 与 Linux 双平台** 稳定跑出 **1~5 Gbps**（约 90k ~ 450k pps @ 1400B）而不出现抖动与丢包，采取以下针对性工程优化：

| 优化维度 | Linux 实现策略 | Windows 实现策略 |
| :--- | :--- | :--- |
| **零分配热路径** | 预分配固定大小连续内存槽（Packet Slab / `Vec<[u8; 2048]>`），在栈/预分配槽内原地组装外层 GTP-U + 内层 IP/UDP 头与增量校验和，收发路径 **0 `malloc`** | 与 Linux 共享完全相同的零分配 Slab 与原地组装逻辑 |
| **多线程与批量 I/O** | 开启 `SO_REUSEPORT` 绑定多个 RX/TX Worker 线程；使用 `recvmmsg` / `sendmmsg` 批量收发（Batch = 32~64 包），大幅摊薄系统调用开销 | 多 TX Worker 按 Flow 哈希分片独立发包；Socket 缓冲区调优（`SO_SNDBUF`/`SO_RCVBUF` ≥ 32 MB）；接收端支持批量循环排空 + 预留 Registered I/O (RIO) 扩展点 |
| **高精度发包限速（Pacing）** | 令牌桶 + `CLOCK_MONOTONIC` 微秒级混合批发送（每批发送 N 包后短休眠/自旋） | **关键避坑**：启动发包线程时调用 `timeBeginPeriod(1)` 解除 Windows 默认 15.6ms 调度精度限制；对 >100 Mbps 高速流采用 `QueryPerformanceCounter` + 混合自旋（Hybrid Spin-Sleep）微秒级 Pacing，彻底消除脉冲式突刺丢包 |
| **缓存行对齐** | 统计计数器使用 `#[repr(align(64))]` 隔离（`CachePadded<AtomicU64>`），消除多核伪共享（False Sharing） | 共享同一实现 |
| **校验和加速** | 内层 UDP 校验和利用伪头部模板增量计算（仅随 SeqNo / Timestamp 变化做 O(1) 增量更新），避免每包全载荷扫描 | 共享同一实现 |
