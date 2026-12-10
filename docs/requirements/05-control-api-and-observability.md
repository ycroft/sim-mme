# 05 控制面 API、原生 PCAPNG 与可观测性设计

## 1. 控制与观测设计理念

作为面向真实基站研发调试与自动化测试的核心工具，本系统遵循 **API-First + Wireshark-Native** 设计理念：
1. **一切能力皆可通过 API 编排**：CLI 与嵌入式 Web 控制台均只做 API 的薄客户端，确保 Python `pytest` 自动化测试工程能够 100% 复现人工操作。
2. **开箱即用的协议级排障**：工程师在 Windows/Linux 上无需额外配置 `tcpdump`、Npcap 过滤器或 Wireshark NAS 解密密钥，模拟器原生输出标准 `.pcapng` 文件，双击即可在 Wireshark 中查看完整的 S1AP、明文 NAS 与 GTP-U 交互。

---

## 2. 控制面 HTTP REST API 契约（`/api/v1`）

服务端基于 Rust `axum` 构建，默认监听 `127.0.0.1:8080`（可配置绑定管理网 IP 与可选 Bearer Token 鉴权），遵循统一 JSON 响应格式 `{ "code": 0, "message": "ok", "data": ... }`。

### 2.1 核心接口清单

| 模块 | Method & Path | 功能说明 |
| :--- | :--- | :--- |
| **系统与配置** | `GET /api/v1/health` | 健康检查、版本号、运行平台、传输后端类型（`userspace-sctp` / `lksctp`） |
| | `GET /api/v1/config` | 查看当前生效的 MME / PLMN / 安全优先级 / IP 池配置 |
| | `PATCH /api/v1/config/security` | 运行时动态切换首选 EEA/EIA 算法优先级（用于自动化遍历测试 EEA0/1/2/3 与 EIA0/1/2/3！） |
| **本地 HSS** | `GET /api/v1/subscribers` | 分页/按 IMSI 检索本地 USIM 用户列表 |
| | `PUT /api/v1/subscribers/{imsi}` | 创建或更新单条测试卡（K/OPc/AMF/SQN/APN/UE-AMBR/`allow_endc`） |
| | `POST /api/v1/subscribers/batch` | 批量导入 CSV/JSON 或按号段模板生成测试用户 |
| | `DELETE /api/v1/subscribers/{imsi}` | 删除用户 |
| **基站（eNB）** | `GET /api/v1/enbs` | 查看所有已建链基站状态（Global eNB ID、站名、SCTP 地址、支持 TAC、在线 UE 数） |
| | `POST /api/v1/enbs/{enb_id}/reset` | 主动向指定基站下发 S1AP `Reset`（全站或指定 UE 列表） |
| | `POST /api/v1/enbs/{enb_id}/disconnect` | 主动触发 SCTP `SHUTDOWN` 或 `ABORT`（用于断链恢复测试） |
| **UE 与主动信令** | `GET /api/v1/ues` | 查询所有在线/空闲 UE 上下文（IMSI、GUTI、EMM 状态、UE IP、E-RAB 列表、EN-DC 状态、当前加解密算法） |
| | `GET /api/v1/ues/{imsi}` | 查询单 UE 详细上下文与最近信令历史 |
| | `POST /api/v1/ues/{imsi}/paging` | 主动发起 S1AP `Paging`（可指定 S-TMSI 或 IMSI、CN Domain、自定义 TAI 列表） |
| | `POST /api/v1/ues/{imsi}/detach` | 主动发起网络侧 `Detach Request`（可选 Re-attach Required / Not Required 及自定义 Cause） |
| | `POST /api/v1/ues/{imsi}/bearers` | 主动发起专有承载建立（`E-RAB Setup` + `Activate Dedicated EPS Bearer Context`，可指定 QCI/ARP/GBR/MBR/TFT） |
| | `DELETE /api/v1/ues/{imsi}/bearers/{ebi}` | 主动释放指定承载（`E-RAB Release Command`） |
| | `POST /api/v1/ues/{imsi}/release-context` | 主动下发 `UEContextReleaseCommand`（可自定义 S1AP Cause） |
| **故障注入引擎** | `GET /api/v1/faults` | 列出当前所有故障注入规则及其命中次数 |
| | `POST /api/v1/faults` | 动态注册一条故障注入规则（延迟/丢弃/篡改 IE/畸形字节/SCTP ABORT 等） |
| | `PATCH /api/v1/faults/{rule_id}` | 启停或更新规则 |
| | `DELETE /api/v1/faults` / `/{rule_id}` | 清空全部或删除单条规则（供测试用例 `teardown` 清理环境） |
| **数传灌包引擎** | `GET /api/v1/traffic/flows` | 查看所有活跃/历史灌包流及其秒级吞吐/丢包/乱序/RTT 指标 |
| | `POST /api/v1/traffic/flows` | 启动新的灌包任务（指定目标 UE/E-RAB、码率模式、包长、协议与时长） |
| | `PATCH /api/v1/traffic/flows/{flow_id}` | 运行时平滑调整灌包码率（动态升降速验证基站调度） |
| | `DELETE /api/v1/traffic/flows/{flow_id}` | 停止指定灌包任务并返回最终汇总统计报告 |
| **PCAP 录制** | `POST /api/v1/pcap/sessions` | 开启新的命名录制会话（如绑定当前 pytest 用例名 `test_endc_attach.pcapng`），可选是否录制 GTP-U 采样 |
| | `POST /api/v1/pcap/sessions/{id}/stop` | 停止录制并落盘刷新文件 |
| | `GET /api/v1/pcap/sessions/{id}/download` | 下载 `.pcapng` 文件（供自动化框架用例失败时自动归档） |

---

## 3. WebSocket 实时事件流（`/api/v1/ws/events`）

为满足自动化测试中的**事件等待断言**（如 `wait_for_s1ap("E-RABModificationIndication", timeout=10s)`）与 Web 控制台实时渲染，提供支持订阅过滤的 WebSocket 推送通道：

- **订阅过滤参数**：`?topics=signaling,fsm,traffic,fault&imsi=001010000000001`
- **典型信令事件 JSON 结构**：

```json
{
  "seq": 1042,
  "timestamp_ns": 1733846400123456789,
  "topic": "signaling",
  "direction": "UL",
  "layer": "S1AP+NAS",
  "enb_id": "0x00102",
  "imsi": "001010000000001",
  "mme_ue_s1ap_id": 12,
  "enb_ue_s1ap_id": 45,
  "s1ap_procedure": "E-RABModificationIndication",
  "s1ap_pdu_type": "InitiatingMessage",
  "nas_msg": null,
  "summary": "E-RAB 5 switched to SgNB 192.168.10.52 TEID=0x00ab12cd",
  "fault_applied": [],
  "raw_hex": "0032002b000003..."
}
```

---

## 4. 免抓包原生 PCAPNG 导出引擎（`mme-pcap`）

### 4.1 为什么内建 PCAPNG 写入器极具价值？

- 在 Windows 环境下测试或跑 CI（如内存环回测试、无 Npcap 权限场景）时，常规抓包工具往往抓不到包或漏包。
- 商用 UE 启用 NAS 加密（EEA1/2/3）后，Wireshark 无法直接解密信令中的 NAS 内容，排查 Attach Accept / Dedicated Bearer 参数极其痛苦。

### 4.2 合成封装规范（Wireshark 开箱即看）

`mme-pcap` 纯 Rust 零依赖实现标准 **PCAPNG**（Section Header Block + Interface Description Block + Enhanced Packet Block），在同一 `.pcapng` 文件中定义三个虚拟接口（IDB）：

| Interface ID | Link-Layer Type (DLT) | 承载内容与封装方式 |
| :---: | :--- | :--- |
| **IF 0: `s1-mme`** | `LINKTYPE_ETHERNET (1)` | 将真实收发的 S1AP 字节流合成伪 `Ethernet + IPv4 (真实基站/MME IP) + SCTP (含合法 CRC32c、端口 36412、PPID=18) + S1AP`，Wireshark 零配置自动解析全套 S1AP 与外层 NAS |
| **IF 1: `nas-plain`** | `LINKTYPE_USER0 (147)` 或 `GSMTAP/UDP` 伴随帧 | 在启用 NAS 加密后，将 MME 侧**解密后的明文 NAS PDU**同步写入伴随帧（附带 EPB Comment 注明 `IMSI / Direction / Algo / NAS_COUNT`），排查加密信令不再抓瞎 |
| **IF 2: `s1-u`** | `LINKTYPE_ETHERNET (1)` | 录制 GTP-U 报文（默认支持开关：`all` 全量、`control_only` 仅录 Echo/EndMarker/ErrorInd、`sampled` 按 1/N 采样录制，防止 5 Gbps 灌包写爆磁盘） |

- **性能保护**：使用独立异步落盘线程 + 有界环形缓冲（默认 64 MB）+ 批量刷盘；支持按单文件大小（如 256 MB）自动滚动切分。

---

## 5. Prometheus 指标与结构化日志

### 5.1 Prometheus 指标端点（`GET /metrics`）

| 指标名 | 类型 | 标签 | 用途 |
| :--- | :---: | :--- | :--- |
| `mme_enb_connected` | Gauge | `enb_id` | 当前在线基站数 |
| `mme_ue_active` | Gauge | `state` (`connected`/`idle`/`endc`) | 各状态活跃 UE 数量 |
| `mme_s1ap_messages_total` | Counter | `direction`, `procedure`, `pdu_type` | 各 S1AP 信令收发计数 |
| `mme_s1ap_proc_duration_ms` | Histogram | `procedure` | 控制面信令内部处理时延分布 |
| `mme_fault_hits_total` | Counter | `rule_id`, `action` | 故障注入命中统计 |
| `mme_gtpu_bytes_total` | Counter | `direction`, `mode` (`builtin`/`tun`) | 用户面总吞吐字节 |
| `mme_gtpu_packets_total` | Counter | `direction`, `msg_type` | 用户面收发包数 |
| `mme_traffic_flow_loss_ratio` | Gauge | `flow_id`, `imsi` | 内置灌包实时丢包率 |
| `mme_pcap_dropped_packets_total` | Counter | `interface` | PCAP 队列背压丢弃计数（监控磁盘瓶颈） |

### 5.2 结构化日志

基于 `tracing` + `tracing-subscriber` 输出：
- 终端支持人类可读彩色格式（带 `[eNB=0x102][IMSI=00101..][UE=12]` 强关联 Span 上下文）。
- 文件支持 JSON Lines（`.jsonl`）滚动输出，便于 CI 归档与脚本检索。

---

## 6. CLI 与嵌入式轻量 Web 控制台

### 6.1 CLI 子命令设计（`mme-sim`）

```text
mme-sim run --config config/mme.toml [--web-ui] [--pcap-dir ./pcaps]
mme-sim sim-enb --mme 127.0.0.1:36412 --ues 10 --scenario endc-attach-traffic
mme-sim check-config --config config/mme.toml
mme-sim hss generate --start-imsi 001010000000001 --count 1000 --out subscribers.csv
mme-sim codec decode --layer s1ap --hex <HEX_STRING>
```

### 6.2 嵌入式轻量 Web 控制台（可选开关，默认单二进制内嵌）

前端采用极简静态 SPA（编译产物经 `rust-embed` 打入 `mme-api` 单二进制，无 Node.js 运行时依赖），聚焦测试现场高频操作：
1. **全局概览页**：在线 eNB 列表、在线 UE 列表（直观高亮 4G/EN-DC 状态、分配 IP、当前 EEA/EIA 算法）。
2. **实时信令流视图**：基于 WebSocket 实时滚动展示 S1AP/NAS 交互时间线，点击展开字段摘要与原始 Hex，支持一键下载当前 `.pcapng`。
3. **灌包控制台**：勾选目标 UE/E-RAB，一键启停 CBR/满速灌包并展示实时 DL/UL 吞吐与丢包率折线图。
4. **故障注入开关面板**：可视化查看、启停或快速加载预置异常模板（如"拒绝 EN-DC"、"鉴权 MAC 错误"、"延迟 InitialContextSetup 2s"）。
