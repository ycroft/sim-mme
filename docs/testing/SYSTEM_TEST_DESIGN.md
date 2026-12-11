# 模拟 MME 与 Web 网管全链路系统测试设计（System Test Design）

> **文档目的**：围绕“**Web 网管控制台 → HTTP REST / WebSocket / Prometheus → MME 核心网控制面（S1AP/NAS/HSS/故障注入/PCAPNG） → S1-U 双模用户面与灌包引擎 → SCTP 传输层 → 模拟基站/终端（eNB/SgNB/UE）**”整条业务链路，建立可执行的端到端系统测试用例矩阵，系统性暴露功能盲区、前后端契约偏差、异常断链残留及健壮性缺陷。

---

## 1. 被测系统全链路架构与测试边界

```mermaid
flowchart LR
    UI["Web 网管控制台<br/>(index.html / app.js / i18n.js / style.css)"] <-->|"HTTP REST / WS"| API["mme-api<br/>(/api/v1/* + /metrics)"]
    API <--> CORE["mme-core<br/>(FSM / HSS / IP池 / 故障 / PCAP)"]
    CORE <--> GTPU["mme-gtpu<br/>(无锁TEID表 / 灌包引擎 / 镜像)"]
    CORE <--> SCTP["mme-transport<br/>(Userspace SCTP / UDP-Encap / Npcap)"]
    SCTP <-->|"S1-MME"| ENB["sim-enb<br/>(虚拟 MeNB / SgNB / USIM UE)"]
    GTPU <-->|"S1-U GTP-U"| ENB
    CORE -.->|"PCAPNG"| TSHARK["Wireshark tshark 5.0.0<br/>第三方标准验真"]
```

### 测试原则
1. **真进程真链路优先**：所有系统用例均针对**真实编译运行的 `mme-sim.exe run`** 与**真实运行的 `mme-sim.exe sim-enb`**（及双站/多端并发）执行，禁止用 Mock 替代核心链路。
2. **UI 动作 100% 映射实测**：逐一核对 `web/app.js` 发起的每一条 `fetch()` 与 `WebSocket` 报文，验证“点击按钮 → API 请求体 → 后端处理 → 线上信令交互 → 终端响应 → 状态回流到 UI”完整闭环，而非仅检查 HTTP 200。
3. **混沌与异常必测**：覆盖基站进程被强杀（`SIGKILL`/`TerminateProcess`）、灌包中途断链、同 eNB ID/IMSI 立刻重连、非法表单输入、故障规则命中与清理后恢复。
4. **第三方协议兜底**：系统测试期间通过网管 API 录制的真实 `.pcapng` 文件，必须下载后喂给本机 **Wireshark `tshark 5.0.0`** 校验零 `Malformed Packet`。

---

## 2. 全链路系统测试用例矩阵

### 2.1 域 A：Web 网管静态资源、多语言与双主题（UI-01 ~ UI-05）

| 用例 ID | 测试项 | 验证点 | 优先级 |
| :--- | :--- | :--- | :---: |
| **ST-UI-01** | 单二进制资源加载 | `GET /`、`/assets/i18n.js`、`/assets/app.js`、`/assets/style.css` 返回 200 与正确 `Content-Type`；关闭 `--web-ui false` 时均返回 404 | P0 |
| **ST-UI-02** | 多语言键与状态映射完整性 | `zh-CN`/`en-US` 全部 249 键对称；后端全部枚举值（`EnbState`、`EmmState`、`PcapGtpuMode`）无未翻译回退 | P0 |
| **ST-UI-03** | Web UI 所有 `fetch()` 路由对齐检查 | 静态+动态比对 `web/app.js` 调用的所有 `/api/v1/*` 路径、HTTP Method 和 JSON 请求体结构与 `mme-api` 100% 匹配，无 404/405/422 | P0 |
| **ST-UI-04** | WebSocket 实时推送与筛选 | 连接 `/api/v1/ws/events?topics=signaling,fsm,traffic,fault` 在基站建链/入网/灌包/故障命中时实时收到完整 JSON 事件 | P0 |
| **ST-UI-05** | Prometheus `/metrics` 指标一致性 | 对比 `/metrics` 数值与 `/api/v1/enbs`、`/api/v1/ues`、`/api/v1/traffic/flows`、`/api/v1/faults` 实时一致 | P1 |

### 2.2 域 B：网管核心控制面操作全闭环（CP-01 ~ CP-11）

| 用例 ID | 测试项 | 操作链路（模拟网管点击 → MME → 模拟基站/终端） | 预期闭环结果 | 优先级 |
| :--- | :--- | :--- | :--- | :---: |
| **ST-CP-01** | 本地 HSS 用户 CRUD | 网管表单 `PUT /api/v1/subscribers/{imsi}` 新增 Milenage 与 XOR 用户 → `GET` 列表可见 → 新 IMSI 真接入 → `DELETE` 清理 | 新增/查询/接入/删除全链路生效，非法十六进制 K/OPc 返回清晰 4xx 错误 | P0 |
| **ST-CP-02** | 安全算法优先级热切换 | 网管点击 `PATCH /api/v1/config/security` 依次切为 `EEA1/EIA1 (SNOW 3G)`、`EEA3/EIA3 (ZUC)`、`EEA0/EIA0`、`EEA2/EIA2` → 终端接入 | `GET /api/v1/ues/{imsi}` 显示协商出的算法与配置一致，入网成功 | P0 |
| **ST-CP-03** | 4G 接入与 5G NSA EN-DC | `sim-enb --scenario endc` 建链接入 → 触发 `E-RABModificationIndication` | 网管 `GET /api/v1/enbs`、`GET /api/v1/ues` 显示基站 `operational`、UE `registered_connected`、`is_endc_sgnb=true`、IP 正常分配 | P0 |
| **ST-CP-04** | 网管一键 `+ 专有承载`（QCI 1/5/9） | 在线期间网管发 `POST /api/v1/ues/{imsi}/bearers` → MME 发 `ERabSetupRequest` → **`sim-enb` 实时响应 `ERabSetupResponse` + `ActivateDedicatedEpsBearerContextAccept`** | UE 承载列表新增 `ebi=6 (QCI 1)`，GTP-U 隧道表新增 1 条隧道，且可直接对 `ebi=6` 发起灌包！ | P0 |
| **ST-CP-05** | 专有承载修改与释放 | 网管发 `PATCH /api/v1/ues/{imsi}/bearers/6` → `DELETE /api/v1/ues/{imsi}/bearers/6` → `sim-enb` 实时响应 `ERabModifyResponse` / `ERabReleaseResponse` | 承载 QoS 更新，释放后 `ebi=6` 从 UE 与 GTP-U 隧道表彻底移除 | P1 |
| **ST-CP-06** | 网管一键 `上下文释放` → `寻呼` → `Service Request` | 在线期间网管点 `POST /api/v1/ues/{imsi}/release-context` → `sim-enb` 回复 `UEContextReleaseComplete` → UE 变 `registered_idle` → 网管点 `POST /api/v1/ues/{imsi}/paging` → `sim-enb` 收到 `Paging` 自动发起 `ServiceRequest` | 完整走通 Connected → Idle → Paging → Connected 全闭环！ | P0 |
| **ST-CP-07** | 网管一键 `去附着 (MT Detach)` | 在线期间网管点 `POST /api/v1/ues/{imsi}/detach` → `sim-enb` 回复 `DetachAccept` + `UEContextReleaseComplete` | UE 变 `deregistered`，IP 与 GTP-U 隧道归零释放 | P0 |
| **ST-CP-08** | 网管一键 `S1 复位 (Reset)` | 在线期间网管点 `POST /api/v1/enbs/{id}/reset` → `sim-enb` 回复 `ResetAcknowledge` | 该基站下 UE 上下文与隧道全部干净清理，基站保持 `operational` 并可立即重新接入 UE | P0 |
| **ST-CP-09** | 网管一键 `优雅断开` 与 `强制中断` | `POST /api/v1/enbs/{id}/disconnect` (`abort=false` / `abort=true`) | SCTP 链路立即断开，基站状态变 `disconnected`（或从活跃列表移除），**关联的 UE 上下文、UE IP 与 GTP-U 隧道同步清理无僵尸残留！** | P0 |
| **ST-CP-10** | 基站配置更新 / 过载控制 / 上下文修改 | `POST /enbs/{id}/config-update`、`POST /enbs/{id}/overload`、`POST /ues/{imsi}/modify-context` → `sim-enb` 实时应答 | 全套控制面操作正常收发 Ack/Response，WS 事件流可见 | P1 |
| **ST-CP-11** | 双基站 S1 切换与 X2 切换 | `e2e_loopback` + `e2e_phase2` 回归验证双站切换、End Marker 与目标站无缝接管 | 源站收 End Marker、目标站收 G-PDU、UE 不被源站 Release 误置 Idle | P1 |

### 2.3 域 C：S1-U 灌包引擎与实时遥测（UP-01 ~ UP-05）

| 用例 ID | 测试项 | 验证点 | 优先级 |
| :--- | :--- | :--- | :---: |
| **ST-UP-01** | 网管启停 CBR 灌包 + 回环统计 | `POST /api/v1/traffic/flows`（10 Mbps CBR + `echo_loopback=true`）对在线 `sim-enb` 发流 → 轮询/WS 获取 `dl_bps`/`ul_bps`/`lost_packets`/`avg_rtt_us` → `DELETE` 停止 | 实测 `tx_packets > 0`、`rx_packets > 0`、丢包率 ≈ 0%、WS 每秒推送非零 `traffic` 遥测 | P0 |
| **ST-UP-02** | 运行时行内动态调速（`PATCH`） | 灌包运行中执行 `PATCH /api/v1/traffic/flows/{id}` 从 5 Mbps 调至 50 Mbps 再调回 10 Mbps | 无需停流即可平滑变速，实测吞吐随目标码率上升/下降 | P0 |
| **ST-UP-03** | EN-DC 隧道热切期间灌包不断流 | 在 4G MeNB 建链后立即启动灌包，随后 `sim-enb` 触发 EN-DC Option 3x 切至 SgNB | 灌包流持续运行，`tunnel_switches >= 1`，MeNB 收到 `EndMarker`，SgNB 立即接棒回环 | P0 |
| **ST-UP-04** | Burst / MaxRate / ICMP 协议模式 | 验证 `burst`、`max_rate`、`icmp_echo` 模式启动、统计与停止均正常无崩溃 | 全模式正常收发与清理 | P1 |
| **ST-UP-05** | 停止流 / UE 离线时灌包自动收敛 | UE 去附着或基站强杀断链时，针对该 UE 的灌包流不应导致崩溃或无限堆积，应可正常停止/自动清理 | 零报错崩溃、资源干净释放 | P0 |

### 2.4 域 D：故障注入、原生 PCAPNG 与 `tshark 5.0.0`（FI-01 ~ FI-04）

| 用例 ID | 测试项 | 验证点 | 优先级 |
| :--- | :--- | :--- | :---: |
| **ST-FI-01** | 全部预置故障模板真生效 | 通过网管同款 JSON 下发 `auth_bad_mac`、`delay_ms`、`drop`、`replace_s1ap_cause`、`inject_unknown_ie` → 用真实 `sim-enb` 触发 | 精准命中（`applied_hits == 1`）、行为符合预期（如鉴权失败、实测延迟、超时丢包） | P0 |
| **ST-FI-02** | `nth_hit` 自动恢复与一键清空 | 设置 `nth_hit: 1..=1`，第 1 次接入失败，第 2 次接入自动成功；`DELETE /api/v1/faults` 后彻底恢复 | 命中计数精确，零规则残留 | P0 |
| **ST-FI-03** | 全链路 PCAPNG 录制 + 下载 + `tshark 5.0.0` | 网管 `POST /api/v1/pcap/sessions` (`gtpu_mode=all`) → 完整跑接入+专有承载+EN-DC+灌包+释放 → `stop` → `download` → `tshark_cross_verify.py` | 三接口（`s1-mme`/`nas-plain`/`s1-u`）全部有帧，**Wireshark 5.0.0 零 `Malformed`** | P0 |
| **ST-FI-04** | 异常输入边界防护 | 向 API 提交不存在的 IMSI/eNB/Flow/PCAP ID、非法 hex、超界 QCI/EBI、恶意 JSON | 全部返回 400/404/422 标准 `{code, message, data}` 响应，服务端零 panic、零 500 | P1 |

### 2.5 域 E：混沌、强杀与高可靠稳定性（CH-01 ~ CH-05）

| 用例 ID | 测试项 | 验证点 | 优先级 |
| :--- | :--- | :--- | :---: |
| **ST-CH-01** | **基站进程被强杀（无 SHUTDOWN）** | `sim-enb` 接入并正在灌包时直接 `kill()` 强杀进程 | 1) MME 主进程与 Web API **绝对不退出**；2) 在可配置的心跳超时（实验室默认优化为合理时长如 `5s × 3 = 15s`，而非 150s！）内自动将基站标记 `disconnected`；3) **关联 UE、UE IP、GTP-U 隧道与失效灌包任务全部自动回收，零僵尸残留！** | P0 |
| **ST-CH-02** | **强杀后立刻用同 eNB ID & 同 IMSI 重连** | 强杀 `sim-enb` 后不等心跳超时，1 秒内立刻启动新 `sim-enb`（同 `enb_id=0x00102`、同 `imsi=001010000000001`）重连 | 新建链与新入网立刻成功，旧孤儿连接/旧隧道被干净替换，无双份重复 UE 或 IP 泄漏！ | P0 |
| **ST-CH-03** | 多基站并存单站故障隔离 | 同时连接 eNB #1 与 eNB #2，强杀或 `Abort` eNB #1 | eNB #2 及其 UE 灌包完全不受影响，持续稳定收发 | P0 |
| **ST-CH-04** | 心跳超时参数可配置性 | 检查 `config/mme.toml` 是否支持配置 SCTP `heartbeat_interval_ms` / `max_heartbeat_missed` | 实验室场景可快速感知断链（如 15s），实网可调回 30s×5 | P1 |
| **ST-CH-05** | 连续多轮接入/强杀/重连循环压力 | 连续 5 轮“接入 → 灌包 → 强杀 → 立刻重连”循环 | 最终活跃 UE、IP 池、GTP-U 隧道与 API 响应完全一致无泄漏 | P1 |
