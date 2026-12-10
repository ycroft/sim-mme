# 07 两层自动化测试工程设计

## 1. 测试总体分层策略

面向真实基站的模拟 MME 同时面临两类验证挑战：
- **自身正确性验证（如何确保模拟 MME 本身不发错包、不崩溃？）**：不能每次改一行 Rust 代码都去占一套真实基站硬件环境。
- **被测真实基站验证（如何用模拟 MME 自动化回归真实基站？）**：需要一套标准化测试工程驱动模拟 MME、联动真实商用手机/测试模组、校验吞吐与异常行为并自动保留排障现场。

因此，项目建立 **两层完整自动化测试体系**：

```mermaid
flowchart TB
    subgraph L1["Layer 1: 模拟 MME 自身 CI 质量保障 (纯软件, Windows & Linux 自动跑)"]
        U1["Rust 单元测试 & 3GPP 安全算法官方向量校验"]
        U2["黄金码流双向回归 (Rust <-> tshark / pycrate)"]
        U3["模糊与属性测试 (proptest / cargo-fuzz 防 panic)"]
        U4["内置虚拟 eNB/UE 全流程软件闭环 (mme-sim-enb)"]
        U5["开源协议栈互操作 CI (Docker srsRAN 4G eNB + UE)"]
    end

    subgraph L2["Layer 2: 面向真实基站的 Python pytest 自动化测试工程 (autotest/)"]
        F1["MMEClient (REST API + WS 实时信令事件断言)"]
        F2["UEController (ADB 手机 / AT 模组 / Mock 抽象)"]
        F3["TrafficValidator (灌包速率/丢包/切换中断校验)"]
        F4["ArtifactCollector (失败自动下载 PCAPNG + 日志 + Allure 报告)"]
    end

    L1 -->|"每次 PR / Commit 自动门禁"| REL["发布可用模拟 MME 版本"]
    REL -->|"驱动实验室真实 4G/5G NSA 基站 (HIL 硬件在环)"| L2
```

---

## 2. Layer 1：模拟 MME 自身 CI 质量保障体系

### 2.1 四级软件自测金字塔

| 测试级别 | 工具与实现方式 | 运行平台与频率 | 门禁标准 |
| :--- | :--- | :--- | :--- |
| **L1-1 单元与向量测试** | `cargo test`；涵盖 `mme-crypto` 全部官方 3GPP 测试向量（Milenage TS 35.207、SNOW 3G TS 35.215、AES TS 33.401、ZUC TS 35.221）、用户态 SCTP 握手/分片/重传状态机、无锁 TEID 路由表并发读写 | Windows + Linux 每次 Commit | 100% 通过，核心安全算法零误差 |
| **L1-2 协议黄金码流交叉验证** | Rust 编码器生成全量 S1AP/NAS/GTP-U 报文 → 调用本机 `tshark -T json` 与 `pycrate` 解码校验关键 IE 字段；反向读取 `kb/vectors/` 黄金 Hex 解码再重编码做 Round-Trip 校验 | Windows + Linux 每次 PR | 零 `Malformed Packet`，Round-Trip 语义 100% 等价 |
| **L1-3 畸形报文 Fuzz / 属性测试** | `proptest` 生成随机截断、越界长度、非法枚举、嵌套深层畸形 SCTP/S1AP/NAS/GTP-U 字节喂给解码器 | Linux CI 每次 PR + 夜间长跑 | 绝对 0 panic、0 死循环、0 OOM |
| **L1-4 内置虚拟 eNB/UE 软件闭环（`mme-sim-enb`）** | 无需真实基站，使用同仓 Rust 编写的轻量虚拟 eNB/SgNB + 虚拟 UE，支持 **In-Memory 通道（无管理员权限毫秒跑完）** 与 **本机真实 SCTP/UDP 环回**，自动化跑通：S1 Setup、Attach+AKA+EEA0~3/EIA0~3、Service Req、TAU、Paging、Dedicated Bearer、X2/S1 HO、**EN-DC Option 3x `E-RAB Modification Indication` 隧道切换**、全套故障注入场景、1 Gbps 本地环回灌包与丢包统计 | Windows + Linux 每次 PR | 全部核心信令与异常场景 100% 通过，执行耗时 < 60s |
| **L1-5 开源协议栈互操作（`srsRAN`）** | Linux Docker Compose 启动 `srsRAN 4G (srsenb + srsue)` 通过 ZeroMQ 虚拟空口连接本模拟 MME（测试真实独立第三方 ASN.1/NAS/SCTP/GTP-U 实现的互操作性） | Linux Nightly / Release CI | 真实第三方 UE 成功入网、鉴权加密通过且 `ping`/`iperf3` 穿通 |

---

## 3. Layer 2：面向真实基站的 Python `pytest` 自动化测试工程（`autotest/`）

### 3.1 工程目录与分层架构

```text
autotest/
├── pyproject.toml                 # pytest, httpx, websockets, pydantic, allure-pytest, pyserial
├── config/
│   ├── lab_env.yaml               # 实验室拓扑配置（MME API 地址、基站信息、UE 序列号/串口、测试卡 IMSI）
│   └── profiles/                  # 灌包模板与预置故障规则集
├── framework/
│   ├── mme_client.py              # REST 控制客户端 + WebSocket 异步事件缓冲与断言引擎
│   ├── ue_controller/
│   │   ├── base.py                # 抽象 UEController 接口（airplane_on/off, wait_registered, get_ip, run_udp_echo）
│   │   ├── adb_driver.py          # Android 商用测试机驱动（ADB 飞行模式、查射频/EN-DC 状态、拉取 logcat）
│   │   ├── at_driver.py           # 4G/5G 工业模组/CPE 驱动（AT+CFUN / AT+CGDCONT / AT+QENG 查 NR 辅站状态）
│   │   └── mock_driver.py         # 联动 mme-sim-enb 的虚拟 UE 驱动（让 pytest 脚本本身也能在无硬件 CI 中干跑验证！）
│   ├── traffic_validator.py       # 灌包启停、速率/丢包/乱序/EN-DC 切换中断断言工具
│   └── artifact_collector.py      # pytest hook：用例开始自动开启 PCAPNG 会话，失败自动下载 PCAPNG + 日志挂入 Allure
└── cases/
    ├── conftest.py                # 会话级/用例级 Fixture（环境清理、故障规则重置、PCAP 自动录制）
    ├── test_01_smoke.py           # S1 建链 + 单 UE 4G 接入 + ICMP/UDP 灌包通断
    ├── test_02_security.py        # 遍历 EEA0/1/2/3 × EIA0/1/2/3、SQN Resync 鉴权同步
    ├── test_03_signaling.py       # Service Request、Idle Release、Paging、TAU、Dedicated Bearer、Reset
    ├── test_04_endc_nsa.py        # 5G NSA EN-DC Option 3x 辅站添加/释放、E-RAB Mod 隧道切换不断流、RestrictDCNR 禁用测试
    ├── test_05_mobility.py        # X2 切换 / S1 切换（双真实基站或衰减器场景）
    ├── test_06_throughput.py      # 4G/5G NSA 下行/上行灌包峰值吞吐（1~5 Gbps）、多 QCI 优先级抢占
    ├── test_07_fault_injection.py # 核心网异常 Cause、畸形 IE、响应超时、SCTP ABORT 后基站自愈恢复
    └── test_08_soak.py            # 长时间反复接入/释放 + 持续灌包烤机稳定性测试
```

### 3.2 测试用例编写范式示例（展示高可读性与零胶水代码）

```python
import pytest

@pytest.mark.endc
@pytest.mark.throughput
def test_endc_option3x_scg_addition_with_dl_traffic(mme, ue, pcap_session):
    """验证 5G NSA 终端入网后触发 EN-DC Option 3x，且下行 800Mbps 灌包在 MeNB->SgNB 切换期间无断流"""
    imsi = ue.imsi

    # 1. 确保本地 HSS 允许该卡使用 EN-DC
    mme.update_subscriber(imsi, allow_endc=True, ue_ambr_dl=2_000_000_000)

    # 2. 控制真实手机关闭飞行模式发起入网
    with mme.capture_events(imsi=imsi) as events:
        ue.disable_airplane_mode()
        events.wait_for_s1ap("InitialContextSetupResponse", timeout=15)
        events.wait_for_nas("AttachComplete", timeout=10)

        # 3. 启动下行 800 Mbps 内置 GTP-U 灌包
        flow = mme.start_traffic_flow(imsi=imsi, ebi=5, rate_mbps=800, payload_size=1360)

        # 4. 等待基站因高流量触发 5G 辅站添加并上报 E-RABModificationIndication
        mod_evt = events.wait_for_s1ap("E-RABModificationIndication", timeout=20)
        assert mod_evt["summary"] is not None

        # 5. 持续灌包 30s 后校验稳态吞吐与丢包率
        stats = mme.sample_traffic_stats(flow.flow_id, duration_sec=30)
        mme.stop_traffic_flow(flow.flow_id)

    assert stats.avg_dl_mbps >= 720.0, f"EN-DC 下行吞吐不达标: {stats.avg_dl_mbps} Mbps"
    assert stats.tunnel_switch_count >= 1, "未检测到 S1-U 隧道向 SgNB 切换"
```

### 3.3 失败现场自动归档与报告体系

在 `conftest.py` 中通过 `pytest_runtest_makereport` Hook 实现**全自动排障闭环**：
1. **用例前置（Setup）**：自动清空历史故障注入规则与残留灌包流，调用 `POST /api/v1/pcap/sessions` 开启以 `<test_node_id>.pcapng` 命名的录制会话。
2. **用例执行**：测试脚本通过 `MMEClient` 执行控制与断言。
3. **用例后置（Teardown）**：
   - 自动停止录制会话；
   - **若用例失败（FAILED / ERROR）**：自动下载 `.pcapng` 文件、截取该用例期间的 MME 结构化信令事件流 JSON、以及 UE 侧关键状态快照（如 `adb dumpsys telephony.registry` 或 `AT+QENG`），全部作为附件挂载到 **Allure / pytest-html 报告**中，测试工程师点开报告即可直接用 Wireshark 打开失败现场！
   - 强制清理该用例注入的故障规则，保证用例间绝对隔离（Zero Cross-Test Pollution）。

### 3.4 用例分级与执行策略

| Tag | 用例范围 | 典型耗时 | 触发时机 |
| :--- | :--- | :---: | :--- |
| `smoke` | S1 建链 + 单 UE 入网 + 基础灌包 | 1~3 分钟 | 基站每日构建版本冒烟 / 手工联调前检查 |
| `signaling` | 全量 4G 信令 + 安全算法遍历 | 10~15 分钟 | 每日夜间回归 |
| `endc` | 5G NSA Option 3x 全套场景 | 10~20 分钟 | 5G NSA 特性回归 |
| `fault` | 故障注入与基站异常恢复 | 15~30 分钟 | 版本转测前健壮性门禁 |
| `throughput` | 1~5 Gbps 峰值灌包与多 QCI 测试 | 10~20 分钟 | 性能基准回归 |
| `soak` | 连续 12~24 小时高频切换/入网+灌包烤机 | 12~24 小时 | 周末稳定性压测 |
