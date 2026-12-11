# AGENTS.md — `mme-simulator` 项目上下文与协作指南

> 本文档面向后续接手本仓库的 AI Agent 与研发工程师，浓缩了项目的**起因与演进史、整体架构、工程红线（含踩坑复盘）以及一键验证与上手命令**，帮助你 3 分钟进入高效开发状态。

---

## 1. 项目起因与诞生过程

### 为什么做这个项目？
在真实 **4G LTE eNodeB** 与 **5G NSA（EN-DC Option 3x）** 基站的研发联调、异常容错测试和峰值吞吐压测中，传统商用核心网或开源全套 EPC（如 Open5GS）存在四大痛点：
1. **强绑定 Linux 与多网元重部署**：依赖 Linux `lksctp`、MongoDB 和多进程网元，无法在工程师日常使用的 **Windows** 电脑上直接对接真实基站。
2. **协议黑盒、难造负向用例**：正常核心网无法精准篡改 S1AP/NAS 指定 IE、构造任意 Cause、延迟/丢包或注入畸形字节来测基站容错。
3. **数传灌包链路长**：依赖外部 `iperf3` 与复杂路由/NAT，难以按 UE/E-RAB/QCI 精准打流和观测 EN-DC 隧道热切时延。
4. **3GPP 协议极易产生 AI 幻觉**：TS 36.413 APER 位对齐、TS 24.301 IE 位图、TS 33.401 安全算法细节繁杂，无本地真源极易写错。

因此，本项目决定用 **Rust + 3GPP R15/R16** 从零打造一个**单二进制、严格跨平台（Windows + Linux）、一体化轻量 EPC（MME + 内置 SGW/PGW-U + 本地 HSS）**，并同步建设**本地 3GPP 知识库（`kb/` + MCP Server）**、**内置中文/英文双主题 Web 网管**与**两层自动化测试工程（`autotest/` + `scripts/`）**。

### 演进里程碑（Git 提交脉络）
本项目采用**先需求访谈与模块化设计 → 再多 Agent 隔离并行开发 → 每阶段独立对抗验收（含 Wireshark `tshark 5.0.0` 第三方验真）**的方式演进：

| Commit | 里程碑 | 核心产出 |
| :--- | :--- | :--- |
| `eb252d8` | **Design** | `docs/requirements/` 9 份完整需求与架构设计文档（需求访谈锁定 10 项核心边界） |
| `30a41de` | **M0** | 12-Crate Rust Workspace、`mme-common` 强类型基础库、本地 3GPP 知识库 `kb/`（441 FTS5 索引文档 / 49 组数学校验黄金向量 / MCP Server） |
| `0fb29e0` | **M1 + M2 Core** | 全套纯 Rust 3GPP 安全算法（Milenage/XOR/KDF/EEA0-3/EIA0-3 含 SNOW 3G & ZUC）、纯 Rust 用户态 SCTP、S1AP APER、NAS EMM/ESM、GTP-U 无锁路由与内置灌包、原生 PCAPNG、四层故障注入、`mme-core` 与虚拟基站 `mme-sim-enb` |
| `433dd46` | **M3 + M4 + `tshark`** | `mme-api`（REST/WS/Prometheus + 嵌入式 Web UI）、`mme-cli` 运行时、跨平台 TUN HAL、`autotest/` Python `pytest` 工程及 `scripts/tshark_cross_verify.py` 第三方验真 |
| `8c162b7` | **Phase 2 (M2.5 + Win + M5)** | 补齐全部 **52 项 S1AP PDU**（专有承载、双站 S1 切换、ContextMod、ConfigUpdate、Overload、SecondaryRAT）；落地 Windows 真机 **Npcap 1.89 L2** 与 **Wintun** 接入层；Windows release 灌包实测 **8.85 Gbps**；6-Crate `proptest` Fuzz（102,000 样本零 panic）；**32 eNB / 2,048 UE** 压测（5,849 CAPS 零泄漏） |
| `cf2e6e9` | **Web UI i18n & Theme** | Web 控制台全面中文化（`web/i18n.js` 249 条 `zh-CN`/`en-US` 对称键）+ Dark/Light 双主题（WCAG AA 对比度 + Canvas 曲线自适应重绘） |
| `daa06c9` | **Windows 鲁棒性加固** | 修复 Windows `WSAECONNRESET (10054)` 导致 `UdpEncapCarrier` 与服务端 Demux 误退出的致命问题 |
| `48a5d80` | **全链路系统测试与整改** | 建立 `docs/testing/` 系统测试设计与报告 + 2 套真机系统测试脚本，实机挖出并修复 10 个核心缺陷（断链僵尸清理、重连竞态防覆写、`sim-enb` 全 10 项下行交互应答、灌包流回收、双站 GTP-U IP 隔离、心跳配置、`ApiJson` 错误体等），终审 **28/28 真机用例 + 237/237 Rust 测试全绿** |

---

## 2. 仓库结构与系统架构

### 总体架构分层
- **控制面与用户面物理隔离**：控制面跑在 `tokio` 异步运行时（`mme-core` / `mme-api` / `mme-pcap`）；高吞吐用户面（`mme-gtpu`）使用 `ArcSwap` 无锁 TEID 路由表 + 独立 OS 线程工作池 + Windows `timeBeginPeriod(1)` 微秒级混合自旋 Pacing，避免满载灌包阻塞信令。
- **跨平台传输 HAL（`mme-transport`）**：上层只面对 `SctpListener` / `SctpAssociation` / `TunDevice` Trait；底层通过 `IpPacketCarrier` 切换 `MemoryCarrier`（CI 内存环回）、`UdpEncapCarrier`（RFC 6951 免提权本机联调）、`RawSocketCarrier`（`IPPROTO_SCTP=132`）和 **`NpcapCarrier`**（Windows 推荐实网方案：动态加载 `wpcap.dll`，在 L2 层以独立虚拟业务 IP + ARP Responder 收发 SCTP，彻底绕开 Windows 内核的 `ICMP Protocol Unreachable`）。

### 目录地图

```text
mme-simulator/
├── AGENTS.md                          # 本文件：Agent 快速上手指南
├── Cargo.toml                         # 12-Crate Rust Workspace 根配置
├── config/
│   ├── mme.toml                       # 主配置（PLMN、心跳默认 5000ms×3、安全优先级、UE IP 池等）
│   └── subscribers.csv                # 本地 HSS 测试 USIM（含 Milenage 与 XOR 示例卡）
├── crates/
│   ├── mme-common/                    # 3GPP 强类型（PLMN TBCD/IMSI/TAI/ECGI/GUTI/TEID/EBI/QCI）、配置与用户库
│   ├── mme-crypto/                    # 纯 Rust Milenage/XOR/TS 33.401 KDF/EEA0-3/EIA0-3（含 SNOW 3G & ZUC-128）
│   ├── mme-transport/                 # 纯 Rust RFC 4960 用户态 SCTP、L2/VLAN/ARP、Windows Npcap/Wintun、Linux lksctp 门控
│   ├── mme-s1ap/                      # 纯 Rust ITU-T X.691 APER 编解码 + 52 项 TS 36.413 PDU + Raw IE 故障钩子
│   ├── mme-nas/                       # TS 24.301/24.008 EMM/ESM 编解码 + 全 16 组 Encrypt-then-MAC 安全信封
│   ├── mme-gtpu/                      # TS 29.281 GTPv1-U、无锁 TEID 路由表、EN-DC 热切/EndMarker、内置高吞吐灌包与 TUN 桥接
│   ├── mme-fault/                     # 四层可编程故障注入引擎（Drop/Delay/Cause/IE篡改/字节损坏/SCTP ABORT/BadMAC）
│   ├── mme-pcap/                      # 零依赖三接口 PCAPNG 实时合成（IF0 s1-mme / IF1 明文 nas-plain / IF2 s1-u）
│   ├── mme-core/                      # eNB/UE/E-RAB 状态机、双站 S1/X2 切换、EN-DC Option 3x、本地 HSS、IP 池、事件广播
│   ├── mme-api/                       # Axum /api/v1 REST（ApiJson）、WebSocket 事件流、Prometheus /metrics、内嵌 Web UI
│   ├── mme-sim-enb/                   # 协议级虚拟 MeNB/SgNB + 虚拟 USIM UE 仿真器（走真实 SCTP/UDP）
│   └── mme-cli/                       # 主二进制 `mme-sim`（run/sim-enb/check-config/hss/codec/list-adapters/dump-tshark-matrix）
├── web/                               # 嵌入式轻量 Web 控制台（index.html / style.css / i18n.js / app.js）
├── kb/                                # 本地 3GPP 协议真源知识库（specs/asn1/dictionaries/vectors/tools + kb_mcp_server.py）
├── autotest/                          # 面向真实基站的 Python pytest 自动化测试工程（MmeClient/ADB/AT/Mock/41 用例）
├── scripts/
│   ├── run_all_tests.py               # 一键全量测试与 CI 门禁入口（串行覆盖全 10 类测试 + 可选吞吐基准）
│   ├── tshark_cross_verify.py         # Wireshark tshark 5.0.0 第三方标准交叉验真脚本
│   ├── system_test_webui_api.py       # 23 项网管与全功能真机系统测试脚本
│   └── system_test_chaos.py           # 5 项强杀混沌与生命周期系统测试脚本
└── docs/
    ├── requirements/                  # 9 份完整需求与架构设计基线（从 README.md 读起）
    ├── orchestration/STATE.md         # 历史阶段编排与验收状态看板
    └── testing/                       # 系统测试设计、缺陷台账与最终测试报告
```

### 必读核心文档
- 设计总索引：[docs/requirements/README.md](./docs/requirements/README.md)
- 架构与跨平台传输：[docs/requirements/02-system-architecture.md](./docs/requirements/02-system-architecture.md)
- 3GPP 协议与状态机：[docs/requirements/03-3gpp-protocol-and-fsm.md](./docs/requirements/03-3gpp-protocol-and-fsm.md)
- 系统测试报告与踩坑汇总：[docs/testing/SYSTEM_TEST_REPORT.md](./docs/testing/SYSTEM_TEST_REPORT.md)

---

## 3. 给后来 Agent 的工程红线与避坑指南

以下每一条都来自本项目真实抓到的 Bug，**改动对应模块时必须严格遵守**：

1. **协议编解码严禁只靠自编自解，必须过 `tshark` 第三方标准验真**
   - 历史上我们曾踩过两个“自编自解 100% 通过、但被 Wireshark 5.0.0 当场抓包”的对称性缺陷：`RestrictDCNR` 误编在 bit 1 (`0x01`) 而非 TS 24.301 bit 6 (`0x20`)；SCTP 尾 TLV 填充误计入 `Chunk Length` 违反 RFC 4960 §3.2.1。
   - **规则**：修改 `mme-s1ap`、`mme-nas`、`mme-gtpu`、`mme-transport` 或 `mme-pcap` 后，务必查证 `kb/`（字典/向量/MCP），并运行 `mme-sim dump-tshark-matrix` + `python scripts/tshark_cross_verify.py` 验证零 `Malformed`。
   - **注意**：`tshark` 校验加密 NAS 时必须保留 `-o nas-eps.null_decipher:FALSE`，否则 Wireshark 默认启发式会把 AES-CTR 随机密文当空加密解析产生 12.5% 误报。

2. **生产代码零 panic & 严格 `unsafe` 边界**
   - 所有 `crates/*/src/**/*.rs` 非测试代码**禁止** `.unwrap()`、`.expect()`、`panic!()`、`todo!()`；所有外部报文字节切片必须做边界检查并返回 `thiserror` 类型化错误。
   - `unsafe` 仅允许存在于 Windows FFI（`npcap.rs`、`tun.rs`、`pacer.rs`、`WSAIoctl`）与 `socket2` `MaybeUninit` 中，且必须附 `// SAFETY:` 注释并在 `Drop` 中先关闭句柄再卸载 DLL。
   - 所有 Linux 专有代码必须严格包裹在 `#[cfg(target_os = "linux")]` 内；Windows 编译不得泄漏任何 Linux 符号。

3. **Windows 平台特坑提示**
   - **Shell 语法**：Windows PowerShell 5.1 不支持 `&&` / `||`，请用 `;` 并检查 `$LASTEXITCODE`。
   - **UDP `WSAECONNRESET (10054)`**：任何新建的 Windows UDP 收包循环都必须屏蔽 `SIO_UDP_CONNRESET` 并忽略 `ErrorKind::ConnectionReset`，绝不能因单个对端关闭端口而退出服务端循环。
   - **运行中 `.exe` 文件锁**：如果本地正在运行 `target\release\mme-sim.exe`，再执行 `cargo run --release` 会报 `os error 5 (拒绝访问)`；启动第二个客户端请直接调用 `.\target\release\mme-sim.exe ...`，或在开发/测试时使用 debug profile。

4. **生命周期、API 与 Web UI 铁律**
   - **防旧链覆写竞态**：`mme-core` 中任何基站断链清理必须校验 `handle.assoc_id == my_assoc_id`，且清理 UE/承载时一律经由 `remove_tunnel_and_flows()`，确保 UE IP、GTP-U 隧道与活跃灌包流同步归零。
   - **REST API 错误体统一**：`mme-api` 所有 JSON 请求必须使用 `ApiJson<T>` / `OptionalApiJson<T>`（禁止直接用裸 `axum::Json<T>`），保证所有 4xx 均返回 `{ code, message, data: null }` JSON。
   - **Web UI 多语言与主题**：`web/i18n.js` 必须保持 `zh-CN` 与 `en-US` 键与 `{var}` 100% 对称、后端状态枚举值与 `i18n.js` 键名严格一致；**禁止**在 JS 动态接管的 DOM 节点（如 `#sig-detail-json`、`#sys-meta`、`#btn-sig-pause`、`#ws-dot`）上挂静态 `data-i18n`；`web/style.css` 主题变量块外禁止写死颜色值。

---

## 4. 快速上手与回归验证命令

### 一键完整回归门禁（修改代码后推荐执行）
```powershell
# 一键全量 CI 门禁（自动按序执行 Rust 237 用例/Clippy/lksctp + Wireshark tshark 5.0.0 + KB/MCP + pytest + Web JS/i18n + 28 项真机系统测试）
python scripts/run_all_tests.py

# 常用选项：
python scripts/run_all_tests.py --list                              # 查看全部 11 个测试套件
python scripts/run_all_tests.py --fast                              # 快速 PR 门禁（跳过 2 套 ~60s 活体系统测试）
python scripts/run_all_tests.py --only rust-test,tshark-verify      # 仅运行指定套件
python scripts/run_all_tests.py --include-bench --json-report ci.json  # 附加 release 灌包基准并输出 JSON 报告
```

如需单独分步执行各项检查：
```powershell
# 1. 全量 Rust 单元测试 + 6-Crate proptest Fuzz + 双站 E2E + 32 eNB/2048 UE 压测（237+ 用例）
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo check -p mme-transport --features lksctp --all-targets

# 2. Wireshark tshark 5.0.0 全 52 项 S1AP PDU + NAS + GTP-U + SCTP + 3 接口 PCAPNG 对抗验真
cargo run -p mme-cli -- dump-tshark-matrix --out $env:TEMP\m.json --pcap-out $env:TEMP\e.pcapng
python scripts/tshark_cross_verify.py --vectors-json $env:TEMP\m.json --pcap $env:TEMP\e.pcapng --check-mcp

# 3. 28 项真机全链路系统测试（23 项网管全功能 + 5 项强杀混沌；请勿同时并行执行，避免默认 127.0.0.2 端口冲突）
cargo build -p mme-cli
python scripts/system_test_webui_api.py
python scripts/system_test_chaos.py

# 4. 本地 3GPP KB、Python autotest 与前端 JS 语法检查
python -m unittest kb/tools/test_kb_tools.py -v
python kb/tools/kb_mcp_server.py --self-test
pytest autotest/cases/test_00_framework_unit.py -v
node --check web/i18n.js; node --check web/app.js
```

### 本地交互式启动体验（Web 网管 + 虚拟基站/终端）
```powershell
# 窗口 1：启动模拟 MME + 中文/英文双主题 Web 控制台（http://127.0.0.1:8080/）
cargo run --release -p mme-cli -- run --config config/mme.toml --sctp-backend udp-encap --s1mme-bind 127.0.0.1:36412 --s1u-bind 127.0.0.1:2152 --api-bind 127.0.0.1:8080 --web-ui true

# 窗口 2：直接运行已编译二进制启动虚拟基站 + EN-DC 终端（保持在线 5 分钟，实时响应网页所有按钮与灌包）
.\target\release\mme-sim.exe sim-enb --mme 127.0.0.1:36412 --mme-gtpu-port 2152 --imsi 001010000000001 --scenario endc --traffic-ms 300000

# 查看 Windows 本机 Npcap 物理网卡（直连真实基站用）
.\target\release\mme-sim.exe list-adapters

# 本机 release 高吞吐灌包基准（实测 1.0 Gbps CBR 精准限速 / 5.64 Gbps 单流 / 8.85 Gbps 4 隧道聚合）
cargo run --release -p mme-gtpu --example gtpu_bench
```

---

## 5. 当前完成度与后续待办

- **已完成（全部通过独立对抗验收）**：设计文档、M0 本地 3GPP 知识库与 MCP、M1~M4 全部 12 Crate 核心协议栈/安全/EN-DC/故障注入/PCAPNG/REST+WS+Web UI（中英双语+明暗双主题）/`autotest` 框架、Windows Npcap L2 & Wintun 接入层、M5 软件压测/Fuzz/性能优化，以及 28/28 真机全链路系统测试。
- **尚未执行（依赖实验室物理硬件）**：
  1. Windows（Npcap L2 虚拟业务 IP）直连**真实 4G eNodeB / 5G NSA 基站 + 商用手机实卡**首呼联调、1~5 Gbps 实网空口灌包、`autotest` 实网回归及 24 小时烤机。
  2. Linux 实网环境按需补齐 `crates/mme-transport/src/sctp/lksctp.rs` 原生内核 `cmsg` 绑定与 `/dev/net/tun` 实机联调。
  3. 可选小增强：`mme_common::SctpBackend` 增加 `UserspaceUdpEncap` 枚举变体优化 `/api/v1/health` 展示；`autotest/framework/mme_client.py` 补充 `modify_bearer` / `modify_context` / `config_update` / `overload` 便捷封装方法。
