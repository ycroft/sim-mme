# MME Simulator 多 Agent 编排状态看板（Orchestration State）

> 本文档由主 Agent（Orchestrator）持续维护，用于跨阶段、跨 Subagent 保持全局上下文、文件所有权边界、验收门禁与 Git 里程碑记录。

## 1. 环境探针记录

| 工具 | 状态 | 版本 / 路径 |
| :--- | :---: | :--- |
| `git` | OK | `2.54.0.windows.1` |
| `rustc` / `cargo` | OK | `1.95.0` |
| `python` / `pip` | OK | `3.13.5` |
| `node` / `npm` | OK | 已安装 |
| `tshark` | 待探测/缺失 | 不在 PATH（若未安装 Wireshark，M0 工具需提供优雅降级与 `pycrate`/内建解码校验） |

---

## 2. 里程碑进度总览

| 里程碑 | 状态 | 目标概要 | Git Commit | 对抗验收结论 |
| :--- | :---: | :--- | :---: | :---: |
| **Design** | DONE | `docs/requirements/` 9 份设计文档 | 初始化提交 | 已通过链接与 Mermaid 校验 |
| **M0** | IN_PROGRESS | Git 仓库 + 12 Crate Workspace 脚手架 + 本地 3GPP KB + 黄金向量 + MCP Server | 待提交 | 待验收 |
| **M1** | PENDING | 跨平台纯 Rust 用户态 SCTP + 3GPP Crypto (Milenage/XOR/EEA0-2/EIA0-2/KDF) + S1AP/NAS 核心编解码 + GTP-U 基础灌包 + `mme-sim-enb` 软件闭环 | - | - |
| **M2** | PENDING | SNOW 3G + ZUC-128 + 完整 4G 信令 + 原生 PCAPNG 导出 | - | - |
| **M3** | PENDING | 5G NSA EN-DC Option 3x + 1~5 Gbps 双模用户面优化 + TUN/Wintun | - | - |
| **M4** | PENDING | 四层故障注入引擎 + REST/WS API + 嵌入式 Web UI + Python `pytest` 自动化工程 | - | - |
| **M5** | PENDING | 高并发压测、Fuzz 加固与发布打包 | - | - |

---

## 3. 当前活动阶段：M0（基建与本地 3GPP 知识库）

### 并行工作流与严格文件所有权（Disjoint Ownership）

| 任务 ID | 负责 Subagent | 文件所有权范围 | 交付清单 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **M0-A** | `rust-builder` (Workspace Architect) | `Cargo.toml`, `crates/**`, `config/mme.toml`, `config/subscribers.csv` | 12 个 Crate 脚手架 + `mme-common` 强类型基础结构（PLMN/IMSI/GUTI/TAI/TEID/Config/Error）+ 单测通过 `cargo test` & `cargo clippy` | PENDING |
| **M0-B** | `kb-engineer` (KB Tools & Dictionaries) | `kb/manifest.yaml`, `kb/dictionaries/**`, `kb/tools/**`, `kb/specs/README.md`, `kb/asn1/README.md` | 规范清单、3GPP R15/R16 核心机器可读字典（S1AP Procedure/IE/Cause、NAS EMM/ESM、QCI）、解析/抽取脚本、SQLite FTS5 索引器与本地 MCP Server (`kb_mcp_server.py`) | PENDING |
| **M0-C** | `kb-engineer` (Crypto & Protocol Vectors) | `kb/vectors/**`, `kb/specs/ts-33.401-summary.md`, `kb/specs/ts-36.413-summary.md`, `kb/specs/ts-24.301-summary.md` | 权威 3GPP 官方加密测试向量（Milenage TS 35.207、AES EEA2/EIA2 TS 33.401、SNOW 3G TS 35.215/35.218、ZUC TS 35.221/35.223）、S1AP/NAS/GTP-U 黄金码流样本及精炼核心条款速查 Markdown | PENDING |
| **M0-VERIFY** | `adversarial-reviewer` | 只读审计全部 M0 产出 + 运行验证命令 | 独立检查 Workspace 编译/测试/Clippy、KB 索引检索、MCP 工具自测、向量格式与数值合规性，输出 PASS/FAIL 报告 | WAITING |

---

## 4. 对抗验收日志（Adversarial Review Log）

（将在每阶段验收后追加记录发现的问题、修复责任与复验结果）
