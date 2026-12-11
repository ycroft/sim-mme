# 全链路系统测试与整改编排看板（Test Orchestration Plan）

> 本文档由主 Agent（Orchestrator）全程维护，记录了本次围绕“Web 网管 → 控制面 API → MME 核心网 → S1-U 用户面 → SCTP → 模拟基站/终端”全链路的系统测试编排、缺陷收敛与最终复测闭环。

## 1. 阶段进度（全部 DONE）

| 阶段 | 状态 | 说明 |
| :--- | :---: | :--- |
| 阶段 1：测试设计与编排 | **DONE** | [SYSTEM_TEST_DESIGN.md](./SYSTEM_TEST_DESIGN.md)（5 大域 30 项端到端用例）与本看板 |
| 阶段 2：并行真机系统测试（首轮） | **DONE** | `ST-T1`（23 用例：15 PASS / 8 FAIL）+ `ST-T2`（5 混沌用例：0 PASS / 5 FAIL），实机暴露 8 个核心缺陷 |
| 阶段 3：缺陷定级与 3 路并行整改 | **DONE** | `FIX-A`（核心生命周期/流清理/心跳配置）+ `FIX-B`（`sim-enb` 全 10 项交互循环与独立回环 IP）+ `FIX-C`（`ApiJson` 错误体与 Web UI 预设） |
| 阶段 4：独立对抗复测 & 最终报告 | **DONE** | 二轮复测修复最后 3 处交互/事件边界与 1 处 `tshark` 启发式误报，全量 **28/28 真机系统用例 + 237/237 Rust 测试 + `tshark 5.0.0` 零畸形 PASS**，详见 [SYSTEM_TEST_REPORT.md](./SYSTEM_TEST_REPORT.md) |

---

## 2. 缺陷台账（全部 CLOSED / VERIFIED PASS）

| Bug ID | 严重度 | 来源 | 修复位置 | 问题描述 | 复测状态 |
| :--- | :---: | :---: | :--- | :--- | :---: |
| **BUG-01** | **CRITICAL** | ST-T1 + ST-T2 | `crates/mme-core/src/engine.rs` | 基站断链（心跳超时或手动断开）未清理 UE / UE IP / GTP-U 隧道 / 灌包流（僵尸资源泄漏） | **CLOSED (PASS)** |
| **BUG-02** | **CRITICAL** | ST-T2 | `crates/mme-core/src/engine.rs`, `context.rs` | 旧死链超时覆写 1s 内同 `enb_id` 重连新活链竞态（通过 `assoc_id` 所有权隔离与接管时主动 Abort 旧链根治） | **CLOSED (PASS)** |
| **BUG-03** | **CRITICAL** | ST-T1 | `crates/mme-cli/src/main.rs` | `sim-enb` 在 `--traffic-ms` 窗口内盲目 `sleep()` 无法响应网管发起的 10 项下行 S1AP/NAS 控制操作，且 EN-DC 切换前存在 500ms 竞态 | **CLOSED (PASS)** |
| **BUG-04** | **HIGH** | ST-T2 | `crates/mme-gtpu/src/engine.rs` | `GtpuUserPlane::flows` 从不清理已停/退出流，5 轮循环泄漏成 `[1,2,3,4,5]`（新增 `stop_flows_for_teid` 与自动回收） | **CLOSED (PASS)** |
| **BUG-05** | **HIGH** | ST-T2 | `crates/mme-cli/src/main.rs` | 多 `sim-enb` 硬编码冲突 `127.0.0.2:2152` 导致第 2 站下行 100% 黑洞（改为按 `enb_id` 确定性分配独立回环 IP + CLI 覆盖参数） | **CLOSED (PASS)** |
| **BUG-06** | **HIGH** | ST-T2 | `crates/mme-common/src/config.rs`, `config/mme.toml`, `crates/mme-cli/src/main.rs` | `max_heartbeat_missed` 写死为 5 且不可配置，默认 150~180s 断链过慢（已支持配置并优化实验室默认 `5000ms × 3`） | **CLOSED (PASS)** |
| **BUG-07** | **HIGH** | ST-T1 | `crates/mme-api/src/{error,routes,lib}.rs` | Axum `Json<T>` 校验失败返回纯文本 `text/plain` 而非 `{code, message, data}` JSON（已落地 `ApiJson<T>` 与 `OptionalApiJson<T>`） | **CLOSED (PASS)** |
| **BUG-08** | **MEDIUM** | ST-T1 | `web/app.js` | `reject_endc` 预设未移除 `E-RABModifyListBearerModConf (203)`；XOR 订阅表单未清空/禁用 OPc | **CLOSED (PASS)** |
| **BUG-09** | **HIGH** | 二轮复测 | `crates/mme-core/src/engine.rs` | 上行加密 NAS（`DetachAccept` 等）与短头 `ServiceRequest` 解密后未向 WebSocket 广播 `direction="UL", layer="NAS"` 事件 | **CLOSED (PASS)** |
| **BUG-10** | **MEDIUM** | 二轮复测 | `scripts/tshark_cross_verify.py` | Wireshark 默认 `nas-eps.null_decipher:TRUE` 对 AES-CTR 密文随机首字节产生 12.5% 误报，已加 `-o nas-eps.null_decipher:FALSE` | **CLOSED (PASS)** |
