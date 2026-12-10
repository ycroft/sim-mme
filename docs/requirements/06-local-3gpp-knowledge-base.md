# 06 本地 3GPP 协议知识库构建方案

## 1. 为什么把本地 3GPP 知识库作为一等基础设施？

3GPP 通信协议（TS 36.413 / TS 24.301 / TS 24.008 / TS 33.401 / TS 37.340）具有极高的位级精度要求：一个 IE 的 `Criticality`、一个 `OPTIONAL` 标志位、一个 `Bit String` 的大小端或 APER 长度对齐规则写错，就会导致真实基站直接回复 `Error Indication` 或静默丢包。

在传统研发与 AI 辅助编程中，常见两大隐患：
- **通用大模型的协议幻觉**：大模型经常混淆 4G S1AP 与 5G NGAP 的 IE ID、记错 TS 24.301 某条消息的可选 IEI 十六进制 Tag，或拼错 ASN.1 扩展标记。
- **官方规范检索低效**：3GPP 官方发布物为数百页的 `.docx` Word 文档，人类和脚本都难以直接做精确条款定位与结构化复用。

因此，本项目的本地知识库（`kb/`）被定义为 **AI 辅助研发 + 协议真源一体化基础设施（Single Source of Truth, SSOT）**，同时服务于三类消费者：
1. **AI 编程助手**：通过本地检索与 **MCP Server**，在编写任何协议编解码或状态机代码前强制查证规范条款与 ASN.1 定义。
2. **代码生成器与自动化测试**：直接消费抽取后的 `.asn` 源码、YAML IE 字典与黄金码流/加密测试向量。
3. **研发与测试工程师**：快速查阅精炼后的 Markdown 条款、位图与排障对照表。

---

## 2. 知识库目录与资产分层（`kb/`）

```text
kb/
├── manifest.yaml                 # 规范版本清单（精确锁定 R15/R16 版本号与官方下载 URL）
├── raw/                          # 原始 3GPP .zip/.docx 与 RFC .txt（.gitignore 忽略，脚本按清单自动拉取）
├── specs/                        # 解析后的结构化 Markdown（按规范号 + 章节目录拆分）
│   ├── ts-36.413/                # 含 8.x 流程章节、9.1 消息定义、9.2 IE 定义（保留完整 Markdown 表格）
│   ├── ts-24.301/                # 含 EMM/ESM 流程、8.x 消息格式、9.9 IE 位图与 Cause 表
│   ├── ts-24.008/                # 核心复用 IE（IMSI/PLMN/QoS/PCO/ePCO）
│   ├── ts-29.281/                # GTPv1-U 报文与扩展头
│   ├── ts-33.401/                # 鉴权、密钥派生 Annex A、加解密 Annex B
│   ├── ts-37.340/                # EN-DC Option 3x 流程与密钥协同
│   └── rfc-4960/                 # SCTP Chunk 格式与状态机
├── asn1/                         # 从 TS 36.413 Section 9.3 自动提取并清洗的纯净 .asn 文件
│   ├── S1AP-CommonDataTypes.asn
│   ├── S1AP-Constants.asn
│   ├── S1AP-Containers.asn
│   ├── S1AP-IEs.asn
│   ├── S1AP-PDU-Contents.asn
│   └── S1AP-PDU-Descriptions.asn
├── dictionaries/                 # 机器可读 YAML/JSON 真源字典（供代码校验、故障注入 UI、文档生成复用）
│   ├── s1ap_procedures.yaml      # Procedure Code、Initiating/Success/Fail、Criticality
│   ├── s1ap_ie_ids.yaml          # ProtocolIE-ID -> 名称、ASN.1 类型、3GPP 条款号
│   ├── s1ap_causes.yaml          # RadioNetwork / Transport / Nas / Protocol / Misc Cause 枚举
│   ├── nas_emm_esm.yaml          # EMM/ESM MsgType、IEI Tag、长度类型（V/TV/LV/TLV/TLV-E）
│   └── qci_profiles.yaml         # 标准 QCI 参数表（资源类型、优先级、PDB、PELR、建议 DSCP）
├── vectors/                      # 黄金码流与算法测试向量库（直接纳入 Cargo CI 回归）
│   ├── crypto/                   # 3GPP TS 35.207(Milenage) / 35.215(SNOW3G) / 33.401(AES) / 35.221(ZUC) JSON 向量
│   ├── s1ap/                     # 覆盖全部核心流程 + EN-DC 的标准 Hex + tshark JSON 解码基线
│   ├── nas/                      # 明文/完保/加密 NAS 黄金 Hex 样本
│   └── gtpu/                     # G-PDU / Echo / End Marker / Error Indication 样本
└── tools/                        # 知识库构建与检索工具链（Python）
    ├── fetch_specs.py            # 按 manifest.yaml 从 3GPP FTP/Portal 拉取指定版本规范
    ├── parse_docx_to_md.py       # Word -> 分章节 Markdown（完整保留多行合并表格与条款号）
    ├── extract_asn1.py           # 从 TS 36.413 .docx 精准提取 Section 9.3 ASN.1 并做语法 lint
    ├── build_dictionaries.py     # 从 ASN.1 与 Markdown 表格自动生成 YAML 字典
    ├── build_index.py            # 构建本地 SQLite FTS5 (BM25) + 可选本地向量索引
    └── kb_mcp_server.py          # 本地 MCP Server（供 AI 编程助手实时调用查规范/查 IE/调 tshark）
```

---

## 3. 知识库自动化构建流水线

```mermaid
flowchart LR
    RAW["3GPP 官方 .docx / RFC .txt (manifest.yaml 锁定版本)"] --> PARSE["parse_docx_to_md.py (章节切分 + 表格保真转换)"]
    RAW --> ASN_EXT["extract_asn1.py (抽取 TS 36.413 Section 9.3)"]

    PARSE --> MD["kb/specs/**/*.md (带 3GPP 条款锚点)"]
    ASN_EXT --> ASN["kb/asn1/*.asn (纯净 ASN.1 源码)"]

    ASN --> DICT["build_dictionaries.py"]
    MD --> DICT
    DICT --> YAML["kb/dictionaries/*.yaml"]

    MD --> IDX["build_index.py (SQLite FTS5 + 语义向量)"]
    ASN --> IDX
    YAML --> IDX
    VEC["kb/vectors/** (黄金码流 & 加密向量)"] --> IDX

    IDX --> MCP["kb_mcp_server.py (本地 MCP 服务)"]
    ASN -.->|"代码生成输入"| RUST["crates/mme-s1ap"]
    VEC -.->|"CI 回归输入"| TEST["cargo test / tshark"]
    MCP -.->|"防幻觉实时查阅"| AI["AI 编程助手 / 研发人员"]
```

### 关键解析处理细节

1. **表格与位图保真**：3GPP 规范中大量核心定义位于表格内（如 TS 36.413 9.1 节的 `IE/Group Name | Presence | Range | IE type and reference | Semantics | Criticality`，以及 TS 24.301 9.9 节的 Octet 位图）。`parse_docx_to_md.py` 需基于 `python-docx` 专项处理跨页表头拼接与合并单元格展开，确保生成的 Markdown 表格结构无错位。
2. **ASN.1 清洗与校验**：从 TS 36.413 提取 ASN.1 时，自动剥离页眉页脚、修订标记与非 ASCII 破折号，并用开源 ASN.1 语法检查器（如 `asn1tools` / `pycrate`）校验抽取结果 100% 语法合法后才落盘至 `kb/asn1/`。
3. **版本与合规管理**：`kb/raw/` 原始 3GPP Word 文档不提交至公开 Git 仓库，仅提交 `manifest.yaml`、自动化解析脚本、提炼的机器可读字典及测试向量（若为公司内部私有仓库，可按团队规范决定是否纳入解析后的 Markdown）。

---

## 4. 面向 AI 编程助手的本地 MCP Server 设计

为了使 AI 编程助手（Antigravity / Claude / Cursor 等）在后续开发 Rust 协议栈时彻底告别幻觉，`kb/tools/kb_mcp_server.py` 提供轻量级本地 **Model Context Protocol (MCP)** 服务（纯本地运行，零外网依赖，响应 < 50 ms），暴露以下核心工具：

| MCP Tool 名称 | 输入参数 | 返回内容与用途 |
| :--- | :--- | :--- |
| `search_3gpp_spec` | `query`, `spec?` (如 `36.413`), `top_k` | 基于 SQLite FTS5（BM25 精确匹配协议术语/IE 名）+ 可选本地 Embedding 的混合检索，返回带规范号与条款号的原始 Markdown 片段 |
| `get_spec_section` | `spec`, `section` (如 `36.413`, `8.4.7`) | 精准拉取完整条款内容（例如完整拉取 `E-RAB Modification Indication` 流程说明与异常条件） |
| `lookup_s1ap_asn1` | `type_name` (如 `E-RABToBeModifiedItemBearerModInd`) | 直接返回 `kb/asn1/` 中该类型的原始 ASN.1 定义及其直接引用的子类型定义（消除手工翻找递归依赖的痛苦） |
| `lookup_nas_ie` | `ie_name` 或 `iei_hex` | 返回 TS 24.301/24.008 中该 IE 的精确位图、长度类型、编码规则与条款号 |
| `get_golden_vector` | `layer` (`s1ap`/`nas`/`crypto`), `name` | 返回标准测试向量或黄金 Hex 样本，直接用于编写 Rust 单元测试 |
| `decode_hex_with_tshark` | `protocol` (`s1ap`/`nas-eps`/`gtp`), `hex` | 调用本机 `tshark` 实时解码任意十六进制码流并返回 JSON 解析树，AI 写完编码器后可当场自测码流是否被 Wireshark 完美识别！ |

---

## 5. "规范先行"（Spec-First）研发协作工作流

在后续 M1~M5 研发阶段，所有涉及 `mme-s1ap`、`mme-nas`、`mme-crypto`、`mme-gtpu` 的开发任务统一遵循以下四步闭环：

1. **查真源**：通过本地知识库 / MCP 调取目标流程条款（如 `TS 36.413 8.4.7`）与 ASN.1 定义。
2. **备向量**：在 `kb/vectors/` 中补充或确认该流程的黄金 Hex 码流（可用 `pycrate` 或真实抓包脱敏生成并经 `tshark` 确认）。
3. **写 Rust 实现**：依据真源编写/生成 Rust 编解码与状态机逻辑。
4. **双验证**：运行 `cargo test` 验证 Rust 编解码与黄金向量逐比特一致，并经 `tshark` 交叉检验零 `Malformed` 警告。
