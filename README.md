# HXWAF — 面向大流量互联网企业的新一代 WAAP / WAF 系统

**HXWAF** 面向高并发、低延迟敏感、零宕机要求的大流量互联网企业，提供 Web、API、Bot 与 AI 应用的一体化防护（WAAP）。

技术路线：**eBPF/XDP 内核卸载 + Rust/Pingora 数据面 + 强类型 DSL/Vectorscan/语义检测 + 后量子 TLS 与 JA4 指纹 + Go 控制面 + 异步分析与 AI 面**。
交付原则：**从最小可用集起步，每个小版本都可以在生产环境安全验证**。

## 核心设计理念

1. **稳定性优先**：严格请求预算、分级失败策略、过载分级降级，WAF 绝不成为全站故障点。
2. **数据面独立**：控制面、日志链路、AI 面全部失效时，数据面依靠本地 LKG 持续转发与防护。
3. **纵深分层**：内核态丢包 → 名单与限流 → 预过滤/确认式规则匹配 → 语义检测 → 指纹与行为 → 旁路 AI。
4. **可灰度、可回滚、可审计**：回放 → Shadow → 金丝雀 Cell → 分波次 → 全量，三轨独立发布。
5. **持续保持前沿**：技术雷达季度复审，关键决策以 ADR 记录。

## 文档索引

| 文档 | 内容 |
| :--- | :--- |
| [技术路线与总体架构](docs/ARCHITECTURE.md) | 路线对比、技术拼图、总体架构、工程铁律 |
| [技术架构](docs/TECHNICAL_ARCHITECTURE.md) | NFR、组件、流水线、规则引擎、分发、扩展性、降级、自身安全、基准规范 |
| [部署架构](docs/DEPLOYMENT.md) | 接入模式、全局拓扑、Cell、L4、节点规格、容量规划、发布流水线、接入流程 |
| [遗留与复杂部署适配指南](docs/LEGACY_ADAPTATION.md) | 4 级环境画像、拓扑能力矩阵、C+/E/F 过渡模式、多 CDN/L4/协议/编码兼容、旧 WAF 迁移、离线部署 |
| [Mode E（Nginx/OpenResty）交互协议](docs/MODE_E_NGINX_PROTOCOL.md) | `/authz` 外置鉴权协议契约、状态码/响应头规范与 Nginx `auth_request`/OpenResty Lua 模板 |
| [验证与测试方案及实施计划](docs/TESTING_AND_VALIDATION.md) | 七层验证金字塔、三机压测床、保真回放、多后端差分、攻防/误报口径、混沌清单、M0~v1.0 测试计划 |
| [本地一键测试套件](deploy/local-dev/README.md) | 零 Docker 本机一键启动/冒烟脚本 + Docker Compose 多 CDN/Prometheus 仿真栈 |
| [可观测性部署方案（Lite DuckDB / ClickHouse）](deploy/observability/README.md) | 零 Kafka/ClickHouse 的 Vector + Parquet/DuckDB 轻量分析栈与 ClickHouse 模板 |
| [运维手册](docs/OPERATIONS.md) | SLO、指标、日志、告警、Kill Switch、Runbook、变更管理、演练 |
| [路线图](docs/ROADMAP.md) | **M0 ~ M5 六大交付里程碑**、M0 ~ v1.0 分版本范围、生产验证、验收门禁与回滚方案 |
| [技术雷达](docs/TECH_RADAR.md) | Adopt / Trial / Assess / Hold 与复审机制 |
| [架构决策记录](docs/adr/README.md) | 关键技术决策 |
| [文档审核报告](docs/REVIEW-2026-12.md) | 文档多轮审核发现与修订记录 |
| [v0.1 代码审计报告](docs/CODE_REVIEW-v0.1.md) | M0/v0.1 全量代码安全、稳定性与规格一致性审计及修复闭环 |
| [v0.2 代码审计报告](docs/CODE_REVIEW-v0.2.md) | v0.2 DSL、策略包签验、紧急名单、Mode E 与 hxwafctl 深度代码审计及修复闭环 |

## 已确认的核心架构决策

| # | 决策项 | 已确认选择 | 核心架构落地要点 | ADR |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **数据面技术栈** | **Rust + Pingora** | 多线程异步共享全局连接池，规则/语义检测原生内联，零跨 ABI 拷贝开销 | [0001](docs/adr/0001-data-plane-rust-pingora.md) |
| 2 | **v0.1 生产验证形态** | **真实流量灰度** | 预发 168h 烤机通过后，经 **CDN 回源源站池切入 0.1% → 1% 真实流量**（全 Shadow + 回源健康探测秒级自动切回原源站） | [0008](docs/adr/0008-cdn-fronted-architecture.md) · [部署 §2](docs/DEPLOYMENT.md#2-接入位置与部署模式) |
| 3 | **控制面开发语言** | **Go** | Go stdlib 实现控制面编排/RBAC/4-eyes/ACA/计数聚合；规则载体先经 Go 结构校验，完整 DSL 编译与正负样本自检由数据面 `hxwaf-bundle` / `hxwafctl` 单一 Rust 实现完成（后续可扩展至 CGO/Wasm） | [0004](docs/adr/0004-control-plane-and-distribution.md) |
| 4 | **产品定位与许可** | **企业内部自用** | 符合 FoxIO License 1.1 内部使用条款，默认启用 `ja4plus`（`JA4H`/`JA4T`）并保留 feature 隔离与源码署名 | [0006](docs/adr/0006-fingerprint-licensing.md) |
| 5 | **前置流量拓扑** | **前置有 CDN** | 默认开启**源站隐身（Origin Cloaking）**与多 CDN 右起可信跳 IP 提取；启用剥离 CDN 注入头后的 `JA4H` + CDN 透传 `JA4`；v0.3 引入跨节点热点限流快通广播 | [0008](docs/adr/0008-cdn-fronted-architecture.md) · [部署 §2.1](docs/DEPLOYMENT.md#21-前置多-cdn-时的关键注意事项) |

> 当前工程状态（`0.5.0-dev`）：`M0 ~ v0.5` 核心模块（数据面代理、DSL/规则包签验、GCRA 限流与热点同步、归一化与语义检测、`hxwaf-migrate`/`hxwaf-replay`/`hxwafctl`、Go 控制面与 Lite DuckDB 观测管道）均已实现并验证；`v0.6 ~ v1.0`（XDP、HTTP/3、JA4、API 安全、AI/Wasm）按[路线图](docs/ROADMAP.md)分阶段推进。存量具体机房内核版本、CDN 厂商列表与旧 WAF 迁移顺序按[遗留与复杂部署适配指南](docs/LEGACY_ADAPTATION.md)逐项建档。
