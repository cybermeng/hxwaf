# TWAF — 面向大流量互联网企业的新一代 WAAP / WAF 系统

**TWAF** 面向高并发、低延迟敏感、零宕机要求的大流量互联网企业，提供 Web、API、Bot 与 AI 应用的一体化防护（WAAP）。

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
| [验证与测试方案及实施计划](docs/TESTING_AND_VALIDATION.md) | 七层验证金字塔、三机压测床、保真回放、多后端差分、攻防/误报口径、混沌清单、M0~v1.0 测试计划 |
| [运维手册](docs/OPERATIONS.md) | SLO、指标、日志、告警、Kill Switch、Runbook、变更管理、演练 |
| [路线图](docs/ROADMAP.md) | M0 ~ v1.0 分版本范围、生产验证、验收门禁与回滚方案 |
| [技术雷达](docs/TECH_RADAR.md) | Adopt / Trial / Assess / Hold 与复审机制 |
| [架构决策记录](docs/adr/README.md) | 关键技术决策 |
| [文档审核报告](docs/REVIEW-2026-12.md) | 文档多轮审核发现与修订记录 |

## 待确认的关键决策

| 决策项 | 可选方案 | 推荐默认项 | ADR |
| :--- | :--- | :--- | :--- |
| 数据面技术栈 | Rust + Pingora / Envoy + Proxy-Wasm | **Rust + Pingora** | [0001](docs/adr/0001-data-plane-rust-pingora.md) |
| v0.1 首批验证形态 | 透明反向代理 / 旁路镜像 | **先镜像烤机，再 1% 透明接入** | [部署 §2](docs/DEPLOYMENT.md#2-接入位置与部署模式) |
| 控制面语言 | Go / 全栈 Rust | **Go（DSL 编译器保持 Rust 单一实现）** | [0004](docs/adr/0004-control-plane-and-distribution.md) |
| 是否有对外商业化计划 | 是 / 否 | 影响 JA4+ 许可策略 | [0006](docs/adr/0006-fingerprint-licensing.md) |
| 前置 CDN 情况 | 有 / 无 / 部分 | 影响真实 IP 与指纹采集方案 | [部署 §2.1](docs/DEPLOYMENT.md#21-前置多-cdn-时的关键注意事项) |
| 存量复杂部署与遗留系统形态 | 现代裸金属 / 虚机 K8s / 老旧内核·SNAT·不可动 VIP·旧 WAF 并存 | 决定优先适配的接入模式（A/C+/E/F）与兼容基线 | [遗留适配](docs/LEGACY_ADAPTATION.md) / [ADR-0007](docs/adr/0007-legacy-deployment-adaptation.md) |
