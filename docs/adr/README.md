# 架构决策记录（ADR）

记录影响长期演进的关键技术决策。每条 ADR 包含背景、决策、后果、备选方案与复审触发条件。

| 编号 | 标题 | 状态 |
| :--- | :--- | :--- |
| [ADR-0001](0001-data-plane-rust-pingora.md) | 数据面采用 Rust + Pingora | 已接受 |
| [ADR-0002](0002-tls-and-http3.md) | TLS 采用 BoringSSL，HTTP/3 由独立 QUIC Frontend 承担 | 已接受 |
| [ADR-0003](0003-pattern-matching-engine.md) | 多模式匹配采用 Vectorscan + 线性时间正则 | 已接受 |
| [ADR-0004](0004-control-plane-and-distribution.md) | 控制面采用 Go，策略以签名不可变包拉取分发 | 已接受 |
| [ADR-0005](0005-failure-policy.md) | 分级 Fail-Open/Fail-Closed 与过载保护策略 | 已接受 |
| [ADR-0006](0006-fingerprint-licensing.md) | JA4+ 指纹的许可边界（内部自用） | 已接受 |
| [ADR-0007](0007-legacy-deployment-adaptation.md) | 遗留与复杂部署环境的自适应降级与兼容策略 | 已接受 |
| [ADR-0008](0008-cdn-fronted-architecture.md) | 前置 CDN 架构下的真实身份、指纹、限流与源站隐身策略 | 已接受 |

**状态流转**：提议 → 已接受 → （已废弃 / 被 ADR-XXXX 取代）。
