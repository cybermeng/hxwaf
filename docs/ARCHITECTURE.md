# TWAF 技术路线与总体架构

> 状态：草案 v0.4 ｜ 更新：2026-12-05
> 本文为总览。详细设计见：[技术架构](TECHNICAL_ARCHITECTURE.md) · [部署架构](DEPLOYMENT.md) · [遗留适配](LEGACY_ADAPTATION.md) · [验证与测试](TESTING_AND_VALIDATION.md) · [运维手册](OPERATIONS.md) · [技术雷达](TECH_RADAR.md) · [ADR](adr/README.md)

## 1. 行业前沿技术路线对比（2025–2026）

面对千万级 QPS、HTTP/2 与 HTTP/3、API 化以及自动化 Bot 与 AI 攻击，业界 WAF 已从"单机正则代理"转向云原生 WAAP 架构。

### 1.1 数据面三大路线评估

| 技术路线 | 代表架构 | 核心优势 | 核心短板 | 评估 |
| :--- | :--- | :--- | :--- | :--- |
| **A：Rust 原生代理（推荐）** | Pingora + 强类型 DSL + Vectorscan + 自研语义引擎 | 内存安全、无 GC 抖动；多线程异步 + 全局共享连接池；Cloudflare 公开报告迁移后 CPU/内存显著下降、连接复用率显著提升 | 需 Rust 工程能力；开源版 **无下游 HTTP/3**，需独立 QUIC 前端 | 全新自研、高 QPS、对 P99 与单机成本敏感 |
| **B：Envoy 扩展** | Envoy + Proxy-Wasm + OWASP Coraza | 融入 K8s/Service Mesh；Wasm 热更新；复用 CRS v4 | Wasm ABI 数据拷贝与 Go GC 在高 QPS/大 Body 场景开销明显 | 已有 Envoy/Istio 底座 |
| **C：Nginx / OpenResty** | OpenResty + LuaJIT / ModSecurity | 资料丰富、上手快 | 多进程连接池隔离、Worker 负载不均、内存安全隐患、PCRE 回溯 ReDoS | 不推荐作为新架构起点 |

> 外部性能数据仅作方向参考，本项目所有性能结论以自有[基准测试规范](TECHNICAL_ARCHITECTURE.md#14-性能基准规范)为准。

### 1.2 推荐技术拼图

| 层次 | 选型 | 作用 |
| :--- | :--- | :--- |
| L3/L4 内核层 | eBPF / XDP（Aya） | 网卡驱动层丢弃恶意源与 L4 洪水，保护用户态 |
| TLS | BoringSSL + `X25519MLKEM768` | 后量子混合密钥交换；获取 ClientHello 计算 JA4 |
| L7 代理 | Rust + Pingora（H1/H2/WS/gRPC） | 多线程异步、共享连接池、优雅升级 |
| HTTP/3 | 独立 QUIC Frontend（quiche） | 弥补 Pingora 开源版缺口 |
| 规则引擎 | 强类型 DSL（参考 Wirefilter）→ IR | 低成本前置过滤，编译期类型与复杂度检查 |
| 模式匹配 | Vectorscan + regex-automata | 单遍多模式扫描，线性时间，免疫 ReDoS（老旧 CPU 自动回退纯 Rust） |
| 语义检测 | 规范化管道 + SQLi/XSS/RCE 语义检测 + 后端解析画像 | 降低误报与解析差异型绕过 |
| Bot 治理 | JA4（+ 内部使用的 JA4H/JA4T）、Web Bot Auth、挑战平台 | 跨层一致性识别伪造客户端；识别可信 AI Agent |
| 智能面 | 旁路流式特征 + GBDT/SLM 异步评分 | 零日变种、业务滥用，绝不阻塞热路径 |
| 控制面 | Go + 签名不可变策略包拉取分发 | 数据面独立于控制面运行 |

## 2. 总体架构

```mermaid
flowchart TB
    C["客户端（HTTP/1.1 · H2 · H3 · gRPC · WS）"] --> L4["L4 LB（一致性哈希 / PROXY v2）"]
    subgraph DP["数据面（Rust + eBPF，无状态 Cell 集群）"]
        XDP["Tier 1：eBPF/XDP 内核阻断"] --> TLS["Tier 2：TLS 终止 / QUIC Frontend / JA4"]
        TLS --> PIPE["Tier 3：流水线 名单 → 限流 → 规则/语义 → 决策"]
    end
    L4 --> XDP
    PIPE --> GW["业务网关 / 源站"]
    subgraph CP["控制面（Go）"]
        API["API / RBAC / 审批 / 审计"] --> COMP["规则编译与签名"]
        COMP --> ROLL["Rollout Controller + ACA"]
    end
    ROLL -->|"签名策略包（对象存储，拉取）"| PIPE
    API -->|"动态名单（增量流）"| PIPE
    PIPE -.->|"事件 / 指标 / 采样日志"| AN["分析与智能面：Kafka → Flink → ClickHouse / 回放 / ML"]
    AN -.->|"规则建议 / 短期处置"| API
```

**三大平面**：
1. **数据面**：无状态、水平扩展；执行已编译策略；`ArcSwap` 原子热更新；本地 LKG；异步遥测。
2. **控制面**：多租户策略编排、编译与签名、分波次发布与自动回滚；故障时不影响数据面。
3. **分析与智能面**：安全大盘与溯源、流量回放、API 发现、异步风险评分。

## 3. 工程铁律

1. **严格预算与分级失败策略**：单请求检测设硬预算与 Body 上限；默认 Fail-Open，高敏路由可选 Fail-Closed；过载分级降级且带滞回（[ADR-0005](adr/0005-failure-policy.md)）。
2. **数据面与控制面彻底解耦**：控制面、日志、外部存储、AI 面全部失效时，数据面依靠 LKG 稳定运行。
3. **免疫 ReDoS 与内存安全**：热路径仅线性时间匹配；`unsafe` 仅限 FFI crate；所有解析器持续 Fuzz。
4. **先观察、再灰度、后拦截**：回放 → Shadow → 金丝雀 Cell → 分波次 → 全量；二进制/策略/内核程序三轨独立发布。
5. **解析严格一致**：拒绝歧义报文，按后端画像规范化，持续差分测试，杜绝请求走私与解析差异绕过。
6. **一切可观测、可回滚、可审计**：每个降级与拦截都有指标与事件；每次变更都有版本、审批与一键回滚。
7. **许可证合规**：禁用 Intel Hyperscan ≥ 5.5；JA4+（FoxIO 许可）仅限内部使用（[ADR-0006](adr/0006-fingerprint-licensing.md)）。
8. **遗留环境自适应与平滑兼容**：自动探测内核/CPU/网络拓扑并在 4 级画像间优雅降级，守住防走私硬底线的前提下支持渐进兼容与存量 WAF 并存迁移（[ADR-0007](adr/0007-legacy-deployment-adaptation.md)）。
