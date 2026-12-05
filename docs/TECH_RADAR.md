# HXWAF 技术雷达

> 状态：v2026.Q4 ｜ 更新：2026-12-05 ｜ 复审周期：每季度
> 目的：持续跟踪前沿技术，避免技术栈老化，同时防止盲目追新。

## 1. 分级定义

| 级别 | 含义 |
| :--- | :--- |
| **Adopt（采用）** | 已验证，作为默认选择 |
| **Trial（试用）** | 在受控范围（Shadow/金丝雀）内试用，有明确评估指标 |
| **Assess（评估）** | 值得研究，进行 PoC 或跟踪，不进入生产 |
| **Hold（暂缓/禁止）** | 不在新代码中使用，存量逐步迁出 |

## 2. 当前雷达（2026 Q4）

### Adopt
| 技术 | 领域 | 理由 |
| :--- | :--- | :--- |
| Rust + Pingora | 数据面 | 内存安全、多线程共享连接池、Cloudflare 大规模生产验证 |
| BoringSSL + `X25519MLKEM768` | TLS | 后量子混合密钥交换已成为主流浏览器与 CDN 默认 |
| Vectorscan | 多模式匹配 | BSD 许可、SIMD 多平台（x86/ARM） |
| regex-automata | 正则 | 线性时间，免疫 ReDoS |
| JA4（TLS） | 指纹 | 免疫扩展顺序随机化，BSD 许可 |
| GCRA 限流 | 状态 | 内存友好、行为平滑 |
| OpenTelemetry / Prometheus | 可观测 | 行业标准 |
| Kafka + ClickHouse | 分析 | 高吞吐事件流与 OLAP |
| Protobuf + buf | 契约 | 兼容性检查自动化 |
| Sigstore/cosign、SBOM、SLSA | 供应链 | 二进制与策略包可信 |
| cargo-fuzz、差分测试 | 质量 | 解析器安全的核心保障 |
| GitOps | 变更管理 | 可审计、可回滚 |

### Trial
| 技术 | 领域 | 评估指标 |
| :--- | :--- | :--- |
| JA4H / JA4T | 指纹 | Bot 识别增益；注意 FoxIO 许可（仅内部使用） |
| Aya（eBPF/XDP） | 内核卸载 | 丢包 PPS、用户态 CPU 节省 |
| quiche（QUIC Frontend） | HTTP/3 | 延迟收益、CPU 成本 |
| Katran / Maglev 一致性哈希 | L4 | 限流亲和稳定性 |
| Shuffle Sharding | 隔离 | 故障影响面 |
| Web Bot Auth（RFC 9421 HTTP Message Signatures） | Bot 治理 | 可信爬虫/AI Agent 识别准确率 |
| OCSF 事件模型 | 互通 | SIEM 对接成本 |
| Wasmtime 插件（WASI 0.2+ 组件模型） | 扩展 | 性能开销、隔离性 |
| LLM 辅助规则编写与误报分诊（人在回路） | 运营 | 调优耗时下降比例 |

### Assess
| 技术 | 领域 | 关注点 |
| :--- | :--- | :--- |
| Privacy Pass / Private Access Tokens（RFC 9576~9578） | 无感人机验证 | 客户端覆盖率、发行方生态 |
| ECH（Encrypted Client Hello）服务端支持 | TLS | 对指纹采集与 SNI 路由的影响 |
| ML-DSA 后量子证书 | TLS | 浏览器与 CA 支持进度、握手体积 |
| 旁路 SLM 意图识别（ONNX/GPU） | 检测 | 召回/精准率、成本 |
| MCP / Agent 流量网关护栏 | AI 安全 | 协议成熟度 |
| Keyless / 机密计算保护私钥 | 密钥 | 延迟与可用性 |
| Proxy-Wasm ABI 兼容 | 生态 | 复用现有插件的价值 |
| Pingora 上游原生 HTTP/3 | 协议 | 合并后评估替换独立 QUIC Frontend |

### Hold
| 技术 | 原因 |
| :--- | :--- |
| Intel Hyperscan ≥ 5.5 | 已转为闭源专有许可，使用 Vectorscan |
| PCRE 等回溯正则（热路径） | ReDoS 风险 |
| 嵌入 ModSecurity v2/v3 | 性能与维护状态不佳；规则兼容通过转译实现 |
| 数据面 LuaJIT 脚本 | 内存与安全隐患；以 Wasm 替代 |
| JA3 作为主要指纹 | 被浏览器扩展随机化破坏 |
| 热路径同步访问 Redis | 引入外部依赖与尾延迟 |
| 每请求内联调用 LLM | 延迟与成本不可接受 |

## 3. 复审机制

- **季度复审**：架构组更新雷达，变更需附带证据（基准数据、PoC 报告、社区/标准进展）。
- **触发式复审**：出现以下事件时立即复审——关键依赖重大 CVE、许可证变更、上游重大版本（如 Pingora 合并下游 HTTP/3）、新型攻击手法公开（如新的 HTTP/2 DoS 变种）。
- **晋级标准**：Trial → Adopt 需在生产 Shadow/金丝雀中达成预设指标并完成 ADR。
