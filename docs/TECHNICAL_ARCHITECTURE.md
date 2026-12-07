# HXWAF 技术架构设计

> 状态：草案 v0.4 ｜ 更新：2026-12-05 ｜ 适用版本：M0 ~ v1.0
> 关联文档：[总体架构](ARCHITECTURE.md) · [部署架构](DEPLOYMENT.md) · [遗留适配](LEGACY_ADAPTATION.md) · [验证与测试](TESTING_AND_VALIDATION.md) · [运维手册](OPERATIONS.md) · [路线图](ROADMAP.md) · [ADR](adr/README.md) · [技术雷达](TECH_RADAR.md)

---

## 1. 设计目标与非功能需求（NFR）

| 维度 | 目标（v1.0 终态） | 说明 |
| :--- | :--- | :--- |
| **可用性** | 因 WAF 自身引起的请求失败率 ≤ 0.001%（≈ 99.999%） | 不含上游源站故障；WAF 必须"宁可漏拦，不可误杀全站" |
| **新增延迟** | 无 Body 请求 P99 ≤ 1ms；含 Body 深度检测 P99 ≤ 3ms | 以[基准测试规范](#14-性能基准规范)中的 Profile 为准 |
| **吞吐与扩展** | 单集群线性水平扩展至千万级 QPS；单节点性能不低于同硬件 Nginx 基线 | 数据面无状态、无中心依赖 |
| **策略生效** | 紧急名单全网收敛 P99 ≤ 10s；策略包分批全量 ≤ 15min（含灰度观察） | 单节点原子切换 ≤ 1s |
| **规模** | ≥ 10 万域名 / ≥ 5 万张证书 / 单租户 ≥ 1 万条规则 | 证书与规则均按需加载、增量更新 |
| **爆炸半径** | 任一变更（二进制/策略/内核程序）首批影响面 ≤ 1% 流量 | 基于 Cell 与分波次发布 |
| **安全性** | 数据面 0 个已知高危 CVE；所有协议解析器持续 Fuzz | 见 [§12 自身安全](#12-自身安全设计) |

---

## 2. 系统上下文

```mermaid
flowchart LR
    U["用户 / 客户端 / Bot / AI Agent"] --> EDGE["CDN / 高防 / L4 负载均衡"]
    EDGE --> DP["HXWAF 数据面集群"]
    DP --> GW["业务网关 / L7 LB"]
    GW --> APP["业务源站 / 微服务"]
    OPS["安全运营 / SRE"] --> CP["HXWAF 控制面"]
    CP -->|"签名策略包 / 动态名单"| DP
    DP -->|"安全事件 / 指标 / 采样日志"| AN["分析与智能面"]
    AN -->|"规则建议 / 短期处置"| CP
    AN --> SIEM["企业 SIEM / SOC"]
    CP --> IAM["企业 SSO / IAM"]
    CP --> KMS["KMS / Vault（证书私钥）"]
```

---

## 3. 组件视图

### 3.1 数据面（Rust）

| 组件 | 职责 | 关键技术 |
| :--- | :--- | :--- |
| **Listener & L4 Guard** | 端口监听、`SO_REUSEPORT`、连接数/新建速率限制、**源站隐身（Origin Cloaking，拒绝非 CDN 直打）**、PROXY v1/v2 与 TOA 解析、L4 SNI 透明直通 | Pingora Listener、`TCP_SAVE_SYN`（直连域 JA4T） |
| **TLS Terminator** | SNI 选证（含非 SNI 默认证书）、回源 mTLS 校验、会话恢复、PQ 混合密钥交换（直连域优先，可按域开关）、TLS 1.2 回退、ClientHello 采集 | **BoringSSL**（`X25519MLKEM768`）、证书按需加载 |
| **QUIC Frontend**（v0.6+，按需） | 针对**非 CDN 直连域名**终止 HTTP/3，通过**已认证 UDS 元数据信封**转交主代理，共享证书与 Ticket 缓存 | 独立进程，基于 `quiche`（见 [ADR-0002](adr/0002-tls-and-http3.md)、[ADR-0008](adr/0008-cdn-fronted-architecture.md)） |
| **HTTP Codec** | H1.0/H1.1/H2/WebSocket/gRPC 编解码、SSE 零缓冲直通与分级协议兼容校验 | Pingora |
| **Request Context** | 按 CDN 回源 CIDR 右起剥离真实 IP、CDN 透传指纹头解析、请求 ID、`Host+Path+Method` 租户/路由识别、字段目录 | 零拷贝视图 + 惰性求值字段 |
| **Normalizer** | 递归解码（含 GBK/GB18030 按需转码）、内容类型解析（JSON/Form/Multipart/XML）、后端 HPP 解析画像 | 有界流式解析器 |
| **Pipeline Engine** | 分阶段执行、预算控制、信号汇总与决策 | 见 [§5](#5-请求处理流水线) |
| **Rule Engine** | DSL 编译产物（IR）执行、预过滤 + 确认式匹配、异常评分与豁免 | 见 [§6](#6-规则引擎设计) |
| **Matchers** | 多模式匹配（老旧 `x86-64-v2` CPU 自动回退纯 Rust 实现） | **Vectorscan**、Aho-Corasick（`daachorse`/`aho-corasick`）、`regex-automata` |
| **Detectors** | SQLi/XSS/RCE 语义检测、协议异常、Bot 指纹、API Schema 校验 | 统一 `Detector` trait，输出 Signal |
| **Rate Limiter** | 多维限流（含无亲和 L4 降级模式） | GCRA + 有界并发缓存（`moka`/分片哈希） |
| **Action Executor** | 客户端类型感知处置（浏览器 JS 挑战 / API JSON 429·403 / gRPC 状态码 / Tarpit / Header 注入） | 可扩展动作注册表 |
| **Upstream Manager** | 共享连接池、Sticky Session（可选）、健康检查、熔断、仅幂等重试 | Pingora upstream |
| **Config Agent** | 拉取→验签→兼容性检查→后台编译→自检→原子切换→LKG 持久化 | `ArcSwap`、Ed25519/Sigstore |
| **Telemetry** | 指标、安全事件、采样访问日志、Trace | Prometheus、OTel、无锁 RingBuffer |
| **Admin API** | 本地 UDS 管理接口（Kill Switch、状态、Dump） | 仅本机 + 鉴权 |
| **eBPF Agent**（v0.6+） | XDP/TC 程序加载与 BPF Map 同步 | **Aya**（Rust eBPF）、CO-RE/BTF |
| **Wasm Host**（v0.9+） | 租户自定义逻辑沙箱 | Wasmtime（fuel / epoch 中断、内存上限） |

### 3.2 控制面（Go）

| 组件 | 职责 |
| :--- | :--- |
| **API Server** | gRPC + REST（Connect/gRPC-Gateway），对接 SSO/RBAC，所有变更产生审计记录 |
| **Policy Store** | PostgreSQL，存储租户、域名、规则源码、版本、审批记录 |
| **Rule Compiler** | 语法/类型检查、规则单测、复杂度评估（拒绝高成本表达式）、生成 IR 与模式集 |
| **Bundle Publisher** | 生成内容寻址、单调版本号、签名的策略包，发布至对象存储（多区域复制） |
| **Rollout Controller** | 按 Cell/波次设定目标版本、自动金丝雀分析（ACA）、自动回滚 |
| **Dynamic List Service** | 高频短 TTL 名单（IP/指纹/账号）增量下发，独立于策略包通道 |
| **Notifier** | gRPC Stream 通知数据面"有新版本"，数据面自行拉取（通知丢失不影响最终一致） |

### 3.3 分析与智能面

| 组件 | 职责 | 技术 |
| :--- | :--- | :--- |
| **Node Collector** | 节点侧日志/事件缓冲、脱敏、转发；本地磁盘溢出队列 | Vector 或 OTel Collector |
| **Event Bus** | 事件流 | Kafka（按租户/事件类型分区） |
| **Stream Processing** | 实时聚合、异常检测、API 发现、行为特征 | Flink（或 Kafka Streams） |
| **OLAP** | 安全大盘、溯源检索、误报分析 | ClickHouse（分片 + 副本，冷热分层） |
| **Replay Service** | 历史流量回放、规则回归、版本对比 | 自研（读取采样请求库） |
| **ML Scoring** | 异步风险评分，结果以短期名单/会话标签回写 | GBDT / ONNX Runtime / 蒸馏 SLM |

---

## 4. 代码仓库结构（Monorepo）

```text
hxwaf/
├── crates/                      # Rust 数据面（Cargo workspace，全部 #![forbid(unsafe_code)]）
│   ├── hxwaf-proxy/             # 主二进制（Pingora 集成、Origin Cloaking、生命周期、Admin API、异步计数）
│   ├── hxwaf-core/              # 请求上下文、阶段、信号、动作、合作预算、过载滞回
│   ├── hxwaf-dsl/               # 规则 DSL：解析、无回溯校验、编译与自检
│   ├── hxwaf-engine/            # 语义检测器（SQLi/XSS/CMDi）、异常评分、熔断、豁免
│   ├── hxwaf-match/             # AC + regex-automata 两阶段匹配（预留 Vectorscan FFI 隔离扩展）
│   ├── hxwaf-normalize/         # 解码、GBK 转码、JSON/Form/Multipart/XML 有界解析、后端画像
│   ├── hxwaf-ratelimit/         # GCRA、有界键空间、跨节点 UDP 热点快通广播
│   ├── hxwaf-bundle/            # 签名策略包校验/LKG、紧急名单与增量 Delta
│   ├── hxwaf-config/            # 策略/代理配置 Schema、严格校验、LKG 回退
│   ├── hxwaf-telemetry/         # 指标、OCSF 安全事件、非阻塞异步访问日志
│   ├── hxwaf-fingerprint/       #（规划 v0.7）CDN 归一化 JA4H、透传/原生 JA4、直连 JA4T
│   └── hxwaf-ebpf*/             #（规划 v0.6）Aya XDP 用户态加载器与内核程序
├── control-plane/               # Go 控制面（纯 stdlib HTTP：4-eyes、RBAC、ACA、Scheme-C 计数、Delta）
├── proto/                       # Protobuf 契约
├── rules/                       # examples / managed / crs-v4 规则源码与正负样本用例
├── tools/                       # hxwafctl、hxwaf-rule-test、hxwaf-replay、hxwaf-migrate、bench
├── deploy/                      # local-dev、observability（ClickHouse & Lite DuckDB）、systemd、sysctl
└── docs/
```

**依赖约束**：`hxwaf-core` 不依赖任何具体检测器；检测器、匹配器、动作均通过 trait 注册，保证新增能力不修改核心流水线。

---

## 5. 请求处理流水线

### 5.1 阶段划分

| 阶段 | 内容 | 预算（默认） | 超预算/异常行为 |
| :--- | :--- | :--- | :--- |
| **P0 Connection** | IP 黑白名单、连接速率、PROXY v2、JA4T 采集 | ≤ 10µs | 放行 |
| **P1 TLS** | SNI 选证、ClientHello → JA4、PQ 握手 | 握手本身 | 选证失败 → 默认证书/拒绝 |
| **P2 Request Headers** | 真实 IP、请求 ID、协议合规（防走私）、JA4H、名单、限流、Header 规则 | ≤ 100µs | 按路由策略 Fail-Open/Closed |
| **P3 Request Body** | 流式/有界缓冲、内容解析、语义检测、评分 | ≤ 2ms，≤ 128KB（可配） | 截断后放行并打标 `body_truncated` |
| **P4 Decision** | 汇总 Signals → 终结性动作 | ≤ 10µs | — |
| **P5 Upstream** | 连接复用、超时、熔断、仅幂等重试、SSE/大上传零缓冲透传 | 业务超时 | 快速 502/503 |
| **P6 Response**（可选） | 响应头加固、敏感数据外泄检测（仅对非流式且声明为文本/JSON 的响应按路由开启） | ≤ 1ms | 放行 |
| **P7 Logging** | 事件/指标/采样日志异步写入 | 非阻塞 | 队列满 → 丢弃采样日志、保留计数 |

### 5.2 时序

```mermaid
sequenceDiagram
    participant C as Client
    participant L as Listener/TLS
    participant P as Pipeline
    participant E as Rule Engine/Detectors
    participant U as Upstream
    participant T as Telemetry
    C->>L: TCP SYN + TLS ClientHello
    L->>L: P0 L4 Guard / JA4T
    L->>L: P1 选证 + JA4 + PQ 握手
    C->>P: HTTP Request Headers
    P->>E: P2 Header 阶段规则 / 限流 / 指纹
    alt 终结性动作（Block/Challenge）
        E-->>C: 403 / 挑战页（附 Request-ID）
    else 继续
        C->>P: Request Body（流式）
        P->>E: P3 规范化 + 语义检测 + 评分
        E->>P: P4 决策
        P->>U: P5 转发（共享连接池）
        U-->>P: Response
        P-->>C: P6 响应（可选检查）
    end
    P--)T: P7 异步事件 / 指标 / 采样日志
```

### 5.3 信号—决策解耦

所有检测器只产出 **Signal**（名称、分值、置信度、证据片段），由决策阶段统一组合：

```text
Signal { source: "sqli.semantic", score: 8, confidence: 0.97, field: "args.id", evidence: "1 OR 1=1" }
Decision = Policy(signals, tenant_mode, route_profile, paranoia_level)
```

**收益**：新增检测器（包括 ML 模型）无需改动决策逻辑；同一信号可在不同租户映射为不同动作；Shadow 模式只是"决策不执行"。

**客户端类型感知处置**：`Action Executor` 依据路由画像与 `Accept`/`Content-Type` 自动选择响应形式，避免向非浏览器客户端返回 HTML 挑战页面造成业务中断：
- 浏览器页面请求 → HTML 403 / 无感 JS PoW / 交互式验证页（附 `Request-ID`）；
- JSON/REST API → 结构化 JSON（`403`/`429`，携带 `Retry-After` 与 `request_id`）；
- gRPC / App SDK → 对应 `grpc-status`（如 `PERMISSION_DENIED` / `RESOURCE_EXHAUSTED`）或 SDK 约定错误头；
- WebSocket 握手 → HTTP 握手阶段拒绝（`403`/`429`）。

---

## 6. 规则引擎设计

### 6.1 DSL

参考 Cloudflare Wirefilter 的强类型表达式语言：

```text
http.host eq "api.example.com"
and http.request.method in {"POST" "PUT"}
and any(http.request.args.values[*] contains "union select")
and not ip.src in $corp_allowlist
```

- **类型系统**：`ip`、`bytes`、`int`、`bool`、`array<T>`、`map<K,V>`；编译期类型检查。
- **运算符**：`eq/ne/lt/gt`、`in`（集合/CIDR/命名列表）、`contains`、`wildcard`、`matches`（**仅允许线性时间正则**，禁止反向引用与环视）。
- **函数**：`lower`、`url_decode`、`len`、`any`、`all`、`starts_with` 等，均声明成本系数。
- **字段目录**（Field Catalog）：版本化注册，新字段只需注册解析器，无需修改引擎。

### 6.2 规则模型

```yaml
id: hxwaf-sqli-100231          # 全局稳定 ID，永不复用
version: 3
phase: request_body
expr: 'any(http.request.args.values[*] matches "(?i)union\\s+select")'
action: score                 # score | block | challenge | log | allow | rate_limit
score: 5
tags: [owasp-a03, cwe-89, sqli]
paranoia: 1
mode: shadow                  # shadow | enforce
rollout: 5%                   # 按请求哈希灰度
expires_at: null              # 临时规则必须设置过期时间
owner: secops-web
tests:
  positive: ["id=1 union select 1,2"]
  negative: ["q=union station select seat"]
```

### 6.3 执行顺序

```text
紧急规则 → 全局/租户白名单 → 黑名单/动态名单 → 限流 → 租户前置规则 → 托管规则集（应用字段/路由豁免后评分）→ 租户自定义规则 → 评分阈值决策
```

终结性动作（`block`/`allow`/`challenge`）短路后续阶段；非终结动作（`score`/`log`/`tag`）累计；字段/路由级豁免在托管规则集求值与评分前精确生效。

### 6.4 编译流水线：预过滤 + 确认

```mermaid
flowchart LR
    SRC["规则源码 Git"] --> LINT["语法/类型检查"]
    LINT --> COST["复杂度评估"]
    COST --> TEST["规则单测（正/负样本）"]
    TEST --> REPLAY["流量回放回归"]
    REPLAY --> IR["生成平台无关 IR"]
    IR --> EXTRACT["按字段抽取字面量/正则"]
    EXTRACT --> BUNDLE["签名策略包（IR + 模式源码）"]
    EXTRACT --> DB["按目标平台预编译 Vectorscan 工件"]
```

运行时：
1. 每个被检查字段只**单遍**扫描一次对应的 Vectorscan 库，得到候选规则 ID 集合；
2. 仅对候选规则执行完整表达式求值（确认阶段）；
3. 无字面量可抽取的规则进入"兜底集"，并在编译期限制其数量与成本。

**策略包与 Vectorscan 工件分离策略**（见 [ADR-0003](adr/0003-pattern-matching-engine.md)）：
- 签名策略包本身**平台无关**（仅包含 IR 与模式源码），避免多架构二进制库膨胀策略包体积及耦合 Vectorscan ABI 升级。
- 控制面按 `(bundle_hash, vectorscan_abi, cpu_target)`（`x86-64-v3` / `x86-64-v4` / `aarch64`）另行发布预编译 Vectorscan 工件；数据面校验平台与签名后直接反序列化。
- 平台不匹配或缺失预编译工件时，数据面在**后台线程**本地编译并缓存至本地磁盘，编译期间继续使用旧版本；不支持 AVX2 的老旧 `x86-64-v2` 硬件自动降级为纯 Rust 后端（`regex-automata` + Aho-Corasick）。
- Vectorscan 通过 FFI 隔离在 `hxwaf-match` crate，`scratch` 空间按线程分配；纯 Rust 后端同时用于差分测试对照。

### 6.5 执行限额

| 限额 | 默认值 | 超限行为 |
| :--- | :--- | :--- |
| 单字段检查长度 | 8KB（Header）/ 128KB（Body） | 截断 + 打标 |
| 解码递归深度 | 3 层 | 停止解码 + 打标 `decode_depth_exceeded` |
| JSON 嵌套深度 / 元素数 | 64 / 10,000 | 停止解析 + 打标 |
| 单请求规则确认次数 | 2,000 | 剩余规则跳过 + 计数 |
| 单请求检测 CPU 预算 | 2ms（协作式步数+粗粒度时钟检查） | 按路由 Fail-Open/Closed |

> **协作式预算实现红线**：Tokio 异步运行时无法用 `tokio::time::timeout` 抢占同步 CPU 计算。预算通过"**确定性输入/步数上限** + **阶段边界及每 N（如 64）次规则确认/AST 节点读取 `CLOCK_MONOTONIC_COARSE` 时钟** + **Wasmtime fuel/epoch 中断**"协同保障，并通过 `max_poll_duration ≤ 3ms` 门禁实测验证（见[验证与测试 §4.3](TESTING_AND_VALIDATION.md#43-协作式预算防卡死测试anti-stall-gate)）。

---

## 7. 规范化与解析一致性

- **分级 HTTP 兼容画像（`Strict` / `Balanced` / `Legacy-Compat`）**：所有模式均强制执行防走私硬底线（拒绝值冲突的重复 `Content-Length`、`CL`+`TE` 共存、非法 chunk、CRLF 注入、NUL 字节）；针对遗留业务（下划线头名、HTTP/1.0 无 `Host`、`GET` 带 Body、GBK/GB18030 编码）按路由最小范围开启兼容开关并显式打标（详见[遗留适配 §5](LEGACY_ADAPTATION.md#5-遗留协议字符集与老旧业务兼容)）。
- **递归解码**：URL（含 `%u`）、HTML 实体、Unicode 归一化（NFKC 可选）、Base64（按字段启用）、GBK/GB18030 按画像转 UTF-8、大小写与空白折叠。
- **后端解析画像（Backend Profile）**：不同后端（Nginx/Go、Tomcat/Spring、IIS/ASP、PHP/Apache、Node）对路径、矩阵参数（`;jsessionid`）、反斜杠 `\`、`%2F` 及 **HTTP 参数污染（HPP）**（取首值/末值/逗号拼接）的解析存在差异。路由可绑定后端画像，WAF 按后端语义规范化后再检测，从根源消除"解析差异型绕过"。
- **内容类型**：以实际内容嗅探与声明类型交叉校验，声明与实际不一致本身即为一个 Signal。

---

## 8. 状态管理与限流

- **算法**：GCRA（每个键仅存一个时间戳，内存效率高、无突刺），支持多维组合键（IP、/24、JA4、Cookie、Header、账号、路由）。
- **键空间保护**：分片并发缓存 + 容量上限 + TinyLFU 淘汰，防止攻击者用海量随机键撑爆内存。
- **全局限流三级策略**：

| 方案 | 机制 | 适用 | 版本 |
| :--- | :--- | :--- | :--- |
| A. 一致性哈希亲和 | L4 层按源 IP 一致性哈希（Maglev），同一客户端固定落到同一节点（**适用于非 CDN 直连域名**；前置 CDN 时 L4 仅见 CDN 回源节点 IP，单用户请求会散列至多节点） | 直连域 IP 维度 CC | v0.3 |
| B. 配额分摊 + 热点快通广播 | 路由总量 = 全局配额 ÷ 健康节点数；针对 **CDN 后单用户真实 IP/指纹**，采用单节点突发阈值 + 超限热点键轻量跨节点广播（Gossip/动态名单快通，秒级收敛） | **前置 CDN 主流流量 CC** / 路由总量保护 | v0.3 |
| C. 异步流式聚合 | 节点周期上报计数至集中计数服务，回写超限键为短期名单（最终一致） | 账号级登录爆破、低慢速撞库、跨区域聚合 | v0.5 |

> 热路径**禁止同步访问 Redis 等外部存储**。外部计数服务不可用时退化为方案 A/B。

- **热点下沉**：用户态识别出的高频恶意键（IP）上报 eBPF Agent，写入 XDP 阻断 Map（v0.6），**写入前必须经过基础设施 Never-Drop 白名单校验**（见[遗留适配 §2.1](LEGACY_ADAPTATION.md#21-ebpfxdp-基础设施防误杀红线never-drop-allowlist)）。

---

## 9. 配置与策略分发

### 9.1 三类配置通道

| 通道 | 内容 | 变更频率 | 下发方式 | 收敛目标 |
| :--- | :--- | :--- | :--- | :--- |
| **静态配置** | 监听、上游、证书引用、全局限额 | 低 | 随二进制/部署系统发布 | 分波次 |
| **策略包** | 规则集、豁免、IR、路由画像（平台无关） | 中（日级） | 对象存储拉取 + gRPC 通知（隔离内网可退化为本地 HTTP/文件仓库） | 分波次 ≤ 15min |
| **动态名单** | IP/指纹/账号封禁与放行、短 TTL | 高（秒级） | 增量流（Delta）+ 周期全量快照 | P99 ≤ 10s |

### 9.2 策略包生命周期

```mermaid
stateDiagram-v2
    [*] --> Fetched: 收到通知或周期轮询
    Fetched --> Verified: 验签 + 哈希校验
    Verified --> Compatible: Schema 版本 / 最低数据面版本检查
    Compatible --> Compiled: 后台线程加载或编译匹配库
    Compiled --> SelfTested: 内置测试语料判定结果比对
    SelfTested --> Active: ArcSwap 原子切换
    Active --> LKG: 运行稳定后持久化为 Last-Known-Good
    Verified --> Rejected: 签名失败
    Compatible --> Rejected: 不兼容
    Compiled --> Rejected: 编译失败或超时
    SelfTested --> Rejected: 判定偏差超阈值
    Rejected --> [*]: 保持旧版本并告警
```

- **不可变 + 内容寻址**：策略包以内容哈希标识，带单调递增版本号，防止回滚攻击。
- **拉模式为主**：通知只是提示，丢失不影响正确性；数据面周期轮询兜底。
- **LKG 启动**：节点重启时优先加载本地 LKG，控制面不可达不影响启动与防护。
- **回滚**：将 Cell 目标版本指回上一版本（本地已缓存），秒级完成。

### 9.3 证书与私钥

- 私钥存于 KMS/Vault，以节点身份（mTLS/SPIFFE）获取；为兼容"**KMS/控制面不可达时节点重启依赖 LKG 恢复**"，节点可在本地保存**经节点 KEK/TPM 硬件封装且带有限 TTL 的加密私钥缓存**（严禁明文落盘）；无本地缓存且 KMS 不可达时进入降级告警并支持配置静态加密文件包兜底。
- 证书按 SNI 惰性加载 + LRU 缓存，支持数万张证书及非 SNI 默认证书；OCSP Stapling 后台刷新（隔离内网支持延长缓存与离线刷新）。
- TLS Session Ticket 密钥由控制面集中轮换，同一 Cell（含 `hxwaf-proxy` 与 `hxwaf-quic`）共享，确保跨节点与跨协议会话恢复。
- 远期评估 Keyless（私钥签名服务化）以缩小私钥暴露面。

---

## 10. 扩展性设计

| 扩展点 | 机制 | 隔离与约束 |
| :--- | :--- | :--- |
| **新字段** | 字段目录注册解析器 | 声明成本系数，编译期可见 |
| **新检测器** | 实现 `Detector` trait，编译期注册 | 每个检测器独立预算、独立开关、`catch_unwind` 边界 |
| **新动作** | 动作注册表 | 终结/非终结属性声明 |
| **新协议** | Codec 插件（GraphQL、gRPC 消息级、WebSocket 帧） | 有界解析 |
| **租户自定义逻辑** | Wasm（Wasmtime，WASI 0.2+ 组件模型），可选兼容 Proxy-Wasm ABI | fuel/epoch 中断、内存上限、默认关闭、仅非关键阶段 |
| **新 ML 模型** | 旁路评分服务，结果作为 Signal/动态名单回流 | 不进入热路径 |
| **契约演进** | Protobuf + `buf breaking` 检查；策略包 Schema 版本化 | 数据面支持 N-1 版本 Schema |

**多租户隔离**：租户不仅支持按 `Host` 识别，也支持按 **`Host + Path Prefix + Method`** 归属（适配多个历史业务线共用同一主域名的巨型单体场景）；每租户限制规则数、正则复杂度、检测 CPU 份额与日志配额，防止"吵闹邻居"。

---

## 11. 并发、资源与降级

### 11.1 资源模型

- Pingora 多线程 Tokio 运行时，热路径禁止阻塞 I/O 调用；同步 CPU 密集检测受确定性步数上限与协作式时钟预算约束，防止单任务长时间霸占工作线程引发同核队头阻塞。
- 内存分配器：jemalloc/mimalloc；每请求 Body 缓冲上限 + 全局内存水位线。
- NUMA 亲和、RSS/IRQ 绑核、`SO_REUSEPORT` 分摊 accept。

### 11.2 过载分级保护（带滞回）

| 级别 | 触发（进入/退出） | 行为 |
| :--- | :--- | :--- |
| **L0 正常** | CPU < 60% | 全量检测 |
| **L1 轻载降级** | 进入 > 70%，退出 < 60% | 关闭 PL3/PL4 与响应检查；访问日志采样率减半 |
| **L2 重载降级** | 进入 > 80%，退出 < 70% | Body 检查上限降至 16KB；仅保留高置信度规则 |
| **L3 生存模式** | 进入 > 90%，退出 < 80% | 仅保留名单 + 限流 + 紧急规则，其余 Fail-Open |

所有级别变化产生指标与事件，L2 及以上触发告警。

### 11.3 故障模式矩阵

| 故障 | 检测 | 行为 |
| :--- | :--- | :--- |
| 控制面不可达 | 通知流断开 + 轮询失败 | 继续使用当前版本；LKG 年龄超阈值告警 |
| 策略包损坏/签名失败 | 验签 | 拒绝，保持旧版本，告警 |
| 匹配库编译失败/超时 | 编译看门狗 | 拒绝，保持旧版本 |
| 检测器 panic | `catch_unwind` | 该请求按路由策略处理，检测器计数熔断（连续异常自动禁用） |
| 检测超时 | 预算计时 | 按路由 Fail-Open/Closed |
| 内存水位过高 | 水位线 | 暂停 Body 缓冲（流式透传），拒绝新的大请求检测 |
| 日志链路背压 | 队列水位 | 丢弃采样访问日志；安全事件溢出至本地磁盘队列 |
| 上游大面积故障 | 被动/主动健康检查 | 熔断、快速失败，不在 WAF 层堆积连接 |
| eBPF 加载失败 | 加载返回码 | 退化为纯用户态，告警 |
| 进程崩溃 | systemd + L4 健康检查 | 自动拉起、摘除；崩溃循环触发二进制自动回滚 |

---

## 12. 自身安全设计

- **内存安全**：除 FFI crate（`hxwaf-match`、TLS）外 `#![forbid(unsafe_code)]`；FFI crate 必须有安全封装与 Miri/ASan 测试。
- **持续 Fuzz**：所有解析器（HTTP、JSON、Multipart、解码器、DSL）接入 `cargo-fuzz`，CI 中持续运行（ClusterFuzzLite 等）。
- **差分测试**：HTTP 解析结果与主流后端（Nginx、Tomcat、Node、Go）差分比对，发现解析差异即为潜在绕过。
- **供应链**：`cargo-deny`（许可证/来源）、`cargo-audit`（漏洞）、`cargo-vet`（审计）；生成 SBOM（CycloneDX）；SLSA L3 构建溯源；二进制与策略包均以 Sigstore/cosign 签名。
- **通信与身份**：数据面 ↔ 控制面 mTLS（SPIFFE ID）；管理接口仅本机 UDS + 鉴权；公网入口强制剥离内部元数据信封头与未认证的代理标记头，防止外部伪造。
- **最小权限**：代理进程非 root，仅 `CAP_NET_BIND_SERVICE`；eBPF Agent 独立进程，仅 `CAP_BPF`/`CAP_NET_ADMIN`。
- **变更安全**：生产拦截类变更需双人审批（4-eyes）；审计日志不可篡改。
- **隐私合规**：日志字段级脱敏（Cookie、Authorization、手机号、身份证号等），满足《个人信息保护法》/GDPR；安全日志留存 ≥ 6 个月（《网络安全法》第二十一条）。
- **密码合规（可选）**：国密 TLCP（SM2/SM3/SM4）通过可插拔 TLS 后端支持（如铜锁 Tongsuo），按业务需要开启。

---

## 13. 接口契约

| 接口 | 协议 | 说明 |
| :--- | :--- | :--- |
| 控制面 API | gRPC + REST | 租户、域名、规则、名单、发布、审计 |
| 策略包 | Protobuf（签名 + 内容寻址） | Schema 版本化，兼容 N-1 |
| 动态名单 | gRPC Stream（Delta + Snapshot） | 带 TTL |
| 安全事件 | Protobuf → Kafka；可映射 **OCSF** | 便于对接 SIEM |
| 指标 | Prometheus / OTLP | 严格控制标签基数 |
| Trace | W3C `traceparent` | 透传并记录 WAF 阶段 Span |
| 本地管理 | Admin HTTP（`hxwafctl --admin http://127.0.0.1:9090`，非回环需 `admin_auth_token`；后续可扩展 UDS） | Kill Switch、状态、紧急封禁、重载、Explainer |

---

## 14. 性能基准规范

所有性能 SLO 必须注明 Profile 与硬件，使用**开环固定到达率发生器（如 `wrk2` / `Nighthawk`）**避免协调遗漏失真，并在三机物理隔离压测床上与同硬件 Nginx 基线对比（完整测试床与方法见[验证与测试 §2 & §5](TESTING_AND_VALIDATION.md#5-性能容量与长稳烤机方案l5)）：

| Profile | 场景 | 工具 |
| :--- | :--- | :--- |
| **A** | HTTPS 长连接，H1.1，1KB GET，无规则 | `wrk2` / `Nighthawk` |
| **B-0** | HTTPS 长连接，H2，4KB JSON POST，**无规则**（v0.1 透明代理基线） | `Nighthawk` / `h2load` |
| **B** | HTTPS 长连接，H2，4KB JSON POST，托管规则集 PL1（不含响应体检测 / 含响应体检测分开统计） | `Nighthawk` / `k6` |
| **C** | TLS 新建握手速率（ECDSA P-256，对比开启/关闭 `X25519MLKEM768`） | `h2load` / 自研 |
| **D** | 攻击混合流量（10% 恶意、CC 突发 5×、随机限流键洪泛） | `hxwaf-replay` |
| **E** | 大 Body（1MB~100MB 上传）、SSE 长流与慢速/协议攻击（Slowloris / H2 Rapid Reset） | 自研 |
| **F** | HTTP/3（QUIC Frontend）与 XDP 高 PPS 洪水混合压测（v0.6+） | `TRex` / `pktgen` / `h2load` |

基准结果存档于 CI，任何合并若导致 Profile A/B-0/B 的 P99 回退 > 5% 或吞吐回退 > 3% 即阻断；老旧 `x86-64-v2` 降级后端单独建立基线档案。

---

## 15. 技术选型与许可证

| 领域 | 选型 | 许可证 | 备注 |
| :--- | :--- | :--- | :--- |
| 代理框架 | Pingora | Apache-2.0 | 开源版无下游 HTTP/3 |
| TLS | BoringSSL | ISC/OpenSSL 类 | PQ 混合密钥交换；可选 rustls（aws-lc-rs） |
| HTTP/3 | quiche | BSD-2-Clause | 独立 QUIC Frontend |
| 多模式匹配 | **Vectorscan** | BSD-3-Clause | **禁止使用 Intel Hyperscan ≥ 5.5（已闭源）** |
| 正则 | regex-automata | MIT/Apache-2.0 | 线性时间保证 |
| eBPF | Aya | MIT/Apache-2.0 | CO-RE |
| JA4（TLS） | 自研实现 | BSD-3-Clause（规范） | 可商用 |
| JA4H / JA4T 等 | 自研实现 | **FoxIO License 1.1** | **已确认为内部自用，默认启用 `ja4plus`**（保留 feature 隔离与 FoxIO 署名，详见 [ADR-0006](adr/0006-fingerprint-licensing.md)） |
| Wasm | Wasmtime | Apache-2.0 | — |
| 控制面 | Go + PostgreSQL | — | — |
| 数据管道 | Vector / Kafka / Flink / ClickHouse | MPL-2.0 / Apache-2.0 | — |
