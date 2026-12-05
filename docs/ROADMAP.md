# HXWAF 长期演进路线图

> 状态：已确认 v1.0 ｜ 更新：2026-12-05
> 关联文档：[技术架构](TECHNICAL_ARCHITECTURE.md) · [部署架构](DEPLOYMENT.md) · [遗留适配](LEGACY_ADAPTATION.md) · [验证与测试](TESTING_AND_VALIDATION.md) · [运维手册](OPERATIONS.md) · [技术雷达](TECH_RADAR.md)

> **核心原则**：从最小可用集起步，**先敢上生产、绝不拖垮业务 → 再能精准拦截 → 再压低误报与提效 → 最后进化为智能化全栈 WAAP**。
> 每个版本必须具备：**核心范围、非目标、生产验证方式、量化验收门禁、回滚方案**。所有性能指标以[基准测试 Profile](TECHNICAL_ARCHITECTURE.md#14-性能基准规范) 为口径。

---

## 0. 总览

```mermaid
flowchart LR
    M0["M0 工程基座"] --> V01["v0.1 透明代理"]
    V01 --> V02["v0.2 准入与分发"]
    V02 --> V03["v0.3 限流与特征"]
    V03 --> V04["v0.4 语义检测"]
    V04 --> V05["v0.5 控制面"]
    V05 --> V06["v0.6 内核卸载与 H3"]
    V06 --> V07["v0.7 Bot 管理"]
    V07 --> V08["v0.8 API 安全"]
    V08 --> V09["v0.9 异步 AI"]
    V09 --> V10["v1.0 全栈 WAAP"]
```

| 版本 | 主题 | 预估周期* | 流量覆盖目标 |
| :--- | :--- | :--- | :--- |
| M0 | 工程基座 | 4 周 | — |
| v0.1 | 透明高性能代理与源站隐身 | 6~8 周 | CDN 回源 0.1%~1% 真实流量 |
| v0.2 | 基础准入、策略分发、Shadow | 4~6 周 | 5% |
| v0.3 | CC 限流与无回溯特征防护 | 6 周 | 10~20% |
| v0.4 | 语义检测与 OWASP 防护 | 8~10 周 | 30% |
| v0.5 | 控制面与标准化发布 | 8 周 | 50% |
| v0.6 | eBPF/XDP 卸载与 HTTP/3 | 6~8 周 | 70% |
| v0.7 | JA4 指纹与 Bot 管理 | 8 周 | 90% |
| v0.8 | API 安全与正安全模型 | 10 周 | 全量 |
| v0.9 | 异步 AI 风控与智能运营 | 10~12 周 | 全量 |
| v1.0 | AI Gateway / LLM 防护、多区域联邦 | 10~12 周 | 全量 |

\* 以 8~12 人团队（Rust 4~6、Go 2~3、数据/算法 1~2、SRE 1~2、安全研究 1）估算，仅供规划参考，需在 M0 结束时校准。

### 0.1 核心交付里程碑（M0 ~ M5）

每个交付里程碑均定义为**可独立上线收尾（Stoppable Checkpoint）、具备明确业务可感知价值且需跨部门签字准出**的管理节点：

| 里程碑 | 对应版本 | 累计周期* | 生产流量目标 | 核心业务交付价值 | 关键验收签字方 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **M0：工程基座就绪** | `M0` | T + 1 月（4 周） | 0% | 三机压测床与同机 Nginx 基线落盘，CI/Fuzz/原始字节回放工具就绪，**用实测数据校准性能与排期** | 架构 / QA |
| **M1：生产真流量破冰** | `v0.1` | T + 2.5~3 月 | CDN 回源 0.1%→1% | **解决“敢上生产”**：真实串联性能 ≥ Nginx、Origin Cloaking 防绕过直打生效、CDN 回源异常秒级自动切回 | SRE / 试点业务 |
| **M2：MVP 安全防线上线** | `v0.2 ~ v0.3` | T + 5.5~6 月 | 10%~20% | **具备实战止血能力**：30s 紧急封禁、多维 CC 抗突发（含 CDN 跨节点热点快通）、高频扫描拦截与 L0~L3 过载保护 | 安全运营 / SRE |
| **M3：规模化替代旧 WAF** | `v0.4 ~ v0.5` | T + 9~10 月 | 50% 核心流量 | **具备下线存量商业/老旧 WAF 条件**：语义检测大幅压低误报、`hxwaf-migrate` 规则迁移对账、Go 控制面 5min 0day 虚拟补丁与 ACA 自动回滚 | 安全运营 / 业务方 / SRE |
| **M4：全量现代化 WAAP** | `v0.6 ~ v0.8` | T + 14~16 月 | **100% 全量** | **全面防护升级**：XDP 抗绕过源站洪水、`JA4H`/`JA4` 反爬虫与代理池治理、Web Bot Auth 与 API 资产/正安全校验 | 安全 / 核心业务线 / SRE |
| **M5：AI 时代与多区终态** | `v0.9 ~ v1.0` | T + 19~22 月 | 100% + AI 流量 | **面向未来演进**：异步 AI 风控与智能运营降本、Wasm 租户扩展、LLM/Agent 护栏、跨 Region RTO ≤ 5min 容灾 | 安全 / 架构 / 业务高管 |

### 0.2 横切能力演进

| 能力 | M0~v0.1 | v0.2~v0.3 | v0.4~v0.5 | v0.6~v0.8 | v0.9~v1.0 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **稳定性** | Fail-Open、预算框架、H2 攻击防护、LKG | 过载分级 L0~L3 | 路由级 Fail-Closed、检测器熔断 | Cell + Shuffle Sharding | 多区域联邦容灾 |
| **可运维** | 指标/日志骨架、Runbook 首批 | `hxwafctl`、Kill Switch | 控制面、ACA、自动回滚 | 混沌演练常态化 | LLM 辅助运营 |
| **可扩展** | Monorepo、Protobuf 契约 | DSL + 字段目录 | Detector trait、信号决策解耦 | Codec 插件 | Wasm 插件 |
| **安全质量** | Fuzz、供应链扫描 | 规则单测框架 | 差分测试、回放回归 | 红队常态化 | — |
| **前沿性** | PQ TLS | — | — | eBPF、HTTP/3、JA4、Web Bot Auth | AI 安全、Privacy Pass |

---

## M0 — 工程基座（零生产流量）

- **核心范围**：
  - Monorepo 骨架（Cargo workspace + Go 模块 + `proto/`），CI（构建、`clippy`、单测、`Miri`/`ASan`/`loom`、`cargo-deny`/`cargo-audit`、SBOM、签名）。
  - **三机物理隔离压测床**：固化开环压测 Profile A~E 与目标硬件，产出同硬件 **Nginx 基线**；CI 性能回退门禁。
  - **Fuzz 框架**与首批 HTTP 解析语料；**原始字节保真录制与无副作用回放工具（`hxwaf-replay`，含保格式脱敏）**原型。
  - 规则测试框架雏形（正/负样本用例格式）。
- **非目标**：任何生产流量。
- **验收门禁**：CI 全绿；Nginx 基线数据归档；回放工具能读取采样数据并重放至测试集群。

---

## 第一阶段：最小可行集与零风险生产接入

### v0.1 — 透明高性能代理底座与源站隐身

- **核心范围**：
  - Pingora L7 反向代理：H1.0/H1.1/H2/WebSocket/gRPC 透传、SSE/大上传零缓冲流式转发、Sticky Session（按需）、TLS 终止（BoringSSL，支持按域开关 `X25519MLKEM768` 与 TLS 1.2 回退、非 SNI 默认证书）、SNI 选证、上游健康检查、共享连接池。
  - **前置 CDN 信任链与源站隐身（Origin Cloaking）**：按 CDN 厂商绑定回源 CIDR 右起剥离 XFF、支持回源 CIDR 双缓冲同步、默认拒绝非 CDN CIDR 绕过直打源站（见 [ADR-0008](adr/0008-cdn-fronted-architecture.md)）；兼容 PROXY v1/v2、TOA、请求 ID 注入、W3C Trace 透传。
  - **协议防护基线与遗留兼容**：Header/Body/连接数限额、慢速连接超时、HTTP/2 Rapid Reset / CONTINUATION Flood / MadeYouReset 防护、防走私硬底线 + `Strict/Balanced/Legacy-Compat` 三级兼容画像。
  - 4 级运行环境自动探测（`Full/VM/K8s/Legacy`）、全局 Fail-Open 开关与阶段预算框架；本地配置与加密密钥 LKG；`/livez` `/readyz`（防雪崩红线）。
  - 指标（Prometheus）+ 异步结构化日志 → Vector → ClickHouse（或直写现有 Syslog/ES）。
  - Pingora 优雅升级（FD 接管 + systemd 托管 + H2 `GOAWAY` 分级排空）。
- **非目标**：任何内容特征拦截规则；HTTP/3；图形化控制面。
- **生产验证**：预发三机压测床完成 7×24 烤机后，直接在 **CDN 回源源站池切入 0.1% → 1% 真实流量**（模式 A，开启 CDN 回源健康检查与 5xx/超时秒级自动回切原源站；Mode C1 镜像作为可选辅助）。
- **验收门禁**：
  - Profile A / B-0（无规则基准）吞吐 ≥ 同硬件 Nginx 基线的 100%，新增 P99 ≤ 0.5ms；
  - 预发烤机与生产灰度 7×24 无崩溃、无内存增长趋势；优雅升级与节点摘除零请求失败；非 CDN 直打请求 100% 被 Origin Cloaking 拦截；
  - H2 攻击模拟（Profile E）下节点保持可用；L4 健康检查在单上游故障或高压下不发生误摘除雪崩。
- **回滚**：CDN 回源源站池权重秒切回原源站（或健康检查自动摘除）。

### v0.2 — 基础准入、策略分发与 Shadow 模式

- **核心范围**：
  - DSL 最小集（IP/CIDR、Host、URI、Method、Header），支持 **`Host + Path Prefix + Method`** 粒度绑定（适配巨型单体域名），字段目录 v1；动作 `allow/log/block`，**Shadow 模式**与按请求哈希灰度。
  - **策略包协议 v1**（平台无关、不可变、签名、单调版本），以 **GitOps** 生成：Git → CI 编译/签名 → 对象存储（内网可用静态 HTTP/本地目录替代）→ 数据面拉取 → 验签 → 自检 → `ArcSwap` 切换 → LKG（见 [ADR-0004](adr/0004-control-plane-and-distribution.md)）。
  - 紧急名单通道（独立小文件，高频轮询）；`hxwafctl` 首版（status / killswitch）；可选过渡模式 **C+（镜像+联动封禁）**、**E（存量网关外置鉴权）** 与 **F（L4 SNI 直通）**。
- **非目标**：图形化控制面；多租户。
- **生产验证**：1~2 个真实业务 48 小时 Shadow 核对；演练"紧急封禁 IP"与"全局 Fail-Open"。
- **验收门禁**：单节点切换 ≤ 1s 且零连接重置；策略包全网收敛 P99 ≤ 60s，紧急名单 ≤ 30s；单次基础规则评估新增 ≤ 50µs；坏包（签名错误/语法错误）被 100% 拒绝。
- **回滚**：目标版本指回上一策略包（本地已缓存）。

### v0.3 — CC 限流与无回溯基础特征防护

- **核心范围**：
  - GCRA 多维限流 + 有界键空间；路由总量配额分摊 + **针对前置 CDN 多回源节点散列的热点限流键跨节点快通广播**（直连域保留 L4 一致性哈希亲和，见 [ADR-0008](adr/0008-cdn-fronted-architecture.md)）。
  - Vectorscan（按平台独立分发工件）+ `regex-automata`（老旧 `x86-64-v2` 自动降级纯 Rust）预过滤/确认引擎；首批高置信度托管规则（扫描器、敏感路径、基础 SQLi/XSS/RCE）。
  - **规则单测框架 + 离线回放回归**（发布前门禁）；过载分级 L0~L3。
- **非目标**：语义检测；集中计数服务。
- **生产验证**：规则全量 Shadow 评估误报 → 极低误报规则组切 `enforce`；非高峰 CC 压测演练。
- **验收门禁**：待晋级规则 Shadow 分层抽样精准率（Precision）≥ 99.5%，Enforce 正常用户误伤 ≤ 0.001%（拦截口径 ≤ 0.1%）；限流路径新增 P99 ≤ 0.2ms；5× CC 突发下源站负载平稳；随机键攻击下内存有界。
- **回滚**：规则组切回 Shadow（紧急通道 ≤ 30s）。

---

## 第二阶段：深度检测与规模化治理

### v0.4 — 语义检测与完整 OWASP 防护

- **核心范围**：
  - 规范化管道（递归解码、GBK/GB18030 按需转码、JSON/Form/Multipart/XML 有界解析）与 **后端 HPP 解析画像**（`nginx-go`/`tomcat-spring`/`iis-asp`/`php-apache`）。
  - SQLi/XSS/命令注入语义检测器；异常评分 + Paranoia Level（PL1~PL4）；信号—决策解耦。
  - 字段/路由级豁免；Body 截断与预算降级；**OWASP CRS v4 子集转译工具**与 **`hxwaf-migrate` 存量规则迁移工具**（ModSecurity SecLang / Nginx Lua / 商业 WAF 导出规则转译 + 回放等价性比对）。
  - HTTP 解析差分测试接入 CI。
- **生产验证**：回放平台对比 v0.3/v0.4 检出与误报；核心业务 `PL1 Shadow → 豁免调优 → enforce`。
- **验收门禁**：基准攻防集（如 GoTestWAF）检出率显著提升，同时生产误报率较 v0.3 纯特征方案下降 ≥ 50%；Profile B（不含响应体检测）新增 P99 ≤ 2ms（含响应体检测 ≤ 3ms）。
- **回滚**：检测器级开关 / PL 回退。

### v0.5 — 控制面、安全观测与标准化发布

- **核心范围**：
  - Go 控制面：多租户、RBAC/SSO、审批（4-eyes）、审计、版本与一键回滚；替换 GitOps 生产端，**分发协议不变**。
  - Rollout Controller：Cell 波次发布 + **自动金丝雀分析（ACA）** + 自动回滚。
  - 动态名单增量通道（≤ 10s）；集中异步计数服务（全局语义方案 C）。
  - Kafka → ClickHouse 安全大盘、`hxwafctl explain` 请求决策还原；路由级 Fail-Closed、检测器熔断。
- **生产验证**：覆盖 50% 核心流量；0day 虚拟补丁红蓝演练；控制面整体断开演练。
- **验收门禁**：虚拟补丁从编写到金丝雀生效 ≤ 5min；紧急名单收敛 P99 ≤ 10s；控制面断开 24h 数据面无影响。
- **回滚**：控制面异常时退回 GitOps 生产端（协议兼容）。

---

## 第三阶段：内核卸载、Bot 与 API 安全

### v0.6 — eBPF/XDP 内核卸载与 HTTP/3 接入

- **核心范围**：
  - Aya 实现的 XDP 阻断 Map、L4 速率限制、SYN 防护（强制内置 **Never-Drop 基础设施白名单** 保护全部 CDN 回源网段，重点在网卡层秒级丢弃**绕过 CDN 直打源站的洪水**，支持 IPIP/GRE/VLAN 隧道解封装）；用户态热点自动下沉（带 TTL，SNAT 场景自动禁用源 IP 级 XDP 封禁）。
  - `TCP_SAVE_SYN`/eBPF 采集直连域 TCP 特征（为 JA4T 准备）。
  - **QUIC Frontend**（quiche）针对**非 CDN 直连域名**按需提供 HTTP/3，通过**已认证 UDS 元数据信封**传递真实 IP/SNI/QUIC JA4，共享证书与 Ticket 缓存，L4 UDP/443 对接 QUIC-LB CID 路由（见 [ADR-0002](adr/0002-tls-and-http3.md)、[ADR-0008](adr/0008-cdn-fronted-architecture.md)）。
- **前置条件**：节点内核 ≥ 6.1、网卡支持原生 XDP；明确与现有高防/清洗设备的分工。
- **生产验证**：XDP 先 `PASS + 计数` 核对，再 `DROP`；HTTP/3 先对金丝雀 Cell 通过 `Alt-Svc` 开放。
- **验收门禁**：原生 XDP 单核丢包 ≥ 500 万 PPS（Profile F，视网卡驱动），基础设施 Never-Drop 误丢包 = 0；攻击期间正常请求 P99 无显著波动；HTTP/3 新增 P99 ≤ 1ms。
- **回滚**：卸载 XDP 程序（退化为纯用户态）；撤销 `Alt-Svc`。

### v0.7 — JA4 指纹与分层 Bot 管理

- **核心范围**：
  - **企业内部自用全套启用 `ja4plus`**：默认启用剔除 CDN 注入头后的归一化 **`JA4H`** + CDN 受信回源头透传 **`JA4`** + 直连域原生 **`JA4`/`JA4T`**（保留 `ja4plus` feature 隔离与 FoxIO 署名，见 [ADR-0006](adr/0006-fingerprint-licensing.md)、[ADR-0008](adr/0008-cdn-fronted-architecture.md)）；按指纹聚合限流与跨层一致性检测。
  - 挑战平台（**客户端类型感知**）：浏览器端无感 JS PoW / 交互式验证，API/gRPC/App 端返回结构化 JSON 429·403 / gRPC 状态码 / Tarpit / 蜜罐数据。
  - **Web Bot Auth（RFC 9421）验证**：识别可信爬虫与 AI Agent，支持"已验证 ≠ 已授权"的策略配置；AI 爬虫访问策略。
- **注意**：前置 CDN 终止 TLS 的域名需 CDN 透传指纹（见[部署架构 §2.1](DEPLOYMENT.md#21-前置多-cdn-时的关键注意事项)）。
- **生产验证**：登录、领券、搜索等高价值接口先观测，量化自动化流量；高置信度伪造指纹先开无感挑战，监控转化率。
- **验收门禁**：正常用户误伤 ≤ 0.001%；代理池爬虫拦截率 ≥ 90%；指纹计算新增 ≤ 50µs。
- **回滚**：挑战策略切 Shadow。

### v0.8 — API 安全与正安全模型

- **核心范围**：
  - GraphQL（深度/复杂度限制）、gRPC 消息级解析 Codec。
  - 旁路 API 资产发现（Shadow/Zombie API）、响应侧敏感数据外泄检测。
  - OpenAPI Schema 导入/自动学习，核心接口正安全校验；BOLA 枚举、Mass Assignment 检测。
- **生产验证**：旁路学习 1~2 周生成基线 → 研发确认 → 资金/账号接口 Shadow → enforce。
- **验收门禁**：核心域 API 发现覆盖率 ≥ 95%；外泄告警延迟 ≤ 5s。
- **回滚**：Schema 校验切 Shadow。

---

## 第四阶段：智能化与 AI 时代防护

### v0.9 — 异步 AI 风控与智能运营

- **核心范围**：
  - 会话级行为特征异步送入流式引擎，GBDT/蒸馏 SLM 评分，结果以短期名单/会话标签回流（不进热路径）。
  - 误报与攻击聚类、规则推荐；**LLM 辅助规则编写与误报分诊（人在回路，所有建议需人工审批）**。
  - Wasm 插件（Wasmtime）开放给租户自定义逻辑。
- **生产验证**：旁路评估 Precision/Recall，仅高置信度会话自动下发无感挑战；对抗样本再训练闭环。
- **验收门禁**：热路径零推理延迟；变种载荷检出率提升；人工调优耗时下降 ≥ 50%。
- **回滚**：停止模型结果回流（名单 TTL 自然过期）。

### v1.0 — 全栈 WAAP + AI Gateway / LLM 防护

- **核心范围**：
  - LLM Guardrails（OWASP LLM Top 10）：Prompt Injection/越狱检测、System Prompt 防泄露、输出 PII/合规审查、Token 预算与 Unbounded Consumption 防护、MCP/Agent 工具调用护栏。
  - 多区域联邦控制面、跨区域容灾；评估 Privacy Pass、ECH、ML-DSA（见[技术雷达](TECH_RADAR.md)）。
- **生产验证**：接入内外部 AI 对话与 Agent API，验证延迟与拦截有效性。
- **验收门禁**：区域级故障 RTO ≤ 5min；Web / API / Bot / LLM 四大安全域完整覆盖。

---

## 路线图治理

- 每个版本结束时召开评审：逐项核对 [分版本测试实施计划与硬门禁](TESTING_AND_VALIDATION.md#9-分版本验证与测试实施计划m0--v10)、更新 [技术雷达](TECH_RADAR.md) 与 ADR、校准后续周期。
- 门禁未达成不得进入下一版本的流量扩大阶段；可并行开发，但不得并行放量。
- 本路线图每季度复审一次。
