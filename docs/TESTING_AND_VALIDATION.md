# HXWAF 验证与测试方案及实施计划

> 状态：草案 v0.1 ｜ 更新：2026-12-05 ｜ 适用版本：M0 ~ v1.0
> 关联文档：[技术架构](TECHNICAL_ARCHITECTURE.md) · [部署架构](DEPLOYMENT.md) · [遗留适配](LEGACY_ADAPTATION.md) · [运维手册](OPERATIONS.md) · [路线图](ROADMAP.md)

面向大流量互联网企业的 WAF 系统，任何一处解析崩溃、正则卡死、误摘流或大面积误报都会直接演变为全站生产事故。本文档制定覆盖研发全生命周期与生产渐进放量的**验证金字塔、标准测试床、七大专项测试方案、生产验证 SOP 以及 M0~v1.0 分版本测试实施计划**。

---

## 1. 验证总则与金字塔模型

### 1.1 五条测试铁律

1. **左移硬门禁（Shift-Left）**：内存安全、线性时间复杂度、协议差分一致性与性能回退在 CI 阶段直接阻断合并，绝不带病进入预发。
2. **原始字节级保真（Wire-Level Fidelity）**：流量录制与回放必须保留原始字节流（含非 UTF-8/GBK、重复 Header、Header 顺序、Chunk 边界），严禁用有损 JSON 文本近似代替真实报文。
3. **开环延迟测量（Open-Loop Benchmarking）**：所有尾延迟（P99/P99.9）测试必须使用固定到达率的开环压测工具（如 `wrk2` / Envoy `Nighthawk`），消除"协调遗漏（Coordinated Omission）"导致的虚假低延迟。
4. **攻防检出与良性零误伤双门禁**：任何规则或检测器升级必须同时通过"恶意载荷检出率（TPR）"与"分层抽样单规则精准率（Precision ≥ 99.5%）"考核。
5. **故障常态化注入（Chaos-First）**：所有降级开关、LKG 兜底、毒策略包拒绝与防雪崩机制，必须通过故障注入实测通过后方可宣称具备该能力。

### 1.2 七层验证金字塔

```mermaid
flowchart TB
    L7["L7 生产渐进验证与混沌演练（L7 Mirror → Shadow → 金丝雀 ACA → 分波次 + Game Day）"]
    L6["L6 遗留与复杂拓扑兼容测试（4 级环境画像 × 多 CDN/SNAT/隧道 × GBK/HPP/旧 WAF 对账）"]
    L5["L5 性能、容量与 7×24h 长稳烤机（Profile A~F 开环压测 + 热更新/热升级毛刺 + 滞回升降级）"]
    L4["L4 安全攻防与误报评估（必拦攻击集 TPR × 黄金良性集 FPR × 编码/走私绕过 × 预算防卡死）"]
    L3["L3 组件与契约集成测试（TLS/QUIC 信封 · 策略包生命周期 · 控制面 API · eBPF Map 联动）"]
    L2["L2 持续模糊与多后端差分测试（cargo-fuzz 全解析器 + Nginx/Tomcat/IIS/PHP/Go 差分靶场）"]
    L1["L1 单元、属性与并发模型测试（Unit + proptest + Miri + ASan/LSan + loom 无锁并发验证）"]
    L1 --> L2 --> L3 --> L4 --> L5 --> L6 --> L7
```

---

## 2. 测试基础设施与标准测试床

### 2.1 三机物理隔离压测床（Benchmark Rig）

性能基准与长稳烤机严禁在单机回环（loopback）或共享宿主机超卖虚机上得出结论，标准拓扑如下：

```mermaid
flowchart LR
    GEN["压测发生器集群<br/>wrk2 / Nighthawk / h2load / TRex"] -->|"25/100GbE 物理直连"| DUT["被测节点（DUT）<br/>HXWAF / 对照组 Nginx·Envoy"]
    DUT -->|"25/100GbE 物理直连"| MOCK["确定性 Mock 上游集群<br/>可配状态码/固定延迟/Echo/流式 SSE"]
```

- **硬件锁定**：固定 BIOS 电源策略、CPU `performance` 调频、关闭超线程抖动干扰或固定绑核、记录内核版本与 NIC 固件；同台机器先后运行 **Nginx 对照基线** 与 **HXWAF**，消除硬件代差偏差。
- **`x86-64-v2` 降级基线床**：通过老型号服务器或 QEMU/KVM CPU 特性掩码（屏蔽 `AVX2`/`AVX-512`）构建独立回归节点，专门验证纯 Rust 匹配后端的性能与功能一致性。

### 2.2 原始字节录制与无副作用回放平台（`hxwaf-replay`）

1. **原始报文保真格式**：采用带元信息头的长度前缀原始 HTTP 帧（或扩展 WARC 格式），完整保留非标准字节序、GBK 编码串、同名重复 Header、原始 Header 大小写与排列顺序（供 JA4H 验证）。
2. **保格式脱敏（Format-Preserving Sanitization）**：节点侧抓取样本落盘前，对 Cookie、Authorization、手机号、身份证号执行**保长度、保字符集类型的确定性哈希替换**——既满足隐私合规，又不破坏参数结构、长度及规则匹配语义（避免简单替换为 `***` 造成失真）。
3. **严格隔离外部副作用**：回放流量一律指向确定性 Mock 上游，**物理网络隔绝生产数据库、缓存与第三方回调接口**。
4. **双模式回放支持**：
   - **无状态规则回放（高速模式）**：以最大吞吐重放百万级历史请求，对比新旧版本/新旧策略包的信号与拦截差异；
   - **有状态仿真回放（时间倍率模式）**：测试限流与行为风控时，回放器通过受控测试通道注入原始请求的 `Client-IP`、`JA4` 与逻辑时间戳，还原真实多客户端分布，避免所有流量聚合成回放机单一 IP。

### 2.3 多后端解析差分靶场（Differential Target Farm）

通过容器编排维护一套标准后端参照系，每个后端暴露统一的"解析结果回显接口"（返回其实际解析出的 Path、Query 字典、Form/JSON/Multipart 字段树及 Header 视图）：
- **覆盖栈**：Nginx + Go (`net/http`)、Tomcat + Spring Boot、Apache + PHP-FPM、IIS/ASP.NET 兼容栈（或 Mono/Kestrel 参照配置）、Node.js (Express/Fastify)。
- **用途**：自动验证 `hxwaf-normalize` 在绑定对应 `BackendProfile` 时，对边缘歧义报文的解析结果与真实后端 **100% 一致**。

### 2.4 复杂网络与遗留拓扑仿真沙箱（Legacy Topology Lab）

基于 Linux Network Namespace、`veth`、`tc netem`（丢包/乱序/抖动）与多版本内核 VM 自动化构建：
- L4 拓扑矩阵：直连/DSR、IPIP/GRE/VLAN 隧道、LVS NAT + TOA、HAProxy PROXY v1/v2、无哈希轮询 LB；
- L7 与过渡拓扑：多 CDN CIDR 模拟（含恶意客户端伪造其他 CDN 头）、Nginx `mirror`（Mode C1）、Envoy `ext_authz` / Nginx `auth_request`（Mode E）、混合端口 L4 SNI 透传（Mode F）；
- 内核矩阵：Linux 6.6 LTS（原生 XDP + BTF）、Linux 4.18（无原生 XDP）、CentOS 7 Linux 3.10（`Profile-Legacy`）。

---

## 3. 代码质量、内存安全与持续 Fuzz 方案（L1 & L2）

| 测试专项 | 目标范围 | 工具链 | 准入门禁 |
| :--- | :--- | :--- | :--- |
| **单元与属性测试** | DSL 类型推导、成本估算、GCRA 时间窗、XFF 右起剥离、LKG 状态机、配额重算 | `cargo test`、`proptest` | 核心逻辑行覆盖率 ≥ 85%，分支边界属性 100% 覆盖 |
| **FFI 内存安全检查** | `hxwaf-match`（Vectorscan 封装与线程 `scratch`）、BoringSSL ClientHello 回调 | `ASan`、`LSan`、`UBSan` | 100 万次跨线程并发扫描 + 热切换 0 越界、0 泄漏 |
| **纯 Rust 未定义行为与并发检验** | `hxwaf-core`、无锁环形队列、`ArcSwap` 切换、分片限流原子操作 | `Miri`、`loom` | 全排列线程交错下 0 数据竞争、0 悬垂引用、0 死锁 |
| **持续模糊测试（Fuzzing）** | HTTP/1.x·H2 解析、递归解码（URL/HTML/Unicode/GB18030）、JSON/Form/Multipart/XML 有界解析、SQLi/XSS/RCE 词法语法器、DSL 编译器、PROXY v1/v2、UDS 元数据信封、XDP 包解析器 | `cargo-fuzz`（LibFuzzer + AFL++ 词典） | PR 跑 5~10min 回归语料；Nightly 跑 4~8h；**0 panic、0 OOM、单输入耗时 ≤ 3ms** |
| **多后端差分测试** | 路径穿越变种、`;` 矩阵参数、`\` 分隔符、`%2f`/`%u0027`、GBK 宽字节（`%df%27`）、HPP 同名重复参数、Content-Type 嗅探冲突 | 自研差分驱动器 + 多后端靶场 | 发现任何"后端可解析出恶意载荷而 HXWAF 未同构提取"的差异即视为 **P0 绕过缺陷** |

---

## 4. 安全有效性与误报评估方案（L4）

### 4.1 标准四大评测数据集

1. **必拦攻击集（Golden Malicious Corpus）**：整合 OWASP CRS 回归测试集（FTW）、GoTestWAF 标准集、主流 Web 框架（Spring/Struts2/Fastjson/Log4j/ThinkPHP/PHP）历史高危 CVE 载荷，以及多重编码、注释分割、JSON 夹带、HPP 拼接、GBK 宽字节逃逸等绕过变种（≥ 5,000 条带标签样本）。
2. **黄金良性集（Golden Benign Corpus）**：由两部分组成——① 多业务线脱敏真实生产请求（≥ 100 万条）；② **高危易误报良性样本库**（技术社区含 SQL/JS 代码片段的帖子、富文本编辑器 HTML、Markdown 文档、数学表达式、中文生僻字 GB18030 表单、超长 JWT/Cookie、复杂嵌套 GraphQL/JSON）（≥ 50,000 条）。
3. **协议级攻击集（Protocol Abuse Corpus）**：HTTP Request Smuggling（CL.TE / TE.CL / TE.TE / H2.CL / H2.TE / 畸形 Chunk 扩展 / CRLF 头注入）、HTTP/2 Rapid Reset（CVE-2023-44487）、CONTINUATION Flood、MadeYouReset（CVE-2025-8671）、Slowloris、Slow Read/POST、高倍率 Gzip/Brotli 压缩炸弹。
4. **专项演进样本集（v0.7~v1.0）**：
   - Bot 对抗集：真实 Chrome/Safari/Firefox/移动端 WebView 流量 vs `curl`/Python `requests`/Go `net/http`/定制 TLS 指纹爬虫/Playwright 无头浏览器；Web Bot Auth 合法签名、篡改签名与过期重放报文。
   - API 与 LLM 对抗集：OpenAPI 字段越界/类型混淆/Mass Assignment/GraphQL 深度炸弹；OWASP LLM Top 10（直接与间接 Prompt Injection、多语言越狱、System Prompt 套取、输出 PII/AKSK 泄露、超大 Token 消耗请求）。

### 4.2 误报与检出评估口径（消除统计失真）

为避免线上攻击洪峰稀释"误拦截 ÷ 总拦截"分母（或平静期分母过小引发误告警），同时采用三项互补指标：

| 阶段 | 核心评估指标 | 计算口径 | 准入门禁 |
| :--- | :--- | :--- | :--- |
| **离线基准评测** | 恶意检出率（TPR）与良性集误报率（Clean FPR） | 黄金恶意集拦截占比；黄金良性集误命中占比 | 核心高危集 TPR ≥ 99%（v0.4+ 语义集综合检出显著优于纯正则）；Clean FPR ≤ 0.05% |
| **线上 Shadow 晋级门禁** | **分层抽样单规则精准率（Per-Rule Precision）** | 按（租户 × 规则 ID）分层随机抽样命中样本（每待晋级规则至少抽检 100~200 条真实命中或全量复核），计算 `真实攻击数 ÷ 抽样命中数` | **单规则 Precision ≥ 99.5%** 方可从 `shadow` 切换至 `enforce` |
| **线上 Enforce 运营门禁** | 正常用户误伤率 + 业务转化率对比 | `确认误拦截数 ÷ 估算正常请求总数`；金丝雀 Cell 与同 AZ 对照 Cell 的登录/下单成功率双样本检验 | 正常用户误伤率 ≤ 0.001%；核心业务转化率无显著负向偏差 |

### 4.3 协作式预算防卡死测试（Anti-Stall Gate）

由于 Rust/Tokio 异步运行时无法通过 `tokio::time::timeout` 抢占同步 CPU 计算，专项测试必须验证**确定性步数上限 + 周期粗粒度时钟检查**：
- 注入超长嵌套 JSON、满 128KB 密集候选词载荷、多层编码嵌套及最大确认规则数请求；
- 通过 `tokio-metrics` 采集工作线程 `max_poll_duration`；
- **硬门禁**：任何单次任务 `poll` 阻塞时长在目标硬件上 **≤ 3ms**，同线程并发的正常轻量请求 P99 延迟不发生队头恶化。

---

## 5. 性能、容量与长稳烤机方案（L5）

### 5.1 基准压测矩阵（同步扩展技术架构 §14）

| Profile | 场景定义 | 关键观测指标 | 阶段门禁 |
| :--- | :--- | :--- | :--- |
| **A** | HTTPS 长连接，H1.1，1KB GET，无规则 | QPS、P50/P99/P99.9、CPU/req | v0.1 起：吞吐 ≥ 同机 Nginx 100%，新增 P99 ≤ 0.5ms |
| **B-0** | HTTPS 长连接，H2，4KB JSON POST，**无规则** | QPS、P99、连接复用率 | v0.1 起：吞吐 ≥ 同机 Nginx 100%，新增 P99 ≤ 0.5ms |
| **B** | HTTPS 长连接，H2，4KB JSON POST，托管规则集 PL1（分不含/含响应检查两档） | QPS、新增 P99、Vectorscan 耗时占比 | v0.4 起：不含响应检查新增 P99 ≤ 2ms；含响应检查 ≤ 3ms |
| **C** | TLS 1.3 新建短连接握手速率（ECDSA P-256，对比开启/关闭 `X25519MLKEM768`） | CPS（每秒新建连接）、握手 P99、ClientHello 分片率 | v0.1 起建立基线，量化 PQ 握手开销（预期 CPU 增幅 < 10%） |
| **D** | 混合对抗流量（90% 正常业务 + 10% 攻击载荷 + 5× CC 突发 + 随机限流键洪泛） | 正常请求成功率与 P99、源站透传 QPS、限流内存上限 | v0.3 起：源站 QPS 平稳受控，限流键内存严格封顶不溢出 |
| **E** | 协议慢速与资源耗尽（1MB~100MB 流式上传、SSE 长流、Slowloris、H2 Rapid Reset） | 内存水位、FD 占用、正常请求尾延迟 | v0.1 起：大上传内存恒定（零缓冲透传），H2 攻击下服务 100% 可用 |
| **F** | **HTTP/3（QUIC Frontend + UDS 信封）与 XDP 高 PPS 洪水混合压测** | XDP 单核丢包 PPS、UDS 转发开销、用户态 CPU 波动 | v0.6 起：原生 XDP 单核丢包 ≥ 500 万 PPS；H3 新增 P99 ≤ 1ms |

### 5.2 7×24h 长稳烤机（Soak Test）与动态操作叠加

在持续 70% 目标容量混合负载下连续运行 168 小时，并由自动化脚本周期性叠加真实运维动作：
- **每 15 分钟**：推送一次新签名策略包（触发后台编译/加载与 `ArcSwap` 切换）；
- **每 5 分钟**：通过动态名单通道增删 10,000 条短期 IP/指纹记录；
- **每 12 小时**：触发一次 `hxwaf-proxy` 优雅二进制热升级（FD 接管 + H2 `GOAWAY` 排空）；
- **准出红线**：168 小时内 **0 崩溃、0 请求连接重置**；RSS 内存线性回归斜率在最后 120 小时内趋近于 0（无内存缓慢泄漏）；热切换与热升级瞬间的 1 秒窗口 P99 抖动 ≤ 常态 2 倍。

### 5.3 过载分级滞回曲线测试

通过压测器按 `50% → 72% → 83% → 93% → 85% → 75% → 65% → 55%` 阶梯调节 CPU 负载（每阶保持 5 分钟），验证：
1. 严格按 [技术架构 §11.2](TECHNICAL_ARCHITECTURE.md#112-过载分级保护带滞回) 的进入/退出阈值平滑切换 `L0 ↔ L1 ↔ L2 ↔ L3`，临界区（如 68% 或 78%）无高频来回震荡；
2. 处于 `L3 生存模式` 全程，**`/readyz` 始终返回 `200 OK`**，前置 L4 LB 不摘除任何健康节点。

---

## 6. 遗留与复杂部署专项验证矩阵（L6）

| 验证项 | 测试方法与对抗用例 | 通过标准 |
| :--- | :--- | :--- |
| **4 级运行环境自适应** | 在 Kernel 6.6（Full）、4.18（VM）、非特权 Pod（K8s）、CentOS 7 Kernel 3.10 + 无 AVX2 CPU（Legacy）上启动同一发布包 | 自动识别 `hxwaf_runtime_profile`、优雅回退纯 Rust 匹配并上报 `hxwaf_feature_degraded`，零启动失败 |
| **多 CDN / XFF 伪造对抗** | 模拟客户端直连或经 CDN-A 接入，同时在请求头伪造 `X-Forwarded-For: 1.2.3.4`、`Ali-CDN-Real-IP`、`CF-Connecting-IP` 及未授权 PROXY v2 头 | 100% 忽略非匹配 CIDR 的专有头与伪造跳，未授权 PROXY 头直接断连，真实 IP 提取零绕过 |
| **XDP Never-Drop 防误杀红线** | 在自动化测试中故意向动态名单与热点下沉接口注入 L4 LB SNAT IP、CDN 回源网段、网关 IP | 用户态与 eBPF 内核态双重拦截并产生 P2 告警，基础设施流量 **0 丢包** |
| **镜像模式（C1 vs C2）边界验证** | ① 验证 Nginx `mirror`/Envoy `request_mirror`（Mode C1）在 HXWAF 故意注入 500ms 延迟或宕机时对主路的影响；② 验证明文网段流量重组回放（Mode C2） | Mode C1 故障或慢速时**主路业务 0 报错、P99 零升高**；清晰区分加密侧不可被动解密边界 |
| **Mode E（外置鉴权）与 Mode F（L4 分流）** | ① Mode E 模拟 `kill -9 hxwaf-proxy` 与网络丢包；② Mode F 同端口并发发送 HTTPS、透传 SNI 域名与自定义二进制 TCP 协议 | Mode E 在 3~5ms 内由存量网关自动 Fail-Open；Mode F 私有协议与透传域名字节级零篡改连通 |
| **遗留编码、协议与有状态兼容** | 测试下划线 Header、HTTP/1.0 无 Host、`GET` 带 JSON Body、GBK/GB18030 中文表单与宽字节注入、SSE 流式逐字输出、Sticky Session 会话保持 | 开启对应路由画像后正常业务 100% 正常交互、SSE 首字与逐帧无缓冲卡顿、宽字节注入 100% 检出 |
| **存量 WAF 规则迁移对账** | 将存量 ModSecurity / Nginx Lua / 商业 WAF 规则经 `hxwaf-migrate` 转译后，用 100 万生产请求做双引擎离线比对 | 输出差异报告；高危攻击样本零漏报回退，人工确认误报不高于原 WAF |

---

## 7. 混沌工程与故障注入清单（L7）

每次大版本准出及每季度 Game Day 必须自动化执行以下故障演练：

| 编号 | 故障注入场景 | 注入手段 | 预期系统行为与验收标准 |
| :--- | :--- | :--- | :--- |
| **C-01** | **毒策略包（Poison Bundle）** | 分别注入：① 签名错误包；② 高一版本未知 Schema 包；③ 将 `GET /` 全拦的自检失败包 | 100% 在切换前被 `Config Agent` 拒绝，继续运行旧版策略，5s 内触发 `bundle_reject` 告警 |
| **C-02** | **控制面 + KMS + 对象存储全断 + 节点重启** | `iptables` 阻断控制面/KMS/对象存储 24h，期间执行 `systemctl restart hxwaf-proxy` | 依靠本地 LKG 与节点 KEK/TPM 加密密钥缓存**在 3s 内正常拉起**，HTTPS 握手与存量拦截规则 100% 正常 |
| **C-03** | **单检测器 Panic 与死循环熔断** | 通过故障开关触发测试 Detector 抛出 `panic!` 或超时 | `catch_unwind` 隔离异常，当前请求按路由策略处理，进程不崩；连续异常达阈值自动熔断该 Detector 并告警 |
| **C-04** | **遥测与磁盘背压故障** | 停止 Kafka/ClickHouse，限制 `hxwaf-collector` 吞吐并写满临时日志分区 | L2 采样日志自动丢弃并累加 `hxwaf_telemetry_dropped_total`，L1 走有界溢出环；主路转发 P99 增幅 ≤ 5% |
| **C-05** | **单租户上游雪崩（吵闹邻居隔离）** | 将租户 A 的上游设为挂死 30s 超时或全 502，同时压入高并发请求 | 租户 A 上游连接池限额与熔断生效（快速返回 502/503），**同节点租户 B 的成功率与 P99 零受影响** |
| **C-06** | **金丝雀拦截率突增自动回滚** | 在金丝雀 Cell 下发一条命中率异常偏高（如拦截 5% 正常流量）但通过基础自检的规则 | Rollout Controller 的 ACA 在 1~2 分钟内识别拦截率偏离基线 > 3σ，自动中止波次并秒级回滚金丝雀策略包 |
| **C-07** | **控制面失联下的 Break-Glass 逃生** | 阻断控制面网络，模拟某租户突发严重误报 | 通过堡垒机执行 `hxwafctl killswitch --scope tenant:X --mode shadow`，本机秒级生效并留存本地审计记录 |
| **C-08** | **整可用区（AZ）掉线演练** | 在 L4/GSLB 摘除一整个 AZ 的全部 HXWAF 节点 | 流量平滑切至剩余 AZ，剩余节点负载处于安全水位（< 80%），无级联过载与连接雪崩 |

---

## 8. 生产渐进验证标准作业程序（Production Validation SOP）

任何新版本或核心策略上线，必须按顺序通过以下五道生产验证关卡：

```mermaid
flowchart LR
    G1["关卡 1：预发门禁<br/>百万样本回放 + 168h 压测烤机"] --> G2["关卡 2：生产微流探针<br/>CDN 回源 0.1% 真实流量（或可选镜像）"]
    G2 --> G3["关卡 3：金丝雀 Shadow<br/>1% 真实流量观察 + 自动回切兜底"]
    G3 --> G4["关卡 4：金丝雀 Enforce + ACA<br/>对比同 AZ 对照组 ≥2h"]
    G4 --> G5["关卡 5：分波次放量<br/>10% → 25% → 50% → 100%"]
```

1. **关卡 1（预发回放与长稳门禁）**：在三机压测床完成 168h（补丁 24h）烤机，并运行 `hxwaf-replay` 回放最近 7 天抽样的百万级真实请求 + 四大标准评测集，确保进入生产前零崩溃、零泄漏。
2. **关卡 2（生产微流探针，对齐"真实流量验证 + 前置 CDN"决策）**：在 CDN 回源源站池将 HXWAF VIP 设为 **0.1% 权重灰度源**（全策略 `shadow` / 透明透传，开启 CDN 回源失败秒级自动切回旧源站；若现网网关具备条件可同步开启 Mode C1 L7 镜像辅助对比），持续运行 24~72 小时验证真实公网长尾报文兼容性。
3. **关卡 3（金丝雀 Cell 1% 串联 Shadow）**：提升至约 1% 真实在线流量，全策略设为 `shadow`。核对：**Δ5xx ≤ 0.001%、P99 延迟达标、Origin Cloaking 无误拦正常 CDN 回源**，并完成待开启规则的分层抽样人工审计（Precision ≥ 99.5%）。
4. **关卡 4（金丝雀 Enforce + ACA 对照）**：开启拦截动作，ACA 自动对比金丝雀 Cell 与同 AZ 对照组 Cell 的错误率、尾延迟、拦截率及业务核心转化指标，持续观察至少 2 小时（新业务首次接入需经过 ≥ 7 天观察调优）。
5. **关卡 5（分波次放量与逃生确认）**：按 `10% → 25% → 50% → 100%` 推进，波次间设置自动冷却观察期；每个大版本首次放量前，必须在金丝雀 Cell 实操验证一次 **回滚与 Kill-Switch**。

---

## 9. 分版本验证与测试实施计划（M0 ~ v1.0）

测试体系与系统功能**同步迭代、先于放量交付**：

| 阶段/版本 | 本版交付的测试工具与设施 | 必跑核心验证项 | 准出硬门禁（Go / No-Go） |
| :--- | :--- | :--- | :--- |
| **M0 工程基座** | 三机隔离压测床 + Nginx 基线；`cargo-fuzz`/ASan/Miri/`loom` CI；`hxwaf-replay` 原始字节录制/回放原型；规则单测运行器 | CI 全链路演练、首批 HTTP 解析 Fuzz、回放闭环冒烟 | CI 门禁全绿；Nginx 基线归档；Fuzz 连续 24h 0 crash |
| **v0.1 透明代理** | Profile A/B-0/C/E 压测套件；Origin Cloaking 与多 CDN XFF 测试集；H2 DoS & 走私测试集；168h 烤机与优雅升级验证脚本 | 预发 168h 烤机、CDN 回源池 0.1%→1% 真实流量接入与故障自动回切演练、非 CDN 直打阻断测试、H2 攻击、systemd 热升级、`/readyz` 防雪崩测试 | Profile A/B-0 ≥ Nginx 100% 且新增 P99 ≤ 0.5ms；168h 零泄漏；Origin Cloaking 100% 阻断直打；热升级 0 断连 |
| **v0.2 准入与分发** | 毒策略包注入套件（C-01）；GitOps 热切换并发压测；多租户 `Host+Path` 隔离测试；Mode C+/E/F 仿真沙箱 | 1~2 业务 48h Shadow 对账、秒级紧急封禁演练、Kill-Switch 实操、毒策略包拦截测试、离线 LKG 重启（C-02） | 单节点切换 ≤ 1s 零重置；毒包 100% 拒绝；紧急封禁 ≤ 30s 生效 |
| **v0.3 限流与特征** | 百万样本离线回放回归流水线；随机键洪泛与多 CDN 散列模拟压测器；过载滞回升降级脚本；`x86-64-v2` QEMU 回归节点 | 全量规则回放与 Shadow 分层抽样审计、5× CC 压测、**多 CDN 回源节点散列场景热点限流跨节点快通收敛验证**、L0~L3 滞回曲线测试 | 待开规则 Precision ≥ 99.5%；限流新增 P99 ≤ 0.2ms；跨节点热点收敛 ≤ 3s；随机键内存恒定 |
| **v0.4 语义检测** | 多后端解析差分靶场（Nginx/Tomcat/IIS/PHP/Node/Go）；GoTestWAF/FTW 自动评测；协作式预算 `max_poll_duration` 探针；`hxwaf-migrate` 对账器 | 多后端 HPP/宽字节/编码差分测试、v0.3 vs v0.4 回放对比、最坏载荷防卡死测试、旧 WAF 规则迁移对账 | 多后端差分高危不一致 = 0；误报较纯特征下降 ≥ 50%；单次 `poll` ≤ 3ms；Profile B 新增 P99 ≤ 2ms |
| **v0.5 控制面** | ACA 金丝雀自动故障注入套件（C-06）；多租户吵闹邻居测试（C-05）；全链路混沌脚本（C-02~C-07） | 控制面 + KMS 断网 24h 演练、毒规则 ACA 自动回滚演练、0day 虚拟补丁 5 分钟全流程计时红蓝演练 | 虚拟补丁 ≤ 5min 上金丝雀；ACA 100% 触发自动回滚；紧急名单收敛 P99 ≤ 10s |
| **v0.6 内核与 H3** | TRex/pktgen 高 PPS 发包床（Profile F）；XDP Never-Drop 红线测试器；IPIP/GRE/VLAN 隧道包测试集；UDS 信封防伪造测试 | XDP `PASS` 计数对账后切 `DROP`、故意下发 LB/CDN IP 封禁测试、500万+ PPS 洪水压测、QUIC NAT 重绑定测试 | 单核 XDP ≥ 500万 PPS；基础设施误丢包 = 0；攻击期正常 P99 无显著波动；H3 新增 P99 ≤ 1ms |
| **v0.7 Bot 管理** | 多内核真实浏览器农场（Playwright）vs 伪造指纹爬虫对抗床；CDN 头注入模拟器；Web Bot Auth 签名/重放测试集 | 登录/领券接口指纹观测、**跨不同 CDN 回源节点 `JA4H` 归一化恒定性验证**、UA vs 透传 `JA4`/`JA4H` 跨层不一致检出测试、客户端差异化挑战测试 | 正常用户误伤 ≤ 0.001%；代理池爬虫拦截 ≥ 90%；跨 CDN 节点同客户端 `JA4H` 一致率 100%；API 端 0 次误返 HTML 挑战页 |
| **v0.8 API 安全** | REST/GraphQL/gRPC 畸形与 Schema 越界生成器；PII 外泄与 SSE 流式混合测试集 | 2 周流量自动学习 Schema 准确率核对、GraphQL 深层嵌套阻断、敏感响应检测与 SSE 零卡顿验证 | 核心 API 发现率 ≥ 95%；外泄告警 ≤ 5s；SSE 流式首包零额外缓冲延迟 |
| **v0.9 异步 AI** | 离线/旁路模型回测平台（Precision-Recall / 对抗样本集）；Wasmtime 沙箱燃料耗尽/内存越界测试套件 | 旁路风控评分回测、对抗变种载荷盲测、恶意 Wasm 插件死循环与内存暴涨强制中断测试 | 热路径推理延迟 = 0；恶意 Wasm 100% 在预算内中断；人工调优耗时下降 ≥ 50% |
| **v1.0 全栈 WAAP** | OWASP LLM Top 10 自动红队评测台；多 Region 联邦故障切换演练平台 | Prompt Injection / 越狱 / System Prompt 泄露红队盲测、Token 耗尽限流测试、整 Region 故障切换（RTO）演练 | 区域级 RTO ≤ 5min；Web / API / Bot / LLM 四域验收门禁全量达标 |

---

## 10. 自动化测试运行节拍（CI / Nightly / Release）

| 节拍 | 触发条件 | 预算时长 | 执行内容 |
| :--- | :--- | :--- | :--- |
| **PR 门禁** | 每次 Pull Request | ≤ 15 分钟 | 编译、`clippy`、`unsafe` 边界检查、`cargo-deny`/`audit`、`buf breaking`、全量单测与 `proptest`、FFI crate ASan、全量规则正/负样本用例、5 分钟 Fuzz 回归语料、微基准防回退检查 |
| **Nightly 夜间流水线** | 每日定时 | 4 ~ 8 小时 | 深度持续 Fuzz、`loom` 并发检验、多后端解析差分靶场全量扫描、三机压测床 Profile A~E 自动跑分与趋势归档、100 万采样流量回放回归、4 级环境画像（含 CentOS 7 / `x86-64-v2`）构建冒烟 |
| **Release 准出流水线** | 每个版本发布前 | 24 ~ 168 小时 | 大版本 168h（补丁版本 24h）Soak 长稳烤机（叠加策略热切换与热升级）、全套混沌故障注入（C-01~C-08）、GoTestWAF/四大评测集完整报告、金丝雀逃生演练签字 |
