# HXWAF 部署架构

> 状态：草案 v0.4 ｜ 更新：2026-12-05
> 关联文档：[技术架构](TECHNICAL_ARCHITECTURE.md) · [遗留适配](LEGACY_ADAPTATION.md) · [验证与测试](TESTING_AND_VALIDATION.md) · [运维手册](OPERATIONS.md) · [路线图](ROADMAP.md)

---

## 1. 部署原则

1. **数据面无状态、按环境分级适配**：首选裸金属或高性能 VM（主机网络）以发挥 eBPF/XDP 与绑核性能；同时通过 [4 级运行环境画像](LEGACY_ADAPTATION.md#1-运行环境能力画像4-级自适应) 原生兼容标准虚机、容器及老旧受限 IDC；控制面与分析面运行于 Kubernetes（或高可用虚机）。
2. **Cell 化隔离爆炸半径**：数据面按 Cell 切分，任何变更以 Cell 为单位分波次推进。
3. **容量冗余**：任一可用区（AZ）整体失效时，剩余容量仍能承载峰值 + 攻击突发。
4. **控制面失效不影响数据面**：数据面依赖本地 LKG 持续运行。
5. **旧链路保温**：新接入业务在 HXWAF 稳定运行前，原有链路保持可随时切回。

---

## 2. 接入位置与部署模式

```mermaid
flowchart LR
    subgraph A["模式 A：独立 WAF 层（推荐）"]
        A1["CDN / 高防"] --> A2["L4 LB"] --> A3["HXWAF 集群"] --> A4["L7 网关"] --> A5["源站"]
    end
    subgraph B["模式 B：WAF 与入口 L7 合一（远期）"]
        B1["L4 LB"] --> B2["HXWAF（含路由/负载）"] --> B3["源站"]
    end
    subgraph C["模式 C：旁路镜像验证"]
        C1["现网入口"] --> C2["源站"]
        C1 -.->|"流量镜像"| C3["HXWAF Shadow 集群"]
    end
```

| 模式 | 描述 | 优点 | 风险/代价 | 适用阶段 |
| :--- | :--- | :--- | :--- | :--- |
| **A. 独立 WAF 层（已确认主模式）** | 位于 CDN 回源后 / L4 LB 与现有 L7 网关之间的反向代理层 | 与业务网关解耦；**借助 CDN 回源源站池做 0.1%~1% 真实流量灰度与健康检查秒级自动逃生** | 多一跳（同机房 < 0.2ms） | **v0.1 起直接以小比例真实流量验证** |
| **B. 入口合一** | HXWAF 同时承担入口 L7 路由与负载 | 少一跳、降本 | 变更耦合，需路由能力成熟 | v1.0 后按需 |
| **C. 旁路镜像（可选辅助）** | 复制生产流量至 Shadow 集群，首选 **L7 HTTP 镜像（Mode C1）**；加密侧包镜像受限于 TLS 1.3 前向保密无法被动解密 L7 | 零串联风险（网关须设非阻塞镜像防反压） | 需网关配合镜像配置，非 v0.1 阻塞前置条件 | 按需用于新引擎/模型旁路评估 |
| **D. 东西向/K8s** | Ingress 插件或 Sidecar 形态 | 覆盖内部 API | 资源开销大 | 远期评估 |
| **C+. 镜像 + 联动封禁** | 旁路镜像流量，高置信度威胁 API 下发至现网 LB/CDN/高防阻断 | 零串联风险，不动现网 VIP | 无法拦截首包攻击 | 极老旧不可动核心链路 |
| **E. 存量网关外置鉴权** | 现有 Nginx/Envoy/HAProxy 通过 `auth_request`/`ext_authz`/SPOE 调用 HXWAF | 无需替换深度定制网关 | 多一次本地 RPC（需设 3~5ms Fail-Open） | 网关不可迁场景 |
| **F. 混合 VIP L4 分流** | 首包嗅探 SNI/协议魔数，非 HTTP 或直通域名 L4 零拷贝透传 | 同 VIP 兼容私有协议/硬绑 mTLS | 透传流量不做 L7 检测 | 混合协议老 VIP |

> 模式 C+、E、F 及存量商业/开源 WAF 并存迁移细节见 [遗留与复杂部署适配指南](LEGACY_ADAPTATION.md)。

### 2.1 前置多 CDN 时的关键注意事项

> 本项目已确认主流流量前置有 CDN（见 [ADR-0008](adr/0008-cdn-fronted-architecture.md)）。

- **源站隐身（Origin Cloaking，防绕过直打）**：CDN 加速域名默认仅放行来自**受信 CDN 回源 CIDR**（或回源 mTLS / 签名头）的连接，拒绝攻击者扫描源站 VIP 绕过 CDN 直接发起攻击；回源 CIDR 支持定时同步与"先扩后缩"平滑更新。
- **利用 CDN 回源池做零风险真实流量切流**：在 CDN 控制台将 HXWAF VIP 作为**小权重灰度源（0.1% → 1% → 10%）**加入回源源站池，开启 CDN 被动/主动健康检查与 5xx/超时重试切源，实现异常秒级自动切回旧链路。
- **真实客户端 IP**：**禁止全局盲信单一头**；必须按 CDN 厂商配置绑定回源 CIDR 的受信跳策略，从右向左逐跳剥离受信代理 IP（[遗留适配 §4.1](LEGACY_ADAPTATION.md#41-多-cdn-并存下的真实-ip-与指纹提取)）。
- **指纹协同（`JA4H` 原生 + `JA4` 透传）**：默认启用剔除 CDN 注入头后的归一化 **`JA4H`**；同时推动 CDN 边缘通过受信回源头透传客户端原始 TLS **`JA4`**；少量高敏直连域由 HXWAF 原生采集 `JA4`/`JA4T`。
- **重复防护分工与防误杀**：CDN WAF 负责粗粒度与容量型 DDoS 防护，HXWAF 负责业务感知的精细防护；全部 CDN 回源 CIDR 必须加入 XDP **永不丢弃白名单**。

---

## 3. 全局拓扑

```mermaid
flowchart TB
    DNS["GSLB / DNS 智能解析 / Anycast"] --> R1
    DNS --> R2
    subgraph R1["Region 华东"]
        direction TB
        L4A["L4 LB（一致性哈希）"] --> AZ1["AZ-1：Cell-1, Cell-2"]
        L4A --> AZ2["AZ-2：Cell-3, Cell-4"]
        L4A --> AZ3["AZ-3：Cell-5（金丝雀）"]
    end
    subgraph R2["Region 华北"]
        direction TB
        L4B["L4 LB（一致性哈希）"] --> AZ4["AZ-1：Cell-1, Cell-2"]
        L4B --> AZ5["AZ-2：Cell-3, Cell-4"]
    end
    CP["控制面（多区域主备）"] -.->|"策略包 / 名单"| R1
    CP -.-> R2
    R1 -.->|"事件流"| AN["分析面（区域内 Kafka → 全局 ClickHouse）"]
    R2 -.-> AN
```

---

## 4. Cell 架构

- **定义**：一个 Cell 是一组同构数据面节点（建议 20~50 台），绑定一组 VIP 与租户/域名，拥有独立的发布目标版本。
- **金丝雀 Cell**：承载内部业务与低风险域名流量，所有变更首先在此生效。
- **租户分配**：采用 **Shuffle Sharding**，每个租户映射到少量 Cell 组合，单个租户的异常流量或"毒请求"只影响有限 Cell，其他租户不受牵连；对于单主域名挂载多业务线的巨型单体应用，支持按 **`Host + Path Prefix + Method`** 粒度切分策略与灰度。
- **容量隔离**：大型租户可独占 Cell；突发攻击可将受攻击租户迁移至隔离 Cell。

---

## 5. L4 负载均衡层

| 选项 | 说明 | 适用 |
| :--- | :--- | :--- |
| 云厂商 NLB | 托管、免运维 | 公有云部署 |
| LVS / DPVS | 成熟、高性能 | 自建机房 |
| Katran | XDP 实现、Maglev 一致性哈希 | 自建且追求极致性能 |
| ECMP + BGP | 交换机层分流 | 大规模自建 |

**必须满足的要求**：
1. **保留客户端 IP**：支持 PROXY Protocol v1/v2、DSR/IPIP 隧道或 TOA；若处于 SNAT 模式，**严禁按 NIC 源 IP 执行 XDP 封禁**（详见[遗留适配 §2](LEGACY_ADAPTATION.md#2-复杂网络拓扑能力矩阵)）。
2. **一致性哈希**：TCP 推荐按源 IP 哈希（Maglev）以支撑本地限流全局语义（无哈希能力的传统 RR/LeastConn LB 自动降级为配额分摊/异步聚合）；UDP/443（HTTP/3）须逐步支持 **QUIC-LB（CID 路由）** 避免 NAT 重绑定断流。
3. **健康检查与 `/readyz` 防雪崩红线**：
   - `/livez` 仅反映进程存活（未死锁）。
   - `/readyz` **仅**在"进程初始化完成 + LKG 或当前策略包已加载 + 未进入优雅摘除（Draining）"时返回 200。
   - **严禁将 `L3 生存模式` 或上游源站不可达作为 `/readyz` 失败条件**——否则流量洪峰或单个上游故障会诱发 L4 批量摘除 WAF 节点，导致剩余节点雪崩与全站中断；上游故障由各上游独立熔断器隔离。
4. **分级优雅摘除**：节点下线先使 `/readyz` 返回非 200 令 LB 摘流，随后发送 HTTP/2 `GOAWAY` 并执行分级排空超时（普通 HTTP 默认 60s；WebSocket/SSE/gRPC 长流支持 5~10min 宽限期）。

---

## 6. 节点规格与系统要求

| 项目 | 全功能基线（Profile-Full） | 虚机/遗留兼容（Profile-VM / Legacy） |
| :--- | :--- | :--- |
| CPU | 32~64 vCPU（x86-64-v3+ 或 ARM Neoverse），AVX2/NEON | 8~32 vCPU，老旧 `x86-64-v2` 自动回退纯 Rust 匹配 |
| 内存 | 64~128 GB | 16~64 GB（下调 Body 缓存与键空间水位线） |
| 网卡 | 25/100 GbE，**原生 XDP 驱动**（mlx5/ice/i40e），开启 RSS | 标准虚拟网卡（virtio-net/ena 等），自动禁用 XDP |
| 操作系统 | Linux LTS 内核 ≥ 6.1（BTF/CO-RE），推荐 6.6/6.12 | Linux ≥ 3.10（纯用户态模式，无 eBPF/TOA 按需） |
| 磁盘 | NVMe SSD（LKG、匹配库缓存、事件溢出队列） | 本地 SSD/云盘 |

**内核与系统调优（基线，由 `deploy/` 统一下发）**：
- `net.core.somaxconn`、`net.ipv4.tcp_max_syn_backlog` 调大；`net.ipv4.ip_local_port_range` 扩大；`net.ipv4.tcp_tw_reuse=1`。
- `fs.file-max` 与进程 `nofile` ≥ 1,000,000。
- IRQ 亲和与 RSS 队列绑核、NUMA 本地化，CPU 调频策略 `performance`。
- 关闭 Swap，透明大页设为 `madvise`。

---

## 7. 节点进程模型

| 进程（systemd 单元） | 职责 | 权限 |
| :--- | :--- | :--- |
| `hxwaf-proxy` | 主数据面（Pingora） | 非 root，`CAP_NET_BIND_SERVICE` |
| `hxwaf-quic`（v0.6+） | HTTP/3 终止，转交 `hxwaf-proxy` | 非 root |
| `hxwaf-ebpf-agent`（v0.6+） | XDP/TC 程序与 Map 管理 | `CAP_BPF`、`CAP_NET_ADMIN` |
| `hxwaf-collector` | 日志/事件缓冲、脱敏、转发（Vector/OTel） | 非 root |

**无损升级与进程托管**：
- `hxwaf-proxy` 采用 Pingora 的优雅升级机制：通过管理命令触发新进程启动并通过 Unix Socket 接管监听 FD，旧进程先发送 HTTP/2 `GOAWAY`、停止 `accept` 并按分级超时排空存量连接，期间零连接重置。
- **systemd 托管规范**：systemd 单元须配置为兼容 Pingora 热替换的托管模型（通过包装守护进程/PID 文件更新与 `KillMode=process` 或独立升级服务），防止旧主进程退出时触发 systemd 杀光同 cgroup 内的接管新进程。

---

## 8. 容量规划

```text
每AZ节点数 = ceil( 峰值QPS × 攻击突发系数 ÷ (单节点基准QPS × 目标利用率 × AZ数) ) + 每AZ冗余
总节点数   = AZ数 × 每AZ节点数
```

- **单节点基准 QPS**：必须来自 [基准测试 Profile B](TECHNICAL_ARCHITECTURE.md#14-性能基准规范) 在目标硬件（或 `x86-64-v2` 降级档案）上的实测值，不得引用外部宣传数据。
- **目标利用率**：
  - **3 AZ 部署**：日常目标利用率 ≤ 50%（单 AZ 失效后剩余 2 AZ 负载 ≈ 75%，低于 L2 80% 降级阈值）；
  - **双活 2 AZ 部署（常见遗留机房）**：日常目标利用率 ≤ 40%（单 AZ 失效后单活 AZ 负载 ≤ 80%）；
  - **单机房（1 AZ）遗留部署**：日常目标利用率 ≤ 55%，保留同机房 N+2 节点冗余并设置旁路硬件 Bypass/DNS 快速切回预案。
- **攻击突发系数**：按历史攻击峰值确定，建议起步 1.5~2.0。

**示例**（仅示意，3 AZ）：峰值 200 万 QPS，突发系数 1.5，单节点实测 15 万 QPS，目标利用率 50%
→ 理论总需 `3,000,000 ÷ (150,000 × 0.5) = 40` 台 → 每 AZ 需 `ceil(40 / 3) = 14` 台 + 每 AZ 冗余 2 台 = 每 AZ 16 台 → **总计 48 台**。

同时评估：并发连接内存（TLS 连接约数十 KB/连接）、证书缓存、出口带宽与上游连接数。

---

## 9. 控制面与分析面部署

| 组件 | 部署 | 高可用 |
| :--- | :--- | :--- |
| 控制面服务 | Kubernetes，多副本，跨 3 AZ | 无状态，HPA |
| PostgreSQL | 托管或 Patroni 集群 | 同步副本 + 跨区域异步副本 |
| 对象存储（策略包） | S3/OSS/MinIO（弱依赖/内网可用控制面内置 HTTP 文件服务或本地目录同步替代） | 多区域复制，区域内就近拉取 |
| Kafka | 每区域一个集群（遗留机房可直写现有 ES/Syslog/Splunk/Loki） | 3 副本，`min.insync.replicas=2` |
| ClickHouse | 分片 + 副本，冷热分层 | 跨 AZ 副本 |
| KMS / Vault | 企业现有设施 | — |

控制面整体不可用时：数据面继续以当前版本运行；动态名单停止更新；紧急变更通过本地 Break-Glass 流程执行（见 [运维手册](OPERATIONS.md)）。

---

## 10. 环境与发布流水线

```mermaid
flowchart LR
    DEV["开发"] --> CI["CI：构建 / 单测 / Fuzz / 基准 / 签名"]
    CI --> STG["预发：百万回放 + 168h 压测床烤机"]
    STG --> CANARY["金丝雀 Cell（CDN 回源权重 0.1%~1% 真实流量）"]
    CANARY --> W1["波次 1：10%"]
    W1 --> W2["波次 2：25%"]
    W2 --> W3["波次 3：50%"]
    W3 --> W4["全量"]
    CANARY -.->|"ACA 不通过"| RB["自动回滚"]
    W1 -.-> RB
    W2 -.-> RB
    W3 -.-> RB
```

- **自动金丝雀分析（ACA）**：对比新旧版本的 5xx 率、P99 延迟、CPU、内存、崩溃数、**拦截率偏差**（拦截率突增/突降均视为异常）。
- **三条独立发布轨道**：二进制、策略包、内核程序（eBPF）**不得同时变更**，便于定位问题。
- **发布窗口**：避开业务高峰与大促；大促前进入变更冻结期，仅允许紧急名单类变更。

---

## 11. 业务接入流程

1. **评估与拓扑建档**：梳理域名（含是否单域名多业务共用路径）、协议（H1.0/H2/WebSocket/gRPC/SSE）、遗留字符集（GBK/GB18030）、前置 CDN/SNAT 情况、以及现有商业/开源 WAF 共存关系。
2. **旁路观察 / 规则迁移**（可选）：镜像流量至 Shadow 集群 3~7 天，使用 `hxwaf-migrate` 迁移旧 WAF 规则并验证差异，生成误报基线与 `BackendProfile` / `CompatProfile` 建议。
3. **真实流量小权重透明接入**：在 CDN 回源源站池（或 DNS/VIP，巨型域名按 Path Prefix）按权重 **0.1% → 1% → 10% → 50% → 100%** 切换，全程策略为 `shadow`，开启 CDN 回源失败自动切回旧源站；不可动 VIP 场景采用模式 C+ 或模式 E。
4. **观察期**：至少 7 天 Shadow，完成豁免与兼容开关调优。
5. **逐步拦截**：按规则组从高置信度到低置信度切换 `enforce`；若与存量 WAF 并存，逐步收拢旧 WAF 规则避免双重误报。
6. **回退预案**：保留原链路至少 4 周，回退 = 调回 DNS/LB 权重或切换 Mode E/C+ 旁路。

---

## 12. 部署形态随版本演进

| 版本 | 部署形态 |
| :--- | :--- |
| M0 | 开发/压测环境、CI 基准集群 |
| v0.1 | 模式 A 真实流量小权重灰度（CDN 回源池 0.1%→1%，单区域、单 Cell + 金丝雀，旧源站热备自动切回） |
| v0.2 ~ v0.3 | 模式 A，单区域多 Cell，GitOps 下发策略包 + CDN 热点限流快通广播 |
| v0.4 ~ v0.5 | 多区域，Go 控制面上线，Rollout Controller + ACA |
| v0.6 | 节点启用 eBPF Agent（防绕过 CDN 直打洪水 + 直连防护）；直连域按需启用 QUIC Frontend |
| v0.7 ~ v1.0 | Shuffle Sharding、隔离 Cell、按需评估模式 B/D |
