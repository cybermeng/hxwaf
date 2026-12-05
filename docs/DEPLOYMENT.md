# TWAF 部署架构

> 状态：草案 v0.2 ｜ 更新：2026-12-05
> 关联文档：[技术架构](TECHNICAL_ARCHITECTURE.md) · [运维手册](OPERATIONS.md) · [路线图](ROADMAP.md)

---

## 1. 部署原则

1. **数据面无状态、就近部署**：数据面运行于裸金属或高性能 VM（主机网络），便于 eBPF/XDP、绑核与 NIC 调优；控制面与分析面运行于 Kubernetes。
2. **Cell 化隔离爆炸半径**：数据面按 Cell 切分，任何变更以 Cell 为单位分波次推进。
3. **容量冗余**：任一可用区（AZ）整体失效时，剩余容量仍能承载峰值 + 攻击突发。
4. **控制面失效不影响数据面**：数据面依赖本地 LKG 持续运行。
5. **旧链路保温**：新接入业务在 TWAF 稳定运行前，原有链路保持可随时切回。

---

## 2. 接入位置与部署模式

```mermaid
flowchart LR
    subgraph A["模式 A：独立 WAF 层（推荐）"]
        A1["CDN / 高防"] --> A2["L4 LB"] --> A3["TWAF 集群"] --> A4["L7 网关"] --> A5["源站"]
    end
    subgraph B["模式 B：WAF 与入口 L7 合一（远期）"]
        B1["L4 LB"] --> B2["TWAF（含路由/负载）"] --> B3["源站"]
    end
    subgraph C["模式 C：旁路镜像验证"]
        C1["现网入口"] --> C2["源站"]
        C1 -.->|"流量镜像"| C3["TWAF Shadow 集群"]
    end
```

| 模式 | 描述 | 优点 | 风险/代价 | 适用阶段 |
| :--- | :--- | :--- | :--- | :--- |
| **A. 独立 WAF 层** | 位于 L4 LB 与现有 L7 网关之间的反向代理层 | 与业务网关解耦、可独立发布与旁路 | 多一跳（同机房 < 0.2ms） | v0.1 起主模式 |
| **B. 入口合一** | TWAF 同时承担入口 L7 路由与负载 | 少一跳、降本 | 变更耦合，需路由能力成熟 | v1.0 后按需 |
| **C. 旁路镜像** | 镜像生产流量至 Shadow 集群，只分析不拦截 | 零业务风险 | 无法验证拦截链路与真实延迟 | v0.1 ~ v0.4 验证、长期用于新引擎评估 |
| **D. 东西向/K8s** | Ingress 插件或 Sidecar 形态 | 覆盖内部 API | 资源开销大 | 远期评估 |

### 2.1 前置 CDN 时的关键注意事项

- **真实客户端 IP**：只信任来自 CDN 回源 IP 段（受信 CIDR 列表，自动同步）的 `X-Forwarded-For`/专有头；非受信来源携带的这些头一律忽略。
- **指纹失真**：TLS 若在 CDN 终止，TWAF 看到的 JA4/JA4T 是 **CDN 节点** 的指纹而非客户端。需由 CDN 透传客户端指纹头（主流 CDN 支持），或对高价值域名采用"四层透传至 TWAF 终止 TLS"。
- **重复防护分工**：CDN WAF 负责粗粒度与容量型防护，TWAF 负责业务感知的精细防护，避免规则重叠造成双重误报。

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
- **租户分配**：采用 **Shuffle Sharding**，每个租户映射到少量 Cell 组合，单个租户的异常流量或"毒请求"只影响有限 Cell，其他租户不受牵连。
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
1. **保留客户端 IP**：PROXY Protocol v2 或 DSR/IPIP 隧道。
2. **一致性哈希**：按源 IP 哈希，支撑本地限流的全局语义（见技术架构 §8）。
3. **健康检查对接就绪探针**：`/readyz` 仅在"策略包已加载 + 上游可达 + 未处于 L3 生存模式"时返回成功；`/livez` 仅反映进程存活。
4. **优雅摘除**：节点下线先摘流量，再等待存量连接排空（默认 60s）。

---

## 6. 节点规格与系统要求

| 项目 | 推荐 |
| :--- | :--- |
| CPU | 32~64 vCPU（x86-64-v3 及以上或 ARM Neoverse），支持 AVX2/AVX-512 或 NEON/SVE |
| 内存 | 64~128 GB |
| 网卡 | 25/100 GbE，**支持原生 XDP 驱动**（如 mlx5、ice、i40e），开启 RSS |
| 操作系统 | Linux LTS 内核 ≥ 6.1（BTF/CO-RE 完整支持），推荐 6.6/6.12 LTS |
| 磁盘 | NVMe SSD（LKG、匹配库缓存、事件溢出队列） |

**内核与系统调优（基线，由 `deploy/` 统一下发）**：
- `net.core.somaxconn`、`net.ipv4.tcp_max_syn_backlog` 调大；`net.ipv4.ip_local_port_range` 扩大；`net.ipv4.tcp_tw_reuse=1`。
- `fs.file-max` 与进程 `nofile` ≥ 1,000,000。
- IRQ 亲和与 RSS 队列绑核、NUMA 本地化，CPU 调频策略 `performance`。
- 关闭 Swap，透明大页设为 `madvise`。

---

## 7. 节点进程模型

| 进程（systemd 单元） | 职责 | 权限 |
| :--- | :--- | :--- |
| `twaf-proxy` | 主数据面（Pingora） | 非 root，`CAP_NET_BIND_SERVICE` |
| `twaf-quic`（v0.6+） | HTTP/3 终止，转交 `twaf-proxy` | 非 root |
| `twaf-ebpf-agent`（v0.6+） | XDP/TC 程序与 Map 管理 | `CAP_BPF`、`CAP_NET_ADMIN` |
| `twaf-collector` | 日志/事件缓冲、脱敏、转发（Vector/OTel） | 非 root |

**无损升级**：`twaf-proxy` 采用 Pingora 的优雅升级机制，新进程通过 Unix Socket 接管监听 FD，旧进程停止 accept 并排空存量连接，期间零连接重置。

---

## 8. 容量规划

```text
节点数 = ceil( 峰值QPS × 攻击突发系数 ÷ (单节点基准QPS × 目标利用率) ) + 每AZ冗余
```

- **单节点基准 QPS**：必须来自 [基准测试 Profile B](TECHNICAL_ARCHITECTURE.md#14-性能基准规范) 在目标硬件上的实测值，不得引用外部宣传数据。
- **目标利用率**：3 AZ 部署时 ≤ 50%（任一 AZ 失效后剩余节点负载 ≈ 75%，仍低于 L2 降级阈值 80%）。
- **攻击突发系数**：按历史攻击峰值确定，建议起步 1.5~2.0。

**示例**（仅示意）：峰值 200 万 QPS，突发系数 1.5，单节点实测 15 万 QPS，目标利用率 50%
→ `ceil(3,000,000 ÷ 75,000) = 40` 台，3 AZ 各加 2 台冗余 → **46 台**。

同时评估：并发连接内存（TLS 连接约数十 KB/连接）、证书缓存、出口带宽与上游连接数。

---

## 9. 控制面与分析面部署

| 组件 | 部署 | 高可用 |
| :--- | :--- | :--- |
| 控制面服务 | Kubernetes，多副本，跨 3 AZ | 无状态，HPA |
| PostgreSQL | 托管或 Patroni 集群 | 同步副本 + 跨区域异步副本 |
| 对象存储（策略包） | S3/OSS/MinIO | 多区域复制，区域内就近拉取 |
| Kafka | 每区域一个集群 | 3 副本，`min.insync.replicas=2` |
| ClickHouse | 分片 + 副本，冷热分层 | 跨 AZ 副本 |
| KMS / Vault | 企业现有设施 | — |

控制面整体不可用时：数据面继续以当前版本运行；动态名单停止更新；紧急变更通过本地 Break-Glass 流程执行（见 [运维手册](OPERATIONS.md)）。

---

## 10. 环境与发布流水线

```mermaid
flowchart LR
    DEV["开发"] --> CI["CI：构建 / 单测 / Fuzz / 基准 / 签名"]
    CI --> STG["预发：回放回归"]
    STG --> SHADOW["Shadow 集群：生产镜像流量"]
    SHADOW --> CANARY["金丝雀 Cell（约 1%）"]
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

1. **评估**：梳理域名、协议（H2/WebSocket/gRPC）、上游、证书、特殊路径（上传/富文本）。
2. **旁路观察**（可选）：镜像流量至 Shadow 集群 3~7 天，生成误报基线与豁免建议。
3. **透明接入**：DNS/VIP 按权重 1% → 10% → 50% → 100% 切换，全程策略为 `shadow`。
4. **观察期**：至少 7 天 Shadow，完成豁免调优。
5. **逐步拦截**：按规则组从高置信度到低置信度切换 `enforce`。
6. **回退预案**：保留原链路至少 4 周，回退 = 调回 DNS/LB 权重。

---

## 12. 部署形态随版本演进

| 版本 | 部署形态 |
| :--- | :--- |
| M0 | 开发/压测环境、CI 基准集群 |
| v0.1 | 模式 C 镜像 + 模式 A 小流量（单区域、单 Cell + 金丝雀） |
| v0.2 ~ v0.3 | 模式 A，单区域多 Cell，GitOps 下发策略包 |
| v0.4 ~ v0.5 | 多区域，控制面上线，Rollout Controller + ACA |
| v0.6 | 节点启用 eBPF Agent 与 QUIC Frontend |
| v0.7 ~ v1.0 | Shuffle Sharding、隔离 Cell、按需评估模式 B/D |
