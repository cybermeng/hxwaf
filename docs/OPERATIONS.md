# HXWAF 运维手册（SRE & 安全运营）

> 状态：v0.5 对齐 ｜ 更新：2026-12-07
> 关联文档：[技术架构](TECHNICAL_ARCHITECTURE.md) · [部署架构](DEPLOYMENT.md) · [遗留适配](LEGACY_ADAPTATION.md) · [验证与测试](TESTING_AND_VALIDATION.md)

---

## 1. SLI / SLO

| SLI | 定义 | SLO（v0.5 起） |
| :--- | :--- | :--- |
| **WAF 引起的失败率** | 由 WAF 自身产生的 5xx（不含上游）÷ 总请求 | ≤ 0.001%（30 天窗口） |
| **新增延迟** | WAF 处理耗时（不含上游）P99 | 无 Body ≤ 1ms；含 Body ≤ 3ms |
| **误报与精准率** | Shadow 晋级按（租户×规则）分层抽样审计单规则精准率；Enforce 统计正常请求误伤率与拦截口径误报率 | Shadow 单规则 Precision ≥ 99.5%；正常用户误伤 ≤ 0.001%（拦截口径 ≤ 0.1%） |
| **策略收敛时间** | 发布到 99% 节点生效 | 紧急名单 ≤ 10s；策略包按波次 ≤ 15min |
| **LKG 新鲜度** | 节点当前策略版本落后目标版本的时长 | ≤ 5min（超出告警） |
| **事件完整性** | 聚合安全计数与常态安全事件端到端送达率（洪峰期明细载荷按单规则/租户限速采样） | ≥ 99.9% |

**错误预算策略**：30 天预算消耗 > 50% 时冻结非紧急功能发布；> 100% 时仅允许稳定性修复。

---

## 2. 指标规范

**核心指标（与 `crates/hxwaf-telemetry/src/metrics.rs` 导出对齐）**：

```text
hxwaf_requests_total{action}                             # action: pass|block|error|fail_open
hxwaf_phase_duration_seconds{phase}                      # p2_origin|p2_ratelimit|p2_policy|p2_semantic|p3_body|total
hxwaf_origin_cloaking_blocked_total
hxwaf_framing_rejected_total
hxwaf_overload_level                                     # 0~3 (L0..L3 滞回级别)
hxwaf_overload_degraded_skips_total
hxwaf_runtime_profile{profile}                           # Full|Vm|K8s|Legacy
hxwaf_fail_open_active                                   # 全局 Kill Switch 状态 (0|1)
hxwaf_policy_version
hxwaf_policy_reloads_total{result}                       # result: ok|rejected
hxwaf_policy_blocks_total  /  hxwaf_policy_shadow_hits_total
hxwaf_emergency_list_version  /  hxwaf_emergency_blocks_total  /  hxwaf_emergency_delta_syncs_total
hxwaf_ratelimit_total{action}                            # action: block|shadow
hxwaf_ratelimit_hotkey_blocks_total  /  hxwaf_ratelimit_tracked_keys
hxwaf_semantic_blocks_total  /  hxwaf_semantic_shadow_hits_total
hxwaf_semantic_body_truncated_total  /  hxwaf_semantic_detector_trips_total
hxwaf_telemetry_dropped_total{stream="access_log"}

# 以下按后续版本规划补齐：
# hxwaf_rule_hits_total{ruleset, rule_group}
# hxwaf_feature_degraded{feature, reason}
# hxwaf_upstream_pool_reuse_ratio
# hxwaf_tls_handshakes_total{version, group}
```

**基数纪律**：严禁以 IP、URI、User-Agent、规则 ID、租户 ID（长尾）作为 Prometheus 标签；此类维度一律进入事件流由 ClickHouse 分析。

---

## 3. 日志分层

| 层级 | 内容 | 采样 | 留存 |
| :--- | :--- | :--- | :--- |
| **L1 安全事件** | 拦截/挑战/Shadow 命中，含命中规则、Signal、脱敏证据 | 100%，单规则单租户限速 + 聚合计数 | 热 30 天 / 冷 ≥ 180 天 |
| **L2 访问日志** | 请求元数据、耗时、状态码 | 1%~10% 动态采样；错误与慢请求 100% | 热 7 天 / 冷 ≥ 180 天 |
| **L3 全量抓取** | 指定租户/路由的完整请求（脱敏） | 按需开启，强制 TTL ≤ 24h | ≤ 7 天 |

所有日志在节点侧完成脱敏（Cookie、Authorization、Token、手机号、身份证号、银行卡号）。除标准 `Vector -> Kafka + ClickHouse` 管道外，单机/边缘/私有化场景可使用内置轻量 **Lite 管道**（`Vector -> Hive 分区 Zstd JSONL/Parquet -> DuckDB`，见[可观测性部署方案](../deploy/observability/README.md)）；在未部署上述管道的遗留或隔离机房，Vector 支持直写企业现有 Syslog、Elasticsearch、Splunk、Loki 或本地轮转文件。

---

## 4. 告警

| 告警 | 条件（示例） | 级别 |
| :--- | :--- | :--- |
| WAF 失败率升高 | 5 分钟 > 0.01% | P1 呼叫 |
| 新增延迟升高 | P99 > 2× 基线持续 5 分钟 | P1 呼叫 |
| 拦截率异常 | 偏离 7 日同期基线 ±3σ（突增可能是误报，突降可能是失效） | P1 呼叫 |
| 过载保护 | 任一 Cell 处于 L2 > 3 分钟或进入 L3 | P1 呼叫 |
| 策略包被拒绝 | 任一节点 `bundle_reject` | P2 工单 |
| LKG 过旧 | `bundle_age` > 5 分钟 | P2 工单 |
| 检测器被熔断 | `detector_disabled = 1` | P2 工单 |
| 证书即将过期 | < 14 天 | P2 工单；< 3 天升 P1 |
| 遥测丢弃 | 安全事件丢弃率 > 0.1% | P2 工单 |
| 节点崩溃 | 10 分钟内同一 Cell ≥ 2 次 | P1 呼叫 |

---

## 5. 紧急开关（Kill Switch）层级

| 层级 | 作用 | 触发方式 |
| :--- | :--- | :--- |
| 全局 Fail-Open | 所有检测旁路，仅转发 | 控制面 / Break-Glass |
| Cell 级 | 指定 Cell 旁路 | 控制面 |
| 租户 / 域名级 | 指定租户切换为 Shadow 或旁路 | 控制面 / `hxwafctl` |
| 规则组 / 单规则 | 禁用或切 Shadow | 控制面（走紧急名单通道，≤ 10s） |
| 检测器级 | 禁用某检测器 | 控制面 / `hxwafctl` |

**Break-Glass（控制面不可用时）**：经堡垒机批量执行 `hxwafctl killswitch --admin <url> --enable`（关闭为 `--disable`）或 `hxwafctl emergency-ban --admin <url> --cidr <cidr>` 直接操作数据面 Admin API（非回环 Admin 需携带认证凭据）；按租户细粒度作用域将在后续版本补齐。

---

## 6. 运行手册（Runbook）索引

| 场景 | 首要动作 |
| :--- | :--- |
| **误报激增** | 按 Request-ID 定位命中规则 → 规则/租户切 Shadow → 生成豁免 → 回放验证 → 恢复拦截 |
| **延迟突增** | 查看阶段耗时 → 定位规则/检测器 → 禁用或降级 → 必要时 Cell 级 Fail-Open |
| **CC / 爬虫攻击** | 确认攻击维度（IP/JA4/路由）→ 下发限流或挑战 → 高频源下沉 XDP → 评估迁移隔离 Cell |
| **策略包下发失败** | 检查拒绝原因（签名/兼容/编译/自检）→ 修复后重发；节点保持旧版本 |
| **控制面不可用** | 确认数据面 LKG 正常 → 冻结变更 → 必要时 Break-Glass |
| **节点崩溃循环** | 确认是否与最近变更相关 → 自动/手动回滚该轨道 → 收集 core dump |
| **证书问题** | 检查 KMS 拉取与 OCSP → 回退上一证书版本 |
| **上游大面积故障** | 确认熔断生效 → 通知业务 → 避免 WAF 层重试放大 |
| **日志链路积压** | 降低 L2 采样率 → 确认 L1 溢出队列容量 |
| **疑似 0day / 绕过** | 抓取样本 → 编写虚拟补丁 → 回放验证 → 紧急通道灰度 → 复盘纳入托管规则 |
| **遗留协议兼容故障** | 按 Request-ID 核对拦截原因为协议严格校验或字符集异常 → 对最小路由范围开启 `Legacy-Compat` / `BackendProfile` / GBK 解码并打标观测 |
| **XDP 误封基础设施** | 立即校验并补齐 Never-Drop Allowlist（CDN/LB/SNAT 网段），必要时热卸载 XDP 退化为纯用户态防护 |

每个 Runbook 将随业务生产接入在 `docs/runbooks/` 下逐步补齐成文，并在 Game Day 中演练验证。

---

## 7. 变更管理

- **一切皆代码**：规则、名单、配置、部署均通过 Git 管理与评审（GitOps）。
- **双人审批**：生产拦截类变更（新增 `enforce` 规则、全局配置）需双人审批。
- **临时变更必须过期**：紧急豁免、临时封禁必须设置 `expires_at`，到期自动失效并通知。
- **变更日历**：所有发布可在统一日历查看，便于故障时关联最近变更。

---

## 8. 误报运营闭环

```mermaid
flowchart LR
    A["用户/调用方看到拦截响应（HTML 含 Request-ID / API JSON 含 request_id）"] --> B["客服 / 业务提交申诉"]
    B --> C["按 Request-ID 检索事件与证据"]
    C --> D{"是否误报"}
    D -->|"是"| E["生成带 TTL 的临时豁免（快速通道）"]
    E --> F["根因修复：规则优化或长期豁免"]
    F --> G["回放验证 + 用例入库"]
    D -->|"否"| H["记录为真实攻击样本"]
```

---

## 9. 演练（Game Day）与混沌工程

每季度至少一次（具体注入方法与验收门禁见[验证与测试 §7 混沌工程与故障注入清单](TESTING_AND_VALIDATION.md#7-混沌工程与故障注入清单l7)），覆盖：
- 单 AZ 失效、控制面整体失效、Kafka 失效；
- 毒策略包（错误规则导致大面积误拦截）——验证自检、ACA 与回滚；
- 攻击模拟：CC 突发、Slowloris、HTTP/2 Rapid Reset（CVE-2023-44487）、CONTINUATION Flood、MadeYouReset（CVE-2025-8671）；
- 红队绕过测试：编码混淆、解析差异、请求走私。

---

## 10. 容量与成本运营

- 每周容量评审：峰值利用率、攻击余量、单位 QPS 成本（核·秒 / 百万请求）。
- 大促前 4 周完成容量压测与扩容，前 1 周进入变更冻结。

---

## 11. 运维工具 `hxwafctl`（与 `tools/hxwafctl` 对齐）

```text
# 已实现（v0.5，通过 --admin 连接代理 Admin HTTP，默认 http://127.0.0.1:9090）
hxwafctl status --admin <url>
hxwafctl killswitch --admin <url> --enable|--disable
hxwafctl drain --admin <url> --enable|--disable
hxwafctl emergency-ban --admin <url> --cidr <cidr> --ttl <sec> --reason <str>
hxwafctl emergency-clear --admin <url>
hxwafctl policy-reload --admin <url>
hxwafctl overload --admin <url> --cpu-pct <0..100>
hxwafctl bundle keygen|sign|verify ...
hxwafctl explain --log-file <path> --request-id <id>   # 或 --record-json <json>

# 离线流量回放由独立工具提供：
hxwaf-replay ...

# 规划扩展：按租户 killswitch、bundle list/diff/rollback、capture L3 抓包
```
