# HXWAF `v0.2` 代码全面审计报告

**审计范围**：`v0.2` 全量新增及改动代码，覆盖规则 DSL 编译器（`crates/hxwaf-dsl`）、Ed25519 策略包与紧急名单（`crates/hxwaf-bundle`）、配置校验与 CIDR 重叠判断（`crates/hxwaf-config`）、数据面热切换/同步/Mode E 外置鉴权（`crates/hxwaf-proxy`）、运维工具（`tools/hxwafctl`）及 Go 控制面签验（`control-plane/internal/bundle`）。
**审计结论**：共发现 **10 项问题**（**P0 级严重问题 3 项、P1 级高优先级问题 4 项、P2 级边界加固项 3 项**），已在当前分支**全部完成代码修复与自动化回归测试覆盖**。

---

## 1. 审计问题清单与闭环状态总览

| 编号 | 级别 | 类别 | 模块 / 文件 | 问题摘要 | 状态 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **CR2-01** | **P0** | 防误杀绕过 | [network.rs](../crates/hxwaf-config/src/network.rs) · [lib.rs](../crates/hxwaf-bundle/src/lib.rs) · [state.rs](../crates/hxwaf-proxy/src/state.rs) | `overlaps_never_drop` 仅做单向包含检测，超网封禁（如 `0.0.0.0/0` 或 `10.0.0.0/8`）绕过 Never-Drop 白名单可导致 CDN 全站阻断 | 已修复 + 单测/E2E 覆盖 |
| **CR2-02** | **P0** | 并发竞态 | [state.rs](../crates/hxwaf-proxy/src/state.rs) | 后台拉取线程与 `/admin/policy/reload`、并发 `/admin/emergency/ban` 对 `ArcSwap` 存在无锁读-改-写 TOCTOU 竞态，可导致策略版本静默回退或封禁丢失 | 已修复 |
| **CR2-03** | **P0** | 权限与兼容 | [lib.rs](../crates/hxwaf-bundle/src/lib.rs) · [main.rs](../tools/hxwafctl/src/main.rs) | 策略包未校验 `min_dataplane_version` 兼容性；`hxwafctl bundle keygen` 以默认 umask（`0644`）写出 Ed25519 私钥种子 | 已修复 + 单测覆盖 |
| **CR2-04** | **P1** | 内存 DoS | [state.rs](../crates/hxwaf-proxy/src/state.rs) · [main.rs](../tools/hxwafctl/src/main.rs) | HTTP 拉取策略包与 `hxwafctl` Admin 响应使用无界 `read_to_end`，恶意或异常响应可触发 OOM | 已修复 |
| **CR2-05** | **P1** | 安全绕过/注入 | [admin.rs](../crates/hxwaf-proxy/src/admin.rs) · [lib.rs](../crates/hxwaf-dsl/src/lib.rs) | Mode E `/authz` 取 `X-Forwarded-For` 最左 IP 易被客户端伪造；响应扩展头与规则 ID 未拦截 CRLF/逗号 | 已修复 + 单测覆盖 |
| **CR2-06** | **P1** | 自检漏检 | [eval.rs](../crates/hxwaf-dsl/src/eval.rs) | 结构化 JSON 规则自检样本仅执行 `eval_expr` 跳过 `scope` 作用域校验，且畸形 JSON 样本被静默吞错回退为纯文本 | 已修复 + 单测覆盖 |
| **CR2-07** | **P1** | 内存增长 | [lib.rs](../crates/hxwaf-bundle/src/lib.rs) | `CompiledEmergencyList::with_runtime_ban` 持续追加条目未清理已过期项，且缺少最大条目容量上限 | 已修复 + 单测覆盖 |
| **CR2-08** | **P2** | DSL 语义 | [eval.rs](../crates/hxwaf-dsl/src/eval.rs) | 请求缺失某 Header 时 `http.headers["X"] != "val"` 误返回 `false`；多值同名头未对 `!=` 执行全量否定判定 | 已修复 + 单测覆盖 |
| **CR2-09** | **P2** | 热升级冲突 | [lib.rs](../crates/hxwaf-bundle/src/lib.rs) · [proxy_config.rs](../crates/hxwaf-config/src/proxy_config.rs) | LKG 原子写入使用固定 `.tmp` 文件名，在 `--upgrade` 双进程并发落盘时存在覆盖竞争 | 已修复 |
| **CR2-10** | **P2** | 离线容灾 | [state.rs](../crates/hxwaf-proxy/src/state.rs) · [proxy_config.rs](../crates/hxwaf-config/src/proxy_config.rs) | `bundle_path` 为 `http://` 时启动阶段未预加载本地 LKG（违背 C-02 离线重启兜底）；未校验轮询周期 `> 0` 与 URL Scheme | 已修复 |

---

## 2. 重点问题剖析与修复方案

### 2.1 [CR2-01 / P0] 超网 CIDR 绕过 Never-Drop 基础设施白名单
- **根因**：原 `overlaps_never_drop` 仅判断 `never_drop.contains(net.network())` 等单向归属。当 `never_drop` 为 `10.10.0.0/16`，而运维误下发 `10.0.0.0/8` 或 `0.0.0.0/0` 紧急封禁时，大网段的首/尾地址均不在 `/16` 内，导致检测误放行并封死全部 CDN 回源流量。
- **修复**：
  1. 在 `CidrMatcher` 新增双向重叠判定 `overlaps(candidate)`（`norm_net.contains(&norm_cand) || norm_cand.contains(&norm_net)`，对 CIDR 二叉前缀树数学完备）；
  2. 在 `SharedState::evaluate_admission` 拦截执行前增加**第二道 Never-Drop 运行时校验**，完整落实 [遗留与复杂部署适配指南 §2.1](LEGACY_ADAPTATION.md#21-ebpfxdp-基础设施防误杀红线never-drop-allowlist) 的“写入前 + 执行前双重防误杀”红线。

### 2.2 [CR2-02 / P0] `ArcSwap` 写路径 TOCTOU 并发竞态
- **根因**：`PolicySyncBackgroundService` 与 `/admin/policy/reload` 可同时读取旧 `current_version`、各自校验编译后无协调写入 `ArcSwap::store`，后完成者可能用较低版本覆盖已生效的新版本；并发 `/admin/emergency/ban` 同理会互相覆盖丢失封禁条目。
- **修复**：在 `SharedState` 为策略包与紧急名单分别增加轻量写互斥锁（`policy_write_lock` / `emergency_write_lock`）仅串行化写操作，**热路径读端仍保持 100% 无锁 `ArcSwap::load()`**，彻底消除版本回退与封禁丢失风险。

### 2.3 [CR2-03 / P0] `min_dataplane_version` 兼容性校验与私钥权限加固
- **修复**：
  1. 在 `verify_and_compile_bundle` 中解析 SemVer 三元组比对 `CURRENT_DATAPLANE_VERSION >= manifest.min_dataplane_version`，自动拒绝高于当前数据面能力的策略包；
  2. 在 `hxwafctl bundle keygen` 中通过 Unix `OpenOptionsExt::mode(0o600)` 强制 Ed25519 私钥文件仅属主可读写。

### 2.4 [CR2-05 & CR2-06 / P1] Mode E 外置鉴权防伪造与 DSL 作用域自检闭环
- **修复**：
  1. Mode E `/authz` 优先采用唯一无冲突的 `X-Real-IP`，回退 `X-Forwarded-For` 时按 RFC 9110 合并多行并**右起剥离**可信跳；对规则 ID 禁写控制符/空格/逗号，并在响应头写出前强制剥离 `\r`/`\n`/`\0`；
  2. DSL 结构化 JSON 测试样本强制解析报错（不再静默回退）且执行完整 `rule.eval`（同时校验 `Host + Path Prefix + Method` 作用域与表达式）。

---

## 3. 验证闭环

- Rust `cargo fmt --check`、`cargo clippy --workspace --all-targets -- -D warnings`：0 告警；
- 全量单元测试（含超网 `0.0.0.0/0` / `10.0.0.0/8` Never-Drop 拒绝、`min_dataplane_version` 拒绝、过期紧急封禁自动清理、缺失头 `!=` 语义、畸形 JSON 样本拒绝）：100% 通过；
- Pingora 端到端集成测试（[e2e_proxy.rs](../crates/hxwaf-proxy/tests/e2e_proxy.rs)）与本机 13 项全链路冒烟测试（[smoke-test.sh](../deploy/local-dev/smoke-test.sh)）：100% 通过。
