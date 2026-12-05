# HXWAF `M0 / v0.1` 代码全面审计报告

**审计范围**：Rust 数据面全工作区（`crates/*`、`tools/*`、`fuzz/*`）、Go 控制面骨架（`control-plane/*`）、Protobuf 契约（`proto/*`）、部署与本地测试环境（`deploy/*`、`.github/workflows/ci.yml`）及信息脱敏合规性。
**审计结论**：共发现 **11 项问题**（**P0 级严重问题 3 项、P1 级高优先级问题 5 项、P2 级工程加固项 3 项**），已在当前分支**全部完成代码修复与自动化回归测试覆盖**。

---

## 1. 审计问题清单与闭环状态总览

| 编号 | 级别 | 类别 | 模块 / 文件 | 问题摘要 | 状态 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **CR-01** | **P0** | 数据丢失 | [access_log.rs](../crates/hxwaf-telemetry/src/access_log.rs) | 突发并发日志写入时 `rx.try_recv().is_err()` 吞掉偶数条日志且不计入丢弃指标 | 已修复 + 单测覆盖 |
| **CR-02** | **P0** | 安全绕过 | [network.rs](../crates/hxwaf-config/src/network.rs) | 多行 `X-Forwarded-For` / 重复单值 IP 头仅取首行，导致攻击者注入前置同名头可伪造真实客户端 IP | 已修复 + 单测/E2E 覆盖 |
| **CR-03** | **P0** | 进程崩溃 | [proxy.rs](../crates/hxwaf-proxy/src/proxy.rs) · [proxy_config.rs](../crates/hxwaf-config/src/proxy_config.rs) | `HttpPeer::new(&str)` 在域名解析瞬态失败时内部 `unwrap()` 触发 Worker Panic；配置校验未前置拦截非法 CIDR 导致 LKG 未能回退 | 已修复 + 单测覆盖 |
| **CR-04** | **P1** | 反走私加固 | [lib.rs](../crates/hxwaf-normalize/src/lib.rs) | `Content-Length` 未校验纯十进制数字（放过 `+5`/`5, 5`/空串）、`Transfer-Encoding` 未校验 `chunked` 结尾与去重、Header 名未校验 RFC 9110 `tchar` | 已修复 + 单测覆盖 |
| **CR-05** | **P1** | 规格偏差 | [lib.rs](../crates/hxwaf-proxy/src/lib.rs) · [main.rs](../crates/hxwaf-proxy/src/main.rs) | `TlsListenConfig` 的 `allow_tls_1_2` 与 `prefer_pq_kex` 字段未实际配置至 BoringSSL `TlsSettings` | 已修复 + 冒烟覆盖 |
| **CR-06** | **P1** | 协议兼容 | [proxy_config.rs](../crates/hxwaf-config/src/proxy_config.rs) · [proxy.rs](../crates/hxwaf-proxy/src/proxy.rs) | `Host` 解析对 IPv6 字面量 `[2001:db8::1]:8443` 误截断为 `[`、未剥离 FQDN 末尾 `.`、IP 字面量误传入 TLS SNI | 已修复 + 单测覆盖 |
| **CR-07** | **P1** | 内存安全/DoS | [main.rs](../tools/hxwaf-replay/src/main.rs) | `hxwaf-replay` 解码未限制 `u32` 长度头，畸形 14 字节文件可触发 4 GiB 内存分配导致 OOM | 已修复 + 单测覆盖 |
| **CR-08** | **P1** | 运维与安全 | [admin.rs](../crates/hxwaf-proxy/src/admin.rs) · [docker-compose.yml](../deploy/local-dev/docker-compose.yml) | Admin 服务单次 `read()` 存在 TCP 分片截断且无读超时、缺少优雅摘流 `/admin/drain` 接口、本地 Compose 端口暴露于 `0.0.0.0` | 已修复 + E2E/冒烟覆盖 |
| **CR-09** | **P2** | 整数溢出 | [lib.rs](../crates/hxwaf-engine/src/lib.rs) | `PipelineEngine` 累加 `Signal::score` 使用 `.sum()`，极端高分叠加在 Debug 下溢出 Panic | 已修复 + 单测覆盖 |
| **CR-10** | **P2** | 头部净化 | [proxy.rs](../crates/hxwaf-proxy/src/proxy.rs) | 回源请求覆盖 `X-Real-IP` 前未显式清理全部同名入站头 | 已修复 + E2E 覆盖 |
| **CR-11** | **P2** | 交付基建 | [Dockerfile.hxwaf](../deploy/local-dev/Dockerfile.hxwaf) · [hxwaf-proxy.service](../deploy/systemd/hxwaf-proxy.service) | 容器使用 root 运行且基础镜像 Rust 版本偏低；systemd `ExecReload` 缺少向旧主进程先发 `SIGQUIT` 的热升级握手顺序 | 已修复 |

---

## 2. 重点问题深度剖析与修复细节

### 2.1 [CR-01 / P0] 异步访问日志突发丢行缺陷
- **根因**：`AsyncAccessLogger` 后台线程在 `rx.recv()` 读取首条日志后，为判断是否空闲刷新缓冲区而调用了 `if rx.try_recv().is_err() { buf.flush(); }`。当通道中存在 2 条及以上积压日志时，`try_recv()` 返回 `Ok(second_record)` 并直接丢弃返回值，导致高并发下约 50% 的访问日志静默丢失且 `hxwaf_telemetry_dropped_total` 仍为 0。
- **修复**：改为 `while let Ok(next) = rx.try_recv() { write_record(&mut buf, &next); }` 完整排空当前批次后再执行单次 `buf.flush()`，兼顾零丢行与批量系统调用合并。新增 `burst_access_logs_preserve_every_record_without_loss` 单元测试（连续压入 100 条日志断言 100 行完整落盘）。

### 2.2 [CR-02 / P0] 多行 `X-Forwarded-For` 与重复厂商头客户端 IP 欺骗绕过
- **根因**：原 `find_header` 仅返回首个匹配头。当客户端主动注入 `X-Forwarded-For: 1.1.1.1`，而前置 CDN 以追加第二个 `X-Forwarded-For: <real_ip>` 头字段的方式回源时，解析器仅读取客户端伪造的首行头，彻底绕过右起可信跳剥离逻辑。
- **修复**：
  1. 严格遵循 RFC 9110 §5.3，按报文原始顺序合并全部同名 `X-Forwarded-For` 头后再执行右起逐跳剥离；
  2. 对单 IP 厂商头（如 `X-CDN-Real-IP`）及 `X-CDN-JA4` 透传头执行唯一性校验，若出现多行冲突值则拒绝采信并安全降级至右起 `X-Forwarded-For` 或直连 `peer_ip`；
  3. 非可信对端的 `untrusted_forwarded_ignored` 标记同步覆盖 `Forwarded` 与全部已配置的厂商私有头。

### 2.3 [CR-03 / P0] Pingora `HttpPeer::new` Worker 线程 Panic 与 LKG 校验闭环
- **根因**：Pingora 的 `HttpPeer::new(&str, ...)` 内部直接调用 `to_socket_addrs().unwrap()`（同步阻塞 DNS 解析且失败即 Panic）。此外，CIDR 编译原本滞后于 `load_config_with_lkg`，导致主配置写入非法 CIDR 时进程直接退出而未回退至本地 LKG 快照。
- **修复**：
  1. 在 `proxy.rs` 中新增 `resolve_upstream_addr`：IP 字面量零开销直转 `SocketAddr`，域名经 `tokio::net::lookup_host` 异步解析，失败时返回受控 `ConnectError`（HTTP 502 + 错误计数），彻底消除 Worker Panic 与事件循环阻塞；
  2. 将监听地址、上游 `host:port` 格式、`TrustedHopTable` 与 `OriginCloakingEvaluator` CIDR 编译前置合入 `ProxyConfig::validate()`，确保任意网络配置错误均能触发 LKG 自动兜底。

### 2.4 [CR-04 / P1] HTTP 协议反走私边界加固
- **修复**：在 `hxwaf-normalize` 中补齐：
  1. Header 名非空且全字节符合 RFC 9110 `tchar`（拦截冒号前空格 `Content-Length : 5` 等走私变种）；
  2. 拒绝除 `\t` 外的全部控制字符（`0x00..0x1F` 与 `0x7F`），同时保留 `>= 0x80` 原始字节以兼容存量 GBK 业务；
  3. `Content-Length` 强制要求纯 ASCII 数字且可无溢出解析为 `u64`（拦截 `+5`、`-1`、`5, 5`）；
  4. `Transfer-Encoding` 强制校验合法编码 Token、末尾必须为 `chunked` 且禁止重复 `chunked`。

### 2.5 [CR-05 & CR-08 / P1] BoringSSL 后量子 TLS 策略挂载与 Admin 优雅摘流
- **修复**：
  1. 新增 `hxwaf_proxy::build_tls_settings`，将 `allow_tls_1_2` 映射至 BoringSSL `set_min_proto_version(TLS1_3 / TLS1_2)`，并在 `prefer_pq_kex = true` 时优先协商 `X25519MLKEM768` 混合后量子密钥交换（自动向下兼容回退经典椭圆曲线）；
  2. Admin 服务增加 2 秒异步读超时与完整请求头读取循环，新增 `POST /admin/drain?enabled=true|false` 支撑变更前 `/readyz -> 503` 无损摘流（同时保持 `/livez -> 200` 符合 [部署架构 §5](DEPLOYMENT.md#5-l4-负载均衡层)），并将本地 `docker-compose.yml` 宿主机映射端口统一收敛至 `127.0.0.1`。

---

## 3. 安全合规与静态检查结果

1. **`unsafe` 代码禁令**：全部业务 Crate 与 CLI 工具均声明 `#![forbid(unsafe_code)]`，底层 C/汇编实现严格收敛于 BoringSSL（经 Pingora 封装）。
2. **仓库与身份信息脱敏**：全仓源码、Go Module、Protobuf `go_package`、脚本与文档不含任何个人账号、私有仓库 URL、内部域名或本机绝对路径。
3. **测试验证矩阵**：Workspace 全部单元测试、`hxwaf-replay` 畸形帧防护测试、Pingora 端到端集成测试（`e2e_proxy`）、Go Control Plane `-race` 并发测试及本机 TLS 1.3/HTTP2 9 项全链路冒烟测试 100% 通过。
