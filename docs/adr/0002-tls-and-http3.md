# ADR-0002：TLS 采用 BoringSSL，HTTP/3 由独立 QUIC Frontend 承担

- 状态：已接受
- 日期：2026-12-05

## 背景
- 后量子混合密钥交换 `X25519MLKEM768` 已成为主流浏览器与 CDN 的默认选项，新系统必须支持。
- JA4 指纹需要访问完整 ClientHello（扩展列表、签名算法等）。
- 截至 2026 年，Pingora 开源版仍未提供生产可用的下游 HTTP/3。

## 决策
1. TLS 后端默认采用 **BoringSSL**（Pingora 原生支持，Cloudflare 生产使用），支持按 VIP/域名配置 `X25519MLKEM768` 开关及 TLS 1.2 遗留回退（[遗留适配 §5.3](../LEGACY_ADAPTATION.md#53-tls-与流式有状态业务兼容)）。
2. 通过 BoringSSL 的 ClientHello 早期回调获取原始 ClientHello 计算 JA4；如 Pingora 未暴露所需钩子，以最小补丁扩展。
3. HTTP/3 由独立进程 **QUIC Frontend**（基于 `quiche`）终止，经 UDS/H2 转交主代理，共享同一套检测流水线；v0.6 引入。
   - **元数据信封与状态共享**：QUIC Frontend 必须通过**已认证的 UDS 元数据信封**（PROXY Protocol v2 TLV 或签名内部头）将真实客户端 IP、SNI、QUIC JA4 及 mTLS 信息无损传递至 `hxwaf-proxy`；两进程共享同一证书/KMS 缓存与 Session Ticket 密钥。
   - **L4 QUIC 路由**：UDP/443 前置 L4 须逐步支持 **QUIC-LB（CID 路由）**，避免 NAT 重绑定导致连接漂移。
4. 保留 rustls（aws-lc-rs）作为可选后端；国密 TLCP 通过可插拔后端按需支持。

## 后果
- QUIC Frontend 多一跳本机转发（UDS），需在基准中量化，并防止内部元数据信封被外部伪造（仅限 UDS 通道接收，公网入口剥离同名内部头）。
- JA4 采集需关注 PQ 带来的 ClientHello 体积增大（约 1.1KB+），确保解析与缓冲正确；针对存在丢包问题的老旧中间盒 VIP 可按域关闭 PQ。
- 需在 L4 层与防火墙放行 UDP/443。

## 备选方案
- 在前置 Envoy/Nginx 终止 QUIC：引入异构组件，运维复杂。
- 等待 Pingora 上游：时间不可控。

## 复审触发
Pingora 合并下游 HTTP/3；ECH 服务端需求出现；ML-DSA 证书进入主流浏览器。
