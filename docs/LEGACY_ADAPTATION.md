# HXWAF 遗留与复杂部署适配指南

> 状态：草案 v0.2 ｜ 更新：2026-12-05
> 关联文档：[技术架构](TECHNICAL_ARCHITECTURE.md) · [部署架构](DEPLOYMENT.md) · [验证与测试](TESTING_AND_VALIDATION.md) · [运维手册](OPERATIONS.md) · [ADR-0007](adr/0007-legacy-deployment-adaptation.md)

大流量互联网企业的现网基础设施往往历经多年演进：裸金属与老旧虚拟机混跑、Linux 内核跨度大、多层传统四/七层负载均衡与多云 CDN 并存、老旧业务协议不规范、已有商业/自研 WAF 短期无法下线、甚至部分机房处于隔离内网。

本指南定义 HXWAF 的**能力降级矩阵、扩展接入模式、协议/TLS 兼容画像、存量 WAF 共存迁移及弱依赖部署方案**，确保在不推翻存量架构的前提下平滑落地。

---

## 1. 运行环境能力画像（4 级自适应）

HXWAF 启动时自动探测内核版本、CPU 指令集（`AVX2` / `AVX-512` / `NEON` / `x86-64-v2`）、Capabilities 与外部依赖可达性，按以下 4 级自动适配并暴露指标 `hxwaf_runtime_profile`：

| 环境画像 | 典型场景 | 内核/OS | 匹配引擎 | 传输与内核加速 | 能力降级策略 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Profile-Full（全功能裸金属）** | 自建现代 IDC 裸金属 | Linux ≥ 6.1（BTF/CO-RE），驱动支持原生 XDP，x86-64-v3+/ARM Neoverse | Vectorscan（SIMD） | eBPF/XDP + `TCP_SAVE_SYN` + QUIC Frontend + BoringSSL PQ | 无降级，全功能开启 |
| **Profile-VM（标准虚机/公有云）** | 云主机、内核较旧虚机 | Linux 4.18 ~ 5.x，无原生 XDP | Vectorscan（x86-64-v3 或本地编译） | 纯用户态防护，支持 PROXY v2 / TOA | 自动关闭 XDP 与 `TCP_SAVE_SYN`；高频封禁改由控制面联动云安全组/NACL 或用户态前置拦截 |
| **Profile-K8s（容器/网格）** | Kubernetes 集群（非特权 Pod） | 容器共享宿主机内核，仅普通网络权限 | Vectorscan 或 `regex-automata` | 无 `CAP_BPF`/`CAP_NET_BIND_SERVICE`（监听高端口 8080/8443） | 禁用 eBPF Agent；Pod 间与 Ingress 走标准 Service/Envoy 集成 |
| **Profile-Legacy（受限老旧/内网）** | 老旧 IDC、CentOS 7 遗留环境、隔离内网 | Linux 3.10+、无 AVX2 的 `x86-64-v2` CPU、无对象存储/ClickHouse | 自动回退纯 Rust `regex-automata` + Aho-Corasick | 纯用户态 TCP/TLS；本地文件/HTTP 仓库 + Syslog/本地落盘 | 禁用 XDP、QUIC、在线 OCSP/外部 AI 面；使用本地加密密钥缓存与静态包 |

> **关键原则**：任何环境降级必须通过 `/readyz` 自检与 `hxwaf_feature_degraded{feature,reason}` 指标显式暴露，绝不因缺省特性而静默失效或崩溃。

---

## 2. 复杂网络拓扑能力矩阵

不同接入拓扑下，HXWAF 能看到的网络层信息不同，部分安全能力必须自动降级或依赖上游透传：

| 拓扑模式 | 报文源 IP（NIC 视角） | 真实 Client IP 来源 | JA4（TLS）可见性 | JA4T（TCP）可用性 | eBPF/XDP 适用性 | 限流一致性策略 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **直连 / DSR / IPIP-GRE 隧道** | 真实客户端 IP（隧道解封装后） | L3 源 IP | 原生可采（HXWAF 终止 TLS） | 可用（`TCP_SAVE_SYN` / eBPF） | **完全可用**（隧道场景需 XDP 内置 IPIP/GRE/VLAN 解封装） | L4 Maglev 哈希天然保持同源亲和 |
| **L4 SNAT（非 DSR/无隧道）** | L4 LB SNAT IP | 仅靠 PROXY v1/v2 或 TOA（TCP Option） | 原生可采（HXWAF 终止 TLS） | **不可用**（仅见 LB 协议栈） | **严禁按源 IP XDP_DROP**；仅可做 SYN/畸形包过滤或 L7 后再封 | 若 L4 无一致性哈希，降级为"配额分摊 + 异步聚合" |
| **前置单/多 CDN（TLS 在 CDN 终止）** | CDN 回源节点 IP | 按 CDN 厂商独立配置受信 CIDR + 指定头（如 `CF-Connecting-IP`、`Ali-CDN-Real-IP`、右起剥离 `XFF`） | **仅见 CDN 指纹**；需 CDN 透传 `JA4` 头，或高敏域名直连 HXWAF | 不可用 | 必须将全部 CDN 回源 CIDR 加入 **XDP 永不丢弃白名单** | 按解析后的真实 IP/指纹在用户态限流；热点 IP 回推 CDN API 封禁 |
| **传统 L7 网关前置（Nginx/F5/ALB 后置 WAF）** | 上游 L7 网关 IP | 受信网关 CIDR + `XFF`/`X-Real-IP` | 不可用（除非上游透传） | 不可用 | 禁用客户端 IP 级 XDP 阻断 | 用户态多维限流（应用层 ID/Cookie/Header/真实 IP） |
| **旁路 L7 镜像（Mode C1，推荐）** | 现网网关/Ingress IP | 现网网关注入的 `X-Real-IP` / `XFF` | 不可用（除非网关注入指纹头） | 不可用 | 不适用 | 完整 L7 HTTP/Body 检测，仅统计分析（网关须设非阻塞镜像防反压） |
| **旁路 L2/L3 包镜像（Mode C2：SPAN/TAP）** | 镜像封包（ERSPAN/VXLAN/VLAN） | 镜像报文内层 IP | 加密侧可嗅探 `ClientHello`（**因 TLS 1.3 前向保密无法被动解密 L7**） | 可被动嗅探 SYN | 不适用 | **加密侧仅能做 L3/L4/JA4 分析**；仅解密后明文网段经流重组器（`hxwaf-tap`）可还原 L7 |

### 2.1 eBPF/XDP 基础设施防误杀红线（Never-Drop Allowlist）

遗留网络常存在 SNAT、健康检查探测 IP、跨机房 NAT 网关、CDN 回源池等高汇聚源 IP。XDP 程序**必须内置硬保护白名单（Never-Drop Allowlist）**：
- 自动/静态纳入：所有 L4 LB VIP/SNAT 网段、CDN 回源网段、K8s Node/Pod 网段、健康检查源 IP、运维堡垒机及控制面/DNS 网段。
- 无论用户态或风控模型上报何种封禁指令，写入 XDP 阻断 Map 前及内核态执行 `XDP_DROP` 前**双重校验**不得命中基础设施白名单，防止误封 LB/CDN 导致全站中断。

---

## 3. 存量不可动 VIP / DNS 场景的扩展接入模式

部分老旧核心业务存在"IP 硬编码在客户端"、"DNS 切换周期极长"或"传统硬件负载均衡（如 F5 BIG-IP / A10）串联不可撤除"的情况。除[部署架构 §2](DEPLOYMENT.md#2-接入位置与部署模式) 的模式 A/B/C/D 外，额外支持三种过渡接入模式：

```mermaid
flowchart LR
    subgraph CP["模式 C+：旁路镜像 + 联动封禁"]
        C1["现网 LB / 网关"] --> C2["源站"]
        C1 -.->|"SPAN / VXLAN / HTTP Mirror"| C3["HXWAF 分析节点"]
        C3 -->|"高置信度封禁名单（API 联动）"| C1
    end
    subgraph E["模式 E：存量网关 Sidecar / 外置鉴权"]
        E1["现有 Nginx / Envoy / HAProxy / F5"] -->|"auth_request / ext_authz / SPOE"| E2["HXWAF 决策服务"]
        E2 -->|"Pass / 403 / 挑战"| E1
        E1 --> E3["源站"]
    end
    subgraph F["模式 F：同 VIP 多协议 / SNI 分流"]
        F1["客户端"] --> F2["HXWAF L4/SNI Router"]
        F2 -->|"Web/API 域名"| F3["HXWAF L7 检测流水线"]
        F2 -->|"老旧非HTTP/私有TLS/透传域名"| F4["L4 透明直通（不解密）"]
    end
```

1. **模式 C+（Mirror + 旁路联动阻断，严分 L7 镜像与包镜像边界）**：
   - **适用**：严禁任何额外网络跳数或串联风险的极老旧核心链路。
   - **机制**：
     - **首选 L7 HTTP 镜像（Mode C1）**：在现网 TLS 终止网关（Nginx `mirror` / Envoy `request_mirror_policies`）异步复制解密后的 HTTP 请求发往 `hxwaf-proxy`（必须开启网关侧非阻塞超时与并发上限，防止镜像端慢速反压主路）；
     - **次选内网明文段包镜像（Mode C2）**：仅当在 TLS 卸载后的明文内网交换机做 SPAN/ERSPAN 时，经独立流重组组件还原 HTTP 报文送检（**注意：公网 443 端口包镜像因 TLS 1.3 前向保密无法被动解密 HTTP 载荷，仅能提取 L4/JA4 指纹**）；
     - HXWAF 将确认的高置信度攻击 IP/指纹通过联动插件（F5 iControl / Nginx 动态黑名单 / 云 WAF API / BGP FlowSpec）下发至现网边界阻断。
   - **限制**：无法拦截首包攻击（如单次 SQLi 漏洞利用），仅适合防扫描、CC、撞库与爬虫。
2. **模式 E（存量网关外置鉴权检查：Ext-Authz / Auth-Subrequest）**：
   - **适用**：Nginx/OpenResty、Envoy、HAProxy、API 网关已深度绑定路由/Lua 逻辑，无法在前端再加一层代理。
   - **机制**：存量网关保留在流量主路，通过标准接口（Nginx `auth_request` / OpenResty Lua 调用 `/authz`、Envoy `ext_authz` gRPC（规划）、HAProxy SPOE（规划））在请求放行前异步调用本机/同机柜 HXWAF 决策服务；Nginx / OpenResty 完整协议与模板见 [Mode E 交互协议规范](MODE_E_NGINX_PROTOCOL.md)。
   - **要求**：严格配置网关侧 `fail-open` 超时（如 3~5ms），确保 HXWAF 异常时网关直接放行。
3. **模式 F（混合 VIP 的 L4 SNI 分流与不解密直通）**：
   - **适用**：历史原因导致同一 VIP/端口同时承载现代 HTTP、老旧自定义 TCP 协议、或强绑定客户端证书且禁止中间人解密的业务。
   - **机制**：`Listener` 首包嗅探（TLS ClientHello SNI 与协议魔数）。命中透传名单的 SNI 或非 HTTP 协议走 `splice` / 零拷贝 L4 透明转发，不触碰业务载荷与证书。

---

## 4. 多 CDN 与传统 L4 兼容性细节

### 4.1 多 CDN 并存下的真实 IP 与指纹提取

企业常同时采购多家 CDN 并按地域或故障切换调度（已确认本项目主流流量前置有 CDN，见 [ADR-0008](adr/0008-cdn-fronted-architecture.md)）。HXWAF 支持**按来源 CIDR 绑定的多套信任与源站隐身策略**：
- **源站隐身（Origin Cloaking）**：标记为"仅限 CDN 回源"的域名，在连接/Header 阶段直接拒绝非受信 CDN CIDR 的直连请求（或校验回源 mTLS / 签名头），封堵绕过 CDN 直打源站漏洞。
- **禁止全局盲信单一头**：若直连或经 CDN-A 接入，绝不允许客户端伪造 CDN-B 的专属头（如 `True-Client-IP`）。
- **信任链配置模型**：每个 CDN 厂商或接入层定义一条 `TrustedHopProfile`（包含 `cidrs`、IP 优先头列表、是否信任 `PROXY Protocol v1/v2`、TLS `JA4` 透传头名称、以及 **CDN 注入头剥离列表**）。
- **CDN 归一化 `JA4H`**：在计算 `JA4H`（HTTP 客户端指纹）前，先剔除匹配当前 `TrustedHopProfile` 的 CDN 附加头（如 `Via`、`CDN-Loop`、`X-Forwarded-*` 及厂商追踪头），确保同一用户跨越不同 CDN 节点回源时 `JA4H` 恒定。
- **右起可信跳剥离**：解析 `X-Forwarded-For` 时**从右向左**逐跳剥离命中当前已配置受信代理 CIDR 的 IP，取第一个非受信 IP 作为真实客户端 IP；同时保留原始直连 IP（`net.peer_ip`）与完整信任链供审计。

### 4.2 传统 L4 负载均衡兼容

- **PROXY Protocol v1 & v2**：部分老旧 F5 / HAProxy 仅支持文本格式的 PROXY Protocol v1，HXWAF Listener 同时兼容 v1 与 v2（按端口/监听组开启），非受信源发送 PROXY 头直接断连。
- **TOA（TCP Option Address）**：兼容国内 IDC 常用的 LVS TOA 内核模块场景（通过 `getsockopt` 读取真实源 IP），与 PROXY v2 二选一配置。
- **无源 IP 一致性哈希时的限流**：若老旧 L4 仅支持轮询（RR）或最小连接（LeastConn），`hxwaf-ratelimit` 自动将全局语义降级为"配额分摊（方案 B）+ 异步聚合（方案 C）"，并在监控面板标注限流精准度级别。

---

## 5. 遗留协议、字符集与老旧业务兼容

### 5.1 三级 HTTP 解析兼容画像（HTTP Compat Profile）

老旧系统（ASP.NET、JSP/Tomcat、PHP 5、早期 Java RPC、非标客户端 SDK）常存在不符合最新 RFC 9110/9112 的写法。HXWAF 将解析策略拆分为**不可妥协的安全硬底线**与**按路由可调的兼容开关**：

- **安全硬底线（所有模式均强制拒绝，防 HTTP Request Smuggling）**：
  - 重复且值不一致的 `Content-Length`；
  - `Content-Length` 与 `Transfer-Encoding` 同时存在；
  - 非法 Chunked 边界格式、HTTP 头名/值中出现裸 `\r`/`\n`（CRLF 注入）或 NUL 字节。
- **三级兼容画像（按 Host/Path 绑定，默认 `Balanced`）**：

| 兼容项 | `Strict`（推荐新业务） | `Balanced`（默认） | `Legacy-Compat`（遗留系统） |
| :--- | :--- | :--- | :--- |
| Header 名包含下划线（`_`） | 拒绝 | 允许（打标记录） | 允许 |
| 重复同名 Header 处理 | 严格按 RFC 合并/拒绝冲突 | 允许，按后端画像取首/末/合并 | 允许并全部纳入规则检查 |
| HTTP/1.0 无 `Host` 头 | 拒绝 | 仅当绑定了默认路由时允许 | 允许并映射至 VIP 默认租户 |
| `GET`/`HEAD` 请求携带 Body | 拒绝 | Shadow 打标 | 允许并执行 Body 检测 |
| 非标准 HTTP 方法（WebDAV / 自定义） | 仅白名单方法 | 按路由白名单放行 | 放行并记录审计 |
| URL/Form 非 UTF-8 编码（GBK/GB18030） | 严格 UTF-8 | 检测失败时尝试 GB18030 转码并打标 | **启用 GBK/GB18030 解码管道**（防乱码误报与双字节宽字符逃逸） |
| `Content-Disposition` 原始非编码中文文件名 | 拒绝 | 允许 | 允许 |

### 5.2 HPP（HTTP 参数污染）与多后端解析画像

不同老旧后端对同名参数（如 `?id=1&id=2`）、路径参数（`;jsessionid=`）、反斜杠 `\` 路径分隔符及尾随斜杠的处理截然不同。每个路由可绑定预设 `BackendProfile`：
- `nginx-go`（标准 `/` 分隔、取所有或首参数）；
- `tomcat-spring`（支持 `;` 矩阵参数解析、`%2f` 编码习惯）；
- `iis-asp`（`\` 视为 `/`、同名参数逗号拼接——HXWAF 必须**同步拼接后送入 SQLi/XSS 检测**，防止分片绕过）；
- `php-apache`（同名参数取最后一个值，数组参数 `a[]=1` 特殊处理）。

### 5.3 TLS 与流式/有状态业务兼容

- **TLS 分域名降级**：默认首选 TLS 1.3 + `X25519MLKEM768`；针对老旧嵌入式设备、银企直连或老 Android SDK 域名，允许按域名/VIP 启用 **TLS 1.2 回退**、关闭 PQ 密钥交换（防止老旧中间盒或客户端对大 `ClientHello` 丢包）及配置**非 SNI 客户端的默认兜底证书**。
- **mTLS（双向认证）适配**：支持三种模式——① HXWAF 终止 mTLS 并校验客户端证书，将主题/指纹/序列号注入受信内部 Header 传给老后端；② HXWAF 透传客户端证书 PEM 头；③ 模式 F L4 SNI 不解密直通。
- **长连接、流式与大上传**：
  - **SSE（Server-Sent Events）/ AI 流式输出**：识别 `text/event-stream` 自动关闭响应缓冲，零缓冲逐帧直通。
  - **gRPC 双向流 / WebSocket**：Header 与首帧鉴权通过后切入流式帧监控，支持分片与独立空闲超时。
  - **大文件 / Chunked 上传**：超过 Body 检查预算（默认 128KB）或命中 `multipart/form-data` 文件字段时，仅检查文件元信息（文件名/MIME/魔数），文件二进制流直接零拷贝流式转发至上游，不占满内存。
  - **无状态代理遇上有状态老业务（Sticky Session）**：针对仍依赖本机内存 Session 的老系统，支持基于**源 IP 一致性哈希**或**Cookie 会话粘性（插入/跟随 `JSESSIONID`/`PHPSESSID`）**的上游路由选择。

---

## 6. 存量商业/开源 WAF 共存与平滑迁移

大型企业通常已有 F5 ASM、Imperva、长亭雷池/绿盟等硬件 WAF，或基于 OpenResty/ModSecurity 的旧自研 WAF，切换期需长期并存：

1. **防双重误报与职责切分**：
   - 并存期间通过全局/租户调度表划分：旧 WAF 负责尚未迁移的域名或特定合规基线，HXWAF 先以 Shadow 模式运行并比对差异；
   - 若请求已由上游可信 WAF 校验并附带 HMAC 签名的内部标记头（如 `X-WAF-Inspected`），HXWAF 可配置跳过重复规则组，仅运行增量防护（如 Bot/API）。
2. **规则平滑迁移工具链（`hxwaf-migrate`）**：
   - 提供 **ModSecurity SecLang → HXWAF DSL** 静态转译器（自动识别不兼容的回溯 PCRE 并转换为线性时间等价正则或标注需人工复核）；
   - 提供老旧 Nginx `map`/Lua 黑白名单及商业 WAF 导出 JSON/XML 的批量导入脚本；
   - **离线回放等价性校验**：将生产采样流量同时输入"旧 WAF（影子）"与"HXWAF（转译规则）"，输出命中差异矩阵（仅旧拦 / 仅新拦 / 均拦），确认误报率与检出率达标后再切流。
3. **跨旧业务大域名的路径级灰度**：
   - 面对所有子系统都挂在单一 `www.example.com/*` 下的巨型单体域名，HXWAF 的租户/策略/豁免/发布灰度均支持 **`Host + Path Prefix + Method` 粒度**，实现按业务模块逐个迁移，而不必等待整个主域名切换。

---

## 7. 弱依赖与隔离内网（Air-Gapped）部署

针对金融专网、政企隔离机房或无云对象存储/ClickHouse 的早期环境：

| 依赖组件 | 标准云原生方案 | 弱依赖 / 隔离内网替代方案 |
| :--- | :--- | :--- |
| **策略包分发** | S3/OSS/MinIO + gRPC 通知 | 控制面内置静态 HTTP 文件服务器，或 Ansible/rsync 推送至节点本地目录（文件变更触发加载，仍强制验签） |
| **密钥与证书** | KMS / Vault + SPIFFE mTLS | 节点本地 **KEK/TPM 封装的加密密钥缓存**（允许断网带证书重启），或手动轮换的加密文件包 |
| **日志与分析** | Kafka + Flink + ClickHouse | 节点侧 Vector 直写企业现有 **Syslog / Elasticsearch / Splunk / Loki / 阿里云 SLS**，或本地轮转压缩 JSON 文件 |
| **外部情报与校验** | 在线 OCSP、Web Bot Auth 目录拉取 | 离线定期同步包（OCSP Stapling 缓存延长、可信 Bot 公钥目录由控制面统一代理拉取后随动态通道下发，数据面无需访问公网） |
