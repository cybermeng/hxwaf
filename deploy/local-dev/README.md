# HXWAF 一键本地与容器化测试套件

提供三种零门槛启动方式：
1. **v0.5 全栈轻量环境（推荐，无需 Docker/Kafka/ClickHouse）**：一键拉起 `mock-upstream` + Go 控制面 `hxwaf-cp` + Rust `hxwaf-proxy` + Hive 分区 JSONL 与 `DuckDB` 实时查询分析。
2. **本机原生基础模式（无需 Docker，macOS/Linux 开箱即用）**：仅启动 `mock-upstream` + `hxwaf-proxy`。
3. **Docker Compose 多 CDN 仿真模式（Linux/Docker 环境）**：完整模拟 **CDN-A（`172.28.10.0/24`）+ CDN-B（`172.28.20.0/24`）+ HXWAF（Origin Cloaking）+ Mock 上游 + Prometheus** 多网段拓扑。

---

## 方式一：v0.5 全栈轻量测试环境（`lite-env.sh`）

```bash
# 1. 常驻拉起全套本地服务（自动生成证书、编译、发布 v1 规则包并注册全局计数规则）
./deploy/local-dev/lite-env.sh up

# 2. 运行端到端冒烟测试（HTTP/HTTPS-H2、DSL 规则、Semantic SQLi、Origin Cloaking、全局计数自动封禁+增量解封、DuckDB 检索）
./deploy/local-dev/lite-env.sh smoke

# 3. 用 DuckDB 直接查本地 Hive 分区日志（动作分布、Top IP、命中规则、最近拦截明细）
./deploy/local-dev/lite-env.sh query

# 4. 查看进程、策略版本与增量同步指标状态
./deploy/local-dev/lite-env.sh status

# 5. 停止由脚本拉起的本地进程
./deploy/local-dev/lite-env.sh down
```

默认端口与开发凭据（运行期文件与日志存放在 `deploy/local-dev/.lite-run/`，已加入 `.gitignore`）：
- **Mock 上游**：`http://127.0.0.1:18080`
- **Go 控制面 `hxwaf-cp`**：`http://127.0.0.1:19100`（浏览器打开显示内嵌控制台，`curl` 默认返回 JSON 接口索引）
  - Admin Token：`dev-admin-token` · Approver Token：`dev-approver-token` · Dataplane Token：`dev-dataplane-token`
- **HTTP 代理**：`http://127.0.0.1:18088` · **HTTPS/H2（BoringSSL）**：`https://127.0.0.1:18443`
- **Admin & 指标**：`http://127.0.0.1:19090/readyz` · `http://127.0.0.1:19090/metrics`

---

## 方式二：本机原生基础模式（无需 Docker）

### 1. 一键自动化冒烟验证（跑完自动清理进程）
```bash
./deploy/local-dev/start-native.sh --smoke
```
将自动验证 `/livez`、`/readyz`、HTTP 代理与右起 XFF 剥离、BoringSSL HTTPS/H2、`Strict` 头校验、Origin Cloaking 403、SSE 流式输出、Prometheus `/metrics` 与实时 Fail-Open 开关。

### 2. 常驻启动供手工调试
```bash
./deploy/local-dev/start-native.sh
```
服务就绪端口：
- **HTTP 代理**：`http://127.0.0.1:18088`
- **HTTPS / HTTP2（BoringSSL）**：`https://127.0.0.1:18443`
- **Admin & 指标**：`http://127.0.0.1:19090/readyz` · `http://127.0.0.1:19090/metrics`
- **异步访问日志**：`deploy/local-dev/hxwaf-access.log`

---

## 方式三：Docker Compose 多 CDN + Prometheus 仿真（需 Docker）

```bash
./deploy/local-dev/gen-certs.sh
docker compose -f deploy/local-dev/docker-compose.yml up -d --build
```

验证多 CDN 回源与 Origin Cloaking 防绕过直打：
```bash
# 1) 经 CDN-A (18101) 访问受保护域名 cloaked.example.com → 200 OK
curl -i -H "Host: cloaked.example.com" http://127.0.0.1:18101/v1/echo

# 2) 经 CDN-B (18102) 访问 cloaked.example.com → 200 OK
curl -i -H "Host: cloaked.example.com" http://127.0.0.1:18102/v1/echo

# 3) 绕过 CDN 直接攻击源站端口 (18088) → 403 origin_cloaking_denied
curl -i -H "Host: cloaked.example.com" -H "Accept: application/json" http://127.0.0.1:18088/v1/echo

# 4) 访问 Prometheus UI 查看实时指标
open http://127.0.0.1:19091
```

停止并清理：
```bash
docker compose -f deploy/local-dev/docker-compose.yml down
```
