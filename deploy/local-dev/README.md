# HXWAF 一键本地与容器化测试套件

提供两种零门槛启动方式：
1. **本机原生一键模式（无需 Docker，macOS/Linux 开箱即用）**：自动生成自签 ECDSA 证书、编译并启动 `mock-upstream` + `hxwaf-proxy`（HTTP + BoringSSL HTTPS/H2 + Admin）。
2. **Docker Compose 多 CDN 仿真模式（Linux/Docker 环境）**：完整模拟 **CDN-A（`172.28.10.0/24`）+ CDN-B（`172.28.20.0/24`）+ HXWAF（Origin Cloaking）+ Mock 上游 + Prometheus** 多网段拓扑。

---

## 方式一：本机原生一键运行（无需 Docker）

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

## 方式二：Docker Compose 多 CDN + Prometheus 仿真（需 Docker）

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
