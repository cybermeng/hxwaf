# HXWAF Mode E（`/authz`）与 Nginx / OpenResty 交互协议规范

> 状态：v0.5 对齐 ｜ 更新：2026-12-07
> 实现参考：`crates/hxwaf-proxy/src/admin.rs`（`handle_mode_e_authz`） · 关联文档：[遗留与复杂部署适配指南](LEGACY_ADAPTATION.md) · [部署架构](DEPLOYMENT.md)

---

## 1. 传输与端点约定

- **协议**：`HTTP/1.1`（短连接模式，每次响应由 `hxwaf-proxy` 显式携带 `Content-Length` 与 `Connection: close` 并关闭连接）
- **监听地址**：代理配置项 `admin_listen`（默认 `127.0.0.1:9090`，本地测试环境为 `127.0.0.1:19090`）
- **路径**：`/authz`
- **HTTP 方法**：支持任意方法
  - 仅检查请求头与 URI（如原生 Nginx `auth_request`）：使用 `GET /authz`（不带 Body）
  - 需检查请求体（如 JSON/Form/Multipart 语义检测）：使用 `POST /authz` 并透传原始请求体与 `Content-Type` / `Content-Length`
- **接口鉴权**：
  - 当代理配置了 `admin_auth_token`（**`admin_listen` 为非回环地址时强制要求 ≥ 16 字符**），必须在请求中携带：
    ```http
    Authorization: Bearer <admin_auth_token>
    ```
  - 鉴权失败返回 `401 Unauthorized`（`{"error":"unauthorized"}`）。

---

## 2. 请求契约（Nginx / OpenResty → HXWAF `/authz`）

### 2.1 上下文还原请求头（大小写不敏感）

| 请求头 | 必填 | 默认/回退值 | 说明 |
| :--- | :--- | :--- | :--- |
| `X-Original-Host` | 推荐 | 回退 `Host`，再为空 `""` | 原始请求域名，用于匹配 `[[routes]]` 及规则 `scope.host` |
| `X-Original-Method` | 推荐 | `"GET"` | 原始请求方法，用于 DSL `http.method` 与 `scope.methods` |
| `X-Original-URI` | 推荐 | `"/"` | 完整原始 URI（含 `?query`），HXWAF 自动拆解为 `path` 与 `query` |
| `X-Real-IP` | 强烈推荐 | 回退 `X-Forwarded-For` → `127.0.0.1` | 由可信前置网关注入的唯一真实客户端 IP |
| `X-Forwarded-For` | 可选 | — | 未提供有效 `X-Real-IP` 或存在多个冲突 `X-Real-IP` 时，合并全部 `X-Forwarded-For` 头并**从右向左剥离** `[[trusted_hops]]` CIDR |
| `Content-Type` | 传 Body 时推荐 | — | 用于 Body 语义解析（JSON / Form / Multipart / XML） |
| `Content-Length` | 传 Body 时必填 | `0` | 若携带非 `identity` 的 `Content-Encoding`，在 `Semantic Enforce` 或路由 `FailClosed` 时直接返回 `415` |
| 其他原始请求头 | 推荐透传 | — | `User-Agent`、`Cookie`、自定义头等用于 DSL 规则与语义检测 |

### 2.2 大小限额

- **请求头上限**：`max(max_header_bytes, 16384)` 字节；超限返回 `431 Request Header Fields Too Large`。
- **请求体检查上限**：`max(semantic.max_body_inspect_bytes, 1024)` 字节（支持按路由 `max_body_inspect_bytes` 覆盖）；超限截断后按路由 `FailurePolicy` 处理（`FailClosed` + `Enforce` 返回 `403`，`FailOpen` 截断后继续评估）。

---

## 3. 响应契约（HXWAF `/authz` → Nginx / OpenResty）

### 3.1 HTTP 状态码语义

| HTTP 状态码 | 网关动作 | 触发原因 | JSON Body 示例 |
| :--- | :--- | :--- | :--- |
| **`200 OK`** | **放行** | `pass` / `allow` / `fail_open` / `shadow_*` | `{"decision":"pass","matched_rules":[],"policy_version":1,"request_id":"hxwaf-..."}` |
| **`400 Bad Request`** | **拦截** | HTTP 头走私/格式非法（`validate_headers` 失败） | `{"decision":"block","reason":"framing_rejected: ...","request_id":"hxwaf-..."}` |
| **`401 Unauthorized`** | 鉴权异常 | `admin_auth_token` 缺失或不匹配（网关应视为配置故障并 Fail-Open） | `{"error":"unauthorized"}` |
| **`403 Forbidden`** | **拦截** | 命中紧急名单、DSL 规则或语义检测（SQLi/XSS/CMDi） | `{"decision":"block","reason":"...","matched_rules":["..."],"policy_version":1,"request_id":"hxwaf-..."}` |
| **`415 Unsupported Media Type`** | **拦截** | 携带非 `identity` 的 `Content-Encoding`（如 `gzip`） | `{"decision":"block","reason":"unsupported_content_encoding","request_id":"hxwaf-..."}` |
| **`429 Too Many Requests`** | **限流拦截** | 触发 GCRA 本地或热点同步限流 | `{"decision":"block","reason":"ratelimit_blocked:...","matched_rules":["ratelimit:..."],"retry_after_secs":1,"request_id":"hxwaf-..."}` |
| **`431`** | **拦截** | 请求头超过 `max(max_header_bytes, 16 KiB)` | `{"error":"request header fields too large"}` |

### 3.2 响应头（均已剥离 `\r` / `\n` / `\0`）

| 响应头 | 说明 | 取值示例 |
| :--- | :--- | :--- |
| `X-HXWAF-Decision` | 最终决策类型 | `pass` · `allow` · `block` · `fail_open` · `shadow_block` · `shadow_ratelimit` · `shadow_semantic` |
| `X-HXWAF-Request-ID` | HXWAF 生成的请求追踪 ID | `hxwaf-1a24e6448e7-00000001` |
| `X-HXWAF-Policy-Version` | 当前生效策略包版本号 | `1` |
| `X-HXWAF-Matched-Rules` | 命中的规则/限流/语义标签（逗号分隔） | `v02-admission-admin-scanner,semantic:sqli:squote:union-select` |
| `Retry-After` | 仅 `429` 返回，建议重试秒数 | `1` |

---

## 4. Nginx 原生接入模板（`auth_request` — 仅请求头/URI）

> [!NOTE]
> 原生 Nginx `auth_request` 模块仅原生识别 `2xx`（放行）和 `401`/`403`（拦截），收到 `429`/`400`/`415`/`431` 或超时会转为 Nginx 内部 `500`。因此**必须通过 `error_page` 与超短超时（3~5ms）实现 Fail-Open**。

```nginx
upstream hxwaf_authz {
    server 127.0.0.1:9090 max_fails=0;
}

server {
    listen 80;
    server_name api.example.com;

    # 1. 主业务入口：先过 auth_request
    location / {
        auth_request /_hxwaf_authz;
        auth_request_set $hxwaf_decision $upstream_http_x_hxwaf_decision;
        auth_request_set $hxwaf_req_id   $upstream_http_x_hxwaf_request_id;

        # 拦截时透出 Request-ID 便于误报申诉定位
        error_page 403 = @hxwaf_blocked;
        # HXWAF 超时/宕机/非403异常时（auth_request 返回 500）自动 Fail-Open 放行至上游
        error_page 500 = @backend_fail_open;

        proxy_set_header X-HXWAF-Request-ID $hxwaf_req_id;
        proxy_pass http://127.0.0.1:18080;
    }

    # 2. 内部鉴权子请求（严禁公网直接访问 internal）
    location = /_hxwaf_authz {
        internal;
        proxy_pass http://hxwaf_authz/authz;
        proxy_http_version 1.1;
        proxy_set_header Connection "close";

        # 不透传原始 Body（原生 auth_request 默认丢弃请求体）
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";

        # 严格 3~5ms Fail-Open 预算，防止拖垮主路
        proxy_connect_timeout 3ms;
        proxy_send_timeout    3ms;
        proxy_read_timeout    5ms;

        # 还原原始请求上下文
        proxy_set_header X-Original-Host   $host;
        proxy_set_header X-Original-Method $request_method;
        proxy_set_header X-Original-URI    $request_uri;
        proxy_set_header X-Real-IP         $remote_addr;

        # 若 hxwaf admin_listen 为非回环并配置了 admin_auth_token，取消下行注释：
        # proxy_set_header Authorization "Bearer <admin_auth_token>";
    }

    location @hxwaf_blocked {
        default_type application/json;
        add_header X-HXWAF-Request-ID $hxwaf_req_id always;
        return 403 '{"error":"blocked by hxwaf","request_id":"$hxwaf_req_id"}';
    }

    location @backend_fail_open {
        proxy_pass http://127.0.0.1:18080;
    }
}
```

---

## 5. OpenResty 完整接入模板（推荐：支持 Body 检测 + 精确透传 `429`/`403`/`400` + Fail-Open）

在 OpenResty 中通过 `access_by_lua_block` + `resty.http` 调用 `/authz`，可同时解决原生 `auth_request` **无法传 Body** 和 **吞掉 `429`/`Retry-After`** 的限制：

```nginx
# 需已安装 lua-resty-http
location / {
    access_by_lua_block {
        local http = require "resty.http"
        local httpc = http.new()
        -- 严格 5ms 总超时（connect / send / read）
        httpc:set_timeouts(3, 3, 5)

        local method = ngx.req.get_method()
        local authz_method = "GET"
        local body = nil

        -- 对有请求体的写方法读取有界 Body（不超过 128KB）走 POST /authz
        if method == "POST" or method == "PUT" or method == "PATCH" then
            ngx.req.read_body()
            local data = ngx.req.get_body_data()
            if data and #data <= 131072 then
                authz_method = "POST"
                body = data
            end
        end

        local req_headers = ngx.req.get_headers(64, true)
        req_headers["X-Original-Host"]   = ngx.var.host
        req_headers["X-Original-Method"] = method
        req_headers["X-Original-URI"]    = ngx.var.request_uri
        req_headers["X-Real-IP"]         = ngx.var.remote_addr
        req_headers["Connection"]        = "close"
        -- 若 admin_listen 开启了鉴权：
        -- req_headers["Authorization"]  = "Bearer <admin_auth_token>"

        local res, err = httpc:request_uri("http://127.0.0.1:9090/authz", {
            method = authz_method,
            headers = req_headers,
            body = body,
        })

        -- HXWAF 不可用 / 超时：Fail-Open 直接放行，记录错误日志
        if not res then
            ngx.log(ngx.WARN, "hxwaf mode-e fail-open: ", err)
            return
        end

        -- 401 为网关与 HXWAF 间配置鉴权错误，同样 Fail-Open 避免全站阻断
        if res.status == 401 then
            ngx.log(ngx.ERR, "hxwaf mode-e unauthorized, check admin_auth_token")
            return
        end

        -- 200：放行 / Shadow 命中，透传 Request-ID 供全链路串联
        if res.status == 200 then
            if res.headers["X-HXWAF-Request-ID"] then
                ngx.req.set_header("X-HXWAF-Request-ID", res.headers["X-HXWAF-Request-ID"])
            end
            return
        end

        -- 400 / 403 / 415 / 429 / 431：按 HXWAF 决策精确拦截并透传关键头
        ngx.status = res.status
        ngx.header["Content-Type"] = "application/json"
        for _, h in ipairs({"X-HXWAF-Decision", "X-HXWAF-Request-ID", "X-HXWAF-Matched-Rules", "Retry-After"}) do
            if res.headers[h] then
                ngx.header[h] = res.headers[h]
            end
        end
        ngx.say(res.body)
        return ngx.exit(res.status)
    }

    proxy_pass http://127.0.0.1:18080;
}
```

---

## 6. 安全与运维注意事项

1. **防 IP 伪造**：`X-Real-IP` 必须由前置 Nginx/OpenResty 用 `$remote_addr`（或网关自己剥离 CDN 后的真实客户端 IP）覆盖写入，切勿直接信任客户端发来的 `X-Real-IP`。
2. **短连接延迟**：当前 `/authz` 每请求建立一次本地回环 TCP 短连接；高 QPS 场景建议同机部署并严格限制超时在 **3~5ms** 以内。
3. **快速冒烟验证**：
   ```bash
   curl -i -H "X-Original-Host: api.example.com" \
     -H "X-Original-Method: POST" \
     -H "X-Original-URI: /admin/users" \
     -H "X-Real-IP: 198.51.100.5" \
     -H "User-Agent: sqlmap/1.8" \
     http://127.0.0.1:19090/authz
   ```

---

## 7. 已有 `plugin/waf-plugin`（T1K `Proto:2`）免改直连支持

若存量 Nginx 已编译并运行 `plugin/waf-plugin`（`ngx_http_t1k_*`），无需改造现网 Nginx 插件或改写 `auth_request`：

1. 在 `hxwaf-proxy` 配置中启用：
   ```toml
   t1k_listen = "127.0.0.1:8000"
   ```
2. Nginx 直接将 `t1k_pass`（或 `upstream`）指向 `127.0.0.1:8000` 并开启 `keepalive`（示例）：
   ```nginx
   upstream hxwaf_t1k {
       server 127.0.0.1:8000;
       keepalive 64;
   }
   ```
   完整二进制 TLV 线协议见 [plugin/T1K_PROTOCOL.md](../plugin/T1K_PROTOCOL.md)。
