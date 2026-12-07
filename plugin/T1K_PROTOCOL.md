# `plugin/waf-plugin`（T1K Nginx 插件）接口协议规范

> 抽取自 `plugin/waf-plugin` C 源码（`ngx_http_t1k_protocol.h` / `ngx_http_t1k_protocol.c` / `ngx_http_t1k_requs.c` / `ngx_http_t1k_rspus.c`）。

---

## 1. 协议概览

`waf-plugin` 通过 Nginx `upstream` 与外部 WAF 检测引擎（Detector）之间建立 **长连接（`keepalive = 1`）二进制 TLV（Tag-Length-Value）协议（`Proto:2`）** 通信，而非 HTTP/gRPC。

一次完整 HTTP 事务最多触发两次检测交互：
1. **Stage 0（请求检测，`ngx_http_t1k_requs`）**：Nginx 收到请求头/体后打包发送给 Detector，根据返回决策放行或拦截（返回 403 / 自定义状态码 / Bot 混淆页）。
2. **Stage 1（响应检测，`ngx_http_t1k_rspus`，可选）**：当上游业务返回响应时，若 `HasRspIfOK` / 策略要求响应检测，再次将请求头 + 响应头 + 响应体（默认截断 `4096` 字节）发给 Detector 评估（含敏感信息/Bot 混淆响应改写）。

---

## 2. 二进制帧格式

每个消息由若干连续的 TLV 帧（Chunk）组成，帧头定义在 `ngx_http_t1k_protocol.h`：

```c
#pragma pack(push, 1)
typedef struct {
    uint8_t  tag;   /* 低 6 位为 Tag 类型；高 2 位为消息边界掩码 */
    uint32_t len;   /* 紧随其后的载荷字节长度（主机字节序，x86_64/arm64 下为小端 uint32） */
} t1k_header_t;     /* 固定 5 字节 */
#pragma pack(pop)
```

### 2.1 边界掩码（`tag` 高 2 位）

| 常量 | 掩码值 | 含义 |
| :--- | :--- | :--- |
| `MASK_FIRST` | `0x40` | 一条完整消息的第 1 个帧必须置位（`ngx_http_t1k_tag_first_data_chunk`） |
| `MASK_LAST` | `0x80` | 一条完整消息的最后 1 个帧必须置位（`ngx_http_t1k_tag_last_data_chunk`）；接收端读到该位即判定本轮收包结束 |
| 真实 Tag 提取 | `tag & (~(0x40 \| 0x80))` | 解析时必须剥离掩码提取基础 Tag |

> 注意：`t1k_header_t.len` 直接写入内存 `header->len = size`（无 `htonl`），因此协议假定 Nginx 与 Detector 同为小端序架构。

---

## 3. Tag 枚举定义

| 基础 Tag | 十六进制 | 方向 | 载荷格式与用途 |
| :--- | :--- | :--- | :--- |
| `TAG_HEAD` | `0x01` | 双向 | **请求向**：原始 HTTP 请求行 + 请求头 + `\r\n\r\n`。<br>**响应向**：单字节检测结果（`'.'` 放行 / `'?'` 拦截 / `'!'` Bot 拦截）。 |
| `TAG_BODY` | `0x02` | 双向 | **请求向**：原始 HTTP 请求体（受 `body_size` 限制）。<br>**响应向**：ASCII HTTP 状态码字符串（如 `"403"`，有效范围 `200..599`）。 |
| `TAG_EXTRA` | `0x03` | Req → Detector | 行文本 `Key:Value\n`，携带连接地址、端口、UUID、时间戳等请求元信息。 |
| `TAG_RSP_HEAD` | `0x11` | Req → Detector | Stage 1 原始 HTTP 响应状态行 + 响应头 + `\r\n\r\n`。 |
| `TAG_RSP_BODY` | `0x12` | Req → Detector | Stage 1 原始 HTTP 响应体（默认上限 `4096` 字节）。 |
| `TAG_RSP_EXTRA` | `0x13` | Req → Detector | Stage 1 元信息（结构同 `TAG_EXTRA`，额外含 `RspBeginTime` / `RspEndTime`）。 |
| `TAG_VERSION` | `0x20` | Req → Detector | 固定文本 `"Proto:2\n"`。 |
| `TAG_ALOG` | `0x21` | 预留 | 定义于头文件，当前版本帧序列未发送/解析。 |
| `TAG_STAT` | `0x22` | Req → Detector | 行文本性能统计记录（`Node`、`TimeReq`、`TimeRsp`）。 |
| `TAG_EXTRA_HEADER` | `0x23` | Detector → Req | 拦截/改写时附加或覆盖的响应头文本块。 |
| `TAG_EXTRA_BODY` | `0x24` | Detector → Req | 拦截/改写时返回的自定义响应体内容。 |
| `TAG_CONTEXT` | `0x25` | 双向 | 不透明检测上下文：Stage 0 由 Detector 下发，Stage 1 由 Nginx 原样回传。 |
| `TAG_COOKIE` | `0x26` | Detector → Req | Anti-Cookie-Tampered 防篡改注入/校验 Cookie 载荷。 |
| `TAG_WEB_LOG` | `0x27` | 双向 | **请求向**：ULog 时间与状态键值（`StatusCode`、`UUID`、`Type` 等）。<br>**响应向**：单字节日志开关（`'.'` 记录日志 / `'?'` 不记录）。 |
| `TAG_BOT_QUERY` | `0x29` | Detector → Req | Bot 去混淆（Deconfuse）改写后的请求 Query 字符串。 |
| `TAG_BOT_BODY` | `0x30` | 双向 | **Stage 1 请求向**：1 字节标志 `"Y"` 或 `"N"`（是否需 Bot 混淆）。<br>**响应向**：Bot 混淆/验证改写后的响应 Body。 |

---

## 4. Nginx → Detector 发送帧序列

### 4.1 Stage 0（请求检测，`ngx_http_t1k_requs.c`）

按顺序拼接下列帧，首帧打 `MASK_FIRST`，末帧打 `MASK_LAST`：

1. `TAG_HEAD`（必选）：`<Request-Line>\r\n<Header>: <Value>\r\n...\r\n`
2. `TAG_BODY`（有 Body 时）：原始请求体字节
3. `TAG_EXTRA`（可选）：每行 `Key:Value\n`，包含：
   - `Scheme`（`http` / `https`）
   - `RemoteAddr` / `RemotePort` / `LocalAddr` / `LocalPort`
   - `ServerName` / `ProxyName`
   - `UUID`（单次请求唯一 ID）
   - `ReqBeginTime` / `ReqEndTime`（微秒时间戳字符串）
   - `HasRspIfOK`（固定 `'y'`）/ `HasRspIfBlock`（固定 `'n'`）
4. `TAG_VERSION`（可选）：`"Proto:2\n"`
5. `TAG_WEB_LOG`（可选）：`StatusCode`、`ReqBeginTime`、`ReqEndTime`、`RspBeginTime`、`RspEndTime`、`UUID`、`Type`
6. `TAG_STAT`（可选）：`Node`、`TimeReq`、`TimeRsp`

### 4.2 Stage 1（响应检测，`ngx_http_t1k_rspus.c`）

1. `TAG_HEAD`（原始请求头）
2. `TAG_RSP_HEAD`（业务响应状态行 + 响应头）
3. `TAG_RSP_BODY`（有响应体时，按 `body_size` 截断）
4. `TAG_RSP_EXTRA`（含 `RspBeginTime` / `RspEndTime`，无 `HasRspIfOK`/`HasRspIfBlock`）
5. `TAG_VERSION`
6. `TAG_WEB_LOG`
7. `TAG_STAT`
8. `TAG_CONTEXT`（若 Stage 0 Detector 返回过 `TAG_CONTEXT`）
9. `TAG_BOT_BODY`（`"Y"` 或 `"N"`）

---

## 5. Detector → Nginx 响应帧契约

Detector 必须在同一连接上返回一段以 `MASK_FIRST` 开头、`MASK_LAST` 结尾的 TLV 帧流：

1. **`TAG_HEAD`（必须，至少 1 字节）**：决定核心动作（读取第 1 字节 `res`）：
   - `'.'`：放行（`NGX_HTTP_OK`）
   - `'?'`：WAF 拦截（内部置为 `NGX_HTTP_T1K_FORBIDDEN`，若同时返回 `TAG_BODY` 且在 `200..599` 间则覆盖状态码）
   - `'!'`：Bot 检测拦截/挑战（Stage 0 置 `bot_detect_flag = 1`、`blocked = 1`）
2. **可选控制帧**：
   - `TAG_BODY`：覆盖响应状态码（如 `"403"`）
   - `TAG_EXTRA_HEADER` / `TAG_EXTRA_BODY`：拦截页响应头与响应体
   - `TAG_CONTEXT`（仅 Stage 0 解析）：保存并在 Stage 1 回传的上下文
   - `TAG_COOKIE`（仅 Stage 0 解析）：防篡改 Cookie 载荷
   - `TAG_WEB_LOG`：1 字节（`'.'` 开启日志，` '?'` 关闭日志）
   - `TAG_BOT_QUERY`（Stage 0）/ `TAG_BOT_BODY`（Stage 0/1）：Bot 请求参数去混淆或响应内容混淆结果

---

## 6. 与 HXWAF 现有 Mode E 的协议差异对比

| 维度 | `plugin/waf-plugin`（T1K 协议） | HXWAF 现行 Mode E（`/authz`） |
| :--- | :--- | :--- |
| **传输协议** | 原始 TCP 长连接上的二进制 `5B` 小端 TLV 流（`Proto:2`） | `HTTP/1.1` 短连接（`X-Original-*` + JSON 响应） |
| **响应体检测** | 支持（Stage 1 `TAG_RSP_HEAD` + `TAG_RSP_BODY`） | 仅请求阶段检测（Header + Query + Request Body） |
| **状态回传** | 通过 `TAG_CONTEXT` 跨请求/响应传递 | 无跨阶段状态帧，仅返回 `X-HXWAF-Decision` / `X-HXWAF-Request-ID` |
| **兼容性结论** | **已原生支持（Mode E `t1k_listen`）**：在 `hxwaf.toml` 配置 `t1k_listen = "127.0.0.1:8000"` 后，`hxwaf-proxy` 直接监听 T1K `Proto:2` 长连接 TLV 流，可在不改动存量 Nginx C 插件的前提下替换底层 WAF 引擎 | 若可调整 Nginx/OpenResty 配置，亦可直接使用 [Mode E HTTP 协议](../docs/MODE_E_NGINX_PROTOCOL.md) |
