# HXWAF Observability Profiles

`hxwaf-proxy` 始终以无锁有界通道异步写本地 JSONL（`hxwaf_telemetry::AsyncAccessLogger`），不与下游存储强耦合。运维层可根据节点规模选择三档可插拔观测管道：

## 1. Profile 选型矩阵

| Profile | 管道架构 | 适用场景 | 额外服务 |
|---|---|---|---|
| **Lite**（轻量默认） | `Vector -> 分区 JSONL.zst / Parquet -> DuckDB` | 单机、边缘、开发验证、私有化低配（≤ 5k–10k QPS） | 无常驻 DB，无 JVM，无 Kafka |
| **Standard** | `Vector (512MB disk buffer) -> 单机 ClickHouse` | 中小生产集群，需秒级 Grafana 大盘与多人并发查日志 | 1 节点 ClickHouse（砍掉 Kafka/Flink） |
| **Enterprise** | `Vector -> Kafka -> Flink / SIEM + ClickHouse` | 多 AZ 大规模集群、实时流式特征分析与企业 SIEM 对接 | Kafka 集群 + ClickHouse 分片副本 |

文件对照：
- **Enterprise / Standard 管道**：`vector.toml`、`clickhouse-schema.sql`
- **Lite 管道**：`vector-lite-duckdb.toml`、`duckdb-views.sql`（实时 JSONL 视图）、`duckdb-parquet-views.sql`（历史 Parquet 视图）、`compact-to-parquet.sh`、`verify-lite-duckdb.sh`

---

## 2. Lite Profile（Vector + DuckDB）使用方式

> [!IMPORTANT]
> **单写约束**：DuckDB 仅用于只读分析和离线小时压缩；**切勿**让多个 `hxwaf-proxy` 或 `Vector` 实例并发写同一个 `.duckdb` 数据库文件。实时写入全部落盘为 Hive 分区 `jsonl.zst` 文件，DuckDB 直接通过视图读取。

### 2.1 启动 Vector（Lite 模式）

```bash
HXWAF_ACCESS_LOG_PATH=/var/log/hxwaf/hxwaf-access.log \
HXWAF_OBS_DATA_DIR=/var/lib/hxwaf/observability \
vector --config deploy/observability/vector-lite-duckdb.toml
```

目录结构按 UTC 日期/小时自动分区：
- `<OBS_DIR>/access/dt=YYYY-MM-DD/hr=HH/access.jsonl.zst`
- `<OBS_DIR>/security_ocsf/dt=YYYY-MM-DD/hr=HH/ocsf.jsonl.zst`（OCSF v1.1 `Detection Finding`, `class_uid=2004`）

### 2.2 用 DuckDB 查询视图

查询实时 JSONL(.zst) 分区（配置了 `ignore_errors = true` 容忍尾部半截行）：

```bash
HXWAF_OBS_DATA_DIR=/var/lib/hxwaf/observability \
duckdb -batch -dark-mode -init deploy/observability/duckdb-views.sql -c "
  SELECT * FROM v_hxwaf_rule_fp_triage_1h LIMIT 20;
"
```

如果已使用 `compact-to-parquet.sh --prune-source` 清理历史 JSONL，改用 Parquet 视图文件查询历史压缩分区：

```bash
HXWAF_OBS_DATA_DIR=/var/lib/hxwaf/observability \
duckdb -batch -dark-mode -init deploy/observability/duckdb-parquet-views.sql -c "
  SELECT * FROM v_hxwaf_top_client_ips LIMIT 20;
"
```

内置视图：
- `hxwaf_access_logs`：访问日志明细（含 `dt`/`hr` Hive 分区与毫秒转 `ts`）
- `hxwaf_security_ocsf`：OCSF v1.1 `Detection Finding` 安全事件
- `v_hxwaf_top_attacks_1m`：每分钟各规则命中 Top（对应 ClickHouse `mv_hxwaf_top_attacks_1m`）
- `v_hxwaf_rule_fp_triage_1h`：每小时规则误报分诊（`shadow_hits` / `block_hits` / `shadow_ratio`）
- `v_hxwaf_top_client_ips`：客户端 IP 拦截/影子命中统计

### 2.3 小时级 Parquet 压缩与 TTL 清理

`vector-lite-duckdb.toml` 为文件 sink 配置了 `idle_timeout_secs = 30`，确保小时切换后 30 秒内完成 zstd frame trailer 落盘。建议通过 `cron` 每小时 05 分执行（脚本按先后顺序执行 TTL 清理再压缩、默认跳过当前活跃 UTC 小时；同一分区若存在后续补写则以带时间戳新分片增量落盘，不覆盖历史 `part.parquet`；保留源 JSONL 时会自动跳过无更新分区保持幂等）：

```cron
5 * * * * HXWAF_OBS_DATA_DIR=/var/lib/hxwaf/observability /opt/hxwaf/deploy/observability/compact-to-parquet.sh --prune-source >> /var/log/hxwaf/compact.log 2>&1
```

先预览计划操作而不修改文件：

```bash
HXWAF_OBS_DATA_DIR=/var/lib/hxwaf/observability ./deploy/observability/compact-to-parquet.sh --dry-run
```

### 2.4 一键验证脚本

```bash
./deploy/observability/verify-lite-duckdb.sh
```
