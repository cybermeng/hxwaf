# 三机物理隔离压测床（M0 Benchmark Rig）

遵循 [验证与测试方案 §2.1 & §5](../../docs/TESTING_AND_VALIDATION.md#21-三机物理隔离压测床benchmark-rig)，所有性能对比必须使用开环固定到达率压测工具（`wrk2` / Envoy `Nighthawk`），并在同硬件上先后采集 **Nginx 基线** 与 **HXWAF** 指标。

## 目录文件
- `nginx-baseline.conf`：同硬件 Nginx 对照组最小透传配置（关闭访问日志磁盘阻塞、开启 `keepalive` 上游连接池）。
- `run-profiles.sh`：Profile `A` / `B-0` / `B` / `C` / `E` 标准化开环压测脚本模板。
