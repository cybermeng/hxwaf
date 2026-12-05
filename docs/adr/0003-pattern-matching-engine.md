# ADR-0003：多模式匹配采用 Vectorscan + 线性时间正则

- 状态：已接受
- 日期：2026-12-05

## 背景
每个请求需对多个字段匹配数千条特征；回溯正则存在 ReDoS 风险；Intel Hyperscan 自 5.5 起转为闭源专有许可。

## 决策
1. 主多模式引擎采用 **Vectorscan**（Hyperscan 5.4 的 BSD 开源分支，支持 x86 与 ARM）。
2. 采用 **预过滤 + 确认** 模式：Vectorscan 单遍扫描得到候选规则，再执行完整表达式。
3. 单条正则与兜底匹配采用 `regex-automata`（线性时间），DSL 编译期拒绝反向引用、环视等非线性构造。
4. Vectorscan 封装在独立 FFI crate，提供纯 Rust 后端（`regex-automata` + Aho-Corasick）用于降级与差分测试。在不支持 AVX2 的老旧 `x86-64-v2` 硬件或受限构建环境下，自动回退纯 Rust 后端。
5. **策略包与预编译库分离**：签名策略包本身**平台无关**（仅包含 IR 与模式源码），控制面另按 `(bundle_hash, vectorscan_abi, cpu_target)` 发布预编译 Vectorscan 工件；数据面优先校验平台并加载对应工件，平台不匹配或缺失时在后台线程本地编译（并缓存至本地磁盘），编译期间继续使用旧版本。

## 后果
- 策略包体积小、跨架构通用，不因 Vectorscan ABI 升级或混合 CPU 集群而失效。
- 需维护 FFI 安全封装，并对其进行 ASan/Fuzz 测试；`x86-64-v2` 节点回退纯 Rust 后端后性能指标需单独建档。
- 匹配库编译耗时与内存需纳入策略包发布预算；部分 CRS 正则需改写为线性时间等价形式。

## 备选方案
- 纯 `regex-automata`/Aho-Corasick：无 FFI，但超大规则集下性能低于 Vectorscan。
- Intel Hyperscan ≥ 5.5：许可不可接受。

## 复审触发
Vectorscan 维护停滞；出现性能相当的纯 Rust 多正则引擎。
