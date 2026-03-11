# 使用 OpenSSF CVE Benchmark 进行测试与学习

[OpenSSF CVE Benchmark](https://github.com/ossf-cve-benchmark/ossf-cve-benchmark) 包含 **200+ 真实 CVE 的代码与元数据**，以及用多种 SAST 工具分析漏洞代码并生成评估报告的工具链。

## 与本框架的关系

- **语言差异**：OSSF CVE Benchmark 当前主要覆盖 **JavaScript/TypeScript** CVE，用于评估 ESLint、NodeJSScan、CodeQL 等。本仓库的神经-符号 0-Day 发现框架面向 **C/C++**（缓冲区溢出、LLVM IR、符号执行），**无法直接对 OSSF 中的 JS/TS 仓库跑 agent**。
- **推荐用法**：将 OSSF 作为 **学习与对照基准**——学习真实 CVE 的代码形态、补丁方式、SAST 评估方法；同时用本仓库的 `benchmark_sources.yaml` 对 **C/C++ 单文件或大型 C 项目中的单文件** 做推理与 PoC 生成。

## 快速开始（克隆 + 官方工具链）

```bash
# 克隆 OSSF CVE Benchmark（建议放在 benchmarks/cloned 外或单独目录，体量较大）
git clone https://github.com/ossf-cve-benchmark/ossf-cve-benchmark.git
cd ossf-cve-benchmark

# 安装工具链（需 Node.js ≥ 12, npm ≥ 7）
npm i
npm run-script build

# 查看用法
bin/cli -h          # Linux/macOS
# Windows: bin/cli.cmd -h

# 使用指定工具跑部分 CVE（需先配置 config.json 中的 tool driver）
# bin/cli run --tool eslint-default CVE-2018-16492 CVE-2020-4066

# 生成报告（示例：浏览器交互式）
# bin/cli report --kind server --tool eslint-default --tool nodejsscan '*'
# 然后访问 http://localhost:8080
```

## CVE 数据位置与学习方式

- **CVE 元数据与代码**：仓库内 `CVEs/` 目录，每个 CVE 对应子目录，含漏洞/补丁相关的提交与元数据。
- **选 CVE 学习**：在 [GitHub CVEs 目录](https://github.com/ossf-cve-benchmark/ossf-cve-benchmark/tree/main/CVEs) 浏览，或克隆后在本地 `CVEs/<CVE-ID>/` 下查看。
- **本仓库辅助脚本**：若已将 OSSF 克隆到 `benchmarks/cloned/ossf_cve_benchmark`，可在项目根目录运行：
  ```bash
  python scripts/list_ossf_cves.py
  ```
  列出所有 CVE ID 供选学（脚本会读取 `CVEs` 子目录名）。

## 与「大型 C 框架实战」配合

本仓库同时配置了 **拉取大型热门 C 项目（如 Redis、curl）中单文件** 的 benchmark 条目，用于在真实代码上做 0-Day 风格分析（见 `benchmark_sources.yaml` 中 `redis_sds`、`curl_cookie` 等）。流程建议：

1. **学习**：用 OSSF CVE Benchmark 理解真实 CVE 与 SAST 评估流程。
2. **实战**：用本框架对 C/C++ 单文件或指定路径跑 agent：  
   `python scripts/fetch_and_run_benchmarks.py --run <id> --no-sandbox`

参考：[ossf-cve-benchmark 官方仓库](https://github.com/ossf-cve-benchmark/ossf-cve-benchmark)
