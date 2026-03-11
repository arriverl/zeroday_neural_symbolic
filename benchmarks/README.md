# 使用 GitHub 开源框架/源码做测试

本目录提供基于 **GitHub 开源漏洞示例与基准** 的测试配置，用于验证神经-符号 0-Day 发现框架。

## 配置说明

- **`benchmark_sources.yaml`**：测试源列表。每项包含：
  - `id`：唯一标识，用于 `--run id`
  - `name` / `description`：名称与说明
  - `type`：`local`（本地文件）或 `github`（需克隆）
  - `path`：相对路径（本地为相对项目根，GitHub 为仓库内路径）
  - `repo` / `branch`：GitHub 仓库 URL 与分支（仅 `type: github`）

## 已配置的测试源

| id | 来源 | 说明 |
|----|------|------|
| `local_simple_overflow` | 本地 `examples/simple_overflow.c` | 项目自带缓冲区溢出示例 |
| `saibikalpa_bof` | [saibikalpa/buffer_overflow](https://github.com/saibikalpa/buffer_overflow) | `read(0, buffer, 1000)` 写入 600 字节 buffer |
| `gabeele_gets` | [Gabeele/Buffer-Overflow-Example](https://github.com/Gabeele/Buffer-Overflow-Example) | `gets(buff)` 无边界检查 |
| `karf5_scanf` | [Karf5/BufferOverFlow-POC](https://github.com/Karf5/BufferOverFlow-POC) | `scanf("%s")` 到 10 字节 buffer |
| `aswathm786_bof` | [aswathm786/C-BufferOverflow-Exploration](https://github.com/aswathm786/C-BufferOverflow-Exploration) | 单文件 bufferflow.c 溢出示例 |
| `npapernot_bof` | [npapernot/buffer-overflow-attack](https://github.com/npapernot/buffer-overflow-attack) | 小型漏洞程序 vulnerable.c |
| **`redis_sds`** | [redis/redis](https://github.com/redis/redis) `src/sds.c` | **大型框架实战**：Redis 字符串模块 |
| **`curl_cookie`** | [curl/curl](https://github.com/curl/curl) `lib/cookie.c` | **大型框架实战**：curl cookie 解析 |

可在 `benchmark_sources.yaml` 中取消注释或新增更多源。

## 基于 OSSF CVE Benchmark 的学习与大型框架实战

### 1. 用 OpenSSF CVE Benchmark 做测试学习

[OpenSSF CVE Benchmark](https://github.com/ossf-cve-benchmark/ossf-cve-benchmark) 提供 **200+ 真实 CVE** 的代码与元数据，以及 SAST 评估工具链（ESLint、NodeJSScan、CodeQL 等）。注意：**当前为 JavaScript/TypeScript**，本框架的 agent 面向 **C/C++**，不能直接对 OSSF 里的仓库跑分析。

- **学习用法**：克隆 OSSF 仓库，按官方文档安装并运行 `bin/cli`，对 CVE 做 SAST 评估与报告；同时可浏览 `CVEs/` 下各 CVE 的代码与补丁。
- **本仓库辅助**：若将 OSSF 克隆到 `benchmarks/cloned/ossf_cve_benchmark`，可运行  
  `python scripts/list_ossf_cves.py`  
  列出全部 CVE ID 便于选学。
- 详细步骤与说明见 **[benchmarks/ossf_cve_benchmark_README.md](ossf_cve_benchmark_README.md)**。

### 2. 拉取大型热门 C 框架源码做 0-Day 风格实战

已内置两条「大型框架单文件」条目，用于在真实开源 C 代码上跑本 agent（推理 + SMT + PoC）：

| id | 项目 | 文件 | 说明 |
|----|------|------|------|
| `redis_sds` | Redis | `src/sds.c` | 简单动态字符串，缓冲区与长度逻辑 |
| `curl_cookie` | curl | `lib/cookie.c` | cookie 解析，网络输入与缓冲区 |

首次运行会拉取完整仓库（体积较大），再对指定单文件进行分析；若静态分析因头文件依赖失败，会退化为仅基于源码的推理。示例：

```bash
# 实战：对 Redis sds.c 跑 agent
python scripts/fetch_and_run_benchmarks.py --run redis_sds --no-sandbox --report report_redis_sds.md

# 实战：对 curl cookie.c 跑 agent
python scripts/fetch_and_run_benchmarks.py --run curl_cookie --no-sandbox --report report_curl_cookie.md
```

可自行在 `benchmark_sources.yaml` 中按相同格式增加其他大型 C 项目及单文件路径（如 nginx、libxml2 等），实现「拉取热门框架 + 指定文件 0-Day 风格测试」。

## 运行方式

在**项目根目录**执行：

```bash
# 列出所有配置的 benchmark
python scripts/fetch_and_run_benchmarks.py --list

# 运行指定 id（首次会 git clone 到 benchmarks/cloned/<id>）
python scripts/fetch_and_run_benchmarks.py --run saibikalpa_bof --no-sandbox --report report_saibikalpa.md

# 运行本地示例（无需克隆）
python scripts/fetch_and_run_benchmarks.py --run local_simple_overflow --report report_local.md

# 运行全部配置的 benchmark，报告输出到 benchmarks/cloned/reports/
python scripts/fetch_and_run_benchmarks.py --run-all --no-sandbox --clone-dir benchmarks/cloned
```

**依赖**：运行 GitHub 源前需已安装 `git`；可选 `pip install PyYAML` 以正确解析 YAML（否则使用内置简单解析）。

## 扩展：添加自己的 GitHub 源

在 `benchmark_sources.yaml` 的 `sources` 下新增一项，例如：

```yaml
  - id: my_cve_demo
    name: "my-org/vuln-c-demo"
    type: github
    repo: "https://github.com/my-org/vuln-c-demo"
    branch: main
    path: "src/vuln.c"
    description: "自定义 C 漏洞示例"
```

保存后执行 `--run my_cve_demo` 即可。

## 更多可用的数据集与基准（可选）

**已内置、可直接 `--run <id>` 的 6 个源**：见上表（含 2 个新增 GitHub 单文件示例）。

**其他参考**（克隆后自选路径或仅作学习）：

| 数据集 | 说明 | 链接/备注 |
|--------|------|-----------|
| **OpenSSF CVE Benchmark** | 200+ 真实 CVE（**JS/TS**），SAST 评估与学习 | [ossf-cve-benchmark](https://github.com/ossf-cve-benchmark/ossf-cve-benchmark)；见 [ossf_cve_benchmark_README.md](ossf_cve_benchmark_README.md)，`python scripts/list_ossf_cves.py` 列 CVE |
| **Defects4C** | C/C++ 程序修复基准，248+ 已验证缺陷 | [defects4c.github.io](https://defects4c.github.io/)；克隆后选单文件路径 |
| **Juliet (NIST)** | C/C++/Java 按 CWE 分类的测试用例 | [NIST Juliet](https://samate.nist.gov/SARD/testsuite.php)；可挑单文件 CWE-119 等 |
| **Security Repair Benchmarks** | 安全修复/补丁评估 | [squaresLab/security-repair-benchmarks](https://github.com/squaresLab/security-repair-benchmarks) |
| **ZeroDayBench 任务元数据** | 22 个漏洞任务描述（多语言/非 C），用于设计参考与扩展 | `benchmarks/zerodaybench/`，`--list-zerodaybench` 列出 |

将上述仓库克隆到 `benchmarks/cloned` 后，在 `benchmark_sources.yaml` 中增加对应 `id`、`repo`、`path` 即可用 `--run` 或 `--run-all` 测试。
