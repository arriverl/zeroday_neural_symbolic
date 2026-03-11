# 神经-符号对齐推理的 0-Day 漏洞自动化发现框架

基于 **神经-符号对齐推理（Neural-Symbolic Alignment）** 的自主式 0-Day 漏洞挖掘框架：将 LLM 的直觉搜索与 SMT 符号执行相结合，通过「推理-验证-回溯」循环自动发现 C/C++ 内存安全漏洞并生成可自我纠错的 PoC。

## 核心创新

- **推理-验证-回溯循环**：LLM 生成潜在攻击路径（Reasoning Chain），SMT 引擎实时验证路径可达性，约束冲突反馈给 LLM 进行逻辑修正。
- **创新一 — LLM 引导的符号执行**：用 LLM 给出的 target_function/target_line 驱动 angr 朝目标探索路径，路径约束与推理链约束融合后统一 SMT 求解（`--binary` 指定已编译二进制时启用，需安装 angr）。
- **创新二 — 最小 PoC 合成**：可满足时对目标变量（如 `len_input`）做 SMT 最小化，得到最小攻击面再生成 PoC（`ZERODAY_MINIMAL_POC=0` 可关闭）。
- **创新三 — NL2SMT 桥接**：可选地用 LLM 将自然语言约束规范化为规则可解析形式再转 Z3（`ZERODAY_USE_NL2SMT=0` 可关闭）。
- **PoC 生成与沙箱自纠错**：验证通过后自动生成 PoC，在沙箱中执行并根据崩溃/行为反馈自我纠错。

**近期优化**：最小 PoC 时路径约束参与优化、优化变量预填与模型过滤；回溯控制器增加反馈记忆（相似冲突复用建议）；推理链 Few-shot 示例与解析容错（reasoning_chain 兼容、退化链重试）；NL2SMT 对已规范约束跳过 LLM 以省成本；PoC 模板支持 target_function 说明与 stdout 管道触发（`./target < payload.bin`）。

## 项目结构（与技术报告 §3–§4 对应）

```
zeroday_neural_symbolic/
├── README.md
├── requirements.txt
├── config.py                 # 配置（LLM、SMT、沙箱）
├── core/
│   ├── static_analysis.py    # 静态分析（LLVM/Clang IR/CFG）
│   ├── reasoning_chain.py    # LLM 推理引擎（结构化 JSON：vulnerability_type/target_function/constraints）
│   ├── smt_verifier.py      # 符号执行验证器（Z3、MUS、高级语义反馈）
│   ├── backtrack_controller.py  # 回溯控制器（微调/重新推理/启发式）
│   ├── alignment_loop.py    # 推理-验证-回溯主循环
│   ├── poc_generator.py     # PoC 生成（模板：buffer_overflow/format_string/integer_overflow + Python 驱动）
│   ├── sandbox.py           # 沙箱执行与自我纠错 Agent（可选 GDB/Valgrind）
│   └── vulnerability_report.py  # 漏洞报告
├── agent.py                  # 主 Agent 入口（完整流水线）
├── examples/
├── benchmarks/               # GitHub 开源测试配置与说明
│   ├── benchmark_sources.yaml
│   └── README.md
├── scripts/
│   └── fetch_and_run_benchmarks.py  # 拉取并运行开源 benchmark
└── paper/
    ├── paper.md
    └── technical_report.md   # 系统技术报告（含架构图）
```

## 环境与依赖

- Python 3.9+
- `z3-solver`（SMT 求解）
- **LLM API**：流程设计为**先调用大模型**，由 LLM 根据目标源码生成攻击路径与约束，再经 SMT 验证与回溯。

```bash
pip install -r requirements.txt
```

### LLM API 配置（必须先配置才能得到「按目标区分」的推理结果）

**未配置 API Key 时**，系统会使用**固定 Mock**，所有 benchmark 将得到**同一条推理链**（如 read_input、buffer_size=64），仅用于跑通流程。要针对不同源码得到真实、多样的推理与 PoC，需配置以下环境变量之一。

#### 使用 DeepSeek API（推荐）

DeepSeek 提供 OpenAI 兼容接口，长链推理可用 `deepseek-reasoner`。只需设置 API Key，Base URL 与模型会自动使用 DeepSeek 默认值：

| 变量 | 说明 | 默认 |
|------|------|------|
| `DEEPSEEK_API_KEY` | [DeepSeek 控制台](https://platform.deepseek.com/api_keys) 申请的 API Key | - |
| `DEEPSEEK_MODEL` | 模型名 | `deepseek-chat`（长链推理可设为 `deepseek-reasoner`） |
| `DEEPSEEK_BASE_URL` | 可选，自定义 Base URL | `https://api.deepseek.com` |

**示例（PowerShell）：**

```powershell
$env:DEEPSEEK_API_KEY = "sk-xxxxxxxx"
# 长链推理与漏洞分析建议用 reasoner
$env:DEEPSEEK_MODEL = "deepseek-reasoner"
python agent.py --target examples/simple_overflow.c --report report.md
```

**示例（Bash / .env）：**

```bash
export DEEPSEEK_API_KEY="sk-xxxxxxxx"
export DEEPSEEK_MODEL="deepseek-reasoner"
```

或在项目根目录创建 `.env` 文件（需 `python-dotenv`，本项目已依赖）：

```
DEEPSEEK_API_KEY=sk-xxxxxxxx
DEEPSEEK_MODEL=deepseek-reasoner
```

#### 使用 OpenAI 或其它兼容接口

| 变量 | 说明 |
|------|------|
| `OPENAI_API_KEY` | OpenAI 或兼容接口的 API Key |
| `OPENAI_BASE_URL` | 兼容 OpenAI 格式的 Base URL（如 Gemini、本地部署等） |
| `ZERODAY_LLM_MODEL` | 模型名（使用 DeepSeek 时若已设 `DEEPSEEK_API_KEY` 可被覆盖为 DeepSeek 模型） |

```powershell
# OpenAI
$env:OPENAI_API_KEY = "sk-xxx"

# 其他兼容接口（如 Gemini）
$env:OPENAI_API_KEY = "your-key"
$env:OPENAI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai/"
$env:ZERODAY_LLM_MODEL = "gemini-2.0-flash"
```

配置后重新运行 `agent.py` 或 `fetch_and_run_benchmarks.py`，即可看到**先调用 LLM**，再根据各目标源码生成不同的 `vulnerability_type`、`target_function`、约束与 PoC。

## 使用方式

```bash
# 完整流水线：静态分析 → 推理-验证-回溯 → PoC → 沙箱 → 报告
python agent.py --target examples/simple_overflow.c --max-rounds 5 --report report.md
```

| 参数 | 说明 |
|------|------|
| `--target` | C 源码路径或程序描述 |
| `--max-rounds` | 最大对齐轮次 |
| `--no-static` | 跳过静态分析（不使用 clang IR/CFG） |
| `--no-poc` | 仅做对齐，不生成 PoC |
| `--no-sandbox` | 生成 PoC 但不运行沙箱 |
| `--report` | 输出漏洞报告（Markdown）路径 |
| `--use-gdb` | 沙箱内用 gdb 运行以捕获崩溃 |
| `--use-valgrind` | 沙箱内用 valgrind 检测内存错误 |
| `--binary` | 已编译目标二进制路径（启用 LLM 引导的 angr 符号执行，需安装 angr） |

**环境变量（可选）**：`ZERODAY_MINIMAL_POC=0` 关闭最小 PoC 优化；`ZERODAY_USE_NL2SMT=0` 关闭 NL2SMT；`ZERODAY_MINIMIZE_VAR=len_input` 指定最小化变量。

- **Windows**：沙箱需 C 编译器（MinGW-w64 等）在 PATH；静态分析需 clang 才能生成 IR；angr 在 Linux 下支持更好。

## 使用 GitHub 开源框架/源码做测试

项目内置了基于 GitHub 开源漏洞示例的测试配置，可直接拉取并运行 Agent：

```bash
# 列出已配置的 benchmark（含本地示例与多个 GitHub 仓库）
python scripts/fetch_and_run_benchmarks.py --list

# 运行指定开源用例（首次会自动 git clone 到 benchmarks/cloned/）
python scripts/fetch_and_run_benchmarks.py --run saibikalpa_bof --no-sandbox --report report.md

# 运行全部配置项，报告输出到 benchmarks/cloned/reports/
python scripts/fetch_and_run_benchmarks.py --run-all --no-sandbox
```

配置与扩展方式见 **benchmarks/README.md**。已预置的测试源包括：

- 本地示例：`examples/simple_overflow.c`
- [saibikalpa/buffer_overflow](https://github.com/saibikalpa/buffer_overflow)（`read` 越界）
- [Gabeele/Buffer-Overflow-Example](https://github.com/Gabeele/Buffer-Overflow-Example)（`gets`）
- [Karf5/BufferOverFlow-POC](https://github.com/Karf5/BufferOverFlow-POC)（`scanf`）

也可在 `benchmarks/benchmark_sources.yaml` 中自行添加 Defects4C、OpenSSF CVE Benchmark 等仓库路径。

## 参考文献与背景

- ZeroDayBench (ICLR 2026 Workshop)：0-Day 漏洞发现与修补的 LLM 评估基准。
- VERGE、Eidoku 等：LLM 推理与 SMT/形式验证结合的神经-符号工作。
- 课题建议标题：《结合 SMT 约束求解与长链推理的自主式 0-Day 漏洞挖掘框架研究》
