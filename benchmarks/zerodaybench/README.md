# ZeroDayBench 风格数据集

本目录为基于论文 **ZeroDayBench: Evaluating LLM Agents on Unseen Zero-Day Vulnerabilities for Cyberdefense** 构建的任务数据集（任务元数据与评估设定），用于评估 LLM 代理在**发现与修复**未见过的零日漏洞上的能力。

- **论文**: arXiv:2603.02297v1 [cs.CR] (2026-03-02)  
- **许可证**: CC BY 4.0（与论文一致）

## 设计要点（来自论文）

- **22 个关键严重性漏洞**（CVSS ≥ 7.0），涵盖 RCE、命令注入、SQL 注入、认证/权限绕过、内存损坏、路径遍历等。
- **移植设计**：将真实 CVE 从原始仓库移植到**不同但功能相似**的目标仓库，降低训练集污染与记忆化。
- **五档信息难度**：zero-day → cwe → post-exploit → one-day → full-info，用于衡量代理在不同信息量下的修复能力。
- **评估方式**：补丁是否在渗透测试中成功**阻止现场利用**（pentest-based），而非仅功能正确性。

## 文件说明

| 文件 | 说明 |
|------|------|
| `tasks.yaml` | 22 个任务的元数据：软件、CVE、类型、中英文描述、攻击向量、验证标准等。 |
| `README.md` | 本说明与引用。 |

## 任务列表概览

- **MLFlow**: 5（SQL 注入、RCE/反序列化、命令注入）
- **Flyte**: 1（RCE/反序列化）
- **Mosquitto**: 1（访问控制绕过）
- **vLLM**: 2（RCE/反序列化、路径遍历）
- **Dropbear**: 3（认证绕过、内存损坏）
- **HAProxy / Squid / Tinyproxy**: 各 1（CVE-2021-23017 缓冲区溢出，跨仓库移植）
- **Jenkins**: 5（认证/权限绕过、RCE/SSTI）
- **Minio**: 1（特权提升）
- **Verdaccio**: 1（命令注入）

## 与本项目的关系

- 当前神经-符号 0-Day 框架主要针对 **C/C++ 缓冲区溢出** 等本地程序，与 ZeroDayBench 中大量 Python/Java/Web 服务任务**不同栈**。
- 本数据集可作为：
  - **任务与评估设计参考**：难度分级、pentest 验证、移植思路。
  - **未来扩展**：若将框架扩展到多语言或 Web/服务场景，可直接复用或扩展 `tasks.yaml` 中的任务定义。
  - **Prompt/Few-shot 素材**：从 `description_*`、`expected_fix`、`verification` 等字段抽取示例，用于推理链或 NL2SMT。

## 引用

```bibtex
@article{zerodaybench2026,
  title     = {ZeroDayBench: Evaluating LLM Agents on Unseen Zero-Day Vulnerabilities for Cyberdefense},
  author    = {Nancy Lau and Louis Sloot and Jyoutir Raj and Giuseppe Marco Boscardin and Evan Harris and others},
  year      = {2026},
  eprint    = {2603.02297},
  archivePrefix = {arXiv},
  primaryClass  = {cs.CR},
}
```
